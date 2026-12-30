"""Command-line interface: ``ferrum-migrate`` / ``python -m ferrum_migration``.

Exit codes:

* 0 - migrated; no error-level caveats (warnings allowed unless ``--strict``)
* 1 - internal error (no output written, unless it happened while or after ``convert`` wrote its files)
* 2 - usage error
* 3 - input rejected (syntax, limits, unsupported shape; no output written)
* 4 - output written by ``convert`` (only printed by ``check``), but it contains
  items that require review (error-level caveats: refused or fail-closed
  routes, unmigrated credentials, less strict behavior...), or warnings with
  ``--strict``
* 5 - output could not be written safely (files published before the failure
  can remain)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import TYPE_CHECKING, Sequence

from . import FERRUM_EDGE_REFERENCE_COMMIT, __version__
from .envprofile import (DATA_PLANE_LISTENERS, ENV_FILE_NAME, RUN_MODES, next_steps, render, render_env)
from .errors import InputError, OutputError
from .limits import ABSOLUTE_MAX_INPUT_BYTES, Limits
from .sources import SOURCES as SOURCES  # not used here; kept importable from this module
from .sources import (BARE_ADDRESSES_ASSERTION_FLAG, CONTROLS_ASSERTION_FLAG, DESCRIPTIONS, REAL_IP_ASSERTION_FLAG,
                      TYK_CLIENT_IP_ASSERTION_FLAG, load_translator)

# Modules only a conversion needs are imported where it starts, so --version, --help and platforms stay light.
if TYPE_CHECKING:
    from .report import Report

EXIT_OK = 0
EXIT_INTERNAL = 1
EXIT_USAGE = 2
EXIT_INPUT = 3
EXIT_REVIEW = 4
EXIT_OUTPUT = 5

RESOURCES_YAML = "resources.yaml"
RESOURCES_JSON = "resources.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ferrum-migrate",
        description="Offline, best-effort, fail-closed migration of gateway/proxy/mesh configuration into "
                    "Ferrum Edge file-mode resources, a ferrum.conf profile and a migration report.",
    )
    parser.add_argument("--version", action="version",
                        version=f"ferrum-migration {__version__} (Ferrum Edge reference {FERRUM_EDGE_REFERENCE_COMMIT[:12]})")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("convert", "translate a config and write output files"),
                            ("check", "translate a config and print the report without writing files")):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("input", help="path to one source config file, or '-' for stdin")
        command.add_argument("--from", dest="platform", required=True, choices=sorted(DESCRIPTIONS),
                             help="source platform")
        command.add_argument("--input-format", choices=("auto", "yaml", "json", "toml", "nginx"), default="auto")
        command.add_argument("--run-mode", choices=RUN_MODES, default="file",
                             help="Ferrum operating mode the ferrum.conf profile targets (default: file)")
        command.add_argument("--tls-only", action="store_true",
                             help="disable Ferrum's plaintext listener so HTTPS-only source routes can be migrated")
        command.add_argument(K8S_SD_FLAG, dest="kubernetes_service_discovery", action="store_true",
                             help="Istio only. Resolve destinations that are in-cluster Kubernetes Services through "
                                  "Ferrum's Kubernetes service discovery (EndpointSlices, one target per ready pod, "
                                  "as Istio's gateway does) instead of the Service DNS name. Needs the Service "
                                  "objects in the input to select the port, and Ferrum running in the cluster with "
                                  "permission to list EndpointSlices.")
        command.add_argument(CONTROLS_ASSERTION_FLAG, dest="traefik_controls_asserted", action="store_true",
                             help="Traefik only. Your scoped statement, made after verifying the Traefik deployment, "
                                  "that the input includes every effective routing, TLS and access control that "
                                  "applies to the converted routers (static, dynamic or from another provider), or "
                                  "that no additional control applies. Verify at least: static entryPoints (TLS, "
                                  "middlewares, redirections, forwarded headers, PROXY protocol, address; routers "
                                  "naming no entryPoints share the entryPoint of the others), TLS options defined "
                                  "outside the input (including a 'default' from another provider), SNI option "
                                  "conflicts, and competing routers of other providers. The tool does not verify it. "
                                  "Without it, Traefik routes that would forward traffic are refused; unresolved or "
                                  "unreproducible controls in the input (such as enabled sniStrict) are refused "
                                  "either way")
        command.add_argument(REAL_IP_ASSERTION_FLAG, dest="kong_trusted_ips_empty", action="store_true",
                             help="Kong only. Your statement, made after checking every Kong node that served this "
                                  "configuration, that trusted_ips is empty (Kong's default; kong.conf or "
                                  "KONG_TRUSTED_IPS) and that no set_real_ip_from is injected through nginx_http_* / "
                                  "nginx_proxy_* directives or a custom NGINX template, so Kong evaluated "
                                  "ip-restriction, rate-limiting by IP and hash_on: ip against the connection's "
                                  "address. The tool does not verify it. Without it, ip-restriction and rate-limiting "
                                  "limit_by: ip are refused (fail closed)")
        command.add_argument(BARE_ADDRESSES_ASSERTION_FLAG, dest="nginx_bare_addresses_asserted",
                             action="store_true",
                             help="NGINX only. Your statement, made after checking the proxies listed in "
                                  "set_real_ip_from, that every one of them writes the client address as one bare IP "
                                  "address on every request: alone in a named real_ip_header (no list, no brackets "
                                  "around an IPv6 address, no leading zeros), or appended to X-Forwarded-For as its "
                                  "own comma-separated entry (no port, no brackets, no leading zeros). The tool does "
                                  "not verify it. Without it, routes whose allow/deny rules admit the trusted proxies "
                                  "or whose controls key on the client address report an error (exit 4); with it they "
                                  "report one warning")
        command.add_argument(TYK_CLIENT_IP_ASSERTION_FLAG, dest="tyk_clients_connect_directly", action="store_true",
                             help="Tyk only. Your statement, made after checking the network in front of the gateway, "
                                  "that clients connect to Tyk directly (no load balancer, CDN or proxy in between) and "
                                  "do not send X-Real-IP or X-Forwarded-For. Tyk takes the client address from these "
                                  "headers, whoever sent them, and Ferrum from the connection. The tool does not verify "
                                  "it. Without it, APIs with an IP allow or block list are refused (fail closed)")
        # Removed option, kept only to refuse it explicitly: insecure backend TLS is never emitted.
        command.add_argument("--allow-insecure-backend-tls", action="store_true", help=argparse.SUPPRESS)
        command.add_argument("--strict", action="store_true", help="exit 4 on warnings too")
        command.add_argument("--max-input-bytes", type=int, default=Limits().max_input_bytes)
        if name == "convert":
            command.add_argument("--out", required=True, help="output directory (created with mode 0700)")
            command.add_argument("--force", action="store_true", help="replace existing output files")
            command.add_argument("--include-secrets", action="store_true",
                                 help="write migratable plaintext credentials (Kong key-auth keys) into the "
                                      "resources file; the file is written 0600 and must stay private")
            command.add_argument("--resources-format", choices=("yaml", "json"), default="yaml")
        else:
            command.add_argument("--json", action="store_true", help="print the report as JSON")
    sub.add_parser("platforms", help="list supported source platforms")
    return parser


def _detect_format(path: str, platform: str, requested: str) -> str:
    if platform == "nginx":
        if requested not in ("auto", "nginx"):
            raise InputError("NGINX input must use nginx configuration syntax")
        return "nginx"
    if requested == "nginx":
        raise InputError("nginx syntax is only valid with --from nginx")
    if requested != "auto":
        return requested
    lower = path.lower()
    if lower.endswith(".json"):
        return "json"
    if lower.endswith(".toml"):
        return "toml"
    return "yaml"


#: Ferrum Edge v1.6.0 file-loader hard limits (`stable_file.rs::MAX_GATEWAY_CONFIG_FILE_BYTES`,
#: `yaml_alias_budget.rs::MAX_YAML_EVENTS_PER_PASS`).
MAX_FERRUM_RESOURCES_BYTES = 64 * 1024 * 1024
MAX_FERRUM_YAML_EVENTS = 1_000_000


def _count_yaml_events(root: object) -> int:
    """Exact YAML parser event count for a JSON/YAML-compatible Python object tree."""
    events = 4  # StreamStart, DocumentStart, DocumentEnd, StreamEnd
    stack = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            events += 2  # MappingStart, MappingEnd
            for k, v in item.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(item, list):
            events += 2  # SequenceStart, SequenceEnd
            stack.extend(item)
        else:
            events += 1  # Scalar
    return events


def _condition_patterns(node: object) -> list[str]:
    """Every ``regex`` value in a plugin trigger or a dispatch rule's match."""
    found: list[str] = []
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if isinstance(item.get("regex"), str):
                found.append(item["regex"])
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return found


def _pattern_costs(config: dict) -> list[list[int]]:
    """The estimated compile cost of every regular expression in the resources, per route and per plugin config."""
    from . import util

    paths = [proxy.get("listen_path") or "" for proxy in config["proxies"]]
    costs = [[util.regex_compile_cost(path[1:])] for path in paths if path.startswith("~")]
    for plugin in config["plugin_configs"]:
        conditions = [plugin.get("trigger")]
        if plugin["plugin_name"] == "mesh_route_dispatch":
            conditions += [rule["match"] for rule in plugin["config"]["rules"]]
        patterns = [pattern for condition in conditions for pattern in _condition_patterns(condition)]
        if patterns:
            costs.append([util.regex_compile_cost(pattern) for pattern in patterns])
        if plugin["plugin_name"] == "cors":
            costs.append([util.regex_compile_cost(origin["regex"]) for origin in plugin["config"]["allowed_origins"]
                          if isinstance(origin, dict) and "regex" in origin])
    return costs


def _dump_resources(config: dict, fmt: str, platform: str) -> str:
    import yaml

    from . import util

    problem = util.pattern_budget_problem(_pattern_costs(config))
    if problem:
        raise OutputError(f"{problem}; split the input or simplify the patterns (\\w, \\p{{..}} and case-insensitive "
                          "classes are the most expensive)")
    if fmt == "json":
        rendered = json.dumps(config, indent=2, ensure_ascii=False) + "\n"
    else:
        events = _count_yaml_events(config)
        if events > MAX_FERRUM_YAML_EVENTS:
            raise OutputError(f"generated YAML resources file has {events} events, exceeding Ferrum's "
                              f"{MAX_FERRUM_YAML_EVENTS}-event YAML limit; use --resources-format json or split the "
                              "input")
        header = (f"# Ferrum Edge file-mode resources generated by ferrum-migration {__version__} from {platform} input.\n"
                  "# Review migration-report.md before use. Placeholders labelled ferrum-migration/status: refused\n"
                  "# answer HTTP 503 by design (fail closed).\n")
        rendered = header + yaml.safe_dump(config, sort_keys=False, default_flow_style=False, allow_unicode=True,
                                           width=4096)
    size = len(rendered.encode("utf-8"))
    if size > MAX_FERRUM_RESOURCES_BYTES:
        raise OutputError(f"generated resources file is {size} bytes, exceeding Ferrum's "
                          f"{MAX_FERRUM_RESOURCES_BYTES}-byte limit; split the input or reduce distinct per-route "
                          "plugin overrides")
    return rendered


INSECURE_TLS_REFUSAL = ("ferrum-migrate: --allow-insecure-backend-tls is not supported: backend TLS verification "
                        "is always enabled in generated output. Provide the backend CA via "
                        "backend_tls_server_ca_cert_path instead. Nothing was written.")


K8S_SD_FLAG = "--kubernetes-service-discovery"
K8S_SD_SCOPE = (f"ferrum-migrate: {K8S_SD_FLAG} applies only to --from istio. Nothing was written.")
REAL_IP_ASSERTION_SCOPE = (f"ferrum-migrate: {REAL_IP_ASSERTION_FLAG} applies only to --from kong (Kong's "
                           "client-address configuration); it changes nothing for other sources. Nothing was "
                           "written.")
BARE_ADDRESSES_ASSERTION_SCOPE = (f"ferrum-migrate: {BARE_ADDRESSES_ASSERTION_FLAG} applies only to --from nginx "
                                  "(NGINX's set_real_ip_from proxies); it changes nothing for other sources. Nothing "
                                  "was written.")
CONTROLS_ASSERTION_SCOPE = (f"ferrum-migrate: {CONTROLS_ASSERTION_FLAG} applies only to --from traefik "
                            "(controls outside Traefik dynamic configuration); it changes nothing for other sources. "
                            "Nothing was written.")
TYK_CLIENT_IP_ASSERTION_SCOPE = (f"ferrum-migrate: {TYK_CLIENT_IP_ASSERTION_FLAG} applies only to --from tyk (Tyk's IP "
                                 "allow and block lists); it changes nothing for other sources. Nothing was written.")


def _report_settings_precedence(report: Report, run_mode: str, frontend_protocols: str) -> None:
    """Warn that a listener the profile disables reopens when the environment overrides ferrum.conf."""
    if frontend_protocols not in ("https", "http"):
        return
    if run_mode == "cp":
        # The control plane opens no proxy listener: the requirement falls on every data plane's own environment.
        message = (f"These resources must be served by data planes that open only the "
                   f"{DATA_PLANE_LISTENERS[frontend_protocols]}. A data plane's environment overrides its settings "
                   "file.")
        action = (f"{ENV_FILE_NAME} configures the control plane only. Repeat this conversion with the same input and "
                  "options (for example --tls-only), changing only --run-mode cp to --run-mode dp, and apply that run's "
                  f"{ENV_FILE_NAME} to every data plane (listeners, frontend TLS and any client CA).")
        if frontend_protocols == "https":
            report.warning("settings-env-precedence", "ferrum.conf", message, action)
        else:
            report.info("settings-env-precedence", "ferrum.conf", message, action)
        return
    action = (f"Apply {ENV_FILE_NAME} as environment variables to the Ferrum process (`docker run --env-file "
              f"{ENV_FILE_NAME}`, Compose `env_file`, or a Kubernetes ConfigMap from it with envFrom) and make sure "
              "nothing else sets FERRUM_MODE, FERRUM_PROXY_* or FERRUM_FRONTEND_TLS_* variables (Compose "
              "`environment:`, Kubernetes `env` or a later envFrom source, FERRUM_*_SOURCE aliases).")
    if frontend_protocols == "https":
        report.warning("settings-env-precedence", "ferrum.conf",
                       "The profile disables Ferrum's plaintext listener (FERRUM_PROXY_HTTP_PORT=0) because the "
                       "migrated routes are to be served over HTTPS only (because the source served them that way, "
                       "or --tls-only), but environment variables override ferrum.conf. "
                       "Where the environment sets FERRUM_PROXY_HTTP_PORT to a port (a Compose or Kubernetes "
                       "definition, or an official Ferrum Edge image before v1.2.0), Ferrum started with "
                       "ferrum.conf alone serves these routes over plaintext HTTP as well, without TLS and without "
                       "any client certificate the source required.", action)
    else:
        report.info("settings-env-precedence", "ferrum.conf",
                    "The profile disables Ferrum's HTTPS listener (FERRUM_PROXY_HTTPS_PORT=0), but environment "
                    "variables override ferrum.conf (an official Ferrum Edge image before v1.2.0 sets this port).",
                    action)


def _run(args: argparse.Namespace, state: dict[str, bool] | None = None) -> int:
    if args.allow_insecure_backend_tls:
        print(INSECURE_TLS_REFUSAL, file=sys.stderr)
        return EXIT_USAGE
    if args.traefik_controls_asserted and args.platform != "traefik":
        # Refused rather than ignored, so the statement is never mistaken for one about another source.
        print(CONTROLS_ASSERTION_SCOPE, file=sys.stderr)
        return EXIT_USAGE
    if args.kong_trusted_ips_empty and args.platform != "kong":
        print(REAL_IP_ASSERTION_SCOPE, file=sys.stderr)
        return EXIT_USAGE
    if args.nginx_bare_addresses_asserted and args.platform != "nginx":
        print(BARE_ADDRESSES_ASSERTION_SCOPE, file=sys.stderr)
        return EXIT_USAGE
    if args.tyk_clients_connect_directly and args.platform != "tyk":
        print(TYK_CLIENT_IP_ASSERTION_SCOPE, file=sys.stderr)
        return EXIT_USAGE
    if args.kubernetes_service_discovery and args.platform != "istio":
        print(K8S_SD_SCOPE, file=sys.stderr)
        return EXIT_USAGE
    if args.max_input_bytes <= 0 or args.max_input_bytes > ABSOLUTE_MAX_INPUT_BYTES:
        print(f"ferrum-migrate: --max-input-bytes must be between 1 and {ABSOLUTE_MAX_INPUT_BYTES}", file=sys.stderr)
        return EXIT_USAGE
    from .ferrum import EmitOptions, emit
    from .report import Report
    from .safe_load import is_json, read_input
    from .sources.common import SourceContext

    limits = Limits(max_input_bytes=args.max_input_bytes)
    label = "stdin" if args.input == "-" else os.path.basename(args.input)
    report = Report(args.platform, label)
    include_secrets = getattr(args, "include_secrets", False)
    fmt = _detect_format(args.input, args.platform, args.input_format)
    text = read_input(args.input, limits)
    if args.input == "-" and args.input_format == "auto" and fmt == "yaml" and is_json(text):
        fmt = "json"  # the YAML loader reads JSON too, but takes numbers such as 3e4 for strings
    context = SourceContext(report=report, limits=limits, include_secrets=include_secrets,
                            traefik_controls_asserted=args.traefik_controls_asserted,
                            kong_trusted_ips_empty=args.kong_trusted_ips_empty,
                            nginx_bare_addresses_asserted=args.nginx_bare_addresses_asserted,
                            kubernetes_service_discovery=args.kubernetes_service_discovery,
                            tyk_clients_connect_directly=args.tyk_clients_connect_directly)
    plan = load_translator(args.platform).translate(text, fmt, context)
    options = EmitOptions(include_secrets=include_secrets, tls_only=args.tls_only)
    result = emit(plan, options, report)
    resources_name = RESOURCES_JSON if getattr(args, "resources_format", "yaml") == "json" else RESOURCES_YAML
    summary = dict(result.stats)
    summary["run_mode"] = args.run_mode
    steps = next_steps(args.run_mode, resources_name, result.tls_only, result.basic_auth_used, result.secrets_emitted,
                       result.frontend_protocols)
    # Rendered for `check` too, so a source value that cannot be written safely in ferrum.conf or ferrum.env syntax
    # is rejected (exit 3) by both commands, before anything is written.
    profile = render(args.run_mode, args.platform, plan.settings, result.tls_only, result.basic_auth_used,
                     resources_name)
    env_profile = render_env(profile, args.run_mode)
    _report_settings_precedence(report, args.run_mode, result.frontend_protocols)
    exit_code = EXIT_REVIEW if report.has_errors or (args.strict and report.has_warnings) else EXIT_OK

    if args.command == "check":
        if args.json:
            print(json.dumps(report.to_json_obj(summary, steps), indent=2))
        else:
            _print_text(report, summary)
        return exit_code

    files: dict[str, str] = {}
    if result.secrets_emitted:
        # Publish .gitignore first so any mid-write failure never leaves plaintext credentials without an ignore guard.
        files[".gitignore"] = "# Generated: this directory contains plaintext credentials.\n*\n"
    files[resources_name] = _dump_resources(result.config, args.resources_format, args.platform)
    files["ferrum.conf"] = profile
    files[ENV_FILE_NAME] = env_profile
    files["migration-report.json"] = json.dumps(report.to_json_obj(summary, steps), indent=2) + "\n"
    files["migration-report.md"] = report.to_markdown(summary, steps)
    # A resources file of the other format left by an earlier run would be stale and ambiguous: Ferrum's spec
    # discovery prefers ./resources.yaml over ./resources.json. It is never replaced or deleted, not even with --force.
    other_format = RESOURCES_YAML if resources_name == RESOURCES_JSON else RESOURCES_JSON
    from .writer import write_output_files

    if state is not None:
        state["write_started"] = True
    directory, _written = write_output_files(args.out, files, args.force, forbidden=(other_format,),
                                             require_private=include_secrets)
    _print_text(report, summary, details=False)
    print(f"Wrote {', '.join(sorted(name for name in files if not name.startswith('.')))} to {directory}")
    if result.secrets_emitted:
        print(f"WARNING: {resources_name} contains {result.secrets_emitted} plaintext credential(s); it was written "
              "with mode 0600. Keep it private and never commit it.", file=sys.stderr)
    return exit_code


def _print_text(report: Report, summary: dict, details: bool = True) -> None:
    print(f"ferrum-migration {__version__}: {report.platform} -> Ferrum Edge")
    for key in ("source_routes", "migrated_routes", "refused_routes", "fail_closed_placeholders", "proxies",
                "upstreams", "consumers", "plugin_configs"):
        if key in summary:
            print(f"  {key}: {summary[key]}")
    print(f"  caveats: {report.count('error')} error, {report.count('warning')} warning, {report.count('info')} info")
    if details:
        for item in report.ordered():
            line = f"  [{item.severity}] {item.code} ({item.ref}): {item.message}"
            if item.action:
                line += f" Action: {item.action}"
            print(line)


#: Operator statements the tool cannot verify: accepted only when spelled out in full, never as an argparse
#: abbreviation (``--assert-kong-trusted-ips`` or ``--assert-nginx-trusted-proxies`` would otherwise make the
#: statement).
STATEMENT_FLAGS = (REAL_IP_ASSERTION_FLAG, BARE_ADDRESSES_ASSERTION_FLAG, CONTROLS_ASSERTION_FLAG,
                   TYK_CLIENT_IP_ASSERTION_FLAG)


def _abbreviated_statement(tokens: Sequence[str]) -> str | None:
    for token in tokens:
        if token == "--":
            break
        name = token.split("=", 1)[0]
        if not name.startswith("--") or name in STATEMENT_FLAGS:
            continue
        for flag in STATEMENT_FLAGS:
            if flag.startswith(name):
                return flag
    return None


def main(argv: Sequence[str] | None = None) -> int:
    abbreviated = _abbreviated_statement(list(sys.argv[1:] if argv is None else argv))
    if abbreviated is not None:
        print(f"ferrum-migrate: {abbreviated} is a statement and must be spelled out in full. Nothing was written.",
              file=sys.stderr)
        return EXIT_USAGE
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    if args.command == "platforms":
        for name in sorted(DESCRIPTIONS):
            print(f"{name:8s} {DESCRIPTIONS[name]}")
        return EXIT_OK
    state = {"write_started": False}
    try:
        return _run(args, state)
    except InputError as exc:
        print(f"ferrum-migrate: input rejected: {exc}", file=sys.stderr)
        return EXIT_INPUT
    except OutputError as exc:
        print(f"ferrum-migrate: output error: {exc}", file=sys.stderr)
        return EXIT_OUTPUT
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # pragma: no cover - defensive; never echo exception text (may contain input)
        detail = "output may be incomplete" if state["write_started"] else "no output was written"
        print(f"ferrum-migrate: internal error ({type(exc).__name__}); {detail}", file=sys.stderr)
        return EXIT_INTERNAL
