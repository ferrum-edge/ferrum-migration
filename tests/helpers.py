"""Shared test helpers. Tests run without installation: ``python -m unittest discover -s tests``."""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from ferrum_migration.envprofile import render  # noqa: E402
from ferrum_migration.ferrum import EmitOptions, emit  # noqa: E402
from ferrum_migration.limits import Limits  # noqa: E402
from ferrum_migration.report import Report  # noqa: E402
from ferrum_migration.sources import load_translator  # noqa: E402
from ferrum_migration.sources.common import SourceContext  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures")
ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")


def fixture_path(*parts: str) -> str:
    return os.path.join(FIXTURES, *parts)


def read_fixture(*parts: str) -> str:
    with open(fixture_path(*parts), encoding="utf-8") as handle:
        return handle.read()


def migrate(platform: str, text: str, fmt: str = "yaml", include_secrets: bool = False, tls_only: bool = False,
            limits: Limits | None = None, traefik_controls_asserted: bool = False,
            kubernetes_service_discovery: bool = False, kong_trusted_ips_empty: bool = False,
            nginx_bare_addresses_asserted: bool = False, tyk_clients_connect_directly: bool = False):
    """Translate and emit like the CLI. ``traefik_controls_asserted`` mirrors
    ``--assert-traefik-input-includes-effective-controls``: pass it only for synthetic Traefik inputs that stand for a
    (notional) deployment whose every effective routing, TLS and access control within the converted scope is in the
    input (no static entryPoint controls, TLS options including a 'default', SNI option conflicts or competing routers
    outside it); by default Traefik routes that would forward are refused. ``kong_trusted_ips_empty`` mirrors
    ``--assert-kong-trusted-ips-empty``: by default Kong ip-restriction and rate-limiting by IP are refused.
    ``nginx_bare_addresses_asserted`` mirrors ``--assert-nginx-trusted-proxies-write-bare-addresses``.
    ``tyk_clients_connect_directly`` mirrors ``--assert-tyk-clients-connect-directly``: by default Tyk APIs with an IP
    list are refused."""
    report = Report(platform, "test-input")
    context = SourceContext(report=report, limits=limits or Limits(), include_secrets=include_secrets,
                            traefik_controls_asserted=traefik_controls_asserted,
                            kubernetes_service_discovery=kubernetes_service_discovery,
                            kong_trusted_ips_empty=kong_trusted_ips_empty,
                            nginx_bare_addresses_asserted=nginx_bare_addresses_asserted,
                            tyk_clients_connect_directly=tyk_clients_connect_directly)
    plan = load_translator(platform).translate(text, fmt, context)
    result = emit(plan, EmitOptions(include_secrets=include_secrets, tls_only=tls_only), report)
    return result, report, plan


def proxies(config: dict, listen_path=..., host: str | None = None) -> list[dict]:
    found = []
    for proxy in config["proxies"]:
        if listen_path is not ... and proxy.get("listen_path") != listen_path:
            continue
        if host is not None and host not in proxy.get("hosts", []):
            continue
        found.append(proxy)
    return found


def one_proxy(test, config: dict, listen_path, host: str | None = None) -> dict:
    found = proxies(config, listen_path, host)
    test.assertEqual(len(found), 1, f"expected exactly one proxy for {listen_path!r} host={host!r}, got {found}")
    return found[0]


def plugins_of(config: dict, proxy: dict) -> list[dict]:
    ids = [ref["plugin_config_id"] for ref in proxy.get("plugins", [])]
    by_id = {plugin["id"]: plugin for plugin in config["plugin_configs"]}
    return [by_id[pid] for pid in ids]


def own_plugins_of(config: dict, proxy: dict) -> list[dict]:
    """The plugins that come from the input: without the shared header rules every Kong and Traefik route gets."""
    return [item for item in plugins_of(config, proxy) if "forwarded-headers" not in item["id"]]


def plugin(test, config: dict, proxy: dict, name: str) -> dict:
    matches = [p for p in plugins_of(config, proxy) if p["plugin_name"] == name]
    test.assertTrue(matches, f"plugin {name} not attached to {proxy['id']}")
    return matches[0]


def answering_proxy(config: dict, host: str, path: str) -> dict | None:
    """The proxy Ferrum Edge routes a request to (host tier, then exact, longest prefix, regex, host-only)."""
    best = None
    for index, proxy in enumerate(config["proxies"]):
        listen, hosts = proxy.get("listen_path"), proxy.get("hosts", [])
        wildcards = [len(entry) for entry in hosts if entry.startswith("*.") and host.endswith(entry[1:])]
        if host in hosts:
            tier = (0, 0)
        elif wildcards:
            tier = (1, -max(wildcards))
        elif not hosts:
            tier = (2, 0)
        else:
            continue
        if listen is None:
            match = (3, 0)
        elif listen.startswith("="):
            match = (0, 0) if path == listen[1:] else None
        elif listen.startswith("~"):
            match = (2, 0) if re.fullmatch(listen[1:], path) else None
        else:
            match = (1, -len(listen)) if listen == "/" or path == listen or path.startswith(listen + "/") else None
        if match is None:
            continue
        key = (tier[0], match[0], tier[1], match[1], index)
        if best is None or key < best[0]:
            best = (key, proxy)
    return best[1] if best else None


def answer(config: dict, host: str, path: str) -> str:
    """What answers a request: the status label of its proxy (``migrated`` = a backend), or ``guard`` for a path
    trigger on that proxy; ``none`` when no proxy matches."""
    proxy = answering_proxy(config, host, path)
    if proxy is None:
        return "none"
    for item in plugins_of(config, proxy):
        prefix = (item["config"].get("trigger") or {}).get("path_prefix")
        if item["plugin_name"] == "request_termination" and prefix is not None and path.startswith(prefix):
            return "guard"
    return proxy["labels"]["ferrum-migration/status"]


def upstream_of(config: dict, proxy: dict) -> dict:
    return next(u for u in config["upstreams"] if u["id"] == proxy["upstream_id"])


def codes(report: Report, severity: str | None = None) -> set[str]:
    return {item.code for item in report.caveats if severity is None or item.severity == severity}


def live_routes(config: dict) -> list[tuple[str | None, list[str]]]:
    """(listen_path, hosts) of every forwarding (``migrated``) proxy, in emitted order."""
    return [(p.get("listen_path"), p.get("hosts", [])) for p in config["proxies"]
            if p["labels"].get("ferrum-migration/status") == "migrated"]


def rendered_profile(plan, result, run_mode: str = "file") -> tuple[str, dict[str, str]]:
    """The ferrum.conf the CLI would write for this result, and its active ``KEY=value`` settings."""
    profile = render(run_mode, plan.platform, plan.settings, result.tls_only, result.basic_auth_used, "resources.yaml")
    values: dict[str, str] = {}
    for line in profile.splitlines():
        text = line.strip()
        if text and not text.startswith("#") and "=" in text:
            key, _, value = text.partition("=")
            values[key.strip()] = value.strip()
    return profile, values


def assert_listener_contract(test, plan, result, mode: str, http_port: int, https_port: int,
                             cert_pair: tuple[str, str] | None = None, client_ca: str | None = None) -> None:
    """The deployed listener contract: the emitter's decision and the exact rendered listener/TLS settings.

    ``http_port``/``https_port`` are the exact rendered values (0: explicitly disabled). The active frontend TLS
    settings must be exactly ``cert_pair`` and ``client_ca`` (none at all when HTTPS is disabled).
    """
    test.assertEqual(result.frontend_protocols, mode)
    test.assertEqual(plan.settings.frontend_protocols, mode)
    test.assertEqual(result.tls_only, mode == "https")
    profile, values = rendered_profile(plan, result)
    test.assertEqual(values.get("FERRUM_PROXY_HTTP_PORT"), str(http_port))
    test.assertEqual(values.get("FERRUM_PROXY_HTTPS_PORT"), str(https_port))
    expected: dict[str, str] = {}
    if cert_pair:
        expected["FERRUM_FRONTEND_TLS_CERT_PATH"], expected["FERRUM_FRONTEND_TLS_KEY_PATH"] = cert_pair
    if client_ca:
        expected["FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH"] = client_ca
    active_tls = {key: value for key, value in values.items()
                  if key.startswith("FERRUM_FRONTEND_TLS_") or key == "FERRUM_ENABLE_HTTP3"}
    test.assertEqual(active_tls, expected)
    if mode == "http":
        test.assertNotIn("REQUIRED for HTTPS", profile)


def _ferrum_wildcard_matches(pattern: str, host: str) -> bool:
    """Mirror Ferrum Edge v1.7.0 ``wildcard_matches`` in ``src/config/types.rs``."""
    if not pattern.startswith("*."):
        return False
    suffix = pattern[1:]  # ".domain.tld"
    return host.endswith(suffix) and len(host) > len(suffix)


def _ferrum_slot_hosts_conflict(a: list[str], b: list[str], *, host_only: bool) -> bool:
    """Mirror Ferrum Edge v1.7.0 ``hosts_overlap`` (host-only) and ``ambiguous_path_host_overlap`` (path)."""
    if not a or not b:
        return True
    if set(a) & set(b):
        return True
    for ha in a:
        wa = ha.startswith("*.")
        for hb in b:
            wb = hb.startswith("*.")
            if not host_only and wa != wb:
                continue
            if _ferrum_wildcard_matches(ha, hb) or _ferrum_wildcard_matches(hb, ha):
                return True
    return False


def assert_structurally_valid(test, config: dict) -> None:
    """Invariants Ferrum enforces at load time that the emitter must always satisfy."""
    test.assertEqual(config["version"], "1")
    counts = config["resource_counts"]
    for key in ("proxies", "consumers", "plugin_configs", "upstreams"):
        test.assertEqual(counts[key], len(config[key]), key)
    for kind in ("proxies", "consumers", "plugin_configs", "upstreams"):
        ids = [item["id"] for item in config[kind]]
        test.assertEqual(len(ids), len(set(ids)), f"duplicate ids in {kind}")
        for ident in ids:
            test.assertRegex(ident, ID_RE)
            test.assertLessEqual(len(ident), 254)
    for kind in ("proxies", "upstreams"):
        # Ferrum admits neither duplicate ids nor duplicate names; compare names normalized (trimmed, collapsed
        # whitespace, case-folded) so they stay unique after any such normalization, within the byte limit.
        names = [" ".join(item["name"].split()).casefold() for item in config[kind] if "name" in item]
        test.assertEqual(len(names), len(set(names)), f"duplicate names in {kind}")
        for item in config[kind]:
            if "name" in item:
                test.assertTrue(item["name"].strip(), item["id"])
                test.assertLessEqual(len(item["name"].encode("utf-8")), 255, item["id"])
    plugin_ids = {p["id"] for p in config["plugin_configs"]}
    upstream_ids = {u["id"] for u in config["upstreams"]}
    proxy_ids = {p["id"] for p in config["proxies"]}
    slots: dict[tuple, list[tuple[str, list[str]]]] = {}
    for proxy in config["proxies"]:
        test.assertTrue(proxy.get("hosts") or proxy.get("listen_path"), proxy["id"])
        test.assertNotIn("listen_port", proxy, f"listener-scoped proxy emitted: {proxy['id']}")
        for ref in proxy.get("plugins", []):
            test.assertIn(ref["plugin_config_id"], plugin_ids)
        if "upstream_id" in proxy:
            test.assertIn(proxy["upstream_id"], upstream_ids)
        else:
            test.assertTrue(proxy["backend_host"])
            test.assertGreater(proxy["backend_port"], 0)
        test.assertIn(proxy["backend_scheme"], ("http", "https"))
        key = (proxy.get("listen_port"), proxy.get("listen_path"))
        hosts = list(proxy.get("hosts") or [])
        host_only = proxy.get("listen_path") is None
        existing = slots.setdefault(key, [])
        for other_id, other_hosts in existing:
            test.assertFalse(
                _ferrum_slot_hosts_conflict(hosts, other_hosts, host_only=host_only),
                f"Ferrum slot conflict on {key}: {proxy['id']} ({hosts}) vs {other_id} ({other_hosts})",
            )
        existing.append((proxy["id"], hosts))
    for plugin_config in config["plugin_configs"]:
        if plugin_config["scope"] == "proxy":
            test.assertIn(plugin_config["proxy_id"], proxy_ids)
        else:
            test.assertNotIn("proxy_id", plugin_config)
    for consumer in config["consumers"]:
        test.assertTrue(consumer["username"])
