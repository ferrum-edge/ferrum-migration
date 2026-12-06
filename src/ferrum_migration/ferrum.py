"""Emit Ferrum Edge file-mode resources from a :class:`~ferrum_migration.model.Plan`.

Fail-closed rules applied here (see ``docs/design.md``):

1. A route the tool cannot translate faithfully is *refused*. If its match is
   representable, a placeholder proxy with the same hosts/path/port is emitted
   whose only plugin is ``request_termination`` (HTTP 503). Ferrum runs that
   plugin before authentication, so the refused match can never fall through
   to a broader, possibly less protected, route.
2. A refused route whose match is *not* representable (header/query/SNI
   matchers, unrepresentable hosts or paths) poisons every overlapping route:
   those are refused too and replaced by placeholders.
3. Routes Ferrum would consider duplicates (same port/path, overlapping hosts)
   are all refused and replaced by one placeholder.
4. Source prefixes use plain string matching, Ferrum matches by path segment.
   Where ``/api`` and a broader route differ in policy, a ``request_termination``
   guard with ``trigger.path_prefix`` is added to the broader route so
   ``/apix`` cannot reach it. A refused string-prefix route's placeholder counts
   too, so its siblings never fall through to a broader live route (guarded even
   when the broader route serves more hosts; error ``prefix-divergence-refused``).
   A trailing-slash prefix gets an exact route for its bare path: a 301 to the
   slash path for a migrated NGINX location that passes requests on (unless an
   ``internal`` location is selected), else a 404 (copying the source's proven
   404 response within a per-conversion budget), with error
   ``trailing-slash-bare-path`` when the source may have answered it otherwise. Routes are never widened to cover ``/apix``. For routes
   whose source matched literal string prefixes (NGINX prefix locations, Kong
   ``paths``, Traefik ``PathPrefix``, Envoy ``prefix``, Istio ``uri.prefix``),
   sibling paths that no equivalent route catches are reported as a
   ``prefix-string-siblings`` error instead of becoming silent 404s.
5. Source scopes that do not fall through between hosts (NGINX servers, Envoy
   virtual hosts, Istio hosts) get a host-only 404 route so unmatched paths do
   not reach another host tier. Only a closure for the same host names counts:
   a covering wildcard closure does not close a narrower scope (Ferrum tries all
   wildcard path routes before wildcard host-only routes). When an overlapping
   host-only route blocks the closure, a ``~/.*`` regex 404 route closes the
   scope; when neither fits, the routes that would receive its unmatched
   requests are refused (error ``scope-closure-skipped``). A wildcard scope
   covering another scope's narrower wildcard has its routes refused
   (``nested-wildcard-scope``): Ferrum's wildcard tier mixes their path routes.
6. Ferrum serves every route on each listener its profile opens, so a live
   route must have been served by the source on every opened protocol
   (``RouteSpec.protocols``; host names never prove isolation). HTTPS-only
   output (``FERRUM_PROXY_HTTP_PORT=0``) refuses plaintext-only routes; with the
   plaintext listener open, HTTPS-only routes are refused and the HTTPS listener
   is disabled explicitly (``FERRUM_PROXY_HTTPS_PORT=0``, no frontend TLS) unless
   every live route was served on both. Unknown frontend metadata refuses the
   whole plan. A final output invariant checks the emitted candidates, and the
   rendered profile is checked against the decision.
7. Backend TLS verification is never disabled. There is no opt-out: a source
   that did not verify gets verification turned on (warning), and every emitted
   ``backend_tls_verify_server_cert`` is literally ``true``.
8. Ferrum file mode has one frontend client CA bundle for its whole HTTPS
   listener. It is configured only when every migrated route that required
   client certificates named the same single bundle. Several bundles from
   separate source servers/listeners are never merged (that would let clients
   trusted by one scope reach another): the affected routes are refused and a
   ``frontend-client-ca-scope`` error asks for separately configured frontends.
9. Listener-scoped HTTP proxies (``listen_port``) are never emitted. Ferrum
   ranks host and path before it compares ports, and port-agnostic routes serve
   every HTTP frontend, so main-listener routes would answer on an extra
   listener and the extra listener's routes cannot be isolated. Routes the
   source served only on an extra plaintext listener are not migrated
   (``extra-listener-refused``); a final output invariant enforces this.
10. A route the source matched case-insensitively keeps only its exact-case
   path in Ferrum; every other route that could receive its case variants is
   refused (fail closed) instead of forwarding them.
11. Emitted proxy and upstream names are unique (compared trimmed and
   case-folded, within Ferrum's byte limit), deterministic and readable.
"""

from __future__ import annotations

import bisect
import contextvars
import copy
import functools
import heapq
import itertools
import json
import operator
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, cast

from . import matching, util
from .model import BackendRef, Plan, PluginSpec, RouteSpec, TlsSpec, UpstreamSpec
from .redact import safe_label
from .report import Report
from .sources.common import (MAX_COOKIE_TTL_SECONDS, cookie_domain_ok, cookie_path_ok, hash_on_value,
                             response_header_rule)

PLACEHOLDER_HOST = "ferrum-migration-refused.invalid"
PLACEHOLDER_PORT = 9
REFUSED_TERMINATION = {"status_code": 503, "content_type": "application/json", "message": "Route not migrated"}
NOT_FOUND_TERMINATION = {"status_code": 404, "content_type": "application/json", "message": "Not found"}
LABEL_SOURCE = "ferrum-migration/source"
LABEL_REF = "ferrum-migration/ref"
LABEL_STATUS = "ferrum-migration/status"
MIN_KEYAUTH_KEY_LENGTH = 16
MIN_JWT_SECRET_LENGTH = 32
MAX_CREDENTIAL_VALUE_LENGTH = 4096
MAX_CREDENTIALS_SIZE = 65_536
MAX_CREDENTIALS_PER_TYPE = 2
CREDENTIAL_REDACTION_PLACEHOLDER = "[REDACTED]"
MAX_PLUGIN_CONFIG_BYTES = 1_048_576
_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_RESERVED_TERM_HEADERS = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-connection", "te", "trailer",
    "transfer-encoding", "upgrade", "content-length", "content-type",
    "authentication-info", "authorization", "proxy-authentication-info", "proxy-authorization",
    "set-cookie", "set-cookie2", "www-authenticate",
    "x-gateway-error", "x-gateway-upstream-status",
})
_NO_BODY_STATUSES = frozenset({204, 205, 304})


@dataclass
class EmitOptions:
    include_secrets: bool = False
    tls_only: bool = False


@dataclass
class EmitResult:
    config: dict[str, Any]
    stats: dict[str, Any]
    tls_only: bool
    basic_auth_used: bool
    secrets_emitted: int
    #: Ferrum listeners the profile opens: "http", "https" or "both" (also stored in ``plan.settings``).
    frontend_protocols: str = "both"


#: Protocols each frontend mode serves every emitted route on.
FRONTEND_MODES = {"both": frozenset({"http", "https"}), "http": frozenset({"http"}), "https": frozenset({"https"})}


@dataclass
class _Cand:
    route: RouteSpec
    placeholder: bool
    hosts: list[str]
    listen_path: str | None
    listen_port: int | None
    termination: dict | None = None
    guards: list[str] = field(default_factory=list)
    kind_label: str = "migrated"
    #: A synthetic route that answers as a source route does (a bare-path 301): its frontends are that route's, so it
    #: is held to the frontend invariant even though it is a placeholder.
    frontend_source: RouteSpec | None = None


def emit(plan: Plan, options: EmitOptions, report: Report) -> EmitResult:
    token = _CONVERSION_CACHES.set({})  # per-pattern regex caches for this conversion (:func:`_conversion_cached`)
    try:
        return _emit(plan, options, report)
    finally:
        _CONVERSION_CACHES.reset(token)


def _emit(plan: Plan, options: EmitOptions, report: Report) -> EmitResult:
    routes = plan.routes
    _refuse_extra_listeners(plan, routes, report)
    valid_globals: list[PluginSpec] = []
    for plugin in plan.global_plugins:
        if plugin.name == "request_termination":
            problem = validate_termination_config(plugin.config)
            if problem:
                plan.global_refusals.append(f"global request_termination: {problem}")
                report.error("global-plugin-invalid", plugin.ref or "global",
                             f"Global request_termination config is not representable ({problem}); every route is "
                             "refused (fail closed).")
                continue
        valid_globals.append(plugin)
    plan.global_plugins = valid_globals
    for reason in plan.global_refusals:
        for route in routes:
            if not route.skip:
                route.refuse(f"a global plugin could not be translated ({reason})")
    for route in routes:
        _validate_route(route, plan, options, report)
    # Decided before any candidate exists; every later step only adds refusals, so the decision stays valid.
    mode = _decide_frontend(plan, routes, options, report)
    tls_only = mode == "https"
    opened = FRONTEND_MODES[mode]
    plan.host_scopes = [
        scope for scope in plan.host_scopes
        if scope.protocols is None or bool(opened & scope.protocols)
    ]
    _apply_protocol_ownership_refusals(plan, routes, mode)
    _poison(routes, mode)
    _poison_case_variants(plan, routes, mode)
    _resolve_frontend_client_ca(plan, routes, report, mode)
    candidates = _build_candidates(routes)
    candidates = _drop_off_protocol_slot_conflicts(plan, candidates, mode)
    candidates = _resolve_conflicts(candidates, report)
    has_deferred_redirects = any(route.https_redirect_fold is not None for route in routes)
    pre_closure_state = (
        [(route, list(route.refusals), route.placeholder_emitted) for route in routes]
        if has_deferred_redirects else None
    )
    staged_report = Report(report.platform, report.input_label)
    failed_scopes = _add_scope_closures(plan, candidates, staged_report)
    _add_trailing_slash_placeholders(plan, candidates, staged_report, mode, failed_scopes)
    _add_divergence_guards(plan, candidates, staged_report)
    candidates = _finalize_https_redirects(plan, routes, candidates, mode, options, report, staged_report,
                                           pre_closure_state)
    _assert_frontend_protocols(candidates, mode)
    builder = _Builder(plan, options, report)
    config = builder.build(candidates)
    _assert_backend_tls_verified(config)
    _assert_no_listener_scoped_proxies(config)
    _assert_unique_proxy_names(config)
    _report_routes(routes, report)
    _report_deferred_listener_defaults(plan, candidates, mode, report)
    _report_timeout_semantics(plan, routes, report)
    stats = builder.stats(routes, candidates)
    stats["tls_only"] = tls_only
    stats["frontend_protocols"] = mode
    return EmitResult(config=config, stats=stats, tls_only=tls_only,
                      basic_auth_used=builder.basic_auth_used, secrets_emitted=builder.secrets_emitted,
                      frontend_protocols=mode)


def _replay_report(target: Report, staged: Report) -> None:
    for item in staged.caveats:
        target.add(item.severity, item.code, item.ref, item.message, item.action)


def _finalize_https_redirects(plan: Plan, routes: list[RouteSpec], candidates: list[_Cand], mode: str,
                              options: EmitOptions, report: Report, staged_report: Report,
                              pre_closure_state: list[tuple[RouteSpec, list[str], bool]] | None) -> list[_Cand]:
    """Confirm deferred plaintext HTTP-to-HTTPS redirect folds only after final candidate resolution.

    A redirect candidate folds away (and emits its ``*-https-redirect`` info diagnostic) only if the final
    profile disables plaintext (``mode == "https"``) AND at least one live (non-placeholder) HTTPS candidate
    survived validation, precedence, poisoning, client-CA scope, slot conflict resolution, and scope closures.
    Otherwise, restore pre-pass route state, discard provisional closure/guard diagnostics, un-skip and validate
    the restored redirect candidates, and rebuild candidates, closures, and guards cleanly.
    """
    deferred = [route for route in routes if route.https_redirect_fold is not None]
    if not deferred:
        _replay_report(report, staged_report)
        return candidates
    has_surviving_https = mode == "https" and any(
        not cand.placeholder and "https" in (_effective_protocols(cand.route) or ())
        for cand in candidates
    )
    if has_surviving_https:
        _replay_report(report, staged_report)
        plan.settings.https_redirect_seen = True
        seen: set[tuple[str, str]] = set()
        for route in deferred:
            assert route.https_redirect_fold is not None
            code, ref = route.https_redirect_fold
            if (code, ref) not in seen:
                seen.add((code, ref))
                report.info(code, ref,
                            "HTTP-to-HTTPS redirect: not emitted; Ferrum's TLS-only profile disables the plaintext "
                            "listener instead.")
        return candidates
    if pre_closure_state is not None:
        for route, saved_refusals, saved_placeholder in pre_closure_state:
            route.refusals = saved_refusals
            route.placeholder_emitted = saved_placeholder
    for route in deferred:
        route.skip = False
        route.skip_reason = ""
        route.https_redirect_fold = None
        route.refuse("HTTP-to-HTTPS redirect cannot be folded away because no live HTTPS route survived validation")
        _validate_route(route, plan, options, report)
    _apply_protocol_ownership_refusals(plan, routes, mode)
    _poison(routes, mode)
    _poison_case_variants(plan, routes, mode)
    rebuilt = _build_candidates(routes)
    rebuilt = _drop_off_protocol_slot_conflicts(plan, rebuilt, mode)
    rebuilt = _resolve_conflicts(rebuilt, report)
    failed_scopes = _add_scope_closures(plan, rebuilt, report)
    _add_trailing_slash_placeholders(plan, rebuilt, report, mode, failed_scopes)
    _add_divergence_guards(plan, rebuilt, report)
    return rebuilt


def _assert_frontend_protocols(candidates: list[_Cand], mode: str) -> None:
    """Hard invariant: every live (non-placeholder) route was served by the source on every listener Ferrum opens.

    Ferrum serves port-agnostic routes on each listener its profile opens, so a live route whose source frontend
    does not include one of them would be exposed there. Placeholders and synthetic 404 routes fail closed on any
    listener. A violation is a tool bug: it raises, and the CLI writes nothing.
    """
    required = FRONTEND_MODES[mode]
    for cand in candidates:
        if cand.placeholder and cand.frontend_source is None:
            continue
        protocols = _effective_protocols(cand.frontend_source or cand.route)
        if protocols is None or not required <= protocols:
            raise AssertionError("a live route would be served on a frontend protocol the source never served it on")


def _assert_backend_tls_verified(config: dict[str, Any]) -> None:
    """Hard invariant: no emitted proxy or upstream disables backend TLS verification.

    A violation is a tool bug, so it raises (the CLI reports an internal error and
    writes nothing) instead of emitting insecure output.
    """
    for kind in ("proxies", "upstreams"):
        for item in config.get(kind, []):
            if item.get("backend_tls_verify_server_cert", True) is not True:
                raise AssertionError("backend TLS verification must never be disabled in emitted output")


def _assert_no_listener_scoped_proxies(config: dict[str, Any]) -> None:
    """Hard invariant: no emitted proxy is scoped to an extra listener (see ``_refuse_extra_listeners``)."""
    for item in config.get("proxies", []):
        if item.get("listen_port") is not None:
            raise AssertionError("listener-scoped HTTP proxies must never be emitted")


def _assert_unique_proxy_names(config: dict[str, Any]) -> None:
    """Hard invariant: Ferrum admits neither duplicate proxy ids nor duplicate proxy names."""
    for kind in ("proxies", "upstreams"):
        names = [_NameAllocator.key(item["name"]) for item in config.get(kind, []) if "name" in item]
        ids = [item["id"] for item in config.get(kind, [])]
        if len(names) != len(set(names)) or len(ids) != len(set(ids)):
            raise AssertionError(f"emitted {kind} must have unique ids and names")


def _refuse_extra_listeners(plan: Plan, routes: list[RouteSpec], report: Report) -> None:
    """Never emit listener-scoped HTTP proxies; routes served only on an extra plaintext listener are not migrated.

    A Ferrum proxy with ``listen_port`` is only one candidate inside a host/path slot: the router picks the host
    tier and the longest path first and compares ports last, and a port-agnostic proxy serves every HTTP frontend.
    Main-listener routes (which every source emits port-agnostic) would therefore answer requests on the extra
    listener whenever their host/path is more specific, and the extra listener's own routes cannot be isolated
    from them. No per-listener scoping in this output can express the source's separate listeners, so these
    routes get no proxy at all (not even a placeholder, which would make Ferrum serve that port), their host scopes
    get no closure, and Ferrum does not listen on that port.
    """
    plan.host_scopes = [scope for scope in plan.host_scopes if scope.listen_port is None]
    for route in routes:
        if route.skip or route.listen_port is None:
            continue
        port = route.listen_port
        route.skip = True
        route.skip_reason = f"served only on extra plaintext listener {port}"
        report.error("extra-listener-refused", route.ref,
                     f"The source served this route only on plaintext port {port}, not on the main listeners. A "
                     "Ferrum route scoped to that port (listen_port) cannot be kept apart from the main routes: Ferrum "
                     "selects host and path before it compares ports, and port-agnostic routes serve every HTTP "
                     "listener, so the two listeners' routes would mix. The route was not migrated and no proxy is "
                     "emitted for that port, so Ferrum does not serve it (fail closed).",
                     "Serve that listener from a separately configured Ferrum instance whose main plaintext port is "
                     "that port (convert a copy of the source that contains only those servers or listeners), and "
                     "validate it separately.")


# ------------------------------------------------------------------ validation

def _validate_route(route: RouteSpec, plan: Plan, options: EmitOptions, report: Report) -> None:
    if route.skip:
        return
    if route.hosts is not None:
        normalized: list[str] = []
        seen_hosts: set[str] = set()
        for host in route.hosts:
            value = util.normalize_host(host)
            if value is None:
                route.refuse(f"host {safe_label(host)} is not representable in Ferrum", admission=True)
                route.hosts = None
                route.extra_conditions = True
                break
            if value not in seen_hosts:
                seen_hosts.add(value)
                normalized.append(value)
        else:
            if len(normalized) > util.MAX_HOSTS_PER_PROXY:
                route.refuse("more than 100 hosts on one route", admission=True)
            route.hosts = normalized
    if route.kind == "hostonly" and not route.hosts:
        if route.hosts == []:
            route.kind, route.path = "prefix", "/"
        else:
            route.path_ok = False
    if route.kind in ("prefix", "exact"):
        path = route.path or "/"
        if route.kind == "prefix" and path != "/" and path.endswith("/"):
            route.trailing_slash = True
            path = path[:-1]
        # The name as written is checked too: a prefix such as '/api//' keeps an empty segment once its trailing
        # '/' is set aside, which no canonical request path (nor the redirect NGINX sends for '/api/') reaches.
        problem = util.canonical_path_problem(path) or (util.canonical_path_problem(route.path)
                                                        if route.trailing_slash and path.endswith("/") else None)
        if not problem and route.kind == "exact" and len(path.encode("utf-8")) + 1 > util.MAX_LISTEN_PATH_LENGTH:
            problem = f"serialized exact listen_path exceeds {util.MAX_LISTEN_PATH_LENGTH} bytes"
        if not problem and route.kind == "prefix" and route.trailing_slash \
                and route.prefix_semantics == "string" \
                and len(path.encode("utf-8")) + 1 > util.MAX_LISTEN_PATH_LENGTH:
            problem = (f"trailing-slash prefix bare-path exact guard exceeds {util.MAX_LISTEN_PATH_LENGTH} bytes")
        if problem:
            route.refuse(f"path is not representable ({problem})")
            route.path_ok = False
            route.extra_conditions = True
        else:
            route.path = path
    elif route.kind == "regex":
        problem = util.regex_problem(route.path, max_bytes=util.MAX_LISTEN_PATH_LENGTH - 1)
        if problem:
            route.refuse(f"path regex is not representable ({problem})")
            route.path_ok = False
            route.extra_conditions = True
    elif route.kind == "hostonly":
        route.path = None
    if route.hosts and len(route.hosts) > util.MAX_HOSTS_PER_PROXY \
            and _chunk_hosts_no_prune(route.hosts, host_only=route.kind == "hostonly") is None:
        route.path_ok = False
        route.extra_conditions = True
    if route.methods is not None:
        methods: list[str] = []
        for method in route.methods:
            upper = str(method).strip().upper()
            if upper not in util.VALID_HTTP_METHODS:
                route.refuse(f"HTTP method {safe_label(method, 16)} is not supported by Ferrum")
                break
            if upper not in methods:
                methods.append(upper)
        route.methods = methods or None
    if route.termination is None:
        _validate_backend(route, plan, options, report)
    else:
        _validate_termination(route)
    if route.backend_path:
        # Kept as the source computed it, trailing slash included: Ferrum forwards backend_path followed by the
        # request path after the listen path, adding '/' only when neither side has one (each source derives
        # the value that reproduces its own path composition).
        problem = util.backend_path_problem(route.backend_path)
        if problem:
            route.refuse(f"backend path is not representable ({problem})")
    elif route.backend_path == "":
        route.backend_path = None
    for attr in ("connect_timeout_ms", "read_timeout_ms", "write_timeout_ms"):
        value, clamped = util.clamp_timeout(getattr(route, attr))
        setattr(route, attr, value)
        if clamped:
            report.warning("timeout-clamped", route.ref,
                           "A timeout above Ferrum's 24h maximum (or a disabled timeout) was set to 24h.")
    for plugin in route.plugins:
        if len(json.dumps(plugin.config, sort_keys=True).encode("utf-8")) > MAX_PLUGIN_CONFIG_BYTES:
            route.refuse(f"plugin {plugin.name} config exceeds Ferrum's 1 MiB limit")


def _term_header_value_ok(value: object, *, allow_outer_ws: bool = False) -> bool:
    if not isinstance(value, str) or len(value.encode("utf-8")) > 4096:
        return False
    if not allow_outer_ws and value and (value[0] in (" ", "\t") or value[-1] in (" ", "\t")):
        return False
    return all(ch == "\t" or 0x20 <= ord(ch) <= 0x7E for ch in value)


def validate_termination_config(termination: object) -> str | None:
    """Validate a Ferrum ``request_termination`` config against ``src/plugins/request_termination.rs``."""
    if not isinstance(termination, dict):
        return "termination response is not representable"
    status = termination.get("status_code")
    if isinstance(status, bool) or not isinstance(status, int) or not 200 <= status <= 599:
        return "termination status code is outside 200-599"
    content_type = termination.get("content_type")
    if content_type is not None:
        if not isinstance(content_type, str) or not content_type.strip(" \t") \
                or not _term_header_value_ok(content_type, allow_outer_ws=True):
            return "termination content_type is not representable"
    body = termination.get("body")
    if body is not None and not isinstance(body, str):
        return "termination body is not a string"
    message = termination.get("message")
    if message is not None and not isinstance(message, str):
        return "termination message is not a string"
    if status in _NO_BODY_STATUSES and body:
        return f"termination status {status} cannot carry a non-empty response body"
    headers = termination.get("headers")
    if headers is not None:
        if not isinstance(headers, dict) or len(headers) > 32:
            return "termination headers are not representable"
        seen_names: set[str] = set()
        for key, value in headers.items():
            if not isinstance(key, str) or not _HEADER_TOKEN_RE.fullmatch(key):
                return "a termination header name is invalid"
            lower = key.lower()
            if lower in _RESERVED_TERM_HEADERS or lower.startswith(("x-ferrum-", "grpc-")):
                return f"termination header {lower} is reserved by Ferrum"
            if lower in seen_names:
                return f"duplicate termination header {lower}"
            seen_names.add(lower)
            if not _term_header_value_ok(value):
                return f"termination header {lower} has an unrepresentable value"
    try:
        encoded_size = len(json.dumps(termination, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError):
        return "termination response is not JSON-serializable"
    if encoded_size > MAX_PLUGIN_CONFIG_BYTES:
        return "termination plugin config exceeds Ferrum's 1 MiB limit"
    return None


def _validate_termination(route: RouteSpec) -> None:
    problem = validate_termination_config(route.termination)
    if problem:
        route.refuse(problem)


def _validate_backend(route: RouteSpec, plan: Plan, options: EmitOptions, report: Report) -> None:
    backend = route.backend
    if backend is None:
        route.refuse("no usable backend")
        return
    if backend.scheme not in ("http", "https"):
        route.refuse("backend protocol is not HTTP(S)")
        return
    if backend.upstream_key:
        upstream = plan.upstreams.get(backend.upstream_key)
        if upstream is None or not (upstream.targets or upstream.service_discovery):
            route.refuse("upstream has no usable targets")
            return
        if len(upstream.targets) > util.MAX_TARGETS_PER_UPSTREAM:
            route.refuse("upstream has more than 1000 targets")
            return
        for target in upstream.targets:
            host = util.normalize_backend_host(target.host)
            if host is None or util.parse_port(target.port) is None:
                route.refuse(f"upstream target {safe_label(target.host)} is not a valid host/port")
                return
            target.host = host
            target.weight = max(1, min(int(target.weight), util.MAX_TARGET_WEIGHT))
        if backend.scheme == "https":
            if upstream.tls.sni is not None and not util.valid_backend_tls_sni(upstream.tls.sni):
                route.refuse("upstream backend TLS SNI is not a valid DNS hostname")
                return
            deduped_sans = list(dict.fromkeys(upstream.tls.san_allow_list))
            if len(deduped_sans) > util.MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES:
                route.refuse(f"upstream backend TLS SAN allow-list exceeds Ferrum's "
                             f"{util.MAX_BACKEND_TLS_SAN_ALLOW_LIST_ENTRIES}-entry limit")
                return
            if any(not util.valid_backend_tls_san(san) for san in deduped_sans):
                route.refuse("upstream backend TLS SAN allow-list contains an entry Ferrum cannot represent")
                return
            upstream.tls.san_allow_list = deduped_sans
            _apply_tls_policy(upstream.tls, upstream.ref, options, report)
        return
    host = util.normalize_backend_host(backend.host)
    if host is None or util.parse_port(backend.port) is None:
        route.refuse(f"backend {safe_label(backend.host)} is not a valid host/port")
        return
    backend.host = host
    if backend.scheme == "https":
        if backend.tls.sni or backend.tls.san_allow_list:
            route.refuse("backend TLS SNI/SAN overrides are only representable on upstreams")
            return
        _apply_tls_policy(backend.tls, route.ref, options, report)


def _apply_tls_policy(tls: TlsSpec, ref: str, options: EmitOptions, report: Report) -> None:
    if tls.ca_path or tls.client_cert_path:
        report.info("backend-tls-files", ref,
                    "Backend TLS refers to CA/client certificate file paths from the source. Ferrum checks these "
                    "files when it loads the config, so `ferrum-edge validate` fails until they exist on the "
                    "Ferrum host at the same paths. The files are never read or copied by this tool.",
                    "Provide the CA bundle (and client cert/key) at those paths, or edit the paths.")
    if tls.verify:
        return
    # There is deliberately no opt-out: insecure backend TLS is never emitted.
    tls.verify = True
    report.warning("backend-tls-verify-enabled", ref,
                   "The source did not verify the backend TLS certificate; Ferrum will verify it. Requests "
                   "fail closed if the backend certificate is self-signed or does not match the host.",
                   "Provide the backend CA (backend_tls_server_ca_cert_path) if the backend uses a private CA.")


def _effective_protocols(route: RouteSpec) -> frozenset[str] | None:
    """The source main frontends of ``route`` (``None``: unknown). ``requires_tls`` never leaves plaintext in it."""
    if route.protocols is None:
        return None
    protocols = frozenset(p for p in route.protocols if p in ("http", "https"))
    return protocols - {"http"} if route.requires_tls else protocols


def _source_https_activity(plan: Plan, present: list[RouteSpec]) -> bool:
    """Whether the source had any HTTPS frontend, projected or not (settings captured from skipped listeners count)."""
    settings = plan.settings
    return bool(settings.main_https_port or settings.frontend_tls_expected or settings.frontend_cert_pairs
                or any("https" in (_effective_protocols(route) or ()) for route in present))


def _decide_frontend(plan: Plan, routes: list[RouteSpec], options: EmitOptions, report: Report) -> str:
    """Decide which Ferrum listeners the output opens; refuse every live route the source did not serve on all of them.

    Ferrum serves each emitted (port-agnostic) route on every listener its profile opens, whatever the source host
    patterns: host names that look disjoint, unknown host input or the same listener strings prove nothing, and
    neither does the absence of TLS directives (Ferrum opens HTTPS on its default port whenever frontend TLS
    material is configured). The invariant is therefore tied to the opened listeners and every live route's source
    frontends (``RouteSpec.protocols``), never to pairwise overlaps:

    * Unknown frontend metadata on a live route: the source frontends cannot be accounted for, so every route of
      the plan is refused (``frontend-protocol-unknown``) before any candidate exists.
    * HTTPS only (``--tls-only``, or no live route was served over plaintext): ``FERRUM_PROXY_HTTP_PORT=0``; live
      routes the source never served over HTTPS are refused (``frontend-protocol-scope``).
    * Otherwise the plaintext listener stays. HTTPS-only routes are refused (as before). The HTTPS listener stays
      open only when every remaining live route was also served over HTTPS; else it is disabled explicitly
      (``FERRUM_PROXY_HTTPS_PORT=0``, no frontend TLS settings) and reported (``frontend-https-disabled``).

    Refused routes become 503 placeholders, which fail closed on any listener. Later emitter steps only add
    refusals, so the decision stays valid; ``_assert_frontend_protocols`` re-checks it on the final candidates.
    """
    present = [route for route in routes if not route.skip]
    unknown = [route for route in present if not route.refusals and _effective_protocols(route) is None]
    if unknown:
        for route in present:
            route.refuse("the source frontend (plaintext or HTTPS listener) of some routes in this plan is unknown, "
                         "so no Ferrum listener set can be proven to serve only what the source served", admission=True)
        report.error("frontend-protocol-unknown", "frontend listeners",
                     f"{len(unknown)} route(s) carry no source frontend information (which main plaintext or HTTPS "
                     "listener served them). Ferrum serves every route on each listener it opens, so the plan "
                     "could expose routes on a protocol the source never used. Every route was refused (fail closed).",
                     "Report this as a converter issue; convert the listeners separately in the meantime.")
    active = [route for route in present if not route.refusals]
    for route in active:
        if not _effective_protocols(route):
            route.refuse("the source served this route on no main plaintext or HTTPS listener that Ferrum provides "
                         "(for example a plaintext listener that requires TLS), so it cannot be served faithfully",
                         admission=True)
    active = [route for route in active if not route.refusals]
    plaintext = [route for route in active if "http" in _effective_protocols(route)]
    tls_only = options.tls_only or (bool(active) and not plaintext)
    if tls_only:
        if not options.tls_only:
            report.info("tls-only", "-",
                        "Every migrated route requires HTTPS in the source, so the profile disables Ferrum's "
                        "plaintext listener (FERRUM_PROXY_HTTP_PORT=0).")
        for route in active:
            if route.listen_port is not None:
                route.refuse("served on an extra plaintext port, which cannot exist in TLS-only mode", admission=True)
        exposed = [route for route in active if not route.refusals and "https" not in _effective_protocols(route)]
        for route in exposed:
            route.refuse("the source served this route over plaintext only; with Ferrum's plaintext listener "
                         "disabled it would be served on the HTTPS listener, where the source never served it",
                         admission=True)
        if exposed:
            report.error("frontend-protocol-scope", "frontend listeners",
                         f"The profile disables Ferrum's plaintext listener, but {len(exposed)} route(s) were served "
                         "over plaintext only in the source. Ferrum would serve them on its HTTPS listener (whatever "
                         "their host names), so they were refused (fail closed).",
                         "Serve the plaintext routes from a separately configured Ferrum instance (convert a copy of "
                         "the source that contains only them), then validate each instance.")
        mode = "https"
    else:
        for route in active:
            if "http" not in _effective_protocols(route):
                route.refuse("the source serves this route over HTTPS only, but other routes are plaintext and "
                             "Ferrum would expose it on the plaintext listener too (re-run with --tls-only)",
                             admission=True)
        remaining = [route for route in active if not route.refusals]
        scope_protos_by_host: dict[str, set[str]] = {}
        for scope in plan.host_scopes:
            if scope.listen_port is not None or scope.protocols is None:
                continue
            for host in _scope_hosts(scope):
                scope_protos_by_host.setdefault(host, set()).update(scope.protocols)
        asymmetric_scope_hosts = [
            host for host, protos in scope_protos_by_host.items()
            if protos in ({"http"}, {"https"})
        ]
        if not remaining or (
            all("https" in _effective_protocols(route) for route in remaining)
            and not asymmetric_scope_hosts
        ):
            mode = "both"  # nothing live, or every live route and host scope covers both main listeners
            http_port = plan.settings.main_http_port or 8000
            https_port = plan.settings.main_https_port or 8443
            if (plan.settings.main_https_port or _source_https_activity(plan, present)) and http_port == https_port:
                mode = "http"
                report.error("frontend-port-conflict", "frontend listeners",
                             f"The source binds both plaintext HTTP and HTTPS on port {http_port}. Ferrum cannot "
                             "open both listeners on the same port and bind address, so the profile disables the "
                             "HTTPS listener (FERRUM_PROXY_HTTPS_PORT=0).",
                             "Serve the plaintext and HTTPS listeners on distinct ports or from separate Ferrum "
                             "instances, then convert again.")
        else:
            mode = "http"
            plaintext_only = sum(1 for route in remaining if "https" not in _effective_protocols(route))
            dual = len(remaining) - plaintext_only
            http_port = plan.settings.main_http_port or 8000
            https_port = plan.settings.main_https_port or 8443
            if (plan.settings.main_https_port or _source_https_activity(plan, present)) and http_port == https_port:
                report.error("frontend-port-conflict", "frontend listeners",
                             f"The source binds both plaintext HTTP and HTTPS on port {http_port}. Ferrum cannot "
                             "open both listeners on the same port and bind address, so the profile disables the "
                             "HTTPS listener (FERRUM_PROXY_HTTPS_PORT=0).",
                             "Serve the plaintext and HTTPS listeners on distinct ports or from separate Ferrum "
                             "instances, then convert again.")
            elif _source_https_activity(plan, present):
                scope_note = (
                    f" ({len(asymmetric_scope_hosts)} host scope(s) also existed on only one listener)"
                    if asymmetric_scope_hosts else ""
                )
                report.error("frontend-https-disabled", "frontend listeners",
                             f"{plaintext_only} migrated route(s) were served over plaintext only in the source"
                             f"{scope_note}. Ferrum serves every route and scope closure on each listener it opens, "
                             "whatever its host names, so with HTTPS open plaintext-only routes or closures would "
                             "affect HTTPS requests the source routed differently. The profile therefore disables "
                             "Ferrum's HTTPS listener (FERRUM_PROXY_HTTPS_PORT=0) and configures no frontend TLS. "
                             f"{dual} migrated route(s) the source also served over HTTPS are served over plaintext "
                             "only, and HTTPS-only routes were refused (fail closed).",
                             "Serve the source's HTTPS listener from a separately configured Ferrum instance (convert "
                             "a copy of the source that contains only it, or re-run with --tls-only to keep only the "
                             "routes the source served over HTTPS), then validate each instance.")
            else:
                report.info("frontend-http-only", "frontend listeners",
                            "Every migrated route was served over plaintext only in the source, so the profile "
                            "disables Ferrum's HTTPS listener explicitly (FERRUM_PROXY_HTTPS_PORT=0); otherwise it "
                            "would open on its default port as soon as frontend TLS material is configured.")
    plan.settings.frontend_protocols = mode
    return mode


def _report_deferred_listener_defaults(plan: Plan, candidates: list, mode: str, report: Report) -> None:
    """Emit default-server caveats based on the final emitted candidates and selected frontend mode."""
    for ref, fallback_proto, named_proto, sidx, has_fallback_projection in plan.deferred_listener_defaults:
        has_live_fallback = any(
            not c.placeholder and c.kind_label in ("migrated", "terminated")
            and c.route is not None and not c.route.refusals
            and c.route.source_server_index == sidx and not c.hosts
            for c in candidates
        )
        has_live_named = any(
            not c.placeholder and c.kind_label in ("migrated", "terminated")
            and c.route is not None and not c.route.refusals
            and c.route.source_server_index == sidx and bool(c.hosts)
            for c in candidates
        )
        if has_fallback_projection and mode == fallback_proto:
            if has_live_fallback:
                report.info(
                    "nginx-default-server",
                    ref,
                    f"Default server on {fallback_proto.upper()}: its routes are catch-all (any Host) on the emitted "
                    f"{fallback_proto.upper()} listener.",
                )
        elif mode == named_proto:
            if has_live_named:
                report.error(
                    "nginx-default-server-listener",
                    ref,
                    f"This server is the default server on {fallback_proto.upper()} only; on the emitted "
                    f"{named_proto.upper()} listener it is migrated for its own server_name hosts only, and requests "
                    "for unknown host names are not routed to it (fail closed).",
                    "Give each listener its own default server in the source (or serve them from separate "
                    "Ferrum frontends, or re-run with --tls-only for the HTTPS fallback), then convert again.",
                )
            else:
                report.error(
                    "nginx-default-server-listener",
                    ref,
                    f"This server is the default server on {fallback_proto.upper()} only; on the emitted "
                    f"{named_proto.upper()} listener its fallback role is not migrated and no named routes survived "
                    "(fail closed).",
                    "Give each listener its own default server in the source (or serve them from separate "
                    "Ferrum frontends, or re-run with --tls-only for the HTTPS fallback), then convert again.",
                )
        else:
            detail = (
                "it is migrated for its own server_name hosts only; requests for unknown host names, which NGINX sent "
                "to it on one listener, are not routed to it (fail closed)."
                if has_live_named else
                "its fallback role is not migrated and no named routes survived (fail closed)."
            )
            report.error(
                "nginx-default-server-listener",
                ref,
                "This server is the default server on some of the listeners Ferrum serves it on, but "
                f"not on others. Ferrum cannot scope a catch-all route to one of them, so {detail}",
                "Give each listener its own default server in the source (or serve them from separate "
                "Ferrum frontends), then convert again.",
            )


def _resolve_frontend_client_ca(plan: Plan, routes: list[RouteSpec], report: Report, mode: str = "both") -> None:
    """Configure the listener-wide client CA bundle only when it preserves every route's trust scope.

    Ferrum file mode verifies client certificates with one bundle
    (``FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH``) for its whole HTTPS listener. One bundle
    named by every route that required client certificates is equivalent for those routes
    (routes that required none become stricter: warning). Several bundles cannot be scoped
    per host/listener, and merging them would widen who is trusted, so none is configured and
    every route that required one is refused (fail closed). With the HTTPS listener disabled
    (``mode == "http"``) no client CA applies: the source never asked for client certificates
    over plaintext, and the profile configures no frontend TLS at all.
    """
    settings = plan.settings
    settings.client_ca_paths = []
    settings.client_ca_scope_conflict = False
    if mode == "http":
        return
    live = [route for route in routes if not route.skip and not route.refusals]
    required = sorted({ca for route in live for ca in route.client_cas})
    if not required:
        return
    if len(required) == 1:
        settings.client_ca_paths = required
        open_routes = [route for route in live if not route.client_cas]
        if open_routes:
            report.warning("frontend-client-ca-shared", "frontend client CA",
                           f"Ferrum applies one frontend client CA bundle to its whole HTTPS listener. "
                           f"{len(open_routes)} migrated route(s) that did not require client certificates in the "
                           "source will require a certificate from that CA over HTTPS in Ferrum (stricter).",
                           "If those routes must stay reachable without client certificates, serve them from a "
                           "separately configured Ferrum frontend without FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH, "
                           "and validate it separately.")
        return
    settings.client_ca_scope_conflict = True
    affected = [route for route in live if route.client_cas]
    for route in affected:
        route.refuse("the source required client certificates whose trusted CA bundle differs from other source "
                     "servers/listeners that Ferrum serves on one shared HTTPS listener; one listener-wide client CA "
                     "bundle cannot preserve this route's original trust scope", admission=True)
    report.error("frontend-client-ca-scope", "frontend client CA",
                 f"The source required client certificates from {len(required)} different CA bundles on separate "
                 "servers/listeners. Ferrum file mode verifies client certificates with one bundle "
                 "(FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH) for its whole HTTPS listener, so the original "
                 "per-host/listener trust scopes cannot be established. Concatenating the bundles would let clients "
                 "trusted by one scope reach the others. No client CA bundle was configured, and the "
                 f"{len(affected)} affected route(s) were refused (fail closed).",
                 "Do not merge the CA files. Run a separately configured Ferrum frontend for each client CA trust "
                 "boundary, each with its own FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH and only that boundary's routes "
                 "(for example, convert a copy of the source that contains only those servers/listeners), then review "
                 "and validate each frontend with `ferrum-edge validate` before serving traffic.")


def _hosts_merge_in_slot(a: list[str], b: list[str], *, host_only: bool) -> bool:
    """Whether Ferrum Edge v1.0.1 rejects two proxies sharing the same slot.

    Mirrors ``hosts_overlap`` (host-only slots) and ``ambiguous_path_host_overlap`` (path slots) in
    ``src/config/types.rs``: empty ``hosts`` (catch-all) conflicts with every host list on both slot kinds;
    exact-to-wildcard overlap conflicts only in host-only slots.
    """
    if not a or not b:
        return True
    if host_only:
        return matching.hosts_overlap(a, b)
    b_exact = {h for h in b if not h.startswith("*.")}
    b_wild = [h for h in b if h.startswith("*.")]
    for h in a:
        if h.startswith("*."):
            if any(matching.host_overlap(h, w) for w in b_wild):
                return True
        elif h in b_exact:
            return True
    return False


def _refuse_admission(route: RouteSpec, reason: str) -> None:
    """Refuse ``route`` for a reason about which requests reach its server. A route already refused for its own
    reasons keeps them (its placeholder and report are unchanged), but the admission decision is still recorded,
    since a bare-path answer taken from its server must follow it."""
    if route.refusals:
        if reason not in route.admission_refusals:
            route.admission_refusals.append(reason)
    else:
        route.refuse(reason, admission=True)


def _apply_protocol_ownership_refusals(plan: Plan, routes: list[RouteSpec], mode: str = "both") -> None:
    """Apply protocol-scoped listener/host ownership refusals only for listeners the emitted profile opens."""
    opened = FRONTEND_MODES[mode]
    for route in routes:
        if route.skip or route.synthetic_marker or not route.opened_protocol_refusal:
            continue
        rprotos = _effective_protocols(route)
        if rprotos is None or bool(opened & rprotos):
            route.refuse(route.opened_protocol_refusal, admission=True)
    for protocol in ("http", "https"):
        if protocol not in opened:
            continue
        collapsed_refs = plan.collapsed_protocols.get(protocol)
        if collapsed_refs:
            collapsed_label = (
                collapsed_refs[0] if len(collapsed_refs) == 1
                else f"{collapsed_refs[0]} and {len(collapsed_refs) - 1} other address-specific server(s)"
            )
            for route in routes:
                if route.skip or route.synthetic_marker or route.listen_port is not None:
                    continue
                rprotos = _effective_protocols(route)
                if rprotos is None or protocol in rprotos:
                    route.refuse(
                        f"listener shares port with {collapsed_label}, whose address-specific listener "
                        "cannot be isolated from Ferrum's single bind address", admission=True
                    )
        owned_index = plan.owned_hosts_by_proto.get(protocol)
        if owned_index and owned_index.refs:
            owned_label = owned_index.label()
            for route in routes:
                if route.skip or route.synthetic_marker or route.listen_port is not None or not route.hosts:
                    continue
                rprotos = _effective_protocols(route)
                if rprotos is not None and protocol not in rprotos:
                    continue
                if owned_index.overlaps(route.hosts):
                    _refuse_admission(
                        route, f"its hosts overlap {owned_label}, whose virtual-server ownership cannot be preserved"
                    )
        dup_hosts = plan.duplicate_hosts_by_proto.get(protocol)
        if dup_hosts:
            for route in routes:
                if route.skip or route.synthetic_marker or route.listen_port is not None or not route.hosts:
                    continue
                rprotos = _effective_protocols(route)
                if rprotos is not None and protocol not in rprotos:
                    continue
                for host in route.hosts:
                    owner = dup_hosts.get(host.lower())
                    if owner is not None:
                        owner_idx, owner_ref = owner
                        if route.source_server_index is None or route.source_server_index > owner_idx:
                            _refuse_admission(
                                route, f"duplicate virtual host '{host}' was already claimed on {protocol} by {owner_ref}"
                            )
                            break


def _poison_key(route: RouteSpec) -> tuple:
    """Equivalence key for unrepresentable routes in ``_poison`` (same match envelope -> identical overlap)."""
    return (
        None if route.hosts is None else tuple(sorted(route.hosts)),
        route.kind,
        route.path if route.path_ok else None,
        getattr(route, "prefix_semantics", "string"),
        route.listen_port,
        _effective_protocols(route),
        tuple(sorted(route.methods)) if route.methods else None,
        route.path_ok,
        route.case_insensitive,
    )


def _is_all_path_unrepresentable(route: RouteSpec) -> bool:
    """True when ``route`` is a ``hosts=None`` marker matching every path, method, and port."""
    if route.hosts is not None or route.methods is not None or route.listen_port is not None:
        return False
    return (not route.path_ok) or route.kind == "hostonly" or (route.kind == "prefix" and route.path == "/")


def _poison(routes: list[RouteSpec], mode: str = "both") -> None:
    """Refuse routes that could receive traffic the source sent to an unrepresentable route.

    When the unrepresentable route's envelope (hosts + path) is itself
    representable, a placeholder is emitted for it, and Ferrum sends every
    request in that envelope to the placeholder unless the other route is
    more specific. Only such more-specific (or ambiguous) routes are refused.
    Equivalent unrepresentable routes are aggregated by match envelope, and
    narrower ``hosts=None`` routes covered by a maximal surviving all-path
    marker are subsumed, so overlap checks and recorded refusal reasons stay
    bounded without mutual-subsumption cycles.
    """
    opened = FRONTEND_MODES[mode]
    grouped: dict[tuple, list[RouteSpec]] = {}
    for r in routes:
        if (not r.skip and r.refusals and r.extra_conditions
                and ((protos := _effective_protocols(r)) is None or bool(opened & protos))):
            grouped.setdefault(_poison_key(r), []).append(r)
    all_path_candidates = [
        (key, _effective_protocols(members[0]))
        for key, members in grouped.items()
        if _is_all_path_unrepresentable(members[0])
    ]
    # Pick one deterministic survivor per maximal protocol coverage set (broadest first) so two
    # distinct all-path keys with equal coverage can never subsume each other.
    all_path_candidates.sort(key=lambda item: (0 if item[1] is None else 1, -(len(item[1]) if item[1] is not None else 0)))
    survivors: list[tuple[tuple, frozenset[str] | None]] = []
    for key, m_protos in all_path_candidates:
        covered = any(
            s_protos is None or (m_protos is not None and m_protos <= s_protos)
            for _sk, s_protos in survivors
        )
        if not covered:
            survivors.append((key, m_protos))
    survivor_keys = {sk for sk, _ in survivors}
    active_groups: dict[tuple, tuple[RouteSpec, int]] = {}
    subsumed_into: dict[tuple, int] = {}
    for key, members in grouped.items():
        rep = members[0]
        if key not in survivor_keys and rep.hosts is None:
            rep_protos = _effective_protocols(rep)
            subsumer = next(
                (sk for sk, s_protos in survivors
                 if s_protos is None or (rep_protos is not None and rep_protos <= s_protos)),
                None,
            )
            if subsumer is not None:
                subsumed_into[subsumer] = subsumed_into.get(subsumer, 0) + len(members)
                continue
        active_groups[key] = (rep, len(members))
    for key, (bad, count) in active_groups.items():
        total = count + subsumed_into.get(key, 0)
        bad_label = (
            bad.ref if total == 1
            else f"{bad.ref} (and {total - 1} equivalent unrepresentable route(s))"
        )
        envelope_ok = bad.hosts is not None and bad.path_ok
        for other in routes:
            if other is bad or other.skip:
                continue
            if other.hosts is None and other.refusals and other.extra_conditions:
                continue
            if not matching.route_overlaps(bad, other):
                continue
            if envelope_ok and other.path_ok and other.hosts is not None:
                if matching.ferrum_prefers(bad, other) is True:
                    continue
                if bad.kind == other.kind and bad.path == other.path and bad.listen_port == other.listen_port \
                        and _hosts_merge_in_slot(bad.hosts or [], other.hosts, host_only=bad.kind == "hostonly"):
                    continue  # identical slot and same conflict component: conflict resolution merges them
            other.refuse(f"its match overlaps {bad_label}, whose match conditions Ferrum cannot express")


def _poison_case_variants(plan: Plan, routes: list[RouteSpec], mode: str = "both") -> None:
    """Refuse routes that could forward case variants of a path the source matched case-insensitively.

    Ferrum matches literal paths case-sensitively, so a case-insensitive source route (Envoy
    ``case_sensitive: false``, Istio ``ignoreUriCase``) only receives its exact-case path in Ferrum. A request such
    as ``/API`` that the source sent to ``/api`` would otherwise reach whichever overlapping route matches it (often
    a broader one with another policy). Every such route in the same or a more specific host tier is refused.
    A route in a less specific tier (another scope's wildcard or the catch-all tier) is spared only when the source
    route belongs to a closed host scope with exactly its host names: such a scope gets a host-only or regex 404, or
    its fallthrough targets are refused (``scope-closure-skipped``), so the variants never fall through to it.
    Without such a scope every overlapping route is refused. Unmatched variants answer 404.
    """
    opened = FRONTEND_MODES[mode]
    scopes = [set(_scope_hosts(scope)) for scope in plan.host_scopes if scope.listen_port is None]
    sources = [
        route for route in routes
        if not route.skip and route.case_insensitive
        and ((protos := _effective_protocols(route)) is None or bool(opened & protos))
    ]
    for source in sources:
        closed = bool(source.hosts) and set(source.hosts) in scopes
        for other in routes:
            if other is source or other.skip:
                continue
            if closed and other.hosts is not None:
                pairs = matching.overlapping_tier_pairs(source.hosts, other.hosts)
                if pairs and all(tb > ta for ta, tb in pairs):
                    continue
            if not matching.receives_case_variants(source, other):
                continue
            other.refuse(f"it could receive case variants of the path of {source.ref} (for example different "
                         "upper/lower case), which the source matched case-insensitively there; Ferrum matches "
                         "paths case-sensitively, so they would reach this route instead")


# ------------------------------------------------------------------ candidates

def _listen_path(route: RouteSpec) -> str | None:
    if route.kind == "hostonly":
        return None
    if route.kind == "exact":
        return "=" + (route.path or "/")
    if route.kind == "regex":
        return "~" + (route.path or "")
    return route.path or "/"


def _build_candidates(routes: list[RouteSpec]) -> list[_Cand]:
    candidates: list[_Cand] = []
    for route in routes:
        if route.skip:
            continue
        representable = route.hosts is not None and route.path_ok
        listen_path = _listen_path(route)
        if route.refusals:
            if not representable:
                continue
            hosts = list(route.hosts or [])
            if len(hosts) > util.MAX_HOSTS_PER_PROXY:
                chunks = _chunk_hosts_no_prune(hosts, host_only=listen_path is None)
                if chunks is None:
                    continue
                route.placeholder_emitted = True
                for chunk in chunks:
                    candidates.append(_Cand(route, True, chunk, listen_path, route.listen_port,
                                            termination=REFUSED_TERMINATION, kind_label="refused"))
                continue
            route.placeholder_emitted = True
            candidates.append(_Cand(route, True, hosts, listen_path, route.listen_port,
                                    termination=REFUSED_TERMINATION, kind_label="refused"))
        else:
            candidates.append(_Cand(route, False, list(route.hosts or []), listen_path, route.listen_port,
                                    termination=route.termination,
                                    kind_label="terminated" if route.termination else "migrated"))
    return candidates


def _has_sorted_prefix(paths: list[str], prefix: str) -> bool:
    idx = bisect.bisect_left(paths, prefix)
    return idx < len(paths) and paths[idx].startswith(prefix)


def _has_sorted_exact(paths: list[str], target: str) -> bool:
    idx = bisect.bisect_left(paths, target)
    return idx < len(paths) and paths[idx] == target


def _drop_off_protocol_slot_conflicts(plan: Plan, candidates: list[_Cand], mode: str) -> list[_Cand]:
    """Omit refused off-protocol placeholders that collide with or shadow live routes on the selected frontend.

    When the profile disables a listener (for example ``mode == "https"`` with plaintext disabled), a refused
    route served exclusively on the disabled listener never existed on the selected frontend. Keeping its
    placeholder when it collides in the same ``(listen_port, listen_path)`` slot with a live route would either
    conflict in Ferrum's validator or collapse the live route into a 503; keeping one that outranks a live
    same-tier route (for example plaintext ``=/extra`` over HTTPS ``/``) or shadows a lower-tier live wildcard
    or catch-all route (when the placeholder's hosts have no scope on the selected frontend) would intercept
    live HTTPS/HTTP traffic with a 503. All checks run via hash indices and sorted-path binary search in
    O(N log N) time.
    """
    opened = FRONTEND_MODES[mode]
    on_protocol_by_path: dict[str | None, _PortHostIndex] = {}
    live_prefix_by_path: dict[str, _PortHostIndex] = {}
    live_string_prefix_by_path: dict[str, _PortHostIndex] = {}
    live_literal_by_path: dict[str, _PortHostIndex] = {}
    live_hostonly_idx = _PortHostIndex()
    live_regex_idx = _PortHostIndex()
    live_ci_idx = _PortHostIndex()
    live_any_idx = _PortHostIndex()
    live_catchall_paths_set: dict[int | None, set[str]] = {}
    live_wild_paths_set: dict[int | None, dict[str, set[str]]] = {}
    on_protocol_scope_idx = _PortHostIndex()
    has_any_on_protocol = False
    for cand in candidates:
        protos = _effective_protocols(cand.route)
        is_on_protocol = (not cand.placeholder) or (protos is None) or bool(opened & protos)
        if not is_on_protocol:
            continue
        has_any_on_protocol = True
        on_protocol_by_path.setdefault(cand.listen_path, _PortHostIndex()).add(cand)
        if cand.placeholder:
            continue
        live_any_idx.add(cand)
        r = cand.route
        if r.case_insensitive:
            live_ci_idx.add(cand)
        if r.kind == "hostonly":
            live_hostonly_idx.add(cand)
        elif r.kind == "regex":
            live_regex_idx.add(cand)
        else:
            p = r.path or "/"
            live_literal_by_path.setdefault(p, _PortHostIndex()).add(cand)
            if r.kind == "prefix":
                live_prefix_by_path.setdefault(p, _PortHostIndex()).add(cand)
                if r.prefix_semantics == "string" and not r.trailing_slash:
                    live_string_prefix_by_path.setdefault(p, _PortHostIndex()).add(cand)
                if r.trailing_slash and r.prefix_semantics == "string":
                    # Reserve the bare-path exact guard slot that _add_trailing_slash_placeholders will need so
                    # an off-protocol placeholder on "=" + p cannot block the guard and force this route refused.
                    on_protocol_by_path.setdefault("=" + p, _PortHostIndex()).add(cand)
            if not cand.hosts:
                live_catchall_paths_set.setdefault(cand.listen_port, set()).add(p)
            else:
                wmap = live_wild_paths_set.setdefault(cand.listen_port, {})
                for h in cand.hosts:
                    if h.startswith("*."):
                        wmap.setdefault(h[1:], set()).add(p)
    if not has_any_on_protocol and not plan.host_scopes:
        return candidates
    for scope in plan.host_scopes:
        sh = _scope_hosts(scope)
        if sh:
            dummy = RouteSpec(ref=scope.ref, name=scope.ref, hosts=sh, kind="hostonly", path=None,
                              listen_port=scope.listen_port)
            on_protocol_scope_idx.add(_Cand(dummy, True, sh, None, scope.listen_port))

    sorted_catchall_paths: dict[int | None, list[str]] = {
        port: sorted(paths) for port, paths in live_catchall_paths_set.items()
    }
    sorted_wild_paths: dict[int | None, dict[str, list[str]]] = {
        port: {suf: sorted(paths) for suf, paths in smap.items()}
        for port, smap in live_wild_paths_set.items()
    }

    def _host_has_own_scope(port: int | None, host: str) -> bool:
        if host.startswith("*."):
            wmap = on_protocol_scope_idx.wild.get(port)
            return bool(wmap and host[1:] in wmap)
        emap = on_protocol_scope_idx.exact.get(port)
        return bool(emap and host in emap)

    def _shadows_same_tier(cand: _Cand) -> bool:
        port = cand.listen_port
        r = cand.route
        if r.kind in ("exact", "prefix"):
            p = r.path or "/"
            if live_hostonly_idx.has_same_tier_overlap(port, cand.hosts) \
                    or live_regex_idx.has_same_tier_overlap(port, cand.hosts) \
                    or live_ci_idx.has_same_tier_overlap(port, cand.hosts):
                return True
            limit = len(p) + 1 if r.kind == "exact" else len(p)
            for k in range(1, limit):
                anc = p[:k]
                boundary = (anc == "/" or k == len(p) or p[k] == "/")
                table = live_prefix_by_path if boundary else live_string_prefix_by_path
                idx = table.get(anc)
                if idx is not None and idx.has_same_tier_overlap(port, cand.hosts):
                    return True
            return False
        if r.kind == "regex":
            return (
                live_hostonly_idx.has_same_tier_overlap(port, cand.hosts)
                or live_regex_idx.has_same_tier_overlap(port, cand.hosts)
            )
        return False

    def _has_lower_descendant(port: int | None, hosts: list[str], r: RouteSpec, p: str) -> bool:
        seg_only = r.prefix_semantics == "segment" or r.trailing_slash
        seg_prefix = p + "/"

        def _matches_list(paths: list[str]) -> bool:
            # Emitted Ferrum prefix listen_path strips any trailing slash, so at runtime it matches bare `p` as well
            # as `p/...` and can shadow a lower-tier exact `=p` route even when `r.trailing_slash` is True.
            if not seg_only:
                return _has_sorted_prefix(paths, p)
            return _has_sorted_exact(paths, p) or _has_sorted_prefix(paths, seg_prefix)

        ca_paths = sorted_catchall_paths.get(port)
        if ca_paths and _matches_list(ca_paths):
            return True
        wmap = sorted_wild_paths.get(port)
        if wmap:
            for h in hosts:
                if h.startswith("*."):
                    suffix = h[1:]
                    dot = suffix.find(".", 1)
                    while dot != -1:
                        wpaths = wmap.get(suffix[dot:])
                        if wpaths and _matches_list(wpaths):
                            return True
                        dot = suffix.find(".", dot + 1)
                else:
                    dot = h.find(".")
                    while dot != -1:
                        wpaths = wmap.get(h[dot:])
                        if wpaths and _matches_list(wpaths):
                            return True
                        dot = h.find(".", dot + 1)
        return False

    def _shadows_lower_tier(cand: _Cand) -> bool:
        if not cand.hosts:
            return False
        port = cand.listen_port
        # Evaluate per host: a placeholder with multiple aliases (e.g. [a.example.test, b.example.test]) shadows a
        # lower-tier route if ANY alias lacks its own on-protocol scope and matches that lower-tier route.
        unscoped_hosts = [h for h in cand.hosts if not _host_has_own_scope(port, h)]
        if not unscoped_hosts:
            return False
        r = cand.route
        if r.kind in ("hostonly", "regex") or r.case_insensitive or (r.kind == "prefix" and (r.path or "/") == "/"):
            return live_any_idx.has_lower_tier_overlap(port, unscoped_hosts)
        if live_hostonly_idx.has_lower_tier_overlap(port, unscoped_hosts) \
                or live_regex_idx.has_lower_tier_overlap(port, unscoped_hosts) \
                or live_ci_idx.has_lower_tier_overlap(port, unscoped_hosts):
            return True
        p = r.path or "/"
        for k in range(1, len(p) + 1):
            anc = p[:k]
            boundary = (anc == "/" or k == len(p) or p[k] == "/")
            table = live_prefix_by_path if boundary else live_string_prefix_by_path
            idx = table.get(anc)
            if idx is not None and idx.has_lower_tier_overlap(port, unscoped_hosts):
                return True
        if r.kind == "exact":
            lit_idx = live_literal_by_path.get(p)
            return lit_idx is not None and lit_idx.has_lower_tier_overlap(port, unscoped_hosts)
        return _has_lower_descendant(port, unscoped_hosts, r, p)

    def _host_eclipses_active_scope(port: int | None, host: str, *, host_only: bool) -> bool:
        """Whether a scope-eclipsing off-protocol placeholder for ``host`` can override an active HostScope's 404."""
        ports = (port,) if port is None else (port, None)
        if host.startswith("*."):
            suffix = host[1:]
            for p in ports:
                wmap = on_protocol_scope_idx.wild.get(p)
                if wmap and suffix in wmap:
                    return True
                # Ferrum evaluates all matching wildcard path routes before any wildcard host-only closure, so
                # both broader and narrower off-protocol wildcards can eclipse an active wildcard scope's 404.
                wpar = on_protocol_scope_idx.wild_by_parent.get(p)
                if wpar and suffix in wpar:
                    return True
                if wmap:
                    dot = suffix.find(".", 1)
                    while dot != -1:
                        if suffix[dot:] in wmap:
                            return True
                        dot = suffix.find(".", dot + 1)
                if host_only:
                    ex_suf = on_protocol_scope_idx.exact_by_suffix.get(p)
                    if ex_suf and suffix in ex_suf:
                        return True
            return False
        for p in ports:
            emap = on_protocol_scope_idx.exact.get(p)
            if emap and host in emap:
                return True
            # Exact-tier placeholders run ahead of wildcard-tier scope-default closures.
            wmap = on_protocol_scope_idx.wild.get(p)
            if wmap:
                dot = host.find(".")
                while dot != -1:
                    if host[dot:] in wmap:
                        return True
                    dot = host.find(".", dot + 1)
        return False

    def _has_active_catchall(port: int | None) -> bool:
        return bool(live_any_idx.catchall.get(port) or (port is not None and live_any_idx.catchall.get(None)))

    kept: list[_Cand] = []
    dropped_routes: list[RouteSpec] = []
    for cand in candidates:
        if cand.placeholder:
            protos = _effective_protocols(cand.route)
            if protos is not None and not (opened & protos):
                if _has_active_catchall(cand.listen_port):
                    dropped_routes.append(cand.route)
                    continue
                if cand.hosts:
                    host_only = cand.listen_path is None
                    kept_hosts = [
                        h for h in cand.hosts
                        if not _host_eclipses_active_scope(cand.listen_port, h, host_only=host_only)
                    ]
                    if not kept_hosts:
                        dropped_routes.append(cand.route)
                        continue
                    if len(kept_hosts) < len(cand.hosts):
                        cand = _Cand(cand.route, cand.placeholder, kept_hosts, cand.listen_path, cand.listen_port,
                                     cand.termination, list(cand.guards), cand.kind_label)
                idx = on_protocol_by_path.get(cand.listen_path)
                same_slot = idx is not None and idx.has_conflict(
                    cand.listen_port, cand.hosts, path_slot=cand.listen_path is not None
                )
                if same_slot or _shadows_same_tier(cand) or _shadows_lower_tier(cand):
                    dropped_routes.append(cand.route)
                    continue
        kept.append(cand)
    if dropped_routes:
        remaining_ids = {id(c.route) for c in kept}
        for route in dropped_routes:
            if id(route) not in remaining_ids:
                route.placeholder_emitted = False
    return kept


def _hosts_conflict_in_ferrum(a: str, b: str, host_only: bool) -> bool:
    """Whether Ferrum rejects ``a`` and ``b`` on two separate proxies of the same slot."""
    if a == b:
        return True
    if host_only:
        return matching.host_overlap(a, b)
    return a.startswith("*.") and b.startswith("*.") and matching.host_overlap(a, b)


def _chunk_hosts_no_prune(hosts: list[str], host_only: bool) -> list[list[str]] | None:
    """Pack ``hosts`` into chunks of at most ``MAX_HOSTS_PER_PROXY`` without pruning any host.

    Hosts that Ferrum considers ambiguous across separate proxies (``hosts_overlap`` for host-only proxies,
    same-tier ``ambiguous_path_host_overlap`` for path proxies) are grouped into one connected component so
    they always stay together in a single proxy — preserving exact-tier and narrower-wildcard routing buckets.
    Returns ``None`` if any single ambiguous component exceeds ``MAX_HOSTS_PER_PROXY``.
    """
    unique = list(dict.fromkeys(hosts))
    limit = util.MAX_HOSTS_PER_PROXY
    if len(unique) <= limit:
        return [unique]
    parent = list(range(len(unique)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    wild_owner: dict[str, int] = {}
    exact_entries: list[tuple[str, int]] = []
    for idx, host in enumerate(unique):
        if host.startswith("*."):
            wild_owner[host[1:]] = idx
        elif host_only:
            exact_entries.append((host, idx))
    if wild_owner:
        for suffix, idx in wild_owner.items():
            dot = suffix.find(".", 1)
            while dot != -1:
                w = wild_owner.get(suffix[dot:])
                if w is not None:
                    union(idx, w)
                dot = suffix.find(".", dot + 1)
        if host_only:
            for host, idx in exact_entries:
                dot = host.find(".")
                while dot != -1:
                    w = wild_owner.get(host[dot:])
                    if w is not None:
                        union(idx, w)
                    dot = host.find(".", dot + 1)
    comps: dict[int, list[str]] = {}
    for idx, host in enumerate(unique):
        comps.setdefault(find(idx), []).append(host)
    ordered = sorted(comps.values(), key=len, reverse=True)
    if any(len(comp) > limit for comp in ordered):
        return None
    chunks: list[list[str]] = []
    # Bucket chunk indices by remaining capacity (1..limit) so placement scans at most `limit` buckets.
    by_rem: dict[int, list[int]] = {}
    for comp in ordered:
        size = len(comp)
        placed_idx: int | None = None
        for rem in range(size, limit + 1):
            bucket = by_rem.get(rem)
            if bucket:
                placed_idx = bucket.pop()
                if not bucket:
                    del by_rem[rem]
                break
        if placed_idx is None:
            placed_idx = len(chunks)
            chunks.append(list(comp))
            new_rem = limit - size
        else:
            chunks[placed_idx].extend(comp)
            new_rem = limit - len(chunks[placed_idx])
        if new_rem > 0:
            by_rem.setdefault(new_rem, []).append(placed_idx)
    return chunks


class _HostPathBucket:
    """Per-(port, host) path index so conflict-collapse queries touch only overlapping hosts and paths."""

    def __init__(self) -> None:
        self.all_cands: list[_Cand] = []
        self.prefix_by_path: dict[str, list[_Cand]] = {}
        self.literal_by_path: dict[str, list[_Cand]] = {}
        self.sorted_literal_paths: list[str] = []
        self.ci_prefix_by_path: dict[str, list[_Cand]] = {}
        self.ci_literal_by_path: dict[str, list[_Cand]] = {}
        self.sorted_ci_literal_paths: list[str] = []
        self.regex_by_literal_prefix: dict[str, list[_Cand]] = {}
        self.sorted_regex_prefixes: list[str] = []
        self.special: list[_Cand] = []
        self._finalized = False

    def add(self, item: _Cand) -> None:
        self.all_cands.append(item)
        r = item.route
        if r.kind == "hostonly":
            self.special.append(item)
        elif r.kind == "regex":
            lit = util.regex_literal_prefix(r.path or "") if (
                r.path and not util.regex_alternation_unproven(r.path)
            ) else ""
            if len(lit) >= 2 and lit.startswith("/"):
                self.regex_by_literal_prefix.setdefault(lit, []).append(item)
            else:
                self.special.append(item)
        elif r.case_insensitive:
            pl = (r.path or "/").lower()
            self.ci_literal_by_path.setdefault(pl, []).append(item)
            if r.kind == "prefix":
                self.ci_prefix_by_path.setdefault(pl, []).append(item)
        else:
            p = r.path or "/"
            self.literal_by_path.setdefault(p, []).append(item)
            if r.kind == "prefix":
                self.prefix_by_path.setdefault(p, []).append(item)

    def finalize(self) -> None:
        if self._finalized:
            return
        self._finalized = True
        self.sorted_literal_paths = sorted(self.literal_by_path)
        self.sorted_ci_literal_paths = sorted(self.ci_literal_by_path)
        self.sorted_regex_prefixes = sorted(self.regex_by_literal_prefix)

    def candidate_lists(self, *, needs_all: bool, literal_paths: set[str], has_prefix: bool) -> list[list[_Cand]]:
        if needs_all:
            return [self.all_cands] if self.all_cands else []
        self.finalize()
        lists: list[list[_Cand]] = []
        seen_ids: set[int] = set()

        def _add(lst: list[_Cand] | None) -> None:
            if lst and id(lst) not in seen_ids:
                seen_ids.add(id(lst))
                lists.append(lst)

        _add(self.special)
        for path_str in literal_paths:
            pl = path_str.lower()
            for k in range(1, len(path_str) + 1):
                sub = path_str[:k]
                _add(self.prefix_by_path.get(sub))
                _add(self.ci_prefix_by_path.get(pl[:k]))
                if k >= 2:
                    _add(self.regex_by_literal_prefix.get(sub))
            _add(self.literal_by_path.get(path_str))
            _add(self.ci_literal_by_path.get(pl))
            if has_prefix:
                lo = bisect.bisect_left(self.sorted_literal_paths, path_str)
                while lo < len(self.sorted_literal_paths) and self.sorted_literal_paths[lo].startswith(path_str):
                    _add(self.literal_by_path[self.sorted_literal_paths[lo]])
                    lo += 1
                clo = bisect.bisect_left(self.sorted_ci_literal_paths, pl)
                while clo < len(self.sorted_ci_literal_paths) and self.sorted_ci_literal_paths[clo].startswith(pl):
                    _add(self.ci_literal_by_path[self.sorted_ci_literal_paths[clo]])
                    clo += 1
                rlo = bisect.bisect_left(self.sorted_regex_prefixes, path_str)
                while rlo < len(self.sorted_regex_prefixes) and self.sorted_regex_prefixes[rlo].startswith(path_str):
                    _add(self.regex_by_literal_prefix[self.sorted_regex_prefixes[rlo]])
                    rlo += 1
        return lists

    def prune_all(self) -> None:
        self.all_cands[:] = [c for c in self.all_cands if not c.placeholder]
        self.special[:] = [c for c in self.special if not c.placeholder]


def _resolve_conflicts(candidates: list[_Cand], report: Report) -> list[_Cand]:
    groups: dict[tuple[int | None, str | None], list[_Cand]] = {}
    for cand in candidates:
        groups.setdefault((cand.listen_port, cand.listen_path), []).append(cand)
    replacement: dict[int, list[_Cand]] = {}
    outrank_indices: dict[str, Any] | None = None
    fully_closed_ports: set[int | None] = set()
    fully_closed_exact: dict[int | None, set[str]] = {}
    fully_closed_wild: dict[int | None, set[str]] = {}

    def _is_host_fully_closed(p: int | None, h: str) -> bool:
        if p in fully_closed_ports:
            return True
        wset = fully_closed_wild.get(p)
        if h.startswith("*."):
            if not wset:
                return False
            suffix = h[1:]
            if suffix in wset:
                return True
            dot = suffix.find(".", 1)
            while dot != -1:
                if suffix[dot:] in wset:
                    return True
                dot = suffix.find(".", dot + 1)
            return False
        eset = fully_closed_exact.get(p)
        if eset and h in eset:
            return True
        if wset:
            dot = h.find(".")
            while dot != -1:
                if h[dot:] in wset:
                    return True
                dot = h.find(".", dot + 1)
        return False

    def _mark_fully_closed(p: int | None, hosts: list[str]) -> None:
        if not hosts:
            fully_closed_ports.add(p)
            return
        eset = fully_closed_exact.setdefault(p, set())
        wset = fully_closed_wild.setdefault(p, set())
        for h in hosts:
            if h.startswith("*."):
                wset.add(h[1:])
            else:
                eset.add(h)

    def _build_outrank_indices() -> dict[str, Any]:
        # Host-first + selective suffix-subtree indexing: exact hosts look up exact + parent wildcard buckets;
        # wildcard hosts look up their own bucket + a pre-aggregated subtree _HostPathBucket + parent wildcards.
        # Only suffixes actually present as wildcard hosts across `candidates` get subtree buckets, avoiding
        # memory overhead when inputs contain no (or few) wildcard hosts.
        needed_wild_suffixes: set[str] = {
            h[1:] for cand in candidates for h in cand.hosts if h.startswith("*.")
        }
        ports_present: set[int | None] = set()
        exact_buckets: dict[int | None, dict[str, _HostPathBucket]] = {}
        wild_buckets: dict[int | None, dict[str, _HostPathBucket]] = {}
        subtree_buckets: dict[int | None, dict[str, _HostPathBucket]] = {}
        for item in candidates:
            if item.placeholder or not item.hosts:
                continue
            port = item.listen_port
            ports_present.add(port)
            ex_map = exact_buckets.setdefault(port, {})
            wi_map = wild_buckets.setdefault(port, {})
            sub_map = subtree_buckets.setdefault(port, {}) if needed_wild_suffixes else None
            seen_sub_suffixes: set[str] = set()
            for h in item.hosts:
                if h.startswith("*."):
                    suffix = h[1:]
                    bucket = wi_map.get(suffix)
                    if bucket is None:
                        bucket = _HostPathBucket()
                        wi_map[suffix] = bucket
                    bucket.add(item)
                    if sub_map is not None:
                        dot = suffix.find(".", 1)
                        while dot != -1:
                            parent_suf = suffix[dot:]
                            if parent_suf in needed_wild_suffixes and parent_suf not in seen_sub_suffixes:
                                seen_sub_suffixes.add(parent_suf)
                                sb = sub_map.get(parent_suf)
                                if sb is None:
                                    sb = _HostPathBucket()
                                    sub_map[parent_suf] = sb
                                sb.add(item)
                            dot = suffix.find(".", dot + 1)
                else:
                    bucket = ex_map.get(h)
                    if bucket is None:
                        bucket = _HostPathBucket()
                        ex_map[h] = bucket
                    bucket.add(item)
                    if sub_map is not None:
                        dot = h.find(".")
                        while dot != -1:
                            parent_suf = h[dot:]
                            if parent_suf in needed_wild_suffixes and parent_suf not in seen_sub_suffixes:
                                seen_sub_suffixes.add(parent_suf)
                                sb = sub_map.get(parent_suf)
                                if sb is None:
                                    sb = _HostPathBucket()
                                    sub_map[parent_suf] = sb
                                sb.add(item)
                            dot = h.find(".", dot + 1)
        return {
            "ports": ports_present,
            "exact": exact_buckets,
            "wild": wild_buckets,
            "subtree": subtree_buckets,
        }

    def _matching_host_buckets(port: int | None, hosts: list[str]) -> list[_HostPathBucket]:
        assert outrank_indices is not None
        ex_map: dict[str, _HostPathBucket] = outrank_indices["exact"].get(port, {})
        wi_map: dict[str, _HostPathBucket] = outrank_indices["wild"].get(port, {})
        if not hosts:
            return list(ex_map.values()) + list(wi_map.values())
        sub_map: dict[str, _HostPathBucket] = outrank_indices["subtree"].get(port, {})
        found: list[_HostPathBucket] = []
        seen_ids: set[int] = set()

        def _add_bucket(b: _HostPathBucket | None) -> None:
            if b is not None and id(b) not in seen_ids:
                seen_ids.add(id(b))
                found.append(b)

        for h in hosts:
            if h.startswith("*."):
                suffix = h[1:]
                _add_bucket(wi_map.get(suffix))
                _add_bucket(sub_map.get(suffix))
                dot = suffix.find(".", 1)
                while dot != -1:
                    _add_bucket(wi_map.get(suffix[dot:]))
                    dot = suffix.find(".", dot + 1)
            else:
                _add_bucket(ex_map.get(h))
                dot = h.find(".")
                while dot != -1:
                    _add_bucket(wi_map.get(h[dot:]))
                    dot = h.find(".", dot + 1)
        return found

    def _fail_close_outranking(named_hosts: list[str], slot_members: list[_Cand],
                               port: int | None, reason: str) -> int:
        nonlocal outrank_indices
        if outrank_indices is None:
            outrank_indices = _build_outrank_indices()
        ports_present: set[int | None] = outrank_indices["ports"]
        if not ports_present:
            return 0
        ports = (
            list(ports_present)
            if port is None
            else [p for p in (port, None) if p in ports_present]
        )
        if not ports:
            return 0
        excluded_ids = {id(m) for m in slot_members}
        probes: list[RouteSpec] = []
        seen_sigs: set[tuple[str, str | None, str, bool, bool]] = set()
        needs_all = False
        has_prefix = False
        literal_paths: set[str] = set()
        for m in slot_members:
            r = m.route
            sig = (r.kind, r.path, r.prefix_semantics, r.trailing_slash, r.case_insensitive)
            if sig in seen_sigs:
                continue
            seen_sigs.add(sig)
            if r.kind == "hostonly" or r.case_insensitive:
                needs_all = True
            elif r.kind == "regex":
                lit = util.regex_literal_prefix(r.path or "") if (
                    r.path and not util.regex_alternation_unproven(r.path)
                ) else ""
                if len(lit) >= 2 and lit.startswith("/"):
                    literal_paths.add(lit)
                    has_prefix = True
                else:
                    needs_all = True
            else:
                literal_paths.add(r.path or "/")
                if r.kind == "prefix":
                    has_prefix = True
            # Host overlap and port compatibility are already proven by `_matching_host_buckets` and `ports`, so
            # use `hosts=[]` on the path probe to keep `matching.route_overlaps` O(1) in host count.
            probes.append(RouteSpec(ref="", name="", hosts=[], kind=r.kind, path=r.path,
                                    prefix_semantics=r.prefix_semantics, trailing_slash=r.trailing_slash,
                                    case_insensitive=r.case_insensitive, listen_port=port))
        covers_all_paths = any(
            matching.path_space(probe.kind, probe.path) in (None, ("/", False), ("", False))
            for probe in probes
        )
        refused_outrank = 0
        seen_other: set[int] = set()
        for p in ports:
            if p in fully_closed_ports:
                continue
            if named_hosts:
                active_hosts = [h for h in named_hosts if not _is_host_fully_closed(p, h)]
                if not active_hosts:
                    continue
            else:
                active_hosts = []
            buckets = _matching_host_buckets(p, active_hosts)
            for bucket in buckets:
                for cand_list in bucket.candidate_lists(
                    needs_all=needs_all, literal_paths=literal_paths, has_prefix=has_prefix
                ):
                    pruned_any = False
                    for other in cand_list:
                        oid = id(other)
                        if oid in seen_other or oid in excluded_ids or oid in replacement:
                            continue
                        if other.placeholder:
                            pruned_any = True
                            continue
                        seen_other.add(oid)
                        if any(matching.route_overlaps(probe, other.route) for probe in probes):
                            _fail_close(other, reason)
                            refused_outrank += 1
                            pruned_any = True
                    if pruned_any:
                        cand_list[:] = [c for c in cand_list if not c.placeholder]
                if covers_all_paths:
                    bucket.prune_all()
            if covers_all_paths:
                _mark_fully_closed(p, active_hosts)
        return refused_outrank

    for (port, path), members in list(groups.items()):
        if len(members) < 2:
            continue
        collapsed_group = False
        for component in _components(members, host_only=path is None):
            if len(component) < 2:
                continue
            refs = [m.route.ref for m in component]
            capped_refs = [(ref, safe_label(ref)) for ref in refs[:8]]
            extra_count = len(refs) - len(capped_refs)
            for member in component:
                others = ", ".join(lbl for raw_ref, lbl in capped_refs if raw_ref != member.route.ref)
                if extra_count > 0:
                    others = f"{others}, +{extra_count} more" if others else f"+{extra_count} more"
                member.route.refuse(f"Ferrum requires one route per host/path/port and it conflicts with {others[:400]}")
                member.route.placeholder_emitted = True
            hosts: list[str] = []
            if not any(not m.hosts for m in component):
                hosts = list(dict.fromkeys(host for member in component for host in member.hosts))
            first = component[0]
            if not hosts:
                host_chunks: list[list[str]] | None = [[]]
            else:
                host_chunks = _chunk_hosts_no_prune(hosts, host_only=path is None)
            if host_chunks is None:
                if path is not None:
                    # A single ambiguous component exceeds 100 hosts: fail-close the whole (port, path) slot as one
                    # catch-all 503 placeholder, and also fail-close every overlapping live candidate that sits in a
                    # higher host tier (exact/wildcard beats catch-all in Ferrum) so no live route can outrank the
                    # replacement.
                    for member in members:
                        member.route.refuse("a merged host conflict on this path exceeds Ferrum's 100-host limit and "
                                            "cannot be split safely; the whole path slot was failed closed")
                        member.route.placeholder_emitted = True
                        replacement[id(member)] = []
                    collapse_hosts = [] if any(not m.hosts for m in members) else list(
                        dict.fromkeys(h for m in members for h in m.hosts)
                    )
                    refused_outrank = _fail_close_outranking(
                        collapse_hosts, members, port,
                        "overlaps a >100-host path conflict that collapsed to a catch-all placeholder; "
                        "its higher host tier would outrank the catch-all",
                    )
                    report.error("conflict-collapse", first.route.ref,
                                 f"A merged host conflict on path {safe_label(path, 80)} exceeds Ferrum's 100-host "
                                 "limit inside one ambiguous component and collapsed to a catch-all 503 placeholder "
                                 f"(also failing closed {refused_outrank} overlapping higher-tier route(s)); catch-all "
                                 "requests on that path for unrelated hosts will also answer 503.",
                                 "Split the overlapping wildcards/hosts into separate Ferrum frontends or fewer than "
                                 "100 hosts per proxy, then convert again.")
                    replacement[id(members[0])] = [
                        _Cand(members[0].route, True, [], path, port, termination=REFUSED_TERMINATION,
                              kind_label="refused")
                    ]
                    collapsed_group = True
                    break
                # Host-only proxy cannot have empty hosts; try chunked regex 503 placeholders if that slot is free,
                # else omit and fail-close every overlapping live candidate so no traffic escapes.
                regex_chunks = _chunk_hosts_no_prune(hosts, host_only=False)
                regex_slot = groups.get((port, REGEX_CLOSURE_PATH), [])
                regex_free = regex_chunks is not None and not any(
                    matching.hosts_overlap(other.hosts, hosts) for other in regex_slot
                )
                if regex_free and regex_chunks is not None:
                    added = [
                        _Cand(first.route, True, chunk, REGEX_CLOSURE_PATH, port,
                              termination=REFUSED_TERMINATION, kind_label="refused")
                        for chunk in regex_chunks
                    ]
                    replacement[id(first)] = added
                    groups.setdefault((port, REGEX_CLOSURE_PATH), []).extend(added)
                else:
                    for member in component:
                        member.route.placeholder_emitted = False
                    replacement[id(first)] = []
                    for other in candidates:
                        if other not in component and not other.placeholder \
                                and matching.ports_compatible(other.listen_port, port) \
                                and matching.hosts_overlap(other.hosts, hosts):
                            _fail_close(other, "overlaps a host-only route conflict whose hosts exceed Ferrum's "
                                               "100-host limit and cannot be represented safely")
            else:
                if not hosts and path is not None:
                    named_members = [m for m in component if m.hosts]
                    if named_members:
                        # Merging a named route with a catch-all into one catch-all 503 demotes those named hosts
                        # behind Ferrum's exact/wildcard tiers; fail-close any overlapping higher-tier live route
                        # so requests for those hosts cannot bypass the refused route.
                        named_hosts = list(dict.fromkeys(h for m in named_members for h in m.hosts))
                        refused_outrank = _fail_close_outranking(
                            named_hosts, named_members, port,
                            "overlaps a named route whose slot conflict with a catch-all collapsed to a catch-all "
                            "placeholder; its higher host tier would outrank the catch-all",
                        )
                        if refused_outrank:
                            report.error(
                                "conflict-collapse", first.route.ref,
                                f"A catch-all/named host conflict on path {safe_label(path, 80)} collapsed to a "
                                f"catch-all 503 placeholder and failed closed {refused_outrank} overlapping "
                                "higher-tier route(s) whose host tier would otherwise bypass the placeholder.",
                                "Avoid sharing the same listen_path between catch-all and named host routes, then "
                                "convert again.",
                            )
                replacement[id(first)] = [
                    _Cand(first.route, True, chunk, path, port, termination=REFUSED_TERMINATION, kind_label="refused")
                    for chunk in host_chunks
                ]
            for member in component[1:]:
                replacement[id(member)] = []
        if collapsed_group:
            continue
    result: list[_Cand] = []
    for cand in candidates:
        if id(cand) in replacement:
            result.extend(replacement[id(cand)])
        else:
            result.append(cand)
    return result


def _components(members: list[_Cand], *, host_only: bool = True) -> list[list[_Cand]]:
    n = len(members)
    parent = list(range(n))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    # Ferrum Edge v1.0.1 rejects any catch-all + named or catch-all + catch-all pair on the same slot
    # (both hosts_overlap and ambiguous_path_host_overlap return true when either host list is empty).
    first_catchall = next((i for i, m in enumerate(members) if not m.hosts), None)
    if first_catchall is not None:
        for i in range(n):
            union(i, first_catchall)
    else:
        exact_owner: dict[str, int] = {}
        wild_owner: dict[str, int] = {}
        for i, member in enumerate(members):
            for host in member.hosts:
                if host.startswith("*."):
                    suffix = host[1:]
                    prev = wild_owner.get(suffix)
                    if prev is None:
                        wild_owner[suffix] = i
                    else:
                        union(i, prev)
                else:
                    prev = exact_owner.get(host)
                    if prev is None:
                        exact_owner[host] = i
                    else:
                        union(i, prev)
        if wild_owner:
            # On path slots Ferrum keeps exact-host and wildcard-host proxies in separate tiers (exact beats wildcard);
            # exact-to-wildcard overlap conflicts only in the host-only slot.
            if host_only:
                for host, owner in exact_owner.items():
                    dot = host.find(".")
                    while dot != -1:
                        w = wild_owner.get(host[dot:])
                        if w is not None:
                            union(owner, w)
                        dot = host.find(".", dot + 1)
            for suffix, owner in wild_owner.items():
                dot = suffix.find(".", 1)
                while dot != -1:
                    w = wild_owner.get(suffix[dot:])
                    if w is not None:
                        union(owner, w)
                    dot = suffix.find(".", dot + 1)
    grouped: dict[int, list[_Cand]] = {}
    for index, member in enumerate(members):
        grouped.setdefault(find(index), []).append(member)
    return list(grouped.values())


REGEX_CLOSURE_PATH = "~/.*"


def _fail_close(cand: _Cand, reason: str) -> None:
    """Turn an emitted candidate into a fail-closed placeholder (same hosts/path/port, HTTP 503)."""
    cand.route.refuse(reason)
    cand.route.placeholder_emitted = True
    cand.placeholder = True
    cand.termination = REFUSED_TERMINATION
    cand.kind_label = "refused"
    cand.guards = []


def _scope_hosts(scope) -> list[str]:
    return [h for h in (util.normalize_host(x) for x in scope.hosts) if h]


def _refuse_nested_wildcard_scopes(plan: Plan, candidates: list[_Cand], report: Report) -> None:
    """Refuse the routes of a wildcard host scope that strictly covers another scope's wildcard.

    The sources pick the most specific server/virtual host for a name (``*.a.example.com`` over
    ``*.example.com``), and that scope never falls through. Ferrum's wildcard tier instead compares the
    path routes of every matching pattern, so a route of the broader scope could answer a narrower-scope
    host for a path the narrower scope does not route more specifically. No closure can prevent that, so
    every route carrying the broader pattern becomes a fail-closed placeholder.
    """
    wild_scopes: list[tuple[int, Any, set[str]]] = []
    # Map (inner_port, parent_suffix) -> up to 2 distinct witness (scope_ordinal, inner_ref, inner_wilds_set)
    # entries keyed by scope ordinal (not ref label) so colliding/truncated labels never hide a distinct scope.
    witnesses_by_port: dict[int | None, dict[str, list[tuple[int, str, set[str]]]]] = {}
    witnesses_any: dict[str, list[tuple[int, str, set[str]]]] = {}
    for scope_idx, scope in enumerate(plan.host_scopes):
        wilds = {h for h in _scope_hosts(scope) if h.startswith("*.")}
        if not wilds:
            continue
        wild_scopes.append((scope_idx, scope, wilds))
        port_map = witnesses_by_port.setdefault(scope.listen_port, {})
        for other in wilds:
            suffix = other[1:]
            dot = suffix.find(".", 1)
            while dot != -1:
                parent = suffix[dot:]
                if ("*" + parent) not in wilds:
                    # Record at most 2 distinct scope ordinals per (port, parent_suffix) and globally.
                    plist = port_map.setdefault(parent, [])
                    if len(plist) < 2 and all(oid != scope_idx for oid, _, _ in plist):
                        plist.append((scope_idx, scope.ref, wilds))
                    alist = witnesses_any.setdefault(parent, [])
                    if len(alist) < 2 and all(oid != scope_idx for oid, _, _ in alist):
                        alist.append((scope_idx, scope.ref, wilds))
                dot = suffix.find(".", dot + 1)
    if not wild_scopes:
        return
    leaky: list[tuple[int, str, int | None, str, str]] = []
    seen_outer: set[tuple[str, int | None, int]] = set()
    for outer_idx, outer, outer_wilds in wild_scopes:
        for pattern in outer_wilds:
            key = (pattern, outer.listen_port, outer_idx)
            if key in seen_outer:
                continue
            suffix = pattern[1:]
            cand_witnesses: list[tuple[int, str, set[str]]] = []
            if outer.listen_port is None:
                cand_witnesses.extend(witnesses_any.get(suffix, ()))
            else:
                cand_witnesses.extend(witnesses_by_port.get(outer.listen_port, {}).get(suffix, ()))
                cand_witnesses.extend(witnesses_by_port.get(None, {}).get(suffix, ()))
            for inner_idx, inner_ref, inner_wilds in cand_witnesses:
                if inner_idx != outer_idx and pattern not in inner_wilds:
                    seen_outer.add(key)
                    leaky.append((outer_idx, pattern, outer.listen_port, outer.ref, inner_ref))
                    break
    if not leaky:
        return
    leaky_by_pattern: dict[str, list[tuple[int | None, str, str]]] = {}
    for _outer_idx, pattern, port, outer_ref, inner_ref in leaky:
        leaky_by_pattern.setdefault(pattern, []).append((port, outer_ref, inner_ref))
    reported: set[int] = set()
    for cand in candidates:
        if not cand.hosts:
            continue
        for host in cand.hosts:
            if not host.startswith("*."):
                continue
            hit = False
            for port, _outer_ref, inner_ref in leaky_by_pattern.get(host, ()):
                if matching.ports_compatible(cand.listen_port, port):
                    reason = (f"its wildcard host {host} covers the narrower wildcard scope {inner_ref}; Ferrum's "
                              "wildcard tier would let this route answer that scope's hosts")
                    if not cand.placeholder:
                        _fail_close(cand, reason)
                    # A host-ownership decision: a bare-path answer taken from this server must follow it too,
                    # also when the location was already refused for its own reasons.
                    _refuse_admission(cand.route, reason)
                    hit = True
                    break
            if hit:
                break
    for outer_idx, pattern, _port, outer_ref, inner_ref in leaky:
        if outer_idx in reported:
            continue
        reported.add(outer_idx)
        report.error("nested-wildcard-scope", outer_ref,
                     f"The wildcard host {pattern} covers the narrower wildcard host scope {inner_ref}. The source "
                     "sends those hosts only to the narrower scope, but Ferrum compares the path routes of every "
                     "matching wildcard pattern, so this scope's routes could answer them. Its routes were refused "
                     "(fail closed).",
                     "Serve the nested wildcard scopes from separate Ferrum frontends, or replace the broader "
                     "wildcard with explicit host names, then convert again.")


class _PortHostIndex:
    """Per-port hash index for O(|hosts| * labels) slot-conflict queries mirroring Ferrum Edge v1.0.1."""

    def __init__(self) -> None:
        self.all_by_port: dict[int | None, list[_Cand]] = {}
        self.catchall: dict[int | None, list[_Cand]] = {}
        self.exact: dict[int | None, dict[str, list[_Cand]]] = {}
        self.wild: dict[int | None, dict[str, list[_Cand]]] = {}
        self.exact_by_suffix: dict[int | None, dict[str, list[_Cand]]] = {}
        self.wild_by_parent: dict[int | None, dict[str, list[_Cand]]] = {}

    def add(self, cand: _Cand) -> None:
        port = cand.listen_port
        self.all_by_port.setdefault(port, []).append(cand)
        if not cand.hosts:
            self.catchall.setdefault(port, []).append(cand)
            return
        ex_map = self.exact.setdefault(port, {})
        wi_map = self.wild.setdefault(port, {})
        ex_suf = self.exact_by_suffix.setdefault(port, {})
        wi_par = self.wild_by_parent.setdefault(port, {})
        for h in cand.hosts:
            if h.startswith("*."):
                suffix = h[1:]
                wi_map.setdefault(suffix, []).append(cand)
                dot = suffix.find(".", 1)
                while dot != -1:
                    wi_par.setdefault(suffix[dot:], []).append(cand)
                    dot = suffix.find(".", dot + 1)
            else:
                ex_map.setdefault(h, []).append(cand)
                dot = h.find(".")
                while dot != -1:
                    ex_suf.setdefault(h[dot:], []).append(cand)
                    dot = h.find(".", dot + 1)

    def has_same_tier_overlap(self, port: int | None, scope_hosts: list[str]) -> bool:
        """Whether an indexed candidate in the same host tier overlaps ``scope_hosts``."""
        if not scope_hosts:
            return bool(self.catchall.get(port))
        ex_map = self.exact.get(port)
        wi_map = self.wild.get(port)
        wi_par = self.wild_by_parent.get(port)
        for h in scope_hosts:
            if h.startswith("*."):
                suffix = h[1:]
                if wi_map and suffix in wi_map:
                    return True
                if wi_par and suffix in wi_par:
                    return True
                if wi_map:
                    dot = suffix.find(".", 1)
                    while dot != -1:
                        if suffix[dot:] in wi_map:
                            return True
                        dot = suffix.find(".", dot + 1)
            else:
                if ex_map and h in ex_map:
                    return True
        return False

    def has_lower_tier_overlap(self, port: int | None, scope_hosts: list[str]) -> bool:
        """Whether an indexed candidate in a lower host tier (catch-all or strictly broader wildcard) overlaps."""
        if not scope_hosts:
            return False
        if self.catchall.get(port):
            return True
        wi_map = self.wild.get(port)
        if wi_map:
            for h in scope_hosts:
                if h.startswith("*."):
                    suffix = h[1:]
                    dot = suffix.find(".", 1)
                    while dot != -1:
                        if suffix[dot:] in wi_map:
                            return True
                        dot = suffix.find(".", dot + 1)
                else:
                    dot = h.find(".")
                    while dot != -1:
                        if h[dot:] in wi_map:
                            return True
                        dot = h.find(".", dot + 1)
        return False

    def has_conflict(self, port: int | None, scope_hosts: list[str], *, path_slot: bool = False) -> bool:
        """O(|scope_hosts| * labels) existence check without scanning candidate buckets."""
        if not scope_hosts:
            return bool(self.all_by_port.get(port))
        if self.catchall.get(port):
            return True
        ex_map = self.exact.get(port)
        wi_map = self.wild.get(port)
        ex_suf = self.exact_by_suffix.get(port)
        wi_par = self.wild_by_parent.get(port)
        for h in scope_hosts:
            if h.startswith("*."):
                suffix = h[1:]
                if wi_map and suffix in wi_map:
                    return True
                if not path_slot and ex_suf and suffix in ex_suf:
                    return True
                if wi_par and suffix in wi_par:
                    return True
                if wi_map:
                    dot = suffix.find(".", 1)
                    while dot != -1:
                        if suffix[dot:] in wi_map:
                            return True
                        dot = suffix.find(".", dot + 1)
            else:
                if ex_map and h in ex_map:
                    return True
                if not path_slot and wi_map:
                    dot = h.find(".")
                    while dot != -1:
                        if h[dot:] in wi_map:
                            return True
                        dot = h.find(".", dot + 1)
        return False

    def prune_placeholders(self, port: int | None, scope_hosts: list[str]) -> None:
        """Drop already-failed-closed candidates from touched buckets so later scans never revisit them."""
        def _prune(bucket: list[_Cand] | None) -> None:
            if bucket:
                bucket[:] = [c for c in bucket if not c.placeholder]

        if not scope_hosts:
            _prune(self.all_by_port.get(port))
            _prune(self.catchall.get(port))
            for m in (self.exact.get(port), self.wild.get(port),
                      self.exact_by_suffix.get(port), self.wild_by_parent.get(port)):
                if m:
                    for b in m.values():
                        _prune(b)
            return
        _prune(self.catchall.get(port))
        ex_map = self.exact.get(port, {})
        wi_map = self.wild.get(port, {})
        ex_suf = self.exact_by_suffix.get(port, {})
        wi_par = self.wild_by_parent.get(port, {})
        for h in scope_hosts:
            if h.startswith("*."):
                suffix = h[1:]
                _prune(wi_map.get(suffix))
                _prune(ex_suf.get(suffix))
                _prune(wi_par.get(suffix))
                dot = suffix.find(".", 1)
                while dot != -1:
                    _prune(wi_map.get(suffix[dot:]))
                    dot = suffix.find(".", dot + 1)
            else:
                _prune(ex_map.get(h))
                dot = h.find(".")
                while dot != -1:
                    _prune(wi_map.get(h[dot:]))
                    dot = h.find(".", dot + 1)

    def query(self, port: int | None, scope_hosts: list[str], *, path_slot: bool = False) -> list[_Cand]:
        if not scope_hosts:
            # Empty hosts (catch-all) conflicts with every proxy on the same slot in Ferrum Edge v1.0.1.
            return list(self.all_by_port.get(port, ()))
        found: list[_Cand] = []
        seen_ids: set[int] = set()

        def _add_all(items: list[_Cand] | None) -> None:
            if not items:
                return
            for item in items:
                iid = id(item)
                if iid not in seen_ids:
                    seen_ids.add(iid)
                    found.append(item)

        _add_all(self.catchall.get(port))
        ex_map = self.exact.get(port, {})
        wi_map = self.wild.get(port, {})
        ex_suf = self.exact_by_suffix.get(port, {})
        wi_par = self.wild_by_parent.get(port, {})
        for h in scope_hosts:
            if h.startswith("*."):
                suffix = h[1:]
                _add_all(wi_map.get(suffix))
                if not path_slot:
                    _add_all(ex_suf.get(suffix))
                _add_all(wi_par.get(suffix))
                dot = suffix.find(".", 1)
                while dot != -1:
                    _add_all(wi_map.get(suffix[dot:]))
                    dot = suffix.find(".", dot + 1)
            else:
                _add_all(ex_map.get(h))
                if not path_slot:
                    dot = h.find(".")
                    while dot != -1:
                        _add_all(wi_map.get(h[dot:]))
                        dot = h.find(".", dot + 1)
        return found


def _add_regex_closure(scope, hosts: list[str], candidates: list[_Cand], regex_idx: _PortHostIndex,
                       report: Report) -> bool:
    """Close a scope whose host-only closure would overlap another host-only route with a catch-any regex 404.

    Within a host tier Ferrum tries exact, prefix and regex routes (regex in config order) before host-only
    routes. Appended last, ``~/.*`` answers 404 for every path the scope's own exact/prefix/regex routes do not
    match, and it is not a host-only route, so it does not collide with the overlapping host-only closure. If the
    regex order assumption were wrong it could only shadow other routes with a 404 (fail closed).
    """
    chunks = _chunk_hosts_no_prune(hosts, host_only=False)
    if chunks is None:
        return False
    if regex_idx.has_conflict(scope.listen_port, hosts, path_slot=True):
        return False
    for index, chunk in enumerate(chunks):
        suffix = f"-default-{index + 1}" if len(chunks) > 1 else "-default"
        synthetic = RouteSpec(ref=scope.ref, name=f"{scope.ref}{suffix}", hosts=chunk, kind="regex",
                              path=REGEX_CLOSURE_PATH[1:])
        closure = _Cand(synthetic, True, chunk, REGEX_CLOSURE_PATH, scope.listen_port,
                        termination=NOT_FOUND_TERMINATION, kind_label="scope-default")
        candidates.append(closure)
        regex_idx.add(closure)
    report.info("scope-closure-regex", scope.ref,
                "A host-only 404 route for this scope would overlap another host-only route, so a regex route "
                "matching every path (answering 404, tried after the scope's own routes) closes it instead.")
    return True


def _scope_parent_suffixes(hosts: list[str]) -> set[str]:
    """The suffixes (``.example.test``) of the wildcard patterns that cover a host of ``hosts`` without being one of
    them: unmatched requests for those hosts fall through to such a wildcard's routes in Ferrum."""
    host_set = set(hosts)
    parent_suffixes: set[str] = set()
    for h in hosts:
        s = h[1:] if h.startswith("*.") else h
        dot = s.find(".", 1 if h.startswith("*.") else 0)
        while dot != -1:
            parent = s[dot:]
            if ("*" + parent) not in host_set:
                parent_suffixes.add(parent)
            dot = s.find(".", dot + 1)
    return parent_suffixes


class _LiveFallthroughIndex:
    """Index live non-placeholder candidates by port and covering host pattern for O(1) fallthrough refusal."""

    def __init__(self, candidates: list[_Cand]) -> None:
        self.candidates = candidates
        self.catchall_by_port: dict[int | None, set[int]] = {}
        self.wild_by_port: dict[int | None, dict[str, set[int]]] = {}
        for idx, cand in enumerate(candidates):
            if cand.placeholder:
                continue
            if not cand.hosts:
                self.catchall_by_port.setdefault(cand.listen_port, set()).add(idx)
            else:
                wmap = self.wild_by_port.setdefault(cand.listen_port, {})
                for h in cand.hosts:
                    if h.startswith("*."):
                        wmap.setdefault(h[1:], set()).add(idx)

    def _ports_for(self, scope_port: int | None, mapping_by_port: dict[int | None, Any]) -> list[int | None]:
        if scope_port is None:
            return list(mapping_by_port)
        ports: list[int | None] = []
        if scope_port in mapping_by_port:
            ports.append(scope_port)
        if None in mapping_by_port:
            ports.append(None)
        return ports

    def refuse_targets(self, scope, hosts: list[str]) -> int:
        host_set = set(hosts)
        hit_indices: set[int] = set()
        for port in self._ports_for(scope.listen_port, self.catchall_by_port):
            bucket = self.catchall_by_port[port]
            if bucket:
                hit_indices.update(bucket)
                bucket.clear()
        parent_suffixes = _scope_parent_suffixes(hosts)
        if parent_suffixes:
            for port in self._ports_for(scope.listen_port, self.wild_by_port):
                wmap = self.wild_by_port[port]
                for suffix in parent_suffixes:
                    bucket = wmap.get(suffix)
                    if bucket:
                        hit_indices.update(bucket)
                        bucket.clear()
        count = 0
        reason = (f"unmatched requests for the hosts of {scope.ref} would fall through to it in Ferrum, "
                  "which the source never did, and that scope could not be closed")
        for idx in sorted(hit_indices):
            cand = self.candidates[idx]
            if cand.placeholder:
                continue
            _fail_close(cand, reason)
            count += 1
        return count


def _add_scope_closures(plan: Plan, candidates: list[_Cand], report: Report) -> list:
    """Close every host scope (see the module notes); returns the scopes that could not be closed, whose unmatched
    requests reach catch-all and covering wildcard routes in Ferrum (their live targets refused here)."""
    failed: list = []
    _refuse_nested_wildcard_scopes(plan, candidates, report)
    scopes = sorted(plan.host_scopes, key=lambda s: matching.host_tier(s.hosts))
    host_only_idx = _PortHostIndex()
    regex_idx = _PortHostIndex()
    live_fallthrough_idx: _LiveFallthroughIndex | None = None
    root_hosts: dict[int | None, set[str]] = {}
    for cand in candidates:
        if cand.listen_path is None:
            host_only_idx.add(cand)
        elif cand.listen_path == "/":
            root_hosts.setdefault(cand.listen_port, set()).update(cand.hosts)
        elif cand.listen_path == REGEX_CLOSURE_PATH:
            regex_idx.add(cand)
    for scope in scopes:
        hosts = list(dict.fromkeys(h for h in (util.normalize_host(x) for x in scope.hosts) if h))
        if not hosts:
            continue
        # A prefix route for "/" on exactly these host names already catches every unmatched path in their tier.
        if all(host in root_hosts.get(scope.listen_port, set()) for host in hosts):
            continue
        overlapping = host_only_idx.query(scope.listen_port, hosts)
        # Only a closure for the very same host names closes this scope. A covering wildcard closure does not:
        # Ferrum tries every path route of every matching wildcard pattern (and of the exact tier) before any
        # wildcard host-only route, so another scope's routes would still receive these hosts' unmatched paths.
        if overlapping and all(c.route.methods is None for c in overlapping):
            covered = {h for c in overlapping for h in c.hosts}
            if all(host in covered for host in hosts):
                continue
        chunks = None if overlapping else _chunk_hosts_no_prune(hosts, host_only=True)
        if overlapping or chunks is None:
            if _add_regex_closure(scope, hosts, candidates, regex_idx, report):
                continue
            if live_fallthrough_idx is None:
                live_fallthrough_idx = _LiveFallthroughIndex(candidates)
            refused = live_fallthrough_idx.refuse_targets(scope, hosts)
            failed.append((scope, hosts))
            report.error("scope-closure-skipped", scope.ref,
                         "Another host-only route overlaps this scope's hosts (or its host list cannot be split within "
                         "Ferrum's 100-host limit), so no default 404 route could be added, and no regex closure fits "
                         "either. Unmatched paths for these hosts could reach other host scopes' routes in Ferrum "
                         f"(another wildcard pattern or the catch-all tier), which the source never did, so the "
                         f"{refused} route(s) that could receive them were refused (fail closed).",
                         "Add explicit routes in the source for paths these hosts must answer, or serve the "
                         "overlapping host scopes from separate Ferrum frontends, then convert again.")
            continue
        for index, chunk in enumerate(chunks):
            suffix = f"-default-{index + 1}" if len(chunks) > 1 else "-default"
            synthetic = RouteSpec(ref=scope.ref, name=f"{scope.ref}{suffix}", hosts=chunk, kind="hostonly", path=None)
            closure = _Cand(synthetic, True, chunk, None, scope.listen_port,
                            termination=NOT_FOUND_TERMINATION, kind_label="scope-default")
            candidates.append(closure)
            host_only_idx.add(closure)
        report.info("scope-closure", scope.ref,
                    "Added a host-only route answering 404 for paths this scope does not route, because the "
                    "source never falls through to other hosts' routes but Ferrum does.")
    return failed


def _source_may_match_bare(other: RouteSpec, bare: str) -> bool:
    """Whether ``other`` could have matched the bare path in the source (conservative: unknown means yes)."""
    _charge_route_check()
    if not other.path_ok or other.kind == "hostonly" or other.path is None:
        return True
    target = bare.lower() if other.case_insensitive else bare

    def norm(path: str) -> str:
        return path.lower() if other.case_insensitive else path

    if other.kind == "exact":
        return norm(other.path) == target
    if other.kind == "regex":
        # A refused route's pattern may still be in source syntax: only a translated one is evaluated concretely.
        return target.startswith(norm(util.regex_literal_prefix(other.path))) \
            and (other.extra_conditions or bool(other.refusals) or not _regex_certainly_misses(other.path, bare))
    source_prefix = norm(other.path + ("/" if other.trailing_slash else ""))
    if other.prefix_semantics == "segment":
        base = source_prefix.rstrip("/")
        return not base or target == base or target.startswith(base + "/")
    return target.startswith(source_prefix)


def _source_may_match_spelling(other: RouteSpec, bare: str, budget: list[int] | None = None) -> bool:
    """Whether ``other`` could match, in a source that matches its routes against the path as received (Envoy), some
    request path the exact route added for ``bare`` receives: ``bare`` with characters percent-encoded
    (:func:`_guard_spelling_matches`), the literal one included (conservative: unknown means yes). A regex route's
    evaluation spends from ``budget`` (see :func:`_regex_may_match_spelling`)."""
    _charge_route_check()
    if not other.path_ok or other.kind == "hostonly" or other.path is None:
        return True
    fold = other.case_insensitive
    if other.kind == "exact":
        return _guard_spelling_matches(other.path, bare, prefix=False, fold=fold)
    if other.kind == "regex":
        # A refused route's pattern may still be in source syntax: only a translated one is evaluated concretely.
        return _guard_spelling_matches(util.regex_literal_prefix(other.path), bare, prefix=True, fold=fold) \
            and (other.extra_conditions or bool(other.refusals) or _regex_may_match_spelling(other.path, bare, budget))
    source_prefix = other.path + ("/" if other.trailing_slash else "")
    if other.prefix_semantics == "segment":
        base = source_prefix.rstrip("/")
        return not base or _guard_spelling_matches(base, bare, prefix=False, fold=fold) \
            or _guard_spelling_matches(base + "/", bare, prefix=True, fold=fold)
    return _guard_spelling_matches(source_prefix, bare, prefix=True, fold=fold)


def _source_surely_matches_bare_spellings(other: RouteSpec, bare: str) -> bool:
    """Whether ``other`` certainly matched every request path the exact route added for ``bare`` receives (each
    spelling of it, :func:`_guard_spelling_matches`): a host-only route, or a prefix of slashes alone that ``bare``
    starts with ('/' is never percent-encoded there), without other conditions."""
    if not _source_surely_matches_bare(other, bare):
        return False
    if other.kind == "hostonly":
        return True
    if other.kind != "prefix" or other.path is None:
        return False
    source_prefix = other.path + ("/" if other.trailing_slash else "")
    if other.prefix_semantics == "segment":
        source_prefix = source_prefix.rstrip("/")
    return not source_prefix.strip("/")


def _spelling_example(other: RouteSpec, bare: str) -> str | None:
    """A request path the exact route added for ``bare`` receives, written with at least one percent-escape, that
    ``other`` may match, for the report (:func:`_spelling_witness`); ``None`` when none is proven."""
    return _spelling_witness(other, bare)[1]


_SAFE_REGEX_ATOM = re.compile(r"\\[dDwWsS]|\\[^A-Za-z0-9]|\[(?:\\[^pPN]|[^\]\\\[])+\]|\.|[^\\\[\]()|*+?{}^$.]")
_SAFE_REGEX_QUANTIFIER = re.compile(r"[*+?]|\{(\d{1,3})(?:(,)(\d{0,3}))?\}")
_MAX_EVALUATED_PATH = 1024
_MAX_REGEX_STATES = 2048


def _regex_certainly_misses(pattern: str, path: str) -> bool:
    """Whether an anchored regex route certainly does not match ``path`` (see ``_regex_verdict``)."""
    return _regex_verdict(pattern, path) is False


def _regex_certainly_matches(pattern: str, path: str) -> bool:
    """Whether an anchored regex route certainly matches ``path`` (see ``_regex_verdict``)."""
    return _regex_verdict(pattern, path) is True


def _regex_verdict(pattern: str, path: str) -> bool | None:
    """Whether an anchored regex route matches ``path``: ``True`` or ``False`` when proven, ``None`` when unknown.

    Evaluated only for a small ASCII subset that PCRE, RE2 and Rust's regex read alike: an optional leading ``(?i)``,
    ``^`` and trailing ``$``, literals, escaped punctuation, ``\\d \\w \\s`` (and negations), ``.`` and simple
    character classes, each optionally followed by one greedy quantifier (no groups, alternation, lazy or possessive
    quantifiers). The sequence is matched by a Thompson NFA simulation over at most ``_MAX_REGEX_STATES`` states, so
    the work is bounded by the path length times the state count; each atom is tested against one character at a
    time. Non-ASCII patterns or paths (case folding differs between engines), and anything else, are unknown:
    callers treat unknown as "may match" and never as a proven match.

    A path the pattern's mandatory literals rule out (:func:`_regex_needs`: its length, literal prefix and suffix, and
    the count of each mandatory literal character) is a proven miss without evaluation. Otherwise the element tests
    are charged to the guard's work budget (:class:`_GuardWork`, one per guard, shared by every literal-path proof of
    that guard; a call outside a guard gets a budget of its own of the same size): once it is spent the verdict is
    unknown. Proven verdicts are reused within the guard only (:attr:`_GuardWork.verdicts`), so a conversion's
    results never depend on what earlier conversions in the process proved."""
    if not path.isascii() or len(path) > _MAX_EVALUATED_PATH:
        return None
    needs = _regex_needs(pattern)
    if needs is None:
        return None
    if not needs.admits(path):
        return False
    key = (pattern, path)
    scope = _GUARD_WORK.get()
    if scope is not None:
        cached = scope.verdicts.get(key)
        if cached is not None:
            return cached
    meter = scope.verdict_budget if scope is not None else [_MAX_VERDICT_WORK]
    if meter[0] < 0:
        _note_unknown()
        return None
    program = _regex_program(pattern)
    if program is None:
        return None
    step, start, accepting = program
    current = start
    verdict = None
    for char in path:
        current = step(current, char, meter)
        if not current:
            verdict = False
            break
        if meter[0] < 0:
            _note_unknown()
            return None
    if verdict is None:
        verdict = accepting in current
    if scope is not None:
        scope.verdicts[key] = verdict
    return verdict


#: Regex element tests the literal-path proofs of one guard may run together (:func:`_regex_verdict`); past them,
#: each verdict is unknown (conservative).
_MAX_VERDICT_WORK = 100_000


#: Per-pattern caches of the conversion running in this context (:func:`_conversion_cached`), by function name.
_CONVERSION_CACHES: contextvars.ContextVar[dict[str, dict[str, Any]] | None] = contextvars.ContextVar(
    "_CONVERSION_CACHES", default=None)


def _conversion_cached(function):
    """Cache a pure function of a regex pattern for the whole conversion running in this context (:func:`emit` opens
    one): every pattern of the conversion is read once, however many there are, so a guard scan over more patterns
    than a bounded cache holds does not rebuild them per guard. Outside a conversion, a bounded process-wide cache.
    The function is looked up as ``__wrapped__`` when a result is built (tests count builds through it)."""
    bounded = functools.lru_cache(maxsize=1024)(lambda pattern: cached.__wrapped__(pattern))

    @functools.wraps(function)
    def cached(pattern: str):
        caches = _CONVERSION_CACHES.get()
        if caches is None:
            return bounded(pattern)
        table = caches.setdefault(function.__name__, {})
        if pattern in table:
            return table[pattern]
        value = table[pattern] = cached.__wrapped__(pattern)
        return value

    cached.cache_clear = bounded.cache_clear  # type: ignore[attr-defined]
    return cached


#: Checks of a source route against a bare path (or its spellings) that the bare-path guards of one conversion may
#: run together (:func:`_charge_route_check`): each check of a candidate route costs one, however cheaply it is ruled
#: out, and the regex work each guard's own budgets paid for counts too (:func:`_charge_guard_work`). Once they are spent, every later guard's answer is unknown (a source route may answer it), so
#: the pass stays bounded however many guards share however many candidates.
_MAX_ROUTE_CHECKS = 2_000_000


def _charge_route_check() -> None:
    """Count one check of a source route against a bare path toward the conversion's bound (:data:`_MAX_ROUTE_CHECKS`;
    none outside a conversion)."""
    caches = _CONVERSION_CACHES.get()
    if caches is not None:
        meter = caches.get("_route_checks")
        if meter is None:
            meter = caches["_route_checks"] = [_MAX_ROUTE_CHECKS]
        meter[0] -= 1


def _spelling_budget() -> list[int]:
    """A spelling-check budget of :data:`_MAX_SPELLING_WORK` for the current guard, recorded in its work scope."""
    budget = [_MAX_SPELLING_WORK]
    scope = _GUARD_WORK.get()
    if scope is not None:
        scope.spelling_budgets.append(budget)
    return budget


#: Regex element tests and automaton transitions (the work the guards' own budgets meter) that count as one route
#: check toward :data:`_MAX_ROUTE_CHECKS`.
_WORK_PER_ROUTE_CHECK = 8


def _charge_guard_work(scope: "_GuardWork") -> None:
    """Count the regex work a guard spent from its own budgets toward the conversion's bound, so guards that each
    spend their budgets cannot add up without limit either."""
    spent = _MAX_VERDICT_WORK - scope.verdict_budget[0] + sum(_MAX_SPELLING_WORK - budget[0]
                                                               for budget in scope.spelling_budgets)
    caches = _CONVERSION_CACHES.get()
    if caches is not None and spent > 0:
        _charge_route_check()
        caches["_route_checks"][0] -= spent // _WORK_PER_ROUTE_CHECK


class _RouteChecksSpent(Exception):
    """Raised when a guard's scan of candidate routes reaches the conversion's bound (:data:`_MAX_ROUTE_CHECKS`)."""


def _route_bound_outcome(bare: str) -> "_BareOutcome":
    """The outcome of a guard whose answer the conversion's bound on route checks leaves unknown."""
    return ("route", f"whether a source route answers {bare} is unknown: this conversion's bare-path analysis "
                     f"reached its bound of {_MAX_ROUTE_CHECKS:,} route checks", False, None, ())


def _charge_repeated_read() -> None:
    """Count a source route read again from another index of a guard's lookup (Istio indexes a VirtualService's
    routes under each of its hosts, so a guard on many hosts reads each route once per host) toward the conversion's
    bound like any other read: past it, :class:`_RouteChecksSpent` (raised before the read is counted)."""
    if _route_checks_spent():
        raise _RouteChecksSpent
    _charge_route_check()


def _route_checks_spent() -> bool:
    """Whether the conversion's bound on route checks (:data:`_MAX_ROUTE_CHECKS`) is spent."""
    caches = _CONVERSION_CACHES.get()
    meter = caches.get("_route_checks") if caches is not None else None
    return meter is not None and meter[0] < 0


@dataclass
class _GuardWork:
    """The work the regex checks of one bare-path guard may still do (:func:`_bare_path_source_outcome`), and whether
    one of them stopped at a work bound (its answer unknown, so the guard's report says so)."""
    verdict_budget: list[int] = field(default_factory=lambda: [_MAX_VERDICT_WORK])
    #: The spelling-check budgets the guard opened (:func:`_spelling_budget`), so their work counts toward the
    #: conversion's bound when the guard ends.
    spelling_budgets: list[list[int]] = field(default_factory=list)
    unknown: bool = False
    #: Proven regex verdicts by (pattern, path) within this guard (:func:`_regex_verdict`): at most one per proof the
    #: budget paid for.
    verdicts: dict[tuple[str, str], bool] = field(default_factory=dict)


#: The guard whose checks are running in this thread (or task): each conversion's guards are evaluated one at a time.
_GUARD_WORK: contextvars.ContextVar[_GuardWork | None] = contextvars.ContextVar("_GUARD_WORK", default=None)


def _note_unknown() -> None:
    """Record that a check of the current guard stopped at its work bound (its answer unknown)."""
    scope = _GUARD_WORK.get()
    if scope is not None:
        scope.unknown = True


@dataclass(frozen=True)
class _RegexNeeds:
    """What every path an anchored regex route in the evaluated subset matches must have (:func:`_regex_needs`):
    a length from ``min_length`` to ``max_length`` (``None``: unbounded), a literal ``prefix`` and ``suffix`` (its
    mandatory literal elements at either end), at least ``counts[c]`` of each mandatory literal character ``c``
    (compared lowercased with ``fold``), and a character each of its ``head`` and ``tail`` tests accepts at that
    position from the start and from the end (the mandatory elements before its first optional or repeated one and
    after its last, at most ``_MAX_EDGE_TESTS`` each: a class such as ``[YZ]`` at the end too)."""
    min_length: int
    max_length: int | None
    prefix: str
    suffix: str
    counts: tuple[tuple[str, int], ...]
    fold: bool
    head: tuple[Any, ...] = ()
    tail: tuple[Any, ...] = ()

    def admits(self, path: str) -> bool:
        """Whether ``path`` has all of it (False: the regex certainly does not match it)."""
        _charge_route_check()
        if len(path) < self.min_length or (self.max_length is not None and len(path) > self.max_length):
            return False
        text = path.lower() if self.fold else path
        if not text.startswith(self.prefix) or not text.endswith(self.suffix):
            return False
        if not all(test(char) for test, char in zip(self.head, path)) \
                or not all(test(char) for test, char in zip(self.tail, reversed(path))):
            return False
        return all(text.count(char) >= count for char, count in self.counts)

    def admits_spellings(self, bare: str) -> bool:
        """Whether some spelling of ``bare`` (any of its characters but '/' percent-encoded, in either hex case:
        :func:`_regex_may_match_spelling`) may have all of it: one of its characters for each mandatory literal, a
        length in range, a first character the first head test accepts and a last one the first tail test accepts
        (False: the regex matches no spelling)."""
        _charge_route_check()
        if not bare:
            return self.min_length == 0
        facts = _spelling_facts(bare)  # read once per path in a conversion, not per regex
        if self.min_length > len(bare) + 2 * facts.escapable or (self.max_length is not None
                                                                 and self.max_length < len(bare)):
            return False
        letters = facts.folded if self.fold else facts.alphabet
        if not all(char in letters for char, _ in self.counts):
            return False
        if self.head and not any(self.head[0](char) for char in facts.first):
            return False
        return not self.tail or any(self.tail[0](char) for char in facts.last)


@dataclass(frozen=True)
class _SpellingFacts:
    """What :meth:`_RegexNeeds.admits_spellings` reads of a path's spellings (:func:`_spelling_facts`)."""
    escapable: int  # characters that can be percent-encoded (all but '/')
    alphabet: frozenset[str]  # every character a spelling can hold (:func:`_spelling_alphabet`)
    folded: frozenset[str]  # the same, lowercased
    first: frozenset[str]  # the characters a spelling can start with: the first one, or '%' for its escape
    last: frozenset[str]  # the characters it can end with: the last one, or the last hex digit of its escape


@_conversion_cached
def _spelling_facts(bare: str) -> _SpellingFacts:
    """(Cached per path for the conversion.) The facts of the spellings of a non-empty ``bare`` (any of its
    characters but '/' percent-encoded, in either hex case) that :meth:`_RegexNeeds.admits_spellings` checks, so a
    guard's candidate regexes do not each rescan the path."""
    alphabet = _spelling_alphabet(bare)
    first, last = bare[0], bare[-1]
    digit = f"{ord(last):02x}"[1]
    return _SpellingFacts(sum(char != "/" for char in bare), alphabet, frozenset(char.lower() for char in alphabet),
                          frozenset({first} if first == "/" else {first, "%"}),
                          frozenset({last} if last == "/" else {last, digit.upper(), digit}))


@_conversion_cached
def _regex_needs(pattern: str) -> _RegexNeeds | None:
    """(Cached per pattern.) The literal requirements of an anchored regex route in the subset :func:`_regex_verdict`
    evaluates (``None`` outside it): each element that must occur once and is a literal character (unescaped, or an
    escaped punctuation character) is one character of every match."""
    parsed = _regex_elements(pattern)
    if parsed is None:
        return None
    runs, fold = parsed
    elements = [(atom, kind) for atom, kind, size in runs for _ in range(size)]  # read here only, not kept

    def literal(atom: str) -> str | None:
        if len(atom) == 1 and atom != ".":
            return atom.lower() if fold else atom
        if len(atom) == 2 and atom[0] == "\\" and not atom[1].isalnum():
            return atom[1].lower() if fold else atom[1]
        return None

    letters = [literal(atom) if kind == "one" else None for atom, kind in elements]
    prefix = "".join(itertools.takewhile(lambda char: char is not None, letters))
    suffix = "".join(reversed(list(itertools.takewhile(lambda char: char is not None, reversed(letters)))))
    counts: dict[str, int] = {}
    for char in letters:
        if char is not None:
            counts[char] = counts.get(char, 0) + 1
    try:
        flags = re.ASCII | re.IGNORECASE if fold else re.ASCII
        head = tuple(re.compile(atom, flags).fullmatch for atom, _ in itertools.islice(
            itertools.takewhile(lambda element: element[1] == "one", elements), _MAX_EDGE_TESTS))
        tail = tuple(re.compile(atom, flags).fullmatch for atom, _ in itertools.islice(
            itertools.takewhile(lambda element: element[1] == "one", reversed(elements)), _MAX_EDGE_TESTS))
    except re.error:
        return None
    return _RegexNeeds(sum(kind == "one" for _, kind in elements),
                       None if any(kind == "star" for _, kind in elements) else len(elements),
                       prefix, suffix, tuple(sorted(counts.items())), fold, head, tail)


#: Mandatory elements at either end of a regex whose tests :func:`_regex_needs` keeps.
_MAX_EDGE_TESTS = 64


def _regex_may_match_spelling(pattern: str, bare: str, budget: list[int] | None = None) -> bool:
    """Whether an anchored regex route may match some request path that Ferrum decodes to ``bare`` (a source such as
    Envoy matches its routes against the path as received): ``bare`` with any of its characters but '/'
    percent-encoded, in either hex case (see :func:`_guard_spelling_matches`). ``False`` only when proven for every
    such spelling, by the evaluation of :func:`_regex_verdict` run over all of them at once (each position of the
    spellings is a character of ``bare`` or one of the three characters of its escape), so the work is bounded by
    three times the path length times the state count. A pattern whose mandatory literals no spelling can hold
    (:func:`_regex_needs`: a literal character outside every spelling's characters, or a length out of reach) is a
    proven miss without evaluation (so is one whose first or last mandatory element no spelling's first or last
    character matches). ``budget`` (a one-item list, shared with :func:`_spelling_witness`) is charged
    the element tests the regex steps run and one per position; once it is spent the answer is unknown (True)."""
    if not bare.isascii() or "%" in bare or "?" in bare or len(bare) > _MAX_EVALUATED_PATH:
        return True
    needs = _regex_needs(pattern)
    if needs is not None and not needs.admits_spellings(bare):
        return False
    if budget is not None and budget[0] < 0:
        _note_unknown()
        return True
    program = _regex_program(pattern)
    if program is None:
        return True
    step, start, accepting = program
    # Positions 3*i (before character i of bare), 3*i+1 (after its '%') and 3*i+2 (after the first hex digit), each
    # with the regex states some spelling read so far reaches.
    reached: dict[int, set[int]] = {0: start}
    for position in range(3 * len(bare) + 1):
        states = reached.pop(position, None)
        if not states:
            continue
        index, stage = divmod(position, 3)
        if index == len(bare):
            if accepting in states:
                return True
            continue
        char = bare[index]
        if stage == 0:
            moves = [(char, position + 3)] + ([("%", position + 1)] if char != "/" else [])
        else:
            digit = f"{ord(char):02x}"[stage - 1]
            moves = [(spelled, position + 1) for spelled in dict.fromkeys((digit.upper(), digit))]
        for spelled, target in moves:
            following = step(states, spelled, budget)
            if following:
                reached.setdefault(target, set()).update(following)
        if budget is not None:
            budget[0] -= 1
            if budget[0] < 0:
                _note_unknown()
                return True
    return False


@_conversion_cached
def _regex_elements(pattern: str) -> tuple[tuple[tuple[str, str, int], ...], bool] | None:
    """(Cached per pattern.) An anchored regex route in the subset :func:`_regex_verdict` evaluates, as its elements
    (kind ``one``, ``opt`` or ``star``: each bounded repetition expanded, at most ``_MAX_REGEX_STATES``) held as runs
    ``(atom, kind, count)`` of identical consecutive elements, so a wide repeat such as ``[xy]{0,999}`` is one run,
    and whether it folds case; ``None`` outside the subset."""
    if not pattern.isascii():
        return None
    text, fold = pattern, False
    if text.startswith("(?i)"):
        text, fold = text[4:], True
    if text.startswith("^"):
        text = text[1:]
    if text.endswith("$") and not text.endswith("\\$"):
        text = text[:-1]
    runs: list[tuple[str, str, int]] = []
    total = 0

    def add(atom: str, kind: str, size: int) -> None:
        if size <= 0:
            return
        if runs and runs[-1][0] == atom and runs[-1][1] == kind:
            runs[-1] = (atom, kind, runs[-1][2] + size)
        else:
            runs.append((atom, kind, size))

    pos = 0
    while pos < len(text):
        atom = _SAFE_REGEX_ATOM.match(text, pos)
        if atom is None:
            return None
        pos = atom.end()
        low, high = 1, 1
        quantifier = _SAFE_REGEX_QUANTIFIER.match(text, pos)
        if quantifier is not None:
            pos = quantifier.end()
            token = quantifier.group()
            if token == "?":
                low, high = 0, 1
            elif token == "*":
                low, high = 0, -1
            elif token == "+":
                low, high = 1, -1
            else:
                low = int(quantifier.group(1))
                high = low if quantifier.group(2) is None else (int(quantifier.group(3)) if quantifier.group(3) else -1)
                if high != -1 and high < low:
                    return None
            if pos < len(text) and text[pos] in "?+*{":
                return None  # lazy, possessive or stacked quantifiers
        total += low + (1 if high == -1 else high - low)
        if total > _MAX_REGEX_STATES:
            return None
        add(atom.group(), "one", low)
        if high == -1:
            add(atom.group(), "star", 1)
        else:
            add(atom.group(), "opt", high - low)
    return tuple(runs), fold


@_conversion_cached
def _regex_program(pattern: str):
    """(Cached per pattern: the result is never mutated.) The NFA of an anchored regex route in the subset
    :func:`_regex_verdict` evaluates: ``(step, start, accepting)``, where ``step(states, char, meter=None)`` gives the
    states reached by reading ``char`` (closed over optional elements), charging the element tests it runs to
    ``meter`` (a one-item list the caller owns, so concurrent conversions never charge each other); ``None`` outside
    the subset.

    A state is an element's index (``accepting`` is the end). A set of states is held as the first state of each run
    it holds: the closure of a state is that state and every following one up to the next element that must occur
    once (or the end), so one index stands for the run (``accepting`` is also held when a run reaches it). A step
    reads each run's elements by stretches of identical ones, so a wide bounded repeat such as ``[a-z]{0,999}`` costs
    one test per character, not one per repetition. The program keeps a few values per stretch
    (:func:`_regex_elements`), not per element, so what a conversion keeps for its patterns grows with their text,
    not with their expanded repetitions."""
    parsed = _regex_elements(pattern)
    if parsed is None:
        return None
    runs, fold = parsed
    flags = re.ASCII | re.IGNORECASE if fold else re.ASCII
    try:
        predicates = {atom: re.compile(atom, flags) for atom, _, _ in runs}
    except re.error:
        return None
    # starts[r]: the index of stretch r's first element (starts[-1] is the end); kinds and tests per stretch;
    # next_one[r]: the first element at or after stretch r that must occur once (or the end).
    starts = [0]
    for _, _, size in runs:
        starts.append(starts[-1] + size)
    count = starts[-1]
    kinds = tuple(kind for _, kind, _ in runs)
    tests = tuple(predicates[atom].fullmatch for atom, _, _ in runs)
    next_one = [count] * (len(runs) + 1)
    for index in range(len(runs) - 1, -1, -1):
        next_one[index] = starts[index] if kinds[index] == "one" else next_one[index + 1]
    starts_t, next_one_t = tuple(starts), tuple(next_one)
    del starts, next_one, predicates

    def stretch(index: int) -> int:
        return bisect.bisect_right(starts_t, index) - 1

    def run_end(index: int) -> int:
        # The last state of the closure of index: itself when its element must occur once, else the next such.
        if index >= count:
            return count
        at = stretch(index)
        return index if kinds[at] == "one" else next_one_t[at + 1]

    def closure(starts: Iterable[int]) -> set[int]:
        first_by_end: dict[int, int] = {}
        for start in starts:
            end = run_end(start)
            if start < first_by_end.get(end, count + 1):
                first_by_end[end] = start
        states = set(first_by_end.values())
        if count in first_by_end:
            states.add(count)
        return states

    def step(current: set[int], char: str, meter: list[int] | None = None) -> set[int]:
        following: list[int] = []
        work = 0
        for start in current:
            end = run_end(start)
            index = start
            while index < end:
                # The first optional or repeated element of the run that reads char: the states it reaches cover
                # those any later one in the run reaches.
                work += 1
                at = stretch(index)
                if tests[at](char):
                    following.append(index if kinds[at] == "star" else index + 1)
                    break
                index = min(starts_t[at + 1], end)
            if end < count:
                work += 1
                if tests[stretch(end)](char):
                    following.append(end + 1)
        if meter is not None:
            meter[0] -= work
        return closure(following)

    return step, closure((0,)), count


#: Product states kept per spelling position by :func:`_spelling_witness` before it gives up (unknown).
_MAX_SPELLING_STATES = 4096


def _literal_acceptor(value: str, prefix: bool, fold: bool, tag: str):
    """An acceptor (see :func:`_spelling_acceptor`) for a path equal to ``value`` (or, with ``prefix``, starting
    with it), compared as a case-insensitive source compares it with ``fold``."""
    end = len(value)

    def step(states, char: str, meter: list[int] | None = None) -> set:
        following = set()
        for state in states:
            if state[0] != tag:
                continue
            index = state[1]
            if index == end:
                if prefix:
                    following.add(state)
            elif value[index] == char or (fold and value[index].lower() == char.lower()):
                following.add((tag, index + 1))
        return following

    return step, {(tag, 0)}, lambda states: (tag, end) in states


def _spelling_acceptor(other: RouteSpec):
    """The paths a source route that matches the path as received (Envoy) may match, as an automaton over the
    characters of a request path: ``(step, start, accepts)``, where ``step(states, char)`` gives the states reached
    by reading ``char`` (``step(states, char, meter)`` charges a regex's element tests to ``meter``) and
    ``accepts(states)`` whether a path that reaches them is matched. ``None`` when the route
    may match any path. For a route without other conditions and with a translated pattern in the evaluated subset
    (:func:`_regex_verdict`), acceptance is exact; otherwise it over-approximates (a regex route is then read as its
    literal prefix followed by anything). A query is not part of the path Envoy matches exact and regex routes
    against; a prefix with a '?' in it may match anything."""
    if not other.path_ok or other.kind == "hostonly" or other.path is None:
        return None
    fold = other.case_insensitive
    if other.kind == "exact":
        return None if "?" in other.path else _literal_acceptor(other.path, False, fold, "e")
    if other.kind == "regex":
        program = None if other.extra_conditions or other.refusals else _regex_program(other.path)
        if program is None:
            literal = util.regex_literal_prefix(other.path)
            return None if not literal or "?" in literal else _literal_acceptor(literal, True, fold, "p")
        regex_step, regex_start, accepting = program

        def step(states, char: str, meter: list[int] | None = None) -> set:
            return {("r", index)
                    for index in regex_step({state[1] for state in states if state[0] == "r"}, char, meter)}

        return step, {("r", index) for index in regex_start}, lambda states: ("r", accepting) in states
    value = other.path + ("/" if other.trailing_slash else "")
    if "?" in value:
        return None
    if other.prefix_semantics != "segment":
        return _literal_acceptor(value, True, fold, "p")
    base = value.rstrip("/")
    if not base:
        return None
    whole_step, whole_start, whole_accepts = _literal_acceptor(base, False, fold, "e")
    under_step, under_start, under_accepts = _literal_acceptor(base + "/", True, fold, "p")
    return (lambda states, char, meter=None: whole_step(states, char) | under_step(states, char),
            whole_start | under_start,
            lambda states: whole_accepts(states) or under_accepts(states))


def _spelling_witness(other: RouteSpec | None, bare: str, covering: "RouteSpec | list[RouteSpec] | None" = None,
                      normalized: bool = False, budget: list[int] | None = None) -> tuple[bool | None, str | None]:
    """Whether some request path the exact route added for ``bare`` receives, written with at least one
    percent-escape (:func:`_guard_spelling_matches`, without a query), may be matched by ``other`` (any route when
    ``None``) while none of the ``covering`` routes (a route, or a list of routes, each of whose acceptance is exact:
    a route that certainly matches ``bare``, or one :func:`_covers_spellings_certainly` admits) certainly matches it:
    ``(True, example)``, ``(False, None)`` when proven for every such spelling, or ``(None, None)`` when unknown
    (callers treat unknown as "may"). With ``normalized`` (Envoy's ``normalize_path``, which decodes the escapes of
    unreserved characters before routing, and keeps the others as written, in either hex case) only the characters
    of ``bare`` that are not unreserved are escaped. The spellings are read all at once, as in
    :func:`_regex_may_match_spelling`, with the states of every route's automaton (:func:`_spelling_acceptor`; each
    covering route's set of states is followed as one state, since its acceptance decides). The example has the
    fewest escapes; ties are broken by the fixed order in which the spellings are read (an uppercase hex digit
    before a lowercase one), so it does not depend on hashing. ``budget`` (a one-item list) holds the product
    transitions the caller still allows across its calls (and the regex element tests they run, charged by the
    steps themselves): each call spends from it, and once it is spent the answer is unknown."""
    if not bare.isascii() or "%" in bare or "?" in bare or len(bare) > _MAX_EVALUATED_PATH:
        return None, None
    if budget is not None and budget[0] < 0:
        _note_unknown()
        return None, None
    accepts_other = _spelling_acceptor(other) if other is not None else None
    coverers = [] if covering is None else [covering] if isinstance(covering, RouteSpec) else list(covering)
    accepts_covering = []
    for route in coverers:
        acceptor = _spelling_acceptor(route)
        if acceptor is None:
            return False, None  # it matches every path
        accepts_covering.append(acceptor)
    other_start = accepts_other[1] if accepts_other is not None else {("any", 0)}
    covering_start = tuple(frozenset(acceptor[1]) for acceptor in accepts_covering)
    # Position 3*i is before character i of bare, 3*i+1 after its '%', 3*i+2 after the first hex digit. Each state:
    # (a state of other, each covering route's set of states, whether an escape was read) -> (escapes, spelling).
    reached: dict[int, dict[tuple, tuple[int, str]]] = {
        0: {(state, covering_start, False): (0, "") for state in sorted(other_start)}}
    best: tuple[int, str] | None = None
    for position in range(3 * len(bare) + 1):
        states = reached.pop(position, None)
        if not states:
            continue
        index, stage = divmod(position, 3)
        if index == len(bare):
            for (state, covering_states, escaped), found in states.items():
                if not escaped or (accepts_other is not None and not accepts_other[2]({state})):
                    continue
                if any(acceptor[2](held) for acceptor, held in zip(accepts_covering, covering_states)):
                    continue
                if best is None or found[0] < best[0]:
                    best = found
            continue
        char = bare[index]
        if stage == 0:
            escapable = char != "/" and not (normalized and char in _UNRESERVED_PATH_CHARS)
            moves = [(char, position + 3)] + ([("%", position + 1)] if escapable else [])
        else:
            digit = f"{ord(char):02x}"[stage - 1]
            moves = [(spelled, position + 1) for spelled in dict.fromkeys((digit.upper(), digit))]
        if budget is not None:
            budget[0] -= len(states) * len(moves) * (1 + len(accepts_covering))
            if budget[0] < 0:
                _note_unknown()
                return None, None
        for (state, covering_states, escaped), (escapes, spelling) in states.items():
            for spelled, target in moves:
                following = accepts_other[0]({state}, spelled, budget) if accepts_other is not None else {state}
                if not following:
                    continue
                next_covering = tuple(frozenset(acceptor[0](held, spelled, budget)) if held else held
                                      for acceptor, held in zip(accepts_covering, covering_states))
                opened = spelled == "%"
                entry = (escapes + opened, spelling + spelled)
                table = reached.setdefault(target, {})
                for next_state in sorted(following):
                    key = (next_state, next_covering, escaped or opened)
                    kept = table.get(key)
                    if kept is None or entry[0] < kept[0]:
                        table[key] = entry
                if len(table) > _MAX_SPELLING_STATES:
                    return None, None
        if budget is not None and budget[0] < 0:  # the regex element tests of the steps
            _note_unknown()
            return None, None
    return (True, best[1]) if best is not None else (False, None)


def _spelling_alphabet(bare: str, normalized: bool = False) -> frozenset[str]:
    """Every character a spelling of ``bare`` (:func:`_spelling_witness`) can hold: those of ``bare``, and for a
    character that can be escaped (not '/', nor, with ``normalized``, an unreserved one), '%' and the hex digits of
    its byte in either case."""
    chars = set(bare)
    for char in bare:
        if char != "/" and not (normalized and char in _UNRESERVED_PATH_CHARS):
            digits = f"{ord(char):02x}"
            chars.update("%" + digits + digits.upper())
    return frozenset(chars)


def _acceptor_may_accept_over(acceptor: Any, alphabet: frozenset[str], budget: list[int] | None = None,
                              limit: int = 256) -> bool:
    """Whether the automaton ``acceptor`` (:func:`_spelling_acceptor`) may accept some string of characters of
    ``alphabet``: False only when no set of states it reaches over them accepts (a subset construction of at most
    ``limit`` sets, spending from ``budget`` the states of each set times the letters read from it, and the regex
    element tests, as :func:`_spelling_witness` does; past either, True)."""
    step, start, accepts = acceptor
    letters = sorted(alphabet)
    first = frozenset(start)
    seen, queue = {first}, [first]
    while queue:
        states = queue.pop()
        if accepts(states):
            return True
        for letter in letters:
            following = frozenset(step(states, letter, budget))
            if following and following not in seen:
                if len(seen) >= limit:
                    return True
                seen.add(following)
                queue.append(following)
        if budget is not None:
            budget[0] -= len(letters) * max(1, len(states))
            if budget[0] < 0:
                _note_unknown()
                return True
    return False


def _covers_spellings_certainly(other: RouteSpec, guard_hosts: list[str]) -> bool:
    """Whether ``other`` certainly matches every request for the guard's hosts whose path its automaton
    (:func:`_spelling_acceptor`) accepts, so that acceptance is exact: no other conditions (headers, methods,
    runtime fractions, case folding), hosts covering the guard's, and a host-only route, an exact or prefix path
    without '?', or a translated regex in the evaluated subset without refusals."""
    if other.extra_conditions or other.methods is not None or not other.path_ok or other.case_insensitive \
            or (other.hosts is not None and not matching.hosts_cover(other.hosts, guard_hosts)):
        return False
    if other.kind == "hostonly":
        return True
    if other.path is None or other.refusals:
        return False
    if other.kind == "regex":
        return _regex_program(other.path) is not None
    return other.kind in ("exact", "prefix") and "?" not in other.path


#: Sources that evaluate the routes of the selected virtual host in order, the first match answering.
_FIRST_MATCH_PLATFORMS = frozenset({"envoy", "istio"})


def _source_surely_matches_bare(other: RouteSpec, bare: str) -> bool:
    """Whether ``other`` certainly matched every request for the bare path (no unknown or extra conditions)."""
    if other.extra_conditions or other.methods is not None or not other.path_ok or other.case_insensitive:
        return False
    if other.kind == "hostonly":
        return True
    if other.kind == "regex":
        # Only a translated pattern is evaluated, and only a proven match counts (unknown is never a match).
        return other.path is not None and not other.refusals and _regex_certainly_matches(other.path, bare)
    return other.kind in ("exact", "prefix") and other.path is not None and _source_may_match_bare(other, bare)


#: Characters read as themselves in a regex when not escaped, in every engine involved (a conservative subset).
_LITERAL_REGEX_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/-_~:@!&',;=#%")
#: Punctuation that an escape turns into the literal character itself.
_ESCAPED_LITERAL_CHARS = frozenset("/.-_~:@!$&'*+,;=?#[](){}|^")


#: Escapes two characters long that are not a literal: classes, assertions, control characters and an escaped
#: backslash. Any other escape (``\\x69``, ``\\x{..}``, ``\\p{..}``, digits, ``\\Q``...) may span more characters.
_TWO_CHARACTER_ESCAPES = frozenset("dDwWsSbBAzZGhHvVRXKnrtfae\\")


def _regex_literal_suffix(pattern: str) -> str:
    """Literal text every path a translated regex route matches must end with (routes match the whole path), or
    ``""`` when not proven: the unquantified literal characters at the end of the pattern (before an optional
    trailing ``$``), with no inline flag group but a leading ``(?i)`` (the caller folds case then) and no
    alternation that may be top-level. The pattern is read from the start, atom by atom, so an escape is never
    split; an escape whose length is not known here (a hex, octal, Unicode or quoting escape) proves nothing."""
    text = pattern[4:] if pattern.startswith("(?i)") else pattern
    if "(?" in text or util.regex_alternation_unproven(text):
        return ""
    if util.ends_with_unescaped_dollar(text):
        text = text[:-1]
    run: list[str] = []  # the literal atoms read since the last atom that is not one
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if char == "\\":
            escaped = text[index + 1:index + 2]
            if escaped in _ESCAPED_LITERAL_CHARS:
                run.append(escaped)
            elif escaped in _TWO_CHARACTER_ESCAPES:
                run = []
            else:
                return ""
            index += 2
            continue
        if char == "[":
            # A class: skip to its closing bracket (a ']' first in it is a member); the atom is not a literal.
            index += 1
            if text.startswith("^", index):
                index += 1
            if text.startswith("]", index):
                index += 1
            while index < length and text[index] != "]":
                index += 2 if text[index] == "\\" else 1
            run = []
            index += 1
            continue
        if char in _LITERAL_REGEX_CHARS:
            run.append(char)
        else:
            run = []  # a quantifier (the atom before it is optional or repeated), group, anchor or '.'
        index += 1
    return "".join(run)


class _BarePathIndex:
    """Source routes indexed once by the literal prefix a path must start with for them to match it, or, for a
    translated regex route without one, by the literal suffix it must end with (an NGINX ``~ name$`` location, for
    example, which would otherwise be a candidate for every path)."""

    def __init__(self, routes: list[tuple[int, RouteSpec]], split_regex: bool = True) -> None:
        scopes = {other.source_order_scope for _, other in routes}
        #: The order scope (``source_order_scope``) every route of this index shares (``None`` when the routes have
        #: none, or differ): with one, its candidates are one ordered list.
        self.scope: Any = next(iter(scopes)) if len(scopes) == 1 else None
        #: Whether the index holds no route at all (its candidates are no evidence of another order scope).
        self.empty = not routes
        self.always: list[tuple[int, RouteSpec]] = []
        #: Routes whose key holds a percent-escape: they may match a percent-encoded spelling of a path whatever its
        #: literal prefix (:func:`_source_may_match_spelling`), so they are candidates for every path (callers confirm).
        self.percent: list[tuple[int, RouteSpec]] = []
        self.by_prefix: dict[str, list[tuple[int, RouteSpec]]] = {}
        self.by_prefix_folded: dict[str, list[tuple[int, RouteSpec]]] = {}
        self.by_suffix: dict[str, list[tuple[int, RouteSpec]]] = {}
        self.by_suffix_folded: dict[str, list[tuple[int, RouteSpec]]] = {}
        #: The ``by_suffix`` and ``by_suffix_folded`` routes again, in radix tries of their reversed suffixes
        #: (:func:`_suffix_radix_trie`), built on the first spelling lookup (:meth:`spelling_buckets`) only.
        self._spelling_tries: tuple[dict, dict] | None = None
        #: The distinct key lengths of each table, by its id, with its size when read (:meth:`_key_lengths`).
        self._lengths: dict[int, tuple[int, list[int]]] = {}
        #: Regex routes are kept apart (the ``by_suffix`` indexes hold only regex routes), so that a lookup of the
        #: other routes alone (``regex=False``) does not traverse them.
        self.regex: _BarePathIndex | None = None
        if split_regex:
            regex_routes = [(order, other) for order, other in routes if other.kind == "regex"]
            if regex_routes:
                routes = [(order, other) for order, other in routes if other.kind != "regex"]
                self.regex = _BarePathIndex(regex_routes, split_regex=False)
        for order, other in routes:
            if not other.path_ok or other.kind == "hostonly" or other.path is None:
                self.always.append((order, other))
                continue
            if other.kind == "exact":
                key = other.path
            elif other.kind == "regex":
                key = util.regex_literal_prefix(other.path)
                # A refused route's pattern may still be in source syntax (NGINX searches it unanchored): only a
                # translated one is indexed by its suffix.
                suffix = _regex_literal_suffix(other.path) if not key and not other.refusals else ""
                if "%" in suffix:
                    self.percent.append((order, other))
                    continue
                if suffix:
                    if other.case_insensitive or other.path.startswith("(?i)"):
                        self.by_suffix_folded.setdefault(suffix.lower(), []).append((order, other))
                    else:
                        self.by_suffix.setdefault(suffix, []).append((order, other))
                    continue
            else:
                key = other.path + ("/" if other.trailing_slash else "")
                if other.prefix_semantics == "segment":
                    key = key.rstrip("/")
            if "%" in key:
                self.percent.append((order, other))
            elif other.case_insensitive:
                self.by_prefix_folded.setdefault(key.lower(), []).append((order, other))
            else:
                self.by_prefix.setdefault(key, []).append((order, other))

    def candidates(self, bare: str, regex: bool = True, before: int | None = None) -> list[tuple[int, RouteSpec]]:
        """``(source order, route)`` for routes that may match ``bare`` (a superset: callers confirm each one); with
        ``regex=False``, only the routes that are not regex routes; with ``before``, only routes earlier in source
        order (each bucket is in source order, so the rest of a bucket is not traversed)."""
        return list(self._entries(bare, regex, before))

    def iter_candidates(self, bare: str) -> Iterator[RouteSpec]:
        """The routes of ``candidates`` in no particular order, produced lazily (for an early exit)."""
        for _, other in self._entries(bare):
            yield other

    def ordered(self, bare: str) -> Iterator[tuple[int, RouteSpec]]:
        """The entries of ``candidates`` in source order, produced lazily: every bucket is in source order, so the
        merge reads each one only as far as the caller consumes the result (a route in several buckets is repeated,
        in consecutive entries)."""
        return heapq.merge(*self._buckets(bare), key=operator.itemgetter(0))

    def _entries(self, bare: str, regex: bool = True, before: int | None = None) -> Iterator[tuple[int, RouteSpec]]:
        for entries in self._buckets(bare, regex):
            if before is None:
                yield from entries
            else:
                yield from itertools.takewhile(lambda entry: entry[0] < before, entries)

    def spelling_buckets(self, bare: str) -> list[list[tuple[int, RouteSpec]]]:
        """As ``buckets``, for routes that may match ``bare`` or a percent-encoded spelling of it
        (:func:`_source_may_match_spelling`; a superset): the percent-keyed routes are in every lookup, a spelling
        starts with the same literal characters up to its first escape, and a suffix-indexed regex route is a
        candidate only when its whole literal suffix ends some spelling (:func:`_spelled_suffix_buckets`)."""
        buckets = self._buckets(bare)
        regex = self.regex
        if regex is not None and bare and (regex.by_suffix or regex.by_suffix_folded):
            if regex._spelling_tries is None:
                regex._spelling_tries = (_suffix_radix_trie(regex.by_suffix), _suffix_radix_trie(regex.by_suffix_folded))
            exact, folded = regex._spelling_tries
            if regex.by_suffix:
                buckets.extend(_spelled_suffix_buckets(exact, bare, folded=False))
            if regex.by_suffix_folded:
                if bare.isascii():
                    buckets.extend(_spelled_suffix_buckets(folded, bare, folded=True))
                else:
                    buckets.extend(regex.by_suffix_folded.values())  # see _buckets
        return buckets

    def ordered_spellings(self, bare: str) -> Iterator[tuple[int, RouteSpec]]:
        """The entries of ``spelling_buckets`` in source order, produced lazily (as ``ordered``)."""
        return heapq.merge(*self.spelling_buckets(bare), key=operator.itemgetter(0))

    def buckets(self, bare: str) -> list[list[tuple[int, RouteSpec]]]:
        """The non-empty buckets of ``candidates`` (regex routes included), each in source order (read-only)."""
        return self._buckets(bare)

    def _buckets(self, bare: str, regex: bool = True) -> list[list[tuple[int, RouteSpec]]]:
        """The non-empty index buckets that may hold routes matching ``bare``, each in source order."""
        buckets = [self.always] if self.always else []
        if self.percent:
            buckets.append(self.percent)
        if regex and self.regex is not None:
            buckets.extend(self.regex._buckets(bare))
        # Only the key lengths a table holds are looked up (in the order of the path's prefixes, then of its suffixes
        # from the longest), so a lookup costs the table's distinct key lengths, not the path's length squared.
        keys = [(self.by_prefix, bare[:length]) for length in self._key_lengths(self.by_prefix, len(bare))]
        folded = bare.lower()
        keys += [(self.by_prefix_folded, folded[:length])
                 for length in self._key_lengths(self.by_prefix_folded, len(folded))]
        if self.by_suffix:
            keys += [(self.by_suffix, bare[len(bare) - length:])
                     for length in reversed(self._key_lengths(self.by_suffix, len(bare)))]
        if self.by_suffix_folded:
            if not bare.isascii():
                # Case folding of non-ASCII text differs between engines: every case-insensitive one may match.
                buckets.extend(self.by_suffix_folded.values())
            else:
                keys += [(self.by_suffix_folded, folded[len(folded) - length:])
                         for length in reversed(self._key_lengths(self.by_suffix_folded, len(folded)))]
        buckets.extend(found for table, key in keys if (found := table.get(key)))
        return buckets

    def _key_lengths(self, table: dict[str, list[tuple[int, RouteSpec]]], limit: int) -> list[int]:
        """The distinct lengths of ``table``'s keys up to ``limit``, ascending (read once per table: the index is not
        changed after it is built)."""
        if not table:
            return []
        lengths = self._lengths.get(id(table))
        if lengths is None or lengths[0] != len(table):
            lengths = self._lengths[id(table)] = (len(table), sorted({len(key) for key in table}))
        return lengths[1][:bisect.bisect_right(lengths[1], limit)]


def _suffix_radix_trie(by_suffix: dict[str, list[tuple[int, RouteSpec]]]) -> dict:
    """A radix trie of the reversed keys of ``by_suffix``: a node is a dict from the first character of an edge to
    ``(label, child)``, where ``label`` is the edge's text (read from the end of a path) and ``child`` the node it
    leads to; a node where a key ends holds that key's routes (the ``by_suffix`` list itself, in source order) under
    ``""``. Edges are split only where keys diverge, so the nodes stay within twice the number of keys whatever their
    length."""
    root: dict = {}
    for suffix, routes in by_suffix.items():
        key, node, index = suffix[::-1], root, 0
        while index < len(key):
            edge = node.get(key[index])
            if edge is None:
                node[key[index]] = (key[index:], {"": routes})
                break
            label, child = edge
            common = 1
            while common < len(label) and index + common < len(key) and label[common] == key[index + common]:
                common += 1
            if common < len(label):
                middle = {label[common]: (label[common:], child)}
                node[key[index]] = (label[:common], middle)
                child = middle
            node, index = child, index + common
        else:
            node[""] = routes
    return root


def _spelled_suffix_buckets(trie: dict, bare: str, folded: bool) -> list[list[tuple[int, RouteSpec]]]:
    """The route lists of a reversed-suffix radix trie (:func:`_suffix_radix_trie`) whose key ends some
    percent-encoded spelling of ``bare`` (:func:`_guard_spelling_matches`: any character but '/' encoded, in either
    hex case), read backwards from its end: the routes whose whole literal suffix ends such a spelling (one ending
    inside an escape included). With ``folded`` the trie holds lowercase keys: a spelling's literal characters are
    compared in lowercase, and the hex digits of an escape, which encode the character as written (``J`` is
    ``%4A``), in lowercase too. The walk visits only trie positions on a spelling, so its work is bounded by the part
    of the trie that matches, not by the number of routes."""
    found: dict[int, list[tuple[int, RouteSpec]]] = {}

    def advance(position: tuple, char: str) -> tuple | None:
        # A position: (node, None) at a node, or (label, offset, child) inside an edge.
        if position[1] is None:
            edge = position[0].get(char)
            if edge is None:
                return None
            label, offset, child = edge[0], 0, edge[1]
        else:
            label, offset, child = position
        if label[offset] != char:
            return None
        return (child, None) if offset + 1 == len(label) else (label, offset + 1, child)

    def collect(position: tuple) -> None:
        if position[1] is None and (routes := position[0].get("")):
            found.setdefault(id(routes), routes)

    pending: list[tuple[tuple, int]] = [((trie, None), len(bare))]
    while pending:
        position, remaining = pending.pop()
        collect(position)
        if not remaining:
            continue
        char = bare[remaining - 1]
        literal = advance(position, char.lower() if folded else char)
        if literal is not None:
            pending.append((literal, remaining - 1))
        if char == "/":
            continue  # Ferrum answers an encoded '/' with 400
        high, low = f"{ord(char):02x}"
        for second in (low,) if folded else dict.fromkeys((low.upper(), low)):
            after_second = advance(position, second)
            if after_second is None:
                continue
            collect(after_second)
            for first in (high,) if folded else dict.fromkeys((high.upper(), high)):
                after_first = advance(after_second, first)
                if after_first is None:
                    continue
                collect(after_first)
                after_percent = advance(after_first, "%")
                if after_percent is not None:
                    pending.append((after_percent, remaining - 1))
    return list(found.values())


_EMPTY_BARE_PATH_INDEX = _BarePathIndex([])


class _HostScopedBarePathIndex:
    """Route indexes by exact host, by wildcard suffix and for any-host routes, plus one for all routes: a guard
    enumerates only routes whose hosts can overlap its own (:func:`matching.host_overlap`). For a wildcard guard host
    ``*.example.test`` those are any-host routes, exact hosts under ``.example.test``, wildcards under it (its own
    suffix included) and wildcards above it (``*.test``). The routes under a domain suffix are found only when a
    wildcard guard first asks (:meth:`_under`), and only for the suffixes wildcard guards can ask: a conversion
    without one builds nothing per host label."""

    def __init__(self, routes: list[tuple[int, RouteSpec]], wanted: set[str] | None = None) -> None:
        self.all = _BarePathIndex(routes)
        #: Suffixes to index on the first wildcard lookup besides this index's own wildcards' (a guard's hosts can
        #: be those of a route left out of this index).
        self._wanted = wanted or set()
        any_host: list[tuple[int, RouteSpec]] = []
        by_exact: dict[str, list[tuple[int, RouteSpec]]] = {}
        by_suffix: dict[str, list[tuple[int, RouteSpec]]] = {}
        for order, other in routes:
            if not other.hosts:
                any_host.append((order, other))  # every host ([]) or unknown hosts (None)
                continue
            for host in dict.fromkeys(other.hosts):
                if host.startswith("*."):
                    by_suffix.setdefault(host[1:], []).append((order, other))
                else:
                    by_exact.setdefault(host, []).append((order, other))
        self.any_host = _BarePathIndex(any_host)
        self.by_exact_host = {key: _BarePathIndex(items) for key, items in by_exact.items()}
        self.by_wildcard_suffix = {key: _BarePathIndex(items) for key, items in by_suffix.items()}
        self._by_exact = by_exact
        self._by_suffix = by_suffix
        #: Domain suffix ('.example.test') -> routes with an exact host under it, or a wildcard whose suffix ends
        #: with it ('*.a.example.test', and '*.example.test' itself), for the suffixes of this index's own wildcard
        #: hosts (built on the first wildcard lookup, :meth:`_under`), and for any other suffix asked, when asked.
        self._exact_under: dict[str, list[tuple[int, RouteSpec]]] | None = None
        self._wildcard_under: dict[str, list[tuple[int, RouteSpec]]] = {}
        self._under_indexes: dict[tuple[bool, str], _BarePathIndex] = {}

    def _build_under(self, wanted: set[str]) -> None:
        """Adds the routes under each suffix of ``wanted`` (not yet built) to the suffix tables: each host's own
        suffixes are sliced once and kept only where wanted."""
        assert self._exact_under is not None
        for table, source, offset in ((self._exact_under, self._by_exact, 0),
                                      (self._wildcard_under, self._by_suffix, 1)):
            for key, items in source.items():
                # An exact host's suffixes start at each of its dots; a wildcard's ('.a.example.test') at its own
                # first dot too.
                dot = 0 if offset else key.find(".")
                while dot != -1:
                    suffix = key[dot:]
                    if suffix in wanted:
                        table.setdefault(suffix, []).extend(items)
                    dot = key.find(".", dot + 1)
        for table in (self._exact_under, self._wildcard_under):
            for suffix in wanted:
                table.setdefault(suffix, [])

    def wildcard_suffixes(self) -> set[str]:
        """The suffixes (``.example.test``) of this index's wildcard hosts."""
        return set(self._by_suffix)

    def _under(self, wildcard: bool, suffix: str) -> _BarePathIndex:
        key = (wildcard, suffix)
        index = self._under_indexes.get(key)
        if index is None:
            if self._exact_under is None:
                # First wildcard lookup: the suffixes of every wildcard host of this index (a guard's own hosts are
                # usually among them), at once.
                self._exact_under = {}
                self._build_under(self.wildcard_suffixes() | self._wanted | {suffix})
            elif suffix not in self._exact_under:
                self._build_under({suffix})
            items = sorted((self._wildcard_under if wildcard else self._exact_under)[suffix],
                           key=operator.itemgetter(0))
            index = self._under_indexes[key] = _BarePathIndex(items) if items else _EMPTY_BARE_PATH_INDEX
        return index

    def indexes(self, guard_hosts: list[str]) -> list[_BarePathIndex]:
        if not guard_hosts:
            return [self.all]
        found = [self.any_host]
        for host in dict.fromkeys(guard_hosts):
            if host.startswith("*."):
                # A wildcard guard host overlaps exact hosts and wildcards under its suffix, and wildcards above it.
                suffix = host[1:]
                found.append(self._under(False, suffix))
                found.append(self._under(True, suffix))
                dot = suffix.find(".", 1)
                while dot != -1:
                    found.append(self.by_wildcard_suffix.get(suffix[dot:], _EMPTY_BARE_PATH_INDEX))
                    dot = suffix.find(".", dot + 1)
                continue
            # An exact guard host overlaps any-host routes, routes naming that host, and wildcards covering it.
            found.append(self.by_exact_host.get(host, _EMPTY_BARE_PATH_INDEX))
            dot = host.find(".")
            while dot != -1:
                found.append(self.by_wildcard_suffix.get(host[dot:], _EMPTY_BARE_PATH_INDEX))
                dot = host.find(".", dot + 1)
        return found


def _undotted_host(host: str) -> str:
    """A host as Ferrum matches it: without a dot ending it (Ferrum matches ``api.example.test.`` as
    ``api.example.test``)."""
    return host[:-1] if host.endswith(".") else host


class _VhostHostIndex:
    """The virtual hosts of one Envoy listener by exact host, by wildcard suffix, by the domain suffixes their exact
    hosts and wildcards fall under, and for any host (a catch-all or unknown hosts). Hosts are indexed as Ferrum
    matches them (a dot ending one removed), since every authority spelling of a guard's host reaches the guard.
    The domain-suffix tables are built on the first wildcard lookup, and only for the suffixes wildcard guards can
    ask for (``wanted``, the index's own wildcard suffixes, and any other suffix asked): exact hosts with many labels
    cost nothing per label otherwise."""

    def __init__(self, wanted: set[str] | None = None) -> None:
        self.every: list[str] = []
        self.any_host: list[str] = []
        #: Virtual hosts whose hosts are not known (domains this conversion cannot represent).
        self.unknown: list[str] = []
        self.by_exact: dict[str, list[str]] = {}
        self.by_suffix: dict[str, list[str]] = {}
        #: Each indexed virtual host's position in ``every`` (the order the suffix tables keep).
        self._position: dict[str, int] = {}
        #: Domain suffix ('.example.test') -> virtual hosts with an exact host under it ('a.example.test'); built on
        #: the first wildcard lookup (None before it).
        self._exact_under: dict[str, list[str]] | None = None
        #: Domain suffix -> virtual hosts with a wildcard whose suffix ends with it ('*.a.example.test', and
        #: '*.example.test' itself, for '.example.test').
        self._wildcard_under: dict[str, list[str]] = {}
        self._wanted = set(wanted or ())

    def add(self, key: str, hosts: list[str] | None, reachable: bool = True) -> None:
        """Index a virtual host by the hosts a request can select it by; one no request selects (``reachable``
        false) is not indexed."""
        if not reachable:
            return
        self._position.setdefault(key, len(self.every))
        self.every.append(key)
        self._exact_under = None  # rebuilt, with this virtual host, on the next wildcard lookup
        self._wildcard_under = {}
        if not hosts:
            self.any_host.append(key)
            if hosts is None:
                self.unknown.append(key)
            return
        for host in dict.fromkeys(_undotted_host(host) for host in hosts):
            if host.startswith("*."):
                self.by_suffix.setdefault(host[1:], []).append(key)
            else:
                self.by_exact.setdefault(host, []).append(key)

    def _build_under(self, wanted: set[str]) -> None:
        """Adds the virtual hosts under each suffix of ``wanted`` (not yet built) to the suffix tables, each once, in
        the order they were indexed (a virtual host with many hosts under the suffix is listed once): each host's own
        suffixes are sliced once and kept only where wanted."""
        assert self._exact_under is not None
        for table, source, wildcard in ((self._exact_under, self.by_exact, False),
                                        (self._wildcard_under, self.by_suffix, True)):
            found: dict[str, list[str]] = {}
            for name, keys in source.items():
                # An exact host's suffixes start at each of its dots; a wildcard's suffix ('.a.example.test') at its
                # own first dot too.
                dot = 0 if wildcard else name.find(".")
                while dot != -1:
                    suffix = name[dot:]
                    if suffix in wanted:
                        found.setdefault(suffix, []).extend(keys)
                    dot = name.find(".", dot + 1)
            for suffix in wanted:
                table[suffix] = sorted(set(found.get(suffix, ())), key=self._position.__getitem__)

    def _under(self, wildcard: bool, suffix: str) -> list[str]:
        """The virtual hosts with a wildcard (``wildcard``) or an exact host under ``suffix``."""
        if self._exact_under is None:
            self._exact_under = {}
            self._wildcard_under = {}
            self._build_under(set(self.by_suffix) | self._wanted | {suffix})
        elif suffix not in self._exact_under:
            self._build_under({suffix})
        return (self._wildcard_under if wildcard else self._exact_under)[suffix]

    def more_specific_keys(self, guard_hosts: list[str]) -> Iterator[str]:
        """The virtual hosts Envoy selects instead of a virtual host whose hosts are ``guard_hosts`` (``[]`` for a
        ``*`` catch-all) for some request for those hosts: Envoy selects an exact domain before a suffix wildcard, a
        longer suffix before a shorter one, and a catch-all last. For a catch-all every other virtual host; for a
        wildcard the exact hosts and wildcards under its suffix (an equal suffix included); for an exact host one
        listing it too; and in every case those with unknown hosts. Lazily, possibly repeated: a caller that needs
        one stops at it."""
        if not guard_hosts:
            yield from self.every
            return
        yield from self.unknown
        for host in dict.fromkeys(_undotted_host(host) for host in guard_hosts):
            if host.startswith("*."):
                yield from self._under(False, host[1:])
                yield from self._under(True, host[1:])
            else:
                yield from self.by_exact.get(host, ())

    def keys(self, guard_hosts: list[str], every: bool = False) -> list[str]:
        """The virtual hosts whose hosts can overlap ``guard_hosts`` (each once), or all of them with ``every`` or
        for a guard on any host. Only the overlapping ones are visited: an exact guard host overlaps virtual hosts
        for any host, for that host and for wildcards covering it; a wildcard guard overlaps those for any host,
        for exact hosts and wildcards under its suffix, and for wildcards covering its suffix."""
        if every or not guard_hosts:
            return self.every
        return list(dict.fromkeys(self.iter_keys(guard_hosts)))

    def iter_keys(self, guard_hosts: list[str], every: bool = False) -> Iterator[str]:
        """:meth:`keys`, lazily and possibly repeated (for a caller that stops at the first one it needs)."""
        if every or not guard_hosts:
            yield from self.every
            return
        yield from self.any_host
        for host in dict.fromkeys(_undotted_host(host) for host in guard_hosts):
            if host.startswith("*."):
                suffix = host[1:]
                yield from self._under(False, suffix)
                yield from self._under(True, suffix)
                dot = suffix.find(".", 1)
            else:
                suffix = host
                yield from self.by_exact.get(host, ())
                dot = host.find(".")
            while dot != -1:
                yield from self.by_suffix.get(suffix[dot:], ())
                dot = suffix.find(".", dot + 1)


class _BarePathLookup:
    """Per-plan lookups for bare-path decisions: one route index per source virtual host; host-scoped indexes for
    routes without one (all routes, and only those that do not answer 404); and the NGINX locations by name, with
    the names whose shared location node redirects (``auto_redirect``)."""

    def __init__(self, plan: Plan) -> None:
        # (A route the source never selects, such as a Kong route of a disabled service, is not indexed.)
        live = [(order, other) for order, other in enumerate(plan.routes)
                if not other.skip and not other.synthetic_marker and not other.source_never_selected]
        grouped: dict[str, list[tuple[int, RouteSpec]]] = {}
        for order, other in live:
            if other.source_vhost is not None:
                grouped.setdefault(other.source_vhost, []).append((order, other))
        self.by_vhost = {key: _BarePathIndex(routes) for key, routes in grouped.items()}
        #: Each indexed route's source order (its position in the plan), by identity.
        self.source_order = {id(other): order for order, other in live}
        #: The order scope (one ordered route list) shared by every route of a source virtual host, when they share one.
        self.vhost_order_scope: dict[str, str] = {}
        for key, routes in grouped.items():
            scopes = {other.source_order_scope for _, other in routes}
            if len(scopes) == 1 and None not in scopes:
                self.vhost_order_scope[key] = next(iter(scopes))
        self.by_host = _HostScopedBarePathIndex(live)
        #: Envoy only: the virtual hosts of each listener (keyed by the listener part of ``source_vhost``), indexed by
        #: their hosts, to find the other virtual hosts a request for a guard's hosts may reach.
        self.vhosts_by_listener: dict[str, _VhostHostIndex] = {}
        #: Envoy only: every route of each listener in one index, for a lookup where every virtual host can be
        #: selected (a vhost_header): one path lookup per guard, whatever the number of virtual hosts.
        self.routes_by_listener: dict[str, _BarePathIndex] = {}
        #: Envoy only: per virtual host, the first and last source order of its routes when they are contiguous in
        #: its listener's index (no other virtual host's route between them).
        self.vhost_order_range: dict[str, tuple[int, int]] = {}
        #: Envoy only: the virtual hosts of each listener that may answer before or without the routes this conversion
        #: reads (a ``require_tls`` redirect on a plaintext listener, an unread match tree), indexed the same way,
        #: with what each does, described for the report.
        self.preempting_vhosts_by_listener: dict[str, _VhostHostIndex] = {}
        self.preempting_vhost_answers: dict[str, str] = {}
        #: Envoy only: the virtual hosts that may also answer their own requests before routes (a ``require_tls``
        #: redirect on a TLS listener whose connection manager keeps a client's X-Forwarded-Proto), described.
        self.self_preempting_vhosts: dict[str, str] = {}
        if plan.platform == "envoy":
            by_listener: dict[str, list[tuple[int, RouteSpec]]] = {}
            for key, routes in grouped.items():
                first = routes[0][1]
                listener = key.rsplit("|", 2)[0]
                if first.source_vhost_unreachable:
                    # No request authority selects this virtual host: its routes answer nothing, its guards' bare
                    # path included (Envoy's own 404 for no route, unless another virtual host answers).
                    self.by_vhost[key] = _EMPTY_BARE_PATH_INDEX
                self.vhosts_by_listener.setdefault(listener, _VhostHostIndex()).add(
                    key, first.source_vhost_reachable_hosts, not first.source_vhost_unreachable)
                if not first.source_vhost_unreachable:
                    by_listener.setdefault(listener, []).extend(routes)
            # (In source order: every bucket then is, whatever the order of the virtual hosts' route lists.)
            self.routes_by_listener = {key: _BarePathIndex(sorted(routes, key=operator.itemgetter(0)))
                                       for key, routes in by_listener.items()}
            # Each virtual host's routes in its listener's index, as a range of source order when no other virtual
            # host's route lies inside it (every bucket is in source order): a listener-wide lookup for a guard skips
            # its own virtual host's entries by bisection instead of reading them.
            for routes in by_listener.values():
                runs: dict[str, list[int]] = {}
                interleaved: set[str] = set()
                previous = None
                for order, other in sorted(routes, key=operator.itemgetter(0)):
                    key = other.source_vhost
                    if key != previous and key in runs:
                        interleaved.add(key)
                    previous = key
                    bounds = runs.setdefault(key, [order, order])
                    bounds[1] = order
                for key, (low, high) in runs.items():
                    if key not in interleaved:
                        self.vhost_order_range[key] = (low, high)
            # One list per route configuration, shared by its routes: each is read once.
            read_lists: set[int] = set()
            for _, other in live:
                preempting = other.source_listener_preempting_vhosts
                if not preempting or id(preempting) in read_lists:
                    continue
                read_lists.add(id(preempting))
                for key, hosts, reachable, ref, answer, own in preempting:
                    if own:
                        self.self_preempting_vhosts[key] = f"{ref} {answer}"
                    if key not in self.preempting_vhost_answers:
                        self.preempting_vhost_answers[key] = f"{ref} {answer}"
                        listener = key.rsplit("|", 2)[0]
                        if listener not in self.preempting_vhosts_by_listener:
                            # (Asked for the wildcard suffixes of the listener's own virtual hosts: built at once.)
                            routed = self.vhosts_by_listener.get(listener)
                            self.preempting_vhosts_by_listener[listener] = _VhostHostIndex(
                                set(routed.by_suffix) if routed is not None else None)
                        self.preempting_vhosts_by_listener[listener].add(key, hosts, reachable)
        #: Routes that do not answer 404: where no precedence proves the answer, only these can change it.
        self.answering_by_host = _HostScopedBarePathIndex([item for item in live if not _answers_404(item[1])],
                                                          self.by_host.wildcard_suffixes())
        #: NGINX locations by (server, name): the exact and the prefix location of one location tree node.
        self.nginx_locations: dict[tuple[str | None, str], dict[str, RouteSpec]] = {}
        # NGINX keeps one location tree node per name: `location = /api/` and `location /api/` share it, and the node
        # redirects /api when either of them passes requests on (ngx_http_create_locations_tree).
        self.nginx_redirect_names: set[tuple[str | None, str]] = set()
        #: Every NGINX prefix or exact location name: a location named like the bare path itself is selected for it
        #: before the slash-terminated node's redirect is considered.
        self.nginx_location_names: set[tuple[str | None, str]] = set()
        #: NGINX location tree nodes with a location whose include the conversion did not read.
        self.nginx_unread_names: set[tuple[str | None, str]] = set()
        if plan.platform == "nginx":
            for _, other in live:
                if other.kind in ("exact", "prefix") and other.path:
                    name = (other.source_vhost, other.path + ("/" if other.trailing_slash else ""))
                    self.nginx_location_names.add(name)
                    self.nginx_locations.setdefault(name, {}).setdefault(other.kind, other)
                    if other.source_auto_redirect:
                        self.nginx_redirect_names.add(name)
                    if other.source_location_unread:
                        self.nginx_unread_names.add(name)
        # 'add_header ... always' sets by configuration level: locations of one level share its list object, so each
        # list is normalized once (owner kept alive so its id stays unique), and equal sets are one interned object
        # (compared and deduplicated by identity, without rehashing their entries per guard).
        self._header_sets: dict[int, tuple[list, tuple]] = {}
        self._interned_header_sets: dict[tuple, tuple] = {}

    def header_set(self, entries: list[list[str]] | None, unknown: bool) -> tuple:
        """The ``add_header ... always`` (name, value) pairs of a configuration level, or ``_UNKNOWN_HEADER_SET``;
        one object per distinct set."""
        if unknown:
            return _UNKNOWN_HEADER_SET
        if not entries:
            return ()
        hit = self._header_sets.get(id(entries))
        if hit is None:
            normalized = _always_headers(entries)
            normalized = self._interned_header_sets.setdefault(normalized, normalized)
            hit = self._header_sets[id(entries)] = (entries, normalized)
        return hit[1]

    def ordered_candidates(self, route: RouteSpec, bare: str, guard_hosts: list[str],
                           relevant: Any) -> list[RouteSpec] | None:
        """For a route whose source virtual host is one ordered list (Envoy): the relevant candidates in source order
        up to and including the first one that certainly matches ``bare``, a regex route included (later routes never
        answer it, so they are neither fetched nor evaluated: the candidates are merged in source order lazily);
        ``None`` when the virtual host is not one ordered list."""
        if route.source_vhost is None or route.source_order_scope is None \
                or self.vhost_order_scope.get(route.source_vhost) != route.source_order_scope:
            return None
        index = self.by_vhost.get(route.source_vhost, _EMPTY_BARE_PATH_INDEX)
        matches: list[RouteSpec] = []
        last = -1
        for order, other in index.ordered(bare):
            if order == last:
                continue
            last = order
            if relevant(other):
                matches.append(other)
                if _source_surely_matches_bare(other, bare):
                    break
        return matches

    def first_match_candidates(self, route: RouteSpec, bare: str, guard_hosts: list[str],
                               relevant: Any) -> list[RouteSpec]:
        """Envoy and Istio, for a route whose source virtual host is not one indexed ordered list
        (:meth:`ordered_candidates` gave ``None``; Istio's routes by host, for one): the relevant candidates for
        ``bare`` in source order, read lazily from the guard's indexes. When every route of those indexes shares the
        route's order scope, they are one ordered list: the candidates after the first one that certainly matches
        are neither fetched nor evaluated. Otherwise the order across lists is resolved over every candidate. Every
        entry read is charged to the route-check bound (past it, :class:`_RouteChecksSpent`), a repeat of a route
        from another host's index included (:func:`_charge_repeated_read`)."""
        if route.source_vhost is not None:
            indexes = [self.by_vhost.get(route.source_vhost, _EMPTY_BARE_PATH_INDEX)]
        else:
            indexes = list(self.by_host.indexes(guard_hosts))
        scope = route.source_order_scope
        one_list = scope is not None and all(index.empty or index.scope == scope for index in indexes)
        merged = heapq.merge(*(index.ordered(bare) for index in indexes), key=operator.itemgetter(0))
        found: list[RouteSpec] = []
        last = -1
        for order, other in merged:
            if order == last:
                _charge_repeated_read()  # the same route from another bucket or index
                continue
            last = order
            if one_list:
                if relevant(other):  # (charged as it is read: :func:`_bare_path_vhost_outcome`'s in_scope)
                    found.append(other)
                    if _source_surely_matches_bare(other, bare):
                        break
                continue
            if _route_checks_spent():
                raise _RouteChecksSpent
            _charge_route_check()
            found.append(other)
        if one_list:
            return found
        if scope is not None and all(other.source_order_scope == scope for other in found):
            # The candidates themselves are one ordered list (the indexes hold routes of other lists that cannot
            # match): routes after the first one that certainly matches never answer the bare path.
            matches: list[RouteSpec] = []
            for other in found:
                if relevant(other):
                    matches.append(other)
                    if _source_surely_matches_bare(other, bare):
                        break
            return matches
        return [other for other in found if relevant(other)]

    def regex_candidates_until_certain(self, route: RouteSpec, bare: str, guard_hosts: list[str],
                                       relevant: Any) -> list[RouteSpec]:
        """NGINX: the relevant regex candidates for ``bare`` in source order, up to and including the first one that
        certainly matches it. NGINX tries regex locations in source order and selects the first that matches, so later
        ones are neither fetched nor evaluated (the index buckets are merged in source order lazily)."""
        if route.source_vhost is not None:
            indexes = [self.by_vhost.get(route.source_vhost, _EMPTY_BARE_PATH_INDEX)]
        else:
            indexes = list(self.by_host.indexes(guard_hosts))
        buckets = [bucket for index in indexes if index.regex is not None for bucket in index.regex.buckets(bare)]
        found: list[RouteSpec] = []
        last = -1
        for order, other in heapq.merge(*buckets, key=operator.itemgetter(0)):
            if order == last:
                _charge_repeated_read()  # the same route from another bucket or index
                continue
            last = order
            if relevant(other):
                found.append(other)
                if _source_surely_matches_bare(other, bare):
                    break
        return found

    def candidates(self, route: RouteSpec, bare: str, guard_hosts: list[str], regex: bool = True) -> list[RouteSpec]:
        """Routes that may match ``bare`` for a guard on ``guard_hosts``, in source order (a superset); with
        ``regex=False``, only those that are not regex routes."""
        if route.source_vhost is not None:
            found = self.by_vhost.get(route.source_vhost, _EMPTY_BARE_PATH_INDEX).candidates(bare, regex)
        else:
            found = []
            for index in self.by_host.indexes(guard_hosts):
                found.extend(index.candidates(bare, regex))
        found.sort(key=lambda item: item[0])
        unique: list[RouteSpec] = []
        last = -1
        for order, other in found:
            if order != last:
                unique.append(other)
                last = order
            else:
                _charge_repeated_read()  # the same route from another index
        return unique

    def iter_candidates(self, route: RouteSpec, bare: str, guard_hosts: list[str]) -> Iterator[RouteSpec]:
        """The routes of ``candidates`` lazily, in no particular order and possibly repeated (for an early exit)."""
        if route.source_vhost is not None:
            yield from self.by_vhost.get(route.source_vhost, _EMPTY_BARE_PATH_INDEX).iter_candidates(bare)
            return
        for index in self.by_host.indexes(guard_hosts):
            yield from index.iter_candidates(bare)

    def answering_candidates(self, route: RouteSpec, bare: str, guard_hosts: list[str]) -> Iterator[RouteSpec]:
        """Routes that do not answer 404 and may match ``bare`` for a guard on ``guard_hosts``, lazily and in no
        particular order (a superset)."""
        if route.source_vhost is not None:
            for other in self.by_vhost.get(route.source_vhost, _EMPTY_BARE_PATH_INDEX).iter_candidates(bare):
                if not _answers_404(other):
                    yield other
            return
        for index in self.answering_by_host.indexes(guard_hosts):
            yield from index.iter_candidates(bare)

    def other_vhost_answer(self, route: RouteSpec, bare: str, guard_hosts: list[str],
                           port: int | None) -> str | None:
        """Envoy: what another virtual host of the guard's listener that a request for the guard's hosts may reach
        (its hosts can overlap the guard's, or, with a vhost_header, any) answers for ``bare`` otherwise than with
        Envoy's own 404, described for the report: its plaintext-to-HTTPS redirect (``require_tls``, before route
        matching), an unread match tree, or a route that may match ``bare``. Only the other virtual hosts selected
        through the listener's host indexes are traversed (by the hosts a request authority can select them by,
        compared as Ferrum matches them, a dot ending one removed), so a listener with one virtual host, or with others
        for disjoint hosts, costs nothing per guard; when every virtual host can be selected (a vhost_header), the
        listener's routes are looked up once in one index."""
        if route.source_vhost is None:
            return None
        listener = route.source_vhost.rsplit("|", 2)[0]
        by_header = route.source_vhost_by_header
        spent = (f"whether another virtual host answers {bare} is unknown: this conversion's bare-path analysis "
                 f"reached its bound of {_MAX_ROUTE_CHECKS:,} route checks")
        if _route_checks_spent():
            return spent
        # The spelling checks of the other virtual hosts' routes spend one budget per guard (past it, reported).
        budget = _spelling_budget()
        preempting = self.preempting_vhosts_by_listener.get(listener)
        if preempting is not None:
            for key in preempting.iter_keys(guard_hosts, by_header):
                if key != route.source_vhost:
                    return self.preempting_vhost_answers[key]
        if by_header or not guard_hosts:
            own = self.vhost_order_range.get(route.source_vhost)
            for bucket in self.routes_by_listener.get(listener, _EMPTY_BARE_PATH_INDEX).spelling_buckets(bare):
                # The guard's own virtual host's entries are skipped by bisection when they are contiguous (they
                # were read and discarded per guard before).
                low, high = (bisect.bisect_left(bucket, own[0], key=operator.itemgetter(0)),
                             bisect.bisect_right(bucket, own[1], key=operator.itemgetter(0))) if own else (0, 0)
                for position in itertools.chain(range(low), range(high, len(bucket))):
                    other = bucket[position][1]
                    if other.source_vhost != route.source_vhost \
                            and matching.ports_compatible(port, other.listen_port) \
                            and (answer := _other_route_answer(other, bare, budget)) is not None:
                        return answer
                    if _route_checks_spent():
                        return spent
            return None
        index = self.vhosts_by_listener.get(listener)
        if index is None:
            return None
        # One lookup in the listener's index of every virtual host's routes first: when no other virtual host has a
        # route that may match the bare path or a spelling of it, none is visited (the listener's candidates are a
        # superset of each virtual host's).
        if not any(self._has_other_vhost_entry(route, bucket)
                   for bucket in self.routes_by_listener.get(listener, _EMPTY_BARE_PATH_INDEX).spelling_buckets(bare)):
            return None
        # Lazily, each virtual host once (the first answer ends the lookup before the rest are enumerated). A key
        # yielded again (one virtual host under several of the guard's wildcard domains) or the guard's own counts
        # as a route check before it is discarded, so the traversal stays within the conversion's bound.
        visited: set[str] = set()
        for key in index.iter_keys(guard_hosts, by_header):
            if key == route.source_vhost or key in visited:
                _charge_route_check()
                if _route_checks_spent():
                    return spent
                continue
            visited.add(key)
            # Each virtual host looked up counts, whether or not it holds a candidate (a lookup costs about four
            # route checks).
            for _ in range(4):
                _charge_route_check()
            if _route_checks_spent():
                return spent
            for bucket in self.by_vhost.get(key, _EMPTY_BARE_PATH_INDEX).spelling_buckets(bare):
                for _, other in bucket:
                    if matching.ports_compatible(port, other.listen_port) \
                            and (answer := _other_route_answer(other, bare, budget)) is not None:
                        return answer
                    if _route_checks_spent():
                        return spent
        return None

    def _has_other_vhost_entry(self, route: RouteSpec, bucket: list[tuple[int, RouteSpec]]) -> bool:
        """Whether a listener index bucket holds a route of another virtual host than the guard's: its own entries
        are one contiguous range of source order when ``vhost_order_range`` records it (two bisections), else each
        entry read counts as a route check."""
        own = self.vhost_order_range.get(route.source_vhost)
        if own is not None:
            return bisect.bisect_left(bucket, own[0], key=operator.itemgetter(0)) > 0 \
                or bisect.bisect_right(bucket, own[1], key=operator.itemgetter(0)) < len(bucket)
        for _, other in bucket:
            _charge_route_check()
            if other.source_vhost != route.source_vhost:
                return True
        return False

    def more_specific_vhost_answer(self, route: RouteSpec, guard_hosts: list[str]) -> str | None:
        """Envoy: what a virtual host of the guard's listener that Envoy selects instead of the guard's own for some
        request for the guard's hosts (a more specific domain match) answers before or without the routes this
        conversion reads (its ``require_tls`` redirect, an unread match tree), described for the report. (Routes of
        such a virtual host are converted with their hosts, which Ferrum prefers to the guard's alike.)"""
        if route.source_vhost is None or route.source_vhost_by_header:
            return None
        preempting = self.preempting_vhosts_by_listener.get(route.source_vhost.rsplit("|", 2)[0])
        if preempting is None:
            return None
        for key in preempting.more_specific_keys(guard_hosts):
            if key != route.source_vhost:
                return self.preempting_vhost_answers[key]
        return None

    def nginx_redirect_location(self, vhost: str | None, name: str) -> RouteSpec | None:
        """The NGINX location whose configuration answers the node's redirect: the exact one, else the prefix one."""
        locations = self.nginx_locations.get((vhost, name), {})
        return locations.get("exact") or locations.get("prefix")


def _nginx_redirect_read(lookup: _BarePathLookup, vhost: str | None, name: str) -> bool:
    """Whether NGINX's redirect of the location tree node ``name`` and the location whose configuration answers it
    are both known from locations the conversion read: a read location of the node passes requests on (so the node
    redirects whatever an unread include of a sibling holds), and the location selected for the bare path (the exact
    one, else the prefix one) has no unread include. An include in the other location cannot change that answer."""
    if (vhost, name) not in lookup.nginx_redirect_names:
        return False
    selected = lookup.nginx_redirect_location(vhost, name)
    return selected is not None and not selected.source_location_unread


def _nginx_exact_unread(lookup: _BarePathLookup, vhost: str | None, name: str) -> RouteSpec | None:
    """The exact location ``= name`` of an NGINX location tree node when it has an include the conversion did not
    read: NGINX selects its configuration for the bare path whenever the node answers it, so that answer is unknown
    whichever location of the node is converted first."""
    exact = lookup.nginx_locations.get((vhost, name), {}).get("exact")
    return exact if exact is not None and exact.source_location_unread else None


def _answers_404(route: RouteSpec) -> bool:
    """Whether the route certainly answers 404 (a 404 termination that no other plugin can preempt)."""
    return route.termination is not None and route.termination.get("status_code") == 404 \
        and not route.termination_preemptible


def _proven_bare_path_winner(plan: Plan, route: RouteSpec, matches: list[RouteSpec], bare: str) -> RouteSpec | None:
    """The source route that certainly answered the bare path, when its precedence rules prove it; else ``None``.

    ``matches`` are the routes that may match the bare path in the route's source virtual host, in source order.
    Envoy and Istio take the first matching route of one ordered list: only provable when every candidate comes from
    the route's own list (``source_order_scope``) and the first one certainly matches. NGINX selects an exact
    location, else the longest matching prefix location, unless a regex location may match first (no ``^~``).
    """
    if plan.platform in _FIRST_MATCH_PLATFORMS:
        scope = route.source_order_scope
        if scope is None or any(other.source_order_scope != scope for other in matches):
            return None
        first = matches[0]
        return first if _source_surely_matches_bare(first, bare) else None
    if plan.platform == "nginx" and route.source_vhost is not None:
        if any(other.kind not in ("exact", "prefix", "regex") or other.path is None for other in matches):
            return None
        exacts = [other for other in matches if other.kind == "exact"]
        if exacts:
            return exacts[0] if len(exacts) == 1 else None
        prefixes = [other for other in matches if other.kind == "prefix"]
        longest = None
        if prefixes:
            lengths = sorted((len(other.path or "") + (1 if other.trailing_slash else 0), index)
                             for index, other in enumerate(prefixes))
            if len(lengths) > 1 and lengths[-1][0] == lengths[-2][0]:
                return None
            longest = prefixes[lengths[-1][1]]
            if getattr(longest, "caret", False):
                return longest
        regexes = [other for other in matches if other.kind == "regex"]
        if regexes:
            # NGINX tries regex locations in source order (``matches`` keeps it, without proven misses) and selects
            # the first one that matches. Nested locations, which it tries first under their parent, are not
            # migrated, so a candidate carrying them leaves the order unknown.
            if any("nested locations are not migrated" in other.refusals for other in matches):
                return None
            first = regexes[0]
            return first if _source_surely_matches_bare(first, bare) else None
        return longest
    return None


def _nginx_static_winner_certain(static: list[RouteSpec], bare: str) -> bool:
    """Whether NGINX certainly selects one of the static (exact or prefix) locations ``static`` for ``bare`` without
    trying regex locations: an exact location that certainly matches, or a single longest certainly matching prefix
    location with ``^~`` that no longer prefix location may outrank."""
    if any(other.kind not in ("exact", "prefix") or other.path is None for other in static):
        return False
    if any(other.kind == "exact" and _source_surely_matches_bare(other, bare) for other in static):
        return True

    def length(other: RouteSpec) -> int:
        return len(other.path or "") + (1 if other.trailing_slash else 0)

    prefixes = [other for other in static if other.kind == "prefix"]
    sure = [other for other in prefixes if _source_surely_matches_bare(other, bare)]
    if not sure:
        return False
    floor = max(length(other) for other in sure)
    longest = [other for other in sure if length(other) == floor]
    possible = [other for other in prefixes if length(other) >= floor]
    return len(longest) == 1 and len(possible) == 1 and bool(getattr(longest[0], "caret", False))


def _nginx_selectable_nested_parent(matches: list[RouteSpec], bare: str) -> RouteSpec | None:
    """A location with (unmigrated) nested locations that NGINX may select for ``bare``, else ``None``.

    An exact location (which cannot nest) ends the search. Otherwise the longest matching prefix location is
    selected, then searched for nested locations; unless it is ``^~``, regex locations are tried in source order
    until one matches, and a selected regex location is searched for nested locations too. Prefix locations
    shorter than one that certainly matches, and regex locations after one that certainly matches (or after a
    certain ``^~`` winner), are never selected."""
    def nested(other: RouteSpec) -> bool:
        return "nested locations are not migrated" in other.refusals

    if any(other.kind not in ("exact", "prefix", "regex") or other.path is None for other in matches):
        return next((other for other in matches if nested(other)), None)
    if any(other.kind == "exact" and _source_surely_matches_bare(other, bare) for other in matches):
        return None

    def length(other: RouteSpec) -> int:
        return len(other.path or "") + (1 if other.trailing_slash else 0)

    prefixes = [other for other in matches if other.kind == "prefix"]
    sure = [other for other in prefixes if _source_surely_matches_bare(other, bare)]
    floor = max((length(other) for other in sure), default=0)
    possible = [other for other in prefixes if length(other) >= floor]
    for other in possible:
        if nested(other):
            return other
    longest = [other for other in sure if length(other) == floor]
    if len(longest) == 1 and len(possible) == 1 and getattr(longest[0], "caret", False):
        return None  # a certain ^~ winner: no regex location is tried
    for other in matches:
        if other.kind != "regex":
            continue
        if nested(other):
            return other
        if _source_surely_matches_bare(other, bare):
            break
    return None


#: A bare-path decision: (kind, text, certain, winner, header_sets). Kind "redirect" (NGINX 301), "route" (another
#: answer, reported), "404" (the source's 404) or "404-exceptions" (NGINX's 404, with the requests it answers
#: otherwise in text); winner is the route proven to answer a 404, whose response the guard copies; header_sets holds,
#: for NGINX's 404, the distinct ``add_header ... always`` headers each configuration that may answer it sends.
_BareOutcome = tuple[str, str, bool, "RouteSpec | None", tuple]
_SOURCE_404: _BareOutcome = ("404", "", True, None, ())


def _bare_path_source_outcome(plan: Plan, lookup: _BarePathLookup, route: RouteSpec, bare: str,
                              guard_hosts: list[str], port: int | None,
                              exclude: tuple[RouteSpec, ...] = (), excluded_methods: frozenset[str] = frozenset(),
                              route_404_answers: bool = False) -> _BareOutcome:
    """:func:`_bare_path_vhost_outcome`, for an Envoy virtual host that Envoy may not select for every request for
    the guard's hosts (another port, a trailing dot, a vhost_header value: ``RouteSpec.source_vhost_selection``)
    also accounting for the other selections: another virtual host of the listener that may be selected for such a
    request (one whose hosts can overlap the guard's, or any with a vhost_header) can answer otherwise when it
    redirects plaintext requests to HTTPS (``require_tls``, checked before its routes) or has a route that may match
    the bare path (error); when there is none, those requests reach no route and get Envoy's own 404, which the
    guard's generic 404 matches, so only a response copied from a route of this virtual host (whatever the outcome
    kind) is not proven (error). For a virtual host with no such selection reason (a ``*`` catch-all included), a
    more specific virtual host that redirects to HTTPS or has an unread match tree can still answer requests for the
    guard's hosts first (:meth:`_BarePathLookup.more_specific_vhost_answer`; error).

    The guard's regex checks share one work scope (:class:`_GuardWork`): when one of them stops at its work bound,
    the answer it gives is unknown, which the outcome's description says."""
    scope = _GuardWork()
    token = _GUARD_WORK.set(scope)
    try:
        outcome = _bare_path_guard_outcome(plan, lookup, route, bare, guard_hosts, port, exclude, excluded_methods,
                                           route_404_answers)
    finally:
        _GUARD_WORK.reset(token)
        _charge_guard_work(scope)
    if scope.unknown and outcome[1]:
        outcome = (outcome[0], f"{outcome[1]} (whether some source routes match {bare} or a percent-encoded spelling "
                               "of it is unknown: Ferrum's evaluation of their patterns stopped at its work bound)",
                   *outcome[2:])
    return outcome


def _bare_path_guard_outcome(plan: Plan, lookup: _BarePathLookup, route: RouteSpec, bare: str,
                             guard_hosts: list[str], port: int | None, exclude: tuple[RouteSpec, ...],
                             excluded_methods: frozenset[str], route_404_answers: bool) -> _BareOutcome:
    """:func:`_bare_path_source_outcome` within the guard's work scope."""
    try:
        outcome = _bare_path_vhost_outcome(plan, lookup, route, bare, guard_hosts, port, exclude, excluded_methods,
                                           route_404_answers)
    except _RouteChecksSpent:
        # The scan of the guard's own candidates reached the bound: no further candidate was read.
        return _route_bound_outcome(bare)
    if plan.platform != "envoy":
        return outcome
    if _route_checks_spent():
        # Past the bound no other virtual host is scanned: an answer that may need them is unknown (one that already
        # names another route that may answer stays).
        if outcome[0] == "route" and not outcome[2]:
            return outcome
        return _route_bound_outcome(bare)
    if route.source_hcm_pre_route is not None:
        # Before route lookup, for every virtual host: whatever the routes answer, the request may not reach them.
        return ("route", route.source_hcm_pre_route, False, None, ())
    own = lookup.self_preempting_vhosts.get(route.source_vhost) if route.source_vhost is not None else None
    if own is not None:
        return ("route", f"Envoy's own virtual host for these hosts answers first: {own} and can answer otherwise",
                False, None, ())
    if not route.source_vhost_selection:
        # Envoy selects this virtual host for every authority its domains match, except where another one matches
        # more specifically (an exact domain over a wildcard, a longer suffix, anything over a catch-all): one of
        # those that redirects to HTTPS or has an unread match tree answers such requests otherwise.
        preempting = lookup.more_specific_vhost_answer(route, guard_hosts)
        if preempting is not None:
            return ("route", f"Envoy selects a more specific virtual host for some requests for these hosts, where "
                             f"{preempting} and can answer otherwise", False, None, ())
        return outcome
    reasons = "Envoy selects its virtual host " + "; and ".join(route.source_vhost_selection)
    other = lookup.other_vhost_answer(route, bare, guard_hosts, port)
    if other is not None:
        return ("route", f"{reasons}; such requests for these hosts can reach another virtual host, where "
                         f"{other} and can answer otherwise", False, None, ())
    if route.source_fault_abort and outcome[0] in ("404", "404-exceptions"):
        # No route matches such a request, so no route's fault configuration applies: the HCM fault filter's own
        # abort does (Envoy 1.39.1: 503 for /api with Host api.example.test:8080 or api.example.test., while the
        # virtual host's routes answer api.example.test with 404).
        return ("route", f"{reasons}; such requests for these hosts reach no virtual host, so no route matches them, "
                         "and the HCM fault filter can abort them with another status (Envoy applies its filter-level "
                         "abort to a request that matches no route)", False, None, ())
    if outcome[3] is not None:
        # A response this conversion would copy from a route of this virtual host (a proven 404, or one with
        # exceptions such as a pass-through health check):
        return ("route", f"{reasons}; such requests for these hosts reach no virtual host and get Envoy's own 404 "
                         f"for no route instead of {outcome[3].ref}'s 404 response", False, None, ())
    return outcome


def _bare_path_vhost_outcome(plan: Plan, lookup: _BarePathLookup, route: RouteSpec, bare: str,
                             guard_hosts: list[str], port: int | None,
                             exclude: tuple[RouteSpec, ...] = (), excluded_methods: frozenset[str] = frozenset(),
                             route_404_answers: bool = False) -> _BareOutcome:
    """What the source answered for the bare path of a trailing-slash prefix route, when it was not a 404.

    NGINX redirects the bare path of a location named with the trailing '/' that passes requests on (301 to the path
    with the slash), before ``return`` or access rules run, unless a location named like the bare path itself
    exists. Otherwise routes that may match the bare path on overlapping hosts and listener, in the same source
    virtual host when the source selects one first, may have served it (with any method: the guard answers every
    method). When the source's precedence proves which one answered, its answer decides (a 404 is the guard's own
    answer); otherwise any non-404 candidate is reported as a possible answer. Routes in ``exclude`` are left out
    (method-limited exact routes, when asking what answered the other methods), and so are routes that match only
    methods in ``excluded_methods`` (theirs). With ``route_404_answers``, a 404 that a source route itself sends (the
    route the source selects, or one that may match) is reported as that route's answer rather than as the source's
    404 for no route. See ``_BareOutcome``.
    """
    unread = _nginx_unread_scope(route) if plan.platform == "nginx" else ""
    if unread:
        # Server-level directives the conversion does not support or read (a rewrite, or an include, even one it
        # recognizes by name) run in the server rewrite phase, before location selection and its redirect: NGINX
        # 1.31.10 answers /api with 418 for an included `return 418` in the server. An unread http-level include
        # can hold an error_page that a server or location declaring none inherits (NGINX 1.31.10 answers /api
        # with 418 for an `error_page 301 = /replacement;` in an included mime.types).
        return "route", unread, False, None, ()
    if plan.platform == "nginx" and (route.source_vhost, bare + "/") in lookup.nginx_unread_names \
            and (route.source_vhost, bare) not in lookup.nginx_location_names \
            and not _nginx_redirect_read(lookup, route.source_vhost, bare + "/"):
        # The node named {bare}/ is considered for the request first, and an unread include in one of its locations
        # can make it redirect, answer 404 (internal) or reject the request before either.
        return ("route", f"a location named {bare}/ includes a file this conversion did not read, which can make "
                         f"NGINX redirect {bare}, answer it with 404 or answer otherwise", False, None, ())
    if plan.platform == "nginx" and (route.source_vhost, bare + "/") in lookup.nginx_redirect_names \
            and (route.source_vhost, bare) not in lookup.nginx_location_names:
        # ngx_http_core_find_static_location: a request for the location name without its trailing '/' selects an
        # auto_redirect location node before regex locations are tried, and is answered 301 in the find-config
        # phase; a location node named like the request itself is selected instead. The find-config phase first
        # answers an external request for an 'internal' selected location (the exact one of the node, else the
        # prefix one) with 404, through NGINX's special-response handler.
        selected = lookup.nginx_redirect_location(route.source_vhost, bare + "/")
        if selected is not None and selected.source_internal:
            if route_404_answers:
                return ("route", f"NGINX answers it with 404 from the internal location {selected.ref} it selects",
                        True, None, ())
            if 404 in (selected.source_error_pages or ()):
                return ("route", f"NGINX answers it with 404 because it selects the internal location {selected.ref}, "
                                 "and that location's error_page for 404 can change the response status", False, None,
                        ())
            header_set = lookup.header_set(selected.source_add_headers, selected.source_add_headers_unknown)
            return ("404", "", True, None, (header_set,) if header_set else ())
        return ("redirect", f"NGINX redirects {bare} to {bare}/ (301) for a location named {bare}/ that passes "
                            "requests on", True, None, ())
    if _route_checks_spent():
        # The indexed NGINX decisions above stay; scanning the candidate routes is what the bound stops.
        return _route_bound_outcome(bare)

    def in_scope(other: RouteSpec) -> bool:
        if _route_checks_spent():
            raise _RouteChecksSpent  # the bound is checked before each candidate is read (caught by the caller)
        if scoped(other):
            return True
        _charge_route_check()  # a candidate read and discarded counts too (one kept is charged when checked)
        return False

    def scoped(other: RouteSpec) -> bool:
        if other is route or any(other is skipped for skipped in exclude) or other.source_never_selected \
                or (route.source_vhost is not None and other.source_vhost != route.source_vhost):
            return False
        if excluded_methods and other.methods is not None and set(other.methods) <= excluded_methods:
            return False  # it matches none of the methods asked about
        # Unknown hosts (a source host pattern Ferrum cannot represent) may overlap the guard's in the source.
        return matching.ports_compatible(port, other.listen_port) \
            and (other.hosts is None or matching.hosts_overlap(guard_hosts, other.hosts))

    def relevant(other: RouteSpec) -> bool:
        return in_scope(other) and _source_may_match_bare(other, bare)

    if plan.platform not in _FIRST_MATCH_PLATFORMS and plan.platform != "nginx":
        # No precedence rule proves which route answered: any route that may match and does not answer 404 may
        # have answered it (the first one found is named); 404 routes answer as the guard does.
        for other in lookup.answering_candidates(route, bare, guard_hosts):
            if relevant(other):
                return ("route", f"another source route, {other.ref}, can match it and may have answered it", False,
                        None, ())
        responders: list[RouteSpec] = []  # distinct routes answering 404 that may match it (two are enough)
        for other in lookup.iter_candidates(route, bare, guard_hosts):
            if any(other is seen for seen in responders) or not relevant(other):
                continue
            if route_404_answers:
                return ("route", f"another source route, {other.ref}, can match it and may have answered it "
                                 "with its own 404 response", False, None, ())
            responders.append(other)
            if len(responders) > 1:
                break
        if len(responders) == 1 and _source_surely_matches_bare(responders[0], bare) \
                and matching.hosts_cover(responders[0].hosts, guard_hosts):
            # The only route that may match certainly does, on every host of the guard: its 404 response is the
            # answer, which the guard copies (Kong's own 404 for the Host spellings it matches to no route is
            # reported where the copy is confirmed).
            return ("404", "", True, responders[0], ())
        if responders:
            # Its own 404 response or the source's 404 for no route: which one is not proven, and the responses can
            # differ (the status does not).
            return ("404-exceptions", f"{responders[0].ref}, which can match it, answers with its own 404 response, "
                                      "whose body and headers can differ", True, None, ())
        return _SOURCE_404
    matches: list[RouteSpec] = []
    if plan.platform == "nginx":
        # NGINX tries regex locations only when no exact location matches and the longest matching prefix location
        # is not '^~': the static candidates are looked up first, and with such a certain static winner the regex
        # candidates are neither fetched nor evaluated.
        static = [other for other in lookup.candidates(route, bare, guard_hosts, regex=False) if relevant(other)]
        if _nginx_static_winner_certain(static, bare):
            matches = static
        else:
            # Otherwise the regex locations are tried in source order, and the first that matches is selected:
            # those after the first one that certainly matches are never selected, so they are neither fetched nor
            # evaluated (earlier ones that may match are kept).
            regexes = lookup.regex_candidates_until_certain(route, bare, guard_hosts, relevant)
            matches = sorted(static + regexes, key=lambda other: lookup.source_order[id(other)])
    elif plan.platform in _FIRST_MATCH_PLATFORMS:
        # One ordered list, in source order: routes after the first one that certainly matches never answer the bare
        # path, so they are neither fetched nor evaluated (a regex route's verdict included); across lists, every
        # candidate read counts toward the route-check bound.
        ordered = lookup.ordered_candidates(route, bare, guard_hosts, relevant)
        matches = ordered if ordered is not None else lookup.first_match_candidates(route, bare, guard_hosts, relevant)
    else:
        matches = [other for other in lookup.candidates(route, bare, guard_hosts) if relevant(other)]
    if plan.platform == "nginx":
        parent = _nginx_selectable_nested_parent(matches, bare)
        if parent is not None:
            # ngx_http_core_find_location searches the nested locations of the location it selects (the longest
            # prefix, or a matching regex) next; they are not migrated, so the location that answers is unknown.
            return ("route", f"NGINX may select a location nested in {parent.ref} for it (nested locations are not "
                             "migrated), which can answer otherwise", False, None, ())
    covered = False  # some source route certainly matches the bare path (which one may be unknown)
    if plan.platform in _FIRST_MATCH_PLATFORMS and route.source_order_scope is not None \
            and all(other.source_order_scope == route.source_order_scope for other in matches):
        # One ordered list: routes after the first one that certainly matches never answer the bare path.
        for position, other in enumerate(matches):
            if _source_surely_matches_bare(other, bare):
                del matches[position + 1:]
                covered = True
                break
    winner = _proven_bare_path_winner(plan, route, matches, bare) if matches else None
    if plan.platform == "nginx":
        # A location NGINX selects (or, without a proven selection, may select) for the bare path whose include this
        # conversion did not read can answer otherwise: a `return`, an `internal` with its error_page, a body-size
        # check.
        unread = (winner if winner.source_location_unread else None) if winner is not None \
            else next((other for other in matches if other.source_location_unread), None)
        if unread is not None:
            return ("route", f"NGINX {'selects' if winner is not None else 'may select'} {unread.ref} for it, which "
                             "includes a file this conversion did not read and can answer otherwise", False, None, ())
        # A selected location's limit_except block applies to the methods it excludes before the location's own
        # handlers run (NGINX 1.31.10: 403 for POST under `limit_except GET { deny all; }`, the location's 404 for
        # GET). An internal location answers 404 before that.
        limited = (winner if winner.source_limit_except and not winner.source_internal else None) \
            if winner is not None else next((other for other in matches
                                             if other.source_limit_except and not other.source_internal), None)
        if limited is not None:
            return ("route", f"NGINX {'selects' if winner is not None else 'may select'} {limited.ref} for it, whose "
                             "limit_except block applies to the methods it excludes and can answer them otherwise "
                             "(403 for deny all, for example)", False, None, ())
    if route_404_answers and winner is not None:
        return ("route", f"it was answered by {winner.ref}, the route the source selects for it", True, None, ())
    if route_404_answers and matches:
        return ("route", f"another source route, {matches[0].ref}, can match it and may have answered it", False,
                None, ())
    if plan.platform == "nginx" and winner is not None and winner.source_internal:
        # The find-config phase answers an external request for an 'internal' location with 404 through NGINX's
        # special-response handler before the location's own handlers (return, proxying) or its body-size check run,
        # so its configured answer never runs; its error_page for 404 applies.
        if 404 in (winner.source_error_pages or ()):
            return ("route", f"NGINX answers it with 404 because it selects the internal location {winner.ref}, and "
                             "that location's error_page for 404 can change the response status", False, None, ())
        header_set = lookup.header_set(winner.source_add_headers, winner.source_add_headers_unknown)
        return ("404", "", True, None, (header_set,) if header_set else ())
    if winner is not None:
        if not _answers_404(winner):
            if winner.termination is not None and winner.termination.get("status_code") == 404:
                # Route selection is proven, but something that runs first may answer instead (a plugin, a fault
                # abort, a protocol upgrade): conditional.
                return ("route", f"it was answered by {winner.ref}, the route the source selects for it, whose 404 "
                                 "another answer that runs first can replace (a plugin, a fault abort or a protocol "
                                 "upgrade)", False, None, ())
            return ("route", f"it was answered by {winner.ref}, the route the source selects for it", True, None, ())
    else:
        for other in matches:
            if plan.platform == "nginx" and other.source_internal:
                continue  # answers 404 if selected (its error_page for 404 is checked below)
            if not _answers_404(other):
                return ("route", f"another source route, {other.ref}, can match it and may have answered it", False,
                        None, ())
    health_checks = [pass_through for matchers, pass_through in route.source_health_checks or ()
                     if not _envoy_matchers_exclude(matchers, bare, route.source_path_normalized)] \
        if plan.platform == "envoy" else []
    if any(not pass_through for pass_through in health_checks):
        return ("route", "the HCM health_check filter can answer it before routing (its header matchers do not "
                         "exclude it)", False, None, ())
    if plan.platform == "envoy" and route.source_fault_abort and winner is None and not covered:
        # When some route certainly matches (selected or not), the matching route's effective fault configuration
        # decides, which each candidate's own 404 check covers; the filter-level abort applies only with no route.
        return ("route", "the HCM fault filter can abort it with another status before the 404 (Envoy applies its "
                         "filter-level abort to a request that matches no route)", False, None, ())
    spelling_scan: tuple[str | None, bool, str | None] | None = None
    if plan.platform == "envoy" and route.source_fault_abort and bare.strip("/") \
            and _spellings_reach_routing(route, bare) \
            and not (covered and _source_surely_matches_bare_spellings(matches[-1], bare)):
        # The guard also receives the percent-encoded spellings of the bare path, which Envoy matches as received
        # (unless its path normalization decodes them): unless the routes prove that every spelling matches some
        # route (the one that certainly matches the bare path, or a later one that certainly matches every
        # spelling), a spelling can match no route, and the filter-level abort applies to it.
        spelling_scan = _envoy_spelling_scan(lookup, route, bare, guard_hosts, in_scope, need_routed_all=True)
        if not spelling_scan[1]:
            example = spelling_scan[2]
            return ("route", f"the HCM fault filter can abort a request that writes {bare} with percent-escapes"
                             f"{f' (such as {example!r})' if example else ''} with another status before the 404: "
                             "Envoy matches its routes against the path as received, so such a request"
                             f"{' (which no route read certainly matches)' if example else ''} can match no route, "
                             "and Envoy applies its filter-level abort to a request that matches no route, while "
                             f"Ferrum decodes the path to {bare} before routing", False, None, ())
    if plan.platform == "envoy" and route.source_local_reply:
        return ("route", "Envoy's HCM local_reply_config can rewrite the 404 it sends for it (status, body or "
                         "headers)", False, None, ())
    exceptions: list[str] = []
    if plan.platform in ("envoy", "istio") and winner is None and _spellings_reach_routing(route, bare):
        # (With a proven winner, the spellings are reported where the guard is added: warning
        # trailing-slash-bare-path-spelling.)
        spelled = (spelling_scan if spelling_scan is not None
                   else _envoy_spelling_scan(lookup, route, bare, guard_hosts, in_scope))[0]
        if spelled is not None:
            exceptions.append(spelled)
    if health_checks:
        exceptions.append("the HCM health_check filter (pass-through mode) answers it with 503 while Envoy's health "
                          "check is failed (draining, for example after POST /healthcheck/fail)")
    if plan.platform == "nginx":
        # NGINX applies the selected location's error_page to its 404 (the server's when no location matches). One
        # with '=' or a redirect target answers with another status, and a local handler can raise another error,
        # so no error_page for 404 is known to keep the 404.
        for other in [winner] if winner is not None else matches:
            if other.source_rewrite_preempts and not other.source_internal:  # internal: 404 before the rewrites
                return ("route", f"{other.ref} runs an 'if' block, a rewrite or a 'break' before its return, which can "
                                 "answer it with another status or hand it to the content handler (the conversion does "
                                 "not support them)", False, None, ())
            # error_page applies to a 404 from NGINX's special-response handler; a 'return 404 "text"' is sent as
            # it is (ngx_http_script_return_code).
            if 404 in (other.source_error_pages or ()) and (other.source_special_response or other.source_internal):
                return ("route", f"NGINX applies the error_page for 404 of {other.ref} to it, which can change the "
                                 "response status", False, None, ())
        no_location = winner is None and not any(
            other.kind in ("exact", "prefix", "regex") and _source_surely_matches_bare(other, bare)
            for other in matches)
        if no_location and 404 in (route.source_server_error_pages or ()):
            return ("route", "NGINX applies this server's error_page for 404 to it when no location matches it, "
                             "which can change the response status", False, None, ())
        # NGINX checks a declared Content-Length against client_max_body_size when it selects the location (the
        # server's configuration when none matches); the error_page for 413 there answers instead.
        limited = [other for other in ([winner] if winner is not None else matches) if other.source_body_limit]
        if no_location and route.source_server_body_limit:
            limited.append(None)
        for other in limited:
            pages = route.source_server_error_pages if other is None else other.source_error_pages
            if 413 in (pages or ()):
                where = "this server" if other is None else other.ref
                return ("route", f"NGINX applies the error_page for 413 of {where} to a request whose Content-Length "
                                 "exceeds its client_max_body_size, which can answer it with another status",
                        False, None, ())
        if no_location:
            # NGINX's own answers to a request no location matches (limit_req's status, the static handler's 301 for a
            # directory and 405 for other methods) go through the server's error_page for that status.
            statuses = {301, 405}
            if route.source_server_rate_limit:
                statuses.add(route.source_server_rate_limit_status)
            pages = set(route.source_server_error_pages or ())
            replaced = sorted(pages & statuses) if 0 not in statuses else sorted(pages)
            if replaced:
                return ("route", "when no location matches it, NGINX applies this server's error_page for "
                                 f"{', '.join(str(code) for code in replaced[:10])} to its own answers (limit_req's "
                                 "status, the static handler's 301 or 405), which can answer it with another status",
                        False, None, ())
        if no_location and route.source_server_access_control:
            return ("route", "when no location matches it, NGINX applies this server's access rules (allow/deny or "
                             "auth_basic) to it, which can answer 403 or 401", False, None, ())
        exceptions = _nginx_404_exceptions(route, winner, matches, no_location)
        # NGINX sends 'add_header ... always' entries with its 404 (other entries only with 2xx/3xx responses).
        responders = [lookup.header_set(other.source_add_headers, other.source_add_headers_unknown)
                      for other in ([winner] if winner is not None else matches)]
        if no_location:
            responders.append(lookup.header_set(route.source_server_add_headers,
                                                route.source_server_add_headers_unknown))
        # (Interned sets: equal sets are one object, deduplicated by identity.)
        header_sets = tuple({id(entries): entries for entries in responders}.values())
        if header_sets == ((),):
            header_sets = ()
        return ("404-exceptions" if exceptions else "404", exceptions, True, winner, header_sets)
    if plan.platform in _FIRST_MATCH_PLATFORMS and (winner is not None or matches):
        # Once Envoy selects a route, its HTTP connection manager answers an upgrade request (an Upgrade header, such
        # as a WebSocket handshake, or CONNECT) whose upgrade the route does not accept with 403 before any filter
        # runs, and a direct-response route accepts only the upgrade types the connection manager's upgrade_configs
        # enable (Envoy 1.39.1: 403 for a WebSocket upgrade to a direct-response 404 route, its 404 for a plain GET
        # and for that upgrade once WebSocket upgrades are enabled; a request no route matches gets the router's
        # 404 either way). Ferrum's exact route answers such a request with the 404 too.
        selected = winner.ref if winner is not None else (
            matches[0].ref if len(matches) == 1 else f"{matches[0].ref} or another route that can match it")
        exceptions.append(f"an upgrade request (an Upgrade header, such as a WebSocket handshake) that {selected} "
                          "matches gets 403 from Envoy's HTTP connection manager instead when the connection "
                          "manager's upgrade_configs do not enable its upgrade type")
    if winner is None:
        # Every route that may match answers 404, but which one (or the source's 404 for no route) is not proven:
        # one with its own body or headers can send a response the guard cannot copy (the status is the same).
        for other in matches:
            termination = other.termination or {}
            # (The source can also send headers the translated termination lacks, such as Envoy's
            # response_headers_to_add or Istio's response header operations: source_response_note.)
            if termination.get("body") or termination.get("headers") or termination.get("message") \
                    or other.source_response_note:
                exceptions.append(f"{other.ref}, which can match it, answers with its own 404 response, whose body "
                                  "and headers can differ")
                break
    if exceptions:
        return ("404-exceptions", "; and ".join(exceptions), True, winner, ())
    return ("404", "", True, winner, ())


def _other_route_answer(other: RouteSpec, bare: str, budget: list[int] | None = None) -> str | None:
    """Envoy: how a route of another virtual host may answer a request for ``bare`` (or for a percent-encoded spelling
    of it, which Envoy matches as received), described for the report; ``None`` when it matches neither. The spelling
    checks spend from ``budget`` (past it, a spelling may match: reported)."""
    if _source_may_match_bare(other, bare):
        return f"{other.ref} can match it"
    if _spellings_reach_routing(other, bare) and _source_may_match_spelling(other, bare, budget):
        reaches, example = _spelling_witness(other, bare, normalized=other.source_path_normalized, budget=budget)
        if reaches is False:
            return None
        return f"{other.ref} can match a percent-encoded spelling of it{f' ({example!r})' if example else ''}"
    return None


#: Characters RFC 3986 calls unreserved (ASCII letters, digits and ``-._~``): Envoy's ``normalize_path`` decodes their
#: percent-escapes before routing.
_UNRESERVED_PATH_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _spellings_reach_routing(route: RouteSpec, bare: str) -> bool:
    """Envoy: whether a percent-encoded spelling of ``bare`` (:func:`_guard_spelling_matches`, '/' never encoded)
    can reach route matching as written. Not when the route's HTTP connection manager sets ``normalize_path``
    (``source_path_normalized``) and every other character of ``bare`` is unreserved: Envoy decodes those escapes
    before routing, so every spelling is routed as ``bare`` itself (Envoy 1.39.1: ``/ap%69`` and ``/%61pi`` answered
    as ``/api``)."""
    return not (route.source_path_normalized
                and all(char in _UNRESERVED_PATH_CHARS for char in bare if char != "/"))


def _answers_like_no_route(other: RouteSpec) -> bool:
    """Envoy: whether ``other`` answers every request it matches as the guard's generic 404 answers it: a 404 that
    nothing can preempt (no effective fault abort, for one), without a body, headers or a message of its own, and
    without a source response the translation lacks."""
    termination = other.termination or {}
    return _answers_404(other) and not (termination.get("body") or termination.get("headers")
                                         or termination.get("message") or other.source_response_note)


def _envoy_spelling_scan(lookup: _BarePathLookup, route: RouteSpec, bare: str, guard_hosts: list[str],
                         in_scope: Any, need_routed_all: bool = False) -> tuple[str | None, bool, str | None]:
    """Envoy: ``(exception, routed_all, unrouted_example)`` for the requests the exact route added for ``bare``
    receives written with percent-escapes (:func:`_guard_spelling_matches`; with the HCM's ``normalize_path``, only
    the characters that are not unreserved, :func:`_spelling_witness`). ``exception`` describes how such a request
    can get another answer from the source than ``bare``, for the report (``None`` when it cannot); ``routed_all``
    is whether every such request is proven to match some route (so the HCM filter-level fault abort, which applies
    to a request that matches no route, never applies to one); ``unrouted_example`` is, when not, a spelling no route
    read certainly matches (``None`` when unknown, or when the scan stopped at its bound before the later routes).

    Envoy matches its routes against the path as received, so such a request can match a route in scope for the
    guard (its virtual host, hosts, port and methods: ``in_scope``) that does not match ``bare`` itself
    (:func:`_source_may_match_spelling`), and is not matched by every route that matches ``bare``. The routes are read
    in source order, lazily, up to the first one that certainly matches ``bare`` (in one ordered list, later routes
    never answer ``bare``), then after it. The routes read that certainly match the spellings they match
    (:func:`_covers_spellings_certainly`) are collected: a spelling reaches a later route only when none of them
    matches it (in one ordered list), and once together they match every spelling, no later route answers one and
    every spelling is routed (``routed_all``). A route that answers as no route does (:func:`_answers_like_no_route`)
    is not reported for its answer, but counts towards ``routed_all``, and an upgrade request it can match gets 403
    from Envoy's connection manager once it is selected (unless the connection manager's upgrade_configs enable the
    upgrade type), while a request no route matches gets the router's 404: that is reported when no other answer is. At most ``_MAX_SPELLED_SCAN`` later entries are read per
    guard; past them, a later route is assumed (reported, conservative). With ``need_routed_all`` the scan goes on
    after an exception, to decide ``routed_all``."""
    ordered = route.source_vhost is not None and route.source_order_scope is not None \
        and lookup.vhost_order_scope.get(route.source_vhost) == route.source_order_scope
    normalized = route.source_path_normalized
    if route.source_vhost is not None:
        indexes = [lookup.by_vhost.get(route.source_vhost, _EMPTY_BARE_PATH_INDEX)]
    else:
        indexes = list(lookup.by_host.indexes(guard_hosts))
    entries = heapq.merge(*(index.ordered_spellings(bare) for index in indexes), key=operator.itemgetter(0))
    why = ("because Envoy matches its routes against the path as received (or as its own path normalization settings "
           f"leave it), while Ferrum decodes the path to {bare} before routing and answers it as it answers {bare}")
    exception: str | None = None
    upgrade: str | None = None  # an upgrade request's 403 from a route that answers like no route (reported last)
    last = -1
    covering: RouteSpec | None = None  # the first route that certainly matches bare (ordered list only)
    coverers: list[RouteSpec] = []  # the routes read that certainly match the spellings they match
    read_after = 0
    # The automaton transitions the spelling checks of this guard may still spend, all together: past them, each
    # answer is unknown (a later route may answer a spelling; not every spelling is proven routed).
    budget = _spelling_budget()

    def all_routed() -> bool:
        return _spelling_witness(None, bare, coverers, normalized, budget)[0] is False

    # The joint check that ends the scan early runs when the collected routes reach 1, 2, 4, 8... (each run reads
    # every spelling against all of them; the scan's last answer runs it once more, so a proof is never lost).
    next_joint_check = [1]

    def all_routed_now() -> bool:
        if len(coverers) < next_joint_check[0]:
            return False
        next_joint_check[0] = 2 * len(coverers)
        return all_routed()

    alphabet = _spelling_alphabet(bare, normalized)

    def upgrade_note(other: RouteSpec, example: str | None) -> str:
        # Envoy 1.39.1 (normalize_path false): a WebSocket handshake to /ap%69 that selects a bodyless direct 404
        # route gets 403, and one that matches no route the router's 404; Ferrum Edge v1.0.1 answers 404 to both.
        return (f"an upgrade request (an Upgrade header, such as a WebSocket handshake) that writes {bare} with "
                f"percent-escapes{f' (such as {example!r})' if example else ''} can match {other.ref}, which answers "
                "other requests as no route does, and get 403 from Envoy's HTTP connection manager instead when the "
                f"connection manager's upgrade_configs do not enable its upgrade type, {why}")

    def adds_coverage(other: RouteSpec) -> bool:
        # A route that certainly matches the spellings it matches covers some only when it may match one: one that
        # needs a character no spelling has (such as `^/.*[A0][X].*$`) is not collected, so the joint checks do not
        # carry it. Its mandatory literals are checked first (no automaton is built for a regex they rule out).
        if other.kind == "regex" and other.path is not None:
            needs = _regex_needs(other.path)
            if needs is not None and not needs.admits_spellings(bare):
                return False  # its mandatory literals rule out every spelling (no evaluation)
        if not _covers_spellings_certainly(other, guard_hosts):
            return False
        acceptor = _spelling_acceptor(other)
        return acceptor is None or _acceptor_may_accept_over(acceptor, alphabet, budget)

    for order, other in entries:
        if order == last:
            _charge_repeated_read()  # the same route from another bucket or index
            continue
        last = order
        if exception is not None and not need_routed_all:
            return exception, False, None  # (not None here)
        if covering is not None:
            read_after += 1
            if read_after > _MAX_SPELLED_SCAN:
                if exception is None:
                    routed, example = _spelling_witness(None, bare, coverers, normalized, budget)
                    if routed is False:
                        return upgrade, True, None  # the routes read already match every spelling
                    exception = (f"a request that writes {bare} with percent-escapes"
                                 f"{f' (such as {example!r})' if example else ''} is not matched by {covering.ref}, "
                                 f"which matches {bare} itself, nor by the routes read after it, and may reach one of "
                                 f"the later routes (more than {_MAX_SPELLED_SCAN} of them, not all checked) and get "
                                 f"another answer there, {why}")
                return exception, False, None  # (not None here)
            if not in_scope(other):
                continue
            like_no_route = _answers_like_no_route(other)
            if exception is None and not (like_no_route and upgrade is not None) \
                    and _source_may_match_spelling(other, bare, budget):
                # Only a spelling the routes before it do not certainly match reaches a later route.
                reaches, example = _spelling_witness(other, bare, coverers, normalized, budget)
                if reaches is not False and like_no_route:
                    upgrade = upgrade_note(other, example)
                elif reaches is not False:
                    exception = (f"a request that writes {bare} with percent-escapes"
                                 f"{f' (such as {example!r})' if example else ''} is not matched by {covering.ref}, "
                                 f"which matches {bare} itself, and can match {other.ref} and get that route's "
                                 f"answer, {why}")
            if adds_coverage(other):
                coverers.append(other)
                if all_routed_now():
                    return exception or upgrade, True, None
            continue
        if not in_scope(other):
            continue
        if ordered and _source_surely_matches_bare(other, bare):
            coverers.append(other)
            if _source_surely_matches_bare_spellings(other, bare) or all_routed():
                return exception or upgrade, True, None
            covering = other
            continue
        like_no_route = _answers_like_no_route(other)
        if exception is None and not (like_no_route and upgrade is not None) \
                and not _source_may_match_bare(other, bare) and _source_may_match_spelling(other, bare, budget):
            reaches, example = _spelling_witness(other, bare, coverers if ordered else None, normalized, budget)
            if reaches is not False and like_no_route:
                upgrade = upgrade_note(other, example)
            elif reaches is not False:
                exception = (f"a request that writes {bare} with percent-escapes"
                             f"{f' (such as {example!r})' if example else ''} can match {other.ref}, which does not "
                             f"match {bare} itself, and get that route's answer, {why}")
        if adds_coverage(other):
            # (Without one ordered list, which route answers a spelling is not proven, so every route that may match
            # one is still read; a spelling it matches is routed all the same.)
            coverers.append(other)
            if ordered and all_routed_now():
                return exception or upgrade, True, None
    if exception is not None and not need_routed_all:
        return exception, False, None
    reaches, example = _spelling_witness(None, bare, coverers, normalized, budget)
    return exception or upgrade, reaches is False, example if reaches else None


#: Entries read after the first route that certainly matches a bare path, looking for a later route a percent-encoded
#: spelling of it can reach (:func:`_envoy_spelling_scan`).
_MAX_SPELLED_SCAN = 64
#: Product automaton transitions the spelling checks of one guard may spend together (:func:`_envoy_spelling_scan`,
#: :func:`_spelling_witness`); past them, each answer is unknown (conservative).
_MAX_SPELLING_WORK = 100_000


def _trailing_dot_example(hosts: list[str]) -> str:
    """A host of ``hosts`` written with a trailing dot, for the report (a wildcard label spelled ``a``)."""
    host = hosts[0] if hosts else "example.test"
    if host.startswith("*"):
        host = "a" + host[1:]
    elif host.endswith("*"):
        host = host[:-1] + "a"
    return host + "."


def _guard_spelling_matches(value: str, bare: str, prefix: bool, fold: bool = False, normalized: bool = False) -> bool:
    """Whether some request path (query included) that the exact route added for ``bare`` receives equals ``value``
    (or, with ``prefix``, starts with it). Ferrum decodes percent-escapes before routing, so that route receives
    ``bare`` with any of its characters percent-encoded (either hex case: Ferrum Edge v1.0.1 sends ``/ap%69`` and
    ``/%61pi`` to the exact route for ``/api``), optionally followed by '?' and a query; it answers a dot or empty
    segment, an encoded '/' and a double encoding with 400 itself, so a '/' is never encoded. With ``fold``, ``value``
    is compared as a case-insensitive source compares it (a literal character in either case; an escape stands for
    the character of ``bare`` it decodes to). With ``normalized`` (Envoy's ``normalize_path``, applied before its
    HTTP filters see the path), ``value`` is compared with the paths as normalized: an unreserved character is never
    escaped there, while the escape of another keeps its hex case. A ``bare`` this check does not spell (non-ASCII,
    or with '%' or '?') may match anything."""
    if not bare.isascii() or "%" in bare or "?" in bare:
        return True
    index = 0
    for char in bare:
        if index == len(value):
            return prefix  # a prefix that ends inside the path
        if value[index] == char or (fold and value[index].lower() == char.lower()):
            index += 1
            continue
        if char == "/":
            return False  # Ferrum answers an encoded '/' with 400
        if normalized and char in _UNRESERVED_PATH_CHARS:
            return False  # decoded by the normalization
        escape = f"%{ord(char):02x}"
        part = value[index:index + 3]
        if part.lower() != escape[:len(part)]:
            return False
        if len(part) < 3:
            return prefix  # a prefix that ends inside the escape
        index += 3
    rest = value[index:]
    return rest == "" or rest.startswith("?")


def _envoy_matchers_exclude(matchers: list, bare: str, normalized: bool = False) -> bool:
    """Whether Envoy header matchers (all must match) certainly exclude every request for ``bare``: one of them is a
    non-inverted ``:path`` exact or prefix match that no request path the exact route added for ``bare`` receives
    satisfies (:func:`_guard_spelling_matches`: ``bare`` with characters percent-encoded, and with a query; with
    ``normalized``, the HCM's ``normalize_path``, as that normalization leaves the path the filter reads)."""
    for matcher in matchers:
        if not isinstance(matcher, dict) or matcher.get("name") != ":path" or matcher.get("invert_match"):
            continue
        string_match = matcher.get("string_match")
        if isinstance(string_match, dict):
            if string_match.get("ignore_case"):
                continue
            exact, prefix = string_match.get("exact"), string_match.get("prefix")
        else:
            exact, prefix = matcher.get("exact_match"), matcher.get("prefix_match")
            if exact == "":
                # Envoy reads an empty legacy exact_match as a presence match (header_utility.h): every request
                # has a :path, so it excludes nothing.
                exact = None
        if isinstance(exact, str) and not _guard_spelling_matches(exact, bare, prefix=False, normalized=normalized):
            return True
        if isinstance(prefix, str) and not _guard_spelling_matches(prefix, bare, prefix=True, normalized=normalized):
            return True
    return False


def _format_bytes(size: int) -> str:
    for unit, factor in (("m", 1024 * 1024), ("k", 1024)):
        if size % factor == 0:
            return f"{size // factor}{unit}"
    return str(size)


def _nginx_404_exceptions(route: RouteSpec, winner: RouteSpec | None, matches: list[RouteSpec],
                          no_location: bool) -> str:
    """The requests NGINX answers otherwise when it answers the bare path with 404: a body over the answering
    configuration's client_max_body_size (413, checked when the location is selected), and, when no location may
    match, the implicit static handler (a file of that name under the document root, a 301 to the path with '/' for
    a directory of that name; 405 for methods other than
    GET, HEAD and POST). Returns the text, empty when there are none."""
    responders = [winner] if winner is not None else matches
    limits = {other.source_body_limit for other in responders if other.source_body_limit is not None}
    if no_location and route.source_server_body_limit is not None:
        limits.add(route.source_server_body_limit)
    parts = []
    if limits - {0}:
        sizes = ", ".join(_format_bytes(size) for size in sorted(limits - {0}))
        parts.append(f"NGINX checks client_max_body_size ({sizes}) before answering, so a request whose "
                     "Content-Length exceeds it gets 413 there (a chunked body is not checked at that point)")
    if no_location and route.source_server_rate_limit:
        status = route.source_server_rate_limit_status
        parts.append("when no location matches it, NGINX applies this server's limit_req to it, so a request over "
                     f"the rate gets {status if status else 'the limit_req_status'} there")
    if no_location:
        parts.append("when no location matches it, NGINX's implicit static handler answers it: it serves a file of "
                     "that name under the server's document root if one exists, redirects (301) to the path with "
                     "'/' if a directory of that name exists there, and answers methods other than "
                     "GET, HEAD and POST with 405")
    return "; ".join(parts)


#: Stands for a header set NGINX's add_header_inherit (not migrated) decides: nothing is copied.
_UNKNOWN_HEADER_SET = (("\x00add_header_inherit", ""),)
_UNKNOWN_HEADERS_NOTE = ("the add_header headers (add_header_inherit, which is not migrated, decides which ones NGINX "
                         "sends)")
#: Most header labels listed in one bare-path caveat; the rest are counted.
_MAX_LISTED_HEADERS = 10


#: Longest rendering of one listed header entry (its label and the reason it is not sent).
_MAX_LISTED_ENTRY = 100


def _listed(labels: list[str] | tuple[str, ...]) -> str:
    """A bounded, comma-separated rendering of header labels for a caveat: at most ``_MAX_LISTED_HEADERS`` entries
    of at most ``_MAX_LISTED_ENTRY`` characters each (a reason can repeat an input name), the rest counted."""
    shown = [label if len(label) <= _MAX_LISTED_ENTRY else label[:_MAX_LISTED_ENTRY - 3] + "..."
             for label in labels[:_MAX_LISTED_HEADERS]]
    if len(labels) <= _MAX_LISTED_HEADERS:
        return ", ".join(shown)
    return ", ".join(shown) + f" and {len(labels) - _MAX_LISTED_HEADERS} more"


def _termination_size(termination: dict) -> int:
    return len(json.dumps(termination, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


class _HeaderAdder:
    """Adds static headers to a termination response one at a time, validating each header alone and tracking the
    serialized size incrementally (instead of revalidating the whole response per header)."""

    def __init__(self, termination: dict, headers: dict[str, str]) -> None:
        self.headers = headers
        self.size = _termination_size({**termination, "headers": headers})

    def problem(self, name: str, value: str) -> str | None:
        if len(self.headers) >= 32:
            return "not representable on a Ferrum termination response"
        if validate_termination_config({"status_code": 200, "headers": {name: value}}):
            return "not representable on a Ferrum termination response"
        # Upper bound of the entry's serialized size (the separating comma counted even for the first entry).
        delta = _termination_size({name: value}) - 1
        if self.size + delta > MAX_PLUGIN_CONFIG_BYTES:
            return "not representable on a Ferrum termination response"
        return None

    def add(self, name: str, value: str) -> None:
        self.headers[name] = value
        self.size += _termination_size({name: value}) - 1


def _report_unread_bare_conflict(route: RouteSpec, bare: str, report: Report) -> None:
    report.error("trailing-slash-bare-path", route.ref,
                 f"This location includes a file the conversion did not read, which can make NGINX redirect the bare "
                 f"path {bare} or answer it otherwise; another exact route for {bare} in the output answers it "
                 "instead, so its answer may differ.",
                 f"Inline the include (or add an explicit location for {bare}) and convert again.")


def _always_headers(entries: list[list[str]] | None) -> tuple:
    """The ``add_header ... always`` entries of an NGINX configuration level, as (name, value) pairs."""
    return tuple((entry[0], entry[1]) for entry in entries or ()
                 if len(entry) >= 3 and entry[2] == "always")


def _nginx_404_guard_headers(response: dict, header_sets: tuple) -> tuple[dict, list[str]]:
    """Add the ``add_header ... always`` headers NGINX sends with its bare-path 404 to the guard's response.

    With one candidate set, its static headers are added (an empty value adds no header, as in NGINX); the labels of
    headers that cannot be sent are returned. With several sets (which location answers is not proven), none are
    added and every header name is returned."""
    if _UNKNOWN_HEADER_SET in header_sets:
        return response, [_UNKNOWN_HEADERS_NOTE]
    if len(header_sets) > 1:
        names = sorted({safe_label(name, 40) for entries in header_sets for name, _value in entries})
        return response, [f"{name} (sent only by some of the locations that may answer it)" for name in names]
    if not header_sets:
        return response, []
    result = copy.deepcopy(response)
    headers: dict[str, str] = dict(result.get("headers") or {})
    adder = _HeaderAdder(result, headers)
    dropped: list[str] = []
    for name, value in header_sets[0]:
        label = safe_label(name, 40)
        if "$" in value:
            dropped.append(f"{label} (uses variables)")
            continue
        if value == "":
            continue
        rule, problem = response_header_rule("update", name, value)
        if rule is None:
            dropped.append(f"{label} ({problem})")  # the problem names the header, never its value
            continue
        lower = name.lower()
        if lower in headers:
            dropped.append(f"{label} (sent more than once)")
            continue
        problem = adder.problem(lower, value)
        if problem:
            dropped.append(f"{label} ({problem})")
            continue
        adder.add(lower, value)
    if headers:
        result["headers"] = headers
    if validate_termination_config(result):  # safety net; the per-header checks keep it valid
        return response, [f"{safe_label(name, 40)} (not representable on a Ferrum termination response)"
                          for name, _value in header_sets[0]]
    return result, dropped


def _nginx_redirect_header_plan(source: RouteSpec) -> tuple[list[tuple[str, str, str]], list[str]]:
    """The static ``add_header`` entries in effect for the redirecting location that the synthesized NGINX bare-path
    301 can send whatever its ``Location`` (NGINX sends them with a 301 even without ``always``), as (lower-case
    name, value, label) in order, and the labels of the configured headers that cannot be sent at all. Whether each
    eligible header fits next to a given ``Location`` is decided by ``_fit_nginx_redirect_headers``."""
    if source.source_add_headers_unknown:
        return [], [_UNKNOWN_HEADERS_NOTE]
    eligible: list[tuple[str, str, str]] = []
    dropped: list[str] = []
    names = {"location"}
    for entry in source.source_add_headers or ():
        label = safe_label(entry[0] if entry else "", 40)
        if len(entry) < 2 or "$" in entry[1]:
            dropped.append(f"{label} (uses variables)")
            continue
        name, value = entry[0], entry[1]
        if value == "":
            continue  # NGINX adds no header for an empty value
        rule, problem = response_header_rule("update", name, value)
        if rule is None:
            dropped.append(f"{label} ({problem})")
            continue
        lower = name.lower()
        if lower in names:
            dropped.append(f"{label} (sent more than once, or replacing the redirect's Location)")
            continue
        if validate_termination_config({"status_code": 200, "headers": {lower: value}}):
            dropped.append(f"{label} (not representable on a Ferrum termination response)")
            continue
        names.add(lower)
        eligible.append((lower, value, label))
    return eligible, dropped


def _fit_nginx_redirect_headers(location: str, eligible: list[tuple[str, str, str]]) -> tuple[dict[str, str], list[str]]:
    """The eligible headers that fit on the 301 next to ``location`` (in order, each added while the response stays
    within Ferrum's limits), without the ``Location`` itself, and the labels of those that do not fit."""
    headers = {"location": location}
    adder = _HeaderAdder({"status_code": 301, "body": ""}, headers)
    dropped: list[str] = []
    for lower, value, label in eligible:
        if adder.problem(lower, value):
            dropped.append(f"{label} (not representable on a Ferrum termination response)")
        else:
            adder.add(lower, value)
    if validate_termination_config({"status_code": 301, "headers": headers, "body": ""}):  # safety net
        return {}, [f"{label} (not representable on a Ferrum termination response)" for _, _, label in eligible]
    del headers["location"]
    return headers, dropped


#: The shortest and the longest Location a bare-path redirect can carry (a canonical listen path of at most
#: ``MAX_LISTEN_PATH_LENGTH`` bytes and its '/'), and their serialized sizes: the headers that fit next to both fit
#: next to every Location in between (each header is added in order while the response stays within the limit).
_SHORTEST_REDIRECT = "//"
_LONGEST_REDIRECT = "/" * (util.MAX_LISTEN_PATH_LENGTH + 1)
_REDIRECT_SIZES = (_termination_size({"location": _SHORTEST_REDIRECT}),
                   _termination_size({"location": _LONGEST_REDIRECT}))


def _nginx_redirect_headers(source: RouteSpec, location: str) -> tuple[dict[str, str], list[str]]:
    """Headers for the synthesized NGINX bare-path 301: ``Location`` and the static ``add_header`` entries in effect
    for the redirecting location, and the labels of the configured headers that cannot be sent."""
    eligible, dropped = _nginx_redirect_header_plan(source)
    headers, unfit = _fit_nginx_redirect_headers(location, eligible)
    return {"location": location, **headers}, dropped + unfit


def _nginx_node_answer(lookup: _BarePathLookup, route: RouteSpec, bare: str) -> tuple[str, RouteSpec | None] | None:
    """What NGINX answers for ``bare`` in the route's server when no location named like it exists there, under the
    conditions the guard analysis reads it with (:func:`_bare_path_vhost_outcome`, and the server-level check of the
    guard emission): ``("server", None)`` when the server has directives the conversion does not support (a
    ``rewrite``, for example), which run before location selection and can answer it otherwise; ``("unknown",
    None)`` when a location of the node named ``bare/`` includes a file the conversion did not read (it can
    redirect, answer 404 or answer otherwise); ``("404", location)`` when the location NGINX selects there is
    ``internal`` (the find-config phase answers 404 before any redirect), ``("internal_error_page", location)`` when
    that internal location has an ``error_page`` for 404, which can replace the 404; ``("error_page", location)`` when
    the selected location has an ``error_page`` for 301, which replaces the redirect, or for 413, which answers a
    request whose Content-Length exceeds its ``client_max_body_size`` before the redirect, or sets ``msie_refresh``,
    which replaces it for an MSIE client (:func:`_redirect_error_pages`), and ``("301", location)`` for the redirect. ``None`` when a location named like the bare path is selected instead, or when the node does not answer
    it (no location of the node passes requests on: the server's other locations decide)."""
    vhost = route.source_vhost
    if (vhost, bare) in lookup.nginx_location_names:
        return None
    if _nginx_unread_scope(route):
        return "server", None
    if (vhost, bare + "/") in lookup.nginx_unread_names and not _nginx_redirect_read(lookup, vhost, bare + "/"):
        return "unknown", None
    if (vhost, bare + "/") not in lookup.nginx_redirect_names:
        return None
    selected = lookup.nginx_redirect_location(vhost, bare + "/")
    if selected is not None and selected.source_internal:
        return ("internal_error_page" if 404 in (selected.source_error_pages or ()) else "404"), selected
    if selected is not None and _redirect_error_pages(selected):
        return "error_page", selected
    return "301", selected


def _nginx_unread_scope(route: RouteSpec) -> str:
    """Why NGINX's answer for an NGINX route's bare path is unknown before its location is selected, as a phrase
    (empty when nothing makes it so): server-level directives the conversion does not support or read (a
    ``rewrite``, or an ``include``, even one recognized by name), which run before location selection, or the http
    block's unread ``include`` of a mime.types or proxy_params file, which can hold an ``error_page`` that a server
    or location declaring none inherits."""
    if route.source_server_unsupported:
        return ("its server has directives the conversion does not support or read (a rewrite or an include, for "
                "example), which run before location selection and can answer it otherwise")
    includes = route.source_http_unread_includes
    return _unread_includes_phrase(includes) if includes else ""


#: Include targets an unread-include phrase names; the others are counted.
_UNREAD_INCLUDES_NAMED = 2


def _unread_includes_phrase(includes: tuple) -> str:
    """Why an http block's unread mime.types or proxy_params includes leave a bare-path answer unknown, naming at most
    ``_UNREAD_INCLUDES_NAMED`` of them (each guard's error repeats it: bounded whatever the number of includes).
    Within a conversion (:func:`emit`) the phrase is kept in the conversion's own caches, by the identity of the tuple
    every route of a configuration shares (held with it), so a list is formatted once whatever the number of guards;
    nothing outlives the conversion."""
    caches = _CONVERSION_CACHES.get()
    table = caches.setdefault("_unread_includes_phrase", {}) if caches is not None else None
    hit = table.get(id(includes)) if table is not None else None
    if hit is not None and hit[0] is includes:
        return hit[1]
    assumed = {"mime.types": "the MIME types map", "proxy_params": "the Debian/Ubuntu proxy_set_header defaults"}
    remedy = {"mime.types": "removing a mime.types include (Ferrum does not use the types map)",
              "proxy_params": "replacing a proxy_params include with its proxy_set_header directives"}
    kinds = sorted({kind for _, kind in includes})
    named = [target for target, _ in includes[:_UNREAD_INCLUDES_NAMED]]
    if len(includes) > len(named):
        named.append(f"{len(includes) - len(named)} other such file(s)")
    phrase = (f"the http block includes {_join_words(named)}, which the conversion takes as "
              f"{_join_words([assumed[kind] for kind in kinds])} without reading "
              f"{'it' if len(includes) == 1 else 'them'}, and an error_page there, which a server or location that "
              "declares no error_page of its own inherits, could replace NGINX's 301 or 404 (if the file holds only "
              f"that, {_join_words([remedy[kind] for kind in kinds])} in the configuration you convert establishes "
              "the answer)")
    if table is not None:
        table[id(includes)] = (includes, phrase)
    return phrase


def _join_words(words: list[str]) -> str:
    """``words`` as an English list: ``a``, ``a and b``, ``a, b and c``."""
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def _redirect_error_pages(selected: RouteSpec) -> str:
    """The error pages of an NGINX location that redirects a bare path which can replace that 301 redirect, as a
    phrase (empty when none does): its ``error_page`` for 301, and its ``error_page`` for 413, which NGINX applies to
    a request whose Content-Length exceeds the location's ``client_max_body_size`` (checked when the location is
    selected, before the redirect; 1 MiB unless set, none when 0), and its ``msie_refresh``, with which NGINX's
    special-response handler answers a client whose User-Agent names MSIE with an HTML refresh page instead."""
    pages = selected.source_error_pages or ()
    limit = selected.source_body_limit if selected.source_body_limit is not None else 1024 * 1024
    found = []
    if 301 in pages:
        found.append(f"the error_page for 301 of {selected.ref}, for every request")
    if limit and 413 in pages:
        found.append(f"the error_page for 413 of {selected.ref}, for a request whose Content-Length exceeds its "
                     f"client_max_body_size ({_format_bytes(limit)}, checked before the redirect)")
    if selected.source_msie_refresh and 301 in pages:
        # NGINX applies a matching error_page before its redirect refresh: the refresh can follow only where that
        # error_page answers with a redirect itself (an external URL).
        found.append(f"the msie_refresh of {selected.ref}, where that error_page answers with a redirect, for a client "
                     "whose User-Agent names MSIE (an HTML page with a refresh, status 200, without Location)")
    elif selected.source_msie_refresh:
        found.append(f"the msie_refresh of {selected.ref}, for a client whose User-Agent names MSIE (an HTML page "
                     "with a refresh, status 200, without Location)")
    return " and ".join(found)


def _conflict_answer(plan: Plan, lookup: _BarePathLookup, route: RouteSpec, bare: str) -> str:
    """The guard a prefix route's bare path would have had where it cannot be added, by the source's answer
    (:func:`_nginx_node_answer` for NGINX): its 301 redirect to the slash path, an answer that is unknown or that
    an ``error_page`` replaces, else a 404."""
    answer = _nginx_node_answer(lookup, route, bare) if plan.platform == "nginx" else None
    if answer is None or answer[0] == "404":
        return "404 guard"
    if answer[0] == "server":
        return f"guard for NGINX's answer to {bare}, which is unknown ({_nginx_unread_scope(route)})"
    if answer[0] == "unknown":
        return (f"guard for NGINX's answer to {bare}, which is unknown (a location named {bare}/ includes a file the "
                "conversion did not read, which can make NGINX redirect it, answer 404 or answer otherwise)")
    if answer[0] == "internal_error_page":
        return (f"guard for NGINX's answer to {bare}: it selects the internal location {answer[1].ref}, whose "
                "error_page for 404 can replace the 404 it answers (its status, headers or body can differ)")
    if answer[0] == "error_page":
        return (f"guard for NGINX's answer to {bare}: it replaces its 301 redirect to {bare}/ with the response of "
                f"{_redirect_error_pages(answer[1])} (whose status, headers or body can differ)")
    return f"guard for NGINX's 301 redirect of {bare} to {bare}/ (a location named {bare}/ passes requests on)"


def _report_lost_nginx_redirect(plan: Plan, lookup: _BarePathLookup, route: RouteSpec, bare: str,
                                report: Report) -> None:
    """An NGINX exact location ``= /api/`` whose bare-path answer cannot be added next to another server's exact
    route for the bare path: keep the location and report the lost answer (:func:`_nginx_node_answer`)."""
    answer = _nginx_node_answer(lookup, route, bare)
    if answer is None:
        return  # NGINX selects the location named like the bare path in this server; no answer was lost
    kind, selected = answer
    conflict = (f"an exact route for {bare} in another server prevents adding a guard for this server's hosts in "
                f"Ferrum, so {bare} is answered by Ferrum's other routes instead.")
    if kind in ("server", "unknown"):
        cause = (_nginx_unread_scope(route) if kind == "server" else
                 f"a location named {bare}/ includes a file the conversion did not read, which can make NGINX "
                 "redirect it, answer 404 or answer otherwise")
        report.error("trailing-slash-guard-conflict", route.ref, f"NGINX's answer to {bare} is unknown ({cause}), and "
                     + conflict,
                     "Resolve the server's refusal (or inline the include), or add an explicit "
                     f"'location = {bare}' in this server, and convert again.")
        return
    if kind == "404":
        # The find-config phase answers 404 for the internal location before any redirect.
        report.error("trailing-slash-guard-conflict", route.ref,
                     f"NGINX answers an external request for {bare} with 404 (it selects the internal location "
                     f"{selected.ref}, and the find-config phase answers 404 before any redirect), but an exact route "
                     f"for {bare} in another server prevents adding that 404 for this server's hosts in Ferrum, so "
                     f"{bare} is answered by Ferrum's other routes instead.",
                     f"If clients request {bare}, add an explicit 'location = {bare}' in this server and convert again.")
        return
    if kind == "internal_error_page":
        report.error("trailing-slash-guard-conflict", route.ref,
                     f"NGINX selects the internal location {selected.ref} for {bare}, whose error_page for 404 can "
                     "replace the 404 the find-config phase answers (its status, headers or body can differ), and "
                     + conflict,
                     f"If clients request {bare}, add an explicit 'location = {bare}' in this server and convert again.")
        return
    if kind == "error_page":
        report.error("nginx-bare-path-redirect-lost", route.ref,
                     f"NGINX replaces the 301 redirect to {bare}/ it sends for {bare} with the response of "
                     f"{_redirect_error_pages(selected)} (whose status, headers or body can differ), but {conflict}",
                     f"If clients request {bare}, add an explicit 'location = {bare}' in this server and convert again.")
        return
    report.error("nginx-bare-path-redirect-lost", route.ref,
                 f"NGINX answers a request for {bare} with a 301 redirect to {bare}/ (this location passes requests "
                 f"on), but {conflict}",
                 f"If clients request {bare}, add an explicit 'location = {bare}' in this server and convert again.")


def _percent_encoded_spelling(path: str, normalized: bool = False) -> str:
    """An equivalent spelling of ``path`` with one character percent-encoded, which Ferrum decodes back before routing:
    the last letter or digit (``/api`` -> ``/ap%69``), else the last other character but '/' (``/-`` -> ``/%2D``).
    With ``normalized`` (Envoy's ``normalize_path``, which decodes unreserved characters before routing) the last
    character that is not unreserved (``/a:b`` -> ``/a%3Ab``). ``path`` is a canonical listen path (no '%'), so the
    spelling decodes to it alone."""
    choices = (lambda char: char != "/" and char not in _UNRESERVED_PATH_CHARS,) if normalized else \
        (lambda char: char.isascii() and char.isalnum(), lambda char: char != "/")
    for wanted in choices:
        for index in range(len(path) - 1, -1, -1):
            if wanted(path[index]):
                escaped = "".join(f"%{byte:02X}" for byte in path[index].encode("utf-8"))
                return f"{path[:index]}{escaped}{path[index + 1:]}"
    return path


#: RFC 3986 reserved characters a canonical listen path can hold ('/' aside): Kong's router leaves their
#: percent-encoded forms encoded (it decodes unreserved characters only).
_KONG_RESERVED_PATH_CHARS = frozenset("!$&'()*+,:;=@[]")


def _kong_reserved_spelling(path: str) -> str | None:
    """``path`` with its last reserved character percent-encoded (``/retired:item`` -> ``/retired%3Aitem``), which
    Ferrum decodes back and Kong does not; ``None`` when it has none."""
    for index in range(len(path) - 1, -1, -1):
        if path[index] in _KONG_RESERVED_PATH_CHARS:
            return f"{path[:index]}%{ord(path[index]):02X}{path[index + 1:]}"
    return None

_GRPC_404_NOTE = ("Where the source sends this 404, a native gRPC request (content-type application/grpc) gets HTTP 200 "
                  "with grpc-status 12 from Ferrum instead, and a gRPC-Web request (application/grpc-web or "
                  "application/grpc-web-text) HTTP 200 with the status in a gRPC-Web trailer frame.")
#: Envoy (Istio's proxies included) already converts its local replies, a route miss or a direct response, for a native
#: gRPC request: the wire status does not change.
_ENVOY_GRPC_404_NOTE = ("Where Envoy sends this 404, a native gRPC request (content-type application/grpc) gets HTTP 200 "
                        "with grpc-status 12, from Envoy as from Ferrum (Envoy converts its local 404 for gRPC requests "
                        "the same way), and a gRPC-Web request (application/grpc-web or application/grpc-web-text) "
                        "gets HTTP 200 with the status in a gRPC-Web trailer frame from Ferrum, while Envoy answers it "
                        "with HTTP 404 (the plain 404 response without its grpc_web filter).")
_NGINX_HTML_404_NOTE = "NGINX sends its built-in HTML 404 page (text/html); Ferrum's 404 body is JSON."

#: Total serialized bytes of source 404 responses copied to bare-path guards in one conversion. Each guard carries its
#: own copy, so many guards sharing one large fallback response would multiply it; past this budget a guard answers
#: Ferrum's generic 404 (warning ``trailing-slash-bare-path-response``).
_BARE_PATH_COPY_BUDGET = 1024 * 1024


def _check_method_limited_cover(plan: Plan, lookup: "_BarePathLookup", route: RouteSpec, bare: str,
                                hosts: list[str], port: int | None, covering: list["_Cand"], report: Report) -> None:
    """An existing exact route for ``bare`` keeps its own answer instead of a bare-path route. When every such route
    (for one host: the caller checks each host on its own) matches only some methods in the source, Ferrum still
    selects it for every method (and answers 405 for the others), while the source let those requests reach its
    other routes: report an error when one of them that matches another method may have answered, a 404 it sends
    itself included (only the source's 404 for no matching route differs from the 405 in status alone)."""
    limited = [c.route for c in covering if not c.placeholder and c.route.methods is not None]
    if not limited or len(limited) != len(covering):
        return
    taken = frozenset(m for r in limited for m in r.methods or ())
    outcome = _bare_path_source_outcome(plan, lookup, route, bare, hosts, port, exclude=tuple(limited),
                                        excluded_methods=taken, route_404_answers=True)
    if outcome[0] in ("404", "404-exceptions"):
        return
    methods = ", ".join(sorted({m for r in limited for m in r.methods or ()}))[:200]
    report.error("trailing-slash-bare-path", limited[0].ref,
                 f"Ferrum selects this exact route for {bare} for every method and answers 405 for methods other "
                 f"than {methods}, but for those methods the source {'answered' if outcome[2] else 'may have answered'} "
                 f"{bare} otherwise: {outcome[1]}.",
                 f"Match every method on the exact route for {bare}, or add an explicit route for the other methods "
                 "in the source, and convert again.")


def _check_inner_host_covers(plan: Plan, lookup: "_BarePathLookup", route: RouteSpec, bare: str, port: int | None,
                             idx: "_PortHostIndex", suffix: str, own: set[str], report: Report) -> None:
    """Check, as its own case, every host of an exact route for ``bare`` inside the wildcard ``*{suffix}`` (exact
    hosts and narrower wildcards), which Ferrum selects before the wildcard's own exact route or guard. Hosts in
    ``own`` are the route's own, checked by the caller."""
    ex_map = idx.exact.get(port, {})
    wi_map = idx.wild.get(port, {})
    inner = list(idx.exact_by_suffix.get(port, {}).get(suffix, ())) + \
        list(idx.wild_by_parent.get(port, {}).get(suffix, ()))
    seen: set[str] = set()
    for other in inner:
        for host in other.hosts:
            if host in own or host in seen or not host.endswith(suffix) or host == "*" + suffix:
                continue
            seen.add(host)
            cover = wi_map.get(host[1:]) if host.startswith("*.") else ex_map.get(host)
            if cover:
                _check_method_limited_cover(plan, lookup, route, bare, [host], port, cover, report)


def _bare_path_admission_problem(plan: Plan, route: RouteSpec, mode: str) -> str | None:
    """Why a bare-path answer taken from ``route``'s server cannot be confined to the requests that server admitted
    (``None`` when it can): Ferrum serves the exact route on every listener it opens and enforces one listener-wide
    client CA bundle, and any other refusal of the server's admission (its listener, TLS handshake or host names,
    ``RouteSpec.admission_refusals``) applies to its bare-path answer too."""
    if not FRONTEND_MODES[mode] <= (_effective_protocols(route) or frozenset()):
        return ("Ferrum serves routes on every listener it opens, including ones this location was not served on "
                "(another server can answer the bare path there)")
    if route.client_admission_unenforceable or \
            (route.client_cas and sorted(set(route.client_cas)) != sorted(set(plan.settings.client_ca_paths))):
        return ("the client-certificate verification its server requires is not configured in Ferrum (NGINX checks "
                "it before selecting a location)")
    if route.admission_refusals:
        return (f"the conversion refused how that server admits requests ({route.admission_refusals[0][:300]}), so "
                "Ferrum cannot confine the answer to the requests NGINX lets reach that server")
    return None


class _LazyBarePathLookup:
    """A :class:`_BarePathLookup` built on the first attribute read, so a conversion that adds no bare-path guard
    never builds its indexes."""

    def __init__(self, plan: Plan) -> None:
        self._plan = plan
        self._lookup: _BarePathLookup | None = None

    def __getattr__(self, name: str) -> Any:
        if self._lookup is None:
            self._lookup = _BarePathLookup(self._plan)
        return getattr(self._lookup, name)


def _add_trailing_slash_placeholders(plan: Plan, candidates: list[_Cand], report: Report,
                                     mode: str = "both", failed_scopes: list | None = None) -> None:
    lookup = cast(_BarePathLookup, _LazyBarePathLookup(plan))  # built on first use: no cost without a guard
    # Host scopes that could not be closed: their unmatched requests reach a catch-all exact route on their port (or
    # any port, for a scope without one), and a wildcard one covering a parent of their hosts, as they reach the
    # routes refused for them. By port: (the first such scope's ref, the parent suffixes of their hosts).
    failed_reach: dict[int | None, tuple[str, set[str]]] = {}
    for scope, hosts in failed_scopes or ():
        entry = failed_reach.setdefault(scope.listen_port, (scope.ref, set()))
        entry[1].update(_scope_parent_suffixes(hosts))

    def failed_scope_reaching(port: int | None, hosts: list[str]) -> str | None:
        for scope_port in ((port, None) if port is not None else tuple(failed_reach)):
            entry = failed_reach.get(scope_port)
            if entry is None:
                continue
            if not hosts or any(host.startswith("*.") and host[1:] in entry[1] for host in hosts):
                return entry[0]
        return None
    copy_budget = _BARE_PATH_COPY_BUDGET
    # Guards inheriting the same 'add_header ... always' sets share one preparation, keyed by the identity of the
    # interned sets (kept alive by the lookup): the headers that can be sent, the labels of those that cannot, a
    # number identifying the preparation, and (built once, when first needed) the labels when none of them is sent.
    # Response sizes are kept per response object (owner kept alive so its id stays unique). A redirect's headers are
    # shared per add_header list object and Location length. Label lists are shared, never copied per guard.
    prepared_404_headers: dict[tuple[int, ...], list] = {}
    response_sizes: dict[int, tuple[dict, int]] = {}
    #: Per (response, preparation): whether the response takes the shared headers as they are, and the size of the
    #: combined response (owner kept alive). Only a flag and a number are kept, so no header list is retained per
    #: response.
    combined_404: dict[tuple[int, int], tuple[dict, bool, int]] = {}
    prepared_301: dict[tuple, dict] = {}
    #: Whether a source 404 response is representable, by response object (validated once however many guards share it).
    winner_problems: dict[int, tuple[dict, str | None]] = {}

    def winner_problem(termination: dict) -> str | None:
        hit = winner_problems.get(id(termination))
        if hit is None:
            hit = winner_problems[id(termination)] = (termination, validate_termination_config(termination))
        return hit[1]

    def response_size(response: dict) -> int:
        hit = response_sizes.get(id(response))
        if hit is None:
            hit = response_sizes[id(response)] = (response, len(json.dumps(response, sort_keys=True)))
        return hit[1]

    #: The encoded size Ferrum's 1 MiB check measures (compact JSON, UTF-8), per response object.
    encoded_sizes: dict[int, tuple[dict, int]] = {}

    def encoded_size(response: dict) -> int:
        hit = encoded_sizes.get(id(response))
        if hit is None:
            hit = encoded_sizes[id(response)] = (response, len(json.dumps(
                response, separators=(",", ":"), ensure_ascii=False).encode("utf-8")))
        return hit[1]

    def guard_404(response: dict, header_sets: tuple) -> tuple[dict, tuple[str, ...], int]:
        """The guard's response with the 'always' headers, the labels of those it cannot send, and its size. The
        headers are prepared once per header set; a response that cannot take all of them as prepared (its body
        leaves no room, or it sets one of them itself) sends none of them, and all are listed."""
        if not header_sets:
            return response, (), response_size(response)
        sets_key = tuple(id(entries) for entries in header_sets)
        hit = prepared_404_headers.get(sets_key)
        if hit is None:
            prepared, dropped = _nginx_404_guard_headers({"status_code": 404}, header_sets)
            block = dict(prepared.get("headers") or {})
            # The block is validated and measured once: whether Ferrum takes it on a 404 by itself, its size in
            # the copy budget's JSON, and its size in Ferrum's 1 MiB check.
            hit = prepared_404_headers[sets_key] = [
                block, tuple(dropped), len(prepared_404_headers), header_sets, None,
                not block or validate_termination_config({"status_code": 404, "headers": block}) is None,
                len(json.dumps(block, sort_keys=True)),
                len(json.dumps(block, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))]
        headers, dropped_labels, number = hit[0], hit[1], hit[2]
        if not headers:
            return response, dropped_labels, response_size(response)
        own = response.get("headers") or {}
        key = (id(response), number)
        known = combined_404.get(key)
        if known is None and "headers" not in response:
            # A response without headers of its own takes the block as it is exactly when each is valid alone
            # and the two fit Ferrum's 1 MiB check together; both sizes are sums (one more key in each JSON
            # object), so the combined response is neither validated nor serialized again per response.
            shared = hit[5] and winner_problem(response) is None \
                and encoded_size(response) + len(',"headers":') + hit[7] <= MAX_PLUGIN_CONFIG_BYTES
            size = response_size(response) + len(', "headers": ') + hit[6] if shared else response_size(response)
            known = combined_404[key] = (response, shared, size)
        elif known is None:
            result = {**response, "headers": {**own, **headers}}
            shared = (not any(name in own for name in headers)  # (a response's own headers are few)
                      and not validate_termination_config(result))
            size = len(json.dumps(result, sort_keys=True)) if shared else response_size(response)
            known = combined_404[key] = (response, shared, size)
        if known[1]:
            # The shared headers by reference: the caller deep-copies the response once the guard keeps it.
            return {**response, "headers": {**own, **headers} if own else headers}, dropped_labels, known[2]
        if hit[4] is None:
            hit[4] = dropped_labels + tuple(f"{safe_label(name, 40)} (not representable together with the 404 "
                                            "response this route sends)" for name in headers)
        return response, hit[4], known[2]

    def redirect_headers(source: RouteSpec, location: str) -> tuple[dict[str, str], tuple[str, ...], int]:
        """The redirect's headers, the labels of those it cannot send, and the size of the copied ones. A location's
        add_header list (shared by the locations of one level) is normalized and diagnosed once, by list identity;
        which eligible headers fit depends on the Location's size only, and is decided once for the shortest and
        the longest Location a guard can have: when both keep the same headers, every redirect shares that result
        (one fit per list); otherwise, near Ferrum's 1 MiB limit, once per Location size."""
        entries = source.source_add_headers
        key = (id(entries), bool(source.source_add_headers_unknown))
        plan = prepared_301.get(key)
        if plan is None:
            eligible, dropped = _nginx_redirect_header_plan(source)
            plan = prepared_301[key] = {"eligible": eligible, "dropped": tuple(dropped), "entries": entries,
                                        "fits": {}, "shared": None}
            if eligible:
                shortest, longest = fit_redirect(plan, _SHORTEST_REDIRECT), fit_redirect(plan, _LONGEST_REDIRECT)
                if shortest[0] == longest[0]:
                    plan["shared"] = shortest
            else:
                plan["shared"] = [{}, plan["dropped"], 0, None]
        fit = plan["shared"]
        if fit is None or not _REDIRECT_SIZES[0] <= _termination_size({"location": location}) <= _REDIRECT_SIZES[1]:
            fit = fit_redirect(plan, location)
        return {"location": location, **fit[0]}, fit[1], fit[2]

    def fit_redirect(plan: dict, location: str) -> list:
        size = _termination_size({"location": location})
        fit = plan["fits"].get(size)
        if fit is None:
            headers, unfit = _fit_nginx_redirect_headers(location, plan["eligible"])
            fit = plan["fits"][size] = [headers, plan["dropped"] + tuple(unfit),
                                        len(json.dumps(headers, sort_keys=True)) if headers else 0, None]
        return fit

    def redirect_over_budget(source: RouteSpec, location: str, dropped: tuple[str, ...],
                             copied_headers: dict[str, str]) -> tuple[str, ...]:
        """The labels of a redirect's headers once the copy budget is used up (built once per fit)."""
        plan = prepared_301[(id(source.source_add_headers), bool(source.source_add_headers_unknown))]
        size = _termination_size({"location": location})
        fit = plan["shared"] if plan["shared"] is not None and _REDIRECT_SIZES[0] <= size <= _REDIRECT_SIZES[1] \
            else plan["fits"][size]
        if fit[3] is None:
            fit[3] = dropped + tuple(f"{safe_label(name, 40)} (this conversion's "
                                     f"{_format_bytes(_BARE_PATH_COPY_BUDGET)} copy budget for bare-path responses "
                                     "is used up)" for name in sorted(copied_headers))
        return fit[3]

    # Guards that share an inherited header set would repeat the same list in every caveat: it is listed once, then
    # referred to by the route whose caveat lists it. A shared label tuple is compared by content once (interned by
    # its identity, owner kept alive), then by the identity of its interned copy.
    listed_for: dict[int, str] = {}
    interned_labels: dict[tuple[str, ...], tuple[str, ...]] = {}
    label_identities: dict[int, tuple[tuple[str, ...], tuple[str, ...]]] = {}

    def listed(labels, ref: str) -> str:
        hit = label_identities.get(id(labels)) if isinstance(labels, tuple) else None
        if hit is None:
            labels = tuple(labels)
            hit = (labels, interned_labels.setdefault(labels, labels))
            label_identities[id(labels)] = hit
        key = id(hit[1])
        if key in listed_for:
            return f"the same {len(labels)} header(s) as listed for {listed_for[key]}"
        listed_for[key] = ref
        return _listed(labels)

    exact_indexes: dict[str, _PortHostIndex] = {}
    for cand in candidates:
        if cand.listen_path and cand.listen_path.startswith("="):
            exact_indexes.setdefault(cand.listen_path, _PortHostIndex()).add(cand)
    for cand in list(candidates):
        route = cand.route
        # An NGINX `location = /api/` whose location tree node redirects /api (it passes requests on, or its prefix
        # sibling `location /api/` does, even a refused one) is selected for /api; Ferrum's exact /api/ does not match
        # /api, so only the redirect is added for it, never a 404 guard.
        exact_redirect_only = (plan.platform == "nginx" and route.kind == "exact" and bool(route.path)
                               and route.path != "/" and route.path.endswith("/")
                               and (route.source_auto_redirect
                                    or (route.source_vhost, route.path) in lookup.nginx_redirect_names))
        # A refused NGINX `location /api/` that passes requests on still has NGINX redirect /api in the find-config
        # phase, before the location's own handlers (limit_except, for example) run: only its redirect is added (the
        # slash path keeps its refusal), unless the server's processing or admission is not preserved (checked below).
        prefix_redirect_only = (plan.platform == "nginx" and cand.placeholder and route.kind == "prefix"
                                and route.trailing_slash and route.prefix_semantics == "string"
                                and bool(route.path) and route.path != "/" and route.source_auto_redirect
                                and (route.source_vhost, route.path) not in lookup.nginx_location_names)
        redirect_only = exact_redirect_only or prefix_redirect_only
        # An NGINX `location = /api/` whose include the conversion did not read: the include can hold the passing
        # directive that makes its node redirect /api (or `internal`), so the bare path's answer is unknown.
        exact_unread = (plan.platform == "nginx" and route.kind == "exact" and bool(route.path)
                        and route.path != "/" and route.path.endswith("/") and not exact_redirect_only
                        and (route.source_vhost, route.path) in lookup.nginx_unread_names)
        if (cand.placeholder and not (redirect_only or exact_unread)) \
                or not (exact_redirect_only or exact_unread or (route.kind == "prefix" and route.trailing_slash
                                                                and route.prefix_semantics == "string")):
            continue
        bare = route.path[:-1] if (exact_redirect_only or exact_unread) else (route.path or "/")
        if exact_unread and (route.source_vhost, bare) in lookup.nginx_location_names:
            continue  # a location named like the bare path is selected for it instead
        if cand.placeholder and exact_redirect_only and (cand.listen_path != "=" + route.path
                                 or (route.source_vhost, bare) in lookup.nginx_location_names):
            # A refused `location = /api/` is still selected for /api (unless a location named /api exists in the
            # server): its bare path is handled below like a migrated one's, with a refusal where NGINX's answer
            # would come from the refused location itself.
            continue
        exact = "=" + bare
        if len(exact.encode("utf-8")) > util.MAX_LISTEN_PATH_LENGTH:
            _fail_close(cand, f"trailing-slash prefix bare-path exact guard exceeds {util.MAX_LISTEN_PATH_LENGTH} bytes")
            continue
        idx = exact_indexes.get(exact)
        port = cand.listen_port
        guard_hosts: list[str]
        if not cand.hosts:
            if idx is not None and idx.catchall.get(port):
                _check_method_limited_cover(plan, lookup, route, bare, [], port, idx.catchall[port], report)
                continue
            if idx is not None and idx.all_by_port.get(port):
                if exact_unread:
                    _report_unread_bare_conflict(route, bare, report)
                    continue
                if redirect_only:
                    _report_lost_nginx_redirect(plan, lookup, route, bare, report)
                    continue
                _fail_close(cand, f"a named exact route for {route.path} prevents adding a catch-all bare-path guard")
                report.error("trailing-slash-guard-conflict", route.ref,
                             f"The source prefix ends with '/', so bare {route.path} did not match it, but an "
                             f"existing named exact route on {route.path} prevents emitting a catch-all "
                             f"{_conflict_answer(plan, lookup, route, bare)} in Ferrum. This route was refused "
                             "(fail closed).",
                             "Add an explicit bare-path route or separate the conflicting host scopes, then convert again.")
                continue
            guard_hosts = []
        else:
            if idx is not None and idx.catchall.get(port):
                if exact_unread:
                    _report_unread_bare_conflict(route, bare, report)
                    continue
                if redirect_only:
                    _report_lost_nginx_redirect(plan, lookup, route, bare, report)
                    continue
                _fail_close(cand, f"a catch-all exact route for {route.path} prevents adding a host-scoped bare-path guard")
                report.error("trailing-slash-guard-conflict", route.ref,
                             f"The source prefix ends with '/', so bare {route.path} did not match it, but an "
                             f"existing catch-all exact route on {route.path} prevents emitting a host-scoped "
                             f"{_conflict_answer(plan, lookup, route, bare)} in Ferrum (and Ferrum checks the "
                             "named host tier before catch-all). This route was refused (fail closed).",
                             "Add an explicit host-scoped bare-path route or separate the conflicting scopes, then convert again.")
                continue
            ex_map = idx.exact.get(port, {}) if idx is not None else {}
            wi_map = idx.wild.get(port, {}) if idx is not None else {}
            wi_par = idx.wild_by_parent.get(port, {}) if idx is not None else {}
            guard_hosts = []
            blocked = False
            # Hosts whose bare path an existing exact route covers, each with its covering routes.
            covered_hosts: list[tuple[str, list[_Cand]]] = []
            for host in cand.hosts:
                if host.startswith("*."):
                    suffix = host[1:]
                    cover = wi_map.get(suffix)
                    if not cover:
                        dot = suffix.find(".", 1)
                        while dot != -1:
                            if suffix[dot:] in wi_map:
                                cover = wi_map[suffix[dot:]]
                                break
                            dot = suffix.find(".", dot + 1)
                    if cover:
                        covered_hosts.append((host, cover))
                        continue
                    if suffix in wi_par:
                        blocked = True
                        break
                    guard_hosts.append(host)
                else:
                    if host in ex_map:
                        covered_hosts.append((host, ex_map[host]))
                        continue
                    guard_hosts.append(host)
            if not blocked:
                # Ferrum selects each host's own exact route, so each host's coverage is checked on its own, and so
                # is each more specific host inside one of this route's wildcards (an exact host, or a narrower
                # wildcard), which Ferrum selects before the wildcard's route or guard.
                for host, cover in covered_hosts:
                    _check_method_limited_cover(plan, lookup, route, bare, [host], port, cover, report)
                if idx is not None:
                    own = set(cand.hosts)
                    for host in cand.hosts:
                        if host.startswith("*."):
                            _check_inner_host_covers(plan, lookup, route, bare, port, idx, host[1:], own, report)
            if blocked and exact_unread:
                _report_unread_bare_conflict(route, bare, report)
                continue
            if blocked and redirect_only:
                _report_lost_nginx_redirect(plan, lookup, route, bare, report)
                continue
            if blocked:
                _fail_close(cand, f"an overlapping narrower wildcard exact route for {route.path} prevents adding a "
                                  "valid bare-path guard")
                report.error("trailing-slash-guard-conflict", route.ref,
                             f"The source prefix ends with '/', so bare {route.path} did not match it, but a "
                             f"narrower wildcard exact route on {route.path} overlaps this route's wildcard host in "
                             "Ferrum and prevents emitting a valid bare-path "
                             f"{_conflict_answer(plan, lookup, route, bare)}. This route was refused (fail closed).",
                             "Add explicit bare-path routes or separate the overlapping wildcard hosts, then convert again.")
                continue
            if not guard_hosts:
                continue
        synthetic = RouteSpec(ref=route.ref, name=f"{route.name}-bare", hosts=list(guard_hosts), kind="exact",
                              path=bare)
        outcome = _bare_path_source_outcome(plan, lookup, route, bare, guard_hosts, port)
        unread_scope = _nginx_unread_scope(route) if plan.platform == "nginx" else ""
        if unread_scope:
            # Server-level processing the conversion does not support (a rewrite, for example) runs before location
            # selection and can answer the bare path itself, and an unread http-level include can hold an
            # error_page that replaces the answer: neither a redirect nor NGINX's 404 is certain. The answer is the
            # same for every location of the server (the scope is the server's), so whichever of a node's locations
            # (`location /api/`, `location = /api/`, migrated or refused) is converted first adds the same 503.
            guard = _Cand(synthetic, True, list(guard_hosts), exact, port, termination=REFUSED_TERMINATION,
                          kind_label="refused")
            candidates.append(guard)
            exact_indexes.setdefault(exact, _PortHostIndex()).add(guard)
            report.error("trailing-slash-bare-path", route.ref,
                         f"The source prefix ends with '/', so the bare path {bare} did not match it, but NGINX's "
                         f"answer for {bare} is unknown: {unread_scope}; an exact route answering 503 was added for "
                         f"{bare} (fail closed).",
                         "Resolve the server's refusal (for an http-level mime.types or proxy_params holding only "
                         "what the conversion takes it for, remove or inline that include in the configuration you "
                         "convert) and convert again.")
            continue
        # The node's exact location has an unread include (whichever of its locations is converted first): NGINX
        # selects that location's configuration for the bare path, so its answer is unknown.
        node_exact = _nginx_exact_unread(lookup, route.source_vhost, bare + "/") \
            if plan.platform == "nginx" and (route.source_vhost, bare) not in lookup.nginx_location_names else None
        if exact_unread or node_exact is not None:
            guard = _Cand(synthetic, True, list(guard_hosts), exact, port, termination=REFUSED_TERMINATION,
                          kind_label="refused")
            candidates.append(guard)
            exact_indexes.setdefault(exact, _PortHostIndex()).add(guard)
            subject = "This location includes" if node_exact is None or node_exact is route \
                else f"The exact location {node_exact.ref}, which NGINX selects for {bare}, includes"
            report.error("trailing-slash-bare-path", route.ref,
                         f"{subject} a file the conversion did not read, which can make NGINX redirect "
                         f"the bare path {bare} to {bare}/ (a passing directive such as proxy_pass), answer it "
                         f"with 404 ('internal') or leave it to another location; an exact route answering 503 was "
                         f"added for {bare} (fail closed).",
                         f"Inline the include (or add an explicit location for {bare}) and convert again.")
            continue
        admission = _bare_path_admission_problem(plan, route, mode)
        failed_scope = failed_scope_reaching(port, guard_hosts) if not admission and failed_reach else None
        if failed_scope is not None:
            admission = (f"the conversion could not close the host scope of {failed_scope}, so Ferrum would send it "
                         "to requests for those hosts too, which NGINX answers from their own server")
        if admission and (outcome[0] == "redirect" or (redirect_only and cand.placeholder)):
            # The answer comes from this location's server (its 301, or the 404 for its internal location, with that
            # server's headers), but Ferrum would send it to requests that server never admitted.
            guard = _Cand(synthetic, True, list(guard_hosts), exact, port, termination=REFUSED_TERMINATION,
                          kind_label="refused")
            candidates.append(guard)
            exact_indexes.setdefault(exact, _PortHostIndex()).add(guard)
            report.error("trailing-slash-bare-path", route.ref,
                         f"NGINX answers {bare} from this location's server, but {admission}; an exact route "
                         f"answering 503 was added for {bare} (fail closed).",
                         f"Add an explicit location for {bare} in each server, or resolve the server's listener or "
                         "client-certificate refusal, and convert again.")
            continue
        if outcome[0] == "redirect":
            location = bare + "/"
            source = lookup.nginx_redirect_location(route.source_vhost, location) or route
            headers, dropped, charge = redirect_headers(source, location)
            copied_headers = {name: value for name, value in headers.items() if name != "location"}
            if copied_headers:
                # The copied headers count toward the bare-path copy budget; the 301 and its Location always stay.
                if charge > copy_budget:
                    dropped = redirect_over_budget(source, location, dropped, copied_headers)
                    headers = {"location": location}
                else:
                    copy_budget -= charge
            limit = source.source_body_limit if source.source_body_limit is not None else 1024 * 1024
            body_note = (f"NGINX also checks client_max_body_size ({_format_bytes(limit)}) before redirecting, so a "
                         "request whose Content-Length exceeds it gets 413 there but 301 here. ") if limit else ""
            guard = _Cand(synthetic, True, list(guard_hosts), exact, port,
                          termination={"status_code": 301, "headers": headers, "body": ""},
                          kind_label="exact-redirect", frontend_source=route)
            candidates.append(guard)
            exact_indexes.setdefault(exact, _PortHostIndex()).add(guard)
            report.warning("nginx-bare-path-redirect", route.ref,
                           f"NGINX answers a request for the bare path {bare} of this location with a 301 "
                           f"redirect to {location}. An exact route answering 301 with 'Location: {location}' was "
                           "added. NGINX keeps the query string in the redirect (an absolute URL by default, relative "
                           f"with 'absolute_redirect off'); Ferrum's is relative and drops it ({bare}?a=1 is "
                           f"redirected to {location}). NGINX's 301 carries its built-in HTML body (text/html); "
                           "Ferrum's has an empty body. "
                           f"{body_note}A "
                           "native gRPC request (content-type application/grpc) gets HTTP 200 with grpc-status 13 "
                           "from Ferrum instead of the 301, and a gRPC-Web request (application/grpc-web or "
                           "application/grpc-web-text) HTTP 200 with grpc-status 13 in a gRPC-Web trailer frame "
                           "(the Location header is still sent to both).",
                           f"If clients call {bare} with a query string, a request body, gRPC or gRPC-Web, add an "
                           "explicit route for it in the source and convert again.")
            if dropped:
                report.warning("nginx-bare-path-redirect-headers", route.ref,
                               f"NGINX sends the add_header headers of {source.ref} with its 301 redirect for {bare}; "
                               f"the added redirect route does not send: {listed(dropped, route.ref)}.",
                               f"If clients rely on these headers for {bare}, add an explicit route for it in the "
                               "source and convert again.")
            if limit and 413 in (source.source_error_pages or ()):
                report.error("nginx-bare-path-error-page", route.ref,
                             f"NGINX applies the error_page for 413 of {source.ref} to a request for {bare} whose "
                             f"Content-Length exceeds its client_max_body_size ({_format_bytes(limit)}), checked "
                             "before the redirect, so that response (its status, headers or body can differ) "
                             f"replaces the 301 redirect to {location}; Ferrum answers it with the 301 redirect.",
                             f"Remove the error_page for 413 from that location, or add an explicit route for {bare} "
                             "in the source, and convert again.")
            if 301 in (source.source_error_pages or ()):
                report.error("nginx-bare-path-error-page", route.ref,
                             f"NGINX applies the error_page for 301 of {source.ref} to its redirect for {bare}, so "
                             f"the response NGINX sends replaces the 301 redirect to {location} (its status, headers "
                             "or body can differ); Ferrum answers it with the plain 301 redirect.",
                             f"Remove the error_page for 301 from that location, or add an explicit route for {bare} "
                             "in the source, and convert again.")
            if source.source_msie_refresh:
                # NGINX's special-response handler applies a matching error_page first and the redirect refresh
                # only to the redirect it then sends (ngx_http_special_response_handler).
                reached = ("where its error_page for 301 answers with a redirect itself (an external URL), NGINX can "
                           "send" if 301 in (source.source_error_pages or ()) else "NGINX sends")
                report.error("nginx-bare-path-error-page", route.ref,
                             f"{source.ref} sets msie_refresh, so {reached} a client whose User-Agent names MSIE "
                             f"an HTML page with a refresh (status 200, without Location) instead of a redirect for "
                             f"{bare}; Ferrum answers every client with the 301 redirect to {location}.",
                             f"Remove msie_refresh from that location, or add an explicit route for {bare} in the "
                             "source, and convert again.")
            continue
        if prefix_redirect_only:
            selected = lookup.nginx_redirect_location(route.source_vhost, route.path + "/")
            if outcome[0] == "redirect" or selected is None or not selected.source_internal:
                continue  # not a proven answer: the refused placeholder keeps answering the bare path (fail closed)
        if redirect_only and cand.placeholder:
            # NGINX selects this refused exact location for the bare path. The find-config phase answers an external
            # request for an internal one with 404 before the location's handlers run; otherwise the location itself
            # would answer, so the bare path is refused too.
            if outcome[0] == "404":
                response, dropped_headers, charge = guard_404(NOT_FOUND_TERMINATION, outcome[4] or ())
                if response.get("headers"):
                    if charge > copy_budget:
                        dropped_headers = [f"{safe_label(name, 40)} (this conversion's "
                                           f"{_format_bytes(_BARE_PATH_COPY_BUDGET)} copy budget for bare-path "
                                           "responses is used up)" for name in sorted(response["headers"])]
                        response = NOT_FOUND_TERMINATION
                    else:
                        copy_budget -= charge
                        response = copy.deepcopy(response)
                if dropped_headers:
                    report.warning("nginx-bare-path-404-headers", route.ref,
                                   f"NGINX sends 'add_header ... always' headers with its 404 for {bare}; the exact "
                                   f"route added for it does not send: {listed(dropped_headers, route.ref)}.",
                                   f"If clients rely on these headers for {bare}, add an explicit location for it in "
                                   "the source and convert again.")
                report.info("trailing-slash-prefix", route.ref,
                            f"NGINX selects this internal location for {bare} too and answers an external request "
                            f"for it with 404; an exact route answering 404 was added for {bare}. "
                            f"{_NGINX_HTML_404_NOTE} {_GRPC_404_NOTE}")
            else:
                # Selected internal location with an error_page for 404 (the only other outcome here): the same 404
                # guard and error as when a migrated sibling prefix location adds the route for this node.
                response = NOT_FOUND_TERMINATION
                report.error("trailing-slash-bare-path", route.ref,
                             f"The bare path {bare} did not match this location's name, but the source may not have "
                             f"answered it with 404: {outcome[1]}. An exact route answering 404 was added for {bare} "
                             "(fail closed): requests for it now get 404.",
                             f"If clients request {bare}, add an explicit location for it in the source and convert "
                             "again, or confirm it is unused.")
            guard = _Cand(synthetic, True, list(guard_hosts), exact, port, termination=response,
                          kind_label="exact-guard", frontend_source=route)  # that server's 404 (and headers)
            candidates.append(guard)
            exact_indexes.setdefault(exact, _PortHostIndex()).add(guard)
            continue
        if exact_redirect_only and outcome[0] == "route" \
                and (route.source_vhost, bare) not in lookup.nginx_location_names:
            # A migrated `location = /api/` that NGINX selects for /api, whose answer is not established (an unread
            # include in the location selected for it, for example): the bare path is refused rather than left out.
            guard = _Cand(synthetic, True, list(guard_hosts), exact, port, termination=REFUSED_TERMINATION,
                          kind_label="refused")
            candidates.append(guard)
            exact_indexes.setdefault(exact, _PortHostIndex()).add(guard)
            report.error("trailing-slash-bare-path", route.ref,
                         f"NGINX selects this location's node for the bare path {bare}, but its answer is not "
                         f"established: {outcome[1]}; an exact route answering 503 was added for {bare} (fail "
                         "closed).",
                         f"Inline the include (or add an explicit location for {bare}) and convert again.")
            continue
        if exact_redirect_only:
            continue
        # The 404 response of the route proven to answer the bare path (an NGINX `return 404 "text"`, for example)
        # is kept when this conversion migrates that route; otherwise Ferrum's generic 404.
        winner = outcome[3]
        response: dict = NOT_FOUND_TERMINATION
        copied = False
        if outcome[0] in ("404", "404-exceptions") and winner is not None and winner.termination is not None:
            if winner.refusals or winner_problem(winner.termination):
                report.warning("trailing-slash-bare-path-response", route.ref,
                               f"The source answered the bare path {route.path} with the 404 response of "
                               f"{winner.ref}, which this conversion refuses, so the exact route added for "
                               f"{route.path} answers Ferrum's generic 404 instead: same status, but the body and "
                               "headers differ.",
                               f"Resolve the refusal of {winner.ref} and convert again, or confirm clients do not "
                               "depend on that response body.")
            else:
                response = winner.termination  # copied below, once accepted within the budget
                copied = True
        response, dropped_headers, charge = guard_404(response, outcome[4] or ())
        if copied or response.get("headers"):
            # Everything copied from the source (the response and the 'always' headers) counts toward the budget.
            if charge > copy_budget:
                report.warning("trailing-slash-bare-path-response", route.ref,
                               f"The source answered the bare path {route.path} with a 404 whose response (body and "
                               "headers) the exact route added for it would copy, but the responses already copied "
                               "to other bare-path routes reach this conversion's copy budget "
                               f"({_format_bytes(_BARE_PATH_COPY_BUDGET)} in total), so it answers Ferrum's generic "
                               "404 instead: same status, but the body and headers differ.",
                               f"If clients depend on that response for {route.path}, add an explicit route for it in "
                               "the source (or shorten the response or its headers) and convert again.")
                response = NOT_FOUND_TERMINATION
                copied = False
                dropped_headers = []
            else:
                copy_budget -= charge
                response = copy.deepcopy(response)
        if copied and winner is not None:
            # Differences between the copied response and the source's, reported once the budget confirms the copy.
            if plan.platform == "nginx" and winner.source_type_from_uri and "." in bare.rsplit("/", 1)[-1]:
                report.warning("trailing-slash-bare-path-response", route.ref,
                               f"NGINX sends {winner.ref}'s 404 for {route.path} with the Content-Type its types "
                               "map gives the request's extension (before default_type), which this conversion "
                               "does not read; the exact route added for it sends the translated Content-Type.",
                               f"If clients depend on the Content-Type for {route.path}, add an explicit route for "
                               "it in the source and convert again.")
            if winner.source_bodyless:
                report.warning("trailing-slash-bare-path-response", route.ref,
                               f"The source answered the bare path {route.path} with the 404 response of "
                               f"{winner.ref}, which Envoy sends without a body and without a Content-Type "
                               f"header; the exact route added for {route.path} sends the same status and an "
                               "empty body with Content-Type: text/plain.",
                               f"If clients depend on the absent Content-Type for {route.path}, add an explicit "
                               "route for it in the source and convert again.")
            if winner.source_response_note:
                report.warning("trailing-slash-bare-path-response", route.ref,
                               f"The source answered the bare path {route.path} with the 404 response of "
                               f"{winner.ref}. The exact route added for {route.path} sends that route's "
                               f"translated response, which differs: {winner.source_response_note}.",
                               f"If clients depend on that response for {route.path}, add an explicit route for "
                               "it in the source and convert again.")
        if winner is not None and outcome[0] in ("404", "404-exceptions"):
            # The proof covers the path as written; Ferrum's exact route also matches other spellings of it (without
            # a proven winner, the bare-path decision reads the routes such spellings can reach instead).
            sent = f"{winner.ref}'s 404 response" if copied else "Ferrum's generic 404"
            if plan.platform in ("envoy", "istio") and _spellings_reach_routing(route, bare):
                spelling = _percent_encoded_spelling(route.path, normalized=route.source_path_normalized)
                report.warning("trailing-slash-bare-path-spelling", route.ref,
                               f"The exact route added for {route.path} sends {sent} to every "
                               "request whose path Ferrum decodes to it (Ferrum decodes percent-escapes in the path "
                               f"before routing, so {spelling} matches too), while Envoy "
                               "matches its routes against the request path as received, or as its own path "
                               "normalization settings leave it; a request spelled that way can reach another Envoy "
                               "route (or none) and get another answer there.",
                               f"If clients send other spellings of {route.path}, add an explicit route for it in "
                               "the source and convert again.")
            elif plan.platform == "kong" and (spelling := _kong_reserved_spelling(route.path)) is not None:
                # Kong's router decodes percent-encoded unreserved characters only: a reserved one stays encoded.
                report.warning("trailing-slash-bare-path-spelling", route.ref,
                               f"The exact route added for {route.path} sends {sent} to every "
                               "request whose path Ferrum decodes to it (Ferrum decodes percent-escapes in the path "
                               f"before routing, so {spelling} matches too), while Kong leaves a percent-encoded "
                               "reserved character encoded when it matches routes; a request spelled that way can "
                               "reach another Kong route (or none) and get another answer there.",
                               f"If clients send other spellings of {route.path}, add an explicit route for it in "
                               "the source and convert again.")
        if outcome[4]:
            if dropped_headers:
                report.warning("nginx-bare-path-404-headers", route.ref,
                               f"NGINX sends 'add_header ... always' headers with its 404 for {route.path}; the exact "
                               f"route added for it does not send: {listed(dropped_headers, route.ref)}.",
                               f"If clients rely on these headers for {route.path}, add an explicit location for it "
                               "in the source and convert again.")
        guard = _Cand(synthetic, True, list(guard_hosts), exact, port, termination=response, kind_label="exact-guard")
        candidates.append(guard)
        exact_indexes.setdefault(exact, _PortHostIndex()).add(guard)
        grpc_note = _ENVOY_GRPC_404_NOTE if plan.platform in ("envoy", "istio") else _GRPC_404_NOTE
        if plan.platform == "envoy" and route.source_grpc_web:
            # (From the HTTP connection manager's filters: the filter applies to direct-response routes as well.)
            if outcome[0] in ("404", "404-exceptions"):
                # (Only where Envoy sends that 404: a filter, such as a pass-through health_check answering 503,
                # can answer otherwise, reported separately.)
                source_answer = ("gets Envoy's 404 as HTTP 404 with grpc-status in the response headers, where Envoy "
                                 "sends that 404 for it (other answers of the source are reported separately for this "
                                 "path), while the exact route added for it answers HTTP 200 with the status in a "
                                 "gRPC-Web trailer frame")
            else:
                # The source's answer is not a proven 404 (reported separately): only the guard's framing is stated.
                source_answer = ("gets HTTP 200 with the 404 status in a gRPC-Web trailer frame from the exact route "
                                 "added for it; Envoy's grpc_web filter answers such a request with the HTTP status "
                                 "of the source's own answer, reported separately for this path")
            report.warning("trailing-slash-bare-path-response", route.ref,
                           f"Envoy's grpc_web filter applies to {route.path}: a gRPC-Web request (content-type "
                           f"application/grpc-web or application/grpc-web-text) {source_answer}.",
                           f"If gRPC-Web clients call {route.path}, add an explicit route for it in the source and "
                           "convert again.")
        if plan.platform == "nginx" and not copied and (winner is None or winner.termination is None
                                                         or winner.source_special_response):
            # NGINX's own 404 page; a 'return 404 "text"' that was not copied is reported above instead.
            grpc_note = f"{_NGINX_HTML_404_NOTE} {grpc_note}"
        answer = f"{winner.ref}'s 404 response" if copied and winner is not None else "404"
        if outcome[4] and response.get("headers"):
            answer += f" with the add_header ... always headers ({_listed(sorted(response['headers']))})"
        kind, exceptions = outcome[0], outcome[1]
        if plan.platform == "kong" and copied and winner is not None and winner.hosts:
            # Kong matches a host only as written: a Host with a trailing dot ("api.example.test.") or in other
            # letter case ("API.EXAMPLE.TEST") selects no route, and Kong answers with its own 404 (Kong 3.10:
            # '{"message":"no Route matched with those values"}'), while Ferrum (Edge v1.0.1) matches it to the host,
            # so the guard sends the copy there. (Without the copy, the guard's generic 404 stands for that answer.)
            dotted = _trailing_dot_example(winner.hosts)
            kind = "404-exceptions"
            exceptions = "; and ".join(filter(None, (
                exceptions, f"a request whose Host header writes one of the hosts of {winner.ref} with a trailing dot "
                            f"or in other letter case (such as '{dotted}' or '{dotted[:-1].upper()}') matches no Kong "
                            "route, so Kong answers it with its own 404 response (a JSON body naming no matched "
                            "route), while Ferrum matches it to that host and sends the copied response")))
        if kind == "404":
            report.info("trailing-slash-prefix", route.ref,
                        f"The source prefix ends with '/', so the bare path {route.path} did not match it, and the "
                        f"source answered it with 404. Ferrum matches {route.path} with this route; an exact route "
                        f"answering {answer} was added for the bare path. {grpc_note}")
        elif kind == "404-exceptions" and plan.platform == "nginx":
            report.warning("nginx-bare-path-404", route.ref,
                           f"The location name ends with '/', so the bare path {route.path} did not match it, and "
                           f"NGINX answered it with 404, except: {exceptions}. Ferrum matches {route.path} with this "
                           f"route; an exact route answering {answer} to every request was added for the bare path. "
                           f"{grpc_note}",
                           f"If clients send {route.path} with a request body, another method or for a static file or directory, "
                           "add an explicit location for it in the source and convert again.")
        elif kind == "404-exceptions":
            report.warning("trailing-slash-bare-path-404", route.ref,
                           f"The source prefix ends with '/', so the bare path {route.path} did not match it, and the "
                           f"source answered it with 404, except: {exceptions}. Ferrum matches {route.path} with this "
                           f"route; an exact route answering {answer} to every request was added for the bare path. "
                           f"{grpc_note}",
                           f"If clients depend on that other answer for {route.path}, add an explicit route for it "
                           "in the source and convert again.")
        else:
            report.error("trailing-slash-bare-path", route.ref,
                         f"The source prefix ends with '/', so the bare path {route.path} did not match this route, "
                         f"but the source {'did not answer' if outcome[2] else 'may not have answered'} it with "
                         f"404: {outcome[1]}. Ferrum would match {route.path} with "
                         "this route, which the source never did, so an exact route answering 404 was added for the "
                         f"bare path instead (fail closed): requests for {route.path} now get 404.",
                         f"If clients request {route.path}, add an explicit route for it in the source (for example "
                         "an exact match with the intended backend or redirect) and convert again, or confirm it is "
                         "unused.")


def _fingerprint(cand: _Cand) -> str:
    route = cand.route
    backend = route.backend
    data = {
        "backend": None if backend is None else [backend.scheme, backend.host, backend.port, backend.upstream_key,
                                                 backend.tls.key()],
        "backend_path": route.backend_path, "strip": route.strip, "preserve_host": route.preserve_host,
        "plugins": [[p.name, p.config, p.shared_key] for p in route.plugins],
        "termination": cand.termination, "methods": route.methods, "retry": route.retry,
        "timeouts": [route.connect_timeout_ms, route.read_timeout_ms, route.write_timeout_ms],
    }
    return json.dumps(data, sort_keys=True, default=str)


def _ancestor_paths(path: str) -> list[str]:
    """``/a/b/c`` -> ``["/", "/a", "/a/b"]`` (segment-boundary ancestors)."""
    parts = path.split("/")[1:]
    result = ["/"]
    for index in range(1, len(parts)):
        result.append("/" + "/".join(parts[:index]))
    return result


def _regex_reaches_siblings(regex: str | None, prefix: str) -> bool:
    """Whether a (Ferrum-anchored) regex route can match a string-prefix sibling of ``prefix`` (``/apix`` for ``/api``).

    Siblings start with ``prefix`` but are neither ``prefix`` itself nor under ``prefix + "/"``. Conservative:
    unknown or alternating patterns (any pipe the shared narrow-grammar proof cannot place inside a group) count as
    reaching them.
    """
    if not regex or util.regex_alternation_unproven(regex):
        return True
    literal = util.regex_literal_prefix(regex)
    return prefix.startswith(literal) or (literal.startswith(prefix) and not literal.startswith(prefix + "/"))


def _add_divergence_guards(plan: Plan, candidates: list[_Cand], report: Report) -> None:
    # A scoped request_termination guard replaces global request_termination on that proxy (plugin_cache.rs:5797).
    # If an unconditional global termination already governs the plan, do not attach scoped guards that would
    # shadow it on non-matching paths.
    if any(p.name == "request_termination" and not p.config.get("trigger") for p in plan.global_plugins):
        return
    by_path: dict[tuple[int | None, str | None], list[_Cand]] = {}
    regex_by_port: dict[int | None, list[_Cand]] = {}
    for cand in candidates:
        by_path.setdefault((cand.listen_port, cand.listen_path), []).append(cand)
        if cand.listen_path is not None and cand.listen_path.startswith("~"):
            regex_by_port.setdefault(cand.listen_port, []).append(cand)
    fingerprints: dict[int, str] = {}
    scoped_guards_added: set[tuple[int | None, tuple[str, ...], str]] = set()
    new_guard_cands: list[_Cand] = []

    def fp(item: _Cand) -> str:
        if id(item) not in fingerprints:
            fingerprints[id(item)] = _fingerprint(item)
        return fingerprints[id(item)]

    def try_scoped_regex_guard(cand: _Cand, other: _Cand, pairs: set[tuple[int, int]], regex_other: bool) -> bool:
        route = cand.route
        prefix = route.path or "/"
        guard_pattern = re.escape(prefix) + ".*"
        guard_listen = "~" + guard_pattern
        if not (
            bool(cand.hosts)
            and len(cand.hosts) <= util.MAX_HOSTS_PER_PROXY
            and other.listen_port == cand.listen_port
            and not regex_other
            and not route.methods
            and bool(pairs) and all(tb > ta for ta, tb in pairs)
            and len(guard_listen.encode("utf-8")) <= util.MAX_LISTEN_PATH_LENGTH
            and util.regex_problem(guard_pattern) is None
        ):
            return False
        guard_key = (cand.listen_port, tuple(cand.hosts), guard_listen)
        if guard_key in scoped_guards_added:
            return True
        if any(
            c.listen_port == cand.listen_port and c.listen_path == guard_listen
            and _hosts_merge_in_slot(c.hosts, cand.hosts, host_only=False)
            for c in (*candidates, *new_guard_cands)
        ):
            return False
        if any(
            not c.placeholder and matching.hosts_overlap(c.hosts, cand.hosts)
            for c in regex_by_port.get(cand.listen_port, [])
        ):
            return False
        # Avoid preempting another live lower-tier route (for example a catch-all /apix route) that sits under
        # `prefix` as a string sibling.
        for c in candidates:
            if c is cand or c is other or c.placeholder:
                continue
            if not matching.ports_compatible(c.listen_port, cand.listen_port):
                continue
            if not matching.hosts_overlap(c.hosts, cand.hosts):
                continue
            c_path = c.route.path or ""
            if c.route.kind in ("exact", "prefix") and c_path.startswith(prefix) \
                    and c_path != prefix and not c_path.startswith(prefix + "/"):
                c_pairs = matching.overlapping_tier_pairs(cand.hosts, c.hosts)
                if any(tc > ta for ta, tc in c_pairs):
                    return False
        guard_key = (cand.listen_port, tuple(cand.hosts), guard_listen)
        if guard_key not in scoped_guards_added:
            scoped_guards_added.add(guard_key)
            synthetic = RouteSpec(ref=route.ref, name=f"{route.name}-sibling-guard",
                                  hosts=list(cand.hosts), kind="regex", path=guard_pattern)
            guard_cand = _Cand(synthetic, True, list(cand.hosts), guard_listen, cand.listen_port,
                               termination=NOT_FOUND_TERMINATION, kind_label="prefix-guard")
            new_guard_cands.append(guard_cand)
            report.info("prefix-divergence-guard", route.ref,
                        f"Added a host-scoped regex 404 guard ({guard_listen}) so sibling paths like "
                        f"{prefix}x cannot reach {other.route.ref} without affecting its other hosts.")
        return True

    for cand in list(candidates):
        route = cand.route
        # A refused route's placeholder keeps its envelope too: the source sent its string-prefix siblings
        # (/apix for /api) to the refused route, so they must not fall through to a broader live route.
        refused = cand.placeholder and cand.kind_label == "refused"
        if (cand.placeholder and not refused) or route.kind != "prefix" or route.prefix_semantics != "string" \
                or route.trailing_slash or route.path in (None, "/"):
            continue
        fingerprint = fp(cand)
        # Port-agnostic routes (no listen_port) also receive requests on a port-scoped route's listener.
        ports = [cand.listen_port] if cand.listen_port is None else [cand.listen_port, None]
        closures = [o for port in ports for o in by_path.get((port, None), []) if o.placeholder]
        closed = bool(cand.hosts) and all(
            any(matching.single_host_tier(oh) <= matching.single_host_tier(h) and matching.host_cover(oh, h)
                for o in closures for oh in o.hosts)
            for h in cand.hosts
        )
        related: list[_Cand] = []
        for port in ports:
            related.extend(by_path.get((port, None), []))
            for ancestor in _ancestor_paths(route.path or "/"):
                related.extend(by_path.get((port, ancestor), []))
        # Regex routes the source's priority kept away from the siblings (an NGINX ^~ prefix stops the regex
        # search; Envoy/Istio match the earlier prefix first) still receive them in Ferrum unless an ancestor
        # prefix in each host's tier, covering every host of this route, catches them first (prefix beats regex).
        prefix_related = [o for o in related if o.listen_path is not None]
        if not cand.hosts:
            shield = any(not o.hosts for o in prefix_related)
        else:
            shield = all(
                any(matching.single_host_tier(oh) == matching.single_host_tier(h) and matching.host_cover(oh, h)
                    for o in prefix_related for oh in o.hosts)
                for h in cand.hosts
            )
        if not shield:
            for port in ports:
                related.extend(other for other in regex_by_port.get(port, [])
                               if _regex_reaches_siblings(other.route.path, route.path or "/"))
        # Where do sibling paths such as /apix (string-prefix matches the source sent to this route) land
        # in Ferrum? They are preserved only if an equivalent route (same forwarding and policy, no strip,
        # covering every host) catches them and nothing more specific intercepts them.
        equivalent = intercepted = guarded = divergence_error = False
        for other in related:
            if other is cand or other.listen_port not in ports:
                continue
            if not matching.hosts_overlap(cand.hosts, other.hosts):
                continue
            pairs = matching.overlapping_tier_pairs(cand.hosts, other.hosts)
            if closed and pairs and all(tb > ta for ta, tb in pairs):
                continue  # a host-only 404/placeholder in each overlapping host's tier intercepts first
            other_route = other.route
            regex_other = other.listen_path is not None and other.listen_path.startswith("~")
            if regex_other and pairs and all(tb < ta for ta, tb in pairs):
                continue  # strictly more specific host tier for every overlapping host: source routed those there too
            if other.listen_path is None or regex_other:
                covers = True
            elif other_route.kind == "prefix":
                covers = other_route.path == "/" or (route.path or "").startswith((other_route.path or "") + "/")
            else:
                covers = False
            if not covers:
                continue
            if other.placeholder or other.termination is not None:
                intercepted = True  # siblings get a 404/503/termination, never the source's backend
                continue
            if fp(other) == fingerprint:
                # A regex catches only some siblings, so it never proves equivalence on its own.
                if not regex_other and not route.strip and matching.hosts_cover(other.hosts, cand.hosts):
                    equivalent = True
                continue
            # A guard is exact only on a route with the same listener scope whose hosts this route covers: there,
            # every request the guard blocks is a sibling this route's source owned. A port-agnostic route also
            # serves the main listeners, where the same paths were never this route's.
            exact_scope = other.listen_port == cand.listen_port and matching.hosts_cover(cand.hosts, other.hosts)
            if regex_other and not refused and not exact_scope:
                # Competing regex coverage on more hosts or listeners: no exact guard exists. Guard anyway (fail
                # closed) so the siblings never reach a route with another policy, and report the collateral 404s.
                if route.path not in other.guards:
                    other.guards.append(route.path or "/")
                divergence_error = True
                report.error("prefix-divergence", route.ref,
                             f"The source sent paths such as {route.path}x to this route, but in Ferrum the regex "
                             f"route {other_route.ref}, which has a different policy and serves more hosts or "
                             f"listeners, would receive them. A request_termination guard (trigger.path_prefix "
                             f"{route.path}) was added to it for all of its hosts, so such paths now answer 404 there "
                             "(fail closed).",
                             "Confirm such paths are not needed on the regex route's other hosts or listeners, or add "
                             "explicit routes for them in the source, then convert again.")
                continue
            if exact_scope:
                guarded = True
                if route.path not in other.guards:
                    other.guards.append(route.path or "/")
                    report.info("prefix-divergence-guard", other_route.ref,
                                f"Added a request_termination guard (trigger.path_prefix {route.path}) so paths "
                                f"like {route.path}x, which the source routed to {route.ref}, cannot reach this "
                                f"broader route under Ferrum's segment-based prefix matching.")
            elif refused:
                if try_scoped_regex_guard(cand, other, pairs, regex_other):
                    guarded = True
                else:
                    # The guard cannot be scoped to the refused route's hosts. Letting its siblings reach this broader
                    # route would bypass the refused policy, so the guard is added anyway (fail closed) and the
                    # collateral 404s on the broader route's other hosts are a review error.
                    if route.path not in other.guards:
                        other.guards.append(route.path or "/")
                    report.error("prefix-divergence-refused", route.ref,
                                 f"The source sent paths such as {route.path}x to this refused route. Ferrum would hand "
                                 f"them to the broader route {other_route.ref}, which serves more hosts or listeners, so a "
                                 f"request_termination guard (trigger.path_prefix {route.path}) was added to it for all "
                                 f"of its hosts: such paths now answer 404 there even on hosts the source forwarded "
                                 f"(fail closed).",
                                 "Recreate the refused route in Ferrum, then remove the guard only for hosts where the "
                                 "broader route should serve those paths.")
            else:
                if try_scoped_regex_guard(cand, other, pairs, regex_other):
                    guarded = True
                else:
                    # Cannot scope strictly to this route's hosts: guard `other` anyway (fail closed) and report
                    # the collateral 404s on the broader route's other hosts.
                    if route.path not in other.guards:
                        other.guards.append(route.path or "/")
                    divergence_error = True
                    report.error("prefix-divergence", route.ref,
                                 f"The source matched any path starting with {route.path} (for example {route.path}x); "
                                 f"Ferrum matches by path segment, so on some hosts those paths would reach "
                                 f"{other_route.ref}, which has a different policy and serves more hosts or listeners. "
                                 f"A request_termination guard (trigger.path_prefix {route.path}) was added to it for "
                                 "all of its hosts so such paths answer 404 there (fail closed).",
                                 "Confirm such paths are not needed on the broader route's other hosts, or add "
                                 "explicit routes for them in the source and convert again.")
        if route.report_prefix_siblings and not refused and not divergence_error \
                and not (equivalent and not intercepted and not guarded):
            report.error("prefix-string-siblings", route.ref,
                         f"The source matched every path that starts with {route.path}, including paths such as "
                         f"{route.path}x or {route.path}.json that do not continue at a '/' boundary. Ferrum prefix "
                         f"routes match only {route.path} and {route.path}/..., and in this output those sibling "
                         f"paths do not reach the same backend, response and policy: they get a 404, a fail-closed "
                         f"response or another route's termination instead. The route was not widened.",
                         "If clients use such paths, add explicit routes for them in the source configuration and "
                         "convert again, or confirm they are unused.")
    candidates.extend(new_guard_cands)


# ------------------------------------------------------------------ building

def _fit_bytes(text: str, limit: int) -> str:
    """Truncate ``text`` to at most ``limit`` UTF-8 bytes on a character boundary (Ferrum limits are in bytes)."""
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode("utf-8", errors="ignore")


_PROXY_POOL_KEYS = frozenset({"backend_connect_timeout_ms", "pool_idle_timeout_seconds", "pool_tcp_keepalive_seconds",
                              "pool_http2_max_concurrent_streams"})
_COOKIE_KEYS = {"path", "ttl_seconds", "session_cookie", "domain", "http_only", "secure", "same_site"}


def _admissible_hash_policy(spec: UpstreamSpec, report: Report) -> tuple[str | None, dict | None]:
    """The upstream's ``hash_on`` and ``hash_on_cookie_config`` exactly as Ferrum admits them.

    Sources already map these within Ferrum's limits; this is the emitter's last check, so an
    unrepresentable value never reaches the resources file (Ferrum rejects the whole file). An
    invalid ``hash_on`` falls back to round robin, and an invalid cookie setting is dropped, each with
    a report finding.
    """
    hash_on = spec.hash_on
    if hash_on and hash_on != "ip":
        kind, _, name = hash_on.partition(":")
        if kind not in ("header", "cookie") or hash_on_value(kind, name) != (hash_on if kind == "cookie"
                                                                              else f"header:{name.lower()}"):
            report.warning("hash-on-not-representable", spec.ref,
                           "The consistent-hashing key is not one Ferrum accepts; round robin is used "
                           "(stickiness lost).")
            return None, None
        if kind == "header":
            hash_on = f"header:{name.lower()}"
    config = spec.hash_on_cookie_config
    if not config or not (hash_on or "").startswith("cookie:"):
        return hash_on, None
    cleaned = {key: value for key, value in config.items() if key in _COOKIE_KEYS}
    problems = [key for key in config if key not in _COOKIE_KEYS]
    if "path" in cleaned and not cookie_path_ok(cleaned["path"]):
        cleaned["path"] = "/"
        problems.append("path")
    ttl = cleaned.get("ttl_seconds")
    if "ttl_seconds" in cleaned and (isinstance(ttl, bool) or not isinstance(ttl, int)
                                     or not 0 <= ttl <= MAX_COOKIE_TTL_SECONDS):
        cleaned.pop("ttl_seconds")
        cleaned["session_cookie"] = True
        problems.append("ttl_seconds")
    if "domain" in cleaned and not cookie_domain_ok(cleaned["domain"]):
        cleaned.pop("domain")
        problems.append("domain")
    if "same_site" in cleaned and cleaned["same_site"] not in ("Strict", "Lax", "None"):
        cleaned.pop("same_site")
        problems.append("same_site")
    for key in ("session_cookie", "http_only", "secure"):
        if key in cleaned and not isinstance(cleaned[key], bool):
            cleaned.pop(key)
            problems.append(key)
    if problems:
        report.warning("hash-cookie-not-representable", spec.ref,
                       "Sticky cookie settings Ferrum would refuse were replaced or dropped: "
                       + ", ".join(sorted(set(problems))) + ".")
    return hash_on, cleaned


class _NameAllocator:
    """Deterministic, readable, unique resource names.

    Ferrum rejects duplicate proxy names. Source names repeat legitimately (one Istio route projected through two
    gateway servers, synthetic closures of one source scope, names that only differ beyond the length limit or in
    case, several names redacted to the same label). The first holder keeps the readable name; later ones get
    ``-2``, ``-3``... with the base shortened so the result stays within the byte limit. Uniqueness is decided on a
    whitespace-collapsed, case-folded key, so names stay unique after any such normalization.
    """

    def __init__(self, limit: int = util.MAX_NAME_LENGTH) -> None:
        self._limit = limit
        self._used: set[str] = set()

    @staticmethod
    def key(name: str) -> str:
        return " ".join(name.split()).casefold()

    def take(self, raw: object, fallback: str) -> str:
        base = _fit_bytes(safe_label(raw, self._limit).strip(), self._limit).strip() or fallback
        candidate, counter = base, 2
        while self.key(candidate) in self._used or not self.key(candidate):
            suffix = f"-{counter}"
            candidate = _fit_bytes(base, self._limit - len(suffix)).rstrip() + suffix
            counter += 1
        self._used.add(self.key(candidate))
        return candidate


class _Builder:
    def __init__(self, plan: Plan, options: EmitOptions, report: Report) -> None:
        self.plan = plan
        self.options = options
        self.report = report
        self.proxy_ids = util.IdAllocator()
        self.plugin_ids = util.IdAllocator()
        self.upstream_ids = util.IdAllocator()
        self.consumer_ids = util.IdAllocator()
        self.proxy_names = _NameAllocator()
        self.upstream_names = _NameAllocator()
        self.plugin_configs: list[dict[str, Any]] = []
        self.group_ids: dict[str, str] = {}
        self.upstream_id_by_key: dict[str, str] = {}
        self.basic_auth_used = False
        self.secrets_emitted = 0
        self.emitted_consumers = 0
        self.guard_count = 0

    def labels(self, ref: str, status: str | None = None) -> dict[str, str]:
        labels = {LABEL_SOURCE: self.plan.platform, LABEL_REF: safe_label(ref, 500)}
        if status:
            labels[LABEL_STATUS] = status
        return labels

    def build(self, candidates: list[_Cand]) -> dict[str, Any]:
        for plugin in self.plan.global_plugins:
            self._note_plugin(plugin.name)
            pid = self.plugin_ids.take(self.plan.platform, "global", plugin.name)
            self.plugin_configs.append(self._plugin_entry(pid, plugin.name, plugin.config, "global", None, plugin.ref))
        upstreams = self._build_upstreams(candidates)
        proxies = [self._build_proxy(cand) for cand in candidates]
        self._scope_outlier_detection(upstreams, proxies)
        self._report_kubernetes_discovery(upstreams, proxies)
        consumers = self._build_consumers()
        self.emitted_consumers = len(consumers)
        return {
            "version": "1",
            "resource_counts": {
                "proxies": len(proxies),
                "consumers": len(consumers),
                "plugin_configs": len(self.plugin_configs),
                "upstreams": len(upstreams),
            },
            "proxies": proxies,
            "upstreams": upstreams,
            "consumers": consumers,
            "plugin_configs": self.plugin_configs,
        }

    def _note_plugin(self, name: str) -> None:
        if name == "basic_auth":
            self.basic_auth_used = True

    def _plugin_entry(self, pid: str, name: str, config: dict, scope: str, proxy_id: str | None,
                      ref: str) -> dict[str, Any]:
        entry: dict[str, Any] = {"id": pid, "plugin_name": name, "scope": scope}
        if proxy_id:
            entry["proxy_id"] = proxy_id
        entry["enabled"] = True
        entry["config"] = copy.deepcopy(config)
        entry["labels"] = self.labels(ref)
        return entry

    def _report_kubernetes_discovery(self, upstreams: list[dict[str, Any]], proxies: list[dict[str, Any]]) -> None:
        """What Ferrum needs at runtime for the Kubernetes service discovery the output actually uses.

        Edge's provider (``src/service_discovery/kubernetes.rs``, started in ``src/service_discovery/mod.rs``) calls
        ``https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT`` with the projected service-account token
        through the gateway's shared outbound HTTP client. That client trusts the platform (OS) roots, or only
        ``FERRUM_TLS_CA_BUNDLE_PATH`` when it is set (bundled webpki roots when gateway CRLs are configured
        without a bundle; ``src/plugins/utils/http_client.rs``); it does not read the service account's
        ``ca.crt``. Its egress policy (``FERRUM_BACKEND_ALLOW_IPS``) screens the API address and the pod targets.
        """
        used = {entry["id"] for entry in upstreams}
        live = {proxy.get("upstream_id") for proxy in proxies if proxy.get("upstream_id")}
        namespaces = sorted({entry["service_discovery"]["kubernetes"]["namespace"] for entry in upstreams
                             if entry["id"] in used & live and entry.get("service_discovery", {}).get("kubernetes")})
        if not namespaces:
            return
        self.report.warning(
            "kubernetes-service-discovery", "service discovery",
            "Upstreams use Ferrum's Kubernetes service discovery (EndpointSlices in namespace(s) "
            + ", ".join(safe_label(ns) for ns in namespaces) + "). Run Ferrum inside the cluster: it reads "
            "KUBERNETES_SERVICE_HOST/KUBERNETES_SERVICE_PORT and the projected service-account token, which needs "
            "permission to list discovery.k8s.io EndpointSlices in those namespaces. Ferrum verifies the API server "
            "with its outbound trust store, not the service account's ca.crt: either add the cluster CA "
            "(/var/run/secrets/kubernetes.io/serviceaccount/ca.crt) to the container's system trust store, or set "
            "FERRUM_TLS_CA_BUNDLE_PATH to a bundle that contains it and every other root Ferrum's outbound TLS needs "
            "(the bundle then replaces the system roots for all outbound connections; with FERRUM_TLS_CRL_FILE_PATH "
            "set, only the bundle works). FERRUM_BACKEND_ALLOW_IPS must allow the API server and pod addresses (the "
            "default, both, does).",
            "Grant the RBAC, install the cluster CA as described, then validate.")

    def _scope_outlier_detection(self, upstreams: list[dict[str, Any]], proxies: list[dict[str, Any]]) -> None:
        """Keep a translated outlier detector only where one proxy uses its upstream.

        The source counts a host's failure streak once per cluster/destination, across every route. Ferrum keeps
        passive health state per proxy (Edge ``src/health_check.rs``, keyed by namespace and proxy id), so two
        proxies sharing the upstream would each need the full streak.
        """
        key_by_uid = {uid: key for key, uid in self.upstream_id_by_key.items()}
        users: dict[str, int] = {}
        for proxy in proxies:
            uid = proxy.get("upstream_id")
            spec = self.plan.upstreams.get(key_by_uid.get(uid, "")) if uid else None
            if spec is None:
                continue
            # A merged weighted upstream also uses each member destination's detector in the source.
            for destination in spec.source_destinations or {f"upstream:{uid}"}:
                users[destination] = users.get(destination, 0) + 1
        for entry in upstreams:
            spec = self.plan.upstreams.get(key_by_uid.get(entry["id"], ""))
            checks = entry.get("health_checks") or {}
            if spec is None or not spec.outlier_scoped or "passive" not in checks:
                continue
            count = max(users.get(d, 0) for d in (spec.source_destinations or {f"upstream:{entry['id']}"}))
            if count <= 1:
                continue
            checks.pop("passive")
            if not checks:
                entry.pop("health_checks")
            self.report.warning("outlier-detection-scope", spec.ref,
                                f"{count} routes use this destination. The source counts each host's "
                                "consecutive failures across all of them; Ferrum keeps one streak per route, so a host "
                                "would need the full count on one route. Outlier detection was not migrated.")

    def _build_upstreams(self, candidates: list[_Cand]) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for cand in candidates:
            backend = cand.route.backend
            if cand.placeholder or backend is None or not backend.upstream_key or cand.route.termination:
                continue
            if backend.upstream_key in self.upstream_id_by_key:
                continue
            spec = self.plan.upstreams[backend.upstream_key]
            uid = self.upstream_ids.take(self.plan.platform, "up", spec.name)
            self.upstream_id_by_key[backend.upstream_key] = uid
            result.append(self._upstream_entry(uid, spec, backend.scheme == "https"))
        return result

    def _upstream_entry(self, uid: str, spec: UpstreamSpec, https: bool) -> dict[str, Any]:
        algorithm = spec.algorithm
        hash_on, cookie_config = _admissible_hash_policy(spec, self.report)
        if algorithm == "consistent_hashing" and spec.hash_on and hash_on is None:
            algorithm = "round_robin"
        weights = {t.weight for t in spec.targets}
        if algorithm == "round_robin" and len(weights) > 1:
            algorithm = "weighted_round_robin"
        entry: dict[str, Any] = {
            "id": uid,
            "name": self.upstream_names.take(spec.name, uid),
            "labels": self.labels(spec.ref),
            "targets": [{"host": t.host, "port": int(t.port), "weight": int(t.weight)} for t in spec.targets],
            "algorithm": algorithm,
        }
        if hash_on:
            entry["hash_on"] = hash_on
        if cookie_config:
            entry["hash_on_cookie_config"] = cookie_config
        if spec.health_checks:
            entry["health_checks"] = copy.deepcopy(spec.health_checks)
        if spec.service_discovery:
            entry["service_discovery"] = copy.deepcopy(spec.service_discovery)
        if https:
            tls = spec.tls
            entry["backend_tls_verify_server_cert"] = True
            if tls.ca_path:
                entry["backend_tls_server_ca_cert_path"] = tls.ca_path
            if tls.client_cert_path and tls.client_key_path:
                entry["backend_tls_client_cert_path"] = tls.client_cert_path
                entry["backend_tls_client_key_path"] = tls.client_key_path
            if tls.sni:
                entry["backend_tls_sni"] = tls.sni
            if tls.san_allow_list:
                entry["backend_tls_san_allow_list"] = list(tls.san_allow_list)
        return entry

    def _termination_plugin(self, proxy_id: str, config: dict, ref: str, label: str) -> str:
        pid = self.plugin_ids.take(proxy_id, label)
        self.plugin_configs.append(self._plugin_entry(pid, "request_termination", config, "proxy", proxy_id, ref))
        return pid

    def _build_proxy(self, cand: _Cand) -> dict[str, Any]:
        route = cand.route
        name_suffix = {"refused": "refused", "scope-default": "", "exact-guard": "",
                       "exact-redirect": ""}.get(cand.kind_label, "")
        proxy_id = self.proxy_ids.take(self.plan.platform, route.name, name_suffix)
        proxy: dict[str, Any] = {
            "id": proxy_id,
            "name": self.proxy_names.take(route.name, proxy_id),
            "labels": self.labels(route.ref, cand.kind_label),
        }
        if cand.hosts:
            proxy["hosts"] = list(cand.hosts)
        if cand.listen_path is not None:
            proxy["listen_path"] = cand.listen_path
        if cand.listen_port is not None:
            proxy["listen_port"] = cand.listen_port
        associations: list[str] = []
        if cand.placeholder or route.backend is None or route.termination is not None:
            proxy.update({"backend_scheme": "http", "backend_host": PLACEHOLDER_HOST,
                          "backend_port": PLACEHOLDER_PORT, "strip_listen_path": False})
            termination = cand.termination or REFUSED_TERMINATION
            associations.append(self._termination_plugin(proxy_id, termination, route.ref, "terminate"))
            if not cand.placeholder and route.methods:
                proxy["allowed_methods"] = list(route.methods)
            proxy["plugins"] = [{"plugin_config_id": pid} for pid in associations]
            return proxy
        if route.methods:
            proxy["allowed_methods"] = list(route.methods)
        backend: BackendRef = route.backend
        proxy["backend_scheme"] = backend.scheme
        pool_settings: dict[str, Any] = {}
        if backend.upstream_key:
            proxy["upstream_id"] = self.upstream_id_by_key[backend.upstream_key]
            pool_settings = self.plan.upstreams[backend.upstream_key].proxy_settings
        else:
            proxy["backend_host"] = backend.host
            proxy["backend_port"] = int(backend.port)
        if route.backend_path:
            proxy["backend_path"] = route.backend_path
        proxy["strip_listen_path"] = bool(route.strip)
        proxy["preserve_host_header"] = bool(route.preserve_host)
        if route.connect_timeout_ms:
            proxy["backend_connect_timeout_ms"] = route.connect_timeout_ms
        for key in sorted(pool_settings):
            # The destination's connection-pool policy (its connect timeout yields to a route-level one).
            if key in _PROXY_POOL_KEYS and key not in proxy:
                proxy[key] = pool_settings[key]
        if route.read_timeout_ms:
            proxy["backend_read_timeout_ms"] = route.read_timeout_ms
        if route.write_timeout_ms:
            proxy["backend_write_timeout_ms"] = route.write_timeout_ms
        if backend.scheme == "https" and not backend.upstream_key:
            proxy["backend_tls_verify_server_cert"] = True
            if backend.tls.ca_path:
                proxy["backend_tls_server_ca_cert_path"] = backend.tls.ca_path
            if backend.tls.client_cert_path and backend.tls.client_key_path:
                proxy["backend_tls_client_cert_path"] = backend.tls.client_cert_path
                proxy["backend_tls_client_key_path"] = backend.tls.client_key_path
        if route.retry:
            proxy["retry"] = copy.deepcopy(route.retry)
        for guard in cand.guards:
            config = dict(NOT_FOUND_TERMINATION)
            config["trigger"] = {"path_prefix": guard}
            associations.append(self._termination_plugin(proxy_id, config, route.ref, "guard"))
            self.guard_count += 1
        for plugin in route.plugins:
            associations.append(self._attach_plugin(proxy_id, plugin))
        proxy["plugins"] = [{"plugin_config_id": pid} for pid in associations]
        return proxy

    def _attach_plugin(self, proxy_id: str, plugin: PluginSpec) -> str:
        self._note_plugin(plugin.name)
        if plugin.shared_key:
            key = json.dumps([plugin.shared_key, plugin.name, plugin.config], sort_keys=True)
            if key not in self.group_ids:
                pid = self.plugin_ids.take(self.plan.platform, "group", plugin.shared_key, plugin.name)
                self.group_ids[key] = pid
                self.plugin_configs.append(self._plugin_entry(pid, plugin.name, plugin.config, "proxy_group",
                                                              None, plugin.ref))
            return self.group_ids[key]
        pid = self.plugin_ids.take(proxy_id, plugin.name)
        self.plugin_configs.append(self._plugin_entry(pid, plugin.name, plugin.config, "proxy", proxy_id, plugin.ref))
        return pid

    def _build_consumers(self) -> list[dict[str, Any]]:
        consumers = self.plan.consumers
        usernames: dict[str, int] = {}
        custom_ids: dict[str, int] = {}
        for consumer in consumers:
            usernames[consumer.username] = usernames.get(consumer.username, 0) + 1
            if consumer.custom_id:
                custom_ids[consumer.custom_id] = custom_ids.get(consumer.custom_id, 0) + 1
        key_owners: dict[str, int] = {}
        jwt_owners: dict[str, int] = {}
        if self.options.include_secrets:
            for consumer in consumers:
                for key in set(consumer.keyauth):
                    key_owners[key] = key_owners.get(key, 0) + 1
                for secret in set(consumer.jwt):
                    jwt_owners[secret] = jwt_owners.get(secret, 0) + 1
        withheld = 0
        # Build validated candidates first so we can check whole-config identity uniqueness across id, username, and
        # normalized custom_id in one shared namespace (matching Ferrum's validate_unique_consumer_identities).
        staged: list[tuple[Any, dict[str, Any], set[str]]] = []
        identity_owners: dict[str, int] = {}
        for consumer in consumers:
            if usernames[consumer.username] > 1:
                consumer.quarantined.append("its username is not unique")
            if consumer.custom_id and custom_ids[consumer.custom_id] > 1:
                consumer.quarantined.append("its custom_id is not unique")
            username = consumer.username
            if not username or not username.strip() or len(username.encode("utf-8")) > util.MAX_NAME_LENGTH \
                    or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in username):
                self.report.error("consumer-invalid", consumer.ref, "Consumer username is not representable; skipped.")
                continue
            custom_id = consumer.custom_id
            if custom_id is not None and not custom_id.strip():
                custom_id = None
            if custom_id is not None and (
                    len(custom_id.encode("utf-8")) > util.MAX_NAME_LENGTH
                    or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in custom_id)):
                self.report.error("consumer-invalid", consumer.ref, "Consumer custom_id is not representable; skipped.")
                continue
            cid = self.consumer_ids.take(self.plan.platform, "consumer", consumer.key)
            labels = dict(consumer.labels)
            labels.update(self.labels(consumer.ref))
            entry: dict[str, Any] = {
                "id": cid,
                "username": username,
                "labels": labels,
            }
            if custom_id:
                entry["custom_id"] = custom_id
            groups = [g for g in consumer.acl_groups if isinstance(g, str) and g.strip()
                      and len(g.encode("utf-8")) <= 255
                      and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in g)]
            if len(groups) != len(consumer.acl_groups) or len(groups) > 500:
                self.report.error("consumer-acl-groups", consumer.ref,
                                  "Some ACL group names were not representable or exceeded 500 entries and were "
                                  "dropped; the consumer is quarantined (credentials withheld) so dropping a group "
                                  "cannot bypass a deny-list rule (fail closed).")
                consumer.quarantined.append("some ACL group names were dropped or truncated")
                groups = groups[:500]
            if groups:
                entry["acl_groups"] = groups
            own_identities = {cid, username} | ({custom_id} if custom_id else set())
            for ident in own_identities:
                identity_owners[ident] = identity_owners.get(ident, 0) + 1
            staged.append((consumer, entry, own_identities))
        result: list[dict[str, Any]] = []
        for consumer, entry, own_identities in staged:
            if any(identity_owners[ident] > 1 for ident in own_identities):
                self.report.error("consumer-identity-conflict", consumer.ref,
                                  "Consumer id, username or custom_id collides with another consumer's identity in "
                                  "Ferrum's shared identity namespace; omitted (fail closed).",
                                  "Give every consumer a unique id, username and custom_id across all consumers.")
                continue
            secret_count = len(consumer.keyauth) + len(consumer.jwt) + consumer.withheld_secrets
            if consumer.quarantined:
                if secret_count:
                    self.report.error("consumer-quarantined", consumer.ref,
                                      "Credentials withheld (fail closed) because " + "; ".join(consumer.quarantined) + ".",
                                      "Recreate this consumer's policy in Ferrum, then issue new credentials.")
            elif self.options.include_secrets:
                credentials = self._credentials(consumer, key_owners, jwt_owners)
                if credentials:
                    entry["credentials"] = credentials
            else:
                withheld += secret_count
            result.append(entry)
        if withheld:
            self.report.warning("credentials-withheld", "consumers",
                                f"{withheld} migratable credential(s) were not written because plaintext secrets are "
                                "only emitted with explicit --include-secrets. Authentication on migrated routes "
                                "fails closed until credentials exist.",
                                "Re-run with --include-secrets into a private directory, or issue new credentials "
                                "in Ferrum.")
        return result

    def _credentials(self, consumer, key_owners: dict[str, int], jwt_owners: dict[str, int]) -> dict[str, Any]:
        credentials: dict[str, Any] = {}
        keys = []
        for key in consumer.keyauth:
            stripped = sum(1 for ch in key if not ch.isspace())
            if key_owners.get(key, 0) > 1:
                self.report.error("keyauth-duplicate", consumer.ref,
                                  "An API key is shared with another consumer; it was not migrated (fail closed).")
            elif stripped < MIN_KEYAUTH_KEY_LENGTH or len(key) > MAX_CREDENTIAL_VALUE_LENGTH \
                    or key == CREDENTIAL_REDACTION_PLACEHOLDER \
                    or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
                self.report.error("keyauth-weak", consumer.ref,
                                  "An API key is shorter than Ferrum's 16-character minimum or not representable; "
                                  "it was not migrated (fail closed).",
                                  "Issue a new random key of at least 16 characters.")
            elif key not in keys:
                keys.append(key)
        if len(keys) > MAX_CREDENTIALS_PER_TYPE:
            self.report.error("keyauth-limit", consumer.ref,
                              f"{len(keys)} API keys exceed Ferrum's default limit of {MAX_CREDENTIALS_PER_TYPE} "
                              "credentials per type; none was migrated (fail closed).",
                              "Reduce the consumer to at most 2 keys or raise FERRUM_MAX_CREDENTIALS_PER_TYPE and "
                              "provision keys in Ferrum.")
            keys = []
        if keys:
            credentials["keyauth"] = [{"key": key} for key in keys]
        secrets = []
        for secret in consumer.jwt:
            stripped = sum(1 for ch in secret if not ch.isspace())
            if jwt_owners.get(secret, 0) > 1:
                self.report.error("jwt-secret-duplicate", consumer.ref,
                                  "A JWT secret is shared with another consumer; Ferrum refuses shared secrets, so it "
                                  "was not migrated (fail closed).")
            elif stripped < MIN_JWT_SECRET_LENGTH or len(secret) > MAX_CREDENTIAL_VALUE_LENGTH \
                    or secret == CREDENTIAL_REDACTION_PLACEHOLDER \
                    or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in secret):
                self.report.error("jwt-secret-weak", consumer.ref,
                                  "A JWT secret is shorter than Ferrum's 32-character minimum; it was not migrated "
                                  "(fail closed).", "Rotate to a random secret of at least 32 characters.")
            elif secret not in secrets:
                secrets.append(secret)
        if len(secrets) > 1:
            # Ferrum's jwt_auth accepts a signature from any of the resolved consumer's JWT secrets, so several
            # secrets on one consumer would no longer be bound to the key claim of their own source credential.
            self.report.error("jwt-multiple-secrets", consumer.ref,
                              f"{len(secrets)} JWT secrets would be attached to one consumer; Ferrum cannot bind each "
                              "to its own key claim, so none was migrated (fail closed).",
                              "Issue one new random secret of at least 32 characters for this consumer in Ferrum.")
            secrets = []
        if secrets:
            credentials["jwt"] = [{"secret": secret} for secret in secrets]
        if credentials:
            size = len(json.dumps(credentials, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
            if size > MAX_CREDENTIALS_SIZE:
                self.report.error("consumer-credentials-size", consumer.ref,
                                  f"Consumer credentials JSON ({size} bytes) exceeds Ferrum's {MAX_CREDENTIALS_SIZE}-byte "
                                  "limit; credentials withheld (fail closed).",
                                  "Reduce credential count/length and provision credentials in Ferrum.")
                return {}
            self.secrets_emitted += len(keys) + len(secrets)
        return credentials

    def stats(self, routes: list[RouteSpec], candidates: list[_Cand]) -> dict[str, Any]:
        source_routes = [r for r in routes if not r.skip and not r.synthetic_marker]
        scoped_prefix_guards = sum(1 for c in candidates if c.kind_label == "prefix-guard")
        return {
            "source_routes": len(source_routes),
            "migrated_routes": sum(1 for c in candidates if not c.placeholder),
            "refused_routes": sum(1 for r in source_routes if r.refusals),
            "fail_closed_placeholders": sum(1 for c in candidates if c.placeholder and c.kind_label == "refused"),
            "synthetic_404_routes": sum(1 for c in candidates
                                        if c.kind_label in ("scope-default", "exact-guard", "prefix-guard")),
            "prefix_guards": self.guard_count + scoped_prefix_guards,
            "skipped_source_routes": sum(1 for r in routes if r.skip and not r.synthetic_marker),
            "proxies": len(candidates),
            "upstreams": len(self.upstream_id_by_key),
            "consumers": self.emitted_consumers,
            "plugin_configs": len(self.plugin_configs),
            "credentials_emitted": self.secrets_emitted,
        }


def _report_routes(routes: list[RouteSpec], report: Report) -> None:
    for route in routes:
        if route.skip or route.synthetic_marker:
            continue
        if route.refusals:
            outcome = ("A fail-closed placeholder answering HTTP 503 was emitted for its match."
                       if route.placeholder_emitted else
                       "No route was emitted; overlapping routes were refused with it.")
            reasons = "; ".join(route.refusals[:6])
            if len(route.refusals) > 6:
                reasons += f"; and {len(route.refusals) - 6} more"
            report.error("route-refused", route.ref, f"Not migrated: {reasons}. {outcome}",
                         "Recreate this route manually in Ferrum after reviewing the reasons.")


# What each source's projected read timeout meant there (only values the translators actually copy).
_SOURCE_READ_TIMEOUT = {
    "nginx": "proxy_read_timeout/grpc_read_timeout only bound the idle time between two successive reads from the "
             "upstream",
    "kong": "a service read_timeout only bounds the idle time between two successive reads from the upstream",
    "traefik": "forwardingTimeouts.responseHeaderTimeout only bounds the wait for response headers after the request "
               "has been written",
    "envoy": "the route timeout (15s when unset) bounds the complete upstream response; Ferrum's value is not a "
             "total deadline, so a response that keeps streaming can outlive it",
    "istio": "the VirtualService http timeout bounds the complete upstream response; Ferrum's value is not a total "
             "deadline, so a response that keeps streaming can outlive it",
}
_EDGE_READ_TIMEOUT = ("In Ferrum Edge v1.0.1, backend_read_timeout_ms is one setting applied separately to three "
                      "phases: waiting for response headers, idle time between streamed response frames, and the "
                      "total deadline for collecting a buffered client request body before dispatch "
                      "(backend_write_timeout_ms separately bounds idle time while writing the request body to the "
                      "backend).")


def _report_timeout_semantics(plan: Plan, routes: list[RouteSpec], report: Report) -> None:
    """Label projected backend timeouts as approximations: equal units do not mean equal semantics."""
    live = [r for r in routes if not r.skip and not r.refusals and r.termination is None and r.backend is not None]
    has_read = any(r.read_timeout_ms for r in live)
    has_other = any(r.connect_timeout_ms or r.write_timeout_ms for r in live)
    if not (has_read or has_other):
        return
    parts: list[str] = []
    if has_read:
        source = _SOURCE_READ_TIMEOUT.get(plan.platform, "the source's read timeout has its own semantics")
        parts.append(f"Source read timeouts were copied into backend_read_timeout_ms, but {source}. "
                     f"{_EDGE_READ_TIMEOUT}")
    if has_other:
        parts.append("Source connect and write timeouts were copied by name into backend_connect_timeout_ms and "
                     "backend_write_timeout_ms; their exact timing points in Ferrum were not runtime-verified.")
    parts.append("The numbers carry over, but the timing behavior is only an approximation: long pauses in "
                 "streamed responses, slow uploads or long-running responses can time out differently than in the "
                 "source.")
    report.warning("timeout-approximate", "backend timeouts", " ".join(parts),
                   "Review backend_*_timeout_ms on routes with streaming, long-polling or large uploads.")
