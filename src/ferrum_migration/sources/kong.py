"""Kong Gateway declarative config (DB-less ``kong.yml`` / decK dump) to the IR.

The input is treated as data. Supported: services, routes (nested or
top-level), upstreams/targets, consumers with key-auth / JWT (HMAC) / ACL
credentials, and global/service/route plugins listed in ``docs/mappings.md``.
Live Kong databases are never contacted; export with ``deck gateway dump``
first.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .. import matching, util
from ..errors import InputError
from ..model import BackendRef, ConsumerSpec, Plan, PluginSpec, ReportEntry, RouteSpec, Target, TlsSpec, UpstreamSpec
from ..redact import contains_secret_reference, safe_label
from ..safe_load import load_structured
from . import REAL_IP_ASSERTION_FLAG
from .common import (RATE_LIMIT_CAPPED_ACTION, RATE_LIMIT_PER_NODE, RATE_LIMIT_SYNC_ACTION,
                     STREAMING_BODY_LIMIT_ACTION, SourceContext, add_request_rules,
                     check_route_budget, cookie_path_ok, correlation_id_header_ok, cors_config, forwarded_header_rules,
                     hash_on_value,
                     has_explicit_default_origin_port, has_leading_zero_origin_port, header_name_ok, header_value_ok,
                     is_canonical_http_origin, mapping, mistyped, query_rule, rate_limit_capped_message,
                     rate_limit_quantity,
                     request_header_rule, response_header_rule, seq, retry_buffering_message, str_list,
                     streaming_body_limit_message)
from .object_fields import (KONG_ACTIVE_CHECK, KONG_HEALTHCHECKS, KONG_PLUGIN, KONG_PLUGIN_CONFIGS, KONG_ROUTE,
                            KONG_SERVICE, KONG_UPSTREAM, ObjectFields, report_omitted_fields)

PLATFORM = "kong"
HTTP_PROTOCOLS = {"http", "https", "grpc", "grpcs", "ws", "wss"}
STREAM_PROTOCOLS = {"tcp", "tls", "udp", "tls_passthrough"}
#: Kong service schema defaults (kong/db/schema/entities/services.lua).
KONG_DEFAULT_TIMEOUT_MS = 60_000
KONG_DEFAULT_RETRIES = 5
KONG_MAX_RETRIES = 32_767
TLS_PROTOCOLS = {"https", "grpcs", "wss"}
#: Ferrum verifies a backend's chain with rustls-webpki, which allows this many intermediate CAs (MAX_SUB_CA_COUNT,
#: src/verify_cert.rs, 0.103.16 in Ferrum Edge v1.7.0) and has no setting to lower it.
_FERRUM_CHAIN_MAX_INTERMEDIATES = 6
#: ``https_redirect_status_code`` values that make Kong redirect a plaintext request. The default, 426, only refuses it.
_HTTPS_REDIRECT_STATUSES = (301, 302, 307, 308)
SERVICE_SCHEMES = {"http": "http", "grpc": "http", "ws": "http", "https": "https", "grpcs": "https", "wss": "https"}
OBSERVABILITY_PLUGINS = {
    "prometheus", "datadog", "statsd", "statsd-advanced", "file-log", "http-log", "tcp-log", "udp-log",
    "syslog", "loggly", "zipkin", "opentelemetry", "kafka-log", "splunk", "app-dynamics",
}
COSMETIC_PLUGINS = {
    "proxy-cache": "response caching is not migrated: Kong restricts caching by content_type (default text/plain, "
                   "application/json) whereas Ferrum response_caching has no MIME allow-list, and an omitted scoped "
                   "override cannot suppress a global Ferrum cache",
    "acme": "certificate automation is not migrated; Ferrum supports ACME via FERRUM_ACME_* settings",
    "response-ratelimiting": None,
}
KNOWN_TOP_LEVEL = {"_format_version", "_transform", "_info", "_workspace", "_konnect", "services", "routes",
                   "upstreams", "consumers", "plugins", "certificates", "ca_certificates", "snis", "vaults",
                   "acls", "consumer_groups", "consumer_group_consumers", "consumer_group_plugins", "filter_chains",
                   "plugins_partials"}
_REGEX_HINT = re.compile(r"[\\^$*+?()\[\]{}|]")
CLIENT_IP_CHECKLIST = (
    "Check the client-address settings of every Kong node that served this configuration: trusted_ips in kong.conf "
    "or KONG_TRUSTED_IPS, and any set_real_ip_from injected through nginx_http_* / nginx_proxy_* directives or a "
    "custom NGINX template.")
_KEY_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
# Ferrum authentication plugins this translator can emit (from key-auth, basic-auth and jwt).
AUTH_PLUGINS = frozenset({"key_auth", "basic_auth", "jwt_auth"})
# Ferrum control plugins whose Kong equivalents execute BEFORE request-termination / redirect in Kong
# (ip-restriction, cors, jwt, key-auth, basic-auth, acl, rate-limiting, request-size-limiting), whereas
# Ferrum's priority-125 request_termination executes before all of them (and discards scoped plugins).
TERMINATION_PRECEDING_PLUGINS = frozenset({
    "ip_restriction", "cors", "jwt_auth", "key_auth", "basic_auth",
    "access_control", "rate_limiting", "request_size_limiting",
})
#: The Kong plugins those Ferrum controls come from: a refused global one still ran before termination in Kong.
KONG_TERMINATION_PRECEDING = {
    "ip-restriction": "ip_restriction", "cors": "cors", "jwt": "jwt_auth", "key-auth": "key_auth",
    "basic-auth": "basic_auth", "acl": "access_control", "rate-limiting": "rate_limiting",
    "request-size-limiting": "request_size_limiting",
}
#: Kong's bits for the attributes a route matches on (kong/router/traditional.lua MATCH_RULES). Routes that match on
#: headers, SNIs, sources or destinations are refused.
_MATCH_HOST, _MATCH_URI, _MATCH_METHOD = 0x40, 0x10, 0x08


@dataclass(frozen=True)
class _KongOrder:
    """What Kong sorts one path of a route by (it handles every path of a route as a route of its own)."""

    category: int
    plain_hosts: bool
    regex: bool
    regex_priority: int
    path_length: int
    #: The ``regex_priority`` of a path that is no regex: only some Kong versions before 3.0 sort by it.
    unused_priority: int = 0

    @property
    def weight(self) -> int:
        return self.category.bit_count()

    @property
    def rank(self) -> tuple[bool, bool, int, int]:
        """The order below the attribute count, the same in both routers for the attributes migrated here."""
        return (self.plain_hosts, self.regex, self.regex_priority, self.path_length)


def _compatible_prefers(a: _KongOrder, b: _KongOrder) -> bool | None:
    """``traditional_compatible``, the default since Kong 3.0 (kong/router/transform.lua ``get_priority``)."""
    key_a, key_b = (a.weight, a.rank), (b.weight, b.rank)
    return None if key_a == key_b else key_a > key_b


def _traditional_prefers(a: _KongOrder, b: _KongOrder, hosts_a: list[str], hosts_b: list[str]) -> bool | None:
    """``traditional`` (kong/router/traditional.lua ``sort_categories``, ``sort_routes``, ``find_match``).

    Routes that match on the same attributes form one category. Kong first tries the smallest set of the category's
    routes that share the request's host entry, path or method, and only then the whole category in order. A
    lower-ranked route therefore comes first when one of those sets holds it without the higher-ranked route.
    """
    if a.category != b.category:
        return (a.weight, a.category) > (b.weight, b.category)
    if a.rank == b.rank:
        return None
    a_first = a.rank > b.rank
    first, second = (a, b) if a_first else (b, a)
    first_hosts, second_hosts = (hosts_a, hosts_b) if a_first else (hosts_b, hosts_a)
    if (second.regex, second.path_length) > (first.regex, first.path_length):
        return None
    if first.plain_hosts == second.plain_hosts and second.unused_priority > first.unused_priority:
        return None
    wildcards = [host for host in first_hosts if host.startswith("*.")]
    if any(host not in first_hosts and any(matching.host_overlap(wildcard, host) for wildcard in wildcards)
           for host in second_hosts):
        return None
    return a_first


def _covering_wildcards(host: str) -> list[str]:
    """The other wildcard entries that cover a host entry: ``*.b.c`` and ``*.c`` for ``a.b.c``."""
    if util.normalize_host(host) is None:
        return []  # not a host name Ferrum can represent
    labels = host.split(".")
    return ["*." + ".".join(labels[start:]) for start in range(2 if host.startswith("*.") else 1, len(labels))]


def _same_handling(a: RouteSpec, b: RouteSpec) -> bool:
    """Whether both routes treat a request alike, so that it does not matter which one is chosen."""
    if a.refusals or b.refusals:
        return False
    if a.termination is None and any(route.strip and route.kind != "hostonly" for route in (a, b)):
        return False
    return all(getattr(a, name) == getattr(b, name) for name in (
        "termination", "backend", "backend_path", "preserve_host", "retry", "connect_timeout_ms", "read_timeout_ms",
        "write_timeout_ms", "requires_tls", "protocols")) and (
        [(p.name, p.config, p.shared_key) for p in a.plugins] == [(p.name, p.config, p.shared_key) for p in b.plugins])


class _PathRoutes:
    """The prefix and host-only routes of one path, found by host or by Kong order."""

    def __init__(self) -> None:
        self.by_host: dict[str, list[RouteSpec]] = {}
        self.under_wildcard: dict[str, list[RouteSpec]] = {}
        self.named: dict[_KongOrder, list[RouteSpec]] = {}
        self.any_host: dict[_KongOrder, list[RouteSpec]] = {}

    def add(self, route: RouteSpec, order: _KongOrder) -> None:
        (self.named if route.hosts else self.any_host).setdefault(order, []).append(route)
        for host in route.hosts or []:
            self.by_host.setdefault(host, []).append(route)
            for wildcard in _covering_wildcards(host):
                self.under_wildcard.setdefault(wildcard, []).append(route)

    def sharing_a_host(self, hosts: list[str]) -> list[RouteSpec]:
        """The routes whose own host entries overlap ``hosts``."""
        found: dict[int, RouteSpec] = {}
        for host in hosts:
            for table, key in ((self.by_host, host), (self.under_wildcard, host),
                               *((self.by_host, wildcard) for wildcard in _covering_wildcards(host))):
                for route in table.get(key, []):
                    found[id(route)] = route
        return list(found.values())


def translate(text: str, fmt: str, ctx: SourceContext) -> Plan:
    documents = load_structured(text, fmt, ctx.limits, allow_multi=False)
    if not documents or not isinstance(documents[0], dict):
        raise InputError("Kong declarative config must be a mapping at the top level")
    return _Kong(documents[0], ctx).run()


def _ref_key(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("name", "id", "username", "custom_id"):
            if isinstance(value.get(key), str):
                return value[key]
    return None


def _active_filter_chains(raw_chains: Any) -> tuple[bool, bool]:
    """Return ``(has_active_or_malformed, malformed)`` for a nested ``filter_chains`` field."""
    if raw_chains is None:
        return False, False
    if not isinstance(raw_chains, list):
        return True, True
    active = False
    for entry in raw_chains:
        if not isinstance(entry, dict):
            return True, True
        if entry.get("enabled") is False:
            continue
        active = True
    return active, False


def _has_dynamic_ordering(raw_ordering: Any) -> bool:
    if not raw_ordering:
        return False
    if not isinstance(raw_ordering, dict):
        return True
    for key, value in raw_ordering.items():
        if key not in ("before", "after"):
            if value:
                return True
            continue
        if not value:
            continue
        if not isinstance(value, dict):
            return True
        if any(bool(v) for v in value.values()):
            return True
    return False


class _Plugin:
    __slots__ = ("raw", "name", "level", "owner")

    def __init__(self, raw: dict, level: str, owner: str | None) -> None:
        self.raw = raw
        self.name = str(raw.get("name", ""))
        self.level = level
        self.owner = owner


class _Kong:
    def __init__(self, root: dict, ctx: SourceContext) -> None:
        self.root = root
        self.ctx = ctx
        self.report = ctx.report
        self.plan = Plan(platform=PLATFORM)
        self.services: list[tuple[str, dict]] = []
        self.service_map: dict[str, dict] = {}
        self.service_by_id: dict[str, list[str]] = {}
        self.service_by_name: dict[str, list[str]] = {}
        self.routes: list[tuple[dict, str | None, str]] = []
        self.route_by_id: dict[str, list[int]] = {}
        self.route_by_name: dict[str, list[int]] = {}
        self.upstreams: dict[str, dict] = {}
        self.plugins: list[_Plugin] = []
        self.plugins_by_owner: dict[tuple[str, str | None], list[_Plugin]] = {}
        self.plugins_by_id: dict[str, list[_Plugin]] = {}
        self.consumer_plugin_ids: set[str] = set()
        self.partial_linked_plugins: set[int] = set()
        self.pending_nested_route_plugins: list[tuple[dict, int, str | None]] = []
        self.pending_nested_service_plugins: list[tuple[dict, str]] = []
        self.consumer_quarantine: dict[str, list[str]] = {}
        self.consumer_quarantine_by_idx: dict[int, list[str]] = {}
        self.consumer_by_id: dict[str, list[int]] = {}
        self.consumer_by_username: dict[str, list[int]] = {}
        self.consumer_by_custom_id: dict[str, list[int]] = {}
        self.group_by_id: dict[str, list[int]] = {}
        self.group_by_name: dict[str, list[int]] = {}
        self.group_members_by_idx: dict[int, set[int]] = {}
        self.unresolved_consumer_groups: list[str] = []
        self.top_acls_by_consumer: dict[int, list[str]] = {}
        self.unresolved_acls: list[str] = []
        self.jwt_algorithm = "HS256"
        self.format_version = "3.0"
        self.pretransformed = False
        self.global_correlation_id: tuple[_Plugin, PluginSpec] | None = None
        self.global_cors: PluginSpec | None = None
        self.global_cors_refusal: str | None = None
        self.has_global_termination: bool = False
        self.forwarded_headers_replaced = False
        self.global_termination: tuple[str, dict] | None = None
        self.stream_only_plugins_reported: set[int] = set()
        #: Per RouteSpec (by id): the index of its Kong route and what Kong orders it by.
        self.order: dict[int, tuple[int, _KongOrder]] = {}
        self.filter_chain_services: set[str] = set()
        self.service_inline_filter_chains: set[str] = set()
        self.filter_chain_routes: set[int] = set()
        self.disabled_services: set[str] = set()
        self.invalid_enabled_services: set[str] = set()
        self.unresolved_service_routes: set[int] = set()
        self.disabled_routes_skipped: bool = False
        self.disabled_expression_routes: bool = False
        #: A client-IP based control (ip-restriction, rate-limiting by IP, hash_on ip) was translated on the
        #: operator's statement that trusted_ips is empty.
        self.client_ip_asserted_used = False
        #: Routes that redirect plaintext requests to HTTPS.
        self.https_redirects: list[tuple[str, RouteSpec]] = []

    # ------------------------------------------------------------ indexing

    def run(self) -> Plan:
        root = self.root
        version = root.get("_format_version")
        if version is None:
            self.report.info("kong-format-version", "-", "No _format_version; assuming Kong 3.x semantics.")
        elif str(version) not in ("1.1", "2.1", "3.0"):
            self.report.warning("kong-format-version", "-",
                                f"Unrecognized _format_version {safe_label(version, 16)}; assuming 3.x semantics.")
        else:
            self.format_version = str(version)
        for key in root:
            if key not in KNOWN_TOP_LEVEL:
                self.report.error("kong-entity-unsupported", f"kong {safe_label(key, 40)}",
                                  "This entity type is not migrated.", "Recreate it manually in Ferrum if needed.")
        if root.get("vaults"):
            self.report.error("kong-vaults", "kong vaults",
                              "Vault definitions are not migrated; any {vault://...} reference is refused.",
                              "Store secrets in Ferrum's supported secret sources (*_FILE, Vault, cloud managers).")
        for key in ("_workspace", "_konnect", "_info"):
            if key in root:
                self.report.info("kong-metadata", f"kong {key}", "Kong workspace/Konnect metadata is safely ignored.")
        if any(key in root for key in ("_info", "_konnect", "_workspace")):
            self.report.info("kong-input-flavor", "-",
                             "Input carries decK metadata (_info/_konnect/_workspace): treated as a decK dump. decK "
                             "dumps and DB-less kong.yml share one schema, so --from kong handles both; no extra "
                             "flag is needed.")
        else:
            self.report.info("kong-input-flavor", "-",
                             "No decK metadata found: treated as Kong declarative config (DB-less kong.yml or a decK "
                             "dump without metadata; both share one schema and are handled identically).")
        self.pretransformed = root.get("_transform") is False
        withheld_kinds = sum(len(seq(consumer.get(kind))) for consumer in seq(root.get("consumers"))
                             if isinstance(consumer, dict) for kind in ("keyauth_credentials", "jwt_secrets"))
        if self.pretransformed and not withheld_kinds:
            self.report.info("kong-transform", "-", "_transform: false (credential fields pre-transformed); this "
                             "input has no key-auth or JWT credentials.")
        elif self.pretransformed:
            self.report.error("kong-transform", "-",
                              "_transform: false declares credential fields as already transformed (stored values, "
                              "not what clients send). Key-auth keys and JWT secrets from this input are therefore "
                              "not migrated, even with --include-secrets (fail closed).",
                              "Issue new credentials in Ferrum.")
        self._index_upstreams()
        consumers = self._index_consumers()
        self._index_services()
        self._index_top_routes()
        self._index_pending_nested_plugins()
        self._index_top_plugins()
        self._index_top_plugins_partials()
        self._index_top_filter_chains()
        self._decide_jwt_algorithm(consumers)
        self._translate_globals()
        check_route_budget(len(self.routes), self.ctx.limits)
        for index, (route, service_key, ref) in enumerate(self.routes):
            self._build_route(route, service_key, ref, index)
        check_route_budget(len(self.plan.routes), self.ctx.limits)
        self._check_disabled_service_interactions()
        self._check_regex_overlaps()
        self._check_route_order()
        self._build_consumers(consumers)
        self._note_certificates()
        # Counted once the emitter has applied its own refusals (route conflicts, global plugins).
        self.plan.final_route_reports.append(self._report_retries)
        self.plan.final_route_reports.append(self._report_https_redirects)
        if self.forwarded_headers_replaced:
            self.report.warning(
                "kong-forwarded-headers", "kong forwarding headers",
                "Kong sends the backend its own X-Forwarded-Port, X-Forwarded-Path and, for a stripped path, "
                "X-Forwarded-Prefix. Ferrum generates none of them, so the migrated routes set X-Forwarded-Prefix to "
                "the path they strip and remove the other values a client or proxy sent (also those of a proxy in "
                "trusted_ips, which Kong passes on).",
                "Check that no backend needs X-Forwarded-Port or X-Forwarded-Path; X-Forwarded-Proto and "
                "X-Forwarded-Host are still sent.")
        if self.client_ip_asserted_used:
            self.report.warning(
                "kong-trusted-ips-asserted", "kong client address",
                f"Client-IP based controls were translated on the operator's statement ({REAL_IP_ASSERTION_FLAG}) "
                "that Kong's trusted_ips is empty and no other set_real_ip_from applies, so Kong evaluated them "
                "against the connection's address, as Ferrum does without FERRUM_TRUSTED_PROXIES. The tool did not "
                "and cannot verify it.",
                "Re-check whenever Kong's trusted_ips, real_ip_header or injected NGINX directives change; with a "
                "non-empty trusted_ips the migrated controls would evaluate the load balancer's address.")
        return self.plan

    def _report_fields(self, fields: ObjectFields, item: dict, ref: str) -> None:
        report_omitted_fields(self.report, PLATFORM, ref, fields.label, fields.omitted(item))

    def _client_ip_control(self, ref: str, what: str) -> tuple | None:
        """Gate a control keyed on the client address (ip-restriction, rate-limiting by IP).

        Kong evaluates these against ``$remote_addr`` as NGINX's realip module resolves it from kong.conf
        ``trusted_ips`` (rendered as ``set_real_ip_from``), ``real_ip_header`` and ``real_ip_recursive``
        (ip-restriction reads ``binary_remote_addr``; rate-limiting ``kong.client.get_forwarded_ip()``). None of that
        is in the declarative input. Ferrum's ``ip_restriction`` and ``limit_by: ip`` use the socket peer unless
        ``FERRUM_TRUSTED_PROXIES`` is set. Kong's default (empty ``trusted_ips``) is the socket peer too, so the
        translation is exact only on the operator's statement; without it the plugin is refused (fail closed),
        because behind a load balancer in an allowed range the migrated control would admit every client.
        Returns ``None`` when the control may be translated, else the refusal outcome.
        """
        if self.ctx.kong_trusted_ips_empty:
            self.client_ip_asserted_used = True
            return None
        self.report.error(
            "kong-client-ip-unverified", ref,
            f"Kong evaluates {what} against the client address its NGINX realip configuration resolves from kong.conf "
            "(trusted_ips, real_ip_header, real_ip_recursive), which the declarative input does not contain. With a "
            "non-empty trusted_ips, Ferrum without FERRUM_TRUSTED_PROXIES would evaluate the proxy's address instead "
            "(behind a load balancer in an allowed range, admitting every client), so the routes this plugin applies "
            "to were refused (fail closed).",
            f"{CLIENT_IP_CHECKLIST} If none is set (Kong's default), convert again with {REAL_IP_ASSERTION_FLAG}. "
            "Otherwise configure FERRUM_TRUSTED_PROXIES (and FERRUM_REAL_IP_HEADER) to match and recreate the "
            "plugin manually.")
        return ("refuse", f"{what} depends on Kong's trusted_ips, which the input does not contain (see "
                          f"{REAL_IP_ASSERTION_FLAG})")

    def _index_upstreams(self) -> None:
        for index, upstream in enumerate(seq(self.root.get("upstreams"))):
            if isinstance(upstream, dict) and isinstance(upstream.get("name"), str):
                self.upstreams[upstream["name"]] = upstream
            else:
                self.report.error("kong-upstream-invalid", f"kong upstream #{index + 1}", "Upstream without a name; skipped.")

    def _index_services(self) -> None:
        for index, service in enumerate(seq(self.root.get("services"))):
            if not isinstance(service, dict):
                raise InputError("every Kong service must be a mapping")
            name = service.get("name") or service.get("id") or f"service-{index + 1}"
            key = str(name)
            if key in self.service_map:
                raise InputError("duplicate Kong service name/id")
            self.services.append((key, service))
            self.service_map[key] = service
            if "enabled" in service:
                raw_enabled = service["enabled"]
                if raw_enabled is False:
                    self.disabled_services.add(key)
                    self.report.warning(
                        "kong-service-disabled",
                        f"kong service '{safe_label(key)}'",
                        "Service has enabled: false; Kong treats its routes as non-existent, so its routes were omitted.",
                    )
                elif raw_enabled is not True:
                    self.invalid_enabled_services.add(key)
                    self.report.error(
                        "kong-service-enabled-invalid",
                        f"kong service '{safe_label(key)}'",
                        "Service has a non-boolean enabled field; its routes are refused (fail closed).",
                        "Set enabled to a YAML/JSON boolean (true or false) and convert again.",
                    )
            svc_fc_active, _svc_fc_bad = _active_filter_chains(service.get("filter_chains"))
            if svc_fc_active and key not in self.disabled_services:
                self.service_inline_filter_chains.add(key)
            if isinstance(service.get("name"), str):
                self.service_by_name.setdefault(service["name"], []).append(key)
            if isinstance(service.get("id"), str):
                self.service_by_id.setdefault(service["id"], []).append(key)
            for plugin in _entries(service, "plugins"):
                if "route" in plugin and plugin.get("route") is not None:
                    self.pending_nested_service_plugins.append((plugin, key))
                else:
                    self._register_plugin(plugin, "service", key)
            for route in _entries(service, "routes"):
                self._register_route(route, key)

    def _register_route(self, route: dict, service_key: str | None) -> None:
        index = len(self.routes)
        label = route.get("name") or route.get("id") or f"route-{index + 1}"
        ref = f"kong route '{safe_label(label)}'"
        self.routes.append((route, service_key, ref))
        if isinstance(route.get("name"), str):
            self.route_by_name.setdefault(route["name"], []).append(index)
        if isinstance(route.get("id"), str):
            self.route_by_id.setdefault(route["id"], []).append(index)
        for plugin in _entries(route, "plugins"):
            if "service" in plugin and plugin.get("service") is not None:
                self.pending_nested_route_plugins.append((plugin, index, service_key))
            else:
                self._register_plugin(plugin, "route", str(index))

    def _index_pending_nested_plugins(self) -> None:
        for plugin, route_idx, owner_service_key in self.pending_nested_route_plugins:
            if plugin.get("consumer") is not None or plugin.get("consumer_group") is not None:
                self._register_plugin(plugin, "consumer", None)
                continue
            svc_key = self._resolve_service_ref(plugin.get("service"))
            if svc_key is not None and svc_key == owner_service_key:
                self._register_plugin(plugin, "route_service", str(route_idx))
            else:
                pname = safe_label(plugin.get("name"), 40)
                self.report.error("kong-plugin-orphan", f"kong plugin {pname}",
                                  "Nested route plugin has an unknown, ambiguous or mismatched service reference; "
                                  "every route is refused (fail closed).")
                if plugin.get("enabled") is not False:
                    self._add_global_refusal("a nested route plugin has an unresolvable service reference")
        for plugin, service_key in self.pending_nested_service_plugins:
            if plugin.get("consumer") is not None or plugin.get("consumer_group") is not None:
                self._register_plugin(plugin, "consumer", None)
                continue
            route_idx = self._resolve_route_ref(plugin.get("route"))
            if route_idx is not None and self.routes[route_idx][1] == service_key:
                self._register_plugin(plugin, "route_service", str(route_idx))
            else:
                pname = safe_label(plugin.get("name"), 40)
                self.report.error("kong-plugin-orphan", f"kong plugin {pname}",
                                  "Nested service plugin has an unknown, ambiguous or mismatched route reference; "
                                  "every route is refused (fail closed).")
                if plugin.get("enabled") is not False:
                    self._add_global_refusal("a nested service plugin has an unresolvable route reference")

    def _index_top_routes(self) -> None:
        for route in seq(self.root.get("routes")):
            if not isinstance(route, dict):
                raise InputError("every Kong route must be a mapping")
            has_service = "service" in route and route.get("service") is not None
            service_key = self._resolve_service_ref(route.get("service")) if has_service else None
            route_idx = len(self.routes)
            if has_service and service_key is None:
                self.unresolved_service_routes.add(route_idx)
            self._register_route(route, service_key)

    def _add_global_refusal(self, reason: str) -> None:
        if reason not in self.plan.global_refusals:
            self.plan.global_refusals.append(reason)

    @staticmethod
    def _unique_ref_match(ref: str, *tables: dict[str, list[Any]]) -> Any | None:
        """Resolve an untyped string reference in O(1) without copying ambiguous candidate lists."""
        matched: Any | None = None
        for table in tables:
            candidates = table.get(ref)
            if not candidates:
                continue
            if len(candidates) > 1:
                return None
            if matched is not None and matched != candidates[0]:
                return None
            matched = candidates[0]
        return matched

    def _resolve_typed_ref(self, ref: Any, by_id: dict[str, list[Any]], by_name: dict[str, list[Any]]) -> Any | None:
        """Resolve an entity reference strictly by typed dict fields (``id`` / ``name``) or unique string."""
        if isinstance(ref, dict):
            if any(k not in ("id", "name") for k in ref):
                return None
            matched: Any | None = None
            seen_field = False
            for field, table in (("id", by_id), ("name", by_name)):
                val = ref.get(field)
                if val is None:
                    continue
                if not isinstance(val, str):
                    return None
                seen_field = True
                candidates = table.get(val, [])
                if len(candidates) != 1:
                    return None
                if matched is not None and matched != candidates[0]:
                    return None
                matched = candidates[0]
            return matched if seen_field else None
        if isinstance(ref, str):
            return self._unique_ref_match(ref, by_id, by_name)
        return None

    def _ref_matches_any(self, ref: Any, by_id: dict[str, list[Any]], by_name: dict[str, list[Any]]) -> bool:
        if isinstance(ref, dict):
            for field, table in (("id", by_id), ("name", by_name)):
                val = ref.get(field)
                if isinstance(val, str) and table.get(val):
                    return True
            return False
        if isinstance(ref, str):
            return bool(by_id.get(ref) or by_name.get(ref))
        return False

    def _resolve_service_ref(self, ref: Any) -> str | None:
        return self._resolve_typed_ref(ref, self.service_by_id, self.service_by_name)

    def _resolve_route_ref(self, ref: Any) -> int | None:
        return self._resolve_typed_ref(ref, self.route_by_id, self.route_by_name)

    def _resolve_consumer_ref(self, ref: Any) -> int | None:
        """Resolve a Kong consumer reference to a unique declared consumer index, matching typed dict fields strictly."""
        if isinstance(ref, dict):
            tables = (("id", self.consumer_by_id), ("username", self.consumer_by_username),
                      ("custom_id", self.consumer_by_custom_id))
            matched: int | None = None
            seen_field = False
            for field, table in tables:
                val = ref.get(field)
                if val is None:
                    continue
                if not isinstance(val, str):
                    return None
                seen_field = True
                indices = table.get(val, [])
                if len(indices) != 1:
                    return None
                if matched is not None and matched != indices[0]:
                    return None
                matched = indices[0]
            return matched if seen_field else None
        if isinstance(ref, str):
            return self._unique_ref_match(ref, self.consumer_by_id, self.consumer_by_username,
                                          self.consumer_by_custom_id)
        return None

    def _resolve_group_ref(self, ref: Any) -> int | None:
        """Resolve a Kong consumer_group reference to a unique declared group index."""
        if isinstance(ref, dict):
            tables = (("id", self.group_by_id), ("name", self.group_by_name))
            matched: int | None = None
            seen_field = False
            for field, table in tables:
                val = ref.get(field)
                if val is None:
                    continue
                if not isinstance(val, str):
                    return None
                seen_field = True
                indices = table.get(val, [])
                if len(indices) != 1:
                    return None
                if matched is not None and matched != indices[0]:
                    return None
                matched = indices[0]
            return matched if seen_field else None
        if isinstance(ref, str):
            return self._unique_ref_match(ref, self.group_by_id, self.group_by_name)
        return None

    def _matching_consumer_indices(self, ref: Any) -> set[int]:
        """All declared consumer indices matching any field of ``ref`` (used to fail closed on ambiguous refs)."""
        matches: set[int] = set()
        if isinstance(ref, dict):
            for field, table in (("id", self.consumer_by_id), ("username", self.consumer_by_username),
                                 ("custom_id", self.consumer_by_custom_id)):
                val = ref.get(field)
                if isinstance(val, str):
                    matches.update(table.get(val, ()))
        elif isinstance(ref, str):
            matches.update(self.consumer_by_id.get(ref, ()))
            matches.update(self.consumer_by_username.get(ref, ()))
            matches.update(self.consumer_by_custom_id.get(ref, ()))
        return matches

    def _register_plugin(self, raw: dict, level: str, owner: str | None) -> None:
        raw_consumer = raw.get("consumer")
        raw_group = raw.get("consumer_group")
        has_consumer = "consumer" in raw and raw_consumer is not None
        has_group = "consumer_group" in raw and raw_group is not None
        if has_consumer or has_group:
            if isinstance(raw.get("id"), str):
                self.consumer_plugin_ids.add(raw["id"])
            pname = safe_label(raw.get("name"), 40)
            if raw.get("enabled") is not False and self._raw_uses_partials(raw):
                self.report.error("kong-plugin-partials", f"kong consumer plugin {pname}",
                                  "Consumer-scoped plugin references Kong 3.x partials which are not resolved "
                                  "offline; affected consumers are quarantined (fail closed).")
            if has_consumer:
                cidx = self._resolve_consumer_ref(raw_consumer)
                if cidx is not None:
                    self.consumer_quarantine_by_idx.setdefault(cidx, []).append(
                        f"plugin {pname} is scoped to this consumer and has no Ferrum equivalent")
                else:
                    matched = self._matching_consumer_indices(raw_consumer)
                    for idx in matched:
                        self.consumer_quarantine_by_idx.setdefault(idx, []).append(
                            f"plugin {pname} has an ambiguous or conflicting consumer reference")
                    self.unresolved_consumer_groups.append(
                        f"plugin {pname} references an ambiguous or undeclared consumer")
                    self.report.error("kong-consumer-quarantined", f"kong plugin {pname}",
                                      "Consumer-scoped plugin references an ambiguous or undeclared consumer; "
                                      "matched consumers are quarantined and authenticated routes fail closed.")
            if has_group:
                gidx = self._resolve_group_ref(raw_group)
                glabel = safe_label(_ref_key(raw_group) or "?", 40)
                if gidx is None:
                    self.unresolved_consumer_groups.append(
                        f"plugin {pname} references an undeclared or ambiguous consumer group {glabel}")
                else:
                    for member_idx in self.group_members_by_idx.get(gidx, set()):
                        self.consumer_quarantine_by_idx.setdefault(member_idx, []).append(
                            f"plugin {pname} is scoped to consumer group {glabel} and has no Ferrum equivalent")
                self.report.error("kong-consumer-group", f"kong plugin {pname}",
                                  f"Plugin is scoped to consumer group {glabel}, which is not migrated; members "
                                  "are quarantined (credentials withheld).")
            return
        plugin = _Plugin(raw, level, owner)
        self.plugins.append(plugin)
        self.plugins_by_owner.setdefault((level, owner), []).append(plugin)
        if isinstance(raw.get("id"), str):
            self.plugins_by_id.setdefault(raw["id"], []).append(plugin)

    def _index_top_plugins(self) -> None:
        for raw in seq(self.root.get("plugins")):
            if not isinstance(raw, dict):
                raise InputError("every Kong plugin must be a mapping")
            has_route = "route" in raw and raw.get("route") is not None
            has_service = "service" in raw and raw.get("service") is not None
            pname = safe_label(raw.get("name"), 40)
            if raw.get("consumer") is not None or raw.get("consumer_group") is not None:
                self._register_plugin(raw, "consumer", None)
            elif has_route and has_service:
                route_idx = self._resolve_route_ref(raw.get("route"))
                service_key = self._resolve_service_ref(raw.get("service"))
                if route_idx is not None and service_key is not None and self.routes[route_idx][1] == service_key:
                    self._register_plugin(raw, "route_service", str(route_idx))
                else:
                    self.report.error("kong-plugin-orphan", f"kong plugin {pname}",
                                      "Plugin has an unknown, ambiguous or mismatched route/service reference; "
                                      "every route is refused (fail closed).")
                    if raw.get("enabled") is not False:
                        self._add_global_refusal("a top-level plugin has an unresolvable route/service reference")
            elif has_route:
                route_ref = raw.get("route")
                route_idx = self._resolve_route_ref(route_ref)
                if route_idx is None:
                    malformed = not self._ref_shape_valid(route_ref)
                    ambiguous = self._ref_matches_any(route_ref, self.route_by_id, self.route_by_name)
                    if (malformed or ambiguous) and raw.get("enabled") is not False:
                        kind = "malformed" if malformed else "ambiguous"
                        self.report.error("kong-plugin-orphan", f"kong plugin {pname}",
                                          f"Plugin has a {kind} route reference; every route is refused "
                                          "(fail closed).")
                        self._add_global_refusal(f"a top-level plugin has a {kind} route reference")
                    else:
                        self.report.error("kong-plugin-orphan", f"kong plugin {pname}",
                                          "Plugin references an unknown route; ignored.")
                    continue
                self._register_plugin(raw, "route", str(route_idx))
            elif has_service:
                service_ref = raw.get("service")
                service_key = self._resolve_service_ref(service_ref)
                if service_key is None:
                    malformed = not self._ref_shape_valid(service_ref)
                    ambiguous = self._ref_matches_any(service_ref, self.service_by_id, self.service_by_name)
                    if (malformed or ambiguous) and raw.get("enabled") is not False:
                        kind = "malformed" if malformed else "ambiguous"
                        self.report.error("kong-plugin-orphan", f"kong plugin {pname}",
                                          f"Plugin has a {kind} service reference; every route is refused "
                                          "(fail closed).")
                        self._add_global_refusal(f"a top-level plugin has a {kind} service reference")
                    else:
                        self.report.error("kong-plugin-orphan", f"kong plugin {pname}",
                                          "Plugin references an unknown service; ignored.")
                    continue
                self._register_plugin(raw, "service", service_key)
            else:
                self._register_plugin(raw, "global", None)

    def _index_top_plugins_partials(self) -> None:
        if "plugins_partials" not in self.root or self.root["plugins_partials"] is None:
            return
        raw_links = self.root["plugins_partials"]
        global_reason = "Kong DB-less plugins_partials cannot be resolved offline"
        if not isinstance(raw_links, list):
            self._add_global_refusal(global_reason)
            self.report.error("kong-plugin-partials", "kong plugins_partials",
                              "Top-level plugins_partials is not a list; partial-backed plugins cannot be resolved "
                              "offline, so every route is refused (fail closed).")
            return
        for index, entry in enumerate(raw_links):
            link_ref = f"kong plugins_partials #{index + 1}"
            if not isinstance(entry, dict):
                self._add_global_refusal(global_reason)
                self.report.error("kong-plugin-partials", link_ref,
                                  "Top-level plugins_partials contains a malformed entry; every route is refused "
                                  "(fail closed).")
                continue
            plugin_ref = entry.get("plugin")
            plugin_id: str | None = None
            if isinstance(plugin_ref, str):
                plugin_id = plugin_ref
            elif isinstance(plugin_ref, dict) and set(plugin_ref.keys()) == {"id"} and isinstance(plugin_ref["id"], str):
                plugin_id = plugin_ref["id"]
            if plugin_id is not None:
                matches = self.plugins_by_id.get(plugin_id, [])
                if len(matches) == 1 and plugin_id not in self.consumer_plugin_ids:
                    self.partial_linked_plugins.add(id(matches[0]))
                    continue
                if not matches and plugin_id in self.consumer_plugin_ids:
                    self.report.error("kong-plugin-partials", link_ref,
                                      "plugins_partials links a consumer-scoped plugin; affected consumer is "
                                      "quarantined.")
                    continue
            self._add_global_refusal(global_reason)
            self.report.error("kong-plugin-partials", link_ref,
                              "Top-level plugins_partials references an unknown, ambiguous or malformed plugin; "
                              "every route is refused (fail closed).")

    def _index_top_filter_chains(self) -> None:
        if "filter_chains" not in self.root or self.root["filter_chains"] is None:
            return
        raw_chains = self.root["filter_chains"]
        global_reason = "Kong Wasm filter_chains are not supported"
        if not isinstance(raw_chains, list):
            self._add_global_refusal(global_reason)
            self.report.error("kong-filter-chain-unsupported", "kong filter_chains",
                              "Top-level filter_chains is not a list; Wasm filter chains are not supported, so every "
                              "route is refused (fail closed).")
            return
        for index, entry in enumerate(raw_chains):
            if not isinstance(entry, dict):
                self._add_global_refusal(global_reason)
                self.report.error("kong-filter-chain-unsupported", f"kong filter_chain #{index + 1}",
                                  "Top-level filter_chains contains a malformed entry; every route is refused "
                                  "(fail closed).")
                continue
            if entry.get("enabled") is False:
                continue
            fc_label = safe_label(entry.get("name") or entry.get("id") or f"filter_chain-{index + 1}", 40)
            fc_ref = f"kong filter_chain '{fc_label}'"
            has_route = "route" in entry and entry.get("route") is not None
            has_service = "service" in entry and entry.get("service") is not None
            if has_route and has_service:
                route_idx = self._resolve_route_ref(entry.get("route"))
                service_key = self._resolve_service_ref(entry.get("service"))
                if route_idx is not None and service_key is not None and self.routes[route_idx][1] == service_key:
                    if service_key in self.disabled_services:
                        continue
                    self.filter_chain_routes.add(route_idx)
                    self.report.error("kong-filter-chain-unsupported", fc_ref,
                                      "Kong Wasm filter_chains are not supported; the attached route is refused "
                                      "(fail closed).")
                else:
                    self._add_global_refusal(global_reason)
                    self.report.error("kong-filter-chain-unsupported", fc_ref,
                                      "Kong Wasm filter_chain has an unresolvable, ambiguous or mismatched "
                                      "route/service reference; every route is refused (fail closed).")
            elif has_route:
                route_idx = self._resolve_route_ref(entry.get("route"))
                if route_idx is not None:
                    if self.routes[route_idx][1] in self.disabled_services:
                        continue
                    self.filter_chain_routes.add(route_idx)
                    self.report.error("kong-filter-chain-unsupported", fc_ref,
                                      "Kong Wasm filter_chains are not supported; the attached route is refused "
                                      "(fail closed).")
                else:
                    self._add_global_refusal(global_reason)
                    self.report.error("kong-filter-chain-unsupported", fc_ref,
                                      "Kong Wasm filter_chain references an unknown, ambiguous or malformed route; "
                                      "every route is refused (fail closed).")
            elif has_service:
                service_key = self._resolve_service_ref(entry.get("service"))
                if service_key is not None:
                    if service_key in self.disabled_services:
                        continue
                    self.filter_chain_services.add(service_key)
                    self.report.error("kong-filter-chain-unsupported", fc_ref,
                                      "Kong Wasm filter_chains are not supported; routes on the attached service are "
                                      "refused (fail closed).")
                else:
                    self._add_global_refusal(global_reason)
                    self.report.error("kong-filter-chain-unsupported", fc_ref,
                                      "Kong Wasm filter_chain references an unknown, ambiguous or malformed service; "
                                      "every route is refused (fail closed).")
            else:
                self._add_global_refusal(global_reason)
                self.report.error("kong-filter-chain-unsupported", fc_ref,
                                  "Kong Wasm filter_chains are not supported; every route is refused (fail closed).")

    # ------------------------------------------------------------ consumers

    def _index_consumers(self) -> list[dict]:
        consumers = []
        for index, consumer in enumerate(seq(self.root.get("consumers"))):
            if not isinstance(consumer, dict):
                raise InputError("every Kong consumer must be a mapping")
            consumers.append(consumer)
            if isinstance(consumer.get("id"), str):
                self.consumer_by_id.setdefault(consumer["id"], []).append(index)
            if isinstance(consumer.get("username"), str):
                self.consumer_by_username.setdefault(consumer["username"], []).append(index)
            if isinstance(consumer.get("custom_id"), str):
                self.consumer_by_custom_id.setdefault(consumer["custom_id"], []).append(index)
            for plugin in _entries(consumer, "plugins"):
                if isinstance(plugin.get("id"), str):
                    self.consumer_plugin_ids.add(plugin["id"])
                if plugin.get("enabled") is not False and self._raw_uses_partials(plugin):
                    pname = safe_label(plugin.get("name"), 40)
                    self.report.error("kong-plugin-partials", f"kong consumer plugin {pname}",
                                      "Consumer-scoped plugin references Kong 3.x partials which are not resolved "
                                      "offline; consumer is quarantined (fail closed).")
                self.consumer_quarantine_by_idx.setdefault(index, []).append(
                    f"plugin {safe_label(plugin.get('name'), 40)} is scoped to this consumer and has no Ferrum "
                    "equivalent")
        # Top-level DB-less ACL records associate consumers with ACL groups; resolve typed references strictly
        # before emitting credentials so deny-lists cannot be bypassed and allow-lists cannot widen.
        raw_acls = self.root.get("acls")
        if raw_acls is not None and not isinstance(raw_acls, list):
            self.unresolved_acls.append("top-level acls is not a list")
            self.report.error("kong-acl-unresolved", "kong acls",
                              "Top-level acls is not a list; ACL membership cannot be resolved safely (fail closed).")
        for entry in seq(raw_acls):
            if not isinstance(entry, dict):
                self.unresolved_acls.append("top-level acls contains a malformed entry")
                self.report.error("kong-acl-unresolved", "kong acls",
                                  "Top-level acls contains a malformed entry; affected consumers and ACL-protected "
                                  "routes are failed closed.")
                continue
            cidx = self._resolve_consumer_ref(entry.get("consumer"))
            group = entry.get("group")
            if cidx is None or not isinstance(group, str):
                self.unresolved_acls.append("top-level acls entry cannot be resolved uniquely to a consumer and group")
                self.report.error("kong-acl-unresolved", "kong acls",
                                  "A top-level ACL record could not be resolved uniquely to a declared consumer and "
                                  "group; consumers are quarantined and ACL-protected routes are refused (fail closed).")
                continue
            self.top_acls_by_consumer.setdefault(cidx, []).append(group)
        groups_with_plugins: set[int] = set()
        raw_groups = self.root.get("consumer_groups")
        if raw_groups is not None and not isinstance(raw_groups, list):
            self.unresolved_consumer_groups.append("consumer_groups has unexpected shape")
            self.report.error("kong-consumer-group", "kong consumer_groups",
                              "consumer_groups is not a list; consumer-group policy cannot be resolved (fail closed).")
        declared_groups: list[tuple[int, dict, str, bool]] = []
        for gidx, group in enumerate(seq(raw_groups)):
            if not isinstance(group, dict):
                self.unresolved_consumer_groups.append("consumer_groups contains a malformed entry")
                continue
            name = safe_label(group.get("name") or group.get("id"))
            has_id = isinstance(group.get("id"), str)
            has_name = isinstance(group.get("name"), str)
            if has_id:
                self.group_by_id.setdefault(group["id"], []).append(gidx)
            if has_name:
                self.group_by_name.setdefault(group["name"], []).append(gidx)
            has_nested_plugins = bool(group.get("plugins") or group.get("consumer_group_plugins"))
            if has_nested_plugins:
                groups_with_plugins.add(gidx)
                if not (has_id or has_name):
                    self.unresolved_consumer_groups.append(
                        f"consumer group {name} carries plugin overrides without a resolvable group name/id")
            declared_groups.append((gidx, group, name, has_nested_plugins))
        for gidx, group, name, has_nested_plugins in declared_groups:
            for member in seq(group.get("consumers")):
                cidx = self._resolve_consumer_ref(member)
                if cidx is not None:
                    self.group_members_by_idx.setdefault(gidx, set()).add(cidx)
                    if has_nested_plugins:
                        self.consumer_quarantine_by_idx.setdefault(cidx, []).append(
                            f"consumer group {name} carries plugin overrides")
                elif member is not None:
                    self.unresolved_consumer_groups.append(
                        f"consumer group {name} has an unresolvable or ambiguous member reference")
            self.report.error("kong-consumer-group", f"kong consumer_group {name}",
                              "Consumer groups are not migrated; members with group plugin overrides are "
                              "quarantined (credentials withheld).")
        for index, consumer in enumerate(consumers):
            for group in seq(consumer.get("groups")):
                gidx = self._resolve_group_ref(group)
                if gidx is not None:
                    self.group_members_by_idx.setdefault(gidx, set()).add(index)
                self.consumer_quarantine_by_idx.setdefault(index, []).append(
                    f"member of consumer group {safe_label(_ref_key(group))}")
        raw_cgc = self.root.get("consumer_group_consumers")
        if raw_cgc is not None and not isinstance(raw_cgc, list):
            self.unresolved_consumer_groups.append("consumer_group_consumers has unexpected shape")
            self.report.error("kong-consumer-group", "kong consumer_group_consumers",
                              "consumer_group_consumers is not a list; consumer-group membership cannot be resolved "
                              "(fail closed).")
        for entry in seq(raw_cgc):
            if not isinstance(entry, dict):
                self.unresolved_consumer_groups.append("consumer_group_consumers contains a malformed entry")
                continue
            gidx = self._resolve_group_ref(entry.get("consumer_group"))
            cidx = self._resolve_consumer_ref(entry.get("consumer"))
            if gidx is None or cidx is None:
                self.unresolved_consumer_groups.append(
                    "consumer_group_consumers has an undeclared or ambiguous membership entry")
                continue
            self.group_members_by_idx.setdefault(gidx, set()).add(cidx)
            if gidx in groups_with_plugins:
                self.consumer_quarantine_by_idx.setdefault(cidx, []).append(
                    f"consumer group {safe_label(_ref_key(entry.get('consumer_group')), 40)} carries plugin overrides")
        raw_cgp = self.root.get("consumer_group_plugins")
        if raw_cgp is not None and not isinstance(raw_cgp, list):
            self.unresolved_consumer_groups.append("consumer_group_plugins has unexpected shape")
            self.report.error("kong-consumer-group", "kong consumer_group_plugins",
                              "consumer_group_plugins is not a list; consumer-group policy cannot be resolved "
                              "(fail closed).")
        for entry in seq(raw_cgp):
            if not isinstance(entry, dict):
                self.unresolved_consumer_groups.append("consumer_group_plugins contains a malformed entry")
                continue
            pname = safe_label(entry.get("name"), 40)
            gidx = self._resolve_group_ref(entry.get("consumer_group"))
            glabel = safe_label(_ref_key(entry.get("consumer_group")) or "?", 40)
            if gidx is None:
                self.unresolved_consumer_groups.append(
                    f"consumer_group_plugin {pname} references an undeclared or ambiguous consumer_group {glabel}")
                self.report.error("kong-consumer-group", f"kong consumer_group_plugin {pname}",
                                  "Consumer group plugin references an undeclared or ambiguous consumer_group; "
                                  "affected consumers and authenticated routes are failed closed.")
                continue
            for member_idx in self.group_members_by_idx.get(gidx, set()):
                self.consumer_quarantine_by_idx.setdefault(member_idx, []).append(
                    f"consumer_group_plugin {pname} is scoped to consumer group {glabel} and has no Ferrum equivalent")
            self.report.error("kong-consumer-group", f"kong consumer_group_plugin {pname}",
                              f"Consumer group plugin is scoped to consumer group {glabel}, which is not migrated; "
                              "members are quarantined (credentials withheld).")
        return consumers

    def _decide_jwt_algorithm(self, consumers: list[dict]) -> None:
        algorithms = Counter()
        for consumer in consumers:
            for cred in seq(consumer.get("jwt_secrets")):
                if isinstance(cred, dict):
                    algorithm = str(cred.get("algorithm") or "HS256")
                    if algorithm in ("HS256", "HS384", "HS512"):
                        algorithms[algorithm] += 1
        if algorithms:
            self.jwt_algorithm = sorted(algorithms.items(), key=lambda item: (-item[1], item[0]))[0][0]

    def _build_consumers(self, consumers: list[dict]) -> None:
        identities: Counter = Counter()
        for consumer in consumers:
            for key in ("username", "custom_id", "id"):
                if isinstance(consumer.get(key), str):
                    identities[consumer[key]] += 1
        for index, consumer in enumerate(consumers):
            username = consumer.get("username")
            custom_id = consumer.get("custom_id")
            if not isinstance(username, str) and not isinstance(custom_id, str):
                self.report.error("kong-consumer-invalid", f"kong consumer #{index + 1}",
                                  "Consumer without username or custom_id; skipped.")
                continue
            key = username if isinstance(username, str) else custom_id
            ref = f"kong consumer '{safe_label(key)}'"
            spec = ConsumerSpec(ref=ref, key=key, username=key,
                                custom_id=custom_id if isinstance(custom_id, str) else None)
            tags = str_list(consumer.get("tags"))
            if tags:
                self.report.warning("kong-consumer-tags-omitted", ref,
                                    f"{len(tags)} free-form consumer tag(s) were withheld from Ferrum consumer labels "
                                    "by default to avoid exporting high-entropy or credential-like tag values.")
            for acl in seq(consumer.get("acls")):
                group = acl.get("group") if isinstance(acl, dict) else None
                if isinstance(group, str):
                    spec.acl_groups.append(group)
            for group in self.top_acls_by_consumer.get(index, []):
                if group not in spec.acl_groups:
                    spec.acl_groups.append(group)
            if index in self.consumer_quarantine_by_idx:
                spec.quarantined.extend(self.consumer_quarantine_by_idx[index])
            for marker in (username, custom_id, consumer.get("id")):
                if isinstance(marker, str) and marker in self.consumer_quarantine:
                    spec.quarantined.extend(self.consumer_quarantine[marker])
            if self.unresolved_consumer_groups:
                spec.quarantined.extend(self.unresolved_consumer_groups)
            if self.unresolved_acls:
                spec.quarantined.extend(self.unresolved_acls)
            for cred in seq(consumer.get("keyauth_credentials")):
                value = cred.get("key") if isinstance(cred, dict) else None
                if self.pretransformed:
                    continue  # reported once by run(); stored values are never reused as credentials
                if not isinstance(value, str) or contains_secret_reference(value):
                    self.report.error("kong-keyauth-unreadable", ref,
                                      "A key-auth credential has no plaintext key (hashed or vault reference); "
                                      "not migrated.", "Issue a new key in Ferrum.")
                    continue
                ttl = cred.get("ttl")
                if ttl is not None and (isinstance(ttl, bool) or ttl != 0):
                    # 0 is Kong's "never expires". A key with any other ttl would never expire in Ferrum.
                    self.report.error("kong-keyauth-ttl", ref,
                                      "A key-auth credential expires (ttl); Ferrum keys have no expiry, so the key is "
                                      "not migrated.",
                                      "Issue a new key in Ferrum and remove it when it should expire.")
                    continue
                if self.ctx.include_secrets:
                    spec.keyauth.append(value)
                else:
                    spec.withheld_secrets += 1
            self._consumer_jwt(consumer, spec, identities)
            if seq(consumer.get("basicauth_credentials")):
                self.report.error("kong-basicauth-credentials", ref,
                                  f"{len(seq(consumer.get('basicauth_credentials')))} basic-auth credential(s) not "
                                  "migrated: Kong password hashes cannot be converted to Ferrum's hmac_sha256 format.",
                                  "Set new passwords as hmac_sha256 hashes keyed by FERRUM_BASIC_AUTH_HMAC_SECRET.")
            for kind, message, action in (
                ("hmacauth_credentials",
                 "HMAC credentials are not migrated: Kong uses Draft-Cavage HTTP Signatures, whereas Ferrum's "
                 "hmac_auth requires ferrum-hmac-v2 (nonce + Content-Digest/Digest) or RFC 9421.",
                 "Migrate clients to ferrum-hmac-v2 or RFC 9421 and issue new HMAC secrets in Ferrum."),
                ("oauth2_credentials",
                 "OAuth2 client credentials are not migrated: Ferrum does not act as an OAuth 2.0 Authorization "
                 "Server (no token issuance or token store).",
                 "Use an external OAuth/OIDC provider with Ferrum's jwks_auth or oauth2_introspection plugin."),
                ("mtls_auth_credentials",
                 "mTLS credentials are not migrated: Kong binds subject_name to per-credential ca_certificate and "
                 "matches CN and all SAN types, whereas Ferrum mtls_auth matches one cert_field against the "
                 "listener-wide client CA bundle.",
                 "Configure FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH and mtls_auth credentials manually after "
                 "confirming cert_field and CA scope."),
            ):
                if seq(consumer.get(kind)):
                    self.report.error("kong-credentials-unsupported", ref, message, action)
            if spec.quarantined:
                self.report.error("kong-consumer-quarantined", ref,
                                  "Consumer quarantined: " + "; ".join(spec.quarantined) + ". Its credentials are "
                                  "withheld so it cannot authenticate with weaker policy.")
            self.plan.consumers.append(spec)

    def _consumer_jwt(self, consumer: dict, spec: ConsumerSpec, identities: Counter) -> None:
        if self.pretransformed:
            return  # reported once by run(); stored values are never reused as credentials
        # Kong binds each credential's key (the token's key claim) to that credential's own secret. Ferrum's
        # jwt_auth resolves the consumer from the claim and then accepts a signature from ANY of that consumer's
        # JWT secrets, so it cannot bind a key to one individual credential. Collect first, decide below.
        candidates: list[tuple[str, str]] = []
        for cred in seq(consumer.get("jwt_secrets")):
            if not isinstance(cred, dict):
                continue
            algorithm = str(cred.get("algorithm") or "HS256")
            secret = cred.get("secret")
            key = cred.get("key")
            if algorithm not in ("HS256", "HS384", "HS512") or not isinstance(secret, str) \
                    or contains_secret_reference(secret):
                self.report.error("kong-jwt-credential", spec.ref,
                                  "A JWT credential uses an asymmetric algorithm or has no plaintext secret; "
                                  "Ferrum jwt_auth verifies HMAC secrets only.",
                                  "Use Ferrum's jwks_auth plugin for asymmetric tokens.")
                continue
            if algorithm != self.jwt_algorithm:
                self.report.error("kong-jwt-algorithm", spec.ref,
                                  f"A JWT credential uses {algorithm} but the migrated jwt_auth plugin pins "
                                  f"{self.jwt_algorithm}; not migrated.")
                continue
            if not isinstance(key, str):
                self.report.error("kong-jwt-credential", spec.ref, "A JWT credential has no key; not migrated.")
                continue
            candidates.append((key, secret))
        if len(candidates) > 1:
            self.report.error("kong-jwt-multiple-credentials", spec.ref,
                              f"The consumer has {len(candidates)} HMAC JWT credentials. Kong only accepts a token "
                              "signed with the secret of the credential its key claim names; Ferrum would accept a "
                              "signature from any of the consumer's secrets for every key, merging the credentials' "
                              "scopes. None of them was migrated (fail closed).",
                              "Issue one new random HMAC secret (at least 32 characters) for this consumer in Ferrum, "
                              "or split the credentials into separate consumers in the source and convert again. "
                              "Do not reuse the old secrets, and keep the old credentials active in the source until "
                              "clients have switched.")
            return
        if not candidates:
            return
        # Even a single credential is not portable. Kong selects the credential by its own `key` (read from the
        # configured claim, or the token header), so only that exact value verifies against this secret. Ferrum
        # resolves the claim value against every consumer alias it indexes (username, id and custom_id) and then
        # accepts the consumer-wide JWT secret, so tokens naming another alias of the consumer would verify too.
        # No one-to-one selector contract between a Kong credential key and a Ferrum secret is verified, so the
        # secret is never written (not even with --include-secrets) and the consumer is not re-keyed for it.
        # The consumer, its other credentials and the route's jwt_auth protection are still migrated, so JWT
        # authentication fails closed until a new secret is issued in Ferrum.
        self.report.error("kong-jwt-credential-withheld", spec.ref,
                          "The consumer's HMAC JWT credential was not migrated. Kong only accepts a token whose key "
                          "claim equals this credential's key, while Ferrum resolves the claim against every alias "
                          "of a consumer (username, id, custom_id) and accepts the consumer-wide secret, so the "
                          "credential's selector cannot be reproduced one-to-one. Routes keep jwt_auth, so JWT "
                          "authentication for this consumer fails closed (fail closed).",
                          "Issue a new random HMAC secret (at least 32 characters) for this consumer in Ferrum and "
                          "have clients sign tokens whose configured identity claim names exactly this consumer. "
                          "Do not reuse the old secret, and keep the Kong credential active until clients have "
                          "switched.")

    # -------------------------------------------------------------- plugins

    def _report_stream_only_plugin(self, plugin: _Plugin, ref: str) -> None:
        if id(plugin) in self.stream_only_plugins_reported:
            return
        self.stream_only_plugins_reported.add(id(plugin))
        self.report.info(
            "kong-plugin-stream-only",
            ref,
            "Plugin protocols list only stream-subsystem protocols (tcp/tls/udp/tls_passthrough); Kong's HTTP "
            "subsystem iterator never runs it on HTTP/HTTPS routes, so it was skipped.",
        )

    def _translate_globals(self) -> None:
        global_term: tuple[str, dict, str] | None = None
        refused_controls: set[str] = set()
        for plugin in self.plugins:
            if plugin.level != "global" or plugin.raw.get("enabled") is False:
                continue
            ref = f"kong global plugin {safe_label(plugin.name, 40)}"
            if _plugin_http_eligibility(plugin.raw) == "stream_only":
                self._report_stream_only_plugin(plugin, ref)
                continue
            outcome = self._translate_plugin(plugin, ref)
            if outcome[0] == "plugin":
                if plugin.name == "correlation-id":
                    # Resolve correlation-id per route (including protocol eligibility) rather than emitting a
                    # global Ferrum plugin so an omitted scoped override or protocol-scoped global plugin never
                    # activates on a route where Kong did not run it.
                    if self.global_correlation_id is None:
                        self.global_correlation_id = (plugin, outcome[1])
                elif plugin.name == "cors":
                    # Resolve global cors per route so scoped cors overrides (or refusals) apply cleanly without
                    # leaking global cors onto routes with their own policy.
                    if self.global_cors is None:
                        self.global_cors = outcome[1]
                else:
                    self.plan.global_plugins.append(outcome[1])
            elif outcome[0] == "termination":
                self.has_global_termination = True
                # Kong executes redirect (priority 779) before request-termination (priority 2).
                if global_term is None or plugin.name == "redirect":
                    global_term = (plugin.name, outcome[1], ref)
            elif outcome[0] == "refuse":
                if plugin.name == "cors":
                    self.global_cors_refusal = outcome[1]
                    self.report.error("kong-plugin-refused", ref, f"Not translatable: {outcome[1]}. Every route "
                                      "without a scoped cors override is refused.")
                else:
                    self.plan.global_refusals.append(f"{plugin.name}: {outcome[1]}")
                    if plugin.name in KONG_TERMINATION_PRECEDING:
                        refused_controls.add(KONG_TERMINATION_PRECEDING[plugin.name])
                    self.report.error("kong-plugin-refused", ref, f"Not translatable: {outcome[1]}. Every route is "
                                      "refused because this plugin applied globally.")
        if global_term is not None:
            term_name, term_cfg, term_ref = global_term
            global_controls = sorted(({p.name for p in self.plan.global_plugins} | refused_controls)
                                     & TERMINATION_PRECEDING_PLUGINS)
            if global_controls:
                # Ferrum's priority-125 global request_termination would answer before these global controls.
                # Omit the global termination plugin and refuse globally so protected local responses cannot leak.
                reason = (f"global {term_name} combined with global control plugin(s) ({', '.join(global_controls)}) "
                          "runs after those controls in Kong, whereas Ferrum request_termination (priority 125) "
                          "executes before them (fail closed)")
                self.plan.global_refusals.append(reason)
                self.report.error("kong-termination-order", term_ref,
                                  f"Global {term_name} cannot be combined with global {', '.join(global_controls)}: "
                                  "Kong evaluates access controls before local responses, whereas Ferrum "
                                  "request_termination runs at priority 125 before them. Every route was refused "
                                  "(fail closed).")
            else:
                self.global_termination = (term_name, term_cfg)
                self.plan.global_plugins.append(PluginSpec("request_termination", term_cfg, term_ref))

    @staticmethod
    def _ref_shape_valid(ref: Any) -> bool:
        """True if ``ref`` has a valid Kong entity reference shape (non-empty str or typed {id/name} dict)."""
        if isinstance(ref, str):
            return bool(ref)
        if isinstance(ref, dict):
            if not ref or any(k not in ("id", "name") for k in ref):
                return False
            seen = False
            for field in ("id", "name"):
                val = ref.get(field)
                if val is None:
                    continue
                if not isinstance(val, str) or not val:
                    return False
                seen = True
            return seen
        return False

    @staticmethod
    def _raw_uses_partials(raw: dict) -> bool:
        if "partials" not in raw or raw["partials"] is None:
            return False
        raw_partials = raw["partials"]
        return not isinstance(raw_partials, list) or len(raw_partials) > 0

    def _plugin_uses_partials(self, plugin: _Plugin) -> bool:
        if id(plugin) in self.partial_linked_plugins:
            return True
        return self._raw_uses_partials(plugin.raw)

    def _translate_plugin(self, plugin: _Plugin, ref: str) -> tuple:
        raw = plugin.raw
        name = plugin.name
        if self._plugin_uses_partials(plugin):
            self.report.error("kong-plugin-partials", ref,
                              "Plugin references Kong 3.x partials which are not resolved offline; routes using "
                              "this plugin are refused (fail closed).")
            return ("refuse", "plugin references Kong 3.x partials which are not resolved offline")
        if _has_dynamic_ordering(raw.get("ordering")):
            self.report.error("kong-plugin-ordering", ref, "Dynamic plugin ordering is not migrated; Ferrum uses "
                              "its fixed priority order, so routes using this plugin are refused (fail closed).")
            return ("refuse", "dynamic plugin ordering is not migrated; Ferrum uses its fixed priority order")
        if name != "correlation-id" and _plugin_http_eligibility(raw) == "invalid":
            return ("refuse", "plugin protocols field is malformed or lists unrecognized protocols")
        config = raw.get("config") or {}
        if not isinstance(config, dict):
            return ("refuse", "plugin config is not a mapping")
        if contains_secret_reference(config):
            return ("refuse", "plugin config references a vault secret")
        if name in OBSERVABILITY_PLUGINS:
            self.report.info("kong-plugin-observability", ref,
                             "Observability plugin omitted; configure Ferrum logging/metrics plugins separately.")
            return ("omit",)
        handler = _PLUGIN_HANDLERS.get(name)
        if handler is None:
            if name in COSMETIC_PLUGINS and COSMETIC_PLUGINS[name]:
                self.report.warning("kong-plugin-omitted", ref, f"Omitted: {COSMETIC_PLUGINS[name]}.")
                return ("omit",)
            return ("refuse", f"plugin {safe_label(name, 40)} has no safe Ferrum equivalent")
        unclear = _unclear_switches(raw, "enabled")
        if unclear:
            return ("refuse", unclear)
        outcome = handler(self, config, ref)
        if outcome[0] != "refuse":
            self._report_fields(KONG_PLUGIN, raw, ref)
            self._report_fields(KONG_PLUGIN_CONFIGS[name], config, ref)
        return outcome

    def _effective_plugins(self, route_index: int, service_key: str | None,
                           route_protocols: frozenset[str]) -> tuple[list[PluginSpec], dict | None, list[str]]:
        by_name: dict[str, tuple[_Plugin, str]] = {}
        if service_key is not None:
            for plugin in self.plugins_by_owner.get(("service", service_key), []):
                if plugin.raw.get("enabled") is False:
                    continue
                if _plugin_http_eligibility(plugin.raw) == "stream_only":
                    self._report_stream_only_plugin(plugin, f"kong service plugin {safe_label(plugin.name, 40)}")
                    continue
                by_name.setdefault(plugin.name, (plugin, "service"))
        for plugin in self.plugins_by_owner.get(("route", str(route_index)), []):
            if plugin.raw.get("enabled") is False:
                continue
            if _plugin_http_eligibility(plugin.raw) == "stream_only":
                self._report_stream_only_plugin(plugin, f"kong route plugin {safe_label(plugin.name, 40)}")
                continue
            by_name[plugin.name] = (plugin, "route")
        for plugin in self.plugins_by_owner.get(("route_service", str(route_index)), []):
            if plugin.raw.get("enabled") is False:
                continue
            if _plugin_http_eligibility(plugin.raw) == "stream_only":
                self._report_stream_only_plugin(plugin, f"kong route+service plugin {safe_label(plugin.name, 40)}")
                continue
            by_name[plugin.name] = (plugin, "route+service")
        plugins: list[PluginSpec] = []
        refusals: list[str] = []
        termination = None
        termination_source: str | None = None
        cid_suppressed = False
        cors_suppressed = False
        for name, (plugin, level) in by_name.items():
            ref = f"kong {level} plugin {safe_label(name, 40)}"
            if name == "cors":
                cors_suppressed = True
            if name == "correlation-id":
                p_protos = _plugin_protocols(plugin.raw)
                if p_protos is not None and not p_protos:
                    continue
                cid_suppressed = True
                if ((p_protos is None or not (_CORRELATION_ID_HTTP_PROTOCOLS <= p_protos))
                        and not self._plugin_uses_partials(plugin)
                        and not _has_dynamic_ordering(plugin.raw.get("ordering"))):
                    self.report.warning("kong-correlation-id", ref,
                                        "correlation-id omitted: explicit restricted protocols on correlation-id "
                                        "have Kong subsystem/version-specific semantics and Ferrum correlation_id "
                                        "does not support protocol triggers.")
                    continue
            outcome = self._translate_plugin(plugin, ref)
            if outcome[0] == "plugin":
                spec = outcome[1]
                if level == "service":
                    spec.shared_key = f"service-{service_key}"
                plugins.append(spec)
            elif outcome[0] == "termination":
                # Kong executes redirect (priority 779) before request-termination (priority 2).
                if termination is None or name == "redirect":
                    termination = outcome[1]
                    termination_source = name
            elif outcome[0] == "refuse":
                refusals.append(f"{level} plugin {safe_label(name, 40)}: {outcome[1]}")
        if not cors_suppressed:
            if self.global_cors is not None:
                plugins.append(PluginSpec(self.global_cors.name, dict(self.global_cors.config), self.global_cors.ref,
                                          shared_key="global-cors"))
            elif self.global_cors_refusal is not None:
                refusals.append(f"global plugin cors: {self.global_cors_refusal}")
        if not cid_suppressed and self.global_correlation_id is not None and route_protocols:
            gplugin, gspec = self.global_correlation_id
            g_protos = _plugin_protocols(gplugin.raw)
            if g_protos is not None and not g_protos:
                pass
            elif g_protos is None or not (_CORRELATION_ID_HTTP_PROTOCOLS <= g_protos):
                self.report.warning("kong-correlation-id", gspec.ref,
                                    "global correlation-id omitted on route: explicit restricted protocols on "
                                    "correlation-id have Kong subsystem/version-specific semantics and Ferrum "
                                    "correlation_id does not support protocol triggers.")
            else:
                plugins.append(PluginSpec(gspec.name, dict(gspec.config), gspec.ref,
                                          shared_key="global-correlation-id"))
        if (
            self.global_termination is not None
            and self.global_termination[0] == "redirect"
            and termination is not None
            and termination_source != "redirect"
        ):
            # In Kong, redirect (priority 779) and request-termination (priority 2) are distinct plugins, so a
            # route/service request-termination does not override a global redirect: global redirect executes first.
            termination = dict(self.global_termination[1])
        return plugins, termination, refusals

    def _auth_composition(self, plugins: list[PluginSpec], ref: str) -> str | None:
        """Refusal reason when a route's effective policy combines several authentication methods.

        The effective Ferrum chain is the route/service plugins plus every global plugin whose name no scoped
        plugin replaces (Ferrum: scoped plugins replace global plugins of the same name; Kong: the most specific
        plugin of a name wins). One method is supported as before. Several methods are not: Kong requires all of
        them (or accepts any one when ``anonymous`` is set) and authenticates the consumer of the plugin that runs
        last, while Ferrum's default single auth mode commits the first accepted principal (and its multi mode is
        first-success), so the consumer that later policy (ACL, consumer rate limits) sees, and which methods are
        actually required, are not proven equivalent. Withholding one method's credentials does not make the
        composition safe while another method still migrates, so the route is refused before it becomes live.
        """
        methods = sorted(({plugin.name for plugin in plugins} | {plugin.name for plugin in self.plan.global_plugins})
                         & AUTH_PLUGINS)
        if len(methods) < 2:
            return None
        self.report.error("kong-auth-composition", ref,
                          f"The route's effective policy (global, service and route plugins together) combines "
                          f"{len(methods)} authentication methods ({', '.join(methods)}). Kong requires every one of "
                          "them (or any one when anonymous is configured) and identifies the consumer of the plugin "
                          "that runs last, while Ferrum commits the first accepted principal, so the required methods "
                          "and the consumer seen by later policy cannot be proven equivalent. The route was refused "
                          "(fail closed).",
                          "Recreate the route in Ferrum with one authentication method (or an explicitly reviewed "
                          "auth_mode), then validate it before serving traffic.")
        return ("the effective policy combines several authentication methods (" + ", ".join(methods) + "), whose "
                "composition and consumer selection cannot be proven equivalent in Ferrum")

    # --------------------------------------------------------------- routes

    def _service_backend(self, service_key: str, ref: str) -> dict:
        service = self.service_map[service_key]
        self._report_fields(KONG_SERVICE, service, ref)
        result: dict[str, Any] = {"problems": []}
        url = service.get("url")
        defaults = {"http": 80, "https": 443, "grpc": 80, "grpcs": 443, "ws": 80, "wss": 443}
        if isinstance(url, str):
            try:
                protocol, host, port, path = util.split_url(url, defaults)
            except util.UrlProblem as exc:
                result["problems"].append(f"service url: {exc}")
                return result
            port_number = urlsplit(url).port
        else:
            protocol = str(service.get("protocol") or "http")
            host = service.get("host")
            raw_port = service.get("port")
            port_number = util.as_int(raw_port)
            port = util.parse_port(port_number) or (443 if protocol in TLS_PROTOCOLS else 80)
            if raw_port is not None and (port_number is None or not 0 <= port_number <= 65535):
                result["problems"].append("service port is not an integer in 0-65535")
            path = service.get("path") or ""
        scheme = SERVICE_SCHEMES.get(protocol)
        if scheme is None:
            result["problems"].append(f"service protocol {safe_label(protocol, 16)} is not HTTP")
            return result
        if not isinstance(host, str):
            result["problems"].append("service has no host")
            return result
        if contains_secret_reference(host):
            result["problems"].append("service host is a vault reference")
            return result
        tls = TlsSpec(verify=service.get("tls_verify") is True)
        if scheme == "https" and service.get("ca_certificates"):
            # The service names a restricted backend trust set. Its PEM material is never copied, so the only
            # emittable alternative would be Ferrum's default system trust store, which trusts more issuers.
            # Refuse instead of silently widening backend trust.
            result["problems"].append("service ca_certificates restrict backend TLS trust to specific CAs that are "
                                      "not copied; Ferrum would fall back to its default trust store")
            self.report.error("kong-ca-certificates", ref,
                              "The service restricts backend TLS trust to its ca_certificates. CA certificate "
                              "material is never copied, and falling back to Ferrum's default system trust store "
                              "would trust more issuers than the source, so routes using this service were refused "
                              "(fail closed).",
                              "Provision those CA certificates manually as a PEM file on the Ferrum host, set "
                              "backend_tls_server_ca_cert_path on the recreated proxy or upstream, and validate before "
                              "serving traffic.")
        depth = service.get("tls_verify_depth")
        if scheme == "https" and tls.verify and depth is not None:
            # OpenSSL counts the intermediate CAs of the chain, too.
            parsed_depth = util.as_int(depth)
            if parsed_depth is None or parsed_depth < _FERRUM_CHAIN_MAX_INTERMEDIATES:
                result["problems"].append("service tls_verify_depth limits the backend's certificate chain more than "
                                          f"Ferrum, which accepts {_FERRUM_CHAIN_MAX_INTERMEDIATES} intermediate CAs")
        if service.get("client_certificate"):
            self.report.error("kong-client-certificate", ref,
                              "The service presented a client certificate (mTLS); key material is never migrated, "
                              "so backend requests fail closed until a client cert/key path is configured.")
        if host in self.upstreams:
            result["backend"] = BackendRef(scheme=scheme, upstream_key=self._upstream_key(host, tls))
        else:
            if port_number == 0:
                self.report.warning("kong-port-zero", ref,
                                    "The service sets port 0. Kong then uses the port of the host's DNS SRV record, if "
                                    f"it has one; Ferrum resolves only addresses, so the route uses port {port}.",
                                    "Set backend_port to the port the backend listens on, or use a Ferrum upstream "
                                    "with DNS service discovery.")
            result["backend"] = BackendRef(scheme=scheme, host=host, port=port, tls=tls)
        result["path"] = path if isinstance(path, str) and path not in ("", "/") else None
        # Kong's service schema defaults the three timeouts to 60000 ms and retries to 5. Ferrum's defaults differ
        # (5s connect, 30s read/write, no retry), so an omitted Kong field is written out with Kong's default.
        for field_name, attr in (("connect_timeout", "connect"), ("read_timeout", "read"), ("write_timeout", "write")):
            raw_value = service.get(field_name)
            value = KONG_DEFAULT_TIMEOUT_MS if raw_value is None else util.as_int(raw_value)
            if value is None or value < 0:
                result["problems"].append(f"service {field_name} is not a non-negative integer")
                continue
            if value == 0:
                self.report.warning("kong-timeout-zero", ref,
                                    f"The service sets {field_name}: 0, which is not carried over: the route uses "
                                    "Ferrum's default for this timeout (5 seconds to connect, 30 seconds to read or "
                                    "write).", f"Set {field_name} to the intended number of milliseconds.")
            result[attr] = value
        raw_retries = service.get("retries")
        retries = KONG_DEFAULT_RETRIES if raw_retries is None else util.as_int(raw_retries)
        if retries is None or not 0 <= retries <= KONG_MAX_RETRIES:
            result["problems"].append(f"service retries is not an integer in 0-{KONG_MAX_RETRIES}")
            return result
        if retries and protocol in ("grpc", "grpcs"):
            # An effective Ferrum retry block makes Ferrum collect the whole request before the first attempt
            # (ferrum-edge docs/retry.md, Request Body Handling), while Kong streams gRPC: emitting it would stall
            # client- and bidirectional-streaming RPCs.
            self.report.warning("kong-grpc-retries", ref,
                                "Service retries are not migrated for this gRPC service: a Ferrum retry block makes "
                                "Ferrum collect the whole request before contacting the backend, which breaks "
                                "client- and bidirectional-streaming RPCs that Kong streams. A request to a failed "
                                "target fails instead of moving to another target.",
                                "Add health checks to the Ferrum upstream so failed targets leave the rotation.")
        elif retries:
            if retries > util.MAX_RETRIES:
                self.report.warning("kong-retries-capped", ref,
                                    "The service allows more retries than Ferrum's maximum: a migrated route retries "
                                    f"at most {util.MAX_RETRIES} times.")
            result["retry"] = {"max_retries": min(retries, util.MAX_RETRIES), "retry_on_connect_failure": True,
                               "retryable_status_codes": []}
        return result

    def _upstream_key(self, name: str, tls: TlsSpec) -> str:
        key = f"{name}|{tls.key()}"
        if key in self.plan.upstreams:
            return key
        raw = self.upstreams[name]
        ref = f"kong upstream '{safe_label(name)}'"
        self._report_fields(KONG_UPSTREAM, raw, ref)
        spec = UpstreamSpec(key=key, name=name, ref=ref, tls=tls)
        algorithm = str(raw.get("algorithm") or "round-robin")
        failover_targets = 0
        for target in seq(raw.get("targets")):
            if not isinstance(target, dict):
                continue
            weight = 100 if target.get("weight") is None else util.as_int(target["weight"])
            if weight is None or weight < 0:
                self.report.error("kong-target-invalid", ref, "A target's weight is not a non-negative integer; skipped.")
                continue
            if weight == 0:
                continue
            failover = target.get("failover")
            if failover is not None and not isinstance(failover, bool):
                self.report.error("kong-target-invalid", ref, "A target has a non-boolean failover field; skipped.")
                continue
            if failover:
                # Kong 3.12+ failover targets take traffic only when every regular target is unhealthy (and never
                # with consistent-hashing or sticky-sessions). Ferrum has no standby targets, so adding them to the
                # pool would give them regular traffic: leave them out.
                failover_targets += 1
                continue
            parsed = util.split_host_port(str(target.get("target", "")), 8000)
            if parsed is None:
                self.report.error("kong-target-invalid", ref, "A target is not host[:port]; skipped.")
                continue
            spec.targets.append(Target(parsed[0], parsed[1], weight))
        if failover_targets and algorithm not in ("consistent-hashing", "sticky-sessions"):
            self.report.warning("kong-upstream-failover", ref,
                                f"{failover_targets} failover target(s) were not migrated: Ferrum has no standby "
                                "targets, so it does not fall back to them when every regular target is unhealthy "
                                "(an upstream with only failover targets has no usable targets and its routes are "
                                "refused).",
                                "Add the standby servers as regular targets only if they may take regular traffic, "
                                "or keep the regular targets highly available before cutover.")
        mapped = {"round-robin": "round_robin", "consistent-hashing": "consistent_hashing",
                  "least-connections": "least_connections", "latency": "least_latency"}.get(algorithm)
        if mapped is None:
            self.report.warning("kong-lb-algorithm", ref, "Load-balancing algorithm has no equivalent; using round robin.")
            mapped = "round_robin"
        spec.algorithm = mapped
        if mapped == "consistent_hashing":
            hash_on = raw.get("hash_on") or "none"
            header_key = hash_on_value("header", raw.get("hash_on_header")) if hash_on == "header" else None
            cookie_key = hash_on_value("cookie", raw.get("hash_on_cookie")) if hash_on == "cookie" else None
            cookie_path = raw.get("hash_on_cookie_path") or "/"
            if hash_on == "ip":
                spec.hash_on = "ip"
                if self.ctx.kong_trusted_ips_empty:
                    self.client_ip_asserted_used = True
                else:
                    self.report.warning(
                        "kong-client-ip-hash", ref,
                        "hash_on: ip hashes the client address Kong resolves from kong.conf trusted_ips, which the "
                        "input does not contain; Ferrum hashes the socket peer unless FERRUM_TRUSTED_PROXIES is set, "
                        "so behind a load balancer every client would stick to the same target.",
                        f"{CLIENT_IP_CHECKLIST} If none is set, convert with {REAL_IP_ASSERTION_FLAG}; otherwise "
                        "configure FERRUM_TRUSTED_PROXIES to match.")
            elif header_key:
                spec.hash_on = header_key
            elif cookie_key and cookie_path_ok(cookie_path):
                spec.hash_on = cookie_key
                # Kong's balancer writes `<name>=<value>; Path=<path>; Same-Site=Lax; HttpOnly` with no Max-Age
                # (kong/runloop/balancer/init.lua set_cookie): a browser session cookie. Its misspelled
                # `Same-Site` attribute is ignored by browsers, so no SameSite is emitted either.
                spec.hash_on_cookie_config = {"path": cookie_path, "session_cookie": True, "http_only": True}
                self.report.warning("kong-hash-cookie", ref,
                                    "Ferrum issues and resolves its own binding under this cookie name: a value it did "
                                    "not issue (one the application sets itself, unlike Kong, which hashes any value "
                                    "it finds) is replaced. Use a cookie name only the gateway sets.")
            else:
                self.report.warning("kong-hash-on", ref,
                                    "hash_on source has no equivalent; using round robin (stickiness lost).")
                spec.algorithm = "round_robin"
            # Kong hashes on hash_fallback when the primary header or cookie is missing. Ferrum hashes on one key and
            # falls back to the client IP (docs/load_balancing.md), which matches only hash_fallback: ip (or none,
            # handled as before). An IP primary is always present, so its fallback never applies.
            fallback = raw.get("hash_fallback")
            if spec.algorithm == "consistent_hashing" and hash_on in ("header", "cookie") \
                    and fallback not in (None, "none", "ip"):
                self.report.warning("kong-hash-fallback", ref,
                                    "hash_fallback is not migrated: Ferrum hashes on one key and, when the primary "
                                    "header or cookie is missing, uses the client IP instead of Kong's fallback key, "
                                    "so those requests can be balanced to different targets than in Kong.",
                                    "Make sure clients always send the primary key before cutover, or choose one "
                                    "effective hash key for the Ferrum upstream.")
        if raw.get("host_header"):
            self.report.warning("kong-host-header", ref, "Upstream host_header is not migrated; Ferrum sends the "
                                "selected target's authority.")
        spec.health_checks = self._health_checks(raw, ref)
        # Kong compares the threshold on every request (runloop/balancer/balancers.lua), also when no check is
        # configured or migrated: its Admin API can mark targets as unhealthy, too.
        if mapping(raw.get("healthchecks")).get("threshold"):
            spec.caveats.append((
                "error", "kong-health-threshold", ref,
                "healthchecks.threshold is not migrated: Kong answers 503 for the whole upstream when too few of its "
                "targets are healthy. Ferrum has no such limit and keeps sending requests to the targets that are "
                "left.",
                "Check that the remaining targets can carry the load."))
        self.plan.upstreams[key] = spec
        return key

    def _health_checks(self, raw: dict, ref: str) -> dict | None:
        checks = mapping(raw.get("healthchecks"))
        self._report_fields(KONG_HEALTHCHECKS, checks, ref)
        result: dict[str, Any] = {}
        active = mapping(checks.get("active"))
        healthy = mapping(active.get("healthy"))
        unhealthy = mapping(active.get("unhealthy"))
        interval = util.as_int(healthy.get("interval")) or util.as_int(unhealthy.get("interval")) or 0
        if interval <= 0 and any(side.get("interval") is not None and util.as_int(side["interval"]) != 0
                                 for side in (healthy, unhealthy)):
            self.report.warning("kong-health-checks", ref,
                                "The active health check interval is not a positive whole number of seconds; active "
                                "health check omitted.")
        if interval > 0:
            probe = {"http": "http", "https": "http", "tcp": "tcp", "grpc": "grpc", "grpcs": "grpc"}.get(
                str(active.get("type") or "http"), "http")
            raw_http_path = active.get("http_path")
            http_path = "/" if raw_http_path is None else raw_http_path
            if not isinstance(http_path, str) or not http_path.startswith("/") \
                    or len(http_path.encode("utf-8")) > util.MAX_BACKEND_PATH_LENGTH \
                    or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in http_path):
                self.report.warning("kong-health-checks", ref,
                                    "Active health check http_path is not representable in Ferrum (must start with "
                                    f"'/' and be at most {util.MAX_BACKEND_PATH_LENGTH} bytes); active health check "
                                    "omitted.")
            else:
                raw_timeout = active.get("timeout", 1)
                max_timeout_s = util.MAX_TIMEOUT_MS / 1000.0
                timeout_s = 1.0
                if not isinstance(raw_timeout, bool):
                    if isinstance(raw_timeout, int):
                        if raw_timeout > 0:
                            timeout_s = float(min(raw_timeout, int(max_timeout_s)))
                    elif isinstance(raw_timeout, (float, str)):
                        try:
                            parsed_t = float(raw_timeout)
                            if math.isfinite(parsed_t) and parsed_t > 0:
                                timeout_s = min(parsed_t, max_timeout_s)
                        except (ValueError, OverflowError):
                            pass
                entry: dict[str, Any] = {
                    "http_path": http_path,
                    "interval_seconds": max(1, min(interval, 3600)),
                    "timeout_ms": max(1, min(int(round(timeout_s * 1000)), util.MAX_TIMEOUT_MS)),
                    "healthy_threshold": max(1, min(util.as_int(healthy.get("successes")) or 1, 10_000)),
                    "unhealthy_threshold": max(1, min(util.as_int(unhealthy.get("http_failures"))
                                                      or util.as_int(unhealthy.get("tcp_failures")) or 1, 10_000)),
                    "probe_type": probe,
                }
                if str(active.get("type")) in ("https", "grpcs"):
                    entry["use_tls"] = True
                statuses = healthy.get("http_statuses")
                if isinstance(statuses, list) and 0 < len(statuses) <= 500 \
                        and all(isinstance(code, int) and not isinstance(code, bool) and 100 <= code <= 599
                                for code in statuses):
                    entry["healthy_status_codes"] = statuses
                result["active"] = entry
                self._report_fields(KONG_ACTIVE_CHECK, active, ref)
        passive = mapping(mapping(checks.get("passive")).get("unhealthy"))
        failures = max(util.as_int(passive.get("http_failures")) or 0, util.as_int(passive.get("tcp_failures")) or 0,
                       util.as_int(passive.get("timeouts")) or 0)
        if any(passive.get(key) is not None and (util.as_int(passive[key]) is None or util.as_int(passive[key]) < 0)
               for key in ("http_failures", "tcp_failures", "timeouts")):
            self.report.warning("kong-health-checks", ref,
                                "A passive health check threshold is not a non-negative integer and was ignored.")
        if failures > 0:
            entry = {"unhealthy_threshold": min(failures, 1000)}
            statuses = passive.get("http_statuses")
            if isinstance(statuses, list) and 0 < len(statuses) <= 500 \
                    and all(isinstance(code, int) and not isinstance(code, bool) and 100 <= code <= 599
                            for code in statuses):
                entry["unhealthy_status_codes"] = statuses
            result["passive"] = entry
        if result:
            self.report.warning("kong-health-checks", ref, "Health checks were mapped approximately (thresholds, "
                                "intervals and status lists); ejection timing differs from Kong.")
        return result or None

    def _build_route(self, route: dict, service_key: str | None, ref: str, index: int) -> None:
        name = str(route.get("name") or route.get("id") or f"route-{index + 1}")
        if service_key is not None and service_key in self.disabled_services:
            self.disabled_routes_skipped = True
            if route.get("expression"):
                self.disabled_expression_routes = True
            self.plan.routes.append(RouteSpec(ref=ref, name=name, skip=True, skip_reason="service disabled"))
            return
        raw_protocols = route.get("protocols")
        protocols = str_list(raw_protocols)
        protocol_invalid = raw_protocols is not None and protocols is None
        if protocol_invalid:
            protocols = []
        elif not protocols:
            protocols = ["http", "https"]
        if not protocol_invalid and not all(protocol in HTTP_PROTOCOLS for protocol in protocols):
            skipped = RouteSpec(ref=ref, name=name, skip=True, skip_reason="stream route")
            self.plan.routes.append(skipped)
            self.report.error("kong-stream-route", ref, "TCP/TLS/UDP routes are not migrated (HTTP only).",
                              "Configure a Ferrum stream proxy (tcp/tcps/udp/dtls) manually.")
            return
        self._report_fields(KONG_ROUTE, route, ref)
        requires_tls = bool(protocols) and all(protocol in TLS_PROTOCOLS for protocol in protocols)
        redirects_to_https = (requires_tls and "https" in protocols
                              and util.as_int(route.get("https_redirect_status_code")) in _HTTPS_REDIRECT_STATUSES)
        # Kong matches one route set on its plaintext and its TLS proxy listeners, filtered by the route's protocols.
        frontends = frozenset(("https" if protocol in TLS_PROTOCOLS else "http") for protocol in protocols)
        hosts = str_list(route.get("hosts"))
        methods = str_list(route.get("methods"))
        paths = str_list(route.get("paths"))
        extra = []
        if protocol_invalid:
            extra.append("protocols with unexpected types")
        extra += [f"a {name} value of the wrong type" for name in mistyped(route, _ROUTE_MATCHER_TYPES)]
        if route.get("headers"):
            extra.append("header matchers")
        if route.get("snis"):
            extra.append("SNI matchers")
        if route.get("expression"):
            extra.append("an expressions-router expression")
        if route.get("sources") or route.get("destinations"):
            extra.append("source/destination matchers")
        if hosts is None or methods is None or paths is None:
            extra.append("hosts/methods/paths with unexpected types")
            hosts, methods, paths = hosts or [], methods or [], paths or []
        raw_rp = route.get("regex_priority")
        regex_priority = 0
        if raw_rp is not None:
            parsed_rp = util.as_int(raw_rp)
            if parsed_rp is None:
                extra.append("invalid regex_priority")
            else:
                regex_priority = parsed_rp
        plugins, termination, plugin_refusals = self._effective_plugins(index, service_key, frozenset(protocols))
        if service_key is not None and service_key in self.invalid_enabled_services:
            plugin_refusals.append("service has a non-boolean enabled field")
        unclear = _unclear_switches(route, "strip_path", "preserve_host", "request_buffering")
        if unclear:
            plugin_refusals.append(unclear)
        if index in self.unresolved_service_routes:
            plugin_refusals.append("route references an unknown, malformed or ambiguous service")
            self.report.error("kong-route-service-unresolved", ref,
                              "Route references an unknown, malformed or ambiguous service; route refused "
                              "(fail closed).")
        route_fc_active, _route_fc_bad = _active_filter_chains(route.get("filter_chains"))
        svc_fc_active = service_key is not None and service_key in self.service_inline_filter_chains
        has_route_fc = route_fc_active or index in self.filter_chain_routes
        has_service_fc = service_key is not None and (svc_fc_active or service_key in self.filter_chain_services)
        if has_route_fc:
            plugin_refusals.append("route uses Kong filter_chains which are not supported")
            if route_fc_active:
                self.report.error("kong-filter-chain-unsupported", ref,
                                  "Kong Wasm filter_chains are not supported; route refused (fail closed).")
        if has_service_fc:
            plugin_refusals.append("service uses Kong filter_chains which are not supported")
            if svc_fc_active and service_key is not None:
                self.report.error("kong-filter-chain-unsupported", f"kong service '{safe_label(service_key)}'",
                                  "Kong Wasm filter_chains are not supported; routes on this service are refused "
                                  "(fail closed).")
        auth_composition = self._auth_composition(plugins, ref)
        effective_names = {p.name for p in plugins} | {p.name for p in self.plan.global_plugins}
        preceding_controls = sorted(effective_names & TERMINATION_PRECEDING_PLUGINS)
        if (effective_names & AUTH_PLUGINS) and self.unresolved_consumer_groups:
            plugin_refusals.append("consumer-group membership or policy could not be resolved safely")
        if "access_control" in effective_names and self.unresolved_acls:
            plugin_refusals.append("top-level ACL membership could not be resolved safely")
        backend_info: dict[str, Any] = {"problems": []}
        if termination is None:
            if service_key is None:
                backend_info["problems"].append("route has no service")
            else:
                backend_info = self._service_backend(service_key, f"kong service '{safe_label(service_key)}'")
        strip = route.get("strip_path", True) is not False
        preserve = route.get("preserve_host") is True
        if route.get("path_handling") == "v1":
            self.report.info("kong-path-handling", ref, "path_handling v1 slash-joining is approximated by Ferrum's "
                             "backend_path composition; verify forwarded paths.")
        # An explicit empty list counts as "no wildcard" in Kong; a missing one does not.
        plain_hosts = route.get("hosts") is not None and not any("*" in host for host in hosts)
        # Kong compares hosts without case. An entry Ferrum cannot represent is refused by the emitter.
        hosts = [util.normalize_host(host) or host for host in hosts]
        category = ((_MATCH_HOST if hosts else 0) | (_MATCH_URI if paths else 0) | (_MATCH_METHOD if methods else 0))
        entries: list[str | None] = list(paths) if paths else [None]
        for number, path in enumerate(entries):
            spec = RouteSpec(ref=ref if len(entries) == 1 else f"{ref} path #{number + 1}",
                             name=name if number == 0 else f"{name}-{number + 1}")
            spec.hosts = list(hosts)
            spec.methods = list(methods) or None
            spec.requires_tls = requires_tls
            spec.protocols = frontends
            spec.strip = strip
            spec.preserve_host = preserve
            if path is None:
                if hosts:
                    spec.kind, spec.path = "hostonly", None
                else:
                    spec.kind, spec.path = "prefix", "/"
            elif path.startswith("~"):
                pattern = util.without_trailing_comment(path[1:])
                if util.has_top_level_alternation(pattern):
                    spec.kind, spec.path = "regex", pattern
                    spec.refuse("regex with top-level alternation cannot be anchored faithfully")
                    spec.extra_conditions = True
                else:
                    if pattern.startswith("^"):
                        pattern = pattern[1:]
                    if util.ends_with_unescaped_dollar(pattern):
                        pattern = pattern[:-1]
                    else:
                        pattern += ".*"
                    spec.kind, spec.path = "regex", pattern
                if strip:
                    spec.refuse("regex path with strip_path=true: Ferrum strips the whole regex match")
            elif self.format_version != "3.0" and _REGEX_HINT.search(path):
                spec.kind, spec.path = "prefix", path
                spec.refuse("pre-3.0 implicit regex path is ambiguous")
                spec.extra_conditions = True
            else:
                spec.kind, spec.path = "prefix", path
                # Kong's traditional and traditional_compatible routers match literal paths as plain string
                # prefixes (/api also matches /apix); `expression` routes are refused above. Ferrum matches by
                # path segment, so the emitter reports siblings it cannot route equivalently.
                spec.report_prefix_siblings = True
            is_regex = spec.kind == "regex"
            self.order[id(spec)] = (index, _KongOrder(
                category, plain_hosts, is_regex, regex_priority if is_regex else 0,
                0 if is_regex or path is None else len(path.encode("utf-8")),
                regex_priority if self.format_version != "3.0" and not is_regex else 0))
            for condition in extra:
                spec.refuse(f"matches on {condition}, which Ferrum cannot express")
                spec.extra_conditions = True
            for refusal in plugin_refusals:
                spec.refuse(refusal)
            if auth_composition:
                spec.refuse(auth_composition)
            if termination is not None:
                spec.termination = termination
                if preceding_controls:
                    spec.refuse(
                        "route combines request-termination/redirect with effective control plugin(s) ("
                        + ", ".join(preceding_controls)
                        + ") that execute before it in Kong, whereas Ferrum request_termination (priority 125) "
                        "answers before those controls (fail closed)"
                    )
                elif plugins:
                    self.report.warning("kong-termination-order", spec.ref,
                                        "Scoped non-control plugins on a terminated route do not run on Ferrum's "
                                        "request_termination response.")
            else:
                if self.has_global_termination and preceding_controls:
                    spec.refuse(
                        "route combines global request-termination/redirect with effective control plugin(s) ("
                        + ", ".join(preceding_controls)
                        + ") that execute before it in Kong, whereas Ferrum request_termination (priority 125) "
                        "answers before those controls (fail closed)"
                    )
                for problem in backend_info["problems"]:
                    spec.refuse(problem)
                spec.backend = backend_info.get("backend")
                # Kong path_handling v0 (kong/router/utils.lua get_upstream_uri_v0) joins the service path and the
                # stripped request path dropping a doubled '/', and keeps a trailing '/' only when the request had
                # one; Ferrum reproduces that with the service path minus its trailing '/'.
                service_path = backend_info.get("path")
                spec.backend_path = (service_path[:-1] if service_path and service_path.endswith("/")
                                     else service_path) or None
                # A request for '/' reaches Kong's bare service path (get_upstream_uri_v0), but Ferrum appends
                # the request's '/' wherever its route does not strip that slash: host-only routes (strip is a
                # no-op), and unstripped routes that can match '/' (path '/', or a regex that may match it).
                root_unstripped = spec.kind == "hostonly" or (not strip and (
                    (spec.kind == "prefix" and spec.path == "/")
                    or (spec.kind == "regex" and isinstance(spec.path, str)
                        and util.regex_literal_prefix(spec.path) in ("", "/"))))
                if service_path and not service_path.endswith("/") and root_unstripped:
                    self.report.warning("kong-path-composition", spec.ref,
                                        "Kong forwards a request for '/' to the bare service path, whereas Ferrum "
                                        "appends the request's '/' (for example /v1/ instead of /v1).")
                spec.connect_timeout_ms = backend_info.get("connect")
                spec.read_timeout_ms = backend_info.get("read")
                spec.write_timeout_ms = backend_info.get("write")
                spec.retry = backend_info.get("retry")
                if spec.retry and route.get("request_buffering") is False:
                    # Kong streams this route's request body; a Ferrum retry block would buffer it first.
                    spec.retry = None
                    self.report.warning("kong-request-buffering-retries", ref,
                                        "Service retries are not migrated for this route: it sets request_buffering: "
                                        "false, so Kong streams the request body, while a Ferrum retry block makes "
                                        "Ferrum collect the whole request before contacting the backend.",
                                        "Add health checks to the Ferrum upstream so failed targets leave the "
                                        "rotation.")
                spec.plugins = [PluginSpec(p.name, p.config, p.ref, p.shared_key, caveats=p.caveats) for p in plugins]
                self._replace_forwarded_headers(spec, strip)
            if redirects_to_https:
                self.https_redirects.append((ref, spec))
            self.plan.routes.append(spec)

    def _replace_forwarded_headers(self, spec: RouteSpec, strip: bool) -> None:
        """Keep a client's X-Forwarded-Port, -Path and -Prefix from the backend, as Kong does.

        Kong computes them for every request that does not come from ``trusted_ips`` (kong/runloop/handler.lua) and
        sends its own values after every plugin has run (kong/templates/nginx_kong.lua), so these rules come last.
        """
        if not any(plugin.name == "request_transformer" for plugin in spec.plugins):
            # In Ferrum a route's own request_transformer replaces the global one, so the route keeps those rules.
            spec.plugins.extend(PluginSpec(plugin.name, plugin.config, plugin.ref, "global-request-transformer")
                                for plugin in self.plan.global_plugins if plugin.name == "request_transformer")
        prefix = spec.path if strip and spec.kind == "prefix" and spec.path != "/" else None
        add_request_rules(spec.plugins, forwarded_header_rules(("x-forwarded-port", "x-forwarded-path"), prefix),
                          spec.ref, first=False)
        self.forwarded_headers_replaced = True

    def _report_https_redirects(self) -> None:
        # A live route that requires TLS means that the profile turned the plaintext listener off.
        for ref, spec in self.https_redirects:
            if not spec.skip and not spec.refusals:
                self.report.info("kong-https-redirect", ref,
                                 "HTTP-to-HTTPS redirect (https_redirect_status_code): not emitted; Ferrum's TLS-only "
                                 "profile disables the plaintext listener instead.",
                                 "Redirect plaintext requests in front of Ferrum if clients still send them.")

    def _report_retries(self) -> None:
        """Once per conversion, report what the migrated service retries do not reproduce."""
        retry_routes = sum(1 for spec in self.plan.routes if spec.retry and not spec.skip and not spec.refusals)
        if not retry_routes:
            return
        self.report.warning("kong-retries-post-connect", "kong services retries",
                            f"{retry_routes} route(s) get their service's retries (5 when the service omits "
                            "retries) as Ferrum retry_on_connect_failure, which only retries failures before the "
                            "request reached the backend. Kong also retries after a connection reset or a timeout "
                            "once the request was sent; those requests fail in Ferrum (502/504) instead.",
                            "Add 502/504 to retryable_status_codes in Ferrum only if the backends may receive such "
                            "requests twice.")
        self.report.warning("kong-retries-buffering", "kong services retries",
                            retry_buffering_message("Kong", retry_routes),
                            "Remove retry from upload routes in the generated config, or set retries: 0 on the "
                            "service (or request_buffering: false on the route) in the source, or raise "
                            "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES and the route's backend_read_timeout_ms.")

    def _check_disabled_service_interactions(self) -> None:
        """Fail closed when omitting disabled-service routes interacts with regex routes or mixed router flavors."""
        if not self.disabled_routes_skipped:
            return
        remaining = [r for r in self.plan.routes if not r.skip]
        if not remaining:
            return
        if self.disabled_expression_routes:
            for route in remaining:
                route.refuse("disabled service uses expressions-router routes alongside other routes")
            self.report.error(
                "kong-router-flavor-mixed",
                "-",
                "A disabled service defines expressions-router routes alongside other routes; mixed Kong router "
                "flavors cannot be proven equivalent, so remaining routes are refused (fail closed).",
                "Remove disabled expressions-router routes or separate router flavors, then convert again.",
            )
        for route in remaining:
            if route.kind == "regex":
                route.refuse("remaining regex route cannot be proven unaffected after omitting disabled service routes")
                route.extra_conditions = True
                self.report.error(
                    "kong-disabled-service-regex",
                    route.ref,
                    "A disabled service's routes were omitted alongside a regex route; Kong regex routing after "
                    "omitting disabled routes is not emulated, so this regex route and overlapping routes are "
                    "refused (fail closed).",
                    "Remove disabled services or replace overlapping regex routes before converting again.",
                )

    def _kong_prefers(self, a: RouteSpec, b: RouteSpec) -> bool | None:
        """Whether Kong tries ``a`` before ``b`` for a request both match; ``None`` when that depends.

        The input does not name the ``router_flavor``, and Kong 3.x also reads the older formats, so both routers
        must agree.
        """
        order_a, order_b = self.order[id(a)][1], self.order[id(b)][1]
        verdict = _traditional_prefers(order_a, order_b, a.hosts or [], b.hosts or [])
        return verdict if _compatible_prefers(order_a, order_b) is verdict else None

    def _check_route_order(self) -> None:
        """Refuse overlapping prefix and host-only routes that Kong and Ferrum would choose between differently.

        Kong first counts the attributes a route matches on (hosts, paths, methods). Ferrum first compares hosts: an
        exact host, then a wildcard, then no host (``src/router_cache.rs``). Two literal paths overlap when one is a
        prefix of the other, so each route is compared with the routes on the prefixes of its own path only.
        """
        routes = [route for route in self.plan.routes if id(route) in self.order and route.kind != "regex"
                  and not route.skip and not route.extra_conditions]
        by_path: dict[str, _PathRoutes] = {}
        for route in routes:
            by_path.setdefault(route.path or "", _PathRoutes()).add(route, self.order[id(route)][1])
        lengths = sorted({len(path) for path in by_path})
        # As many comparisons as the pairwise analyses of max_precedence_routes routes need.
        budget = self.ctx.limits.max_precedence_routes ** 2 // 2
        for route in routes:
            path = route.path or ""
            for length in lengths:
                if length > len(path):
                    break
                group = by_path.get(path[:length])
                if group is None:
                    continue
                others = group.sharing_a_host(route.hosts or [])
                # Between a route with hosts and one without, Ferrum always takes the one with hosts. Routes of equal
                # order get the same answer from Kong, so a whole set that agrees needs no comparison.
                for table, ferrum in ((group.any_host, True),) if route.hosts else (
                        (group.any_host, None), (group.named, False)):
                    for members in table.values():
                        if ferrum is None or self._kong_prefers(route, members[0]) is not ferrum:
                            others += members
                budget -= len(others)
                if budget < 0:
                    raise InputError("too many overlapping Kong routes for precedence analysis")
                for other in others:
                    self._compare_order(route, other)

    def _compare_order(self, a: RouteSpec, b: RouteSpec) -> None:
        if a is b or self.order[id(a)][0] == self.order[id(b)][0]:
            return
        if a.protocols and b.protocols and not (a.protocols & b.protocols):
            return
        if not matching.methods_overlap(a.methods, b.methods):
            return
        kong = self._kong_prefers(a, b)
        if kong is not None and kong is matching.ferrum_prefers(a, b):
            return
        if a.kind == b.kind and a.path == b.path \
                and any(tier_a == tier_b for tier_a, tier_b in matching.overlapping_tier_pairs(a.hosts, b.hosts)):
            return  # one Ferrum host/path slot: the emitter refuses both
        if _same_handling(a, b):
            return
        for route, other in ((a, b), (b, a)):
            route.refuse(
                f"overlaps {other.ref}, and Kong and Ferrum would pick different ones for some requests (Kong first "
                "counts the match attributes, Ferrum first compares hosts)" if kong is not None else
                f"overlaps {other.ref}, and which of the two Kong picks depends on its router_flavor or on when the "
                "routes were created, which the input does not show")

    def _check_regex_overlaps(self) -> None:
        """Preserve Kong's regex precedence where representable and refuse conflicting overlaps."""
        # Reorder active regex routes into Kong's precedence order (stable on input position) so Ferrum Edge's
        # config-order regex evaluation preserves representable Kong priority.
        regex_positions = [i for i, r in enumerate(self.plan.routes) if r.kind == "regex" and not r.skip]
        if len(regex_positions) > self.ctx.limits.max_precedence_routes:
            raise InputError(f"more than {self.ctx.limits.max_precedence_routes} Kong regex routes for precedence analysis")
        if len(regex_positions) > 1:
            def precedence(item: tuple[int, RouteSpec]) -> tuple:
                order = self.order[id(item[1])][1]
                return (-order.weight, *(-int(value) for value in order.rank), item[0])

            ordered = sorted(((pos, self.plan.routes[pos]) for pos in regex_positions), key=precedence)
            for target_pos, (_, route) in zip(regex_positions, ordered):
                self.plan.routes[target_pos] = route

        regexes = [r for r in self.plan.routes if r.kind == "regex" and not r.skip]
        prefixes = [r for r in self.plan.routes if r.kind in ("prefix", "exact", "hostonly") and not r.skip]
        for regex in regexes:
            for other in prefixes:
                if regex.protocols and other.protocols and not (regex.protocols & other.protocols):
                    continue
                if matching.route_overlaps(regex, other):
                    reason = f"regex path overlaps {other.ref}; Kong and Ferrum order regex and prefix paths differently"
                    regex.refuse(reason)
                    regex.extra_conditions = True

        # Check regex-vs-regex overlaps against Kong's traditional-router precedence and Ferrum's router order.
        for idx, a in enumerate(regexes):
            route_idx_a, order_a = self.order[id(a)]
            for b in regexes[idx + 1:]:
                route_idx_b, order_b = self.order[id(b)]
                if route_idx_a == route_idx_b:
                    continue
                if a.protocols and b.protocols and not (a.protocols & b.protocols):
                    continue
                if not matching.route_overlaps(a, b):
                    continue
                if order_a == order_b:
                    a.refuse(f"regex path overlaps {b.ref} with equal Kong regex precedence; order cannot be proven "
                             "equivalent in Ferrum")
                    b.refuse(f"regex path overlaps {a.ref} with equal Kong regex precedence; order cannot be proven "
                             "equivalent in Ferrum")
                    continue
                # The regexes were sorted by Kong's order, so Kong prefers a over b unless its routers disagree, and
                # a sits before b in config order. Verify Ferrum picks a over b on every overlapping request.
                if self._kong_prefers(a, b) is None:
                    a.refuse(f"regex path overlaps {b.ref}, and which of the two Kong picks depends on its "
                             "router_flavor, which the input does not show")
                    b.refuse(f"regex path overlaps {a.ref}, and which of the two Kong picks depends on its "
                             "router_flavor, which the input does not show")
                    continue
                if not matching.methods_cover(a.methods, b.methods):
                    reason = (f"regex path overlaps {b.ref} with different method restrictions; Ferrum evaluates "
                              "allowed_methods after route matching and cannot fall through on non-matching methods")
                    a.refuse(reason)
                    b.refuse(f"regex path overlaps {a.ref} with different method restrictions; Ferrum evaluates "
                             "allowed_methods after route matching and cannot fall through on non-matching methods")
                    continue
                witness_pairs = matching._overlapping_witness_tiers(a.hosts, b.hosts)
                ferrum_agrees = bool(witness_pairs) and all(
                    (tier_a < tier_b) or (tier_a == tier_b and (tier_a != 1 or wc_a >= wc_b))
                    for (tier_a, wc_a), (tier_b, wc_b) in witness_pairs
                )
                if not ferrum_agrees:
                    a.refuse(f"regex path overlaps {b.ref}, but Kong's regex precedence disagrees with Ferrum's "
                             "host-tier/wildcard specificity")
                    b.refuse(f"regex path overlaps {a.ref}, but Kong's regex precedence disagrees with Ferrum's "
                             "host-tier/wildcard specificity")

    def _note_certificates(self) -> None:
        certificates = seq(self.root.get("certificates"))
        if certificates:
            names = []
            for cert in certificates:
                for sni in seq(cert.get("snis") if isinstance(cert, dict) else None):
                    label = sni.get("name") if isinstance(sni, dict) else sni
                    if isinstance(label, str):
                        names.append(safe_label(label, 64))
            self.plan.settings.frontend_tls_expected = True
            self.report.warning("kong-certificates", "kong certificates",
                                f"{len(certificates)} certificate(s) found (SNIs: {', '.join(names[:10]) or 'none'}). "
                                "Certificates and private keys are never copied or echoed.",
                                "Write the certificate/key to files and set FERRUM_FRONTEND_TLS_CERT_PATH/KEY_PATH.")
        if seq(self.root.get("ca_certificates")):
            self.report.info("kong-ca-certificates", "kong ca_certificates", "CA certificates are not copied.")


# ------------------------------------------------------------------ plugins

def _kong_consumer_headers(self: _Kong, ref: str) -> None:
    # Kong's authentication plugins send the authenticated consumer's id and the
    # credential id upstream; Ferrum Edge writes only its own X-Consumer-Username
    # and X-Consumer-Custom-Id (ferrum-edge src/proxy/request_headers.rs, and the
    # gateway-owned x-consumer-* namespace in docs/plugins.md).
    self.report.warning("kong-consumer-headers", ref,
                        "Kong sends X-Consumer-ID (the consumer UUID) and X-Credential-Identifier to the upstream "
                        "after authentication; Ferrum Edge sends only X-Consumer-Username and X-Consumer-Custom-Id, "
                        "so backends that read the other two no longer receive them.",
                        "Update backends to identify callers by X-Consumer-Username or X-Consumer-Custom-Id "
                        "(a backend keyed on the Kong consumer id can use that id as the Ferrum consumer's custom_id).")


def _unclear_switches(config: dict, *names: str) -> str | None:
    """Why the switches of a plugin cannot be read: another type, such as ``"false"``, would count as the default or as
    true."""
    wrong = mistyped(config, dict.fromkeys(names, bool))
    return f"{', '.join(wrong)} is not true or false" if wrong else None


def _kong_key_auth(self: _Kong, config: dict, ref: str) -> tuple:
    unclear = _unclear_switches(config, "key_in_header", "key_in_query", "key_in_body", "hide_credentials")
    if unclear:
        return ("refuse", unclear)
    raw_names = config.get("key_names")
    names = str_list(raw_names)
    if raw_names is not None and names is None:
        return ("refuse", "key_names has unexpected types")
    names = ["apikey"] if raw_names is None else names  # Kong looks for no key when the list is empty
    in_header = config.get("key_in_header", True) is not False
    in_query = config.get("key_in_query", True) is not False
    locations = []
    for name in names:
        if not _KEY_NAME.match(name):
            return ("refuse", "a key name is not a valid header/query token")
        if in_header:
            locations.append(f"header:{name}")
        if in_query:
            locations.append(f"query:{name}")
    if not locations:
        return ("refuse", "no key location is enabled")
    if len(locations) > 8:
        return ("refuse", "more than 8 key locations")
    if config.get("key_in_body"):
        self.report.warning("kong-key-in-body", ref, "Keys in request bodies are no longer accepted (stricter).")
    if config.get("anonymous"):
        self.report.warning("kong-anonymous", ref, "Anonymous fallback is not supported: requests without a valid "
                            "key are rejected instead of proceeding as the anonymous consumer (stricter).")
    value: Any = locations if len(locations) > 1 else locations[0]
    _kong_consumer_headers(self, ref)
    return ("plugin", PluginSpec("key_auth", {"key_location": value,
                                              "hide_credentials": config.get("hide_credentials") is True}, ref))


def _kong_basic_auth(self: _Kong, config: dict, ref: str) -> tuple:
    unclear = _unclear_switches(config, "hide_credentials")
    if unclear:
        return ("refuse", unclear)
    if config.get("anonymous"):
        self.report.warning("kong-anonymous", ref, "Anonymous fallback is not supported (stricter).")
    caveats: list[ReportEntry] = []
    if mapping(config.get("brute_force_protection")).get("strategy") not in (None, "", "off", False):
        caveats.append(("error", "kong-basic-auth-brute-force", ref,
                        "brute_force_protection is not migrated: Ferrum does not block a user name after failed "
                        "logins.", "Limit the rate of requests to these routes, for example with rate_limiting."))
    self.report.error("kong-basic-auth", ref, "basic_auth is emitted fail-closed: no Kong password can be "
                      "converted, so nobody can authenticate until new hmac_sha256 credentials exist.",
                      "Export FERRUM_BASIC_AUTH_HMAC_SECRET_FILE and create credentials in Ferrum.")
    _kong_consumer_headers(self, ref)
    return ("plugin", PluginSpec("basic_auth", {"hide_credentials": config.get("hide_credentials") is True}, ref,
                                 caveats=caveats))


def _kong_jwt(self: _Kong, config: dict, ref: str) -> tuple:
    unclear = _unclear_switches(config, "secret_is_base64")
    if unclear:
        return ("refuse", unclear)
    if config.get("secret_is_base64"):
        return ("refuse", "secret_is_base64 is not supported")
    if config.get("maximum_expiration") is not None and util.as_int(config["maximum_expiration"]) != 0:
        return ("refuse", "maximum_expiration (token lifetime cap) has no Ferrum equivalent")
    raw_headers = config.get("header_names")
    parsed_headers = str_list(raw_headers)
    if raw_headers is not None and parsed_headers is None:
        return ("refuse", "header_names has unexpected types")
    if raw_headers == []:  # Kong reads no header then; only a missing field means Authorization
        return ("refuse", "header_names is empty: Kong reads no token from a header, and token_lookup would")
    headers = [h.lower() for h in (parsed_headers or ["authorization"])]
    if len(headers) != 1:
        return ("refuse", "several token headers cannot be expressed as one token_lookup")
    if not header_name_ok(headers[0]):
        return ("refuse", "token header name is not a valid HTTP header token")
    if config.get("uri_param_names", ["jwt"]) or config.get("cookie_names"):
        self.report.warning("kong-jwt-locations", ref, "Only the header token location is migrated; tokens in "
                            "query parameters or cookies are rejected (stricter).")
    raw_claims = config.get("claims_to_verify")
    claims = str_list(raw_claims)
    if raw_claims is not None and claims is None:
        return ("refuse", "claims_to_verify has unexpected types")
    claims = claims or []
    plugin_config: dict[str, Any] = {
        "token_lookup": f"header:{'Authorization' if headers[0] == 'authorization' else headers[0]}",
        "consumer_claim_field": str(config.get("key_claim_name") or "iss"),
        "algorithm": self.jwt_algorithm,
        "require_exp": "exp" in claims,
    }
    if "nbf" in claims:
        plugin_config["require_nbf"] = True
    if config.get("anonymous"):
        self.report.warning("kong-anonymous", ref, "Anonymous fallback is not supported (stricter).")
    self.report.info("kong-jwt", ref, "Ferrum validates exp/nbf whenever present, even if Kong did not verify them.")
    _kong_consumer_headers(self, ref)
    return ("plugin", PluginSpec("jwt_auth", plugin_config, ref))


#: The lists of acl and ip-restriction. An empty list can be ``{}`` in a dump.
_ACCESS_LISTS = dict.fromkeys(("allow", "whitelist", "deny", "blacklist"), (list, dict, str))


def _kong_acl(self: _Kong, config: dict, ref: str) -> tuple:
    unclear = _unclear_switches(config, "include_consumer_groups", "hide_groups_header")
    if unclear:
        return ("refuse", unclear)
    allow = str_list(config.get("allow") or config.get("whitelist"))
    deny = str_list(config.get("deny") or config.get("blacklist"))
    if allow is None or deny is None or mistyped(config, _ACCESS_LISTS):
        return ("refuse", "allow/deny lists have unexpected types")
    if config.get("include_consumer_groups"):
        return ("refuse", "include_consumer_groups relies on consumer groups, which are not migrated")
    plugin_config: dict[str, Any] = {}
    if allow:
        plugin_config["allowed_groups"] = allow
    if deny:
        plugin_config["disallowed_groups"] = deny
    if not plugin_config:
        return ("refuse", "ACL without allow or deny groups")
    if config.get("hide_groups_header") is not True:
        # Kong's acl plugin sends X-Consumer-Groups upstream unless
        # hide_groups_header is true (default false).
        self.report.warning("kong-acl-header", ref,
                            "Kong sends the consumer's groups upstream in X-Consumer-Groups (hide_groups_header is "
                            "not true); Ferrum Edge does not send that header, so backends that read it no longer "
                            "receive it.",
                            "Update backends that authorize on X-Consumer-Groups; Ferrum's access_control still "
                            "enforces the allow/deny groups at the gateway.")
    return ("plugin", PluginSpec("access_control", plugin_config, ref))


def _kong_rate_limiting(self: _Kong, config: dict, ref: str) -> tuple:
    unclear = _unclear_switches(config, "hide_client_headers")
    if unclear:
        return ("refuse", unclear)
    windows: dict[str, int] = {}
    capped: list[str] = []
    for unit, field_name in (("second", "requests_per_second"), ("minute", "requests_per_minute"),
                             ("hour", "requests_per_hour")):
        value = config.get(unit)
        if value is None:
            continue
        number = util.as_int(value)
        if number is None or number <= 0:
            return ("refuse", f"{unit} limit is not a positive integer")
        if number > util.MAX_RATE_LIMIT_REQUESTS:
            capped.append(rate_limit_quantity(number, unit))
        windows[field_name] = min(number, util.MAX_RATE_LIMIT_REQUESTS)
    for unit in ("day", "month", "year"):
        if config.get(unit) is not None:
            return ("refuse", f"{unit} windows cannot be combined with Ferrum's preset windows")
    if not windows:
        return ("refuse", "no rate-limit window configured")
    limit_by = {"consumer": "consumer", "ip": "ip", "service": "service"}.get(str(config.get("limit_by") or "consumer"))
    if limit_by is None:
        return ("refuse", "limit_by credential/header/path/consumer-group has no Ferrum equivalent")
    if limit_by == "ip":
        gated = self._client_ip_control(ref, "rate-limiting by IP (limit_by: ip)")
        if gated is not None:
            return gated
    policy = str(config.get("policy") or "local")
    if policy in ("cluster", "redis"):
        self.report.error("kong-rate-limit-policy", ref,
                          f"Kong '{policy}' policy counts across nodes; {RATE_LIMIT_PER_NODE}", RATE_LIMIT_SYNC_ACTION)
    if capped:
        shared = "kong-rate-limit-policy" if policy in ("cluster", "redis") else None
        self.report.warning("kong-rate-limit-capped", ref, rate_limit_capped_message("Kong", capped, shared),
                            RATE_LIMIT_CAPPED_ACTION)
    plugin_config = {"limit_by": limit_by, "limits": [dict(scope="default", **windows)],
                     "expose_headers": config.get("hide_client_headers") is not True}
    return ("plugin", PluginSpec("rate_limiting", plugin_config, ref))


_KONG_DEFAULT_CORS_METHODS = ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE", "OPTIONS", "TRACE", "CONNECT"]
_FERRUM_DEFAULT_CORS_HEADERS = ["Content-Type", "Authorization", "X-Requested-With", "Accept", "Origin"]


def _kong_cors(self: _Kong, config: dict, ref: str) -> tuple:
    unclear = _unclear_switches(config, "credentials", "preflight_continue", "private_network")
    if unclear:
        return ("refuse", unclear)
    if config.get("preflight_continue"):
        return ("refuse", "preflight_continue: true lets the upstream control OPTIONS CORS headers in Kong, "
                          "whereas Ferrum replaces them with gateway-generated headers")
    raw_origins = config.get("origins")
    origins = str_list(raw_origins)
    if raw_origins is not None and origins is None:
        return ("refuse", "CORS origins has unexpected types")
    origins = origins or ["*"]
    single_origin = len(origins) == 1
    ferrum_origins: list[Any] = []
    for origin in origins:
        if origin == "*":
            ferrum_origins.append("*")
            continue
        if _REGEX_HINT.search(origin.replace(".", "")):
            return ("refuse", "CORS plugin uses regex origins that cannot be migrated (omitting would forward "
                              "preflights to the backend)")
        if origin == "null":
            ferrum_origins.append({"exact": "null"})
            continue
        if not is_canonical_http_origin(origin):
            return ("refuse", "CORS origin is not a canonical http(s)://host[:port] URL or 'null'; Kong's loose "
                              "host/URL origin matching cannot be proven equivalent in Ferrum")
        # In Kong, a single-origin literal is compared/emitted verbatim (so default ports like :443 are NOT
        # normalized), whereas multi-origin lists parse via LuaSocket (stripping only literal default ports 80/443
        # while preserving zero-padded port text such as :08443 verbatim). Wrap single-origin default ports, all
        # zero-padded ports, and non-lowercase origins as {'exact': ...} so Ferrum never widens them.
        if (single_origin and has_explicit_default_origin_port(origin)) \
                or has_leading_zero_origin_port(origin) \
                or origin != origin.lower():
            ferrum_origins.append({"exact": origin})
        else:
            ferrum_origins.append(origin)
    methods = _KONG_DEFAULT_CORS_METHODS if config.get("methods") is None else config.get("methods")
    raw_headers = config.get("headers")
    if raw_headers is None or raw_headers == []:
        self.report.warning("kong-cors-headers", ref, "Kong reflected requested headers; Ferrum allows its default "
                            "header list (stricter).")
        headers: Any = _FERRUM_DEFAULT_CORS_HEADERS
    else:
        headers = raw_headers
    # Use unmatched_preflights='ignore' so unmatched normal requests forward without 403 (matching Kong),
    # unmatched preflights are answered locally without CORS headers, and explicit empty lists (methods: [])
    # stay empty instead of inheriting Ferrum's native defaults.
    built, problem = cors_config(ferrum_origins, methods, headers,
                                 config.get("exposed_headers"), config.get("credentials"), config.get("max_age"),
                                 None, config.get("private_network"), unmatched_preflights="ignore")
    if built is None:
        return ("refuse", f"CORS plugin cannot be migrated ({problem})")
    if origins == ["*"] and config.get("credentials"):
        self.report.warning("kong-cors-credentials", ref, "Wildcard origins with credentials: Ferrum drops credentials "
                            "instead of reflecting every origin (stricter).")
    return ("plugin", PluginSpec("cors", built, ref))


def _kong_ip_restriction(self: _Kong, config: dict, ref: str) -> tuple:
    if mistyped(config, _ACCESS_LISTS):
        return ("refuse", "allow/deny lists have unexpected types")
    plugin_config: dict[str, Any] = {}
    for source_keys, target in ((("allow", "whitelist"), "allow"), (("deny", "blacklist"), "deny")):
        values = None
        for key in source_keys:
            if config.get(key):
                values = str_list(config.get(key))
                break
        if values is None:
            if any(config.get(key) for key in source_keys):
                return ("refuse", f"{target} list has unexpected types")
            continue
        cidrs = []
        for value in values:
            cidr = util.canonical_cidr(value)
            if cidr is None:
                return ("refuse", "an IP/CIDR entry is not valid")
            cidrs.append(cidr)
        if cidrs:
            plugin_config[target] = cidrs
    if not plugin_config:
        return ("refuse", "no allow or deny entries")
    gated = self._client_ip_control(ref, "ip-restriction")
    if gated is not None:
        return gated
    translated = _kong_ipv4_mapped_entries(self, plugin_config, ref)
    if translated[0] == "refuse":
        return translated
    return ("plugin", PluginSpec("ip_restriction", translated[1], ref))


#: IPv4-mapped IPv6 addresses (``::ffff:a.b.c.d``).
_IPV4_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")
#: An ``ip_restriction`` that denies every client: each family's whole range.
_DENY_EVERY_CLIENT = ["0.0.0.0/0", "::/0"]


def _is_ipv4_mapped(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return isinstance(network, ipaddress.IPv6Network) and network.subnet_of(_IPV4_MAPPED)


def _mapped_entry_label(entry: str, network: ipaddress.IPv6Network) -> str:
    """An IPv4-mapped entry with its dotted IPv4 part, the same on every supported Python version."""
    address = f"::ffff:{network.network_address.ipv4_mapped}"
    return f"{address}/{network.prefixlen}" if "/" in entry else address


def _kong_ipv4_mapped_entries(self: _Kong, plugin_config: dict[str, list[str]], ref: str) -> tuple:
    """Translate ip-restriction entries written as IPv4-mapped IPv6 networks as Kong matches them.

    Kong's matcher (lua-resty-ipmatcher, pinned by Kong) stores an IPv4-mapped entry (``::ffff:a.b.c.d``) as an IPv6
    rule and compares a 4-byte client address with IPv4 rules only, so an IPv4 client never matches a mapped entry,
    and a mapped client (``::ffff:a.b.c.d`` on a dual-stack listener) is compared with IPv6 rules only. Ferrum's
    ``ip_restriction`` reads a mapped entry of /96 or longer as its IPv4 network and compares a mapped client as its
    IPv4 address (ferrum-edge ``src/plugins/ip_restriction.rs``), so a wider IPv6 entry such as ``::/0`` never
    matches it. Never looser than Kong:

    * a mapped ``allow`` entry is left out (Ferrum would admit its IPv4 addresses, which Kong does not); when every
      allow entry is mapped, Kong admits no IPv4 client and the plugin denies every client;
    * a mapped ``deny`` entry is kept: Ferrum then also denies those IPv4 clients, which is stricter;
    * a wider IPv6 ``deny`` entry holding mapped addresses, with no IPv4 entry and no allow list, denies mapped
      clients in Kong but not in Ferrum: refused.

    Returns ``("plugin", config)`` or a refusal outcome.
    """
    allow = plugin_config.get("allow", [])
    deny = plugin_config.get("deny", [])
    networks = {entry: ipaddress.ip_network(entry) for entry in allow + deny}
    has_ipv4_entry = any(network.version == 4 for network in networks.values())
    wide_deny = any(isinstance(networks[entry], ipaddress.IPv6Network) and networks[entry].prefixlen < 96
                    and _IPV4_MAPPED.subnet_of(networks[entry]) for entry in deny)
    every_ipv4_denied = any(networks[entry] == _IPV4_MAPPED for entry in deny)
    if wide_deny and not has_ipv4_entry and not allow and not every_ipv4_denied:
        self.report.error(
            "kong-ip-restriction-ipv6-deny", ref,
            "A deny entry is an IPv6 network holding IPv4-mapped addresses (such as ::/0) and the plugin has no IPv4 "
            "entry: Kong applies it to IPv4-mapped clients (a dual-stack listener) whereas Ferrum compares them as "
            "IPv4 addresses, so the routes this plugin applies to were refused (fail closed).",
            "State what IPv4 clients get with an IPv4 entry in the plugin's allow or deny list, then convert again.")
        return ("refuse", "a deny entry is an IPv6 network holding IPv4-mapped addresses and no entry is IPv4: Kong "
                          "applies it to IPv4-mapped clients whereas Ferrum compares them as IPv4 addresses")
    translated: dict[str, list[str]] = {}
    mapped_allow = [entry for entry in allow if _is_ipv4_mapped(networks[entry])]
    kept_allow = [entry for entry in allow if entry not in mapped_allow]
    if mapped_allow:
        labels = ", ".join(_mapped_entry_label(entry, networks[entry]) for entry in mapped_allow)
        if not kept_allow:
            self.report.warning(
                "kong-ip-restriction-mapped", ref,
                f"Every allow entry is an IPv4-mapped IPv6 network ({labels}). Kong compares IPv4 clients with IPv4 "
                "entries only, so it admits no IPv4 client here, whereas Ferrum would admit those IPv4 addresses; "
                "the plugin denies every client (stricter for IPv4-mapped clients of a dual-stack listener).",
                "Write the entries as IPv4 networks if IPv4 clients were meant.")
            return ("plugin", {"deny": list(_DENY_EVERY_CLIENT)})
        self.report.warning(
            "kong-ip-restriction-mapped", ref,
            f"IPv4-mapped allow entries left out ({labels}): Kong compares IPv4 clients with IPv4 entries only, "
            "whereas Ferrum would admit those IPv4 addresses (stricter for IPv4-mapped clients of a dual-stack "
            "listener).",
            "Write the entries as IPv4 networks if IPv4 clients were meant.")
        translated["allow"] = kept_allow
    elif allow:
        translated["allow"] = allow
    mapped_deny = [entry for entry in deny if _is_ipv4_mapped(networks[entry])]
    if mapped_deny:
        labels = ", ".join(_mapped_entry_label(entry, networks[entry]) for entry in mapped_deny)
        self.report.warning(
            "kong-ip-restriction-mapped", ref,
            f"IPv4-mapped deny entries kept ({labels}): Kong applies them to IPv4-mapped clients only, whereas "
            "Ferrum also denies those IPv4 addresses (stricter).",
            "Write the entries as IPv4 networks if IPv4 clients were meant, or remove them.")
    if deny:
        translated["deny"] = [_mapped_entry_label(entry, networks[entry]) if entry in mapped_deny else entry
                              for entry in deny]
    return ("plugin", translated)


def _kong_request_size(self: _Kong, config: dict, ref: str) -> tuple:
    unclear = _unclear_switches(config, "require_content_length")
    if unclear:
        return ("refuse", unclear)
    size = config.get("allowed_payload_size", 128)
    number = util.as_int(size)
    if number is None or number <= 0:
        return ("refuse", "allowed_payload_size is not a positive integer")
    unit = str(config.get("size_unit") or "megabytes")
    factor = {"megabytes": 1024 * 1024, "kilobytes": 1024, "bytes": 1}.get(unit)
    if factor is None:
        return ("refuse", "unknown size_unit")
    if config.get("require_content_length") is True:
        return ("refuse", "require_content_length (rejecting requests without Content-Length) has no Ferrum "
                          "equivalent; Ferrum request_size_limiting accepts chunked uploads")
    # Kong reads the whole body before contacting the upstream, so an oversized chunked upload is refused with
    # 413 and never forwarded. Ferrum bounds the body at the same size as a streaming limit: migrate with a warning.
    max_bytes = number * factor
    if max_bytes > (1 << 64) - 1:
        return ("refuse", "allowed_payload_size exceeds Ferrum's u64::MAX request_size_limiting.max_bytes")
    self.report.warning("kong-request-size-streaming", ref, streaming_body_limit_message("Kong", max_bytes),
                        STREAMING_BODY_LIMIT_ACTION)
    return ("plugin", PluginSpec("request_size_limiting", {"max_bytes": max_bytes}, ref))


#: Route matchers the tool refuses when set: with another type they would read as unset. An empty map can be ``[]``
#: and an empty list ``{}`` in a dump.
_ROUTE_MATCHER_TYPES = {"headers": (dict, list), "snis": (list, dict, str), "expression": str,
                        "sources": (list, dict), "destinations": (list, dict)}


def _entries(owner: dict, name: str) -> list[dict]:
    """The plugins or routes nested in a service, route or consumer, under the same rule as those at the top level."""
    entries = seq(owner.get(name))
    if not all(isinstance(entry, dict) for entry in entries):
        raise InputError(f"every Kong {name[:-1]} must be a mapping")
    return entries


def _split_pair(entry: Any) -> tuple[str, str] | None:
    if not isinstance(entry, str) or ":" not in entry:
        return None
    name, _, value = entry.partition(":")
    return name, value


def _unreadable_lists(config: dict, section: str, *names: str) -> bool:
    """Whether a list of a transformer's ``section`` is no list. An empty list can be ``{}`` in a dump."""
    block = mapping(config.get(section))
    return any(block[name] != {} for name in mistyped(block, dict.fromkeys(names, (list, str))))


def _operations(config: dict, section: str, name: str) -> list:
    """The entries of a list of a transformer's ``section``. An empty list can be ``{}`` in a dump."""
    entries = mapping(config.get(section)).get(name)
    return [] if entries == {} else seq(entries)


def _kong_request_transformer(self: _Kong, config: dict, ref: str) -> tuple:
    rules: list[dict] = []
    if config.get("http_method"):
        return ("refuse", "changing the HTTP method is not supported")
    for section in ("replace", "append", "remove", "rename", "add"):
        if config.get(section) is not None and not isinstance(config.get(section), dict):
            return ("refuse", f"'{section}' section is not a mapping")
        if _unreadable_lists(config, section, "headers", "querystring", "body", "uri"):
            return ("refuse", f"'{section}' has a value of an unexpected type")
    for section in ("replace", "append"):
        block = mapping(config.get(section))
        if any(block.get(sub) for sub in ("headers", "querystring", "body", "uri")):
            return ("refuse", f"'{section}' operations have no exact Ferrum equivalent")
    for section in ("remove", "rename", "add"):
        if mapping(config.get(section)).get("body"):
            return ("refuse", "body transformations are not translated")
    remove_headers = str_list(_operations(config, "remove", "headers"))
    if remove_headers is None:
        return ("refuse", "remove.headers has unexpected types")
    for name in remove_headers:
        rule, problem = request_header_rule("remove", name)
        if problem:
            return ("refuse", problem)
        rules.append(rule)
    remove_qs = str_list(_operations(config, "remove", "querystring"))
    if remove_qs is None:
        return ("refuse", "remove.querystring has unexpected types")
    for name in remove_qs:
        rule, problem = query_rule("remove", name)
        if problem:
            return ("refuse", problem)
        rules.append(rule)
    for target in ("headers", "querystring"):
        for entry in _operations(config, "rename", target):
            pair = _split_pair(entry)
            if pair is None:
                return ("refuse", "malformed rename entry")
            builder = request_header_rule if target == "headers" else query_rule
            rule, problem = builder("rename", pair[0], None, pair[1])
            if problem:
                return ("refuse", problem)
            rules.append(rule)
    for target in ("headers", "querystring"):
        for entry in _operations(config, "add", target):
            pair = _split_pair(entry)
            if pair is None:
                return ("refuse", "malformed add entry")
            if "$(" in pair[1]:
                return ("refuse", "Kong template values are not translated")
            builder = request_header_rule if target == "headers" else query_rule
            rule, problem = builder("add", pair[0], pair[1])
            if problem:
                return ("refuse", problem)
            rules.append(rule)
    if not rules:
        self.report.info("kong-transformer-empty", ref, "Request transformer had no effective rules; omitted.")
        return ("omit",)
    return ("plugin", PluginSpec("request_transformer", {"rules": rules}, ref))


def _kong_response_transformer(self: _Kong, config: dict, ref: str) -> tuple:
    rules: list[dict] = []
    sections = ("replace", "append", "remove", "rename", "add")
    dropped = mistyped(config, dict.fromkeys(sections, dict))
    dropped += [section for section in sections if _unreadable_lists(config, section, "headers", "json", "json_types")]
    for section in ("replace", "append"):
        if any(mapping(config.get(section)).get(sub) for sub in ("headers", "json")):
            dropped.append(section)
    if any(mapping(config.get(section)).get("json") for section in ("remove", "rename", "add")):
        dropped.append("json body")
    for name in _operations(config, "remove", "headers"):
        rule, problem = response_header_rule("remove", name)
        if rule:
            rules.append(rule)
        else:
            dropped.append("remove")
    for entry in _operations(config, "rename", "headers"):
        pair = _split_pair(entry)
        rule, problem = response_header_rule("rename", pair[0], None, pair[1]) if pair else (None, "bad")
        if rule:
            rules.append(rule)
        else:
            dropped.append("rename")
    for entry in _operations(config, "add", "headers"):
        pair = _split_pair(entry)
        rule, problem = response_header_rule("add", pair[0], pair[1]) if pair else (None, "bad")
        if rule and "$(" not in pair[1]:
            rules.append(rule)
        else:
            dropped.append("add")
    if dropped:
        self.report.warning("kong-response-transformer", ref,
                            "Some response transformations were not translated: " + ", ".join(sorted(set(dropped))) + ".")
    if not rules:
        return ("omit",)
    return ("plugin", PluginSpec("response_transformer", {"rules": rules}, ref))


def _kong_request_termination(self: _Kong, config: dict, ref: str) -> tuple:
    if config.get("trigger") or config.get("echo"):
        return ("refuse", "trigger/echo modes are not translated")
    raw_status = config.get("status_code")
    status = 503 if raw_status is None else util.as_int(raw_status)
    if status is None or not 200 <= status <= 599:
        return ("refuse", "status code outside 200-599")
    termination: dict[str, Any] = {"status_code": status}
    if isinstance(config.get("body"), str):
        ct = str(config.get("content_type") or "application/json")
        if not ct.strip(" \t") or not header_value_ok(ct, nonempty=True):
            return ("refuse", "content_type is not a valid header value")
        termination["content_type"] = ct.strip(" \t")
        termination["body"] = config["body"]
    elif status in (204, 205, 304):
        termination["body"] = ""
    else:
        termination["content_type"] = "application/json"
        termination["message"] = str(config.get("message") or "Service unavailable")
    return ("termination", termination)


def _kong_redirect(self: _Kong, config: dict, ref: str) -> tuple:
    location = config.get("location")
    if config.get("keep_incoming_path") or not isinstance(location, str) or "$" in location \
            or not header_value_ok(location, nonempty=True, strict_ws=True):
        return ("refuse", "only static redirects with valid Location header values are translated")
    raw_status = config.get("status_code")
    status = 301 if raw_status is None else util.as_int(raw_status)
    if status is None or not 200 <= status <= 599:
        return ("refuse", "redirect status code outside 200-599")
    return ("termination", {"status_code": status, "headers": {"location": location}, "body": ""})


_CORRELATION_ID_HTTP_PROTOCOLS = frozenset({"http", "https", "grpc", "grpcs"})


def _plugin_http_eligibility(raw_plugin: dict) -> str:
    """Classify Kong ``plugin.protocols`` for HTTP-subsystem execution: ``http``, ``stream_only``, or ``invalid``.

    Kong's plugin iterator (``kong/runloop/plugins_iterator.lua`` + ``kong/constants.lua``) enables a plugin
    in the HTTP subsystem whenever ``protocols`` is omitted or lists at least one HTTP-subsystem protocol
    (``http``, ``https``, ``grpc``, ``grpcs``, ``ws``, ``wss``), and skips it on HTTP/HTTPS routes when
    ``protocols`` lists only stream-subsystem protocols (``tcp``, ``tls``, ``udp``, ``tls_passthrough``).
    """
    raw_protos = raw_plugin.get("protocols")
    if raw_protos is None:
        return "http"
    protos = str_list(raw_protos)
    if protos is None or not protos:
        return "invalid"
    proto_set = set(protos)
    if not (proto_set <= (HTTP_PROTOCOLS | STREAM_PROTOCOLS)):
        return "invalid"
    return "http" if (proto_set & HTTP_PROTOCOLS) else "stream_only"


def _plugin_protocols(raw_plugin: dict) -> frozenset[str] | None:
    """Exact Kong HTTP/gRPC protocols a plugin applies to (None if ``protocols`` is malformed)."""
    raw_protos = raw_plugin.get("protocols")
    if raw_protos is None:
        return _CORRELATION_ID_HTTP_PROTOCOLS
    protos = str_list(raw_protos)
    if protos is None or not protos:
        return None
    return frozenset(p for p in protos if p in HTTP_PROTOCOLS)


def _kong_correlation_id(self: _Kong, config: dict, ref: str) -> tuple:
    raw_header = config.get("header_name")
    header_name = "Kong-Request-ID" if raw_header is None else raw_header
    if not isinstance(header_name, str) or not correlation_id_header_ok(header_name):
        self.report.warning("kong-correlation-id", ref,
                            "correlation-id omitted: header_name is invalid or reserved by Ferrum.")
        return ("omit",)
    echo = config.get("echo_downstream")
    if echo is not None and not isinstance(echo, bool):
        self.report.warning("kong-correlation-id", ref,
                            "correlation-id omitted: echo_downstream is not a boolean.")
        return ("omit",)
    generator = str(config.get("generator") or "uuid#counter")
    if generator != "uuid":
        self.report.warning("kong-correlation-id", ref,
                            f"correlation-id generator '{safe_label(generator, 24)}' is not reproduced; Ferrum "
                            "always generates UUID v4 identifiers.")
    return ("plugin", PluginSpec("correlation_id", {
        "header_name": header_name.strip().lower(),
        "echo_downstream": bool(echo) if echo is not None else False,
        "inbound_policy": "preserve",
    }, ref))


def _kong_bot_detection(self: _Kong, config: dict, ref: str) -> tuple:
    return ("refuse", "Kong bot-detection uses Kong's built-in regex bot list (blocking agents such as bingbot "
                      "that Ferrum's default substring list does not) and regex allow/deny rules; configure "
                      "Ferrum's bot_detection.blocked_patterns and allow_list explicitly")


def _kong_grpc_web(self: _Kong, config: dict, ref: str) -> tuple:
    if config.get("proto"):
        return ("refuse", "grpc-web .proto JSON transcoding has no Ferrum equivalent")
    return ("refuse", "Kong grpc-web rejects native application/grpc requests and handles OPTIONS locally, whereas "
                      "Ferrum grpc_web passes native application/grpc through to the backend; configure grpc_web "
                      "manually if native gRPC access is acceptable")


_PLUGIN_HANDLERS = {
    "key-auth": _kong_key_auth,
    "basic-auth": _kong_basic_auth,
    "jwt": _kong_jwt,
    "acl": _kong_acl,
    "rate-limiting": _kong_rate_limiting,
    "cors": _kong_cors,
    "ip-restriction": _kong_ip_restriction,
    "request-size-limiting": _kong_request_size,
    "request-transformer": _kong_request_transformer,
    "response-transformer": _kong_response_transformer,
    "request-termination": _kong_request_termination,
    "redirect": _kong_redirect,
    "correlation-id": _kong_correlation_id,
    "bot-detection": _kong_bot_detection,
    "grpc-web": _kong_grpc_web,
}
