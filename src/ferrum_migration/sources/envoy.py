"""Envoy v3 static bootstrap (``static_resources``) HTTP proxying to the IR.

Supported: listeners with one filter chain and an inline ``route_config`` in the
HTTP connection manager, virtual hosts (domains), ordered routes (prefix, path,
safe_regex, path_separated_prefix), clusters with static/DNS endpoints, upstream
TLS from file paths, weighted clusters, prefix rewrites, timeouts, retries,
header add/remove, CORS and direct responses. Dynamic xDS (RDS/EDS/ADS) is not
read. HTTP filters other than router/cors/grpc_stats/health_check refuse every
route of their connection manager (fail closed), and so does any field that
``envoy_fields`` does not list: it refuses the listener, routes or cluster it
belongs to.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

from .. import util
from ..errors import InputError
from ..model import (BackendRef, HostScope, Plan, PluginSpec, ReportEntry, RouteSpec, Target, TlsSpec, UpstreamSpec,
                     upstream_key)
from ..redact import safe_label
from ..safe_load import load_structured
from .common import (ENVOY_ADD_IF_ABSENT, ENVOY_APPEND, ENVOY_EDGE_WRITTEN_REQUEST_HEADERS, ENVOY_OVERWRITE,
                     STREAMED_GRPC_RETRY_NOTE, STREAMING_BODY_LIMIT_ACTION, WEIGHTS_ROUNDED, EnvoyHeaderRules,
                     PanicRule, SourceContext, apply_first_match_order, apply_termination_response_headers,
                     check_route_budget, choose_main_port, compression_config, cookie_attributes,
                     cors_config, cors_origin_star_probe, envoy_cookie_hash, envoy_level_problem, envoy_outlier_passive,
                     envoy_sanitized_headers,
                     fault_injection_config, hash_cookie_attributes, hash_on_value,
                     header_name_ok, header_value_ok, is_gateway_owned_request_header, lost_cookie_attributes, mapping,
                     mistyped,
                     merge_weighted_targets, replaced_prefix_backend_path, replaced_prefix_keeps_double_slash,
                     request_header_rule, request_id_plugin, retry_adds_buffering, retry_buffering_message,
                     retry_from_policy, selection_targets, seq,
                     split_csv, str_list,
                     streaming_body_limit_message)
from .envoy_fields import (CIRCUIT_BREAKER_THRESHOLDS, CIRCUIT_BREAKERS, CLUSTER, CLUSTER_WEIGHT,
                           COMMON_HTTP_OPTIONS, COMMON_LB_CONFIG,
                           COMMON_LB_LOCALITY_WEIGHTED, COMMON_LB_PANIC_THRESHOLD, COMMON_LB_ZONE_AWARE, DATA_SOURCE,
                           DIRECT_RESPONSE, DIRECT_RESPONSE_BODY, ENDPOINT, EXTENSION, FILTER_CHAIN, HASH_POLICY,
                           HASH_POLICY_CONNECTION, HASH_POLICY_COOKIE, HASH_POLICY_COOKIE_ATTRIBUTE,
                           HASH_POLICY_FILTER_STATE, HASH_POLICY_HEADER, HASH_POLICY_QUERY_PARAMETER, HCM,
                           HEALTH_CHECK, HEALTH_CHECK_CONFIG,
                           HEALTH_CHECK_GRPC, HEALTH_CHECK_HTTP, HEALTH_CHECK_STATUSES, HEALTH_CHECK_TCP,
                           HTTP1_OPTIONS, HTTP_FILTER, LB_ENDPOINT, LISTENER,
                           LISTENER_FILTER, LOAD_ASSIGNMENT, LOAD_ASSIGNMENT_POLICY, LOCALITY, LOCALITY_ENDPOINTS,
                           MAX_REFUSED_NAMES, REDIRECT, ROUTE, ROUTE_ACTION,
                           ROUTE_CONFIGURATION, ROUTE_MATCH, ROUTER, SOCKET_ADDRESS, TLS_PARAMS, UPGRADE,
                           UPSTREAM_AUTO_SNI, UPSTREAM_CERTIFICATE, UPSTREAM_COMMON_TLS, UPSTREAM_HTTP_OPTIONS,
                           UPSTREAM_SAN, UPSTREAM_TLS, UPSTREAM_VALIDATION, UPSTREAM_VALIDATION_DEFAULTS,
                           VIRTUAL_HOST, WEIGHTED_CLUSTERS, MessageFields, field_names, present)
from .listener_tls import record_listener_tls, restricts_ferrum, version_range

PLATFORM = "envoy"
_REDIRECT_CODES = {"MOVED_PERMANENTLY": 301, "FOUND": 302, "SEE_OTHER": 303, "TEMPORARY_REDIRECT": 307,
                   "PERMANENT_REDIRECT": 308}

# Request headers a migrated Ferrum plugin reads before request_transformer runs. Envoy strips
# internal_only_headers before any HTTP filter sees the request, so removing one of these only in
# request_transformer would let the plugin act on a header the Envoy filter never saw.
_PLUGIN_REQUEST_INPUTS = {
    "cors": frozenset({"origin", "access-control-request-method", "access-control-request-headers",
                       "access-control-request-private-network"}),
    "compression": frozenset({"accept-encoding"}),
    "grpc_web": frozenset({"content-type", "accept"}),
}
# HttpConnectionManager.ForwardClientCertDetails (enum names and numbers).
_ENVOY_XFCC_MODES = {"SANITIZE": "SANITIZE", "FORWARD_ONLY": "FORWARD_ONLY", "APPEND_FORWARD": "APPEND_FORWARD",
                     "SANITIZE_SET": "SANITIZE_SET", "ALWAYS_FORWARD_ONLY": "ALWAYS_FORWARD_ONLY",
                     0: "SANITIZE", 1: "FORWARD_ONLY", 2: "APPEND_FORWARD", 3: "SANITIZE_SET",
                     4: "ALWAYS_FORWARD_ONLY"}
_UNSUPPORTED_FIELD_ACTION = ("Check what the setting restricts. Configure an equivalent control in Ferrum or keep "
                             "these routes on Envoy; if nothing depends on it, remove it from a copy of the input and "
                             "convert again.")
# VirtualHost.TlsRequirementType (enum names and numbers).
_ENVOY_REQUIRE_TLS = {"NONE": "NONE", "EXTERNAL_ONLY": "EXTERNAL_ONLY", "ALL": "ALL",
                      0: "NONE", 1: "EXTERNAL_ONLY", 2: "ALL"}
# HttpProtocolOptions.HeadersWithUnderscoresAction values that forward such headers, as Ferrum does.
_ENVOY_UNDERSCORES_ALLOWED = (None, "ALLOW", 0)
# Typed load_balancing_policy extensions that pick among all of the cluster's endpoints.
_ENVOY_WHOLE_CLUSTER_LB_POLICIES = frozenset({
    "round_robin", "least_request", "random", "ring_hash", "maglev", "client_side_weighted_round_robin",
})
_ENVOY_UPSTREAM_HTTP_OPTIONS = "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"
_ENVOY_LB_POLICY_TYPE_RE = re.compile(r"envoy\.extensions\.load_balancing_policies\.([a-z_]+)\.v3\.[A-Za-z]+")


# Map fields whose direct keys are user-chosen identifiers while their values are protobuf messages.
_ENVOY_TYPED_MAP_FIELDS = frozenset({
    "typed_per_filter_config", "per_filter_config", "typed_filter_metadata", "providers", "requirement_map",
})
# Fields whose values are opaque protobuf Structs or arbitrary label maps (left untouched recursively).
_ENVOY_OPAQUE_FIELDS = frozenset({
    "filter_metadata", "static_layer", "dynamic_metadata", "labels",
})
# Protobuf Any @type message names whose 'value' payload is an opaque Struct/Value/ListValue.
_ENVOY_OPAQUE_ANY_TYPES = frozenset({
    "google.protobuf.struct", "google.protobuf.value", "google.protobuf.listvalue",
})
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")


def _proto_snake(key: str) -> str:
    """Convert a protobuf canonical JSON camelCase field name to snake_case."""
    if not key or key.startswith("@") or key.islower():
        return key
    return _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key).lower()


def _normalize_envoy_proto(obj: Any, *, preserve_map_keys: bool = False, parent_key: str | None = None) -> Any:
    """Normalize protobuf JSON camelCase field aliases to snake_case, rejecting duplicate spellings."""
    if isinstance(obj, list):
        return [_normalize_envoy_proto(item, preserve_map_keys=False, parent_key=parent_key) for item in obj]
    if not isinstance(obj, dict):
        return obj
    raw_type = obj.get("@type")
    is_opaque_any = (
        isinstance(raw_type, str)
        and raw_type.strip().rsplit("/", 1)[-1].lower() in _ENVOY_OPAQUE_ANY_TYPES
    )
    out: dict[Any, Any] = {}
    for raw_key, raw_val in obj.items():
        if preserve_map_keys or not isinstance(raw_key, str):
            out[raw_key] = _normalize_envoy_proto(raw_val, preserve_map_keys=False, parent_key=None)
            continue
        norm_key = _proto_snake(raw_key)
        if norm_key in out:
            raise InputError(f"Envoy config contains duplicate protobuf field spelling for '{safe_label(norm_key, 60)}'")
        # Node.metadata and google.protobuf.Struct/Value/ListValue Any payloads are opaque JSON.
        if norm_key in _ENVOY_OPAQUE_FIELDS or (parent_key == "node" and norm_key == "metadata") \
                or (is_opaque_any and norm_key == "value"):
            out[norm_key] = raw_val
        else:
            out[norm_key] = _normalize_envoy_proto(
                raw_val,
                preserve_map_keys=norm_key in _ENVOY_TYPED_MAP_FIELDS,
                parent_key=norm_key,
            )
    return out


def _proto_bool(value: Any) -> bool | None:
    """Read a protobuf BoolValue in either JSON bool or ``{value: bool}`` shape."""
    if isinstance(value, bool):
        return value
    if isinstance(value, dict) and isinstance(value.get("value"), bool):
        return value["value"]
    return None


def _may_be_true(value: Any) -> bool:
    """Whether a boolean field is set to anything but ``false``; a value that cannot be read counts as true."""
    return value is not None and _proto_bool(value) is not False


def _message(parent: dict, key: str, problems: list[str]) -> dict:
    """The nested message ``key``, empty when it is unset. A value that is not a message is added to ``problems``."""
    value = parent.get(key)
    if present(value) and not isinstance(value, dict):
        problems.append(f"{key} cannot be read")
    return mapping(value)


#: Known fields of the TLS messages (``api/envoy/extensions/transport_sockets/tls/v3``). The ones the translator does
#: not read select certificates or tune sessions; they do not decide which handshakes succeed.
DOWNSTREAM_TLS_FIELDS = frozenset("""
    common_tls_context require_client_certificate require_sni session_ticket_keys session_ticket_keys_sds_secret_config
    disable_stateless_session_resumption disable_stateful_session_resumption session_timeout ocsp_staple_policy
    full_scan_certs_on_sni_mismatch prefer_client_ciphers
""".split())
COMMON_TLS_FIELDS = frozenset("""
    tls_params tls_certificates tls_certificate_sds_secret_configs tls_certificate_provider_instance
    tls_certificate_certificate_provider tls_certificate_certificate_provider_instance validation_context
    validation_context_sds_secret_config combined_validation_context alpn_protocols key_log max_send_fragment
    certificate_compression
""".split())
_TLS_PROTOCOLS = ("TLS_AUTO", "TLSv1_0", "TLSv1_1", "TLSv1_2", "TLSv1_3")


def _tls_versions(params: dict) -> tuple[bool, bool] | None:
    """Whether ``tls_params`` allow TLS 1.2 and TLS 1.3; enum values may be names or numbers."""
    names = []
    for key in ("tls_minimum_protocol_version", "tls_maximum_protocol_version"):
        value = params.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < len(_TLS_PROTOCOLS):
            value = _TLS_PROTOCOLS[value]
        names.append(value)
    return version_range(*names)


def _proto_uint32(value: Any) -> int | None:
    """Read a protobuf UInt32Value in either JSON int or ``{value: int}`` shape."""
    if isinstance(value, dict):
        if set(value) != {"value"}:
            return None
        value = value.get("value")
    parsed = util.as_int(value)
    return parsed if parsed is not None and 0 <= parsed <= 0xFFFFFFFF else None


_EXACT_TYPE_KINDS = {
    "envoy.extensions.filters.network.http_connection_manager.v3.httpconnectionmanager": "hcm",
    "envoy.config.filter.network.http_connection_manager.v2.httpconnectionmanager": "hcm",
    "envoy.extensions.filters.http.router.v3.router": "router",
    "envoy.config.filter.http.router.v2.router": "router",
    "envoy.extensions.filters.http.cors.v3.cors": "cors",
    "envoy.config.filter.http.cors.v2.cors": "cors",
    "envoy.extensions.filters.http.grpc_web.v3.grpcweb": "grpc_web",
    "envoy.config.filter.http.grpc_web.v2.grpcweb": "grpc_web",
    "envoy.extensions.filters.http.compressor.v3.compressor": "compressor",
    "envoy.extensions.filters.http.fault.v3.httpfault": "fault",
    "envoy.config.filter.http.fault.v2.httpfault": "fault",
    "envoy.extensions.filters.http.jwt_authn.v3.jwtauthentication": "jwt_authn",
    "envoy.config.filter.http.jwt_authn.v2alpha.jwtauthentication": "jwt_authn",
    "envoy.extensions.filters.http.buffer.v3.buffer": "buffer",
    "envoy.config.filter.http.buffer.v2.buffer": "buffer",
    "envoy.extensions.filters.http.grpc_stats.v3.filterconfig": "grpc_stats",
    "envoy.extensions.filters.http.health_check.v3.healthcheck": "health_check",
    "envoy.config.filter.http.health_check.v2.healthcheck": "health_check",
    "envoy.extensions.transport_sockets.tls.v3.downstreamtlscontext": "tls",
    "envoy.extensions.transport_sockets.tls.v3.upstreamtlscontext": "tls",
    "envoy.api.v2.auth.downstreamtlscontext": "tls",
    "envoy.api.v2.auth.upstreamtlscontext": "tls",
    "envoy.extensions.transport_sockets.raw_buffer.v3.rawbuffer": "raw_buffer",
    "envoy.api.v2.core.rawbuffer": "raw_buffer",
    "envoy.extensions.filters.http.upstream_codec.v3.upstreamcodec": "upstream_codec",
    "envoy.extensions.http.original_ip_detection.xff.v3.xffconfig": "xff",
    "envoy.extensions.filters.listener.proxy_protocol.v3.proxyprotocol": "proxy_protocol",
    "envoy.extensions.filters.listener.tls_inspector.v3.tlsinspector": "tls_inspector",
    "envoy.extensions.filters.listener.http_inspector.v3.httpinspector": "http_inspector",
    "envoy.extensions.filters.listener.original_dst.v3.originaldst": "original_dst",
}
_EXACT_NAME_KINDS = {
    "envoy.filters.network.http_connection_manager": "hcm",
    "envoy.http_connection_manager": "hcm",
    "envoy.filters.http.router": "router",
    "envoy.router": "router",
    "envoy.filters.http.cors": "cors",
    "envoy.cors": "cors",
    "envoy.filters.http.grpc_web": "grpc_web",
    "envoy.grpc_web": "grpc_web",
    "envoy.filters.http.compressor": "compressor",
    "envoy.filters.http.fault": "fault",
    "envoy.fault": "fault",
    "envoy.filters.http.jwt_authn": "jwt_authn",
    "envoy.filters.http.buffer": "buffer",
    "envoy.buffer": "buffer",
    "envoy.filters.http.grpc_stats": "grpc_stats",
    "envoy.filters.http.health_check": "health_check",
    "envoy.health_check": "health_check",
    "envoy.transport_sockets.tls": "tls",
    "envoy.transport_sockets.raw_buffer": "raw_buffer",
    "raw_buffer": "raw_buffer",
    "envoy.filters.http.upstream_codec": "upstream_codec",
    "envoy.http.original_ip_detection.xff": "xff",
    "envoy.filters.listener.proxy_protocol": "proxy_protocol",
    "envoy.listener.proxy_protocol": "proxy_protocol",
    "envoy.filters.listener.tls_inspector": "tls_inspector",
    "envoy.listener.tls_inspector": "tls_inspector",
    "envoy.filters.listener.http_inspector": "http_inspector",
    "envoy.listener.http_inspector": "http_inspector",
    "envoy.filters.listener.original_dst": "original_dst",
    "envoy.listener.original_dst": "original_dst",
}


# RouteMatch fields that are single messages: present (even empty) means the route only matches requests that
# satisfy them. Envoy's `grpc: {}` (GrpcRouteMatchOptions) matches only requests with a gRPC content type.
_ENVOY_MESSAGE_MATCHERS = frozenset({"grpc", "runtime_fraction", "cel_expr"})
#: The alternatives of ``path_specifier``: a route sets one.
_ENVOY_PATH_MATCHERS = ("prefix", "path", "safe_regex", "path_separated_prefix", "connect_matcher", "path_match_policy")
_ENVOY_MATCHER_TYPES = {"headers": list, "query_parameters": list, "cookies": list, "dynamic_metadata": list,
                        "filter_state": list, "tls_context": dict}


def _kind(item: Any) -> str:
    """Normalize a filter/transport identity using exact ``@type`` message names or canonical filter aliases."""
    item = mapping(item)
    raw_type = mapping(item.get("typed_config")).get("@type")
    type_url = raw_type.strip() if isinstance(raw_type, str) else ""
    name = str(item.get("name", "")).strip()
    if type_url:
        msg_type = type_url.rsplit("/", 1)[-1].lower()
        return _EXACT_TYPE_KINDS.get(msg_type, type_url)
    return _EXACT_NAME_KINDS.get(name.lower(), name or "unknown")


def _peer_is_client(listener: dict) -> bool:
    """Whether every connection manager of a listener takes the address of the connection as the client's.

    ``FERRUM_TRUSTED_PROXIES`` and the PROXY protocol settings are global. When this holds for all listeners the
    migrated gateway needs none of them, and Ferrum's client IP is the address of the connection too.
    """
    if any(_kind(item) == "proxy_protocol" for item in seq(listener.get("listener_filters"))):
        return False
    for chain in map(mapping, seq(listener.get("filter_chains"))):
        if chain.get("use_proxy_proto") is not None and _proto_bool(chain["use_proxy_proto"]) is not False:
            return False
        for config in (mapping(mapping(item).get("typed_config")) for item in seq(chain.get("filters"))
                       if _kind(item) == "hcm"):
            if not _hcm_takes_peer(config):
                return False
    return True


def _hcm_takes_peer(config: dict) -> bool:
    return (_proto_bool(config.get("use_remote_address")) is True and config.get("xff_num_trusted_hops") in (None, 0)
            and not config.get("original_ip_detection_extensions"))


def _append_action(option: dict) -> str | None:
    """How a ``HeaderValueOption`` writes its header; None for one Envoy rejects (``header_parser.cc``)."""
    action, append = option.get("append_action"), option.get("append")
    if append is None:
        return ENVOY_APPEND if action is None else str(action)
    parsed = _proto_bool(append)
    if parsed is None or action not in (None, ENVOY_APPEND):
        return None
    return ENVOY_APPEND if parsed else ENVOY_OVERWRITE


def _header_write(option: Any) -> tuple[str | None, Any, Any, bool]:
    """A ``HeaderValueOption`` as ``EnvoyHeaderRules.level`` takes it."""
    option = mapping(option)
    header = mapping(option.get("header"))
    # raw_value holds bytes, which Ferrum's configuration cannot.
    value = header.get("value", "") if header.get("raw_value") in (None, "") else None
    return _append_action(option), header.get("key"), value, option.get("keep_empty_value") not in (None, False)


def _header_levels(raw: dict, vhost: dict, shared: dict, side: str) -> list[tuple[list, list]] | None:
    """The ``(remove, add)`` lists of a route for the ``request`` or ``response`` side, in the order Envoy runs them.

    Route, virtual host, route configuration, or the reverse with ``most_specific_header_mutations_wins``; the last
    one wins (``source/common/router/config_impl.cc``). None when that field is not a boolean.
    """
    most_specific_wins = shared.get("most_specific_header_mutations_wins")
    if most_specific_wins is not None and not isinstance(most_specific_wins, bool):
        return None
    levels = [(seq(level.get(f"{side}_headers_to_remove")), seq(level.get(f"{side}_headers_to_add")))
              for level in (raw, vhost)]
    levels.append((seq(shared.get(f"{side}_remove")), seq(shared.get(f"{side}_add"))))
    return levels[::-1] if most_specific_wins else levels


def _websocket_upgrade(configs: Any) -> dict | None:
    """The ``upgrade_configs`` entry for WebSocket, if any. Envoy compares upgrade types without case."""
    for entry in seq(configs):
        entry = mapping(entry)
        if str(entry.get("upgrade_type", "")).strip().lower() == "websocket":
            return entry
    return None


def _upgrade_enabled(entry: dict) -> bool:
    """``enabled`` is a BoolValue that defaults to true; an unreadable value counts as disabled."""
    return entry.get("enabled") is None or _proto_bool(entry["enabled"]) is True


def _http_option_holders(raw: dict) -> list[dict]:
    """The messages of a cluster that set ``upstream_http_protocol_options``: itself or its typed protocol options."""
    return [holder for holder in (raw, *map(mapping, mapping(raw.get("typed_extension_protocol_options")).values()))
            if present(holder.get("upstream_http_protocol_options"))]


def _same_server_names(raw: dict, targets: list[Target], sni: str | None, auto_host_sni: bool) -> bool:
    """Whether Envoy and Ferrum send every endpoint of a cluster that has a target the same DNS name as TLS server name.

    Envoy sends ``sni``. With ``auto_host_sni`` the endpoint's ``hostname`` comes first, which is its address when a DNS
    cluster does not set it. Ferrum sends ``sni``, or the address when there is none.
    """
    dns_cluster = str(raw.get("type", "STATIC")).upper() in ("STRICT_DNS", "LOGICAL_DNS")
    addresses = {(target.host, target.port) for target in targets}
    endpoints = [mapping(mapping(item).get("endpoint"))
                 for locality in seq(mapping(raw.get("load_assignment")).get("endpoints"))
                 for item in seq(mapping(locality).get("lb_endpoints"))]
    for endpoint in endpoints:
        socket = mapping(mapping(endpoint.get("address")).get("socket_address"))
        address = socket.get("address")
        if not isinstance(address, str) or (address, util.parse_port(socket.get("port_value"))) not in addresses:
            continue  # it gets no requests from Ferrum
        hostname = (endpoint.get("hostname") or (address if dns_cluster else None)) if auto_host_sni else None
        sent = hostname or sni
        if util.backend_tls_san_kind(sent) != "DNS" or sent.lower() != str(sni or address).lower():
            return False
    return bool(addresses)


def _only_upstream_codec(filters: Any) -> bool:
    """Whether an upstream HTTP filter chain is empty or holds nothing but Envoy's own terminal codec filter."""
    return all(_kind(item) == "upstream_codec" for item in seq(filters))


class _Envoy:
    def __init__(self, root: dict, ctx: SourceContext) -> None:
        self.root = root
        self.ctx = ctx
        self.report = ctx.report
        self.plan = Plan(platform=PLATFORM, hosts_first=True)
        self.clusters: dict[str, dict] = {}
        self.has_runtime = bool(root.get("layered_runtime") or root.get("runtime"))
        self.peer_is_client = False
        self.redirect_vhosts: list[tuple[str, list[str] | None, int | None, list[RouteSpec]]] = []
        self._cors_origin_cache: dict[int, tuple[Any, list[Any], str | None, str]] = {}
        self._cors_config_cache: dict[tuple, tuple[Any, dict | None, str | None]] = {}
        # Hash policy key (as passed to _cluster and part of the upstream key) -> (hash_on, cookie config).
        self._hash_policies: dict[str, tuple[str, dict | None]] = {}
        # The routes that hash a cookie into a consistent-hashing upstream, with their hash policy key.
        self._cookie_routes: list[tuple[RouteSpec, str]] = []

    def run(self) -> Plan:
        if self.root.get("dynamic_resources"):
            self.report.error("envoy-xds", "envoy dynamic_resources", "Dynamic xDS configuration is not read; only "
                              "static_resources are migrated.", "Export the effective configuration statically.")
        if "admin" in self.root:
            self.report.info("envoy-admin", "envoy admin", "The Envoy admin interface is not migrated; Ferrum's admin "
                             "API stays on loopback.")
        static = mapping(self.root.get("static_resources"))
        for cluster in seq(static.get("clusters")):
            if isinstance(cluster, dict) and isinstance(cluster.get("name"), str):
                if cluster["name"] in self.clusters:
                    raise InputError("duplicate Envoy cluster name")
                self.clusters[cluster["name"]] = cluster
        listeners = [l for l in seq(static.get("listeners")) if isinstance(l, dict)]
        self.peer_is_client = all(_peer_is_client(listener) for listener in listeners)
        infos = [self._listener_info(listener, index) for index, listener in enumerate(listeners)]
        self._elect_ports(infos)
        for info in infos:
            self._listener(info)
        self._resolve_https_redirects()
        # Each route records its one source frontend (RouteSpec.protocols). The emitter keeps a plaintext
        # listener's routes off Ferrum's HTTPS listener (and vice versa) for every host, which also covers TLS
        # listeners that were skipped (RDS, filter_chain_match) after their port and certificate were recorded.
        check_route_budget(len(self.plan.routes), self.ctx.limits)
        # Run once the emitter has applied its own refusals.
        self.plan.final_route_reports.append(self._report_retry_buffering)
        self.plan.final_route_reports.append(self._settle_shared_cookies)
        return self.plan

    def _report_retry_buffering(self) -> None:
        count = sum(1 for spec in self.plan.routes if retry_adds_buffering(spec))
        if count:
            self.report.warning("envoy-retry-buffering", "envoy retry_policy",
                                retry_buffering_message("Envoy", count,
                                                        "Envoy streams the body to the backend, "
                                                        "unless a buffer filter collects it first, and does not retry "
                                                        "a request whose body is larger than its buffer limit. "
                                                        + STREAMED_GRPC_RETRY_NOTE),
                                "Remove retry from upload and streaming routes in the generated config, or "
                                "remove retry_policy from those routes and their virtual host in the source, or raise "
                                "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES and the route's backend_read_timeout_ms.")

    def _fields_problem(self, fields: MessageFields, message: dict, ref: str) -> str | None:
        """Why ``message`` cannot be migrated because of a field the translator does not know, if it cannot.

        Known fields whose behaviour is not reproduced are reported as a warning on ``ref``.
        """
        dropped = fields.dropped(message)
        if dropped:
            self.report.warning("envoy-fields-omitted", ref,
                                f"{fields.label} field(s) {field_names(dropped)} are not migrated: Ferrum keeps its own "
                                "behaviour there.",
                                "Check whether a client or backend depends on them.")
        unsupported = fields.unsupported(message)
        if not unsupported:
            return None
        return (f"{fields.label} field(s) {field_names(unsupported, MAX_REFUSED_NAMES)} are not supported and can "
                "change which requests are served or what the backend receives")

    # -------------------------------------------------------------- listeners

    def _listener_problem(self, listener: dict, chain: dict, ref: str) -> str | None:
        """A listener or filter-chain setting that decides which connections it serves and that Ferrum cannot keep."""
        problem = (self._fields_problem(LISTENER, listener, ref) or self._fields_problem(FILTER_CHAIN, chain, ref)
                   or self._fields_problem(SOCKET_ADDRESS,
                                           mapping(mapping(listener.get("address")).get("socket_address")), ref))
        if problem:
            return problem
        if listener.get("bind_to_port") is not None and _proto_bool(listener["bind_to_port"]) is not True:
            return "bind_to_port is off: the listener only takes connections another listener hands over"
        if listener.get("use_original_dst") is not None and _proto_bool(listener["use_original_dst"]) is not False:
            return "use_original_dst hands connections over to other listeners"
        options = [mapping(option) for option in seq(listener.get("socket_options"))]
        if any(not option or option.get("buf_value") is not None for option in options):
            # A buffer value carries an interface name (SO_BINDTODEVICE) or a socket filter; an integer is tuning.
            return "socket_options with a buf_value can restrict the listener to an interface or a socket filter"
        socket = chain.get("transport_socket")
        if socket:
            problem = self._fields_problem(EXTENSION, mapping(socket), ref)
            if problem:
                return f"transport_socket: {problem}"
            if _kind(socket) not in ("tls", "raw_buffer"):
                return f"transport_socket {safe_label(_kind(socket), 80)} is not supported"
        return None

    def _listener_info(self, listener: dict, index: int) -> dict:
        name = listener.get("name") or f"listener-{index + 1}"
        ref = f"envoy listener '{safe_label(name)}'"
        address = mapping(mapping(listener.get("address")).get("socket_address"))
        port = util.parse_port(address.get("port_value"))
        chains = [c for c in seq(listener.get("filter_chains")) if isinstance(c, dict)]
        tls = len(chains) == 1 and _kind(chains[0].get("transport_socket")) == "tls"
        addr = address.get("address")
        addr = None if addr in (None, "0.0.0.0", "::", "") else str(addr)
        return {"listener": listener, "ref": ref, "port": port, "tls": tls, "chains": chains, "addr": addr,
                "udp": str(address.get("protocol", "TCP")).upper() == "UDP"}

    def _elect_ports(self, infos: list[dict]) -> None:
        plain: dict[int, int] = {}
        tls: dict[int, int] = {}
        for info in infos:
            if info["port"] and not info["udp"]:
                bucket = tls if info["tls"] else plain
                bucket[info["port"]] = bucket.get(info["port"], 0) + 1
        self.plan.settings.main_http_port = choose_main_port(plain)
        self.plan.settings.main_https_port = choose_main_port(tls)
        addresses = {info["addr"] for info in infos}
        specific = {a for a in addresses if a}
        if specific and None not in addresses and len(specific) == 1:
            self.plan.settings.bind_address = next(iter(specific))
        self.bind_conflict = bool(specific) and (None in addresses or len(specific) > 1)

    def _proxy_protocol(self, config: dict, ref: str) -> None:
        """The proxy_protocol listener filter into Ferrum's PROXY protocol suggestion, where it is representable.

        Envoy (``envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol``) accepts v1 and v2 unless
        ``disallowed_versions`` excludes one, and requires the header unless
        ``allow_requests_without_proxy_protocol`` is true. Ferrum's ``FERRUM_FRONTEND_PROXY_PROTOCOL_*``
        (``off|v1|v2|auto``) always requires the header once enabled, so an optional header is reported and
        not suggested.
        """
        settings = self.plan.settings
        disallowed = {str(v).upper() for v in seq(config.get("disallowed_versions"))}
        if _proto_bool(config.get("allow_requests_without_proxy_protocol")) is True:
            version = None
            self.report.warning("envoy-proxy-protocol-optional", ref,
                                "The listener accepts connections with or without a PROXY header; Ferrum requires "
                                "the header once PROXY protocol is enabled, so it is not suggested. Configure it "
                                "manually if every connection carries the header.")
        elif {"V1", "V2"} <= disallowed:
            version = None
            self.report.warning("envoy-proxy-protocol", ref, "The listener disallows both PROXY versions; nothing is "
                                "suggested.")
        else:
            version = "v2" if "V1" in disallowed else "v1" if "V2" in disallowed else "auto"
            self.report.warning("envoy-proxy-protocol", ref, "PROXY protocol is only suggested in ferrum.conf, and "
                                "not in a cp profile.")
        if config.get("rules") or config.get("pass_through_tlvs"):
            self.report.warning("envoy-proxy-protocol", ref, "PROXY protocol TLV rules are not migrated.")
        if settings.proxy_protocol and settings.proxy_protocol_version != version:
            settings.proxy_protocol_version = None  # listeners disagree: suggest nothing
        else:
            settings.proxy_protocol_version = version
        settings.proxy_protocol = True

    def _listener(self, info: dict) -> None:
        ref, listener = info["ref"], info["listener"]
        settings = self.plan.settings
        if info["udp"] or info["port"] is None:
            self.report.error("envoy-listener-unsupported", ref, "UDP or port-less listeners are not migrated.")
            return
        if self.bind_conflict and info["addr"]:
            self.report.error("envoy-bind-address", ref, "Listener binds a specific address while others differ; "
                              "Ferrum binds one address and would expose it more widely. Skipped.")
            return
        proxy_protocol_configs: list[dict] = []
        for listener_filter in seq(listener.get("listener_filters")):
            if not isinstance(listener_filter, dict):
                self.report.error("envoy-listener-filter-unsupported", ref,
                                  "Listener filter entry is malformed; listener skipped (fail closed).")
                return
            if listener_filter.get("config_discovery") is not None:
                self.report.error("envoy-listener-filter-unsupported", ref,
                                  "Listener filter uses dynamic config_discovery (ECDS), which is not migrated; "
                                  "listener skipped (fail closed).")
                return
            unsupported = LISTENER_FILTER.unsupported(listener_filter)
            if unsupported:
                self.report.error("envoy-listener-filter-unsupported", ref,
                                  f"Listener filter field(s) {field_names(unsupported, MAX_REFUSED_NAMES)} are not "
                                  "migrated; listener skipped (fail closed).")
                return
            kind = _kind(listener_filter)
            if kind == "proxy_protocol":
                if listener_filter.get("filter_disabled") is not None:
                    self.report.error("envoy-listener-filter-unsupported", ref,
                                      "proxy_protocol listener filter with filter_disabled predicate is not migrated; "
                                      "listener skipped (fail closed).")
                    return
                proxy_protocol_configs.append(mapping(listener_filter.get("typed_config")))
            elif kind == "original_dst":
                self.report.error("envoy-original-dst", ref, "original_dst listeners are not migrated.")
                return
            elif kind in ("tls_inspector", "http_inspector"):
                # Verified read-only inspectors used only for Envoy filter_chain_match (multi-chain and
                # filter_chain_match listeners are rejected below).
                continue
            else:
                self.report.error("envoy-listener-filter-unsupported", ref,
                                  f"Listener filter {safe_label(kind, 80)} is not migrated; listener skipped "
                                  "(fail closed).")
                return
        for pp_config in proxy_protocol_configs:
            self._proxy_protocol(pp_config, ref)
        if len(info["chains"]) != 1:
            self.report.error("envoy-filter-chains", ref, "Only listeners with exactly one filter chain are migrated.")
            return
        chain = info["chains"][0]
        problem = self._listener_problem(listener, chain, ref)
        if problem:
            self.report.error("envoy-unsupported-field", ref, f"{problem}. Listener skipped (fail closed).",
                              _UNSUPPORTED_FIELD_ACTION)
            return
        if _proto_bool(chain.get("use_proxy_proto")) is True and not proxy_protocol_configs:
            # Deprecated spelling of the proxy_protocol listener filter with its default configuration.
            self._proxy_protocol({}, ref)
        if chain.get("filter_chain_match"):
            self.report.error("envoy-filter-chain-match", ref, "filter_chain_match (SNI/ALPN selection) is not "
                              "migrated; listener skipped.")
            return
        listen_port = None
        client_cas: list[str] = []
        client_ca_problem = tls_problem = None
        if info["tls"]:
            if info["port"] != settings.main_https_port:
                self.report.error("envoy-tls-port", ref, "TLS on a non-main port cannot be scoped reliably; skipped.")
                return
            # Only a listener that is actually migrated may contribute its client CA trust scope.
            tls_config = mapping(mapping(chain.get("transport_socket")).get("typed_config"))
            client_cas, client_ca_problem = self._downstream_tls(tls_config, ref)
            tls_problem = self._listener_tls(tls_config, ref)
        elif info["port"] != settings.main_http_port:
            listen_port = info["port"]
        filters = [f for f in seq(chain.get("filters")) if isinstance(f, dict)]
        hcms = [f for f in filters if _kind(f) == "hcm"]
        if len(hcms) != 1 or len(filters) != 1:
            self.report.error("envoy-network-filters", ref, "Only a single HTTP connection manager filter is "
                              "migrated (TCP proxying and other network filters are not).")
            return
        problem = self._fields_problem(EXTENSION, hcms[0], ref)
        if problem:
            self.report.error("envoy-unsupported-field", ref, f"Network filter: {problem}. Listener skipped (fail "
                              "closed).", _UNSUPPORTED_FIELD_ACTION)
            return
        config = mapping(hcms[0].get("typed_config"))
        start = len(self.plan.routes)
        # A listener that verifies client certificates (or whose verification is refused below) can carry a peer
        # certificate, which decides how Envoy treats x-forwarded-client-cert.
        client_cert = bool(client_cas) or client_ca_problem is not None
        self._hcm(config, ref, listen_port, info["tls"], client_cert=client_cert)
        for route in self.plan.routes[start:]:
            route.client_cas = list(client_cas)
            if client_ca_problem:
                route.refuse(client_ca_problem)
            if tls_problem:
                route.refuse(tls_problem)

    def _listener_tls(self, config: dict, ref: str) -> str | None:
        """Record the listener's TLS versions, cipher suites and curves; a refusal reason for what Ferrum cannot keep.

        A field that is set and not known here can decide which handshakes the listener accepts, so it refuses too.
        """
        unreadable: list[str] = []
        common = _message(config, "common_tls_context", unreadable)
        params = _message(common, "tls_params", unreadable)
        _message(common, "validation_context", unreadable)
        problem = None
        if config.get("require_sni") is not None and _proto_bool(config["require_sni"]) is not False:
            problem = "require_sni rejects handshakes without a server name, which Ferrum accepts"
        elif unreadable:
            problem = "; ".join(unreadable)
        else:
            unknown = [str(key) for message, known in ((config, DOWNSTREAM_TLS_FIELDS), (common, COMMON_TLS_FIELDS),
                                                       (params, TLS_PARAMS.read))
                       for key, value in message.items()
                       if key not in known and not str(key).startswith("@") and present(value)]
            if unknown:
                problem = f"{', '.join(safe_label(name, 60) for name in unknown[:4])} is not supported"
        if problem:
            self.report.error("envoy-listener-tls", ref, f"Listener TLS settings cannot be reproduced: {problem}. The "
                              "routes served over it were refused (fail closed).",
                              "Keep this listener on the source proxy, or remove the setting in a copy of the input if "
                              "Ferrum may accept the handshakes it rejects, and convert again.")
            return problem
        return record_listener_tls(self.report, self.plan.settings, "envoy", ref, _tls_versions(params),
                                   params.get("cipher_suites"), params.get("ecdh_curves"))

    def _downstream_tls(self, config: dict, ref: str) -> tuple[list[str], str | None]:
        """Record frontend cert paths; return this listener's client CA scope or a refusal reason."""
        common = mapping(config.get("common_tls_context"))
        certs = seq(common.get("tls_certificates"))
        if len(certs) > 1:
            self.report.warning("envoy-certificates", ref,
                                f"The listener has {len(certs)} certificates, and Envoy selects one by server name and "
                                "key type. Ferrum file mode serves one certificate to every client.",
                                "Set FERRUM_FRONTEND_TLS_CERT_PATH/KEY_PATH to a certificate that covers all hosts.")
        for item in certs:
            cert = mapping(mapping(item).get("certificate_chain"))
            key = mapping(mapping(item).get("private_key"))
            if isinstance(cert.get("filename"), str) and isinstance(key.get("filename"), str):
                self.plan.settings.frontend_cert_pairs.append((cert["filename"], key["filename"]))
            else:
                self.plan.settings.frontend_certs_unread = True
                self.report.error("envoy-inline-tls", ref, "Inline or SDS certificate material is never migrated or "
                                  "echoed; write it to files and set FERRUM_FRONTEND_TLS_CERT_PATH/KEY_PATH.")
        if not certs and common.get("tls_certificate_sds_secret_configs"):
            self.plan.settings.frontend_certs_unread = True
            self.report.error("envoy-sds", ref, "SDS certificates are not migrated.")
        self.plan.settings.frontend_tls_expected = True
        validation = mapping(common.get("validation_context"))
        raw_required = config.get("require_client_certificate")
        parsed_required = _proto_bool(raw_required)
        if raw_required is not None and parsed_required is None:
            self.report.error("envoy-client-ca", ref,
                              "require_client_certificate has an invalid non-boolean value, so client certificate "
                              "enforcement cannot be determined. Its routes were refused (fail closed).",
                              "Set require_client_certificate to a boolean or BoolValue ({value: true/false}) and "
                              "convert again.")
            return [], "require_client_certificate has an invalid non-boolean value"
        required = parsed_required is True
        has_sds_or_combined = (present(common.get("validation_context_sds_secret_config"))
                               or present(common.get("combined_validation_context")))
        has_validation = bool(validation) or has_sds_or_combined
        if not required and not has_validation:
            return [], None
        ca = mapping(validation.get("trusted_ca"))
        # Only a bare file-path trusted_ca is reproducible: SAN/hash/SPKI pins, CRLs, SDS or custom validators
        # narrow who is trusted, and Ferrum's listener-wide bundle would accept every client of that CA.
        constraints = [key for key in validation if key != "trusted_ca"]
        if not has_sds_or_combined and isinstance(ca.get("filename"), str) and ca["filename"].strip() \
                and not constraints:
            if not required:
                self.report.warning("envoy-mtls-optional", ref,
                                    "Optional client certificate verification (validation_context without "
                                    "require_client_certificate) becomes mandatory under Ferrum's frontend client CA "
                                    "(stricter).")
            return [ca["filename"]], None
        self.report.error("envoy-client-ca", ref,
                          "The listener configured client certificate verification, but its trust (inline, SDS, "
                          "combined or missing CA, or extra validation constraints such as SAN, hash, SPKI or CRL) "
                          "cannot be reproduced by Ferrum's frontend client CA bundle. Its routes were refused "
                          "(fail closed).",
                          "Configure a Ferrum frontend dedicated to this trust boundary with a client CA file "
                          "(FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH), review the dropped constraints, and validate "
                          "it before serving traffic.")
        return [], "the listener's client certificate trust cannot be reproduced by Ferrum's frontend client CA bundle"

    # -------------------------------------------------------------------- HCM

    def _hcm(self, config: dict, ref: str, listen_port: int | None, tls: bool, *, client_cert: bool = False) -> None:
        if config.get("rds") or config.get("scoped_routes"):
            self.report.error("envoy-rds", ref, "RDS/scoped routes are dynamic and not migrated.")
            return
        detection = seq(config.get("original_ip_detection_extensions"))
        if config.get("use_remote_address") or config.get("xff_num_trusted_hops") \
                or any(_kind(extension) == "xff" for extension in detection):
            self.report.warning("envoy-xff", ref, "Client-IP trust settings (use_remote_address/xff_num_trusted_hops/"
                                "original_ip_detection_extensions) are not migrated; " + (
                                    "this listener takes the address of the connection as the client's, as Ferrum does "
                                    "while FERRUM_TRUSTED_PROXIES is not set." if _hcm_takes_peer(config) else
                                    "configure FERRUM_TRUSTED_PROXIES."))
        cors_enabled = False
        route_config = mapping(config.get("route_config"))
        filter_refusal = self._hcm_problem(config, detection, ref) \
            or self._fields_problem(ROUTE_CONFIGURATION, route_config, ref)
        if filter_refusal:
            self.report.error("envoy-unsupported-field", ref,
                              f"{filter_refusal}. The connection manager's routes were refused (fail closed).",
                              _UNSUPPORTED_FIELD_ACTION)
        buffer_limit = None
        hcm_plugins: list[PluginSpec] = []
        hcm_compressors: list[dict[str, Any]] = []
        compressor_filter_count = 0
        active_compressor_count = 0
        hcm_fault: PluginSpec | None = None
        hcm_fault_error: str | None = None
        hcm_filter_kinds: dict[str, str] = {}
        fault_filter_count = 0
        cors_filter_count = 0
        fault_index: int | None = None
        cors_index: int | None = None
        grpc_web_index: int | None = None
        for idx, http_filter in enumerate(seq(config.get("http_filters"))):
            raw_filter = mapping(http_filter)
            if raw_filter.get("config_discovery") is not None:
                filter_refusal = "HTTP filter uses dynamic config_discovery, which is not migrated"
                continue
            entry_problem = self._fields_problem(HTTP_FILTER, raw_filter, ref)
            if entry_problem:
                filter_refusal = entry_problem
            kind = _kind(http_filter)
            fname = raw_filter.get("name")
            if isinstance(fname, str) and fname:
                hcm_filter_kinds[fname] = kind
            if kind == "fault":
                fault_filter_count += 1
                if fault_index is None:
                    fault_index = idx
                if fault_filter_count > 1:
                    filter_refusal = "multiple fault HTTP filters in one connection manager are not supported"
            elif kind == "cors":
                cors_filter_count += 1
                if cors_index is None:
                    cors_index = idx
                if cors_filter_count > 1:
                    filter_refusal = "multiple cors HTTP filters in one connection manager are not supported"
            if raw_filter.get("disabled"):
                continue
            typed = mapping(raw_filter.get("typed_config"))
            if kind == "router":
                router_problem = self._fields_problem(ROUTER, typed, ref)
                if router_problem:
                    filter_refusal = router_problem
                elif not _only_upstream_codec(typed.get("upstream_http_filters")):
                    filter_refusal = "router upstream_http_filters change every request sent to a backend"
                continue
            if kind == "cors":
                cors_enabled = True
            elif kind in ("grpc_stats", "health_check"):
                self.report.warning("envoy-http-filter-omitted", ref, f"HTTP filter {kind} is not migrated.")
            elif kind == "buffer":
                # Envoy's buffer filter buffers the entire request body and answers 413 before forwarding or running
                # local replies. Ferrum bounds the body at the same size as a streaming limit, so max_request_bytes
                # migrates to request_size_limiting with a warning; any other field is refused.
                unknown = set(typed) - {"@type", "max_request_bytes"}
                parsed_max = _proto_uint32(typed.get("max_request_bytes"))
                if unknown:
                    filter_refusal = "HTTP filter buffer has configuration fields other than max_request_bytes"
                elif parsed_max is None or parsed_max <= 0:
                    filter_refusal = "HTTP filter buffer has an unreadable or non-positive max_request_bytes"
                else:
                    # Several buffer filters each enforce their own limit, so the strictest one wins.
                    buffer_limit = parsed_max if buffer_limit is None else min(buffer_limit, parsed_max)
            elif kind == "grpc_web":
                if set(typed) - {"@type"}:
                    filter_refusal = "HTTP filter grpc_web has unsupported configuration fields"
                else:
                    if grpc_web_index is None:
                        grpc_web_index = idx
                    hcm_plugins.append(PluginSpec("grpc_web", {}, ref))
            elif kind == "compressor":
                compressor_filter_count += 1
                comp_status, comp_val = _parse_envoy_compressor(typed)
                if comp_status == "disabled":
                    self.report.info("envoy-compressor-disabled", ref,
                                     "Envoy compressor filter has response compression disabled; omitted.")
                elif comp_status == "plugin":
                    active_compressor_count += 1
                    comp_cfg, dropped_wild = comp_val
                    if dropped_wild:
                        self.report.warning("envoy-compressor", ref,
                                            "Envoy compressor content_type wildcard entries ('*' or 'type/*') were "
                                            "dropped (Envoy matches literally whereas Ferrum treats 'type/*' as a range).")
                    hcm_compressors.append(comp_cfg)
                else:
                    active_compressor_count += 1
                    filter_refusal = f"HTTP filter compressor cannot be migrated ({comp_val})"
            elif kind == "fault":
                fault_status, fault_val = _parse_envoy_fault(typed, has_runtime=self.has_runtime)
                if fault_status == "plugin":
                    hcm_fault = PluginSpec("fault_injection", fault_val, ref)
                elif fault_status == "omit":
                    self.report.info("envoy-fault-noop", ref,
                                     "Envoy fault filter has 0% abort/delay probability (inert); omitted.")
                else:
                    hcm_fault_error = f"HTTP filter fault cannot be migrated ({fault_val})"
            elif kind == "jwt_authn":
                filter_refusal = ("HTTP filter jwt_authn is not auto-migrated: Ferrum jwks_auth requires every JWT "
                                  "header to include a matching kid (whereas Envoy verifies kid-less tokens) and "
                                  "omits non-integer float claim headers; configure jwks_auth manually after "
                                  "confirming IdP token format")
            else:
                filter_refusal = f"HTTP filter {safe_label(kind, 80)} has no safe Ferrum equivalent"
        if compressor_filter_count > 1 and active_compressor_count >= 1:
            filter_refusal = ("multiple compressor HTTP filters (including disabled entries registered in Envoy's "
                              "Accept-Encoding negotiation registry) cannot be proven equivalent to one Ferrum "
                              "compression plugin")
        elif len(hcm_compressors) == 1 and compressor_filter_count == 1:
            hcm_plugins.append(PluginSpec("compression", hcm_compressors[0], ref))
            self.report.warning("envoy-compressor", ref,
                                "Envoy compresses responses without a Content-Type header and strips strong ETag "
                                "validators when compressing, whereas Ferrum Edge v1.6.0 requires a matching Content-Type "
                                "and skips strong-ETag responses by default.")
        if buffer_limit is not None and grpc_web_index is not None:
            # After grpc_web, Envoy's buffer measures the decoded gRPC body, not the base64 text on the wire, so
            # Ferrum's request_size_limiting would not bound the same bytes.
            filter_refusal = ("HTTP filter buffer combined with grpc_web measures a different body than Ferrum "
                              "request_size_limiting")
        if buffer_limit is not None and filter_refusal is None:
            self.report.warning("envoy-buffer-streaming", ref,
                                streaming_body_limit_message("Envoy HTTP filter buffer (max_request_bytes)",
                                                             buffer_limit),
                                STREAMING_BODY_LIMIT_ACTION)
        has_local_reply = bool(config.get("local_reply_config"))
        if has_local_reply:
            self.report.warning("envoy-local-reply", ref,
                                "HCM local_reply_config is not migrated; direct_response, redirect, and active fault "
                                "aborts are refused, while gateway-generated errors on forwarding routes (such as "
                                "upstream timeouts) will use Ferrum's default status and body.")
        hcm_websocket = _websocket_upgrade(config.get("upgrade_configs"))
        request_id = self._new_request_id(config, ref)
        sanitize_rules, written, sanitize_refusal = self._request_sanitization(config, route_config, ref, client_cert)
        if sanitize_refusal and filter_refusal is None:
            filter_refusal = sanitize_refusal
        shared = {"request_sanitize": sanitize_rules,
                  "request_written": written,
                  "request_id": request_id,
                  "internal_only": frozenset(name.lower() for name in seq(route_config.get("internal_only_headers"))
                                             if isinstance(name, str)),
                  "request_add": seq(route_config.get("request_headers_to_add")),
                  "request_remove": seq(route_config.get("request_headers_to_remove")),
                  "response_add": seq(route_config.get("response_headers_to_add")),
                  "response_remove": seq(route_config.get("response_headers_to_remove")),
                  "typed_per_filter_config": mapping(route_config.get("typed_per_filter_config")),
                  "per_filter_config": route_config.get("per_filter_config"),
                  "most_specific_header_mutations_wins": route_config.get("most_specific_header_mutations_wins"),
                  "request_mirror_policies": seq(route_config.get("request_mirror_policies")),
                  "hcm_filter_kinds": hcm_filter_kinds,
                  "hcm_plugins": hcm_plugins,
                  "hcm_fault": hcm_fault,
                  "hcm_fault_error": hcm_fault_error,
                  "fault_index": fault_index,
                  "cors_index": cors_index,
                  "grpc_web_index": grpc_web_index,
                  "has_local_reply": has_local_reply,
                  "websocket": hcm_websocket is not None and _upgrade_enabled(hcm_websocket),
                  "websocket_filters": hcm_websocket is not None and bool(seq(hcm_websocket.get("filters")))}
        for index, vhost in enumerate(seq(route_config.get("virtual_hosts"))):
            if isinstance(vhost, dict):
                self._vhost(vhost, index, ref, listen_port, tls, cors_enabled, filter_refusal, buffer_limit, shared)

    def _hcm_problem(self, config: dict, detection: list, ref: str) -> str | None:
        """A connection-manager setting that no migrated route can keep; it refuses all of them."""
        common = mapping(config.get("common_http_protocol_options"))
        problem = (self._fields_problem(HCM, config, ref)
                   or self._fields_problem(COMMON_HTTP_OPTIONS, common, ref)
                   or self._fields_problem(HTTP1_OPTIONS, mapping(config.get("http_protocol_options")), ref)
                   or self._upgrades_problem(config.get("upgrade_configs"), ref))
        if problem:
            return problem
        action = common.get("headers_with_underscores_action")
        if isinstance(action, (dict, list, bool)) or action not in _ENVOY_UNDERSCORES_ALLOWED:
            return ("common_http_protocol_options headers_with_underscores_action rejects or drops request headers "
                    "with an underscore in their name, which Ferrum forwards to the backend")
        if any(_kind(extension) != "xff" for extension in detection):
            return ("original_ip_detection_extensions other than the x-forwarded-for one can reject requests or take "
                    "the client address from another header")
        return None

    def _upgrades_problem(self, configs: Any, ref: str) -> str | None:
        """Check ``upgrade_configs`` entries, and report the enabled upgrade types Ferrum does not carry over.

        WebSocket is handled per route (``RouteSpec.websocket``). Ferrum passes no other ``Upgrade`` on.
        """
        others = []
        for entry in seq(configs):
            entry = mapping(entry)
            problem = self._fields_problem(UPGRADE, entry, ref)
            if problem:
                return problem
            kind = str(entry.get("upgrade_type", "")).strip()
            if kind.lower() != "websocket" and _upgrade_enabled(entry):
                others.append(kind)
        if others:
            self.report.warning("envoy-upgrade-type", ref,
                                f"upgrade_configs type(s) {field_names(others)} are not migrated: Ferrum only passes "
                                "WebSocket upgrades to the backend.")
        return None

    def _new_request_id(self, config: dict, ref: str) -> bool:
        """Whether Envoy writes a new ``x-request-id`` over the client's (``mutateRequestHeaders``)."""
        if _proto_bool(config.get("generate_request_id")) is False:
            return False
        remote = config.get("use_remote_address")
        if remote is not None and _proto_bool(remote) is not False \
                and _proto_bool(config.get("preserve_external_request_id")) is not True:
            return True
        self.report.info("envoy-request-id", ref, "Envoy adds an x-request-id header to requests that have none; "
                         "Ferrum passes a client's header on and adds none.",
                         "Attach Ferrum's correlation_id plugin if the backend needs one on every request.")
        return False

    def _request_sanitization(self, config: dict, route_config: dict, ref: str, client_cert: bool
                              ) -> tuple[list[tuple[str, str, str | None]], tuple[str, ...], str | None]:
        """Reproduce the request headers Envoy's connection manager strips or overwrites before routing.

        Returns ``(operation, header, value)`` triples applied to every route of the connection manager before its
        own header operations, the headers it writes that need no rule, and a refusal reason when Envoy writes a header
        Ferrum cannot produce. Envoy decides per request whether it is internal (``internal_address_config``); Ferrum
        treats every request as external.
        """
        ops: list[tuple[str, str, str | None]] = []
        refusal = None
        raw_remote = config.get("use_remote_address")
        # An unreadable use_remote_address is treated as an edge listener: that only strips more headers.
        edge = raw_remote is not None and _proto_bool(raw_remote) is not False
        # Bootstrap header_prefix replaces "x-envoy" in every Envoy header name.
        raw_prefix = self.root.get("header_prefix")
        prefix = "x-envoy"
        if raw_prefix not in (None, ""):
            if isinstance(raw_prefix, str) and header_name_ok(raw_prefix):
                prefix = raw_prefix.lower()
            else:
                refusal = "bootstrap header_prefix is not a valid header name prefix"

        ops.extend(("remove", name, None) for name in envoy_sanitized_headers(edge, prefix))
        internal_only = route_config.get("internal_only_headers")
        if internal_only is not None and not isinstance(internal_only, list):
            refusal = "route_config internal_only_headers is not a list of header names"
        internal_names = seq(internal_only)
        for name in internal_names:
            # Invalid names refuse the routes when the rule is built (request_header_rule).
            ops.append(("remove", name, None))
            if isinstance(name, str) and is_gateway_owned_request_header(name.lower()):
                refusal = (f"route_config internal_only_headers names {safe_label(name.lower(), 40)}, which Ferrum "
                           "manages itself and cannot remove")
        if edge:
            # Envoy overwrites x-envoy-external-address with the client address on edge requests, after removing
            # internal_only_headers.
            ops.append(("update", f"{prefix}-external-address", "$(client_ip)"))
        if config.get("append_x_forwarded_port") is not None and _proto_bool(config["append_x_forwarded_port"]) \
                is not False:
            # Envoy writes its listener port over a client's x-forwarded-port. Ferrum has no such header and passes a
            # client's value on, so the migrated routes remove it (envoy-fields-omitted reports the lost header).
            ops.append(("remove", "x-forwarded-port", None))
        if _proto_bool(config.get("add_user_agent")) is True:
            self.report.warning("envoy-user-agent", ref,
                                "add_user_agent is not migrated: Envoy sets x-envoy-downstream-service-cluster, "
                                "x-envoy-downstream-service-node and a default User-Agent from its own identity; "
                                "Ferrum does not, so the backend no longer receives them.")
        if internal_names or config.get("internal_address_config") is not None:
            self.report.warning(
                "envoy-internal-requests", ref,
                "Envoy keeps route_config internal_only_headers and sets x-envoy-internal: true only for requests "
                "it considers internal (internal_address_config); Ferrum has no internal-request distinction, so the "
                "migrated routes remove internal_only_headers and x-envoy-internal from every request, including "
                "internal callers (stricter).",
                "Check that internal callers do not depend on these headers reaching the backend.")
        raw_xfcc = config.get("forward_client_cert_details")
        mode = "SANITIZE" if raw_xfcc is None else (
            _ENVOY_XFCC_MODES.get(raw_xfcc) if isinstance(raw_xfcc, (str, int)) and not isinstance(raw_xfcc, bool)
            else None)
        if config.get("forward_client_cert_matcher") is not None:
            refusal = "forward_client_cert_matcher (per-request x-forwarded-client-cert handling) is not migrated"
            self.report.error("envoy-forward-client-cert", ref,
                              "forward_client_cert_matcher chooses the x-forwarded-client-cert handling per request, "
                              "which Ferrum cannot reproduce. The connection manager's routes were refused "
                              "(fail closed).")
        elif mode is None:
            refusal = "forward_client_cert_details has an unknown value"
            self.report.error("envoy-forward-client-cert", ref,
                              "forward_client_cert_details has an unknown value, so the x-forwarded-client-cert "
                              "handling cannot be determined. The connection manager's routes were refused "
                              "(fail closed).")
        elif mode == "SANITIZE" or (not client_cert and mode != "ALWAYS_FORWARD_ONLY"):
            # SANITIZE always removes the header; the other modes remove it when no client certificate was
            # presented, which is every request on a listener that does not verify client certificates.
            ops.append(("remove", "x-forwarded-client-cert", None))
        elif mode in ("APPEND_FORWARD", "SANITIZE_SET"):
            refusal = (f"forward_client_cert_details {mode} writes the verified client certificate into "
                       "x-forwarded-client-cert, which Ferrum cannot reproduce")
            self.report.error("envoy-forward-client-cert", ref,
                              f"forward_client_cert_details {mode} makes Envoy write the verified client certificate "
                              "into x-forwarded-client-cert for the backend. Ferrum cannot set this header from the "
                              "client certificate and would forward a client-supplied value instead. The connection "
                              "manager's routes were refused (fail closed).",
                              "Move the backend's client identity check to Ferrum (for example mtls_auth) or keep "
                              "these routes on Envoy.")
        # FORWARD_ONLY on a client-certificate listener (Ferrum requires the certificate) and ALWAYS_FORWARD_ONLY
        # pass the header through unchanged in both gateways.
        return ops, ENVOY_EDGE_WRITTEN_REQUEST_HEADERS if edge else (), refusal

    def _vhost(self, vhost: dict, index: int, listener_ref: str, listen_port: int | None, tls: bool,
               cors_enabled: bool, filter_refusal: str | None, buffer_limit: int | None, shared: dict) -> None:
        name = str(vhost.get("name") or f"vhost-{index + 1}")
        ref = f"envoy virtual_host '{safe_label(name)}' on {listener_ref}"
        raw_domains = str_list(vhost.get("domains"))
        hosts: list[str] | None = []
        #: Domains this virtual host owns that its Ferrum routes cannot keep in their own host tier.
        unrepresented: list[str] = []
        host_problem = None
        if raw_domains is None or not raw_domains:
            host_problem = "domains missing or invalid"
            hosts = None
        elif "*" in raw_domains:
            # Ferrum has no route for some hosts and for any host at once: the catch-all routes serve every domain,
            # but a route of another virtual host for a wildcard over one of the names would come before them.
            unrepresented = [domain for domain in raw_domains if domain != "*"]
        else:
            seen_hosts: set[str] = set()
            for domain in raw_domains:
                host = domain.lower()
                if ":" in host:
                    base, _, port_text = host.rpartition(":")
                    if util.parse_port(port_text) is None:
                        host_problem = "domain with an invalid port"
                        unrepresented.append(domain)
                        continue
                    host = base
                if host.endswith("*") or ("*" in host and not host.startswith("*.")):
                    host_problem = "prefix/embedded wildcard domain"
                    unrepresented.append(domain)
                    continue
                if host not in seen_hosts:
                    seen_hosts.add(host)
                    hosts.append(host)
            hosts = hosts or None
        if host_problem:
            others = " Its other domains keep their routes as placeholders." if hosts else ""
            self.report.error("envoy-domains", ref, f"Domains not representable ({host_problem}).{others}")
        vhost_problem = self._fields_problem(VIRTUAL_HOST, vhost, ref)
        raw_require_tls = vhost.get("require_tls")
        require_tls = "NONE" if raw_require_tls is None else (
            _ENVOY_REQUIRE_TLS.get(raw_require_tls.upper() if isinstance(raw_require_tls, str) else raw_require_tls)
            if isinstance(raw_require_tls, (str, int)) and not isinstance(raw_require_tls, bool) else None)
        if require_tls is None:
            vhost_problem = vhost_problem or "require_tls has an unknown value"
        if vhost_problem:
            self.report.error("envoy-unsupported-field", ref,
                              f"{vhost_problem}. The virtual host's routes were refused (fail closed).",
                              _UNSUPPORTED_FIELD_ACTION)
        requires_tls = tls or require_tls != "NONE"
        if not tls and require_tls == "EXTERNAL_ONLY":
            self.report.warning("envoy-require-tls", ref, "require_tls EXTERNAL_ONLY is treated as HTTPS-only.")
        routes: list[RouteSpec] = []
        for route_index, raw in enumerate(seq(vhost.get("routes"))):
            # An entry that is not a mapping is a route with an unknown match, so later routes cannot be relied on.
            spec = self._route(mapping(raw), route_index, name, ref, hosts, listen_port, requires_tls, tls,
                               cors_enabled, vhost, shared)
            spec.unrepresented_hosts = list(unrepresented)
            if host_problem and hosts is not None:
                spec.refuse(f"some virtual host domains are not representable ({host_problem})")
            if filter_refusal:
                spec.refuse(filter_refusal)
            if vhost_problem:
                spec.refuse(vhost_problem)
            if buffer_limit and buffer_limit > 0:
                if spec.termination is not None:
                    spec.refuse("active Envoy buffer filter can return HTTP 413 before a direct_response or static "
                                "redirect runs, which Ferrum request_termination cannot reproduce")
                elif any(p.name == "fault_injection" and p.config.get("abort") is not None for p in spec.plugins):
                    # Envoy answers whichever of the two filters comes first (413 or the abort status); Ferrum
                    # always checks a declared Content-Length before the abort and the abort before a streamed
                    # body, so neither order is reproduced.
                    spec.refuse("active Envoy buffer filter combined with a fault abort answers oversized "
                                "requests in a different order than Ferrum request_size_limiting and "
                                "fault_injection")
                else:
                    spec.plugins.append(PluginSpec("request_size_limiting", {"max_bytes": buffer_limit}, ref))
            if not spec.termination and not getattr(spec, "https_redirect", False):
                for hp in shared.get("hcm_plugins", []):
                    spec.plugins.append(PluginSpec(hp.name, hp.config, hp.ref))
            internal_only = shared.get("internal_only") or frozenset()
            for plugin_spec in spec.plugins:
                read_first = sorted(internal_only & _PLUGIN_REQUEST_INPUTS.get(plugin_spec.name, frozenset()))
                if read_first:
                    spec.refuse(f"route_config internal_only_headers removes {safe_label(read_first[0], 40)} before "
                                f"Envoy's filters run, whereas Ferrum's {plugin_spec.name} plugin reads it before "
                                "request_transformer removes it")
            routes.append(spec)
        if not tls and routes and all(getattr(r, "https_redirect", False) for r in routes):
            self.redirect_vhosts.append((ref, hosts, listen_port, routes))
            return
        for route in routes:
            if getattr(route, "https_redirect", False):
                # Keep it as a fail-closed placeholder so its traffic cannot fall through.
                route.skip = False
                route.skip_reason = ""
                if not route.refusals:
                    route.refuse("https_redirect on a route mixed with forwarding routes")
        apply_first_match_order(routes, self.report)
        self.plan.routes.extend(routes)
        if hosts:
            self.plan.host_scopes.append(
                HostScope(ref, list(hosts), listen_port, protocols=frozenset({"https" if tls else "http"}))
            )

    def _resolve_https_redirects(self) -> None:
        """Fold plaintext HTTP-to-HTTPS redirect virtual hosts away only when live HTTPS exists and no other plain routes do."""
        if not self.redirect_vhosts:
            return
        local_plugins = {"cors", "basic_auth", "key_auth", "jwt_auth", "ip_restriction", "rate_limiting",
                         "request_termination", "fault_injection", "request_size_limiting"}
        has_live_https = any(not r.skip and not r.refusals and "https" in (r.protocols or ())
                             for r in self.plan.routes)
        has_other_plain = any(not r.skip and not r.requires_tls and r.listen_port is None for r in self.plan.routes)
        can_fold = (
            has_live_https
            and not has_other_plain
            and all(
                listen_port is None
                and all(not r.refusals and not any(p.name in local_plugins for p in r.plugins) for r in routes)
                for _, _, listen_port, routes in self.redirect_vhosts
            )
        )
        if can_fold:
            for ref, hosts, _listen_port, routes in self.redirect_vhosts:
                for route in routes:
                    if hosts and route.kind == "prefix" and route.path == "/" and route.methods is None:
                        route.kind, route.path = "hostonly", None
                    route.skip = True
                    route.skip_reason = "HTTPS redirect"
                    route.https_redirect_fold = ("envoy-https-redirect", ref)
                self.plan.routes.extend(routes)
            return
        for ref, hosts, listen_port, routes in self.redirect_vhosts:
            for route in routes:
                route.skip = False
                route.skip_reason = ""
                if hosts and route.kind == "prefix" and route.path == "/" and route.methods is None:
                    route.kind, route.path = "hostonly", None
                route.refuse("HTTP-to-HTTPS redirect virtual host cannot be folded away alongside other plaintext "
                             "routes, without a live HTTPS listener, or with local filters/errors")
            apply_first_match_order(routes, self.report)
            self.plan.routes.extend(routes)
            if hosts:
                self.plan.host_scopes.append(
                    HostScope(ref, list(hosts), listen_port, protocols=frozenset({"http"}))
                )

    # ------------------------------------------------------------------ routes

    def _route(self, raw: dict, index: int, vhost_name: str, vhost_ref: str, hosts: list[str] | None,
               listen_port: int | None, requires_tls: bool, tls: bool, cors_enabled: bool, vhost: dict,
               shared: dict) -> RouteSpec:
        name = str(raw.get("name") or f"{vhost_name}-route-{index + 1}")
        ref = f"envoy route '{safe_label(name)}' in {vhost_ref}"
        # An Envoy listener is either plaintext or TLS, and its virtual hosts are its own: each route was served on
        # exactly one source frontend. require_tls on a plaintext listener only redirects (requires_tls removes it).
        spec = RouteSpec(ref=ref, name=name, hosts=None if hosts is None else list(hosts),
                         listen_port=listen_port, requires_tls=requires_tls,
                         protocols=frozenset({"https" if tls else "http"}), websocket=False)
        if hosts is None:
            spec.extra_conditions = True
            spec.refuse("virtual host domains are not representable")
        route_problem = self._fields_problem(ROUTE, raw, ref)
        if route_problem:
            spec.refuse(route_problem)
        # ProtoJSON: a null field is not set, so it must not hide the matcher that is.
        match = {key: value for key, value in mapping(raw.get("match")).items() if value is not None}
        match_problem = self._fields_problem(ROUTE_MATCH, match, ref)
        if match_problem:
            # An unknown matcher narrows the route, so later routes also receive some of its requests.
            spec.extra_conditions = True
            spec.refuse(match_problem)
        if "prefix" in match:
            spec.kind, spec.path = "prefix", match["prefix"] or "/" if isinstance(match["prefix"], str) else None
            spec.empty_source_prefix = match.get("prefix") == ""
            # `prefix` is a plain string prefix (/api also matches /apix); `path_separated_prefix` below is
            # segment-based like Ferrum and needs no sibling report.
            spec.report_prefix_siblings = True
        elif "path" in match:
            spec.kind, spec.path = "exact", match.get("path")
        elif "safe_regex" in match:
            spec.kind, spec.path = "regex", mapping(match.get("safe_regex")).get("regex")
        elif "path_separated_prefix" in match:
            spec.kind, spec.path = "prefix", match.get("path_separated_prefix")
            spec.prefix_semantics = "segment"
        else:
            spec.kind, spec.path = "prefix", "/"
            spec.path_ok = False
            spec.extra_conditions = True
            spec.refuse("route match type is not supported")
        if sum(name in match for name in _ENVOY_PATH_MATCHERS) > 1:
            spec.path_ok = False
            spec.extra_conditions = True
            spec.refuse("the route match sets more than one path")
        if not isinstance(spec.path, str):
            spec.path = "/"
            spec.path_ok = False
            spec.extra_conditions = True
            spec.refuse("the path to match is not a string")
        raw_case = match.get("case_sensitive")
        parsed_case = _proto_bool(raw_case)
        if raw_case is not None and parsed_case is None:
            spec.extra_conditions = True
            spec.refuse("case_sensitive has an invalid non-boolean value")
        elif parsed_case is False and spec.kind in ("prefix", "exact") and spec.path_ok:
            # Envoy ignores case_sensitive for safe_regex. Ferrum matches literal paths case-sensitively: the route
            # keeps its exact-case path and the emitter refuses every route that could receive the case variants
            # (fail closed), instead of letting them reach an overlapping route with another policy.
            spec.case_insensitive = True
            self.report.warning("envoy-case-insensitive", ref,
                                "case_sensitive: false: Ferrum matches this path case-sensitively. Only the "
                                "exact-case path is routed here; other case variants answer 404 or a fail-closed "
                                "response, and routes that could receive them were refused.")
        for key in ("headers", "query_parameters", "cookies", "grpc", "runtime_fraction", "tls_context",
                    "dynamic_metadata", "filter_state", "cel_expr"):
            # Repeated matchers (headers, query_parameters, cookies...) add no condition when empty. A message
            # matcher is a condition as soon as it is present: `grpc: {}` restricts the route to gRPC requests. (An
            # empty tls_context sets neither of its checks and so matches everything.)
            value = match.get(key)
            if value or (key in _ENVOY_MESSAGE_MATCHERS and value is not None):
                spec.extra_conditions = True
                spec.refuse(f"matches on {key}, which Ferrum cannot express")
        for key in mistyped(match, _ENVOY_MATCHER_TYPES):
            spec.extra_conditions = True
            spec.refuse(f"{key} in the route match has a value of the wrong type")
        # Per-route/vhost filter config is keyed by the exact HCM filter name (including disabled filters) and can
        # re-enable an authentication filter for this route only. Resolve every key against hcm_filter_kinds and its
        # override @type rather than matching substrings on the filter name.
        hcm_filter_kinds: dict[str, str] = shared.get("hcm_filter_kinds", {})
        # Resolve the winning fault configuration (most-specific of route > vhost > route_config > HCM)
        # before translating or refusing it, so disabling fault on a route clears an untranslatable parent fault.
        winning_fault: tuple[str, Any] = (
            ("hcm_error", shared["hcm_fault_error"]) if shared.get("hcm_fault_error")
            else ("hcm_plugin", shared.get("hcm_fault"))
        )
        for source, label in ((shared, "route configuration"), (vhost, "virtual host"), (raw, "route")):
            raw_legacy_pfc = source.get("per_filter_config")
            if raw_legacy_pfc is not None and raw_legacy_pfc != {}:
                spec.refuse(f"{label} uses legacy per_filter_config overrides, which are not migrated (fail closed)")
            per_filter = mapping(source.get("typed_per_filter_config"))
            others = []
            for key, raw_override in per_filter.items():
                key_str = str(key)
                override = mapping(raw_override)
                override_type = str(override.get("@type", "")).strip().lower()
                override_msg = override_type.rsplit("/", 1)[-1] if override_type else ""
                filter_kind = hcm_filter_kinds.get(key_str)
                is_filter_config = override_msg in (
                    "envoy.config.route.v3.filterconfig",
                    "envoy.api.v2.route.filterconfig",
                )
                if filter_kind == "cors":
                    if override.get("disabled") is True and (not override_msg or is_filter_config):
                        continue
                    if not is_filter_config and (
                        not override_msg or override_msg in (
                            "envoy.extensions.filters.http.cors.v3.corspolicy",
                            "envoy.extensions.filters.http.cors.v3.cors",
                            "envoy.config.filter.http.cors.v2.corspolicy",
                            "envoy.config.filter.http.cors.v2.cors",
                        )
                    ):
                        continue
                if filter_kind == "fault":
                    if override.get("disabled") is True and (not override_msg or is_filter_config):
                        winning_fault = ("disabled", None)
                    elif is_filter_config:
                        winning_fault = ("wrapped", (label, override))
                    elif not override_msg or override_msg in (
                        "envoy.extensions.filters.http.fault.v3.httpfault",
                        "envoy.config.filter.http.fault.v2.httpfault",
                    ):
                        winning_fault = ("override", (label, override))
                    else:
                        winning_fault = ("unsupported", (label, key_str))
                    continue
                others.append(key_str)
            if others:
                names = ", ".join(safe_label(key, 80) for key in others[:3])
                spec.refuse(f"{label} typed_per_filter_config for HTTP filter(s) {names} can enable or change a "
                            "filter for this route, which is not migrated")
        effective_fault: PluginSpec | None = None
        if winning_fault[0] == "hcm_plugin":
            effective_fault = winning_fault[1]
        elif winning_fault[0] == "hcm_error":
            spec.refuse(winning_fault[1])
        elif winning_fault[0] == "wrapped":
            fault_label, wrapper = winning_fault[1]
            inner = wrapper.get("config")
            inner_type = str(mapping(inner).get("@type", "")).strip().lower()
            inner_msg = inner_type.rsplit("/", 1)[-1] if inner_type else ""
            if set(wrapper) <= {"@type", "config", "disabled", "is_optional"} and isinstance(inner, dict) \
                    and (not inner_msg or inner_msg in (
                        "envoy.extensions.filters.http.fault.v3.httpfault",
                        "envoy.config.filter.http.fault.v2.httpfault",
                    )):
                fault_status, fault_val = _parse_envoy_fault(inner, has_runtime=self.has_runtime)
                if fault_status == "plugin":
                    effective_fault = PluginSpec("fault_injection", fault_val, ref)
                elif fault_status == "omit":
                    effective_fault = None
                else:
                    spec.refuse(f"{fault_label} typed_per_filter_config for fault cannot be migrated ({fault_val})")
            else:
                spec.refuse(f"{fault_label} typed_per_filter_config FilterConfig wrapper for fault is not supported")
        elif winning_fault[0] == "override":
            fault_label, fault_override = winning_fault[1]
            fault_status, fault_val = _parse_envoy_fault(fault_override, has_runtime=self.has_runtime)
            if fault_status == "plugin":
                effective_fault = PluginSpec("fault_injection", fault_val, ref)
            elif fault_status == "omit":
                effective_fault = None
            else:
                spec.refuse(f"{fault_label} typed_per_filter_config for fault cannot be migrated ({fault_val})")
        elif winning_fault[0] == "unsupported":
            fault_label, fault_key = winning_fault[1]
            spec.refuse(f"{fault_label} typed_per_filter_config for HTTP filter(s) {safe_label(fault_key, 80)} "
                        "can enable or change a filter for this route, which is not migrated")
        if raw.get("direct_response") is not None:
            self._direct_response(spec, mapping(raw.get("direct_response")), ref)
            default_ct = None if (spec.termination is None or spec.termination.get("status_code") in (204, 205, 304)) else "text/plain"
            self._apply_local_response_headers(spec, raw, vhost, shared, default_content_type=default_ct)
            if shared.get("has_local_reply"):
                spec.refuse("direct_response under HCM local_reply_config cannot be proven equivalent "
                            "(local_reply_config can rewrite status, body, or content type)")
            if effective_fault is not None:
                spec.refuse("fault filter runs before direct_response in Envoy, whereas Ferrum request_termination "
                            "answers before fault_injection")
            return spec
        if raw.get("redirect") is not None:
            self._redirect(spec, mapping(raw.get("redirect")), tls, ref)
            self._apply_local_response_headers(spec, raw, vhost, shared, default_content_type=None)
            if shared.get("has_local_reply"):
                spec.refuse("redirect under HCM local_reply_config cannot be proven equivalent "
                            "(local_reply_config can rewrite status, body, or content type)")
            if effective_fault is not None:
                spec.refuse("fault filter runs before redirect in Envoy, whereas Ferrum request_termination "
                            "answers before fault_injection")
            return spec
        action = raw.get("route")
        if not isinstance(action, dict):
            spec.refuse("route action is not a forwarding route")
            return spec
        self._action(spec, action, vhost, shared, ref)
        if effective_fault is not None:
            if shared.get("has_local_reply") and effective_fault.config.get("abort") is not None:
                spec.refuse("fault abort under HCM local_reply_config cannot be proven equivalent "
                            "(local_reply_config can rewrite abort status, body, or content type)")
            gw_idx = shared.get("grpc_web_index")
            f_idx = shared.get("fault_index")
            if gw_idx is not None and f_idx is not None and gw_idx < f_idx \
                    and effective_fault.config.get("abort", {}).get("grpc_status") is not None:
                spec.refuse("grpc_web precedes fault with explicit grpc_status in Envoy http_filters, whereas "
                            "Ferrum fault_injection emits grpc_status only for client-native gRPC (gRPC-Web falls "
                            "back to HTTP 503 / gRPC UNAVAILABLE)")
            spec.plugins.append(PluginSpec(effective_fault.name, effective_fault.config, effective_fault.ref))
        self._headers(spec, raw, vhost, shared, ref)
        cors_active = self._cors(spec, raw, vhost, shared, cors_enabled, hcm_filter_kinds, ref)
        if effective_fault is not None and cors_active:
            f_idx = shared.get("fault_index")
            c_idx = shared.get("cors_index")
            if f_idx is not None and c_idx is not None and f_idx < c_idx:
                spec.refuse("fault filter precedes cors in Envoy http_filters (aborting preflights before CORS), "
                            "whereas Ferrum cors answers preflights in on_request_received before fault_injection "
                            "runs in before_proxy")
        return spec

    def _direct_response(self, spec: RouteSpec, response: dict, ref: str) -> None:
        status = util.as_int(response.get("status"))
        body = mapping(response.get("body"))
        problem = self._fields_problem(DIRECT_RESPONSE, response, ref) \
            or self._fields_problem(DIRECT_RESPONSE_BODY, body, ref)
        if problem:
            spec.refuse(problem)
            return
        if status is None or not 200 <= status <= 599:
            spec.refuse("direct response status outside 200-599")
            return
        if body.get("filename") or body.get("inline_bytes"):
            spec.refuse("direct response bodies from files or bytes are not migrated")
            return
        text = body.get("inline_string", "")
        if status in (204, 205, 304):
            spec.termination = {"status_code": status, "body": str(text)}
        else:
            spec.termination = {"status_code": status, "content_type": "text/plain", "body": str(text)}

    def _redirect(self, spec: RouteSpec, redirect: dict, tls: bool, ref: str) -> None:
        problem = self._fields_problem(REDIRECT, redirect, ref)
        if problem:
            spec.refuse(problem)
            return
        raw_port = redirect.get("port_redirect")
        port_redir: int | None = None
        if raw_port is not None:
            parsed_port = util.as_int(raw_port)
            if parsed_port is None or not 0 <= parsed_port <= 65535:
                spec.refuse("redirect port_redirect is invalid")
                return
            port_redir = None if parsed_port == 0 else parsed_port
        if (redirect.get("https_redirect") or redirect.get("scheme_redirect") == "https") \
                and port_redir in (None, 443):
            if not tls and not redirect.get("host_redirect") and not redirect.get("path_redirect"):
                spec.https_redirect = True  # type: ignore[attr-defined]
                spec.skip = True
                spec.skip_reason = "HTTPS redirect"
                return
        code = _REDIRECT_CODES.get(str(redirect.get("response_code", "MOVED_PERMANENTLY")))
        scheme = redirect.get("scheme_redirect") or ("https" if redirect.get("https_redirect") else None)
        host = redirect.get("host_redirect")
        path = redirect.get("path_redirect")
        if code is None or not (scheme and host and isinstance(path, str) and path):
            spec.refuse("only fully static redirects (scheme, host and path) are migrated")
            return
        if "?" not in path and redirect.get("strip_query") is not True:
            spec.refuse("static redirect preserves incoming query strings unless strip_query: true or path_redirect "
                        "sets a fixed query, which Ferrum request_termination cannot reproduce dynamically")
            return
        norm_path = path if path.startswith("/") else "/" + path
        host_str = str(host)
        if port_redir is not None:
            if ":" in host_str and not (host_str.startswith("[") and host_str.endswith("]")):
                spec.refuse("redirect specifies both host_redirect port and port_redirect")
                return
            authority = f"{host_str}:{port_redir}"
        else:
            authority = host_str
        location = f"{scheme}://{authority}{norm_path}"
        if not header_value_ok(location, nonempty=True, strict_ws=True):
            spec.refuse("redirect location is not a valid header value")
            return
        spec.termination = {"status_code": code, "headers": {"location": location}, "body": ""}

    def _action(self, spec: RouteSpec, action: dict, vhost: dict, shared: dict, ref: str) -> None:
        action_problem = (self._fields_problem(ROUTE_ACTION, action, ref)
                          or self._upgrades_problem(action.get("upgrade_configs"), ref))
        if action_problem:
            spec.refuse(action_problem)
        spec.websocket = self._websocket_allowed(action, shared, ref)
        hash_policies = seq(action.get("hash_policy"))
        hash_on, hash_entry = self._hash_on(spec, hash_policies, ref)
        if isinstance(action.get("cluster"), str):
            backend = self._cluster(action["cluster"], hash_on)
        elif action.get("weighted_clusters"):
            backend = self._weighted(mapping(action["weighted_clusters"]), spec, hash_on)
        else:
            spec.refuse("route has no static cluster (cluster_header and others are not supported)")
            return
        for problem in backend["problems"]:
            spec.refuse(problem)
        spec.backend = backend.get("backend")
        spec.connect_timeout_ms = backend.get("connect")
        if hash_policies and spec.backend is not None \
                and self.plan.upstreams[spec.backend.upstream_key].algorithm == "consistent_hashing":
            if hash_on in self._hash_policies:
                self._cookie_routes.append((spec, hash_on))
            cookie = mapping(mapping(hash_policies[hash_entry - 1]).get("cookie"))
            spec.caveats += lost_cookie_attributes(hash_cookie_attributes(cookie)[1], "envoy-hash", ref)
            if len(hash_policies) > 1:
                self.report.warning("envoy-hash", ref,
                                    f"The route has {len(hash_policies)} hash_policy entries; Envoy combines them, or "
                                    "uses the later ones when one yields nothing. Ferrum hashes on one key: only entry "
                                    f"{hash_entry} is used.",
                                    "Check that this key alone keeps clients on their backend.")
        rewrite = action.get("prefix_rewrite")
        # Envoy treats an empty prefix_rewrite as unset (router config_impl.cc): the path is forwarded unchanged.
        if isinstance(rewrite, str) and rewrite:
            if spec.kind == "regex":
                spec.refuse("prefix_rewrite on a regex route")
            elif spec.empty_source_prefix:
                # An empty matched prefix is replaced by the rewrite: rewrite + the whole path, no stripping.
                spec.strip = False
                # Every request path starts with '/'. Envoy keeps both slashes (/v1/ + /x = /v1//x) while Ferrum
                # joins with one, so a rewrite ending in '/' gains one more to keep the source's empty segment.
                spec.backend_path = rewrite + "/" if rewrite.endswith("/") else rewrite
            else:
                spec.strip = True
                spec.backend_path, exact = replaced_prefix_backend_path(spec.kind, spec.path, rewrite)
                if not exact and replaced_prefix_keeps_double_slash(spec.kind, spec.path, rewrite):
                    self.report.warning("envoy-rewrite-slash", ref, "prefix_rewrite ends with '/' but the prefix does "
                                        "not: Envoy keeps both slashes (/v1/ + /x = /v1//x), whereas Ferrum joins "
                                        "them with one (/v1/x).")
                elif not exact:
                    self.report.warning("envoy-rewrite-slash", ref, "The prefix ends with '/' but prefix_rewrite does "
                                        "not: Envoy joins the rest of the path without a slash (/v1 + x = /v1x), "
                                        "whereas Ferrum inserts one (/v1/x).")
        if action.get("regex_rewrite") or action.get("path_rewrite_policy"):
            spec.refuse("regex/path rewrite policies are not supported")
        if action.get("host_rewrite_header") or action.get("host_rewrite_path_regex"):
            spec.refuse("dynamic host rewrites are not supported")
        if _proto_bool(action.get("auto_host_rewrite")) is True:
            spec.preserve_host = False
        elif action.get("host_rewrite_literal"):
            spec.preserve_host = False
            self.report.warning("envoy-host-rewrite", ref, "A literal Host rewrite is not representable; Ferrum sends "
                                "the selected target's authority.")
        else:
            spec.preserve_host = True
        timeout = action.get("timeout")
        timeout_ms = 15_000 if timeout is None else util.proto_duration_ms(timeout)
        if timeout_ms == 0:
            timeout_ms = util.MAX_TIMEOUT_MS + 1
        spec.read_timeout_ms = timeout_ms
        # A route's own retry_policy replaces the virtual host's whenever it is set, even when it is empty; a JSON
        # null leaves the field unset.
        retry = action.get("retry_policy")
        if retry is None:
            retry = vhost.get("retry_policy")
        if isinstance(retry, dict):
            raw_retries = retry.get("num_retries")
            num_retries = 1 if raw_retries is None else _proto_uint32(raw_retries)
            # Without retry_on Envoy's policy retries nothing (router/retry_state_impl.cc), only request headers can.
            envoy_retries = bool(retry.get("retry_on")) and bool(num_retries)
            if num_retries is None:
                self.report.warning("envoy-retry", ref, "retry_policy.num_retries is invalid; retry policy omitted.")
            elif retry.get("retry_on"):
                config, notes = retry_from_policy(retry.get("retry_on"), num_retries)
                spec.retry = config
                for note in notes:
                    self.report.warning("envoy-retry", ref, note)
            self._retry_unmapped(retry, envoy_retries, spec.retry is not None, ref)
        # Envoy resolves request_mirror_policies by most-specific non-empty list across route, vhost, route_config.
        raw_mirrors = (seq(action.get("request_mirror_policies"))
                       or seq(vhost.get("request_mirror_policies"))
                       or shared.get("request_mirror_policies")
                       or [])
        if raw_mirrors:
            self._mirror_policies(spec, raw_mirrors, ref)

    def _websocket_allowed(self, action: dict, shared: dict, ref: str) -> bool:
        """Whether Envoy passes this route's WebSocket upgrades to the backend, through the same HTTP filters.

        Envoy answers an upgrade with 403 unless the connection manager enables its type; a route's own entry for the
        type wins either way (``HttpConnectionManagerConfig::createUpgradeFilterChain``).
        """
        entry = _websocket_upgrade(action.get("upgrade_configs"))
        allowed = shared["websocket"] if entry is None else _upgrade_enabled(entry)
        if allowed and shared["websocket_filters"]:
            self.report.error("envoy-upgrade-filters", ref,
                              "The connection manager's websocket upgrade_configs entry sends upgrades through its own "
                              "HTTP filters, which are not migrated. WebSocket upgrades on this route answer 403.",
                              "Configure the equivalent Ferrum plugins before allowing WebSocket upgrades here.")
            return False
        return allowed

    def _retry_unmapped(self, retry: dict, envoy_retries: bool, ferrum_retries: bool, ref: str) -> None:
        """Warn for each Envoy retry_policy setting the Ferrum retry config cannot carry."""
        # A per-attempt limit bounds the first attempt too, so it matters even when nothing is retried. A per-try
        # deadline at or above the route timeout is not skipped: a client's x-envoy-upstream-rq-timeout-ms header or a
        # gRPC timeout can raise Envoy's overall deadline above it (router/router.cc, finalTimeout).
        for key, label in (("per_try_timeout", "deadline"), ("per_try_idle_timeout", "idle timeout")):
            if retry.get(key) is None:
                continue
            limit_ms = util.proto_duration_ms(retry.get(key))
            if limit_ms is None:
                self.report.warning("envoy-retry", ref, f"retry_policy.{key} is invalid and is not carried over; "
                                    f"Ferrum has no per-attempt {label}.")
            elif limit_ms > 0:  # zero disables the limit
                self.report.warning("envoy-retry", ref, f"retry_policy.{key} of {limit_ms} ms is not carried "
                                    f"over; Ferrum has no per-attempt {label}, so an attempt that Envoy would end "
                                    "early keeps running until a route timeout ends it.")
        if not envoy_retries:
            return
        back_off = retry.get("retry_back_off")
        if back_off is not None:
            base_ms = util.proto_duration_ms(mapping(back_off).get("base_interval"))
            raw_max = mapping(back_off).get("max_interval")
            max_ms = (base_ms * 10 if base_ms is not None else None) if raw_max is None \
                else util.proto_duration_ms(raw_max)
            interval = f" ({base_ms} ms base, {max_ms} ms cap)" if base_ms and max_ms else ""
            effect = ("Ferrum waits a fixed 100 ms between attempts instead of Envoy's jittered exponential backoff."
                      if ferrum_retries else "the route is not retried in Ferrum.")
            self.report.warning("envoy-retry", ref, f"retry_policy.retry_back_off{interval} is not carried over; "
                                f"{effect}")
        handled = {"retry_on", "num_retries", "retriable_status_codes", "per_try_timeout",
                   "per_try_idle_timeout", "retry_back_off"}
        others = []
        for key, value in retry.items():
            if key in handled or value is None or value == [] or value == {}:
                continue
            if key == "host_selection_retry_max_attempts" and (util.as_int(value) or 0) <= 1:
                continue
            others.append(safe_label(key, 48))
        if others:
            effect = "Ferrum retries without them." if ferrum_retries else "the route is not retried in Ferrum."
            self.report.warning("envoy-retry", ref, f"retry_policy field(s) {', '.join(sorted(others))} are not "
                                f"carried over; {effect}")

    def _mirror_policies(self, spec: RouteSpec, policies: list, ref: str) -> None:
        # Envoy mirrors rewrite :authority (appending '-shadow' by default, or keeping client :authority when
        # disable_shadow_host_suffix_append is true), whereas Ferrum file-mode request_mirror strips Host so the
        # mirror target receives its own dial authority. Drop active Envoy mirror policies with a warning instead of
        # replaying traffic to a different virtual host.
        dropped = 0
        for policy in policies:
            if not isinstance(policy, dict):
                dropped += 1
                continue
            rf = policy.get("runtime_fraction")
            if rf is not None:
                # In Envoy protobuf, an explicit runtime_fraction wrapper without runtime_key and without default_value
                # (or numerator 0) is 0% (disabled), not 100%.
                if isinstance(rf, dict) and not rf.get("runtime_key") and not self.has_runtime:
                    dv = rf.get("default_value")
                    if dv is None:
                        continue
                    parsed_pct = _envoy_fractional_percent(dv)
                    if parsed_pct == 0.0:
                        continue
            dropped += 1
        if dropped:
            self.report.warning("envoy-mirror", ref,
                                f"{dropped} request_mirror_policies entry(ies) were dropped: Envoy mirrors preserve "
                                "or append '-shadow' to :authority, whereas Ferrum file-mode request_mirror strips "
                                "Host to the mirror endpoint's authority. Configure request_mirror manually if the "
                                "shadow destination accepts its own endpoint Host.")

    def _headers(self, spec: RouteSpec, raw: dict, vhost: dict, shared: dict, ref: str) -> None:
        first: list[dict] = []
        for op, name, value in shared.get("request_sanitize", ()):
            rule, problem = request_header_rule(op, name, value)
            first.append(rule) if rule else spec.refuse(problem or "invalid header")
        request_id = shared.get("request_id") is True
        request = EnvoyHeaderRules(request=True, first=first, written=shared.get("request_written", ()),
                                   request_id=request_id, peer_is_client=self.peer_is_client)
        response = EnvoyHeaderRules(request=False)
        for rules, side in ((request, "request"), (response, "response")):
            levels = _header_levels(raw, vhost, shared, side)
            if levels is None:
                spec.refuse("route_config most_specific_header_mutations_wins must be a boolean")
                return
            for remove, add in levels:
                rules.level(remove, [_header_write(option) for option in add])
        for reason in request.refusals + response.refusals:
            spec.refuse(reason)
        for problem in response.omitted:
            self.report.warning("envoy-response-header", ref, f"Response header not migrated ({problem}).")
        if response.appended:
            self.report.warning("envoy-response-append", ref, "A response header that Envoy appends is only added when "
                                "the backend did not send it: Ferrum keeps one value per header.")
        raw_attempts = vhost.get("include_request_attempt_count")
        if raw_attempts is not None and _proto_bool(raw_attempts) is not False:
            # Envoy writes the attempt number over a client's value when it sends the request. Ferrum has no attempt
            # number to send, so the header is removed (envoy-fields-omitted reports it).
            prefix = str(self.root.get("header_prefix") or "x-envoy").lower()
            rule, problem = request_header_rule("remove", f"{prefix}-attempt-count")
            request.rules.append(rule) if rule else spec.refuse(problem or "invalid header")
        if request_id:
            spec.plugins.append(request_id_plugin("x-request-id", ref))
        if request.rules:
            spec.plugins.append(PluginSpec("request_transformer", {"rules": request.rules}, ref))
        if response.rules:
            spec.plugins.append(PluginSpec("response_transformer", {"rules": response.rules}, ref))

    def _apply_local_response_headers(
        self, spec: RouteSpec, raw: dict, vhost: dict, shared: dict, *, default_content_type: str | None = None
    ) -> None:
        """Apply Envoy response header operations onto a ``direct_response`` or ``redirect`` termination.

        ``HeaderParser::evaluateHeaders`` runs ``response_headers_to_remove`` before ``response_headers_to_add`` at
        each level (``_header_levels``).
        """
        levels = _header_levels(raw, vhost, shared, "response")
        if levels is None:
            spec.refuse("route_config most_specific_header_mutations_wins must be a boolean")
            return
        action_map = {
            ENVOY_OVERWRITE: "overwrite_or_add",
            ENVOY_ADD_IF_ABSENT: "add_if_absent",
            ENVOY_APPEND: "append_or_add",
            "OVERWRITE_IF_EXISTS": "overwrite_if_exists",
        }
        ops: list[tuple[str, Any, Any]] = []
        has_any = False
        for raw_remove, raw_add in levels:
            for name in raw_remove:
                has_any = True
                ops.append(("remove", name, None))
            writes: list[tuple[str, Any, Any]] = []
            for entry in raw_add:
                if not isinstance(entry, dict):
                    spec.refuse("response_headers_to_add entry is malformed on local response")
                    return
                header = entry.get("header")
                if not isinstance(header, dict):
                    spec.refuse("response_headers_to_add header is malformed on local response")
                    return
                if header.get("raw_value") is not None and header.get("raw_value") != "":
                    spec.refuse("response_headers_to_add raw_value (raw bytes) is not supported on local responses")
                    return
                raw_keep = entry.get("keep_empty_value")
                if raw_keep is not None and not isinstance(raw_keep, bool):
                    spec.refuse("response_headers_to_add keep_empty_value must be a boolean")
                    return
                key = header.get("key")
                if not isinstance(key, str) or not key:
                    spec.refuse("invalid response header name on local response")
                    return
                value = header.get("value", "")
                if value == "" and raw_keep is not True:
                    continue
                has_any = True
                action = _append_action(entry)
                if action is None:
                    spec.refuse("response_headers_to_add append is not a boolean or comes with an append_action")
                    return
                writes.append((action, key, value))
            problem = envoy_level_problem(writes)
            if problem:
                spec.refuse(f"response {problem}")
                return
            ops.extend((action_map.get(action, action), key, value) for action, key, value in writes)
        if not has_any:
            return
        if getattr(spec, "https_redirect", False):
            spec.refuse("HTTP-to-HTTPS redirect configures response header operations that Ferrum's built-in "
                        "redirect cannot apply")
            return
        apply_termination_response_headers(spec, ops, default_content_type=default_content_type)

    def _resolve_cors_origins(self, merged_origins: Any) -> tuple[list[Any], str | None, str]:
        """Parse, bound (<= 64), and star-probe one CORS origin list once per shared source object."""
        if merged_origins is None:
            return [], None, "no_match"
        cache_key = id(merged_origins)
        cached = self._cors_origin_cache.get(cache_key)
        if cached is not None and cached[0] is merged_origins:
            return list(cached[1]), cached[2], cached[3]
        raw_list = seq(merged_origins)
        if len(raw_list) > 64:
            res: tuple[list[Any], str | None, str] = ([], "more than 64 allowed origins", "no_match")
            self._cors_origin_cache[cache_key] = (merged_origins, *res)
            return list(res[0]), res[1], res[2]
        origins: list[Any] = []
        matcher_problem: str | None = None
        for matcher in raw_list:
            matcher = mapping(matcher)
            extra_keys = set(matcher) - {"exact", "prefix", "safe_regex", "ignore_case"}
            raw_ignore = matcher.get("ignore_case")
            if extra_keys or (raw_ignore is not None and raw_ignore is not False):
                origins = []
                matcher_problem = "origin matcher uses ignore_case or unsupported StringMatcher options"
                break
            present = [k for k in ("exact", "prefix", "safe_regex") if k in matcher]
            if len(present) != 1:
                origins = []
                matcher_problem = "origin matcher is invalid or ambiguous"
                break
            kind = present[0]
            if kind == "exact":
                origins.append({"exact": matcher["exact"]})
            elif kind == "prefix":
                origins.append({"prefix": matcher["prefix"]})
            else:
                origins.append({"regex": mapping(matcher["safe_regex"]).get("regex")})
        star_state = "no_match"
        if matcher_problem is None:
            for o in origins:
                probe = cors_origin_star_probe(o)
                if probe == "error":
                    star_state = "error"
                    break
                if probe == "star":
                    star_state = "star"
        self._cors_origin_cache[cache_key] = (merged_origins, list(origins), matcher_problem, star_state)
        return origins, matcher_problem, star_state

    def _cors(self, spec: RouteSpec, raw: dict, vhost: dict, shared: dict, enabled: bool,
              hcm_filter_kinds: dict[str, str], ref: str) -> bool:
        # Match Envoy cors_filter.cc initializeCorsPolicies precedence:
        # 1) Walk route -> vhost -> route_config typed_per_filter_config for cors-kind entries. If the most
        #    specific cors entry is FilterConfig{disabled: true}, the filter is disabled (legacy route.cors/vhost.cors
        #    cannot re-enable it).
        # 2) Collect all non-FilterConfig typed CorsPolicy entries (most specific first).
        # 3) Read legacy route.cors / vhost.cors ONLY when no typed CorsPolicy exists at any level.
        # 4) Enablement (enabled / filter_enabled / shadow_enabled) comes from policies[0]; other fields inherit
        #    from the first policy in policies that sets each field.
        typed_policies: list[dict] = []
        saw_cors_override = False
        for per_filter in (mapping(raw.get("typed_per_filter_config")),
                           mapping(vhost.get("typed_per_filter_config")),
                           mapping(shared.get("typed_per_filter_config"))):
            for k, v in per_filter.items():
                if hcm_filter_kinds.get(str(k)) != "cors":
                    continue
                override = mapping(v)
                otype = str(override.get("@type", "")).strip().lower()
                omsg = otype.rsplit("/", 1)[-1] if otype else ""
                is_fc = omsg in ("envoy.config.route.v3.filterconfig", "envoy.api.v2.route.filterconfig")
                if not saw_cors_override:
                    saw_cors_override = True
                    if override.get("disabled") is True and (not omsg or is_fc):
                        self.report.info("envoy-cors-inactive", ref,
                                         "CORS filter disabled via typed_per_filter_config; omitted.")
                        return False
                if not is_fc:
                    typed_policies.append(override)
                break
        route_action = mapping(raw.get("route"))
        if typed_policies:
            policies = typed_policies
        else:
            legacy_route = route_action.get("cors") if route_action.get("cors") is not None else raw.get("cors")
            policies = [p for p in (legacy_route, vhost.get("cors")) if isinstance(p, dict)]
        if not policies:
            return False
        if not enabled and not typed_policies:
            self.report.info("envoy-cors-inactive", ref, "CORS policy present without the cors HTTP filter; ignored "
                             "(it had no effect in Envoy).")
            return False
        # Check Envoy enablement/shadow controls on the most specific policy so 0% / shadow-only CORS never activates.
        top_policy = policies[0]
        raw_legacy_enabled = top_policy.get("enabled")
        if raw_legacy_enabled is not None:
            legacy_bool = _proto_bool(raw_legacy_enabled)
            if legacy_bool is False:
                self.report.info("envoy-cors-inactive", ref, "CORS policy has enabled: false; omitted.")
                return False
            if legacy_bool is None:
                spec.refuse("CORS policy has an invalid enabled value")
                return False
        raw_fe = top_policy.get("filter_enabled")
        if raw_fe is not None:
            if not isinstance(raw_fe, dict) or raw_fe.get("runtime_key"):
                spec.refuse("CORS policy uses dynamic or malformed filter_enabled that cannot be preserved statically")
                return False
            dv = raw_fe.get("default_value")
            fe_pct = 0.0 if dv is None else _envoy_fractional_percent(dv)
            if fe_pct is None or fe_pct not in (0.0, 100.0):
                spec.refuse("CORS policy uses fractional or invalid filter_enabled that cannot be preserved statically")
                return False
            if fe_pct == 0.0:
                self.report.info("envoy-cors-inactive", ref,
                                 "CORS policy has filter_enabled 0% (inactive or shadow-only); omitted.")
                return False
        elif top_policy.get("shadow_enabled") is not None:
            spec.refuse("CORS policy sets shadow_enabled without an explicit filter_enabled; review manually")
            return False
        # Merge CORS fields most-specific-first matching Envoy's cors_filter.cc field fallback across policy layers.
        merged_origins = next((p["allow_origin_string_match"] for p in policies
                               if seq(p.get("allow_origin_string_match"))), None)
        merged_methods = next((p["allow_methods"] for p in policies
                               if isinstance(p.get("allow_methods"), str) and p["allow_methods"]), None)
        merged_headers = next((p["allow_headers"] for p in policies
                               if isinstance(p.get("allow_headers"), str) and p["allow_headers"]), None)
        merged_expose = next((p["expose_headers"] for p in policies
                              if isinstance(p.get("expose_headers"), str) and p["expose_headers"]), None)
        merged_max_age = next((p["max_age"] for p in policies
                               if p.get("max_age") is not None and p.get("max_age") != ""), None)
        raw_creds = next((p["allow_credentials"] for p in policies if p.get("allow_credentials") is not None), None)
        origins, matcher_problem, star_state = self._resolve_cors_origins(merged_origins)
        creds: bool | None = None
        if raw_creds is not None:
            creds = _proto_bool(raw_creds)
            if creds is None:
                spec.refuse("CORS policy has an invalid non-boolean allow_credentials value")
                return False
        if matcher_problem:
            spec.refuse(f"CORS policy cannot be safely migrated ({matcher_problem})")
            return False
        raw_fnmp = next((p["forward_not_matching_preflights"] for p in policies
                         if p.get("forward_not_matching_preflights") is not None), None)
        unmatched_mode = "forward"
        if raw_fnmp is not None:
            fnmp_bool = _proto_bool(raw_fnmp)
            if fnmp_bool is None:
                spec.refuse("CORS policy has an invalid forward_not_matching_preflights value")
                return False
            unmatched_mode = "forward" if fnmp_bool else "ignore"
        raw_pna = next((p["allow_private_network_access"] for p in policies
                        if p.get("allow_private_network_access") is not None), None)
        pna: bool | None = None
        if raw_pna is not None:
            pna = _proto_bool(raw_pna)
            if pna is None:
                spec.refuse("CORS policy has an invalid non-boolean allow_private_network_access value")
                return False
        parsed_methods = split_csv(merged_methods) or None
        parsed_headers = split_csv(merged_headers) or None
        parsed_expose = split_csv(merged_expose) or None
        # Envoy treats any origin matcher matching literal "*" (exact, prefix, or safe_regex) as allow-all.
        if star_state == "error":
            spec.refuse("active CORS policy contains an origin regex that cannot be safely verified or admitted")
            return False
        if star_state == "star":
            if creds is True:
                spec.refuse("CORS policy combines allow_credentials=true with a wildcard '*' origin matcher, "
                            "which Ferrum downgrades by disabling credentials")
                return False
            origins = ["*"]
        if creds is True and any("*" in (lst or []) for lst in (parsed_methods, parsed_headers, parsed_expose)):
            spec.refuse("CORS policy combines allow_credentials=true with wildcard '*' in "
                        "allow_methods/allow_headers/expose_headers, which Ferrum returns literally; specify "
                        "explicit method and header lists")
            return False
        if creds is not True and merged_headers == "*":
            # Envoy's header-reflection branch triggers only for the exact string "*"; padded (" * ") or mixed
            # lists ("*, X-Trace") are returned literally. Without credentials, emit ["*", "authorization"] for
            # exact "*" so Fetch preflights for bearer-token requests match Envoy's reflection behavior.
            parsed_headers = ["*", "authorization"]
        # Use Ferrum's unmatched_preflights mode so omitted allow_methods/allow_headers stay empty and omitted
        # max_age stays absent (matching Envoy cors_filter.cc instead of inheriting Ferrum's permissive defaults).
        # Pass raw merged_max_age so invalid or >u64 values fail cors_config rather than silently becoming None.
        # Cache validated CORS config by shared origin object and effective fields, and emit as a shared
        # proxy_group plugin so thousands of routes inheriting one large regex origin list emit one config entry.
        cacheable_age = merged_max_age if isinstance(merged_max_age, (str, int, float, type(None))) else None
        cfg_key = (
            id(merged_origins),
            star_state,
            tuple(parsed_methods) if parsed_methods is not None else None,
            tuple(parsed_headers) if parsed_headers is not None else None,
            tuple(parsed_expose) if parsed_expose is not None else None,
            creds,
            type(merged_max_age).__name__,
            cacheable_age,
            pna,
            unmatched_mode,
        ) if isinstance(merged_max_age, (str, int, float, type(None))) else None
        cached_cfg = self._cors_config_cache.get(cfg_key) if cfg_key is not None else None
        if cached_cfg is not None and cached_cfg[0] is merged_origins:
            built, problem = cached_cfg[1], cached_cfg[2]
        else:
            built, problem = cors_config(origins, parsed_methods, parsed_headers, parsed_expose,
                                         creds, merged_max_age, private_network=pna,
                                         unmatched_preflights=unmatched_mode)
            if cfg_key is not None:
                self._cors_config_cache[cfg_key] = (merged_origins, built, problem)
        if built:
            spec.plugins.append(PluginSpec("cors", built, ref, shared_key="envoy-cors"))
            return True
        spec.refuse(f"active CORS policy cannot be admitted by Ferrum ({problem})")
        return False

    def _hash_on(self, spec: RouteSpec, policies: list, ref: str) -> tuple[str | None, int]:
        """The key and the number of the first ``hash_policy`` entry that Ferrum can hash on."""
        hash_on, used = None, 0
        # A cookie that one entry reads without a ttl belongs to the application, whatever the other entries say.
        application_cookies = {cookie["name"] for cookie in (mapping(mapping(policy).get("cookie"))
                                                             for policy in policies)
                               if cookie.get("ttl") is None and isinstance(cookie.get("name"), str)}
        for number, policy in enumerate(map(mapping, policies), start=1):
            header, cookie = mapping(policy.get("header")), mapping(policy.get("cookie"))
            connection = mapping(policy.get("connection_properties"))
            for fields, message in ((HASH_POLICY, policy), (HASH_POLICY_HEADER, header), (HASH_POLICY_COOKIE, cookie),
                                    (HASH_POLICY_CONNECTION, connection),
                                    (HASH_POLICY_QUERY_PARAMETER, mapping(policy.get("query_parameter"))),
                                    (HASH_POLICY_FILTER_STATE, mapping(policy.get("filter_state"))),
                                    *((HASH_POLICY_COOKIE_ATTRIBUTE, item) for item in cookie_attributes(cookie))):
                problem = self._fields_problem(fields, message, ref)
                if problem:
                    spec.refuse(problem)
            if hash_on is not None:
                continue
            used = number
            if header.get("header_name"):
                hash_on = hash_on_value("header", header["header_name"])
                if hash_on is None:
                    self.report.warning("envoy-hash", ref, "The hash header name is not an HTTP token Ferrum accepts; "
                                        "without another usable key, round robin is used (stickiness lost).")
            elif cookie.get("name") and cookie.get("ttl") is not None \
                    and str(cookie["name"]) in application_cookies:
                self.report.warning("envoy-hash", ref, "Another hash_policy entry reads the same cookie without a ttl, "
                                    "so the application sets it. Ferrum would replace it with its own binding, so "
                                    "cookie hashing was not migrated; without another usable key, round robin is used "
                                    "(stickiness lost).")
            elif cookie.get("name"):
                cookie_hash, cookie_config = envoy_cookie_hash(cookie, hash_cookie_attributes(cookie)[0], self.report,
                                                               "envoy-hash", ref)
                if cookie_hash is not None:
                    hash_on = json.dumps([cookie_hash, cookie_config], sort_keys=True)
                    self._hash_policies[hash_on] = (cookie_hash, cookie_config)
            elif connection.get("source_ip"):
                hash_on = "ip"
        return hash_on, used

    def _settle_shared_cookies(self) -> None:
        """Give each upstream the cookie settings of the first route that hashes into it, and report the routes whose
        settings differ. Only routes that reach the output count: another one must not decide what a live route's
        clients get. A weighted split also creates the upstreams of its clusters, but does not hash into them."""
        for spec, hash_on in self._cookie_routes:
            if spec.skip or spec.refusals or spec.backend is None:
                continue
            upstream, wanted = self.plan.upstreams[spec.backend.upstream_key], self._hash_policies[hash_on][1]
            kept = upstream.hash_on_cookie_config
            if kept is None:
                upstream.hash_on_cookie_config = wanted
            if kept is None or wanted is None or kept == wanted:
                continue
            weaker = _cookie_less_restricted(kept, wanted)
            (self.report.error if weaker else self.report.warning)(
                "envoy-hash-cookie-conflict", upstream.ref,
                "Routes hash the same cookie into this cluster with different cookie settings (ttl, path or "
                "attributes). Ferrum keeps one upstream with the first route's settings so the affinity stays shared"
                + (", and they restrict the cookie less than this route's" if weaker else "")
                + "; reconcile the cookie settings manually.")

    # ---------------------------------------------------------------- clusters

    def _cluster(self, name: str, hash_on: str | None) -> dict:
        raw = self.clusters.get(name)
        ref = f"envoy cluster '{safe_label(name)}'"
        if raw is None:
            return {"problems": [f"cluster {safe_label(name, 48)} is undefined"]}
        cluster_type = str(raw.get("type", "STATIC")).upper()
        if raw.get("cluster_type") or cluster_type not in ("STATIC", "STRICT_DNS", "LOGICAL_DNS"):
            return {"problems": [f"cluster {safe_label(name, 48)} uses dynamic or custom discovery"]}
        targets, problems, left_out, locality_dropped = self._endpoints(raw, ref)
        tls, scheme, tls_problems = self._upstream_tls(raw, targets, ref)
        problems += tls_problems + self._cluster_problems(raw, ref)
        result: dict[str, Any] = {"problems": problems}
        connect = util.proto_duration_ms(raw.get("connect_timeout")) if raw.get("connect_timeout") else 5_000
        result["connect"] = connect
        if problems:
            return result
        hash_key = self._hash_policies.get(hash_on, (hash_on, None))[0] if hash_on else None
        # One upstream per cluster and hashing key: routes that hash the same cookie into one cluster share
        # Envoy's affinity, so they must share one Ferrum upstream (its bindings are per upstream). Its cookie policy
        # follows once the routes are final (_settle_shared_cookies).
        key = upstream_key(name, hash_key)
        if key not in self.plan.upstreams:
            spec = UpstreamSpec(key=key, name=name, ref=ref, targets=targets, tls=tls,
                                source_destinations={f"envoy:{name}"})
            policy = _envoy_lb_policy(raw)
            spec.algorithm = {"ROUND_ROBIN": "round_robin", "LEAST_REQUEST": "least_connections",
                              "RANDOM": "random"}.get(policy, "round_robin")
            # Envoy's RANDOM picks uniformly among hosts (random_lb.cc), without endpoint weights; with
            # locality-weighted balancing it still picks the locality by weight, which the target weights carry.
            spec.source_ignores_weights = policy == "RANDOM" and not isinstance(
                mapping(raw.get("common_lb_config")).get("locality_weighted_lb_config"), dict)
            if policy in ("RING_HASH", "MAGLEV"):
                if hash_key:
                    spec.algorithm = "consistent_hashing"
                    spec.hash_on = hash_key
                else:
                    self.report.warning("envoy-hash", ref, "Ring-hash without a route hash policy that Ferrum can "
                                        "use; using round robin.")
            elif policy not in ("ROUND_ROBIN", "LEAST_REQUEST", "RANDOM"):
                self.report.warning("envoy-lb-policy", ref, "Load-balancing policy has no equivalent; round robin.")
            weaker: dict[str, None] = {}
            spec.health_checks = self._health(raw, ref, weaker)
            spec.caveats += [("error", "envoy-health", ref, message,
                              "Check that Ferrum's probe fails when the backend must not get requests, or monitor it "
                              "separately.") for message in weaker]
            if scheme == "https":
                spec.caveats += _lost_upstream_sessions(raw, ref)
            if scheme == "https" and spec.health_checks and spec.health_checks["active"].get("probe_type") != "tcp":
                # Envoy probes through the cluster's transport socket; a Ferrum probe is plaintext unless told otherwise.
                spec.health_checks["active"]["use_tls"] = True
            outlier = raw.get("outlier_detection")
            failover = any(util.as_int(mapping(locality).get("priority", 0))
                           for locality in seq(mapping(raw.get("load_assignment")).get("endpoints")))
            if isinstance(outlier, dict) and (left_out or locality_dropped or failover):
                # Envoy's ejection cap and success-rate minimum count every host, the left-out ones included.
                if failover:
                    self.report.warning("envoy-outlier-priority", ref,
                                        "outlier_detection is not migrated: Envoy counts the failover endpoints toward "
                                        "its ejection limits and sends them the load that ejected hosts leave, and "
                                        "they are not migrated.")
                if left_out:
                    self.report.warning("envoy-outlier-health-status", ref,
                                        "outlier_detection is not migrated: Envoy counts the endpoints left out "
                                        "for their health_status toward its ejection limits, which Ferrum's "
                                        "upstream cannot.")
                if locality_dropped:
                    self.report.warning("envoy-outlier-locality", ref,
                                        "outlier_detection is not migrated: Envoy counts the endpoints of "
                                        "localities without a weight toward its ejection limits, and they were "
                                        "left out here.")
            elif isinstance(outlier, dict):
                passive = envoy_outlier_passive(raw["outlier_detection"], targets, cluster_type == "LOGICAL_DNS",
                                                self.report, ref, _envoy_panic_rule(raw))
                if passive:
                    spec.health_checks = {**(spec.health_checks or {}), "passive": passive}
                    spec.outlier_scoped = True
            self._circuit_breakers(raw.get("circuit_breakers"), ref)
            self.plan.upstreams[key] = spec
        result["backend"] = BackendRef(scheme=scheme, upstream_key=key)
        result["tls_key"] = tls.key() + scheme
        result["targets"] = targets
        return result

    def _cluster_problems(self, raw: dict, ref: str) -> list[str]:
        """Cluster settings that decide which endpoints a request reaches or what is sent to them."""
        common_lb = mapping(raw.get("common_lb_config"))
        panic_threshold = common_lb.get("healthy_panic_threshold")
        breakers = mapping(raw.get("circuit_breakers"))
        problems = [self._fields_problem(CLUSTER, raw, ref), self._fields_problem(COMMON_LB_CONFIG, common_lb, ref),
                    self._fields_problem(COMMON_LB_ZONE_AWARE, mapping(common_lb.get("zone_aware_lb_config")), ref),
                    self._fields_problem(COMMON_LB_LOCALITY_WEIGHTED,
                                         mapping(common_lb.get("locality_weighted_lb_config")), ref),
                    self._fields_problem(COMMON_LB_PANIC_THRESHOLD, mapping(panic_threshold), ref),
                    self._fields_problem(CIRCUIT_BREAKERS, breakers, ref),
                    self._fields_problem(EXTENSION, mapping(raw.get("transport_socket")), ref)]
        problems += [self._fields_problem(CIRCUIT_BREAKER_THRESHOLDS, mapping(entry), ref)
                     for key in ("thresholds", "per_host_thresholds") for entry in seq(breakers.get(key))]
        if _envoy_panic_threshold(panic_threshold) is None:
            problems.append("common_lb_config has an invalid healthy_panic_threshold")
        assignment = mapping(raw.get("load_assignment"))
        problems += [self._fields_problem(LOAD_ASSIGNMENT, assignment, ref),
                     self._fields_problem(LOAD_ASSIGNMENT_POLICY, mapping(assignment.get("policy")), ref)]
        for locality in seq(assignment.get("endpoints")):
            problems += [self._fields_problem(LOCALITY_ENDPOINTS, mapping(locality), ref),
                         self._fields_problem(LOCALITY, mapping(mapping(locality).get("locality")), ref)]
            for lb_endpoint in seq(mapping(locality).get("lb_endpoints")):
                endpoint = mapping(mapping(lb_endpoint).get("endpoint"))
                socket = mapping(mapping(endpoint.get("address")).get("socket_address"))
                problems += [self._fields_problem(LB_ENDPOINT, mapping(lb_endpoint), ref),
                             self._fields_problem(ENDPOINT, endpoint, ref),
                             self._fields_problem(SOCKET_ADDRESS, socket, ref)]
        policies = [mapping(mapping(policy).get("typed_extension_config"))
                    for policy in seq(mapping(raw.get("load_balancing_policy")).get("policies"))]
        if raw.get("load_balancing_policy") is not None:
            matches = [_ENVOY_LB_POLICY_TYPE_RE.fullmatch(
                str(mapping(policy.get("typed_config")).get("@type", "")).rsplit("/", 1)[-1]) for policy in policies]
            if not matches or any(m is None or m.group(1) not in _ENVOY_WHOLE_CLUSTER_LB_POLICIES for m in matches):
                problems.append("cluster load_balancing_policy is not supported: it can limit a request to a subset of "
                                "the endpoints")
            else:
                self.report.warning("envoy-lb-policy", ref, "The typed load_balancing_policy is not read; the cluster's "
                                    "lb_policy (round robin when unset) is used.")
        for options in mapping(raw.get("typed_extension_protocol_options")).values():
            options = mapping(options)
            if str(options.get("@type", "")).rsplit("/", 1)[-1] != _ENVOY_UPSTREAM_HTTP_OPTIONS:
                problems.append("cluster typed_extension_protocol_options has an unsupported type")
                continue
            problems.append(self._fields_problem(UPSTREAM_HTTP_OPTIONS, options, ref))
            if not _only_upstream_codec(options.get("http_filters")):
                problems.append("upstream HttpProtocolOptions http_filters change every request sent to the cluster")
        for holder in _http_option_holders(raw):
            problems.append(self._fields_problem(
                UPSTREAM_AUTO_SNI, _message(holder, "upstream_http_protocol_options", problems), ref))
        return list(dict.fromkeys(problem for problem in problems if problem))

    def _circuit_breakers(self, raw: Any, ref: str) -> None:
        """Envoy cluster ``circuit_breakers`` thresholds are concurrency limits on the cluster (connections,
        pending requests, active requests, outstanding retries). Ferrum Edge enforces the comparable limits only
        for mesh-projected destinations (``src/backend_active_request_limit.rs``); file-mode proxies and upstreams
        have no such fields, so every threshold the source sets is reported. Ferrum's own ``circuit_breaker`` is a
        failure-rate breaker, not a concurrency limit, and is not used for them."""
        fields = set()
        for threshold in seq(mapping(raw).get("thresholds")):
            fields |= {key for key in ("max_connections", "max_pending_requests", "max_requests", "max_retries",
                                        "retry_budget", "max_connection_pools") if mapping(threshold).get(key) is not None}
        if fields or seq(mapping(raw).get("per_host_thresholds")):
            self.report.warning("envoy-circuit-breakers", ref,
                                "circuit_breakers " + (", ".join(sorted(fields)) or "per_host_thresholds") +
                                " are not migrated: Ferrum file mode has no per-upstream connection, pending-request, "
                                "active-request or retry concurrency limits.")

    def _endpoints(self, raw: dict, ref: str) -> tuple[list[Target], list[str], int, bool]:
        """Priority-0 targets, problems, how many priority-0 endpoints were left out for their health status, and
        whether locality weighting left endpoints out."""
        targets: list[Target] = []
        problems: list[str] = []
        if raw.get("hosts"):
            problems.append("v2 'hosts' clusters are not supported (use load_assignment)")
        assignment = mapping(raw.get("load_assignment"))
        statuses: list[str] = []  # health class of each priority-0 target, parallel to ``targets``
        tiers: dict[int, list[tuple[str, int]]] = {}  # failover priority -> (health class, weight) per endpoint
        locality_weighted = isinstance(mapping(raw.get("common_lb_config")).get("locality_weighted_lb_config"), dict)
        # With locality-weighted balancing: the locality identity of each priority-0 target (parallel to targets),
        # and the weight registered for each identity.
        target_localities: list[str] = []
        locality_weights: dict[str, int] = {}
        for locality in seq(assignment.get("endpoints")):
            locality = mapping(locality)
            priority = util.as_int(locality.get("priority", 0))
            if priority:
                self.report.warning("envoy-priority", ref, "Failover-priority endpoints are not migrated (Ferrum has "
                                    "no standby tiers).")
                tier = tiers.setdefault(priority, [])
                for endpoint in seq(locality.get("lb_endpoints")):
                    endpoint = mapping(endpoint)
                    status = _ENVOY_HEALTH_CLASS.get(_envoy_health_status(endpoint.get("health_status")))
                    if status is None:
                        problems.append("an endpoint has an invalid health_status")
                        continue
                    tier.append((status, _proto_uint32(endpoint.get("load_balancing_weight")) or 1))
                continue
            # Envoy groups hosts by locality identity (region/zone/sub_zone; an absent locality is the empty one)
            # and registers a weight only for a block that sets both `locality` and `load_balancing_weight`; a
            # later block with the same identity replaces it (upstream_impl.cc PriorityStateManager).
            # Proto equality: an empty field equals an absent one ({zone: a} is {zone: a, region: ""}).
            identity = mapping(locality.get("locality"))
            locality_key = json.dumps({k: identity.get(k) for k in ("region", "zone", "sub_zone") if identity.get(k)},
                                      sort_keys=True, default=str)
            if locality_weighted and locality.get("load_balancing_weight") is not None:
                locality_weight = _proto_uint32(locality.get("load_balancing_weight"))
                if not locality_weight:
                    problems.append("a locality has an invalid load_balancing_weight")
                    continue
                if isinstance(locality.get("locality"), dict):
                    locality_weights[locality_key] = locality_weight
            for endpoint in seq(locality.get("lb_endpoints")):
                endpoint = mapping(endpoint)
                socket = mapping(mapping(mapping(endpoint.get("endpoint")).get("address")).get("socket_address"))
                port = util.parse_port(socket.get("port_value"))
                if not isinstance(socket.get("address"), str) or port is None:
                    problems.append("an endpoint has no socket address/port")
                    continue
                raw_weight = endpoint.get("load_balancing_weight")
                if raw_weight is None:
                    weight = 1
                else:
                    parsed_weight = _proto_uint32(raw_weight)
                    if parsed_weight is None or parsed_weight == 0:
                        problems.append("an endpoint has an invalid load_balancing_weight")
                        continue
                    weight = parsed_weight
                status = _ENVOY_HEALTH_CLASS.get(_envoy_health_status(endpoint.get("health_status")))
                if status is None:
                    problems.append("an endpoint has an invalid health_status")
                    continue
                targets.append(Target(socket["address"], port, weight))
                statuses.append(status)
                if locality_weighted:
                    if status != "healthy":
                        # Envoy scales a locality's weight by its healthy share, which is not reproduced here.
                        problems.append("endpoint health_status with locality-weighted balancing is not migrated")
                    target_localities.append(locality_key)
        if not targets and not problems:
            problems.append("cluster has no endpoints")
        if problems:
            return targets, problems, 0, False
        eligible, eligible_localities, left_out = targets, target_localities, 0
        if tiers or any(status != "healthy" for status in statuses):
            # Envoy's per-priority health (weighted_priority_health included) counts host weights, not the
            # locality-folded ones.
            tier_list = [[(status, target.weight) for target, status in zip(targets, statuses)]]
            tier_list += [tiers[priority] for priority in sorted(tiers)]
            problem = self._priority_zero_takes_all(raw, tier_list)
            if problem:
                return targets, [problem], 0, False
            keep = [status == "healthy" for status in statuses]
            eligible = [target for target, healthy in zip(targets, keep) if healthy]
            if locality_weighted:
                eligible_localities = [key for key, healthy in zip(target_localities, keep) if healthy]
            left_out = len(targets) - len(eligible)
            if left_out:
                self.report.info("envoy-endpoint-health", ref,
                                 f"{left_out} endpoint(s) with health_status UNHEALTHY, TIMEOUT, DRAINING or DEGRADED "
                                 "were left out of the upstream: Envoy sends them no traffic while the healthy "
                                 "endpoints carry the whole load.")
            if "degraded" in statuses and (raw.get("health_checks") or raw.get("outlier_detection")) \
                    and not _envoy_thread_aware(raw):
                self.report.warning("envoy-endpoint-degraded", ref,
                                    "DEGRADED endpoints are Envoy's fallback when health checks or outlier detection "
                                    "take healthy endpoints out; Ferrum has no standby tier, so they were left out and "
                                    "that fallback is not migrated.")
        if not locality_weighted:
            return eligible, [], left_out, False
        policy = _envoy_lb_policy(raw)
        if not any(locality_weights.get(key) for key in eligible_localities):
            if policy in ("RING_HASH", "MAGLEV"):
                # Hash-table balancers normalize host weights by locality weight (thread_aware_lb_impl.cc) and
                # build an empty table when no locality has a weight: Envoy routes nothing.
                return targets, ["locality-weighted hash balancing with no locality load_balancing_weight sends "
                                 "this cluster no traffic in Envoy"], 0, False
            # Other policies build no locality scheduler and pick among all hosts as usual (RANDOM uniformly).
            if policy == "RANDOM":
                return [Target(t.host, t.port, 1) for t in eligible], [], left_out, False
            return eligible, [], left_out, False
        folded = _locality_weighted_targets(eligible, eligible_localities, locality_weights, policy == "RANDOM")
        dropped = len(folded) < len(eligible)
        dns = str(raw.get("type", "STATIC")).upper() in ("STRICT_DNS", "LOGICAL_DNS")
        if raw.get("health_checks") or raw.get("outlier_detection") or (dns and dropped):
            self.report.warning("envoy-locality-health", ref,
                                "Envoy rescales each locality's share by its healthy hosts and falls back to "
                                "localities without a load_balancing_weight when no weighted locality has one; Ferrum "
                                "keeps the static target weights computed from the locality weights (unweighted "
                                "localities left out), so the split differs while hosts fail health checks, are "
                                "ejected or resolve to no address.")
        return folded, [], left_out, dropped

    def _priority_zero_takes_all(self, raw: dict, tiers: list[list[tuple[str, int]]]) -> str | None:
        """Check that Envoy sends all of a cluster's load to its healthy priority-0 endpoints (``None``), or return
        why it does not. ``tiers`` lists ``(health class, weight)`` per endpoint for priority 0 and then each
        failover priority.

        Envoy (``upstream_impl.cc`` ``setEdsHealthFlag``/``partitionHostList``) treats ``UNHEALTHY`` and ``TIMEOUT``
        hosts as unhealthy, ``DRAINING`` hosts as unhealthy and excluded from the host count, and ``DEGRADED`` hosts
        as a fallback. ``load_balancer_impl.cc`` gives each priority a healthy and a degraded availability of
        ``min(100, overprovisioning_factor * hosts_in_class / hosts)`` and hands out the load healthy-first, then
        degraded, in priority order; a priority whose healthy plus degraded hosts fall under
        ``healthy_panic_threshold`` routes to all of its hosts (panic) unless the total availability is 100. Ferrum
        has neither tiers nor panic routing, so only the case where the healthy priority-0 hosts take all the load
        is migrated."""
        policy = mapping(mapping(raw.get("load_assignment")).get("policy"))
        factor = 140
        if policy.get("overprovisioning_factor") is not None:
            factor = _proto_uint32(policy.get("overprovisioning_factor")) or 0
            if factor <= 0:
                return "load_assignment policy has an invalid overprovisioning_factor"
        weighted = _proto_bool(policy.get("weighted_priority_health")) is True
        threshold = _envoy_panic_threshold(mapping(raw.get("common_lb_config")).get("healthy_panic_threshold"))
        if threshold is None:
            return "common_lb_config has an invalid healthy_panic_threshold"
        # On a STRICT_DNS cluster each name can resolve to several hosts, so the shares of a priority that mixes
        # healthy, unhealthy and degraded names depend on unknown host counts.
        mixed = [str(raw.get("type", "STATIC")).upper() == "STRICT_DNS"
                 and len({status for status, _weight in tier if status != "draining"}) > 1 for tier in tiers]
        health: list[int] = []
        degraded: list[int] = []
        in_panic: list[bool] = []
        for tier in tiers:
            counted = [(status, weight) for status, weight in tier if status != "draining"]
            hosts = len(counted)
            healthy_n = sum(1 for status, _weight in counted if status == "healthy")
            degraded_n = sum(1 for status, _weight in counted if status == "degraded")
            if weighted:
                total_w = sum(weight for _status, weight in counted)
                healthy_w = sum(weight for status, weight in counted if status == "healthy")
                degraded_w = sum(weight for status, weight in counted if status == "degraded")
            else:
                total_w, healthy_w, degraded_w = hosts, healthy_n, degraded_n
            health.append(min(100, factor * healthy_w // total_w) if hosts and total_w else 0)
            degraded.append(min(100, factor * degraded_w // total_w) if hosts and total_w else 0)
            in_panic.append((100.0 * (healthy_n + degraded_n) / hosts if hosts else 0.0) < threshold)
        availability = min(100, sum(health) + sum(degraded))
        if health[0] == 100 and not mixed[0]:
            return None
        if any(mixed):
            return ("endpoint health_status on a STRICT_DNS cluster (the healthy share of its resolved hosts, and so "
                    "Envoy's degraded, failover and panic routing, cannot be determined)")
        if self.has_runtime:
            return ("the healthy endpoints carry only part of the load, and Envoy runtime can override "
                    "upstream.healthy_panic_threshold, so Envoy's fallback routing cannot be determined")
        if availability == 0:
            if threshold == 0:
                return ("no endpoint is eligible for traffic (every endpoint has a non-healthy health_status and the "
                        "panic threshold is 0)")
            return ("no endpoint is healthy: Envoy's panic mode then routes to every endpoint, including UNHEALTHY "
                    "and DRAINING ones, which Ferrum does not reproduce")
        if availability < 100 and in_panic[0]:
            return ("too few endpoints are healthy: Envoy's panic mode then routes to every endpoint, including "
                    "UNHEALTHY and DRAINING ones, which Ferrum does not reproduce")
        healthy_load, first_healthy, remaining = _envoy_distribute_load(health, 100, availability)
        degraded_load, first_degraded, remaining = _envoy_distribute_load(degraded, remaining, availability)
        if remaining:
            if first_healthy >= 0:
                healthy_load[first_healthy] += remaining
            else:
                degraded_load[first_degraded] += remaining
        if healthy_load[0] == 100:
            return None
        if _envoy_thread_aware(raw) and healthy_load[0] + degraded_load[0] == 100 and health[0] > 0:
            # Ring hash and Maglev build each priority's table from its healthy hosts only (thread_aware_lb_impl.cc
            # normalizeWeights): the load picked for the priority's degraded hosts lands on its healthy ones.
            return None
        if degraded_load[0]:
            return ("the healthy endpoints carry only part of the load and Envoy sends the rest to DEGRADED "
                    "endpoints, which Ferrum does not reproduce")
        return ("the healthy endpoints carry only part of the load and Envoy sends the rest to a failover priority, "
                "which Ferrum does not reproduce")

    def _upstream_tls(self, raw: dict, targets: list[Target], ref: str) -> tuple[TlsSpec, str, list[str]]:
        if raw.get("transport_socket_matches"):
            return TlsSpec(), "http", ["cluster transport_socket_matches is not migrated"]
        if not present(raw.get("transport_socket")):
            return TlsSpec(), "http", []
        socket = mapping(raw["transport_socket"])
        typed_cfg = mapping(socket.get("typed_config"))
        if "@type" in typed_cfg:
            type_url = typed_cfg.get("@type")
            msg_type = type_url.rsplit("/", 1)[-1] if isinstance(type_url, str) and "/" in type_url else ""
            if msg_type in (
                "envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer",
                "envoy.api.v2.core.RawBuffer",
            ):
                return TlsSpec(), "http", []
            if msg_type not in (
                "envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                "envoy.api.v2.auth.UpstreamTlsContext",
            ):
                return TlsSpec(), "http", [
                    f"upstream transport_socket {safe_label(msg_type or type_url, 48)} is not supported"
                ]
        else:
            kind = _kind(socket)
            if kind != "tls":
                if str(socket.get("name", "")) in (
                    "envoy.transport_sockets.raw_buffer",
                    "raw_buffer",
                ):
                    return TlsSpec(), "http", []
                return TlsSpec(), "http", [f"upstream transport_socket {safe_label(kind, 48)} is not supported"]
        problems: list[str] = []
        config = _message(socket, "typed_config", problems)
        common = _message(config, "common_tls_context", problems)
        params = _message(common, "tls_params", problems)
        validation = _message(common, "validation_context", problems)
        ca = _message(validation, "trusted_ca", problems)
        limits = {key: value for key, value in validation.items()
                  if value not in UPSTREAM_VALIDATION_DEFAULTS.get(key, ())}
        for fields, message in ((UPSTREAM_TLS, config), (UPSTREAM_COMMON_TLS, common), (TLS_PARAMS, params),
                                (UPSTREAM_VALIDATION, limits), (DATA_SOURCE, ca)):
            problem = self._fields_problem(fields, message, ref)
            if problem:
                problems.append(problem)
        if _may_be_true(config.get("enforce_rsa_key_usage")):
            problems.append("enforce_rsa_key_usage rejects backend certificates by their keyUsage extension, which "
                            "Ferrum does not check")
        if restricts_ferrum(_tls_versions(params), params.get("cipher_suites"), params.get("ecdh_curves")):
            problems.append("upstream TLS versions, cipher suites or curves (tls_params) are limited more than "
                            "Ferrum's, which cannot be set per cluster")
        tls = TlsSpec(verify=False)
        if any(present(common.get(key)) for key in ("validation_context_sds_secret_config",
                                                    "tls_certificate_sds_secret_configs",
                                                    "combined_validation_context")):
            problems.append("SDS or combined TLS validation material is not migrated")
        if validation:
            if isinstance(ca.get("filename"), str) and ca["filename"].strip():
                tls.verify = True
                tls.ca_path = str(ca["filename"])
            elif isinstance(validation.get("trusted_ca"), dict):
                problems.append("inline or invalid trusted CA material is not migrated")
            sans: list[str] = []
            raw_typed = validation.get("match_typed_subject_alt_names")
            raw_legacy = validation.get("match_subject_alt_names")
            if raw_typed is not None and not isinstance(raw_typed, list):
                problems.append("match_typed_subject_alt_names has unexpected shape")
                typed_sans: list = []
            else:
                typed_sans = list(raw_typed or [])
            if typed_sans:
                # Envoy ignores deprecated match_subject_alt_names whenever match_typed_subject_alt_names is populated.
                for typed_matcher in typed_sans:
                    if not isinstance(typed_matcher, dict):
                        problems.append("malformed typed SAN matcher")
                        continue
                    problem = self._fields_problem(UPSTREAM_SAN, typed_matcher, ref)
                    if problem:
                        problems.append(problem)
                        continue
                    san_type = str(typed_matcher.get("san_type", "")).upper()
                    matcher = typed_matcher.get("matcher")
                    if san_type not in ("DNS", "IP_ADDRESS"):
                        if san_type == "URI":
                            problems.append("Envoy exact URI SAN matchers are case-sensitive, whereas Ferrum compares "
                                            "SPIFFE trust domains case-insensitively")
                        else:
                            problems.append(f"SAN matcher type {safe_label(san_type, 24)} is not supported")
                        continue
                    if not isinstance(matcher, dict) or not isinstance(matcher.get("exact"), str) \
                            or any(k != "exact" and not (k == "ignore_case" and matcher[k] is False) for k in matcher):
                        problems.append("non-exact or option-bearing SAN matchers are not supported")
                        continue
                    san = matcher["exact"]
                    if util.backend_tls_san_kind(san) == san_type:
                        sans.append(san)
                    else:
                        problems.append("upstream TLS SAN entry does not match declared SAN type or is not "
                                        "representable in Ferrum")
            elif raw_legacy is not None:
                if not isinstance(raw_legacy, list):
                    problems.append("match_subject_alt_names has unexpected shape")
                else:
                    for matcher in raw_legacy:
                        if not isinstance(matcher, dict) or not isinstance(matcher.get("exact"), str) \
                                or any(k != "exact" and not (k == "ignore_case" and matcher[k] is False)
                                       for k in matcher):
                            problems.append("non-exact or option-bearing SAN matchers are not supported")
                            continue
                        san = matcher["exact"]
                        san_kind = util.backend_tls_san_kind(san)
                        if san_kind in ("DNS", "IP_ADDRESS"):
                            sans.append(san)
                        elif san_kind == "URI":
                            problems.append("Envoy exact URI SAN matchers are case-sensitive, whereas Ferrum compares "
                                            "SPIFFE trust domains case-insensitively")
                        else:
                            problems.append("upstream TLS SAN entry is not representable in Ferrum")
            tls.san_allow_list = sans
            if sans:
                tls.verify = True
        certificates = common.get("tls_certificates")
        if present(certificates) and not isinstance(certificates, list):
            problems.append("tls_certificates cannot be read")
        if len(seq(certificates)) > 1:
            problems.append("several client certificates (tls_certificates) are not supported")
        for cert in map(mapping, seq(certificates)):
            chain = _message(cert, "certificate_chain", problems)
            key = _message(cert, "private_key", problems)
            problems += filter(None, [self._fields_problem(UPSTREAM_CERTIFICATE, cert, ref),
                                      self._fields_problem(DATA_SOURCE, chain, ref),
                                      self._fields_problem(DATA_SOURCE, key, ref)])
            if isinstance(chain.get("filename"), str) and chain["filename"].strip() \
                    and isinstance(key.get("filename"), str) and key["filename"].strip():
                tls.client_cert_path, tls.client_key_path = str(chain["filename"]), str(key["filename"])
            else:
                problems.append("inline client certificate material is never migrated")
        if present(config.get("sni")):
            if isinstance(config["sni"], str):
                tls.sni = config["sni"]
            else:
                problems.append("sni cannot be read")
        auto = [mapping(holder["upstream_http_protocol_options"]) for holder in _http_option_holders(raw)]
        if any(_may_be_true(options.get("auto_san_validation")) for options in auto):
            problems.append("auto_san_validation checks backend certificates against the server name Envoy takes from "
                            "each request, which Ferrum does not do")
        if _may_be_true(config.get("auto_sni_san_validation")) and (
                any(_may_be_true(options.get("auto_sni")) for options in auto)
                or not _same_server_names(raw, targets, tls.sni, _may_be_true(config.get("auto_host_sni")))):
            # Ferrum checks the certificate against the server name it sends (src/tls/backend.rs), so it makes the same
            # check when that name is the one Envoy sends.
            problems.append("auto_sni_san_validation checks backend certificates against the server name that Envoy "
                            "sends, which is not known or not the one that Ferrum would send")
        return tls, "https", problems

    def _health(self, raw: dict, ref: str, weaker: dict[str, None]) -> dict | None:
        """The active health check. ``weaker`` collects how it proves less than the source's."""
        checks = [mapping(check) for check in seq(raw.get("health_checks"))]
        if len(checks) > 1:
            weaker[f"The cluster has {len(checks)} health checks. Ferrum can run one: the first that it "
                   "supports."] = None
        for check in checks:
            probe = self._probe(check, weaker)
            if probe is None:
                continue
            raw_healthy = check.get("healthy_threshold")
            raw_unhealthy = check.get("unhealthy_threshold")
            healthy_thr = 1 if raw_healthy is None else _proto_uint32(raw_healthy)
            unhealthy_thr = 1 if raw_unhealthy is None else _proto_uint32(raw_unhealthy)
            if not healthy_thr or not unhealthy_thr:
                weaker["The active health check's healthy_threshold or unhealthy_threshold is zero or invalid. "
                       + _CHECK_OMITTED] = None
                continue
            entry = {**probe,
                     "interval_seconds": max(1, min((util.proto_duration_ms(check.get("interval")) or 10_000) // 1000, 3600)),
                     "timeout_ms": max(1, min(util.proto_duration_ms(check.get("timeout")) or 5_000, util.MAX_TIMEOUT_MS)),
                     "healthy_threshold": max(1, min(healthy_thr, 10_000)),
                     "unhealthy_threshold": max(1, min(unhealthy_thr, 10_000))}
            criteria, unmapped = _unmapped_health_fields(check, raw)
            tcp = probe.get("probe_type") == "tcp"
            if unmapped:
                asks = "" if tcp else (" It asks the target address" + (" with GET" if "http_path" in probe else "")
                                       + ", so its result can differ.")
                self.report.warning("envoy-health", ref, "Active health checks mapped approximately. Ferrum's probe "
                                    f"has no setting for {unmapped}.{asks}",
                                    "Check that Ferrum's probe passes and fails when the source's check does.")
            else:
                self.report.warning("envoy-health", ref, "Active health checks mapped approximately.")
            if unhealthy_thr > 1 and not tcp:
                # HealthCheckerImplBase setUnhealthy counts network failures and retriable statuses only.
                self.report.warning("envoy-health", ref,
                                    "unhealthy_threshold is copied, but Ferrum counts every failed probe toward it. "
                                    "Envoy takes an endpoint out at once when it answers a probe with a failure other "
                                    "than one of the retriable_statuses.",
                                    "Lower unhealthy_threshold if such an endpoint must leave the rotation sooner.")
            lowered = [name for name, value in (("healthy_threshold", healthy_thr),
                                                ("unhealthy_threshold", unhealthy_thr)) if value > 10_000]
            if lowered:
                self.report.warning("envoy-health", ref, f"The active health check's {' and '.join(lowered)} was "
                                    "lowered to 10000, Ferrum's maximum.")
            if tcp and _kind(raw.get("transport_socket")) == "tls":
                criteria = "the TLS handshake" + (f"; {criteria}" if criteria else "")
            if criteria:
                weaker[("Ferrum's TCP probe only opens a connection. " if tcp else "")
                       + f"Ferrum's health check cannot include {criteria}, so an endpoint that fails the source's "
                         "check can keep getting requests."] = None
            panic = _envoy_panic_rule(raw)
            if panic.fails or panic.threshold == 0:
                weaker["Envoy answers 503 when "
                       + ("too few endpoints are healthy (fail_traffic_on_panic)" if panic.fails and panic.threshold
                          else "no endpoint is healthy (healthy_panic_threshold 0)")
                       + ". Ferrum has no such limit: it uses the healthy endpoints that are left, and all endpoints "
                         "when none is healthy."] = None
            return {"active": entry}
        return None

    def _probe(self, check: dict, weaker: dict[str, None]) -> dict | None:
        """What Ferrum probes for this check, or None when it has no such probe (reported)."""
        if isinstance(check.get("tcp_health_check"), dict):
            return {"probe_type": "tcp"}
        if isinstance(check.get("grpc_health_check"), dict):
            probe: dict[str, Any] = {"probe_type": "grpc"}
            service = check["grpc_health_check"].get("service_name")
            if isinstance(service, str) and service:
                probe["grpc_service_name"] = service
            return probe
        http = mapping(check.get("http_health_check"))
        path = http.get("path")
        if not isinstance(path, str):
            weaker["The active health check is not an HTTP, TCP or gRPC check that Ferrum can run. "
                   + _CHECK_OMITTED] = None
            return None
        if not path.startswith("/") or len(path.encode("utf-8")) > util.MAX_BACKEND_PATH_LENGTH \
                or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
            weaker["The active health check's path is not representable. " + _CHECK_OMITTED] = None
            return None
        statuses = _expected_statuses(http.get("expected_statuses"))
        if statuses is None:
            weaker["The active health check's expected_statuses is invalid. " + _CHECK_OMITTED] = None
            return None
        return {"http_path": path, "healthy_status_codes": statuses}

    def _weighted(self, weighted: dict, spec: RouteSpec, hash_on: str | None) -> dict:
        parts: list[tuple[int, list[Target]]] = []
        live: list[dict] = []  # clusters that receive traffic
        keys = set()
        connects = set()
        problems: list[str] = []
        weighted_problem = self._fields_problem(WEIGHTED_CLUSTERS, weighted, spec.ref)
        if weighted_problem:
            problems.append(weighted_problem)
        first = None
        for child in seq(weighted.get("clusters")):
            child = mapping(child)
            child_problem = self._fields_problem(CLUSTER_WEIGHT, child, spec.ref)
            if child_problem:
                problems.append(child_problem)
            raw_weight = child.get("weight")
            weight = 0 if raw_weight is None else _proto_uint32(raw_weight)
            if weight == 0 and not weighted.get("runtime_key_prefix"):
                # Envoy never sends this cluster a request, so what it would do with one does not matter.
                continue
            if any(child.get(k) for k in ("request_headers_to_add", "request_headers_to_remove",
                                          "response_headers_to_add", "response_headers_to_remove",
                                          "typed_per_filter_config", "per_filter_config", "host_rewrite_literal")):
                problems.append("per-cluster header, host-rewrite or filter overrides in weighted clusters")
            result = self._cluster(str(child.get("name")), hash_on)
            problems += result["problems"]
            if result.get("backend") is None:
                continue
            first = first or result
            keys.add(result["tls_key"])
            connects.add(result.get("connect"))
            if weight is None:
                problems.append("weighted cluster has an invalid weight")
                continue
            parts.append((weight, selection_targets(self.plan.upstreams[result["backend"].upstream_key])))
            if weight > 0:
                live.append(result)
        if len(keys) > 1:
            problems.append("weighted clusters differ in TLS settings")
        if len(connects) > 1:
            problems.append("weighted clusters differ in connect_timeout")
        if problems or first is None:
            return {"problems": problems or ["weighted clusters send no traffic anywhere"]}
        if len(live) == 1:
            # Only one cluster receives traffic: route to it as it is, with its own upstream policy.
            return {"problems": [], "backend": live[0]["backend"], "connect": live[0].get("connect")}
        merged = merge_weighted_targets(parts)
        if merged is None:
            return {"problems": ["weighted clusters send no traffic anywhere"]}
        if any((self.plan.upstreams[r["backend"].upstream_key].health_checks or {}).get("passive") for r in live):
            self.report.warning("envoy-outlier-weighted", spec.ref,
                                "The weighted clusters' outlier detection applies to each cluster's own hosts; Ferrum "
                                "serves the split from one merged upstream, so it was not migrated for this route.")
        members = [self.plan.upstreams[r["backend"].upstream_key] for r in live]
        checks = [(member.health_checks or {}).get("active") for member in members]
        shared_check = checks[0] if all(check == checks[0] for check in checks) else None
        if shared_check is None and any(seq(self.clusters[member.name].get("health_checks")) for member in members):
            spec.caveats.append((
                "error", "envoy-health", spec.ref,
                "The weighted clusters' active health checks are not migrated for this route: Ferrum serves the split "
                "from one merged upstream with one check, and the clusters do not have the same one. Endpoints that "
                "fail their check keep getting requests.",
                "Add health_checks.active to the merged upstream if one check fits all its targets."))
        if any(self.plan.upstreams[r["backend"].upstream_key].algorithm == "consistent_hashing" for r in live):
            self.report.warning("envoy-hash", spec.ref,
                                "Each weighted cluster hashes over its own hosts; Ferrum serves the split from one "
                                "merged upstream with weighted round robin, so stickiness is lost for this route.")
        targets, approximate, cycle_distorts = merged
        if approximate:
            self.report.warning("envoy-weights", spec.ref, *WEIGHTS_ROUNDED)
        base = self.plan.upstreams[first["backend"].upstream_key]
        destinations = set().union(*(self.plan.upstreams[r["backend"].upstream_key].source_destinations for r in live))
        # Keyed by the pool's content, not the route's ref: refs come from route names, which can repeat (a generated
        # name can equal another route's explicit one) and then one route's pool replaced the other's. Routes with
        # identical pools share one upstream.
        key = "weighted:" + json.dumps([sorted([t.host, t.port, t.weight] for t in targets), base.tls.key(),
                                        sorted(destinations)])
        if key not in self.plan.upstreams:
            # A split can name a cluster more than once.
            caveats = list(dict.fromkeys(entry for member in members for entry in member.caveats))
            self.plan.upstreams[key] = UpstreamSpec(key=key, name=f"{spec.name}-weighted", ref=spec.ref,
                                                    targets=targets, tls=base.tls, algorithm="weighted_round_robin",
                                                    source_destinations=destinations,
                                                    health_checks={"active": dict(shared_check)}
                                                    if shared_check else None,
                                                    cycle_distorts=False, caveats=caveats)
        # Routes with other shares can round to the same weights; one of them outside the tolerance is reported.
        self.plan.upstreams[key].cycle_distorts |= cycle_distorts
        return {"problems": [], "backend": BackendRef(scheme=first["backend"].scheme, upstream_key=key),
                "connect": first.get("connect")}


_DENOMINATOR_MAX = {
    "HUNDRED": 100,
    "TEN_THOUSAND": 10_000,
    "MILLION": 1_000_000,
}
_DENOMINATOR_ENUM = {0: 100, 1: 10_000, 2: 1_000_000}


_ENVOY_LB_POLICY_NUMBERS = {0: "ROUND_ROBIN", 1: "LEAST_REQUEST", 2: "RING_HASH", 3: "RANDOM", 5: "MAGLEV",
                            6: "CLUSTER_PROVIDED", 7: "LOAD_BALANCING_POLICY_CONFIG"}


def _lost_upstream_sessions(raw: dict, ref: str) -> list[ReportEntry]:
    """The session and protocol limits of a cluster's UpstreamTlsContext that Ferrum has no setting for."""
    config = mapping(mapping(raw["transport_socket"]).get("typed_config"))
    lost: list[ReportEntry] = []
    if config.get("max_session_keys") is not None and not _proto_uint32(config["max_session_keys"]):
        lost.append(("error", "envoy-upstream-tls", ref,
                     "max_session_keys turns TLS session resumption off, so Envoy makes a full handshake for every new "
                     "connection, with the certificate check that the cluster configures. Ferrum resumes sessions, "
                     "which skips that, and has no setting for it.",
                     "Turn session resumption off in the backend, or accept resumed sessions."))
    protocols = mapping(config.get("common_tls_context")).get("alpn_protocols")
    listed = {str(name) for name in seq(protocols)}
    if present(protocols) and "h2" not in listed:
        lost.append(("error", "envoy-upstream-tls", ref,
                     "alpn_protocols does not list h2. Ferrum offers h2 and http/1.1, so the backend can select "
                     "HTTP/2.",
                     "Set pool_enable_http2 to false on the migrated routes, turn HTTP/2 off in the backend, or accept "
                     "HTTP/2 to it."))
    elif present(protocols) and listed != {"h2", "http/1.1"}:
        lost.append(("warning", "envoy-upstream-tls", ref,
                     "alpn_protocols is not migrated. Ferrum offers h2 and http/1.1, and the backend selects the "
                     "version.", None))
    return lost


def _expected_statuses(raw: Any) -> list[int] | None:
    """The codes of Envoy's half-open ``expected_statuses`` ranges, 200 alone when there are none; None if invalid."""
    if raw is not None and not isinstance(raw, list):
        return None
    codes: set[int] = set()
    for item in seq(raw):
        start, end = (util.as_int(mapping(item).get(key)) for key in ("start", "end"))
        if start is None or end is None or not 100 <= start < end <= 600:
            return None
        codes.update(range(start, end))
    return sorted(codes) or [200]


_CHECK_OMITTED = "It is not migrated, so endpoints that fail it keep getting requests."
#: Values that ask for what Ferrum's HTTP probe does anyway (enum names and numbers).
_ENVOY_PROBE_DEFAULTS = {"method": ("METHOD_UNSPECIFIED", "GET", 0, 1), "codec_client_type": ("HTTP1", 0)}


def _unmapped_health_fields(check: dict, raw: dict) -> tuple[str, str]:
    """The set fields of a health check and its endpoints that Ferrum's probe has no setting for, named by message:
    those that can decide what counts as healthy, and those that change how or when the probe is sent."""
    http = {key: value for key, value in mapping(check.get("http_health_check")).items()
            if value not in _ENVOY_PROBE_DEFAULTS.get(key, ())}
    messages = [(HEALTH_CHECK, check), (HEALTH_CHECK_HTTP, http),
                (HEALTH_CHECK_TCP, mapping(check.get("tcp_health_check"))),
                (HEALTH_CHECK_GRPC, mapping(check.get("grpc_health_check"))),
                *((HEALTH_CHECK_STATUSES, mapping(item)) for item in seq(http.get("expected_statuses")))]
    for locality in map(mapping, seq(mapping(raw.get("load_assignment")).get("endpoints"))):
        if util.as_int(locality.get("priority", 0)):
            continue  # Failover endpoints are not migrated.
        for lb_endpoint in map(mapping, seq(locality.get("lb_endpoints"))):
            endpoint = mapping(lb_endpoint.get("endpoint"))
            config = dict(mapping(endpoint.get("health_check_config")))
            socket = mapping(mapping(endpoint.get("address")).get("socket_address"))
            if config.get("port_value") in (0, socket.get("port_value")):
                config.pop("port_value", None)
            messages.append((HEALTH_CHECK_CONFIG, config))
    criteria: dict[str, set[str]] = {}
    transport: dict[str, set[str]] = {}
    for fields, message in messages:
        criteria.setdefault(fields.label, set()).update(fields.unsupported(message))
        transport.setdefault(fields.label, set()).update(fields.dropped(message))
    if _proto_bool(check.get("reuse_connection")) is False:
        transport[HEALTH_CHECK.label].add("reuse_connection")
    first, second = ("; ".join(f"{label} field(s) {field_names(sorted(found))}" for label, found in names.items()
                               if found) for names in (criteria, transport))
    return first, second


def _cookie_less_restricted(kept: dict, wanted: dict) -> bool:
    """Whether a browser sends the sticky cookie with the ``kept`` settings where the ``wanted`` ones forbid it.

    RFC 6265: without a domain only the host that set the cookie gets it, a domain covers its subdomains, and a path
    covers the paths below it. Browsers treat a missing ``SameSite`` as ``Lax`` or as ``None``.
    """
    if wanted.get("secure") is True and kept.get("secure") is not True:
        return True
    kept_site, wanted_site = ({"None": 0, "Lax": 2, "Strict": 3}.get(config.get("same_site"), 1)
                              for config in (kept, wanted))
    if kept_site < wanted_site:
        return True
    kept_domain, wanted_domain = (config.get("domain", "").lower().lstrip(".") for config in (kept, wanted))
    if kept_domain and kept_domain != wanted_domain \
            and not (wanted_domain and kept_domain.endswith("." + wanted_domain)):
        return True
    kept_path, wanted_path = kept["path"], wanted["path"]
    return kept_path != wanted_path \
        and not kept_path.startswith(wanted_path if wanted_path.endswith("/") else wanted_path + "/")


def _envoy_lb_policy(raw: dict) -> str:
    """The name of a cluster's ``lb_policy``; ProtoJSON also accepts the enum number (cluster.proto LbPolicy)."""
    policy = raw.get("lb_policy", "ROUND_ROBIN")
    if isinstance(policy, int):
        return "" if isinstance(policy, bool) else _ENVOY_LB_POLICY_NUMBERS.get(policy, "")
    return str(policy).upper()


def _locality_weighted_targets(targets: list[Target], localities: list[str], weights: dict[str, int],
                               unweighted_hosts: bool) -> list[Target]:
    """Fold Envoy locality-weighted balancing into flat target weights.

    With ``common_lb_config.locality_weighted_lb_config`` Envoy first picks a locality in proportion to its weight
    (a locality without one gets no load while another has weight), then a host inside it by host weight
    (``locality_wrr.cc``, ``load_balancer_impl.cc`` ``hostSourceToUse``; RANDOM picks hosts inside the locality
    uniformly). An endpoint's share is therefore ``locality_weight / sum(locality weights) * host_weight /
    sum(host weights in its locality)``. Scaling every locality to the least common multiple of the per-locality
    host-weight sums keeps those shares exact in integers; the emitter fits oversized weights for Ferrum."""
    hosts = [(target, key, 1 if unweighted_hosts else target.weight)
             for target, key in zip(targets, localities) if weights.get(key)]
    sums: dict[str, int] = {}
    for _target, key, weight in hosts:
        sums[key] = sums.get(key, 0) + weight
    common = math.lcm(*sums.values())
    return [Target(target.host, target.port, weights[key] * weight * (common // sums[key]))
            for target, key, weight in hosts]


# core.v3.HealthStatus by enum name and number; UNKNOWN and HEALTHY endpoints are load-balanced normally.
_ENVOY_HEALTH_STATUS = {0: "UNKNOWN", 1: "HEALTHY", 2: "UNHEALTHY", 3: "DRAINING", 4: "TIMEOUT", 5: "DEGRADED"}
_ENVOY_HEALTH_CLASS = {"UNKNOWN": "healthy", "HEALTHY": "healthy", "UNHEALTHY": "unhealthy", "TIMEOUT": "unhealthy",
                       "DRAINING": "draining", "DEGRADED": "degraded"}


def _envoy_health_status(value: Any) -> str | None:
    """Return the ``core.v3.HealthStatus`` name of an LbEndpoint ``health_status`` (absent means UNKNOWN)."""
    if value is None:
        return "UNKNOWN"
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return _ENVOY_HEALTH_STATUS.get(value)
    if isinstance(value, str) and value in _ENVOY_HEALTH_CLASS:
        return value
    return None


def _envoy_thread_aware(raw: dict) -> bool:
    """Whether the cluster's policy is one of Envoy's hash-table balancers (RING_HASH, MAGLEV). A typed
    ``load_balancing_policy`` takes precedence over ``lb_policy`` in Envoy and is not read here, so it counts as no."""
    return not raw.get("load_balancing_policy") \
        and _envoy_lb_policy(raw) in ("RING_HASH", "MAGLEV")


def _envoy_distribute_load(availability: list[int], total_load: int, normalized: int) -> tuple[list[int], int, int]:
    """Envoy ``distributeLoad``: per-priority load, the first available priority (-1: none) and the load left."""
    loads: list[int] = []
    first = -1
    for index, available in enumerate(availability):
        if first < 0 and available > 0:
            first = index
        load = min(total_load, available * 100 // normalized)
        loads.append(load)
        total_load -= load
    return loads, first, total_load


def _envoy_panic_threshold(value: Any) -> int | None:
    """Read ``common_lb_config.healthy_panic_threshold`` (a ``type.v3.Percent``) as Envoy's rounded integer percent,
    default 50; ``None`` when unreadable."""
    if value is None:
        return 50
    raw = value.get("value", 0.0) if isinstance(value, dict) and set(value) <= {"value"} else None
    if isinstance(raw, str) and re.fullmatch(r"[0-9]+(\.[0-9]+)?", raw):  # ProtoJSON also accepts numbers as strings
        raw = float(raw)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not 0.0 <= raw <= 100.0:
        return None
    return int(raw + 0.5)


def _envoy_panic_rule(raw: dict) -> PanicRule:
    """When a cluster whose endpoints all have priority 0 balances over all of them, the ejected ones included."""
    assignment, common = mapping(raw.get("load_assignment")), mapping(raw.get("common_lb_config"))
    policy = mapping(assignment.get("policy"))
    threshold = _envoy_panic_threshold(common.get("healthy_panic_threshold"))
    weights: tuple[int, ...] = ()
    if _proto_bool(policy.get("weighted_priority_health")) is True:
        weights = tuple(_proto_uint32(mapping(endpoint).get("load_balancing_weight")) or 1
                        for locality in seq(assignment.get("endpoints"))
                        for endpoint in seq(mapping(locality).get("lb_endpoints")))
    # A typed policy has the setting in its own locality_lb_config.
    localities = [common] + [
        mapping(mapping(mapping(mapping(entry).get("typed_extension_config")).get("typed_config")).get(
            "locality_lb_config")) for entry in seq(mapping(raw.get("load_balancing_policy")).get("policies"))]
    fails = any(_proto_bool(mapping(locality.get("zone_aware_lb_config")).get("fail_traffic_on_panic")) is True
                for locality in localities)
    return PanicRule(50 if threshold is None else threshold,
                     _proto_uint32(policy.get("overprovisioning_factor")) or 140, weights, fails,
                     bool(raw.get("health_checks")))


def _envoy_fractional_percent(value: Any) -> float | None:
    if not isinstance(value, dict):
        return None
    if "numerator" not in value or value.get("numerator") is None:
        numerator = 0
    else:
        numerator = util.as_int(value.get("numerator"))
    if numerator is None or numerator < 0:
        return None
    raw_denom = value.get("denominator")
    if raw_denom is None:
        denom_max = 100
    elif isinstance(raw_denom, int) and not isinstance(raw_denom, bool):
        denom_max = _DENOMINATOR_ENUM.get(raw_denom)
    elif isinstance(raw_denom, str):
        denom_max = _DENOMINATOR_MAX.get(raw_denom.upper())
    else:
        denom_max = None
    if denom_max is None or numerator > denom_max:
        return None
    return (numerator * 100.0) / denom_max


# Default MIME types from Envoy compressor_filter.cc (defaultContentEncoding()) when content_type is unset/empty.
_ENVOY_DEFAULT_COMPRESSOR_CONTENT_TYPES = [
    "text/html",
    "text/plain",
    "text/css",
    "application/javascript",
    "application/x-javascript",
    "text/javascript",
    "text/x-javascript",
    "text/ecmascript",
    "text/js",
    "text/jscript",
    "text/x-js",
    "application/ecmascript",
    "application/x-json",
    "application/xml",
    "application/json",
    "image/svg+xml",
    "text/xml",
    "application/xhtml+xml",
    "application/grpc-web",
    "application/grpc-web+proto",
]


def _parse_envoy_compressor(typed: dict) -> tuple[str, Any]:
    unknown_root = [str(k) for k in typed
                    if k not in ("@type", "compressor_library", "response_direction_config",
                                 "request_direction_config", "choose_first")]
    if unknown_root:
        return "refuse", f"unsupported compressor field(s): {', '.join(sorted(unknown_root)[:4])}"
    lib = mapping(typed.get("compressor_library"))
    lib_type = str(mapping(lib.get("typed_config")).get("@type", "")).lower()
    lib_text = lib_type if lib_type else str(lib.get("name", "")).lower()
    algo = None
    for token, name in (("gzip", "gzip"), ("brotli", "br"), ("zstd", "zstd")):
        if token in lib_text:
            algo = name
            break
    if algo is None:
        return "refuse", "unknown or missing compressor_library"
    # Envoy request_direction_config compresses outbound requests (NOT decompression); Ferrum has no equivalent.
    raw_req = typed.get("request_direction_config")
    if raw_req is not None:
        if not isinstance(raw_req, dict):
            return "refuse", "request_direction_config is malformed"
        req_common = mapping(raw_req.get("common_config"))
        req_enabled = req_common.get("enabled")
        explicitly_off = (isinstance(req_enabled, dict) and not req_enabled.get("runtime_key")
                          and _proto_bool(req_enabled.get("default_value")) is False)
        if not explicitly_off:
            return "refuse", "request_direction_config (outbound request compression) has no Ferrum equivalent"
    resp = mapping(typed.get("response_direction_config"))
    unknown_resp = [str(k) for k in resp if k not in ("common_config", "remove_accept_encoding_header")]
    if unknown_resp:
        return "refuse", f"unsupported response_direction_config field(s): {', '.join(sorted(unknown_resp)[:4])}"
    common = mapping(resp.get("common_config"))
    unknown_common = [str(k) for k in common if k not in ("enabled", "min_content_length", "content_type")]
    if unknown_common:
        return "refuse", f"unsupported compressor common_config field(s): {', '.join(sorted(unknown_common)[:4])}"
    resp_enabled = common.get("enabled")
    if resp_enabled is not None:
        if not isinstance(resp_enabled, dict) or resp_enabled.get("runtime_key"):
            return "refuse", "response_direction_config.common_config.enabled with runtime_key is not supported"
        default_enabled = _proto_bool(resp_enabled.get("default_value"))
        if resp_enabled.get("default_value") is not None and default_enabled is None:
            return "refuse", "response_direction_config.common_config.enabled.default_value is invalid"
        if default_enabled is False:
            return "disabled", None
    raw_min = common.get("min_content_length")
    if raw_min is None:
        # Envoy CommonDirectionConfig resolves omitted or 0 min_content_length to 30 bytes (Ferrum defaults to 256).
        min_len: int | None = 30
    else:
        min_len = _proto_uint32(raw_min)
        if min_len is None:
            return "refuse", "response_direction_config.common_config.min_content_length is invalid"
        if min_len == 0:
            min_len = 30
    raw_types = common.get("content_type")
    content_types = str_list(raw_types) if raw_types is not None else None
    if raw_types is not None and content_types is None:
        return "refuse", "response_direction_config.common_config.content_type is invalid"
    dropped_wild = False
    if not content_types:
        # Protobuf repeated content_type defaults (when omitted or empty) to Envoy's defaultContentEncoding() list
        # rather than inheriting Ferrum's smaller default MIME allow-list.
        content_types = list(_ENVOY_DEFAULT_COMPRESSOR_CONTENT_TYPES)
    else:
        # Envoy matches content_type literally; entries containing '*' never match real responses in Envoy,
        # whereas Ferrum treats 'type/*' as a range. Drop wildcard entries and omit if none remain.
        exact_types = [ct for ct in content_types if "*" not in ct]
        dropped_wild = len(exact_types) != len(content_types)
        if not exact_types:
            return "refuse", ("content_type contains only wildcard entries (literal in Envoy, which still compresses "
                              "responses without Content-Type and can strip Accept-Encoding)")
        content_types = exact_types
    remove_ae = resp.get("remove_accept_encoding_header")
    if remove_ae is None:
        # Envoy ResponseDirectionConfig defaults remove_accept_encoding_header to false (Ferrum defaults to true).
        remove_ae = False
    elif not isinstance(remove_ae, bool):
        return "refuse", "remove_accept_encoding_header must be a boolean"
    raw_choose_first = typed.get("choose_first")
    if raw_choose_first is not None and not isinstance(raw_choose_first, bool):
        return "refuse", "choose_first must be a boolean"
    cfg, err = compression_config([algo], min_content_length=min_len, content_types=content_types,
                                  allow_ranges=False, remove_accept_encoding=remove_ae)
    return ("plugin", (cfg, dropped_wild)) if cfg is not None else ("refuse", err)


def _parse_envoy_fault(typed: dict, *, has_runtime: bool = False) -> tuple[str, Any]:
    if has_runtime:
        return "refuse", ("fault filter is runtime-backed when Envoy layered_runtime/runtime is configured and "
                          "cannot be proven static")
    unknown_root = [str(k) for k in typed if k not in ("@type", "delay", "abort", "headers")]
    if unknown_root:
        return "refuse", f"unsupported fault field(s): {', '.join(sorted(unknown_root)[:4])}"
    delay_cfg: dict[str, Any] | None = None
    abort_cfg: dict[str, Any] | None = None
    raw_delay = typed.get("delay")
    if raw_delay is not None:
        if not isinstance(raw_delay, dict):
            return "refuse", "delay must be a mapping"
        unknown_d = [str(k) for k in raw_delay if k not in ("fixed_delay", "percentage")]
        if unknown_d:
            return "refuse", f"unsupported fault delay field(s): {', '.join(sorted(unknown_d)[:4])}"
        duration_ms = util.proto_duration_ms(raw_delay.get("fixed_delay"))
        if duration_ms is None:
            return "refuse", "delay.fixed_delay is missing or invalid"
        pct = _envoy_fractional_percent(raw_delay.get("percentage")) if raw_delay.get("percentage") is not None else 0.0
        if pct is None:
            return "refuse", "delay.percentage is invalid"
        if pct > 0.0:
            delay_cfg = {"duration_ms": duration_ms, "percentage": pct}
    raw_abort = typed.get("abort")
    if raw_abort is not None:
        if not isinstance(raw_abort, dict):
            return "refuse", "abort must be a mapping"
        unknown_a = [str(k) for k in raw_abort if k not in ("http_status", "grpc_status", "percentage")]
        if unknown_a:
            return "refuse", f"unsupported fault abort field(s): {', '.join(sorted(unknown_a)[:4])}"
        http_raw = raw_abort.get("http_status")
        grpc_raw = raw_abort.get("grpc_status")
        if http_raw is not None and grpc_raw is not None:
            return "refuse", "abort cannot set both http_status and grpc_status"
        http_status = util.as_int(http_raw) if http_raw is not None else None
        grpc_status = util.as_int(grpc_raw) if grpc_raw is not None else None
        if grpc_raw is not None and grpc_status is None:
            return "refuse", "abort.grpc_status is invalid"
        if http_raw is not None and http_status is None:
            return "refuse", "abort.http_status is invalid"
        if http_status is None and grpc_status is not None:
            # Envoy fault_filter.cc responds with HTTP 200 for gRPC-status aborts; Ferrum uses status_code directly.
            http_status = 200
        if http_status is None:
            return "refuse", "abort.http_status is missing or invalid"
        pct = _envoy_fractional_percent(raw_abort.get("percentage")) if raw_abort.get("percentage") is not None else 0.0
        if pct is None:
            return "refuse", "abort.percentage is invalid"
        if pct > 0.0:
            abort_cfg = {"status_code": http_status, "percentage": pct, "body": "fault filter abort"}
            if grpc_status is not None:
                abort_cfg["grpc_status"] = grpc_status
    if delay_cfg is None and abort_cfg is None:
        return "omit", None
    raw_headers = typed.get("headers")
    if raw_headers is not None:
        if not isinstance(raw_headers, list):
            return "refuse", "fault headers matcher must be a list"
        if raw_headers:
            return "refuse", ("fault headers matchers are not migrated (Envoy compares comma-joined header values "
                              "whereas Ferrum matches any individual header line)")
    cfg, err = fault_injection_config(abort=abort_cfg, delay=delay_cfg)
    return ("plugin", cfg) if cfg is not None else ("refuse", err)


def translate(text: str, fmt: str, ctx: SourceContext) -> Plan:
    documents = load_structured(text, fmt, ctx.limits, allow_multi=False)
    if not documents or not isinstance(documents[0], dict):
        raise InputError("Envoy bootstrap must be a mapping at the top level")
    return _Envoy(_normalize_envoy_proto(documents[0]), ctx).run()
