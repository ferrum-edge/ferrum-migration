"""Envoy v3 message fields, per message: which ones the translator reads and which are safe to leave out.

Envoy gains fields with every release, and a field that is left out can decide which requests a route serves or what
its backend receives. Each table therefore lists every field that may appear. A field that is set and not listed is
unsupported: the caller refuses the listener, routes or cluster it belongs to and names the field.

Field names and meanings: ``api/envoy/config/{listener,route,cluster,core}/v3`` and the HTTP connection manager,
router and upstream HTTP extension protos, after ``_normalize_envoy_proto`` turned them into snake_case.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..redact import safe_label

MAX_REFUSED_NAMES = 6


def _names(*groups: str) -> frozenset[str]:
    return frozenset(name for group in groups for name in group.split())


def field_names(names: list[str], limit: int | None = None) -> str:
    """Field names for a message: labels only, never values.

    A message about something that is migrated without these fields names all of them. A refusal can repeat for many
    routes and passes ``limit``.
    """
    shown = ", ".join(safe_label(name, 60) for name in names[:limit])
    return shown if limit is None or len(names) <= limit else f"{shown} and {len(names) - limit} more"


@dataclass(frozen=True)
class MessageFields:
    """The known fields of one Envoy message.

    ``read``: mapped, refused or reported by the translator itself.
    ``inert``: no effect on which requests are served or on what the backend receives (names, statistics, logs,
    buffers, socket tuning), or Ferrum is at least as strict without it.
    ``omitted``: known to change behaviour Ferrum does not reproduce, without opening a route or passing more to the
    backend; reported as a warning when it is set.
    """

    label: str
    read: frozenset[str] = field(default_factory=frozenset)
    inert: frozenset[str] = field(default_factory=frozenset)
    omitted: frozenset[str] = field(default_factory=frozenset)

    def unsupported(self, message: dict) -> list[str]:
        """Set fields that no group lists. ``null``, ``""`` and ``[]`` leave a protobuf field unset; ``{}`` does not."""
        known = self.read | self.inert | self.omitted
        return sorted(str(key) for key, value in message.items()
                      if key not in known and not str(key).startswith("@") and present(value))

    def dropped(self, message: dict) -> list[str]:
        """``omitted`` fields the message sets to something other than their protobuf default."""
        return sorted(key for key in self.omitted if message.get(key) not in (None, "", [], {}, False, 0))


def present(value: Any) -> bool:
    """Whether a field is set. ``{}`` and ``false`` are values; ``null``, ``""`` and ``[]`` are not."""
    return value is not None and value != "" and value != []


#: A filter, transport socket or listener filter entry. The v2 ``config`` (an untyped Struct) is not read.
EXTENSION = MessageFields("extension", read=_names("name typed_config"))
HTTP_FILTER = MessageFields("HTTP filter", read=_names("name typed_config config_discovery disabled"),
                            inert=_names("is_optional"))
LISTENER_FILTER = MessageFields("listener filter", read=_names("name typed_config config_discovery filter_disabled"))

LISTENER = MessageFields(
    "listener",
    read=_names("name address filter_chains listener_filters use_original_dst bind_to_port socket_options"),
    inert=_names(
        "stat_prefix stats_matcher metadata access_log drain_type traffic_direction",
        "per_connection_buffer_limit_bytes per_connection_buffer_high_watermark_timeout listener_filters_timeout",
        "continue_on_listener_filters_timeout tcp_fast_open_queue_length connection_balance_config reuse_port",
        "enable_reuse_port tcp_backlog_size max_connections_to_accept_per_socket_event enable_mptcp",
        "ignore_global_conn_limit bypass_overload_manager tcp_keepalive"),
    omitted=_names("additional_addresses transparent freebind"),
)
# network_namespace_filepath is left out on purpose: it binds or connects in another network namespace.
SOCKET_ADDRESS = MessageFields("socket_address", read=_names("address port_value protocol"),
                               inert=_names("resolver_name ipv4_compat"))
FILTER_CHAIN = MessageFields(
    "filter chain",
    read=_names("filter_chain_match filters transport_socket use_proxy_proto"),
    inert=_names("name metadata transport_socket_connect_timeout"),
)
HCM = MessageFields(
    "HTTP connection manager",
    read=_names(
        "rds scoped_routes route_config http_filters use_remote_address xff_num_trusted_hops",
        "original_ip_detection_extensions add_user_agent internal_address_config forward_client_cert_details",
        "forward_client_cert_matcher set_current_client_cert_details local_reply_config upgrade_configs",
        "generate_request_id preserve_external_request_id",
        "common_http_protocol_options http_protocol_options"),
    # normalize_path, merge_slashes and path_with_escaped_slashes_action: Ferrum rejects dot segments, empty segments
    # and encoded separators outright (ferrum-edge docs/request_path_canonicalization.md), which the emitter reports for
    # every source. Host matching ignores the port and a trailing dot in Ferrum (docs/routing.md).
    inert=_names(
        "codec_type stat_prefix tracing access_log access_log_flush_interval flush_access_log_on_new_request",
        "access_log_options normalize_path merge_slashes path_with_escaped_slashes_action strip_trailing_host_dot",
        "strip_matching_host_port strip_any_host_port proxy_100_continue stream_error_on_invalid_http_message",
        "represent_ipv4_remote_address_as_ipv4_mapped_ipv6 http2_protocol_options http3_protocol_options",
        "http1_safe_max_connection_duration drain_timeout drain_timeout_jitter delayed_close_timeout",
        "stream_flush_timeout append_local_overload add_proxy_protocol_connection_state",
        "record_route_resolution_stats"),
    omitted=_names(
        "server_name server_header_transformation scheme_header_transformation max_request_headers_kb",
        "stream_idle_timeout request_timeout request_headers_timeout skip_xff_append via",
        "always_set_request_id_in_response request_id_extension proxy_status_config",
        "append_x_forwarded_port forward_proto_config"),
)
COMMON_HTTP_OPTIONS = MessageFields(
    "common_http_protocol_options",
    read=_names("headers_with_underscores_action"),
    inert=_names("max_connection_duration max_connection_duration_jitter max_requests_per_connection",
                 "max_response_headers_kb"),
    omitted=_names("idle_timeout max_headers_count max_stream_duration"),
)
# ignore_http_11_upgrade is left out on purpose: it changes which upgrade requests the routes serve.
HTTP1_OPTIONS = MessageFields(
    "http_protocol_options",
    inert=_names(
        "allow_absolute_url accept_http_10 default_host_for_http_10 header_key_format enable_trailers",
        "allow_chunked_length override_stream_error_on_invalid_http_message send_fully_qualified_url",
        "use_balsa_parser allow_custom_methods reject_obsolete_line_folding"),
)
UPGRADE = MessageFields("upgrade_configs entry", read=_names("upgrade_type enabled filters connect_config"))
ROUTER = MessageFields(
    "router HTTP filter",
    read=_names("upstream_http_filters"),
    inert=_names(
        "dynamic_stats start_child_span upstream_log upstream_log_options suppress_envoy_headers",
        "strict_check_headers respect_expected_rq_timeout suppress_grpc_request_failure_code_stats",
        "reject_connect_request_early_data"),
)
ROUTE_CONFIGURATION = MessageFields(
    "route configuration",
    # cluster_specifier_plugins only defines plugins; a route that uses one has no static cluster and is refused.
    read=_names(
        "virtual_hosts internal_only_headers response_headers_to_add response_headers_to_remove",
        "request_headers_to_add request_headers_to_remove most_specific_header_mutations_wins",
        "request_mirror_policies typed_per_filter_config per_filter_config cluster_specifier_plugins"),
    inert=_names("name validate_clusters max_direct_response_body_size_bytes metadata ignore_port_in_host_matching"),
)
VIRTUAL_HOST = MessageFields(
    "virtual host",
    read=_names(
        "name domains routes require_tls request_headers_to_add request_headers_to_remove response_headers_to_add",
        "response_headers_to_remove cors typed_per_filter_config per_filter_config retry_policy",
        "request_mirror_policies"),
    # rate_limits only feeds the rate limit HTTP filter, which refuses the routes.
    inert=_names("virtual_clusters rate_limits metadata per_request_buffer_limit_bytes request_body_buffer_limit"),
    omitted=_names("include_request_attempt_count include_attempt_count_in_response retry_policy_typed_config",
                   "hedge_policy include_is_timeout_retry_header"),
)
ROUTE = MessageFields(
    "route",
    read=_names(
        "name match route redirect direct_response filter_action non_forwarding_action typed_per_filter_config",
        "per_filter_config request_headers_to_add request_headers_to_remove response_headers_to_add",
        "response_headers_to_remove"),
    inert=_names("metadata decorator tracing stat_prefix per_request_buffer_limit_bytes request_body_buffer_limit"),
)
ROUTE_MATCH = MessageFields(
    "route match",
    read=_names(
        "prefix path safe_regex path_separated_prefix connect_matcher path_match_policy case_sensitive headers",
        "query_parameters cookies grpc runtime_fraction tls_context dynamic_metadata filter_state cel_expr"),
)
DIRECT_RESPONSE = MessageFields("direct_response", read=_names("status body"))
DIRECT_RESPONSE_BODY = MessageFields("direct_response body", read=_names("inline_string inline_bytes filename"))
REDIRECT = MessageFields(
    "redirect",
    read=_names("https_redirect scheme_redirect host_redirect port_redirect path_redirect response_code strip_query"),
)
ROUTE_ACTION = MessageFields(
    "route action",
    # metadata_match only selects endpoints in a cluster with lb_subset_config or a subset load-balancing policy,
    # and those clusters are refused.
    read=_names(
        "cluster cluster_header weighted_clusters cluster_specifier_plugin inline_cluster_specifier_plugin",
        "hash_policy prefix_rewrite regex_rewrite path_rewrite_policy auto_host_rewrite host_rewrite_literal",
        "host_rewrite_header host_rewrite_path_regex timeout retry_policy request_mirror_policies cors",
        "upgrade_configs metadata_match"),
    inert=_names("cluster_not_found_response_code append_x_forwarded_host priority early_data_policy rate_limits",
                 "include_vh_rate_limits flush_timeout"),
    omitted=_names(
        "idle_timeout max_stream_duration max_grpc_timeout grpc_timeout_offset internal_redirect_policy",
        "internal_redirect_action max_internal_redirects hedge_policy retry_policy_typed_config"),
)
HASH_POLICY = MessageFields(
    "hash_policy", read=_names("header cookie connection_properties query_parameter filter_state terminal"))
HASH_POLICY_HEADER = MessageFields("hash_policy header", read=_names("header_name"), omitted=_names("regex_rewrite"))
HASH_POLICY_COOKIE = MessageFields("hash_policy cookie", read=_names("name ttl path attributes"))
HASH_POLICY_COOKIE_ATTRIBUTE = MessageFields("hash_policy cookie attributes entry", read=_names("name value"))
HASH_POLICY_CONNECTION = MessageFields("hash_policy connection_properties", read=_names("source_ip"))
HASH_POLICY_QUERY_PARAMETER = MessageFields("hash_policy query_parameter", read=_names("name"))
HASH_POLICY_FILTER_STATE = MessageFields("hash_policy filter_state", read=_names("key"))
WEIGHTED_CLUSTERS = MessageFields(
    "weighted_clusters",
    read=_names("clusters runtime_key_prefix"),
    inert=_names("total_weight"),
    omitted=_names("use_hash_policy"),
)
CLUSTER_WEIGHT = MessageFields(
    "weighted_clusters entry",
    read=_names(
        "name cluster_header weight metadata_match request_headers_to_add request_headers_to_remove",
        "response_headers_to_add response_headers_to_remove typed_per_filter_config per_filter_config",
        "host_rewrite_literal"),
)
CLUSTER = MessageFields(
    "cluster",
    read=_names(
        "name type cluster_type connect_timeout lb_policy load_balancing_policy load_assignment hosts health_checks",
        "circuit_breakers outlier_detection common_lb_config transport_socket transport_socket_matches",
        "typed_extension_protocol_options upstream_http_protocol_options"),
    inert=_names(
        "alt_stat_name stats_matcher metadata per_connection_buffer_limit_bytes",
        "per_connection_buffer_high_watermark_timeout max_requests_per_connection dns_refresh_rate dns_jitter",
        "dns_failure_refresh_rate respect_dns_ttl wait_for_warm_on_init cleanup_interval upstream_connection_options",
        "close_connections_on_host_health_failure ignore_health_on_host_removal track_timeout_budgets",
        "track_cluster_stats preconnect_policy connection_pool_per_downstream_connection queuing_policies lrs_server",
        "lrs_report_endpoint_metrics eds_cluster_config original_dst_lb_config"),
    omitted=_names(
        "dns_lookup_family dns_resolvers use_tcp_for_dns_lookups dns_resolution_config typed_dns_resolver_config",
        "upstream_bind_config common_http_protocol_options http_protocol_options",
        "http2_protocol_options protocol_selection ring_hash_lb_config maglev_lb_config least_request_lb_config",
        "round_robin_lb_config"),
)
CIRCUIT_BREAKERS = MessageFields("circuit_breakers", read=_names("thresholds per_host_thresholds"))
CIRCUIT_BREAKER_THRESHOLDS = MessageFields(
    "circuit_breakers thresholds entry",
    read=_names("priority max_connections max_pending_requests max_requests max_retries retry_budget",
                "max_connection_pools"),
    inert=_names("track_remaining"),
)
# A health check only decides which endpoints stay in rotation, so no field refuses the cluster. ``omitted`` fields
# change how or when a probe is sent (a warning names them). A field that no group lists can decide what counts as
# healthy, such as another port or an expected reply, and is an error.
HEALTH_CHECK = MessageFields(
    "health_checks",
    read=_names("timeout interval healthy_threshold unhealthy_threshold reuse_connection http_health_check",
                "tcp_health_check grpc_health_check"),
    inert=_names("event_log_path event_logger event_service always_log_health_check_failures",
                 "always_log_health_check_success"),
    omitted=_names("initial_jitter interval_jitter interval_jitter_percent no_traffic_interval",
                   "no_traffic_healthy_interval unhealthy_interval unhealthy_edge_interval healthy_edge_interval",
                   "tls_options"),
)
HEALTH_CHECK_HTTP = MessageFields(
    "http_health_check", read=_names("path expected_statuses"), inert=_names("response_buffer_size"),
    omitted=_names("host method send request_headers_to_add request_headers_to_remove retriable_statuses",
                   "codec_client_type"))
HEALTH_CHECK_STATUSES = MessageFields("expected_statuses entry", read=_names("start end"))
# Envoy sends nothing unless it also expects a reply (tcp_health_checker_impl.cc).
HEALTH_CHECK_TCP = MessageFields("tcp_health_check", inert=_names("send"), omitted=_names("proxy_protocol_config"))
HEALTH_CHECK_GRPC = MessageFields("grpc_health_check", read=_names("service_name"),
                                  omitted=_names("authority initial_metadata"))
HEALTH_CHECK_CONFIG = MessageFields("endpoint health_check_config",
                                    omitted=_names("hostname disable_active_health_check"))
COMMON_LB_CONFIG = MessageFields(
    "common_lb_config",
    read=_names("healthy_panic_threshold locality_weighted_lb_config zone_aware_lb_config"),
    # override_host_status only matters to filters that pick the host, and those are refused.
    inert=_names("update_merge_window close_connections_on_host_set_change override_host_status"),
    omitted=_names("consistent_hashing_lb_config ignore_new_hosts_until_first_hc"),
)
COMMON_LB_PANIC_THRESHOLD = MessageFields("common_lb_config healthy_panic_threshold", read=_names("value"))
COMMON_LB_LOCALITY_WEIGHTED = MessageFields("common_lb_config locality_weighted_lb_config")
COMMON_LB_ZONE_AWARE = MessageFields(
    "common_lb_config zone_aware_lb_config",
    read=_names("fail_traffic_on_panic"),
    omitted=_names("routing_enabled min_cluster_size force_locality_direct_routing"),
)
# named_endpoints, endpoint_name, load_balancer_endpoints and leds_cluster_locality_config supply endpoints the
# translator does not read.
LOAD_ASSIGNMENT = MessageFields("load_assignment", read=_names("cluster_name endpoints policy"))
LOAD_ASSIGNMENT_POLICY = MessageFields(
    "load_assignment policy",
    read=_names("overprovisioning_factor weighted_priority_health"),
    inert=_names("endpoint_stale_after"),  # only for assignments that a management server sends
    omitted=_names("drop_overloads"),  # a load limit, like circuit_breakers
)
LOCALITY_ENDPOINTS = MessageFields(
    "load_assignment endpoints entry",
    read=_names("locality lb_endpoints load_balancing_weight priority"),
    inert=_names("metadata proximity"),
)
LOCALITY = MessageFields("locality", read=_names("region zone sub_zone"))
LB_ENDPOINT = MessageFields("lb_endpoints entry", read=_names("endpoint health_status load_balancing_weight"),
                            inert=_names("metadata"))
ENDPOINT = MessageFields("endpoint", read=_names("address health_check_config"),
                         inert=_names("observability_name"),
                         omitted=_names("hostname additional_addresses"))
#: ``envoy.extensions.upstreams.http.v3.HttpProtocolOptions`` in a cluster's typed_extension_protocol_options.
UPSTREAM_HTTP_OPTIONS = MessageFields(
    "upstream HttpProtocolOptions",
    read=_names("http_filters upstream_http_protocol_options"),
    inert=_names("outlier_detection"),
    omitted=_names("common_http_protocol_options explicit_http_config use_downstream_protocol_config auto_config"),
)
#: ``upstream_http_protocol_options`` of a cluster or of its HttpProtocolOptions.
UPSTREAM_AUTO_SNI = MessageFields("upstream_http_protocol_options", read=_names("auto_san_validation"),
                                  omitted=_names("auto_sni override_auto_sni_header"))
#: ``api/envoy/extensions/transport_sockets/tls/v3`` messages of a cluster's transport socket.
UPSTREAM_TLS = MessageFields(
    "UpstreamTlsContext",
    read=_names("common_tls_context sni enforce_rsa_key_usage auto_sni_san_validation max_session_keys"),
    omitted=_names("allow_renegotiation auto_host_sni"),
)
# custom_handshaker, custom_tls_certificate_selector and the certificate provider fields are left out on purpose: they
# decide which certificate Envoy presents or accepts.
UPSTREAM_COMMON_TLS = MessageFields(
    "upstream common_tls_context",
    read=_names(
        "tls_params tls_certificates tls_certificate_sds_secret_configs validation_context",
        "validation_context_sds_secret_config combined_validation_context alpn_protocols"),
    omitted=_names("key_log max_send_fragment certificate_compression"),
)
TLS_PARAMS = MessageFields("tls_params", read=_names("tls_minimum_protocol_version tls_maximum_protocol_version",
                                                     "cipher_suites ecdh_curves"))
# The other known fields of the validation context change which certificates Envoy accepts, unless they are at their
# default. Ferrum has no setting for them.
UPSTREAM_VALIDATION = MessageFields(
    "upstream validation_context",
    read=_names("trusted_ca match_subject_alt_names match_typed_subject_alt_names"))
UPSTREAM_VALIDATION_DEFAULTS = {
    "allow_expired_certificate": (False,), "only_verify_leaf_cert_crl": (False,),
    "require_signed_certificate_timestamp": (False, {"value": False}),
    "trust_chain_verification": ("VERIFY_TRUST_CHAIN", 0),
}
UPSTREAM_SAN = MessageFields("match_typed_subject_alt_names entry", read=_names("san_type matcher"))
# ocsp_staple and signed_certificate_timestamp only matter to a TLS server.
UPSTREAM_CERTIFICATE = MessageFields("upstream tls_certificates entry", read=_names("certificate_chain private_key"),
                                     inert=_names("watched_directory ocsp_staple signed_certificate_timestamp"))
DATA_SOURCE = MessageFields("DataSource", read=_names("filename inline_bytes inline_string environment_variable"),
                            inert=_names("watched_directory"))
