"""Kong and Istio object fields whose effect the translators keep or report themselves; any other set field is reported.

Kong and Istio gain fields with every release, and a field that is left out without a word can decide what clients or
backends see. Each table therefore lists the known fields, and the report names every other one that is set. The
Traefik translator builds its tables from the field names it already holds.

Kong: ``kong/db/schema/entities`` and the ``schema.lua`` of each plugin. Istio: ``networking/v1`` in ``istio/api``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from ..report import Report
from .envoy_fields import field_names


def _names(*groups: str) -> frozenset[str]:
    return frozenset(name for group in groups for name in group.split())


def report_omitted_fields(report: Report, platform: str, ref: str, label: str, names: Iterable[str]) -> None:
    """One warning that names the set fields of an object whose effect is lost. Never pass values."""
    names = list(names)
    if names:
        report.warning(f"{platform}-fields-omitted", ref,
                       f"{label} field(s) {field_names(names)} are not migrated: Ferrum keeps its own behaviour there.",
                       "Check whether a client or backend depends on them.")


@dataclass(frozen=True)
class ObjectFields:
    """The fields of one source object.

    ``known``: mapped, refused or reported by the translator itself, or without effect on what clients and backends
    see (names, tags, timestamps, tuning), or only used by a setting that is reported.
    ``defaults``: fields that are not carried over, with the source's default. A dump writes defaults out, so such a
    field is reported only when it has another value. Of any other field only ``null``, ``""`` and ``[]`` count as unset,
    because its default is not known.
    """

    label: str
    known: frozenset[str]
    defaults: Mapping[str, Any] = field(default_factory=dict)

    def omitted(self, item: dict) -> list[str]:
        """Set fields of ``item`` that are not migrated. Names with a leading ``_`` are annotations of tools."""
        return sorted(str(key) for key, value in item.items()
                      if key not in self.known and not str(key).startswith("_") and self._changes(key, value))

    def _changes(self, key: Any, value: Any) -> bool:
        if key in self.defaults:
            return value is not None and value != self.defaults[key]
        return value is not None and value != "" and value != []


# ---------------------------------------------------------------------- Kong

_KONG_ENTITY = "id name tags created_at updated_at"

KONG_SERVICE = ObjectFields(
    "service",
    _names(_KONG_ENTITY, "url protocol host port path retries connect_timeout read_timeout write_timeout",
           "client_certificate tls_verify tls_verify_depth ca_certificates enabled routes plugins filter_chains"),
)
# priority belongs to expression routes, which are refused. Ferrum streams a response that no plugin has to read, so
# response_buffering only changes memory use in the gateway.
KONG_ROUTE = ObjectFields(
    "route",
    _names(_KONG_ENTITY, "protocols methods hosts paths headers snis sources destinations expression priority",
           "regex_priority strip_path path_handling preserve_host request_buffering response_buffering",
           "https_redirect_status_code service plugins filter_chains"),
)
# The hash_*_arg, hash_*_capture, hash_fallback_header and sticky_sessions_* fields only act with a hash_on,
# hash_fallback or algorithm value that is reported.
KONG_UPSTREAM = ObjectFields(
    "upstream",
    _names(_KONG_ENTITY, "targets algorithm slots healthchecks host_header hash_on hash_on_header hash_on_cookie",
           "hash_on_cookie_path hash_on_query_arg hash_on_uri_capture hash_fallback hash_fallback_header",
           "hash_fallback_query_arg hash_fallback_uri_capture sticky_sessions_cookie sticky_sessions_cookie_path"),
    {"use_srv_name": False},
)
KONG_HEALTHCHECKS = ObjectFields("upstream healthchecks", _names("active passive threshold"))
KONG_ACTIVE_CHECK = ObjectFields(
    "upstream healthchecks.active", _names("type timeout concurrency http_path healthy unhealthy"),
    {"https_verify_certificate": True},
)
KONG_PLUGIN = ObjectFields(
    "plugin",
    _names(_KONG_ENTITY, "instance_name config enabled protocols ordering partials service route consumer",
           "consumer_group run_on"),
)
#: ``config`` of each migrated plugin.
KONG_PLUGIN_CONFIGS = {name: ObjectFields(f"{name} config", known, defaults) for name, known, defaults in (
    ("key-auth", _names("key_names key_in_header key_in_query key_in_body hide_credentials anonymous"),
     {"run_on_preflight": True}),
    ("basic-auth", _names("hide_credentials anonymous brute_force_protection"), {"realm": "service"}),
    ("jwt", _names("uri_param_names cookie_names header_names key_claim_name secret_is_base64 claims_to_verify",
                   "maximum_expiration anonymous"), {"run_on_preflight": True}),
    ("acl", _names("allow deny whitelist blacklist hide_groups_header include_consumer_groups"),
     {"always_use_authenticated_groups": False}),
    # header_name and path only act with a limit_by that is refused; redis, sync_rate and fault_tolerant only with a
    # policy that is reported.
    ("rate-limiting", _names("second minute hour day month year limit_by header_name path policy hide_client_headers",
                             "fault_tolerant sync_rate redis redis_host redis_port redis_username redis_password",
                             "redis_timeout redis_database redis_ssl redis_ssl_verify redis_server_name"),
     {"error_code": 429, "error_message": "API rate limit exceeded"}),
    ("cors", _names("origins methods headers exposed_headers credentials max_age preflight_continue private_network"),
     {"allow_origin_absent": True}),
    ("ip-restriction", _names("allow deny whitelist blacklist"), {"status": 403}),
    ("request-size-limiting", _names("allowed_payload_size size_unit require_content_length"), {}),
    ("request-transformer", _names("http_method remove rename replace add append"), {}),
    ("response-transformer", _names("remove rename replace add append"), {}),
    ("request-termination", _names("status_code message content_type body trigger echo"), {}),
    ("redirect", _names("status_code location keep_incoming_path"), {}),
    ("correlation-id", _names("header_name generator echo_downstream"), {}),
)}

# --------------------------------------------------------------------- Istio

# tunnel only applies to TCP and TLS routes, which are not migrated.
ISTIO_TRAFFIC_POLICY = ObjectFields(
    "trafficPolicy",
    _names("loadBalancer connectionPool outlierDetection tls portLevelSettings proxyProtocol retryBudget tunnel"),
)
# Ferrum has no locality load balancing for these upstreams either, so switching it off loses nothing.
ISTIO_LOAD_BALANCER = ObjectFields(
    "trafficPolicy.loadBalancer", _names("simple consistentHash"), {"localityLbSetting": {"enabled": False}},
)
ISTIO_CONSISTENT_HASH = ObjectFields(
    "trafficPolicy.loadBalancer.consistentHash",
    _names("httpHeaderName httpCookie useSourceIp httpQueryParameterName"),
)
ISTIO_HASH_COOKIE = ObjectFields("trafficPolicy.loadBalancer.consistentHash.httpCookie",
                                 _names("name path ttl attributes"))
ISTIO_HASH_COOKIE_ATTRIBUTE = ObjectFields("trafficPolicy.loadBalancer.consistentHash.httpCookie.attributes",
                                           _names("name value"))
# A match with a field that is not listed is refused, not only reported: the field narrows the requests of the route.
ISTIO_MATCH = ObjectFields(
    "match", _names("name uri scheme method authority headers port sourceLabels gateways queryParams ignoreUriCase",
                    "withoutHeaders sourceNamespace statPrefix"),
)
#: The type of each of these fields but ``port``, which may be a number in text.
ISTIO_MATCH_TYPES = {"uri": dict, "scheme": dict, "method": dict, "authority": dict, "headers": dict,
                     "queryParams": dict, "withoutHeaders": dict, "sourceLabels": dict, "sourceNamespace": str,
                     "ignoreUriCase": bool}
# Ferrum also moves to another target for each attempt.
ISTIO_RETRIES = ObjectFields(
    "retries", _names("attempts retryOn perTryTimeout backoff"),
    {"retryIgnorePreviousHosts": True, "retryRemoteLocalities": False},
)
