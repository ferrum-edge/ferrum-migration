"""Tyk API definition fields, per object: which ones the translator reads and which are safe to leave out.

Tyk gains fields with every release, and one that is left out can be an access control. Each table therefore lists every
field that may appear; a field that is set and not listed refuses the API and is named in the report.

Field names and meanings: ``apidef/api_definitions.go`` (classic) and ``apidef/oas`` (Tyk OAS) of Tyk Gateway 5.8 and
5.17.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from ..redact import safe_label

_MAX_NAMED_FIELDS = 6


def _names(*groups: str) -> frozenset[str]:
    return frozenset(name for group in groups for name in group.split())


def is_set(value: Any) -> bool:
    """Whether a value differs from Go's zero value; exports write every field, set or not."""
    if isinstance(value, dict):
        return any(is_set(item) for item in value.values())
    if isinstance(value, list):
        return bool(value)
    return value is not None and value != "" and value is not False and value != 0


def field_names(names: list[str]) -> str:
    """Field names for a message: labels only, never values, and at most a few of them."""
    shown = ", ".join(safe_label(name, 60) for name in names[:_MAX_NAMED_FIELDS])
    return shown if len(names) <= _MAX_NAMED_FIELDS else f"{shown} and {len(names) - _MAX_NAMED_FIELDS} more"


@dataclass(frozen=True)
class Fields:
    """The known fields of one object.

    ``read``: mapped, refused or reported by the translator itself.
    ``inert``: no effect on which requests are served or on what the backend receives (names, statistics, logs), or
    only used by a feature the translator refuses.
    ``omitted``: a feature Ferrum does not get, without opening a route; reported when it is set.
    """

    read: frozenset[str]
    inert: frozenset[str] = field(default_factory=frozenset)
    omitted: Mapping[str, str] = field(default_factory=dict)

    def unknown(self, item: dict, path: str) -> list[str]:
        known = self.read | self.inert | self.omitted.keys()
        return sorted(f"{path}{key}" for key, value in item.items() if key not in known and is_set(value))

    def dropped(self, item: dict) -> list[str]:
        return sorted(label for key, label in self.omitted.items() if is_set(item.get(key)))


#: tyk.conf settings Ferrum does not get. The file holds many more that say nothing about how requests are served, so
#: only these are reported.
GATEWAY_OMITTED = {
    "proxy_ssl_ciphers": "upstream TLS cipher suites", "proxy_ssl_min_version": "the lowest upstream TLS version",
    "proxy_ssl_max_version": "the highest upstream TLS version",
    "ssl_force_common_name_check": "the upstream common name check", "event_handlers": "event handlers",
    "error_overrides": "error overrides", "override_messages": "error overrides"}

# ------------------------------------------------------------------- classic

DEFINITION = Fields(
    read=_names(
        "name expiration listen_port protocol enable_proxy_protocol api_id org_id use_keyless use_oauth2 external_oauth",
        "use_openid auth auth_configs use_basic_auth basic_auth use_mutual_tls_auth upstream_certificates",
        "upstream_certificates_disabled pinned_public_keys certificate_pinning_disabled enable_jwt",
        "use_standard_auth use_go_plugin_auth enable_coprocess_auth custom_plugin_auth_enabled jwt_signing_method",
        "jwt_source jwt_jwks_uris jwt_identity_base_field jwt_client_base_field jwt_policy_field_name",
        "jwt_default_policies jwt_issued_at_validation_skew jwt_expires_at_validation_skew",
        "jwt_not_before_validation_skew scopes jwt_scope_to_policy_mapping enable_signature_checking request_signing",
        "definition version_data proxy disable_rate_limit disable_quota custom_middleware custom_middleware_bundle",
        "custom_middleware_bundle_disabled active internal enable_ip_whitelisting allowed_ips",
        "enable_ip_blacklisting blacklisted_ips ip_access_control_disabled response_processors CORS domain",
        "domain_disabled global_rate_limit strip_auth_data graphql tags tags_disabled is_oas upstream_auth",
        "json_rpc_version application_protocol mcp certificates cache_options uptime_tests slug jwt_skip_kid"),
    inert=_names(
        "id openid_options oauth_meta client_certificates hmac_allowed_clock_skew hmac_allowed_algorithms",
        "jwt_scope_claim_name idp_client_id_mapping_disabled notifications base_identity_provided_by",
        "session_lifetime_respects_key_expiration session_lifetime auth_provider session_provider",
        "dont_set_quota_on_create expire_analytics_after do_not_track enable_context_vars config_data",
        "config_data_disabled tag_headers enable_detailed_recording analytics_plugin detailed_tracing",
        "security_requirements security_requirement_scopes error_overrides_disabled"),
    omitted={"event_handlers": "event handlers", "error_overrides": "error overrides",
             "enable_batch_request_support": "the batch request endpoint"},
)
PROXY = Fields(
    read=_names("preserve_host_header listen_path target_url disable_strip_slash strip_listen_path",
                "enable_load_balancing target_list service_discovery dns_discovery transport",
                "check_host_against_uptime_tests"))
TRANSPORT = Fields(
    read=_names("ssl_insecure_skip_verify proxy_url"),
    omitted={"ssl_ciphers": "upstream TLS cipher suites", "ssl_min_version": "the lowest upstream TLS version",
             "ssl_max_version": "the highest upstream TLS version",
             "ssl_force_common_name_check": "the upstream common name check"})
VERSION = Fields(
    read=_names(
        "expires paths use_extended_paths extended_paths global_headers global_headers_remove global_headers_disabled",
        "global_response_headers global_response_headers_remove global_response_headers_disabled ignore_endpoint_case",
        "global_size_limit global_size_limit_disabled override_target global_enforce_timeout",
        "global_enforce_timeout_disabled"),
    inert=_names("name"))
VERSION_DATA = Fields(read=_names("not_versioned default_version versions"))
VERSION_DEFINITION = Fields(
    read=_names("enabled location strip_path strip_versioning_data url_versioning_pattern fallback_to_default"),
    inert=_names("name default key versions base_id"))
#: The endpoint lists. The two groups after ``read`` are in ``tyk_middleware.REFUSED_LISTS`` and here.
EXTENDED_PATHS = Fields(
    read=_names(
        "ignored white_list black_list mock_response internal transform_headers transform_response_headers",
        "hard_timeouts url_rewrites size_limits rate_limit transform transform_response transform_jq",
        "transform_jq_response virtual method_transforms validate_json validate_request go_plugin persist_graphql"),
    inert=_names("track_endpoints do_not_track_endpoints"),
    omitted={"cache": "response caching", "advance_cache_config": "response caching",
             "circuit_breakers": "circuit breakers"})
AUTH = Fields(
    read=_names("use_param param_name use_cookie cookie_name disable_header auth_header_name use_certificate",
                "validate_signature"),
    inert=_names("name signature"))
CORS = Fields(
    read=_names("enable allowed_origins allowed_methods allowed_headers exposed_headers allow_credentials max_age",
                "options_passthrough"),
    inert=_names("debug"))

# ------------------------------------------------------------------ policies

_GRAPHQL_AND_MCP = ("restricted_types allowed_types field_access_rights disable_introspection json_rpc_methods "
                    "json_rpc_methods_access_rights mcp_primitives mcp_access_rights")
POLICY = Fields(
    read=_names("_id id org_id rate per quota_max quota_renewal_rate access_rights active is_inactive partitions"),
    # The throttle settings only make Tyk repeat a request it has refused; the others concern stored keys, request
    # signatures and GraphQL.
    inert=_names("name throttle_interval throttle_retry_limit max_query_depth hmac_enabled tags last_updated meta_data",
                 "enable_http_signature_validation key_expires_in post_expiry_action post_expiry_grace_period",
                 "graphql_access_rights smoothing"))
ACCESS_RIGHT = Fields(
    read=_names("versions allowed_urls endpoints limit"),
    inert=_names("api_name api_id allowance_scope", _GRAPHQL_AND_MCP))
PARTITIONS = Fields(read=_names("quota rate_limit complexity acl per_api"))
API_LIMIT = Fields(
    read=_names("rate per quota_max quota_renewal_rate"),
    inert=_names("throttle_interval throttle_retry_limit max_query_depth quota_renews quota_remaining smoothing"))

# ----------------------------------------------------------------------- OAS

EXTENSION = Fields(read=_names("info upstream server middleware"), omitted={"errorOverrides": "error overrides"})
INFO = Fields(read=_names("id orgId name expiration state versioning"), inert=_names("dbId"))
STATE = Fields(read=_names("active internal"))
UPSTREAM = Fields(
    read=_names("url serviceDiscovery uptimeTests mutualTLS certificatePinning rateLimit authentication loadBalancing",
                "dnsDiscovery preserveHostHeader preserveTrailingSlash tlsTransport proxy enforceTimeout"))
TLS_TRANSPORT = Fields(
    read=_names("insecureSkipVerify"),
    omitted={"ciphers": "upstream TLS cipher suites", "minVersion": "the lowest upstream TLS version",
             "maxVersion": "the highest upstream TLS version",
             "forceCommonNameCheck": "the upstream common name check"})
SERVER = Fields(
    read=_names("listenPath authentication clientCertificates gatewayTags customDomain mcp ipAccessControl protocol",
                "port"),
    inert=_names("detailedActivityLogs detailedTracing"),
    omitted={"eventHandlers": "event handlers", "batchProcessing": "the batch request endpoint"})
AUTHENTICATION = Fields(
    read=_names("enabled stripAuthorizationData hmac oidc custom securitySchemes securityProcessingMode security",
                "certificateAuth protectedResourceMetadata"),
    inert=_names("baseIdentityProvider customKeyLifetime"))
GLOBAL = Fields(
    read=_names(
        "pluginConfig cors prePlugin prePlugins postAuthenticationPlugin postAuthenticationPlugins postPlugin",
        "postPlugins responsePlugin responsePlugins cache transformRequestHeaders transformResponseHeaders",
        "requestSizeLimit ignoreCase skipRateLimit skipQuota"),
    inert=_names("contextVariables trafficLogs skipQuotaReset"))
MIDDLEWARE = Fields(read=_names("global operations mcpTools mcpResources mcpPrompts"))
OPERATION = Fields(
    read=_names(
        "allow block ignoreAuthentication internal transformRequestMethod transformRequestBody transformResponseBody",
        "transformRequestHeaders transformResponseHeaders urlRewrite enforceTimeout validateRequest mockResponse",
        "virtualEndpoint postPlugins requestSizeLimit rateLimit scopeCheck exchange"),
    inert=_names("trackEndpoint doNotTrackEndpoint"),
    omitted={"cache": "response caching", "circuitBreaker": "circuit breakers"})
TOKEN = Fields(read=_names("enabled header cookie query enableClientCertificate signatureValidation"))
BASIC = Fields(read=_names("enabled header cookie query extractCredentialsFromBody"),
               inert=_names("disableCaching cacheTTL"))
JWT = Fields(
    read=_names(
        "enabled header cookie query source jwksURIs signingMethod identityBaseField subjectClaims policyFieldName",
        "basePolicyClaims clientBaseField scopes defaultPolicies issuedAtValidationSkew notBeforeValidationSkew",
        "expiresAtValidationSkew allowedIssuers allowedAudiences jtiValidation allowedSubjects customClaimValidation",
        "skipKid"),
    inert=_names("idpClientIdMappingDisabled"))


@dataclass(frozen=True)
class MapOf:
    """An object whose keys are names chosen by the user, with one shape for all values."""

    shape: Any


#: What a value of a Tyk OAS document looks like: an object by its field names, a list of one shape, a map, a type, or
#: None for a value that is read or refused elsewhere.
Shape = dict | list | MapOf | type | None


def _object(names: Fields | str = "", **shapes: Shape) -> dict[str, Shape]:
    known = names.split() if isinstance(names, str) else names.read | names.inert | names.omitted.keys()
    return dict.fromkeys(known) | shapes


def _switch(names: str = "", **shapes: Shape) -> dict[str, Shape]:
    return _object(names, enabled=bool, **shapes)


def _switches(names: str) -> dict[str, Shape]:
    return {name: _switch() for name in names.split()}


_SOURCE, _RATE = _switch("name"), _switch("rate per")
_HEADERS = _switch("remove", add=[_object("name value")])
_PLUGINS = [_switch("functionName path rawBodyOnly requireSession")]
_OLD_PLUGINS = _object(plugins=_PLUGINS)
_LISTED = _switch(ignoreCase=bool)
#: The objects of ``x-tyk-api-gateway`` whose settings the translator reads (``apidef/oas``).
OAS_SHAPE = _object(
    EXTENSION,
    info=_object(INFO, state=_object(active=bool, internal=bool), versioning=_switch()),
    upstream=_object(
        UPSTREAM, rateLimit=_RATE, proxy=_switch("url"), enforceTimeout=_switch("duration"),
        mutualTLS=_switch("domainToCertificateMapping"), certificatePinning=_switch("domainToPublicKeysMapping"),
        loadBalancing=_switch(skipUnavailableHosts=bool, targets=[_object("url weight")]),
        tlsTransport=_object(TLS_TRANSPORT, insecureSkipVerify=bool),
        **_switches("serviceDiscovery uptimeTests authentication dnsDiscovery preserveHostHeader "
                    "preserveTrailingSlash")),
    server=_object(
        SERVER, listenPath=_object("value", strip=bool), clientCertificates=_switch(), gatewayTags=_switch("tags"),
        customDomain=_switch("name certificates"), ipAccessControl=_switch("allow block"),
        authentication=_object(
            AUTHENTICATION, enabled=bool, stripAuthorizationData=bool,
            securitySchemes=MapOf(_object(TOKEN) | _object(BASIC) | _object(
                JWT, enabled=bool, header=_SOURCE, cookie=_SOURCE, query=_SOURCE, enableClientCertificate=bool,
                signatureValidation=_switch(), extractCredentialsFromBody=_switch(),
                scopes=_object("scopeToPolicyMapping"))),
            **_switches("hmac oidc custom certificateAuth protectedResourceMetadata"))),
    middleware=_object(
        MIDDLEWARE,
        **{"global": _object(
            GLOBAL, skipRateLimit=bool, skipQuota=bool, cache=_switch(), ignoreCase=_switch(),
            cors=_switch("maxAge exposedHeaders allowedHeaders allowedOrigins allowedMethods", allowCredentials=bool,
                         optionsPassthrough=bool),
            pluginConfig=_object(bundle=_switch("path")), requestSizeLimit=_switch("value"),
            transformRequestHeaders=_HEADERS, transformResponseHeaders=_HEADERS,
            prePlugin=_OLD_PLUGINS, postAuthenticationPlugin=_OLD_PLUGINS, postPlugin=_OLD_PLUGINS,
            responsePlugin=_OLD_PLUGINS, prePlugins=_PLUGINS, postAuthenticationPlugins=_PLUGINS, postPlugins=_PLUGINS,
            responsePlugins=_PLUGINS)},
        operations=MapOf(_object(
            OPERATION, allow=_LISTED, block=_LISTED, ignoreAuthentication=_LISTED, rateLimit=_RATE,
            transformRequestHeaders=_HEADERS, transformResponseHeaders=_HEADERS, postPlugins=_PLUGINS,
            urlRewrite=_switch("pattern rewriteTo triggers"), enforceTimeout=_switch("value duration"),
            requestSizeLimit=_switch("value"),
            mockResponse=_switch("code body", headers=[_object("name value")], fromOASExamples=_switch()),
            **_switches("internal transformRequestMethod transformRequestBody transformResponseBody validateRequest "
                        "virtualEndpoint scopeCheck exchange")))))
