"""Tyk Gateway API definitions (classic and Tyk OAS) to the IR.

One file holds one definition, a list of them, a Dashboard export (``{"apis": [{"api_definition": ...}]}``) or a bundle
with the gateway's own settings and policies (``{"tyk_conf": ..., "apis": [...], "policies": ...}``). How Tyk matches
paths, and which hosts and listeners it serves, is set in tyk.conf, so a conversion without it is incomplete.

Sources: ``gateway/`` and ``apidef/`` of Tyk Gateway 5.8 and 5.17. API keys live in Redis and are never part of the
input; no gateway, Dashboard or Redis is contacted.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import posixpath
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .. import util
from ..errors import InputError
from ..model import BackendRef, Plan, PluginSpec, RouteSpec, Target, TlsSpec, UpstreamSpec
from ..redact import safe_label
from ..safe_load import load_structured
from . import TYK_CLIENT_IP_ASSERTION_FLAG
from . import tyk_fields as fields
from . import tyk_oas as oas
from .common import (SourceContext, check_route_budget, cors_config, header_name_ok, is_loopback_ip_literal, mapping,
                     mistyped, query_rule, request_header_rule, seq, str_list)
from .listener_tls import record_listener_tls, version_range
from .tyk_endpoints import PathReader, not_
from .tyk_middleware import FORBIDDEN, GatewaySettings, Middleware, has_reference
from .tyk_oas import Definition

PLATFORM = "tyk"
#: Tyk's defaults (``gateway/reverse_proxy.go``): 30 seconds to connect and 30 to wait for a response.
DEFAULT_TIMEOUT_MS = 30_000
_TEMPLATE = re.compile(r"[{}*]|^[a-z]+://", re.IGNORECASE)
_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")
_BACKEND_IDENTITY = "it uses client certificates or pinned keys towards its backend"
_BUNDLE_KEYS = {"tyk_conf", "apis", "policies"}
#: Ferrum's longest ACL group (Edge ``src/config/types.rs``).
MAX_GROUP_BYTES = 255
#: How Go's ``net.ParseCIDR`` and ``net.ParseIP`` write addresses; Python also reads netmasks, zones and spaces.
_IP_ENTRY = re.compile(r"[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?")
#: The numbers of Go's ``crypto/tls`` that tyk.conf names TLS versions by; 0 is the default (1.2 to 1.3).
_TLS_VERSIONS = {0: None, **{769 + minor: f"VersionTLS1{minor}" for minor in range(4)}}
_AUTH_METHODS = {
    "use_standard_auth": "token", "use_basic_auth": "basic", "enable_jwt": "jwt",
    "use_oauth2": "Tyk's OAuth 2.0 server", "external_oauth": "external OAuth", "use_openid": "OpenID Connect",
    "enable_signature_checking": "HMAC request signatures", "use_mutual_tls_auth": "client certificates",
    "use_go_plugin_auth": "a custom plugin", "enable_coprocess_auth": "a custom plugin",
    "custom_plugin_auth_enabled": "a custom plugin",
}
#: Settings of a definition that decide who is served: with another type they would read as unset.
_ACCESS_TYPES = {"active": bool, "internal": bool, "use_keyless": bool, "domain": str, "domain_disabled": bool,
                 "disable_rate_limit": bool, "graphql": dict, "global_rate_limit": dict, "version_data": dict,
                 "auth_configs": dict, **{name: bool for name in _AUTH_METHODS}, "external_oauth": dict}
#: Objects without a table in ``tyk_fields``, and the names that are read from them.
_UNLISTED = ("global_rate_limit", "graphql", "external_oauth", "basic_auth", "request_signing", "upstream_auth")
_SWITCH_NAMES = {"rate", "per", "disabled", "enabled", "extract_from_body", "is_enabled", "use_discovery_service"}
_NUMBER = (int, float)
_VERSION_TYPES = {"use_extended_paths": bool, "extended_paths": dict, "paths": dict, "ignore_endpoint_case": bool,
                  "global_size_limit": _NUMBER, "global_size_limit_disabled": bool}
#: The types in the API's rate limit and in the entries of the endpoint lists.
_LIMIT_TYPES = {"rate": _NUMBER, "per": _NUMBER, "size_limit": _NUMBER, "disabled": bool, "ignore_case": bool,
                "method_actions": dict}
#: Definition fields that are copied as they are, so a reference to a secret store in them would be taken literally.
_COPIED = ("domain", "auth", "auth_configs", "CORS", "jwt_identity_base_field", "jwt_policy_field_name")


@dataclass
class _Gateway:
    """The tyk.conf settings that decide what an API definition means."""

    known: bool = False
    port: int | None = None
    hostname: str = ""
    custom_domains: bool = False
    tls: bool | None = None
    strict_routes: bool = False
    anchor_start: bool = False
    anchor_end: bool = False
    websockets: bool = False
    skip_verify: bool = False
    timeout_ms: int = DEFAULT_TIMEOUT_MS
    backend_identity: bool = False
    #: Clients need a certificate for TLS connections that name this host; an empty name stands for all connections.
    control_certificate_host: str | None = None
    #: Reasons to refuse every API.
    refusals: list[str] = field(default_factory=list)
    middleware: GatewaySettings = field(default_factory=GatewaySettings)


@dataclass
class _Api:
    ref: str
    name: str
    id: str
    definition: Definition


def translate(text: str, fmt: str, ctx: SourceContext) -> Plan:
    documents = load_structured(text, fmt, ctx.limits, allow_multi=False)
    return _Tyk(documents[0] if documents else None, ctx).run()


class _Tyk:
    def __init__(self, root: Any, ctx: SourceContext) -> None:
        self.ctx = ctx
        self.report = ctx.report
        self.plan = Plan(platform=PLATFORM)
        conf, items, policies = self._read_input(root)
        self.items = items
        self.gateway = self._read_gateway(conf)
        self.policies = self._read_policies(policies)
        self.client_ip_asserted_used = False
        #: The APIs that Tyk matches by path segment, for the report.
        self.strict_routes: list[RouteSpec] = []

    def run(self) -> Plan:
        apis = self._read_apis()
        check_route_budget(len(apis), self.ctx.limits)
        for api in apis:
            self._translate_api(api)
        check_route_budget(len(self.plan.routes), self.ctx.limits)
        live = [route for route in self.plan.routes if not route.skip]
        self._refuse_same_paths(live)
        self._report_strict_routes(live)
        if live:
            self.report.info(
                "tyk-gateway-endpoints", "tyk",
                "Tyk also serves every API under /<api id>/, answers /hello, and serves its own /tyk/ API. None of "
                "these paths is migrated. Requests to them reach an API whose listen path covers them, such as /, or get "
                "404.", "Point clients and health checks that use them at other paths.")
        if self.client_ip_asserted_used:
            self.report.warning(
                "tyk-client-ip-asserted", "tyk",
                f"IP allow and block lists were translated on the operator's statement ({TYK_CLIENT_IP_ASSERTION_FLAG}) "
                "that clients connect to Tyk directly and send no X-Real-IP or X-Forwarded-For header Tyk evaluated. "
                "Ferrum checks the connection's address. The tool did not and cannot verify it.",
                "Re-check when a load balancer or proxy is put in front of the gateway: set FERRUM_TRUSTED_PROXIES to "
                "its addresses then.")
        return self.plan

    # ------------------------------------------------------------------- input

    def _read_input(self, root: Any) -> tuple[dict | None, list[Any], Any]:
        if isinstance(root, list):
            return None, root, None
        if not isinstance(root, dict):
            raise InputError("Tyk input must be an API definition, a list of them, or a mapping with 'apis'")
        if "kind" in root and str(root.get("apiVersion", "")).startswith("tyk."):
            raise InputError("Tyk Operator resources are not supported; export the API definitions from the gateway "
                             "(GET /tyk/apis and /tyk/apis/oas) or the Dashboard")
        if "apis" in root or "tyk_conf" in root:
            ignored = sorted(str(key) for key in root if key not in _BUNDLE_KEYS and fields.is_set(root[key]))
            if ignored:
                self.report.warning("tyk-input-ignored", "tyk",
                                    f"Parts of the input were not read: {fields.field_names(ignored)}.",
                                    "The tool reads tyk_conf, apis and policies.")
            if not isinstance(root.get("apis"), list):
                raise InputError("'apis' must be a list of Tyk API definitions")
            if root.get("tyk_conf") is not None and not isinstance(root["tyk_conf"], dict):
                raise InputError("'tyk_conf' must be the content of tyk.conf")
            return root.get("tyk_conf"), root["apis"], root.get("policies")
        return None, [root], None

    def _read_apis(self) -> list[_Api]:
        """The definitions, one per API: Tyk keeps a Tyk OAS document beside a classic copy of it."""
        classic: list[dict] = []
        documents: list[dict] = []
        copies: list[dict] = []
        for item in self.items:
            if not isinstance(item, dict):
                raise InputError("every Tyk API definition must be a mapping")
            inner = item.get("api_definition")
            found = [part for part in (item, inner, item.get("oas"), mapping(inner).get("oas"))
                     if oas.is_document(part)]
            if found:
                documents.append(found[0])
                if mapping(inner).get("is_oas") is True:
                    copies.append(inner)
            elif isinstance(inner, dict):
                classic.append(inner)
            elif any(key in item for key in ("proxy", "api_id", "version_data")):
                classic.append(item)
            else:
                raise InputError("the input holds an entry that is not a Tyk API definition")
        definitions = [oas.lower(document) for document in documents]
        known = {str(definition.data.get("api_id")): definition for definition in definitions
                 if definition.data.get("api_id")}
        for data in copies:
            self._compare_copy(data, known.get(str(data.get("api_id"))))
        for data in classic:
            if data.get("is_oas") is True:
                if str(data.get("api_id")) in known:
                    self._compare_copy(data, known[str(data["api_id"])])
                    continue
                definition = Definition(data)
                definition.refusals.append("the input has only the classic copy of this Tyk OAS API, which leaves "
                                           "settings out")
                self.report.error(
                    "tyk-oas-document-missing", self._ref(data),
                    "This is a Tyk OAS API, and the input has only its classic copy. That copy leaves settings out, so "
                    "the API was refused.",
                    "Add its OAS document: GET /tyk/apis/oas, or the *-oas.json file beside it.")
                definitions.append(definition)
            else:
                definitions.append(Definition(data))
        ids = Counter(str(definition.data.get("api_id")) for definition in definitions
                      if definition.data.get("api_id"))
        apis = []
        for index, definition in enumerate(definitions):
            data = definition.data
            for key in ("name", "api_id"):
                if data.get(key) is not None and not isinstance(data[key], str):
                    raise InputError(f"Tyk API definition {index + 1}: its {key} is not a text")
            identifier = str(data.get("api_id") or "")
            if ids[identifier] > 1:
                definition.refusals.append("several definitions share its api_id")
            name = str(data.get("name") or identifier or f"api-{index + 1}")
            apis.append(_Api(self._ref(data), name, identifier, definition))
        return apis

    @staticmethod
    def _compare_copy(data: dict, definition: Definition | None) -> None:
        """A gateway that reads files takes most settings from the classic copy, so it may not be stricter."""
        if definition is None:
            return
        read = definition.data
        domains = ["" if item.get("domain_disabled") is True else str(item.get("domain") or "").lower()
                   for item in (data, read)]
        if domains[0] != domains[1] or data.get("active") is False and read.get("active") is not False \
                or any(data.get(key) is True and read.get(key) is not True for key in ("internal", *_AUTH_METHODS)) \
                or read["use_keyless"] and data.get("use_keyless") is not True \
                or any(seq(data.get(key)) != seq(read.get(key)) for key in ("allowed_ips", "blacklisted_ips")) \
                or any((mapping(data.get("proxy")).get(key) or "") != (read["proxy"].get(key) or "")
                       for key in ("listen_path", "target_url")):
            definition.refusals.append("its classic copy has other access settings, or another host name, listen path or "
                                       "target than its OAS document")

    @staticmethod
    def _ref(data: dict) -> str:
        return f"tyk api '{safe_label(data.get('name') or data.get('api_id'))}'"

    def _read_policies(self, raw: Any) -> dict[str, dict | None]:
        """Policies by id; None marks an id that several policies use."""
        if isinstance(raw, dict) and isinstance(raw.get("Data"), list):
            raw = raw["Data"]
        if isinstance(raw, dict):
            entries = [(str(key), value) for key, value in raw.items()]
        else:
            entries = [(str(mapping(value).get("id") or mapping(value).get("_id") or ""), value) for value in seq(raw)]
        policies: dict[str, dict | None] = {}
        for identifier, policy in entries:
            if identifier and isinstance(policy, dict):
                policies[identifier] = None if identifier in policies else policy
        return policies

    def _read_gateway(self, conf: dict | None) -> _Gateway:
        if conf is None:
            self.report.error(
                "tyk-gateway-config-missing", "tyk.conf",
                "The input has no tyk.conf. It decides how listen paths and endpoint paths are matched, whether custom "
                "domains and WebSockets work, and which port and protocol the gateway serves. Without it APIs with "
                "endpoint settings are refused, custom domains are taken as active, WebSocket upgrades are refused, "
                "listen paths are read as plain text prefixes, and the routes are served over HTTPS only.",
                "Convert one file with both: jq -s '{tyk_conf: .[0], apis: .[1:]}' tyk.conf apps/*.json")
            return _Gateway(custom_domains=True)
        conf = _folded(conf)
        options, security = _folded(conf.get("http_server_options")), _folded(conf.get("security"))
        self.report.warning(
            "tyk-gateway-environment", "tyk.conf",
            "The gateway's settings were read from tyk.conf. TYK_GW_* environment variables override that file, and "
            "the official images and charts use them.",
            "Compare the environment of the running gateway with the file, above all TYK_GW_HTTPSERVEROPTIONS_* and "
            "TYK_GW_ENABLECUSTOMDOMAINS.")
        max_body = util.as_int(options.get("max_request_body_size") or 0)
        if max_body is None:
            raise InputError("tyk.conf: http_server_options.max_request_body_size is not a whole number")
        timeout = conf.get("proxy_default_timeout")
        seconds = timeout if isinstance(timeout, (int, float)) and not isinstance(timeout, bool) else 0
        gateway = _Gateway(
            known=True, port=util.parse_port(conf.get("listen_port")) or 8080,
            hostname=str(conf.get("hostname") or ""), custom_domains=conf.get("enable_custom_domains") is True,
            tls=options.get("use_ssl") is True, strict_routes=options.get("enable_strict_routes") is True,
            anchor_start=options.get("enable_path_prefix_matching") is True,
            anchor_end=options.get("enable_path_suffix_matching") is True,
            websockets=options.get("enable_websockets") is True,
            skip_verify=conf.get("proxy_ssl_insecure_skip_verify") is True,
            timeout_ms=round(min(seconds * 1000, util.MAX_TIMEOUT_MS)) if seconds > 0 else DEFAULT_TIMEOUT_MS,
            backend_identity=fields.is_set(_folded(security.get("certificates")).get("upstream"))
            or fields.is_set(security.get("pinned_public_keys")),
            middleware=GatewaySettings(
                ignore_case=conf.get("ignore_endpoint_case") is True,
                max_body=max_body,
                rewrite_strips_listen_path=conf.get("apply_strip_listen_path_to_url_rewrite") is True,
                unsafe_oas_matching=conf.get("allow_unsafe_listen_path_matching") is True,
                virtual_endpoints=conf.get("enable_jsvm") is True))
        self._read_listener(conf, options, security, gateway)
        slave = _folded(conf.get("slave_options"))
        if slave.get("use_rpc") is True and slave.get("bind_to_slugs") is True:
            gateway.refusals.append("tyk.conf serves every API under its slug (bind_to_slugs)")
        self._report_labels({label for key, label in fields.GATEWAY_OMITTED.items() if fields.is_set(conf.get(key))},
                            "tyk.conf")
        if conf.get("enforce_org_quotas") is True:
            self.report.error(
                "tyk-organisation-limits", "tyk.conf",
                "enforce_org_quotas is on: Tyk also applies the rate limit and quota of the organisation that owns an "
                "API, and turns requests away while the organisation is inactive. Tyk keeps these settings in Redis, so "
                "they are not in the input and Ferrum does not apply them.",
                "If your organisations have limits, recreate them with rate_limiting.")
        return gateway

    def _read_listener(self, conf: dict, options: dict, security: dict, gateway: _Gateway) -> None:
        """The address, certificates and TLS limits of the gateway's one listener (``gateway/proxy_muxer.go``)."""
        settings = self.plan.settings
        address = str(conf.get("listen_address") or "").strip("[]")
        try:
            # Go listens on one address of a host name and prefers IPv4.
            bound = ipaddress.ip_address("127.0.0.1" if address.lower() == "localhost" else address or "0.0.0.0")
        except ValueError:
            gateway.refusals.append("tyk.conf binds the gateway to a host name, so the address it serves is unknown")
        else:
            settings.bind_address = None if bound.is_unspecified else str(bound)
        if not gateway.tls:
            settings.main_http_port = gateway.port
            return
        settings.main_https_port = gateway.port
        settings.frontend_tls_expected = True
        for pair in seq(options.get("certificates")):
            cert, key = _folded(pair).get("cert_file"), _folded(pair).get("key_file")
            if isinstance(cert, str) and isinstance(key, str) and cert and key:
                settings.frontend_cert_pairs.append((cert, key))
        if fields.is_set(options.get("ssl_certificates")):
            settings.frontend_certs_unread = True
            self.report.warning("tyk-certificates", "tyk.conf",
                                "The gateway takes server certificates from Tyk's certificate store "
                                "(ssl_certificates). They were not migrated.",
                                "Install them in Ferrum (FERRUM_FRONTEND_TLS_* settings).")
        numbers = [options.get(name) or 0 for name in ("min_version", "max_version")]
        low, high = (_TLS_VERSIONS.get(number, "unknown") if isinstance(number, int) else "unknown"
                     for number in numbers)
        suites = options.get("ssl_ciphers")
        problem = record_listener_tls(self.report, settings, PLATFORM, "tyk.conf", version_range(low, high),
                                      [name.upper() for name in str_list(suites) or []] or suites, None)
        if problem:
            gateway.refusals.append(problem)
        if security.get("control_api_use_mutual_tls") is True \
                and (conf.get("control_api_port") or gateway.port) == gateway.port:
            gateway.control_certificate_host = str(conf.get("control_api_hostname") or "").lower()

    # --------------------------------------------------------------------- API

    def _translate_api(self, api: _Api) -> None:
        data, definition = api.definition.data, api.definition
        spec = RouteSpec(ref=api.ref, name=api.name)
        self.plan.routes.append(spec)
        proxy = mapping(data.get("proxy"))
        # Tyk tests nothing but the explicit value; a definition file without the field is served.
        if data.get("active") is False:
            spec.skip, spec.skip_reason = True, "API inactive"
            self.report.warning("tyk-api-inactive", api.ref,
                                "The API has active: false and was left out. The Dashboard does not send such an API to "
                                "its gateways, but a gateway that reads definition files serves it all the same.",
                                "Set active to true and convert again if clients use this API.")
            return
        if data.get("internal") is True:
            spec.skip, spec.skip_reason = True, "internal API"
            self.report.info("tyk-api-internal", api.ref, "The API is internal: Tyk serves it only to other APIs "
                             "(tyk:// targets), so it was left out.")
            return
        spec.websocket = self.gateway.websockets
        # Unknown: HTTPS only, so that no API that needed TLS is served in plain text.
        spec.protocols = frozenset({"http" if self.gateway.tls is False else "https"})
        if not self._listen_path(proxy, spec):
            return
        self._hosts(data, spec)
        for refusal in self.gateway.refusals:
            spec.refuse(refusal)
        if self.gateway.control_certificate_host in ("", *(spec.hosts or [])):
            spec.refuse("the gateway asks for a client certificate on every connection to its control API's address")
        self._check_fields(definition, spec)
        if has_reference([definition.jwt, *(data.get(key) for key in _COPIED)]):
            spec.refuse("it takes settings from a secret store")
        self._refuse_features(data, spec)
        for refusal in definition.refusals:
            spec.refuse(refusal)
        versions = self._versions(data, spec)
        for route, version, forwarded in versions:
            if route is not spec:
                self.plan.routes.append(route)
            self._route(api, route, version, forwarded)
        self._report_omitted(definition, api.ref)

    def _listen_path(self, proxy: dict, spec: RouteSpec) -> bool:
        raw = proxy.get("listen_path")
        if not isinstance(raw, str) or not raw:
            spec.skip, spec.skip_reason = True, "no listen path"
            self.report.warning("tyk-listen-path-missing", spec.ref,
                                "The API has no listen path. Tyk does not serve it, so it was left out.")
            return False
        spec.kind, spec.report_prefix_siblings = "prefix", not self.gateway.strict_routes
        template = _TEMPLATE.search(raw)
        path = "/" + raw.lstrip("/")
        cleaned = posixpath.normpath(path)
        if path.endswith("/") and cleaned != "/":
            cleaned += "/"
        if template:
            # A reference is unknown as a whole; a template is fixed up to its first variable.
            fixed = "" if "://" in raw else path[:path.find(template.group())]
            spec.path = fixed[:fixed.rfind("/")] or "/"
            spec.extra_conditions = True
            spec.refuse("its listen path is a template or a reference to a secret store")
            return True
        spec.path = cleaned
        problem = util.canonical_path_problem(cleaned)
        if problem:
            spec.refuse(f"its listen path is not a canonical request path ({problem})")
        elif self.gateway.strict_routes and not cleaned.endswith("/"):
            spec.prefix_semantics = "segment"
            self.strict_routes.append(spec)
        return True

    def _report_strict_routes(self, live: list[RouteSpec]) -> None:
        for route in self.strict_routes:
            path = route.path or "/"
            if path != "/" and any(
                    other.path != path and path.startswith((other.path or "/").rstrip("/") + "/")
                    and (not other.hosts or not route.hosts or set(other.hosts) & set(route.hosts)) for other in live):
                self.report.info(
                    "tyk-strict-routes", route.ref,
                    "Tyk answers 404 when a request path continues the listen path without a slash (/apix for /api). In "
                    "Ferrum such a request goes to the API with the next shorter listen path, under that API's rules.")

    def _hosts(self, data: dict, spec: RouteSpec) -> None:
        domain = data.get("domain") if data.get("domain_disabled") is not True else None
        if isinstance(domain, str) and domain:
            if self.gateway.custom_domains:
                spec.hosts = [util.normalize_host(domain) or domain]
            else:
                self.report.warning("tyk-domain-unused", spec.ref,
                                    "The API names a custom domain, but tyk.conf does not turn enable_custom_domains "
                                    "on. Tyk serves it on every host, and so does the migrated route.")
        if not spec.hosts and self.gateway.hostname:
            spec.hosts = [util.normalize_host(self.gateway.hostname) or self.gateway.hostname]
        if fields.is_set(data.get("certificates")):
            self.report.warning("tyk-certificates", spec.ref, "The API's own server certificates were not migrated.",
                                "Install them in Ferrum (FERRUM_FRONTEND_TLS_* settings).")

    def _refuse_same_paths(self, routes: list[RouteSpec]) -> None:
        by_place: dict[tuple, list[RouteSpec]] = {}
        for route in routes:
            by_place.setdefault((tuple(route.hosts or ()), route.path), []).append(route)
        for same in by_place.values():
            if len(same) > 1:
                for route in same:
                    route.refuse("another API is served on the same host and listen path, and Tyk changes or "
                                 "shadows the paths of both")

    def _check_fields(self, definition: Definition, spec: RouteSpec) -> None:
        data = definition.data
        unknown = list(definition.unknown)
        if not definition.is_oas:
            proxy, version_data = mapping(data.get("proxy")), mapping(data.get("version_data"))
            transport, cors = mapping(proxy.get("transport")), mapping(data.get("CORS"))
            checks = [(fields.DEFINITION, data, ""), (fields.PROXY, proxy, "proxy."),
                      (fields.TRANSPORT, transport, "proxy.transport."),
                      (fields.VERSION_DEFINITION, mapping(data.get("definition")), "definition."),
                      (fields.VERSION_DATA, version_data, "version_data."), (fields.CORS, cors, "CORS."),
                      (fields.AUTH, mapping(data.get("auth")), "auth.")]
            checks += [(fields.AUTH, mapping(config), "auth_configs.")
                       for config in mapping(data.get("auth_configs")).values()]
            versions = mapping(version_data.get("versions")).values()
            checks += [(fields.VERSION, mapping(version), "version_data.versions.") for version in versions]
            checks += [(fields.EXTENDED_PATHS, mapping(mapping(version).get("extended_paths")), "extended_paths.")
                       for version in versions if mapping(version).get("use_extended_paths") is True]
            for table, item, path in checks:
                unknown += table.unknown(item, path)
                definition.omitted += table.dropped(item)
        if unknown:
            names = fields.field_names(sorted(set(unknown)))
            spec.refuse("it sets fields this tool does not know")
            self.report.error("tyk-unknown-field", spec.ref,
                              f"The definition sets fields this tool does not know: {names}. One of them may limit "
                              "access, so the API was refused.",
                              "Remove the fields if they do not matter, or recreate the API in Ferrum by hand.")

    def _refuse_features(self, data: dict, spec: RouteSpec) -> None:
        proxy, middleware = mapping(data.get("proxy")), mapping(data.get("custom_middleware"))
        port, protocol = data.get("listen_port") or 0, data.get("protocol") or ""
        served = {None: ("http", "https"), True: ("https",), False: ("http",)}[self.gateway.tls]
        upstream_identity = (
            fields.is_set(data.get("upstream_certificates")) and data.get("upstream_certificates_disabled") is not True
            or fields.is_set(data.get("pinned_public_keys")) and data.get("certificate_pinning_disabled") is not True)
        for active, reason in (
                (port not in (0, self.gateway.port), "it listens on a port of its own"),
                (protocol and protocol not in served, "it uses a protocol other than the gateway's HTTP listener"),
                (data.get("enable_proxy_protocol") is True, "it reads the PROXY protocol"),
                (mapping(data.get("graphql")).get("enabled") is True, "it is a GraphQL API"),
                (any(fields.is_set(data.get(key)) for key in ("mcp", "json_rpc_version", "application_protocol")),
                 "it is an MCP or JSON-RPC API"),
                (any(mapping(item).get("disabled") is not True for hook in ("pre", "post", "post_key_auth", "response")
                     for item in seq(middleware.get(hook))) or fields.is_set(data.get("custom_middleware_bundle"))
                 and data.get("custom_middleware_bundle_disabled") is not True, "it runs custom plugins"),
                (mapping(proxy.get("service_discovery")).get("use_discovery_service") is True,
                 "it finds its backend by service discovery"),
                (mapping(proxy.get("dns_discovery")).get("enabled") is True, "it finds its backend by DNS discovery"),
                (fields.is_set(mapping(proxy.get("transport")).get("proxy_url")),
                 "it reaches its backend through an HTTP proxy"),
                (mapping(data.get("request_signing")).get("is_enabled") is True, "it signs requests to its backend"),
                (mapping(data.get("upstream_auth")).get("enabled") is True, "it authenticates to its backend"),
                (upstream_identity, _BACKEND_IDENTITY),
                (any(mapping(item).get("name") not in ("header_injector", "response_body_transform")
                     for item in seq(data.get("response_processors"))), "it uses a custom response processor"),
                (_expires(data.get("expiration")), "it has an expiry date"),
                (_mistyped_settings(data), "a setting that decides who is served or how much has a value of the "
                                           "wrong type or a name in another case")):
            if active:
                spec.refuse(reason)

    def _report_omitted(self, definition: Definition, ref: str) -> None:
        data = definition.data
        if mapping(data.get("proxy")).get("check_host_against_uptime_tests") is True:
            definition.omitted.append("skipping backends that fail uptime tests")
        if mapping(data.get("cache_options")).get("enable_cache") is True:
            definition.omitted.append("response caching")
        if seq(mapping(data.get("uptime_tests")).get("check_list")):
            definition.omitted.append("uptime tests")
        self._report_labels(set(definition.omitted), ref)
        if fields.is_set(data.get("tags")) and data.get("tags_disabled") is not True:
            self.report.warning("tyk-gateway-tags", ref,
                                "The API has gateway tags, so only gateways with these tags serve it. The migrated "
                                "route is served by every Ferrum node that loads this file.",
                                "Convert the APIs of each gateway group separately.")

    def _report_labels(self, labels: set[str], ref: str) -> None:
        if labels:
            self.report.warning("tyk-features-omitted", ref, f"Not migrated: {', '.join(sorted(labels))}.",
                                "Set up the Ferrum counterparts by hand where you need them.")

    # ---------------------------------------------------------------- versions

    def _versions(self, data: dict, spec: RouteSpec) -> Iterator[tuple[RouteSpec, dict | None, str]]:
        """The routes of an API: itself, or one per version when the version is the first part of the path.

        The last item is what stays in front of the forwarded path when the matched path is stripped.
        """
        version_data, definition = mapping(data.get("version_data")), mapping(data.get("definition"))
        versions = mapping(version_data.get("versions"))
        strip = mapping(data.get("proxy")).get("strip_listen_path") is True
        spec.strip = strip
        if definition.get("enabled") is True:
            spec.refuse("its versions are separate APIs")
        if version_data.get("not_versioned") is True:
            names = [name for name in ("Default", "default", "") if name in versions]
            if len(versions) != 1 and len(names) != 1:
                spec.refuse("its version data has no single default version")
                yield spec, None, ""
                return
            yield spec, mapping(versions[names[0]] if names else next(iter(versions.values()))), ""
            return
        location = definition.get("location")
        if location != "url" or definition.get("fallback_to_default") is True or not versions \
                or fields.is_set(definition.get("url_versioning_pattern")) \
                or not all(isinstance(name, str) and _SEGMENT.fullmatch(name) for name in versions):
            spec.refuse("it chooses a version by header, query parameter or pattern")
            yield spec, None, ""
            return
        base = (spec.path or "/").rstrip("/")
        slug = data.get("slug")
        if slug and any(f"/{name}".startswith(f"/{slug}") for name in versions):
            spec.refuse("Tyk removes its slug from the path before it looks for the version")
        strip_version = definition.get("strip_path") is True or definition.get("strip_versioning_data") is True
        if strip_version:
            # Tyk removes the first text that looks like the version, which may be a part of the listen path.
            if any(f"{base}/{name}/".replace(f"{name}/", "", 1) != f"{base}/" for name in versions):
                spec.refuse("its listen path contains the name of a version")
            self.report.info("tyk-version-path", spec.ref,
                             "For a request to a version without anything after it (/api/v1), Tyk leaves the version "
                             "in the forwarded path. Ferrum removes it, as for every other path.")
        for name, version in versions.items():
            route = RouteSpec(ref=f"{spec.ref} version '{safe_label(name)}'", name=f"{spec.name}-{name}",
                              hosts=list(spec.hosts or []), path=f"{base}/{name}", prefix_semantics="segment",
                              protocols=spec.protocols, websocket=spec.websocket, refusals=list(spec.refusals),
                              extra_conditions=spec.extra_conditions)
            forwarded = ("" if strip else base) + ("" if strip_version else f"/{name}")
            route.strip = strip or strip_version
            data_of_version = mapping(version)
            if _expires(data_of_version.get("expires")):
                route.refuse("this version has an expiry date")
            yield route, data_of_version | {"name": name}, forwarded if route.strip else ""
        # Every other first segment is an unknown version.
        spec.termination = dict(FORBIDDEN, body='{"error":"Unknown API version"}')
        if fields.is_set(version_data.get("default_version")):
            self.report.warning("tyk-default-version", spec.ref,
                                "Tyk serves the default version for the bare listen path. The migrated route answers "
                                "it with 403, like every path without a known version.")

    # ------------------------------------------------------------------- route

    def _route(self, api: _Api, spec: RouteSpec, version: dict | None, forwarded: str) -> None:
        data = api.definition.data
        if version is None:
            return
        self._backend(data, spec, version, forwarded)
        if spec.refusals:
            return
        proxy = mapping(data.get("proxy"))
        spec.preserve_host = proxy.get("preserve_host_header") is True
        spec.connect_timeout_ms = DEFAULT_TIMEOUT_MS
        spec.read_timeout_ms = self.gateway.timeout_ms
        limit = version.get("global_enforce_timeout")
        if fields.is_set(limit) and version.get("global_enforce_timeout_disabled") is not True:
            seconds = oas.seconds(limit)
            if seconds is None:
                spec.refuse("its enforced timeout is not a duration")
            else:
                spec.read_timeout_ms = max(1, round(seconds * 1000))
        bases = ((spec.path or "/").rstrip("/"),)
        middleware = Middleware(
            api.definition, version,
            PathReader(bases, self.gateway.anchor_start, self.gateway.anchor_end,
                       bare_path_served=not (spec.path or "").endswith("/") or spec.path == "/"),
            self.gateway.middleware, self.report, spec.ref)
        route_per_version = mapping(data.get("version_data")).get("not_versioned") is not True
        if middleware.has_endpoints and route_per_version:
            spec.refuse("it combines versions in the path with endpoint settings")
        elif middleware.has_endpoints and any(
                mapping(data.get("definition")).get(key) is True for key in ("strip_path", "strip_versioning_data")):
            spec.refuse("it compares endpoint settings with paths whose first part is removed as a version")
        elif middleware.has_endpoints and not self.gateway.known:
            spec.refuse("the input has no tyk.conf, which decides how endpoint paths are matched")
        if spec.refusals:
            return
        middleware.compile()
        for problem in middleware.problems:
            spec.refuse(problem)
        self._cors(data, spec)
        self._ip_lists(data, spec)
        self._authentication(api, spec, version, middleware)
        for plugin in middleware.plugins:
            if route_per_version and plugin.name == "rate_limiting":
                plugin.shared_key = f"api-{api.id or api.name}"  # one budget for all versions
        spec.plugins += middleware.plugins
        spec.dispatch_rules = middleware.dispatch_rules
        if not spec.refusals:
            middleware.report_refused()

    def _backend(self, data: dict, spec: RouteSpec, version: dict, forwarded: str) -> None:
        proxy = mapping(data.get("proxy"))
        url: Any = proxy.get("target_url")
        if mapping(data.get("version_data")).get("not_versioned") is not True and version.get("override_target"):
            url = version["override_target"]
        balanced = proxy.get("enable_load_balancing") is True
        choices: list[tuple[Any, int | None]] = [(url, 1)]
        if balanced:
            choices = proxy["weighted_targets"] if data.get("is_oas") is True and "weighted_targets" in proxy else [
                (target, 1) for target in seq(proxy.get("target_list"))]
        targets: dict[tuple[str, int], int] = {}
        places = set()
        slashed = False
        for raw, weight in choices:
            if isinstance(raw, str) and "://" not in raw and balanced:
                raw = f"{data.get('protocol') or 'http'}://{raw}"
            try:
                scheme, host, port, path = util.split_url(raw, {"http": 80, "https": 443})
            except util.UrlProblem as problem:
                spec.refuse(f"its target cannot be used: {problem}")
                return
            if util.normalize_backend_host(host) is None:
                spec.refuse("its target host is not a plain host name or address")
                return
            if weight is None or weight < 0:
                spec.refuse("a target weight is not a whole number")
                return
            places.add((scheme, path.rstrip("/")))
            slashed = slashed or path.endswith("/")
            if weight:
                targets[(host, port)] = targets.get((host, port), 0) + weight
        if any(scheme == "https" for scheme, _path in places) and self.gateway.backend_identity:
            spec.refuse(_BACKEND_IDENTITY)
            return
        if len(places) != 1 or not targets:
            spec.refuse("its load-balanced targets differ in scheme or path" if targets else
                        "its load balancer has no target")
            return
        (scheme, base), = places
        problem = util.backend_path_problem(base) if base else None
        if problem:
            spec.refuse(f"its target path cannot be used ({problem})")
            return
        insecure = mapping(proxy.get("transport")).get("ssl_insecure_skip_verify") is True or self.gateway.skip_verify
        tls = TlsSpec(verify=not insecure)
        if len(targets) == 1:
            (host, port), = targets
            spec.backend = BackendRef(scheme, host, port, tls=tls)
        else:
            key = f"{spec.name}-{len(self.plan.upstreams) + 1}"
            self.plan.upstreams[key] = UpstreamSpec(
                key=key, name=spec.name, ref=spec.ref, tls=tls,
                targets=[Target(host, port, weight) for (host, port), weight in targets.items()])
            spec.backend = BackendRef(scheme, upstream_key=key, tls=tls)
        spec.backend_path = base + forwarded or None
        if spec.strip and base and slashed and proxy.get("disable_strip_slash") is True:
            self.report.info("tyk-target-slash", spec.ref,
                             "For a request to the listen path itself without a trailing slash, Tyk calls the target "
                             "path with the slash it is written with and Ferrum calls it without one.")
        elif spec.strip and base:
            self.report.info("tyk-target-slash", spec.ref,
                             "For a request to the listen path itself with a trailing slash, Tyk calls the target "
                             "path without the slash and Ferrum calls it with one.")

    # ------------------------------------------------------------ access checks

    def _cors(self, data: dict, spec: RouteSpec) -> None:
        cors = mapping(data.get("CORS"))
        if cors.get("enable") is not True:
            return
        if cors.get("options_passthrough") is True:
            spec.refuse("its CORS settings pass OPTIONS requests on without any check")
            return
        credentials = cors.get("allow_credentials") is True
        config, problem = cors_config(
            cors.get("allowed_origins") or ["*"], cors.get("allowed_methods") or ["GET", "POST", "HEAD"],
            cors.get("allowed_headers") or ["Accept", "Content-Type", "X-Requested-With"],
            cors.get("exposed_headers") or None, credentials or None, cors.get("max_age") or None, None,
            unmatched_preflights="ignore")
        if config is None:
            spec.refuse(f"its CORS settings cannot be reproduced: {problem}")
            return
        if credentials and "*" in config["allowed_origins"]:
            self.report.warning("tyk-cors-credentials", spec.ref,
                                "CORS allows every origin together with credentials. Ferrum leaves the credentials "
                                "header out in that case, so browsers keep responses to such requests from scripts.",
                                "List the origins that need credentials.")
        spec.plugins.append(PluginSpec("cors", config, spec.ref))

    def _ip_lists(self, data: dict, spec: RouteSpec) -> None:
        lists = {}
        for key, name, flag in (("allow", "allowed_ips", "enable_ip_whitelisting"),
                                ("deny", "blacklisted_ips", "enable_ip_blacklisting")):
            if data.get("ip_access_control_disabled") is True and data.get(flag) is not True:
                continue
            entries = seq(data.get(name))
            if entries:
                addresses = [util.canonical_cidr(entry) if isinstance(entry, str) and _IP_ENTRY.fullmatch(entry)
                             else None for entry in entries]
                if None in addresses:
                    spec.refuse("an IP list has an entry that is no address or network")
                    return
                lists[key] = addresses
        if not lists:
            return
        if not self.ctx.tyk_clients_connect_directly:
            spec.refuse("its IP lists depend on the client address Tyk takes from request headers")
            self.report.error(
                "tyk-client-ip-unverified", spec.ref,
                "Tyk checks IP lists against X-Real-IP or X-Forwarded-For when a request has one, from any sender. "
                "Ferrum checks the connection's address. Behind a load balancer in an allowed range the migrated list "
                "would let every client in, so the API was refused.",
                f"If clients connect to the gateway directly, convert again with {TYK_CLIENT_IP_ASSERTION_FLAG}. "
                "Otherwise set FERRUM_TRUSTED_PROXIES and recreate the lists by hand.")
            return
        self.client_ip_asserted_used = True
        spec.plugins.append(PluginSpec("ip_restriction", lists, spec.ref))

    def _authentication(self, api: _Api, spec: RouteSpec, version: dict, middleware: Middleware) -> None:
        data = api.definition.data
        if data.get("use_keyless") is True:
            if data.get("use_mutual_tls_auth") is True:  # Tyk checks certificates apart from the other methods.
                spec.refuse("it authenticates clients with client certificates, which is not migrated")
            return
        methods = {method for key, method in _AUTH_METHODS.items()
                   if data.get(key) is True or key == "external_oauth" and mapping(data.get(key)).get("enabled") is True}
        # Without any method Tyk asks for one of its API keys.
        method = methods.pop() if methods else "token"
        if methods:
            spec.refuse("it requires several authentication methods at once")
            return
        build = {"token": self._token, "basic": self._basic, "jwt": self._jwt}.get(method)
        if build is None:
            spec.refuse(f"it authenticates clients with {method}, which is not migrated")
            return
        for plugin in build(api, spec, version, middleware):
            plugin.trigger = middleware.auth_trigger
            spec.plugins.append(plugin)
        if self._strip(api) and middleware.auth_trigger:
            # Tyk removes credentials from every request; here the authentication plugin does, where it runs.
            config = self._auth_config(data, {"token": "authToken"}.get(method, method))
            header, parameter = self._locations(config, spec) or (None, None)
            rules = [request_header_rule("remove", header)[0]] if header else []
            rules += [query_rule("remove", parameter)[0]] if parameter else []
            spec.plugins.append(PluginSpec("request_transformer", {"rules": [rule for rule in rules if rule]}, spec.ref,
                                           trigger={"when": not_(middleware.auth_trigger["when"])}))

    def _auth_config(self, data: dict, name: str) -> dict:
        configs = mapping(data.get("auth_configs"))
        return mapping(configs[name] if name in configs else {} if name == "basic" else data.get("auth"))

    def _locations(self, config: dict, spec: RouteSpec) -> tuple[str | None, str | None] | None:
        """The header and the query parameter that carry the credential; None when neither does."""
        header = str(config.get("auth_header_name") or "Authorization")
        parameter = str(config.get("param_name") or header) if config.get("use_param") is True else None
        found = None if config.get("disable_header") is True else header, parameter
        if found == (None, None):
            spec.refuse("it takes credentials from a cookie only")
            return None
        if found[0] is not None and not header_name_ok(found[0]) or parameter is not None and re.search(r"\s", parameter):
            spec.refuse("the name of its credential header or parameter is not usable")
            return None
        if config.get("use_cookie") is True:
            self.report.error("tyk-credential-cookie", spec.ref,
                              "Clients may also send the credential in a cookie. Ferrum reads only the header or query "
                              "parameter, so clients that use the cookie get 401. The cookie is passed on to the backend.")
        return found

    def _token(self, api: _Api, spec: RouteSpec, version: dict, middleware: Middleware) -> list[PluginSpec]:
        config = self._auth_config(api.definition.data, "authToken")
        if config.get("use_certificate") is True or config.get("validate_signature") is True:
            spec.refuse("it combines API keys with client certificates or signatures")
            return []
        locations = self._locations(config, spec)
        if locations is None:
            return []
        header, parameter = locations
        places = ([f"header:{header}"] if header else []) + ([f"query:{parameter}"] if parameter else [])
        self._report_credentials(api, spec, "API keys", "a keyauth credential",
                                 f" Ferrum compares the whole value of the header, so register the key as clients send "
                                 "it, with the word Bearer in front where they do." if header else "")
        return [PluginSpec("key_auth", {"key_location": places[0] if len(places) == 1 else places,
                                        "hide_credentials": self._strip(api)}, spec.ref), self._access(api, spec)]

    def _basic(self, api: _Api, spec: RouteSpec, version: dict, middleware: Middleware) -> list[PluginSpec]:
        data = api.definition.data
        config = self._auth_config(data, "basic")
        if mapping(data.get("basic_auth")).get("extract_from_body") is True:
            spec.refuse("it takes user names and passwords from the request body")
            return []
        if config.get("disable_header") is True or str(config.get("auth_header_name") or "Authorization").lower() \
                != "authorization":
            spec.refuse("it takes user names and passwords from another place than the Authorization header")
            return []
        self._report_credentials(api, spec, "users and passwords", "a basicauth credential", "")
        return [PluginSpec("basic_auth", {"hide_credentials": self._strip(api)}, spec.ref), self._access(api, spec)]

    @staticmethod
    def _strip(api: _Api) -> bool:
        return api.definition.data.get("strip_auth_data") is True

    @staticmethod
    def _group(api: _Api) -> str:
        group = f"tyk-api-{api.id or api.name}"
        if len(group.encode("utf-8")) > MAX_GROUP_BYTES:  # A cut name alone could be the group of another API.
            group = f"{group.encode('utf-8')[:200].decode('utf-8', 'ignore')}-{util.short_hash(group)}"
        return group

    def _access(self, api: _Api, spec: RouteSpec) -> PluginSpec:
        """Tyk lets a key into the APIs of its access rights; here that is membership in the API's group."""
        return PluginSpec("access_control", {"allowed_groups": [self._group(api)]}, spec.ref)

    def _report_credentials(self, api: _Api, spec: RouteSpec, what: str, credential: str, note: str) -> None:
        self.report.error(
            "tyk-credentials-not-migrated", spec.ref,
            f"Tyk keeps {what} in Redis, usually hashed, together with each key's access rights, rate limit and quota. "
            "None of this is in the input, so every request that needs a credential gets 401 or 403 until you add "
            "consumers.",
            f"For every key that may use this API create a Ferrum consumer with {credential} and the ACL group "
            f"'{safe_label(self._group(api))}'.{note} Recreate per-key limits and quotas with rate_limiting.")

    # --------------------------------------------------------------------- JWT

    def _jwt(self, api: _Api, spec: RouteSpec, version: dict, middleware: Middleware) -> list[PluginSpec]:
        data, extra = api.definition.data, api.definition.jwt
        locations = self._locations(self._auth_config(data, "jwt"), spec)
        if locations is None:
            return []
        urls = self._key_sets(data)
        for active, reason in (
                (str(data.get("jwt_signing_method") or "").lower() not in ("rsa", "ecdsa"),
                 "it verifies tokens with a shared secret"),
                (urls is None, "its JWT keys do not come from an https key set URL"),
                (fields.is_set(data.get("jwt_client_base_field")) and not fields.is_set(data.get("jwt_policy_field_name")),
                 "it finds the policy of a token through a client's API key"),
                (fields.is_set(mapping(mapping(data.get("scopes")).get("jwt")).get("scope_to_policy"))
                 or fields.is_set(data.get("jwt_scope_to_policy_mapping")), "it maps token scopes to policies"),
                (fields.is_set(extra.get("customClaimValidation")) or fields.is_set(extra.get("jtiValidation")),
                 "it checks token claims Ferrum cannot check the same way"),
                (len(seq(extra.get("subjectClaims"))) > 1 or len(seq(extra.get("basePolicyClaims"))) > 1,
                 "it looks for the user or policy in several claims")):
            if active:
                spec.refuse(reason)
        if spec.refusals or urls is None:
            return []
        identity = str((seq(extra.get("subjectClaims")) or [data.get("jwt_identity_base_field")])[0] or "sub")
        claims: dict[str, list[str]] = {}
        policies = self._policies(api, spec, version, claims)
        if policies is None:
            return []
        subjects, audiences, issuers = (
            str_list(extra.get(name)) for name in ("allowedSubjects", "allowedAudiences", "allowedIssuers"))
        if subjects is None or audiences is None or issuers is None or "" in (*subjects, *audiences, *issuers):
            spec.refuse("its allowed token subjects, audiences or issuers are not lists of names")
            return []
        if subjects and data.get("jwt_skip_kid") is not True:
            spec.refuse("it compares its allowed subjects with the key id of a token (skipKid is off)")
            return []
        if subjects:
            # The policy may be named by the same claim; both checks must hold.
            claims[identity] = [value for value in claims.get(identity, subjects) if value in subjects]
            if not claims[identity]:
                spec.refuse("no allowed token subject names a policy that opens it")
                return []
        if any("." in name or len(values) > 16 or any(not 0 < len(text.encode("utf-8")) <= 256
                                                      for text in (name, *values)) for name, values in claims.items()):
            spec.refuse("it checks a nested or overlong claim, or more than 16 values of one")
            return []
        header, parameter = locations
        provider: dict[str, Any] = {}
        if header:
            provider["from_headers"] = [{"name": header, "prefix": "Bearer "} if header.lower() == "authorization"
                                        else {"name": header}]
        if parameter:
            provider["from_params"] = [parameter]
        if audiences:
            provider["audiences"] = audiences
        if claims:
            provider["required_claims"] = claims
        skews = [util.as_int(data.get(f"jwt_{name}_validation_skew") or 0) or 0 for name in ("expires_at", "not_before")]
        provider |= {"forward_original_token": not self._strip(api), "require_exp": False,
                     "consumer_identity_claim": identity, "clock_skew_seconds": max(0, min(300, *skews))}
        if len(urls) > 8 or len(issuers) * len(urls) > 64:
            spec.refuse("it has more token issuers or key sets than Ferrum accepts")
            return []
        providers = [{"jwks_uri": url, **({"issuer": issuer} if issuer else {}), **provider}
                     for issuer in issuers or [None] for url in urls]
        if not audiences:
            self.report.error(
                "tyk-jwt-audience", spec.ref,
                "The API accepts tokens for any audience. Ferrum refuses a token with an aud claim unless its audience "
                "is configured, so most identity providers' tokens get 401.",
                "Add the audiences this API accepts to providers[].audiences of its jwks_auth plugin.")
        self.report.warning(
            "tyk-jwt-checks", spec.ref,
            "Ferrum's token checks are stricter in places: it refuses OpenID Connect ID tokens, wants the word Bearer "
            "in the Authorization header, and never applies more than 300 seconds of clock skew. Tokens without exp are "
            "accepted, as in Tyk. Ferrum is wider in three details: it accepts every signature algorithm of the keys in "
            "the key set, tokens dated in the future, and a policy or user claim that is a list with a fitting item.",
            "Set require_exp to true if every token has an expiry time.")
        return [PluginSpec("jwks_auth", {"providers": providers}, spec.ref),
                *self._policy_limits(api, spec, policies, middleware)]

    @staticmethod
    def _key_sets(data: dict) -> list[str] | None:
        """The key set URLs, or None when a key comes from anywhere else."""
        # Tyk reads the list of a Tyk OAS definition only (``gateway/mw_jwt.go``).
        listed = seq(data.get("jwt_jwks_uris")) if data.get("is_oas") is True else []
        urls = [mapping(entry).get("url") for entry in listed] or [data.get("jwt_source") or ""]
        result = []
        for url in urls:
            if isinstance(url, str) and "://" not in url:
                try:
                    url = base64.b64decode(url, validate=True).decode("utf-8")
                except (binascii.Error, UnicodeDecodeError, ValueError):
                    return None
            try:
                scheme, host, _port, _path = util.split_url(url, {"http": 80, "https": 443})
            except util.UrlProblem:
                return None
            if scheme != "https" and not is_loopback_ip_literal(host):
                return None
            result.append(url)
        return result

    def _policies(self, api: _Api, spec: RouteSpec, version: dict,
                  claims: dict[str, list[str]]) -> dict[str, dict] | None:
        """The policies a valid token can get, by id. All of them open this API; None when the API was refused.

        Tyk refuses a token without a policy (``gateway/mw_jwt.go``). A policy named by a claim becomes a required
        claim; default policies need none.
        """
        data = api.definition.data
        named = (seq(api.definition.jwt.get("basePolicyClaims")) or [data.get("jwt_policy_field_name")])[0]
        defaults = [str(item) for item in seq(data.get("jwt_default_policies"))]
        versioned = mapping(data.get("version_data")).get("not_versioned") is not True
        granting = {identifier: policy for identifier, policy in self.policies.items()
                    if policy is not None and self._grants(policy, api, version.get("name") if versioned else None)}
        if named:
            if not granting:
                spec.refuse("no policy in the input opens it to token users")
                return None
            claims[str(named)] = sorted(granting)
            if defaults:
                self.report.error(
                    "tyk-jwt-default-policy", spec.ref,
                    "Tokens without the policy claim get the default policies in Tyk. The migrated route refuses them.",
                    "Issue tokens with the policy claim, or drop the required claim if every token may use the API.")
            return granting
        if not defaults or any(item not in granting for item in defaults):
            spec.refuse("its default policies are not in the input or do not open it to every token")
            return None
        return {item: granting[item] for item in defaults}

    @staticmethod
    def _grants(policy: dict, api: _Api, version: str | None) -> bool:
        """Whether Tyk accepts the policy and it opens the whole API, or this version of it."""
        partitions = mapping(policy.get("partitions"))
        right = mapping(policy.get("access_rights")).get(api.id)
        if not isinstance(right, dict) or policy.get("is_inactive") is True or policy.get("active") is False:
            return False
        parts = [partitions.get(name) is True for name in ("quota", "rate_limit", "acl", "complexity")]
        if any(parts) and (partitions.get("acl") is not True or partitions.get("per_api") is True):
            return False
        if (policy.get("org_id") or "") != (api.definition.data.get("org_id") or ""):
            return False
        if any(fields.is_set(right.get(key)) for key in ("allowed_urls", "endpoints")):
            return False
        # A field this tool does not know may narrow the policy.
        if any(table.unknown(item, "") for table, item in (
                (fields.POLICY, policy), (fields.PARTITIONS, partitions), (fields.ACCESS_RIGHT, right),
                (fields.API_LIMIT, mapping(right.get("limit"))))):
            return False
        return version is None or version in seq(right.get("versions"))

    def _policy_limits(self, api: _Api, spec: RouteSpec, policies: dict[str, dict],
                       middleware: Middleware) -> list[PluginSpec]:
        """The policies' rate limit and quota, counted per token user.

        A policy has one budget for all of its APIs, unless it sets the limits of an API on their own
        (``internal/policy/apply.go``), so the APIs of a policy share one Ferrum instance.
        """
        data = api.definition.data
        found: list[tuple] = []  # not a set: a malformed limit may be a list
        owners, shared = set(), False
        for identifier, policy in policies.items():
            rights = mapping(policy.get("access_rights"))
            own = mapping(mapping(rights.get(api.id)).get("limit"))
            separate = mapping(policy.get("partitions")).get("per_api") is True and fields.is_set(own)
            limit = own if separate else policy
            owners.add(f"api-{api.id}" if separate else f"policy-{identifier}")
            shared = shared or not separate and len(rights) > 1
            limits = ((limit.get("rate") or 0, limit.get("per") or 0),
                      (limit.get("quota_max") or 0, limit.get("quota_renewal_rate") or 0))
            if limits not in found:
                found.append(limits)
        if len(found) != 1:
            spec.refuse("its policies have different rate limits or quotas, which Ferrum cannot tell apart by token")
            return []
        (rate, quota), = found
        plugins = []
        for (number, window), disabled in ((rate, data.get("disable_rate_limit")), (quota, data.get("disable_quota"))):
            if disabled is True or isinstance(number, (int, float)) and number <= 0:
                continue  # Tyk reads zero and negative numbers as "no limit".
            config = middleware.limit_config(number, window, "consumer")
            if config is None:
                spec.refuse("a policy's rate limit or quota is not a whole number Ferrum can count, or never renews")
                return []
            if all(plugin.config != config for plugin in plugins):  # One counter serves two equal limits.
                plugins.append(PluginSpec("rate_limiting", config, spec.ref, shared_key="+".join(sorted(owners))))
        if plugins and shared and (len(owners) > 1 or middleware.auth_trigger):
            self.report.error(
                "tyk-policy-limit-scope", spec.ref,
                "A policy's rate limit and quota cover all of its APIs together. Here Ferrum counts them for this API "
                "on its own, because the API accepts several policies or has paths without authentication, so a user "
                "of several APIs can send more in total.", "Lower the limits if the total matters.")
        return plugins


def _mistyped_settings(data: dict) -> bool:
    """Whether a setting that limits access would read as unset, although it is not.

    Tyk does not load a definition with a value of another type, and it reads field names without regard to case. (The
    tables in ``tyk_fields`` refuse a name in another case in the objects they cover.)
    """
    versions, proxy = mapping(data.get("version_data")), mapping(data.get("proxy"))
    if any(name not in _SWITCH_NAMES and str(name).lower() in _SWITCH_NAMES
           for section in (*(data.get(key) for key in _UNLISTED), proxy.get("service_discovery"),
                           proxy.get("dns_discovery")) for name in mapping(section)):
        return True
    return bool(mistyped(data, _ACCESS_TYPES) or mistyped(mapping(data.get("graphql")), {"enabled": bool})
                or mistyped(mapping(data.get("global_rate_limit")), _LIMIT_TYPES)
                or mistyped(versions, {"versions": dict, "not_versioned": bool})
                or any(version is not None and _mistyped_version(version)
                       for version in mapping(versions.get("versions")).values()))


def _mistyped_version(version: Any) -> bool:
    if not isinstance(version, dict) or mistyped(version, _VERSION_TYPES):
        return True
    lists, older = mapping(version.get("extended_paths")), mapping(version.get("paths"))
    return bool(mistyped(lists, dict.fromkeys(fields.EXTENDED_PATHS.read, list)) or mistyped(
        older, dict.fromkeys(("ignored", "white_list", "black_list"), list)) or any(
            mistyped(mapping(entry), _LIMIT_TYPES)
            for name in fields.EXTENDED_PATHS.read for entry in seq(lists.get(name))))


def _folded(section: Any) -> dict:
    """An object of tyk.conf by lower-case names: Go reads field names without regard to case."""
    return {str(key).lower(): value for key, value in mapping(section).items()}


def _expires(value: Any) -> bool:
    """Whether an expiry date is set. The year 3000 is what Tyk's own templates write for "never".

    Tyk treats an API whose date it cannot read as expired.
    """
    if value in (None, "", "-1"):
        return False
    try:
        return len(value) != 16 or datetime.strptime(value, "%Y-%m-%d %H:%M").year < 3000
    except (TypeError, ValueError):
        return True
