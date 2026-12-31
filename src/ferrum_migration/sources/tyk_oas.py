"""Tyk OAS definitions (an OpenAPI document with ``x-tyk-api-gateway``) in the shape of a classic definition.

Tyk itself turns the extension into a classic definition when it loads the API (``ExtractTo`` in ``apidef/oas``), so one
translator serves both. What has no classic form is kept beside it: mock responses, which a Tyk OAS API answers after
authentication, and the newer JWT checks.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from typing import Any

from .. import util
from ..errors import InputError
from . import tyk_fields as fields
from .common import mapping, seq

EXTENSION = "x-tyk-api-gateway"
STREAMING_EXTENSION = "x-tyk-streaming"
_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_PARAMETER = re.compile(r"\{[^}]+\}")
#: The settings that decide whether and where an API is served, which a refusal needs too.
_PLACE = frozenset("""server.listenPath.value server.customDomain server.customDomain.name server.customDomain.enabled
                      info.state.active info.state.internal""".split())


@dataclass
class Definition:
    """One API: ``data`` is a classic definition, whatever form the input had."""

    data: dict
    is_oas: bool = False
    #: Why the API cannot be translated.
    refusals: list[str] = field(default_factory=list)
    #: Fields no table lists.
    unknown: list[str] = field(default_factory=list)
    #: Features that are left out, for one report entry.
    omitted: list[str] = field(default_factory=list)
    #: Mock responses of a Tyk OAS API, in the order Tyk tries them, among declared paths that have none.
    mocks: list[dict] = field(default_factory=list)
    #: Settings of the JWT scheme without a classic field.
    jwt: dict = field(default_factory=dict)
    #: Lists of endpoint entries without a classic list: what they are and their entries.
    refused_endpoints: list[tuple[str, dict]] = field(default_factory=list)


def is_document(item: Any) -> bool:
    return isinstance(item, dict) and isinstance(item.get(EXTENSION), dict)


def lower(document: dict) -> Definition:
    result = Definition({}, is_oas=True)
    wrong: list[str] = []
    extension = _normalized(document[EXTENSION], fields.OAS_SHAPE, "", wrong)
    _check(result, fields.EXTENSION, extension, f"{EXTENSION}.")
    if fields.is_set(document.get(STREAMING_EXTENSION)):
        result.refusals.append("it defines Tyk streams, which have no Ferrum equivalent")
    data = result.data
    data["is_oas"] = True
    data["proxy"] = {}
    version: dict[str, Any] = {"name": "", "use_extended_paths": True, "extended_paths": {}}
    data["version_data"] = {"not_versioned": True, "versions": {"": version}}
    if wrong:
        state = mapping(mapping(extension.get("info")).get("state"))
        if {"info", "info.state"} & set(wrong) and (state.get("active") is False or state.get("internal") is True):
            # The API would be left out, with its refusal, although a copy of its settings may say that it is served.
            raise InputError("a Tyk OAS document sets info twice, and one of the two turns the API off or makes it internal")
        names = fields.field_names(wrong)
        result.refusals.append(f"settings have a value of the wrong type or are set twice ({names})")
    _info(result, mapping(extension.get("info")))
    _upstream(result, mapping(extension.get("upstream")), version)
    _server(result, mapping(extension.get("server")))
    _authentication(result, document, mapping(mapping(extension.get("server")).get("authentication")))
    middleware = mapping(extension.get("middleware"))
    _check(result, fields.MIDDLEWARE, middleware, "middleware.")
    if any(fields.is_set(middleware.get(key)) for key in ("mcpTools", "mcpResources", "mcpPrompts")):
        result.refusals.append("it is an MCP proxy")
    _global(result, mapping(middleware.get("global")), version)
    _operations(result, document, mapping(middleware.get("operations")), version["extended_paths"])
    return result


def _check(result: Definition, table: fields.Fields, item: dict, path: str) -> None:
    result.unknown += table.unknown(item, path)
    result.omitted += [label for label in table.dropped(item) if label not in result.omitted]


def _enabled(section: Any) -> bool:
    return mapping(section).get("enabled") is True


def _normalized(value: Any, shape: fields.Shape, path: str, wrong: list[str]) -> Any:
    """``value`` with the field names of ``shape``, because Go reads field names without regard to case.

    ``wrong`` gets the settings of another type than Tyk's, which would read as off, and the names that are set twice.
    """
    if shape is None or value is None:
        return value
    if isinstance(shape, fields.MapOf):
        # The keys are names of the input, such as operation IDs.
        if isinstance(value, dict):
            return {key: _normalized(item, shape.shape, path, wrong) for key, item in value.items()}
    elif isinstance(shape, list):
        if isinstance(value, list):
            return [_normalized(item, shape[0], path, wrong) for item in value]
    elif isinstance(shape, dict):
        if isinstance(value, dict):
            names, result = {name.lower(): name for name in shape}, {}
            for key, item in value.items():
                name = key if key in shape else names.get(str(key).lower(), key)
                where = f"{path}.{name}".lstrip(".") if name in shape else path
                item = _normalized(item, shape.get(name), where, wrong)
                if name in result:
                    wrong.append(where)
                    item = _merged(result[name], item, where)
                result[name] = item
            return result
    elif isinstance(value, shape):
        return value
    wrong.append(path)
    return None


def _merged(first: Any, second: Any, path: str) -> Any:
    """The value of a setting that is there twice. Go reads the second object into the first one.

    The API is refused, but the refusal needs the place of the API: if that is not clear, a wider API could serve the
    requests of this one.
    """
    if isinstance(first, dict) and isinstance(second, dict):
        return first | {key: _merged(first[key], value, f"{path}.{key}") if key in first else value
                        for key, value in second.items()}
    if path in _PLACE and first != second:
        raise InputError(f"a Tyk OAS document sets {path} twice, with different values")
    return first if second is None else second


def seconds(value: Any) -> float | None:
    """A Tyk duration (``10s``, ``1m30s``) in seconds."""
    milliseconds = util.parse_go_duration_ms(value, allow_unitless_float=False)
    return None if milliseconds is None else milliseconds / 1000


def _info(result: Definition, info: dict) -> None:
    _check(result, fields.INFO, info, "info.")
    state = mapping(info.get("state"))
    _check(result, fields.STATE, state, "info.state.")
    result.data.update(api_id=info.get("id"), org_id=info.get("orgId"), name=info.get("name"),
                       expiration=info.get("expiration"), active=state.get("active"), internal=state.get("internal"))
    if _enabled(info.get("versioning")):
        result.data["definition"] = {"enabled": True}


def _upstream(result: Definition, upstream: dict, version: dict) -> None:
    _check(result, fields.UPSTREAM, upstream, "upstream.")
    data, proxy = result.data, result.data["proxy"]
    proxy["target_url"] = upstream.get("url")
    proxy["preserve_host_header"] = _enabled(upstream.get("preserveHostHeader"))
    proxy["disable_strip_slash"] = _enabled(upstream.get("preserveTrailingSlash"))
    proxy["service_discovery"] = {"use_discovery_service": _enabled(upstream.get("serviceDiscovery"))}
    proxy["dns_discovery"] = {"enabled": _enabled(upstream.get("dnsDiscovery"))}
    transport = mapping(upstream.get("tlsTransport"))
    _check(result, fields.TLS_TRANSPORT, transport, "upstream.tlsTransport.")
    egress = mapping(upstream.get("proxy"))
    proxy["transport"] = {"ssl_insecure_skip_verify": transport.get("insecureSkipVerify"),
                          "proxy_url": egress.get("url") if _enabled(egress) else ""}
    balancing = mapping(upstream.get("loadBalancing"))
    if _enabled(balancing) and seq(balancing.get("targets")):
        proxy["enable_load_balancing"] = True
        proxy["check_host_against_uptime_tests"] = balancing.get("skipUnavailableHosts")
        proxy["weighted_targets"] = [(mapping(target).get("url"), util.as_int(mapping(target).get("weight")))
                                     for target in seq(balancing.get("targets"))]
    if _enabled(upstream.get("uptimeTests")):
        result.omitted.append("uptime tests")
    limit = mapping(upstream.get("rateLimit"))
    data["global_rate_limit"] = _rate(result, limit) | {"disabled": not _enabled(limit)}
    timeout = mapping(upstream.get("enforceTimeout"))
    version["global_enforce_timeout"] = timeout.get("duration")
    version["global_enforce_timeout_disabled"] = not _enabled(timeout)
    if _enabled(upstream.get("mutualTLS")):
        data["upstream_certificates"] = mapping(upstream["mutualTLS"]).get("domainToCertificateMapping")
    if _enabled(upstream.get("certificatePinning")):
        data["pinned_public_keys"] = mapping(upstream["certificatePinning"]).get("domainToPublicKeysMapping")
    data["upstream_auth"] = {"enabled": _enabled(upstream.get("authentication"))}


def _rate(result: Definition, limit: dict) -> dict:
    per = seconds(limit.get("per"))
    if per is None and fields.is_set(limit.get("per")):
        result.refusals.append("a rate limit period is not a duration")
    return {"rate": limit.get("rate"), "per": per}


def _server(result: Definition, server: dict) -> None:
    _check(result, fields.SERVER, server, "server.")
    data = result.data
    listen_path = mapping(server.get("listenPath"))
    data["proxy"]["listen_path"] = listen_path.get("value")
    data["proxy"]["strip_listen_path"] = listen_path.get("strip")
    data["protocol"], data["listen_port"] = server.get("protocol"), server.get("port")
    data["use_mutual_tls_auth"] = _enabled(server.get("clientCertificates"))
    tags = mapping(server.get("gatewayTags"))
    data["tags"], data["tags_disabled"] = tags.get("tags"), not _enabled(tags)
    domain = mapping(server.get("customDomain"))
    data["domain"], data["domain_disabled"] = domain.get("name"), not _enabled(domain)
    data["certificates"] = domain.get("certificates") if _enabled(domain) else []
    addresses = mapping(server.get("ipAccessControl"))
    data["ip_access_control_disabled"] = not _enabled(addresses)
    data["allowed_ips"], data["blacklisted_ips"] = addresses.get("allow"), addresses.get("block")
    if fields.is_set(server.get("mcp")):
        result.refusals.append("it is an MCP server")


# ------------------------------------------------------------ authentication

def _sources(scheme: dict) -> dict:
    header, query, cookie = (mapping(scheme.get(key)) for key in ("header", "query", "cookie"))
    return {"disable_header": not _enabled(header), "auth_header_name": header.get("name"),
            "use_param": _enabled(query), "param_name": query.get("name"),
            "use_cookie": _enabled(cookie), "cookie_name": cookie.get("name")}


def _authentication(result: Definition, document: dict, settings: dict) -> None:
    _check(result, fields.AUTHENTICATION, settings, "server.authentication.")
    data = result.data
    data["use_keyless"] = not _enabled(settings)
    data["strip_auth_data"] = settings.get("stripAuthorizationData")
    data["auth_configs"] = {}
    data["enable_signature_checking"] = _enabled(settings.get("hmac"))
    data["use_openid"] = _enabled(settings.get("oidc"))
    data["custom_plugin_auth_enabled"] = _enabled(settings.get("custom"))
    if data["use_keyless"]:
        return
    if _enabled(settings.get("certificateAuth")):
        result.refusals.append("it authenticates clients by certificate")
    if _enabled(settings.get("protectedResourceMetadata")):
        result.refusals.append("it serves OAuth protected resource metadata")
    tyk_schemes = mapping(settings.get("securitySchemes"))
    declared = mapping(mapping(document.get("components")).get("securitySchemes"))
    requirements = [item for item in seq(document.get("security")) if isinstance(item, dict)]
    if settings.get("securityProcessingMode") == "compliant":
        requirements += [dict.fromkeys(name for name in item if isinstance(name, str))
                         for item in seq(settings.get("security")) if isinstance(item, list)]
        if len(requirements) > 1:
            result.refusals.append("it accepts any one of several authentication methods")
            return
    for name in (requirements[0] if requirements else {}):
        _scheme(result, mapping(declared.get(name)), mapping(tyk_schemes.get(name)))


def _scheme(result: Definition, declared: dict, settings: dict) -> None:
    data, configs = result.data, result.data["auth_configs"]
    kind, scheme = declared.get("type"), str(declared.get("scheme") or "").lower()
    if kind == "apiKey":
        _check(result, fields.TOKEN, settings, "securitySchemes.")
        if "authToken" in configs:
            result.refusals.append("it requires several API keys at once")
        config = _sources(settings)
        config["use_certificate"] = settings.get("enableClientCertificate")
        config["validate_signature"] = _enabled(settings.get("signatureValidation"))
        name = declared.get("name")
        if declared.get("in") == "header":
            config.update(disable_header=False, auth_header_name=name)
        elif declared.get("in") == "query":
            config.update(use_param=True, param_name=name)
        elif declared.get("in") == "cookie":
            config.update(use_cookie=True, cookie_name=name)
        configs["authToken"] = config
        data["use_standard_auth"] = _enabled(settings)
    elif kind == "http" and scheme == "bearer" and declared.get("bearerFormat") == "JWT":
        _check(result, fields.JWT, settings, "securitySchemes.")
        if "jwt" in configs:
            result.refusals.append("it requires several tokens at once")
        configs["jwt"] = _sources(settings)
        data.update(
            enable_jwt=_enabled(settings), jwt_source=settings.get("source"),
            jwt_jwks_uris=settings.get("jwksURIs"), jwt_signing_method=settings.get("signingMethod"),
            jwt_identity_base_field=settings.get("identityBaseField"),
            jwt_client_base_field=settings.get("clientBaseField"), jwt_skip_kid=settings.get("skipKid"),
            jwt_policy_field_name=settings.get("policyFieldName"),
            jwt_default_policies=settings.get("defaultPolicies"),
            jwt_expires_at_validation_skew=settings.get("expiresAtValidationSkew"),
            jwt_not_before_validation_skew=settings.get("notBeforeValidationSkew"),
            jwt_issued_at_validation_skew=settings.get("issuedAtValidationSkew"),
            scopes={"jwt": {"scope_to_policy": mapping(settings.get("scopes")).get("scopeToPolicyMapping")}})
        result.jwt = {key: settings.get(key) for key in (
            "subjectClaims", "basePolicyClaims", "allowedIssuers", "allowedAudiences", "jtiValidation",
            "allowedSubjects", "customClaimValidation")}
    elif kind == "http" and scheme == "basic":
        _check(result, fields.BASIC, settings, "securitySchemes.")
        if "basic" in configs:
            result.refusals.append("it requires several user names at once")
        configs["basic"] = _sources(settings)
        data["use_basic_auth"] = _enabled(settings)
        data["basic_auth"] = {"extract_from_body": _enabled(settings.get("extractCredentialsFromBody"))}
    elif kind == "oauth2" and settings:
        data["use_oauth2"] = True
    else:
        # Tyk reads no other scheme and falls back to its own key check; the document promises something else.
        result.refusals.append("its security scheme is one Tyk does not enforce")


# --------------------------------------------------------------- middleware

def _headers(transform: dict) -> tuple[list, dict]:
    """The removed names and the added headers; a name that is no text becomes "", which no header rule accepts."""
    added = [mapping(item) for item in seq(transform.get("add"))]
    return seq(transform.get("remove")), {
        item["name"] if isinstance(item.get("name"), str) else "": item.get("value") for item in added}


def _plugins(listed: Any, older: Any = None) -> list[dict]:
    """Custom plugins that run. The older field holds the list in an object."""
    return [item for item in (*seq(listed), *seq(mapping(older).get("plugins"))) if _enabled(item)]


def _global(result: Definition, section: dict, version: dict) -> None:
    _check(result, fields.GLOBAL, section, "middleware.global.")
    data = result.data
    cors = mapping(section.get("cors"))
    data["CORS"] = {"enable": _enabled(cors)} | {
        classic: cors.get(name) for classic, name in (
            ("max_age", "maxAge"), ("allow_credentials", "allowCredentials"), ("exposed_headers", "exposedHeaders"),
            ("allowed_headers", "allowedHeaders"), ("options_passthrough", "optionsPassthrough"),
            ("allowed_origins", "allowedOrigins"), ("allowed_methods", "allowedMethods"))}
    data["custom_middleware"] = {
        "pre": _plugins(section.get("prePlugins"), section.get("prePlugin")),
        "post_key_auth": _plugins(section.get("postAuthenticationPlugins"), section.get("postAuthenticationPlugin")),
        "post": _plugins(section.get("postPlugins"), section.get("postPlugin")),
        "response": _plugins(section.get("responsePlugins"), section.get("responsePlugin"))}
    bundle = mapping(mapping(section.get("pluginConfig")).get("bundle"))
    data["custom_middleware_bundle"] = bundle.get("path") if _enabled(bundle) else ""
    if _enabled(section.get("cache")):
        result.omitted.append("response caching")
    for name, removed, added in (
            ("transformRequestHeaders", "global_headers_remove", "global_headers"),
            ("transformResponseHeaders", "global_response_headers_remove", "global_response_headers")):
        if _enabled(section.get(name)):
            version[removed], version[added] = _headers(section[name])
    size = mapping(section.get("requestSizeLimit"))
    version["global_size_limit"], version["global_size_limit_disabled"] = size.get("value"), not _enabled(size)
    version["ignore_endpoint_case"] = _enabled(section.get("ignoreCase"))
    data["disable_rate_limit"], data["disable_quota"] = section.get("skipRateLimit"), section.get("skipQuota")


def _path_order(first: str, second: str) -> int:
    """Tyk's order of endpoint paths (``internal/oasutil/paths.go``): more segments, then longer, then by name."""
    a, b = _PARAMETER.sub("", first), _PARAMETER.sub("", second)
    if a == b:
        a, b = second, first
    left, right = (-a.count("/"), -len(a.encode("utf-8")), a), (-b.count("/"), -len(b.encode("utf-8")), b)
    return (left > right) - (left < right)


def _resolved(document: dict, node: Any) -> dict | None:
    """``node``, or what its local reference names; None when that is not in the document."""
    for _step in range(10):
        if not isinstance(node, dict):
            return None
        reference = node.get("$ref")
        if reference is None:
            return node
        if not isinstance(reference, str) or not reference.startswith("#/"):
            return None
        node = document
        for part in reference[2:].split("/"):
            node = mapping(node).get(part.replace("~1", "/").replace("~0", "~"))
    return None


def _path_parameters(document: dict, path: str, item: dict, method: str) -> dict[str, str] | None:
    """Expressions for the restricted path parameters of an operation, or None when one cannot be written.

    Since 5.17 an allow or ignoreAuthentication entry opens only requests whose path parameters fit their schema
    (``gateway/mw_oas_validate_request.go``).
    """
    found: dict[str, dict] = {}
    for reference in (*seq(item.get("parameters")), *seq(mapping(item.get(method.lower())).get("parameters"))):
        parameter = _resolved(document, reference)
        if parameter is None:
            return None
        if parameter.get("in") == "path" and isinstance(parameter.get("name"), str):
            found[parameter["name"]] = parameter
    expressions = {}
    for name, parameter in found.items():
        if parameter.get("schema") is None:
            continue
        schema = _resolved(document, parameter["schema"])
        expression = None if schema is None else _value_expression(schema)
        if expression is None or f"{{{name}}}" not in path:
            return None  # Tyk refuses every request when a parameter with a schema is not in the path.
        if expression:
            expressions[name] = expression
    return expressions


def _value_expression(schema: dict) -> str | None:
    """An expression for the values of a schema: "" when it allows any, None when it cannot be written."""
    kind = schema.get("type")
    kind = kind[0] if isinstance(kind, list) and len(kind) == 1 else kind
    if fields.is_set(schema.get("pattern")) or fields.is_set(schema.get("minLength")) \
            or schema.get("maxLength") is not None:
        return None
    if isinstance(kind, list) and any(name in kind for name in ("integer", "number", "boolean")):
        return None
    form = schema.get("format") if schema.get("format") in ("date", "date-time", "email", "uuid") else None
    values = schema.get("enum")
    if values:
        if form or kind not in (None, "string") or not isinstance(values, list) or not all(
                isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_~-]+", value) for value in values):
            return None
        return "|".join(values)
    if kind == "integer" and not form:
        return "[+-]?[0-9]{1,18}"
    if kind == "number" and not form:
        return "[+-]?[0-9]{1,18}(?:\\.[0-9]{1,18})?"
    if kind == "boolean" and not form:
        return "1|t|T|TRUE|true|True|0|f|F|FALSE|false|False"
    if form == "uuid" and kind in (None, "string"):
        return "[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
    return None if form else ""


def _operations(result: Definition, document: dict, operations: dict, lists: dict) -> None:
    declared = {}
    paths = mapping(document.get("paths"))
    for path in sorted((path for path in paths if isinstance(path, str)), key=functools.cmp_to_key(_path_order)):
        for method in _METHODS:
            identifier = mapping(mapping(paths[path]).get(method)).get("operationId")
            if isinstance(identifier, str):
                if identifier in declared and identifier in operations:
                    result.refusals.append("several operations share an operationId that has middleware")
                declared[identifier] = (path, method.upper())
    if any(fields.is_set(operations[name]) and name not in declared for name in operations):
        result.refusals.append("middleware names an operationId the document does not declare")
    for identifier, (path, method) in declared.items():
        operation = mapping(operations.get(identifier))
        if not operation:
            continue
        parameters = _path_parameters(document, path, mapping(paths[path]), method)
        _check(result, fields.OPERATION, operation, "middleware.operations.")
        for name, target, settings in (
                ("allow", "white_list", ("ignoreCase",)), ("block", "black_list", ("ignoreCase",)),
                ("ignoreAuthentication", "ignored", ("ignoreCase",)), ("internal", "internal", ())):
            if _enabled(operation.get(name)):
                entry = {"path": path, "method": method}
                if settings:
                    entry["ignore_case"] = operation[name].get("ignoreCase")
                if name in ("allow", "ignoreAuthentication"):
                    entry["parameters"] = parameters or {}
                    if parameters is None:
                        result.refused_endpoints.append(("path parameter rules on an endpoint it opens",
                                                         {"path": path, "method": method}))
                lists.setdefault(target, []).append(entry)
        for name, target in (("transformRequestHeaders", "transform_headers"),
                             ("transformResponseHeaders", "transform_response_headers")):
            if _enabled(operation.get(name)):
                removed, added = _headers(operation[name])
                lists.setdefault(target, []).append(
                    {"path": path, "method": method, "delete_headers": removed, "add_headers": added})
        _limits(result, operation, path, method, lists)
        mock = mapping(operation.get("mockResponse"))
        if _enabled(mock):
            removed, added = _headers({"add": mock.get("headers")})
            result.mocks.append({"path": path, "method": method, "code": mock.get("code") or 200,
                                 "body": mock.get("body"), "headers": added,
                                 "from_examples": _enabled(mock.get("fromOASExamples"))})
        for name, label in (
                ("transformRequestMethod", "a request method transform"),
                ("transformRequestBody", "a request body transform"),
                ("transformResponseBody", "a response body transform"),
                ("validateRequest", "request validation"), ("virtualEndpoint", "a virtual endpoint"),
                ("scopeCheck", "an OAuth scope check"), ("exchange", "an OAuth token exchange")):
            if _enabled(operation.get(name)):
                result.refused_endpoints.append((label, {"path": path, "method": method}))
        if _plugins(operation.get("postPlugins")):
            result.refused_endpoints.append(("a custom plugin", {"path": path, "method": method}))
    if any("{" in mock["path"] for mock in result.mocks):
        # A mock on /items/{id} does not answer /items/list when the document declares that path too.
        mocked = {(mock["path"], mock["method"]) for mock in result.mocks}
        result.mocks += [{"path": path, "method": method.upper()} for path in paths
                         if isinstance(path, str) and "{" not in path for method in _METHODS
                         if method in mapping(paths[path]) and (path, method.upper()) not in mocked]
        result.mocks.sort(key=lambda mock: functools.cmp_to_key(_path_order)(mock["path"]))


def _limits(result: Definition, operation: dict, path: str, method: str, lists: dict) -> None:
    timeout = mapping(operation.get("enforceTimeout"))
    if _enabled(timeout):
        lists.setdefault("hard_timeouts", []).append(
            {"path": path, "method": method, "timeout": timeout.get("value"), "duration": timeout.get("duration")})
    size = mapping(operation.get("requestSizeLimit"))
    if _enabled(size):
        lists.setdefault("size_limits", []).append({"path": path, "method": method, "size_limit": size.get("value")})
    limit = mapping(operation.get("rateLimit"))
    if _enabled(limit):
        lists.setdefault("rate_limit", []).append({"path": path, "method": method} | _rate(result, limit))
    rewrite = mapping(operation.get("urlRewrite"))
    if _enabled(rewrite):
        lists.setdefault("url_rewrites", []).append(
            {"path": path, "method": method, "match_pattern": rewrite.get("pattern"),
             "rewrite_to": rewrite.get("rewriteTo"), "triggers": rewrite.get("triggers")})
