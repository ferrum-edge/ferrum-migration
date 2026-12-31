"""Traefik OSS dynamic configuration (file provider, YAML/TOML/JSON) ``http`` section to the IR.

Router rules are parsed (v2 and v3 syntax) and expanded to disjunctive normal
form; ``Host``/``Path``/``PathPrefix``/``Method`` are representable, anything
else (headers, queries, client IPs, regex matchers, negation) refuses the router
and poisons overlapping routes. Router priorities are compared against Ferrum's
specificity order; shadowed routes are dropped and contradictory pairs refused.

The file provider input is dynamic configuration only. Controls outside it can change how the source served a
router: the static entryPoints it is attached to (named in ``entryPoints``, or Traefik's default entryPoints) can add
TLS, client certificate options, prepended middlewares, HTTP redirections, forwarded-header trust and bind
restrictions; TLS options defined elsewhere (a ``default`` set by another provider applies to TLS routers that name
none) and routers of other providers (competing for the same hosts and paths, or mapping them to other TLS options)
are not in the input either. A missing router ``tls`` block therefore does not prove plaintext, and a ``tls`` block
does not prove that nothing else applied. Without the operator's explicit statement
(``--assert-traefik-input-includes-effective-controls``: after verification, the input includes every effective
routing, TLS and access control within the converted scope, or no additional control applies; it is the operator's
scoped representation, never verified here) every route that would forward traffic is refused. With it, the routers
are translated from the dynamic input alone, and everything the input does state (router ``tls`` and TLS options,
middlewares, explicit ``entryPoints`` lists) still applies or refuses; unresolved references and controls Ferrum
cannot reproduce (such as enabled ``sniStrict``) refuse their routes whatever the operator states.

HTTPS is translated only under one global handshake policy: the ``default`` TLS options (or Traefik's built-in
default) used by every TLS router. Traefik chooses TLS options per handshake from the SNI, for every path of the
frontend at once, and Ferrum's HTTPS listener applies one policy to every connection, so per-route SNI selection is
not reconstructed: any other TLS options in the input refuse every HTTPS route (see ``_handshake_scope``). Traefik
stores the special ``default`` options globally, without a provider qualifier, so only an unset or empty router
reference, or exactly ``default``, uses them; a qualified reference such as ``default@file`` is a different name.

Typed fields must be spelled canonically. Traefik's file provider decodes into typed structs and matches field names
case-insensitively, so ``TLS`` or ``clientauth`` select the same controls as ``tls`` and ``clientAuth``, while this
translator reads the canonical spelling only. Any typed field at the structural boundaries listed in
``_TYPED_FIELDS`` that is spelled in another letter case, or given more than once in different letter case, rejects
the whole input before any route or profile is built (``_canonical_schema_gate``). Keys that name resources
(routers, services, middlewares, serversTransports, TLS options, certificate stores) are case-sensitive identifiers
in Traefik and are never checked or folded.

Router ``parentRefs`` (Traefik v3.6 multi-layer routing) is not translated. A router with parent references is a
child: Traefik runs it inside its parents' muxer, after the parents' middlewares, under the parents' entryPoint and
TLS constraints, so it is not an independent root route and must never be projected as one. Inherited routing is not
reconstructed. A router whose ``parentRefs`` is absent or exactly an empty list is an ordinary root; any other value
on any router of the input as written (a nonempty list, an explicit null, or any other shape) rejects the whole input
before any route or profile is built, whatever the operator states (``_parent_refs_preflight``).
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .. import matching, util
from ..errors import InputError
from ..model import BackendRef, Plan, PluginSpec, ReportEntry, RouteSpec, Target, TlsSpec, UpstreamSpec, upstream_key
from ..redact import safe_label
from ..safe_load import load_structured
from . import CONTROLS_ASSERTION_FLAG
from .common import (MAX_COOKIE_TTL_SECONDS, RATE_LIMIT_CAPPED_ACTION, RATE_LIMIT_PER_NODE,
                     RATE_LIMIT_SYNC_ACTION, STREAMED_GRPC_RETRY_NOTE,
                     STREAMING_BODY_LIMIT_ACTION, WEIGHTS_ROUNDED, SourceContext,
                     add_request_rules,
                     check_route_budget, compression_config, cookie_domain_ok, cookie_path_ok, cors_config,
                     forwarded_header_rules, hash_on_value, literal_value, mapping, merge_weighted_targets, mistyped,
                     parse_percentage, rate_limit_capped_message, rate_limit_quantity, request_header_rule,
                     request_mirror_config, response_header_rule, retry_adds_buffering, retry_buffering_message, seq,
                     str_list, streaming_body_limit_message)
from .listener_tls import record_listener_tls, version_range
from .object_fields import ObjectFields, report_omitted_fields

PLATFORM = "traefik"
REPRESENTABLE_MATCHERS = {"Host", "HostHeader", "Path", "PathPrefix", "Method"}
#: Traefik's default ``forwardingTimeouts.dialTimeout``. Its default ``responseHeaderTimeout`` is 0: no limit.
DEFAULT_DIAL_TIMEOUT_MS = 30_000
#: Ferrum's nearest algorithm for a ``loadBalancer.strategy`` other than weighted round robin, and how the two differ
#: (pkg/server/service/loadbalancer).
_STRATEGIES = {
    "p2c": ("least_connections", "Ferrum compares all servers, Traefik two random ones"),
    "hrw": ("consistent_hashing", "a client address keeps its server, but it can be another one than in Traefik"),
    "leasttime": ("least_latency", "Ferrum goes by the latency alone, Traefik also by open connections and weights"),
}
#: Headers Traefik removes from requests of untrusted clients before any middleware runs, and Ferrum passes on
#: (pkg/middlewares/forwardedheaders; X-Forwarded-Prefix is handled with them, Ferrum owns or strips the others).
CLIENT_FORWARDED_HEADERS = ("x-forwarded-port", "x-forwarded-server", "x-forwarded-uri", "x-forwarded-method",
                            "x-forwarded-tls-client-cert", "x-forwarded-tls-client-cert-info")
# Traefik TLS options name applied to TLS routers that do not reference one.
DEFAULT_TLS_OPTIONS = "default"
# clientAuthType values that verify client certificates against caFiles (Traefik: required, or only if given).
VERIFYING_CLIENT_AUTH = ("RequireAndVerifyClientCert", "VerifyClientCertIfGiven")
# clientAuthType values that ask for client certificates without verifying them against a CA.
UNVERIFIED_CLIENT_AUTH = ("RequestClientCert", "RequireAnyClientCert")
#: What the operator states with ``CONTROLS_ASSERTION_FLAG`` (shared by the report and refusal texts).
CONTROLS_ASSERTION_STATEMENT = (
    "the input includes every effective routing, TLS and access control that applies within the converted scope, "
    "whether it is set in the static configuration, in this dynamic configuration or by another provider, or no "
    "additional control applies")
#: The operator checklist behind that statement (action of the default refusal; mirrored in the docs).
CONTROLS_CHECKLIST = (
    "Verify for every router in the input: (1) static entryPoints: the entryPoints it uses (named in entryPoints, or "
    "the default entryPoints of routers that name none) add no http.tls, http.middlewares, http.redirections, "
    "forwardedHeaders, proxyProtocol or address restriction, and routers naming no entryPoints share the entryPoint "
    "the other routers of their protocol use; (2) omitted TLS options: no TLS options from another provider or file "
    "apply, in particular no 'default' TLS options defined outside the input (Traefik applies them to TLS routers "
    "that name no options and to connections whose SNI no router claims); (3) SNI option conflicts: no router "
    "outside the input maps the same host names to other TLS options (Traefik then falls back to the default "
    "options); (4) competing routers: no router outside the input (another provider or file) matches the same hosts "
    "and paths on those entryPoints; (5) no middleware, service or serversTransport outside the input applies.")
#: Refusal reason for routes that would forward traffic without that statement.
CONTROLS_UNVERIFIED_REASON = (
    "controls outside the input (the static entryPoints this router is attached to, TLS options such as a 'default' "
    "set by another provider, competing routers of other providers) may add TLS, client certificate options, SNI "
    "checks, middlewares, redirections, forwarded-header trust, bind restrictions or other routing, so how the "
    f"source served it is unknown (see traefik-controls-unverified; {CONTROLS_ASSERTION_FLAG} only after verifying "
    "that the input includes every effective control)")

#: Canonical typed field names (the json/yaml/toml tags of Traefik v3.6's dynamic configuration structs) at the
#: structural boundaries that select routing, TLS and access controls. Traefik's file provider (paerser) matches
#: field names case-insensitively; this translator reads the canonical spelling only, so any other spelling is
#: refused (see ``_canonical_schema_gate``). Each field maps to None (not descended), the name of a nested typed
#: struct, ("list", struct) or ("map", struct). The keys of a "map" are resource names (routers, services,
#: middlewares, serversTransports, TLS options, certificate stores): case-sensitive identifiers that are never
#: checked or folded; only the typed fields of each entry are.
_TYPED_FIELDS: dict[str, dict[str, Any]] = {
    "configuration": {"http": "http", "tcp": None, "udp": None, "tls": "tls"},
    "http": {"routers": ("map", "router"), "services": ("map", "service"), "middlewares": ("map", "middleware"),
             "models": None, "serversTransports": ("map", "serversTransport")},
    "router": {"entryPoints": None, "middlewares": None, "service": None, "rule": None, "ruleSyntax": None,
               "priority": None, "tls": "routerTls", "observability": None, "parentRefs": None},
    "routerTls": {"options": None, "certResolver": None, "domains": ("list", "domain")},
    "domain": {"main": None, "sans": None},
    "tls": {"certificates": ("list", "certAndStores"), "options": ("map", "tlsOptions"),
            "stores": ("map", "tlsStore")},
    "certAndStores": {"certFile": None, "keyFile": None, "stores": None},
    "tlsStore": {"defaultCertificate": "certificate", "defaultGeneratedCert": "generatedCert"},
    "certificate": {"certFile": None, "keyFile": None},
    "generatedCert": {"resolver": None, "domain": "domain"},
    "tlsOptions": {"minVersion": None, "maxVersion": None, "cipherSuites": None, "curvePreferences": None,
                   "clientAuth": "clientAuth", "sniStrict": None, "alpnProtocols": None,
                   "disableSessionTickets": None, "preferServerCipherSuites": None},
    "clientAuth": {"caFiles": None, "clientAuthType": None},
    "service": {"loadBalancer": "loadBalancer", "weighted": "weighted", "mirroring": "mirroring", "failover": None,
                "highestRandomWeight": None, "middlewares": None},
    "loadBalancer": {"sticky": "sticky", "servers": ("list", "server"), "strategy": None, "healthCheck": "healthCheck",
                     "passiveHealthCheck": "passiveHealthCheck", "passHostHeader": None, "responseForwarding": None,
                     "serversTransport": None},
    "server": {"url": None, "weight": None, "preservePath": None},
    "sticky": {"cookie": "cookie"},
    "cookie": {"name": None, "secure": None, "httpOnly": None, "sameSite": None, "maxAge": None, "path": None,
               "domain": None},
    "healthCheck": {"scheme": None, "mode": None, "path": None, "method": None, "status": None, "port": None,
                    "interval": None, "unhealthyInterval": None, "timeout": None, "hostname": None,
                    "followRedirects": None, "headers": None},
    "passiveHealthCheck": {"failureWindow": None, "maxFailedAttempts": None},
    "weighted": {"services": ("list", "weightedService"), "sticky": "sticky", "healthCheck": None},
    "weightedService": {"name": None, "weight": None},
    "mirroring": {"service": None, "mirrorBody": None, "maxBodySize": None, "mirrors": ("list", "mirror"),
                  "healthCheck": None},
    "mirror": {"name": None, "percent": None},
    "serversTransport": {"serverName": None, "insecureSkipVerify": None, "rootCAs": None,
                         "certificates": ("list", "certificate"), "maxIdleConnsPerHost": None,
                         "forwardingTimeouts": "forwardingTimeouts", "disableHTTP2": None, "peerCertURI": None,
                         "peerCertSANs": None, "minVersion": None, "maxVersion": None, "cipherSuites": None,
                         "spiffe": None},
    "forwardingTimeouts": {"dialTimeout": None, "responseHeaderTimeout": None, "idleConnTimeout": None,
                           "readIdleTimeout": None, "pingTimeout": None, "readTimeout": None, "writeTimeout": None},
    # The middleware envelope: its one key names the middleware type. Types this translator reads get their config
    # checked; the others are refused or omitted by type and their configs are not read.
    "middleware": {"addPrefix": "addPrefix", "stripPrefix": "stripPrefix", "stripPrefixRegex": None,
                   "replacePath": None, "replacePathRegex": None, "chain": "chain", "ipWhiteList": "ipAllowList",
                   "ipAllowList": "ipAllowList", "headers": "headers", "errors": None, "rateLimit": "rateLimit",
                   "redirectRegex": None, "redirectScheme": "redirectScheme", "basicAuth": "basicAuth",
                   "digestAuth": None, "forwardAuth": None, "inFlightReq": None, "buffering": "buffering",
                   "circuitBreaker": None, "compress": "compress", "passTLSClientCert": None, "retry": "retry",
                   "contentType": None, "grpcWeb": "grpcWeb", "plugin": None},
    "compress": {"excludedContentTypes": None, "includedContentTypes": None, "minResponseBodyBytes": None,
                 "defaultEncoding": None, "encodings": None},
    "grpcWeb": {"allowOrigins": None},
    "addPrefix": {"prefix": None},
    "stripPrefix": {"prefixes": None, "forceSlash": None},
    "chain": {"middlewares": None},
    "ipAllowList": {"sourceRange": None, "ipStrategy": "ipStrategy", "rejectStatusCode": None},
    "ipStrategy": {"depth": None, "excludedIPs": None, "ipv6Subnet": None},
    "headers": {"customRequestHeaders": None, "customResponseHeaders": None, "accessControlAllowCredentials": None,
                "accessControlAllowHeaders": None, "accessControlAllowMethods": None,
                "accessControlAllowOriginList": None, "accessControlAllowOriginListRegex": None,
                "accessControlExposeHeaders": None, "accessControlMaxAge": None, "addVaryHeader": None,
                "allowedHosts": None, "hostsProxyHeaders": None, "sslProxyHeaders": None, "stsSeconds": None,
                "stsIncludeSubdomains": None, "stsPreload": None, "forceSTSHeader": None, "frameDeny": None,
                "customFrameOptionsValue": None, "contentTypeNosniff": None, "browserXssFilter": None,
                "customBrowserXSSValue": None, "contentSecurityPolicy": None,
                "contentSecurityPolicyReportOnly": None, "publicKey": None, "referrerPolicy": None,
                "permissionsPolicy": None, "isDevelopment": None, "featurePolicy": None, "sslRedirect": None,
                "sslTemporaryRedirect": None, "sslHost": None, "sslForceHost": None},
    "basicAuth": {"users": None, "usersFile": None, "realm": None, "removeHeader": None, "headerField": None},
    "rateLimit": {"average": None, "period": None, "burst": None, "sourceCriterion": "sourceCriterion",
                  "redis": None},
    "sourceCriterion": {"ipStrategy": "ipStrategy", "requestHeaderName": None, "requestHost": None},
    "buffering": {"maxRequestBodyBytes": None, "memRequestBodyBytes": None, "maxResponseBodyBytes": None,
                  "memResponseBodyBytes": None, "retryExpression": None, "disableRequestBuffer": None,
                  "disableResponseBuffer": None},
    "redirectScheme": {"scheme": None, "port": None, "permanent": None},
    "retry": {"attempts": None, "initialInterval": None, "timeout": None, "maxRequestBodyBytes": None,
              "status": None, "disableRetryOnNetworkError": None, "retryNonIdempotentMethod": None},
}
#: Fields of ``_TYPED_FIELDS`` that this translator does not carry over, with Traefik's default. The report names those
#: that are set to something else, and fields the table does not know. Not listed because nothing depends on them after
#: the migration: ``ruleSyntax`` (the matchers that convert mean the same in both syntaxes), ``observability``, the
#: ``domains`` of an ACME certificate, and settings of features that are refused or reported as a whole.
_OMITTED_FIELDS: dict[str, dict[str, Any]] = {
    "loadBalancer": {"responseForwarding": {"flushInterval": "100ms"}},
    "healthCheck": {"unhealthyInterval": None},
    "serversTransport": {"maxIdleConnsPerHost": 0},
    "forwardingTimeouts": {"idleConnTimeout": "90s", "readIdleTimeout": "0s", "pingTimeout": "15s"},
    "ipAllowList": {"rejectStatusCode": 403},
    "headers": {"publicKey": "", "isDevelopment": False, "featurePolicy": ""},
    "basicAuth": {"realm": "traefik"},
}
_OBJECT_FIELDS = {struct: ObjectFields(struct, frozenset(fields) - _OMITTED_FIELDS.get(struct, {}).keys(),
                                       _OMITTED_FIELDS.get(struct, {})) for struct, fields in _TYPED_FIELDS.items()}
# Case-folded field name -> canonical field name, per typed struct. str.casefold() folds at least every pair Go's
# strings.EqualFold treats as equal for these ASCII names (including the Kelvin sign and the long s), so every
# spelling Traefik would accept is caught; anything it folds beyond that is refused too (stricter).
_TYPED_FOLDS: dict[str, dict[str, str]] = {
    struct: {name.casefold(): name for name in fields} for struct, fields in _TYPED_FIELDS.items()}


def typed_field_problems(value: Any, struct: str = "configuration", path: str = "") -> list[str]:
    """Value-free paths of typed fields spelled other than canonically, or given in several letter cases.

    Only the typed fields of ``struct`` and its nested typed structs (``_TYPED_FIELDS``) are checked, and only
    beneath canonically spelled parents (a non-canonical parent already rejects the input). Map keys that name
    resources are case-sensitive identifiers and are never compared or folded. Values that are not mappings are left
    to the translator, which refuses them where it reads them. Paths use canonical names, ``<name>`` for resource
    names and ``[]`` for list items, so they never echo input.
    """
    problems: list[str] = []
    if not isinstance(value, dict):
        return problems
    fields, folds = _TYPED_FIELDS[struct], _TYPED_FOLDS[struct]
    spellings: dict[str, list[Any]] = {}
    for key in value:
        canonical = folds.get(key.casefold()) if isinstance(key, str) else None
        if canonical is not None:
            spellings.setdefault(canonical, []).append(key)
    for canonical, keys in spellings.items():
        where = f"{path}.{canonical}" if path else canonical
        if keys != [canonical]:
            problems.append(where)
            continue
        child = fields[canonical]
        item = value[canonical]
        if child is None:
            continue
        if isinstance(child, str):
            problems.extend(typed_field_problems(item, child, where))
        elif child[0] == "map":
            for entry in mapping(item).values():  # keys are resource names: never folded
                problems.extend(typed_field_problems(entry, child[1], f"{where}.<name>"))
        else:
            for entry in seq(item):
                problems.extend(typed_field_problems(entry, child[1], f"{where}[]"))
    return problems


#: Canonical name of the router field that makes a router a child of other routers (Traefik v3.6).
PARENT_REFS_FIELD = "parentRefs"


def parent_refs_violations(root: Any) -> int:
    """Number of routers in the original ``http.routers`` whose ``parentRefs`` is not absent or exactly ``[]``.

    Read-only and value-free: only a count is returned. Every router mapping of the input as written is checked,
    including routers that later translation would skip (no rule, unparseable or unsatisfiable rule, shadowed). A
    nonempty list makes the router a child that Traefik runs inside its parents (after their middlewares, under their
    entryPoint and TLS constraints); an explicit null or any other shape leaves its role unknown. Both count, so the
    caller can refuse. The key is matched case-insensitively here as well, although the canonical schema gate already
    rejects other spellings before this check runs. Router entries that are not mappings carry no readable field and
    are refused by the translator itself (``traefik-router-invalid``).
    """
    http = root.get("http") if isinstance(root, dict) else None
    routers = http.get("routers") if isinstance(http, dict) else None
    if not isinstance(routers, dict):
        return 0
    folded = PARENT_REFS_FIELD.casefold()
    count = 0
    for router in routers.values():
        if not isinstance(router, dict):
            continue
        for key, value in router.items():
            if isinstance(key, str) and key.casefold() == folded and not (isinstance(value, list) and not value):
                count += 1
                break
    return count


#: Longest rule that is translated, and longest rule that is still parsed for the hosts and path it may match.
MAX_RULE_LENGTH = 4096
MAX_ENVELOPE_RULE_LENGTH = 262_144


class RuleError(Exception):
    """Unparseable router rule (message is value-free)."""


_RULE_TOKEN = re.compile(r"\s*(?:(&&|\|\||!|\(|\)|,)|(`[^`]*`|\"(?:[^\"\\]|\\.)*\"|'[^']*')|([A-Za-z][A-Za-z0-9]*))")


#: The parts of a double-quoted Go string: plain text, or one of the escapes ``strconv.Unquote`` accepts there.
_GO_STRING_PART = re.compile(
    r'(?P<text>[^\\\n]+)|\\(?:(?P<char>[abfnrtv\\"])|x(?P<hex>[0-9A-Fa-f]{2})|(?P<octal>[0-7]{3})'
    r'|u(?P<rune4>[0-9A-Fa-f]{4})|U(?P<rune8>[0-9A-Fa-f]{8}))')
_GO_CHARS = dict(zip('abfnrtv\\"', b'\a\b\f\n\r\t\v\\"'))


def _go_string(literal: str) -> str:
    """The value of a string literal in a rule, which Traefik parses as a Go expression (vulcand/predicate).

    Backquoted strings are raw; Go only drops carriage returns from them. ``\\x`` and octal escapes name bytes, the
    others characters. In Go single quotes enclose one character, which is no string, so Traefik rejects such a rule.
    """
    body = literal[1:-1]
    if literal[0] == "`":
        return body.replace("\r", "")
    if literal[0] == "'":
        raise RuleError("a string in single quotes is not valid in a rule")
    value = bytearray()
    position = 0
    try:
        while position < len(body):
            part = _GO_STRING_PART.match(body, position)
            if part is None:
                raise RuleError("invalid escape or line break in a double-quoted string")
            kind, text = part.lastgroup, part.group(part.lastgroup)
            if kind == "text":
                value += text.encode("utf-8")
            elif kind == "char":
                value.append(_GO_CHARS[text])
            elif kind in ("hex", "octal"):
                value.append(int(text, 16 if kind == "hex" else 8))
            else:
                value += chr(int(text, 16)).encode("utf-8")
            position = part.end()
        return value.decode("utf-8")
    except (ValueError, OverflowError):  # octal above 255, no Unicode character, or bytes that are not UTF-8
        raise RuleError("invalid escape in a double-quoted string") from None


def tokenize_rule(rule: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    position = 0
    while position < len(rule):
        match = _RULE_TOKEN.match(rule, position)
        if not match:
            if not rule[position:].strip():
                break
            raise RuleError(f"unexpected character at offset {position}")
        if match.group(1):
            tokens.append(("op", match.group(1)))
        elif match.group(2):
            tokens.append(("str", _go_string(match.group(2))))
        else:
            tokens.append(("ident", match.group(3)))
        position = match.end()
    return tokens


class _RuleParser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.index = 0
        self.depth = 0

    def peek(self) -> tuple[str | None, str | None]:
        return self.tokens[self.index] if self.index < len(self.tokens) else (None, None)

    def expect(self, kind: str, value: str | None = None) -> str:
        token = self.peek()
        if token[0] != kind or (value is not None and token[1] != value):
            raise RuleError("unexpected token in rule")
        self.index += 1
        return token[1] or ""

    def parse(self) -> tuple:
        node = self.parse_or()
        if self.index != len(self.tokens):
            raise RuleError("trailing tokens in rule")
        return node

    def parse_or(self) -> tuple:
        nodes = [self.parse_and()]
        while self.peek() == ("op", "||"):
            self.index += 1
            nodes.append(self.parse_and())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def parse_and(self) -> tuple:
        nodes = [self.parse_unary()]
        while self.peek() == ("op", "&&"):
            self.index += 1
            nodes.append(self.parse_unary())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def parse_unary(self) -> tuple:
        self.depth += 1
        if self.depth > 32:
            raise RuleError("rule nesting too deep")
        kind, value = self.peek()
        if (kind, value) == ("op", "!"):
            self.index += 1
            node: tuple = ("not", self.parse_unary())
        elif (kind, value) == ("op", "("):
            self.index += 1
            node = self.parse_or()
            self.expect("op", ")")
        elif kind == "ident":
            self.index += 1
            self.expect("op", "(")
            args: list[str] = []
            if self.peek() != ("op", ")"):
                args.append(self.expect("str"))
                while self.peek() == ("op", ","):
                    self.index += 1
                    args.append(self.expect("str"))
            self.expect("op", ")")
            node = ("call", value, args)
        else:
            raise RuleError("unexpected token in rule")
        self.depth -= 1
        return node


def rule_to_dnf(rule: str, cap: int) -> list[list[tuple]]:
    node = _RuleParser(tokenize_rule(rule)).parse()

    def dnf(item: tuple) -> list[list[tuple]]:
        kind = item[0]
        if kind == "call":
            name, args = item[1], item[2]
            if name in REPRESENTABLE_MATCHERS and len(args) > 1:
                return [[("call", name, [arg])] for arg in args]
            return [[item]]
        if kind == "not":
            return [[("unsupported", "negation")]]
        if kind == "or":
            result: list[list[tuple]] = []
            for child in item[1]:
                result.extend(dnf(child))
                if len(result) > cap:
                    raise RuleError("rule expands to too many alternatives")
            return result
        result = [[]]
        for child in item[1]:
            part = dnf(child)
            result = [left + right for left in result for right in part]
            if len(result) > cap:
                raise RuleError("rule expands to too many alternatives")
        return result

    return dnf(node)


def rule_envelope(rule: str) -> tuple[list[str], str]:
    """Hosts (``[]`` = any) and path prefix that every request a rule matches is within.

    For a rule that is not translated: its router is refused, and this is what its placeholder has to cover. A
    rule that cannot be read may match every request.
    """

    def envelope(item: tuple) -> tuple[set[str] | None, str]:
        if item[0] == "call":
            name, args = item[1], item[2]
            if name in ("Host", "HostHeader") and args:
                return {arg.lower() for arg in args}, "/"
            if name in ("Path", "PathPrefix") and len(args) == 1 and "{" not in args[0]:
                return None, args[0] or "/"
            return None, "/"
        if item[0] == "not":
            return None, "/"
        parts = [envelope(child) for child in item[1]]
        paths = {path for _hosts, path in parts}
        known = [hosts for hosts, _path in parts if hosts is not None]
        if item[0] == "and":
            return (set.intersection(*known) if known else None), max(paths, key=len)
        return (set.union(*known) if len(known) == len(parts) else None), paths.pop() if len(paths) == 1 else "/"

    if len(rule) > MAX_ENVELOPE_RULE_LENGTH:
        return [], "/"
    try:
        hosts, path = envelope(_RuleParser(tokenize_rule(rule)).parse())
    except RuleError:
        return [], "/"
    return sorted(hosts or ()), path


def evaluate_term(term: list[tuple]) -> dict | None:
    """Collapse one conjunction; None if it can never match."""
    hosts: set[str] | None = None
    kind = path = None
    methods: set[str] | None = None
    extra: list[str] = []
    for atom in term:
        if atom[0] == "unsupported":
            extra.append(atom[1])
            continue
        name, args = atom[1], atom[2]
        if name not in REPRESENTABLE_MATCHERS or len(args) != 1:
            extra.append(f"{name} matcher")
            continue
        value = args[0]
        if name in ("Host", "HostHeader"):
            if value != value.strip():
                extra.append("host with surrounding whitespace")  # Traefik accepts no such host
            host = value.lower()
            if hosts is None:
                hosts = {host}
            elif host not in hosts:
                return None
        elif name in ("Path", "PathPrefix"):
            if "{" in value:
                extra.append("path template variables")
                continue
            this = ("exact" if name == "Path" else "prefix", value)
            if kind is None:
                kind, path = this
            elif (kind, path) != this:
                extra.append("several path matchers in one conjunction")
        else:
            method = value.upper()
            if methods is None:
                methods = {method}
            elif method not in methods:
                return None
    return {"hosts": hosts, "kind": kind, "path": path, "methods": methods, "extra": extra}


def _traefik_forward(request: str, strip: str | None, force_slash: bool, add: str | None) -> str:
    """The path Traefik v3 forwards (pkg/middlewares/stripprefix and addprefix, then the reverse proxy)."""
    path = request
    if strip is not None and request.startswith(strip):
        rest = request[len(strip):]
        if force_slash:
            path = "/" + (rest[1:] if rest.startswith("/") else rest)
        else:
            path = rest if rest == "" or rest.startswith("/") else "/" + rest
    if add is not None:
        path = add + path  # ensureLeadingSlash(prefix + path); prefix starts with '/'
    return path or "/"  # an empty path is sent as "/"


def _ferrum_forward(request: str, listen: str, backend: str | None, strip: bool, exact: bool) -> str:
    """The path Ferrum forwards (Edge ``with_backend_path_parts`` / ``backend_path_layout``).

    Since Ferrum Edge v1.1.0 the backend path and the remainder are joined with exactly one ``/``: one
    is inserted when neither side has it, and the remainder's leading ``/`` is dropped when both do.
    """
    remaining = ("" if exact else request[len(listen):]) if strip else request
    backend = backend or ""
    if not backend and not remaining:
        return "/"
    if backend.endswith("/") and remaining.startswith("/"):
        remaining = remaining[1:]
    joined = backend + ("/" if backend and remaining and not backend.endswith("/")
                        and not remaining.startswith("/") else "") + remaining
    return joined if joined.startswith("/") else "/" + joined


def _traefik_backend_path(kind: str, path: str | None, strip: str | None, force_slash: bool,
                          add: str | None) -> str | None:
    """The ``backend_path`` that reproduces Traefik's forwarding for this route (see the composition table)."""
    added = add or ""
    if strip is None:
        # The whole request path (always starting with '/') follows addPrefix. Traefik keeps both slashes
        # (/v1/ + /x = /v1//x) while Ferrum joins with one, so a value ending in '/' gains one more.
        return (added + "/" if added.endswith("/") else added) or None
    remainder = (path or "")[len(strip):]
    if kind == "exact":
        # Ferrum forwards backend_path alone; Traefik forwards add + the stripped route path.
        if remainder:
            stripped = remainder
        else:
            stripped = "/" if force_slash else ""
        value = added + stripped if added else (stripped or None)
        return value or None
    if (path or "").endswith("/") and remainder.endswith("/"):
        remainder = remainder[:-1]  # the listen path drops that slash, so the forwarded remainder keeps it
    value = added + remainder
    return value if value not in ("", "/") or added else None


#: Middlewares that Traefik's file decoder also accepts as ``name: true`` (``file:"allowEmpty"``).
_MAY_BE_EMPTY = frozenset({"compress", "contentType"})


def _file_int(value: Any) -> int | None:
    """A whole number as Traefik's file decoder reads it (paerser: ``strconv.ParseInt``, which allows a plus sign)."""
    if isinstance(value, str) and value.startswith("+") and value[1:2].isdigit():
        value = value[1:]
    return util.as_int(value)


def _file_bool(value: Any) -> bool | None:
    """A boolean as Traefik's file decoder reads it (paerser: ``strconv.ParseBool`` on the scalar's text)."""
    if value is None or isinstance(value, bool):
        return bool(value)
    text = str(value) if isinstance(value, (int, str)) else ""
    if text in ("1", "t", "T", "TRUE", "true", "True"):
        return True
    return False if text in ("0", "f", "F", "FALSE", "false", "False") else None


def _pass_host_header(lb: dict) -> bool | None:
    """``loadBalancer.passHostHeader``, which Traefik sets to true when it is absent; ``None`` when unreadable."""
    value = lb.get("passHostHeader")
    return True if value is None else _file_bool(value)


def _route_transport(settings: dict) -> tuple[int, int, bool]:
    """(connect, read, http2) for a route: what its transport sets, with Traefik's defaults for the rest.

    Ferrum's own defaults (5s to connect, 30s to wait for the response) are shorter, so the source defaults are written
    out. No limit becomes Ferrum's maximum.
    """
    return (settings.get("connect", DEFAULT_DIAL_TIMEOUT_MS), settings.get("read", util.MAX_TIMEOUT_MS),
            settings.get("http2", True))


def _reaches_backend(spec: RouteSpec) -> bool:
    return not spec.skip and not spec.refusals and spec.termination is None and spec.backend is not None


@dataclass
class _Acc:
    plugins: list[PluginSpec] = field(default_factory=list)
    refusals: list[str] = field(default_factory=list)
    strip_prefixes: list[list[str]] = field(default_factory=list)
    strip_force_slash: bool = False
    add_prefixes: list[str] = field(default_factory=list)
    path_ops: list[str] = field(default_factory=list)
    https_redirect: bool = False
    retry: dict | None = None
    allowed_hosts: list[str] | None = None
    resp_size_limited: bool = False
    has_compress: bool = False
    has_cors: bool = False
    mutates_origin_header: bool = False
    mutates_preflight_header: bool = False


class _Traefik:
    def __init__(self, root: dict, ctx: SourceContext) -> None:
        self.root = root
        self.ctx = ctx
        self.report = ctx.report
        self.plan = Plan(platform=PLATFORM)
        http = mapping(root.get("http"))
        self.routers = mapping(http.get("routers"))
        self.services = mapping(http.get("services"))
        self.middlewares = mapping(http.get("middlewares"))
        self.transports = mapping(http.get("serversTransports"))
        self.priority: dict[int, tuple[int, str]] = {}
        self.https_redirects: set[int] = set()
        self.forwarded_headers_replaced = False
        self.redirect_router_refs: dict[int, str] = {}
        self.builtin_default_tls_used = False
        # Per route spec (by id): the sorted entryPoint names its router lists, or None when it lists none (Traefik
        # then attaches it to its default entryPoints, which only the static configuration defines).
        self.entrypoints_of: dict[int, tuple[str, ...] | None] = {}
        self.invalid_entrypoints: set[int] = set()
        self.controls_asserted = ctx.traefik_controls_asserted

    def run(self) -> Plan:
        # Before anything else: no section, route or profile setting is built from an input whose typed fields
        # Traefik would read differently from this translator.
        self._canonical_schema_gate()
        # Then: no child router (parentRefs) is ever projected as an independent root route.
        self._parent_refs_preflight()
        for key in self.root:
            if key in ("tcp", "udp"):
                self.report.error("traefik-l4", f"traefik {key}", "TCP/UDP routers are not migrated (HTTP only).",
                                  "Configure Ferrum stream proxies manually.")
            elif key not in ("http", "tls"):
                self.report.warning("traefik-unknown-section", f"traefik {safe_label(key, 40)}",
                                    "Unknown top-level section ignored (static configuration is not read).")
        self._tls_section()
        check_route_budget(len(self.routers), self.ctx.limits)
        # Decided on every router of the input as written: before rule parsing, early exits (invalid, unparseable,
        # unsatisfiable or redirect routers) and shadowing, none of which changes which handshakes Traefik admitted.
        handshake_scope_problems = self._handshake_scope()
        for name, router in self.routers.items():
            self._router(str(name), router)
        self._https_handshake_policy(handshake_scope_problems)
        self._resolve_https_redirects()
        if self.forwarded_headers_replaced:
            self.report.warning(
                "traefik-forwarded-headers", "traefik forwarding headers",
                "Traefik removes X-Forwarded-Port, -Server, -Uri, -Method, -Prefix and -Tls-Client-Cert(-Info) from "
                "requests of untrusted clients, and the migrated routes do the same. Traefik then sends its own "
                "X-Forwarded-Port and X-Forwarded-Server, which Ferrum does not generate: the backend no longer "
                "receives them.",
                "Check that no backend needs X-Forwarded-Port or X-Forwarded-Server, or set the port with a headers "
                "middleware (customRequestHeaders) and convert again.")
        if self.builtin_default_tls_used:
            self.report.info("traefik-tls-default-options", "traefik tls options",
                             "The input defines no 'default' TLS options, so HTTPS routers that use the default were "
                             "translated with Traefik's built-in default (no client certificates, no sniStrict). That "
                             "rests on the operator's statement "
                             f"({CONTROLS_ASSERTION_FLAG}) that no other provider or file defines 'default' TLS "
                             "options; without it these routes are refused.",
                             "If another provider or file defines default TLS options, add them to the input and "
                             "convert again; the statement would otherwise be wrong.")
        self._precedence()
        self._outside_controls()
        check_route_budget(len(self.plan.routes), self.ctx.limits)
        # Counted once the emitter has applied its own refusals.
        self.plan.final_route_reports.append(self._report_retry_buffering)
        self.plan.final_route_reports.append(self._report_grpc_http2)
        self.plan.final_route_reports.append(self._report_plaintext_mirrors)
        return self.plan

    def _report_grpc_http2(self) -> None:
        for spec in self.plan.routes:
            if _reaches_backend(spec) and spec.backend.scheme == "https" and not spec.backend_http2:
                self.report.error("traefik-disable-http2", spec.ref,
                                  "disableHTTP2 is migrated for ordinary requests only: Ferrum always sends native gRPC "
                                  "requests to the backend over HTTP/2.",
                                  "Block native gRPC requests in front of Ferrum if the backend must not receive "
                                  "HTTP/2.")

    def _report_plaintext_mirrors(self) -> None:
        """Only for mirrors that are in the output: a path-rewriting or refused route has none."""
        # Counted, because services with a redacted name share one ref.
        mirrors = Counter(plugin.ref for spec in self.plan.routes if _reaches_backend(spec) for plugin in spec.plugins
                          if plugin.name == "request_mirror" and plugin.config.get("allow_plaintext"))
        for ref, count in mirrors.items():
            self.report.warning("traefik-mirroring", ref,
                                f"{count} mirror(s) in the output use plain HTTP and therefore set allow_plaintext. "
                                "With FERRUM_FIPS_MODE=enforce, Ferrum Edge v1.7.0 refuses the resources file because "
                                "of it.",
                                "For a Ferrum in FIPS mode, give the mirror target an https:// URL in the input, or "
                                "remove the mirror.")

    def _report_retry_buffering(self) -> None:
        count = sum(1 for spec in self.plan.routes if retry_adds_buffering(spec))
        if count:
            self.report.warning("traefik-retry-buffering", "traefik retry middlewares",
                                retry_buffering_message("Traefik", count,
                                                        "Traefik streams the body to the backend, unless a buffering "
                                                        "middleware collects it first (a large one on disk) or the "
                                                        "retry middleware does, up to its maxRequestBodyBytes, "
                                                        "because it lists status. "
                                                        + STREAMED_GRPC_RETRY_NOTE),
                                "Remove retry from upload and streaming routes in the generated config, or remove the "
                                "retry middleware from those routers in the source, or raise "
                                "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES and the route's backend_read_timeout_ms.")

    def _report_fields(self, struct: str, item: dict, ref: str) -> None:
        fields = _OBJECT_FIELDS[struct]
        report_omitted_fields(self.report, PLATFORM, ref, fields.label, fields.omitted(item))

    def _report_sticky(self, service: dict, ref: str) -> None:
        sticky = mapping(service.get("sticky"))
        self._report_fields("sticky", sticky, ref)
        self._report_fields("cookie", mapping(sticky.get("cookie")), ref)

    # ------------------------------------------------- canonical typed fields

    def _canonical_schema_gate(self) -> None:
        """Reject the whole input when a typed field is spelled other than canonically (fail closed, exit 3).

        Traefik's file provider decodes into typed structs and matches field names case-insensitively (paerser,
        ``strings.EqualFold``): ``TLS``, ``Options`` or ``clientauth`` select the same TLS, routing and access
        controls as ``tls``, ``options`` and ``clientAuth``. This translator reads the canonical spelling only, so a
        control under another spelling would be missed (an HTTPS router taken for plaintext, a dropped client
        certificate requirement or middleware). Rather than guessing which of several case-equivalent keys Traefik
        used, any such spelling, at any checked level (parent sections included), refuses the entire plan before
        any route or profile is built, whatever the operator states. Resource names are never folded.
        """
        problems = list(dict.fromkeys(typed_field_problems(self.root)))
        if not problems:
            return
        shown = ", ".join(problems[:6]) + (f" and {len(problems) - 6} more" if len(problems) > 6 else "")
        raise InputError(
            "Traefik typed field(s) spelled in another letter case than Traefik's canonical name, or given more than "
            f"once in different letter case: {shown}. Traefik matches these field names case-insensitively, so they "
            "can select routing, TLS or access controls that this converter reads only under the canonical spelling; "
            "nothing was converted (fail closed). Spell each field exactly as Traefik documents it (for example "
            "'tls', 'options', 'clientAuth', 'middlewares') and convert again. Names of routers, services, "
            "middlewares, serversTransports, TLS options and stores are case-sensitive and are not affected.")

    # ------------------------------------------------- multi-layer routing (parentRefs)

    def _parent_refs_preflight(self) -> None:
        """Reject the whole input when any router has ``parentRefs`` other than absent or ``[]`` (fail closed, exit 3).

        Traefik v3.6 runs a router that names parent routers inside the parents' muxer: after the parents'
        middlewares, and only for requests admitted by the parents' entryPoints and TLS settings. This translator
        does not reconstruct that inheritance, and projecting the child as an independent root route would drop
        the parents' controls (authentication or allow-list middlewares, TLS, entryPoint scope). The parents'
        controls are stated in the input itself, so the operator statement does not lift this. An explicit null
        or any other shape is refused too: the router's role cannot be read with certainty. Read-only: runs on the
        input as written, after the canonical schema gate and before any section, route, report entry or profile
        setting is built. The message carries the canonical field path and a count only, never input values or
        router names.
        """
        count = parent_refs_violations(self.root)
        if not count:
            return
        raise InputError(
            f"Traefik router field http.routers.<name>.{PARENT_REFS_FIELD} is set to something other than an empty "
            f"list on {count} router(s) (a nonempty list, an explicit null or another shape). A router with parent "
            "references runs inside its parent routers in Traefik, after their middlewares and under their "
            "entryPoint and TLS constraints, and this converter does not translate that inheritance, so it cannot "
            "be migrated as an independent route; nothing was converted (fail closed), whatever "
            f"{CONTROLS_ASSERTION_FLAG} states. Convert only routers without parent references (the field absent or "
            "an empty list) and configure the multi-layer routes in Ferrum by hand.")

    # ------------------------------------------------- controls outside the input

    def _outside_controls(self) -> None:
        """Account for controls the dynamic input does not contain (fail closed).

        Without the operator's statement nothing proves how the source served a router: its static entryPoints may
        add TLS (a router without ``tls`` is then served over HTTPS), client certificate options, prepended
        middlewares, redirections, forwarded-header trust or bind restrictions; a ``default`` TLS options set by
        another provider may apply to it; routers of other providers may compete for its hosts and paths or map
        them to other TLS options. An explicit router ``tls`` does not rule any of those out either. Every route
        that would forward traffic is refused (503 placeholder). Routes already refused stay placeholders, and
        redirect routers are never emitted, so nothing forwards.

        With the statement the routers keep the translation of the dynamic input. Explicit restrictions in the
        input still apply, including ``entryPoints`` lists: Ferrum serves every route of one protocol on one
        listener, so routers of that protocol whose lists leave out the entryPoint the others share are refused
        instead of being served where the source never served them. Refusals for unresolved or unreproducible
        controls (made earlier) are never lifted by the statement.
        """
        present = [spec for spec in self.plan.routes if not spec.skip]
        if not present:
            return
        if self.controls_asserted and any(str(key).lower() == "entrypoints" for key in self.root):
            # Static entryPoint definitions in the input are explicit source settings this translator does not read;
            # the operator's statement never overrides what the input itself states.
            forwarding = [spec for spec in present if not spec.refusals]
            for spec in forwarding:
                spec.refuse("the input itself defines static entryPoints, which are not translated, and the operator "
                            "statement does not override settings stated in the input")
            if forwarding:
                self.report.error(
                    "traefik-entrypoints-in-input", "traefik entryPoints",
                    f"The input contains a static entryPoints section, which this converter does not translate. "
                    f"{CONTROLS_ASSERTION_FLAG} cannot override settings the input states, so {len(forwarding)} "
                    "route(s) that would forward traffic were refused (fail closed).",
                    "Convert the dynamic configuration on its own, and state that it includes every effective "
                    "control only after verifying that those entryPoints add no TLS, client certificate options, "
                    "middlewares, redirections, forwarded-header trust or bind restrictions; otherwise configure the "
                    "equivalent controls in Ferrum by hand.")
            return
        if not self.controls_asserted:
            forwarding = [spec for spec in present if not spec.refusals]
            for spec in forwarding:
                spec.refuse(CONTROLS_UNVERIFIED_REASON)
            if forwarding:
                self.report.error(
                    "traefik-controls-unverified", "traefik input scope",
                    "The input is Traefik dynamic configuration only. Controls outside it can change how the source "
                    "served its routers: the static entryPoints they are attached to (named in entryPoints, or "
                    "Traefik's default entryPoints) can add TLS, client certificate options, prepended middlewares, "
                    "HTTP redirections, forwarded-header trust and bind restrictions; TLS options defined elsewhere "
                    "(a 'default' set by another provider applies to TLS routers that name none) and routers of other "
                    "providers (competing for the same hosts and paths, or mapping them to other TLS options) are not "
                    "in the input either. Neither a missing router tls block (plaintext) nor a present one proves how "
                    f"the source served a route. {len(forwarding)} route(s) that would forward traffic were refused "
                    "(fail closed); they answer 503.",
                    f"{CONTROLS_CHECKLIST} Only if every such control is in the input or none applies, convert again "
                    f"with {CONTROLS_ASSERTION_FLAG}. That is your scoped statement; the tool cannot verify it. "
                    "Otherwise add the missing dynamic configuration to the input, configure the equivalent controls "
                    "in Ferrum by hand, or keep the routes refused.")
            return
        self.report.warning(
            "traefik-controls-asserted", "traefik input scope",
            f"Translated on the operator's statement ({CONTROLS_ASSERTION_FLAG}) that {CONTROLS_ASSERTION_STATEMENT} "
            "(checked by the operator: static entryPoints, TLS options of other providers including 'default', SNI "
            "option conflicts and competing routers). It is the operator's representation for the converted scope; "
            "the tool did not and cannot verify it. Routers with a tls block are HTTPS-only, the rest "
            "plaintext-only, routers that name no entryPoints are taken to share the entryPoint the other routers of "
            "their protocol use, and every control the input states still applies or refuses its routes.",
            "Re-verify whenever the static configuration, another provider or this input changes; a wrong statement "
            "can expose routes on a protocol or without a control the source applied.")
        for tls in (False, True):
            kind = "HTTPS" if tls else "plaintext"
            group = [spec for spec in present if spec.requires_tls is tls and id(spec) in self.entrypoints_of]
            named = [self.entrypoints_of[id(spec)] for spec in group if self.entrypoints_of[id(spec)]]
            if not named:
                continue
            counts = Counter(name for names in named for name in names)
            main = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]
            outside = [spec for spec in group
                       if self.entrypoints_of[id(spec)] and main not in self.entrypoints_of[id(spec)]]
            for spec in outside:
                spec.refuse(f"the router's entryPoints leave out {safe_label(main, 48)}, which the other {kind} "
                            f"routers share; Ferrum serves every {kind} route on one listener, so this router would "
                            "answer on an entryPoint the source never served it on")
            if outside:
                self.report.error(
                    "traefik-entrypoint-scope", "traefik entryPoints",
                    f"{len(outside)} {kind} route(s) name entryPoints that do not include "
                    f"{safe_label(main, 48)}, the entryPoint the other {kind} routers share. Ferrum serves all "
                    f"{kind} routes on one listener and cannot keep separate entryPoints apart, so they were refused "
                    "(fail closed).",
                    "Convert the routers of each entryPoint separately (a copy of the input with only those "
                    "routers) for separately configured Ferrum instances.")

    def _tls_section(self) -> None:
        tls = mapping(self.root.get("tls"))
        store = mapping(mapping(tls.get("stores")).get("default"))
        for cert in [*seq(tls.get("certificates")), store.get("defaultCertificate")]:
            if isinstance(cert, dict) and isinstance(cert.get("certFile"), str) and isinstance(cert.get("keyFile"), str):
                if "BEGIN" in cert["certFile"] or "BEGIN" in cert["keyFile"]:
                    self.plan.settings.frontend_certs_unread = True
                    self.report.error("traefik-inline-cert", "traefik tls", "Inline certificate material is never "
                                      "migrated or echoed; write it to files instead.")
                    continue
                self.plan.settings.frontend_cert_pairs.append((cert["certFile"], cert["keyFile"]))
        if store.get("defaultGeneratedCert"):
            self.plan.settings.frontend_certs_unread = True  # an ACME certificate
        if tls.get("options"):
            # The settings that decide which handshakes succeed are not part of this note: they belong to the one global
            # handshake policy (see _https_handshake_policy), carried over or refusing every HTTPS route, never dropped.
            self.report.info("traefik-tls-options", "traefik tls", "ALPN protocols and session tickets of TLS options "
                             "are not migrated. HTTPS routers are translated only under the 'default' TLS options: "
                             "their versions, cipher suites and curves become FERRUM_TLS_* settings, their "
                             "clientAuth is applied to every HTTPS route or refuses them all, enabled sniStrict refuses "
                             "them all, and any other TLS options refuse them all (traefik-tls-options-scope).")

    # ---------------------------------------------------------------- routers

    def _router(self, name: str, router: Any) -> None:
        ref = f"traefik router '{safe_label(name)}'"
        if not isinstance(router, dict) or not isinstance(router.get("rule"), str):
            self.report.error("traefik-router-invalid", ref, "Router without a rule; skipped.")
            return
        rule = router["rule"]
        # Traefik replaces only an omitted or zero priority with the rule length; an explicit negative priority is
        # kept and ranks below every default-priority router.
        priority = util.as_int(router.get("priority"))
        priority = priority if priority else len(rule)
        requires_tls = router.get("tls") is not None
        # A Traefik router matches TLS requests only with a tls block and plaintext requests only without one, so
        # each router has exactly one frontend. entryPoint-level TLS (and everything else an entryPoint adds) lives
        # in the static configuration, which is not part of the input: without the operator's statement these
        # routes are refused in _outside_controls, with it the frontend below is taken as stated.
        frontends = frozenset({"https" if requires_tls else "http"})
        self._report_fields("router", router, ref)
        listed = str_list(router.get("entryPoints"))
        entrypoints_problem = None
        if listed is None or any(not item.strip() for item in listed):
            entrypoints_problem = ("router entryPoints has unexpected types or empty names, so the listeners that "
                                   "served it are unknown")
            entrypoints: tuple[str, ...] | None = None
        else:
            entrypoints = tuple(sorted(set(listed))) or None
        self._report_fields("routerTls", mapping(router.get("tls")), ref)
        if requires_tls and mapping(router.get("tls")).get("certResolver"):
            self.plan.settings.frontend_certs_unread = True
            self.report.warning("traefik-cert-resolver", ref, "ACME certResolver is not migrated; provide a "
                                "certificate or configure Ferrum's ACME settings.")
        # The router's tls.options reference is not resolved here: the handshake policy is decided once for every
        # HTTPS route (_handshake_scope on the input as written, applied in _https_handshake_policy).
        try:
            if len(rule) > MAX_RULE_LENGTH:
                raise RuleError("rule too long")
            terms = rule_to_dnf(rule, self.ctx.limits.max_rule_terms)
        except RuleError as exc:
            # The placeholder covers every request the rule may match, and the emitter refuses the more specific
            # routes that could receive some of them: which ones Traefik sent to this router is not known.
            hosts, path = rule_envelope(rule)
            spec = RouteSpec(ref=ref, name=name, hosts=hosts, kind="prefix", path=path, requires_tls=requires_tls,
                             protocols=frontends)
            if hosts and path == "/":
                spec.kind, spec.path = "hostonly", None
            spec.extra_conditions = True
            spec.refuse(f"rule cannot be translated ({exc})")
            if entrypoints_problem:
                spec.refuse(entrypoints_problem)
                self.invalid_entrypoints.add(id(spec))
            self.entrypoints_of[id(spec)] = entrypoints
            self.plan.routes.append(spec)
            return
        service_name = router.get("service")
        backend_info = self._service_ref(service_name, ref)
        middleware_names = str_list(router.get("middlewares"))
        acc = _Acc()
        if middleware_names is None:
            acc.refusals.append("middlewares list has unexpected types")
        else:
            for mw_name, mw_type, mw_config in self._resolve_middlewares(middleware_names, acc, 0, set()):
                self._apply_middleware(mw_name, mw_type, mw_config, acc, ref)
        if acc.has_cors and acc.mutates_origin_header:
            acc.refusals.append("a headers middleware on this router removes or rewrites the Origin request header "
                                "while CORS is active; Traefik evaluates response CORS headers against the mutated "
                                "request, whereas Ferrum captures Origin before request_transformer")
        groups: dict[tuple, dict] = {}
        for term in terms:
            evaluated = evaluate_term(term)
            if evaluated is None:
                continue
            methods = tuple(sorted(evaluated["methods"])) if evaluated["methods"] is not None else None
            key = (evaluated["kind"], evaluated["path"], methods, tuple(evaluated["extra"]))
            group = groups.setdefault(key, {"hosts": set(), "any_host": False})
            if evaluated["hosts"] is None:
                group["any_host"] = True
            else:
                group["hosts"].update(evaluated["hosts"])
        if not groups:
            self.report.warning("traefik-rule-unsatisfiable", ref, "Rule can never match; not emitted.")
            return
        is_plain_https_redirect = acc.https_redirect and not requires_tls
        if acc.https_redirect and requires_tls:
            acc.refusals.append("redirectScheme on a TLS router still redirects requests arriving on non-443 "
                                "authority ports (such as :8443) in Traefik, which Ferrum cannot reproduce")
        for number, ((kind, path, methods, extra), group) in enumerate(groups.items()):
            spec = RouteSpec(ref=ref if len(groups) == 1 else f"{ref} alternative #{number + 1}",
                             name=name if number == 0 else f"{name}-{number + 1}")
            spec.hosts = [] if group["any_host"] else sorted(group["hosts"])
            if kind is None:
                spec.kind, spec.path = ("hostonly", None) if spec.hosts else ("prefix", "/")
            else:
                spec.kind, spec.path = kind, path
                # PathPrefix is a plain string prefix (/api also matches /apix); Path is exact. Ferrum matches
                # prefixes by segment, so the emitter reports siblings it cannot route equivalently.
                spec.report_prefix_siblings = kind == "prefix"
            spec.methods = list(methods) if methods else None
            spec.requires_tls = requires_tls
            spec.protocols = frontends
            if entrypoints_problem:
                spec.refuse(entrypoints_problem)
                self.invalid_entrypoints.add(id(spec))
            self.entrypoints_of[id(spec)] = entrypoints
            for condition in extra:
                spec.refuse(f"rule uses {condition}, which Ferrum cannot express")
                spec.extra_conditions = True
            if acc.allowed_hosts is not None and not (spec.hosts and set(spec.hosts) <= set(acc.allowed_hosts)):
                spec.refuse("headers.allowedHosts restricts hosts beyond the router rule")
            for refusal in acc.refusals:
                spec.refuse(refusal)
            if not is_plain_https_redirect:
                for problem in backend_info["problems"]:
                    spec.refuse(problem)
            spec.backend = backend_info.get("backend")
            spec.caveats += backend_info.get("caveats", [])
            spec.preserve_host = backend_info.get("preserve_host", True)
            spec.connect_timeout_ms = backend_info.get("connect")
            spec.read_timeout_ms = backend_info.get("read")
            spec.backend_http2 = backend_info.get("http2", True)
            spec.retry = acc.retry
            spec.plugins = [PluginSpec(p.name, p.config, p.ref, p.shared_key) for p in acc.plugins]
            for extra_plugin in backend_info.get("plugins", []):
                spec.plugins.append(PluginSpec(extra_plugin.name, extra_plugin.config, extra_plugin.ref,
                                               extra_plugin.shared_key))
            stripped = self._apply_paths(spec, acc)
            if not is_plain_https_redirect:
                # Before the router's own header rules: Traefik's middlewares may set these headers.
                add_request_rules(spec.plugins, forwarded_header_rules(CLIENT_FORWARDED_HEADERS, stripped), spec.ref,
                                  first=True)
                self.forwarded_headers_replaced = True
            if (spec.strip or spec.backend_path) \
                    and any(p.name == "request_mirror" for p in spec.plugins):
                spec.plugins = [p for p in spec.plugins if p.name != "request_mirror"]
                self.report.warning("traefik-mirroring", ref,
                                    "Mirror target(s) dropped on path-rewriting route (stripPrefix/addPrefix): "
                                    "Traefik mirrors the rewritten path, whereas Ferrum file-mode request_mirror "
                                    "mirrors the original request path.")
            if is_plain_https_redirect:
                self.https_redirects.add(id(spec))
                self.redirect_router_refs[id(spec)] = ref
            self.priority[id(spec)] = (priority, name)
            self.plan.routes.append(spec)

    def _resolve_https_redirects(self) -> None:
        """Fold plaintext ``redirectScheme: https`` routers away only when no other plaintext traffic exists.

        If another plaintext router keeps Ferrum's HTTP listener open, or a redirect router carries refusals or
        local-answering plugins (such as CORS), keep it as a fail-closed refused placeholder so precedence analysis
        runs and lower-priority plaintext routers cannot receive traffic Traefik redirected or answered locally.
        """
        if not self.https_redirects:
            return
        has_live_https = any(spec.requires_tls and not spec.skip and not spec.refusals for spec in self.plan.routes)
        plaintext = [spec for spec in self.plan.routes if not spec.requires_tls and not spec.skip]
        if has_live_https and plaintext and all(
            id(spec) in self.https_redirects and not spec.refusals and not spec.plugins
            for spec in plaintext
        ):
            for spec in plaintext:
                rref = self.redirect_router_refs.get(id(spec), spec.ref)
                spec.skip = True
                spec.skip_reason = "HTTPS redirect"
                spec.https_redirect_fold = ("traefik-https-redirect", rref)
                self.priority.pop(id(spec), None)
                self.entrypoints_of.pop(id(spec), None)
            return
        for spec in self.plan.routes:
            if id(spec) in self.https_redirects:
                spec.refuse("plaintext redirectScheme: https router cannot be folded away alongside other plaintext "
                            "routes or local-answering middlewares")

    def _apply_paths(self, spec: RouteSpec, acc: _Acc) -> str | None:
        """Translate stripPrefix/addPrefix. Returns the prefix stripped from every request of the route, if any."""
        if len(acc.strip_prefixes) > 1:
            spec.refuse("several stripPrefix middlewares cannot be combined")
            return None
        if len(acc.add_prefixes) > 1:
            spec.refuse("several addPrefix middlewares cannot be combined")
            return None
        if "add" in acc.path_ops and "strip" in acc.path_ops and acc.path_ops.index("add") < acc.path_ops.index("strip"):
            spec.refuse("addPrefix before stripPrefix cannot be reproduced in Ferrum")
            return None
        path = spec.path if spec.kind in ("prefix", "exact") else None
        chosen = None
        if acc.strip_prefixes:
            prefixes = acc.strip_prefixes[0]
            for prefix in prefixes:
                if path is not None and path.startswith(prefix):
                    chosen = prefix
                    break
                if path is None or prefix.startswith(path):
                    spec.refuse("stripPrefix only applies to some requests of this route")
                    return None
            if chosen is not None and path[len(chosen):] and not path[len(chosen):].startswith("/"):
                spec.refuse("stripPrefix splits a path segment")
                return None
        added = acc.add_prefixes[0] if acc.add_prefixes else None
        if chosen is None and added is None:
            return None
        spec.strip = chosen is not None
        spec.backend_path = _traefik_backend_path(spec.kind, path, chosen, acc.strip_force_slash, added)
        # Compare both forwardings for the requests that reach this route in Ferrum: the route path itself (or,
        # for a prefix ending in '/', that path, since the bare path without '/' gets a 404 guard) and a child.
        if spec.kind in ("prefix", "exact") and path is not None:
            listen = path[:-1] if spec.kind == "prefix" and path != "/" and path.endswith("/") else path
            probes = [path] if spec.kind == "exact" else [path, path.rstrip("/") + "/x"]
            for request in probes:
                expected = _traefik_forward(request, chosen, acc.strip_force_slash, added)
                actual = _ferrum_forward(request, listen, spec.backend_path, spec.strip, spec.kind == "exact")
                if expected != actual:
                    self.report.warning("traefik-path-composition", spec.ref,
                                        f"A request for {safe_label(request, 60)} reaches the backend as "
                                        f"{safe_label(actual, 60)} in Ferrum, but as {safe_label(expected, 60)} in "
                                        "Traefik (stripPrefix/addPrefix composition, forceSlash).")
                    break
        return chosen

    # ------------------------------------------------- TLS handshake policy

    def _handshake_scope(self) -> list[str]:
        """Reasons why HTTPS cannot be translated under one global default handshake policy (empty: it can).

        Traefik admits a TLS handshake before any HTTP router runs, choosing the TLS options (clientAuth, sniStrict,
        versions...) from the connection's SNI for every path of that frontend at once, and Ferrum's HTTPS listener
        applies one policy to every connection. So the only policy translated is the ``default`` TLS options (or
        Traefik's built-in default, on the operator's statement), used by every TLS router. The check runs on every
        router of the input as written, whatever its rule, and on every TLS options definition, used or not:

        * a ``tls.options`` section that cannot be read;
        * any TLS options definition other than ``default`` (whether a router reaches it is not analysed);
        * a router that is not a mapping, or whose ``tls`` block or ``tls.options`` reference cannot be read;
        * a TLS router whose reference is anything other than unset, empty or exactly ``default`` (named options,
          any provider-qualified name, ``default@file`` and a malformed ``default@`` included, undefined names).

        Traefik stores the special ``default`` options globally, without a provider qualifier, and resolves a router
        reference to them only when it is unset, empty or exactly ``default``; any other reference is qualified by
        provider and looked up by that name, so ``default@file`` does not name the global default. Any of the above
        refuses every HTTPS route, whatever the hosts or paths and whatever the operator states. Reasons are
        value-free.
        """
        problems: list[str] = []
        tls_root = self.root.get("tls")
        options = tls_root.get("options") if isinstance(tls_root, dict) else None
        if (tls_root is not None and not isinstance(tls_root, dict)) or \
                (options is not None and not isinstance(options, dict)):
            problems.append("the tls.options section cannot be read")
        elif options and any(name != DEFAULT_TLS_OPTIONS for name in options):
            problems.append("the input defines TLS options other than 'default'")
        unreadable = other = False
        for router in self.routers.values():
            if not isinstance(router, dict):
                unreadable = True  # whether it is a TLS router, and which options it uses, is unknown
                continue
            tls = router.get("tls")
            if tls is None:
                continue  # not a TLS router (see _router); it references no TLS options
            if not isinstance(tls, dict):
                unreadable = True
                continue
            reference = tls.get("options")
            if reference is None or reference == "":
                continue  # unset: Traefik applies the global 'default' options
            if not isinstance(reference, str):
                unreadable = True
                continue
            if reference != DEFAULT_TLS_OPTIONS:
                # Only the exact unqualified literal names the global default. Any '@' qualifier (default@file, an
                # empty suffix, another provider) or any other name is a different, possibly undefined, set.
                other = True
        if unreadable:
            problems.append("a router or its tls block or tls.options reference cannot be read")
        if other:
            problems.append("a TLS router references TLS options other than the unqualified 'default' (named, "
                            "provider-qualified such as default@file, malformed or undefined)")
        return problems

    def _https_handshake_policy(self, scope_problems: list[str]) -> None:
        """Apply the one global handshake policy to every HTTPS route, or refuse them all.

        Plaintext routes are not affected. Refused HTTPS routes stay HTTPS-only placeholders; they are never served
        on the plaintext listener instead.
        """
        https = [spec for spec in self.plan.routes if spec.requires_tls]
        if not https:
            return
        if scope_problems:
            for spec in https:
                spec.refuse("Traefik HTTPS routes are translated only under one global 'default' TLS handshake "
                            f"policy, and the input does not establish one ({'; '.join(scope_problems)})")
            self.report.error(
                "traefik-tls-options-scope", "traefik tls options",
                "Traefik selects TLS options during the handshake, by SNI, for every path of an entryPoint at once; "
                "Ferrum's HTTPS listener applies one policy to every connection. HTTPS routes are therefore "
                "translated only when every TLS router uses the 'default' TLS options and no other TLS options "
                f"exist in the input, which does not hold here ({'; '.join(scope_problems)}). All {len(https)} "
                "HTTPS route(s) were refused (fail closed), whatever their hosts or paths; plaintext routes are not "
                "affected.",
                "Keep these HTTPS routes on the source proxy, or move the handshake requirements into one 'default' "
                "TLS options entry used by every TLS router (naming no options, or exactly 'default' without a "
                "provider qualifier), remove the other TLS options and references, and convert again. For separate handshake policies, convert each policy's routers separately for "
                "separately configured Ferrum frontends.")
            return
        cas, client_auth_problem = self._default_client_auth()
        strict_problem = self._default_sni_strict()
        option = mapping(mapping(mapping(self.root.get("tls")).get("options")).get(DEFAULT_TLS_OPTIONS))
        tls_problem = record_listener_tls(
            self.report, self.plan.settings, "traefik", f"traefik tls options '{DEFAULT_TLS_OPTIONS}'",
            version_range(option.get("minVersion"), option.get("maxVersion")),
            option.get("cipherSuites"), option.get("curvePreferences"))
        for spec in https:
            if tls_problem:
                spec.refuse(tls_problem)
            spec.client_cas = list(cas)
            if client_auth_problem:
                spec.refuse(client_auth_problem)
            if strict_problem:
                spec.refuse("the default TLS options enable sniStrict (or state it unreadably), an admission control "
                            "Ferrum's HTTPS listener cannot reproduce")

    def _default_client_auth(self) -> tuple[tuple[str, ...], str | None]:
        """Client CA bundle the default TLS options require (empty: none), or a refusal reason.

        clientAuth is never dropped: a requirement that cannot be reproduced exactly (or more strictly) as one
        frontend client CA bundle file refuses every HTTPS route. The emitter decides whether one listener-wide
        bundle preserves all routes' trust scopes.
        """
        verdict = self._classify_default_client_auth()
        if verdict[1]:
            self.report.error("traefik-client-auth", f"traefik tls options '{DEFAULT_TLS_OPTIONS}'",
                              f"Client certificate requirements cannot be reproduced ({verdict[1]}). Every HTTPS "
                              "router uses these TLS options, so every HTTPS route was refused (fail closed); "
                              "clientAuth is never dropped.",
                              "Use clientAuthType RequireAndVerifyClientCert with exactly one caFiles file path, "
                              "or configure a dedicated Ferrum frontend with "
                              "FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH manually and validate it.")
        return verdict

    def _classify_default_client_auth(self) -> tuple[tuple[str, ...], str | None]:
        # Only called when _handshake_scope found a readable tls.options section with no entry besides 'default'.
        options = mapping(mapping(self.root.get("tls")).get("options"))
        name = DEFAULT_TLS_OPTIONS
        if name not in options:
            self.builtin_default_tls_used = True  # Traefik's built-in default requests no client certificates
            return (), None
        option = options[name] if options[name] is not None else {}
        if not isinstance(option, dict):
            return (), "the TLS options entry is malformed"
        client_auth = option.get("clientAuth")
        if client_auth is None:
            return (), None
        if not isinstance(client_auth, dict):
            return (), "clientAuth is malformed"
        cas = str_list(client_auth.get("caFiles"))
        if cas is None:
            return (), "clientAuth caFiles has unexpected types"
        auth_type = client_auth.get("clientAuthType")
        if auth_type is None or auth_type == "":
            # Traefik requires and verifies client certificates whenever caFiles are set without a clientAuthType.
            auth_type = "RequireAndVerifyClientCert" if cas else "NoClientCert"
        if auth_type == "NoClientCert":
            return (), None
        if auth_type in UNVERIFIED_CLIENT_AUTH:
            return (), (f"clientAuthType {auth_type} asks for client certificates without verifying them against a "
                        "CA, which Ferrum's frontend client CA cannot express")
        if auth_type not in VERIFYING_CLIENT_AUTH:
            return (), "clientAuthType is not a known Traefik value"
        if len(cas) != 1 or not cas[0].strip() or "BEGIN" in cas[0]:
            # Inline material is never copied, and several bundles are never concatenated by this tool.
            return (), "clientAuth needs exactly one caFiles file path; missing, inline or several CA bundles"
        if auth_type == "VerifyClientCertIfGiven":
            self.report.warning("traefik-mtls-optional", f"traefik tls options '{safe_label(name)}'",
                                "Optional client certificates (VerifyClientCertIfGiven) become mandatory under "
                                "Ferrum's frontend client CA (stricter).")
        return (cas[0],), None

    def _default_sni_strict(self) -> str | None:
        """Refusal reason when the default TLS options enable sniStrict (or state it unreadably), else None.

        Traefik's sniStrict rejects TLS handshakes without SNI, or for names that match no configured certificate,
        before any router runs. Ferrum's HTTPS listener completes every handshake with its frontend certificate, so
        this admission control cannot be reproduced. It is never dropped: every HTTPS route is refused, whatever
        the operator states about the scope of the input.
        """
        problem = self._classify_default_sni_strict()
        if problem:
            self.report.error("traefik-sni-strict", f"traefik tls options '{DEFAULT_TLS_OPTIONS}'",
                              f"Strict SNI checking cannot be reproduced ({problem}). Every HTTPS router uses these TLS "
                              "options, so every HTTPS route was refused (fail closed); sniStrict is never dropped.",
                              "Keep these routes on the source proxy, or remove sniStrict from the source TLS "
                              "options only if accepting handshakes without a matching SNI is acceptable there, "
                              "and convert again.")
        return problem

    def _classify_default_sni_strict(self) -> str | None:
        option = mapping(mapping(self.root.get("tls")).get("options")).get(DEFAULT_TLS_OPTIONS)
        if not isinstance(option, dict):
            # A malformed entry already refuses every HTTPS route (_default_client_auth). Traefik's built-in default
            # (no 'default' entry in the input, covered by the operator's statement) does not enable sniStrict.
            return None
        value = option.get("sniStrict")
        if value is None or value is False:
            return None
        if value is True:
            return ("sniStrict is enabled, so the source rejected handshakes without SNI or for names matching no "
                    "certificate")
        return "sniStrict is not a boolean, so whether the source rejected handshakes by SNI is unknown"

    # ------------------------------------------------------------ middleware

    def _resolve_middlewares(self, names: list[str], acc: _Acc, depth: int, seen: set[str]) -> list[tuple]:
        result = []
        if depth > 10:
            acc.refusals.append("middleware chains nested too deeply")
            return result
        for raw_name in names:
            base, _, provider = raw_name.partition("@")
            if provider not in ("", "file"):
                acc.refusals.append(f"middleware from provider {safe_label(provider, 32)} is not in the input")
                continue
            if base in seen:
                acc.refusals.append("middleware chain cycle")
                continue
            definition = self.middlewares.get(base)
            if not isinstance(definition, dict) or len(definition) != 1:
                acc.refusals.append(f"middleware {safe_label(base, 48)} is undefined or ambiguous")
                continue
            mw_type, config = next(iter(definition.items()))
            if mw_type == "chain":
                if not isinstance(config, dict):
                    acc.refusals.append(f"middleware chain {safe_label(base, 48)} config is malformed")
                    continue
                self._report_fields("chain", config, f"traefik middleware '{safe_label(base)}'")
                children = str_list(config.get("middlewares"))
                if children is None:
                    acc.refusals.append(f"middleware chain {safe_label(base, 48)} middlewares list has unexpected types")
                    continue
                result.extend(self._resolve_middlewares(children, acc, depth + 1, seen | {base}))
            elif config is None or isinstance(config, dict) or (mw_type in _MAY_BE_EMPTY and _file_bool(config)):
                result.append((base, mw_type, mapping(config)))
            else:
                acc.refusals.append(f"middleware {safe_label(base, 48)} config is not a mapping")
        return result

    def _apply_middleware(self, name: str, mw_type: str, config: dict, acc: _Acc, router_ref: str) -> None:
        ref = f"traefik middleware '{safe_label(name)}'"
        struct = _TYPED_FIELDS["middleware"].get(mw_type)
        if struct:
            self._report_fields(struct, config, ref)
        if mw_type == "stripPrefix":
            prefixes = str_list(config.get("prefixes"))
            if not prefixes:
                acc.refusals.append("stripPrefix without prefixes")
            else:
                # Traefik trims each prefix (pkg/middlewares/stripprefix) and defaults forceSlash to false.
                acc.strip_prefixes.append([prefix.strip() for prefix in prefixes])
                force_slash = _file_bool(config.get("forceSlash"))
                if force_slash is None:
                    acc.refusals.append("stripPrefix.forceSlash is not a boolean")
                acc.strip_force_slash = force_slash is True
                acc.path_ops.append("strip")
        elif mw_type == "addPrefix":
            prefix = config.get("prefix")
            if not isinstance(prefix, str) or not prefix.startswith("/"):
                acc.refusals.append("addPrefix prefix must start with '/'")
            else:
                acc.add_prefixes.append(prefix)
                acc.path_ops.append("add")
        elif mw_type == "headers":
            self._headers(config, acc, ref)
        elif mw_type == "basicAuth":
            if config.get("headerField"):
                acc.refusals.append("basicAuth headerField forwards the user to the backend, which is not reproduced")
                return
            remove_header = _file_bool(config.get("removeHeader"))
            if remove_header is None:
                acc.refusals.append("basicAuth.removeHeader is not a boolean")
                return
            acc.plugins.append(PluginSpec("basic_auth", {"hide_credentials": remove_header}, ref))
            self.report.error("traefik-basic-auth", ref, "basicAuth is emitted fail-closed: htpasswd hashes are never "
                              "migrated or echoed, so nobody can authenticate until Ferrum credentials exist.",
                              "Create consumers with hmac_sha256 Basic credentials and export "
                              "FERRUM_BASIC_AUTH_HMAC_SECRET_FILE.")
        elif mw_type in ("ipAllowList", "ipWhiteList"):
            if config.get("ipStrategy"):
                acc.refusals.append("ipStrategy reads client IPs from X-Forwarded-For differently than Ferrum's "
                                    "trusted-proxy walk")
                return
            ranges = str_list(config.get("sourceRange")) or []
            cidrs = [util.canonical_cidr(item) for item in ranges]
            if not cidrs or any(cidr is None for cidr in cidrs):
                acc.refusals.append("ipAllowList sourceRange is empty or invalid")
                return
            acc.plugins.append(PluginSpec("ip_restriction", {"allow": cidrs}, ref))
        elif mw_type == "rateLimit":
            self._rate_limit(config, acc, ref)
        elif mw_type == "buffering":
            disable_req = config.get("disableRequestBuffer")
            disable_resp = config.get("disableResponseBuffer")
            if (disable_req is not None and not isinstance(disable_req, bool)) \
                    or (disable_resp is not None and not isinstance(disable_resp, bool)):
                acc.refusals.append("buffering disableRequestBuffer/disableResponseBuffer must be a boolean")
                return
            if config.get("retryExpression") and (disable_req is True or disable_resp is True):
                acc.refusals.append("buffering combines retryExpression with disableRequestBuffer/"
                                    "disableResponseBuffer, which Traefik v3.8 rejects at middleware construction")
                return
            # A body ceiling this converter cannot read (Traefik also accepts forms such as "+2048") is refused
            # rather than dropped, so a configured limit never silently disappears.
            for key, disabled in (("maxRequestBodyBytes", disable_req), ("maxResponseBodyBytes", disable_resp)):
                if disabled is not True and config.get(key) is not None and util.as_int(config.get(key)) is None:
                    acc.refusals.append(f"buffering.{key} is not a plain integer")
                    return
            req_size = None if disable_req is True else util.as_int(config.get("maxRequestBodyBytes"))
            if req_size and req_size > 0:
                if req_size > (1 << 64) - 1:
                    acc.refusals.append("buffering.maxRequestBodyBytes exceeds Ferrum's u64::MAX limit")
                else:
                    # Traefik buffers the whole request and answers 413 before contacting the backend; Ferrum
                    # bounds the body at the same size as a streaming limit, so migrate it with a warning. Chained
                    # buffering middlewares each enforce their own limit, so the strictest one wins.
                    existing = next((p for p in acc.plugins if p.name == "request_size_limiting"), None)
                    if existing is None:
                        acc.plugins.append(PluginSpec("request_size_limiting", {"max_bytes": req_size}, ref))
                    else:
                        existing.config = {"max_bytes": min(existing.config["max_bytes"], req_size)}
                    self.report.warning("traefik-buffering-request-streaming", ref,
                                        streaming_body_limit_message("Traefik buffering.maxRequestBodyBytes",
                                                                     req_size),
                                        STREAMING_BODY_LIMIT_ACTION)
            resp_size = None if disable_resp is True else util.as_int(config.get("maxResponseBodyBytes"))
            if resp_size and resp_size > 0:
                if resp_size > (1 << 64) - 1:
                    acc.refusals.append("buffering.maxResponseBodyBytes exceeds Ferrum's u64::MAX limit")
                elif acc.has_compress:
                    acc.refusals.append("combining compress and buffering.maxResponseBodyBytes changes size-limit "
                                        "semantics in Ferrum (Ferrum applies response_size_limiting to both the "
                                        "backend response and the compressed output buffer)")
                else:
                    acc.plugins.append(PluginSpec("response_size_limiting",
                                                  {"max_bytes": resp_size, "require_buffered_check": True}, ref))
                    msg = ("buffering.maxResponseBodyBytes returns HTTP 500 on oversized upstream responses in "
                           "Traefik whereas Ferrum response_size_limiting returns HTTP 502, and "
                           "require_buffered_check: true rejects text/event-stream (SSE) responses without a provable "
                           "Content-Length with HTTP 502 even when under max_bytes.")
                    if resp_size > 10 * 1024 * 1024:
                        msg += (" Configured maxResponseBodyBytes exceeds Ferrum's 10 MiB default global ceiling; "
                                "raise FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES to honor this route limit.")
                    self.report.warning("traefik-buffering", ref, msg)
                acc.resp_size_limited = True
            if config.get("retryExpression"):
                self.report.warning("traefik-buffering-retry", ref,
                                    "buffering.retryExpression is not migrated; configured retries are not preserved "
                                    "in Ferrum.")
            if any(config.get(k) for k in ("memRequestBodyBytes", "memResponseBodyBytes")) \
                    or not ((req_size and req_size > 0) or (resp_size and resp_size > 0)):
                self.report.info("traefik-buffering", ref,
                                 "Only active maxRequestBodyBytes and maxResponseBodyBytes are migrated from "
                                 "buffering; memRequestBodyBytes/memResponseBodyBytes only set Traefik's in-memory "
                                 "threshold before spooling to disk.")
        elif mw_type == "compress":
            acc.has_compress = True
            if acc.resp_size_limited:
                acc.refusals.append("combining buffering.maxResponseBodyBytes and compress changes size-limit "
                                    "semantics in Ferrum (Traefik measures compressed size when buffering wraps "
                                    "compress, whereas Ferrum applies response_size_limiting to both backend and "
                                    "compressed output buffers)")
            else:
                self._compress(config, acc, ref)
        elif mw_type == "grpcWeb":
            acc.refusals.append("grpcWeb enforces local CORS preflight handling and allowOrigins (including an empty "
                                "allow-list), whereas Ferrum grpc_web forwards unhandled preflights upstream; "
                                "configure grpc_web and cors manually in Ferrum")
        elif mw_type == "redirectScheme":
            raw_port = config.get("port")
            is_default_https_port = (
                raw_port is None
                or raw_port == ""
                or (not isinstance(raw_port, bool) and str(raw_port) == "443")
            )
            if config.get("scheme") == "https" and is_default_https_port:
                acc.https_redirect = True
            elif config.get("scheme") == "https":
                acc.refusals.append("redirectScheme with a custom port cannot be folded into Ferrum's TLS-only profile")
            else:
                acc.refusals.append("redirectScheme to a scheme other than https")
        elif mw_type == "retry":
            self._retry(config, acc, ref)
        elif mw_type == "contentType":
            self.report.info("traefik-middleware-omitted", ref, f"{mw_type} is not migrated (no security impact).")
        elif mw_type == "passTLSClientCert":
            acc.refusals.append(
                "passTLSClientCert strips incoming X-Forwarded-Tls-Client-Cert* headers and populates them "
                "from the verified TLS client certificate, which Ferrum cannot do "
                "(fail closed)"
            )
        elif mw_type in ("circuitBreaker", "errors"):
            self.report.warning("traefik-middleware-omitted", ref, f"{mw_type} is not migrated.")
        else:
            acc.refusals.append(f"middleware type {safe_label(mw_type, 40)} has no safe Ferrum equivalent")

    def _compress(self, config: dict, acc: _Acc, ref: str) -> None:
        raw_exc = config.get("excludedContentTypes")
        exc_list = str_list(raw_exc) if raw_exc is not None else []
        raw_inc = config.get("includedContentTypes")
        inc_list = str_list(raw_inc) if raw_inc is not None else []
        if (raw_exc is not None and exc_list is None) or (raw_inc is not None and inc_list is None):
            acc.refusals.append("compress includedContentTypes/excludedContentTypes has unexpected types")
            return
        if exc_list and inc_list:
            acc.refusals.append("compress sets both includedContentTypes and excludedContentTypes, which Traefik "
                                "rejects at middleware construction")
            return
        raw_enc = config.get("encodings")
        # Traefik v3.8 compress defaults encodings to ["gzip", "br", "zstd"] when omitted or empty.
        if raw_enc is not None:
            encodings = str_list(raw_enc)
            if encodings is None:
                acc.refusals.append("compress.encodings has unexpected types")
                return
            if not encodings:
                encodings = ["gzip", "br", "zstd"]
            elif any(enc not in ("gzip", "br", "zstd") for enc in encodings):
                acc.refusals.append("compress.encodings names an encoding rejected by Traefik (case-sensitive) or "
                                    "unsupported in Ferrum")
                return
        else:
            encodings = ["gzip", "br", "zstd"]
        default_enc = config.get("defaultEncoding")
        if default_enc is not None:
            if not isinstance(default_enc, str):
                acc.refusals.append("compress.defaultEncoding must be a string")
                return
            if default_enc and default_enc not in encodings:
                acc.refusals.append("compress.defaultEncoding is not in the configured encodings list, which Traefik "
                                    "rejects at middleware construction")
                return
        if exc_list:
            self.report.warning("traefik-compress", ref,
                                "compress omitted: excludedContentTypes has no Ferrum equivalent (Ferrum uses an "
                                "allow-list and cannot exclude specific response media types).")
            return
        raw_min = config.get("minResponseBodyBytes")
        # Traefik compress uses 1024 bytes whenever minResponseBodyBytes is omitted or <= 0 (compress.go).
        min_len: int = 1024
        if raw_min is not None:
            parsed_min = util.as_int(raw_min)
            if parsed_min is None:
                self.report.warning("traefik-compress", ref, "compress omitted: invalid minResponseBodyBytes.")
                return
            min_len = 1024 if parsed_min <= 0 else parsed_min
        inc: list[str] | None = None
        if inc_list:
            # Traefik matches media types literally via mime.ParseMediaType; wildcard entries like 'text/*' never match
            # in Traefik but would widen compression as a range in Ferrum. Drop wildcard entries and omit if none stay.
            exact_inc = [ct for ct in inc_list if "*" not in ct]
            if len(exact_inc) != len(inc_list):
                self.report.warning("traefik-compress", ref,
                                    "compress.includedContentTypes wildcard entries ('*' or 'type/*') were dropped "
                                    "(Traefik matches media types literally whereas Ferrum treats 'type/*' as a range).")
            if not exact_inc:
                return
            inc = exact_inc
        # Traefik compress leaves inbound Accept-Encoding intact for backends (Ferrum defaults remove_accept_encoding to true).
        built, problem = compression_config(encodings, min_content_length=min_len, content_types=inc,
                                            allow_ranges=False, remove_accept_encoding=False)
        if built is None:
            self.report.warning("traefik-compress", ref, f"compress omitted ({problem}).")
            return
        if not inc_list:
            self.report.warning("traefik-compress", ref,
                                "compress has no includedContentTypes (Traefik compresses any non-excluded media "
                                "type), whereas Ferrum applies its fixed default MIME allow-list (skipping types "
                                "such as text/csv); specify explicit content_types in Ferrum if other media types "
                                "must be compressed.")
        if default_enc:
            self.report.warning("traefik-compress", ref,
                                "compress.defaultEncoding is not migrated; Ferrum negotiates via Accept-Encoding.")
        acc.plugins.append(PluginSpec("compression", built, ref))

    def _headers(self, config: dict, acc: _Acc, ref: str) -> None:
        for key in ("sslRedirect", "sslTemporaryRedirect", "sslHost", "sslForceHost", "sslProxyHeaders"):
            if config.get(key):
                acc.refusals.append(f"headers.{key} is not supported")
                return
        request_rules, response_rules = [], []
        custom_req = mapping(config.get("customRequestHeaders"))
        for header, value in custom_req.items():
            if value == "":
                rule, problem = request_header_rule("remove", header)
            else:
                rule, problem = request_header_rule("update", header, literal_value(str(value)))
            if problem:
                acc.refusals.append(problem)
            else:
                request_rules.append(rule)
        for header, value in mapping(config.get("customResponseHeaders")).items():
            if value == "":
                rule, problem = response_header_rule("remove", header)
            else:
                rule, problem = response_header_rule("update", header, str(value))
            if rule:
                response_rules.append(rule)
            else:
                self.report.warning("traefik-response-header", ref, f"Response header not migrated ({problem}).")
        security: list[tuple[str, str]] = []

        def switch(name: str) -> bool | None:
            value = _file_bool(config.get(name))
            if value is None:
                self.report.warning("traefik-response-header", ref,
                                    f"Response header not migrated ({name} is not true or false).")
            return value

        sts = 0 if config.get("stsSeconds") is None else _file_int(config["stsSeconds"])
        if sts is None:
            self.report.warning("traefik-response-header", ref,
                                "Response header not migrated (stsSeconds is not a whole number).")
        elif sts > 0:
            value = f"max-age={sts}"
            if switch("stsIncludeSubdomains"):
                value += "; includeSubDomains"
            if switch("stsPreload"):
                value += "; preload"
            security.append(("strict-transport-security", value))
        if config.get("customFrameOptionsValue"):
            security.append(("x-frame-options", str(config["customFrameOptionsValue"])))
        elif switch("frameDeny"):
            security.append(("x-frame-options", "DENY"))
        if switch("contentTypeNosniff"):
            security.append(("x-content-type-options", "nosniff"))
        if config.get("customBrowserXSSValue"):
            security.append(("x-xss-protection", str(config["customBrowserXSSValue"])))
        elif switch("browserXssFilter"):
            security.append(("x-xss-protection", "1; mode=block"))
        for key, header in (("contentSecurityPolicy", "content-security-policy"),
                            ("contentSecurityPolicyReportOnly", "content-security-policy-report-only"),
                            ("referrerPolicy", "referrer-policy"), ("permissionsPolicy", "permissions-policy")):
            if isinstance(config.get(key), str) and config[key]:
                security.append((header, config[key]))
        for header, value in security:
            rule, problem = response_header_rule("update", header, value)
            if rule:
                response_rules.append(rule)
            else:
                acc.refusals.append(f"security header {header} not representable ({problem})")
        if security and not config.get("forceSTSHeader") and sts:
            self.report.warning("traefik-sts", ref, "Traefik only sent HSTS over HTTPS; Ferrum sets it on every response.")
        mutates_origin_now = any(str(header).lower() == "origin" for header in custom_req)
        mutates_acrm_now = any(str(header).lower() == "access-control-request-method" for header in custom_req)
        # Match Traefik Headers.HasCorsHeadersDefined() (middlewares.go): any active accessControl* setting,
        # explicit accessControlMaxAge (including 0), or addVaryHeader: true activates local preflight handling.
        raw_vary = config.get("addVaryHeader")
        raw_creds = config.get("accessControlAllowCredentials")
        if (raw_vary is not None and not isinstance(raw_vary, bool)) \
                or (raw_creds is not None and not isinstance(raw_creds, bool)):
            acc.refusals.append("headers addVaryHeader/accessControlAllowCredentials must be a boolean")
        else:
            has_cors = (
                raw_vary is True
                or raw_creds is True
                or config.get("accessControlMaxAge") is not None
                or any(config.get(k) for k in (
                    "accessControlAllowHeaders", "accessControlAllowMethods",
                    "accessControlAllowOriginList", "accessControlAllowOriginListRegex",
                    "accessControlExposeHeaders",
                ))
            )
            if has_cors:
                if acc.has_cors:
                    acc.refusals.append("router chains multiple active CORS headers middlewares; Traefik answers "
                                        "preflights from the first active middleware, whereas Ferrum combines "
                                        "multiple cors plugins")
                acc.has_cors = True
                if acc.mutates_origin_header or mutates_origin_now:
                    acc.refusals.append("headers middleware removes or rewrites the Origin request header on a CORS "
                                        "route, whereas Ferrum evaluates CORS before request_transformer")
                elif acc.mutates_preflight_header:
                    acc.refusals.append("an earlier headers middleware mutates Access-Control-Request-Method before "
                                        "CORS, changing preflight detection compared to Ferrum")
                elif config.get("accessControlAllowOriginListRegex"):
                    acc.refusals.append("headers.accessControlAllowOriginListRegex answers CORS preflights locally and "
                                        "cannot be migrated (omitting would forward preflights to the backend)")
                else:
                    raw_origins = config.get("accessControlAllowOriginList")
                    origins_raw = str_list(raw_origins) if raw_origins is not None else []
                    if raw_origins is not None and origins_raw is None:
                        acc.refusals.append("headers.accessControlAllowOriginList has unexpected types")
                    elif raw_creds is True and (
                        "*" in (origins_raw or [])
                        or "*" in (str_list(config.get("accessControlAllowMethods")) or [])
                        or "*" in (str_list(config.get("accessControlAllowHeaders")) or [])
                        or "*" in (str_list(config.get("accessControlExposeHeaders")) or [])
                    ):
                        acc.refusals.append("headers CORS policy combines accessControlAllowCredentials: true with "
                                            "wildcard '*' in origins/methods/headers, which Ferrum downgrades or "
                                            "returns literally; specify explicit lists")
                    else:
                        # Traefik matches origins literally (so '*.example.test' is literal, not a subdomain wildcard,
                        # and 'null' is a literal origin); wrap non-'*' entries as {'exact': origin} and set
                        # unmatched_preflights='ignore' so empty/omitted methods/headers/max_age stay absent instead of
                        # inheriting Ferrum's permissive native defaults.
                        exact_origins: list[Any] = [
                            "*" if item == "*" else {"exact": item} for item in (origins_raw or [])
                        ]
                        built, problem = cors_config(exact_origins,
                                                     config.get("accessControlAllowMethods"),
                                                     config.get("accessControlAllowHeaders"),
                                                     config.get("accessControlExposeHeaders"),
                                                     raw_creds,
                                                     config.get("accessControlMaxAge"),
                                                     unmatched_preflights="ignore")
                        if built:
                            acc.plugins.append(PluginSpec("cors", built, ref))
                        else:
                            acc.refusals.append(f"headers CORS policy answers preflights locally and cannot be "
                                                f"migrated ({problem})")
        if mutates_origin_now:
            acc.mutates_origin_header = True
        if mutates_acrm_now:
            acc.mutates_preflight_header = True
        if config.get("allowedHosts"):
            hosts = [host.lower() for host in (str_list(config.get("allowedHosts")) or [])]
            # Every headers middleware in the chain checks its own list, so a request must pass all of them:
            # keep the intersection, never let a later (broader) list replace an earlier one.
            acc.allowed_hosts = hosts if acc.allowed_hosts is None else \
                [host for host in acc.allowed_hosts if host in hosts]
            if config.get("hostsProxyHeaders"):
                # allowedHosts is then also checked against these request headers (for example X-Forwarded-Host),
                # a restriction beyond the router's Host match that Ferrum cannot enforce.
                acc.refusals.append("headers.allowedHosts is also checked against hostsProxyHeaders, which Ferrum "
                                    "cannot enforce")
        elif config.get("hostsProxyHeaders"):
            self.report.info("traefik-hosts-proxy-headers", ref, "hostsProxyHeaders only affects allowedHosts and SSL "
                             "redirect host checks, which this middleware does not configure; ignored.")
        if request_rules:
            acc.plugins.append(PluginSpec("request_transformer", {"rules": request_rules}, ref))
        if response_rules:
            acc.plugins.append(PluginSpec("response_transformer", {"rules": response_rules}, ref))

    def _retry(self, config: dict, acc: _Acc, ref: str) -> None:
        """Network-error retries of the retry middleware; its status retries and time limits are only reported.

        Traefik ``pkg/middlewares/retry/retry.go``: ``attempts`` counts the first try (1 only forwards), Ferrum's
        ``max_retries`` does not. ``status``, ``timeout``, ``maxRequestBodyBytes``, ``disableRetryOnNetworkError`` and
        ``retryNonIdempotentMethod`` exist since Traefik v3.7.
        """
        status = bool(config.get("status"))
        no_network_retry = _file_bool(config.get("disableRetryOnNetworkError"))
        rejected = False
        for key in ("disableRetryOnNetworkError", "retryNonIdempotentMethod"):
            if _file_bool(config.get(key)) is None:
                acc.refusals.append(f"retry.{key} is not a boolean")
                rejected = True
        if no_network_retry and not status:
            acc.refusals.append("retry sets disableRetryOnNetworkError without status, which Traefik rejects at "
                                "middleware construction")
            rejected = True
        raw_attempts = config.get("attempts")
        attempts = 0 if raw_attempts is None else util.as_int(raw_attempts)
        if attempts is None:
            acc.refusals.append("retry.attempts is not a plain integer")
        elif attempts <= 0:
            acc.refusals.append("retry has no positive attempts value, which Traefik rejects at middleware "
                                "construction")
        if rejected or attempts is None or attempts <= 1:
            return
        if status:
            if config.get("maxRequestBodyBytes") is not None:
                body_limit = util.as_int(config["maxRequestBodyBytes"])
                if body_limit is None:
                    acc.refusals.append("retry.maxRequestBodyBytes is not a plain integer")
                    return
                if body_limit >= 0:  # a negative value means no limit
                    self.report.warning("traefik-retry-body-limit", ref,
                                        "The retry middleware's maxRequestBodyBytes is not migrated. With status set, "
                                        "Traefik v3.7 answers a larger request body with 413 and Traefik v3.8 forwards "
                                        "it without retries on statuses. Ferrum accepts it up to its own body limit.",
                                        "Add request_size_limiting with this max_bytes in Ferrum if the backends rely "
                                        "on the limit.")
            also = (" (retryNonIdempotentMethod, which only applies to them, included)"
                    if _file_bool(config.get("retryNonIdempotentMethod")) else "")
            effect = ("Because it also sets disableRetryOnNetworkError, this middleware adds no retry in Ferrum."
                      if no_network_retry else
                      "In Ferrum this middleware only adds retries for failed connections to the backend.")
            keep = ("; do not set retry_on_connect_failure for this middleware" if no_network_retry else "")
            self.report.warning("traefik-retry", ref,
                                f"The retry middleware's retries on response statuses{also} are not migrated. {effect}",
                                "Add retryable_status_codes and retryable_methods to the route's retry in Ferrum if "
                                f"the backends may receive such requests twice{keep}.")
        if no_network_retry:
            return
        if util.classify_go_duration(config.get("timeout")) != "zero":
            self.report.warning("traefik-retry", ref, "The retry middleware's timeout is not migrated: Ferrum has no "
                                "time limit for retrying a request, only max_retries.")
        if util.classify_go_duration(config.get("initialInterval")) != "zero":
            self.report.warning("traefik-retry", ref, "The retry middleware's initialInterval is not migrated: Ferrum "
                                "waits a fixed 100 ms between attempts instead of Traefik's exponential backoff.")
        if attempts - 1 > util.MAX_RETRIES:
            self.report.warning("traefik-retries-capped", ref,
                                "The retry middleware allows more retries than Ferrum's maximum: a migrated route "
                                f"retries at most {util.MAX_RETRIES} times.")
        acc.retry = {"max_retries": min(attempts - 1, util.MAX_RETRIES), "retry_on_connect_failure": True,
                     "retryable_status_codes": []}

    def _rate_limit(self, config: dict, acc: _Acc, ref: str) -> None:
        if mistyped(config, {"sourceCriterion": dict}):
            acc.refusals.append("rateLimit sourceCriterion is not a mapping")
            return
        criterion = mapping(config.get("sourceCriterion"))
        self._report_fields("sourceCriterion", criterion, ref)
        if criterion.get("ipStrategy") or criterion.get("requestHeaderName") or criterion.get("requestHost"):
            acc.refusals.append("rateLimit sourceCriterion has no Ferrum equivalent")
            return
        average = 0 if config.get("average") is None else _file_int(config["average"])
        if average is None:
            acc.refusals.append("rateLimit average is not a whole number")
            return
        if average <= 0:
            self.report.info("traefik-rate-limit-off", ref, "rateLimit with average 0 means no limit; omitted.")
            return
        period = 0 if config.get("period") is None else util.parse_go_duration_ns(config["period"])
        if period == 0:
            period = 1_000_000_000  # as Traefik does (pkg/middlewares/ratelimiter)
        if period is None or period % 1_000_000_000:
            acc.refusals.append("rateLimit period is not a whole number of seconds")
            return
        seconds = period // 1_000_000_000
        units = {1: "second", 60: "minute", 3600: "hour"}
        number = min(average, util.MAX_RATE_LIMIT_REQUESTS)
        if seconds in units:
            limit = {"scope": "default", f"requests_per_{units[seconds]}": number}
        elif seconds <= 86_400:
            limit = {"scope": "default", "window_seconds": seconds, "max_requests": number}
        else:
            acc.refusals.append("rateLimit period longer than a day")
            return
        shared = "traefik-rate-limit-policy" if config.get("redis") is not None else None
        if shared:
            self.report.error(shared, ref, f"Traefik counts a rateLimit with redis across nodes; {RATE_LIMIT_PER_NODE}",
                              RATE_LIMIT_SYNC_ACTION)
        if average > number:
            quantity = rate_limit_quantity(average, units.get(seconds, f"{seconds} seconds"))
            self.report.warning("traefik-rate-limit-capped", ref,
                                rate_limit_capped_message("Traefik", [quantity], shared), RATE_LIMIT_CAPPED_ACTION)
        acc.plugins.append(PluginSpec("rate_limiting", {"limit_by": "ip", "limits": [limit]}, ref))
        rate_kept = "the lowered rate (traefik-rate-limit-capped)" if average > number else "the same average rate"
        self.report.warning("traefik-rate-limit", ref, f"rateLimit burst semantics differ; Ferrum enforces {rate_kept} "
                            f"per client IP{' on each node' if shared else ''}.")

    # --------------------------------------------------------------- services

    def _service_ref(self, service_name: Any, ref: str) -> dict:
        if not isinstance(service_name, str):
            return {"problems": ["router has no service"]}
        base, _, provider = service_name.partition("@")
        if provider == "internal":
            return {"problems": [f"internal service {safe_label(base, 32)} (dashboard/API) is not migrated"]}
        if provider not in ("", "file"):
            return {"problems": [f"service from provider {safe_label(provider, 32)} is not in the input"]}
        return self._service(base, 0)

    def _service(self, name: str, depth: int) -> dict:
        raw = self.services.get(name)
        ref = f"traefik service '{safe_label(name)}'"
        if not isinstance(raw, dict):
            return {"problems": [f"service {safe_label(name, 48)} is undefined"]}
        if raw.get("middlewares"):
            return {"problems": ["service-level middlewares (Traefik v3.8+) are not migrated"]}
        if "loadBalancer" in raw:
            return self._load_balancer(name, mapping(raw["loadBalancer"]), ref)
        if "weighted" in raw and depth == 0:
            return self._weighted(name, mapping(raw["weighted"]), ref)
        if "mirroring" in raw and depth == 0:
            mirroring = mapping(raw["mirroring"])
            main = mirroring.get("service")
            if not isinstance(main, str) or not main:
                return {"problems": ["mirroring without service"]}
            main_base, _, main_provider = main.partition("@")
            if main_provider == "internal":
                return {"problems": [f"internal service {safe_label(main_base, 32)} (dashboard/API) is not migrated"]}
            if main_provider not in ("", "file"):
                return {"problems": [f"service from provider {safe_label(main_provider, 32)} is not in the input"]}
            main_result = self._service(main_base, depth + 1)
            if main_result.get("problems"):
                return main_result
            mirror_plugins, dropped, problem = self._mirror_plugins(mirroring, ref)
            if problem:
                return {"problems": [problem]}
            if mirror_plugins:
                main_result = dict(main_result)
                main_result["plugins"] = list(main_result.get("plugins", [])) + mirror_plugins
                self.report.warning("traefik-mirroring", ref,
                                    f"Migrated {len(mirror_plugins)} mirror target(s) to request_mirror; Ferrum "
                                    "redacts credential-like headers and query parameters on mirrored requests by "
                                    "default (stricter).")
            if dropped:
                self.report.warning("traefik-mirroring", ref,
                                    f"{dropped} mirror target(s) could not be represented as a single static "
                                    "request_mirror target and were dropped.")
            return main_result
        return {"problems": ["service type (failover or nested weighted) is not supported"]}

    def _mirror_plugins(self, mirroring: dict, ref: str) -> tuple[list[PluginSpec], int, str | None]:
        """The mirrors, how many were dropped, and why the route is refused (a mirror to a blocked address)."""
        plugins: list[PluginSpec] = []
        dropped = 0
        raw_mirrors = seq(mirroring.get("mirrors"))
        raw_body = mirroring.get("mirrorBody")
        if raw_body is not None and not isinstance(raw_body, bool):
            return [], len(raw_mirrors), None
        mirror_body = True if raw_body is None else raw_body
        if mirror_body:
            # Traefik forwards oversized bodies to the primary service unmirrored, whereas Ferrum's body-mirroring
            # ceiling is applied during request collection and can return 413 on sampled chunked uploads. Only
            # header-only mirrors (mirrorBody: false) preserve primary-route availability identically.
            return [], len(raw_mirrors), None
        max_body: int | None = None
        for entry in raw_mirrors:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                dropped += 1
                continue
            pct = parse_percentage(entry.get("percent"))
            if pct is None:
                dropped += 1
                continue
            if pct == 0.0:
                continue
            base, _, provider = entry["name"].partition("@")
            if provider not in ("", "file"):
                dropped += 1
                continue
            target_raw = mapping(self.services.get(base))
            if target_raw.get("middlewares"):
                self.report.warning("traefik-mirroring", ref,
                                    "Mirror target configures service-level middlewares (Traefik v3.8+), which "
                                    "Ferrum static request_mirror cannot enforce; mirror dropped.")
                continue
            lb = mapping(target_raw.get("loadBalancer"))
            if not lb or _pass_host_header(lb) is not False:
                # Traefik's loadBalancer defaults passHostHeader to true (preserving client Host), whereas Ferrum
                # file-mode request_mirror strips Host to the mirror target's authority. Only mirror when
                # passHostHeader is explicitly false so the virtual-host boundary matches.
                dropped += 1
                continue
            check = next((key for key in ("healthCheck", "passiveHealthCheck") if lb.get(key) is not None), None)
            if check is not None:
                self.report.warning("traefik-mirroring", ref,
                                    f"Mirror target configures loadBalancer.{check}, which Ferrum static "
                                    "request_mirror endpoints do not evaluate; mirror dropped.")
                continue
            if any(isinstance(srv, dict) and isinstance(srv.get("url"), str)
                   and srv["url"].strip().lower().startswith("h2c://") for srv in seq(lb.get("servers"))):
                self.report.warning("traefik-mirroring", ref,
                                    "Mirror target uses h2c:// (cleartext HTTP/2 prior knowledge); Ferrum "
                                    "request_mirror only uses prior-knowledge HTTP/2 for native gRPC requests, so "
                                    "the h2c mirror was dropped.")
                continue
            scheme, targets, problems = self._servers(lb, ref)
            transport_name = lb.get("serversTransport")
            if transport_name:
                tbase, _, tprov = str(transport_name).partition("@")
                if tprov in ("", "file"):
                    tdoc = self.transports.get(tbase)
                    if isinstance(tdoc, dict):
                        t_prob = _mirror_transport_problem(tdoc)
                        if t_prob is not None:
                            self.report.warning("traefik-mirroring", ref,
                                                f"Mirror target configures serversTransport.{t_prob}, which "
                                                "Ferrum's shared request_mirror client cannot enforce; mirror dropped.")
                            continue
            tls, timeouts, transport_problems = self._transport(transport_name, ref)
            if timeouts:
                self.report.warning("traefik-mirroring", ref,
                                    "Mirror target configures serversTransport.forwardingTimeouts, which Ferrum "
                                    "static request_mirror cannot reproduce per phase; mirror dropped.")
                continue
            if problems or transport_problems or scheme is None or len(targets) != 1 \
                    or (scheme == "https" and (not tls.verify or tls.ca_path or tls.client_cert_path
                                               or tls.sni or tls.san_allow_list)):
                dropped += 1
                continue
            built, problem = request_mirror_config(
                targets[0].host, targets[0].port, scheme,
                percentage=pct, mirror_request_body=mirror_body, max_body_bytes=max_body,
            )
            if built is None:
                if util.BLOCKED_BACKEND_REASON in (problem or ""):
                    return [], 0, f"mirror target {safe_label(targets[0].host)} {util.BLOCKED_BACKEND_REASON}"
                dropped += 1
                continue
            plugins.append(PluginSpec("request_mirror", built, ref))
        return plugins, dropped, None

    def _transport(self, name: Any, ref: str, gets_requests: bool = True) -> tuple[TlsSpec, dict, list[str]]:
        """Backend TLS, connection settings and refusal reasons for one ``serversTransport`` reference.

        Used for direct load balancers and for every weighted child alike. A transport that cannot be
        found, or whose identity controls cannot be reproduced, is a refusal reason, never a silent default.
        The timeouts of a child without weight have no effect and are not read.
        """
        tls = TlsSpec(verify=True)
        timeouts: dict = {}
        problems: list[str] = []
        if not name:
            return tls, timeouts, problems
        base, _, provider = str(name).partition("@")
        if provider not in ("", "file"):
            return tls, timeouts, [f"serversTransport from provider {safe_label(provider, 32)} is not in the input"]
        transport = mapping(self.transports.get(base))
        if not transport:
            return tls, timeouts, ["serversTransport is undefined"]
        if transport.get("insecureSkipVerify"):
            tls.verify = False
        cas = str_list(transport.get("rootCAs"))
        if cas is None:
            problems.append("serversTransport rootCAs has unexpected types")
        elif len(cas) == 1 and "BEGIN" not in cas[0]:
            tls.ca_path = cas[0]
        elif cas:
            # Traefik trusts only the listed roots; falling back to Ferrum's default trust store would trust more.
            problems.append("serversTransport rootCAs are inline or several; provide one CA bundle file path")
        certs = seq(transport.get("certificates"))
        if certs:
            first = mapping(certs[0])
            cert, key = first.get("certFile"), first.get("keyFile")
            if len(certs) == 1 and isinstance(cert, str) and isinstance(key, str) and "BEGIN" not in cert + key:
                tls.client_cert_path, tls.client_key_path = cert, key
            else:
                # Inline material is never copied, and Ferrum presents exactly one client certificate from file
                # paths; dropping the identity silently would change who the backend sees.
                problems.append("serversTransport client certificates are inline, malformed or several; the backend "
                                "client identity cannot be migrated")
        if transport.get("spiffe") is not None:
            problems.append("serversTransport spiffe workload identity has no Ferrum equivalent")
        for key_name, label in (
            ("peerCertURI", "peerCertURI backend certificate pinning"),
            ("peerCertSANs", "peerCertSANs backend certificate SAN pinning"),
            ("minVersion", "minVersion TLS protocol restriction"),
            ("maxVersion", "maxVersion TLS protocol restriction"),
            ("cipherSuites", "cipherSuites TLS cipher restriction"),
        ):
            if transport.get(key_name):
                problems.append(f"serversTransport {label} has no Ferrum equivalent")
        if isinstance(transport.get("serverName"), str):
            tls.sni = transport["serverName"]
        http1_only = _file_bool(transport.get("disableHTTP2"))
        if http1_only is None:
            problems.append("serversTransport disableHTTP2 is not a boolean")
        elif http1_only:
            timeouts["http2"] = False
        forwarding = mapping(transport.get("forwardingTimeouts"))
        if not gets_requests:
            return tls, timeouts, problems
        self._report_fields("serversTransport", transport, f"traefik serversTransport '{safe_label(base)}'")
        self._report_fields("forwardingTimeouts", forwarding, f"traefik serversTransport '{safe_label(base)}'")
        for rw_key in ("readTimeout", "writeTimeout"):
            if util.classify_go_duration(forwarding.get(rw_key), allow_unitless_float=False) != "zero":
                problems.append(f"serversTransport forwardingTimeouts.{rw_key} (Traefik v3.8+ per-socket deadline) "
                                "has no Ferrum equivalent")
        for src_key, dst_key in (("dialTimeout", "connect"), ("responseHeaderTimeout", "read")):
            raw_dur = forwarding.get(src_key)
            if raw_dur is None or (isinstance(raw_dur, str) and not raw_dur.strip()):
                continue
            dur_ns = util.parse_go_duration_ns(raw_dur, allow_unitless_float=False)
            if dur_ns is None:
                problems.append(f"serversTransport forwardingTimeouts.{src_key} is not a valid duration")
            elif 0 < dur_ns < 1_000_000:
                problems.append(f"serversTransport forwardingTimeouts.{src_key} is positive but below Ferrum's "
                                "1ms timeout resolution")
            elif dur_ns >= 1_000_000:
                timeouts[dst_key] = (dur_ns + 500_000) // 1_000_000
            elif dur_ns == 0 and src_key == "dialTimeout":
                # Go dials without a timeout for 0, while a responseHeaderTimeout of 0 is the default (no limit).
                timeouts[dst_key] = util.MAX_TIMEOUT_MS + 1
        return tls, timeouts, problems

    def _servers(self, lb: dict, ref: str, gets_requests: bool = True) -> tuple[str | None, list[Target], list[str]]:
        problems: list[str] = []
        scheme = None
        targets: list[Target] = []
        h2c = False
        for server in seq(lb.get("servers")):
            url = server.get("url") if isinstance(server, dict) else None
            if gets_requests:
                self._report_fields("server", mapping(server), ref)
            try:
                server_scheme, host, port, path = util.split_url(url, {"http": 80, "https": 443, "h2c": 80})
            except util.UrlProblem as exc:
                problems.append(f"server url: {exc}")
                continue
            if path not in ("", "/"):
                problems.append("server URLs with paths are not supported")
                continue
            if server_scheme == "h2c":
                h2c = True
                server_scheme = "http"
            if scheme and scheme != server_scheme:
                problems.append("servers mix http and https")
                continue
            scheme = server_scheme
            weight = util.as_int(server.get("weight")) if isinstance(server, dict) else None
            weight = 1 if weight is None else weight
            if weight > 0:
                targets.append(Target(host, port, weight))
        if not targets and not problems:
            problems.append("load balancer has no servers")
        if h2c and gets_requests and not problems:
            # Ferrum has no h2c backend scheme: a plaintext backend gets HTTP/2 prior knowledge only for native gRPC
            # requests (gRPC is a per-request flavor), and every other request is sent over HTTP/1.1.
            # Reported as an error with the route kept: gRPC over h2c works unchanged, but an ordinary request to an
            # HTTP/2-only backend fails on every call, so the conversion must not exit 0 on it.
            self.report.error("traefik-h2c-backend", ref,
                              "Servers use h2c:// (cleartext HTTP/2 prior knowledge). Ferrum sends native gRPC "
                              "requests to a plaintext backend over HTTP/2 prior knowledge, but every other request "
                              "over HTTP/1.1, so a backend that accepts only HTTP/2 answers those with an error "
                              "(Ferrum returns 502).",
                              "Keep this route for gRPC traffic, or make the backend accept HTTP/1.1 before cutover.")
        return scheme, targets, problems

    def _load_balancer(self, name: str, lb: dict, ref: str) -> dict:
        scheme, targets, problems = self._servers(lb, ref)
        pass_host = _pass_host_header(lb)
        if pass_host is None:
            problems.append("loadBalancer.passHostHeader is not a boolean")
        result: dict[str, Any] = {"problems": problems, "preserve_host": pass_host is not False}
        tls, timeouts, transport_problems = self._transport(lb.get("serversTransport"), ref)
        result["problems"].extend(transport_problems)  # same list object as `problems`
        result["connect"], result["read"], result["http2"] = _route_transport(timeouts)
        self._report_sticky(lb, ref)
        sticky = mapping(mapping(lb.get("sticky")).get("cookie"))
        problems.extend(f"sticky cookie {key} is not a boolean" for key in ("secure", "httpOnly")
                        if _file_bool(sticky.get(key)) is None)
        if problems or scheme is None:
            return result
        health = self._health(lb.get("healthCheck"), scheme, ref)
        self._report_fields("loadBalancer", lb, ref)
        result["caveats"] = []
        passive = self._passive_health(lb.get("passiveHealthCheck"), len(targets), ref, result["caveats"])
        if passive:
            health = {**(health or {}), "passive": passive}
        if len(targets) == 1 and not health and not sticky and not (scheme == "https" and (tls.sni or tls.san_allow_list)):
            result["backend"] = BackendRef(scheme=scheme, host=targets[0].host, port=targets[0].port, tls=tls)
            return result
        key = upstream_key(name, scheme, tls.key())
        if key not in self.plan.upstreams:
            spec = UpstreamSpec(key=key, name=name, ref=ref, targets=targets, tls=tls, health_checks=health)
            strategy = lb.get("strategy")
            if strategy not in (None, "", "wrr"):
                self._strategy(spec, strategy, lb.get("sticky") is not None, ref)
            if lb.get("sticky") is not None:
                self._sticky_cookie(spec, name, sticky, ref)
            self.plan.upstreams[key] = spec
        result["backend"] = BackendRef(scheme=scheme, upstream_key=key)
        return result

    def _strategy(self, spec: UpstreamSpec, strategy: Any, sticky: bool, ref: str) -> None:
        if sticky:
            self.report.warning("traefik-lb-strategy", ref,
                                "The loadBalancer strategy is not migrated: Traefik uses it to choose the server of a "
                                "client without the sticky cookie, for which Ferrum hashes the client address.")
            return
        mapped = _STRATEGIES.get(strategy) if isinstance(strategy, str) else None
        if mapped is None:
            self.report.warning("traefik-lb-strategy", ref,
                                "The loadBalancer strategy is not one of wrr, p2c, hrw and leasttime; Ferrum uses "
                                "round robin.")
            return
        spec.algorithm, difference = mapped
        if strategy == "hrw":
            spec.hash_on = "ip"
        elif strategy == "p2c":
            spec.source_ignores_weights = True  # Traefik only leaves servers with weight 0 out
        self.report.warning("traefik-lb-strategy", ref,
                            f"The loadBalancer strategy {strategy} maps to Ferrum's {spec.algorithm}: {difference}.")

    def _sticky_cookie(self, spec: UpstreamSpec, name: str, sticky: dict, ref: str) -> None:
        """Traefik ``sticky.cookie`` into cookie consistent hashing with Ferrum's own sticky cookie.

        Traefik writes the cookie through Go's ``http.Cookie``: ``maxAge`` 0 (the default) omits
        ``Max-Age`` (a browser session cookie), a negative ``maxAge`` is sent as ``Max-Age=0`` (the
        cookie expires immediately), and a positive one as ``Max-Age=<n>``. Ferrum writes
        ``Max-Age=<ttl_seconds>`` unless ``session_cookie`` is set, and bounds ``ttl_seconds`` at
        86400. Every value Ferrum would refuse at admission is replaced here, with a report finding.
        """
        default_name = f"traefik-{util.slugify(name)}"
        raw_name = sticky.get("name")
        hash_on = hash_on_value("cookie", raw_name) if raw_name else None
        if raw_name and hash_on is None:
            self.report.warning("traefik-sticky-cookie-name", ref,
                                "The sticky cookie name is not an HTTP token Ferrum accepts; a generated name is "
                                "used, so clients holding the old cookie are re-pinned once.")
        spec.algorithm = "consistent_hashing"
        spec.hash_on = hash_on or f"cookie:{default_name}"
        raw_path = sticky.get("path")
        path = "/"
        if raw_path not in (None, ""):
            if cookie_path_ok(raw_path):
                path = raw_path
            else:
                self.report.warning("traefik-sticky-cookie-path", ref,
                                    "The sticky cookie path is not representable in Ferrum (it must start with '/' "
                                    "and contain no ';' or control characters); Path=/ is used.")
        cookie: dict[str, Any] = {"path": path, "http_only": _file_bool(sticky.get("httpOnly")),
                                  "secure": _file_bool(sticky.get("secure"))}
        raw_max_age = sticky.get("maxAge")
        max_age = util.as_int(raw_max_age) if raw_max_age is not None else 0
        if max_age is None:
            self.report.warning("traefik-sticky-max-age", ref,
                                "The sticky cookie maxAge is not an integer; a browser session cookie is used.")
            cookie["session_cookie"] = True
        elif max_age == 0:
            cookie["session_cookie"] = True
        elif max_age < 0:
            # Go sends Max-Age=0: the browser drops the cookie at once. Ferrum's ttl_seconds 0 sends the same.
            cookie["ttl_seconds"] = 0
        elif max_age > MAX_COOKIE_TTL_SECONDS:
            cookie["ttl_seconds"] = MAX_COOKIE_TTL_SECONDS
            self.report.warning("traefik-sticky-max-age", ref,
                                f"The sticky cookie maxAge exceeds Ferrum's {MAX_COOKIE_TTL_SECONDS}s limit and was "
                                "clamped; clients are re-pinned after a day instead.")
        else:
            cookie["ttl_seconds"] = max_age
        raw_domain = sticky.get("domain")
        if raw_domain not in (None, ""):
            if cookie_domain_ok(raw_domain):
                cookie["domain"] = raw_domain
            else:
                self.report.warning("traefik-sticky-cookie-domain", ref,
                                    "The sticky cookie domain is not a domain name Ferrum accepts; the cookie is "
                                    "host-only.")
        same_site = sticky.get("sameSite")
        # Traefik lowercases the value before choosing the policy (pkg/server/service/loadbalancer/sticky.go).
        if isinstance(same_site, str) and same_site.lower() in ("none", "lax", "strict"):
            cookie["same_site"] = same_site.lower().capitalize()
        elif same_site not in (None, ""):
            self.report.warning("traefik-sticky-cookie-same-site", ref,
                                "The sticky cookie sameSite value is not one Ferrum supports; SameSite is omitted.")
        spec.hash_on_cookie_config = cookie
        self.report.warning("traefik-sticky", ref, "Sticky cookies map to consistent hashing on the cookie; "
                            "the cookie value format differs.")

    def _health(self, raw_health: Any, backend_scheme: str, ref: str) -> dict | None:
        if raw_health is None:
            return None
        if not isinstance(raw_health, dict):
            self.report.warning("traefik-health", ref, "Active health check is malformed; omitted.")
            return None
        health = raw_health
        raw_mode = health.get("mode")
        if raw_mode is not None and (not isinstance(raw_mode, str) or raw_mode.lower() != "http"):
            self.report.warning("traefik-health", ref,
                                "Active health check uses non-HTTP mode (such as grpc); omitted.")
            return None
        raw_path = health.get("path")
        if raw_path is None or raw_path == "":
            # Traefik resolves an omitted or empty HTTP healthCheck path against the pathless server URL -> '/'.
            http_path = "/"
        elif not isinstance(raw_path, str):
            self.report.warning("traefik-health", ref,
                                "Active health check path is not a string; omitted.")
            return None
        else:
            http_path = raw_path
        if not http_path.startswith("/") or len(http_path.encode("utf-8")) > util.MAX_BACKEND_PATH_LENGTH \
                or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in http_path):
            self.report.warning("traefik-health", ref,
                                "Active health check path is not representable in Ferrum (must start with '/', "
                                f"contain no control characters, and be at most {util.MAX_BACKEND_PATH_LENGTH} bytes); "
                                "active health check omitted.")
            return None
        raw_method = health.get("method")
        if raw_method is not None and (not isinstance(raw_method, str) or raw_method not in ("", "GET")):
            self.report.warning("traefik-health", ref,
                                "Active health check uses a non-GET HTTP method; Ferrum active HTTP probes only "
                                "send GET, so the health check was omitted.")
            return None
        raw_status = health.get("status")
        status_code: int | None = None
        if raw_status is not None:
            parsed_status = util.as_int(raw_status)
            if parsed_status is None or (parsed_status != 0 and not 100 <= parsed_status <= 599):
                self.report.warning("traefik-health", ref,
                                    "Active health check status is invalid; active health check omitted.")
                return None
            if 100 <= parsed_status <= 599:
                status_code = parsed_status
        entry: dict[str, Any] = {"http_path": http_path}
        interval = util.parse_go_duration_ms(health.get("interval", "30s"), allow_unitless_float=False)
        timeout = util.parse_go_duration_ms(health.get("timeout", "5s"), allow_unitless_float=False)
        if interval:
            entry["interval_seconds"] = max(1, min(interval // 1000, 3600))
        if timeout:
            entry["timeout_ms"] = max(1, min(timeout, util.MAX_TIMEOUT_MS))
        if status_code is not None:
            entry["healthy_status_codes"] = [status_code]
        else:
            # Traefik considers any HTTP 200-399 response healthy when status is omitted or 0 (healthcheck.go),
            # whereas Ferrum defaults to [200, 302] when healthy_status_codes is omitted (MAX_STATUS_CODES = 500).
            entry["healthy_status_codes"] = list(range(200, 400))
        probe_scheme = str(health.get("scheme") or backend_scheme).lower()
        if probe_scheme == "https":
            entry["use_tls"] = True
        if health.get("followRedirects") is not False:
            self.report.warning("traefik-health", ref,
                                "Traefik active health checks follow HTTP redirects by default, whereas Ferrum "
                                "active probes do not follow redirects.")
        if health.get("port") or health.get("hostname") or health.get("headers"):
            self.report.warning("traefik-health", ref, "Health-check port/hostname/headers are not migrated.")
        self._report_fields("healthCheck", health, ref)
        return {"active": entry}

    def _passive_health(self, raw: Any, servers: int, ref: str, caveats: list[ReportEntry]) -> dict | None:
        """``passiveHealthCheck``: a server that fails too often rests for as long as the failures were counted.

        Traefik counts connection errors and every 5xx response, and starts over after any other response
        (pkg/healthcheck/healthcheck.go).
        """
        if raw is None:
            return None
        self._report_fields("passiveHealthCheck", mapping(raw), ref)
        attempts = util.as_int(raw.get("maxFailedAttempts", 1)) if isinstance(raw, dict) else None
        window = (util.parse_go_duration_ms(raw.get("failureWindow", "10s"), allow_unitless_float=False)
                  if isinstance(raw, dict) else None)
        if attempts is None or not window:
            caveats.append(("error", "traefik-health", ref, "passiveHealthCheck has no usable failureWindow or "
                            "maxFailedAttempts; it was omitted, so servers that fail keep getting requests.", None))
            return None
        if servers < 2:
            caveats.append(("error", "traefik-health", ref,
                            "passiveHealthCheck is not migrated for a single server: Traefik answers 503 while the "
                            "server is marked as failed, whereas Ferrum always sends to it.",
                            "Check that the server can take requests while it is failing."))
            return None
        seconds = max(1, min((window + 999) // 1000, 86_400))
        self.report.warning("traefik-health", ref,
                            "passiveHealthCheck mapped approximately to passive health checks: Ferrum counts all "
                            "failures within the window, whereas Traefik starts over after a successful response.")
        caveats.append(("error", "traefik-health", ref,
                        "When passiveHealthCheck has marked every server as failed, Traefik answers 503, whereas "
                        "Ferrum sends requests to all of them again.",
                        "Check that the servers can take requests while all of them are failing."))
        return {"unhealthy_status_codes": list(range(500, 600)), "unhealthy_threshold": max(1, min(attempts, 1000)),
                "unhealthy_window_seconds": seconds, "healthy_after_seconds": seconds}

    def _weighted(self, name: str, weighted: dict, ref: str) -> dict:
        parts: list[tuple[int, list[Target]]] = []
        schemes = set()
        preserve = set()
        tls_keys = set()
        timeout_keys: set[tuple] = set()  # of the services that get requests
        http2_values = set()  # disableHTTP2 only acts on HTTPS servers that get requests
        tls_value = TlsSpec()
        problems: list[str] = []
        checks = ("healthCheck", "passiveHealthCheck")
        dropped_checks = weighted.get("healthCheck") is not None
        dropped_lb_options = weighted.get("sticky") is not None
        self._report_sticky(weighted, ref)
        for child in seq(weighted.get("services")):
            if not isinstance(child, dict) or not isinstance(child.get("name"), str):
                problems.append("weighted child without a name")
                continue
            base, _, provider = child["name"].partition("@")
            if provider not in ("", "file"):
                problems.append(f"weighted child from provider {safe_label(provider, 32)} is not in the input")
                continue
            child_raw = mapping(self.services.get(base))
            if child_raw.get("middlewares"):
                problems.append("weighted child service-level middlewares (Traefik v3.8+) are not migrated")
                continue
            lb = mapping(child_raw.get("loadBalancer"))
            if not lb:
                problems.append("weighted children must be load balancers")
                continue
            # Traefik's WRRService.SetDefaults gives an omitted child weight the value 1; an explicit 0 keeps the
            # child out of the rotation. Anything that is not a non-negative integer refuses the route.
            raw_weight = child.get("weight")
            weight = 1 if raw_weight is None else util.as_int(raw_weight)
            child_ref = f"traefik service '{safe_label(base)}'"
            scheme, targets, child_problems = self._servers(lb, child_ref, weight != 0)
            problems.extend(child_problems)
            # Each child's serversTransport is resolved exactly like a direct load balancer's: an undefined
            # transport or unmigratable identity control refuses the route instead of falling back to defaults.
            tls_value, timeouts, transport_problems = self._transport(lb.get("serversTransport"), ref, weight != 0)
            problems.extend(transport_problems)
            schemes.add(scheme)
            pass_host = _pass_host_header(lb)
            if pass_host is None:
                problems.append("loadBalancer.passHostHeader is not a boolean")
            preserve.add(pass_host)
            tls_keys.add(tls_value.key())
            connect, read, http2 = _route_transport(timeouts)
            if weight is None or weight < 0:
                problems.append("weighted child weight is not a non-negative integer")
                continue
            parts.append((weight, targets))
            if weight > 0:
                timeout_keys.add((connect, read))
                self._report_sticky(lb, child_ref)
                for struct, item in (("loadBalancer", lb), *((key, mapping(lb.get(key))) for key in checks)):
                    self._report_fields(struct, item, child_ref)
                dropped_lb_options = (dropped_lb_options or lb.get("sticky") is not None
                                      or lb.get("strategy") not in (None, "", "wrr"))
                dropped_checks = dropped_checks or any(lb.get(key) is not None for key in checks)
                if scheme == "https":
                    http2_values.add(http2)
        if len(schemes) > 1 or len(preserve) > 1 or len(tls_keys) > 1:
            problems.append("weighted children differ in scheme, passHostHeader or transport")
        if len(timeout_keys) > 1:
            problems.append("weighted children differ in serversTransport forwardingTimeouts (dialTimeout/"
                            "responseHeaderTimeout), and Ferrum applies one timeout per route")
        if len(http2_values) > 1:
            problems.append("weighted children differ in serversTransport disableHTTP2, and Ferrum applies one "
                            "setting per route")
        if problems:
            return {"problems": problems}
        caveats: list[ReportEntry] = []
        if dropped_checks:
            caveats.append(("error", "traefik-weighted-lb-options", ref, "healthCheck/passiveHealthCheck settings of a "
                            "weighted service or its child load balancers are not migrated: the merged upstream has "
                            "no health checks, so servers that fail keep getting requests.",
                            "Configure Ferrum upstream health_checks manually."))
        if dropped_lb_options:
            self.report.warning("traefik-weighted-lb-options", ref, "sticky/strategy settings of a weighted service "
                                "or its child load balancers are not migrated: the merged upstream uses weighted round "
                                "robin without session stickiness.",
                                "Configure Ferrum upstream hash_on manually if needed.")
        merged = merge_weighted_targets(parts)
        if merged is None:
            return {"problems": ["weighted service sends no traffic anywhere"]}
        targets, approximate, cycle_distorts = merged
        if approximate:
            self.report.warning("traefik-weights", ref, *WEIGHTS_ROUNDED)
        key = f"weighted:{name}"
        self.plan.upstreams[key] = UpstreamSpec(key=key, name=name, ref=ref, targets=targets, tls=tls_value,
                                                algorithm="weighted_round_robin", cycle_distorts=cycle_distorts)
        connect, read = next(iter(timeout_keys))
        return {"problems": [], "backend": BackendRef(scheme=next(iter(schemes)), upstream_key=key),
                "preserve_host": next(iter(preserve)), "connect": connect, "read": read,
                "http2": next(iter(http2_values), True), "caveats": caveats}

    # ------------------------------------------------------------- priorities

    def _precedence(self) -> None:
        items = [(spec, *self.priority[id(spec)]) for spec in self.plan.routes
                 if id(spec) in self.priority and not spec.skip]
        if len(items) > self.ctx.limits.max_precedence_routes:
            raise InputError(f"more than {self.ctx.limits.max_precedence_routes} Traefik routes for precedence analysis")
        # Only routes whose hosts overlap can compete. Refusals change the routes, so the pairs keep their order.
        hosts = matching.HostOverlapIndex(spec.hosts for spec, _priority, _router in items)
        for index, (a, priority_a, router_a) in enumerate(items):
            for position in hosts.overlapping(a.hosts, index + 1):
                b, priority_b, router_b = items[position]
                if router_a == router_b or a.skip or b.skip or a.extra_conditions or b.extra_conditions:
                    continue
                # Traefik evaluates TLS routers and plaintext routers in separate router tables; a router on one
                # protocol never shadows or competes with a router on the other.
                if a.requires_tls != b.requires_tls:
                    continue
                ep_a = self.entrypoints_of.get(id(a))
                ep_b = self.entrypoints_of.get(id(b))
                bad_a = id(a) in self.invalid_entrypoints
                bad_b = id(b) in self.invalid_entrypoints
                # Routers attached to disjoint explicit entryPoints never compete in Traefik.
                if not bad_a and not bad_b and ep_a is not None and ep_b is not None and not (set(ep_a) & set(ep_b)):
                    continue
                if not matching.route_overlaps(a, b):
                    continue
                prefers = matching.ferrum_prefers(a, b)
                ferrum_winner = None if prefers is None else (a if prefers else b)
                if priority_a == priority_b:
                    reason = f"overlaps {b.ref if a is not b else a.ref} with equal Traefik priority (ambiguous order)"
                    a.refuse(reason)
                    b.refuse(f"overlaps {a.ref} with equal Traefik priority (ambiguous order)")
                    continue
                traefik_winner = a if priority_a > priority_b else b
                if ferrum_winner is traefik_winner:
                    continue
                loser = b if traefik_winner is a else a
                winner_ep = self.entrypoints_of.get(id(traefik_winner))
                loser_ep = self.entrypoints_of.get(id(loser))
                ep_covers = (
                    id(traefik_winner) not in self.invalid_entrypoints
                    and id(loser) not in self.invalid_entrypoints
                    and (
                        (winner_ep is None and loser_ep is None)
                        or (winner_ep is not None and loser_ep is not None and set(loser_ep) <= set(winner_ep))
                    )
                )
                if ep_covers and matching.route_covers(traefik_winner, loser):
                    loser.skip = True
                    loser.skip_reason = f"shadowed by higher-priority {traefik_winner.ref}"
                    self.report.warning("route-shadowed", loser.ref,
                                        f"Unreachable in Traefik because {traefik_winner.ref} has higher priority; "
                                        "not emitted.")
                else:
                    reason = "Traefik priority and Ferrum's specificity order disagree for overlapping routes"
                    a.refuse(reason)
                    b.refuse(reason)


_ZERO_DEFAULT_FORWARDING_TIMEOUTS = frozenset({
    "responseHeaderTimeout",
    "readIdleTimeout",
    "readTimeout",
    "writeTimeout",
})


def _mirror_transport_problem(tdoc: dict) -> str | None:
    """Whether a Traefik ``serversTransport`` carries any option Ferrum's shared mirror client cannot enforce.

    Only fields whose Traefik default is zero (``responseHeaderTimeout``, ``readIdleTimeout``,
    ``readTimeout``, ``writeTimeout``) accept an explicit zero duration; fields with non-zero
    Traefik defaults (``dialTimeout`` 30s, ``idleConnTimeout`` 90s, ``pingTimeout`` 15s) drop on
    any explicit non-null value because ``0s`` overrides those defaults.
    """
    for key, val in tdoc.items():
        if val is None:
            continue
        if key in ("insecureSkipVerify", "disableHTTP2"):
            if val is not False:
                return str(key)
            continue
        if key == "maxIdleConnsPerHost":
            if isinstance(val, bool) or val != 0:
                return "maxIdleConnsPerHost"
            continue
        if key == "forwardingTimeouts":
            if not isinstance(val, dict):
                return "forwardingTimeouts"
            for fk, fv in val.items():
                if fv is None:
                    continue
                if fk in _ZERO_DEFAULT_FORWARDING_TIMEOUTS:
                    if util.classify_go_duration(fv, allow_unitless_float=False) != "zero":
                        return f"forwardingTimeouts.{fk}"
                else:
                    return f"forwardingTimeouts.{fk}"
            continue
        return str(key)
    return None


def translate(text: str, fmt: str, ctx: SourceContext) -> Plan:
    documents = load_structured(text, fmt, ctx.limits, allow_multi=False)
    if not documents or not isinstance(documents[0], dict):
        raise InputError("Traefik dynamic configuration must be a mapping at the top level")
    return _Traefik(documents[0], ctx).run()
