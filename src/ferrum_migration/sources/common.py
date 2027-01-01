"""Helpers shared by the source translators."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, NamedTuple

from .. import matching, util
from ..errors import InputError
from ..limits import Limits
from ..model import PluginSpec, ReportEntry, RouteSpec, Target, UpstreamSpec
from ..redact import contains_secret_reference, safe_label
from ..report import Report
from .envoy_fields import MAX_REFUSED_NAMES, field_names


@dataclass
class SourceContext:
    report: Report
    limits: Limits
    include_secrets: bool = False
    #: Traefik only (``--assert-traefik-input-includes-effective-controls``): the operator states, after verifying the
    #: Traefik deployment, that the input includes every effective static, dynamic and provider routing, TLS and
    #: access control within the converted scope, or that no additional control applies. The operator's scoped
    #: representation, never a validation; every other adapter ignores it.
    traefik_controls_asserted: bool = False
    #: Istio only (``--kubernetes-service-discovery``): resolve in-cluster Service destinations through Ferrum's
    #: Kubernetes service discovery (EndpointSlices, one target per ready pod) instead of the Service's DNS name.
    kubernetes_service_discovery: bool = False
    #: Kong only (``--assert-kong-trusted-ips-empty``): the operator states, after checking every Kong node, that
    #: ``trusted_ips`` is empty and no other ``set_real_ip_from`` applies, so Kong evaluated client-IP controls against
    #: the connection's address. The operator's representation, never a validation; every other adapter ignores it.
    #: Appended after the earlier fields, so positional construction keeps its meaning.
    kong_trusted_ips_empty: bool = False
    #: NGINX only (``--assert-nginx-trusted-proxies-write-bare-addresses``): the operator states, after checking the
    #: proxies, that every ``set_real_ip_from`` proxy writes the client address as one bare IP address (alone in a
    #: named ``real_ip_header``, or as its own comma-separated ``X-Forwarded-For`` entry). Never a validation; every
    #: other adapter ignores it. Appended, so positional construction keeps its meaning.
    nginx_bare_addresses_asserted: bool = False
    #: Tyk only (``--assert-tyk-clients-connect-directly``): the operator states that clients connect to Tyk directly
    #: and send no ``X-Real-IP`` or ``X-Forwarded-For``, so Tyk checked its IP lists against the connection's address.
    #: Never a validation; every other adapter ignores it. Last, so positional construction keeps its meaning.
    tyk_clients_connect_directly: bool = False


#: Ferrum Edge's default ``FERRUM_MAX_REQUEST_BODY_SIZE_BYTES`` (ferrum-edge docs/configuration.md). Ferrum applies the
#: stricter of this global ceiling and a route's ``request_size_limiting.max_bytes`` (ferrum-edge
#: ``src/proxy/mod.rs::effective_request_body_limit``), so a route limit cannot raise it.
FERRUM_DEFAULT_MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024
STREAMING_BODY_LIMIT_ACTION = "Review upload handlers that must not see partial bodies of oversized chunked requests."
#: Ferrum Edge's default ``FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES`` (ferrum-edge docs/configuration.md): the memory budget
#: shared by every request body Ferrum holds at once, including a body kept for retry replay. A single body larger
#: than the budget can never be admitted.
FERRUM_DEFAULT_REQUEST_BUFFER_TOTAL_BYTES = 256 * 1024 * 1024


def retry_buffering_message(source: str, count: int, handling: str | None = None) -> str:
    """Caveat for routes that get a Ferrum ``retry`` block: Ferrum then buffers the request body in memory.

    ferrum-edge ``src/proxy/mod.rs``: ``stream_request_body = !has_retry && ...``, so a request an effective retry
    applies to is collected before the first attempt. The collection is bounded by ``backend_read_timeout_ms`` as a
    total deadline (408 when it expires) and charged to ``FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES`` (503 when the
    budget cannot cover it; docs/configuration.md). The target's name is resolved before the body is read, except for
    gRPC and HTTP/3 requests, so an upload is not retried after a failed lookup (docs/retry.md).

    ``handling`` says what the source does with the body instead; by default it spools large bodies to disk.
    """
    if handling is None:
        handling = f"{source} spools large bodies to disk and bounds only the idle time between two reads."
    return (f"{count} route(s) get a Ferrum retry block. Ferrum holds the whole request body of a request a retry "
            "applies to in memory before the first attempt, instead of streaming it, so that it can resend it: the "
            "whole upload must arrive within the route's backend_read_timeout_ms or Ferrum answers 408, and buffered "
            "bodies share the FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES budget (256 MiB by default, across all "
            "requests), so uploads are refused with 503 while it is exhausted and a single upload larger than the "
            "budget (and any body above 4 GiB - 1 byte, whatever the budget) is always refused. "
            "Ferrum looks up the backend's name before it reads the body of an HTTP/1.1 or HTTP/2 request (gRPC "
            "excepted), so an upload whose first server has a name that does not resolve gets 502 and is not sent to "
            "another server. "
            f"{handling} For the requests "
            "a retry applies to, Ferrum checks the body limit on the collected body, so an oversized upload is "
            "refused with 413 before the backend sees any of it; a body-size streaming caveat in this report applies "
            "to the other requests.")


#: For ``retry_buffering_message``: sources that stream the body and whose gRPC routes keep their retries. ferrum-edge
#: ``src/proxy/mod.rs`` streams a gRPC request only without an effective connect-failure retry.
STREAMED_GRPC_RETRY_NOTE = ("Where connection failures are retried, a gRPC call whose client streams messages reaches "
                            "the backend only when the client has finished sending. gRPC clients get the status "
                            "DEADLINE_EXCEEDED instead of 408, and RESOURCE_EXHAUSTED instead of 503 or 413.")
#: ferrum-edge ``src/config/types.rs::default_retryable_methods``, for a ``retry`` block without its own list.
FERRUM_DEFAULT_RETRYABLE_METHODS = ("GET", "HEAD", "OPTIONS", "PUT", "DELETE")


def retry_applies(route: RouteSpec) -> bool:
    """Whether Ferrum would retry, and so buffer, any request the route accepts.

    ferrum-edge ``src/retry.rs::has_effective_http_retries``: connection failures are retried for every method,
    statuses only for ``retryable_methods``.
    """
    retry = route.retry
    if not retry or not retry["max_retries"]:
        return False
    if retry["retry_on_connect_failure"]:
        return True
    if not retry["retryable_status_codes"]:
        return False
    methods = retry.get("retryable_methods", FERRUM_DEFAULT_RETRYABLE_METHODS)
    return route.methods is None or not set(methods).isdisjoint(route.methods)


def retry_adds_buffering(route: RouteSpec) -> bool:
    """Whether a route reaches the output, Ferrum buffers for its retries, and the source did not do the same.

    Read after the emitter's own refusals. A source that buffers the request (Envoy's ``buffer`` filter, Traefik's
    ``buffering`` middleware) gives the route a ``request_size_limiting`` plugin. Its ceiling must fit Ferrum's
    default memory budget: Ferrum refuses a larger upload that such a source accepts, so that route still counts.
    """
    if route.skip or route.refusals or not retry_applies(route):
        return False
    return not any(plugin.name == "request_size_limiting"
                   and plugin.config["max_bytes"] <= FERRUM_DEFAULT_REQUEST_BUFFER_TOTAL_BYTES
                   for plugin in route.plugins)


RATE_LIMIT_CAPPED_ACTION = "Use a shorter window with an equivalent rate if clients can reach the lower limit."
#: For a source rate limit counted across nodes (Kong's cluster/redis policies, Traefik's redis).
RATE_LIMIT_PER_NODE = ("Ferrum enforces the limit per node unless sync_mode: redis is configured (Redis settings and "
                       "passwords are not migrated).")
RATE_LIMIT_SYNC_ACTION = "Run a single Ferrum node or configure rate_limiting sync_mode: redis."


def rate_limit_quantity(number: int, unit: str) -> str:
    """A source rate limit for ``rate_limit_capped_message``, without printing an absurdly long number."""
    return f"{number if number <= 10 ** 18 else 'more than 10^18'} requests per {unit}"


def rate_limit_capped_message(source: str, capped: list[str], shared: str | None = None) -> str:
    """Caveat for a rate limit lowered to Ferrum's maximum (ferrum-edge ``src/plugins/utils/rate_limit.rs``).

    ``shared`` is the code of the caveat that says the source counts across its nodes, when it does.
    """
    if shared is None:
        scope = f"Both gateways count on each node, so a client can be limited earlier than in {source}."
    else:
        scope = (f"{source}'s number applied to all nodes together, so several Ferrum nodes can admit more in total "
                 f"({shared}).")
    return (f"{source} allowed {' and '.join(capped)}; Ferrum accepts at most {util.MAX_RATE_LIMIT_REQUESTS} per "
            f"window, so that lower number is written. {scope}")


def streaming_body_limit_message(source: str, max_bytes: int) -> str:
    """Caveat for a source body-size ceiling migrated to Ferrum's streaming ``request_size_limiting``.

    The source reads the whole body and refuses an oversized chunked upload with 413 before contacting the backend.
    Ferrum bounds the body at the same size but as a streaming limit (ferrum-edge docs/plugins.md,
    ``request_size_limiting``): an unknown-length body is forwarded until it passes ``max_bytes``, then cut off.
    """
    msg = (f"{source} buffers the request body and rejects an oversized chunked upload with 413 before contacting "
           "the backend; Ferrum request_size_limiting enforces the same max_bytes as a streaming limit, forwarding "
           "an unknown-length body until it passes max_bytes and then cutting it off with 413, so the backend can "
           "receive up to max_bytes of a request that is then cut off.")
    if max_bytes > FERRUM_DEFAULT_MAX_REQUEST_BODY_BYTES:
        msg += (" The limit exceeds Ferrum's 10 MiB default FERRUM_MAX_REQUEST_BODY_SIZE_BYTES, which still applies; "
                "raise it to accept bodies up to this limit.")
    return msg


def expect_mapping(value: Any, what: str) -> dict:
    if not isinstance(value, dict):
        raise InputError(f"{what} must be a mapping")
    return value


def mapping(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def seq(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def mistyped(item: dict, fields: Mapping[str, type | tuple[type, ...]]) -> list[str]:
    """The names in ``fields`` whose value in ``item`` is set but not of the given type.

    Check with this before ``mapping``, ``seq`` or ``or`` puts a default in place of a value: a condition or a limit
    written as ``false``, ``0`` or ``[]`` would otherwise read as absent. A boolean is not a number here.
    """
    def fits(value: Any, kinds: tuple[type, ...]) -> bool:
        return isinstance(value, kinds) and (bool in kinds or not isinstance(value, bool))

    return [name for name, kind in fields.items() if item.get(name) is not None
            and not fits(item[name], kind if isinstance(kind, tuple) else (kind,))]


def str_list(value: Any) -> list[str] | None:
    """List of strings, or None when the value has another shape."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    return None


def check_route_budget(count: int, limits: Limits) -> None:
    if count > limits.max_routes:
        raise InputError(f"input defines more than {limits.max_routes} routes")


def choose_main_port(counts: dict[int, int]) -> int | None:
    if not counts:
        return None
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


# ------------------------------------------------------------ header rules

#: Headers no migrated rule sets. Of the forwarding headers Ferrum generates only X-Forwarded-For, -Proto and -Host
#: (``PROXY_GENERATED_FORWARDING_HEADER_NAMES`` in Edge ``src/proxy/headers.rs``); it passes X-Forwarded-Port,
#: -Prefix and Forwarded on as the client sent them, so rules may set and remove those.
GATEWAY_OWNED_REQUEST_HEADERS = frozenset({
    "host", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "via", "x-real-ip", "connection",
    "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "content-length",
})
GATEWAY_OWNED_PREFIXES = ("x-consumer-", "x-path-param-", "x-ferrum-")
# Request headers Envoy's connection manager removes from every request it does not consider internal
# (ConnectionManagerUtility::mutateRequestHeaders / cleanInternalHeaders, source/common/http/conn_manager_utility.cc).
# Ferrum has no internal-request distinction and forwards client-supplied values unchanged, so migrated routes remove
# them from every request. An Istio ingress gateway is an Envoy with the same connection manager.
_ENVOY_EXTERNAL_SANITIZED_SUFFIXES = (
    "internal", "retriable-status-codes", "retriable-header-names", "retry-on", "retry-grpc-on", "max-retries",
    "upstream-alt-stat-name", "upstream-rq-timeout-ms", "upstream-rq-per-try-timeout-ms",
    "upstream-rq-timeout-alt-response", "expected-rq-timeout-ms", "force-trace", "ip-tags", "original-url",
    "hedge-on-per-try-timeout", "upstream-stream-duration-ms",
)
# Additionally removed from edge requests (use_remote_address: true and not internal).
_ENVOY_EDGE_SANITIZED_SUFFIXES = (
    "decorator-operation", "downstream-service-cluster", "downstream-service-node", "original-path", "original-host",
)
#: Headers the same function writes itself on edge requests, whatever the client sent. It also writes x-request-id
#: (``request_id_plugin``).
ENVOY_EDGE_WRITTEN_REQUEST_HEADERS = ("x-forwarded-for", "x-forwarded-proto")
#: ``append_action`` of an Envoy ``HeaderValueOption``.
ENVOY_APPEND = "APPEND_IF_EXISTS_OR_ADD"
ENVOY_ADD_IF_ABSENT = "ADD_IF_ABSENT"
ENVOY_OVERWRITE = "OVERWRITE_IF_EXISTS_OR_ADD"
PROTOCOL_MANAGED_RESPONSE_HEADERS = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-connection", "te", "trailer",
    "transfer-encoding", "upgrade", "content-length",
})
_SENSITIVE_WORDS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "api-key",
    "session",
    "credential",
    "signature",
    "passphrase",
    "passcode",
    "hmac",
    "bearer",
    "csrf",
    "xsrf",
)
#: Additional stems Ferrum Edge v1.7.0 rejects in ``$(header.<name>)`` templates
#: (``request_transformer::template_source_name_is_sensitive`` / ``metadata_redaction::is_sensitive_header_name``).
_EDGE_TEMPLATE_EXTRA_STEMS = (
    "passw",
    "passkey",
    "sessid",
    "assertion",
    "last-event-id",
    "totp",
    "hotp",
    "jwt",
    "jws",
    "jwe",
    "pwd",
)
#: Whole tokens (after splitting on non-alphanumeric separators and camelCase boundaries, and stripping trailing digits)
#: that Ferrum Edge rejects in ``$(header.<name>)`` templates.
_EDGE_TEMPLATE_SENSITIVE_TOKENS = frozenset({"sig", "cred", "creds", "sid", "sess", "pin", "otp"})
#: Key-material qualifiers matching Ferrum Edge's ``CREDENTIAL_KEY_QUALIFIERS`` (plus ``auth``/``authn``/``authz``).
#: A ``key`` / ``keys`` token alongside one of these is rejected in ``$(header.<name>)`` templates, while ordinary
#: non-credential key names such as ``idempotency-key`` or ``cache-key`` stay allowed.
_EDGE_KEY_QUALIFIERS = frozenset({
    "api", "auth", "authn", "authz", "mfa", "integrity", "aes", "rsa", "crypto", "crypt",
    "ecdsa", "ed25519", "x25519", "chacha", "private", "access", "secret", "signing",
    "session", "client", "master", "encryption", "decryption", "ssh", "pgp", "gpg",
    "hmac", "jwt",
})
#: Whole tokens that mark a static header or query parameter name as credential-like (such as ``X-Auth-Key``,
#: ``X-Hub-Sig``, ``X-ClientAuth``, ``X-Key2``, ``?key=``, ``?sig=`` or ``user[key]``). Broad ``auth*`` prefix
#: matching is avoided so ``WWW-Authenticate``, ``X-Author``, ``X-Authority`` and ``?author=`` are not flagged.
_SENSITIVE_TOKENS = _EDGE_TEMPLATE_SENSITIVE_TOKENS | frozenset({
    "auth", "authn", "authz", "authentication", "authorize", "authenticate",
    "key", "keys", "pwd", "pass", "passkey",
    "jwt", "jws", "jwe", "totp", "hotp",
})
#: Standard non-secret HTTP authentication challenge headers exempted from the ``authenticate`` token rule.
_NON_SECRET_CHALLENGE_HEADERS = frozenset({"www-authenticate", "proxy-authenticate"})
_BENIGN_KEY_WORDS = frozenset({
    "monkey", "donkey", "turkey", "hockey", "jockey", "whiskey",
    "monkeys", "donkeys", "turkeys",
})
_BENIGN_PASS_ENDINGS = frozenset({
    "bypass", "compass", "surpass", "overpass", "underpass", "trespass", "encompass",
})
_NON_ALNUM_SPLIT = re.compile(r"[^A-Za-z0-9]+")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def fold(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def header_name_ok(name: Any) -> bool:
    return isinstance(name, str) and bool(_TOKEN_RE.fullmatch(name))


def header_value_ok(value: Any, nonempty: bool = False, strict_ws: bool = False) -> bool:
    if not isinstance(value, str):
        return False
    if nonempty and not value:
        return False
    if strict_ws and value and (value[0] in (" ", "\t") or value[-1] in (" ", "\t")):
        return False
    return all(ch == "\t" or 0x20 <= ord(ch) <= 0x7E for ch in value)


#: Ferrum Edge limits for consistent-hashing keys and sticky cookies (``src/config/types.rs``:
#: ``MAX_HASH_ON_LENGTH``, ``MAX_COOKIE_PATH_LENGTH``, ``MAX_COOKIE_DOMAIN_LENGTH`` and
#: ``MAX_TIMEOUT_SECONDS``, which bounds ``hash_on_cookie_config.ttl_seconds``).
MAX_HASH_ON_LENGTH = 255
MAX_COOKIE_PATH_LENGTH = 2048
MAX_COOKIE_DOMAIN_LENGTH = 253
MAX_COOKIE_TTL_SECONDS = 86_400


def hash_on_value(kind: str, name: Any) -> str | None:
    """``header:<name>`` / ``cookie:<name>`` as Ferrum's ``hash_on`` accepts it, or None.

    Ferrum requires an HTTP token name and at most 255 bytes in total (``validate_hash_on_field``).
    """
    if not header_name_ok(name):
        return None
    value = f"{kind}:{name.lower() if kind == 'header' else name}"
    return value if len(value) <= MAX_HASH_ON_LENGTH else None


def cookie_path_ok(path: Any) -> bool:
    """Ferrum ``hash_on_cookie_config.path``: starts with '/', printable ASCII without ';', bounded."""
    return (isinstance(path, str) and path.startswith("/") and len(path) <= MAX_COOKIE_PATH_LENGTH
            and ";" not in path and all(0x20 <= ord(ch) <= 0x7E for ch in path))


def cookie_domain_ok(domain: Any) -> bool:
    """Ferrum ``hash_on_cookie_config.domain``: an ASCII domain name (optional leading dot), bounded."""
    if not isinstance(domain, str) or not domain or len(domain) > MAX_COOKIE_DOMAIN_LENGTH:
        return False
    body = domain[1:] if domain.startswith(".") else domain
    if not body or body.endswith("."):
        return False
    return all(0 < len(label) <= 63 and label.isascii() and all(ch.isalnum() or ch == "-" for ch in label)
               and label[0] != "-" and label[-1] != "-" for label in body.split("."))


def replaced_prefix_backend_path(kind: str, source_path: str | None, rewrite: str) -> tuple[str | None, bool]:
    """Ferrum ``backend_path`` reproducing "replace the matched prefix with ``rewrite``".

    That is NGINX ``proxy_pass`` with a URI, Envoy ``prefix_rewrite`` and Istio ``rewrite.uri``:
    the backend receives ``rewrite`` followed by the rest of the request path after the matched
    source prefix, joined without adding or removing a slash (``/v1/`` + ``/x`` is ``/v1//x``).

    Ferrum forwards ``backend_path`` followed by the request path after the proxy's listen path,
    joined with exactly one ``/``: it inserts one when neither side has one, drops the remainder's
    leading ``/`` when both have one (``/v1/`` + ``/x`` is ``/v1/x``), and forwards ``/`` when both
    are empty (``backend_path_layout`` / ``push_backend_path`` in Edge ``src/proxy/mod.rs``, since
    Ferrum Edge v1.1.0). The emitter drops one trailing ``/`` from a source prefix to form the
    listen path, so after a prefix ending in ``/`` the remainder keeps that slash: ``rewrite`` then
    loses one trailing slash to compensate.

    Returns ``(backend_path, exact)``. ``exact`` is False when the source and Ferrum join the two
    parts differently:

    * the source joins without a slash where Ferrum inserts one (a prefix ending in ``/``, or the
      root prefix, rewritten to a value not ending in ``/``: ``/v1`` + ``x`` is ``/v1x`` in the
      source, ``/v1/x`` in Ferrum; see :func:`replaced_prefix_keeps_double_slash` for the other case);
    * the source keeps both slashes where Ferrum keeps one (a prefix not ending in ``/`` rewritten
      to a value ending in ``/``: ``/v1/`` + ``/x`` is ``/v1//x`` in the source, ``/v1/x`` in Ferrum).
    """
    if kind != "prefix":
        return (rewrite or None), True
    path = source_path or "/"
    if path == "/":
        return (rewrite or None), rewrite.endswith("/") or rewrite == ""
    if path.endswith("/"):
        if rewrite.endswith("/"):
            return (rewrite[:-1] or None), True
        return (rewrite or None), rewrite == ""
    return (rewrite or None), not rewrite.endswith("/")


def replaced_prefix_keeps_double_slash(kind: str, source_path: str | None, rewrite: str) -> bool:
    """Whether :func:`replaced_prefix_backend_path` is inexact because the source keeps ``//``.

    True for a prefix not ending in ``/`` (and not the root prefix) rewritten to a value ending in
    ``/``: the source forwards ``/v1/`` + ``/x`` as ``/v1//x``, Ferrum as ``/v1/x``. False for the
    other inexact case (the source joins without a slash) and for every exact result.
    """
    if kind != "prefix":
        return False
    path = source_path or "/"
    return path != "/" and not path.endswith("/") and rewrite.endswith("/")


def cookie_attributes(cookie: dict) -> list[dict]:
    """The ``attributes`` entries of a hash cookie."""
    raw = cookie.get("attributes")
    return [mapping(item) for item in (raw if isinstance(raw, list) else [raw] if raw else [])]


def hash_cookie_attributes(cookie: dict) -> tuple[dict[str, Any], list[str]]:
    """The Ferrum settings for a hash cookie's ``attributes``, and the names of those that Ferrum cannot set."""
    config: dict[str, Any] = {}
    lost: set[str] = set()
    for attribute in cookie_attributes(cookie):
        name, value = str(attribute.get("name") or "unnamed"), attribute.get("value")
        kind, same_site = name.lower(), value.capitalize() if isinstance(value, str) else ""
        if kind == "secure":
            config["secure"] = True
        elif kind == "samesite" and same_site in ("Strict", "Lax", "None"):
            config["same_site"] = same_site
        elif kind == "domain" and cookie_domain_ok(value):
            config["domain"] = value
        elif kind != "httponly":  # the source always sets it, and so does Ferrum
            lost.add(name)
    return config, sorted(lost)


def lost_cookie_attributes(lost: list[str], code: str, ref: str) -> list[ReportEntry]:
    """For a route whose hash cookie Ferrum issues, name the ``attributes`` it is sent without."""
    if not lost:
        return []
    return [("error", code, ref, f"The hash cookie attribute(s) {field_names(lost, MAX_REFUSED_NAMES)} are not "
             "migrated: Ferrum sends its cookie without them, so a restriction they set is lost.",
             "Check that the cookie may be sent without them.")]


def envoy_cookie_hash(cookie: dict, attributes: dict[str, Any], report: Report, code: str,
                      ref: str) -> tuple[str | None, dict | None]:
    """Envoy ``hash_policy.cookie`` / Istio ``consistentHash.httpCookie`` into Ferrum cookie hashing.

    Returns ``(hash_on, hash_on_cookie_config)``, or ``(None, None)`` (this function reports why; the caller
    uses another key if the source has one, and round robin otherwise). Envoy
    (``source/common/http/hash_policy.cc``) generates the cookie only when ``ttl`` is set: ``Max-Age`` is the ttl's
    whole seconds, and a ttl under one second (zero included) gives a session cookie; the cookie is ``HttpOnly`` with
    the configured ``path`` and ``attributes`` (their Ferrum settings, see ``hash_cookie_attributes``).

    Without ``ttl`` the source only reads a cookie the application owns and hashes its value. Ferrum
    cannot do that: its cookie hashing resolves a gateway-issued binding, and a value it did not issue
    makes it re-pin the client and send ``Set-Cookie`` under that name, which would overwrite the
    application's cookie (a session cookie, for example). That policy is therefore not migrated.
    """
    hash_on = hash_on_value("cookie", cookie.get("name"))
    if hash_on is None:
        report.warning(code, ref, "The hash cookie name is not an HTTP token Ferrum accepts; without another usable "
                                  "key, round robin is used (stickiness lost).")
        return None, None
    if cookie.get("ttl") is None:
        report.warning(code, ref, "The source hashes on a cookie the application sets and never issues one. Ferrum "
                                  "would replace that cookie with its own binding (overwriting, for example, an "
                                  "application session), so cookie hashing was not migrated; without another "
                                  "usable key, round robin is used (stickiness lost).")
        return None, None
    config: dict[str, Any] = {"path": "/", "http_only": True}
    path = cookie.get("path")
    if path not in (None, ""):
        if cookie_path_ok(path):
            config["path"] = path
        else:
            report.warning(code, ref, "The hash cookie path is not representable in Ferrum (it must start with '/' "
                                      "and contain no ';' or control characters); Path=/ is used.")
    else:
        report.warning(code, ref, "The hash cookie has no path, so the source's cookie takes the browser's default "
                                  "path; Ferrum's sticky cookie uses Path=/.")
    config.update(attributes)
    ttl_ms = util.proto_duration_ms(cookie.get("ttl"))
    if ttl_ms is None:
        config["session_cookie"] = True
        report.warning(code, ref, "The hash cookie ttl is not a representable duration; a browser session cookie "
                                  "is used.")
        return hash_on, config
    seconds = ttl_ms // 1000
    if seconds == 0:
        # Envoy writes Max-Age only for a nonzero whole-second ttl: zero and sub-second ttls are session cookies.
        config["session_cookie"] = True
    else:
        if seconds > MAX_COOKIE_TTL_SECONDS:
            seconds = MAX_COOKIE_TTL_SECONDS
            report.warning(code, ref, f"The hash cookie ttl exceeds Ferrum's {MAX_COOKIE_TTL_SECONDS}s limit and was "
                                      "clamped; clients are re-pinned after a day instead.")
        config["ttl_seconds"] = seconds
    return hash_on, config


def envoy_sanitized_headers(edge: bool, prefix: str = "x-envoy") -> list[str]:
    """The ``x-envoy-*`` request headers Envoy removes from external requests (``edge``: ``use_remote_address: true``).

    ``prefix`` is the bootstrap ``header_prefix``, which replaces ``x-envoy`` in every Envoy header name.
    """
    suffixes = _ENVOY_EXTERNAL_SANITIZED_SUFFIXES + (_ENVOY_EDGE_SANITIZED_SUFFIXES if edge else ())
    return [f"{prefix}-{suffix}" for suffix in suffixes]


def is_gateway_owned_request_header(name: str) -> bool:
    folded = fold(name)
    return folded in GATEWAY_OWNED_REQUEST_HEADERS or folded.startswith(GATEWAY_OWNED_PREFIXES)


def _split_name_tokens(name: str, *, camel: bool = True) -> list[str]:
    """Split a header or query name across non-alphanumeric separators and (optionally) camelCase boundaries.

    Trailing ASCII digits are stripped from each token (``key2`` -> ``key``, ``signature256`` -> ``signature``,
    ``sig1`` -> ``sig``).
    """
    tokens: list[str] = []
    for chunk in _NON_ALNUM_SPLIT.split(name.strip()):
        if not chunk:
            continue
        parts = _CAMEL_BOUNDARY.split(chunk) if camel else (chunk,)
        for part in parts:
            stripped = part.lower().rstrip("0123456789")
            if stripped:
                tokens.append(stripped)
    return tokens


def _has_edge_key_material(tokens: list[str]) -> bool:
    """Whether ``tokens`` name cryptographic/API/auth key material as Ferrum Edge classifies it."""
    has_qualifier = False
    has_key = False
    for tok in tokens:
        if tok in _EDGE_KEY_QUALIFIERS:
            has_qualifier = True
        if tok in ("key", "keys"):
            has_key = True
        if "key" in tok and tok not in _BENIGN_KEY_WORDS:
            for qualifier in _EDGE_KEY_QUALIFIERS:
                idx = tok.find(qualifier)
                if idx != -1:
                    after = tok[idx + len(qualifier):]
                    before = tok[:idx]
                    if "key" in after or before.endswith(("key", "keys")):
                        return True
    return has_qualifier and has_key


def is_edge_sensitive_template_header(name: str) -> bool:
    """Whether Ferrum Edge v1.7.0 rejects ``$(header.<name>)`` for this header name.

    Mirrors ``request_transformer::template_source_name_is_sensitive`` (built-in credential headers plus
    ``metadata_redaction::is_sensitive_header_name``): blocks credential stems, credential-class tokens,
    ``pass``/``mfa`` compounds and qualified key-material names (``api-key``, ``access-key``, ``signing-key``,
    ``private-key``...) while keeping non-credential key names such as ``idempotency-key`` allowed for runtime
    references (NGINX ``$http_<name>`` and Envoy ``%REQ(...)%``).
    """
    folded = fold(name)
    if folded in _NON_SECRET_CHALLENGE_HEADERS:
        return False
    if any(word in folded for word in _SENSITIVE_WORDS) or any(stem in folded for stem in _EDGE_TEMPLATE_EXTRA_STEMS):
        return True
    for camel in (True, False):
        tokens = _split_name_tokens(name, camel=camel)
        if any(tok in _EDGE_TEMPLATE_SENSITIVE_TOKENS for tok in tokens):
            return True
        if _has_edge_key_material(tokens):
            return True
        if any(prev.endswith("pass") and prev not in _BENIGN_PASS_ENDINGS
               and tok.startswith(("phrase", "code", "word", "wd", "key"))
               for prev, tok in zip(tokens, tokens[1:])):
            return True
        if any("mfa" in tok for tok in tokens) and any(
                any(word in tok for word in ("code", "seed", "secret", "key", "token", "pin"))
                for tok in tokens):
            return True
    return False


def is_sensitive_header(name: str) -> bool:
    """Whether a header or query parameter name looks like it carries a credential (fail closed when unsure).

    Used before a static value would be copied into the output. Matches the unambiguous credential stems in
    ``_SENSITIVE_WORDS`` anywhere, and matches tokenized name parts (split on non-alphanumeric separators and
    camelCase boundaries, with trailing digits stripped) against ``_SENSITIVE_TOKENS``, a ``*key`` suffix
    (``accesskey``, ``subscriptionkey``) or inline key-material compounds. Standard authentication challenge
    headers (``WWW-Authenticate``, ``Proxy-Authenticate``) are exempted, and ordinary words such as ``author``,
    ``authority``, ``design``, ``keyboard`` and ``keyword`` do not match.
    """
    folded = fold(name)
    if folded in _NON_SECRET_CHALLENGE_HEADERS:
        return False
    if any(word in folded for word in _SENSITIVE_WORDS):
        return True
    for camel in (True, False):
        tokens = _split_name_tokens(name, camel=camel)
        for part in tokens:
            if part in _SENSITIVE_TOKENS or (part.endswith("key") and part not in _BENIGN_KEY_WORDS):
                return True
        if _has_edge_key_material(tokens):
            return True
    return False


def literal_value(value: str) -> str:
    """Escape Ferrum's ``$(`` template opener so a literal request value stays literal.

    Only ``request_transformer`` has templates; ``response_transformer`` sends every value as it is written.
    """
    return value.replace("$(", "$$(")


_TEMPLATE_ONLY = re.compile(r"\$\((?:client_ip|request_id|header\.[a-z0-9-]+)\)")


def static_credential_problem(kind: str, name: str, value: Any) -> str | None:
    """Refuse to copy a static value for a credential-like header/query name.

    Values such as ``Authorization: Bearer ...`` or ``?apikey=...`` are
    credentials. Copying them would put secret bytes into the resources file
    without ``--include-secrets`` and without being counted, so they are never
    copied. A pure Ferrum template (``$(header.x)``) carries no secret and is
    allowed. The returned message names the header, never the value.
    """
    if not is_sensitive_header(name):
        return None
    if isinstance(value, str) and _TEMPLATE_ONLY.fullmatch(value):
        return None
    return (f"{kind} {safe_label(name.lower(), 40)} sets a static credential-like value, which is never copied into "
            "the output (fail closed; configure it in Ferrum from a secret source)")


def request_header_rule(op: str, key: Any, value: Any = None, new_key: Any = None) -> tuple[dict | None, str | None]:
    if not header_name_ok(key):
        return None, "invalid header name"
    name = key.lower()
    if fold(name) == "x-ferrum-hops":
        return None, "x-ferrum-hops is Ferrum's loop guard and cannot be changed"
    if op in ("add", "update"):
        if is_gateway_owned_request_header(name):
            return None, f"header {safe_label(name, 40)} is owned by Ferrum and cannot be set"
        if not header_value_ok(value):
            return None, f"header {safe_label(name, 40)} has a value Ferrum cannot represent"
        problem = static_credential_problem("request header", key, value)
        if problem:
            return None, problem
        return {"operation": op, "target": "header", "key": name, "value": value}, None
    if op == "remove":
        return {"operation": "remove", "target": "header", "key": name}, None
    if op == "rename":
        if not header_name_ok(new_key):
            return None, "invalid rename destination"
        destination = new_key.lower()
        if is_gateway_owned_request_header(destination):
            return None, f"header {safe_label(destination, 40)} is owned by Ferrum and cannot be a rename destination"
        return {"operation": "rename", "target": "header", "key": name, "new_key": destination}, None
    return None, f"unsupported header operation {op}"


def forwarded_header_rules(removed: tuple[str, ...], prefix: str | None) -> list[dict]:
    """Rules for the forwarding headers a source gateway replaces and Ferrum passes on from the client.

    ``prefix`` is the path the route strips, which the source sends as X-Forwarded-Prefix (None: it sends none).
    """
    rules = [{"operation": "remove", "target": "header", "key": name} for name in (*removed, "x-forwarded-prefix")]
    if prefix:
        rule, _problem = request_header_rule("update", "x-forwarded-prefix", literal_value(prefix))
        if rule:
            rules[-1] = rule
    return rules


def add_request_rules(plugins: list[PluginSpec], rules: list[dict], ref: str, *, first: bool) -> None:
    """Add request rules to a route, before or after the rules of its own request_transformer.

    One instance keeps the order: Ferrum orders several instances of a plugin by their ids. Routes without one share
    an instance per rule list.
    """
    for index, plugin in enumerate(plugins):
        if plugin.name == "request_transformer":
            own = plugin.config["rules"]
            plugins[index] = PluginSpec(plugin.name, {"rules": [*rules, *own] if first else [*own, *rules]},
                                        plugin.ref, plugin.shared_key, plugin.trigger)
            return
    plugins.append(PluginSpec("request_transformer", {"rules": rules}, ref, shared_key="forwarded-headers"))


def query_rule(op: str, key: Any, value: Any = None, new_key: Any = None) -> tuple[dict | None, str | None]:
    def ok(text: Any) -> bool:
        return isinstance(text, str) and text != "" and "\r" not in text and "\n" not in text
    if not ok(key):
        return None, "invalid query parameter name"
    if op in ("add", "update"):
        if not isinstance(value, str) or "\r" in value or "\n" in value:
            return None, "query value not representable"
        problem = static_credential_problem("query parameter", key, value)
        if problem:
            return None, problem
        return {"operation": op, "target": "query", "key": key, "value": value}, None
    if op == "remove":
        return {"operation": "remove", "target": "query", "key": key}, None
    if op == "rename":
        if not ok(new_key):
            return None, "invalid query rename destination"
        return {"operation": "rename", "target": "query", "key": key, "new_key": new_key}, None
    return None, f"unsupported query operation {op}"


def _response_header_problem(key: Any, value: Any) -> str | None:
    """Why Ferrum cannot give a response header this value, or None. The text does not contain the name."""
    if not header_name_ok(key):
        return "the header name is invalid"
    name = key.lower()
    if name in PROTOCOL_MANAGED_RESPONSE_HEADERS or fold(name).startswith("x-ferrum-") \
            or name in ("x-gateway-error", "x-gateway-upstream-status"):
        return "Ferrum manages the header itself"
    if not header_value_ok(value):
        return "the value has characters Ferrum does not accept"
    if static_credential_problem("response header", key, value):
        return "the value looks like a credential, which is never copied into the output"
    return None


def response_header_rule(op: str, key: Any, value: Any = None, new_key: Any = None) -> tuple[dict | None, str | None]:
    if not header_name_ok(key):
        return None, "invalid header name"
    name = key.lower()
    if op in ("add", "update"):
        problem = _response_header_problem(key, value)
        if problem:
            return None, f"response header {safe_label(name, 40)}: {problem}"
        return {"operation": op, "target": "header", "key": name, "value": value}, None
    if op == "remove":
        return {"operation": "remove", "target": "header", "key": name}, None
    if op == "rename":
        if not header_name_ok(new_key):
            return None, "invalid rename destination"
        destination = new_key.lower()
        if "set-cookie" in (name, destination) or destination in PROTOCOL_MANAGED_RESPONSE_HEADERS:
            return None, "Set-Cookie and protocol-managed headers cannot be renamed"
        return {"operation": "rename", "target": "header", "key": name, "new_key": destination}, None
    return None, f"unsupported header operation {op}"


# Headers Ferrum Edge request_termination forbids in its `headers` map (matches ferrum._RESERVED_TERM_HEADERS
# and src/plugins/request_termination.rs; content-type maps to the dedicated `content_type` field).
_TERMINATION_RESERVED_HEADERS = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-connection", "te", "trailer",
    "transfer-encoding", "upgrade", "content-length", "content-type",
    "authentication-info", "authorization", "proxy-authentication-info", "proxy-authorization",
    "set-cookie", "set-cookie2", "www-authenticate",
    "x-gateway-error", "x-gateway-upstream-status",
})
_TERMINATION_UNREMOVABLE_HEADERS = frozenset({"content-type", "server", "date"})
_TERMINATION_NO_BODY_STATUSES = frozenset({204, 205, 304})
_TERMINATION_MAX_HEADERS = 32
_TERMINATION_MAX_HEADER_VALUE_BYTES = 4096


def decode_static_envoy_header_value(value: Any) -> tuple[str | None, str | None]:
    """Decode a static Envoy/Istio header value (unescaping ``%%``), refusing dynamic ``%...%`` operators."""
    if not isinstance(value, str):
        return None, "response header value is not a string"
    if "%" in value:
        if "%" in value.replace("%%", ""):
            return None, ("response header uses dynamic Envoy format specifiers that Ferrum "
                          "request_termination cannot evaluate")
        return value.replace("%%", "%"), None
    return value, None


def envoy_header_value(value: Any, *, request: bool, rewritten: Collection[str] = (), request_id: bool = False,
                       peer_is_client: bool = False) -> tuple[str | None, str | None]:
    """A value of Envoy's ``request_headers_to_add`` or ``response_headers_to_add`` for a Ferrum header rule.

    Envoy expands ``%...%`` command operators in both, and Istio copies ``headers.request`` and ``headers.response``
    values into them unchanged (``pilot/pkg/networking/core/route/route.go``). ``rewritten`` names the request headers
    (lower case) the source removes or writes before it evaluates the value: Ferrum's ``$(header.<name>)`` reads what
    the client sent. ``request_id``: the route has a ``request_id_plugin``. ``peer_is_client``: the source takes the
    address of the connection as the client's. Returns ``(value, None)`` or ``(None, problem)``.
    """
    static, _problem = decode_static_envoy_header_value(value)
    if static is not None:
        return (literal_value(static) if request else static), None
    if not isinstance(value, str):
        return None, "header value is not a string"
    if not request:
        return None, "header value uses Envoy format specifiers, and Ferrum response headers have fixed values"
    if value == "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%":
        return "$(client_ip)", None
    if value == "%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%":
        if peer_is_client:
            return "$(client_ip)", None
        return None, ("request header value is the address of the connection, and Ferrum's client IP is another one "
                      "behind trusted proxies or with the PROXY protocol")
    match = re.fullmatch(r"%REQ\(([A-Za-z0-9-]+)\)%", value)
    if match and match.group(1).lower() in rewritten:
        return None, ("request header value copies a request header the source removes or overwrites first, which "
                      "Ferrum would read from the client's original request")
    if match and request_id and match.group(1).lower() == "x-request-id":
        return "$(request_id)", None
    if match and not is_edge_sensitive_template_header(match.group(1)):
        return f"$(header.{match.group(1).lower()})", None
    return None, "header value uses Envoy format specifiers Ferrum cannot reproduce"


def envoy_level_problem(writes: Iterable[tuple]) -> str | None:
    """Why the writes ``(append action, name, ...)`` of one level cannot run one after the other, if they cannot.

    Envoy looks up which headers exist before the level writes any, then overwrites, then adds
    (``HeaderParser::evaluateHeaders``). For a header with one write, or with overwrites only, the order in the list
    gives the same result.
    """
    writes = [(action, name.lower()) for action, name, *_ in writes if isinstance(name, str)]
    counts = Counter(name for _action, name in writes)
    for action, name in writes:
        if action != ENVOY_OVERWRITE and counts[name] > 1:
            return f"header {safe_label(name, 40)} is written several times at one level, which can send several values"
    return None


class EnvoyHeaderRules:
    """The rules of one Ferrum transformer for header operations, added level by level in the order Envoy runs them.

    A level first removes headers, then evaluates its values, then writes them (Envoy
    ``source/common/router/header_parser.cc``). Ferrum applies the rules of an instance in order, ``add`` does nothing
    when the header is there, and a header has one value (Edge ``src/plugins/request_transformer.rs`` and
    ``response_transformer.rs``). ``refusals`` names what cannot be kept. A response header without a fixed value is
    left out instead (``omitted``), and ``appended`` tells that one is only sent when the backend did not send it.
    """

    def __init__(self, *, request: bool, first: Iterable[dict] = (), written: Iterable[str] = (),
                 request_id: bool = False, peer_is_client: bool = False) -> None:
        self.request = request
        self.request_id = request_id
        self.peer_is_client = peer_is_client
        self.rules: list[dict] = []
        self.refusals: list[str] = []
        self.omitted: list[str] = []
        self.appended = False
        #: Headers an operation removed or wrote, and the ones that are certainly missing now.
        self._changed = set(written)
        self._absent: set[str] = set()
        for rule in first:
            self._append(rule)

    def _append(self, rule: dict) -> None:
        self.rules.append(rule)
        self._changed.add(rule["key"])
        if rule["operation"] == "remove":
            self._absent.add(rule["key"])
        else:
            self._absent.discard(rule["key"])

    def _problem(self, problem: str | None) -> None:
        (self.refusals if self.request else self.omitted).append(problem or "invalid header")

    def _write(self, action: str | None, name: Any, value: Any, keep_empty: bool) -> tuple[dict | None, str | None]:
        if action is None:
            return None, "append is not a boolean or comes with an append_action"
        if action not in (ENVOY_OVERWRITE, ENVOY_ADD_IF_ABSENT, ENVOY_APPEND):
            return None, f"header action {safe_label(action, 40)} has no exact Ferrum equivalent"
        translated, problem = envoy_header_value(value, request=self.request, rewritten=self._changed,
                                                 request_id=self.request_id, peer_is_client=self.peer_is_client)
        if translated is None:
            return None, problem
        if keep_empty and translated.startswith("$(header."):
            return None, "keep_empty_value sends an empty header when the copied one is missing, which Ferrum does not"
        builder = request_header_rule if self.request else response_header_rule
        return builder("update" if action == ENVOY_OVERWRITE else "add", name, translated)

    def level(self, remove: Iterable[Any], writes: Iterable[tuple[str | None, Any, Any, bool]]) -> None:
        """One level: header names to remove, and ``(append action, name, value, keep_empty_value)`` to write."""
        for name in remove:
            rule, problem = self._rule_to_remove(name)
            self._append(rule) if rule else self._problem(problem)
        # Envoy ignores an empty value unless keep_empty_value is set.
        writes = [write for write in writes if write[2] != "" or write[3] or not header_name_ok(write[1])]
        problem = envoy_level_problem(writes)
        if problem:
            self.refusals.append(problem)
            return
        rules = []
        for action, name, value, keep_empty in writes:
            rule, problem = self._write(action, name, value, keep_empty)
            rules.append((action, rule)) if rule else self._problem(problem)
        for action, rule in rules:
            key = rule["key"]
            if action == ENVOY_APPEND and key not in self._absent:
                if self.request or key in self._changed:
                    self.refusals.append(f"header {safe_label(key, 40)} is appended to a value that may be there, and "
                                         "Ferrum keeps one value per header")
                    continue
                self.appended = True
            self._append(rule)

    def _rule_to_remove(self, name: Any) -> tuple[dict | None, str | None]:
        return (request_header_rule if self.request else response_header_rule)("remove", name)


def request_id_plugin(header: str, ref: str) -> PluginSpec:
    """Sends a new request id in ``header``, whatever the client sent, and gives ``$(request_id)`` its value."""
    return PluginSpec("correlation_id", {"header_name": header, "echo_downstream": False,
                                         "inbound_policy": "generate"}, ref, shared_key="request-id")


def apply_termination_response_headers(
    spec: RouteSpec,
    operations: list[tuple[str, Any, Any]],
    *,
    default_content_type: str | None = None,
) -> None:
    """Apply response-header operations onto ``spec.termination`` or refuse ``spec`` fail-closed.

    Supported actions: ``"overwrite_or_add"``, ``"add_if_absent"``, ``"append_or_add"``,
    ``"overwrite_if_exists"``, and ``"remove"``.

    ``default_content_type`` carries the implicit fallback media type (for example Envoy's
    ``text/plain`` on ``direct_response``) that is only applied AFTER response-header mutations
    complete if ``Content-Type`` was not explicitly set.
    """
    if spec.termination is None or not operations:
        return
    term = dict(spec.termination)
    headers: dict[str, str] = {k.lower(): v for k, v in (term.get("headers") or {}).items()}
    status = term.get("status_code")
    explicit_ct: str | None = None
    ct_removed = False
    for action, key, raw_value in operations:
        if action == "remove":
            if not header_name_ok(key):
                spec.refuse("invalid response header name in remove list on local response")
                return
            lower = key.lower()
            if lower == "content-type":
                explicit_ct = None
                ct_removed = True
                continue
            if lower in _TERMINATION_UNREMOVABLE_HEADERS or lower.startswith(("x-ferrum-", "grpc-")):
                spec.refuse(f"removing response header {safe_label(lower, 40)} on local response cannot be reproduced "
                            "by Ferrum request_termination")
                return
            headers.pop(lower, None)
            continue
        if not header_name_ok(key):
            spec.refuse("invalid response header name on local response")
            return
        lower = key.lower()
        decoded, decode_problem = decode_static_envoy_header_value(raw_value)
        if decode_problem is not None or decoded is None:
            spec.refuse(decode_problem or "response header value is not representable on local response")
            return
        cred_problem = static_credential_problem("response header", key, decoded)
        if cred_problem:
            spec.refuse(cred_problem)
            return
        if lower == "content-type":
            has_ct = explicit_ct is not None
            if action == "add_if_absent" and has_ct:
                continue
            if action == "overwrite_if_exists" and not has_ct:
                continue
            if action == "append_or_add" and has_ct:
                spec.refuse("appending a second Content-Type header on a local response cannot be represented "
                            "by Ferrum request_termination")
                return
            if action not in ("overwrite_or_add", "add_if_absent", "append_or_add", "overwrite_if_exists"):
                spec.refuse(f"response header action {safe_label(action, 40)} is not supported on local responses")
                return
            if status in _TERMINATION_NO_BODY_STATUSES:
                spec.refuse(f"setting Content-Type on a bodyless {status} local response is not supported")
                return
            trimmed = decoded.strip(" \t")
            if not trimmed or not header_value_ok(decoded) \
                    or len(decoded.encode("utf-8")) > _TERMINATION_MAX_HEADER_VALUE_BYTES:
                spec.refuse("response Content-Type header value on local response is not representable")
                return
            explicit_ct = trimmed
            ct_removed = False
            continue
        if lower in _TERMINATION_RESERVED_HEADERS or lower.startswith(("x-ferrum-", "grpc-")):
            spec.refuse(f"response header {safe_label(lower, 40)} cannot be set on Ferrum request_termination")
            return
        if not header_value_ok(decoded, strict_ws=True) \
                or len(decoded.encode("utf-8")) > _TERMINATION_MAX_HEADER_VALUE_BYTES:
            spec.refuse(f"response header {safe_label(lower, 40)} value on local response cannot be represented by "
                        "Ferrum request_termination")
            return
        if action == "overwrite_or_add":
            headers[lower] = decoded
        elif action == "add_if_absent":
            if lower not in headers:
                headers[lower] = decoded
        elif action == "overwrite_if_exists":
            if lower in headers:
                headers[lower] = decoded
        elif action == "append_or_add":
            if lower in headers:
                spec.refuse(f"appending to existing response header {safe_label(lower, 40)} on local response cannot "
                            "be represented as a single Ferrum request_termination header")
                return
            headers[lower] = decoded
        else:
            spec.refuse(f"response header action {safe_label(action, 40)} is not supported on local responses")
            return
        if len(headers) > _TERMINATION_MAX_HEADERS:
            spec.refuse(f"local response configures more than {_TERMINATION_MAX_HEADERS} response headers, "
                        "exceeding Ferrum request_termination's limit")
            return
    if ct_removed:
        spec.refuse("removing response header content-type on local response cannot be reproduced by "
                    "Ferrum request_termination")
        return
    if explicit_ct is not None:
        term["content_type"] = explicit_ct
    elif default_content_type is not None:
        term["content_type"] = default_content_type
    else:
        term.pop("content_type", None)
    if headers:
        term["headers"] = headers
    else:
        term.pop("headers", None)
    spec.termination = term


#: Response headers whose values are a list, so that several of them mean the same as one with a comma between them.
_LIST_RESPONSE_HEADERS = frozenset({"cache-control", "content-security-policy"})


def fixed_response_headers(headers: Iterable[tuple[str, str]], *, local: bool = False, present: Collection[str] = (),
                           ) -> tuple[dict[str, str], list[tuple[str, str, str]]]:
    """The headers with fixed values that Ferrum can add to a response, by lower-case name.

    ``local``: Ferrum sends the response itself (``request_termination``) and it already has the headers ``present``;
    otherwise a ``response_transformer`` adds them to the backend's response. Ferrum sends one value for each name, so
    the values of a list header are joined.
    Also returns ``(name, value, problem)`` for every header that cannot be added. The problem does not contain the
    name, so that a caller can list the headers that share it.
    """
    kept: dict[str, list[str]] = {}  # the values of each header, joined at the end
    sizes: dict[str, int] = {}  # their length once joined
    lost: list[tuple[str, str, str]] = []
    for name, value in headers:
        problem = _response_header_problem(name, value)
        key = name.lower()
        added = key not in kept or sizes[key] != len(value) or ", ".join(kept[key]) != value
        joined = added and key in kept and key in _LIST_RESPONSE_HEADERS
        size = sizes[key] + 2 + len(value) if joined else len(value)
        if problem is None and local:
            if key in _TERMINATION_RESERVED_HEADERS or key.startswith(("x-ferrum-", "grpc-")):
                problem = "Ferrum does not accept the header on an answer it sends itself"
            elif not header_value_ok("," + value if joined else value, strict_ws=True) \
                    or size > _TERMINATION_MAX_HEADER_VALUE_BYTES:
                problem = "Ferrum does not accept the value on an answer it sends itself"
        if problem is None:
            if key in present or added and key in kept and not joined:
                problem = "it is set more than once, and Ferrum sends one value for each header"
            elif local and key not in kept and len(kept) + len(present) >= _TERMINATION_MAX_HEADERS:
                problem = f"Ferrum adds at most {_TERMINATION_MAX_HEADERS} headers to an answer it sends itself"
        if problem is not None:
            lost.append((name, value, problem))
        elif added:
            kept.setdefault(key, []).append(value)
            sizes[key] = size
    return {key: ", ".join(values) for key, values in kept.items()}, lost


# ----------------------------------------------------------------- CORS

def _cors_prefix_is_effectively_universal(prefix: str) -> bool:
    if "://" not in prefix:
        return True
    scheme, authority = prefix.split("://", 1)
    if not scheme or not authority.endswith(":"):
        return True
    host = authority[:-1]
    return not host or any(c in "/?#@:" or c.isspace() for c in host)


def _cors_origin_effectively_universal(origin: Any) -> bool:
    # Under allow_credentials=true, Ferrum enforces PSL-backed host-constraint checks on wildcard suffixes
    # (`*.suffix`) and regex origins (`origin_regex_host_is_provably_constrained`). Without embedding a Public
    # Suffix List snapshot, fail closed on exact 'null', prefixes lacking a scheme://host: boundary, wildcard
    # suffixes, and regex origins so generated resources never fail Ferrum admission.
    if isinstance(origin, str):
        return origin == "null" or origin.startswith("*.")
    if isinstance(origin, dict) and len(origin) == 1:
        kind, value = next(iter(origin.items()))
        if kind == "exact":
            return value == "null"
        if kind == "prefix":
            return _cors_prefix_is_effectively_universal(value)
        if kind == "regex":
            return True
    return False


_CORS_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_CORS_UNICODE_SHORTHANDS = frozenset("wWdDsS")
_CORS_MAX_REPEAT = 64
_CORS_MAX_TOTAL_REPEATS = 128
_CORS_MAX_UNICODE_SHORTHANDS = 4
_CORS_MAX_COMPILED_COST = 512


def _cors_regex_problem(pattern: str) -> str | None:
    """Validate that a CORS origin regex stays within Ferrum Edge v1.7.0's Rust regex limits.

    Ferrum wraps each origin regex as ``^(?:<pattern>)$`` and compiles it with
    ``nest_limit(24)``, ``size_limit(64 KiB)``, and ``dfa_size_limit(64 KiB)``.
    In ``regex-syntax``, the wrapper itself costs up to 4 levels (outer Concat,
    wrapper Group, Alternation, branch Concat), each nested group adds up to 4
    levels (Repetition, Group, Alternation, Concat), a quantifier adds 1, and a
    character class adds up to 3 (Repetition, ClassBracketed, ClassSetUnion).
    We enforce printable ASCII, reject syntax that differs between Python ``re``
    and Rust ``regex-syntax`` (including literal ``{``), bound AST nesting
    (group ``4 + 4*g <= 24``, quantifier ``5 + 4*g <= 24``, class ``7 + 4*g <= 24``),
    and charge the expanded operand cost of bounded repetitions (including classes,
    ``.``, negated classes, and Unicode shorthands) so compiled NFA/DFA size stays
    well under 64 KiB.
    """
    problem = util.regex_problem(pattern)
    if problem:
        return problem
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in pattern):
        return "an allowed origin regex must be printable ASCII"
    group_depth = 0
    class_depth = 0
    class_state = 0  # 2: right after '[', 1: right after '[^', 0: normal inside class
    class_has_unicode = False
    class_negated = False
    class_atom_count = 0
    unicode_shorthands = 0
    total_bounded_repeats = 0
    group_mult_stack = [1]
    group_unicode_stack = [False]
    group_cost_stack = [0]
    last_atom_mult = 1
    last_atom_unicode = False
    last_atom_cost = 0
    has_atom = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                return "an allowed origin regex has a trailing escape"
            nxt = pattern[i + 1]
            if nxt in "01234567uUN":
                return "an allowed origin regex uses an escape not portable to Rust regex"
            if nxt in "<>":
                return "an allowed origin regex uses an escape not portable to Rust regex"
            if class_depth > 0 and nxt in "bBAz":
                return "an allowed origin regex uses an assertion escape inside a character class"
            if nxt == "x":
                if i + 3 >= n or pattern[i + 2] not in _CORS_HEX_DIGITS or pattern[i + 3] not in _CORS_HEX_DIGITS:
                    return "an allowed origin regex has an invalid hex escape"
                i += 4
                if class_depth > 0:
                    class_atom_count += 1
                    class_state = 0
                else:
                    group_cost_stack[-1] += 1
                    last_atom_cost = 1
                    last_atom_mult = 1
                    last_atom_unicode = False
                    has_atom = True
                if sum(group_cost_stack) > _CORS_MAX_COMPILED_COST:
                    return "an allowed origin regex exceeds safe Ferrum compiled-size limits"
                continue
            if nxt in _CORS_UNICODE_SHORTHANDS:
                unicode_shorthands += 1
                if unicode_shorthands > _CORS_MAX_UNICODE_SHORTHANDS:
                    return "an allowed origin regex exceeds safe Rust regex size bounds"
                group_unicode_stack[-1] = True
                shorthand_cost = 400 if nxt in ("w", "W") else (128 if nxt in ("d", "D") else 64)
                if class_depth > 0:
                    class_has_unicode = True
                    class_atom_count += shorthand_cost
                    class_state = 0
                else:
                    group_cost_stack[-1] += shorthand_cost
                    last_atom_cost = shorthand_cost
                    last_atom_mult = 1
                    last_atom_unicode = True
                    has_atom = True
            else:
                if class_depth > 0:
                    class_atom_count += 1
                    class_state = 0
                else:
                    group_cost_stack[-1] += 1
                    last_atom_cost = 1
                    last_atom_mult = 1
                    last_atom_unicode = False
                    has_atom = nxt not in "bBAz"
            if sum(group_cost_stack) > _CORS_MAX_COMPILED_COST:
                return "an allowed origin regex exceeds safe Ferrum compiled-size limits"
            i += 2
            continue
        if class_depth > 0:
            if class_state == 2 and ch == "^":
                class_state = 1
                class_negated = True
                i += 1
                continue
            if ch == "]" and class_state == 0:
                class_depth = 0
                atom_cost = max(64, class_atom_count) if class_has_unicode else (
                    64 if class_negated else max(4, class_atom_count)
                )
                group_cost_stack[-1] += atom_cost
                if sum(group_cost_stack) > _CORS_MAX_COMPILED_COST:
                    return "an allowed origin regex exceeds safe Ferrum compiled-size limits"
                last_atom_cost = atom_cost
                last_atom_mult = 1
                last_atom_unicode = class_has_unicode
                class_has_unicode = False
                class_negated = False
                class_atom_count = 0
                has_atom = True
                i += 1
                continue
            class_state = 0
            if ch == "[":
                return "an allowed origin regex contains an unescaped '[' inside a character class"
            if i + 1 < n and pattern[i:i + 2] in ("--", "&&", "~~"):
                return "an allowed origin regex contains Rust character-class set operators"
            class_atom_count += 1
            i += 1
            continue
        if ch == "(":
            step = 1
            if i + 1 < n and pattern[i + 1] == "?":
                if pattern.startswith("(?:", i):
                    step = 3
                elif pattern.startswith("(?i:", i):
                    step = 4
                elif pattern.startswith("(?i)", i):
                    i += 4
                    last_atom_mult = 1
                    last_atom_unicode = False
                    last_atom_cost = 0
                    has_atom = False
                    continue
                else:
                    return "an allowed origin regex uses a group construct not supported for CORS migration"
            group_depth += 1
            if 4 + 4 * group_depth > 24:
                return "an allowed origin regex exceeds Ferrum nesting limits"
            # Charge capture start/end state overhead for capturing groups (step == 1) and minimal
            # wrapper overhead for non-capturing groups so repeated empty groups cannot exceed 64 KiB.
            group_overhead = 4 if step == 1 else 1
            group_mult_stack.append(1)
            group_unicode_stack.append(False)
            group_cost_stack.append(group_overhead)
            if sum(group_cost_stack) > _CORS_MAX_COMPILED_COST:
                return "an allowed origin regex exceeds safe Ferrum compiled-size limits"
            last_atom_mult = 1
            last_atom_unicode = False
            last_atom_cost = 0
            has_atom = False
            i += step
            continue
        if ch == ")":
            if group_depth > 0:
                group_depth -= 1
                child_mult = group_mult_stack.pop()
                child_unicode = group_unicode_stack.pop()
                child_cost = group_cost_stack.pop()
                group_mult_stack[-1] = max(group_mult_stack[-1], child_mult)
                group_unicode_stack[-1] = group_unicode_stack[-1] or child_unicode
                group_cost_stack[-1] += child_cost
                last_atom_mult = child_mult
                last_atom_unicode = child_unicode
                last_atom_cost = max(1, child_cost)
                has_atom = True
            else:
                last_atom_mult = 1
                last_atom_unicode = False
                last_atom_cost = 0
                has_atom = False
            i += 1
            continue
        if ch == "[":
            class_depth = 1
            class_state = 2
            class_has_unicode = False
            class_negated = False
            class_atom_count = 0
            if 7 + 4 * group_depth > 24:
                return "an allowed origin regex exceeds Ferrum nesting limits"
            last_atom_mult = 1
            last_atom_unicode = False
            last_atom_cost = 0
            has_atom = False
            i += 1
            continue
        if ch in "*+?":
            if not has_atom:
                return "an allowed origin regex has an invalid quantifier placement"
            if 5 + 4 * group_depth > 24:
                return "an allowed origin regex exceeds Ferrum nesting limits"
            group_cost_stack[-1] += 2
            if sum(group_cost_stack) > _CORS_MAX_COMPILED_COST:
                return "an allowed origin regex exceeds safe Ferrum compiled-size limits"
            i += 1
            if i < n and pattern[i] == "?":
                i += 1
            last_atom_mult = 1
            last_atom_unicode = False
            last_atom_cost = 0
            has_atom = False
            continue
        if ch == "{":
            close = pattern.find("}", i + 1)
            body = pattern[i + 1:close] if close > i + 1 else ""
            parts = body.split(",") if body else []
            valid_rep = has_atom and close > i + 1 and _is_valid_re2_repeat_body(body)
            if not valid_rep:
                return ("an allowed origin regex contains an unescaped '{' or leading-zero repeat bound that "
                        "diverges between RE2 and Rust regex (escape literal braces as \\{)")
            lo = int(parts[0])
            hi = int(parts[1]) if len(parts) == 2 and parts[1] else lo
            if len(parts) == 2 and parts[1] and hi < lo:
                return "an allowed origin regex has an inverted repetition range"
            if 5 + 4 * group_depth > 24:
                return "an allowed origin regex exceeds Ferrum nesting limits"
            factor = max(lo, hi)
            if factor > _CORS_MAX_REPEAT:
                return "an allowed origin regex repetition bound exceeds safe Ferrum size limits"
            effective = last_atom_mult * max(1, factor)
            if effective > _CORS_MAX_REPEAT:
                return "an allowed origin regex nested repetition exceeds safe Ferrum size limits"
            total_bounded_repeats += effective
            if total_bounded_repeats > _CORS_MAX_TOTAL_REPEATS:
                return "an allowed origin regex total repetition budget exceeds safe Ferrum size limits"
            if last_atom_unicode and factor > 1:
                unicode_shorthands += factor - 1
                if unicode_shorthands > _CORS_MAX_UNICODE_SHORTHANDS:
                    return "an allowed origin regex exceeds safe Rust regex size bounds"
            extra_cost = last_atom_cost * max(0, factor - 1)
            group_cost_stack[-1] += extra_cost
            if sum(group_cost_stack) > _CORS_MAX_COMPILED_COST:
                return "an allowed origin regex exceeds safe Ferrum compiled-size limits"
            group_mult_stack[-1] = max(group_mult_stack[-1], effective)
            i = close + 1
            if i < n and pattern[i] == "?":
                i += 1
            last_atom_mult = 1
            last_atom_unicode = False
            last_atom_cost = 0
            has_atom = False
            continue
        if ch in "|^$":
            last_atom_mult = 1
            last_atom_unicode = False
            last_atom_cost = 0
            has_atom = False
            i += 1
            continue
        atom_cost = 64 if ch == "." else 1
        group_cost_stack[-1] += atom_cost
        if sum(group_cost_stack) > _CORS_MAX_COMPILED_COST:
            return "an allowed origin regex exceeds safe Ferrum compiled-size limits"
        last_atom_cost = atom_cost
        last_atom_mult = 1
        last_atom_unicode = False
        has_atom = True
        i += 1
    return None


def _is_valid_re2_repeat_body(body: str) -> bool:
    """Whether ``body`` inside ``{...}`` is a valid RE2/Rust repetition bound without leading zeros."""
    if not body:
        return False
    parts = body.split(",")
    if len(parts) not in (1, 2):
        return False
    for idx, part in enumerate(parts):
        if idx == 1 and part == "":
            continue
        if not part or not (part.isascii() and part.isdigit()):
            return False
        if len(part) > 1 and part[0] == "0":
            return False
    return True


def _re2_to_python_probe(pattern: str) -> str | None:
    """Translate RE2 literal quotes (``\\Q...\\E``) and ``\\x{...}`` escapes for probing literal ``*``.

    Walks escapes left-to-right so escaped backslashes (e.g. ``[\\\\x{2a}]``) are never misread as
    RE2 escapes, and validates unescaped ``{...}`` quantifiers in the original pattern before
    translating escapes so ``\\*{01}``, ``\\*{\\x{31}}``, or ``\\*{\\Q1\\E}`` never turn into
    synthesized quantifiers. Returns ``None`` on malformed or divergent RE2 syntax.
    """
    out: list[str] = []
    in_class = False
    class_state = 0
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                return None
            nxt = pattern[i + 1]
            if not in_class and nxt == "Q":
                end = pattern.find(r"\E", i + 2)
                if end < 0:
                    return None
                out.append(re.escape(pattern[i + 2:end]))
                i = end + 2
                continue
            if nxt == "x" and i + 2 < n and pattern[i + 2] == "{":
                close = pattern.find("}", i + 3)
                if close < 0 or not (1 <= close - (i + 3) <= 6):
                    return None
                hex_digits = pattern[i + 3:close]
                if not all(c in _CORS_HEX_DIGITS for c in hex_digits):
                    return None
                code = int(hex_digits, 16)
                if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                    return None
                out.append(re.escape(chr(code)))
                i = close + 1
                class_state = 0
                continue
            out.append(pattern[i:i + 2])
            i += 2
            class_state = 0
            continue
        if in_class:
            if class_state == 2 and ch == "^":
                class_state = 1
            elif ch == "]" and class_state == 0:
                in_class = False
            else:
                class_state = 0
            out.append(ch)
            i += 1
            continue
        if ch == "{":
            close = pattern.find("}", i + 1)
            if close <= i + 1 or not _is_valid_re2_repeat_body(pattern[i + 1:close]):
                return None
            out.append(pattern[i:close + 1])
            i = close + 1
            continue
        if ch == "[":
            in_class = True
            class_state = 2
        out.append(ch)
        i += 1
    return "".join(out)


def _star_concat(a: tuple[bool, bool, bool], b: tuple[bool, bool, bool]) -> tuple[bool, bool, bool]:
    return (a[0] and b[0], (a[0] and b[1]) or (a[1] and b[2]), a[2] and b[2])


def _star_or(a: tuple[bool, bool, bool], b: tuple[bool, bool, bool]) -> tuple[bool, bool, bool]:
    return (a[0] or b[0], a[1] or b[1], a[2] or b[2])


def _star_repeat(e: tuple[bool, bool, bool], lo: int, hi: int | None) -> tuple[bool, bool, bool]:
    """Boolean 2x2 transition-matrix power union over the 1-character string ``"*"`` (stabilizes at k=2)."""
    res = (False, False, False)
    if lo == 0:
        res = _star_or(res, (True, False, True))
    if lo <= 1 and (hi is None or hi >= 1):
        res = _star_or(res, e)
    if hi is None or hi >= 2:
        res = _star_or(res, (e[0], e[1] and (e[0] or e[2]), e[2]))
    return res


def _regex_matches_star_linear(pattern: str) -> bool | None:
    """Decide in O(len(pattern)) time (no backtracking) whether ``pattern`` full-matches ``"*"``.

    Assumes ``pattern`` already passed ``_cors_regex_problem`` (balanced groups/classes, no backrefs
    or lookarounds, only ``(``, ``(?:``, ``(?i:``, ``(?i)`` groups, and valid ``{lo[,hi]}`` bounds).
    Each subexpression is tracked as a 3-bit reachability matrix ``(m00, m01, m11)`` over positions
    ``0`` (before ``*``) and ``1`` (after ``*``). Returns ``None`` if any unexpected token is seen.
    """
    empty = (True, False, True)
    none_val = (False, False, False)
    alt_stack: list[tuple[bool, bool, bool]] = [none_val]
    seq_stack: list[tuple[bool, bool, bool]] = [empty]
    last: tuple[bool, bool, bool] | None = None
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                return None
            if last is not None:
                seq_stack[-1] = _star_concat(seq_stack[-1], last)
                last = None
            nxt = pattern[i + 1]
            if nxt == "A":
                seq_stack[-1] = _star_concat(seq_stack[-1], (True, False, False))
                i += 2
                continue
            if nxt in ("z", "Z"):
                seq_stack[-1] = _star_concat(seq_stack[-1], (False, False, True))
                i += 2
                continue
            if nxt == "b":
                seq_stack[-1] = _star_concat(seq_stack[-1], none_val)
                i += 2
                continue
            if nxt == "B":
                seq_stack[-1] = _star_concat(seq_stack[-1], empty)
                i += 2
                continue
            if nxt == "x":
                if i + 3 >= n:
                    return None
                tok = pattern[i:i + 4]
                i += 4
            else:
                tok = pattern[i:i + 2]
                i += 2
            try:
                matched = bool(re.fullmatch(tok, "*"))
            except re.error:
                return None
            last = (False, matched, False)
            continue
        if ch == "[":
            if last is not None:
                seq_stack[-1] = _star_concat(seq_stack[-1], last)
                last = None
            start = i
            i += 1
            state = 2
            closed = False
            while i < n:
                c = pattern[i]
                if c == "\\":
                    i += 2
                    state = 0
                    continue
                if state == 2 and c == "^":
                    state = 1
                    i += 1
                    continue
                if c == "]" and state == 0:
                    i += 1
                    closed = True
                    break
                state = 0
                i += 1
            if not closed:
                return None
            try:
                matched = bool(re.fullmatch(pattern[start:i], "*"))
            except re.error:
                return None
            last = (False, matched, False)
            continue
        if ch == "(":
            if last is not None:
                seq_stack[-1] = _star_concat(seq_stack[-1], last)
                last = None
            if pattern.startswith("(?i)", i):
                i += 4
                continue
            if pattern.startswith("(?:", i):
                step = 3
            elif pattern.startswith("(?i:", i):
                step = 4
            elif i + 1 < n and pattern[i + 1] == "?":
                return None
            else:
                step = 1
            alt_stack.append(none_val)
            seq_stack.append(empty)
            i += step
            continue
        if ch == ")":
            if last is not None:
                seq_stack[-1] = _star_concat(seq_stack[-1], last)
                last = None
            if len(seq_stack) <= 1:
                return None
            last = _star_or(alt_stack.pop(), seq_stack.pop())
            i += 1
            continue
        if ch == "|":
            if last is not None:
                seq_stack[-1] = _star_concat(seq_stack[-1], last)
                last = None
            alt_stack[-1] = _star_or(alt_stack[-1], seq_stack[-1])
            seq_stack[-1] = empty
            i += 1
            continue
        if ch in "^$":
            if last is not None:
                seq_stack[-1] = _star_concat(seq_stack[-1], last)
                last = None
            anchor = (True, False, False) if ch == "^" else (False, False, True)
            seq_stack[-1] = _star_concat(seq_stack[-1], anchor)
            i += 1
            continue
        if ch in "*+?":
            if last is None:
                return None
            lo, hi = (0, 1) if ch == "?" else ((0, None) if ch == "*" else (1, None))
            seq_stack[-1] = _star_concat(seq_stack[-1], _star_repeat(last, lo, hi))
            last = None
            i += 1
            if i < n and pattern[i] == "?":
                i += 1
            continue
        if ch == "{":
            if last is None:
                return None
            close = pattern.find("}", i + 1)
            if close <= i + 1 or not _is_valid_re2_repeat_body(pattern[i + 1:close]):
                return None
            parts = pattern[i + 1:close].split(",")
            lo = int(parts[0])
            hi = lo if len(parts) == 1 else (None if parts[1] == "" else int(parts[1]))
            seq_stack[-1] = _star_concat(seq_stack[-1], _star_repeat(last, lo, hi))
            last = None
            i = close + 1
            if i < n and pattern[i] == "?":
                i += 1
            continue
        if last is not None:
            seq_stack[-1] = _star_concat(seq_stack[-1], last)
        last = (False, ch in (".", "*"), False)
        i += 1
    if last is not None:
        seq_stack[-1] = _star_concat(seq_stack[-1], last)
    if len(seq_stack) != 1:
        return None
    return _star_or(alt_stack[0], seq_stack[0])[1]


def cors_origin_star_probe(origin: Any) -> str:
    """Classify an Envoy/Istio CORS origin matcher against literal ``"*"``.

    Returns ``"star"`` (Envoy treats the matcher as allow-all), ``"no_match"`` (confirmed not
    allow-all), or ``"error"`` (regex syntax diverges from RE2/Rust or exceeds safe probe bounds,
    so the caller must fail closed).
    """
    if origin == "*":
        return "star"
    if isinstance(origin, dict) and len(origin) == 1:
        kind, value = next(iter(origin.items()))
        if not isinstance(value, str):
            return "error"
        if kind == "exact":
            return "star" if value == "*" else "no_match"
        if kind == "prefix":
            return "star" if value in ("", "*") else "no_match"
        if kind == "regex":
            if not value or len(value.encode("utf-8")) > 512:
                return "error"
            translated = _re2_to_python_probe(value)
            if translated is None or _cors_regex_problem(translated) is not None:
                return "error"
            matched = _regex_matches_star_linear(translated)
            if matched is None:
                return "error"
            return "star" if matched else "no_match"
    return "error"


def is_canonical_http_origin(origin: str) -> bool:
    """Whether ``origin`` is a plain ``http(s)://host[:port]`` URL accepted by Ferrum ``cors`` string origins."""
    if not origin or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in origin):
        return False
    lower = origin.lower()
    if lower.startswith("http://"):
        authority = origin[7:]
    elif lower.startswith("https://"):
        authority = origin[8:]
    else:
        return False
    if not authority or any(ch in authority for ch in "/\\?#@%"):
        return False
    # Reject unbracketed IPv6 literals (multiple colons without '[...]') because Url::parse rejects them.
    if not authority.startswith("[") and authority.count(":") > 1:
        return False
    parsed = util.split_host_port(authority, 80)
    if parsed is None:
        return False
    host, _port = parsed
    norm_host = util.normalize_backend_host(host)
    return norm_host is not None and _is_valid_mirror_host(norm_host)


def has_explicit_default_origin_port(origin: str) -> bool:
    """Whether an ``http(s)://`` origin explicitly specifies its scheme's default port (``:80`` / ``:443``)."""
    lower = origin.lower()
    if lower.startswith("http://"):
        authority, default_port = origin[7:], 80
    elif lower.startswith("https://"):
        authority, default_port = origin[8:], 443
    else:
        return False
    if authority.startswith("["):
        end = authority.find("]")
        rest = authority[end + 1:] if end >= 0 else ""
        return rest.startswith(":") and util.parse_port(rest[1:]) == default_port
    if authority.count(":") == 1:
        _, _, port_text = authority.partition(":")
        return util.parse_port(port_text) == default_port
    return False


def has_leading_zero_origin_port(origin: str) -> bool:
    """Whether an ``http(s)://`` origin specifies a zero-padded port (such as ``:08443``)."""
    lower = origin.lower()
    if lower.startswith("http://"):
        authority = origin[7:]
    elif lower.startswith("https://"):
        authority = origin[8:]
    else:
        return False
    if authority.startswith("["):
        end = authority.find("]")
        rest = authority[end + 1:] if end >= 0 else ""
        port_text = rest[1:] if rest.startswith(":") else ""
    elif authority.count(":") == 1:
        _, _, port_text = authority.partition(":")
    else:
        port_text = ""
    return len(port_text) > 1 and port_text.startswith("0")


def cors_config(origins: Any, methods: Any = None, headers: Any = None, exposed: Any = None,
                credentials: Any = None, max_age: Any = None, preflight_continue: Any = None,
                private_network: Any = None, unmatched_preflights: str | None = None) -> tuple[dict | None, str | None]:
    for name, value in (("credentials", credentials), ("preflight_continue", preflight_continue),
                        ("private_network", private_network)):
        if value is not None and not isinstance(value, bool):  # "false" must not count as true
            return None, f"{name} is not true or false"
    if not isinstance(origins, list) or not origins:
        return None, "no allowed origins"
    if len(origins) > 64:
        return None, "more than 64 allowed origins"
    clean: list[Any] = []
    for origin in origins:
        if isinstance(origin, str):
            if not origin or len(origin.encode("utf-8")) > 512 or not header_value_ok(origin, nonempty=True, strict_ws=True):
                return None, "an allowed origin is not representable"
            if origin != "*" and not is_canonical_http_origin(origin):
                return None, "plain string allowed_origins entry must be '*' or a canonical http(s)://host[:port] origin"
            clean.append(origin)
        elif isinstance(origin, dict) and len(origin) == 1 and next(iter(origin)) in ("exact", "prefix", "regex"):
            kind, value = next(iter(origin.items()))
            if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 512:
                return None, "an allowed origin matcher is not representable"
            if kind in ("exact", "prefix") and not header_value_ok(value, nonempty=True, strict_ws=True):
                return None, "an allowed origin matcher is not representable"
            if kind == "regex":
                rx_problem = _cors_regex_problem(value)
                if rx_problem:
                    return None, rx_problem
            clean.append({kind: value})
        else:
            return None, "an allowed origin matcher is not representable"
    config: dict[str, Any] = {"allowed_origins": clean}
    for field_name, values in (("allowed_methods", methods), ("allowed_headers", headers),
                               ("exposed_headers", exposed)):
        if values is None:
            continue
        items = str_list(values)
        if items is None or len(items) > 128 or any(not item or len(item.encode("utf-8")) > 256
                                                    or item != item.strip() or not header_name_ok(item)
                                                    for item in items):
            return None, f"{field_name} is not representable"
        if items:
            config[field_name] = items
    if credentials is not None:
        if credentials and any(_cors_origin_effectively_universal(item) for item in clean):
            return None, ("allow_credentials=true cannot be combined with an effectively universal origin matcher "
                          "(such as exact 'null', a prefix without a scheme://host: boundary, or a broad regex)")
        config["allow_credentials"] = credentials
    if max_age is not None:
        age = util.as_int(max_age)
        if age is None or age < 0 or age > (1 << 64) - 1:
            return None, "max_age is not representable"
        config["max_age"] = age
    if preflight_continue is not None:
        config["preflight_continue"] = preflight_continue
    if private_network is not None:
        config["allow_private_network"] = private_network
    if unmatched_preflights is not None:
        if unmatched_preflights not in ("forward", "ignore"):
            return None, "unmatched_preflights must be 'forward' or 'ignore'"
        if preflight_continue is not None:
            return None, "preflight_continue cannot be combined with unmatched_preflights"
        config["unmatched_preflights"] = unmatched_preflights
    return config, None


# ------------------------------------------- shared plugin config builders

_MEDIA_TYPE_RULE_RE = re.compile(r"^[!#$%&'+.^_`|~0-9A-Za-z-]+/(?:\*|[!#$%&'+.^_`|~0-9A-Za-z-]+)$")
_EXACT_MEDIA_TYPE_RE = re.compile(r"^[!#$%&'+.^_`|~0-9A-Za-z-]+/[!#$%&'+.^_`|~0-9A-Za-z-]+$")
_CORRELATION_ID_RESERVED_HEADERS = frozenset({
    "api-key", "authentication-info", "authorization", "connection", "content-encoding", "content-length",
    "cookie", "early-data", "expect", "forwarded", "grpc-message", "grpc-status", "grpc-status-details-bin",
    "host", "keep-alive", "proxy-authenticate", "proxy-authentication-info", "proxy-authorization",
    "proxy-connection", "sec-websocket-accept", "sec-websocket-extensions", "sec-websocket-key",
    "sec-websocket-protocol", "sec-websocket-version", "set-cookie", "te", "traceparent", "tracestate",
    "trailer", "transfer-encoding", "upgrade", "via", "www-authenticate", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-ferrum-original-content-encoding", "x-forwarded-authorization", "x-forwarded-for",
    "x-forwarded-host", "x-forwarded-proto", "x-goog-api-key", "x-grpc-web-mode", "x-real-ip",
    "x-xsrf-token", "x-authenticated-identity", "x-geo-country", "x-ferrum-hops",
})
_GATEWAY_ASSERTION_HEADERS = frozenset({"x-authenticated-identity", "x-geo-country", "x-ferrum-hops"})
MAX_COMPRESSION_CONTENT_TYPES = 64
MAX_FAULT_DELAY_MS = 60_000
MAX_FAULT_MATCH_HEADERS = 16
MAX_MIRROR_BODY_BYTES = 10 * 1024 * 1024


def is_loopback_ip_literal(host: str) -> bool:
    """Whether ``host`` is an IPv4 or IPv6 loopback literal (``127.0.0.0/8`` or ``::1``)."""
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        return ipaddress.ip_address(bare).is_loopback
    except ValueError:
        return False


def correlation_id_header_ok(name: Any) -> bool:
    """Whether ``name`` is accepted by Ferrum Edge v1.7.0 ``correlation_id.header_name``."""
    if not isinstance(name, str):
        return False
    trimmed = name.strip()
    if not trimmed or len(trimmed.encode("utf-8")) > 65_535 or not header_name_ok(trimmed):
        return False
    lower = trimmed.lower()
    folded = fold(lower)
    if lower in _CORRELATION_ID_RESERVED_HEADERS or folded in _CORRELATION_ID_RESERVED_HEADERS:
        return False
    return not folded.startswith(("x-consumer-", "x-ferrum-"))


def compression_config(
    algorithms: list[str] | None,
    *,
    min_content_length: int | None = None,
    content_types: list[str] | None = None,
    allow_ranges: bool = False,
    gzip_level: int | None = None,
    brotli_quality: int | None = None,
    zstd_level: int | None = None,
    decompress_request: bool | None = None,
    remove_accept_encoding: bool | None = None,
    weaken_strong_etag: bool | None = None,
) -> tuple[dict | None, str | None]:
    """Build a Ferrum Edge v1.7.0 ``compression`` plugin config, rejecting unsupported values."""
    config: dict[str, Any] = {}
    if algorithms is not None:
        if not isinstance(algorithms, list) or not algorithms:
            return None, "compression algorithms must be a non-empty list"
        clean_algos: list[str] = []
        for raw in algorithms:
            if not isinstance(raw, str):
                return None, "compression algorithm is not a string"
            mapped = "br" if raw.lower() == "brotli" else raw.lower()
            if mapped not in ("gzip", "br", "zstd"):
                return None, f"unsupported compression algorithm {safe_label(raw, 24)}"
            if mapped not in clean_algos:
                clean_algos.append(mapped)
        config["algorithms"] = clean_algos
    if min_content_length is not None:
        if isinstance(min_content_length, bool) or not isinstance(min_content_length, int) \
                or not 0 <= min_content_length <= (1 << 64) - 1:
            return None, "min_content_length must be an integer in 0..2^64-1"
        config["min_content_length"] = min_content_length
    if content_types is not None:
        if not isinstance(content_types, list) or not content_types:
            return None, "content_types must be a non-empty list"
        ct_re = _MEDIA_TYPE_RULE_RE if allow_ranges else _EXACT_MEDIA_TYPE_RE
        clean_types: list[str] = []
        seen_types: set[str] = set()
        for raw in content_types:
            if not isinstance(raw, str) or not raw.isascii() or not ct_re.fullmatch(raw):
                return None, f"content_type {safe_label(raw, 48)} is not a valid Ferrum media type rule"
            lower = raw.lower()
            if lower not in seen_types:
                seen_types.add(lower)
                clean_types.append(lower)
                if len(clean_types) > MAX_COMPRESSION_CONTENT_TYPES:
                    return None, f"content_types exceeds Ferrum's {MAX_COMPRESSION_CONTENT_TYPES}-entry limit"
        config["content_types"] = clean_types
    if gzip_level is not None:
        if isinstance(gzip_level, bool) or not isinstance(gzip_level, int) or not 0 <= gzip_level <= 9:
            return None, "gzip_level must be 0-9"
        config["gzip_level"] = gzip_level
    if brotli_quality is not None:
        if isinstance(brotli_quality, bool) or not isinstance(brotli_quality, int) or not 0 <= brotli_quality <= 11:
            return None, "brotli_quality must be 0-11"
        config["brotli_quality"] = brotli_quality
    if zstd_level is not None:
        if isinstance(zstd_level, bool) or not isinstance(zstd_level, int) or not 1 <= zstd_level <= 19:
            return None, "zstd_level must be 1-19"
        config["zstd_level"] = zstd_level
    if decompress_request is not None:
        if not isinstance(decompress_request, bool):
            return None, "decompress_request must be a boolean"
        config["decompress_request"] = decompress_request
    if remove_accept_encoding is not None:
        if not isinstance(remove_accept_encoding, bool):
            return None, "remove_accept_encoding must be a boolean"
        config["remove_accept_encoding"] = remove_accept_encoding
    if weaken_strong_etag is not None:
        if not isinstance(weaken_strong_etag, bool):
            return None, "weaken_strong_etag must be a boolean"
        config["weaken_strong_etag"] = weaken_strong_etag
    return config, None


def parse_percentage(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, int):
        if not 0 <= value <= 100:
            return None
        return float(value)
    if not math.isfinite(value) or not 0.0 <= value <= 100.0:
        return None
    return float(value)


_parse_percentage = parse_percentage


def fault_injection_config(
    *,
    abort: dict[str, Any] | None = None,
    delay: dict[str, Any] | None = None,
    match_headers: dict[str, str] | None = None,
) -> tuple[dict | None, str | None]:
    """Build a Ferrum Edge v1.7.0 ``fault_injection`` config."""
    config: dict[str, Any] = {}
    if abort is not None:
        status = util.as_int(abort.get("status_code"))
        if status is None or not 200 <= status <= 599:
            return None, "abort.status_code must be an integer in 200-599"
        pct = _parse_percentage(abort.get("percentage"))
        if pct is None or pct <= 0.0:
            return None, "abort.percentage must be > 0 and <= 100"
        entry: dict[str, Any] = {"status_code": status, "percentage": pct}
        if abort.get("grpc_status") is not None:
            grpc = util.as_int(abort.get("grpc_status"))
            if grpc is None or not 0 <= grpc <= 16:
                return None, "abort.grpc_status must be an integer in 0-16"
            entry["grpc_status"] = grpc
        if abort.get("body") is not None:
            if not isinstance(abort["body"], str):
                return None, "abort.body must be a string"
            entry["body"] = abort["body"]
        config["abort"] = entry
    if delay is not None:
        duration_ms = util.as_int(delay.get("duration_ms"))
        if duration_ms is None or not 1 <= duration_ms <= MAX_FAULT_DELAY_MS:
            return None, f"delay.duration_ms must be 1-{MAX_FAULT_DELAY_MS}"
        pct = _parse_percentage(delay.get("percentage"))
        if pct is None or pct <= 0.0:
            return None, "delay.percentage must be > 0 and <= 100"
        config["delay"] = {"duration_ms": duration_ms, "percentage": pct}
    if not config:
        return None, "fault_injection requires at least one of abort or delay"
    if match_headers:
        if len(match_headers) > MAX_FAULT_MATCH_HEADERS:
            return None, f"match.headers exceeds Ferrum's {MAX_FAULT_MATCH_HEADERS}-header limit"
        clean_headers: dict[str, str] = {}
        for raw_name, raw_value in match_headers.items():
            if not header_name_ok(raw_name):
                return None, "match.headers contains an invalid HTTP header name"
            lower = raw_name.lower()
            folded = fold(lower)
            if lower in _GATEWAY_ASSERTION_HEADERS or folded in _GATEWAY_ASSERTION_HEADERS \
                    or folded.startswith(("x-consumer-", "x-ferrum-", "x-path-param-")):
                return None, f"match.headers cannot name gateway-asserted header {safe_label(lower, 40)}"
            if is_sensitive_header(raw_name):
                return None, f"match.headers cannot copy credential-like header {safe_label(lower, 40)} into output"
            if lower in clean_headers:
                return None, f"match.headers repeats header {safe_label(lower, 40)}"
            if not header_value_ok(raw_value) or contains_secret_reference(raw_value):
                return None, (f"match.headers value for {safe_label(lower, 40)} is invalid or contains a secret "
                              "reference")
            clean_headers[lower] = raw_value
        config["match"] = {"headers": clean_headers}
    return config, None


def _is_valid_mirror_host(norm_host: str) -> bool:
    """Mirror Ferrum Edge v1.7.0 ``request_mirror::parse_mirror_host`` host rules.

    Accepts canonical IPv4/IPv6 literals (without IPv6 ``%`` zone identifiers) and plain ASCII DNS
    domain names whose labels avoid IDNA/Punycode (``xn--``) UTS #46 edge cases and whose final
    label does not trigger WHATWG URL IPv4 parsing (such as ``127.1`` or ``foo.0x1``).
    """
    if "%" in norm_host:
        return False
    bare = norm_host[1:-1] if norm_host.startswith("[") and norm_host.endswith("]") else norm_host
    try:
        ipaddress.ip_address(bare)
        return True
    except ValueError:
        pass
    trimmed = norm_host.rstrip(".")
    if not trimmed:
        return False
    labels = trimmed.split(".")
    if any(not label or label.lower().startswith("xn--") for label in labels):
        return False
    last = labels[-1]
    if last.isascii() and last.isdigit():
        return False
    if last.lower().startswith("0x") and all(ch in _CORS_HEX_DIGITS for ch in last[2:]):
        return False
    return True


def request_mirror_config(
    host: Any,
    port: Any,
    protocol: str = "http",
    *,
    percentage: float = 100.0,
    mirror_path: str | None = None,
    mirror_request_body: bool | None = None,
    max_body_bytes: int | None = None,
) -> tuple[dict | None, str | None]:
    """Build a Ferrum Edge v1.7.0 ``request_mirror`` config."""
    norm_host = util.normalize_backend_host(host)
    if norm_host is None or not _is_valid_mirror_host(norm_host):
        return None, "mirror_host is not a valid hostname or IP address"
    if util.blocked_backend_address(norm_host):
        return None, f"mirror_host {util.BLOCKED_BACKEND_REASON}"
    parsed_port = util.parse_port(port)
    if parsed_port is None:
        return None, "mirror_port must be 1-65535"
    proto = str(protocol).lower()
    if proto not in ("http", "https"):
        return None, "mirror_protocol must be http or https"
    pct = _parse_percentage(percentage)
    if pct is None:
        return None, "percentage must be in 0-100"
    config: dict[str, Any] = {
        "mirror_host": norm_host,
        "mirror_port": parsed_port,
        "mirror_protocol": proto,
        "percentage": pct,
    }
    if proto == "http" and not is_loopback_ip_literal(norm_host):
        config["allow_plaintext"] = True
    if mirror_path is not None:
        if not isinstance(mirror_path, str) or not mirror_path.startswith("/") \
                or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in mirror_path):
            return None, "mirror_path must start with '/' and contain no control characters"
        config["mirror_path"] = mirror_path
    if mirror_request_body is not None:
        if not isinstance(mirror_request_body, bool):
            return None, "mirror_request_body must be a boolean"
        config["mirror_request_body"] = mirror_request_body
    if max_body_bytes is not None:
        if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes <= 0:
            return None, "max_mirrored_request_body_bytes must be a positive integer"
        config["max_mirrored_request_body_bytes"] = min(max_body_bytes, MAX_MIRROR_BODY_BYTES)
    return config, None


def split_csv(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return []


# ---------------------------------------------------------- weights/retry

#: Message and action when a merged split's weights miss the tolerance (``util.WEIGHT_TOLERANCE_PERCENT``).
WEIGHTS_ROUNDED = (
    "Weighted split was rounded to integer target weights within Ferrum's limits: at least one target receives a share "
    "that differs by more than 1% of its share in the source.",
    "Check the emitted target weights, the smallest first.")


#: Bits kept of a source weight and of the common denominator of a split. Ferrum's weights have 16 bits: a share that
#: these bounds round is either far closer to its source than the tolerance, or so small that it is reported anyway.
_WEIGHT_BITS = 128
_SHARE_BITS = 1024


def _reduced_weights(weights: list[int]) -> list[int]:
    """The same ratios in small numbers: divided by the common divisor, then shortened if still absurdly large."""
    divisor = math.gcd(*weights)
    reduced = [weight // divisor for weight in weights]
    excess = max(reduced).bit_length() - _WEIGHT_BITS
    return [max(1, weight >> excess) for weight in reduced] if excess > 0 else reduced


class MergedTargets(NamedTuple):
    targets: list[Target]
    #: The integer weights change some target's share by more than the documented tolerance.
    approximate: bool
    #: The weights are close enough, but Ferrum's round-robin cycle for them is not (``UpstreamSpec.cycle_distorts``).
    cycle_distorts: bool


def selection_targets(upstream: UpstreamSpec) -> list[Target]:
    """The targets of a destination with the weights its source selection applies (none for Envoy's RANDOM)."""
    if not upstream.source_ignores_weights:
        return upstream.targets
    return [Target(target.host, target.port, 1) for target in upstream.targets if target.weight > 0]


def merge_weighted_targets(parts: list[tuple[int, list[Target]]]) -> MergedTargets | None:
    """Merge weighted destinations into one target list; None if nothing receives traffic.

    More targets than Ferrum accepts are returned unweighted: the emitter refuses the upstream.
    """
    live = [(weight, [target for target in targets if target.weight > 0]) for weight, targets in parts if weight > 0]
    live = [(weight, targets) for weight, targets in live if targets]
    if not live:
        return None
    endpoints = dict.fromkeys((target.host, target.port) for _weight, targets in live for target in targets)
    if len(endpoints) > util.MAX_TARGETS_PER_UPSTREAM:
        return MergedTargets([Target(host, port, 1) for host, port in endpoints], False, False)
    # Integer shares: a target gets destination weight * target weight / the destination's target weights.
    destination_weights = _reduced_weights([weight for weight, _targets in live])
    target_weights = [_reduced_weights([target.weight for target in targets]) for _weight, targets in live]
    common = 1
    for weights in target_weights:
        common = math.lcm(common, sum(weights))
        if common.bit_length() > _SHARE_BITS:
            common = 1 << _SHARE_BITS  # no small common denominator: fixed-point shares instead of exact ones
            break
    shares = dict.fromkeys(endpoints, 0)
    for destination_weight, (_weight, targets), weights in zip(destination_weights, live, target_weights):
        total = sum(weights)
        for target, weight in zip(targets, weights):
            shares[(target.host, target.port)] += destination_weight * weight * common // total
    fitted, approximate, cycle_distorts = util.scale_shares(list(shares.values()))
    return MergedTargets([Target(host, port, weight) for (host, port), weight in zip(shares, fitted)], approximate,
                         cycle_distorts)


RETRY_ON_5XX = list(range(500, 600))


def retry_from_policy(retry_on: Any, attempts: Any) -> tuple[dict | None, list[str]]:
    """Envoy/Istio style ``retry_on`` list into Ferrum ``RetryConfig``."""
    notes: list[str] = []
    count = util.as_int(attempts)
    if count is None:
        count = 1
    if count <= 0:
        return None, notes
    conditions = split_csv(retry_on) if retry_on is not None else ["connect-failure"]
    statuses: set[int] = set()
    connect = False
    for condition in conditions:
        if condition in ("connect-failure", "reset", "refused-stream", "reset-before-request", "unavailable",
                         "cancelled"):
            connect = True
        elif condition == "5xx":
            statuses.update(RETRY_ON_5XX)
            connect = True
        elif condition == "gateway-error":
            statuses.update((502, 503, 504))
        elif condition == "retriable-status-codes":
            notes.append("retriable-status-codes lists are not carried over")
        elif condition.isdigit() and 100 <= int(condition) <= 599:
            statuses.add(int(condition))
        else:
            notes.append(f"retry condition {safe_label(condition, 40)} has no Ferrum equivalent")
    if not connect and not statuses:
        return None, notes
    if count > util.MAX_RETRIES:
        notes.append(f"retry count {count} exceeds Ferrum's maximum and is capped at {util.MAX_RETRIES}")
    return {
        "max_retries": min(count, util.MAX_RETRIES),
        "retry_on_connect_failure": connect,
        "retryable_status_codes": sorted(statuses),
    }, notes


# ------------------------------------------------------ frontend isolation

def frontend_conflict(first: tuple[bool, bool], second: tuple[bool, bool]) -> bool:
    """Whether two source scopes' main listeners ``(plaintext, https)`` cannot share Ferrum's listeners.

    Ferrum serves every port-agnostic route on its plaintext and its HTTPS listener. A scope the source served on
    plaintext only would therefore also answer HTTPS requests that the source sent to a scope served on HTTPS
    (with that scope's routes, client-certificate requirement or refusal). The emitter covers the opposite
    direction (HTTPS-only routes are refused, or the plaintext listener is disabled) but nothing restores the
    HTTPS scope for plaintext-only routes, so such a pair is a conflict. Scopes on the same main listeners keep
    the emitter's per-route checks, as in a single-frontend plan.
    """
    if first == second:
        return False
    plain_only = (True, False)
    return (first == plain_only and second[1]) or (second == plain_only and first[1])


def refuse_frontend_scope_conflicts(projections: list[dict], report: Report, code: str) -> None:
    """Refuse overlapping source scopes served through incompatible main listeners (fail closed).

    No longer called by any adapter: host overlap does not decide protocol exposure (Ferrum serves every route on
    every listener it opens, disjoint or unknown host names included). Translators record each route's source
    frontends in ``RouteSpec.protocols`` and the emitter enforces the listener invariant for every platform
    (``ferrum._decide_frontend``). Kept only as a stable helper; do not use it as the protocol-isolation proof.

    The same frontend isolation invariant the Istio adapter enforces for Gateway bindings
    (``istio-frontend-scope-conflict``). Each projection is one source scope on the main listeners (an Envoy
    virtual host, an NGINX server): ``scope`` identifies its source listener/server, ``frontend`` is
    ``(served on main plaintext, served on main HTTPS)``, ``hosts`` its host scope (``[]`` any host, ``None``
    unknown) and ``routes`` every route it produced. It runs on the translator's whole plan, before the emitter
    filters skipped or refused routes, decides TLS-only, or collects client CA bundles, so refused routes and
    scopes whose trust cannot be reproduced still count. When the hosts of a plaintext-only scope overlap a scope
    served on HTTPS, Ferrum cannot keep the two apart, and equivalence of the mixed plan is not provable: every
    route of both scopes is refused and reported. Different trust scopes are never combined. Plans whose scopes
    all use the same main listeners are unchanged.
    """
    conflicts: dict[int, list[str]] = {}
    for i, first in enumerate(projections):
        for j in range(i + 1, len(projections)):
            second = projections[j]
            if first["scope"] == second["scope"] or not frontend_conflict(first["frontend"], second["frontend"]):
                continue
            if not matching.hosts_overlap(first["hosts"], second["hosts"]):
                continue
            conflicts.setdefault(i, []).append(second["ref"])
            conflicts.setdefault(j, []).append(first["ref"])
    for index in sorted(conflicts):
        projection = projections[index]
        others = list(dict.fromkeys(conflicts[index]))
        names = ", ".join(others)[:400]
        reason = (f"a scope the source served through other main listeners ({names}) overlaps its hosts; Ferrum "
                  "serves port-agnostic routes on both its plaintext and HTTPS listeners, so the plaintext-only and "
                  "the HTTPS scope's routes, client-certificate requirement or refusal cannot be kept apart")
        for route in projection["routes"]:
            route.refuse(reason)
        report.error(code, projection["ref"],
                     f"This scope and {len(others)} other scope(s) serve overlapping hosts, one only over plaintext "
                     "and the other over HTTPS. Ferrum serves these routes on all of its listeners, so HTTPS requests "
                     "the source sent to one scope (with its client-certificate requirement or refusal) could reach "
                     "the other scope's routes. Every route of this scope was refused (fail closed).",
                     "Serve the plaintext and HTTPS scopes from separately configured Ferrum instances (convert a "
                     "copy of the source with only one of them), or give the hosts one scope on both listeners, "
                     "then convert again.")


# ------------------------------------------------------ first-match order

def apply_first_match_order(routes: list[RouteSpec], report: Report) -> None:
    """For sources that evaluate routes in order (Envoy, Istio) within one host scope.

    A later route fully covered by an earlier unconditional route is
    unreachable in the source and is skipped. When two routes overlap
    partially and Ferrum's specificity order would pick the later one, both
    are refused (fail closed) because the precedence cannot be reproduced.
    """
    for later_index, later in enumerate(routes):
        if later.skip:
            continue
        for earlier in routes[:later_index]:
            if earlier.skip or earlier.extra_conditions:
                continue
            if not matching.route_overlaps(earlier, later):
                continue
            if matching.route_covers(earlier, later):
                later.skip = True
                later.skip_reason = f"unreachable: {earlier.ref} matches first"
                report.warning("route-shadowed", later.ref,
                               f"Unreachable in the source because {earlier.ref} matches first; not emitted.")
                break
            preferred = matching.ferrum_prefers(earlier, later)
            if preferred is True or (preferred is None and earlier.kind == "regex" and later.kind == "regex"):
                continue
            reason = (f"the source evaluates {earlier.ref} before {later.ref} and they overlap, but Ferrum's "
                      "specificity order would pick differently")
            earlier.refuse(reason)
            later.refuse(reason)


# ------------------------------------------------------------ outlier detection / connection pools

#: Ferrum Edge limits for passive health checks (``src/config/types.rs``: ``MAX_RECENT_FAILURES_PER_TARGET``,
#: ``MAX_CONSECUTIVE_OUTLIER_THRESHOLD``, ``MAX_TIMEOUT_SECONDS``).
MAX_PASSIVE_THRESHOLD = 1000
MAX_GATEWAY_THRESHOLD = 16_777_215
MAX_PASSIVE_SECONDS = 86_400
#: Envoy's consecutive_5xx detector counts every 5xx response and, with split_external_local_origin_errors off,
#: locally originated connection failures, which Ferrum's consecutive mode also counts.
FIVE_XX = list(range(500, 600))
#: Envoy's default max_ejection_time (``OutlierDetection.max_ejection_time``); Istio does not set it.
ENVOY_DEFAULT_MAX_EJECTION_MS = 300_000
ISTIO_OUTLIER_FIELDS = {"consecutive5xxErrors", "consecutiveErrors", "consecutiveGatewayErrors", "interval",
                        "baseEjectionTime", "maxEjectionPercent", "minHealthPercent",
                        "splitExternalLocalOriginErrors", "consecutiveLocalOriginFailures"}
#: Envoy outlier_detection fields this translator reads; any other configured field is reported by name.
ENVOY_OUTLIER_FIELDS = {"consecutive_5xx", "enforcing_consecutive_5xx", "interval", "base_ejection_time",
                        "max_ejection_percent", "max_ejection_time", "max_ejection_time_jitter",
                        "split_external_local_origin_errors", "always_eject_one_host",
                        "consecutive_gateway_failure", "enforcing_consecutive_gateway_failure",
                        "consecutive_local_origin_failure", "enforcing_consecutive_local_origin_failure",
                        "enforcing_success_rate", "success_rate_minimum_hosts", "success_rate_request_volume",
                        "success_rate_stdev_factor", "enforcing_failure_percentage",
                        "enforcing_failure_percentage_local_origin", "enforcing_local_origin_success_rate",
                        "failure_percentage_minimum_hosts", "failure_percentage_request_volume",
                        "failure_percentage_threshold"}


def _whole_seconds(ms: int, minimum: int, maximum: int) -> tuple[int, bool]:
    seconds = -(-ms // 1000)  # round up: a sub-second source value never becomes 0
    adjusted = min(max(seconds, minimum), maximum)
    return adjusted, adjusted * 1000 != ms


def endpoints_are_hosts(targets: list, logical_dns: bool = False) -> bool:
    """Whether every Ferrum target is exactly one source outlier-detection host.

    Ferrum tracks passive health per configured ``host:port`` and sizes the ejection cap from the target
    count (Edge ``passive_readmit_count``). Envoy tracks each resolved address: a STRICT_DNS name (or an Istio
    service resolved through EDS) can be many hosts. IP-literal targets, or names of a LOGICAL_DNS cluster
    (one host per name), keep that granularity.
    """
    if not targets:
        return False
    if logical_dns:
        return True
    for target in targets:
        try:
            ipaddress.ip_address(target.host.strip("[]"))
        except ValueError:
            return False
    return True


class PanicRule(NamedTuple):
    """When Envoy balances over all hosts of a cluster, the ejected ones included (``load_balancer_impl.cc``).

    It does while fewer than ``threshold`` percent of the hosts are healthy and their availability, the healthy share
    times ``factor``, is below 100%.
    """
    threshold: int = 50
    factor: int = 140
    weights: tuple[int, ...] = ()  #: the host weights, when the availability counts them and not the hosts
    fails: bool = False  #: Envoy sends the request to no host instead (``fail_traffic_on_panic``)
    active_checks: bool = False  #: health checks can take out hosts beyond the ejection cap


def _ejection_limits(hosts: int | None, max_percent: int, panic: PanicRule) -> tuple[int, int] | str:
    """``max_ejection_percent`` and ``min_health_percent`` with which Ferrum keeps the same number of hosts out as
    Envoy, or why there are none.

    Envoy ejects while ``100.0 * (ejected + 1) / hosts <= max_percent``, Ferrum rounds that share down
    (``passive_readmit_count_by_max`` in Edge ``src/load_balancer.rs``), and Ferrum's health floor knows neither
    availability nor weights. The values are therefore chosen for the number of ``hosts``. None: it changes at run
    time, and the source's percentages are used.
    """
    wanted = min(panic.threshold, 10_000 // panic.factor)
    if hosts is None:
        return max_percent, wanted
    ejectable = hosts * max_percent // 100
    cap = next((cap for cap in range(max_percent, -1, -1)
                if min((hosts * (cap + 1) - 1) // 100, hosts) == ejectable), None)
    if cap is None:
        return f"no max_ejection_percent of Ferrum allows exactly {ejectable} ejected hosts out of {hosts}"
    weights = sorted(panic.weights) or [1] * hosts
    panics: dict[int, bool] = {}
    for healthy in range(0 if panic.active_checks else hosts - ejectable, hosts + 1):
        available = {panic.factor * sum(some) // sum(weights) >= 100
                     for some in (weights[:healthy], weights[hosts - healthy:])}
        below = healthy * 100 < hosts * panic.threshold
        if below and len(available) > 1:
            return ("with weighted_priority_health it depends on the weights of the ejected hosts whether Envoy uses "
                    "them again, and Ferrum counts hosts")
        panics[healthy] = below and available == {False}
    if panic.fails and any(panics.values()):
        return ("fail_traffic_on_panic makes Envoy refuse requests when too many hosts are out, and Ferrum uses the "
                "ejected hosts again")
    floor = next((floor for floor in sorted(range(101), key=lambda value: abs(value - wanted))
                  if all((healthy * 100 < hosts * floor) == panic_on for healthy, panic_on in panics.items())), None)
    if floor is None:
        return f"no min_health_percent of Ferrum matches the source's panic threshold for {hosts} hosts"
    return cap, floor


def passive_from_outlier(source: str, consecutive: int | None, gateway: int, interval_ms: int | None,
                         ejection_ms: int | None, max_ejection_ms: int, max_percent: int | None, panic: PanicRule,
                         exact_hosts: bool, hosts: int | None, split: bool, local_origin: bool, report: Report,
                         ref: str) -> dict | None:
    """The consecutive-error outlier detectors as Ferrum passive health, only when Ferrum reproduces them exactly.

    The emitted policy follows Edge's own DestinationRule projection (``apply_outlier_detection_to_passive`` in
    Edge ``src/modes/mesh/mod.rs``): a threshold is a STREAK (``consecutive_error_mode``), the base ejection
    time is ``healthy_after_seconds``, and ``_ejection_limits`` gives the cap and the health floor. ``consecutive``
    counts every 5xx (None: the default 5, 0: off), ``gateway`` only 502, 503 and 504 (0: off); both count connection
    failures. ``hosts`` is the number of hosts (None: it changes). ``split``: local-origin failures are
    counted separately; ``local_origin``: a detector ejects on that count, also when the other two are off. Nothing is
    emitted, and the reason is reported, when Ferrum would behave differently: split local-origin counting, ejection
    times that grow with repeated ejections, ejection limits that Ferrum cannot express, or targets that are not
    individual source hosts. The emitter additionally requires that one proxy uses the upstream, because Ferrum keeps
    the streak per proxy.
    """
    code = f"{source}-outlier"
    threshold = 5 if consecutive is None else consecutive
    if threshold == 0 and gateway == 0 and not local_origin:
        report.info(code, ref, "Outlier detection on consecutive errors is disabled in the source (0); no "
                               "passive health check is emitted.")
        return None
    if split:
        report.warning(f"{source}-outlier-split", ref,
                       "Local-origin failures are counted separately in the source, and they include response "
                       "timeouts and connections that end after the request was sent; Ferrum's separate counter "
                       "holds only failures to connect. Outlier detection was not migrated.",
                       "Review split_external_local_origin_errors and consecutive_local_origin_failures in the "
                       "upstream's health_checks.passive if that difference is acceptable.")
        return None
    base = 30_000 if ejection_ms is None else ejection_ms
    if base < max_ejection_ms:
        report.warning(f"{source}-outlier-ejection-growth", ref,
                       f"The source ejects a host for the base ejection time multiplied by the number of its "
                       f"ejections, up to {max_ejection_ms // 1000}s; Ferrum ejects for the base time every time. "
                       "Outlier detection was not migrated (it is exact only when the base ejection time is at "
                       "least the maximum ejection time).")
        return None
    if not exact_hosts:
        report.warning(f"{source}-outlier-endpoints", ref,
                       "The source ejects individual resolved endpoints, but the Ferrum upstream has one target per "
                       "DNS name (or service), so ejection and the ejection cap would apply to whole names. Outlier "
                       "detection was not migrated; list the endpoints' addresses to migrate it.")
        return None
    if threshold > MAX_PASSIVE_THRESHOLD or gateway > MAX_GATEWAY_THRESHOLD:
        report.warning(code, ref, f"A consecutive-error threshold exceeds Ferrum's limit ({MAX_PASSIVE_THRESHOLD} for "
                                  f"5xx errors, {MAX_GATEWAY_THRESHOLD} for gateway errors); outlier detection was not "
                                  "migrated.")
        return None
    healthy_after, changed = _whole_seconds(base, 1, MAX_PASSIVE_SECONDS)
    if changed:
        report.warning(code, ref, "The base ejection time is not a whole number of seconds within 86400s; outlier "
                                  "detection was not migrated.")
        return None
    percent = min(10 if max_percent is None else max_percent, 100)
    limits = _ejection_limits(hosts, percent, panic)
    if isinstance(limits, str):
        report.warning(f"{source}-outlier-limits", ref, f"Outlier detection was not migrated: {limits}.")
        return None
    cap, min_health = limits
    interval, _ = _whole_seconds(10_000 if interval_ms is None else interval_ms, 1, MAX_PASSIVE_SECONDS)
    passive: dict[str, Any] = {
        "unhealthy_status_codes": list(FIVE_XX), "consecutive_error_mode": True,
        "unhealthy_threshold": threshold or 5,  # Ferrum requires a value even when the detector is off
        "unhealthy_window_seconds": interval,  # the source's analysis sweep; inert in consecutive mode
        "healthy_after_seconds": healthy_after,
        "max_ejection_percent": cap}
    if threshold == 0:
        passive["consecutive_5xx_ejection_disabled"] = True
    if gateway:
        passive["consecutive_gateway_errors"] = gateway
    if min_health:
        passive["min_health_percent"] = min_health
    counted = " and ".join(name for name, on in (("5xx errors", threshold), ("gateway errors (502, 503, 504)", gateway))
                           if on)
    notes = ""
    if percent == 100 and panic.threshold == 0:
        notes += " When all hosts are ejected, the source answers 503 and Ferrum uses all of them."
    if hosts is None and 0 < percent < 100:
        notes += (" Ferrum rounds the ejected share down to a whole percentage, so with some numbers of endpoints it "
                  "ejects one more than the source.")
    report.warning(code, ref, f"Outlier detection maps to Ferrum passive health on consecutive {counted}, connection "
                              f"failures included. The source re-admits an ejected host at its next {interval}s "
                              "analysis sweep after the ejection time; Ferrum re-admits it exactly at the ejection "
                              f"time, or earlier when a request that still reached it succeeds.{notes}")
    return passive


def _uint(value: Any) -> int | None:
    """An Envoy/Istio uint32 given as a number or a wrapper ``{"value": n}``; None if absent or invalid."""
    if isinstance(value, dict):
        value = value.get("value")
    number = util.as_int(value)
    return number if number is not None and number >= 0 else None


def _proto_true(value: Any) -> bool:
    if isinstance(value, dict):
        value = value.get("value")
    return value is True


def istio_outlier_passive(od: dict, exact_hosts: bool, report: Report, ref: str,
                          hosts: int | None = None) -> dict | None:
    """Istio ``trafficPolicy.outlierDetection`` (Edge ``translate_outlier_detection`` semantics).

    ``hosts``: the number of endpoints, None when Ferrum discovers them. Istio passes on a ``maxEjectionPercent``
    above 0 only (``applyOutlierDetection`` in pilot/pkg/networking/core/cluster_traffic_policy.go), so 0 means Envoy's
    default of 10, while ``minHealthPercent`` 0, also its default, turns the panic threshold off.
    ``consecutiveLocalOriginFailures`` has an effect only with ``splitExternalLocalOriginErrors``, which is not
    migrated. With it the detector always runs: Istio leaves Envoy's default (5, enforced) in place for 0 or no value.
    """
    unknown = sorted(set(od) - ISTIO_OUTLIER_FIELDS)
    if unknown:
        report.warning("istio-outlier-unsupported", ref,
                       "outlierDetection " + ", ".join(unknown) + " have no Ferrum equivalent and were not migrated.")
    raw = od.get("consecutive5xxErrors", od.get("consecutiveErrors"))
    consecutive = _uint(raw) if raw is not None else None
    interval = util.parse_go_duration_ms(od["interval"]) if isinstance(od.get("interval"), str) else None
    ejection = util.parse_go_duration_ms(od["baseEjectionTime"]) \
        if isinstance(od.get("baseEjectionTime"), str) else None
    percent = _uint(od.get("maxEjectionPercent")) if od.get("maxEjectionPercent") is not None else None
    gateway, min_health = (0 if od.get(field) is None else _uint(od[field])
                           for field in ("consecutiveGatewayErrors", "minHealthPercent"))
    if (raw is not None and consecutive is None) or gateway is None or min_health is None or min_health > 100 \
            or (od.get("interval") is not None and not interval) \
            or (od.get("baseEjectionTime") is not None and not ejection) \
            or (od.get("maxEjectionPercent") is not None and (percent is None or percent > 100)):
        report.warning("istio-outlier", ref, "outlierDetection has an invalid value; outlier detection was not "
                                             "migrated.")
        return None
    split = od.get("splitExternalLocalOriginErrors") is True
    return passive_from_outlier("istio", consecutive, gateway, interval, ejection, ENVOY_DEFAULT_MAX_EJECTION_MS,
                                percent or None, PanicRule(min_health), exact_hosts, hosts, split, split, report, ref)


def envoy_outlier_passive(od: dict, targets: list, logical_dns: bool, report: Report, ref: str,
                          panic: PanicRule = PanicRule()) -> dict | None:
    """Envoy cluster ``outlier_detection``: the consecutive-5xx and gateway-failure detectors have an equivalent."""
    unsupported = sorted(set(od) - ENVOY_OUTLIER_FIELDS)
    success_rate = _uint(od.get("enforcing_success_rate"))
    exact_hosts = endpoints_are_hosts(targets, logical_dns)
    # STRICT_DNS names can resolve to more hosts than the input lists, so the success-rate minimum may be met.
    host_count_known = exact_hosts

    def enough_hosts(field: str) -> bool:
        minimum = _uint(od.get(field))
        return not host_count_known or len(targets) >= (5 if minimum is None else minimum)

    if (100 if success_rate is None else success_rate) > 0 and enough_hosts("success_rate_minimum_hosts"):
        unsupported.append("success-rate ejection (on by default once the cluster has enough hosts)")
    if (_uint(od.get("enforcing_failure_percentage")) or 0) > 0:
        unsupported.append("failure_percentage")
    if unsupported:
        report.warning("envoy-outlier-unsupported", ref,
                       "outlier_detection " + ", ".join(unsupported) + " have no Ferrum equivalent and were not "
                       "migrated.")
    # Envoy's defaults: the 5xx detector is enforced, the gateway-failure detector is not.
    enforcing, gateway_enforcing = (default if od.get(field) is None else _uint(od[field]) for field, default in (
        ("enforcing_consecutive_5xx", 100), ("enforcing_consecutive_gateway_failure", 0)))
    # The detectors on separately counted local-origin failures: two are enforced by default, failure percentage is not.
    split = _proto_true(od.get("split_external_local_origin_errors"))
    # A value this tool cannot read counts as enforced.
    consecutive_off, rate_off = (any(_uint(od.get(field)) == 0 for field in fields) for fields in (
        ("consecutive_local_origin_failure", "enforcing_consecutive_local_origin_failure"),
        ("enforcing_local_origin_success_rate",)))
    percentage = od.get("enforcing_failure_percentage_local_origin")
    percentage_off = percentage is None or _uint(percentage) == 0
    local_origin = split and (
        not consecutive_off or (not rate_off and enough_hosts("success_rate_minimum_hosts"))
        or (not percentage_off and enough_hosts("failure_percentage_minimum_hosts")))
    if enforcing == 0 and gateway_enforcing == 0 and not local_origin:
        report.info("envoy-outlier", ref, "enforcing_consecutive_5xx is 0: the consecutive 5xx detector never "
                                          "ejects; no passive health check is emitted.")
        return None
    if enforcing not in (0, 100) or gateway_enforcing not in (0, 100):
        report.warning("envoy-outlier", ref, "enforcing_consecutive_5xx or enforcing_consecutive_gateway_failure "
                                             "between 0 and 100% ejects only some of the time, which Ferrum cannot "
                                             "reproduce; outlier detection was not migrated.")
        return None
    if _proto_true(od.get("always_eject_one_host")):
        report.warning("envoy-outlier", ref, "always_eject_one_host lets the source eject one host whatever "
                                             "max_ejection_percent allows; Ferrum has no such override. Outlier "
                                             "detection was not migrated.")
        return None
    jitter = util.proto_duration_ms(od.get("max_ejection_time_jitter")) if od.get("max_ejection_time_jitter") \
        is not None else 0
    if jitter:
        report.warning("envoy-outlier", ref, "max_ejection_time_jitter randomizes the ejection time in the source; "
                                             "outlier detection was not migrated.")
        return None
    raw = od.get("consecutive_5xx") if enforcing else 0
    consecutive = _uint(raw) if raw is not None else None
    gateway: int | None = 0
    if gateway_enforcing:
        gateway = 5 if od.get("consecutive_gateway_failure") is None else _uint(od["consecutive_gateway_failure"])
    interval = util.proto_duration_ms(od.get("interval")) if od.get("interval") is not None else None
    ejection = util.proto_duration_ms(od.get("base_ejection_time")) if od.get("base_ejection_time") is not None \
        else None
    max_ejection = util.proto_duration_ms(od.get("max_ejection_time")) if od.get("max_ejection_time") is not None \
        else ENVOY_DEFAULT_MAX_EJECTION_MS
    percent = _uint(od.get("max_ejection_percent")) if od.get("max_ejection_percent") is not None else None
    if (raw is not None and consecutive is None) or gateway is None \
            or (od.get("interval") is not None and not interval) \
            or (od.get("base_ejection_time") is not None and not ejection) or max_ejection is None \
            or (od.get("max_ejection_percent") is not None and (percent is None or percent > 100)):
        report.warning("envoy-outlier", ref, "outlier_detection has an invalid value; outlier detection was not "
                                             "migrated.")
        return None
    return passive_from_outlier("envoy", consecutive, gateway, interval, ejection, max_ejection, percent,
                                panic, exact_hosts, len(targets), split, local_origin, report, ref)


def istio_connection_pool(pool: dict, report: Report, ref: str) -> dict:
    """Istio ``trafficPolicy.connectionPool`` into the per-proxy settings Ferrum file mode applies exactly.

    Only ``tcp.connectTimeout`` maps (``backend_connect_timeout_ms``, used by every Edge transport). The rest
    is reported by field, with the reason:

    * ``http.maxConcurrentStreams``: Edge's ``pool_http2_max_concurrent_streams`` is an initial bound that the
      backend's SETTINGS replace, not the durable cap Envoy enforces on its own streams;
    * ``http.idleTimeout`` / ``tcp.tcpKeepalive.time``: Edge's per-proxy pool overrides do not reach its direct
      HTTP/2 and gRPC pools (``src/proxy/http2_pool.rs``, ``src/proxy/grpc_proxy.rs``), which keep the global
      settings;
    * destination-wide limits (``tcp.maxConnections``, ``http.http1MaxPendingRequests``,
      ``http.http2MaxRequests``) and the remaining options: applied by Edge only in mesh mode.
    """
    settings: dict[str, Any] = {}
    tcp, http = mapping(pool.get("tcp")), mapping(pool.get("http"))
    keepalive = mapping(tcp.get("tcpKeepalive"))
    reasons: list[str] = []
    durable = [f"http.{key}" for key in ("maxConcurrentStreams",) if http.get(key) is not None]
    if durable:
        reasons.append("http.maxConcurrentStreams (Ferrum's HTTP/2 stream setting is an initial bound the backend can "
                       "raise, not a durable cap)")
    transport = [name for name, present in (("http.idleTimeout", http.get("idleTimeout") is not None),
                                            ("tcp.tcpKeepalive.time", keepalive.get("time") is not None)) if present]
    if transport:
        reasons.append(", ".join(transport) + " (Ferrum's per-proxy pool settings do not reach its HTTP/2 and gRPC "
                                              "pools)")
    mesh_only = [f"tcp.{key}" for key in sorted(set(tcp) - {"connectTimeout", "tcpKeepalive"})]
    mesh_only += [f"tcp.tcpKeepalive.{key}" for key in sorted(set(keepalive) - {"time"})]
    mesh_only += [f"http.{key}" for key in sorted(set(http) - {"maxConcurrentStreams", "idleTimeout"})]
    mesh_only += [key for key in sorted(set(pool) - {"tcp", "http"})]
    if mesh_only:
        reasons.append(", ".join(mesh_only) + " (applied by Ferrum Edge only in mesh mode)")
    if tcp.get("connectTimeout") is not None:
        connect = util.parse_go_duration_ms(tcp["connectTimeout"]) if isinstance(tcp["connectTimeout"], str) else None
        if connect:
            settings["backend_connect_timeout_ms"] = min(connect, util.MAX_TIMEOUT_MS)
        else:
            reasons.append("tcp.connectTimeout (invalid)")
    if reasons:
        report.warning("istio-connection-pool", ref, "connectionPool " + "; ".join(reasons) + " not migrated.")
    return settings
