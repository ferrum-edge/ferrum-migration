"""NGINX OSS ``http {}`` reverse-proxy configuration to the IR.

The parser is a small, bounded tokenizer for the nginx configuration grammar.
``include`` directives are never followed, and each is reported. Only well-known
files are recognized by name (``mime.types``, Debian ``proxy_params``, the
distributions' module directories); Lua/Perl/JS blocks are refused.
Only ``http`` reverse proxying (``proxy_pass``/``grpc_pass``/``return``) is
migrated; ``stream``/``mail`` contexts and static file serving are reported.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field, replace

from .. import matching, util
from ..envprofile import writable_setting
from ..errors import InputError
from ..limits import Limits
from ..model import (AnswerHeaders, BackendRef, HostOwnershipIndex, HostScope, Plan, PluginSpec, RouteSpec, Target,
                     TlsSpec, UpstreamSpec, upstream_key)
from ..redact import safe_label
from . import BARE_ADDRESSES_ASSERTION_FLAG
from .common import (FERRUM_DEFAULT_REQUEST_BUFFER_TOTAL_BYTES, RATE_LIMIT_CAPPED_ACTION, SourceContext,
                     check_route_budget, choose_main_port,
                     compression_config, correlation_id_header_ok, fixed_response_headers, header_name_ok,
                     header_value_ok, is_edge_sensitive_template_header, rate_limit_capped_message, rate_limit_quantity,
                     replaced_prefix_backend_path, replaced_prefix_keeps_double_slash,
                     request_header_rule, request_id_plugin, response_header_rule, retry_buffering_message)
from .listener_tls import record_listener_tls

PLATFORM = "nginx"


@dataclass
class Directive:
    name: str
    args: list[str]
    block: list["Directive"] | None
    line: int


#: The escapes NGINX decodes in a token, quoted or not (``ngx_conf_read_token``). Any other backslash stays.
TOKEN_ESCAPES = {'"': '"', "'": "'", "\\": "\\", "t": "\t", "r": "\r", "n": "\n"}


def tokenize(text: str, limits: Limits) -> list[tuple[str, int, bool]]:
    tokens: list[tuple[str, int, bool]] = []
    index, length, line = 0, len(text), 1
    while index < length:
        char = text[index]
        if char == "\n":
            line += 1
            index += 1
            continue
        if char in " \t\r":
            index += 1
            continue
        if char == "#":
            while index < length and text[index] != "\n":
                index += 1
            continue
        if char in "{};":
            tokens.append((char, line, True))
            index += 1
        elif char in "\"'":
            quote, start_line = char, line
            index += 1
            buf: list[str] = []
            while index < length and text[index] != quote:
                if text[index] == "\\" and index + 1 < length:
                    following = text[index + 1]
                    buf.append(TOKEN_ESCAPES.get(following, "\\" + following))
                    if following == "\n":
                        line += 1
                    index += 2
                    continue
                if text[index] == "\n":
                    line += 1
                buf.append(text[index])
                index += 1
            if index >= length:
                raise InputError(f"unterminated quoted string starting at line {start_line}")
            index += 1
            tokens.append(("".join(buf), start_line, False))
        else:
            start_line = line
            buf = []
            while index < length:
                char = text[index]
                if char == "{" and buf and buf[-1] == "$":
                    end = text.find("}", index)
                    if end < 0:
                        raise InputError(f"unterminated variable at line {line}")
                    buf.append(text[index:end + 1])
                    index = end + 1
                    continue
                if char in " \t\r\n;{}":
                    break
                if char == "\\" and index + 1 < length:
                    following = text[index + 1]
                    buf.append(TOKEN_ESCAPES.get(following, "\\" + following))
                    index += 2
                    continue
                buf.append(char)
                index += 1
            tokens.append(("".join(buf), start_line, False))
        if len(tokens) > limits.max_nginx_tokens:
            raise InputError(f"NGINX input exceeds {limits.max_nginx_tokens} tokens")
    return tokens


def parse(text: str, limits: Limits) -> list[Directive]:
    tokens = tokenize(text, limits)
    position = 0

    def block(depth: int) -> list[Directive]:
        nonlocal position
        items: list[Directive] = []
        while position < len(tokens):
            value, line, special = tokens[position]
            if special and value == "}":
                if depth == 0:
                    raise InputError(f"unexpected '}}' at line {line}")
                position += 1
                return items
            if special:
                raise InputError(f"unexpected '{value}' at line {line}")
            name, args = value, []
            position += 1
            while True:
                if position >= len(tokens):
                    raise InputError(f"unexpected end of input in directive starting at line {line}")
                token, token_line, token_special = tokens[position]
                if token_special and token == ";":
                    position += 1
                    items.append(Directive(name, args, None, line))
                    break
                if token_special and token == "{":
                    if name.endswith("_by_lua_block") or name in ("perl", "js_content", "lua_block"):
                        raise InputError(f"embedded script blocks are not supported (line {line})")
                    if depth + 1 > limits.max_nginx_block_depth:
                        raise InputError(f"NGINX blocks nested deeper than {limits.max_nginx_block_depth}")
                    position += 1
                    items.append(Directive(name, args, block(depth + 1), line))
                    break
                if token_special:
                    raise InputError(f"missing ';' before line {token_line}")
                args.append(token)
                position += 1
        if depth > 0:
            raise InputError("unbalanced braces: missing '}'")
        return items

    return block(0)


# --------------------------------------------------------------- variables

#: A variable reference. NGINX lowercases variable names.
VARIABLE = re.compile(r"\$(?:\{(\w+)\}|(\w+))", re.ASCII)
#: A named group in a regular expression, which NGINX makes a variable too.
NAMED_GROUP = re.compile(r"\(\?P?[<'](\w+)[>']", re.ASCII)
#: Directives whose first argument is a variable that they define, such as set, auth_request_set and js_set.
DEFINES_VARIABLE = re.compile(r"set|set_\w+|\w+_set|js_var")
#: The blocks of the ``http`` configuration that hold directives. The rows of a ``map`` or ``types`` block are data, and
#: ``stream`` and ``mail`` have variables of their own.
DIRECTIVE_BLOCKS = frozenset({"http", "server", "location", "if", "limit_except"})
#: Written in place of the ``$`` of a variable that the input defines itself, so that no code takes it for the
#: built-in variable of the same name. NGINX configurations cannot hold it: names are letters, digits and ``_``.
OWN_VARIABLE = "$input:"


def _own_variables(directives: list[Directive]) -> dict[str, Directive | None]:
    """The variables that the input defines: name to its ``map`` block, or None if anything else sets the value."""
    found: dict[str, Directive | None] = {}

    def define(argument: str, source: Directive | None = None) -> None:
        match = VARIABLE.fullmatch(argument)
        if match:
            name = (match[1] or match[2]).lower()
            found[name] = source if name not in found else None

    def visit(items: list[Directive]) -> None:
        for directive in items:
            name, args = directive.name, directive.args
            for text in _patterns(directive):
                for match in NAMED_GROUP.finditer(text):
                    found[match[1].lower()] = None
            if name in ("map", "split_clients", "keyval") and len(args) > 1:
                define(args[1], directive if name == "map" else None)
            elif name == "geo" and args:
                define(args[-1])
            elif DEFINES_VARIABLE.fullmatch(name) and args:
                define(args[0])
            elif name == "geoip2":
                for entry in directive.block or []:
                    define(entry.name)
            if name in DIRECTIVE_BLOCKS:
                visit(directive.block or [])

    visit(directives)
    return found


def _patterns(directive: Directive) -> list[str]:
    """The regular expressions of a directive whose named groups NGINX makes variables (``ngx_http_regex_compile``)."""
    name, args = directive.name, directive.args
    if name == "rewrite":
        return args[:1]
    if name == "map":
        return [entry.name for entry in directive.block or [] if entry.name.startswith("~")]
    if name == "location":
        return args if args and args[0].startswith("~") else []
    if name == "if":
        return args if not {"~", "~*", "!~", "!~*"}.isdisjoint(args) else []
    if name in ("server_name", "proxy_redirect", "proxy_cookie_domain", "proxy_cookie_path", "proxy_cookie_flags"):
        return [arg for arg in args if arg.startswith("~")]
    return []


def _mark_own_variables(directives: list[Directive], names: Collection[str]) -> None:
    """Rewrite the uses of ``names`` in place (``OWN_VARIABLE``) where the translator gives a variable a meaning.

    A map, geo or set may define a name with a built-in prefix, such as ``$http_region``, and NGINX then uses that value
    and not the request's header (``ngx_http_variables_init_vars``). Only the value of a request header, the target of a
    ``return`` and what a map reads and returns are rewritten. Everything else stays as written: a location, a pattern
    or a map key is plain text to NGINX even with a ``$`` in it, and in other values the translator refuses or reports
    any variable, or reads only those that NGINX does not let the input define, such as ``$remote_addr``.
    """
    def mark(match: re.Match) -> str:
        name = (match[1] or match[2]).lower()
        return OWN_VARIABLE + name if name in names else match[0]

    def rewrite(directive: Directive, position: int) -> None:
        if 0 <= position < len(directive.args):
            directive.args[position] = VARIABLE.sub(mark, directive.args[position])

    for directive in directives:
        if directive.name in ("proxy_set_header", "grpc_set_header"):
            rewrite(directive, 1)
        elif directive.name == "return":
            rewrite(directive, len(directive.args) - 1)
        elif directive.name == "map":
            rewrite(directive, 0)
            for entry in directive.block or []:
                rewrite(entry, 0)
        elif directive.name in DIRECTIVE_BLOCKS:
            _mark_own_variables(directive.block or [], names)


# ------------------------------------------------------------------ scopes

INHERITED_ARRAYS = {"proxy_set_header", "grpc_set_header", "allow", "deny", "add_header", "proxy_hide_header",
                    "grpc_hide_header", "proxy_redirect", "limit_req"}
SAFE_IGNORED = {
    "access_log", "error_log", "log_format", "sendfile", "tcp_nopush", "tcp_nodelay", "keepalive_timeout",
    "keepalive_requests", "types_hash_max_size", "types_hash_bucket_size", "server_names_hash_bucket_size",
    "server_names_hash_max_size", "charset", "server_tokens", "proxy_buffering",
    "proxy_buffers", "proxy_buffer_size", "proxy_busy_buffers_size", "proxy_http_version",
    "proxy_max_temp_file_size", "proxy_temp_path", "client_body_buffer_size",
    "client_header_buffer_size", "large_client_header_buffers", "client_body_timeout", "client_header_timeout",
    "send_timeout", "resolver", "resolver_timeout", "ssl_session_cache", "ssl_session_timeout",
    "ssl_session_tickets", "ssl_prefer_server_ciphers", "ssl_dhparam",
    "ssl_stapling", "ssl_stapling_verify", "ssl_trusted_certificate", "ssl_buffer_size",
    "gzip_vary",
    "gzip_buffers", "open_file_cache", "open_file_cache_valid", "open_file_cache_min_uses",
    "open_file_cache_errors", "reset_timedout_connection", "index", "absolute_redirect", "port_in_redirect",
    "server_name_in_redirect", "chunked_transfer_encoding", "proxy_ignore_client_abort",
    "proxy_socket_keepalive", "keepalive_disable", "lingering_close", "lingering_time", "lingering_timeout",
    "output_buffers", "postpone_output", "aio", "directio",
    "variables_hash_max_size", "variables_hash_bucket_size",
    "map_hash_max_size", "map_hash_bucket_size", "status_zone", "http2_push_preload", "ssl_early_data",
    "grpc_buffer_size", "proxy_headers_hash_max_size", "proxy_headers_hash_bucket_size",
    "client_body_temp_path", "fastcgi_temp_path", "uwsgi_temp_path", "scgi_temp_path", "sendfile_max_chunk",
    "log_subrequest", "open_log_file_cache", "limit_req_log_level", "ssl_password_file",
    "http2_max_concurrent_streams", "client_body_in_file_only",
    # TLS server-side performance, caching, stapling and debugging settings with no effect on who is admitted
    # (ssl_ocsp_* only act with ssl_ocsp on, which is refused).
    "ssl_certificate_cache", "ssl_certificate_compression", "ssl_key_log", "ssl_ocsp_cache", "ssl_ocsp_responder",
    "ssl_session_ticket_key", "ssl_stapling_file", "ssl_stapling_responder", "ssl_object_cache_inheritable",
    "ssl_engine", "gzip_static",
    # Only acts with a rate: from limit_rate, which is reported, or from a backend's X-Accel-Limit-Rate header.
    "limit_rate_after",
    # main-context directives that may appear in a bare snippet file
    "events", "worker_processes", "pid", "user", "worker_rlimit_nofile", "daemon", "master_process",
    "worker_cpu_affinity", "worker_priority", "pcre_jit", "timer_resolution", "lock_file", "working_directory",
    "worker_shutdown_timeout",
}
COSMETIC_IGNORED = {"error_page", "proxy_cache", "proxy_cache_valid", "proxy_cache_key", "proxy_cache_bypass",
                    "proxy_no_cache", "proxy_cache_use_stale", "proxy_cache_lock", "proxy_cache_methods",
                    "proxy_cookie_domain", "proxy_cookie_path", "sub_filter", "sub_filter_once", "sub_filter_types",
                    "expires", "etag", "proxy_intercept_errors", "proxy_pass_header", "proxy_ignore_headers",
                    "add_trailer"}
DEFINITIONS = {"map", "geo", "split_clients", "limit_conn_zone", "proxy_cache_path", "upstream", "limit_req_zone",
               "log_not_found", "underscores_in_headers", "ignore_invalid_headers"}
STRUCTURAL = {"server", "location", "listen", "server_name", "proxy_pass", "grpc_pass", "return", "if",
              "ssl_certificate", "ssl_certificate_key", "ssl_client_certificate", "ssl_verify_client",
              "ssl_crl", "ssl_ocsp", "ssl_reject_handshake", "ssl_conf_command", "ssl_verify_depth",
              "ssl_protocols", "ssl_ciphers", "ssl_ecdh_curve",
              "set_real_ip_from", "real_ip_header", "http2", "http3", "quic", "ssl", "include", "satisfy",
              "client_max_body_size", "proxy_connect_timeout", "proxy_read_timeout", "proxy_send_timeout",
              "grpc_connect_timeout", "grpc_read_timeout", "grpc_send_timeout", "auth_basic",
              "auth_basic_user_file", "proxy_ssl_verify", "proxy_ssl_trusted_certificate", "proxy_ssl_certificate",
              "proxy_ssl_certificate_key", "proxy_ssl_name", "proxy_ssl_server_name", "grpc_ssl_verify",
              "grpc_ssl_trusted_certificate", "grpc_ssl_certificate", "grpc_ssl_certificate_key", "grpc_ssl_name",
              "grpc_ssl_server_name", "gzip", "gzip_types", "gzip_comp_level", "gzip_min_length",
              "gzip_proxied", "gzip_disable", "gzip_http_version"} | INHERITED_ARRAYS
#: Blocks that can only hold entries of their own kind, which the converter does not migrate: an include there hides no
#: server, route or access rule. A route that uses a variable of a ``map``, ``geo`` or ``split_clients`` block is
#: refused or reported where it is used, with or without the include.
DATA_BLOCKS = frozenset({"events", "types", "map", "geo", "split_clients"})
#: Where the packages of Debian/Ubuntu (``modules-enabled``), RHEL/Fedora and Alpine (``modules``) keep the
#: ``load_module`` lines that their stock nginx.conf includes at the top level.
MODULE_INCLUDES = frozenset({"/etc/nginx/modules-enabled/*.conf", "modules-enabled/*.conf",
                             "/usr/share/nginx/modules/*.conf", "/etc/nginx/modules/*.conf"})
#: Limits for clients that NGINX can set lower than Ferrum: what Ferrum does with its default settings, and what to
#: set (ferrum-edge ``docs/configuration.md``).
CLIENT_LIMITS = {
    "client_header_timeout": ("waits 10 s for the request headers", "FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS"),
    "client_body_timeout": ("ends a stalled upload only after the route's backend_read_timeout_ms",
                            "backend_read_timeout_ms of the routes"),
    "send_timeout": ("waits 60 s for a client that stops reading", "FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS"),
    "large_client_header_buffers": ("accepts request header fields of 16 KiB each and 32 KiB in total",
                                    "FERRUM_MAX_SINGLE_HEADER_SIZE_BYTES, FERRUM_MAX_HEADER_SIZE_BYTES and "
                                    "FERRUM_MAX_URL_LENGTH_BYTES"),
    "http2_max_concurrent_streams": ("allows 1000 HTTP/2 streams per connection",
                                     "FERRUM_SERVER_HTTP2_MAX_CONCURRENT_STREAMS"),
}
#: NGINX's types map when no ``types`` block or ``include mime.types`` is configured (ngx_http_core_default_types).
NGINX_BUILTIN_TYPES = {"html": "text/html", "gif": "image/gif", "jpg": "image/jpeg"}
# Ferrum Edge verifies frontend client certificates with rustls' WebPkiClientVerifier (src/tls/mod.rs), and
# rustls-webpki builds paths with at most this many intermediate CAs (MAX_SUB_CA_COUNT, src/verify_cert.rs, 0.103.16
# in Ferrum Edge v1.6.0). There is no setting to lower it.
FERRUM_CLIENT_CHAIN_MAX_INTERMEDIATES = 6
#: NGINX's default proxy_/grpc_ connect, read and send timeouts (60s each).
NGINX_DEFAULT_TIMEOUT_MS = 60_000
#: proxy_next_upstream/grpc_next_upstream conditions NGINX accepts; the default is "error timeout".
NEXT_UPSTREAM_CONDITIONS = {"error", "timeout", "invalid_header", "http_500", "http_502", "http_503", "http_504",
                            "http_403", "http_404", "http_429", "non_idempotent", "off"}
#: Methods NGINX treats as idempotent for next-upstream status retries (all but POST, LOCK and PATCH), as far as
#: Ferrum's retryable_methods can name them.
NGINX_IDEMPOTENT_METHODS = ["GET", "HEAD", "OPTIONS", "PUT", "DELETE", "TRACE"]
#: NGINX's default client_max_body_size (1m).
NGINX_DEFAULT_BODY_SIZE = 1024 * 1024
#: Statuses that carry an ``add_header`` without ``always`` (ngx_http_headers_module).
ADD_HEADER_STATUSES = frozenset({200, 201, 204, 206, 301, 302, 303, 304, 307, 308})
#: Response headers that restrict what a client may do with the response, and the directives that make them do so
#: (none listed: any value). Without one the migrated route is less strict than the source.
RESTRICTING_RESPONSE_HEADERS: dict[str, frozenset[str]] = {
    **dict.fromkeys((
        "clear-site-data", "content-security-policy", "cross-origin-embedder-policy", "cross-origin-opener-policy",
        "cross-origin-resource-policy", "document-policy", "feature-policy", "permissions-policy", "referrer-policy",
        "strict-transport-security", "x-content-type-options", "x-frame-options",
        "x-permitted-cross-domain-policies", "x-xss-protection"), frozenset()),
    "cache-control": frozenset({"no-store", "private"}),
    "origin-agent-cluster": frozenset({"?1"}),
}
#: The value of such a header that no other value is stricter than (``Cache-Control``: the directive in its list).
STRICTEST_HEADER_VALUES = {"cache-control": "no-store", "referrer-policy": "no-referrer",
                           "x-content-type-options": "nosniff", "x-frame-options": "deny"}
#: Response headers that let another origin read a response, but not when a response has them twice (Fetch standard,
#: "CORS check").
SINGLE_PERMISSION_HEADERS = frozenset({"access-control-allow-credentials", "access-control-allow-origin"})
#: Response headers with one value in NGINX (ngx_http_headers_module): ``add_header`` replaces the value of the backend
#: or of an earlier line, and an empty value clears it.
CLEARED_BY_EMPTY_VALUE = frozenset({"etag", "last-modified"})
#: How many names one ``nginx-add-header`` entry lists.
MAX_LISTED_HEADERS = 10
HTTP_REF = "nginx http"
#: What the operator checks before giving the ``BARE_ADDRESSES_ASSERTION_FLAG`` statement
#: (shared by the error actions and the warning).
BARE_ADDRESSES_CHECK = (
    "every proxy in set_real_ip_from writes the client address as one bare IP address on every request: in a named "
    "real_ip_header the header holds that address alone (no list, no brackets around an IPv6 address, no leading "
    "zeros), and in X-Forwarded-For the proxy appends it as its own comma-separated entry (no port, no brackets, no "
    "leading zeros, no space-separated list)")
PROXY_PARAMS = [("Host", "$http_host"), ("X-Real-IP", "$remote_addr"),
                ("X-Forwarded-For", "$proxy_add_x_forwarded_for"), ("X-Forwarded-Proto", "$scheme")]


@dataclass
class _AddHeaders:
    """The ``add_header`` lines of one level. Every level below without lines of its own shares the object.

    ``migrated`` keeps what Ferrum can send of them, so that the lines are read and reported once and not for every
    location.
    """

    ref: str
    lines: list[list[str]] = field(default_factory=list)
    migrated: dict[tuple, AnswerHeaders] = field(default_factory=dict)
    #: Headers of the backend's responses that are set or cleared without ``always``, and those whose new value may
    #: replace a stricter one.
    widened: tuple[str, ...] = ()
    replacing: tuple[str, ...] = ()
    #: Headers of the backend's responses that no client gets, or can use, because of these lines.
    removed: tuple[str, ...] = ()

    def on_backend_responses(self) -> AnswerHeaders:
        if () not in self.migrated:
            lines = _effective_lines(self.lines)
            added = self.migrated[()] = _fixed_add_headers(self.ref, lines)
            cleared = {line[0].lower() for line in lines if line[1:2] == [""]} & CLEARED_BY_EMPTY_VALUE
            self.widened = tuple(line[0].lower() for line in lines if len(line) > 1 and "always" not in line[2:]
                                 and line[0].lower() in (added.headers if line[1] else cleared))
            self.replacing = tuple(name for name, value in added.headers.items() if _may_replace_stricter(name, value))
            self.removed = tuple(sorted(_repeated_permissions(self.lines) | cleared))
        return self.migrated[()]

    def on_answer(self, status: int, *, redirect: bool = False) -> AnswerHeaders:
        """For an answer of the gateway itself. ``redirect``: it already has a ``Location`` header."""
        key = (status in ADD_HEADER_STATUSES, redirect)
        if key not in self.migrated:
            lines = _effective_lines([line for line in self.lines if key[0] or "always" in line[2:]])
            self.migrated[key] = _fixed_add_headers(self.ref, lines, local=True,
                                                    present=("location",) if redirect else ())
        return self.migrated[key]


@dataclass
class _Scope:
    arrays: dict[str, list[list[str]]] = field(default_factory=dict)
    add_headers: _AddHeaders = field(default_factory=lambda: _AddHeaders(HTTP_REF))
    #: The effective ``limit_rate`` (None: unlimited) and the block that sets it.
    limit_rate_ref: str | None = None
    body_size: int | None = None
    timeouts: dict[str, int] = field(default_factory=dict)
    next_upstream: dict[str, list[str]] = field(default_factory=dict)
    next_upstream_tries: dict[str, int] = field(default_factory=dict)
    next_upstream_timeout: dict[str, int] = field(default_factory=dict)
    request_buffering_off: bool = False
    limit_req_status: str | None = None
    #: What the effective ``proxy_redirect`` directives do: "off", "default" or "rules".
    proxy_redirect: str = "default"
    #: The effective limits of CLIENT_LIMITS that Ferrum's defaults do not enforce (client_body_timeout: its value).
    client_limits: dict[str, int] = field(default_factory=dict)
    auth_basic: str | None = None
    auth_basic_file: str | None = None
    default_type: str = "text/plain"
    types_map: dict[str, str] = field(default_factory=lambda: dict(NGINX_BUILTIN_TYPES))
    types_unread: bool = False
    proxy_ssl: dict[str, str] = field(default_factory=dict)
    grpc_ssl: dict[str, str] = field(default_factory=dict)
    gzip: str | None = None
    gzip_types: list[str] | None = None
    gzip_min_length: int | None = None
    gzip_comp_level: int | None = None
    gzip_proxied: list[str] | None = None
    gzip_disable: list[str] = field(default_factory=list)
    gzip_http_version: str | None = None
    #: ngx_http_realip_module, merged like NGINX: ``set_real_ip_from`` is an array replaced by the innermost level
    #: that declares it (``None``: no trusted proxies, the client address is never replaced), ``real_ip_header``
    #: and ``real_ip_recursive`` are inherited until a level sets them.
    real_ip_from: tuple[str, ...] | None = None
    real_ip_header: str | None = None
    real_ip_recursive: bool = False
    #: The ordinary header name NGINX keeps in the merged configuration (``real_ip_header`` naming anything but
    #: ``X-Real-IP``, ``X-Forwarded-For`` or ``proxy_protocol``). Inherited on its own, so an explicit empty
    #: ``real_ip_header ""`` reads the nearest such name set above it.
    real_ip_custom_header: str | None = None
    #: For a location: how its server resolves the client address. NGINX runs realip first in the post-read phase
    #: with the server's configuration and, when that replaced the address, skips the location's.
    real_ip_post_read: tuple | None = None
    problems: list[str] = field(default_factory=list)


class _Nginx:
    def __init__(self, text: str, ctx: SourceContext) -> None:
        self.text = text
        self.ctx = ctx
        self.report = ctx.report
        self.plan = Plan(platform=PLATFORM, hosts_first=True)
        self.upstream_blocks: dict[str, Directive] = {}
        self.post_connect_retry_routes: list[RouteSpec] = []
        #: Routes that got a Ferrum retry block (reported once: Ferrum buffers their request bodies).
        self.retry_routes: list[RouteSpec] = []
        #: Directives of SAFE_IGNORED in the input, named in one report entry.
        self.skipped_directives: set[str] = set()
        #: Keys of the upstreams that hold an include, so that their routes are refused.
        self.refused_upstreams: set[str] = set()
        #: Routes under a limit of CLIENT_LIMITS that is stricter than Ferrum's.
        self.client_limit_routes: list[tuple[RouteSpec, dict[str, int]]] = []
        #: Routes to an upstream block that carry NGINX's default 60s connect timeout, with the directive that sets it.
        self.default_connect_routes: list[tuple[RouteSpec, str]] = []
        #: Upstream key -> report ref, for multi-server upstreams relying on NGINX's implicit max_fails/fail_timeout.
        self.implicit_passive_health: dict[str, str] = {}
        self.zones: dict[str, dict] = {}
        self.body_sizes: list[tuple[RouteSpec, int]] = []
        #: Routes under a migrated client_max_body_size, for the nginx-body-size-streaming caveat.
        self.limited_body_routes: list[RouteSpec] = []
        #: Proxied routes with the headers whose value from the backend Ferrum replaces with one that may be less
        #: strict, and with the ``Access-Control-Allow-*`` headers that Ferrum also sends with error answers.
        self.replaced_headers: list[tuple[RouteSpec, list[str]]] = []
        self.widened_permissions: list[tuple[RouteSpec, list[str]]] = []
        self.catch_all_routes: dict[int, list[RouteSpec]] = {}
        #: The main listeners ("http", "https") whose default server a server is.
        self.default_servers: dict[int, set[str]] = {}
        self.dropped_tls_servers: set[int] = set()
        self.redirect_servers: list[tuple[str, dict, dict, list[RouteSpec]]] = []
        self.listener_server_counts: dict[tuple[int, bool], int] = {}
        self.all_path_unrepresentable: dict[str, list[tuple[str, str]]] = {}
        self.collapsed_bind_protocols: dict[str, list[str]] = {}
        self.owned_hosts_by_proto: dict[str, HostOwnershipIndex] = {
            "http": HostOwnershipIndex(),
            "https": HostOwnershipIndex(),
        }
        self.first_host_owner: dict[tuple[str, tuple, str], tuple[int, str, bool]] = {}
        self.reserved_socket_hosts: dict[tuple[str, tuple, str], tuple[int, str, bool]] = {}
        self.accepted_hosts_by_socket: dict[tuple[int, int, bool], list[str]] = {}
        self.https_routes_by_server: dict[int, list[RouteSpec]] = {}
        self.https_server_coverage: dict[int, tuple[bool, tuple[str, ...]]] = {}
        self.https_scope_hosts_by_server: dict[int, list[str]] = {}
        #: The ``add_header`` lines that apply to a server's own answers.
        self.server_add_headers: dict[int, _AddHeaders] = {}
        self.effective_bind_family: str = "v4"
        self.effective_listener_keys: set[tuple[int, bool]] = set()
        #: Routes whose migrated plugins act on the client address (ip_restriction, limit_by ip), with the scope's
        #: client-address resolution (see :meth:`_resolve_client_ip`).
        self.ip_controlled: list[tuple[RouteSpec, tuple]] = []
        #: server/location blocks that set ngx_http_realip_module directives.
        self.real_ip_scope_refs: list[str] = []
        self.listener_proxy_protocol = False
        self.ip_controlled_ids: set[int] = set()
        self.resolution_cache: dict[tuple, tuple] = {}
        self.header_names_relaxed = False
        #: Whether every server passes request headers with an underscore in their name on, as Ferrum does.
        self.underscore_names_kept = False
        self.underscore_names_reported = False
        #: Whether the operator's statement (``BARE_ADDRESSES_ASSERTION_FLAG``) lifted an error.
        self.bare_addresses_relied = False

    # --------------------------------------------------------- scope merge

    def apply(self, parent: _Scope, directives: list[Directive], ref: str) -> _Scope:
        child = _Scope(arrays=dict(parent.arrays), add_headers=parent.add_headers,
                       limit_rate_ref=parent.limit_rate_ref, body_size=parent.body_size, timeouts=dict(parent.timeouts),
                       next_upstream=dict(parent.next_upstream),
                       next_upstream_tries=dict(parent.next_upstream_tries),
                       next_upstream_timeout=dict(parent.next_upstream_timeout),
                       request_buffering_off=parent.request_buffering_off,
                       limit_req_status=parent.limit_req_status, proxy_redirect=parent.proxy_redirect,
                       client_limits=dict(parent.client_limits),
                       auth_basic=parent.auth_basic, auth_basic_file=parent.auth_basic_file,
                       default_type=parent.default_type, types_map=parent.types_map,
                       types_unread=parent.types_unread,
                       proxy_ssl=dict(parent.proxy_ssl), grpc_ssl=dict(parent.grpc_ssl),
                       gzip=parent.gzip,
                       gzip_types=list(parent.gzip_types) if parent.gzip_types is not None else None,
                       gzip_min_length=parent.gzip_min_length, gzip_comp_level=parent.gzip_comp_level,
                       gzip_proxied=list(parent.gzip_proxied) if parent.gzip_proxied is not None else None,
                       gzip_disable=list(parent.gzip_disable),
                       gzip_http_version=parent.gzip_http_version,
                       real_ip_from=parent.real_ip_from, real_ip_header=parent.real_ip_header,
                       real_ip_recursive=parent.real_ip_recursive,
                       real_ip_custom_header=parent.real_ip_custom_header,
                       problems=list(parent.problems))
        level: dict[str, list[list[str]]] = {}
        # A level with `types` blocks (an included mime.types is one) replaces the inherited types map; several
        # blocks in one level add up. mime.types itself is never read.
        level_types: dict[str, str] | None = None
        level_types_unread = False
        real_ip_from: list[str] = []
        level_header: str | None = None
        level_custom: str | None = None
        level_next_upstream: dict[str, list[str]] = {}
        for directive in directives:
            name, args = directive.name, directive.args
            if name in ("set_real_ip_from", "real_ip_header", "real_ip_recursive"):
                if name == "set_real_ip_from" and args:
                    real_ip_from.append(args[0])
                elif name == "real_ip_header" and args:
                    level_header = args[0]
                    if args[0] not in ("X-Real-IP", "X-Forwarded-For", "proxy_protocol"):  # NGINX: case-sensitive
                        level_custom = args[0]
                elif name == "real_ip_recursive" and args:
                    child.real_ip_recursive = args[0].lower() == "on"
                if ref != HTTP_REF:
                    self.real_ip_scope_refs.append(ref)
                continue
            if name in ("allow", "deny"):
                # ngx_http_access_module keeps allow and deny in ONE ordered array.
                level.setdefault("access", []).append([name] + list(args))
            elif name in INHERITED_ARRAYS:
                level.setdefault(name, []).append(args)
            elif name == "include":
                target = args[0] if args else ""
                base = target.rsplit("/", 1)[-1]
                if base == "mime.types":
                    level_types = level_types if level_types is not None else {}
                    level_types_unread = True
                    continue
                if base == "proxy_params":
                    level.setdefault("proxy_set_header", []).extend([[k, v] for k, v in PROXY_PARAMS])
                    self.report.warning("nginx-proxy-params", ref, "include proxy_params was assumed to contain the "
                                        "Debian/Ubuntu defaults (Host $http_host and X-Forwarded-*); it was not read.")
                    continue
                child.problems.append("an include directive was not followed (input is limited to one file)")
            elif name == "client_max_body_size" and args:
                size = util.parse_nginx_size(args[0])
                if size is None:
                    child.problems.append("client_max_body_size is not a valid size")
                else:
                    child.body_size = size
            elif name in ("proxy_connect_timeout", "grpc_connect_timeout", "proxy_read_timeout", "grpc_read_timeout",
                          "proxy_send_timeout", "grpc_send_timeout"):
                value = util.parse_nginx_time_ms(args[0], allow_ms=True) if len(args) == 1 else None
                if value is not None:
                    child.timeouts[name.replace("_timeout", "")] = value
                else:
                    self.report.warning("nginx-timeout", ref,
                                        f"{safe_label(name, 40)} has an invalid or oversized duration and was ignored.")
            elif name == "default_type" and len(args) == 1:
                # Any string is accepted, as in NGINX; it is checked where a return response uses it.
                child.default_type = args[0]
            elif name == "types":
                level_types = level_types if level_types is not None else {}
                for entry in directive.block or []:
                    if entry.name == "include":
                        level_types_unread = True  # an included types file is not read
                        continue
                    for extension in entry.args:
                        level_types[extension.lower()] = entry.name
            elif name == "auth_basic" and args:
                child.auth_basic = args[0]
            elif name == "auth_basic_user_file" and args:
                child.auth_basic_file = args[0]
            elif name in ("proxy_next_upstream", "grpc_next_upstream"):
                # NGINX parses these flags case-insensitively (ngx_conf_set_bitmask_slot).
                conditions = [arg.lower() for arg in args]
                if not conditions or any(c not in NEXT_UPSTREAM_CONDITIONS for c in conditions):
                    self.report.warning("nginx-next-upstream", ref, f"{safe_label(name, 40)} has no or unknown "
                                        "conditions and was ignored.")
                else:
                    # Repeated directives in one context add their flags together (bitmask slot); a level that sets
                    # the directive replaces the inherited conditions.
                    level_next_upstream.setdefault(name.split("_", 1)[0], []).extend(conditions)
            elif name in ("proxy_next_upstream_timeout", "grpc_next_upstream_timeout"):
                limit = util.parse_nginx_time_ms(args[0], allow_ms=True) if len(args) == 1 else None
                if limit is None:
                    self.report.warning("nginx-next-upstream", ref, f"{safe_label(name, 40)} has an invalid "
                                        "duration and was ignored.")
                else:
                    child.next_upstream_timeout[name.split("_", 1)[0]] = limit
            elif name == "proxy_request_buffering":
                if len(args) == 1 and args[0].lower() in ("on", "off"):
                    child.request_buffering_off = args[0].lower() == "off"
            elif name == "limit_req_status" and args:
                child.limit_req_status = args[0]
            elif name in ("proxy_next_upstream_tries", "grpc_next_upstream_tries"):
                tries = util.as_int(args[0]) if len(args) == 1 else None
                if tries is None or tries < 0:
                    self.report.warning("nginx-next-upstream", ref, f"{safe_label(name, 40)} is not a non-negative "
                                        "number and was ignored.")
                else:
                    child.next_upstream_tries[name.split("_", 1)[0]] = tries
            elif name.startswith("proxy_ssl_") and name in STRUCTURAL and args:
                child.proxy_ssl[name.split("_", 2)[2]] = args[0]
            elif name.startswith("grpc_ssl_") and name in STRUCTURAL and args:
                child.grpc_ssl[name.split("_", 2)[2]] = args[0]
            elif name == "gzip" and args:
                if args[0] in ("on", "off"):
                    child.gzip = args[0]
            elif name == "gzip_comp_level" and args:
                gzip_level = util.as_int(args[0])
                if gzip_level is not None and 1 <= gzip_level <= 9:
                    child.gzip_comp_level = gzip_level
            elif name == "gzip_min_length":
                length = util.parse_nginx_size(args[0]) if args else None
                child.gzip_min_length = length if (length is not None and length >= 0) else -1
            elif name == "gzip_types" and args:
                child.gzip_types = list(args)
            elif name == "gzip_proxied" and args:
                child.gzip_proxied = list(args)
            elif name == "gzip_disable" and args:
                child.gzip_disable = list(args)
            elif name == "gzip_http_version" and args:
                child.gzip_http_version = args[0]
            elif name == "satisfy" and args and args[0] == "any":
                child.problems.append("satisfy any (OR of access and auth) has no Ferrum equivalent")
            elif name == "merge_slashes":
                if not args or args[0].lower() != "on":
                    self.report.warning("nginx-merge-slashes", ref,
                                        "merge_slashes off is not migrated: Ferrum Edge rejects consecutive slashes "
                                        "(//) regardless of NGINX's merge_slashes setting, with HTTP 400 or, for a "
                                        "gRPC request, INVALID_ARGUMENT; review routes that rely on raw consecutive "
                                        "slashes.")
            elif name == "limit_rate":
                child.limit_rate_ref = None if args and util.parse_nginx_size(args[0]) == 0 else ref
            elif name in STRUCTURAL or name in SAFE_IGNORED or name in DEFINITIONS:
                self.skipped_directives.update({name} & SAFE_IGNORED)
                if name in CLIENT_LIMITS:
                    child.client_limits.pop(name, None)
                    limit = _stricter_client_limit(name, args)
                    if limit is not None:
                        child.client_limits[name] = limit
            elif name in COSMETIC_IGNORED:
                self.report.warning("nginx-directive-omitted", ref,
                                    f"{safe_label(name, 40)} is not migrated (cosmetic or caching behavior).")
            else:
                child.problems.append(f"directive {safe_label(name, 40)} is not supported")
        for name, entries in level.items():
            child.arrays[name] = entries
        if "proxy_redirect" in level:
            rules = {entry[0] if entry else "" for entry in level["proxy_redirect"]}
            child.proxy_redirect = "off" if "off" in rules else "default" if rules == {"default"} else "rules"
        if "add_header" in level:
            child.add_headers = _AddHeaders(ref, level["add_header"])
        if level_types is not None:
            child.types_map, child.types_unread = level_types, level_types_unread
        if real_ip_from:
            child.real_ip_from = tuple(real_ip_from)
        if level_custom:
            child.real_ip_custom_header = level_custom
        if level_header is not None:
            # An empty name keeps the header name merged from the levels above (ngx_http_realip_merge_loc_conf), if any.
            child.real_ip_header = level_header or child.real_ip_custom_header or ""
        child.next_upstream.update(level_next_upstream)
        return child

    # ----------------------------------------------------------------- run

    def _report_includes(self, directives: list[Directive], context: str, assumed: list[int]) -> None:
        """Report every ``include`` below ``context``: a block name, ``main`` for the top level of nginx.conf, or
        ``file`` for that of a file without an ``http`` block. Such a file is usually one for ``conf.d``, which is read
        in the ``http`` block, but it can also be a part of nginx.conf itself.

        What an unread file configures is unknown: whole servers, or an access rule. So each such include is an error,
        whether or not a route in this file is affected. The exceptions, whose lines are added to ``assumed``, are
        files that by their well-known name or their place cannot hold anything that is migrated; ``apply`` reports
        ``proxy_params``. An entry names a line, so includes on one line of a block share one. Nothing in a ``stream``
        or ``mail`` block is migrated, which is an error of its own, so an include there has no entry.
        """
        for directive in directives:
            if directive.name == "include":
                target = directive.args[0] if directive.args else ""
                base = target.rsplit("/", 1)[-1]
                in_http = context in ("file", "http", "server", "location")
                if in_http and base == "proxy_params":
                    continue
                if context in DATA_BLOCKS or (in_http and base == "mime.types") \
                        or (context in ("main", "file") and target in MODULE_INCLUDES):
                    assumed.append(directive.line)
                    continue
                where = "at the top level" if context in ("main", "file") else f"in the {safe_label(context, 40)} block"
                self.report.error("nginx-include-not-followed", f"nginx include (line {directive.line})",
                                  f"The include {where} was not followed, because the input is one file. Nothing that "
                                  "the included files configure is in the output, for example servers, routes or "
                                  "access rules.",
                                  "Put the content of the files in place of the include line in a copy of the input "
                                  "and convert again.")
            elif directive.block and directive.name not in ("stream", "mail"):
                self._report_includes(directive.block, directive.name, assumed)

    def run(self) -> Plan:
        top = parse(self.text, self.ctx.limits)
        self.own_variables = _own_variables(top)
        if self.own_variables:
            _mark_own_variables(top, self.own_variables)
        http_blocks = [d for d in top if d.name == "http"]
        if len(http_blocks) > 1:
            raise InputError("more than one http block")
        for directive in top:
            if directive.name in ("stream", "mail"):
                self.report.error("nginx-context-unsupported", f"nginx {directive.name} (line {directive.line})",
                                  "TCP/UDP stream and mail proxying are not migrated.")
            elif http_blocks and directive.block is not None and directive.name not in ("http", "events"):
                self.report.error("nginx-context-unsupported",
                                  f"nginx {safe_label(directive.name, 40)} (line {directive.line})",
                                  "Only the content of the http block is migrated; this block is outside it.",
                                  "Move the block into the http block in a copy of the input if it belongs there, and "
                                  "convert again.")
        assumed_includes: list[int] = []
        self._report_includes(top, "main" if http_blocks else "file", assumed_includes)
        if assumed_includes:
            self.report.info("nginx-include-assumed", HTTP_REF,
                             "These includes were not followed, and lose nothing that would be migrated: they name "
                             "mime.types or the module directory, which were taken to hold only types and "
                             "load_module lines, or are in a block whose entries are not migrated (events, types, "
                             f"map, geo, split_clients). Line(s) {', '.join(map(str, sorted(assumed_includes)))}.",
                             "If you added other directives to mime.types or to the module directory, put them in a "
                             "copy of the input.")
        if http_blocks:
            http = http_blocks[0].block or []
        else:
            if any(d.name == "location" for d in top):
                raise InputError("location blocks must be inside a server block")
            # The module directory holds no directives of the http context (see _report_includes).
            http = [d for d in top if d.name != "include" or MODULE_INCLUDES.isdisjoint(d.args[:1])]
        self.skipped_directives.update({directive.name for directive in top} & SAFE_IGNORED)
        self.http_directives = http
        self.http_legacy_ssl = False
        self.http_has_ssl_conf_cmd = False
        self.http_http3_enabled = True
        for directive in http:
            if directive.name == "ssl" and directive.args:
                val = directive.args[0].lower()
                if val == "on":
                    self.http_legacy_ssl = True
                elif val == "off":
                    self.http_legacy_ssl = False
            elif directive.name == "http3" and directive.args:
                val = directive.args[0].lower()
                if val == "on":
                    self.http_http3_enabled = True
                elif val == "off":
                    self.http_http3_enabled = False
            elif directive.name == "ssl_conf_command":
                self.http_has_ssl_conf_cmd = True
        # NGINX drops request headers whose names hold anything but letters, digits and hyphens unless a block
        # relaxes that (ignore_invalid_headers off, underscores_in_headers on): see _never_matching_header.
        self.header_names_relaxed = _relaxes_header_names(http)
        self.underscore_names_kept = _keeps_underscore_names(http)
        self.http_scope = self.apply(_Scope(), [d for d in http if d.name not in ("server",)], HTTP_REF)
        servers = []
        for directive in http:
            if directive.name == "upstream" and directive.args and directive.block is not None:
                # NGINX looks upstream groups up by ASCII case-insensitive name (ngx_http_upstream_add compares
                # with ngx_strncasecmp) and refuses to start on a second group whose name differs only in case.
                upstream_name = _ascii_lower(directive.args[0])
                if upstream_name in self.upstream_blocks:
                    raise InputError(f"duplicate upstream block name at line {directive.line} (NGINX compares "
                                     "upstream names case-insensitively and rejects duplicates)")
                self.upstream_blocks[upstream_name] = directive
            elif directive.name == "limit_req_zone":
                self._zone(directive)
            elif directive.name == "server" and directive.block is not None:
                servers.append(directive)
        infos = [self._server_info(server, index) for index, server in enumerate(servers)]
        self._merge_shared_tls_sockets(infos)
        self.infos = infos
        self._elect_ports(infos)
        self._precompute_accepted_socket_hosts(infos)
        for info in infos:
            self._translate_server(info)
        self._emit_all_path_unrepresentable_markers()
        if self.http_has_ssl_conf_cmd and not any(
                listen["ssl"] for info in infos for listen in info["listens"] if not listen.get("invalid")):
            self.report.warning("nginx-ssl-conf-command", "nginx http",
                                "ssl_conf_command is not migrated (no TLS server uses it in this input).")
        self._apply_ssl_reject_handshake(infos)
        # After the refusals that drop routes outright, before the passes that read refusals (HTTPS redirects,
        # conflicting defaults).
        self._resolve_client_ip()
        if self.ctx.nginx_bare_addresses_asserted and not self.bare_addresses_relied:
            self.report.info("nginx-real-ip-asserted", HTTP_REF,
                             f"{BARE_ADDRESSES_ASSERTION_FLAG} was given, but no migrated route depended on the form "
                             "of the addresses the trusted proxies write; it changed nothing.")
        self._resolve_https_redirects()
        self._refuse_conflicting_defaults()
        self._finalize_http3_suggestion(infos)
        if self.skipped_directives:
            self.report.info("nginx-directives-skipped", HTTP_REF,
                             "Directives for processes, connections, client timeouts, buffers, logging, TLS "
                             "performance and the like are skipped, and Ferrum's own settings apply: "
                             f"{', '.join(sorted(self.skipped_directives))}.",
                             "If clients depend on one of them, for example a client timeout, set the matching Ferrum "
                             "setting.")
        # Each route records the main listeners its server was served on (RouteSpec.protocols). The emitter keeps a
        # plaintext-only server's routes off Ferrum's HTTPS listener (and vice versa) for every host name.
        check_route_budget(len(self.plan.routes), self.ctx.limits)
        self._finish_body_sizes()
        self._note_default_scopes()
        # Counted once the emitter has applied its own refusals (extra listeners, route conflicts).
        self.plan.final_route_reports.append(self._report_final_routes)
        return self.plan

    def _report_final_routes(self) -> None:
        """Per-conversion caveats on limits, retries and passive health, for the routes that reach the output."""
        self._report_body_size_streaming()
        self._report_client_limits()
        self._report_response_headers()
        self._finish_passive_health_defaults()
        live_retry_routes = [route for route in self.retry_routes if _live(route)]
        if live_retry_routes:
            self.report.warning("nginx-next-upstream-buffering", "nginx proxy_next_upstream",
                                retry_buffering_message("NGINX", len(live_retry_routes)),
                                "Remove retry from upload routes in the generated config, or set "
                                "proxy_next_upstream off (or proxy_request_buffering off) for those locations in the "
                                "source, or raise FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES and the route's "
                                "backend_read_timeout_ms.")
        post_connect = sum(1 for route in self.post_connect_retry_routes if _live(route))
        if post_connect:
            self.report.warning("nginx-next-upstream-post-connect", "nginx proxy_next_upstream",
                                f"{post_connect} route(s) pass a failed request to the next "
                                "server (proxy_next_upstream error/timeout). Ferrum's retry_on_connect_failure only "
                                "retries failures before the request reached the backend; NGINX also passes an "
                                "idempotent request on after a connection reset or a response-header timeout, which "
                                "fail in Ferrum (502/504) instead.",
                                "Add http_502/http_504 to retryable_status_codes in Ferrum only if the backends may "
                                "receive such requests twice.")

    def _report_response_headers(self) -> None:
        """Report where one ``add_header`` value for every response makes a response less strict than NGINX's."""
        replaced, widened = (
            _listed_names(name for route, names in entries if _live(route) for name in names)
            for entries in (self.replaced_headers, self.widened_permissions))
        if replaced:
            self.report.error("nginx-add-header-replaced", "nginx add_header",
                              f"Ferrum replaces the backend's value of {replaced}. NGINX sends the add_header value "
                              "next to it, so a response can be less strict than from NGINX if the backend sends the "
                              "header too.",
                              "If the backend does not send the header, or its value may be replaced, add "
                              "proxy_hide_header (grpc_hide_header for grpc_pass) with its name in a copy of the input "
                              "and convert again. To keep the backend's value, remove the add_header line instead.")
        if widened:
            self.report.error("nginx-add-header-always", "nginx add_header",
                              f"Ferrum sends {widened} with every response. Without always, NGINX does not send such "
                              "a header with error answers, so other origins can now read these.",
                              "Add always to these add_header lines in a copy of the input and convert again if other "
                              "origins may read error answers.")

    def _client_ip_key(self, scope: _Scope) -> tuple:
        """How NGINX resolves the client address in ``scope``: ``(sources, header, recursive, two_pass)``, sources
        ``None`` when the address is never replaced. ``two_pass`` marks a location whose own realip configuration
        differs from its server's: NGINX applies the server's first and the location's only when that did not
        replace the address, which one Ferrum setting cannot reproduce."""
        if scope.real_ip_from is None:
            own: tuple = (None, None, False)
        else:
            # An explicit empty real_ip_header was resolved by apply() to the name merged from above, or stays empty
            # (matching no header); only an unset one is X-Real-IP.
            header = scope.real_ip_header if scope.real_ip_header is not None else "X-Real-IP"
            post_read = scope.real_ip_post_read
            if self._never_matching_header(header):
                if post_read is not None and post_read[0] is not None:
                    # This location's own configuration never replaces the address, so its server's, which NGINX
                    # applies first, alone decides.
                    return tuple(post_read[:3]) + (False,)
                own = (None, None, False)
            else:
                own = (scope.real_ip_from, header, scope.real_ip_recursive)
        post_read = scope.real_ip_post_read
        two_pass = (post_read is not None and post_read[0] is not None
                    and self._same_resolution(post_read[:3]) != self._same_resolution(own))
        return own + (two_pass,)

    def _never_matching_header(self, header: str) -> bool:
        """Whether NGINX never finds ``real_ip_header`` in a request, so it never replaces the client address.

        An explicit empty name matches no header. Under NGINX's defaults (``ignore_invalid_headers on``,
        ``underscores_in_headers off``) request headers whose names hold anything but letters, digits and hyphens are
        dropped before any module reads them, so such a name never matches either; the controls then evaluate the
        connection's address, which Ferrum reproduces without trusted proxies. When the input relaxes those defaults
        anywhere, the name is left to ``_real_ip`` (not translated). NGINX recognizes ``proxy_protocol`` only in
        that spelling; another letter case is an ordinary header name with an underscore.
        """
        if header == "proxy_protocol" or header.lower() == "x-forwarded-for":
            return False
        if header and (self.header_names_relaxed or re.fullmatch(r"[A-Za-z0-9-]+", header)):
            return False
        self.report.warning("nginx-real-ip-source", HTTP_REF,
                            "real_ip_header names no header NGINX reads (an empty name, or one with characters other "
                            "than letters, digits and hyphens, which NGINX drops from requests by default: "
                            "ignore_invalid_headers, underscores_in_headers), so NGINX never replaces the client "
                            "address there. The migrated controls evaluate the connection's address, as NGINX does, "
                            "and no trusted proxies are configured for it.",
                            "If the proxies were meant to report the client address, correct real_ip_header in the "
                            "source and convert again.")
        return True

    def _same_resolution(self, key: tuple) -> tuple:
        """``key`` for comparison: the trusted sources as a set of networks (``192.0.2.1`` is ``192.0.2.1/32``), the
        header name case-insensitively (except NGINX's case-sensitive special names). Cached: many routes share one
        inherited configuration."""
        cached = self.resolution_cache.get(key)
        if cached is not None:
            return cached
        sources, header, recursive = key[:3]

        def network(value: str) -> str:
            try:
                return str(ipaddress.ip_network(value, strict=False))
            except ValueError:
                return value

        normalized = tuple(sorted({network(value) for value in sources})) if sources is not None else None
        # NGINX recognizes exactly "X-Forwarded-For" and "proxy_protocol" (case-sensitive); other spellings name an
        # ordinary header, so they stay distinct. Other header names compare case-insensitively.
        if header and header.lower() != "x-forwarded-for" and header != "proxy_protocol":
            header = header.lower()
        result = (normalized, header, recursive) + tuple(key[3:])
        self.resolution_cache[key] = result
        return result

    def _ip_control(self, route: RouteSpec, scope: _Scope) -> None:
        """Record that ``route`` carries a plugin acting on the client address (ip_restriction, limit_by ip)."""
        if id(route) not in self.ip_controlled_ids:
            self.ip_controlled_ids.add(id(route))
            self.ip_controlled.append((route, self._client_ip_key(scope)))

    def _resolve_client_ip(self) -> None:
        """Carry NGINX client-address resolution (ngx_http_realip_module) over to the routes that depend on it.

        NGINX replaces the client address with the one a ``set_real_ip_from`` proxy reports before its access
        (``allow``/``deny``) and ``limit_req`` phases. Ferrum's ``ip_restriction`` and IP rate limits use the socket
        peer unless ``FERRUM_TRUSTED_PROXIES`` is set, and that setting is global. So when the migrated routes with
        client-IP based plugins all resolve the address the same way, and Ferrum can reproduce it for their controls,
        the settings are written as active settings. Otherwise those routes would evaluate the proxy's address
        instead of the client's (an allow-list admitting everyone behind an internal load balancer, a deny-list never
        matching): the routes behind trusted proxies are refused. server/location scoped directives are always
        reported.
        """
        settings = self.plan.settings
        self.listener_proxy_protocol = settings.proxy_protocol  # from `listen ... proxy_protocol` only
        for ref in self.real_ip_scope_refs:
            self.report.warning("nginx-real-ip-scope", ref,
                                "set_real_ip_from/real_ip_header in a server or location block applies only there in "
                                "NGINX; Ferrum resolves the client address with one global setting "
                                "(FERRUM_TRUSTED_PROXIES).")
        # Routes the emitter drops anyway (extra plaintext listeners, skipped routes) do not take part.
        controlled = [(route, key) for route, key in self.ip_controlled
                      if not route.refusals and not route.skip and route.listen_port is None]
        behind = [(route, key) for route, key in controlled if key[0] is not None]
        if not behind:
            # Nothing migrated depends on the resolved address: only suggest the http-level settings.
            key = self._client_ip_key(self.http_scope)
            if key[0] is not None:
                self._client_ip_settings(key)
                if settings.trusted_proxies or settings.real_ip_header:
                    self.report.warning("nginx-real-ip", HTTP_REF,
                                        "Client-IP resolution behind trusted proxies is only suggested in ferrum.conf, "
                                        "and not in a cp profile (no migrated route has a client-IP based plugin); "
                                        "Ferrum uses the socket peer until FERRUM_TRUSTED_PROXIES is set.")
            return
        keys = {self._same_resolution(key) for _, key in controlled}
        action = ("Configure FERRUM_TRUSTED_PROXIES (and FERRUM_REAL_IP_HEADER) for this traffic, then recreate the "
                  "route's ip_restriction or rate_limiting manually.")
        keep_proxy_protocol = False
        behind_keys = {self._same_resolution(key) for _, key in behind}
        if all(key[1] == "proxy_protocol" for _, key in behind):
            # Also when other routes use the socket peer: the routes behind the PROXY header are refused either way.
            # The source's addresses stay as the commented suggestion when all of these routes share them.
            if len(behind_keys) == 1 and not behind[0][1][3]:
                self._client_ip_settings(behind[0][1])
                keep_proxy_protocol = True
            reason = ("the client address comes from the PROXY protocol header, and the converter does not enable "
                      "Ferrum's frontend PROXY protocol")
            listed = ("; ferrum.conf lists the source's values as comments, except in a cp profile"
                      if keep_proxy_protocol else "")
            action = ("Enable Ferrum's frontend PROXY protocol for the listeners that receive it "
                      "(FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP / _HTTPS, with the load balancers in "
                      f"FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS{listed}), check that the route's controls then "
                      "see the client address, and recreate the route's ip_restriction or rate_limiting manually.")
        elif len(keys) == 1:
            if not self._client_ip_settings(behind[0][1]):
                reason = ("the source's set_real_ip_from/real_ip_header cannot be reproduced by Ferrum's client-IP "
                          "settings")
            elif (behind[0][1][1] or "").lower() == "x-forwarded-for" and _spans_a_family(
                    [_ferrum_network(entry) for entry in settings.trusted_proxies]):
                reason = ("set_real_ip_from trusts every address, so NGINX takes the leftmost X-Forwarded-For "
                          "address (chosen by the client) whereas Ferrum keeps the connecting proxy's address")
            else:
                if (behind[0][1][1] or "").lower() == "x-forwarded-for":
                    behind = self._forwarded_for_controls(behind)
                elif settings.real_ip_header:
                    self._named_header_controls(behind)
                if not behind:
                    return  # every route behind the proxies was refused: the settings stay suggestions
                settings.client_ip_required = True
                required = ("FERRUM_TRUSTED_PROXIES and FERRUM_REAL_IP_HEADER: active settings in a file, database or "
                            "dp profile; in a cp profile FERRUM_REAL_IP_HEADER is active (every CP and DP must agree "
                            "on it) and FERRUM_TRUSTED_PROXIES is listed for the data planes. They are"
                            if settings.real_ip_header else
                            "FERRUM_TRUSTED_PROXIES: an active setting in a file, database or dp profile, and listed "
                            "for the data planes in a cp profile. It is")
                self.report.warning("nginx-real-ip", HTTP_REF,
                                    "Migrated ip_restriction or IP rate limits depend on the client address reported "
                                    f"by trusted proxies, so the profile requires {required} global in Ferrum: every "
                                    "route resolves the client address from these proxies.")
                return
        else:
            reason = ("routes with client-IP based controls resolve the client address differently in the source "
                      "(set_real_ip_from/real_ip_header per server or location), whereas Ferrum has one global setting")
        if not keep_proxy_protocol:
            self._clear_client_ip_settings()
        for route, _ in behind:
            route.refuse("a client-IP based control (allow/deny or a per-IP limit_req) depends on set_real_ip_from, "
                         "which cannot be reproduced")
            self.report.error("nginx-real-ip-ip-controls", route.ref,
                              f"NGINX evaluates this route's allow/deny or per-IP limit_req against the client address "
                              f"reported by trusted proxies, but {reason}. Migrated as is, Ferrum would evaluate the "
                              "proxy's address (admitting every client behind an allowed proxy).", action)

    def _forwarded_for_controls(self, behind: list[tuple[RouteSpec, tuple]]) -> list[tuple[RouteSpec, tuple]]:
        """The routes behind ``X-Forwarded-For`` with ``real_ip_recursive on`` whose controls Ferrum reproduces.

        Both walk the list from the right past trusted addresses and agree on the first untrusted one. When every
        address in it is trusted they part ways: NGINX keeps the leftmost address
        (``ngx_http_get_forwarded_addr_internal`` replaces the address while it is trusted), Ferrum the connecting
        proxy's (Edge ``src/proxy/client_ip.rs``). Either result is a trusted address, so the migrated allow/deny
        lists agree only when they decide alike for every trusted address (``_decision_over``; ``_access_policy`` never
        emits lists looser than the source's for any client address, IPv4-mapped ones included, so a decision that is
        the same everywhere in the trusted networks is never looser for the address NGINX would pick either); a route
        whose lists split the trusted networks is refused.
        A per-IP rate limit keys a client inside a trusted network wider than one address by the proxy instead of the
        client: kept, with an error.

        NGINX separates entries by spaces as well as commas and also reads an entry written as ``address:port``,
        ``[IPv6]:port``, ``[IPv6]`` or with leading zeros and evaluates its address, whereas Ferrum reads only bare
        addresses between commas and otherwise keeps the connecting proxy's address, so the result is exact only when
        every trusted proxy appends bare addresses. A route whose controls reject every trusted address fails closed
        on that fallback (warning); a route whose controls admit the trusted addresses or key on the client address
        would admit, never deny, or share one limit for every client behind such a proxy, so it is kept with an error
        the operator clears by checking the proxies (``BARE_ADDRESSES_ASSERTION_FLAG`` then states the result).
        """
        trusted = [_ferrum_network(entry) for entry in self.plan.settings.trusted_proxies]
        wide = any(network.num_addresses > 1 for network in trusted)
        kept = []
        admitting: list[RouteSpec] = []
        fail_closed = False
        for route, key in behind:
            decisions = [_decision_over(plugin.config, trusted) for plugin in route.plugins
                         if plugin.name == "ip_restriction"]
            if any(decision is None for decision in decisions):
                route.refuse("allow/deny rules split the set_real_ip_from networks, which cannot be reproduced")
                self.report.error("nginx-real-ip-ip-controls", route.ref,
                                  "This route's allow/deny rules admit some addresses of the set_real_ip_from "
                                  "networks and reject others. When every X-Forwarded-For address is trusted, NGINX "
                                  "evaluates the leftmost one whereas Ferrum evaluates the connecting proxy's, so the "
                                  "same request can be allowed by one and denied by the other.",
                                  "Narrow set_real_ip_from to the proxies' own addresses, or recreate the route's "
                                  "ip_restriction manually after checking which addresses reach it.")
                continue
            if wide and any(plugin.name == "rate_limiting" and plugin.config.get("limit_by") == "ip"
                            for plugin in route.plugins):
                self.report.error("nginx-real-ip-limit-req", route.ref,
                                  "This route's per-IP limit_req is keyed by the client address resolved from "
                                  "X-Forwarded-For. For a client whose own address is inside the set_real_ip_from "
                                  "networks, NGINX keys it by the leftmost X-Forwarded-For address whereas Ferrum keys "
                                  "it by the connecting proxy, so such clients share the proxy's limit.",
                                  "Narrow set_real_ip_from to the proxies' own addresses, or confirm that no client "
                                  "address falls inside it.")
            if False in decisions:
                fail_closed = True  # Ferrum's fallback to the proxy's address is rejected
            else:
                admitting.append(route)
            kept.append((route, key))
        self._bare_address_errors(
            "nginx-real-ip-forwarded-for", admitting,
            "This route's allow/deny rules admit the set_real_ip_from addresses, or its controls key on the client "
            "address (a deny list, a per-IP limit_req). NGINX separates X-Forwarded-For entries by spaces as well as "
            "commas and also reads an entry written as address:port ([IPv6]:port, [IPv6]) or with leading zeros, "
            "evaluating its address, whereas Ferrum reads only bare addresses between commas and otherwise evaluates "
            "the connecting proxy's address. Behind a proxy that appends such an entry, every client would be "
            "evaluated as that proxy: admitted by an allow list that holds it, never matched by a deny list, and "
            "sharing one per-IP limit.",
            "Verify that every proxy in set_real_ip_from appends the client's bare address to X-Forwarded-For as its "
            "own comma-separated entry (no port, no brackets, no leading zeros; some load balancers append "
            "address:port). If they all do, this difference does not arise: convert again with "
            f"{BARE_ADDRESSES_ASSERTION_FLAG} (your statement; the tool cannot verify it). If any does not, "
            "reconfigure it to append bare addresses, or have it send the client address in a single-address header "
            "and convert again with that header as real_ip_header, before deploying.")
        if fail_closed:
            self.report.warning("nginx-real-ip-forwarded-for", HTTP_REF,
                                "Ferrum reads each comma-separated X-Forwarded-For entry as a bare IP address and "
                                "keeps the connecting proxy's address when the entry left of the trusted proxies is "
                                "not one, whereas NGINX also accepts an address with a port or leading zeros and "
                                "entries separated by spaces. Routes whose allow/deny rules reject every trusted proxy "
                                "then deny the request (stricter than NGINX); make sure the trusted proxies append "
                                "bare addresses.")
        return kept

    def _named_header_controls(self, behind: list[tuple[RouteSpec, tuple]]) -> None:
        """Report the routes behind a named single-address ``real_ip_header`` whose controls fail open on a value
        Ferrum does not accept.

        NGINX reads an address list in the header (separated by commas or spaces), a bracketed IPv6 address and an
        IPv4 address with leading zeros, and evaluates the address it finds there. Ferrum accepts one field line
        holding one address (or address:port) and otherwise keeps the connecting proxy's address (Edge
        ``src/proxy/client_ip.rs``), a trusted address. The per-route test is the one of
        :meth:`_forwarded_for_controls`: a route whose allow/deny rules reject every trusted address fails closed on
        that fallback (the warning ``nginx-real-ip-fallback`` covers it); a route whose controls admit a trusted
        address or key on the client address would admit, never deny, or share one limit for every client behind a
        proxy that writes such a value, so it is kept with an error the operator clears by checking the proxies.
        """
        trusted = [_ferrum_network(entry) for entry in self.plan.settings.trusted_proxies]
        header = safe_label(self.plan.settings.real_ip_header, 40)
        admitting = [route for route, _ in behind
                     if False not in [_decision_over(plugin.config, trusted) for plugin in route.plugins
                                      if plugin.name == "ip_restriction"]]
        self._bare_address_errors(
            "nginx-real-ip-fallback", admitting,
            "This route's allow/deny rules admit set_real_ip_from addresses, or its controls key on the client address "
            f"(a deny list, a per-IP limit_req). NGINX also reads an address list in {header} (separated by commas or "
            "spaces), a bracketed IPv6 address and an IPv4 address with leading zeros, and evaluates the address it "
            "finds, whereas Ferrum accepts exactly one field line holding one address (or address:port) and otherwise "
            "evaluates the connecting proxy's address. Behind a proxy that writes such a value, every client would be "
            "evaluated as that proxy: admitted by an allow list that holds it, never matched by a deny list, and "
            "sharing one per-IP limit.",
            f"Verify that every proxy in set_real_ip_from overwrites {header} with the client's address alone, as one "
            "bare IP address (no list, no brackets around an IPv6 address, no leading zeros). If they all do, this "
            f"difference does not arise: convert again with {BARE_ADDRESSES_ASSERTION_FLAG} (your statement; the "
            "tool cannot verify it). If any does not, reconfigure it before deploying.")

    def _bare_address_errors(self, code: str, routes: list[RouteSpec], message: str, action: str) -> None:
        """One error per route that is exact only if the trusted proxies write bare addresses, or, on the operator's
        statement (``BARE_ADDRESSES_ASSERTION_FLAG``), one warning instead."""
        if not routes:
            return
        if not self.ctx.nginx_bare_addresses_asserted:
            for route in routes:
                self.report.error(code, route.ref, message, action)
            return
        self.bare_addresses_relied = True
        self.report.warning("nginx-real-ip-asserted", HTTP_REF,
                            f"Translated on the operator's statement ({BARE_ADDRESSES_ASSERTION_FLAG}) that "
                            f"{BARE_ADDRESSES_CHECK}. The tool did not and cannot verify it. {len(routes)} route(s) "
                            "whose allow/deny rules admit the trusted proxies, or whose controls key on the client "
                            "address, rely on it: behind a proxy that writes another form, Ferrum evaluates that "
                            "proxy's address where NGINX evaluates the client's.",
                            "Re-verify whenever a trusted proxy or its configuration changes; a wrong statement can "
                            "admit every client behind such a proxy.")

    def _clear_client_ip_settings(self) -> None:
        settings = self.plan.settings
        settings.trusted_proxies = []
        settings.real_ip_header = None
        settings.proxy_protocol = self.listener_proxy_protocol
        settings.proxy_protocol_trusted = []
        settings.client_ip_required = False

    def _client_ip_settings(self, key: tuple) -> bool:
        """Fill the client-IP settings from one scope's resolution; True when Ferrum reproduces it as written."""
        self._clear_client_ip_settings()
        sources, header, recursive, two_pass = key
        if two_pass:
            return False
        ipv4 = [network for network in (_ip_network_or_none(value) for value in sources or ())
                if network is not None and network.version == 4]
        exact = all([self._trusted_proxy(value, ipv4) for value in sources or ()])
        self._real_ip(header, recursive)
        settings = self.plan.settings
        if not exact or not settings.trusted_proxies or header == "proxy_protocol":
            return False
        # Active settings must be written verbatim in ferrum.conf and ferrum.env.
        return writable_setting("FERRUM_TRUSTED_PROXIES", ",".join(settings.trusted_proxies)) and (
            settings.real_ip_header is None or writable_setting("FERRUM_REAL_IP_HEADER", settings.real_ip_header))

    def _trusted_proxy(self, value: str, ipv4: list | None = None) -> bool:
        """``set_real_ip_from`` into a ``FERRUM_TRUSTED_PROXIES`` entry.

        Ferrum parses that comma-separated list strictly: every entry must be an IP address or CIDR, and one
        bad entry fails ``ferrum-edge validate`` and startup (Edge ``docs/configuration.md``). NGINX also
        accepts ``unix:`` (trust connections on UNIX sockets) and host names; neither has a Ferrum entry.
        ``ipv4`` holds the same scope's IPv4 entries (see the IPv4-mapped case below).
        """
        settings = self.plan.settings
        if value.startswith("unix:"):
            self.report.warning("nginx-real-ip-source", "nginx http", "set_real_ip_from unix: has no Ferrum "
                                "equivalent (Ferrum's proxy listeners are TCP only); it was left out of the "
                                "suggested FERRUM_TRUSTED_PROXIES.")
            return False
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            self.report.warning("nginx-real-ip-source", "nginx http", "A set_real_ip_from entry is not an IP address "
                                "or CIDR; it was left out of the suggested FERRUM_TRUSTED_PROXIES.")
            return False
        if "%" in value:
            # Ferrum parses entries as plain addresses: a zone index fails validation and startup.
            self.report.warning("nginx-real-ip-source", "nginx http", "A set_real_ip_from entry carries an IPv6 zone "
                                "index, which FERRUM_TRUSTED_PROXIES cannot hold; it was left out.")
            return False
        if network.version == 6 and network.overlaps(IPV4_MAPPED_NETWORK) and not any(
                _mapped_part(network).subnet_of(entry) for entry in ipaddress.collapse_addresses(ipv4 or ())):
            # NGINX compares IPv4 peers and IPv4-mapped addresses with IPv4 entries only. Ferrum folds a mapped network
            # into IPv4 and matches a mapped X-Forwarded-For entry against a wider IPv6 network such as ::/80
            # (Edge src/util/cidr.rs), so it would trust addresses NGINX does not, unless the scope's IPv4 entries
            # already trust every IPv4 address the entry covers (``0.0.0.0/0`` next to ``::/0``).
            self.report.warning("nginx-real-ip-source", "nginx http", "A set_real_ip_from IPv6 entry covers "
                                "IPv4-mapped addresses, which NGINX matches against IPv4 entries only and Ferrum "
                                "against this entry; it was left out.")
            return False
        # One spelling per network (a single address without a prefix length), so equivalent inputs render alike. An
        # IPv4-mapped network is spelled with its dotted IPv4 part on every Python version.
        mapped = network.network_address.ipv4_mapped if network.version == 6 else None
        address = f"::ffff:{mapped}" if mapped is not None else str(network.network_address)
        entry = address if network.num_addresses == 1 else f"{address}/{network.prefixlen}"
        if entry not in settings.trusted_proxies:
            settings.trusted_proxies.append(entry)
        return True

    def _real_ip(self, header: str | None, recursive: bool) -> None:
        """``real_ip_header`` / ``real_ip_recursive`` into Ferrum's client-IP settings, only where they agree.

        NGINX (ngx_http_realip_module) replaces the client address only for connections from a
        ``set_real_ip_from`` address, from ``real_ip_header`` (default ``X-Real-IP``). With
        ``real_ip_recursive off`` (the default) it takes the last address of the header, even a trusted
        one; with ``on`` the last address that is not trusted, or the leftmost when every address is trusted.

        Ferrum (``docs/client_ip_resolution.md``) reads ``FERRUM_REAL_IP_HEADER`` (one field-line holding one
        address) from a trusted peer and, when that header is absent, walks ``X-Forwarded-For`` right to left
        skipping trusted addresses, keeping the connecting proxy's address when every one is trusted. So
        ``X-Forwarded-For`` never translates with ``real_ip_recursive off``, and with ``on`` it agrees only while
        the outcome cannot depend on which trusted address is used: ``_forwarded_for_controls`` and
        ``_resolve_client_ip`` refuse the rest. A single-address header translates with a reported difference when
        it is missing.
        """
        settings = self.plan.settings
        if not settings.trusted_proxies:
            return  # without set_real_ip_from NGINX never replaces the client address
        header = header if header is not None else "X-Real-IP"
        lowered = header.lower()
        if lowered == "x-forwarded-for":
            if header != "X-Forwarded-For":
                settings.trusted_proxies = []
                self.report.warning("nginx-real-ip-source", "nginx http",
                                    "real_ip_header names X-Forwarded-For in another letter case: NGINX then reads it "
                                    "as an ordinary header (its first field line only), whereas Ferrum reads every "
                                    "X-Forwarded-For line. FERRUM_TRUSTED_PROXIES is not suggested; configure "
                                    "client-IP resolution manually.")
                return
            if not recursive:
                settings.trusted_proxies = []
                self.report.warning("nginx-real-ip-recursive", "nginx http",
                                    "real_ip_recursive is off: NGINX takes the last X-Forwarded-For address even when "
                                    "it is a trusted proxy, whereas Ferrum skips trusted addresses. "
                                    "FERRUM_TRUSTED_PROXIES is not suggested; configure client-IP resolution "
                                    "manually.")
            return
        if header == "proxy_protocol":  # NGINX: this exact spelling only
            # The address comes from the PROXY header of connections from the trusted addresses.
            settings.proxy_protocol = True
            settings.proxy_protocol_trusted = list(settings.trusted_proxies)
            settings.trusted_proxies = []
            return
        if not header_name_ok(header):
            settings.trusted_proxies = []
            self.report.warning("nginx-real-ip-source", "nginx http", "real_ip_header does not name an HTTP header; "
                                "client-IP resolution is not suggested.")
            return
        if not re.fullmatch(r"[A-Za-z0-9-]+", header):
            # ignore_invalid_headers (and underscores_in_headers off) are NGINX's defaults: request headers whose
            # names hold anything but letters, digits and hyphens are dropped, so NGINX keeps the connection's
            # address, whereas Ferrum reads the header.
            settings.trusted_proxies = []
            self.report.warning("nginx-real-ip-source", "nginx http", "real_ip_header names a header with characters "
                                "other than letters, digits and hyphens, which NGINX ignores in requests by default "
                                "(ignore_invalid_headers, underscores_in_headers); client-IP resolution is not "
                                "suggested.")
            return
        settings.real_ip_header = header
        # Ferrum accepts the header only as one field line holding one address (or address:port) and otherwise keeps
        # the socket address (Edge src/proxy/client_ip.rs, resolve_real_ip_header_field_lines).
        message = (f"When {safe_label(header, 40)} is absent, NGINX keeps the connection's address whereas Ferrum "
                   "walks X-Forwarded-For from the trusted peer; have the proxies always send the header. NGINX also "
                   "reads an address list in it, separated by commas or spaces (the last address, or with "
                   "real_ip_recursive on the last untrusted one), whereas Ferrum accepts exactly one field line "
                   "holding one address (or address:port, but not a bracketed IPv6 address without a port) and "
                   "otherwise evaluates the proxy's address: have the proxies overwrite the header with the client's "
                   "address alone.")
        self.report.warning("nginx-real-ip-fallback", "nginx http", message)

    def _zone(self, directive: Directive) -> None:
        key = directive.args[0] if directive.args else ""
        zone = rate = None
        for arg in directive.args[1:]:
            if arg.startswith("zone="):
                zone = arg[5:].split(":", 1)[0]
            elif arg.startswith("rate="):
                rate = arg[5:]
        if zone:
            self.zones[zone] = {"key": key, "rate": rate}

    # -------------------------------------------------------------- servers

    def _server_info(self, server: Directive, index: int) -> dict:
        listens = []
        names: list[str] = []
        ssl_on = self.http_legacy_ssl
        http3_enabled = self.http_http3_enabled
        has_own_ssl_conf_cmd = False
        for directive in server.block or []:
            if directive.name == "listen" and directive.args:
                parsed = _parse_listen(directive.args)
                if parsed is None:
                    listens.append({"invalid": True})
                else:
                    listens.append(parsed)
            elif directive.name == "server_name":
                names.extend(directive.args)
            elif directive.name == "ssl" and directive.args:
                val = directive.args[0].lower()
                if val == "on":
                    ssl_on = True
                elif val == "off":
                    ssl_on = False
            elif directive.name == "http3" and directive.args:
                val = directive.args[0].lower()
                if val == "on":
                    http3_enabled = True
                elif val == "off":
                    http3_enabled = False
            elif directive.name == "ssl_conf_command":
                has_own_ssl_conf_cmd = True
        if not listens:
            listens = [{"addr": None, "port": 80, "family": "v4", "ssl": False, "default": False, "flags": set()}]
        label = names[0] if names and names[0] not in ("_", "") else "default"
        return {"directive": server, "listens": listens, "names": names, "index": index,
                "legacy_ssl": ssl_on, "http3_enabled": http3_enabled,
                "has_own_ssl_conf_cmd": has_own_ssl_conf_cmd,
                "ref": f"nginx server '{safe_label(label, 64)}' (line {server.line})", "label": label}

    def _merge_shared_tls_sockets(self, infos: list[dict]) -> None:
        """Classify shared sockets according to NGINX: ``listen ... ssl`` (any server), ``ssl on``, and ``ipv6only=off``."""
        socket_explicit_default: dict[tuple, int] = {}
        socket_first: dict[tuple, int] = {}
        socket_listen_ssl: set[tuple] = set()
        socket_dual_stack: set[tuple] = set()
        by_index = {info["index"]: info for info in infos}
        for info in infos:
            for listen in info["listens"]:
                if listen.get("invalid"):
                    continue
                key = (listen["addr"], listen["port"], listen.get("family", "v4"), bool(listen.get("http3")))
                socket_first.setdefault(key, info["index"])
                if listen.get("default"):
                    socket_explicit_default[key] = info["index"]
                if listen["ssl"]:
                    socket_listen_ssl.add(key)
                if listen.get("dual_stack"):
                    socket_dual_stack.add(key)
        socket_default = {key: socket_explicit_default.get(key, first_idx) for key, first_idx in socket_first.items()}
        tls_sockets = set(socket_listen_ssl)
        for key, def_idx in socket_default.items():
            if by_index[def_idx].get("legacy_ssl"):
                tls_sockets.add(key)
        self.socket_default_server = socket_default
        for info in infos:
            for listen in info["listens"]:
                if listen.get("invalid"):
                    continue
                key = (listen["addr"], listen["port"], listen.get("family", "v4"), bool(listen.get("http3")))
                listen["ssl"] = key in tls_sockets
                if key in socket_dual_stack:
                    listen["dual_stack"] = True

    def _elect_ports(self, infos: list[dict]) -> None:
        settings = self.plan.settings
        # Choose bind family, bind_address, and bind_conflict from the SAME retained TCP listener set so
        # omitted QUIC-only or foreign-family listeners never disqualify a valid single-address TCP bind.
        tcp_listens = [
            listen
            for info in infos
            for listen in info["listens"]
            if not listen.get("invalid") and (not listen["ssl"] or not listen.get("http3"))
        ]
        v4_tcp = [listen for listen in tcp_listens if _listen_matches_family(listen, "v4")]
        v6_tcp = [listen for listen in tcp_listens if listen.get("family", "v4") == "v6"]
        v6_addrs = {listen.get("addr") for listen in v6_tcp}
        v6_specific = {addr for addr in v6_addrs if addr}
        if not v4_tcp and v6_specific and None not in v6_addrs and len(v6_specific) == 1:
            self.effective_bind_family = "v6"
        else:
            self.effective_bind_family = "v4"
        eff_tcp = [listen for listen in tcp_listens if _listen_matches_family(listen, self.effective_bind_family)]
        eff_addrs = {listen.get("addr") for listen in eff_tcp}
        eff_specific = {addr for addr in eff_addrs if addr}
        if eff_specific and None not in eff_addrs and len(eff_specific) == 1:
            settings.bind_address = next(iter(eff_specific))
            self.bind_conflict = False
        elif eff_addrs:
            self.bind_conflict = bool(eff_specific) and (None in eff_addrs or len(eff_specific) > 1)
        else:
            self.bind_conflict = False

        # Elect main HTTP and HTTPS ports from effective-family TCP listeners first so QUIC-only
        # or foreign-family listeners never outvote a usable TCP listener on Ferrum's bind family.
        plain_eff: dict[int, int] = {}
        plain_all: dict[int, int] = {}
        tls_tcp_eff: dict[int, int] = {}
        tls_tcp_all: dict[int, int] = {}
        tls_all: dict[int, int] = {}
        for info in infos:
            for listen in info["listens"]:
                if listen.get("invalid"):
                    continue
                is_eff_family = _listen_matches_family(listen, self.effective_bind_family)
                if listen["ssl"]:
                    tls_all[listen["port"]] = tls_all.get(listen["port"], 0) + 1
                    if not listen.get("http3"):
                        tls_tcp_all[listen["port"]] = tls_tcp_all.get(listen["port"], 0) + 1
                        if is_eff_family:
                            tls_tcp_eff[listen["port"]] = tls_tcp_eff.get(listen["port"], 0) + 1
                else:
                    plain_all[listen["port"]] = plain_all.get(listen["port"], 0) + 1
                    if is_eff_family:
                        plain_eff[listen["port"]] = plain_eff.get(listen["port"], 0) + 1
        settings.main_http_port = choose_main_port(plain_eff or plain_all)
        settings.main_https_port = choose_main_port(tls_tcp_eff or tls_tcp_all or tls_all)

        explicit: dict[tuple[int, bool], int] = {}
        first: dict[tuple[int, bool], int] = {}
        counts: dict[tuple[int, bool], int] = {}
        effective_keys: set[tuple[int, bool]] = set()
        # Prefer listens matching Ferrum's effective bind address family AND TCP transport (not QUIC-only)
        # so an IPv6-only or QUIC-only default never overwrites TCP IPv4 default ownership.
        for info in infos:
            seen_keys: set[tuple[int, bool]] = set()
            for listen in info["listens"]:
                if listen.get("invalid"):
                    continue
                if not _listen_matches_family(listen, self.effective_bind_family):
                    continue
                if listen["ssl"] and listen.get("http3"):
                    continue
                key = (listen["port"], listen["ssl"])
                effective_keys.add(key)
                if listen["default"]:
                    explicit[key] = info["index"]
                first.setdefault(key, info["index"])
                if key not in seen_keys:
                    seen_keys.add(key)
                    counts[key] = counts.get(key, 0) + 1
        self.effective_listener_keys = effective_keys
        # Fall back to any family/transport only for ports that have no compatible listeners at all.
        for info in infos:
            seen_keys_fb: set[tuple[int, bool]] = set()
            for listen in info["listens"]:
                if listen.get("invalid"):
                    continue
                key = (listen["port"], listen["ssl"])
                if key in effective_keys:
                    continue
                if listen["default"] and key not in explicit:
                    explicit[key] = info["index"]
                first.setdefault(key, info["index"])
                if key not in seen_keys_fb:
                    seen_keys_fb.add(key)
                    counts[key] = counts.get(key, 0) + 1
        self.default_server = {key: explicit.get(key, index) for key, index in first.items()}
        self.listener_server_counts = counts
        by_index = {info["index"]: info for info in infos}
        self.tls_sockets_with_default_ssl_conf = {
            sock_key for sock_key, def_idx in getattr(self, "socket_default_server", {}).items()
            if by_index[def_idx].get("has_own_ssl_conf_cmd")
        }
        self.tls_ports_with_default_ssl_conf = {
            port for (port, is_ssl), def_idx in self.default_server.items()
            if is_ssl and by_index[def_idx].get("has_own_ssl_conf_cmd")
        }
        if any(listen.get("proxy_protocol") for info in infos for listen in info["listens"]
               if not listen.get("invalid")):
            settings.proxy_protocol = True
            self.report.warning("nginx-proxy-protocol", "nginx listen", "PROXY protocol listeners are only suggested in "
                                "ferrum.conf, and not in a cp profile; configure Ferrum's frontend PROXY protocol and "
                                "trusted CIDRs.")

    def _precompute_accepted_socket_hosts(self, infos: list[dict]) -> None:
        """Simulate NGINX token-order ``ngx_hash_add_key`` acceptance on elected TCP sockets only."""
        settings = self.plan.settings
        elected_keys: set[tuple[int, bool]] = set()
        if settings.main_http_port is not None:
            elected_keys.add((settings.main_http_port, False))
        if settings.main_https_port is not None:
            elected_keys.add((settings.main_https_port, True))
        if not elected_keys:
            self.accepted_hosts_by_socket = {}
            return
        reserved: dict[tuple[int, bool, str | None, str, str], int] = {}
        accepted: dict[tuple[int, int, bool], list[str]] = {}
        for info in infos:
            valid = [l for l in info["listens"] if not l.get("invalid")]
            eff = [
                l for l in valid
                if _listen_matches_family(l, self.effective_bind_family)
                and (not l["ssl"] or not l.get("http3"))
                and (l["port"], l["ssl"]) in elected_keys
            ]
            if not eff:
                continue
            by_port_ssl: dict[tuple[int, bool], list[tuple[str | None, str]]] = {}
            for l in eff:
                by_port_ssl.setdefault((l["port"], l["ssl"]), []).append((l["addr"], self.effective_bind_family))
            for (port, is_ssl), raw_socks in by_port_ssl.items():
                # Only omit a server from an elected socket's accepted-name index if THAT elected socket itself
                # collapses via a bind-address conflict (off-port specific binds keep their main-port ownership
                # and emit main-port guards, so default classification must see the exact same accepted names).
                if self.bind_conflict and any(addr for addr, _fam in raw_socks):
                    continue
                socks = list(dict.fromkeys(raw_socks))
                live: list[str] = []
                live_keys: set[str] = set()
                for raw_name in info["names"]:
                    unit, _prob = _expand_name_unit(raw_name)
                    if not unit:
                        continue
                    if len(unit) == 1:
                        h = unit[0].lower()
                        if h in live_keys:
                            continue
                        if any((port, is_ssl, addr, fam, h) in reserved for addr, fam in socks):
                            continue
                        for addr, fam in socks:
                            reserved[(port, is_ssl, addr, fam, h)] = info["index"]
                        live.append(unit[0])
                        live_keys.add(h)
                    else:
                        apex, wc = unit[0].lower(), unit[1].lower()
                        if any((port, is_ssl, addr, fam, apex) in reserved for addr, fam in socks):
                            continue
                        if any((port, is_ssl, addr, fam, wc) in reserved for addr, fam in socks):
                            for addr, fam in socks:
                                reserved[(port, is_ssl, addr, fam, apex)] = info["index"]
                            continue
                        for addr, fam in socks:
                            reserved[(port, is_ssl, addr, fam, apex)] = info["index"]
                            reserved[(port, is_ssl, addr, fam, wc)] = info["index"]
                        live.extend(unit)
                        live_keys.update((apex, wc))
                accepted[(info["index"], port, is_ssl)] = live
        self.accepted_hosts_by_socket = accepted

    def _finalize_http3_suggestion(self, infos: list[dict]) -> None:
        """Suggest ``FERRUM_ENABLE_HTTP3=true`` only when QUIC matches bind, host, and default ownership."""
        settings = self.plan.settings
        port = settings.main_https_port
        if port is None:
            settings.http3 = False
            return
        retained = [
            idx for idx, rlist in self.https_routes_by_server.items()
            if any(not r.skip and not r.refusals and not r.synthetic_marker and "https" in (r.protocols or ())
                   for r in rlist)
        ]
        if not retained:
            settings.http3 = False
            return
        retained_set = set(retained)
        # Include every server that contributed an effective TCP HTTPS HostScope (including servers with no
        # location blocks or skipped-server guards) because Ferrum's shared route table closes those hosts on
        # UDP/HTTP/3 too, whereas NGINX routes them to the QUIC default if they lack a matching QUIC listener.
        active_https_servers = retained_set | set(self.https_scope_hosts_by_server)
        by_index = {info["index"]: info for info in infos}
        # First select the single effective UDP address (O(listens), zero hostname allocations) so
        # disqualifying address-specific UDP listeners return early without indexing discarded sockets.
        all_udp_addrs = {
            l["addr"]
            for info in infos
            for l in info["listens"]
            if not l.get("invalid") and l["ssl"] and l.get("http3")
            and l["port"] == port and _listen_matches_family(l, self.effective_bind_family)
        }
        if settings.bind_address is None:
            # Wildcard Ferrum bind: any address-specific UDP override on the same port/family breaks global parity.
            if any(a is not None for a in all_udp_addrs) or None not in all_udp_addrs:
                settings.http3 = False
                return
            eff_udp_addr: str | None = None
        else:
            if settings.bind_address in all_udp_addrs:
                eff_udp_addr = settings.bind_address
            elif None in all_udp_addrs:
                eff_udp_addr = None
            else:
                settings.http3 = False
                return

        # Collect only servers on `eff_udp_addr` and verify default/http3 parity BEFORE indexing any hostnames.
        quic_explicit_default: int | None = None
        quic_first: int | None = None
        udp_servers: list[dict] = []
        for info in infos:
            q_listens = [
                l for l in info["listens"]
                if not l.get("invalid") and l["ssl"] and l.get("http3")
                and l["port"] == port and _listen_matches_family(l, self.effective_bind_family)
                and l["addr"] == eff_udp_addr
            ]
            if not q_listens:
                continue
            if info["index"] not in active_https_servers or not info.get("http3_enabled", True):
                settings.http3 = False
                return
            if quic_first is None:
                quic_first = info["index"]
            if any(l.get("default") for l in q_listens):
                quic_explicit_default = info["index"]
            udp_servers.append(info)
        quic_default_idx = quic_explicit_default if quic_explicit_default is not None else quic_first
        tcp_default_idx = self.default_server.get((port, True))
        if not udp_servers or tcp_default_idx is None or quic_default_idx != tcp_default_idx:
            settings.http3 = False
            return
        udp_server_ids = {info["index"] for info in udp_servers}
        if not active_https_servers.issubset(udp_server_ids):
            settings.http3 = False
            return

        # Index accepted QUIC hostnames ONLY on the single effective UDP address `eff_udp_addr`.
        quic_reserved: dict[str, int] = {}
        quic_accepted: dict[int, set[str]] = {}
        for info in udp_servers:
            live_keys: set[str] = set()
            for raw_name in info["names"]:
                unit, _prob = _expand_name_unit(raw_name)
                if not unit:
                    continue
                if len(unit) == 1:
                    h = unit[0].lower()
                    if h in live_keys or h in quic_reserved:
                        continue
                    quic_reserved[h] = info["index"]
                    live_keys.add(h)
                else:
                    apex, wc = unit[0].lower(), unit[1].lower()
                    if apex in quic_reserved:
                        continue
                    if wc in quic_reserved:
                        quic_reserved[apex] = info["index"]
                        continue
                    quic_reserved[apex] = info["index"]
                    quic_reserved[wc] = info["index"]
                    live_keys.update((apex, wc))
            quic_accepted[info["index"]] = live_keys

        def _server_quic_matches(idx: int) -> bool:
            acc = quic_accepted.get(idx, set())
            scope_hosts = self.https_scope_hosts_by_server.get(idx, ())
            if not all(h.lower() in acc for h in scope_hosts):
                return False
            if idx not in retained_set:
                return True
            is_catch_all, migrated_hosts = self.https_server_coverage.get(idx, (False, ()))
            if is_catch_all:
                return quic_default_idx == idx
            return all(h.lower() in acc for h in migrated_hosts)

        settings.http3 = all(_server_quic_matches(idx) for idx in active_https_servers)

    def _has_effective_ssl_conf_command(self, info: dict, listens: list[dict], main_https_port: int | None) -> bool:
        """True if ``ssl_conf_command`` applies to this server via ``http``, itself, or a shared TLS socket's default server."""
        if self.http_has_ssl_conf_cmd or info.get("has_own_ssl_conf_cmd"):
            return True
        if main_https_port is None:
            return False
        if not self.tls_sockets_with_default_ssl_conf and not self.tls_ports_with_default_ssl_conf:
            return False
        for listen in listens:
            if (listen.get("invalid") or not listen["ssl"] or listen["port"] != main_https_port
                    or listen.get("http3") or not _listen_matches_family(listen, self.effective_bind_family)):
                continue
            sock_key = (listen["addr"], listen["port"], listen.get("family", "v4"), False)
            if sock_key in self.tls_sockets_with_default_ssl_conf or listen["port"] in self.tls_ports_with_default_ssl_conf:
                return True
        return False

    def _translate_server(self, info: dict) -> None:
        server: Directive = info["directive"]
        ref = info["ref"]
        settings = self.plan.settings
        listens = [listen for listen in info["listens"] if not listen.get("invalid")]
        plain_ports = {listen["port"] for listen in listens if not listen["ssl"]}
        tls_ports = {listen["port"] for listen in listens if listen["ssl"]}
        on_plain = settings.main_http_port in plain_ports
        on_tls = settings.main_https_port in tls_ports
        source_hosts, source_host_problem = _representable_server_hosts(info["names"])
        if len(listens) != len(info["listens"]):
            self._retain_skipped_tcp_ownership(
                info, listens, ref, on_plain, on_tls, source_hosts, source_host_problem,
                "server with unsupported listen directive also owned traffic on main listener",
            )
            self.report.error("nginx-listen-invalid", ref, "A listen directive (unix socket or malformed) is not "
                              "migrated; the server is skipped.")
            return
        eff_listens = [
            l for l in listens
            if _listen_matches_family(l, self.effective_bind_family) and (not l["ssl"] or not l.get("http3"))
        ]
        if self.bind_conflict and any(listen["addr"] for listen in eff_listens):
            # Only an address-specific bind on Ferrum's effective bind family/transport collapses that main listener;
            # foreign-family or QUIC-only specific binds are handled by family/transport isolation below.
            self._retain_skipped_tcp_ownership(
                info, eff_listens, ref, on_plain, on_tls, source_hosts, source_host_problem,
                "skipped server with bind-address conflict also owned traffic on main listener",
            )
            self.report.error("nginx-bind-address", ref, "This server listens on a specific address while others "
                              "listen elsewhere; Ferrum binds one proxy address, which would expose it more widely. "
                              "Skipped.")
            return
        plain_main_listens = [l for l in listens if not l["ssl"] and l["port"] == settings.main_http_port]
        tls_main_listens = [l for l in listens if l["ssl"] and l["port"] == settings.main_https_port]
        plain_eff = [l for l in plain_main_listens if _listen_matches_family(l, self.effective_bind_family)]
        tls_eff = [l for l in tls_main_listens if _listen_matches_family(l, self.effective_bind_family)]
        tls_tcp_eff = [l for l in tls_eff if not l.get("http3")]
        tls_quic_only = bool(tls_eff) and not tls_tcp_eff
        plain_family_ok = bool(plain_eff)
        tls_family_ok = bool(tls_tcp_eff)
        if on_plain and on_tls and plain_family_ok != tls_family_ok:
            if plain_family_ok and not tls_family_ok:
                on_tls = False
                self.dropped_tls_servers.add(info["index"])
                if tls_quic_only:
                    self.report.error("nginx-quic-only", ref,
                                      "This server's HTTPS listener uses QUIC (HTTP/3) only without a TCP HTTPS "
                                      "listener; its HTTPS side was dropped so QUIC-only routes are not exposed over "
                                      "TCP HTTPS (plaintext HTTP routes are kept only on HTTP).",
                                      "Add a TCP HTTPS listener or serve QUIC-only vhosts separately.")
                else:
                    self.report.error("nginx-bind-address", ref,
                                      "This server's HTTPS listener uses a different address family than Ferrum's "
                                      "effective bind address; its HTTPS listener was dropped so routes on another "
                                      "address family are not exposed on Ferrum's bind (plaintext HTTP routes are kept "
                                      "only on HTTP).",
                                      "Bind Ferrum explicitly to the matching address family or separate IPv4/IPv6 "
                                      "listeners.")
            elif tls_family_ok and not plain_family_ok:
                on_plain = False
                self.dropped_tls_servers.add(info["index"])
                self.report.error("nginx-bind-address", ref,
                                  "This server's plaintext HTTP listener uses a different address family than "
                                  "Ferrum's effective bind address; its plaintext listener was dropped so routes on "
                                  "another address family are not exposed on Ferrum's bind (HTTPS routes are kept "
                                  "only on HTTPS).",
                                  "Bind Ferrum explicitly to the matching address family or separate IPv4/IPv6 "
                                  "listeners.")
        source_on_tls = on_tls
        listen_port = None
        if on_plain or on_tls:
            requires_tls = not on_plain
            extra = (plain_ports - {settings.main_http_port}) | (tls_ports - {settings.main_https_port})
            if extra:
                self.report.warning("nginx-extra-ports", ref, "The server also listened on other ports; Ferrum serves "
                                    "it only on the main ports (stricter).")
        elif plain_ports:
            listen_port = min(plain_ports)
            requires_tls = False
            self.report.info("nginx-listen-port", ref, f"The server listens only on plaintext port {listen_port}, not "
                             "on the main ports. Ferrum cannot isolate a port-scoped route from the main routes, so "
                             "its routes are not migrated (see extra-listener-refused).")
        else:
            any_eff_tcp_tls = any(
                l["ssl"] and not l.get("http3") and _listen_matches_family(l, self.effective_bind_family)
                for l in listens
            )
            if any_eff_tcp_tls:
                self.report.error("nginx-tls-port", ref, "TLS on a non-main port cannot be scoped reliably in Ferrum "
                                  "file mode; the server is skipped.",
                                  "Move it to the main TLS port or migrate it manually.")
            else:
                has_foreign_tcp_tls = any(
                    l["ssl"] and not l.get("http3") and not _listen_matches_family(l, self.effective_bind_family)
                    for l in listens
                )
                has_retained_quic_tls = any(
                    l["ssl"] and l.get("http3") and _listen_matches_family(l, self.effective_bind_family)
                    for l in listens
                )
                has_foreign_quic_tls = any(
                    l["ssl"] and l.get("http3") and not _listen_matches_family(l, self.effective_bind_family)
                    for l in listens
                )
                if has_foreign_tcp_tls and has_retained_quic_tls:
                    self.report.error("nginx-bind-address", ref,
                                      "This server's TCP TLS listener is on a different address family than Ferrum's "
                                      "effective bind address, while the retained address family has only QUIC; skipped.",
                                      "Bind Ferrum explicitly to the matching address family or add a matching-family "
                                      "TCP TLS listener on the main HTTPS port.")
                    self.report.error("nginx-quic-only", ref,
                                      "On Ferrum's retained address family this server has only a QUIC (HTTP/3) "
                                      "listener without TCP HTTPS (its TCP TLS listener is on another address family); "
                                      "skipped.",
                                      "Add a TCP HTTPS listener on the retained address family or serve QUIC-only "
                                      "vhosts from a separate instance.")
                else:
                    if has_foreign_tcp_tls or has_foreign_quic_tls:
                        self.report.error("nginx-bind-address", ref,
                                          "This server listens on an address family that does not match Ferrum's "
                                          "effective bind address; skipped.",
                                          "Bind Ferrum explicitly to the matching address family or separate IPv4/IPv6 "
                                          "listeners.")
                    if has_retained_quic_tls or has_foreign_quic_tls:
                        self.report.error("nginx-quic-only", ref,
                                          "This server uses QUIC (HTTP/3) without a matching TCP HTTPS listener; "
                                          "skipped.",
                                          "Add a TCP HTTPS listener or serve QUIC-only vhosts from a separate "
                                          "instance.")
            return
        hosts, host_problem = _server_hosts(info["names"])
        server_if = [d for d in server.block or [] if d.name == "if"]
        has_ssl_conf_cmd = self._has_effective_ssl_conf_command(info, listens, settings.main_https_port)
        pre_plain = [listen for listen in listens
                     if not listen["ssl"] and listen["port"] == settings.main_http_port] if on_plain else []
        pre_plain_explicit = any(listen.get("default") for listen in pre_plain)
        pre_plain_shared = any(
            self.default_server.get((listen["port"], False)) == info["index"]
            and self.listener_server_counts.get((listen["port"], False), 0) > 1
            for listen in pre_plain
        )
        pre_literal_host = (
            hosts[0].lower()
            if (not host_problem and not pre_plain_explicit and not pre_plain_shared
                and len(hosts) == 1 and not hosts[0].startswith("*."))
            else None
        )
        redirects_to_https = bool(tls_ports) and any(_is_https_redirect_if(c, pre_literal_host) for c in server_if)
        dropped_tls_for_ssl_conf = False
        ssl_conf_refuse = False
        if on_tls and has_ssl_conf_cmd:
            if on_plain and not redirects_to_https:
                # Preserve working plaintext HTTP routes while dropping HTTPS so Ferrum never serves
                # this server over TLS without its custom OpenSSL parameters (fail closed).
                on_tls = False
                dropped_tls_for_ssl_conf = True
                self.dropped_tls_servers.add(info["index"])
                self.report.error("nginx-ssl-conf-command", ref,
                                  "ssl_conf_command sets custom OpenSSL TLS parameters (such as minimum protocol or "
                                  "cipher restrictions) that cannot be proven equivalent to Ferrum's default TLS "
                                  "listener. This server's HTTPS listener was dropped (fail closed); plaintext HTTP "
                                  "routes are kept only on HTTP.",
                                  "Configure Ferrum's global frontend TLS policy settings explicitly and serve HTTPS "
                                  "after verifying TLS parity.")
            else:
                ssl_conf_refuse = True
                self.report.error("nginx-ssl-conf-command", ref,
                                  "ssl_conf_command sets custom OpenSSL TLS parameters (such as minimum protocol or "
                                  "cipher restrictions) that cannot be proven equivalent to Ferrum's default TLS "
                                  "listener. Affected HTTPS routes were refused (fail closed).",
                                  "Configure Ferrum's global frontend TLS policy settings explicitly and recreate the "
                                  "affected routes after verifying TLS parity.")
        elif not on_tls and info.get("has_own_ssl_conf_cmd"):
            self.report.warning("nginx-ssl-conf-command", ref,
                                "ssl_conf_command has no effect on a plaintext-only server and is not migrated.")
        # Default ownership is decided on the retained listeners matching Ferrum's effective bind address family.
        # A server listening ONLY on another address family (e.g. IPv6-only `[::]:80` when Ferrum binds IPv4)
        # cannot be safely widened onto Ferrum's bind address and must fail closed without taking default ownership.
        if on_plain or on_tls:
            selected = [listen for listen in listens
                        if (on_plain and not listen["ssl"] and listen["port"] == settings.main_http_port)
                        or (on_tls and listen["ssl"] and listen["port"] == settings.main_https_port)]
        else:
            selected = [listen for listen in listens if not listen["ssl"] and listen["port"] == listen_port]
        family_widened = bool(selected) and not any(
            _listen_matches_family(listen, self.effective_bind_family) for listen in selected
        )
        quic_only_server = bool(on_tls and tls_quic_only and not on_plain)
        effective_selected = [
            listen for listen in selected
            if _listen_matches_family(listen, self.effective_bind_family) and (not listen["ssl"] or not listen.get("http3"))
        ]
        if (self.effective_bind_family == "v4"
                and any(listen.get("dual_stack") for listen in effective_selected)):
            self.report.warning("nginx-dual-stack-ipv6", ref,
                                "This server uses a dual-stack listener (ipv6only=off) accepting both IPv4 and IPv6; "
                                "Ferrum's IPv4 bind preserves IPv4 routing only and does not preserve IPv6 coverage.",
                                "Run a separate IPv6 frontend or dual-stack front proxy if IPv6 clients must also "
                                "reach this server.")
        # Exclude foreign-family and QUIC-only servers completely from an effective listener's conflict/HostScope set
        # when compatible TCP listeners exist on that port, while preserving the diagnostic.
        effective_listener_exists = (
            (on_plain and (settings.main_http_port, False) in self.effective_listener_keys)
            or (on_tls and (settings.main_https_port, True) in self.effective_listener_keys)
        )
        if family_widened and effective_listener_exists:
            self.report.error("nginx-bind-address", ref,
                              "This server listens only on an address family that does not match Ferrum's effective "
                              "bind address; omitted from the effective listener so it cannot widen exposure or "
                              "conflict with matching-family routes.",
                              "Bind Ferrum explicitly to the matching address family or separate IPv4/IPv6 listeners.")
            return
        if quic_only_server and effective_listener_exists:
            self.report.error("nginx-quic-only", ref,
                              "This server listens on QUIC (HTTP/3) only without a TCP HTTPS listener; omitted from "
                              "the TCP HTTPS listener so QUIC-only routes are neither exposed over TCP nor able to "
                              "replace valid TCP HTTPS routes.",
                              "Add a TCP HTTPS listener or serve QUIC-only vhosts from a separate instance.")
            return
        ownership = (
            {self.default_server.get((listen["port"], listen["ssl"])) == info["index"] for listen in effective_selected}
            if effective_selected else {False}
        )
        is_default = ownership == {True}
        explicit_default = any(listen.get("default") for listen in effective_selected)
        plain_shared_default = any(
            not listen["ssl"]
            and self.default_server.get((listen["port"], False)) == info["index"]
            and self.listener_server_counts.get((listen["port"], False), 0) > 1
            for listen in effective_selected
        )
        literal_redirect_host = (
            hosts[0].lower()
            if (not host_problem and not explicit_default and not plain_shared_default
                and len(hosts) == 1 and not hosts[0].startswith("*."))
            else None
        )
        # Defer the partial-listener default caveat until after per-protocol alias shadowing / fallback split
        # so the report reflects the actual emitted listener and fallback.
        partial_listener_default = ownership == {True, False}
        if is_default and hosts and not host_problem and self._names_covered_elsewhere(info, effective_selected, hosts):
            # NGINX picks this server for its own names (exact beats wildcard, longer wildcard beats shorter) and
            # only falls back to it for unknown names. As a Ferrum catch-all, its own names would go to the other
            # server's exact/wildcard tier instead. Keep the named tier; the fallback role is not migrated.
            self.report.error("nginx-default-server-named", ref,
                              "This default server also has server_name entries that another server on the same "
                              "listener covers (same name or a wildcard). NGINX sends those names to this server, "
                              "but a Ferrum catch-all route would lose them to the other server's routes. It is "
                              "migrated for its own server_name hosts only; requests for unknown host names, which "
                              "NGINX also sent to this default server, are not routed to it (fail closed).",
                              "If unknown host names must reach this server, add a separate catch-all server for "
                              "them in the source and convert again.")
        elif is_default:
            hosts, host_problem = [], None
            self.report.info("nginx-default-server", ref, "Default server: its routes are catch-all (any Host).")
        elif partial_listener_default and hosts == [] and not host_problem:
            # Server has `server_name _;` (no real named hosts) and owns the default fallback on ONLY ONE
            # main listener: project its catch-all strictly onto the listener that owns it rather than dropping it.
            owns_https_def = (
                on_tls and settings.main_https_port is not None
                and self.default_server.get((settings.main_https_port, True)) == info["index"]
            )
            owns_http_def = (
                on_plain and settings.main_http_port is not None
                and self.default_server.get((settings.main_http_port, False)) == info["index"]
            )
            if owns_https_def and not owns_http_def:
                on_plain = False
                requires_tls = True
                self.dropped_tls_servers.add(info["index"])
            elif owns_http_def and not owns_https_def:
                on_tls = False
                source_on_tls = False
                requires_tls = False
                self.dropped_tls_servers.add(info["index"])
            else:
                self.report.info("nginx-unreachable-server", ref, "Server name only matches no real host and the "
                                 "server is not a default server; skipped.")
                return
        elif hosts == [] and not host_problem:
            self.report.info("nginx-unreachable-server", ref, "Server name only matches no real host and the server "
                             "is not a default server; skipped.")
            return
        if host_problem:
            self.report.error("nginx-server-name", ref, f"server_name not representable ({host_problem}).")
        scope = self.apply(self.http_scope, [d for d in server.block or [] if d.name != "location"], ref)
        self.server_add_headers[info["index"]] = scope.add_headers
        family_widened_reason: str | None = None
        if family_widened:
            self.report.error("nginx-bind-address", ref,
                              "This server listens only on an address family that does not match Ferrum's effective "
                              "bind address; migrating it would widen its network exposure. Affected routes were "
                              "refused (fail closed).",
                              "Bind Ferrum explicitly to the matching address family or separate IPv4/IPv6 listeners.")
            family_widened_reason = "address-family-scoped listener would be widened onto Ferrum's bind address"
        elif quic_only_server:
            self.report.error("nginx-quic-only", ref,
                              "This server listens on QUIC (HTTP/3) only without a TCP HTTPS listener; Ferrum serves "
                              "HTTPS routes over TCP as well, so QUIC-only routes cannot be isolated and were refused "
                              "(fail closed).",
                              "Add a TCP HTTPS listener or serve QUIC-only vhosts from a separate instance.")
            family_widened_reason = "QUIC-only listener cannot be isolated from Ferrum's TCP HTTPS listener"
        if ssl_conf_refuse:
            scope.problems.append("ssl_conf_command custom OpenSSL TLS parameters cannot be reproduced per server")
        if not dropped_tls_for_ssl_conf:
            self._frontend_certificates(server, bool(tls_ports))
        client_cas, client_ca_problem = self._client_trust(server, ref, on_tls)
        reject_hs = self._tls_setting(server, "ssl_reject_handshake") if on_tls else None
        if reject_hs is not None and reject_hs != "off":
            self.report.error("nginx-ssl-reject-handshake", ref,
                              "ssl_reject_handshake rejects TLS handshakes before HTTP routing, which Ferrum's HTTPS "
                              "listener cannot reproduce. Affected routes were refused (fail closed).",
                              "Keep SNI handshake rejection on a front proxy, or review whether accepting handshakes "
                              "for unknown SNIs is acceptable before migrating.")
            scope.problems.append("ssl_reject_handshake cannot be reproduced by Ferrum's HTTPS listener")
        base = {"hosts": None if host_problem else hosts, "literal_redirect_host": literal_redirect_host,
                "listen_port": listen_port, "requires_tls": requires_tls,
                "server_label": info["label"], "server_ref": ref, "server_index": info["index"],
                "opened_protocol_refusal": family_widened_reason,
                "extra": bool(host_problem),
                "client_cas": client_cas, "client_ca_problem": client_ca_problem,
                "on_plain": on_plain, "on_tls": on_tls, "source_on_tls": source_on_tls}
        # Resolve per-socket atomic server_name ownership (BEFORE expanding `.example.test` shorthand independently)
        # for BOTH HTTP and HTTPS so shadowed aliases on HTTPS (on HTTPS-only OR mixed HTTP+HTTPS servers) are
        # resolved before creating routes, placeholders, or host scopes.
        effective_plain_sockets = [
            (l["addr"], l["port"], self.effective_bind_family, False) for l in plain_eff
        ]
        effective_tls_sockets = [
            (l["addr"], l["port"], self.effective_bind_family, False) for l in tls_tcp_eff
        ]
        https_live_hosts, https_shadowed_clean, https_shadowed_affected, https_rejected_unit_hosts = (
            self._resolve_socket_aliases(
                "https", effective_tls_sockets, info["names"], info["index"], ref,
                bool(dropped_tls_for_ssl_conf or ssl_conf_refuse),
            )
            if (source_on_tls and effective_tls_sockets)
            else (list(source_hosts), set(), set(), set())
        )
        http_live_hosts, http_shadowed_clean, _http_shadowed_affected, http_rejected_unit_hosts = (
            self._resolve_socket_aliases(
                "http", effective_plain_sockets, info["names"], info["index"], ref, False,
            )
            if (on_plain and effective_plain_sockets)
            else (list(source_hosts), set(), set(), set())
        )
        # If a non-default mixed HTTP+HTTPS server has ALL of its HTTPS aliases shadowed by an earlier clean HTTPS
        # owner, drop its HTTPS side completely (including ssl_conf_refuse / HTTPS redirect promotion) so it stays
        # HTTP-only and never forwards or poisons the earlier clean HTTPS owner under --tls-only.
        # If this server owns the HTTPS default_server fallback, preserve its HTTPS fallback even when its named
        # aliases were shadowed on HTTPS.
        is_https_default = (
            settings.main_https_port is not None
            and self.default_server.get((settings.main_https_port, True)) == info["index"]
        )
        is_http_default = (
            settings.main_http_port is not None
            and self.default_server.get((settings.main_http_port, False)) == info["index"]
        )
        # Secondary per-protocol projection `(base_overrides, is_https)` when a dual-protocol server has
        # distinct accepted alias sets (or a per-protocol default fallback) on HTTP vs HTTPS.
        secondary_projection: tuple[dict, bool] | None = None
        if (on_plain and source_on_tls and effective_tls_sockets and source_hosts
                and not is_https_default
                and not https_live_hosts and https_shadowed_clean and not https_shadowed_affected
                and not source_host_problem):
            on_tls = False
            source_on_tls = False
            dropped_tls_for_ssl_conf = False
            if ssl_conf_refuse:
                ssl_conf_refuse = False
                scope.problems = [p for p in scope.problems if "ssl_conf_command" not in p]
            base["on_tls"] = False
            base["source_on_tls"] = False
            base["requires_tls"] = False
            self.dropped_tls_servers.add(info["index"])
        if on_tls and reject_hs in (None, "off"):  # a server that rejects every handshake accepts no TLS version
            tls_problem = self._listener_tls(server, ref)
            if tls_problem:
                scope.problems.append(tls_problem)
        dropped_tls_exact = (
            list(https_live_hosts)
            if ((dropped_tls_for_ssl_conf or (ssl_conf_refuse and host_problem)) and https_live_hosts)
            else []
        )
        # Suppress aliases shadowed by an earlier clean owner (and shorthand `.example.test` units rejected as a unit
        # by NGINX when the apex/wildcard collided) BEFORE emitting routes or HostScopes.
        if base["hosts"]:
            deduped_hosts: list[str] = []
            seen_host_keys: set[str] = set()
            for h in base["hosts"]:
                hk = h.lower()
                if hk not in seen_host_keys:
                    seen_host_keys.add(hk)
                    deduped_hosts.append(h)
            base["hosts"] = deduped_hosts
            if not on_plain and on_tls:
                blocked = https_shadowed_clean | https_rejected_unit_hosts
                if blocked:
                    remaining_hosts = [h for h in base["hosts"] if h.lower() not in blocked]
                    if not remaining_hosts:
                        self.report.warning("nginx-duplicate-server-name", ref,
                                            "All HTTPS server_name entries on this server are shadowed by an earlier "
                                            "server block on the same socket; skipped.")
                        return
                    base["hosts"] = remaining_hosts
            elif on_plain and not on_tls:
                blocked = http_shadowed_clean | http_rejected_unit_hosts
                if blocked:
                    remaining_hosts = [h for h in base["hosts"] if h.lower() not in blocked]
                    if not remaining_hosts:
                        self.report.warning("nginx-duplicate-server-name", ref,
                                            "All HTTP server_name entries on this server are shadowed by an earlier "
                                            "server block on the same socket; skipped.")
                        return
                    base["hosts"] = remaining_hosts
            elif on_plain and on_tls:
                # Dual-protocol server: compute accepted aliases independently per listener so an alias
                # shadowed on one protocol (e.g. HTTP) is NEVER dropped from the other protocol (e.g. HTTPS),
                # where dropping it would let traffic fall through to an unrelated default backend.
                http_blocked = http_shadowed_clean | http_rejected_unit_hosts
                https_blocked = https_shadowed_clean | https_rejected_unit_hosts
                remaining_http = [h for h in base["hosts"] if h.lower() not in http_blocked]
                remaining_https = [h for h in base["hosts"] if h.lower() not in https_blocked]
                if remaining_http == remaining_https:
                    if not remaining_http:
                        if is_https_default and not ssl_conf_refuse and not dropped_tls_for_ssl_conf:
                            on_plain = False
                            base["on_plain"] = False
                            base["requires_tls"] = True
                            base["hosts"] = []
                            self.dropped_tls_servers.add(info["index"])
                        elif is_http_default:
                            on_tls = False
                            source_on_tls = False
                            base["on_tls"] = False
                            base["source_on_tls"] = False
                            base["requires_tls"] = False
                            base["hosts"] = []
                            self.dropped_tls_servers.add(info["index"])
                        else:
                            self.report.warning("nginx-duplicate-server-name", ref,
                                                "All server_name entries on this server are shadowed by an earlier "
                                                "server block on the same socket; skipped.")
                            return
                    elif len(remaining_http) < len(base["hosts"]):
                        self.report.warning("nginx-duplicate-server-name", ref,
                                            "One or more server_name entries on this server are shadowed by an earlier "
                                            "server block on the same socket and were dropped.")
                        base["hosts"] = remaining_http
                elif remaining_http and remaining_https:
                    # Distinct non-empty accepted alias sets on HTTP vs HTTPS: emit each protocol's own
                    # projection and HostScope so --tls-only preserves all HTTPS aliases and HTTP preserves all
                    # unshadowed HTTP aliases without cross-protocol leakage.
                    on_tls = False
                    source_on_tls = False
                    base["on_tls"] = False
                    base["source_on_tls"] = False
                    base["requires_tls"] = False
                    base["hosts"] = remaining_http
                    self.dropped_tls_servers.add(info["index"])
                    secondary_projection = (
                        {"hosts": remaining_https, "on_plain": False, "on_tls": True,
                         "source_on_tls": True, "requires_tls": True},
                        True,
                    )
                    self.report.warning("nginx-duplicate-server-name", ref,
                                        "One or more server_name entries on this server are shadowed on one listener "
                                        "by an earlier server block; HTTP and HTTPS aliases were projected separately.")
                elif remaining_http and not remaining_https:
                    on_tls = False
                    source_on_tls = False
                    base["on_tls"] = False
                    base["source_on_tls"] = False
                    base["requires_tls"] = False
                    base["hosts"] = remaining_http
                    self.dropped_tls_servers.add(info["index"])
                    if is_https_default and not ssl_conf_refuse and not dropped_tls_for_ssl_conf:
                        secondary_projection = (
                            {"hosts": [], "on_plain": False, "on_tls": True,
                             "source_on_tls": True, "requires_tls": True},
                            True,
                        )
                elif remaining_https and not remaining_http:
                    on_plain = False
                    base["on_plain"] = False
                    base["requires_tls"] = True
                    base["hosts"] = remaining_https
                    self.dropped_tls_servers.add(info["index"])
                    if is_http_default:
                        secondary_projection = (
                            {"hosts": [], "on_plain": True, "on_tls": False,
                             "source_on_tls": False, "requires_tls": False},
                            False,
                        )
        if partial_listener_default:
            fallback_proto = "https" if is_https_default else "http"
            named_proto = "http" if is_https_default else "https"
            has_fallback_projection = (
                base["hosts"] == []
                or (secondary_projection is not None and secondary_projection[0]["hosts"] == [])
            )
            self.plan.deferred_listener_defaults.append(
                (ref, fallback_proto, named_proto, info["index"], has_fallback_projection)
            )
        if source_host_problem:
            # NGINX selects the virtual server before matching locations, so an unrepresentable regex/wildcard
            # server_name owns both its regex matches and any UNSHADOWED representable aliases across ALL paths ('/')
            # on every active protocol. Dynamic $hostname resolves to an unknown exact name at runtime, so it
            # conservatively claims all named hosts as well.
            has_dynamic_hostname = any(not name.startswith("~") and "$" in name for name in info["names"])
            if on_plain:
                self._record_all_path_unrepresentable("http", ref, "server_name is not representable on HTTP listener")
                if has_dynamic_hostname:
                    self.owned_hosts_by_proto["http"].mark_unindexable(ref)
                elif http_live_hosts:
                    self.owned_hosts_by_proto["http"].add(ref, http_live_hosts)
            if on_tls or dropped_tls_for_ssl_conf or ssl_conf_refuse:
                self._record_all_path_unrepresentable(
                    "https", ref, "server_name is not representable on affected HTTPS listener"
                )
                if has_dynamic_hostname:
                    self.owned_hosts_by_proto["https"].mark_unindexable(ref)
                elif https_live_hosts:
                    self.owned_hosts_by_proto["https"].add(ref, https_live_hosts)
        server_return = next((d for d in server.block or [] if d.name == "return"), None)
        https_fb_problems = list(scope.problems)
        http_fb_problems = list(scope.problems)
        for condition in server_if:
            if _is_https_redirect_if(condition, literal_redirect_host) and tls_ports:
                # On any HTTP-only projection (`http_fb_problems` or a demoted HTTP-only `base`),
                # `if ($scheme = http)` cannot be enforced without HTTPS — refuse the HTTP projection while
                # keeping the HTTPS projection (`https_fb_problems`) unrefused since `$scheme = http` is a no-op on HTTPS.
                http_fb_problems.append("an 'if' block is not supported")
                if on_tls or dropped_tls_for_ssl_conf or ssl_conf_refuse:
                    base["requires_tls"] = True
                    settings.https_redirect_seen = True
                    continue
                scope.problems.append("an 'if' block is not supported")
                continue
            scope.problems.append("an 'if' block is not supported")
            https_fb_problems.append("an 'if' block is not supported")
            http_fb_problems.append("an 'if' block is not supported")
        if server_return is not None:
            ret_kind, ret_path = ("hostonly", None) if base["hosts"] else ("prefix", "/")
            if _is_https_redirect(server_return.args, literal_redirect_host) and not tls_ports:
                route = self._new_route(base, ret_path, ret_kind, ref + " return")
                route.https_redirect = True  # type: ignore[attr-defined]
                for problem in scope.problems:
                    route.refuse(problem)
                self.redirect_servers.append((ref, info, base, [route]))
                return
            route = self._new_route(base, ret_path, ret_kind, ref + " return")
            self.client_limit_routes.append((route, scope.client_limits))
            self._apply_return(route, server_return.args, scope)
            for problem in scope.problems:
                route.refuse(problem)
            self.plan.routes.append(route)
            if base["on_tls"]:
                self.https_routes_by_server.setdefault(info["index"], []).append(route)
                self.https_server_coverage[info["index"]] = (base["hosts"] == [], tuple(base["hosts"] or ()))
            self._note_catch_all(info, base, [route])
            if base["hosts"]:
                self._add_host_scope(info["index"], ref, base["hosts"], listen_port, self._base_scope_protocols(base))
            if dropped_tls_exact:
                self._emit_dropped_tls_host_placeholders(info["index"], ref, info["label"], dropped_tls_exact, [route])
            if secondary_projection is not None:
                sec_overrides, sec_tls = secondary_projection
                sec_base = dict(base, **sec_overrides)
                sec_kind, sec_path = ("hostonly", None) if sec_base["hosts"] else ("prefix", "/")
                sec_route = self._new_route(sec_base, sec_path, sec_kind, ref + " return")
                self.client_limit_routes.append((sec_route, scope.client_limits))
                self._apply_return(sec_route, server_return.args, scope)
                for problem in (https_fb_problems if sec_tls else http_fb_problems):
                    sec_route.refuse(problem)
                self.plan.routes.append(sec_route)
                if sec_tls:
                    self.https_routes_by_server.setdefault(info["index"], []).append(sec_route)
                    self.https_server_coverage[info["index"]] = (sec_base["hosts"] == [], tuple(sec_base["hosts"] or ()))
                self._note_catch_all(info, sec_base, [sec_route])
                if sec_base["hosts"]:
                    self._add_host_scope(info["index"], ref, sec_base["hosts"], listen_port,
                                         self._base_scope_protocols(sec_base))
            return
        locations = [d for d in server.block or [] if d.name == "location"]
        if not locations:
            self._note_catch_all(info, base, [])
            if base["hosts"]:
                self._add_host_scope(info["index"], ref, base["hosts"], listen_port, self._base_scope_protocols(base))
            if secondary_projection is not None:
                sec_overrides, _sec_tls = secondary_projection
                sec_base = dict(base, **sec_overrides)
                self._note_catch_all(info, sec_base, [])
                if sec_base["hosts"]:
                    self._add_host_scope(info["index"], ref, sec_base["hosts"], listen_port,
                                         self._base_scope_protocols(sec_base))
            if dropped_tls_exact:
                self._emit_dropped_tls_host_placeholders(info["index"], ref, info["label"], dropped_tls_exact, [])
            self.report.warning("nginx-no-locations", ref, "Server has no locations (static files); skipped.")
            return
        static_loc_paths = {
            loc.args[-1]
            for loc in locations
            if len(loc.args) == 1 or (len(loc.args) == 2 and loc.args[0] in ("=", "^~"))
        }
        routes = []
        for location in locations:
            route = self._location(location, scope, base, allow_https_redirect=not tls_ports,
                                   static_loc_paths=static_loc_paths)
            if route is not None:
                routes.append(route)
        if routes and not tls_ports and all(getattr(route, "https_redirect", False) for route in routes):
            self.redirect_servers.append((ref, info, base, routes))
            return
        for route in routes:
            if getattr(route, "https_redirect", False):
                if route.termination and not route.refusals:
                    route.https_redirect = False  # type: ignore[attr-defined]
                else:
                    route.refuse("HTTP-to-HTTPS redirect location mixed with non-redirect locations")
        _check_precedence(routes)
        self.plan.routes.extend(routes)
        if base["on_tls"]:
            self.https_routes_by_server.setdefault(info["index"], []).extend(routes)
            self.https_server_coverage[info["index"]] = (base["hosts"] == [], tuple(base["hosts"] or ()))
        self._note_catch_all(info, base, routes)
        if base["hosts"]:
            self._add_host_scope(info["index"], ref, base["hosts"], listen_port, self._base_scope_protocols(base))
        if dropped_tls_exact:
            self._emit_dropped_tls_host_placeholders(info["index"], ref, info["label"], dropped_tls_exact, routes)
        if secondary_projection is not None:
            sec_overrides, sec_tls = secondary_projection
            sec_base = dict(base, **sec_overrides)
            sec_scope = replace(scope, problems=list(https_fb_problems if sec_tls else http_fb_problems))
            sec_routes = []
            for location in locations:
                sec_route = self._location(location, sec_scope, sec_base, allow_https_redirect=False,
                                           static_loc_paths=static_loc_paths)
                if sec_route is not None:
                    sec_routes.append(sec_route)
            if sec_routes:
                _check_precedence(sec_routes)
                self.plan.routes.extend(sec_routes)
                if sec_tls:
                    self.https_routes_by_server.setdefault(info["index"], []).extend(sec_routes)
                    self.https_server_coverage[info["index"]] = (sec_base["hosts"] == [], tuple(sec_base["hosts"] or ()))
                self._note_catch_all(info, sec_base, sec_routes)
            if sec_base["hosts"]:
                self._add_host_scope(info["index"], ref, sec_base["hosts"], listen_port,
                                     self._base_scope_protocols(sec_base))

    def _retain_skipped_tcp_ownership(self, info: dict, listens: list[dict], ref: str,
                                      on_plain: bool, on_tls: bool,
                                      source_hosts: list[str], source_host_problem: bool,
                                      fallback_reason: str) -> None:
        """Retain main-port ownership for a server skipped due to invalid listens or bind-address conflict."""
        settings = self.plan.settings
        has_dynamic_hostname = any(not name.startswith("~") and "$" in name for name in info["names"])
        for proto, port, is_ssl, active in (
            ("http", settings.main_http_port, False, on_plain),
            ("https", settings.main_https_port, True, on_tls),
        ):
            if not active:
                continue
            matching_eff = [
                listen for listen in listens
                if listen["ssl"] == is_ssl and listen["port"] == port
                and _listen_matches_family(listen, self.effective_bind_family)
                and (not is_ssl or not listen.get("http3"))
            ]
            if not matching_eff:
                continue
            if self.bind_conflict and any(listen["addr"] for listen in matching_eff):
                self.collapsed_bind_protocols.setdefault(proto, []).append(ref)
            else:
                eff_sockets = [
                    (listen["addr"], listen["port"], self.effective_bind_family, False)
                    for listen in matching_eff
                ]
                accepted_hosts, _sc, _sa, _rej = self._resolve_socket_aliases(
                    proto, eff_sockets, info["names"], info["index"], ref, True,
                )
                if has_dynamic_hostname:
                    self.owned_hosts_by_proto[proto].mark_unindexable(ref)
                if accepted_hosts:
                    self.owned_hosts_by_proto[proto].add(ref, accepted_hosts)
                    self._add_host_scope(info["index"], ref, accepted_hosts, None, frozenset({proto}))
                if (source_host_problem or not source_hosts
                        or self.default_server.get((port, is_ssl)) == info["index"]):
                    self._record_all_path_unrepresentable(proto, ref, fallback_reason)

    def _resolve_socket_aliases(self, proto: str, sockets: list[tuple], raw_names: list[str],
                                server_index: int, ref: str, owner_affected: bool,
                                ) -> tuple[list[str], set[str], set[str], set[str]]:
        """Resolve server_name ownership per socket in exact token order (matching NGINX ``ngx_hash_add_key``).

        Returns ``(live_hosts, shadowed_by_clean, shadowed_by_affected, rejected_unit_hosts)``.
        Matches NGINX 1.28.0 ``ngx_hash.c`` semantics:
        * Collisions are checked in token order, including within a single server (so
          ``server_name example.test .example.test`` keeps ``example.test`` and ignores the shorthand
          rather than emitting ``*.example.test``).
        * For ``.example.test``, NGINX inserts the exact apex ``example.test`` into the exact-name hash
          BEFORE checking ``*.example.test`` in the wildcard-head hash. If ``example.test`` already exists,
          the shorthand is rejected immediately without reserving ``*.example.test``. If ``example.test``
          was free but ``*.example.test`` already exists, the shorthand is rejected as a whole while
          ``example.test`` remains reserved against later servers (tracked in ``reserved_socket_hosts``
          separately from live aliases in ``first_host_owner``).
        """
        sockets = list(dict.fromkeys(sockets))
        live_hosts: list[str] = []
        live_keys: set[str] = set()
        shadowed_clean: set[str] = set()
        shadowed_affected: set[str] = set()
        rejected_unit_hosts: set[str] = set()
        for raw_name in raw_names:
            unit, _prob = _expand_name_unit(raw_name)
            if not unit:
                continue
            if len(unit) == 1:
                host = unit[0]
                h = host.lower()
                if h in live_keys:
                    continue
                collided_clean = False
                collided_affected = False
                for sock_key in sockets:
                    existing = self.reserved_socket_hosts.get((proto, sock_key, h))
                    if existing is not None:
                        if existing[2]:
                            collided_affected = True
                        else:
                            collided_clean = True
                if collided_clean or collided_affected:
                    if collided_affected:
                        shadowed_affected.add(h)
                    else:
                        shadowed_clean.add(h)
                    continue
                for sock_key in sockets:
                    self.reserved_socket_hosts[(proto, sock_key, h)] = (server_index, ref, owner_affected)
                    self.first_host_owner[(proto, sock_key, h)] = (server_index, ref, owner_affected)
                live_hosts.append(host)
                live_keys.add(h)
                continue

            # Shorthand `.example.test` unit -> [apex, *.example.test]
            apex_host, wc_host = unit[0], unit[1]
            apex, wc = apex_host.lower(), wc_host.lower()
            # Step 1: check exact apex in reserved_socket_hosts FIRST (including earlier tokens in same server).
            apex_collided_clean = False
            apex_collided_affected = False
            for sock_key in sockets:
                existing = self.reserved_socket_hosts.get((proto, sock_key, apex))
                if existing is not None:
                    if existing[2]:
                        apex_collided_affected = True
                    else:
                        apex_collided_clean = True
            if apex_collided_clean or apex_collided_affected:
                # Shorthand rejected immediately; do NOT reserve `wc` (`*.example.test`), and never emit `wc`
                # unless it was already legitimately claimed live earlier in this same server.
                for k in (apex, wc):
                    if k not in live_keys:
                        rejected_unit_hosts.add(k)
                        if apex_collided_affected:
                            shadowed_affected.add(k)
                        else:
                            shadowed_clean.add(k)
                continue

            # Step 2: reserve exact apex in `reserved_socket_hosts` (NOT live yet), then check wildcard-head `wc`.
            wc_collided_clean = False
            wc_collided_affected = False
            for sock_key in sockets:
                existing_wc = self.reserved_socket_hosts.get((proto, sock_key, wc))
                if existing_wc is not None:
                    if existing_wc[2]:
                        wc_collided_affected = True
                    else:
                        wc_collided_clean = True
            if wc_collided_clean or wc_collided_affected:
                # Reserve `apex` without making it live (exact ngx_hash.c behavior: later servers claiming
                # `example.test` see the reservation and are also rejected, while this server gets neither).
                for sock_key in sockets:
                    self.reserved_socket_hosts[(proto, sock_key, apex)] = (server_index, ref, False)
                for k in (apex, wc):
                    if k not in live_keys:
                        rejected_unit_hosts.add(k)
                        if wc_collided_affected:
                            shadowed_affected.add(k)
                        else:
                            shadowed_clean.add(k)
                continue

            # Step 3: both apex and wildcard succeeded -> record live ownership for both.
            for sock_key in sockets:
                self.reserved_socket_hosts[(proto, sock_key, apex)] = (server_index, ref, owner_affected)
                self.reserved_socket_hosts[(proto, sock_key, wc)] = (server_index, ref, owner_affected)
                self.first_host_owner[(proto, sock_key, apex)] = (server_index, ref, owner_affected)
                self.first_host_owner[(proto, sock_key, wc)] = (server_index, ref, owner_affected)
            live_hosts.extend(unit)
            live_keys.update((apex, wc))
        # A later token in the same server (e.g. `server_name example.test .example.test *.example.test`)
        # can legitimately accept an alias that an earlier rejected shorthand left unreserved; never drop
        # accepted live keys because of an earlier rejected shorthand.
        rejected_unit_hosts -= live_keys
        shadowed_clean -= live_keys
        shadowed_affected -= live_keys
        return live_hosts, shadowed_clean, shadowed_affected, rejected_unit_hosts

    def _record_all_path_unrepresentable(self, protocol: str, ref: str, reason: str) -> None:
        self.all_path_unrepresentable.setdefault(protocol, []).append((ref, reason))

    def _emit_all_path_unrepresentable_markers(self) -> None:
        """Attach protocol-scoped ownership indices to Plan (applied after frontend selection) and emit markers."""
        for protocol in ("http", "https"):
            collapsed_refs = self.collapsed_bind_protocols.get(protocol)
            if collapsed_refs:
                self.plan.collapsed_protocols[protocol] = list(collapsed_refs)
            owned_index = self.owned_hosts_by_proto[protocol]
            if owned_index.refs:
                self.plan.owned_hosts_by_proto[protocol] = owned_index
            if protocol == "https":
                affected_dups: dict[str, tuple[int, str]] = {}
                for (entry_proto, _sock_key, host), (owner_idx, owner_ref, affected) in self.first_host_owner.items():
                    if entry_proto == "https" and affected:
                        prev = affected_dups.get(host)
                        if prev is None or owner_idx < prev[0]:
                            affected_dups[host] = (owner_idx, owner_ref)
                if affected_dups:
                    self.plan.duplicate_hosts_by_proto["https"] = affected_dups
            entries = self.all_path_unrepresentable.get(protocol)
            if not entries:
                continue
            first_ref, reason = entries[0]
            count = len(entries)
            marker_ref = (
                f"{first_ref} ({protocol} unrepresentable host)"
                if count == 1
                else f"{first_ref} and {count - 1} other server(s) ({protocol} unrepresentable host)"
            )
            marker = RouteSpec(
                ref=marker_ref,
                name=f"nginx-{protocol}-unrepresentable-root",
                hosts=None,
                kind="prefix",
                path="/",
                requires_tls=(protocol == "https"),
                protocols=frozenset({protocol}),
                extra_conditions=True,
                synthetic_marker=True,
            )
            marker.refuse(reason)
            self.plan.routes.append(marker)

    def _add_host_scope(self, server_index: int, ref: str, hosts: list[str],
                        listen_port: int | None, protocols: frozenset[str] | None) -> None:
        """Append a HostScope and register every effective HTTPS HostScope for HTTP/3 parity checks."""
        added = self.server_add_headers.get(server_index)
        self.plan.host_scopes.append(HostScope(ref, list(hosts), listen_port, protocols=protocols,
                                               not_found_headers=added.on_answer(404) if added else AnswerHeaders()))
        if listen_port is None and (protocols is None or "https" in protocols):
            self.https_scope_hosts_by_server.setdefault(server_index, []).extend(hosts)

    def _emit_dropped_tls_host_placeholders(self, server_index: int, ref: str, label: str, exact_hosts: list[str],
                                            routes: list[RouteSpec]) -> None:
        """Preserve HTTPS hostname ownership for exact hosts when HTTPS was dropped or refused."""
        for src in routes:
            tls_route = RouteSpec(
                ref=src.ref + " (https)",
                name=f"{label}-https-{src.path or 'host'}",
                hosts=list(exact_hosts),
                kind=src.kind,
                path=src.path,
                requires_tls=True,
                protocols=frozenset({"https"}),
                report_prefix_siblings=src.report_prefix_siblings,
                synthetic_marker=True,
            )
            tls_route.refuse("ssl_conf_command custom OpenSSL TLS parameters cannot be reproduced per server")
            self.plan.routes.append(tls_route)
        self._add_host_scope(server_index, ref + " (https)", exact_hosts, None, frozenset({"https"}))

    def _note_catch_all(self, info: dict, base: dict, routes: list[RouteSpec]) -> None:
        """Remember the default servers, and their port-agnostic catch-all routes (checked for conflicts in run())."""
        if base["hosts"] == [] and base["listen_port"] is None:
            self.default_servers.setdefault(info["index"], set()).update(self._base_scope_protocols(base))
            if routes:
                self.catch_all_routes.setdefault(info["index"], []).extend(routes)

    def _note_default_scopes(self) -> None:
        """Keep the ``add_header`` values of the default servers' own 404, for each set of listeners Ferrum may open.

        One route answers for all of these listeners, so it gets only what every default server sends.
        """
        for opened in map(frozenset, (("http",), ("https",), ("http", "https"))):
            added = [self.server_add_headers[index] for index, listeners in self.default_servers.items()
                     if listeners & opened]
            if not added:
                continue
            answers = [headers.on_answer(404) for headers in added]
            shared = {name: value for name, value in answers[0].headers.items()
                      if all(answer.headers.get(name) == value for answer in answers)}
            other = [(name, value, "the default servers of the two main listeners do not both send this value, and "
                      "Ferrum has one 404 for both")
                     for answer in answers for name, value in answer.headers.items() if name not in shared]
            lost = [entry for answer in answers for entry in answer.lost]
            self.plan.default_scopes[opened] = HostScope(added[0].ref, [], not_found_headers=AnswerHeaders(
                shared, (*lost, *_lost_header_entries("nginx default servers", other))))

    def _resolve_https_redirects(self) -> None:
        """Fold plaintext HTTP-to-HTTPS redirect servers away only when live HTTPS exists and no other plain routes do.

        If another plaintext server keeps Ferrum's HTTP listener open, no live (unrefused) HTTPS route exists in the
        input, or a redirect server carries refusals or local-answering plugins, keep its routes as fail-closed refused
        placeholders so a broader wildcard/default plaintext server cannot absorb the redirected host's traffic.
        Final fold confirmation happens in the emitter once all validation and client-CA checks complete.
        """
        if not self.redirect_servers:
            return
        local_plugins = {"cors", "basic_auth", "key_auth", "jwt_auth", "ip_restriction", "rate_limiting",
                         "request_termination"}
        has_live_https = any(not r.skip and not r.refusals and "https" in (r.protocols or ())
                             for r in self.plan.routes)
        has_other_plain = any(not r.skip and not r.requires_tls and r.listen_port is None for r in self.plan.routes)
        can_fold = (
            has_live_https
            and not has_other_plain
            and all(
                base["listen_port"] is None and not base["extra"]
                and all(not r.refusals and not any(p.name in local_plugins for p in r.plugins) for r in routes)
                for _, _, base, routes in self.redirect_servers
            )
        )
        if can_fold:
            for ref, _info, base, routes in self.redirect_servers:
                for route in routes:
                    if base["hosts"] and len(routes) == 1 and route.kind == "prefix" and route.path == "/" \
                            and route.methods is None:
                        route.kind, route.path = "hostonly", None
                    route.skip = True
                    route.skip_reason = "HTTPS redirect"
                    route.https_redirect_fold = ("nginx-https-redirect", ref)
                self.plan.routes.extend(routes)
            return
        for ref, info, base, routes in self.redirect_servers:
            for route in routes:
                if base["hosts"] and len(routes) == 1 and route.kind == "prefix" and route.path == "/" \
                        and route.methods is None:
                    route.kind, route.path = "hostonly", None
                route.refuse("HTTP-to-HTTPS redirect server cannot be folded away alongside other plaintext routes, "
                             "without a live HTTPS server, or with local policies/errors")
            _check_precedence(routes)
            self.plan.routes.extend(routes)
            self._note_catch_all(info, base, routes)
            if base["hosts"]:
                self._add_host_scope(info["index"], ref, base["hosts"], base["listen_port"],
                                     self._base_scope_protocols(base))

    def _apply_ssl_reject_handshake(self, infos: list[dict]) -> None:
        """If any server on the main TLS listener enables ssl_reject_handshake, refuse every HTTPS route."""
        port = self.plan.settings.main_https_port
        if port is None:
            return
        rejecting = []
        for info in infos:
            on_main_tls = any(
                not l.get("invalid")
                and l["ssl"]
                and not l.get("http3")
                and _listen_matches_family(l, self.effective_bind_family)
                and l["port"] == port
                for l in info["listens"]
            )
            if not on_main_tls:
                continue
            setting = self._tls_setting(info["directive"], "ssl_reject_handshake")
            if setting is not None and setting != "off":
                rejecting.append(info)
        if not rejecting:
            return
        https_routes = [r for r in self.plan.routes
                        if not r.skip and (r.requires_tls or "https" in (r.protocols or ()))]
        if not https_routes:
            return
        unrefused = [r for r in https_routes if not r.refusals]
        for route in https_routes:
            route.refuse("a server on the main TLS listener enables ssl_reject_handshake (SNI admission control), "
                         "which Ferrum's HTTPS listener cannot reproduce")
        if unrefused:
            refs = ", ".join(info["ref"] for info in rejecting[:3])
            self.report.error("nginx-ssl-reject-handshake", refs,
                              "A server on the main TLS listener enables ssl_reject_handshake, rejecting TLS "
                              "handshakes for matched/unknown SNIs before HTTP routing. Ferrum's HTTPS listener "
                              f"completes every handshake with its frontend certificate, so all {len(https_routes)} "
                              "HTTPS route(s) were refused (fail closed).",
                              "Keep SNI handshake rejection on a front proxy, or remove ssl_reject_handshake only if "
                              "accepting handshakes for those SNIs is acceptable, then convert again.")

    def _refuse_conflicting_defaults(self) -> None:
        """Different default servers on the main plaintext and TLS listeners cannot share one catch-all tier.

        Ferrum serves port-agnostic routes on both listeners, so each server's catch-all routes would also answer
        unknown host names on the listener where the other server is the default. Neither envelope is kept.
        When no live plaintext route exists (so Ferrum disables the plaintext listener in TLS-only mode), a
        refused plaintext-only catch-all route (such as a rejected literal-host redirect) is skipped rather than
        taking down the valid HTTPS default server.
        """
        has_live_plain = any(
            not r.skip and not r.refusals and not r.requires_tls and r.listen_port is None
            for r in self.plan.routes
        )
        has_live_https = any(
            not r.skip and not r.refusals and "https" in (r.protocols or ())
            for r in self.plan.routes
        )
        if has_live_https and not has_live_plain:
            for idx, routes in list(self.catch_all_routes.items()):
                if all(r.refusals and not r.requires_tls and r.protocols == frozenset({"http"}) for r in routes):
                    for r in routes:
                        r.skip = True
                        r.skip_reason = "refused plaintext catch-all omitted in TLS-only mode"
                        self.report.error("nginx-redirect-refused", r.ref,
                                          f"Plaintext default route could not be migrated ({'; '.join(r.refusals)}); "
                                          "omitted because Ferrum's TLS-only profile disables the plaintext listener.")
                    del self.catch_all_routes[idx]
        if len(self.catch_all_routes) < 2:
            return
        if any(idx in self.dropped_tls_servers for idx in self.catch_all_routes):
            per_server_protos = [
                {p for r in routes if not r.skip for p in (r.protocols or ())}
                for routes in self.catch_all_routes.values()
            ]
            if (all(len(p) == 1 for p in per_server_protos)
                    and len({next(iter(p)) for p in per_server_protos}) == len(per_server_protos)):
                # Strictly disjoint single-listener defaults (e.g., HTTP-only after dropping HTTPS for
                # ssl_conf_command vs HTTPS-only): the emitter opens at most one of the two listeners.
                return
        for routes in self.catch_all_routes.values():
            for route in routes:
                route.refuse("another server is the default server on the other main listener; Ferrum's port-agnostic "
                             "catch-all tier cannot keep the two default servers apart")
        self.report.error("nginx-default-server-conflict", "nginx default servers",
                          f"{len(self.catch_all_routes)} different servers are default servers on the main plaintext "
                          "and TLS listeners. Ferrum serves catch-all routes on both listeners, so unknown host names "
                          "on one listener would reach the other default server's routes. Their catch-all routes were "
                          "refused (fail closed).",
                          "Use one default server for both main listeners in the source, or serve them from separate "
                          "Ferrum frontends, then convert again.")

    def _names_covered_elsewhere(self, info: dict, listens: list[dict], hosts: list[str]) -> bool:
        """Whether another server sharing an effective listen socket has an accepted name covering one of ``hosts``."""
        sockets = {
            (listen["port"], listen["ssl"])
            for listen in listens
            if _listen_matches_family(listen, self.effective_bind_family)
            and (not listen["ssl"] or not listen.get("http3"))
        }
        if not sockets:
            return False
        for other in self.infos:
            if other is info:
                continue
            other_sockets = {
                (listen["port"], listen["ssl"])
                for listen in other["listens"]
                if not listen.get("invalid")
                and _listen_matches_family(listen, self.effective_bind_family)
                and (not listen["ssl"] or not listen.get("http3"))
            }
            shared = sockets & other_sockets
            if not shared:
                continue
            _, other_problem = _server_hosts(other["names"])
            if other_problem:
                continue
            for port, is_ssl in shared:
                other_hosts = self.accepted_hosts_by_socket.get((other["index"], port, is_ssl), [])
                if not other_hosts:
                    continue
                own_hosts = self.accepted_hosts_by_socket.get((info["index"], port, is_ssl), hosts)
                if any(matching.host_cover(outer, name) for outer in other_hosts for name in own_hosts):
                    return True
        return False

    def _base_protocols(self, base: dict) -> frozenset[str]:
        """Main listeners NGINX served this server's forwarding routes on (redirect-only HTTP excluded)."""
        protocols = set()
        if base["listen_port"] is None:
            if base["on_plain"] and not base["requires_tls"]:
                protocols.add("http")
            if base["on_tls"]:
                protocols.add("https")
        return frozenset(protocols)

    def _base_scope_protocols(self, base: dict) -> frozenset[str]:
        """Main listeners on which NGINX owns this server_name (including redirect-only HTTP and dropped TLS)."""
        protocols = set()
        if base["listen_port"] is None:
            if base["on_plain"]:
                protocols.add("http")
            if base["on_tls"] or base.get("source_on_tls"):
                protocols.add("https")
        return frozenset(protocols)

    def _new_route(self, base: dict, path: str, kind: str, ref: str) -> RouteSpec:
        route = RouteSpec(ref=ref, name=f"{base['server_label']}-{path}")
        route.source_server_index = base.get("server_index")
        route.opened_protocol_refusal = base.get("opened_protocol_refusal")
        route.hosts = None if base["hosts"] is None else list(base["hosts"])
        route.kind, route.path = kind, path
        route.listen_port = base["listen_port"]
        route.requires_tls = base["requires_tls"]
        route.protocols = self._base_protocols(base)
        if base["extra"]:
            route.extra_conditions = True
            route.refuse("server_name is not representable")
        route.client_cas = list(base["client_cas"])
        if base["client_ca_problem"]:
            route.refuse(base["client_ca_problem"])
        return route

    def _frontend_certificates(self, server: Directive, on_tls: bool) -> None:
        """Record the server's certificates. NGINX inherits the certificates and the keys from ``http`` separately and
        pairs them by position."""
        blocks = [server.block or [], *([self.http_directives] if on_tls else [])]
        certs, keys = (next(filter(None, ([d.args[0] for d in block if d.name == name and d.args] for block in blocks)),
                            []) for name in ("ssl_certificate", "ssl_certificate_key"))
        for index, cert in enumerate(certs):
            pair = (cert, *keys[index:index + 1])
            if len(pair) < 2 or any("$" in path or path.startswith(("data:", "engine:", "store:")) for path in pair):
                self.plan.settings.frontend_certs_unread = True
            else:
                self.plan.settings.frontend_cert_pairs.append(pair)

    def _tls_setting(self, server: Directive, name: str) -> str | None:
        """First value of an ``ssl_*`` directive in the server block, else inherited from ``http``."""
        for block in (server.block or [], self.http_directives):
            value = next((d.args[0] for d in block if d.name == name and d.args), None)
            if value is not None:
                return value
        return None

    def _listener_tls(self, server: Directive, ref: str) -> str | None:
        """Record the server's TLS versions, cipher suites and groups; a refusal reason when Ferrum has none of them.

        Every server of the main HTTPS port counts, also the default one: NGINX may apply its ssl_protocols to the
        other servers of the same address.
        """
        protocols: set[str] = set()
        for block in (server.block or [], self.http_directives):
            protocols = protocols or {arg.lower() for d in block if d.name == "ssl_protocols" for arg in d.args}
        protocols = protocols or {"tlsv1.2", "tlsv1.3"}
        versions = None
        if protocols <= {"sslv2", "sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}:
            versions = "tlsv1.2" in protocols, "tlsv1.3" in protocols
        return record_listener_tls(self.report, self.plan.settings, "nginx", ref, versions,
                                   self._tls_setting(server, "ssl_ciphers"),
                                   self._tls_setting(server, "ssl_ecdh_curve"))

    def _client_trust(self, server: Directive, ref: str, on_tls: bool) -> tuple[list[str], str | None]:
        """Client CA bundle this server required on Ferrum's TLS listener, or a refusal reason.

        The emitter decides whether one listener-wide bundle preserves every server's trust
        scope; this only records each server's own scope and never merges bundles.
        """
        verify = self._tls_setting(server, "ssl_verify_client") or "off"
        if verify == "off" or not on_tls:
            return [], None
        crl = self._tls_setting(server, "ssl_crl")
        ocsp = self._tls_setting(server, "ssl_ocsp")
        if crl or (ocsp and ocsp != "off"):
            self.report.error("nginx-client-ca", ref,
                              "Client certificate revocation checking (ssl_crl/ssl_ocsp) cannot be reproduced by "
                              "Ferrum's frontend client CA bundle. The server's routes were refused (fail closed).",
                              "Enforce client certificate revocation externally or wait for CRL/OCSP support before "
                              "serving this trust boundary.")
            return [], "client certificate revocation checking (ssl_crl/ssl_ocsp) cannot be reproduced"
        ca = self._tls_setting(server, "ssl_client_certificate")
        if ca is None and verify == "optional_no_ca":
            return [], None  # the certificate was never verified against a CA: no trust boundary to keep
        if ca is None or "$" in ca or ca.startswith("data:"):
            self.report.error("nginx-client-ca", ref,
                              "ssl_verify_client requires client certificates, but no single ssl_client_certificate "
                              "file path defines the trusted client CAs, so the original trust set cannot be "
                              "reproduced. The server's routes were refused (fail closed).",
                              "Write this server's client CA bundle to a file, configure it in a Ferrum frontend "
                              "dedicated to this trust boundary (FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH), and "
                              "validate it before serving traffic.")
            return [], "client certificate trust (ssl_verify_client) has no single client CA file to reproduce"
        if verify != "on":
            self.report.warning("nginx-mtls-optional", ref, "Optional client certificates become "
                                "mandatory under Ferrum's frontend client CA (stricter).")
        if self._tls_setting(server, "ssl_trusted_certificate"):
            self.report.warning("nginx-mtls-trusted-certificate", ref,
                                "ssl_trusted_certificate also trusted client certificate issuers in NGINX; Ferrum "
                                "trusts only the ssl_client_certificate bundle (stricter).")
        depth_problem = self._client_verify_depth(server, ref, verify)
        if depth_problem:
            return [], depth_problem
        return [ca], None

    def _client_verify_depth(self, server: Directive, ref: str, verify: str) -> str | None:
        """Compare ``ssl_verify_depth`` with Ferrum's fixed client certificate path limit; a refusal reason or None.

        NGINX (OpenSSL) admits a client certificate chain with at most ``ssl_verify_depth`` intermediate CAs
        (default 1), for every ``ssl_verify_client`` mode: a too-long chain is not one of the errors
        ``optional_no_ca`` tolerates. Ferrum Edge verifies client certificates with rustls-webpki, which has no
        configurable depth and accepts up to FERRUM_CLIENT_CHAIN_MAX_INTERMEDIATES intermediate CAs.
        """
        raw = self._tls_setting(server, "ssl_verify_depth")
        depth = 1 if raw is None else util.as_int(raw)
        if depth is None or depth < 0:
            self.report.error("nginx-ssl-verify-depth", ref,
                              "ssl_verify_depth is not a valid depth, so the client certificate chain limit cannot be "
                              "reproduced. The server's routes were refused (fail closed).")
            return "ssl_verify_depth is not a valid depth"
        if depth < FERRUM_CLIENT_CHAIN_MAX_INTERMEDIATES:
            setting = f"ssl_verify_depth {depth}" if raw is not None else "NGINX's default ssl_verify_depth 1"
            self.report.error("nginx-ssl-verify-depth", ref,
                              f"{setting} admits client certificate chains with at most {depth} intermediate CA(s) "
                              "below a trusted CA, whereas Ferrum Edge has no depth setting and accepts up to "
                              f"{FERRUM_CLIENT_CHAIN_MAX_INTERMEDIATES}, so client certificates from deeper sub-CAs, "
                              "which NGINX rejected, would be admitted. The server's routes were refused (fail "
                              "closed).",
                              "Check which CAs the ssl_client_certificate bundle trusts. If no client certificate "
                              "chain they can issue is deeper than this limit, or Ferrum's limit of "
                              f"{FERRUM_CLIENT_CHAIN_MAX_INTERMEDIATES} is acceptable, set ssl_verify_depth "
                              f"{FERRUM_CLIENT_CHAIN_MAX_INTERMEDIATES} in a copy of the input and convert again; "
                              "otherwise keep this trust boundary on NGINX.")
            return "ssl_verify_depth limits client certificate chains more than Ferrum Edge can"
        if depth > FERRUM_CLIENT_CHAIN_MAX_INTERMEDIATES:
            self.report.warning("nginx-ssl-verify-depth", ref,
                                f"ssl_verify_depth {depth}: Ferrum Edge accepts client certificate chains with at most "
                                f"{FERRUM_CLIENT_CHAIN_MAX_INTERMEDIATES} intermediate CAs and has no depth setting, "
                                "so deeper chains NGINX accepted are rejected (stricter).")
        return None

    # ------------------------------------------------------------ locations

    def _location(self, location: Directive, server_scope: _Scope, base: dict,
                  *, allow_https_redirect: bool = False,
                  static_loc_paths: set[str] | None = None) -> RouteSpec | None:
        args = location.args
        if len(args) == 1:
            modifier, path = None, args[0]
        elif len(args) == 2:
            modifier, path = args
        else:
            raise InputError(f"malformed location at line {location.line}")
        ref = f"nginx location '{safe_label((modifier + ' ' if modifier else '') + path, 64)}' in {base['server_ref']}"
        if path.startswith("@"):
            self.report.info("nginx-named-location", ref, "Named locations are only reachable internally; skipped.")
            return None
        if modifier == "=":
            route = self._new_route(base, path, "exact", ref)
        elif modifier in (None, "^~"):
            route = self._new_route(base, path, "prefix", ref)
            route.prefix_semantics = "string"
            # NGINX prefix locations are plain string prefixes (/api also matches /apix). Ferrum cannot
            # express that without widening the route, so the emitter reports sibling paths it cannot
            # route equivalently instead of dropping them silently.
            route.report_prefix_siblings = True
            if modifier == "^~":
                route.name += "-caret"
        elif modifier in ("~", "~*"):
            pattern = _nginx_regex(path, modifier == "~*")
            route = self._new_route(base, pattern or path, "regex", ref)
            if pattern is None:
                route.refuse("regex with top-level alternation cannot be anchored faithfully")
                route.extra_conditions = True
        else:
            raise InputError(f"unknown location modifier at line {location.line}")
        route.caret = modifier == "^~"  # type: ignore[attr-defined]
        block = location.block or []
        if any(d.name == "location" for d in block):
            route.refuse("nested locations are not migrated")
        if any(d.name == "if" for d in block):
            route.refuse("an 'if' block is not supported")
        scope = self.apply(server_scope, block, ref)
        self.client_limit_routes.append((route, scope.client_limits))
        scope.real_ip_post_read = self._client_ip_key(server_scope)[:3]
        for problem in scope.problems:
            route.refuse(problem)
        returns = [d for d in block if d.name == "return"]
        proxy = next((d for d in block if d.name in ("proxy_pass", "grpc_pass")), None)
        if (
            route.kind == "prefix"
            and path != "/"
            and path.endswith("/")
            and proxy is not None
            and path[:-1] not in (static_loc_paths or ())
        ):
            route.bare_path_redirect = True
            route.bare_path_headers = scope.add_headers.on_answer(301, redirect=True)
        route.not_found_headers = server_scope.add_headers.on_answer(404)
        access_config, deny_all, notes, access_problem = _access_policy(scope.arrays.get("access", []))
        for note in notes:
            self.report.warning("nginx-access-rules", ref, note)
        # NGINX answers 'return' in the rewrite phase, before the access phase, so rules it cannot reproduce do not
        # refuse such a location (an entry NGINX rejects outright still does: the source would not load).
        if access_problem and not (returns and access_problem == MAPPED_DENY_PROBLEM):
            route.refuse(access_problem)
        if returns:
            if allow_https_redirect and _is_https_redirect(returns[0].args, base["literal_redirect_host"]):
                route.https_redirect = True  # type: ignore[attr-defined]
                return route
            self._apply_return(route, returns[0].args, scope)
            return route
        if deny_all:
            route.termination = {"status_code": 403, "content_type": "application/json", "message": "Forbidden"}
            self._add_answer_headers(route, scope)
            return route
        if proxy is None:
            route.refuse("serves local content (no proxy_pass/grpc_pass/return)")
            return route
        self._apply_proxy(route, proxy, scope, ref)
        if scope.limit_rate_ref is not None:
            route.caveats.append(("error", "nginx-limit-rate", scope.limit_rate_ref,
                                  "limit_rate is not migrated: Ferrum does not limit the speed of a response, so "
                                  "clients can receive data faster than from NGINX.",
                                  "Limit the bandwidth in front of Ferrum or at the backend if clients rely on it "
                                  "being bounded."))
        if access_config:
            route.plugins.insert(0, PluginSpec("ip_restriction", access_config, ref))
            self._ip_control(route, scope)
        return route

    def _apply_return(self, route: RouteSpec, args: list[str], scope: _Scope) -> None:
        if not args:
            route.refuse("empty return")
            return
        if len(args) == 1 and not args[0].isdigit():
            code, value = 302, args[0]
        else:
            code = util.as_int(args[0]) or 0
            value = args[1] if len(args) > 1 else None
        if code == 444:
            # NGINX sends no response here, so there are no headers to keep.
            route.termination = {"status_code": 403, "content_type": "text/plain", "body": ""}
            self.report.warning("nginx-return-444", route.ref, "return 444 (close connection) becomes HTTP 403.")
            return
        if not 200 <= code <= 599:
            route.refuse("return status outside 200-599")
            return
        if value is not None and "$" in value:
            route.refuse("return with variables cannot be reproduced statically")
            return
        if code in (301, 302, 303, 307, 308):
            if not value or not header_value_ok(value, nonempty=True, strict_ws=True):
                route.refuse("redirect target is missing or not a valid header value")
                return
            route.termination = {"status_code": code, "headers": {"location": value}, "body": ""}
        elif code in (204, 205, 304):
            route.termination = {"status_code": code, "body": value or ""}
        elif not value:
            # A status-only return (or an empty text) answers with NGINX's own status page; the types map is not
            # consulted.
            route.termination = {"status_code": code, "content_type": "text/plain", "body": ""}
        else:
            content_type = self._return_content_type(route, scope)
            # Ferrum accepts surrounding whitespace in content_type.
            if not header_value_ok(content_type, nonempty=True) or not content_type.strip(" \t"):
                route.refuse("the effective default_type is not a representable Content-Type value")
                return
            route.termination = {"status_code": code, "content_type": content_type, "body": value}
        self._add_answer_headers(route, scope)

    def _add_answer_headers(self, route: RouteSpec, scope: _Scope) -> None:
        """Put the scope's ``add_header`` values on an answer NGINX sends itself (``return``, ``deny all``)."""
        own = route.termination.get("headers", {})
        added = scope.add_headers.on_answer(route.termination["status_code"], redirect=bool(own))
        if added.headers:
            route.termination["headers"] = {**own, **added.headers}
        route.caveats += added.lost

    def _return_content_type(self, route: RouteSpec, scope: _Scope) -> str:
        """The Content-Type NGINX gives a ``return`` text response (ngx_http_set_content_type).

        NGINX looks the request URI's extension up in the types map and otherwise uses ``default_type``. The answer
        is fixed only for an exact location; any other location answers URIs with every extension.
        """
        segment = (route.path or "").rsplit("/", 1)[-1] if route.kind == "exact" else ""
        dot = segment.rfind(".")
        # A dot that starts the last segment (/.env) does not begin an extension in NGINX's URI parser.
        extension = segment[dot + 1:].lower() if dot > 0 else ""
        if route.kind == "exact":
            if extension and scope.types_unread:
                # An unread types file at this level may map the extension (and overrides earlier entries).
                self.report.warning("nginx-return-content-type", route.ref,
                                    "NGINX answers this return with the media type its types map (an included types "
                                    "file, which is not read) gives the location's file extension; Ferrum answers "
                                    "with the type below instead.",
                                    "Check the emitted request_termination content_type.")
            return scope.types_map.get(extension, scope.default_type) if extension else scope.default_type
        if scope.types_unread or scope.types_map:
            self.report.info("nginx-return-content-type", route.ref,
                             "NGINX picks this return response's media type from the request URI's file extension "
                             "through its types map; Ferrum always answers with the default_type (URIs without an "
                             "extension match).")
        return scope.default_type

    def _apply_proxy(self, route: RouteSpec, directive: Directive, scope: _Scope, ref: str) -> None:
        if len(directive.args) != 1 or "$" in directive.args[0]:
            route.refuse(f"{directive.name} with variables or extra arguments is not migrated")
            return
        url = directive.args[0]
        grpc = directive.name == "grpc_pass"
        match = re.fullmatch(r"(?i)(https?|grpcs?)://([^/]+)(/.*)?", url)
        if not match or "@" in match.group(2):
            route.refuse(f"{directive.name} target is not an http(s)/grpc(s) URL")
            return
        scheme = "https" if match.group(1).lower() in ("https", "grpcs") else "http"
        hostport, uri = match.group(2), match.group(3)
        tls, tls_problems = self._tls(scope, grpc)
        if scheme == "https":
            for problem in tls_problems:
                route.refuse(problem)
        if _ascii_lower(hostport) in self.upstream_blocks:
            key = self._upstream(_ascii_lower(hostport), tls, scheme)
            route.backend = BackendRef(scheme=scheme, upstream_key=key) if key else None
            if key is None:
                route.refuse("upstream block is not representable")
        else:
            parsed = util.split_host_port(hostport, 443 if scheme == "https" else 80)
            if parsed is None:
                route.refuse("backend host/port is invalid")
                return
            if scheme == "https" and (tls.sni or tls.san_allow_list):
                key = "direct:" + upstream_key(*parsed, scheme, tls.key())
                if key not in self.plan.upstreams:
                    self.plan.upstreams[key] = UpstreamSpec(
                        key=key, name=f"{parsed[0]}-{parsed[1]}", ref=ref,
                        targets=[Target(parsed[0], parsed[1], 1)], tls=tls,
                    )
                route.backend = BackendRef(scheme=scheme, upstream_key=key)
            else:
                route.backend = BackendRef(scheme=scheme, host=parsed[0], port=parsed[1], tls=tls)
        if uri is not None:
            if route.kind == "regex":
                route.refuse("proxy_pass with a URI inside a regex location is invalid in NGINX")
            elif route.kind == "exact":
                # An exact location forwards exactly the URI (Ferrum: backend_path with an empty remainder).
                if uri != route.path:
                    route.strip = True
                    route.backend_path = uri
            else:
                route.strip = True
                route.backend_path, exact = replaced_prefix_backend_path("prefix", route.path, uri)
                if not exact and replaced_prefix_keeps_double_slash("prefix", route.path, uri):
                    self.report.warning("nginx-slash-mismatch", ref, "The proxy_pass URI ends with '/' but the "
                                        "location does not: NGINX keeps both slashes (/v1/ + /x = /v1//x), "
                                        "whereas Ferrum joins them with one (/v1/x).")
                elif not exact:
                    self.report.warning("nginx-slash-mismatch", ref, "The location ends with '/' but the proxy_pass "
                                        "URI does not: NGINX joins the rest of the path without a slash "
                                        "(/v1 + x = /v1x), whereas Ferrum inserts one (/v1/x).")
        # NGINX applies 60s connect/read/send timeouts when none is configured; Ferrum's defaults are shorter
        # (5s connect, 30s read and write), so the source defaults are written out.
        prefix = "grpc" if grpc else "proxy"
        for name, attr in (("connect", "connect_timeout_ms"), ("read", "read_timeout_ms"), ("send", "write_timeout_ms")):
            setattr(route, attr, scope.timeouts.get(f"{prefix}_{name}", NGINX_DEFAULT_TIMEOUT_MS))
        if route.backend is not None and route.backend.upstream_key:
            if f"{prefix}_connect" not in scope.timeouts:
                self.default_connect_routes.append((route, f"{prefix}_connect_timeout"))
            self._next_upstream(route, scope, grpc)
        self._headers(route, scope, grpc, ref)
        self._auth_and_limits(route, scope, ref)

    def _next_upstream(self, route: RouteSpec, scope: _Scope, grpc: bool) -> None:
        """Reproduce proxy_next_upstream/grpc_next_upstream for a route that uses an upstream block.

        NGINX passes a failed request to the next server of the group (default conditions ``error timeout``),
        at most ``*_next_upstream_tries`` times in total (0: no limit) and never to a server it already tried, so
        a pool of N servers gets at most N - 1 retries. Ferrum's ``retry`` rotates targets on each attempt.

        An effective Ferrum ``retry`` block makes Ferrum collect the whole request body before the first attempt
        (ferrum-edge ``docs/retry.md``, Request Body Handling). That matches NGINX's default
        ``proxy_request_buffering on``, but not ``proxy_request_buffering off`` or ``grpc_pass``, which stream the
        request; there the retry is not emitted, and the lost failover is reported instead.
        """
        prefix = "grpc" if grpc else "proxy"
        conditions = scope.next_upstream.get(prefix, ["error", "timeout"])
        if "off" in conditions:
            return
        servers = len(self.plan.upstreams[route.backend.upstream_key].targets)
        tries = scope.next_upstream_tries.get(prefix, 0)
        retries = min(servers - 1, tries - 1 if tries else servers - 1, util.MAX_RETRIES)
        if retries <= 0:
            return
        ref = route.ref
        if "invalid_header" in conditions:
            self.report.warning("nginx-next-upstream", ref,
                                f"{prefix}_next_upstream invalid_header is not reproduced: Ferrum does not pass a "
                                "request with an invalid backend response to the next server.")
        if "non_idempotent" in conditions:
            self.report.warning("nginx-next-upstream", ref,
                                f"{prefix}_next_upstream non_idempotent is not reproduced: Ferrum retries POST and "
                                "PATCH only when the connection failed, never after a response status.")
        if grpc or scope.request_buffering_off:
            reason = ("grpc_pass streams the request" if grpc else
                      "proxy_request_buffering off streams the request body")
            self.report.warning("nginx-next-upstream", ref,
                                f"Passing a failed request to the next server ({prefix}_next_upstream) is not "
                                f"migrated: {reason}, and a Ferrum retry block would make Ferrum collect the whole "
                                "request before contacting the backend (breaking streaming uploads and client- or "
                                "bidirectional-streaming RPCs). A request to a failed server fails instead.",
                                "Add health checks to the Ferrum upstream so failed servers leave the rotation.")
            return
        # The retry block makes Ferrum hold the whole body in memory within FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES, which
        # an upload above that budget can never fit. Where the source allows such uploads and only NGINX's implicit
        # default asks for the failover, the failover is left off; an explicit setting is kept (and reported).
        explicit = prefix in scope.next_upstream or prefix in scope.next_upstream_tries
        body_size = scope.body_size if scope.body_size is not None else NGINX_DEFAULT_BODY_SIZE
        if not explicit and (body_size == 0 or body_size > FERRUM_DEFAULT_REQUEST_BUFFER_TOTAL_BYTES):
            limit = "0 (unlimited)" if body_size == 0 else "above 256 MiB"
            self.report.warning("nginx-next-upstream-body-size", ref,
                                "NGINX's default failover to the next server (proxy_next_upstream error timeout) is "
                                f"not migrated for this route: its client_max_body_size is {limit}, and a Ferrum "
                                "retry block makes Ferrum hold the whole request body in memory within "
                                "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES (256 MiB by default, shared by all requests), "
                                "which refuses any larger upload (and any body above 4 GiB - 1 byte, whatever the "
                                "budget). A request to a failed server fails instead.",
                                "Add health checks to the Ferrum upstream so failed servers leave the rotation, or, "
                                "if this location's uploads fit the budget, set proxy_next_upstream explicitly for "
                                "it to keep the failover (and raise FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES and "
                                "backend_read_timeout_ms as needed).")
            return
        statuses = sorted({int(condition[5:]) for condition in conditions if condition.startswith("http_")})
        connect = "error" in conditions or "timeout" in conditions
        if not (connect or statuses):
            return
        if 504 in statuses and "timeout" not in conditions:
            self.report.warning("nginx-next-upstream", ref,
                                f"{prefix}_next_upstream http_504 without timeout: Ferrum answers a backend response "
                                "timeout with its own 504, which it also retries, while NGINX does not pass a timed-out "
                                "request on unless timeout is listed.")
        if 502 in statuses and "error" not in conditions:
            self.report.warning("nginx-next-upstream", ref,
                                f"{prefix}_next_upstream http_502 without error: Ferrum answers a connection reset "
                                "after the request was sent with its own 502, which it also retries, while NGINX does "
                                "not pass such a request on unless error is listed.")
        if connect:
            self.post_connect_retry_routes.append(route)
        if connect and not ("error" in conditions and "timeout" in conditions):
            self.report.warning("nginx-next-upstream", ref,
                                f"{prefix}_next_upstream lists only one of error and timeout; Ferrum's "
                                "retry_on_connect_failure retries both a refused connection and a connect timeout.")
        retry: dict = {"max_retries": retries, "retry_on_connect_failure": connect, "retryable_status_codes": statuses}
        if statuses:
            retry["retryable_methods"] = list(NGINX_IDEMPOTENT_METHODS)
        if scope.next_upstream_timeout.get(prefix):
            self.report.warning("nginx-next-upstream", ref,
                                f"{prefix}_next_upstream_timeout is not reproduced: Ferrum has no time limit for "
                                "passing a request to the next server, only max_retries.")
        route.retry = retry
        self.retry_routes.append(route)

    def _tls(self, scope: _Scope, grpc: bool) -> tuple[TlsSpec, list[str]]:
        ssl = scope.grpc_ssl if grpc else scope.proxy_ssl
        tls = TlsSpec(verify=ssl.get("verify") == "on")
        problems: list[str] = []
        ca = ssl.get("trusted_certificate")
        if ca is not None:
            if "$" in ca or ca.startswith("data:") or not ca.strip():
                problems.append("backend TLS trusted CA uses a variable or inline data, which cannot be migrated")
            else:
                tls.ca_path = ca
        cert, key = ssl.get("certificate"), ssl.get("certificate_key")
        if cert is not None or key is not None:
            if not cert or not key:
                problems.append("backend TLS client certificate requires both certificate and key paths")
            elif "$" in cert or "$" in key or cert.startswith("data:") or key.startswith("data:") \
                    or not cert.strip() or not key.strip():
                problems.append("backend TLS client certificate uses a variable or inline data, which cannot be "
                                "migrated")
            else:
                tls.client_cert_path = cert
                tls.client_key_path = key
        ssl_name = ssl.get("name")
        if ssl_name is not None:
            if "$" in ssl_name or not ssl_name.strip():
                problems.append("backend TLS verification name (proxy_ssl_name/grpc_ssl_name) uses a variable or is "
                                "empty, which cannot be migrated")
            else:
                tls.sni = ssl_name.strip()
        return tls, problems

    def _upstream(self, name: str, tls: TlsSpec, scheme: str) -> str | None:
        key = upstream_key(name, scheme, tls.key())
        if key in self.plan.upstreams:
            return key
        if key in self.refused_upstreams:
            return None  # read once, however many routes name it
        block = self.upstream_blocks[name]
        name = block.args[0]  # the spelling the upstream block declares, for ids and diagnostics
        ref = f"nginx upstream '{safe_label(name)}' (line {block.line})"
        spec = UpstreamSpec(key=key, name=name, ref=ref, tls=tls)
        any_explicit_passive = limits_connections = False
        peer_passive_policies: list[tuple[int, int] | None] = []
        for directive in block.block or []:
            if directive.name == "server" and directive.args:
                flags = directive.args[1:]
                if any(flag in ("backup", "down") for flag in flags):
                    self.report.warning("nginx-upstream-backup", ref, "Backup/down servers are not migrated (Ferrum "
                                        "has no standby targets).")
                    continue
                if "drain" in flags:
                    self.report.warning("nginx-upstream-drain", ref, "Servers marked drain are not migrated: NGINX "
                                        "sends them only requests already bound to them, and a Ferrum target would "
                                        "receive new ones.")
                    continue
                if any(flag.startswith("service=") for flag in flags):
                    self.report.error("nginx-upstream-service", ref, "service= is not migrated: NGINX sends the "
                                      "requests to the hosts and ports of the server's DNS SRV records, not to the "
                                      "address of the server line.",
                                      "List the hosts and ports in a copy of the input, or configure Ferrum's DNS-SRV "
                                      "service discovery for the upstream.")
                    return None
                if directive.args[0].startswith("unix:"):
                    self.report.error("nginx-upstream-unix", ref, "unix: socket upstream servers are not supported.")
                    return None
                parsed = util.split_host_port(directive.args[0], 80)
                if parsed is None:
                    return None
                weight = 1
                max_fails_val: int | None = None
                fail_timeout_raw: str | None = None
                for flag in flags:
                    if flag.startswith("weight="):
                        weight = util.as_int(flag[7:]) or 1
                    elif flag.startswith("max_fails="):
                        parsed_fails = util.as_int(flag[10:])
                        if parsed_fails is not None and parsed_fails >= 0:
                            max_fails_val = parsed_fails
                    elif flag.startswith("fail_timeout="):
                        fail_timeout_raw = flag[13:]
                    elif flag.startswith("max_conns="):
                        limits_connections = limits_connections or util.as_int(flag[10:]) != 0
                    elif flag != "resolve":  # Ferrum resolves target names again when their DNS records expire
                        self.report.warning("nginx-upstream-server-parameter", ref, "Upstream server parameter "
                                            f"{safe_label(flag.split('=', 1)[0], 40)} is not migrated.")
                if max_fails_val is not None or fail_timeout_raw is not None:
                    any_explicit_passive = True
                # NGINX defaults max_fails=1 and fail_timeout=10s per peer; max_fails=0 disables passive checks.
                # Keep raw source values for cross-peer comparison before clamping to Ferrum's bounds.
                effective_fails = 1 if max_fails_val is None else max_fails_val
                if effective_fails == 0:
                    peer_passive_policies.append(None)
                else:
                    if fail_timeout_raw is not None:
                        parsed_ms = util.parse_nginx_time_ms(fail_timeout_raw, allow_ms=False)
                        if parsed_ms is None:
                            peer_passive_policies.append((-1, -1))
                        else:
                            peer_passive_policies.append((effective_fails, parsed_ms // 1000))
                    else:
                        peer_passive_policies.append((effective_fails, 10))
                spec.targets.append(Target(parsed[0], parsed[1], weight))
            elif directive.name == "least_conn":
                spec.algorithm = "least_connections"
            elif directive.name == "ip_hash":
                spec.algorithm, spec.hash_on = "consistent_hashing", "ip"
            elif directive.name == "hash":
                if directive.args and directive.args[0] in ("$remote_addr", "$binary_remote_addr"):
                    spec.algorithm, spec.hash_on = "consistent_hashing", "ip"
                else:
                    self.report.warning("nginx-upstream-hash", ref, "hash key has no equivalent; using round robin.")
            elif directive.name == "random":
                spec.algorithm = "random"
                if directive.args:
                    self.report.warning("nginx-upstream-random", ref,
                                        "The parameters of random are not migrated: NGINX picks two servers at random "
                                        "and sends the request to the better of them, whereas Ferrum picks one.",
                                        "Set algorithm: least_connections in the Ferrum upstream if the load must be "
                                        "compared.")
            elif directive.name == "include":
                self.refused_upstreams.add(key)
                return None  # the servers or the balancing method in the file are unknown (see _report_includes)
            elif directive.name in ("keepalive", "keepalive_timeout", "keepalive_requests", "keepalive_time", "zone"):
                self.skipped_directives.add(directive.name)
            else:
                self.report.warning("nginx-upstream-directive", ref,
                                    f"Upstream directive {safe_label(directive.name, 40)} is not migrated.")
        if limits_connections:
            spec.caveats.append((
                "error", "nginx-upstream-max-conns", ref,
                "max_conns is not migrated: Ferrum does not limit the connections to an upstream target, so a server "
                "can receive more than from NGINX.",
                "Limit the connections at the servers themselves, or bound the requests in flight per target with "
                "Ferrum's adaptive_concurrency plugin."))
        if not any_explicit_passive and len(spec.targets) > 1:
            # Reported after all routes are built (_finish_passive_health_defaults): its severity depends on the
            # routes' connect timeouts.
            self.implicit_passive_health[key] = ref
        if any_explicit_passive and peer_passive_policies:
            distinct_policies = set(peer_passive_policies)
            if len(distinct_policies) > 1:
                self.report.warning("nginx-passive-health", ref,
                                    "Upstream peers configure mixed max_fails/fail_timeout policies; Ferrum applies "
                                    "one passive health-check policy per upstream, so passive health checks were "
                                    "omitted.")
            else:
                only = next(iter(distinct_policies))
                if only == (-1, -1):
                    self.report.warning("nginx-passive-health", ref,
                                        "Upstream fail_timeout is invalid or oversized; passive health checks omitted.")
                elif only is not None:
                    raw_threshold, raw_seconds = only
                    clamped_threshold = min(raw_threshold, 1000)
                    if raw_threshold > 1000:
                        self.report.warning("nginx-passive-health", ref,
                                            "max_fails exceeds Ferrum's 1000-failure passive threshold ceiling and "
                                            "was clamped to 1000.")
                    clamped_seconds = min(max(1, raw_seconds), 86_400)
                    if raw_seconds > 86_400:
                        self.report.warning("nginx-passive-health", ref,
                                            "fail_timeout exceeds Ferrum's 86400s passive health-check ceiling "
                                            "and was clamped to 86400s.")
                    elif raw_seconds == 0:
                        self.report.warning("nginx-passive-health", ref,
                                            "fail_timeout=0s was clamped to Ferrum's 1s passive health-check minimum.")
                    spec.health_checks = {"passive": {
                        "unhealthy_threshold": clamped_threshold,
                        "unhealthy_window_seconds": clamped_seconds,
                        "healthy_after_seconds": clamped_seconds,
                    }}
                    self.report.warning("nginx-passive-health", ref, "max_fails/fail_timeout mapped approximately to "
                                        "passive health checks.")
        self.plan.upstreams[key] = spec
        return key

    def _headers(self, route: RouteSpec, scope: _Scope, grpc: bool, ref: str) -> None:
        entries = scope.arrays.get("grpc_set_header" if grpc else "proxy_set_header", [])
        request_rules: list[dict] = []
        self._report_underscore_headers()
        host_value: str | None = None
        upgrades = False if grpc else _forwards_websocket_upgrade(entries, self.own_variables)
        route.websocket = upgrades is True
        if upgrades is None:
            self.report.warning("nginx-websocket-unknown", ref, "The Upgrade or Connection header sent to the backend "
                                "depends on a variable whose value for a WebSocket handshake is not known here, so "
                                "Ferrum answers WebSocket upgrades on this route with 403.",
                                "If clients may open WebSocket connections here, set the headers to $http_upgrade and "
                                "to upgrade in a copy of the input and convert again.")
        for entry in entries:
            if len(entry) != 2:
                route.refuse("malformed proxy_set_header")
                continue
            name, value = entry
            value = re.sub(r"\A\$\{(\w+)\}\Z", r"$\1", value)  # ${name} is another way to write $name
            lower = name.lower()
            if lower == "host":
                host_value = value
                if value in ("$host", "$http_host"):
                    route.preserve_host = True
                elif value not in ("$proxy_host", "$upstream_addr"):
                    self.report.warning("nginx-host-override", ref, "A custom Host header is not representable; Ferrum "
                                        "sends the selected target's authority.")
                continue
            if lower in ("x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"):
                self.report.info("nginx-forwarded-headers", ref, "X-Forwarded-For, X-Forwarded-Proto and "
                                 "X-Forwarded-Host are set by Ferrum itself.")
                continue
            if lower == "x-real-ip" and value != "":
                self.report.warning("nginx-x-real-ip", ref, "X-Real-IP is not reproduced; backends should read "
                                    "X-Forwarded-For set by Ferrum.")
                continue
            if lower in ("connection", "upgrade"):
                if route.websocket:
                    self.report.info("nginx-websocket-headers", ref, "WebSocket upgrades are detected automatically.")
                continue
            if value == "":
                rule, problem = request_header_rule("remove", name)
            else:
                translated = self._server_port(route) if value == "$server_port" else _header_value(value)
                if translated is not None:
                    rule, problem = request_header_rule("update", name, translated)
                elif lower in ("x-forwarded-port", "forwarded"):
                    # Request metadata only: without NGINX's value the backend gets none, and never the client's.
                    rule, problem = request_header_rule("remove", name)
                    self.report.warning("nginx-forwarded-headers", ref,
                                        f"The value of {lower} depends on variables Ferrum cannot reproduce here. The "
                                        "header is removed instead: the backend receives neither NGINX's value nor one "
                                        "sent by the client.",
                                        "Set a fixed value in the source and convert again if the backend needs it.")
                else:
                    route.refuse(f"proxy_set_header {safe_label(name, 40)} uses variables Ferrum cannot reproduce")
                    continue
            if problem:
                route.refuse(problem)
            else:
                request_rules.append(rule)
        if not grpc and not route.preserve_host and host_value in (None, "$proxy_host"):
            self._report_upstream_host(route, ref)
        if not grpc:
            self._report_redirects(route, scope, host_value in (None, "$proxy_host")
                                   or host_value.lower() in self._proxy_pass_hosts(route), ref)
        response_rules: list[dict] = []
        # NGINX hides a header of the backend's response and then adds its own.
        added = scope.add_headers.on_backend_responses()
        hidden = [entry[0] for entry in scope.arrays.get("grpc_hide_header" if grpc else "proxy_hide_header", [])
                  if entry]
        for name in (*hidden, *scope.add_headers.removed):
            rule, _problem = response_header_rule("remove", name)
            if rule:
                response_rules.append(rule)
        route.caveats += added.lost
        response_rules += [{"operation": "update", "target": "header", "key": name, "value": value}
                           for name, value in added.headers.items()]
        hidden_names = {name.lower() for name in hidden}
        replaced = sorted(set(scope.add_headers.replacing) - hidden_names)
        if replaced:
            self.replaced_headers.append((route, replaced))
        widened = [name for name in scope.add_headers.widened if name in added.headers or name not in hidden_names]
        permissions = [name for name in widened if name.startswith("access-control-allow-")]
        if permissions:
            self.widened_permissions.append((route, permissions))
        if len(permissions) < len(widened):
            self.report.warning("nginx-add-header-always", ref, "add_header applied only to 2xx/3xx in NGINX; Ferrum "
                                "applies it to every response.")
        # $(request_id) has no value without a correlation_id plugin, which writes the id into a header itself.
        for name in [rule["key"] for rule in request_rules if rule.get("value") == "$(request_id)"][:1]:
            if correlation_id_header_ok(name):
                route.plugins.append(request_id_plugin(name, ref))
            else:
                route.refuse(f"proxy_set_header {safe_label(name, 40)} $request_id: Ferrum writes no request id there")
        if request_rules:
            route.plugins.append(PluginSpec("request_transformer", {"rules": request_rules}, ref))
        if response_rules:
            route.plugins.append(PluginSpec("response_transformer", {"rules": response_rules}, ref))

    def _report_underscore_headers(self) -> None:
        """Report what happens to request headers with an underscore in their name, once per conversion.

        NGINX drops them by default. Ferrum passes them on, except one that differs from a header named by a rule only
        in ``_`` and ``-``: a rule for ``X-Role`` also removes the client's ``X_Role`` (Edge
        ``remove_other_header_spellings``), which CGI, WSGI and Rack backends read as the same variable.
        """
        if self.underscore_names_reported:
            return
        self.underscore_names_reported = True
        if self.underscore_names_kept:
            self.report.info(
                "nginx-underscore-headers", HTTP_REF,
                "Ferrum passes request headers with an underscore in their name on, as this input does, except one that "
                "differs only in '_' and '-' from a header named in proxy_set_header or grpc_set_header, or from a "
                "header Ferrum handles itself (Content_Type, Content_Encoding, X_Real_IP, X_Forwarded_For, "
                "X_Forwarded_Proto, X_Forwarded_Host and hop-by-hop headers): it is removed.")
            return
        self.report.warning(
            "nginx-underscore-headers", HTTP_REF,
            "NGINX drops request headers with an underscore in their name (underscores_in_headers off, its default); "
            "Ferrum has no such setting and passes them on. It removes only the spellings of the headers that "
            "proxy_set_header or grpc_set_header names (X_Role for X-Role) and of some it handles itself (Content_Type, "
            "X_Real_IP, X_Forwarded_For and others). Other headers with an underscore now reach the backends.",
            "Check that backends which read X_Name and X-Name as one variable (CGI, WSGI, Rack) do not rely on NGINX to "
            "drop such headers.")

    def _server_port(self, route: RouteSpec) -> str | None:
        """``$server_port`` when NGINX served the route on one port only."""
        settings = self.plan.settings
        ports = {{"http": settings.main_http_port, "https": settings.main_https_port}.get(protocol)
                 for protocol in route.protocols or ()}
        port = ports.pop() if len(ports) == 1 else None
        return None if port is None else str(port)

    def _report_upstream_host(self, route: RouteSpec, ref: str) -> None:
        """Report the Host change for a proxy_pass to an upstream block that sends NGINX's default Host.

        NGINX sends ``Host: $proxy_host``, which for an upstream block is the block's name, while Ferrum sends the
        selected target's authority. They agree only when every server is that name on the scheme's default port.
        A direct ``proxy_pass http://host:port`` sends the same authority in both and is not reported.
        """
        backend = route.backend
        if backend is None or not backend.upstream_key or backend.upstream_key.startswith("direct:"):
            return
        spec = self.plan.upstreams.get(backend.upstream_key)
        if spec is None:
            return
        default_port = 443 if backend.scheme == "https" else 80
        name = spec.name.lower()
        # Compare the host Ferrum will actually send: the emitter normalizes target hosts (for example it drops a
        # trailing dot that NGINX keeps in $proxy_host).
        if spec.targets and all((util.normalize_backend_host(target.host) or "").lower() == name
                                and util.parse_port(target.port) == default_port for target in spec.targets):
            return
        self.report.warning("nginx-upstream-host", ref,
                            "NGINX sent the upstream block's name as the Host header to this pool ($proxy_host); "
                            "Ferrum sends the selected target's address and port instead, so backends that select a "
                            "virtual host, check allowed hosts or build absolute redirects from Host see a different "
                            "value.",
                            "Use target hostnames the backends accept, set proxy_set_header Host $host if the "
                            "client's Host is acceptable (preserve_host_header), or make the backends accept the "
                            "target address.")

    def _proxy_pass_hosts(self, route: RouteSpec) -> set[str]:
        """The lower-case ways to write the ``proxy_pass`` address as a ``Host`` value."""
        backend = route.backend
        if backend is None:
            return set()
        host, port = backend.host, backend.port
        if backend.upstream_key:
            spec = self.plan.upstreams.get(backend.upstream_key)
            if spec is None:
                return set()
            if not backend.upstream_key.startswith("direct:"):
                return {spec.name.lower()}
            host, port = spec.targets[0].host, spec.targets[0].port
        host = f"[{host}]" if ":" in str(host) else str(host)
        hosts = {f"{host}:{port}".lower()}
        return hosts | {host.lower()} if port == (443 if backend.scheme == "https" else 80) else hosts

    def _report_redirects(self, route: RouteSpec, scope: _Scope, default_host: bool, ref: str) -> None:
        """Report the rewriting of the backend's redirects, which Ferrum does not do (``src/proxy/headers.rs``).

        ``default_host``: NGINX sends the backend ``$proxy_host`` or the same name written out. Only a redirect built
        from that name starts with the ``proxy_pass`` address, which is what ``proxy_redirect default`` replaces.
        """
        if route.backend is None or scope.proxy_redirect == "off":
            return
        if scope.proxy_redirect == "rules":
            message = ("The proxy_redirect rules are not migrated: Ferrum passes the backend's Location and Refresh "
                       "headers on unchanged.")
        elif default_host and not route.preserve_host:
            message = ("NGINX replaces the proxy_pass address in the backend's Location and Refresh headers with this "
                       "location's path, or with / when proxy_pass has no URI (proxy_redirect default). Ferrum passes "
                       "both on unchanged, so a redirect that the backend builds from the Host header it receives "
                       "sends clients to the backend's address.")
        else:
            return
        self.report.warning("nginx-proxy-redirect", ref, message,
                            "Let the backend send relative redirects, or give it the client's Host (proxy_set_header "
                            "Host $host) and convert again. If this route changes the path, the redirects also need "
                            "the public path.")

    def _auth_and_limits(self, route: RouteSpec, scope: _Scope, ref: str) -> None:
        if scope.auth_basic and scope.auth_basic != "off":
            route.plugins.append(PluginSpec("basic_auth", {"hide_credentials": False}, ref))
            self.report.error("nginx-basic-auth", ref, "auth_basic is emitted fail-closed: htpasswd files are never "
                              "read, so nobody can authenticate until Ferrum credentials exist.",
                              "Create consumers with hmac_sha256 Basic credentials and export "
                              "FERRUM_BASIC_AUTH_HMAC_SECRET_FILE.")
        for entry in scope.arrays.get("limit_req", []):
            zone_name = next((arg[5:] for arg in entry if arg.startswith("zone=")), None)
            zone = self.zones.get(zone_name or "")
            if zone is None:
                route.refuse("limit_req references an unknown zone")
                continue
            limit_by = {"$binary_remote_addr": "ip", "$remote_addr": "ip", "$server_name": "service",
                        "$host": "service"}.get(zone["key"])
            rate = re.fullmatch(r"(\d+)r/([sm])", zone["rate"] or "")
            number = util.as_int(rate.group(1)) if rate is not None else None
            if limit_by is None or rate is None or number is None or number <= 0:
                route.refuse("limit_req zone key or rate has no Ferrum equivalent")
                continue
            unit = "second" if rate.group(2) == "s" else "minute"
            if number > util.MAX_RATE_LIMIT_REQUESTS:
                self.report.warning("nginx-rate-limit-capped", ref,
                                    rate_limit_capped_message("NGINX", [rate_limit_quantity(number, unit)]),
                                    RATE_LIMIT_CAPPED_ACTION)
            config = {"limit_by": limit_by, "limits": [
                {"scope": "default", f"requests_per_{unit}": min(number, util.MAX_RATE_LIMIT_REQUESTS)}]}
            route.plugins.append(PluginSpec("rate_limiting", config, ref, shared_key=f"zone-{zone_name}"))
            if limit_by == "ip":
                self._ip_control(route, scope)
            rate_kept = ("the lowered rate (nginx-rate-limit-capped)" if number > util.MAX_RATE_LIMIT_REQUESTS else
                         "the same average rate")
            status = "503, the default" if scope.limit_req_status is None else util.as_int(scope.limit_req_status)
            if isinstance(status, int) and not 400 <= status <= 599:
                status = None
            # Ferrum tells gRPC requests by their content type, on every route (Edge src/proxy/backend_dispatch.rs).
            self.report.warning("nginx-limit-req", ref, "limit_req burst/delay semantics differ: Ferrum enforces "
                                f"{rate_kept} with its own bucket behavior. It answers a request above the limit with "
                                "HTTP 429, and a gRPC request with HTTP 200 and the gRPC status RESOURCE_EXHAUSTED. "
                                f"The source's limit_req_status is {status or 'invalid'}.")
        if scope.gzip == "on":
            content_types: list[str] | None = ["text/html"]
            omit_gzip = False
            if scope.gzip_proxied != ["any"]:
                self.report.warning("nginx-gzip", ref,
                                    "gzip omitted: NGINX gzip_proxied defaults to 'off' (skipping requests with a "
                                    "Via header) and Ferrum compression cannot reproduce proxied-request exclusions "
                                    "(only explicit 'gzip_proxied any' is migrated).")
                omit_gzip = True
            elif scope.gzip_http_version != "1.0":
                self.report.warning("nginx-gzip", ref,
                                    "gzip omitted: NGINX gzip_http_version defaults to 1.1 (skipping HTTP/1.0 "
                                    "requests) whereas Ferrum compression compresses HTTP/1.0 responses too (only "
                                    "explicit 'gzip_http_version 1.0' is migrated).")
                omit_gzip = True
            elif scope.gzip_disable:
                self.report.warning("nginx-gzip", ref,
                                    "gzip omitted: gzip_disable User-Agent exclusions have no Ferrum equivalent.")
                omit_gzip = True
            elif scope.gzip_types is not None:
                if any("*" in item for item in scope.gzip_types):
                    self.report.warning("nginx-gzip", ref,
                                        "gzip omitted: wildcard gzip_types entries ('*' or 'type/*') cannot be "
                                        "mapped safely (NGINX treats 'type/*' as a literal MIME key whereas Ferrum "
                                        "treats it as a range, and rejects '*/*').")
                    omit_gzip = True
                else:
                    candidate = ["text/html"] + [t for t in scope.gzip_types if t.lower() != "text/html"]
                    built_check, problem = compression_config(["gzip"], content_types=candidate)
                    if built_check is not None:
                        content_types = built_check["content_types"]
                    else:
                        self.report.warning("nginx-gzip", ref,
                                            f"gzip omitted: gzip_types could not be represented ({problem}).")
                        omit_gzip = True
            if not omit_gzip:
                # NGINX defaults gzip_min_length to 20 bytes, gzip_comp_level to 1, weakens strong ETags when
                # compressing, and leaves inbound Accept-Encoding intact for proxy_pass upstreams.
                comp_cfg, comp_problem = compression_config(
                    ["gzip"],
                    min_content_length=scope.gzip_min_length if scope.gzip_min_length is not None else 20,
                    content_types=content_types,
                    gzip_level=scope.gzip_comp_level if scope.gzip_comp_level is not None else 1,
                    remove_accept_encoding=False,
                    weaken_strong_etag=True,
                )
                if comp_cfg is not None:
                    route.plugins.append(PluginSpec("compression", comp_cfg, ref))
                    self.report.warning("nginx-gzip", ref,
                                        "NGINX only gzips HTTP 200, 403, and 404 responses, whereas Ferrum "
                                        "compression also compresses eligible responses with other body-bearing "
                                        "status codes (such as 500). Ferrum also returns HTTP 406 when "
                                        "Accept-Encoding excludes identity and no acceptable coding can be produced "
                                        "(e.g. 'br, identity;q=0', or a response below min_content_length / "
                                        "non-whitelisted MIME type / no-transform under 'gzip, identity;q=0'), "
                                        "whereas NGINX forwards the unencoded response. Under Ferrum's default "
                                        "10 MiB response ceiling, eligible chunked/unknown-length responses are still "
                                        "compressed; if FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES is set to 0 or above "
                                        "32 MiB, Ferrum skips unknown-length responses lacking Content-Length "
                                        "(serving identity, or 406 when identity is excluded).")
                else:
                    self.report.warning("nginx-gzip", ref, f"gzip omitted ({comp_problem}).")
        size = scope.body_size if scope.body_size is not None else NGINX_DEFAULT_BODY_SIZE
        self.body_sizes.append((route, size))

    def _finish_passive_health_defaults(self) -> None:
        message = ("NGINX's implicit max_fails=1 fail_timeout=10s (skip a server for 10s after one failed attempt) "
                   "is not reproduced: Ferrum keeps selecting a failed server (a request that cannot connect to it is "
                   "retried on another server only on routes that got a retry block; see nginx-next-upstream).")
        action = ("Set max_fails/fail_timeout on the servers (mapped to passive health checks) or add health checks "
                  "to the Ferrum upstream to take failed servers out of rotation.")
        # One upstream block can become several Ferrum upstreams (one per TLS posture); they share the block's ref
        # and are reported together.
        keys_by_ref: dict[str, set[str]] = {}
        for key, ref in self.implicit_passive_health.items():
            keys_by_ref.setdefault(ref, set()).add(key)
        for ref, keys in keys_by_ref.items():
            if not any(route.backend is not None and route.backend.upstream_key in keys and _live(route)
                       for route in self.plan.routes):
                continue  # no route to this upstream reaches the output
            slow_directives = {directive for route, directive in self.default_connect_routes
                               if route.backend is not None and route.backend.upstream_key in keys and _live(route)}
            if slow_directives:
                # NGINX pays the connect timeout once per fail_timeout window for a server that drops connection
                # attempts; Ferrum pays it on every request it sends there.
                self.report.warning("nginx-passive-health-default", ref,
                                    message + " Routes to this upstream carry NGINX's default 60s connect timeout, so "
                                    "while a server silently drops connection attempts, every request sent to it "
                                    "waits up to 60s before it moves to another server (or fails), where NGINX would "
                                    "skip that server for 10s after the first failure.",
                                    action + " A shorter " + " or ".join(sorted(slow_directives)) + " also "
                                    "limits the wait.")
            else:
                self.report.info("nginx-passive-health-default", ref, message, action)

    def _finish_body_sizes(self) -> None:
        live = [(route, size) for route, size in self.body_sizes if not route.refusals]
        if not live:
            return
        if any(size == 0 for _, size in live):
            self.report.warning("nginx-body-unlimited", "nginx client_max_body_size",
                                "Some locations allowed unlimited bodies; Ferrum's global default body limit applies "
                                "to them.")
            ceiling = max((size for _, size in live if size), default=0)
            if not ceiling:
                return
        else:
            ceiling = max(size for _, size in live)
        self.plan.settings.max_request_body_bytes = ceiling
        for route, size in live:
            if 0 < size < ceiling:
                route.plugins.append(PluginSpec("request_size_limiting", {"max_bytes": size}, route.ref))
        # Reported once the emitter has applied its own refusals (_report_final_routes).
        self.limited_body_routes = [route for route, _ in live]

    def _report_client_limits(self) -> None:
        lost = {name for route, limits in self.client_limit_routes if limits and _live(route)
                for name, limit in limits.items()
                if name != "client_body_timeout" or (route.read_timeout_ms or 0) > limit}
        if lost:
            names = [name for name in CLIENT_LIMITS if name in lost]
            self.report.error("nginx-client-limits", HTTP_REF,
                              "Limits for clients are not migrated and are stricter than Ferrum's: "
                              + ", ".join(f"{name} (Ferrum {CLIENT_LIMITS[name][0]})" for name in names) + ".",
                              f"Lower {', '.join(CLIENT_LIMITS[name][1] for name in names)}.")

    def _report_body_size_streaming(self) -> None:
        live = [route for route in self.limited_body_routes if _live(route)]
        # With proxy_request_buffering on (the default), NGINX reads the whole body before contacting the upstream
        # and refuses an oversized chunked upload with 413 before the backend sees it. Ferrum's global body limit
        # and request_size_limiting are streaming ceilings (ferrum-edge docs/configuration.md and
        # docs/plugins.md): an unknown-length body is forwarded until it passes the limit, then cut off. A route
        # whose retry covers connection failures is not streamed for any method (its body is collected first), so
        # the caveat covers only the other routes. A status-only retry is method-scoped (retryable_methods), so a
        # POST on such a route still streams.
        streamed = sum(1 for route in live if not (route.retry and route.retry.get("retry_on_connect_failure")))
        if streamed:
            message = ("NGINX (with proxy_request_buffering on, the default) reads the whole request body before "
                       "contacting the upstream and rejects an oversized chunked upload with 413 before the backend "
                       "sees it; Ferrum's body limits (FERRUM_MAX_REQUEST_BODY_SIZE_BYTES and request_size_limiting) "
                       "stream an unknown-length body and stop at the limit, so the backend can receive up to the "
                       "limit of a request that is then cut off with 413.")
            if streamed < len(live):
                message += (f" This applies to {streamed} of {len(live)} route(s): routes whose Ferrum retry block "
                            "covers connection failures collect the body first (nginx-next-upstream-buffering).")
            self.report.warning("nginx-body-size-streaming", "nginx client_max_body_size", message,
                                "Review upload handlers that must not see partial bodies of oversized chunked "
                                "requests.")


# ------------------------------------------------------------------ helpers

def _stricter_client_limit(name: str, args: list[str]) -> int | None:
    """The limit a CLIENT_LIMITS directive sets, or None when Ferrum's defaults are at least as strict."""
    if name == "large_client_header_buffers":
        number, size = (util.as_int(args[0]), util.parse_nginx_size(args[1])) if len(args) == 2 else (None, None)
        if number is None or size is None:
            return None
        return size if size < 16_384 or number * size < 32_768 else None
    if len(args) != 1:
        return None
    if name == "http2_max_concurrent_streams":
        limit, ferrum = util.as_int(args[0]), 1000
    else:
        limit = util.parse_nginx_time_ms(args[0])
        # Whether client_body_timeout is stricter depends on the route's read timeout (_report_client_limits).
        ferrum = {"client_header_timeout": 10_000, "send_timeout": 60_000}.get(name, util.MAX_TIMEOUT_MS + 1)
    return limit if limit is not None and limit < ferrum else None


def _live(route: RouteSpec) -> bool:
    """Whether a route reaches the output (read after the emitter's own refusals)."""
    return not route.skip and not route.refusals


def _ascii_lower(value: str) -> str:
    """Lower-case ASCII letters only, as NGINX's ``ngx_strncasecmp`` compares names."""
    return value.translate(_ASCII_LOWER)


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _parse_listen(args: list[str]) -> dict | None:
    target = args[0]
    flags = set(args[1:])
    if target.startswith("unix:"):
        return None
    addr: str | None
    if target.isdigit():
        addr, port = None, int(target)
    elif target.startswith("["):
        end = target.find("]")
        if end < 0:
            return None
        addr = target[1:end]
        rest = target[end + 1:]
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 80
    elif ":" in target:
        addr, _, port_text = target.rpartition(":")
        if not port_text.isdigit():
            return None
        port = int(port_text)
    else:
        addr, port = target, 80
    if not 1 <= port <= 65535:
        return None
    family = "v6" if target.startswith("[") else "v4"
    if addr in ("*", "0.0.0.0", "::", ""):
        addr = None
    lowered_flags = {flag.lower() for flag in flags}
    dual_stack = family == "v6" and addr is None and "ipv6only=off" in lowered_flags
    return {"addr": addr, "port": port, "family": family, "dual_stack": dual_stack,
            "ssl": "ssl" in lowered_flags or "quic" in lowered_flags,
            "default": "default_server" in lowered_flags or "default" in lowered_flags, "flags": flags,
            "http3": "quic" in lowered_flags, "proxy_protocol": "proxy_protocol" in lowered_flags}


def _listen_matches_family(listen: dict, family: str) -> bool:
    """Whether ``listen`` accepts connections on ``family`` (dual-stack ``ipv6only=off`` accepts both v4 and v6)."""
    if listen.get("dual_stack"):
        return True
    return listen.get("family", "v4") == family


def _expand_name_unit(name: str) -> tuple[list[str], str | None]:
    """Expand one raw NGINX ``server_name`` token into its atomic host unit plus any unrepresentable-name problem."""
    if name in ("_", ""):
        return [], None
    if name.startswith("~"):
        return [], "regex server_name"
    if "$" in name:
        return [], "dynamic $hostname server_name"
    if name.startswith("."):
        return [name[1:], "*" + name], None
    if name.endswith(".*") or ("*" in name and not name.startswith("*.")):
        return [], "trailing or embedded wildcard"
    return [name], None


def _representable_server_hosts(names: list[str]) -> tuple[list[str], str | None]:
    """Return all representable host names plus the first unrepresentable-name problem, if any."""
    hosts: list[str] = []
    problem: str | None = None
    for name in names:
        unit, unit_problem = _expand_name_unit(name)
        if unit_problem is not None:
            problem = problem or unit_problem
        else:
            hosts.extend(unit)
    return hosts, problem


def _server_hosts(names: list[str]) -> tuple[list[str], str | None]:
    hosts, problem = _representable_server_hosts(names)
    return ([], problem) if problem is not None else (hosts, None)


def _is_https_redirect(args: list[str], literal_redirect_host: str | None = None) -> bool:
    """Whether an NGINX ``return`` is an HTTP-to-HTTPS scheme upgrade preserving the full request URI.

    Static redirects to fixed destinations (such as ``return 301 https://auth.example.test/login;``),
    ``$uri`` forms (which drop query strings), multi-alias literal-host redirects (which change authority
    for other aliases), and custom-port HTTPS redirects are NOT listener-level scheme upgrades.
    """
    if len(args) == 1:
        url = args[0]
    elif len(args) == 2 and args[0] in ("301", "302", "303", "307", "308"):
        url = args[1]
    else:
        return False
    if not url.startswith("https://"):
        return False
    target = url[len("https://"):]
    if target in ("$host$request_uri", "$server_name$request_uri", "$http_host$request_uri"):
        return True
    if target.endswith("$request_uri") and literal_redirect_host is not None:
        host_part = target[:-len("$request_uri")]
        if host_part and "/" not in host_part and ":" not in host_part and "$" not in host_part:
            return host_part.lower() == literal_redirect_host
    return False


def _is_https_redirect_termination(termination: dict) -> bool:
    location = mapping_get(termination, "headers", "location")
    return termination.get("status_code") in (301, 302, 303, 307, 308) and isinstance(location, str) \
        and location.startswith("https://")


def mapping_get(data: dict, *keys: str):
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _is_https_redirect_if(directive: Directive, literal_redirect_host: str | None = None) -> bool:
    condition = " ".join(directive.args)
    if condition not in ("($scheme = http)", "($scheme != https)", "($scheme != \"https\")", "($scheme = \"http\")",
                         "($scheme != 'https')"):
        return False
    body = directive.block or []
    return len(body) == 1 and body[0].name == "return" and _is_https_redirect(body[0].args, literal_redirect_host)


def _nginx_regex(pattern: str, case_insensitive: bool) -> str | None:
    pattern = util.without_trailing_comment(pattern)
    if util.has_top_level_alternation(pattern):
        return None
    body = pattern
    anchored_start = body.startswith("^")
    if anchored_start:
        body = body[1:]
    anchored_end = util.ends_with_unescaped_dollar(body)
    if anchored_end:
        body = body[:-1]
    if not anchored_start:
        body = ".*" + body
    if not anchored_end:
        body += ".*"
    if case_insensitive:
        body = "(?i)" + body
    return body


#: What a header must hold in a WebSocket handshake, and the values that clients send in it, in any mix of upper and
#: lower case (RFC 6455, 4.2.1). ``Connection`` may name other options too, with or without a space after the comma.
HANDSHAKE = {"upgrade": ("websocket", ("websocket",)),
             "connection": ("upgrade", ("upgrade", "keep-alive, upgrade", "upgrade, keep-alive", "keep-alive,upgrade",
                                        "upgrade,keep-alive"))}
#: The ``map`` patterns that are compared: literal text with optional anchors, such as ``~*upgrade`` and ``~^$``.
PLAIN_PATTERN = re.compile(r"~(\*?)(\^?)([\w ,-]*)(\$?)", re.ASCII)


def _forwards_websocket_upgrade(entries: list[list[str]], own: dict[str, Directive | None]) -> bool | None:
    """Whether ``proxy_set_header`` passes a client's WebSocket handshake on to the backend. None: not known.

    ``Upgrade`` and ``Connection`` are hop-by-hop: NGINX drops the first and writes its own second unless the
    configuration sets both, usually to ``$http_upgrade`` and to ``upgrade`` or a mapped variable. ``own`` holds the
    variables that the input defines.
    """
    answers: dict[str, list[bool | None]] = {header: [] for header in HANDSHAKE}
    for entry in entries:
        if len(entry) == 2 and entry[0].lower() in HANDSHAKE:
            answers[entry[0].lower()].append(_holds_token(entry[1], entry[0].lower(), own))
    return _all(_any(found) for found in answers.values())


def _any(answers: Iterable[bool | None]) -> bool | None:
    found = set(answers)
    return True if True in found else None if None in found else False


def _all(answers: Iterable[bool | None]) -> bool | None:
    found = set(answers)
    return False if False in found else None if None in found else True


def _holds_token(value: str, header: str, own: dict[str, Directive | None]) -> bool | None:
    """Whether a value for ``header`` holds the token of a WebSocket handshake when a client sends one.

    Only whole members of the comma-separated list count. None: not known.
    """
    def member(text: str) -> bool | None:
        if "$" not in text:
            return text.lower() == HANDSHAKE[header][0]
        name = _variable(text)
        if name == "$http_" + header:
            return True
        source = own.get(name.removeprefix(OWN_VARIABLE)) if name.startswith(OWN_VARIABLE) else None
        if source is None:
            # The name that the NGINX documentation uses: a file for one site leaves its map in nginx.conf.
            return True if name == "$connection_upgrade" and header == "connection" else None
        answers = {_holds_token(result, header, {}) for result in _map_results(source)}
        return answers.pop() if len(answers) == 1 else None

    return _any(member(part.strip()) for part in value.split(","))


def _variable(text: str) -> str:
    """A value that is one variable, in one spelling: ``${Name}`` is ``$name``."""
    return re.sub(r"\A\$\{(\w+)\}\Z", r"$\1", text).lower()


def _map_results(source: Directive) -> set[str]:
    """Every value a ``map`` may have for a WebSocket handshake; ``OWN_VARIABLE`` stands for one that is not known."""
    entries = [(entry.name, entry.args[0]) for entry in source.block or [] if len(entry.args) == 1]
    if any(entry.name in ("include", "hostnames") for entry in source.block or []):
        return {OWN_VARIABLE}
    default = next((result for key, result in entries if key == "default"), "")
    # A leading backslash only says that the rest is plain text, such as `\default` (ngx_http_map).
    fixed = {key.removeprefix("\\").lower(): result
             for key, result in entries if key != "default" and not key.startswith("~")}
    patterns = [(key, result) for key, result in entries if key.startswith("~")]
    sent = next((values for header, (_token, values) in HANDSHAKE.items()
                 if _variable(source.args[0]) == "$http_" + header), None)
    if sent is None:
        return {default, *(result for _key, result in entries)}
    results: set[str] = set()
    for value in sent:
        if value in fixed:  # NGINX compares text without regard to case, and before the patterns
            results.add(fixed[value])
            continue
        for key, result in patterns:
            matched = _pattern_matches(key, value)
            if matched is not False:
                results.add(result)
            if matched:
                break
        else:
            results.add(default)
    return results


def _pattern_matches(key: str, value: str) -> bool | None:
    """Whether a ``map`` pattern matches ``value`` in whatever case a client writes it. None: it depends on the case, or
    the pattern is more than ``PLAIN_PATTERN``."""
    plain = PLAIN_PATTERN.fullmatch(key)
    if plain is None:
        return None
    any_case, start, text, end = plain.groups()
    folded = text.lower()
    if start and end:
        matched = value == folded
    else:
        matched = value.startswith(folded) if start else value.endswith(folded) if end else folded in value
    return None if matched and not any_case and folded != text.upper() else matched


def _header_value(value: str) -> str | None:
    if "$" not in value:
        return value
    if value == "$remote_addr":
        return "$(client_ip)"
    if value == "$request_id":
        return "$(request_id)"
    match = re.fullmatch(r"\$http_([a-z0-9_]+)", value)
    if match:
        name = match.group(1).replace("_", "-")
        if is_edge_sensitive_template_header(name):
            return None
        return f"$(header.{name})"
    return None


#: IPv4-mapped IPv6 addresses (``::ffff:a.b.c.d``).
IPV4_MAPPED_NETWORK = ipaddress.ip_network("::ffff:0:0/96")


def _ferrum_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """``value`` as Ferrum matches it: an IPv4-mapped IPv6 network of prefix /96 or longer is the embedded IPv4
    network, and client addresses are compared in their IPv4 form (Edge ``src/util/cidr.rs``)."""
    network = ipaddress.ip_network(value, strict=False)
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
        mapped = network.network_address.ipv4_mapped
        if mapped is not None:
            return ipaddress.ip_network((mapped, network.prefixlen - 96))
    return network


def _ip_network_or_none(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if value.startswith("unix:") or "%" in value:
        return None
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _mapped_part(network: ipaddress.IPv6Network) -> ipaddress.IPv4Network:
    """The IPv4 addresses whose IPv4-mapped form lies in ``network`` (which overlaps ``::ffff:0:0/96``)."""
    if network.prefixlen <= 96:
        return ipaddress.IPv4Network("0.0.0.0/0")
    mapped = network.network_address.ipv4_mapped
    assert mapped is not None
    return ipaddress.IPv4Network((mapped, network.prefixlen - 96))


def _spans_a_family(networks: list) -> bool:
    """Whether ``networks`` together hold every IPv4 or every IPv6 address (``0.0.0.0/0``, or a union such as
    ``0.0.0.0/1`` plus ``128.0.0.0/1``)."""
    return any(collapsed.prefixlen == 0 for version in (4, 6)
               for collapsed in ipaddress.collapse_addresses([n for n in networks if n.version == version]))


def _decision_over(config: dict, trusted: list) -> bool | None:
    """Ferrum's ``ip_restriction`` ``config`` decision shared by every address of the ``trusted`` networks: True
    admits them all, False rejects them all, None when the decision differs between them (or cannot be computed).

    Ferrum rejects an address outside a non-empty allow list and any address on the deny list (Edge
    ``src/plugins/ip_restriction.rs``). Each trusted network must lie wholly inside or wholly outside each list
    (adjacent entries merged), and every trusted network must get the same decision.
    """
    def merged(values: object) -> dict | None:
        networks = []
        for value in values or ():
            try:
                networks.append(_ferrum_network(value))
            except (TypeError, ValueError):
                return None
        return {version: list(ipaddress.collapse_addresses([n for n in networks if n.version == version]))
                for version in (4, 6)}

    def share(network: ipaddress.IPv4Network | ipaddress.IPv6Network, entries: dict) -> str:
        same = entries[network.version]
        if any(network.subnet_of(entry) for entry in same):
            return "all"
        return "part" if any(network.overlaps(entry) for entry in same) else "none"

    allow, deny = merged(config.get("allow")), merged(config.get("deny"))
    if allow is None or deny is None:
        return None
    rejected = set()
    for network in trusted:
        denied = share(network, deny)
        allowed = share(network, allow) if config.get("allow") else "all"
        if (denied == "part" and allowed != "none") or (allowed == "part" and denied != "all"):
            return None  # some addresses of this trusted network are rejected and others are not
        rejected.add(denied == "all" or allowed == "none")
    if len(rejected) > 1:
        return None
    return rejected != {True}


def _relaxes_header_names(directives: list[Directive]) -> bool:
    """Whether any block sets ``ignore_invalid_headers off`` or ``underscores_in_headers on``."""
    for directive in directives:
        value = directive.args[0].lower() if directive.args else ""
        if (directive.name == "ignore_invalid_headers" and value != "on") or (
                directive.name == "underscores_in_headers" and value != "off"):
            return True
        if directive.block is not None and _relaxes_header_names(directive.block):
            return True
    return False


def _keeps_underscore_names(http: list[Directive]) -> bool:
    """Whether every server accepts request headers with an underscore in their name.

    NGINX may apply the default server's setting to a request for another server, so one server that drops them
    counts for all.
    """
    def accepted(directives: list[Directive], inherited: tuple[str, str]) -> tuple[str, str]:
        values = dict(zip(("underscores_in_headers", "ignore_invalid_headers"), inherited))
        for directive in directives:
            if directive.name in values and directive.args:
                values[directive.name] = directive.args[0].lower()
        return values["underscores_in_headers"], values["ignore_invalid_headers"]

    common = accepted(http, ("off", "on"))
    servers = [accepted(d.block, common) for d in http if d.name == "server" and d.block is not None]
    return bool(servers) and all(underscores == "on" or invalid == "off" for underscores, invalid in servers)


def _cidr_overlaps(a: str, b: str) -> bool:
    try:
        net_a = ipaddress.ip_network(a, strict=False)
        net_b = ipaddress.ip_network(b, strict=False)
    except ValueError:
        return True
    return net_a.version == net_b.version and net_a.overlaps(net_b)


def _ipv4_entry(value: str) -> bool:
    """Whether an ``allow``/``deny`` value is an IPv4 address or network (an IPv4 rule in NGINX)."""
    cidr = util.canonical_cidr(value)
    return cidr is not None and ipaddress.ip_network(cidr, strict=False).version == 4


def _access_entry_label(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    """An access entry as written in reports: an IPv4-mapped network with its dotted IPv4 part."""
    mapped = network.network_address.ipv4_mapped if isinstance(network, ipaddress.IPv6Network) else None
    address = f"::ffff:{mapped}" if mapped is not None else str(network.network_address)
    return f"{address}/{network.prefixlen}"


#: ``_access_policy``'s refusal of a wide IPv6 deny entry at a level without IPv4 rules.
MAPPED_DENY_PROBLEM = ("a deny entry is an IPv6 network holding IPv4-mapped addresses at a level without IPv4 rules: "
                       "NGINX applies it to IPv4-mapped clients whereas Ferrum compares them as IPv4 addresses, which "
                       "cannot be reproduced; state what IPv4 clients get with an IPv4 rule in that block")


def _effective_lines(lines: list[list[str]]) -> list[list[str]]:
    """The ``add_header`` lines without those that a later line for a ``CLEARED_BY_EMPTY_VALUE`` header replaces."""
    last = {line[0].lower(): line for line in lines if len(line) > 1}
    return [line for line in lines
            if len(line) < 2 or line[0].lower() not in CLEARED_BY_EMPTY_VALUE or line is last[line[0].lower()]]


def _repeated_permissions(lines: list[list[str]]) -> set[str]:
    """The ``SINGLE_PERMISSION_HEADERS`` that these ``add_header`` lines set more than once."""
    names = [line[0].lower() for line in lines if len(line) > 1 and line[1]]
    return {name for name in SINGLE_PERMISSION_HEADERS if names.count(name) > 1}


def _fixed_add_headers(ref: str, lines: list[list[str]], *, local: bool = False,
                       present: tuple[str, ...] = ()) -> AnswerHeaders:
    """What Ferrum can send of these ``add_header`` lines, with one report entry for each reason it cannot."""
    fixed: list[tuple[str, str]] = []
    lost: list[tuple[str, str, str]] = []
    repeated = _repeated_permissions(lines)
    for line in lines:
        name, value = (line + ["", ""])[:2]
        if len(line) < 2:
            lost.append((name, value, "it has no value"))
        elif value and name.lower() in repeated:
            lost.append((name, value, "it is set more than once, which makes browsers refuse other origins"))
        elif "$" in value:
            lost.append((name, value, "the value depends on variables"))
        elif value:  # NGINX sends no header for an empty value
            fixed.append((name, value))
    headers, rejected = fixed_response_headers(fixed, local=local, present=present)
    return AnswerHeaders(headers, _lost_header_entries(ref, lost + rejected))


def _listed_names(names: Iterable[str]) -> str:
    """The distinct header names for a message, at most ``MAX_LISTED_HEADERS`` of them."""
    labels = list(dict.fromkeys(safe_label(name, 40) for name in names))
    listed = ", ".join(labels[:MAX_LISTED_HEADERS])
    return listed if len(labels) <= MAX_LISTED_HEADERS else f"{listed} and {len(labels) - MAX_LISTED_HEADERS} more"


def _lost_header_entries(ref: str, lost: list[tuple[str, str, str]]) -> tuple[tuple, ...]:
    """The report entries for ``(name, value, problem)`` headers: one for each problem and severity."""
    reasons: dict[tuple[bool, str], list[str]] = {}
    for name, value, problem in lost:
        reasons.setdefault((_restricts_clients(name, value), problem), []).append(name)
    entries = []
    for (restricts, problem), names in reasons.items():
        message = f"add_header is not migrated for {_listed_names(names)}: {problem}."
        if restricts:
            entries.append(("error", "nginx-add-header", ref, f"{message} Without it a response is less strict than "
                            "from NGINX.", "Give the header one fixed value in a copy of the input and convert again, "
                            "or add it to the migrated routes."))
        else:
            entries.append(("warning", "nginx-add-header", ref, message, None))
    return tuple(entries)


def _restricts_clients(name: str, value: str) -> bool:
    """Whether a response header restricts what a client may do with the response (assumed for unknown values)."""
    directives = RESTRICTING_RESPONSE_HEADERS.get(name.lower())
    if directives is None:
        return False
    given = {part.split("=")[0].strip().lower() for part in value.split(",")}
    return not directives or "$" in value or not directives.isdisjoint(given)


def _may_replace_stricter(name: str, value: str) -> bool:
    """Whether a backend's own value of a response header could be stricter than ``value``, which replaces it."""
    if name in SINGLE_PERMISSION_HEADERS:
        return True
    if name not in RESTRICTING_RESPONSE_HEADERS:
        return False
    given = {part.strip().lower() for part in value.split(",")}
    strictest = STRICTEST_HEADER_VALUES.get(name)
    return strictest not in given if name == "cache-control" else given != {strictest}


def _access_policy(entries: list[list[str]]) -> tuple[dict | None, bool, list[str], str | None]:
    """Translate effective allow/deny rules (first match wins in NGINX) without loosening them.

    NGINX keeps IPv4 and IPv6 rules apart (``ngx_http_access_module``): every IPv4 entry is an IPv4 rule, ``all`` is
    both, and an IPv4 client is compared with the IPv4 rules only. An IPv4-mapped IPv6 client (``::ffff:a.b.c.d``,
    from a dual-stack listener or a forwarded address) is compared with the IPv4 rules as its IPv4 address whenever
    the level has an IPv4 rule, and with the IPv6 rules only at a level without one. Ferrum's ``ip_restriction``
    folds an IPv4-mapped entry (``::ffff:a.b.c.d/96`` or longer) into its IPv4 network and an IPv4-mapped client into
    its IPv4 address, so it never matches a mapped client against a wider IPv6 entry such as ``::/0`` (Edge
    ``src/plugins/ip_restriction.rs``). Hence:

    * a mapped allow entry is left out where allow entries are emitted (a final ``deny all`` gives the level an IPv4
      rule, so NGINX never matches it); Ferrum would admit its IPv4 addresses;
    * a mapped deny entry is kept: Ferrum also denies its IPv4 addresses to IPv4 clients, which is stricter;
    * at a level without an IPv4 rule, a deny entry that is a wider IPv6 network holding mapped addresses denies
      mapped clients in NGINX but not in Ferrum: the rules are refused.
    """
    ordered = [(entry[0], entry[1]) for entry in entries if len(entry) >= 2]
    ipv4_rules = any(value == "all" or _ipv4_entry(value) for _, value in ordered)
    mapped_deny = False
    allow: list[str] = []
    deny: list[str] = []
    terminal = None
    notes: list[str] = []
    for action, value in ordered:
        if terminal:
            notes.append("allow/deny rules after an 'all' rule are unreachable in NGINX and were ignored")
            break
        if value == "all":
            terminal = action
            continue
        if value.startswith("unix:"):
            continue
        cidr = util.canonical_cidr(value)
        if cidr is None:
            return None, False, notes, "an allow/deny entry is not an IP address or CIDR"
        network = ipaddress.ip_network(cidr, strict=False)
        mapped = isinstance(network, ipaddress.IPv6Network) and network.subnet_of(IPV4_MAPPED_NETWORK)
        if action == "allow":
            if mapped and ipv4_rules:
                notes.append(f"the allow entry {safe_label(_access_entry_label(network))} is an IPv4-mapped IPv6 "
                             "network, which NGINX never matches at this level (IPv4 and IPv4-mapped clients are "
                             "compared with the IPv4 rules only) whereas Ferrum would admit its IPv4 addresses; it "
                             "was left out")
                continue
            allow.append(cidr)
        else:
            if mapped:
                cidr = _access_entry_label(network)  # one spelling on every Python version
                notes.append(f"the deny entry {safe_label(_access_entry_label(network))} is an IPv4-mapped IPv6 "
                             "network; Ferrum also denies its IPv4 addresses to IPv4 clients, whereas NGINX matches "
                             "at most IPv4-mapped clients against it (stricter)")
            elif network.version == 6 and not ipv4_rules and network.overlaps(IPV4_MAPPED_NETWORK):
                mapped_deny = True  # refused after the remaining entries are validated
            if any(_cidr_overlaps(cidr, existing) for existing in allow):
                notes.append("an allow rule precedes an overlapping deny rule; Ferrum lets the deny rule win (stricter)")
            deny.append(cidr)
    if mapped_deny:
        return None, False, notes, MAPPED_DENY_PROBLEM
    if terminal == "deny":
        if not allow:
            return None, True, notes, None
        config: dict = {"allow": allow}
        if deny:
            config["deny"] = deny
        return config, False, notes, None
    if allow and deny:
        notes.append("allow rules without a final 'deny all' only act as exceptions; Ferrum applies the deny rules to "
                     "those clients as well (stricter)")
    return ({"deny": deny} if deny else None), False, notes, None


def _check_precedence(routes: list[RouteSpec]) -> None:
    regexes = [r for r in routes if r.kind == "regex"]
    prefixes = [r for r in routes if r.kind == "prefix" and not getattr(r, "caret", False)]
    for regex in regexes:
        for prefix in prefixes:
            if matching.spaces_overlap(matching.path_space("regex", regex.path),
                                       matching.path_space("prefix", prefix.path)):
                reason = ("this server mixes regex locations with overlapping prefix locations; NGINX lets the regex "
                          "win and Ferrum lets the prefix win, so the whole server is refused")
                for route in routes:
                    route.refuse(reason)
                return


def translate(text: str, fmt: str, ctx: SourceContext) -> Plan:
    if fmt not in ("nginx", "auto"):
        raise InputError("NGINX input must be nginx configuration syntax")
    return _Nginx(text, ctx).run()
