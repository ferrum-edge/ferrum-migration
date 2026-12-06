"""Platform-neutral intermediate representation produced by source translators."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class TlsSpec:
    """Backend TLS posture. ``verify=False`` records that the *source* did not verify."""

    verify: bool = True
    ca_path: str | None = None
    client_cert_path: str | None = None
    client_key_path: str | None = None
    sni: str | None = None
    san_allow_list: list[str] = field(default_factory=list)

    def key(self) -> str:
        return "|".join([
            "v" if self.verify else "nv", self.ca_path or "", self.client_cert_path or "",
            self.client_key_path or "", self.sni or "", ",".join(self.san_allow_list),
        ])


@dataclass
class Target:
    host: str
    port: int
    weight: int = 1


@dataclass
class UpstreamSpec:
    key: str
    name: str
    ref: str
    targets: list[Target] = field(default_factory=list)
    algorithm: str = "round_robin"
    hash_on: str | None = None
    hash_on_cookie_config: dict | None = None
    health_checks: dict | None = None
    tls: TlsSpec = field(default_factory=TlsSpec)
    #: Per-proxy settings every proxy using this upstream carries (connection-pool overrides from the
    #: destination's policy, for example Istio DestinationRule connectionPool).
    proxy_settings: dict = field(default_factory=dict)
    #: The passive health check reproduces a source outlier detector whose failure streak is per destination;
    #: Ferrum keeps it per proxy, so the emitter keeps it only when one proxy uses this upstream.
    outlier_scoped: bool = False
    #: Ferrum ``service_discovery`` block (targets then come from the provider, not ``targets``).
    service_discovery: dict | None = None
    #: The source destinations (Envoy clusters, Istio host:port) whose traffic this upstream carries; a merged
    #: weighted upstream carries several. A source outlier detector is shared by every route to its destination.
    source_destinations: set[str] = field(default_factory=set)


@dataclass
class BackendRef:
    scheme: str
    host: str | None = None
    port: int | None = None
    upstream_key: str | None = None
    tls: TlsSpec = field(default_factory=TlsSpec)


@dataclass
class PluginSpec:
    """A Ferrum plugin instance. ``shared_key`` makes it a shared proxy_group instance."""

    name: str
    config: dict
    ref: str = ""
    shared_key: str | None = None


@dataclass
class RouteSpec:
    """One Ferrum proxy candidate.

    ``kind`` is ``prefix``, ``exact``, ``regex`` (Ferrum pattern, auto-anchored)
    or ``hostonly``. ``hosts=None`` means the source host match is not
    representable. ``extra_conditions`` means the source matched on something
    Ferrum cannot express (headers, queries, SNI...), so the route is refused
    and every overlapping route is refused with it.

    ``report_prefix_siblings`` (opt-in per source) makes the emitter raise a
    review error when a string-prefix route's sibling paths (``/apix`` for
    ``/api``) would not reach an equivalent route in Ferrum, instead of letting
    them silently become 404s.

    ``client_cas`` lists the frontend client CA bundle file paths whose verified
    client certificates the source required for this route's TLS traffic (empty:
    no client certificate required). Sources never configure the listener-wide
    bundle themselves: the emitter sets ``SettingsHints.client_ca_paths`` only
    when one bundle provably preserves every route's original trust scope.

    ``case_insensitive`` records that the source matched this route's literal
    (prefix or exact) path case-insensitively (Envoy ``case_sensitive: false``,
    Istio ``ignoreUriCase``). Ferrum matches paths case-sensitively, so the
    emitted route only receives the exact-case path; the emitter refuses every
    other route that could receive the case variants the source sent here.
    Overlap and coverage checks fold case for such routes and never apply the
    segment/exact disjointness proof to them.

    ``protocols`` is the set of source main frontends (``"http"``: the main
    plaintext listener, ``"https"``: the main TLS listener) on which the source
    served exactly this route's match and policy for every one of its hosts.
    ``None`` means unknown. Ferrum serves every emitted route on every listener
    its profile opens, so the emitter only opens protocols that every live route
    was served on; unknown metadata never proves isolation. ``requires_tls``
    always removes ``"http"``.
    """

    ref: str
    name: str
    hosts: list[str] | None = field(default_factory=list)
    kind: str = "prefix"
    path: str | None = "/"
    prefix_semantics: str = "string"
    #: The source matched an explicit empty prefix (Envoy ``prefix: ""``): it matches every path, and a prefix
    #: rewrite then prepends the rewrite to the whole path instead of replacing one byte.
    empty_source_prefix: bool = False
    report_prefix_siblings: bool = False
    methods: list[str] | None = None
    listen_port: int | None = None
    requires_tls: bool = False
    backend: BackendRef | None = None
    backend_path: str | None = None
    strip: bool = False
    preserve_host: bool = False
    connect_timeout_ms: int | None = None
    read_timeout_ms: int | None = None
    write_timeout_ms: int | None = None
    retry: dict | None = None
    plugins: list[PluginSpec] = field(default_factory=list)
    termination: dict | None = None
    refusals: list[str] = field(default_factory=list)
    extra_conditions: bool = False
    client_cas: list[str] = field(default_factory=list)
    #: The source required a client-certificate policy this conversion cannot reproduce (the route is refused for
    #: it), so its server's admission cannot be enforced in Ferrum.
    client_admission_unenforceable: bool = False
    case_insensitive: bool = False
    protocols: frozenset[str] | None = None
    skip: bool = False
    skip_reason: str = ""
    #: True for synthetic ownership/poisoning markers that are not source routes.
    synthetic_marker: bool = False
    #: Optional declaration index of the source virtual server (used to preserve duplicate-vhost order).
    source_server_index: int | None = None
    #: Identity of the source virtual host (NGINX server block, Envoy virtual_host) when the source selects one
    #: virtual host per request before evaluating its routes: routes of other virtual hosts never answered requests
    #: this route's virtual host received. ``None``: unknown (every host-overlapping route may have answered).
    source_vhost: str | None = None
    #: Identity of the ordered route list (Envoy virtual host, Istio VirtualService binding) whose first matching
    #: route answers a request; routes of other lists for the same hosts are evaluated in an unknown order.
    source_order_scope: str | None = None
    #: Envoy only: why Envoy may send requests for the converted hosts to another virtual host (one phrase per reason,
    #: completing "Envoy selects its virtual host ..."): the authority's port, a trailing dot, or a ``vhost_header``.
    #: Empty: every request for the converted hosts reaches this virtual host.
    source_vhost_selection: tuple[str, ...] = ()
    #: Envoy only: the route configuration selects virtual hosts by a request header (``vhost_header``).
    source_vhost_by_header: bool = False
    #: Envoy only: the virtual hosts of the route's listener that may answer a request before or without routes this
    #: conversion reads (on a plaintext listener, a ``require_tls`` redirect to HTTPS before route matching; a match
    #: tree, ``matcher``, which is not read), as (``source_vhost`` key, the hosts a request can select it by or
    #: ``None`` when unknown, whether some request authority selects it at all, report ref, what it does, whether it
    #: also answers its own routes' requests first: a TLS listener's ``require_tls`` redirect for a client's
    #: X-Forwarded-Proto); one list shared by the route configuration's routes, complete once it is read.
    source_listener_preempting_vhosts: list[tuple[str, list[str] | None, bool, str, str, bool]] = \
        field(default_factory=list)
    #: Envoy only: the hosts of this route's virtual host that a request authority can select it by (a domain with a
    #: port is never selected when request ports are stripped, a domain ending in a dot never once the connection
    #: manager strips that dot), ``[]`` for a catch-all, ``None`` when unknown.
    source_vhost_reachable_hosts: list[str] | None = None
    #: Envoy only: no request authority selects this route's virtual host (each of its domains is unreachable).
    source_vhost_unreachable: bool = False
    #: NGINX only: the location passes requests on (``proxy_pass``, ``grpc_pass``, ``fastcgi_pass``...), so NGINX
    #: answers its name without the trailing '/' with a 301 redirect (``auto_redirect``), whatever else it does.
    source_auto_redirect: bool = False
    #: NGINX only: the status codes the location's effective ``error_page`` directives handle (numeric values);
    #: ``source_server_error_pages`` holds the server level's, used when no location matches.
    source_error_pages: frozenset[int] | None = None
    source_server_error_pages: frozenset[int] | None = None
    #: NGINX only: the effective ``client_max_body_size`` of the location and of its server level, in bytes (0:
    #: unlimited); NGINX answers 413 for a larger body before the location's own answer.
    source_body_limit: int | None = None
    #: NGINX: the location sets ``msie_refresh on``, so a 301 or 302 it sends to a client whose User-Agent names
    #: MSIE is replaced by an HTML page with a refresh (status 200, no Location).
    source_msie_refresh: bool = False
    source_server_body_limit: int | None = None
    #: NGINX only: the server level has access rules (allow/deny, auth_basic), which answer a request that matches
    #: no location before the static handler does.
    source_server_access_control: bool = False
    #: NGINX only: the server level has an effective ``limit_req`` (own or inherited from ``http``), which can
    #: answer a request that matches no location (503, or ``limit_req_status``) before the static handler does.
    source_server_rate_limit: bool = False
    #: NGINX only: the status the server level's limit_req answers with (``limit_req_status``, default 503; 0 when it
    #: cannot be read).
    source_server_rate_limit_status: int = 503
    #: NGINX only: ``add_header_inherit`` (not migrated) is in effect for the location (or its server level), so which
    #: ``add_header`` entries NGINX sends is unknown.
    source_add_headers_unknown: bool = False
    #: NGINX only: the server level has directives this conversion does not support (a ``rewrite``, for example) or
    #: an ``include`` it did not read (one recognized by name included), which can act before location selection.
    source_server_unsupported: bool = False
    #: NGINX only: the http block's ``include`` directives of files recognized by name (``mime.types``, taken as the
    #: types map, and ``proxy_params``, taken as the Debian/Ubuntu proxy headers) without being read, as (target as a
    #: report label, file name) pairs: an ``error_page`` in one, which a server or location that declares no
    #: ``error_page`` of its own inherits, could replace NGINX's answer for a bare path. Empty when there is none.
    source_http_unread_includes: tuple[tuple[str, str], ...] = ()  # (one tuple, shared by a configuration's routes)
    #: NGINX only: the location has an ``include`` the conversion did not read (its directives are unknown).
    source_location_unread: bool = False
    #: NGINX only: the location has an ``if`` block or a ``rewrite`` before its first ``return``, which can answer a
    #: request before that return does.
    source_rewrite_preempts: bool = False
    #: NGINX only: the location has a ``limit_except`` block, whose configuration NGINX selects for the methods it
    #: excludes when it selects the location (before the location's own handlers run).
    source_limit_except: bool = False
    source_server_add_headers_unknown: bool = False
    #: NGINX only: the server level's effective ``add_header`` entries (name, value[, always]).
    source_server_add_headers: list[list[str]] | None = None
    #: Envoy only: the HTTP connection manager's local_reply_config can rewrite locally generated responses (the
    #: 404 for a request that matches no route).
    source_local_reply: bool = False
    #: Envoy only: connection-manager processing that can answer or change the request before route lookup
    #: (an original IP detection extension that can reject, early header mutations), described.
    source_hcm_pre_route: str | None = None
    #: Envoy only: the HTTP connection manager's fault filter has an abort (or a configuration this tool cannot
    #: read), which Envoy also applies to a request that matches no route.
    source_fault_abort: bool = False
    #: Envoy only: the HTTP connection manager sets ``normalize_path: true``, so Envoy decodes percent-encoded
    #: unreserved characters (letters, digits, '-', '.', '_' and '~') before routing; other escapes stay encoded.
    source_path_normalized: bool = False
    #: Envoy only: the HTTP connection manager runs the grpc_web filter (for every route of it, forwarding or not), so
    #: Envoy answers a gRPC-Web request's local 404 with grpc-status in the HTTP 404 response headers.
    source_grpc_web: bool = False
    #: The termination answers only after other plugins that can reject the request first (Kong runs
    #: authentication and similar plugins before request-termination), or the source answers some requests the route
    #: matches with another status first (Kong's 426 for a plaintext request to a TLS-only route), so its status is
    #: not certain.
    termination_preemptible: bool = False
    #: The source never selects this route for a request (Kong leaves out the routes of a disabled service), so it
    #: neither answers nor shadows a bare path in the source.
    source_never_selected: bool = False
    #: Envoy and Istio only: the source sends the route's direct response without a body and without a Content-Type
    #: header (no inline body, no body_format, no response header operations; not 204, 205 or 304), while the
    #: translated termination sends an empty body with Content-Type: text/plain.
    source_bodyless: bool = False
    #: How the source's own response for the route differs from its translated termination (for example NGINX's
    #: generated error page, or Envoy response headers the termination does not send), or ``None``.
    source_response_note: str | None = None
    #: NGINX only: the termination is an error status NGINX answers through its special-response handler (a
    #: ``return`` without text), to which ``error_page`` applies; a ``return`` with text is sent as it is.
    source_special_response: bool = False
    #: NGINX only: the effective ``default_type`` (``None``: not set, so NGINX's own ``text/plain``).
    source_default_type: str | None = None
    #: NGINX only: a ``return`` with text, whose Content-Type NGINX takes from the request URI's extension (``types``)
    #: before ``default_type``.
    source_type_from_uri: bool = False
    #: NGINX only: the location has ``internal`` (an external request that selects it gets 404).
    source_internal: bool = False
    #: Envoy only: each active HCM health_check filter as (headers matchers, pass_through): it answers matching
    #: requests itself before routing (200, or 503 while failed), or in pass-through mode only while Envoy's health
    #: check is failed (503) (``None``: no such filter).
    source_health_checks: list[tuple[list, bool]] | None = None
    #: NGINX only: the location's effective ``add_header`` entries (name, value[, always]).
    source_add_headers: list[list[str]] | None = None
    #: Optional refusal applied only if one of the route's protocols is opened by the emitted frontend profile.
    opened_protocol_refusal: str | None = None
    #: The refusals (also in ``refusals``) about which requests reach this route's server at all: a bare-path answer
    #: taken from that server cannot be confined to the requests it admitted.
    admission_refusals: list[str] = field(default_factory=list)
    https_redirect_fold: tuple[str, str] | None = None
    # Maintained by the emitter.
    path_ok: bool = True
    trailing_slash: bool = False
    placeholder_emitted: bool = False

    def refuse(self, reason: str, admission: bool = False) -> None:
        """Refuse the route; ``admission`` marks a reason about which requests reach its server at all (listeners,
        TLS handshake admission, host names, client certificates) rather than how this location handles them."""
        if reason not in self.refusals:
            self.refusals.append(reason)
        if admission and reason not in self.admission_refusals:
            self.admission_refusals.append(reason)

    def note_response(self, note: str) -> None:
        """Add a way the source's own response differs from the translated termination (``source_response_note``)."""
        self.source_response_note = note if not self.source_response_note else \
            f"{self.source_response_note}; {note}"


@dataclass
class ConsumerSpec:
    ref: str
    key: str
    username: str
    custom_id: str | None = None
    acl_groups: list[str] = field(default_factory=list)
    #: Plaintext API keys; only populated with explicit --include-secrets.
    keyauth: list[str] = field(default_factory=list)
    #: HMAC JWT secrets; only populated with explicit --include-secrets.
    jwt: list[str] = field(default_factory=list)
    #: Non-sensitive source metadata preserved as Ferrum consumer labels (e.g., Kong tags).
    labels: dict[str, str] = field(default_factory=dict)
    withheld_secrets: int = 0
    quarantined: list[str] = field(default_factory=list)


@dataclass
class HostScope:
    """A source scope that never falls through to other hosts' routes (server/vhost)."""

    ref: str
    hosts: list[str]
    listen_port: int | None = None
    protocols: frozenset[str] | None = None


@dataclass
class SettingsHints:
    main_http_port: int | None = None
    main_https_port: int | None = None
    bind_address: str | None = None
    frontend_cert_pairs: list[tuple[str, str]] = field(default_factory=list)
    #: Set by the emitter only: at most one bundle, and only when it preserves every route's trust scope.
    client_ca_paths: list[str] = field(default_factory=list)
    #: Set by the emitter when per-scope client CA trust could not be established on one shared listener.
    client_ca_scope_conflict: bool = False
    trusted_proxies: list[str] = field(default_factory=list)
    real_ip_header: str | None = None
    proxy_protocol: bool = False
    #: PROXY protocol versions the source accepts: "auto" (v1 and v2), "v1" or "v2"; None when the source's
    #: listeners disagree (nothing is suggested then).
    proxy_protocol_version: str | None = "auto"
    #: Addresses the source accepts PROXY headers from (NGINX ``real_ip_header proxy_protocol``).
    proxy_protocol_trusted: list[str] = field(default_factory=list)
    http3: bool = False
    max_request_body_bytes: int | None = None
    https_redirect_seen: bool = False
    frontend_tls_expected: bool = False
    #: Set by the emitter only: the Ferrum listeners the profile must open, ``"http"``, ``"https"`` or ``"both"``.
    frontend_protocols: str | None = None


MAX_INDEXED_HOST_LEN = 255
MAX_INDEXED_HOST_DOTS = 127


class HostOwnershipIndex:
    """Bounded, linear-time exact and wildcard host overlap index for refused/skipped virtual servers."""

    def __init__(self) -> None:
        self.exact: set[str] = set()
        self.wild_suffixes: set[str] = set()
        self.exact_parent_suffixes: set[str] = set()
        self.wild_parent_suffixes: set[str] = set()
        self.refs: list[str] = []
        self.has_unindexable: bool = False

    @staticmethod
    def _parent_suffixes(name: str) -> list[str]:
        """Proper dot-prefixed parent suffixes of a bounded hostname or wildcard suffix."""
        s = name[1:] if name.startswith("*.") else name
        out: list[str] = []
        pos = s.find(".", 1) if s.startswith(".") else s.find(".")
        while pos != -1:
            out.append(s[pos:])
            pos = s.find(".", pos + 1)
        return out

    @staticmethod
    def _is_indexable(host: str) -> bool:
        return bool(host) and len(host) <= MAX_INDEXED_HOST_LEN and host.count(".") <= MAX_INDEXED_HOST_DOTS

    def mark_unindexable(self, ref: str) -> None:
        self.refs.append(ref)
        self.has_unindexable = True

    def add(self, ref: str, hosts: list[str]) -> None:
        if not hosts:
            return
        self.refs.append(ref)
        for host in hosts:
            h = host.lower()
            if not self._is_indexable(h):
                self.has_unindexable = True
                continue
            if h.startswith("*."):
                suffix = h[1:]
                self.wild_suffixes.add(suffix)
                for parent in self._parent_suffixes(suffix):
                    self.wild_parent_suffixes.add(parent)
            else:
                self.exact.add(h)
                for parent in self._parent_suffixes(h):
                    self.exact_parent_suffixes.add(parent)

    def label(self) -> str:
        if not self.refs:
            return ""
        if len(self.refs) == 1:
            return self.refs[0]
        return f"{self.refs[0]} and {len(self.refs) - 1} other server(s)"

    def overlaps(self, hosts: list[str]) -> bool:
        """True if any owned name in this index beats or equals a host in ``hosts`` (NGINX precedence).

        In NGINX, exact names beat wildcards and longer (more specific) wildcards beat shorter wildcards.
        So a live exact route ``a.example.test`` is NOT stolen from a skipped broader ``*.example.test``
        server (exact wins in both NGINX and Ferrum), whereas a live ``*.example.test`` route WOULD steal
        traffic from a skipped exact ``a.example.test`` or more-specific ``*.sub.example.test`` server.
        """
        if not self.refs:
            return False
        if self.has_unindexable:
            return True
        for host in hosts:
            h = host.lower()
            if not self._is_indexable(h):
                return True
            if h.startswith("*."):
                suffix = h[1:]
                if (suffix in self.wild_suffixes
                        or suffix in self.exact_parent_suffixes
                        or suffix in self.wild_parent_suffixes):
                    return True
            else:
                if h in self.exact:
                    return True
        return False


@dataclass
class Plan:
    platform: str
    routes: list[RouteSpec] = field(default_factory=list)
    upstreams: dict[str, UpstreamSpec] = field(default_factory=dict)
    consumers: list[ConsumerSpec] = field(default_factory=list)
    global_plugins: list[PluginSpec] = field(default_factory=list)
    global_refusals: list[str] = field(default_factory=list)
    host_scopes: list[HostScope] = field(default_factory=list)
    collapsed_protocols: dict[str, list[str]] = field(default_factory=dict)
    owned_hosts_by_proto: dict[str, HostOwnershipIndex] = field(default_factory=dict)
    #: Exact/identical host entries already claimed by an earlier server whose listener was dropped (e.g. ssl_conf_command),
    #: keyed by protocol -> {lowercased host -> (first owner server index, first owner ref)}. Refuses later duplicates.
    duplicate_hosts_by_proto: dict[str, dict[str, tuple[int, str]]] = field(default_factory=dict)
    #: Deferred default-server-listener diagnostics for partial-listener default servers:
    #: tuples of ``(ref, fallback_proto, named_proto, server_index, has_fallback_projection)``.
    deferred_listener_defaults: list[tuple[str, str, str, int, bool]] = field(default_factory=list)
    settings: SettingsHints = field(default_factory=SettingsHints)
