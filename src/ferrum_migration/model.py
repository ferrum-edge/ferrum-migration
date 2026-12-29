"""Platform-neutral intermediate representation produced by source translators."""

from __future__ import annotations

import json
from collections.abc import Callable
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
        return upstream_key(self.verify, self.ca_path or "", self.client_cert_path or "", self.client_key_path or "",
                            self.sni or "", self.san_allow_list)


def upstream_key(*parts: object) -> str:
    """One string for ``parts``. Names and paths of the input can hold any separator, so the parts are not joined."""
    return json.dumps(parts, sort_keys=True)


#: Ferrum's TLS 1.3 and TLS 1.2 cipher suites in its default order, the key exchange groups it can be told to use, and
#: the ones it uses by default (Edge ``src/tls/mod.rs``).
TLS13_SUITES = ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")
TLS12_SUITES = ("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305",
                "ECDHE-RSA-CHACHA20-POLY1305", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384")
KEY_EXCHANGE_GROUPS = ("X25519", "secp256r1", "secp384r1")
DEFAULT_KEY_EXCHANGE_GROUPS = frozenset(("X25519", "secp256r1"))


@dataclass(frozen=True)
class TlsPolicy:
    """What a source TLS listener accepted of the TLS versions, TLS 1.2 suites and groups Ferrum offers."""

    tls12: bool = True
    tls13: bool = True
    suites: frozenset[str] = frozenset(TLS12_SUITES)
    groups: frozenset[str] = frozenset(KEY_EXCHANGE_GROUPS)


@dataclass
class Target:
    host: str
    port: int
    weight: int = 1


#: A report entry that waits until the routes are final: (severity, code, ref, message, action). The emitter reports
#: the ``caveats`` of a route that reaches the output, and of the plugins and the upstream that this route uses.
ReportEntry = tuple[str, str, str, str, str | None]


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
    #: The source's own selection already ignores target weights (Envoy/Istio RANDOM), so a weight-blind Ferrum
    #: algorithm loses nothing and the emitter does not report ``upstream-weights-ignored``.
    source_ignores_weights: bool = False
    #: Ferrum's round-robin cycle for the weights changes a target's share by more than the tolerance. Set where the
    #: source's own shares are known: by a merge, otherwise by the emitter before it fits the weights.
    cycle_distorts: bool | None = None
    caveats: list[ReportEntry] = field(default_factory=list)


@dataclass
class BackendRef:
    scheme: str
    host: str | None = None
    port: int | None = None
    upstream_key: str | None = None
    tls: TlsSpec = field(default_factory=TlsSpec)


@dataclass
class PluginSpec:
    """A Ferrum plugin instance. ``shared_key`` makes it a shared proxy_group instance.

    ``trigger`` is Ferrum's per-instance execution condition (``{"when": node}``, Edge
    ``src/config/plugin_trigger.rs``): the instance does nothing for a request that does not match it.
    """

    name: str
    config: dict
    ref: str = ""
    shared_key: str | None = None
    trigger: dict | None = None
    caveats: list[ReportEntry] = field(default_factory=list)


@dataclass(frozen=True)
class AnswerHeaders:
    """Response headers the source adds to an answer that the emitter generates.

    ``lost`` holds the report entries for those Ferrum cannot send. The emitter adds them to the report when it
    generates such an answer.
    """

    headers: dict[str, str] = field(default_factory=dict)
    lost: tuple[ReportEntry, ...] = ()


@dataclass
class RouteSpec:
    """One Ferrum proxy candidate.

    ``kind`` is ``prefix``, ``exact``, ``regex`` (Ferrum pattern, auto-anchored)
    or ``hostonly``. ``hosts=None`` means that no host of the source match is
    representable. ``unrepresented_hosts`` lists the source's host names and
    patterns Ferrum cannot represent (the emitter adds those it finds in
    ``hosts``); such a route is refused, keeps its placeholder on the other
    hosts, and every route that could receive requests for these names is
    refused with it. ``extra_conditions`` means the source matched on something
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

    ``websocket`` says whether the source passes WebSocket upgrades of this route
    to the backend. Ferrum does so on every HTTP route, so ``False`` makes the
    emitter answer them with 403.
    """

    ref: str
    name: str
    hosts: list[str] | None = field(default_factory=list)
    unrepresented_hosts: list[str] = field(default_factory=list)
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
    #: ``False``: the source never offers HTTP/2 to an HTTPS backend. Ferrum does by default.
    backend_http2: bool = True
    retry: dict | None = None
    plugins: list[PluginSpec] = field(default_factory=list)
    #: ``mesh_route_dispatch`` rules without a ``destination``: per-request overrides (timeout, rewrite, response
    #: headers) of a route that keeps its own backend. The emitter adds that backend, which Ferrum requires.
    dispatch_rules: list[dict] = field(default_factory=list)
    termination: dict | None = None
    refusals: list[str] = field(default_factory=list)
    extra_conditions: bool = False
    client_cas: list[str] = field(default_factory=list)
    case_insensitive: bool = False
    protocols: frozenset[str] | None = None
    websocket: bool = True
    skip: bool = False
    skip_reason: str = ""
    #: True for synthetic ownership/poisoning markers that are not source routes.
    synthetic_marker: bool = False
    #: Optional declaration index of the source virtual server (used to preserve duplicate-vhost order).
    source_server_index: int | None = None
    #: Optional refusal applied only if one of the route's protocols is opened by the emitted frontend profile.
    opened_protocol_refusal: str | None = None
    https_redirect_fold: tuple[str, str] | None = None
    #: True when the source automatically redirects the bare path of a trailing-slash prefix to ``path + "/"``
    #: (NGINX prefix location ending in ``/`` with ``proxy_pass``/``grpc_pass`` and no bare-path location).
    bare_path_redirect: bool = False
    #: What the source adds to that redirect, and to its own 404 for a path this route's scope does not serve.
    bare_path_headers: AnswerHeaders = AnswerHeaders()
    not_found_headers: AnswerHeaders = AnswerHeaders()
    #: A caveat about the backend belongs here only if ``backend`` answers the route.
    caveats: list[ReportEntry] = field(default_factory=list)
    # Maintained by the emitter.
    path_ok: bool = True
    trailing_slash: bool = False
    placeholder_emitted: bool = False
    _known_refusals: set[str] = field(default_factory=set, init=False, repr=False, compare=False)

    def refuse(self, reason: str) -> None:
        if len(self._known_refusals) != len(self.refusals):  # the list was set or restored from outside
            self._known_refusals = set(self.refusals)
        if reason not in self._known_refusals:
            self._known_refusals.add(reason)
            self.refusals.append(reason)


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
    #: What the source adds to its own 404 for a path that no route of the scope matches.
    not_found_headers: AnswerHeaders = AnswerHeaders()


@dataclass
class SettingsHints:
    main_http_port: int | None = None
    main_https_port: int | None = None
    bind_address: str | None = None
    frontend_cert_pairs: list[tuple[str, str]] = field(default_factory=list)
    #: The source also has certificates that are not in readable files, so a single pair above is not its only one.
    frontend_certs_unread: bool = False
    #: Set by the emitter only: at most one bundle, and only when it preserves every route's trust scope.
    client_ca_paths: list[str] = field(default_factory=list)
    #: Set by the emitter when per-scope client CA trust could not be established on one shared listener.
    client_ca_scope_conflict: bool = False
    #: TLS policy of every source TLS listener on the main HTTPS port, by the listener's reference.
    listener_tls: dict[str, TlsPolicy] = field(default_factory=dict)
    #: Set by the emitter only: the ``FERRUM_TLS_*`` settings that keep Ferrum's one policy within all of them.
    tls_settings: dict[str, str] = field(default_factory=dict)
    trusted_proxies: list[str] = field(default_factory=list)
    real_ip_header: str | None = None
    #: Migrated client-IP based plugins depend on ``trusted_proxies``/``real_ip_header``: the profile writes them as
    #: active settings (a data plane must set them) instead of suggestions.
    client_ip_required: bool = False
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
    #: The source picks the most specific host (exact name, then longest leading wildcard) before it looks at routes.
    hosts_first: bool = False
    routes: list[RouteSpec] = field(default_factory=list)
    upstreams: dict[str, UpstreamSpec] = field(default_factory=dict)
    consumers: list[ConsumerSpec] = field(default_factory=list)
    global_plugins: list[PluginSpec] = field(default_factory=list)
    global_refusals: list[str] = field(default_factory=list)
    host_scopes: list[HostScope] = field(default_factory=list)
    #: By the main listeners Ferrum opens: the scope without host names that answers what no other scope takes.
    default_scopes: dict[frozenset[str], HostScope] = field(default_factory=dict)
    collapsed_protocols: dict[str, list[str]] = field(default_factory=dict)
    owned_hosts_by_proto: dict[str, HostOwnershipIndex] = field(default_factory=dict)
    #: Exact/identical host entries already claimed by an earlier server whose listener was dropped (e.g. ssl_conf_command),
    #: keyed by protocol -> {lowercased host -> (first owner server index, first owner ref)}. Refuses later duplicates.
    duplicate_hosts_by_proto: dict[str, dict[str, tuple[int, str]]] = field(default_factory=dict)
    #: Deferred default-server-listener diagnostics for partial-listener default servers:
    #: tuples of ``(ref, fallback_proto, named_proto, server_index, has_fallback_projection)``.
    deferred_listener_defaults: list[tuple[str, str, str, int, bool]] = field(default_factory=list)
    settings: SettingsHints = field(default_factory=SettingsHints)
    #: Source callbacks the emitter runs once every route is final (after its own refusals) and before it writes the
    #: upstreams: caveats and upstream settings that must come only from the routes that reach the output.
    final_route_reports: list[Callable[[], None]] = field(default_factory=list)
