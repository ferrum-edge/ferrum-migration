# Design

## Pipeline

```
input file --(safe_load / nginx parser)--> source translator --> Plan (IR) --> emitter --> resources + profile + report
```

1. **Loading** (`safe_load.py`, `sources/nginx.py`). Reads at most `max_input_bytes + 1` bytes
   from one regular file and rejects NUL bytes and invalid UTF-8. YAML uses a `SafeLoader`
   subclass that rejects duplicate keys, merge keys and binary/set/omap/pairs tags, keeps
   timestamps as strings, and bounds aliases and composed nodes. Every decoded tree is then
   walked once under a visit budget, in which shared aliases count on each visit. This
   defeats alias-expansion bombs before any translator iterates the data. The NGINX tokenizer
   is bounded by token count and block depth and refuses embedded script blocks.
2. **Translation** (`sources/*.py`). Each source produces a platform-neutral `Plan`:
   `RouteSpec`s (hosts, path kind, methods, port, TLS requirement, backend, plugins,
   termination, refusal reasons, and an `extra_conditions` flag), `UpstreamSpec`s,
   `ConsumerSpec`s, global plugins and settings hints. Translators never emit anything they
   cannot justify. They call `route.refuse(reason)` instead.
3. **Emission** (`ferrum.py`). Applies the fail-closed rules below and produces Ferrum
   resources with deterministic ids and ordering. What depends on the routes that reach the
   output waits until the rules have run: settings that several routes share
   (`Plan.final_route_reports`), and the `caveats` of a route, a plugin or an upstream, which
   are reported only if such a route uses it.
4. **Output** (`writer.py`). The output directory is created `0700`. Each file goes through
   `mkstemp` (`0600`), `fsync` and an atomic rename. Collisions are checked before anything is
   written, and symlinks are refused.

## Fail-closed rules in the emitter

| Rule | Why |
|---|---|
| Refused route with a representable match: placeholder proxy (same hosts/path/port) with `request_termination` 503 | Ferrum runs `request_termination` in `on_request_received` (priority 125), before auth. The refused traffic cannot reach a broader route. |
| Refused route with an unrepresentable match (`extra_conditions`): refuse every overlapping route Ferrum would prefer over its placeholder | Requests the source sent to the refused route must not land on a different backend or policy. |
| Host names Ferrum cannot represent (`app.*`, a name with an underscore, an Envoy domain such as `*-app.example.com`): the route is refused, keeps its placeholder on its other hosts, and every route that could receive requests for the names Ferrum cannot represent (any host, a covering wildcard, or a host the pattern matches) is refused for the same paths. NGINX, Envoy and Istio pick an exact name, then the longest leading wildcard, before any other pattern, so there `app.*` only affects routes for any host | One such name must not open the hosts next to it, and Ferrum would hand its requests to the next route that matches. |
| Virtual host with `*` and names of its own (Envoy `domains`, Istio `hosts`): its routes serve any host, and another virtual host's routes for a wildcard over one of those names are refused | Ferrum has no route for some hosts and for any host at once, and it prefers the wildcard to a route for any host; the source did not. |
| Duplicate Ferrum slot (same port, same listen path, overlapping hosts): refuse all, emit one merged placeholder with the widest match of its members (`/api` before `/api/`, whatever the input order). Named hosts merged with a route for any host also get a regex placeholder (`~/api.*`, `~/.*`) of their own; when none fits, the routes for any host that Ferrum prefers to the merged placeholder are refused | Ferrum rejects duplicates. Picking one would silently drop another source route's policy. A placeholder without hosts is compared with the other routes for any host by path, while the source sent these hosts' requests to the refused route first. |
| Traefik rule that is not translated (longer than 4096 characters, matchers combined into more than 32 alternatives, nested deeper than 32 levels, or not readable): the router is refused with a placeholder for the hosts and path prefix the rule can match, or for every host and path when they cannot be read, and the more specific routes within it are refused | Which of those requests Traefik sent to the router is not known, so no other route may answer them. |
| Frontend protocols (final output invariant): every live route must have been served by the source on every listener the profile opens (`RouteSpec.protocols`, recorded by each translator). `--tls-only` or no plaintext route: `FERRUM_PROXY_HTTP_PORT=0`, plaintext-only routes refused (`frontend-protocol-scope`). Otherwise HTTPS-only routes are refused, and unless every live route was also served over HTTPS the profile disables HTTPS explicitly (`FERRUM_PROXY_HTTPS_PORT=0`, no `FERRUM_FRONTEND_TLS_*`, no HTTP/3 suggestion; `frontend-https-disabled`). Unknown frontend metadata refuses the whole plan (`frontend-protocol-unknown`). Decided before candidates are built, re-checked on the final candidates and on the rendered `ferrum.conf` | Ferrum serves port-agnostic routes on each listener it opens, whatever the host names, so disjoint or unknown host patterns and identical frontend strings prove nothing. Absent TLS settings prove nothing either: Ferrum opens HTTPS on its default port when frontend TLS material is configured, and translators record TLS settings even for listeners they then skip (Envoy RDS). |
| String-prefix guard (`request_termination` + `trigger.path_prefix`) on broader routes with different policy, including the placeholder of a refused string-prefix route (guarded even when the broader route serves more hosts: `prefix-divergence-refused` error). A route for a sibling path in a less specific host tier (`/apix` for any host next to `/api` on a named host) is kept away from the named hosts by a `~/api.*` regex 404 route on them, or refused when none fits | Source `/api` matched `/apix`; Ferrum's segment matching would hand `/apix` to the broader route, which for a refused route would skip the policy that caused the refusal. |
| String-prefix siblings that no equivalent route catches (no fallback, a guard, a placeholder or a termination): `prefix-string-siblings` error, route not widened. Applies to NGINX prefix locations, Kong `paths`, Traefik `PathPrefix`, Envoy `prefix`, Tyk listen paths without `enable_strict_routes` and Istio `uri.prefix`; not to Envoy `path_separated_prefix`, exact/regex matches or prefixes ending in `/` | `/apix` was forwarded by the source but gets a 404 or fail-closed answer in Ferrum; that must be reviewed, not dropped silently. A regex or broader route would change precedence or expose more. |
| Traefik without `--assert-traefik-input-includes-effective-controls`: every route that would forward is refused (`traefik-controls-unverified`, action: the operator checklist of static entryPoints, omitted cross-provider/`default` TLS options, SNI option conflicts and competing routers). With it (the operator's scoped statement that the input includes every effective routing, TLS and access control within the converted scope, or that none is added; not verified; warning `traefik-controls-asserted`) routes keep the dynamic translation, router `tls`, TLS options, middlewares and explicit `entryPoints` lists still apply, unresolved or unreproducible controls still refuse, and routers whose list leaves out the entryPoint shared by the other routers of their protocol are refused (`traefik-entrypoint-scope`); a static `entryPoints` section in the input keeps forwarding routes refused (`traefik-entrypoints-in-input`). The option is refused (exit 2) for other sources | The file provider input has no static configuration and no other provider's configuration. entryPoints can add TLS, client certificate options, prepended middlewares, redirections, forwarded-header trust and bind restrictions; another provider can define the `default` TLS options a TLS router without options inherits, map its hosts to other TLS options, or add competing routers. Neither the absence nor the presence of a router `tls` block proves how the source served a route. Ferrum serves every route of a protocol on one listener, so separate entryPoints named in the input cannot be kept apart. |
| Kong `ip-restriction` and `rate-limiting` with `limit_by: ip` without `--assert-kong-trusted-ips-empty`: refused wherever they apply (`kong-client-ip-unverified`; a global plugin refuses every route). With it (the operator's statement that `trusted_ips` is empty and no other `set_real_ip_from` applies; not verified; warning `kong-trusted-ips-asserted`) they are migrated as written. `hash_on: ip` is reported (`kong-client-ip-hash`) without it. The option is refused (exit 2) for other sources | Kong evaluates these against the client address NGINX's realip module resolves from `kong.conf` (`trusted_ips`, `real_ip_header`, `real_ip_recursive`), which the declarative input does not contain. Ferrum evaluates the connection's address unless `FERRUM_TRUSTED_PROXIES` is set, which matches Kong only with an empty `trusted_ips` (Kong's default). |
| Traefik HTTPS only under one global handshake policy: any `tls.options` definition other than `default` (used or not; names are case-sensitive), any router reference other than unset, empty or exactly `default` (named, provider-qualified including `default@file`, malformed such as `default@`, another provider, undefined, non-string), or an unreadable `tls.options` section, router or router `tls` block refuses every HTTPS route (`traefik-tls-options-scope`), whatever the hosts or paths and whatever the operator states. Decided on every router of the input as written, before rule parsing, early exits and shadowing. Plaintext routes are unaffected; refused HTTPS routes stay HTTPS-only placeholders | Traefik admits handshakes before any HTTP router runs, choosing TLS options by SNI for every path of an entryPoint at once; Ferrum's HTTPS listener applies one policy to every connection. A per-route reconstruction of SNI selection (Host matchers, fallbacks to `default`, unused options) would be a partial equivalence claim, so it is not attempted: no other options, one policy. Routers that never become routes (no rule, unparseable, unsatisfiable, shadowed) still name options Traefik loaded. Traefik stores `default` globally without a provider qualifier; a qualified reference is looked up under its qualified name, so `default@file` is not the global default. |
| Traefik typed field spelled other than canonically, or given more than once in different letter case (top level, `http`, `tls`, routers and router `tls`, TLS options and `clientAuth`, certificates and stores, services and their load balancer/weighted/mirroring structs, `serversTransports`, the middleware type key and translated middleware configs): the whole input is rejected (exit 3) before any route or profile is built, whatever the operator states. Resource-name keys are never checked or folded | Traefik's file provider matches typed field names case-insensitively, while the translator reads canonical names only: a `TLS` block, `Options` reference or `clientauth` requirement would otherwise be applied by Traefik and silently missed here (an HTTPS router read as plaintext, a client certificate requirement or middleware dropped). Picking one of several case-equivalent keys would guess Traefik's decoding order, so nothing is converted. Names of routers, services, middlewares, transports, TLS options and stores are case-sensitive in Traefik and keep their exact spelling. |
| Traefik router `parentRefs` set to anything other than an empty list (a nonempty list, an explicit null or any other shape), on any router of the input as written: the whole input is rejected (exit 3), after the canonical spelling check and before any route, report entry or profile setting is built, whatever the operator states. Absent or `[]` leaves the router an ordinary root. The error carries the canonical field path and a count only | In Traefik v3.6 a router with parent references is a child: it runs inside its parents' muxer, after the parents' middlewares and only for requests the parents' entryPoints and TLS settings admitted. Inherited routing is not reconstructed, and projecting the child as an independent root route would drop the parents' controls (authentication or allow-list middlewares, TLS, entryPoint scope). Those controls are stated in the input itself, so the operator statement cannot lift the refusal. A null or malformed value leaves the router's role unknown, so it is refused conservatively. |
| Traefik `default` TLS options with `sniStrict` enabled (or not a boolean): every HTTPS route refused (`traefik-sni-strict`), whatever the operator states | sniStrict rejects handshakes without SNI or for unknown names before routing. Ferrum's HTTPS listener completes every handshake with its frontend certificate, so dropping the setting would admit connections the source refused. |
| Traefik `serversTransport` that is undefined, from another provider, or carries trust, client identity or pinning Ferrum cannot reproduce (inline or several `rootCAs` or client certificates, `spiffe`, `peerCertURI`): route refused, for direct and weighted-child load balancers alike | Falling back to default transport settings would silently trust more CAs, or drop the client identity the backend sees or the pinning of its certificate. |
| Kong https service with `ca_certificates`: route refused (`kong-ca-certificates`) | The restricted backend trust set is never copied; Ferrum's default trust store would trust more issuers. |
| Frontend client CA: one listener-wide bundle only when every migrated route that required client certificates named the same single bundle; otherwise those routes are refused (`frontend-client-ca-scope`) and no bundle is configured. Unreproducible per-scope trust (no CA file, Envoy SAN/hash pins) refuses that scope's routes | Ferrum file mode has one client CA bundle per HTTPS listener. Concatenating bundles from separate NGINX servers, Envoy listeners, Istio Gateway servers or Traefik TLS options would let clients trusted by one scope reach another. Separately configured frontends keep the boundaries. |
| Traefik `default` TLS options `clientAuth` (Traefik's built-in default only on the operator's statement) becomes the client CA of every HTTPS route; a malformed entry, unverified types (`RequestClientCert`/`RequireAnyClientCert`) or anything but one `caFiles` path refuses every HTTPS route (`traefik-client-auth`). Other options never reach this step (`traefik-tls-options-scope`) | Traefik enforces client certificates in the TLS handshake. Treating clientAuth as metadata would drop mandatory client certificates from the migrated routes. |
| Projected backend timeouts carry a `timeout-approximate` warning | Same unit, different semantics: Ferrum's `backend_read_timeout_ms` is applied separately to header wait, stream idle time, and buffered client-body collection before dispatch (`backend_write_timeout_ms` separately bounds upstream write idle time). |
| Exact bare-path route for a trailing-slash prefix: `301` redirect (`Location: <path>/`, warning `nginx-bare-path-redirect`) for NGINX prefix locations with `proxy_pass`/`grpc_pass` and no bare-path location in the same server; otherwise exact `404` guard, with error `trailing-slash-bare-path` (exit 4) whenever another source route could match the bare path and info `trailing-slash-prefix` when none could. Both answers carry the `add_header` values NGINX sends with them | Source `/api/` did not match `/api`; Ferrum's `/api` would. NGINX automatically redirects proxying trailing-slash prefix locations with 301, while in other sources another route (such as `/`) may have served `/api` and must not be turned into a silent 404. |
| Host-only 404 route per closed host scope (NGINX server, Envoy vhost, Istio host); only a closure for the same host names counts. When an overlapping host-only route blocks it, a `~/.*` regex 404 route appended after the scope's routes closes it. When neither fits, every emitted route that could receive the scope's unmatched requests (catch-all, or a covering wildcard of another scope) is refused (`scope-closure-skipped`). For NGINX the 404 carries the server's `add_header ... always` values, and a last catch-any regex route for all hosts carries the values that the default servers of all opened listeners share, unless there are none or a `/` route for all hosts takes these requests | Those sources never fall through to other hosts' routes; Ferrum's host tiers do. Ferrum tries every matching wildcard pattern's exact, prefix and regex routes before any wildcard host-only route, so a covering wildcard closure does not close a narrower scope. Ferrum rejects overlapping host-only proxies, but a regex route is not host-only; within a tier it runs after exact and prefix routes (regex in config order), so at worst it shadows another route with a 404. |
| A wildcard host scope covering another scope's narrower wildcard: routes carrying the broader pattern refused (`nested-wildcard-scope`) | The source sends the narrower hosts only to the narrower scope. Ferrum's wildcard tier compares the path routes of every matching pattern, so the broader scope's routes could answer them, and no closure can prevent that. |
| NGINX default server with a `server_name` that another server on the same listener covers keeps its named hosts (`nginx-default-server-named`). Default roles are taken only from the listeners Ferrum serves the server on: a default on some of them only keeps its named hosts (`nginx-default-server-listener`); different default servers on the main plaintext and TLS listeners have their catch-all routes refused (`nginx-default-server-conflict`) | NGINX prefers it for its own names; as a Ferrum catch-all those names would go to the other server's exact/wildcard tier. The fallback role for unknown names is not migrated. Dropped extra ports must not create a catch-all, and Ferrum's port-agnostic catch-all tier cannot keep two default servers apart. |
| String-prefix guards consider regex routes that can match a sibling when no ancestor prefix in the same host tier catches it first. A competing regex route the guard cannot scope exactly is guarded anyway (`prefix-divergence`) | The source's priority (NGINX `^~`, Envoy/Istio first match) kept siblings away from those regex routes; Ferrum's tier order (prefix, then regex) does not. |
| No listener-scoped proxy is ever emitted (final output invariant). Routes the source served only on an extra plaintext listener (NGINX server, Envoy listener, Istio Gateway server on another port) get no proxy, no placeholder and no closure (`extra-listener-refused`) | Ferrum's router selects the host tier and the longest path before it compares `listen_port`, and port-agnostic routes serve every HTTP listener. Main routes would answer on the extra listener, and its routes could not be isolated. Not emitting any proxy for that port keeps Ferrum from serving it at all. |
| Case-insensitive source matches (Envoy `case_sensitive: false`, Istio `ignoreUriCase`; exact and prefix only) keep their exact-case path; every route in the same or a more specific host tier that could match a case variant is refused. Less specific tiers are spared only when the route's host scope is closed. Overlap and coverage checks fold case for such routes and skip the segment/exact disjointness proof | Ferrum matches paths case-sensitively, so `/API` would reach a broader route with another policy instead of the route the source chose. A closed scope answers unmatched variants with 404. |
| Kong: a route whose effective policy (global plugins not replaced by a same-name scoped plugin, plus service and route plugins) combines several authentication methods is refused (`kong-auth-composition`) | Kong requires every method (or any one with `anonymous`) and authenticates the consumer of the plugin that runs last; Ferrum commits the first accepted principal. Required methods and the consumer seen by ACL or consumer rate limits are not proven equal. Withholding one method's credentials does not make the remaining method equivalent. |
| Istio: overlapping hosts served by projections of different VirtualService-to-Gateway bindings through different frontends (plaintext vs HTTPS, client CA, refused frontend) refuse every projection involved (`istio-frontend-scope-conflict`), checked on the final plan with refused projections included | Ferrum serves port-agnostic routes on both listeners with one client CA bundle. One binding's routes would otherwise answer another binding's frontend. |
| Envoy and NGINX: each route records its server's or listener's main frontends (`protocols`); the former pairwise host-overlap check (`envoy-frontend-scope-conflict`, `nginx-frontend-scope-conflict`) is replaced by the emitter's frontend protocol invariant above | A pairwise check only saw named overlaps between migrated scopes. Ferrum exposes a plaintext-only route on HTTPS for every host, including HTTPS listeners that were skipped or unprojected. |
| Istio `Server.bind`, MUTUAL client-certificate constraints, and hosts shared by plaintext and HTTPS servers | A restricted bind is never widened to Ferrum's shared address; SAN/SPKI/hash/CRL constraints refuse the server's routes; a shared host's single route set keeps the HTTPS server's client CA or refusal. |
| `ferrum.conf` values are validated for Ferrum's parser (its grammar allows quoting); unrepresentable values reject the input before writing. `ferrum.env` carries exactly the same active settings unquoted, so every active setting must also fit it (a value that Docker, Compose and Kubernetes would not all read literally, or a line over 4096 bytes, rejects the input) and the report warns that environment variables override `ferrum.conf` when a listener is disabled (`settings-env-precedence`). A resources file of the other format in the output directory is refused | A setting Ferrum would read differently (or a dropped client CA) must never be written, and variables set in the environment (`FERRUM_MODE` by the official image, `FERRUM_PROXY_*` by images before `v1.2.0` and by many deployments) must not silently reopen a disabled listener; a stale `resources.yaml` would win Ferrum's spec discovery over a new `resources.json`. |
| Backend TLS verification always on; every emitted `backend_tls_verify_server_cert` is `true`, checked by a final output invariant; the former opt-out flag is refused (exit 2) | Never downgrade transport security; insecure output is never produced. |
| Credentials only with `--include-secrets`; key/secret strength and uniqueness checks; quarantined consumers get none | Plaintext secrets are explicit and private. Ferrum would reject or quarantine weak or shared secrets anyway. |
| Kong `_transform: false` credentials are never migrated | They are stored (pre-transformed) values, not what clients send. |
| Static values for credential-like request header/query names refuse the route; a credential-like static response header rule is omitted with a warning and the route still migrates (value never echoed). Names match unambiguous credential stems anywhere and tokenized parts (split on non-alphanumeric separators and camelCase boundaries, with trailing digits stripped) against explicit auth/credential tokens (`auth`, `authn`, `authz`, `authentication`, `authorize`, `authenticate`, `*key`, `sig`, `pwd`, `pass`, `jwt`, `cred`/`creds`, ...), exempting `WWW-Authenticate`/`Proxy-Authenticate` and avoiding false positives on `X-Author`/`X-Authority`/`?author=`. Runtime header references (NGINX `$http_<name>` and Envoy `%REQ(...)%`) copy no static value and align with Ferrum Edge's `template_source_name_is_sensitive` guard (`$http_idempotency_key` / `%REQ(Idempotency-Key)%` migrate; credential-bearing sources like `$http_x_hub_signature_256` or `%REQ(X-Upstream-Jwt)%` are refused) | They would put secret bytes into the resources file without `--include-secrets`, or emit `$(header.<name>)` templates that Ferrum Edge rejects on load. |
| Envoy fields: every message the translator reads lists the fields it reads, the harmless ones and the ones it reports as omitted (`sources/envoy_fields.py`); any other set field refuses the listener, routes or cluster it belongs to (`envoy-unsupported-field`, or `route-refused` for routes, clusters and their TLS settings), except that one in a health check is an error without a refusal (`envoy-health`) | A field that is ignored without a report can decide which requests a route serves or what the backend receives, and new Envoy releases add fields. |
| Kong, Traefik and Istio fields: the translators list the fields whose effect they keep or report themselves (`sources/object_fields.py`, and the field table in `sources/traefik.py`; for Istio, those of `trafficPolicy` and `retries`; an unknown field of a `match` refuses its route) and name every other set field in a warning (`kong-fields-omitted`, `traefik-fields-omitted`, `istio-fields-omitted`) | Settings that decide whether a request is admitted are refused where they are read. For the rest, such as a status code or an interval, the route stays useful, but the operator has to know that Ferrum's behaviour applies. |
| A route whose source does not pass WebSocket upgrades on (`RouteSpec.websocket`: Envoy without an enabled `websocket` upgrade, NGINX without `Upgrade` and `Connection` headers) answers them with 403 (`websocket-upgrades-blocked`) | Ferrum tunnels WebSocket upgrades on every HTTP route, including those where the source answered them itself or forwarded a plain request. |
| Envoy routes/vhosts with non-CORS `typed_per_filter_config` are refused | Per-route config can re-enable a filter disabled at the HCM (for example authentication). |
| Istio policies refuse a Gateway's routes in any namespace unless provably unrelated: a `targetRef` to another resource, or a selector pinning one of the Gateway selector's label keys to another value. Extra label keys and namespace-wide policies refuse (outside the Gateway/root namespace also `istio-policy-scope-unknown`) | Neither the gateway pods' namespace nor their labels are part of the input; one pod can carry every label of both selectors. |
| Istio plaintext/HTTPS servers sharing hosts: merged only for the same host names or a catch-all side; a shared projection keeps both server ports, so `match.port` routes in it are refused; overlap through different names with a stricter HTTPS server or `match.port` routes refuses both projections (`istio-shared-host-scope`) | Ferrum serves port-agnostic routes on both listeners; equality of the strings is not the same as equal host scopes, and one port's view of `match.port` must not serve the other listener. |

### Precedence analysis

* **First-match sources** (Envoy routes, Istio `http[]`): `apply_first_match_order` drops
  routes fully covered by an earlier unconditional route (unreachable in the source). Coverage is
  definitive and segment-aware: an Envoy `path_separated_prefix` `/api` covers `/api` and
  `/api/...`, never `/apix`. Overlap stays conservative (string prefixes), except that a segment
  prefix and an exact path outside it (`/api` and `/apix`) are disjoint when both match
  case-sensitively. With a case-insensitive side, paths are compared case-folded and that
  disjointness proof is not used. When a partial overlap would be resolved differently by Ferrum's
  specificity order, both routes are refused.
* **Traefik**: router priority (explicit, or the default rule length) is compared with
  Ferrum's preference for every overlapping pair. A shadowed route is dropped; a
  contradictory or equal-priority pair is refused.
* **NGINX**: a server mixing regex locations with overlapping non-`^~` prefix locations is
  refused entirely, because NGINX lets the regex win and Ferrum lets the prefix win.
* **Kong**: regex paths overlapping prefix paths are refused and poison their overlaps. Every other
  overlapping pair of routes is compared in Kong's order and in Ferrum's. Kong first counts the
  attributes a route matches on (hosts, paths, methods); Ferrum first compares hosts (exact, wildcard,
  none), then paths. So Kong gives `*.example.com` + `/admin` a request for `app.example.com/admin`,
  while Ferrum gives it to a route for `app.example.com` alone. A pair the two order differently is
  refused, unless both routes handle requests identically. The input does not name Kong's
  `router_flavor`, so a pair must have the same order under `traditional_compatible` (the default since
  3.0) and `traditional` (the only router before 3.0); an order that depends on the flavor, on creation
  time or on the other configured routes counts as different.

* **Tyk**: Tyk tries longer listen paths first, as Ferrum does. Two APIs with the same host and listen path are
  refused. Within an API, the order of the endpoint settings is written into the conditions themselves: an
  entry's condition excludes the entries Tyk would take first.

### Tyk endpoint conditions

Tyk applies settings to single endpoints of an API; the other sources have a route for each. The translator keeps one
route per API and compiles every endpoint entry to a condition on method and path (`sources/tyk_endpoints.py`), which
`PluginSpec.trigger` carries to Ferrum. Two entries are compared conservatively: `covers` is true only when it is
certain, `may_overlap` is false only when it is certain. Settings that Ferrum takes from one dispatch rule (timeout,
rewrite, response headers) and whose paths overlap only in part are refused. `tests/test_tyk_endpoints.py` compares
the conditions with an independent model of Tyk's matching.

### Residual risks (documented, not hidden)

* An NGINX regex `server_name` is not analysed: the server's other names stay closed and routes
  for any host are refused. NGINX prefers exact and leading-wildcard names to a regex, so other
  servers' named routes are not affected.
* Divergent string-prefix paths on a narrower host set than the broader route cannot be
  guarded exactly. These cases are reported as `prefix-divergence` errors (for refused routes the
  guard is added anyway: `prefix-divergence-refused`).
* Nested wildcard host scopes from different source servers (`*.example.com` and
  `*.a.example.com`) cannot be kept apart in Ferrum's wildcard tier, so the broader scope's routes
  are refused (`nested-wildcard-scope`). Its own hosts then get 503 placeholders until it is served
  from a separate frontend.
* The regex closure (`~/.*`) relies on Ferrum trying regex routes in config order within a tier.
  If that ever differs, it can only shadow another route with a 404 (fail closed), never forward.
* Extra plaintext listeners are not migrated at all (`extra-listener-refused`); serve them from a
  separately configured Ferrum instance. A server that listens on a main port and on extra ports is
  served on the main ports only (stricter).
* Istio Gateways with different selectors (different gateway workloads, possibly on different
  networks or load balancers) are projected onto one Ferrum frontend when their projections have the
  same frontend properties. The tool cannot know the workloads' reachability, so it does not claim that
  routes from an internal-only Gateway stay internal. Review multi-Gateway inputs, and convert each
  Gateway workload's resources separately when their reachability differs.
* Client-IP based plugins (`ip_restriction`, IP rate limits) use the socket peer until
  `FERRUM_TRUSTED_PROXIES` is configured. When migrated NGINX routes carry client-IP controls that
  depend on `set_real_ip_from`, the trusted-proxy settings are written as active settings where Ferrum
  reproduces the source's resolution for those controls; otherwise the routes are refused, or kept with
  an error when the result depends on what the proxies send. The operator's statement
  `--assert-nginx-trusted-proxies-write-bare-addresses` (not verified) turns that error into a warning.

## Determinism

Output contains no timestamps or random values. IDs derive from source names with stable
de-duplication, and plugin, upstream and consumer order follows source order. Proxy and upstream
names keep the source name for its first holder; repeats (one source route projected twice, closures
of one source scope, names equal after truncation or case folding, redacted names) get `-2`, `-3`...
within Ferrum's 255-byte limit. Uniqueness is compared trimmed and case-folded, and a final output
invariant checks it, because Ferrum admits neither duplicate proxy names nor duplicate ids. Running
twice produces byte-identical files (tested).

## Resource ceilings (defaults)

| Limit | Default |
|---|---|
| Input bytes | 8 MiB (max 256 MiB) |
| Structured node visits | 500,000 |
| Depth | 64 |
| YAML aliases | 64 |
| YAML documents (Istio) | 2,000 |
| String size | 1 MiB |
| Routes | 20,000 |
| NGINX tokens / block depth | 1,000,000 / 32 |
| Traefik pairwise precedence routes, Kong regex routes | 4,000 |
| Kong route-order comparisons (overlapping pairs only) | 8,000,000 |
| Rule DNF alternatives of combined matchers | 32 |
