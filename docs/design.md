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
   resources with deterministic ids and ordering.
4. **Output** (`writer.py`). The output directory is created `0700`. Each file goes through
   `mkstemp` (`0600`), `fsync` and an atomic rename. Collisions are checked before anything is
   written, and symlinks are refused.

## Fail-closed rules in the emitter

| Rule | Why |
|---|---|
| Refused route with a representable match: placeholder proxy (same hosts/path/port) with `request_termination` 503 | Ferrum runs `request_termination` in `on_request_received` (priority 125), before auth. The refused traffic cannot reach a broader route. |
| Refused route with an unrepresentable match (`extra_conditions`): refuse every overlapping route Ferrum would prefer over its placeholder | Requests the source sent to the refused route must not land on a different backend or policy. |
| Duplicate Ferrum slot (same port, same listen path, overlapping hosts): refuse all, emit one merged placeholder | Ferrum rejects duplicates. Picking one would silently drop another source route's policy. |
| Frontend protocols (final output invariant): every live route must have been served by the source on every listener the profile opens (`RouteSpec.protocols`, recorded by each translator). `--tls-only` or no plaintext route: `FERRUM_PROXY_HTTP_PORT=0`, plaintext-only routes refused (`frontend-protocol-scope`). Otherwise HTTPS-only routes are refused, and unless every live route was also served over HTTPS the profile disables HTTPS explicitly (`FERRUM_PROXY_HTTPS_PORT=0`, no `FERRUM_FRONTEND_TLS_*`, no HTTP/3 suggestion; `frontend-https-disabled`). Unknown frontend metadata refuses the whole plan (`frontend-protocol-unknown`). Decided before candidates are built, re-checked on the final candidates and on the rendered `ferrum.conf` | Ferrum serves port-agnostic routes on each listener it opens, whatever the host names, so disjoint or unknown host patterns and identical frontend strings prove nothing. Absent TLS settings prove nothing either: Ferrum opens HTTPS on its default port when frontend TLS material is configured, and translators record TLS settings even for listeners they then skip (Envoy RDS). |
| String-prefix guard (`request_termination` + `trigger.path_prefix`) on broader routes with different policy, including the placeholder of a refused string-prefix route (guarded even when the broader route serves more hosts: `prefix-divergence-refused` error) | Source `/api` matched `/apix`; Ferrum's segment matching would hand `/apix` to the broader route, which for a refused route would skip the policy that caused the refusal. |
| String-prefix siblings that no equivalent route catches (no fallback, a guard, a placeholder or a termination): `prefix-string-siblings` error, route not widened. Applies to NGINX prefix locations, Kong `paths`, Traefik `PathPrefix`, Envoy `prefix` and Istio `uri.prefix`; not to Envoy `path_separated_prefix`, exact/regex matches or prefixes ending in `/` | `/apix` was forwarded by the source but gets a 404 or fail-closed answer in Ferrum; that must be reviewed, not dropped silently. A regex or broader route would change precedence or expose more. |
| Traefik without `--assert-traefik-input-includes-effective-controls`: every route that would forward is refused (`traefik-controls-unverified`, action: the operator checklist of static entryPoints, omitted cross-provider/`default` TLS options, SNI option conflicts and competing routers). With it (the operator's scoped statement that the input includes every effective routing, TLS and access control within the converted scope, or that none is added; not verified; warning `traefik-controls-asserted`) routes keep the dynamic translation, router `tls`, TLS options, middlewares and explicit `entryPoints` lists still apply, unresolved or unreproducible controls still refuse, and routers whose list leaves out the entryPoint shared by the other routers of their protocol are refused (`traefik-entrypoint-scope`); a static `entryPoints` section in the input keeps forwarding routes refused (`traefik-entrypoints-in-input`). The option is refused (exit 2) for other sources | The file provider input has no static configuration and no other provider's configuration. entryPoints can add TLS, client certificate options, prepended middlewares, redirections, forwarded-header trust and bind restrictions; another provider can define the `default` TLS options a TLS router without options inherits, map its hosts to other TLS options, or add competing routers. Neither the absence nor the presence of a router `tls` block proves how the source served a route. Ferrum serves every route of a protocol on one listener, so separate entryPoints named in the input cannot be kept apart. |
| Traefik HTTPS only under one global handshake policy: any `tls.options` definition other than `default` (used or not; names are case-sensitive), any router reference other than unset, empty or exactly `default` (named, provider-qualified including `default@file`, malformed such as `default@`, another provider, undefined, non-string), or an unreadable `tls.options` section, router or router `tls` block refuses every HTTPS route (`traefik-tls-options-scope`), whatever the hosts or paths and whatever the operator states. Decided on every router of the input as written, before rule parsing, early exits and shadowing. Plaintext routes are unaffected; refused HTTPS routes stay HTTPS-only placeholders | Traefik admits handshakes before any HTTP router runs, choosing TLS options by SNI for every path of an entryPoint at once; Ferrum's HTTPS listener applies one policy to every connection. A per-route reconstruction of SNI selection (Host matchers, fallbacks to `default`, unused options) would be a partial equivalence claim, so it is not attempted: no other options, one policy. Routers that never become routes (no rule, unparseable, unsatisfiable, shadowed) still name options Traefik loaded. Traefik stores `default` globally without a provider qualifier; a qualified reference is looked up under its qualified name, so `default@file` is not the global default. |
| Traefik typed field spelled other than canonically, or given more than once in different letter case (top level, `http`, `tls`, routers and router `tls`, TLS options and `clientAuth`, certificates and stores, services and their load balancer/weighted/mirroring structs, `serversTransports`, the middleware type key and translated middleware configs): the whole input is rejected (exit 3) before any route or profile is built, whatever the operator states. Resource-name keys are never checked or folded | Traefik's file provider matches typed field names case-insensitively, while the translator reads canonical names only: a `TLS` block, `Options` reference or `clientauth` requirement would otherwise be applied by Traefik and silently missed here (an HTTPS router read as plaintext, a client certificate requirement or middleware dropped). Picking one of several case-equivalent keys would guess Traefik's decoding order, so nothing is converted. Names of routers, services, middlewares, transports, TLS options and stores are case-sensitive in Traefik and keep their exact spelling. |
| Traefik router `parentRefs` set to anything other than an empty list (a nonempty list, an explicit null or any other shape), on any router of the input as written: the whole input is rejected (exit 3), after the canonical spelling check and before any route, report entry or profile setting is built, whatever the operator states. Absent or `[]` leaves the router an ordinary root. The error carries the canonical field path and a count only | In Traefik v3.6 a router with parent references is a child: it runs inside its parents' muxer, after the parents' middlewares and only for requests the parents' entryPoints and TLS settings admitted. Inherited routing is not reconstructed, and projecting the child as an independent root route would drop the parents' controls (authentication or allow-list middlewares, TLS, entryPoint scope). Those controls are stated in the input itself, so the operator statement cannot lift the refusal. A null or malformed value leaves the router's role unknown, so it is refused conservatively. |
| Traefik `default` TLS options with `sniStrict` enabled (or not a boolean): every HTTPS route refused (`traefik-sni-strict`), whatever the operator states | sniStrict rejects handshakes without SNI or for unknown names before routing. Ferrum's HTTPS listener completes every handshake with its frontend certificate, so dropping the setting would admit connections the source refused. |
| Traefik `serversTransport` that is undefined, from another provider, or carries trust, client identity or pinning Ferrum cannot reproduce (inline or several `rootCAs` or client certificates, `spiffe`, `peerCertURI`): route refused, for direct and weighted-child load balancers alike | Falling back to default transport settings would silently trust more CAs, or drop the client identity the backend sees or the pinning of its certificate. |
| Kong https service with `ca_certificates`: route refused (`kong-ca-certificates`) | The restricted backend trust set is never copied; Ferrum's default trust store would trust more issuers. |
| Frontend client CA: one listener-wide bundle only when every migrated route that required client certificates named the same single bundle; otherwise those routes are refused (`frontend-client-ca-scope`) and no bundle is configured. Unreproducible per-scope trust (no CA file, Envoy SAN/hash pins) refuses that scope's routes | Ferrum file mode has one client CA bundle per HTTPS listener. Concatenating bundles from separate NGINX servers, Envoy listeners, Istio Gateway servers or Traefik TLS options would let clients trusted by one scope reach another. Separately configured frontends keep the boundaries. |
| Traefik `default` TLS options `clientAuth` (Traefik's built-in default only on the operator's statement) becomes the client CA of every HTTPS route; a malformed entry, unverified types (`RequestClientCert`/`RequireAnyClientCert`) or anything but one `caFiles` path refuses every HTTPS route (`traefik-client-auth`). Other options never reach this step (`traefik-tls-options-scope`) | Traefik enforces client certificates in the TLS handshake. Treating clientAuth as metadata would drop mandatory client certificates from the migrated routes. |
| Projected backend timeouts carry a `timeout-approximate` warning | Same unit, different semantics: Ferrum's `backend_read_timeout_ms` is applied separately to header wait, stream idle time, and buffered client-body collection before dispatch (`backend_write_timeout_ms` separately bounds upstream write idle time). |
| Exact route for the bare path of a trailing-slash prefix (`/api` for the source's `/api/`, which Ferrum emits as the segment prefix `/api`): the source's answer where it is proven (an NGINX 301 or 404, a copied 404 response), else 404, with error `trailing-slash-bare-path` when another source route may have answered; a 503 placeholder only in the NGINX cases listed there (unreproducible server admission, unsupported server directives, an unread include in an exact `location = /api/`); conditions and diagnostic codes by source in [Bare paths of trailing-slash prefixes](#bare-paths-of-trailing-slash-prefixes) | Source `/api/` did not match `/api`; Ferrum's `/api` would. NGINX's `auto_redirect` answers that bare path in the find-config phase, before `return`, access rules and proxying; other sources pass it to their next matching route, which the output cannot reproduce for that path. |
| Host-only 404 route per closed host scope (NGINX server, Envoy vhost, Istio host); only a closure for the same host names counts. When an overlapping host-only route blocks it, a `~/.*` regex 404 route appended after the scope's routes closes it. When neither fits, every emitted route that could receive the scope's unmatched requests (catch-all, or a covering wildcard of another scope) is refused (`scope-closure-skipped`) | Those sources never fall through to other hosts' routes; Ferrum's host tiers do. Ferrum tries every matching wildcard pattern's exact, prefix and regex routes before any wildcard host-only route, so a covering wildcard closure does not close a narrower scope. Ferrum rejects overlapping host-only proxies, but a regex route is not host-only; within a tier it runs after exact and prefix routes (regex in config order), so at worst it shadows another route with a 404. |
| A wildcard host scope covering another scope's narrower wildcard: routes carrying the broader pattern refused (`nested-wildcard-scope`) | The source sends the narrower hosts only to the narrower scope. Ferrum's wildcard tier compares the path routes of every matching pattern, so the broader scope's routes could answer them, and no closure can prevent that. |
| NGINX default server with a `server_name` that another server on the same listener covers keeps its named hosts (`nginx-default-server-named`). Default roles are taken only from the listeners Ferrum serves the server on: a default on some of them only keeps its named hosts (`nginx-default-server-listener`); different default servers on the main plaintext and TLS listeners have their catch-all routes refused (`nginx-default-server-conflict`) | NGINX prefers it for its own names; as a Ferrum catch-all those names would go to the other server's exact/wildcard tier. The fallback role for unknown names is not migrated. Dropped extra ports must not create a catch-all, and Ferrum's port-agnostic catch-all tier cannot keep two default servers apart. |
| String-prefix guards consider regex routes that can match a sibling when no ancestor prefix in the same host tier catches it first. A competing regex route the guard cannot scope exactly is guarded anyway (`prefix-divergence`) | The source's priority (NGINX `^~`, Envoy/Istio first match) kept siblings away from those regex routes; Ferrum's tier order (prefix, then regex) does not. |
| No listener-scoped proxy is ever emitted (final output invariant). Routes the source served only on an extra plaintext listener (NGINX server, Envoy listener, Istio Gateway server on another port) get no proxy, no placeholder and no closure (`extra-listener-refused`) | Ferrum's router selects the host tier and the longest path before it compares `listen_port`, and port-agnostic routes serve every HTTP listener. Main routes would answer on the extra listener, and its routes could not be isolated. Not emitting any proxy for that port keeps Ferrum from serving it at all. |
| Case-insensitive source matches (Envoy `case_sensitive: false`, Istio `ignoreUriCase`; exact and prefix only) keep their exact-case path; every route in the same or a more specific host tier that could match a case variant is refused. Less specific tiers are spared only when the route's host scope is closed. Overlap and coverage checks fold case for such routes and skip the segment/exact disjointness proof | Ferrum matches paths case-sensitively, so `/API` would reach a broader route with another policy instead of the route the source chose. A closed scope answers unmatched variants with 404. |
| Kong: a route whose effective policy (global plugins not replaced by a same-name scoped plugin, plus service and route plugins) combines several authentication methods is refused (`kong-auth-composition`) | Kong requires every method (or any one with `anonymous`) and authenticates the consumer of the plugin that runs last; Ferrum commits the first accepted principal. Required methods and the consumer seen by ACL or consumer rate limits are not proven equal. Withholding one method's credentials does not make the remaining method equivalent. |
| Istio: overlapping hosts served by projections of different VirtualService-to-Gateway bindings through different frontends (plaintext vs HTTPS, client CA, refused frontend) refuse every projection involved (`istio-frontend-scope-conflict`), checked on the final plan with refused projections included | Ferrum serves port-agnostic routes on both listeners with one client CA bundle. One binding's routes would otherwise answer another binding's frontend. |
| Envoy and NGINX: each route records its server's or listener's main frontends (`protocols`); the former pairwise host-overlap check (`envoy-frontend-scope-conflict`, `nginx-frontend-scope-conflict`) is replaced by the emitter's frontend protocol invariant above | A pairwise check only saw named overlaps between migrated scopes. Ferrum exposes a plaintext-only route on HTTPS for every host, including HTTPS listeners that were skipped or unprojected. |
| Istio `Server.bind`, MUTUAL client-certificate constraints, and hosts shared by plaintext and HTTPS servers | A restricted bind is never widened to Ferrum's shared address; SAN/SPKI/hash/CRL constraints refuse the server's routes; a shared host's single route set keeps the HTTPS server's client CA or refusal. |
| `ferrum.conf` values are validated or quoted for Ferrum's parser; unrepresentable values reject the input before writing. A resources file of the other format in the output directory is refused | A setting Ferrum would read differently (or a dropped client CA) must never be written; a stale `resources.yaml` would win Ferrum's spec discovery over a new `resources.json`. |
| Backend TLS verification always on; every emitted `backend_tls_verify_server_cert` is `true`, checked by a final output invariant; the former opt-out flag is refused (exit 2) | Never downgrade transport security; insecure output is never produced. |
| Credentials only with `--include-secrets`; key/secret strength and uniqueness checks; quarantined consumers get none | Plaintext secrets are explicit and private. Ferrum would reject or quarantine weak or shared secrets anyway. |
| Kong `_transform: false` credentials are never migrated | They are stored (pre-transformed) values, not what clients send. |
| Static values for credential-like header/query names refuse the route (value never echoed) | They would put secret bytes into the resources file without `--include-secrets`. |
| Envoy routes/vhosts with non-CORS `typed_per_filter_config` are refused | Per-route config can re-enable a filter disabled at the HCM (for example authentication). |
| Istio policies refuse a Gateway's routes in any namespace unless provably unrelated: a `targetRef` to another resource, or a selector pinning one of the Gateway selector's label keys to another value. Extra label keys and namespace-wide policies refuse (outside the Gateway/root namespace also `istio-policy-scope-unknown`) | Neither the gateway pods' namespace nor their labels are part of the input; one pod can carry every label of both selectors. |
| Istio plaintext/HTTPS servers sharing hosts: merged only for the same host names or a catch-all side; a shared projection keeps both server ports, so `match.port` routes in it are refused; overlap through different names with a stricter HTTPS server or `match.port` routes refuses both projections (`istio-shared-host-scope`) | Ferrum serves port-agnostic routes on both listeners; equality of the strings is not the same as equal host scopes, and one port's view of `match.port` must not serve the other listener. |

### Bare paths of trailing-slash prefixes

A source prefix `/api/` does not match the bare path `/api`. Ferrum emits it as the segment prefix `/api`, which
matches `/api` and `/api/...` (never `/apix`), so it would match the bare path too. The emitter adds an exact
route for each such bare path. It answers what the source answered when that is proven, and otherwise 404, with
error `trailing-slash-bare-path` when another source route may have answered (see "Every source"). The guard is a
503 placeholder only in the NGINX cases listed under "NGINX" (a redirect taken from a server whose admission
Ferrum cannot reproduce, server directives the conversion does not support, or an exact `location = /api/` with
an include the conversion did not read). The guard has no method
condition. The subsections below give the conditions by source, each with the diagnostic it
raises.

#### Every source

* **Default answer.** The guard answers 404, the source's answer when no route served the bare path.
* **Another route may have answered.** Another route of the same source virtual host may have served the bare
  path with any method. The guard still answers 404, with error `trailing-slash-bare-path`. A route whose 404 the
  source's precedence proves to answer counts as the source's 404. A source route whose hosts the conversion
  cannot represent is a candidate, because it may overlap the guard's hosts.
* **Explicit exact route for only some methods.** Ferrum selects such a route for every method and answers 405 for
  the others. When the source may have answered those methods from another route that matches one of them, the
  result is error `trailing-slash-bare-path`. This includes a route's own 404, and is checked per host.
* **Regex routes.** Regex routes in a small ASCII subset are evaluated against the bare path with a Thompson NFA,
  bounded by path length times states. A proven match can win and a proven miss does not count. Any other regex
  route may match.
* **Ordered lists.** In an ordered list, routes after the first one that certainly matches are not candidates.
* **Copying the proven route's 404.** The proven answering route's 404 termination is copied to the guard. This
  applies only when that route is migrated and the conversion's 1 MiB copy budget allows it.
  * The copy budget is shared by every copied 404 response, with its `always` headers, and every redirect's copied
    headers.
  * Past the budget, or when the copied plugin is refused (for example over Ferrum's 1 MiB plugin config limit), a
    404 guard answers the generic 404, with warning `trailing-slash-bare-path-response`.
  * Only the termination is copied. The route's other plugins are not.
  * Guards sharing inherited headers share one prepared copy, its size and its list of headers not sent. Each
    inherited `add_header` list is read once, by list identity. A response that cannot take the prepared headers
    sends none of them.
  * Where the copied response differs from the source's own, warning `trailing-slash-bare-path-response` says so.
    The differences covered are listed with each source below.
* **A 404 route that only may answer** gives warning `trailing-slash-bare-path-404`.
* **gRPC.** The report notes that Ferrum answers native gRPC with HTTP 200 and `grpc-status: 12`. Envoy and Istio's
  proxies do the same; sources that send the HTTP 404 do not.
* **Lookup cost.** Routes are indexed once per source virtual host (or, without one, by exact host, wildcard
  suffix and any-host) by literal prefix, rather than scanned per guard. Without a virtual host, a wildcard guard
  host `*.example.test` reads only the routes that may share a host with it: any-host routes, exact hosts and
  wildcards under `.example.test`, and wildcards above it (`*.test`), never routes on disjoint hosts. The routes
  under a domain suffix are indexed only on the first wildcard lookup and only for the suffixes of the index's own
  wildcard hosts (and any other suffix a guard asks for), so exact hosts with many labels cost nothing per label
  in a conversion without wildcard guards. The same holds for the virtual hosts of an Envoy listener (and its
  preempting virtual hosts), indexed by domain suffix only on a wildcard guard's first lookup.
  * A translated regex route without a literal prefix is indexed by the literal suffix every match ends with,
    read atom by atom. A regex with neither stays a candidate for every guard.
  * Envoy and Istio candidates are read lazily in source order (the index buckets merged). Where the guard's
    indexes hold routes of one ordered list only (one Envoy virtual host, or one Istio VirtualService for the
    host), the candidates after the first one that certainly matches are neither fetched nor evaluated. Where they
    hold routes of several lists (VirtualServices merged in an order the input does not fix), every candidate is
    read, and each read counts one route check. A route read again from another host's index (Istio indexes a
    VirtualService's routes under each of its hosts, so a guard on many hosts meets each route once per host)
    counts one route check too, in every lookup that merges the guard's indexes.
  * Where no precedence rule applies, a first pass enumerates only routes that do not answer 404, and the first
    one found ends the lookup.
  * When it finds none, a second pass looks for routes answering 404 that may match. It stops at the second
    distinct one. In the check of an explicit exact route that matches only some methods, it stops at the first,
    because any other route answering the remaining methods is an error.
  * Alternate Envoy virtual hosts are visited only when the listener's index of all its routes has a candidate
    outside the guard's own virtual host (one lookup per guard, which skips the guard's own routes by their
    source-order range rather than reading them), and each one visited counts four route checks. They are read
    lazily, each once, so the first answer ends the lookup; a virtual host met again (under another of the
    guard's wildcard domains) or the guard's own counts one route check before it is skipped. Index lookups
    read only the key lengths a table holds.
  * The guards of one conversion share a bound of 2,000,000 route checks: each check of a candidate route against
    the bare path or its spellings costs one, however cheaply it is ruled out (a candidate read and discarded for
    its hosts or ports included), and every 8 regex element tests or automaton transitions its own budgets paid
    for cost one more. Past the bound, every later guard's answer is unknown (the indexed NGINX answers, its 301
    and the 404 of an `internal` location, are still given), so it answers 404 with error
    `trailing-slash-bare-path`, and the pass stays bounded however many guards share however many candidates. The
    bound is checked before each of the guard's own candidates is read and before and during the scan of alternate
    Envoy virtual hosts, and a guard whose scan reaches it reports it rather than an answer that the rest of the
    scan could change.

#### NGINX

* **Redirect.** A migrated location named `/api/` that passes requests on gets a guard answering 301 to `/api/`.
  * Passing requests on means `proxy_pass`, `grpc_pass` or another `*_pass`, also next to `return` or `deny`.
    NGINX's `auto_redirect` answers the bare path in the find-config phase, before `return`, access rules and
    proxying.
  * The prefix and exact locations named `/api/` share one location tree node. It redirects when either of them
    passes requests on. A migrated exact `location = /api/` gets the redirect even when its prefix sibling is
    refused. A refused prefix `location /api/` that passes requests on keeps its redirect too. Its slash path keeps
    the 503 placeholder.
  * The redirect is served on every listener Ferrum opens, when that server's client-certificate verification is
    enforced and its admission is not refused. Otherwise the guard is a 503 placeholder with error
    `trailing-slash-bare-path`, because Ferrum would send that server's answer to requests it never admitted. The
    admission refusals are in `RouteSpec.admission_refusals`: listeners, `ssl_reject_handshake`, address-specific
    listeners, host ownership, nested wildcard scopes, default-server conflicts and `server_name`. The same applies
    to the 404 of a refused exact location.
  * The redirect is warning `nginx-bare-path-redirect`. Its `client_max_body_size` 413 is not kept. Edge answers a
    native gRPC request with HTTP 200 and `grpc-status: 13` instead of the 301, and a gRPC-Web request with HTTP 200
    and `grpc-status: 13` in a gRPC-Web trailer frame, keeping `Location`.
  * The redirect carries the static `add_header` headers in effect for the redirecting location (the exact one
    when both exist). NGINX sends them with a 301 even without `always`. The rest are listed in warning
    `nginx-bare-path-redirect-headers`. Which headers fit is decided once per list, for the shortest and the
    longest Location, which bound every redirect's size, and per Location size only when those two differ, near
    Ferrum's 1 MiB limit. Past the copy budget the redirect keeps its 301 and `Location` without the headers.
  * An `error_page` for 301 on the redirecting location is error `nginx-bare-path-error-page`. So is an
    `error_page` for 413 on the configuration whose nonzero `client_max_body_size` is checked first, and
    `msie_refresh` on the redirecting location (NGINX answers a client whose User-Agent names MSIE with an HTML
    refresh page, status 200 without `Location`, instead of the 301; the location itself is refused, since the
    directive is not supported). NGINX applies a matching `error_page` first, so beside an `error_page` for 301
    the refresh is reported only as possible, where that `error_page` answers with a redirect itself.
* **Unread include in an exact location.** An exact `location = /api/` with an `include` the conversion did not
  read can hold the passing directive that makes its node redirect `/api` (or `internal`), so the answer is
  unknown: unless a location named `/api` is selected instead, the exact route for `/api` is a 503 placeholder,
  with error `trailing-slash-bare-path`, whatever the server's admission.
* **Includes are never read.** A location-level or server-level `include` is unread for the bare path even when
  the conversion recognizes the file by name (`mime.types`, `proxy_params`), since the file can hold any directive
  of that level (`internal` in a location; a `return` or `rewrite` in a server, which runs before location
  selection). A server-level one makes every bare-path answer of the server unknown. An http-level
  `include mime.types`, as in NGINX's default configuration, is taken as the types map, which Ferrum does not use,
  and an http-level `include proxy_params` as the Debian/Ubuntu `proxy_set_header` defaults, without being read;
  since an `error_page` in either, which a server or location that declares no `error_page` of its own inherits,
  could replace NGINX's 301 or 404 for a bare path (NGINX 1.31.10 answers `/api` with 418 for an included
  `error_page 301 = /replacement;`), every bare path the conversion would answer from NGINX's own redirect or 404
  is treated as unknown too (conservatively, whatever the server or location declares). Such a bare path gets an exact route
  answering 503 (fail closed) with error `trailing-slash-bare-path` naming the cause, the same whichever location of
  its node (`location /api/` or `location = /api/`, migrated or refused) is declared first. The error is attached
  to bare-path guards only: a configuration with no bare-path guard (no trailing-slash prefix, and no exact
  location such as `location = /api/` whose node redirects the bare path) gets no diagnostic for it. Each error
  names at most two of the includes and counts the others. Removing a mime.types include, or replacing a proxy_params
  include with its directives, in the configuration converted, when the file holds only that, establishes the
  answers. An unread include in the other location of the node does not matter when a read
  location of the node passes requests on (so the node redirects) and the location selected for `/api` (the exact
  one when both exist) is read: `location = /api/ { proxy_pass ...; }` beside `location /api/ { include ...; }`
  keeps the 301, in a slot conflict too (reported as the lost 301). When the node's exact location has an unread
  include, `/api` gets the 503 placeholder with the error whichever location of the node is declared first.
* **Internal locations.** When the location NGINX selects for `/api` is `internal` (the exact one when both
  exist), the guard answers 404. The same holds when ordinary location selection picks an `internal` location for
  the bare path: its configured answer never runs. Its `error_page` for 404 is error `trailing-slash-bare-path`.
* **Precedence.** An explicit `location = /api` keeps precedence. A refused location keeps its refusal.
  * A refused exact `location = /api/` is still selected by NGINX for `/api`, so it gets its bare-path route: the
    301 when it redirects, or 404 when it is `internal`. Error `trailing-slash-bare-path` is raised when its
    `error_page` for 404 can change that answer, whichever location of the node is declared first.
  * The answering location is NGINX's exact location, else its longest prefix location with `^~`, else the first
    regex location in source order that provably matches (none possibly matching earlier), else the longest
    prefix location.
  * A location that may be selected for the bare path and has nested locations leaves the answer unknown (error).
    Nested locations are not migrated, and NGINX searches them next in the selected location. This covers the
    longest matching prefix, and a regex location tried before one that certainly matches.
* **Processing that makes the answer uncertain** (error `trailing-slash-bare-path`):
  * server directives the conversion does not support, such as a `rewrite`, which run before location selection
    (a 503 placeholder);
  * an `error_page` for 404 on the answering location (when its 404 comes from NGINX's special-response handler,
    a `return 404` without text), or on the server when no location may match, because `=`, a redirect target or
    an error raised by the handler changes the status (a `return 404 "text"` is sent as it is);
  * server-level access rules that can deny (a `deny` reached before any `allow all`) when no location may match;
  * a server `error_page` for `limit_req`'s status (503 or `limit_req_status`), or for the static handler's 301 or
    405, when no location matches;
  * an `if` block, a `rewrite` or a `break` before the `return` of a location NGINX may select;
  * a `limit_except` block on a location selected, or possibly selected, for the bare path
    (`RouteSpec.source_limit_except`).
* **Copied 404 headers.** The static `add_header ... always` headers in effect for the configuration that answers
  the 404 are added. Other headers, credential-like values, and headers that differ between possible answering
  locations are listed in warning `nginx-bare-path-404-headers`. Each caveat lists at most ten entries of at most
  100 characters, and a list shared by several routes is spelled out once. With `add_header_inherit`, which is not
  migrated, no header is copied to the 404 or the 301.
* **Copied 404 differences** (warning `trailing-slash-bare-path-response`): NGINX's built-in HTML page for
  `return 404` without text, a `default_type` other than `text/plain`, a Content-Type NGINX picks from the bare
  path's extension, and `gzip on` or `charset` in effect for the `return`.
* **Other 404 notes.** Warning `nginx-bare-path-404` reports the answering configuration's `client_max_body_size`
  413 (for a declared `Content-Length`). When no location may match, it also reports the server's effective
  `limit_req` and the implicit static handler: a file, a 301 for a directory of that name, and 405 for other
  methods.
* **Another server's exact bare-path route** can prevent adding the guard. A location named like the bare path in
  this server is selected before the redirect, so nothing is lost there. Otherwise the report names the answer
  that was lost, and only claims a status the source is proven to send:
  * an exact `location = /api/` that redirects keeps its location, with error `nginx-bare-path-redirect-lost`;
  * a prefix location is refused, with error `trailing-slash-guard-conflict`; one already refused for another
    reason (an unsupported directive, for example) keeps that refusal, with error `nginx-bare-path-redirect-lost`;
  * the message names the lost 301 only when NGINX is proven to send it, and the lost 404 only when the selected
    `internal` location has no `error_page` for 404;
  * the answer is called unknown when the location selected for the bare path, or a location of the node whose
    redirect is not otherwise known, includes a file the conversion did not read, or when
    the server has directives the conversion does not support or read (such as a `rewrite` or an `include`) that run before location
    selection;
  * the message names the `error_page` instead when the redirecting location's `error_page` for 301, its
    `error_page` for 413 (for a request whose Content-Length exceeds its `client_max_body_size`, checked before
    the redirect), or the selected `internal` location's `error_page` for 404, can replace the status.

#### Envoy and Istio

* **Answering route.** The first matching route of an Envoy virtual host, or of the only Istio VirtualService for
  the host, answers.
* **Virtual host selection** (error `trailing-slash-bare-path` when another virtual host of the listener that such
  requests may reach requires TLS on a plaintext listener, has a route that may match the bare path, or when the
  guard would copy this virtual host's own 404 response). This applies to an Envoy virtual host selected by:
  * the request authority's port as well as its host. A domain with a port matches only that port, and one
    without a port only authorities without one, unless the route configuration sets
    `ignore_port_in_host_matching: true` or the connection manager sets `strip_any_host_port: true`. Ferrum matches
    the host whatever the port;
  * the authority as received. A host ending in a dot does not match a domain without one, unless the connection
    manager sets `strip_trailing_host_dot: true`;
  * a domain ending in a dot. Only dotted authorities match it, and none once the dot is stripped;
  * any virtual host when the route configuration sets `vhost_header`. Envoy then selects by that request header
    instead of the authority. The reachable domains are those left after the route configuration's
    `ignore_port_in_host_matching`; the connection manager's rewrites do not apply to the header. A `vhost_header`
    is ignored for a route configuration with only the `*` virtual host.
  * Otherwise those requests get Envoy's own 404 for no route, which the generic guard matches
    (`RouteSpec.source_vhost_selection`, `_BarePathLookup.other_vhost_answer`).
* **Which other virtual hosts count.** They are compared by the hosts that can overlap, among the domains a request
  authority can select (`RouteSpec.source_vhost_reachable_hosts`), without a dot ending them, as Ferrum matches
  them. They are found through the listener's virtual hosts and its virtual hosts that may answer first:
  `require_tls` on a plaintext listener, or an unread `matcher` (`RouteSpec.source_listener_preempting_vhosts`).
  * The index is by exact host, wildcard suffix and the domain suffixes hosts fall under. A listener with one
    virtual host, or with others for disjoint hosts, reads no route and no `require_tls` entry per guard. With
    `vhost_header`, routes are looked up once per guard in one listener index.
  * For a virtual host with no selection reason, a `*` catch-all included, a more specific virtual host that may
    answer first counts (`_BarePathLookup.more_specific_vhost_answer`, read lazily up to the first one).
  * A listener-wide route lookup for a `vhost_header` or catch-all guard skips the guard's own virtual host's
    entries by bisection on source order (`_BarePathLookup.vhost_order_range`).
* **`require_tls`.** `require_tls` redirects before route matching, even with no routes. A TLS listener's
  `require_tls` virtual host whose connection manager keeps a client's X-Forwarded-Proto preempts its own guards
  too. So does one on any listener whose connection manager's `scheme_header_transformation` sets `http`
  (`_BarePathLookup.self_preempting_vhosts`). One setting `https` never redirects, so it preempts nothing, and its
  routes are converted for plaintext.
* **Processing before route lookup.** Connection-manager processing before route lookup makes every guard of that
  connection manager uncertain (`RouteSpec.source_hcm_pre_route`): a rejecting or unread original IP detection
  extension, and early header mutations.
* **Other uncertain 404s** (error `trailing-slash-bare-path`):
  * a `typed_per_filter_config` the conversion does not read on the answering route (it can enable a filter that
    answers first);
  * a `local_reply_config`;
  * a route `match` on `cookies` or another field the conversion does not read (that route is refused);
  * an HCM fault filter abort when no route certainly matches (when one does, selected or not, the matching
    route's effective fault configuration decides), and a fault abort that applies to a direct 404 route;
  * an HCM health_check filter not in pass-through mode whose header matchers do not exclude the bare path. A
    `:path` matcher is read against every request the guard receives: the bare path with any characters
    percent-encoded, which Ferrum decodes before routing, and with a query.
  * A pass-through health_check filter that may match the bare path is warning `trailing-slash-bare-path-404`
    instead (503 while Envoy's health check is failed).
* **Upgrade requests.** Once Envoy selects a route, its connection manager answers an upgrade request (an
  `Upgrade` header, such as a WebSocket handshake, or CONNECT) whose upgrade the route does not accept with 403
  before any filter runs. A direct-response route accepts only the upgrade types the connection manager's
  `upgrade_configs` enable (Envoy 1.39.1: 403 for a WebSocket upgrade to a direct-response 404 route, its 404 for
  a plain GET). So where an Envoy or Istio route that may match the bare path answers it with its 404, the
  decision is warning `trailing-slash-bare-path-404` naming that exception, not info `trailing-slash-prefix`; a
  request no route matches gets the router's 404, upgrade or not, so a routing miss stays info. The same holds
  for a route that may match a percent-encoded spelling of the bare path and answers a bodyless 404 (otherwise
  read past as answering like no route): Envoy 1.39.1 without `normalize_path` answers a WebSocket upgrade to
  `/ap%69` that selects a `^/ap[^i]69$` direct 404 route with 403, and one to `/api`, which no route matches,
  with 404.
* **Copied responses.** Without a copied response, a route that may match a percent-encoded spelling of the bare
  path, but not the bare path itself, is warning `trailing-slash-bare-path-404`, because Envoy matches the path
  as received. In an ordered list where the answering route is not proven, a route that may answer with its own
  404 body or headers is warning `trailing-slash-bare-path-404`. This includes headers only the source sends, such
  as Envoy's `response_headers_to_add`.
* **Copied 404 differences** (warning `trailing-slash-bare-path-response`): Envoy `response_headers_to_add` or
  `body_format` on a direct response, an Envoy or Istio direct response without a body, body format or response
  header operations (sent without a Content-Type; `RouteSpec.source_bodyless`), and Istio `headers.response` on a
  `directResponse`.
* **Spellings.** A 404 proven to come from an Envoy or Istio route is also warning
  `trailing-slash-bare-path-spelling`. This holds whether it is copied or the generic 404 because the copy is
  refused or past the budget. Ferrum decodes percent-escapes in the request path before routing, so the guard
  answers other spellings of the bare path, such as `/ap%69`, or `/%2D` for `/-`. Envoy matches those as received
  and can route them elsewhere. The warning is given only where such a spelling can reach Envoy's route matching
  as written: not for a bare path of unreserved characters under the connection manager's `normalize_path`, which
  decodes those escapes before routing (`/ap%69` is then routed as `/api`); a bare path with another character,
  such as `/a:b`, keeps it, since an escaped reserved character such as `/a%3Ab` stays encoded. A connection
  manager with a `typed_header_validation_config` is not taken as normalizing: where Envoy runs the universal
  header validator, that validator's own path options (such as `skip_path_normalization`) replace
  `normalize_path`.

#### Kong

* **Answering route.** For a source without a precedence rule the conversion follows, such as Kong, the answering
  route is the only route that may match, when it certainly matches on every host of the guard.
* **Copied response from a route with hosts.** It is warning `trailing-slash-bare-path-404`. Kong matches a Host
  with a trailing dot or in other letter case to no route, while Ferrum sends the copy.
* **Uncertain 404s** (error `trailing-slash-bare-path`): a 404 termination
  * that other plugins, translated or refused, run before;
  * that has a `condition` (Kong skips it when the condition is false);
  * on a TLS-only route (426 for plaintext);
  * on a route without `protocols` (Kong 3.16 defaults them to `https` alone, Kong 3.10 to `http` and `https`);
  * or on a route whose protocols are not only `http` and `https`. A gRPC route answers a request that is not gRPC
    with 415 before its plugins run.
* **Copied 404 differences** (warning `trailing-slash-bare-path-response`): a `request-termination` `message`.
  Kong sends only the message, with `application/json; charset=utf-8`.
* **Spellings.** A response copied from Kong for a bare path with an RFC 3986 reserved character, such as
  `/retired%3Aitem/next`, is warning `trailing-slash-bare-path-spelling`. Kong's router decodes only unreserved
  characters.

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
* **Kong**: regex paths overlapping prefix paths are refused and poison their overlaps.

### Residual risks (documented, not hidden)

* A host-level refusal (regex `server_name`, unrepresentable Envoy domains) poisons only
  catch-all routes. A backend that is virtual-host aware could still receive such hosts
  through the catch-all route.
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
  `FERRUM_TRUSTED_PROXIES` is configured. Trusted-proxy settings are only suggested.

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
| Traefik pairwise precedence routes | 4,000 |
| Rule DNF alternatives | 32 |
