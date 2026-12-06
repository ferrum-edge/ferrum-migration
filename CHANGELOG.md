# Changelog

All notable changes to Ferrum Migration (`ferrum-migrate`) are recorded here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The `1.x` stability and compatibility contract is documented in
[docs/compatibility.md](docs/compatibility.md) (see also [Status](README.md#status)).
Releases are `vX.Y.Z` tags; see [docs/releasing.md](docs/releasing.md).

## [Unreleased]

### Fixed

- The exact route added for the bare path of a trailing-slash prefix (`/api` for `/api/`) no
  longer reports a silent 404 as informational when the source served that path. For a migrated
  NGINX location named `/api/` (prefix or exact, which share one location node: a migrated exact
  location redirects too when its prefix sibling passes requests on, even a refused one) that passes requests on (`proxy_pass`,
  `grpc_pass`..., even with `return` or `deny`), it now answers NGINX's 301 redirect to `/api/`
  (unless the location NGINX selects for `/api`, the exact one when both exist, is `internal`, which
  NGINX answers with 404)
  (warning `nginx-bare-path-redirect`: the `Location` is relative and drops the query string,
  the body is empty where NGINX sends its built-in HTML page,
  NGINX's 413 for a `Content-Length` over `client_max_body_size` is not kept (an `error_page` for
  413 there is error `nginx-bare-path-error-page`), and Ferrum answers a native gRPC request with
  HTTP 200 and `grpc-status: 13`, and a gRPC-Web request with HTTP 200 and `grpc-status: 13` in a
  gRPC-Web trailer frame, `Location` kept), unless a location named `/api` in that server is selected
  instead; when another server's exact `/api` route prevents the redirect, error
  `nginx-bare-path-redirect-lost` is reported for an exact `location = /api/` (error
  `trailing-slash-guard-conflict` when it is `internal` or its answer is unknown), and a prefix
  location is refused with error `trailing-slash-guard-conflict` (one already refused for another reason, such
  as an unsupported directive, gets error `nginx-bare-path-redirect-lost` instead). The message names the lost 301, or the
  lost 404 of an `internal` location, only when NGINX is proven to send it: an unread include in the node,
  or server directives the conversion does not support (such as a `rewrite`) that run before location
  selection, make the lost answer unknown, and an `error_page` for 301 on the redirecting location, or for 413
  there (a request over its `client_max_body_size`, checked before the redirect), or for 404 on the selected
  `internal` location, is named instead, for an exact location too. A refused exact `location = /api/`,
  which NGINX still selects for `/api`, gets that bare-path route too: the 301 when it redirects,
  as does a refused prefix `location /api/` that passes requests on (NGINX redirects `/api` before the
  location's own handlers run, or answers 404 when it is `internal`; the slash path keeps its refusal), unless
  a location of that node has an `include` the conversion did not read (the bare path then stays refused, or
  error `trailing-slash-bare-path`; so does an unread `include` in a location NGINX selects, or may select,
  for the bare path otherwise, which keeps the 404 guard; an exact `location = /api/` whose only passing
  directive may be in its unread `include` gets a 503 route for `/api` with that error, unless a location
  named `/api` is selected instead; so does a redirect or internal 404 whose catch-all or wildcard route the
  requests of a host scope the conversion could not close would reach, `scope-closure-skipped`),
  404 when it is `internal` (with error `trailing-slash-bare-path` when its `error_page` for 404
  can change that answer, whichever location of the node is declared first; a 503 with that error when the server has
  directives the conversion does not support, such as a `rewrite`, which run before location selection). The redirect carries the static `add_header`
  headers in effect for that location (others are listed in warning
  `nginx-bare-path-redirect-headers`), and an `error_page` for 301 there, or `msie_refresh` (an MSIE client gets
  an HTML refresh page instead), is error `nginx-bare-path-error-page`. A prefix whose name keeps an empty segment once its trailing `/` is set aside,
  such as `location /api//`, is refused as written (it was migrated as the prefix `/api/`, matching `/api/x`
  too), and no redirect is added for it: NGINX's 301 from `/api/` to `/api//` leads to no migrated path (Ferrum
  Edge rejects `//` with 400). When another source route (such as a `/` fallback,
  with any methods) in the same source virtual host could have served the bare path, the route
  still answers 404 but the report carries error `trailing-slash-bare-path` (exit 4) naming that
  route. A 404 route that the source's precedence proves to answer the bare path (NGINX's exact
  location, its longest prefix location with `^~`, else the first regex location in source order
  when it provably matches, else the longest prefix location, the first matching route of an Envoy virtual host or of the only
  Istio VirtualService for the host, including a regex route proven to match) counts as the
  source's 404 (an `internal` NGINX location selected for it answers NGINX's own 404, whatever its
  `return`), unless an NGINX `error_page` for 404 applies to it (a `return 404` without text, or an
  `internal` location;
  error `trailing-slash-bare-path`: it can change the status; a Kong 404 termination that other
  plugins run before (translated or refused ones), one with a `condition` (Kong skips it when false), or on a TLS-only route (426 for plaintext) or a route whose protocols are not only `http` and `https` (a gRPC route answers a request that is not gRPC with 415), is not a certain 404 either (nor is one on a Kong route without `protocols`: Kong 3.10 defaults them to `http` and `https`, Kong 3.16 to `https` alone, which answers plaintext with 426; a Kong route whose service has `enabled: false` and a verified HTTP-subsystem protocol is not a candidate; with another or an unreadable protocol it stays one), nor are NGINX server-level access rules that can deny (allow-only rules cannot) when no
  location matches, an Envoy virtual host selected by the request authority's port as well as its host (a
  domain with a port matches only that port, and a domain without one only authorities without a port unless
  the route configuration sets `ignore_port_in_host_matching: true` or the connection manager
  `strip_any_host_port: true`; Ferrum matches the host whatever the port, so requests for those hosts with
  another port reach another virtual host in Envoy), or by the authority as received (a host ending in a dot,
  such as `api.example.test.`, does not match a domain without one unless the connection manager sets
  `strip_trailing_host_dot: true`), or by a domain ending in a dot (only dotted authorities match it, and none
  once the dot is stripped), and any Envoy virtual host when the route configuration sets `vhost_header` (Envoy
  selects it by that request header instead of the authority): such a virtual host's own 404 response is not
  copied (also one with exceptions, such as a pass-through health check), and another virtual host of the
  listener that such requests may reach (one whose hosts can overlap, compared without a dot ending them, as
  Ferrum matches them, so a `require_tls` virtual host for `api.example.test.` counts, among the domains a request
  authority can select: none with a port when request ports are stripped (or with the listener's port with
  `strip_matching_host_port`), none ending in a dot with `strip_trailing_host_dot`, and with `vhost_header` none
  with a port when the route configuration sets `ignore_port_in_host_matching`, which also strips the header
  value's port (the connection manager's rewrites do not apply to it); the guard's own virtual host,
  when no authority selects it, answers nothing from its routes; a host listed with and without the dot needs no
  trailing-dot reason; or any such one with `vhost_header`, looked up in one listener index; found through the
  listener's virtual hosts indexed by host, wildcard guards included) makes the
  answer uncertain when it requires TLS on a plaintext listener (`require_tls`, by name or enum number: Envoy
  redirects before matching routes, even with none), selects its routes with a match tree (`matcher`, not read;
  the match tree itself is error `envoy-vhost-matcher`) or has a route that may match the bare path; when there is none, those
  requests get Envoy's own 404 for no route and the generic 404 guard stays proven; even for a `*` catch-all or a
  virtual host with no such selection reason, a more specific virtual host (an exact domain over a wildcard, a
  longer suffix, anything over the catch-all) that requires TLS on a plaintext listener or has a match tree makes
  the answer uncertain too (Envoy 1.39.1 redirects `GET /api` for `api.example.test` next to a `*` `/api/` route), an
  Envoy route matching on `cookies` (or on any other `match` field the conversion does not read) is refused like
  one matching on headers, so its response is no longer copied as an unconditional answer; on a TLS listener a
  `require_tls` virtual host (another, or the guard's own) whose connection manager keeps a client's
  X-Forwarded-Proto (no `use_remote_address`, or trusted hops) redirects requests sending `X-Forwarded-Proto: http`
  (Envoy 1.39.1), which makes the answer uncertain too, as does one whose connection manager's
  `scheme_header_transformation` sets the scheme to `http` (every request redirects, every external one for
  `EXTERNAL_ONLY`), while one setting `https` never redirects, on TLS and plaintext listeners alike (its routes are
  then converted for plaintext too, as Envoy serves them); connection-manager processing before route lookup (an
  `original_ip_detection_extensions` entry that can reject, such as custom_header with `reject_with_status`, which
  answers 400 without the header, or one not read, and `early_header_mutation_extensions`) makes the answer
  uncertain too and is warning `envoy-hcm-pre-route`; a `vhost_header` on a route configuration with only a `*`
  virtual host is no selection reason (Envoy returns the catch-all before reading the header); a copied Envoy 404
  under an active HCM compressor is reported as sent uncompressed (Envoy compresses it and adds
  `Vary: Accept-Encoding`); an
  Envoy `local_reply_config`, an HCM fault filter abort when no route
  certainly matches (or when the route that certainly matches the bare path may not match every percent-encoded
  spelling of it the guard receives: Envoy 1.39.1 aborts `/ap%69` and `/%61pi` with the filter's 503 when only
  `^/api$` matches `/api`; not when the routes that certainly match the spellings they match, read in order, match
  every spelling together, such as an unconditional `/` route, a later `^/.*$`, or `^/api$` and a later
  `^/.*[0-9].*$`; under the connection manager's `normalize_path`, which decodes the escapes of unreserved characters
  before routing and keeps others as written, only the other characters are escaped, so a bare path of unreserved
  characters has no other spelling; and also when Envoy may select no virtual host for a request for the guard's
  hosts, such as `api.example.test:8080` or `api.example.test.` for a virtual host of `api.example.test` without
  `ignore_port_in_host_matching` or `strip_trailing_host_dot`: no route matches it, so the filter-level abort
  applies), an HCM health_check filter not in pass-through mode that may match it (a `:path`
  matcher is read against every request the guard receives: the bare path with any characters but `/`
  percent-encoded, such as `/ap%69`, which Ferrum decodes before routing, and with a query; an encoded `/`, which
  Ferrum answers with 400, never reaches the guard; under the connection manager's `normalize_path`, which runs
  before the filter, the escapes of unreserved characters are decoded first, so a matcher for `/ap%69` never
  matches, while a reserved escape such as `/a%3Ab` keeps its hex case; a connection manager without
  `normalize_path` (or with a null one, an unset wrapper) normalizes when the bootstrap's runtime sets
  `http_connection_manager.normalize_path` to 100 or more (a number, or a decimal string such as `"100"`, which
  Envoy reads as a number) in a static layer that no disk or RTDS layer follows, as Envoy reads it when it loads
  the connection manager, and is read as not normalizing otherwise, nor with a
  `typed_header_validation_config`, whose path options replace `normalize_path` under the universal header
  validator; an empty legacy `exact_match` is a presence match, so it matches the bare path), an
  NGINX location that may be selected for it (the longest matching prefix, or a regex location
  tried before one that certainly matches) with nested locations (not migrated; NGINX searches them
  next), or a
  fault abort applying to an Envoy direct 404 route; a pass-through health_check filter that may
  match it (without a cache, or with a `cache_time` under 1 ms, for which Envoy builds none) is warning
  `trailing-slash-bare-path-404`, for its 503 while Envoy's health check is
  failed, and so is an Envoy or Istio route's 404 for the bare path (once a route is selected, Envoy's connection
  manager answers an upgrade request whose upgrade type its `upgrade_configs` do not enable with 403 first; a
  routing miss stays info), and so is, where no route's 404 is copied, an Envoy or Istio route that may match a percent-encoded
  spelling of the bare path but not the bare path itself (Envoy matches the path as received: `^/ap[^i]69$`
  answers `/ap%69`), or a route that matches the bare path without matching every spelling of it, with a later
  route that may match a spelling it does not match; the example spelling in the report satisfies both, and
  does not depend on the hash seed; a route that answers a bodyless 404 nothing preempts answers as no route does,
  and is read past, except that an upgrade request a spelling of the bare path sends to it gets 403 from Envoy's
  connection manager where its `upgrade_configs` do not enable the upgrade type (warning
  `trailing-slash-bare-path-404` when no other answer is reported); a spelling the routes before a later route certainly match together does not reach it, and
  the scan stops once they match every spelling; under `normalize_path` only escapes of characters that are not
  unreserved are spellings; the regex evaluation holds a run of optional or repeated elements as one state, so a
  wide bounded repeat such as `[a-z]{0,999}` costs one test per character, and a regex whose mandatory literal
  elements a path cannot have (its length, literal prefix and suffix, a literal character's count, its leading and
  trailing mandatory elements; for the spellings, a literal character none has, or a first or last element no
  spelling's first or last character matches) is ruled out without evaluation; the spelling checks of a guard,
  the regex precheck of routes that answer otherwise included, share one work budget, and its regex verdicts for
  the bare path itself share another, past which the answer is unknown (a later route is assumed to answer a
  spelling, a route to match the bare path) and the report says so; each check charges only its own budget, so
  conversions running at the same time do not spend each other's, and proven verdicts are reused within their
  guard only, so identical conversions give identical results; each regex's parse and literal requirements are
  built once per conversion, however many regexes it has, and checked before any spelling automaton is built). The proven
  answering route's 404 termination is copied to the guard when that route is migrated (otherwise
  Ferrum's generic 404, warning `trailing-slash-bare-path-response`; for sources without a precedence
  rule, such as Kong, the answering route is proven when it is the only route that may match and it
  certainly matches on every host of the guard; a Kong route with hosts is copied with warning
  `trailing-slash-bare-path-404`, as Kong matches a host only as written, so a Host with a trailing dot or in
  other letter case selects no route there and gets Kong's own 404, while Ferrum sends the copy; a 404 route that only may answer is warning `trailing-slash-bare-path-404`
  because its response can differ from the 404 for no route; so is, in an ordered Envoy or Istio list where the
  answering route is not proven, a route that may answer with its own 404 body or headers, including headers
  only the source sends, such as Envoy's `response_headers_to_add`), with the NGINX `add_header ...
  always` headers in effect for the answering configuration (others listed in warning
  `nginx-bare-path-404-headers`, credential-like values included, at most ten names per caveat, a
  list shared by several routes spelled out once;
  with `add_header_inherit`, which is not migrated, nothing is copied to the 404 or the 301; the route's other plugins are
  not copied, and where its translated response differs from the source's, such as NGINX's HTML
  page for `return 404` without text, a non-`text/plain` `default_type`, a Content-Type taken from
  the bare path's extension, NGINX `gzip on` or `charset`, or Envoy
  `response_headers_to_add` or `body_format` on a direct response, a direct response without a body, body format
  or response header operations (Envoy sends it without a Content-Type), Istio `headers.response` on a
  `directResponse`, a Kong `request-termination` `message` (Kong sends only the message, with
  `application/json; charset=utf-8`) or a Kong `request-termination` body without `content_type` (Kong sends it
  without a Content-Type), or a Kong `content_type` of NGINX's default charset types without parameters, such as
  `text/plain`, to which Kong's default NGINX configuration (`nginx_http_charset UTF-8`, not in the declarative file)
  adds `; charset=UTF-8` while the translated response keeps the configured value, the same warning says so; these response notes are reported only for
  a guard that keeps the copied response within the copy budget; for Envoy and Istio, a 404 proven to come from a
  route (copied, or Ferrum's generic 404 when the copy is refused or past the budget) is also
  warning `trailing-slash-bare-path-spelling`: Ferrum decodes percent-escapes in the request path before
  routing, so the guard sends it to other spellings of the bare path, such as `/ap%69` (or `/%2D` for `/-`),
  which Envoy matches as received and can route elsewhere; not for a bare path of unreserved characters under
  Envoy's `normalize_path`, which decodes those escapes before routing, and with an escaped reserved character,
  such as `/a%3Ab`, for a bare path with one); for Kong, such a response for a bare path with
  an RFC 3986 reserved character (such as `:` or `@`) is the same warning, since Kong's router decodes only
  unreserved characters (`/retired%3Aitem/next` misses the route Kong 3.10 selects for `/retired:item/next`). Envoy's `grpc_web` filter in the HTTP
  connection manager, for any of its routes, is reported for every 404 bare-path guard, whether or not a
  response was copied (warning `trailing-slash-bare-path-response`: where Envoy sends that 404, a gRPC-Web
  request gets HTTP 404 with `grpc-status` headers from Envoy and HTTP 200 with a trailer frame from Ferrum;
  other answers, such as a pass-through `health_check` filter's 503, are reported separately, and where the
  source's answer is not a proven 404 the warning states only the guard's framing). Where the source sends
  its 404, a native gRPC
  request gets HTTP 200 with `grpc-status: 12` from Ferrum, as from Envoy and Istio's proxies but
  unlike a source that sends the HTTP 404, while a gRPC-Web request gets HTTP 200 with the status in a
  trailer frame from Ferrum, where the source sends HTTP 404 (both noted in the report, with
  NGINX's built-in HTML 404 page versus Ferrum's JSON body where nothing is copied). For
  NGINX, the 404 holds except for a `Content-Length` over the answering `client_max_body_size`
  (413; an `error_page` for 413 there is error `trailing-slash-bare-path`, as is a server
  `error_page` for `limit_req`'s status, 503 or `limit_req_status`, or for the static handler's 301
  or 405 when no location matches, or an `if` block, a `rewrite` or a `break` before the answering location's
  `return`, which can answer otherwise, or a `limit_except` block in it, which NGINX applies to the methods it
  excludes, such as 403 for a POST under `limit_except GET { deny all; }`) and, when
  no location matches, the server's effective `limit_req` and the implicit static handler (a file
  under the document root, a 301 for a directory of that name, 405 for other methods), which warning `nginx-bare-path-404` reports, and a regex route in a small ASCII subset, evaluated with
  a bounded matcher, that cannot match the bare path does not count. Candidate routes are looked
  up by source virtual host or by host, and by the literal prefix of their path (for a translated
  regex route without one, by the literal suffix every match ends with, such as NGINX's
  `~ asset-0001$`), and everything copied from the source into bare-path
  routes (404 responses and their `always` headers, and the redirects' `add_header` headers) shares
  a 1 MiB budget per conversion: past it a 404 guard answers Ferrum's generic 404 (warning
  `trailing-slash-bare-path-response`) and a redirect keeps its 301 and `Location` without the
  headers (warning `nginx-bare-path-redirect-headers`); each inherited `add_header` list is read once,
  guards that share it share one prepared header list and one list of the headers not sent (listed once,
  then referred to) whatever 404 response each copies (a redirect's list is normalized once, and which of its
  headers fit is decided once for the shortest and the longest Location, which bound every redirect's size, so
  Locations of many lengths share it), a 404 response that cannot take those headers as
  prepared sends none of them (all listed), a shared source 404 is validated once, and NGINX regex locations are neither fetched from the index nor evaluated for a
  bare path that an exact or `^~` location certainly wins, nor after the first regex location that certainly
  matches it (the regex candidates are read in source order, lazily), so for these shapes the bare-path pass grows
  linearly with the number of guards (its work per guard still grows with the routes that may match
  that one bare path); in an Envoy virtual host, the routes after the first one that certainly matches the
  bare path (a regex route included) are neither fetched from the index nor evaluated for it (the index is read
  in source order, lazily), and in an Istio ordered route list, whose candidates are fetched and sorted first,
  they are not evaluated for it; the characters, ends and length of a bare path's percent-encoded spellings
  are read once per path in a conversion, not once per candidate regex; the guards of a conversion share a bound
  of 2,000,000 route checks (one per check of a candidate route against a bare path or its spellings, however cheaply it is ruled out, a candidate read and discarded for its hosts or ports included, one per Envoy or Istio candidate read where the guard's routes form several ordered lists, whose order is resolved over all of them (within one list, the candidates after the first that certainly matches are not read), one per route read again from another host's index (Istio indexes a VirtualService's routes under each of its hosts), and one per 8
  regex element tests or automaton transitions its own budgets paid for, and four per alternate Envoy virtual host
  looked up, which happens only when the listener's index of all its routes has a candidate outside the guard's
  own virtual host, found without reading the guard's own routes), past which every later guard's answer is
  unknown (404 with error `trailing-slash-bare-path`; NGINX's indexed 301 and `internal` 404 are still given, and
  no further candidate of the guard's own or an alternate Envoy virtual host is read); index lookups read only the key lengths a table holds, and a wildcard guard host without a virtual host reads only routes whose hosts may overlap its own (indexed by domain suffix, built on the first wildcard lookup and only for the suffixes wildcard guards ask for, for routes and for an Envoy listener's virtual hosts), not routes on disjoint hosts. A
  location-level or server-level NGINX `include` is never taken as read for the bare path, `mime.types` and
  `proxy_params` included (an http-level `include mime.types` or `include proxy_params` is still taken as the types
  map or the proxy headers, unread, but an `error_page` in it, inherited where a server or location declares
  none of its own, could replace NGINX's 301 or 404, so each bare path
  answered from them, like each bare path of a server with an unread server-level include, gets an exact route
  answering 503 with error `trailing-slash-bare-path` naming the cause, whichever location of its node is declared
  first; no diagnostic without such a bare path), while an unread
  include in the other location of a node does not hide the 301 a read location establishes for the exact location
  selected for it, in a slot conflict too; an unread exact location of a node gets the 503 placeholder whichever
  location of the node is declared first. An `error_page` code with more
  than three significant digits, which NGINX rejects, is an input error; such a `limit_req_status`
  is unreadable (its status is not known). A bare-path answer taken from an NGINX location's server (its
  301, or the 404 for a refused exact location) is replaced by a 503 placeholder with error
  `trailing-slash-bare-path` when that location is not served on every listener Ferrum opens or its
  server's client-certificate verification (CA, or revocation checking) is not reproduced in Ferrum, or when the
  conversion refuses how that server admits requests (`ssl_reject_handshake` on the TLS listener, an
  address-specific listener sharing the port, host ownership, nested wildcard scopes, default-server conflicts or a
  `server_name` it cannot represent) (Ferrum would send it to requests that server never admitted); an explicit exact
  route for the bare path that matches only some methods, which Ferrum selects for every method (405 for the
  others), is error `trailing-slash-bare-path` when the source may have answered the other methods from another
  route that matches one of them (an Istio fallback, for example, including one that answers 404 itself; checked
  for each host on its own, including an exact host or narrower wildcard inside the route's wildcard, which
  Ferrum selects before the wildcard's exact route or guard); an Envoy `typed_per_filter_config` the conversion does not read
  on the answering route (a `BufferPerRoute`, for example) makes its direct 404 uncertain; an Envoy
  match with an empty message field such as `grpc: {}` is a condition (refused), not an unconditional
  match; and a source route whose hosts the conversion cannot represent
  (a Kong `example.*`, for example) counts as one that may answer the bare path (#15).

## [1.0.1] - 2026-12-06

### Changed

- First release configured to publish to PyPI via GitHub Actions OIDC Trusted Publishing
  (`PYPI_PUBLISH=true`), targeting identical attested wheel and sdist artifacts for GitHub
  Releases and PyPI.
- Aligned `docs/releasing.md` and `README.md` with the zero-approval `pypi` GitHub environment
  policy (deployments restricted to `v*` tags alongside immutable tag rulesets, with no manual
  reviewer approval gate).

## [1.0.0] - 2026-12-04

First stable release of `ferrum-migration`, targeting **Ferrum Edge `v1.0.1`**
(`a2974b9f1594de32fec3722612f899946486a8ab`).

### Added

- **Offline, fail-closed `ferrum-migrate` CLI** (`convert`, `check`, `platforms`; also
  `python -m ferrum_migration`) translating one local configuration file into Ferrum Edge
  declarative configuration across five source platforms:
  - **Kong Gateway**: DB-less `kong.yml` and decK dumps (`deck gateway dump`), YAML or JSON,
    with strict fail-closed handling for Kong 3.x `partials`/`plugins_partials`, dynamic
    plugin `ordering`, `filter_chains`, and multi-method auth composition.
  - **NGINX OSS**: single-file `http {}` / `server {}` configs (includes never followed),
    inherited `ssl on`/`ssl off`, `ssl_conf_command` fail-closed handling, and `merge_slashes`
    diagnostics.
  - **Traefik OSS**: file-provider dynamic configs (YAML, TOML, or JSON) with explicit
    operator assertion (`--assert-traefik-input-includes-effective-controls`), canonical
    typed-field spelling validation, child router `parentRefs` rejection, and global
    `default` TLS handshake policy enforcement.
  - **Envoy**: v3 static bootstrap (`static_resources`) with inline `route_config`,
    first-match precedence analysis, `outlier_detection` exact passive health projection,
    CORS/compression/fault/gRPC-Web filters, and `typed_per_filter_config` fail-closed checks.
  - **Istio**: ingress projection of `Gateway`, `VirtualService`, `DestinationRule`, and
    `ServiceEntry` CRDs, exact `outlierDetection` / `connectionPool.tcp.connectTimeout`
    mapping, wholesale `portLevelSettings` replacement, and opt-in
    `--kubernetes-service-discovery` for in-cluster Kubernetes `Service` destinations.
- **Deterministic private output**: `resources.yaml` or `resources.json` (with a
  `resource_counts` seal), a secret-free `ferrum.conf` for `file`, `database`, `cp`, or `dp`
  run modes, and `migration-report.md` plus `migration-report.json` (`schema_version: "1"`).
  POSIX writes bind directory checks, exclusive `flock`, and atomic publication to one
  verified directory descriptor, and `--include-secrets` refuses non-private or ACL-bearing
  directories (exit `5`).
- **Fail-closed safety model**: refused routes fail closed (emitting HTTP 503
  `request_termination` placeholders where needed, or omitting skipped routes and
  off-protocol placeholders that would conflict with live routes or synthetic 404 closures
  on the selected frontend); unrepresentable matches poison overlapping routes;
  prefix-string semantics and precedence are guarded; backend TLS verification is always
  enabled; client-certificate trust is never merged; bounded offline loading rejects
  duplicate keys, merge keys, unsafe YAML tags, and non-regular files; diagnostics withhold
  credential values and quoted parser spans.
- **Stable `1.x` compatibility contract**: documented CLI flags, exit codes `0`–`5`, output
  filenames, and additive `migration-report.json` `schema_version: "1"` guarantees in
  `docs/compatibility.md`.
- **Verified against Ferrum Edge `v1.0.1`**: schema checks against Edge source
  (`a2974b9f1594de32fec3722612f899946486a8ab`), YAML and JSON `ferrum-edge validate`
  admission, and the loopback runtime acceptance suite (`acceptance/`) against the
  checksum-verified `ferrum-edge` `v1.0.1` binary, plus sdist/wheel packaging,
  `SHA256SUMS`, GitHub build provenance attestations, and CodeQL static analysis.
