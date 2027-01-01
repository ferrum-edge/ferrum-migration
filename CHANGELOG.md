# Changelog

All notable changes to Ferrum Migration (`ferrum-migrate`) are recorded here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The `1.x` stability and compatibility contract is documented in
[docs/compatibility.md](docs/compatibility.md) (see also [Status](README.md#status)).
Releases are `vX.Y.Z` tags; see [docs/releasing.md](docs/releasing.md).

## [Unreleased]

## [1.7.1] - 2027-01-01

**Kong: some settings that are not `true` or `false` were read wrongly, without a word in the report.** Two cases
matter most: text such as `credentials: "false"`, and decK placeholders such as `${{ env "DECK_X" | toBool }}`, which
only decK can fill in. The converter now refuses the routes that such a setting applies to (exit code 4). Files with
plain `true` and `false` give the same result as before, and only Kong inputs are affected.

If you converted a Kong file with such a value, compare these settings in `resources.yaml` with the source, or convert
again. The most important one is `allow_credentials` of the `cors` plugin: in all releases from 1.0.0 to 1.7.0 it was
`true` for any text. To convert a file with decK placeholders, let decK fill them in first:
`deck file render --populate-env-vars`.

Targets **Ferrum Edge `v1.7.0`**, like 1.7.0.

### Fixed

- **Kong `cors`:** `credentials` and `private_network`. Any text counted as true, so `"false"` allowed credentials, or
  requests from public pages to a private network, for the listed origins.
- **Kong `request-size-limiting`:** `require_content_length`. `"true"` counted as false, so the route was migrated
  without this check. Plain `true` was already refused.
- **Kong `rate-limiting`:** `hide_client_headers`. `"true"` counted as false, so clients saw the rate limit headers.
- **Kong routes:** `strip_path`, `preserve_host` and `request_buffering`. They counted as the default, so for example
  `strip_path: "false"` still removed the path.
- **Kong plugins:** `enabled`. A plugin with `enabled: "false"` counted as enabled.

## [1.7.0] - 2026-12-31

**Some inputs that 1.6.0 converted with exit code 0 now end with exit code 4, and some NGINX routes no longer pass
WebSocket upgrades, which gives only a warning.** 1.6.0 lost some settings without a word; they are now refused or
reported. The exit codes mean the same as before. Read these points before you upgrade:

- **NGINX, WebSockets (exit code stays 0):** a route passes WebSocket upgrades only if the converter can tell that its
  `Upgrade` and `Connection` headers pass them. Any other route answers upgrades with 403. If the converter cannot tell,
  the route may work in NGINX, and the report has the warning `nginx-websocket-unknown`. Examples are a `Connection`
  header from a `map` with `"~*(websocket|h2c)" upgrade` or `~websocket upgrade`, from a `map` that reads the variable
  of another `map`, from `geo`, or from a variable that another file defines, unless its name is `$connection_upgrade`.
  The usual maps of `$http_upgrade` and the text `upgrade` pass as before. If clients use WebSockets on a route with
  this warning, write `proxy_set_header Upgrade $http_upgrade;` and `proxy_set_header Connection upgrade;` in a copy of
  the input and convert again.
- **NGINX, `include` (exit code 4):** each `include` that is not followed is an error (`nginx-include-not-followed`). An
  `nginx.conf` whose servers are all in included files ended with exit code 0 and an empty output. Put the content of
  the files in place of the `include` lines in a copy of the input. `mime.types`, the module directory and Debian's
  `proxy_params` give no error.
- **Istio (exit code 4):** a Gateway server with protocol `HTTPS` and no `tls.mode` is refused, because Istio's default
  is `PASSTHROUGH`. Set `mode: SIMPLE` in the input if the gateway terminates TLS.
- **Values of the wrong type (exit code 4):** in the settings that "Fixed" names, a value such as `"true"` in place of
  `true` now refuses the route or the API; for response headers it gives a warning. It was read as not set or as the
  default. This is not a check of the whole input: other settings are read as before.
- **Exit code 3, nothing is written:** a plugin or route nested in a Kong service, route or consumer that is not a
  mapping, and a Tyk OAS document that sets the listen path, custom domain or state twice with different values.

If a CI pipeline runs the converter, stay on 1.6.0 (`python -m pip install ferrum-migration==1.6.0`) until you have run
`ferrum-migrate check INPUT --from PLATFORM` of 1.7.0 with the options of the pipeline. It writes no files. Go through
the errors, and for NGINX also look for `nginx-websocket-unknown`: the exit code does not show it.

Targets **Ferrum Edge `v1.7.0`** (`4b510626b22ca87b3625f7d3db5a550a617899a8`), replacing `v1.6.0`. Edge 1.7.0 accepts
the files that 1.6.0 wrote. Convert again to see what the report now names.

### Changed

- **Istio:** a Gateway server with protocol `HTTPS` and no `tls.mode` is refused. Istio's default is `PASSTHROUGH`; the
  converter took it for `SIMPLE`. Set `mode: SIMPLE` in the input if the gateway terminates TLS.

### Changed for Ferrum Edge v1.7.0

- The mappings were checked again against the Edge source. Edge 1.7.0 changes only AI plugins, and the converter writes
  none of them. The settings, fields, plugin options and limits that it writes or relies on are the same as for
  `v1.6.0`. The container command names the `v1.7.0` image.
- Edge 1.7.0 fixes a security problem of 1.6.0 and earlier in `ai_semantic_firewall` and `ai_semantic_cache`
  ([GHSA-7qw3-mh9h-85g8](https://github.com/ferrum-edge/ferrum-edge/security/advisories/GHSA-7qw3-mh9h-85g8)). It
  concerns you only if you added one of these plugins to a converted configuration by hand.

### Fixed

- **NGINX:** each `include` that is not followed is an error (`nginx-include-not-followed`), at every level of the file.
  A stock Debian/Ubuntu `nginx.conf`, whose sites are all in included files, was converted to an empty configuration
  with exit code 0, even with `--strict`. Includes of `mime.types` and of the module directory, and those in `events`,
  `types`, `map`, `geo` and `split_clients` blocks, hide nothing that would be migrated and are only named in an info
  entry (`nginx-include-assumed`).
- **NGINX:** a route to an `upstream` block with an `include` is refused. It was migrated with the servers of the block
  itself only.
- **NGINX:** `stream` and `mail` blocks, and in a file with an `http` block any other block beside it except `events`,
  are errors (`nginx-context-unsupported`). `stream` and `mail` had no entry of their own in a file without an `http`
  block, and a `server` or other block beside `http` was never reported.
- **NGINX:** a variable that the input defines itself (`map`, `geo`, `split_clients`, `set`, a named group and so on) is
  no longer taken for the built-in variable of the same name. With `map $host $http_region { ... }`, a header set to
  `$http_region` was filled from the client's `Region` header; the route is now refused.
- **NGINX:** a route passes WebSocket upgrades only if the values of `Upgrade` and `Connection` are known to pass them.
  Every variable counted before. The usual `map $http_upgrade $connection_upgrade` still passes, also as
  `"keep-alive, $connection_upgrade"`. A value that is not known, or that depends on how a client writes the header,
  gives a 403 for upgrades and the new warning `nginx-websocket-unknown`, also if NGINX passes the upgrade. The
  converter evaluates `map` keys and patterns of plain text with `^` and `$`, such as `~*websocket`. It does not
  evaluate other patterns, a `map` with an `include` or `hostnames`, or `geo`. `~websocket` depends on the client,
  because it compares upper and lower case.
- **Istio:** a Gateway server with an unknown TLS mode is refused. It was treated as `SIMPLE`. The report does not
  repeat the unknown value.
- **Istio:** a `match` with a field that the converter does not know, or with a condition of the wrong type, such as
  `method: false`, refuses its route. The condition was ignored, so the route served requests that Istio sends
  elsewhere; a `uri` value that is not a string ended with an internal error. The same internal error in Envoy route
  matches is now a refusal too, and in both a `prefix` of `false`, `0` or `[]` no longer means `/`. A path that cannot
  be read also refuses the later routes that it may cover.
- **Istio:** a DestinationRule whose `trafficPolicy` or `tls` is not a mapping, or with a `portLevelSettings` entry that
  cannot be read, refuses its routes. They used plain HTTP to the backend.
- **Envoy and Istio:** a path matcher that is `null` no longer hides the one that is set: `prefix: null` beside
  `path: /healthz` (Istio: `exact`) matched every path. A match with more than one of them is refused.
- **Istio:** a `method` whose only value is `null`, such as `exact: null`, counts as not set, so the route matches all
  methods, as in Istio. 1.6.0 refused it.
- **Envoy:** a route match condition of the wrong type (`headers: false`) refuses the route, and a list entry that is
  not a route refuses the later routes that it may cover. Both were ignored.
- **Kong:** wrongly typed values are no longer read as unset: nested fields of `request-transformer` (refused) and
  `response-transformer` (reported), `allow` and `deny` of `acl` and `ip-restriction`, and the route's `headers`,
  `snis`, `expression`, `sources` and `destinations` (refused). A plugin or route nested in a service, route or consumer
  that is not a mapping ends with exit code 3, like one at the top level.
- **Kong:** an empty list that a dump writes as `{}` in `request-transformer` or `response-transformer` is no longer
  read as an entry, which refused the route or reported an operation that was not there.
- **Kong:** a switch of `key-auth`, `basic-auth`, `jwt` or `acl` that is not `true` or `false`, such as
  `key_in_query: "false"`, refuses the route. It was read as the default, so keys in the query were accepted.
- **Tyk:** an API whose `active`, `domain`, authentication, `graphql`, version, size limit or rate limit setting has a
  value of the wrong type is refused. So is a Tyk OAS document with a switch, object or list of the wrong type among the
  settings that the converter reads (`"enabled": "true"`, `"authentication": true`). This includes `use_extended_paths`
  and the rates of endpoints. The setting was read as unset, so an API could be served without it. The listen path is an
  exception: if it cannot be read, as in `"listenPath": "/orders"`, the API is left out with the warning
  `tyk-listen-path-missing` and exit code 0, as before.
- **Tyk:** field names of a Tyk OAS document are read without regard to case, as Tyk does; `Allow` in `ipAccessControl`
  and `Name` in `customDomain` were lost. A field that is set twice in different case refuses the API, and so does a
  rate limit or authentication field of a classic definition in another case. If the API then has two listen paths,
  custom domains or states, or one of two `info` sections turns it off, the input is rejected with exit code 3.
- **Kong:** `response-transformer` entries that cannot be read, such as `remove.headers` names that are not header
  names, are reported (`kong-response-transformer`), and the other names of the same list are kept.
- **Kong:** a `jwt` `maximum_expiration` that is not a whole number refuses the route instead of being ignored, and an
  empty `header_names` (`jwt`) or `key_names` (`key-auth`) no longer enables Kong's default name.
- **Traefik:** a `rateLimit` whose `average` is not a whole number refuses the router instead of being read as no limit,
  and so does a `sourceCriterion` that is not a mapping. An `average` of 0 or less still means no limit. A `period` is
  compared exactly: `1.0004s` was rounded to one second. An unreadable `stsSeconds` is reported.
- **Traefik:** a middleware whose configuration is not a mapping, such as `rateLimit: false`, refuses the router; its
  settings were read as unset. The `sts*`, `frameDeny`, `contentTypeNosniff` and `browserXssFilter` fields of `headers`
  are read like Traefik does: `stsPreload: "false"` added `preload`, and `stsSeconds: "+600"` was lost. An `average` of
  `"+10"` and a `period` of 0 (one second in Traefik) are converted.
- Malformed YAML numbers and booleans (`0x_`, `!!int abc`), numbers with thousands of digits in YAML, JSON and TOML, and
  characters that YAML does not allow end with exit code 3, as documented. They ended with exit code 1.

## [1.6.0] - 2026-12-30

**Many inputs that 1.5.0 converted with exit code 0 now end with exit code 4.** The output is still written, and the
exit codes mean the same as before. More routes are refused, and the report now has an error where Ferrum does not
enforce a setting of your gateway, or enforces it less strictly. 1.5.0 gave only a warning there, or no entry at all, so
a conversion that passed may have lost such a setting. Common cases:

- **NGINX:** `client_header_timeout`, `client_body_timeout`, `send_timeout` and `large_client_header_buffers` below
  Ferrum's limits, `limit_rate`, `max_conns`, and `add_header` with `Strict-Transport-Security`,
  `Content-Security-Policy` or `Access-Control-Allow-Origin` on a proxied route.
- **Traefik:** `passiveHealthCheck`, and health checks of a weighted service.
- **Envoy:** upstream TLS settings that the converter does not know, and health checks that Ferrum does not have or that
  check less there.
- **Istio:** `retries.perTryTimeout`, and some routes to a host with a ServiceEntry or a headless Service.
- **Kong:** `healthchecks.threshold`.

"Refused now" and "Errors now" below list the cases.

If a CI pipeline runs the converter:

1. Stay on 1.5.0 until you have done the next steps: `python -m pip install ferrum-migration==1.5.0`.
2. Run 1.6.0 by hand with the options of your pipeline: `ferrum-migrate check INPUT --from PLATFORM`. It writes no
   files.
3. Go through the errors. Change the input, or decide how you replace the setting in Ferrum or in front of it. A refused
   route answers 503 until you complete it by hand.
4. An error that you accept still gives exit code 4. Do not make the pipeline ignore exit code 4, because it also stands
   for refused routes. Compare the errors in `migration-report.json` (`caveats` with `severity` `error`, by `code` and
   `source`) with a list that you have reviewed, and fail on every other one.

With `--strict`, every conversion that migrates at least one route now ends with 4: its report always has the new warning
`request-paths-rejected`.

Targets **Ferrum Edge `v1.6.0`** (`2c97e5870c91b6bef1e553496b6722a6fdb5f832`), replacing `v1.5.0`. Edge 1.6.0 accepts the
files that 1.5.0 wrote, except in FIPS mode with a plaintext mirror (see below). Convert again to see what the report
now names, and to get the default timeouts of Traefik and Istio, which are longer than Ferrum's.

### Refused now, converted before

- Istio routes whose DestinationRule sets `proxyProtocol`, and routes to a ServiceEntry with a `workloadSelector` or
  with `resolution: STATIC` and no endpoints.
- Istio routes to a host that has both a ServiceEntry and a Kubernetes `Service` in the input, when the Service cannot
  be the target: it does not declare the destination port, has several ports and the route names none, or is an
  ExternalName. Also when a ServiceEntry that names the host exactly has endpoints.
- Istio routes to a host whose Kubernetes `Service` in the input lists the destination port only for UDP or SCTP
  (before, only with `--kubernetes-service-discovery`), has a restricting `networking.istio.io/exportTo` annotation, or
  has `~` there while no ServiceEntry supplies the destination. Also when the input holds different `Service` objects
  of that name.
- Istio routes to a headless Kubernetes Service in the input that Ferrum would reach by its DNS name, unless the
  Service has a `selector` and its pods listen on the Service port. With `--kubernetes-service-discovery`, Ferrum reads
  the port of the pods.
- Istio routes whose destination host ends with a dot or has a space, or whose destination `port` has no valid number.
- Envoy routes and clusters with an unknown field in `hash_policy`, `common_lb_config`, `circuit_breakers`, or the
  `policy` or `locality` of a `load_assignment`, and clusters with a `healthy_panic_threshold` that is not a
  percentage (`route-refused`). The same applies to the messages inside them, except inside a message that the report
  names as not migrated, such as `consistent_hashing_lb_config`.
- Traefik routes whose `serversTransport.disableHTTP2` is not a boolean, or differs between weighted services that get
  HTTPS requests.
- Kong HTTPS services with `tls_verify: true` and a `tls_verify_depth` below 6: Ferrum accepts chains with up to 6
  intermediate CAs and cannot lower that.
- Traefik files that spell a field of `passiveHealthCheck` in another case than Traefik documents, such as
  `failurewindow`. As for other typed fields, the whole input is rejected (exit 3).
- NGINX routes to an upstream with a `service=` server (`nginx-upstream-service`).
- Envoy routes to a cluster whose `UpstreamTlsContext`, or a certificate, validation context, SAN entry or
  `tls_params` in it, sets a field the tool does not know, also when the value is `{}` or `false`. The same applies to
  more than one entry in `tls_certificates`, a maximum TLS version below 1.3, `enforce_rsa_key_usage: true`,
  `max_verify_depth: 0`, `auto_san_validation: true`, and `auto_sni_san_validation: true` unless Envoy checks the same
  server name as Ferrum.

### Errors now (exit 4), converted before with a warning or without an entry

Except for the listener certificate and the ServiceEntry hosts, these errors are reported only when they concern a
route or an answer in the output.

- **Kong:** `healthchecks.threshold` above 0 of an upstream that serves a route (`kong-health-threshold`), with or
  without a health check.
- **NGINX:** `client_header_timeout`, `client_body_timeout`, `send_timeout`, `large_client_header_buffers` and
  `http2_max_concurrent_streams`, when the value is stricter than what Ferrum enforces (`nginx-client-limits`, which
  names the Ferrum setting).
- **Traefik:** health checks of a weighted service (`traefik-weighted-lb-options`), and `passiveHealthCheck`, because
  Ferrum uses all servers when all of them are marked as failed (`traefik-health`). Both only for services that serve
  a route. `disableHTTP2` for HTTPS servers, because Ferrum still sends native gRPC requests over HTTP/2
  (`traefik-disable-http2`).
- **Envoy:** health checks that are not migrated or check less in Ferrum, and clusters with active checks that answer
  503 when no endpoint or too few endpoints are healthy (`envoy-health`). Hash cookie attributes other than `Secure`,
  `SameSite`, `Domain` and `HttpOnly` (`envoy-hash`, for Istio `istio-hash`). Routes that share a hash cookie when one
  of them asks for a stricter `Secure`, `SameSite`, `Domain` or `path` than the shared cookie gets
  (`envoy-hash-cookie-conflict`).
- **Envoy certificates:** a second, inline certificate of a listener.
- **Istio:** `retries.perTryTimeout` of a route without a timeout or with a longer one, and
  `trafficPolicy.retryBudget` of a route that retries (`istio-retry`). A ServiceEntry whose `hosts` is missing, empty
  or not a list of strings (`istio-serviceentry-hosts`); it is ignored, as before.
- **NGINX:** A `limit_rate` other than `0` that applies to a migrated `proxy_pass` or `grpc_pass` location is reported
  as an error (`nginx-limit-rate`, exit 4), because Ferrum does not limit the speed of a response. It was a warning.
  `limit_rate_after` alone gets no warning any more, only its name in the info entry `nginx-directives-skipped`.
- **NGINX:** `max_conns` other than `0` on an upstream server that becomes a target is reported as an error
  (`nginx-upstream-max-conns`, exit 4), because Ferrum does not limit the connections to an upstream target. Other
  server parameters that are not migrated, except `resolve`, are named in a warning
  (`nginx-upstream-server-parameter`). None of this applies to `backup`, `down` and `drain` servers, which get no
  target.
- **NGINX:** An `add_header` that restricts what clients may do with a response, such as `Content-Security-Policy`,
  `Strict-Transport-Security` or `Cache-Control: no-store`, is reported as an error (`nginx-add-header`, exit 4) when
  it cannot be migrated. Other headers stay a warning. The report has one entry per reason for the block that sets the
  headers, and names them.
- **NGINX:** On a proxied route, Ferrum replaces the backend's value of a header that `add_header` sets, while NGINX
  sends both. This is reported as an error (`nginx-add-header-replaced`, exit 4) for headers such as
  `Strict-Transport-Security`, `Content-Security-Policy`, `Cache-Control` and `Access-Control-Allow-Origin`. It is not
  reported when `proxy_hide_header` (`grpc_hide_header` for `grpc_pass`) names the header, or when the value is
  already the strictest, such as `X-Frame-Options: DENY`.
- **NGINX:** `Access-Control-Allow-*` headers without `always` on a proxied route are reported as an error
  (`nginx-add-header-always`, exit 4), because Ferrum also sends them with error answers. It was a warning.
- **Envoy:** `max_session_keys: 0` and an `alpn_protocols` list without `h2` are reported as an error
  (`envoy-upstream-tls`, exit 4): Ferrum resumes TLS sessions, and it offers `h2` and `http/1.1`, from which the
  backend selects. Other lists that differ from these two, `allow_renegotiation`, `auto_host_sni`, `key_log`,
  `max_send_fragment` and `certificate_compression` are named in a warning.

### Changed

- **Default timeouts:** Traefik and Istio defaults are written into the output, because Ferrum's are shorter: 30 s
  (Traefik) and 10 s (Istio) to connect, and 24 hours, Ferrum's maximum, where the source has no response limit.
- **Istio load balancing:** An upstream without a named algorithm uses `least_connections` when it has several
  endpoints of equal weight, which approximates Istio's default. Before, it was `round_robin`. Weighted destinations
  with different connect timeouts get the shortest one; before, they got Ferrum's default.
- **Envoy health checks:** `tcp_health_check` and `grpc_health_check` become Ferrum's TCP and gRPC probes, and
  `expected_statuses` becomes `healthy_status_codes`. Without it only 200 counts as healthy; before, 302 did too. The
  report entry `envoy-health` names the fields that Ferrum's probe has no setting for.
- **Certificates:** If the source has a certificate that the tool cannot read (an inline or ACME certificate, or an
  NGINX path with a variable), `ferrum.conf` no longer selects the only file pair (NGINX, Envoy, Istio, Traefik, Tyk).
  NGINX certificates that a server inherits from `http` count too, and several certificates of one server are paired
  with their keys by position.
- **Hash cookies:** `Secure`, `SameSite` and `Domain` of an Envoy or Istio hash cookie are carried over. An Envoy
  cookie that another `hash_policy` entry reads without a `ttl` belongs to the application and is no longer issued.
  Envoy routes that hash the same cookie into one cluster get the settings of the first of them that is migrated; a
  refused or unreachable route no longer decides them.
- **Envoy hash policies:** With several `hash_policy` entries, the first one that Ferrum can use counts, and a warning
  says so. Before, only the first entry was tried.
- **Traefik services:** `strategy` (`p2c`, `hrw`, `leasttime`), `passiveHealthCheck` and `disableHTTP2` are migrated,
  but not the `passiveHealthCheck` of a service with a single server (`traefik-health`, exit 4). A mirror to a service
  with `passiveHealthCheck` is dropped. Timeouts of weighted services with weight 0 no longer refuse the route, and
  their `h2c` servers, `sticky` and `strategy` are no longer reported.
- **Next steps:** The report's next steps say that an error can also mark a route that works but is less strict than
  in the source. They say to put the certificate, key and CA files in place and to set the Basic
  authentication secret before the commands that need them. Creating Basic authentication credentials is a step of its
  own after them. All steps accept `FERRUM_BASIC_AUTH_HMAC_SECRET` as well as `FERRUM_BASIC_AUTH_HMAC_SECRET_FILE`.

### Changed for Ferrum Edge v1.6.0

- The mappings were checked again against the Edge source. The settings, fields, plugin options and limits that the
  converter writes or relies on are the same as for `v1.5.0`. The container command names the `v1.6.0` image.
- **FIPS mode:** With `FERRUM_FIPS_MODE=enforce`, Edge 1.6.0 refuses a file whose `request_mirror` sets
  `allow_plaintext: true`. The converter writes this for a Traefik mirror with an `http://` target that is not a loopback
  IP address, and a `traefik-mirroring` warning now says so. Give the mirror an `https://` target, or remove it.
- **gRPC-Web:** On routes with the `grpc_web` plugin (from Envoy's gRPC-Web filter), Edge 1.6.0 refuses a request with a
  trailer whose name starts with `x-forwarded-`. No configuration check can find this: look at what your clients send.
- Edge 1.6.0 also refuses more values in mesh policies (`mesh_authz`), Istio and Gateway API objects in Kubernetes, and AI
  plugins. The output of the converter has none of these. If you give Istio objects to Ferrum directly, read Edge's
  [upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/v1.6.0/docs/upgrade_guide.md#upgrading-to-160).
- If you import into `database` or `cp` mode: Edge 1.6.0 brings no database migration of its own. On a database of Edge
  1.4.0 or earlier, its first gateway runs the migration that came with 1.5.0, so back up the database first.

### Added

- **Named omissions:** The report names the set fields of Kong, Traefik and Istio objects that are not migrated
  (`kong-fields-omitted`, `traefik-fields-omitted`, `istio-fields-omitted`) and the NGINX directives that are skipped
  (`nginx-directives-skipped`). Every such field is named, not only the first six.
- **More report entries:** request paths that Ferrum rejects (`request-paths-rejected`), NGINX's rewriting of backend
  redirects (`nginx-proxy-redirect`, instead of "cosmetic"), the status of requests above `limit_req`, also for gRPC,
  the parameters of `random` (`nginx-upstream-random`), Envoy health check thresholds that Ferrum counts differently
  or lowers to 10,000 (`envoy-health`), `brute_force_protection` of Kong's `basic-auth`
  (`kong-basic-auth-brute-force`), Kong's HTTPS redirect (`kong-https-redirect`), several Envoy listener certificates
  (`envoy-certificates`), Istio `retries.backoff`, and stickiness that a weighted split loses.

### Fixed

- **Upstreams:** Envoy, Istio, NGINX and Traefik backends whose names, certificate paths or cookie names contain `|`
  are no longer merged into the upstream of another backend.
- **NGINX:** Answers that Ferrum sends itself carry the `add_header` values that apply to them: `return` and `deny
  all` locations, the redirect of a bare path, and the 404 for a path that no location matches. As in NGINX, a header
  without `always` is sent only with certain statuses. Requests that no route takes get a 404 with the headers that
  the default servers of all open listeners send; headers that only one of them sends are reported
  (`nginx-add-header`).
- **NGINX:** `proxy_hide_header` no longer removes a header of the same name that `add_header` sets, and no longer
  applies to `grpc_pass`, where `grpc_hide_header` is now migrated.
- **NGINX:** An `add_header` with an empty value sends no header, and removes the backend's `ETag` or `Last-Modified`.
  Of several lines for one of these two headers, the last one counts; on an answer that Ferrum sends itself, the last
  one that applies to its status. The values of several `Cache-Control` or `Content-Security-Policy` lines are joined.
  `Access-Control-Allow-Origin` or `Access-Control-Allow-Credentials` set more than once is not sent, because browsers
  refuse several values (warning).
- **NGINX:** In `proxy_set_header` and `grpc_set_header`, a value `${name}` means the same as `$name`.
- **NGINX:** The escapes `\t`, `\r`, `\n`, `\"`, `\'` and `\\` are decoded, with and without quotes, as NGINX does.
- **NGINX:** An upstream server marked `drain` gets no Ferrum target (`nginx-upstream-drain`, warning).
- **Envoy:** The active HTTP health check of a cluster with TLS uses TLS (`use_tls: true`).
- **Envoy:** A weighted split keeps the active health check that all its clusters share. A cluster without weight no
  longer affects the route, unless `runtime_key_prefix` is set.
- **Istio:** When the input holds the Kubernetes `Service` of the destination host, the route goes to that Service, as
  in Istio, and no longer to what a ServiceEntry says (its `targetPort`, or a refusal with `resolution: NONE`). When
  the DestinationRule uses TLS without `subjectAltNames`, those of a ServiceEntry that names the host exactly are
  still required.
- **Istio:** The warning about plaintext to the backend (`istio-no-destination-rule`) also covers a DestinationRule
  without `tls` settings. It says that workloads that accept both get plaintext where Istio's automatic mTLS
  encrypted the traffic.
- **Istio service discovery:** A Service port that is listed for both TCP and UDP uses Kubernetes service discovery.
  The report no longer asks you to add the cluster CA to Ferrum's trust store, because Ferrum Edge verifies the API
  server against the mounted service-account CA.
- **Client addresses:** The warning about client addresses names `FERRUM_REAL_IP_HEADER` only when the profile sets
  it. Reports and documentation say that a `cp` profile leaves out the optional suggestions.
- **Documentation:** The mapping tables list the features that are dropped with only a warning (Kong `acme`, Traefik
  `circuitBreaker` and `errors`, 20 NGINX directives and two Envoy filters) or an info entry (Traefik `contentType`).
  The list of settings a profile writes is complete, the examples guide says which input demonstrates what, two
  mapping rows show all their cells, and the README describes the preparation before the validate command.

## [1.5.0] - 2026-12-29

Targets **Ferrum Edge `v1.5.0`** (`bb0ac8d7ef7b4730503da236ac2ec4ede0a83366`), replacing `v1.4.0`. Tyk Gateway is a new
source.

You do not have to convert again for the new Edge version: Ferrum Edge 1.5.0 refuses nothing in a converted file that
1.4.0 accepted. Convert again if your source is Traefik with `retry`, or uses one of the settings below, and read the
report: some inputs that converted without a caveat now report a warning or an error, or refuse a route. With `--strict`,
a new warning alone makes the exit code 4.

### Refused now, converted by 1.4.0

Only Traefik inputs are affected:

- Routes with a `retry` middleware whose `attempts` is absent, zero, negative or not an integer, or that sets
  `disableRetryOnNetworkError` to true without `status`. Also routes whose `retry` has more than one attempt and a
  `status`, with a `maxRequestBodyBytes` that is not an integer.
- Routes where one of these settings is not a boolean: `retry.disableRetryOnNetworkError`,
  `retry.retryNonIdempotentMethod`, `basicAuth.removeHeader`, `stripPrefix.forceSlash`, `loadBalancer.passHostHeader`, or
  `secure` and `httpOnly` of the sticky cookie. A quoted `"true"` or `"false"` is a boolean.
- The whole file (exit 3) when it spells one of the `retry` fields `status`, `timeout`, `maxRequestBodyBytes`,
  `disableRetryOnNetworkError` or `retryNonIdempotentMethod` in another letter case than Traefik's documentation.

### Changed for Ferrum Edge v1.5.0

- The mappings were checked again against the Edge source. The settings, fields, plugin options and limits that the
  converter writes or relies on are the same as for `v1.4.0`. The container command names the `v1.5.0` image.
- If you import into `database` or `cp` mode: the first Edge 1.5.0 gateway that starts on an existing database adds an
  index to it, and Edge 1.4.0 then refuses to start on that database. Back up the database before you upgrade Edge. See
  Edge's [upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/v1.5.0/docs/upgrade_guide.md).

### Added

- Tyk Gateway as a source (`--from tyk`). It reads classic API definitions and Tyk OAS documents, together with `tyk.conf`
  and the policies in one JSON or YAML file. The mappings are written from the source of Tyk Gateway 5.8 and 5.17. They
  were not compared with a running Tyk gateway, so test the converted routes before you rely on them.
  - Migrated: listen paths, custom domains, targets and load balancing, versions in the URL, timeouts, CORS, header rules,
    rate and size limits, API key and Basic authentication, JWT with a key set URL (RSA or ECDSA), the rate limits and
    quotas of JWT policies, and endpoint settings: allow, block and ignore lists, mock responses, headers, timeouts,
    rewrites and rate limits.
  - Refused: an endpoint setting without a Ferrum equivalent refuses its endpoint (503, `tyk-endpoint-refused`). Settings
    of the whole API, such as custom plugins, GraphQL or client certificates, refuse the API. So does an endpoint path
    that Ferrum cannot match exactly.
  - Not in the input: Tyk keeps API keys and users in Redis. The authentication is migrated without credentials
    (`tyk-credentials-not-migrated`).
- `--assert-tyk-clients-connect-directly`: your statement that clients connect to Tyk directly and send neither `X-Real-IP`
  nor `X-Forwarded-For`. Without it, APIs with IP allow or block lists are refused (`tyk-client-ip-unverified`), because
  Tyk takes the client address from these headers, whoever sent them.

### Changed

- Traefik, Envoy and Istio: a warning says that Ferrum holds the request body of routes with retries in memory before the
  first attempt (`traefik-retry-buffering`, `envoy-retry-buffering`, `istio-retry-buffering`), as for NGINX and Kong.
- Traefik: `rateLimit` with `redis` is reported as an error (`traefik-rate-limit-policy`, exit 4), as Kong's `redis`
  policy is: Traefik counts across instances, Ferrum on each node.
- Traefik: retry settings that are not migrated are reported (`traefik-retry`): `status` with `retryNonIdempotentMethod`,
  `timeout` and `initialInterval`. A `maxRequestBodyBytes` set beside `status` is reported as a body limit that Ferrum
  does not get (`traefik-retry-body-limit`).

### Fixed

- NGINX and Traefik: a rate limit above 1,000,000 requests per window is written as 1,000,000 per Ferrum node, Ferrum's
  maximum, and reported (`nginx-rate-limit-capped`, `traefik-rate-limit-capped`). It was written as is, and Ferrum refused
  the file.
- Traefik: `retry.attempts` counts the first try, so `max_retries` is now one lower, and `attempts: 1` writes no retry.
  More than 100 retries are reported (`traefik-retries-capped`).
- Traefik: a retry middleware with `disableRetryOnNetworkError` no longer becomes a retry on connection failures. Without
  `status`, Traefik rejects such a middleware, and the route is refused.
- Traefik: a retry middleware whose `attempts` is absent, zero, negative or not an integer refuses its routes. Traefik
  rejects the middleware and does not serve those routers; the converter dropped the retry and published the routes
  without a caveat.
- Traefik: a quoted boolean (`"true"`, `"false"`) in `basicAuth.removeHeader`, `stripPrefix.forceSlash`,
  `loadBalancer.passHostHeader` and the sticky cookie's `secure` and `httpOnly` is read as Traefik reads it. A quoted
  `"true"` was read as false without a caveat, so the backend received the credentials header and the cookie lost
  `Secure`; a quoted `passHostHeader: "false"` was read as true. A value that is not a boolean refuses the route.
- NGINX: a `limit_req_zone` rate with thousands of digits refuses the route. It stopped the run with an internal error.

## [1.4.0] - 2026-12-26

Targets **Ferrum Edge `v1.4.0`** (`51db83be5d135b3d0351914a5555d52622a98865`), replacing `v1.2.0`. All Ferrum products
move to version 1.4.0 together, so there is no ferrum-migration 1.3.0.

You do not have to convert again for the new Edge version: Ferrum Edge 1.2.1, 1.3.0 and 1.4.0 refuse nothing in a
converted file that 1.2.0 accepted. Convert again if one of the fixes below concerns your source, and read the report:
some inputs that converted with exit 0 now report a warning or refuse a route.

### Changed for Ferrum Edge v1.4.0

- The mappings were checked again against the Edge source. The settings, fields and plugin options that the converter
  writes are the same as for `v1.2.0`. The container command names the `v1.4.0` image.
- Routes with retries: the report says that an upload is not sent to another server when the name of the first one does
  not resolve. The client gets 502. Edge 1.3.0 could send an HTTP/2 upload to the next server without its body.
- Import into `database` or `cp` mode: the next steps and the README say to keep each proxy in one request with its
  plugins when you split a large import. Since Edge 1.3.0 a control plane sends an admin write to its data planes soon
  after the commit, no longer at the next poll, so a proxy can be served before a later request adds its plugins.
- Edge 1.3.0 and 1.4.0 also change how some malformed or shortened backend responses are handled, and a MySQL server
  without strict mode no longer cuts a value that is too long: the import fails instead. See Edge's
  [upgrade guide](https://github.com/ferrum-edge/ferrum-edge/blob/v1.4.0/docs/upgrade_guide.md).

### Changed

- Traefik and case-insensitive Envoy and Istio routes: the precedence checks compare only routes whose hosts (and, for
  case variants, paths) can overlap. Results are unchanged (#90, #93).
- `--version`, `--help` and `platforms` load no translator, and a conversion loads only the selected one (#89).
- Documentation: exit codes 1 and 5 can leave files behind and exit code 4 from `check` writes nothing (#88), the example
  conversions use separate directories (#91), and the 4096-byte `ferrum.env` line limit is the converter's own (#94).

### Fixed

- Traefik, Envoy and Istio weighted splits keep their exact ratio when Ferrum can serve it. An `8000:1` split became
  `1000:1` without a caveat. A target whose share changes by more than 1% of itself is reported (`traefik-weights`,
  `envoy-weights`, `istio-weights`) (#95).
- Every source: warning `upstream-weights-cycle` when Ferrum's round-robin cycle of at most 8,192 requests changes a
  target's share by more than 1% of itself (#95).
- Kong: invalid `retries`, timeouts and `port` refuse the service's routes. `retries: -1` was written as is and Ferrum
  refused the file. Retries above 100 (`kong-retries-capped`), a timeout of 0 (`kong-timeout-zero`), a service port of 0
  (`kong-port-zero`), invalid target weights and unusable health check numbers are reported. A rate limit above 1,000,000
  requests per window is written as 1,000,000 per Ferrum node, Ferrum's maximum (`kong-rate-limit-capped`) (#92).
- JSON on standard input is read as JSON without `--input-format json`, for every source. It was read as YAML, which
  took numbers such as `3e4` for strings (#92).
- Envoy: a numeric `lb_policy` (for example `3` for `RANDOM`) means the same as its name. It became round robin with
  warning `envoy-lb-policy` (#95).
- NGINX and Kong: a regular expression that ends in a `(?x)` comment keeps its prefix match. The converter appended `.*`
  inside the comment, so `~ "^(?x)/api # note"` matched only `/api` and not `/api/orders`. The comment is now removed.
- Envoy outlier detection: with separately counted local-origin failures, failure-percentage ejection is reported only
  when the cluster can have enough hosts for it, and an enforcement value the tool cannot read counts as enforced.
- Envoy and Istio outlier detection: a policy that ejects only on separately counted local-origin failures
  (`split_external_local_origin_errors` or `splitExternalLocalOriginErrors`, with the consecutive 5xx and gateway
  detectors off) is reported again, as warning `envoy-outlier-split` or `istio-outlier-split`. 1.2.0 said that outlier
  detection was disabled in the source, and `--strict` exited 0.
- Envoy and Istio outlier detection: `max_ejection_percent` and `min_health_percent` are chosen for the number of hosts,
  because Ferrum rounds the ejected share down and knows no overprovisioning factor. A cap of 33% let Ferrum eject one of
  three hosts, which Envoy does not. A policy is no longer migrated when no percentage gives the same result, with
  `weighted_priority_health` where unequal weights matter, with `fail_traffic_on_panic` (warnings `envoy-outlier-limits`
  and `istio-outlier-limits`), or with failover endpoints (`envoy-outlier-priority`).
- Istio outlier detection: `maxEjectionPercent: 0` means the default of 10%, as in Istio. A wildcard `DestinationRule`
  is evaluated for each destination, so the result no longer depends on the order of the routes.
- The compile limit of a regular expression counts `\w {90}` in a `(?x)` pattern as 90 copies of the class. It counted 90
  spaces, so the output could contain a pattern for which Ferrum refuses the whole file.
- `request-header-spellings` also names the destination of a rename when the source and the destination differ only in `_`
  and `-` (`x_tenant` to `x-tenant`): Ferrum removes the client's `x-tenant` even when there is no `x_tenant` to rename.
- Traefik: a mirror to an address that Ferrum does not connect to refuses its route with the reason, as documented. It was
  reported as dropped without one.
- `nginx-underscore-headers` names the spellings that Ferrum always removes, such as `Content_Type` and `X_Forwarded_For`.
- A `\U` escape above `10FFFF` in the comment of a `(?x)` pattern no longer stops the run with an internal error.

## [1.2.0] - 2026-12-22

Targets **Ferrum Edge `v1.2.0`** (`409d89d65fa3df52f014e669d43735337dbd9865`), replacing `v1.1.0`. Use this release's output with
Ferrum Edge `v1.2.0`: it can contain passive health settings that older versions refuse. Convert again after
upgrading, and read the report: some inputs that converted with exit 0 now exit 4.

### Changed for Ferrum Edge v1.2.0

- Container image: the official image no longer sets `FERRUM_PROXY_HTTP_PORT` and `FERRUM_PROXY_HTTPS_PORT`, so it no
  longer overrides the listener ports in `ferrum.conf`. It still sets `FERRUM_MODE=database`, and `FERRUM_LOG_LEVEL=warn`.
  `settings-env-precedence`, the next steps and the README say so, and what applies to older images. Keep running the
  image with `--mode file` and `--env-file ferrum.env`.
- Data planes: a `--run-mode dp` profile no longer lists `FERRUM_ADMIN_JWT_SECRET` as required. A data plane generates
  its own when the setting is absent.
- Consistent hashing follows target weights. NGINX `ip_hash` and `hash`, and the Kong, Envoy and Istio hash policies, no
  longer report `upstream-weights-ignored` for unequal weights.
- Envoy and Istio outlier detection: Envoy `consecutive_gateway_failure` (where it is enforced) and Istio
  `consecutiveGatewayErrors` become `consecutive_gateway_errors`, Istio `consecutive5xxErrors: 0` becomes
  `consecutive_5xx_ejection_disabled`, and Envoy's panic threshold and Istio's `minHealthPercent` become
  `min_health_percent`. They were refused or reported before. Settings that count local-origin failures separately are
  still not migrated.
- Request headers whose names differ only in `_` and `-`: Ferrum treats such names as one header when a rule names one
  of them. NGINX routes no longer get extra rules that remove the `_` spellings, so a header name with more than six
  hyphens no longer refuses its route. Rules that add or rename one spelling after a rule for the other one are reported
  (warning `request-header-spellings`), because Ferrum has removed the client's header by then.
- Regular expressions: Ferrum limits the estimated memory of compiled patterns, per pattern, per plugin configuration and
  per namespace, and refuses a file that exceeds a limit. A pattern over its limit now refuses its route, and output over
  one of the other limits is not written (exit 5).
- Backends: Ferrum refuses a file with a backend or mirror written as a link-local, multicast, unspecified or cloud
  metadata address, and `v1.2.0` added addresses to that list. Routes with such a backend are now refused with the
  reason. If you need one, set `FERRUM_BACKEND_ALLOW_CIDRS` and add the route by hand.
- `timeout-approximate` says that the wait for response headers includes the time a client takes to send a streamed
  request body.
- The import steps for `database` and `cp` recommend `If-Match` for `POST /restore` on gateways that serve traffic.

### Security

- **NGINX: `ssl_verify_depth` is checked.**
  NGINX rejects a client certificate whose chain has more intermediate CAs than `ssl_verify_depth` (default 1).
  Ferrum Edge has no such setting and accepts up to 6, and the converter skipped every unhandled `ssl_*` directive
  without a report (exit 0). **A server that verifies client certificates with an effective depth below 6, including
  NGINX's default of 1, now has its routes refused** (error `nginx-ssl-verify-depth`, exit 4); once the client CA
  bundle is known not to issue deeper chains, set `ssl_verify_depth 6` in a copy of the input. A depth above 6 is
  stricter in Ferrum (warning). Unhandled `ssl_*` and `gzip_*` directives are no longer skipped
  silently: harmless TLS session, cache, stapling and logging settings are listed explicitly, and any other one
  refuses its scope like an unknown directive.

- **NGINX: client-IP controls behind trusted proxies use the address NGINX uses.** NGINX replaces
  the client address with the one a `set_real_ip_from` proxy reports before its `allow`/`deny` and
  `limit_req` phases, but the converter emitted those controls as live `ip_restriction` /
  `rate_limiting` (`limit_by: ip`) plugins while `FERRUM_TRUSTED_PROXIES` was at most a commented
  suggestion (http scope, warning `nginx-real-ip`) or absent (server/location scope), so Ferrum
  evaluated the proxy's address. The realip directives are now tracked per scope with NGINX inheritance. When every
  migrated route with a client-IP based control resolves the address the same way and Ferrum
  reproduces it, `FERRUM_TRUSTED_PROXIES` (and `FERRUM_REAL_IP_HEADER`) are written as active
  settings in `ferrum.conf` and `ferrum.env`. Otherwise (scopes that disagree, `real_ip_recursive
  off` with `X-Forwarded-For`, `unix:`, host-name or zone-index sources, IPv6 sources that cover
  IPv4-mapped addresses the IPv4 sources do not trust, `real_ip_header proxy_protocol`) the routes
  behind trusted proxies are refused with the error `nginx-real-ip-ip-controls` (exit 4). With
  `X-Forwarded-For` and `real_ip_recursive on`, NGINX and Ferrum pick different trusted addresses
  when every forwarded address is trusted, so a catch-all `set_real_ip_from` (`0.0.0.0/0`, `::/0`,
  or networks that together cover a whole address family) and allow/deny rules that split the
  trusted networks also refuse the route, `X-Forwarded-For` written in another letter case (which
  NGINX reads as an ordinary header) is not translated, and a per-IP `limit_req` behind a trusted
  range reports the error `nginx-real-ip-limit-req`. Ferrum reads only bare addresses in
  `X-Forwarded-For`, where NGINX also reads `address:port` and splits entries at spaces as well as
  commas, so a route behind `X-Forwarded-For` whose controls admit the trusted proxies or key on the
  client address reports the error `nginx-real-ip-forwarded-for`. With a named single-address
  `real_ip_header` (such as `X-Real-IP`), such a route now reports the error
  `nginx-real-ip-fallback` (it was a warning), because NGINX also reads an address list, a bracketed
  IPv6 address or an address with leading zeros in that header where Ferrum evaluates the proxy's
  address. In both cases the route and the active settings are kept and the conversion exits 4.
  Check that every trusted proxy writes the client address as one bare IP address (the whole value
  of a named header, or its own comma-separated `X-Forwarded-For` entry), then convert again with
  `--assert-nginx-trusted-proxies-write-bare-addresses`: those errors become one warning
  `nginx-real-ip-asserted` (the statement is not verified, must be spelled out in full, and is
  refused for other sources). A `real_ip_header` NGINX never reads (an empty name, or one NGINX
  drops from requests by default) migrates as socket-peer evaluation, as NGINX behaves. A
  control-plane profile writes `FERRUM_REAL_IP_HEADER` as an active setting (the control plane
  requires the same value as its data planes). server/location realip directives are always reported
  (`nginx-real-ip-scope`). Inputs that converted with exit 0 before may now get active global
  settings, which also decide whose `X-Forwarded-Proto` Ferrum believes, or exit 4. NGINX
  `allow`/`deny` entries written as IPv4-mapped IPv6 networks (`::ffff:a.b.c.d/96` or longer) are
  now translated as NGINX matches them: NGINX compares IPv4 clients only with IPv4 rules, whereas
  Ferrum's `ip_restriction` reads such an entry as its IPv4 network. A mapped `allow` entry is left
  out with a warning naming it (`nginx-access-rules`), a mapped `deny` entry is kept with a warning
  (stricter in Ferrum), and a wider IPv6 `deny` entry holding mapped addresses (such as `::/0`) in a
  block without IPv4 rules refuses the route (exit 4): state what IPv4 clients get with an IPv4 rule
  in that block. Where a mapped entry meant IPv4 clients, write it as an IPv4 network.

- **Envoy: migrated routes remove the request headers Envoy removes or overwrites.** Envoy's connection manager removes `route_config.internal_only_headers`, a client-supplied
  `x-forwarded-client-cert` (default `forward_client_cert_details: SANITIZE`), `x-envoy-internal` and the other
  `x-envoy-*` control headers from requests it does not consider internal, and overwrites
  `x-envoy-external-address` on edge listeners (`use_remote_address: true`). The converter did not reproduce this, and
  Ferrum forwards these headers unchanged. Every route of the connection manager now gets `request_transformer` rules that remove them
  (and set `x-envoy-external-address` to the client address on edge listeners) before the route's own header
  operations. Ferrum has no internal-request distinction, so internal callers lose `internal_only_headers` too
  (warning `envoy-internal-requests`). `forward_client_cert_details: APPEND_FORWARD` or `SANITIZE_SET` on a listener
  that verifies client certificates, where Envoy writes the verified certificate into the header,
  `forward_client_cert_matcher`, and unknown values now refuse the connection manager's routes
  (`envoy-forward-client-cert`, exit 4). Bootstrap `header_prefix` is honoured, and a route header that copies a
  sanitized header with `%REQ()%` is refused, since Ferrum would read the client's original value.

- **Kong: client-IP controls need a statement about `trusted_ips`.** Kong evaluates `ip-restriction`
  and `rate-limiting` with `limit_by: ip` against the client address resolved from `kong.conf`
  (`trusted_ips`, `real_ip_header`, `real_ip_recursive`), which the declarative input does not contain,
  but the converter migrated them as Ferrum controls that evaluate the connection's address, which differs
  when `trusted_ips` is not empty. They are now refused wherever they apply (error `kong-client-ip-unverified`, exit 4) unless
  `--assert-kong-trusted-ips-empty` states, after checking every Kong node, that `trusted_ips` is empty
  (Kong's default) and no other `set_real_ip_from` applies; they are then migrated as before, with the
  warning `kong-trusted-ips-asserted`. Upstream `hash_on: ip` reports `kong-client-ip-hash` without the
  statement. Kong inputs with these plugins that converted with exit 0 now exit 4 unless the statement is
  given. Operator statements (`--assert-kong-trusted-ips-empty`,
  `--assert-traefik-input-includes-effective-controls`) must be spelled out in full: an abbreviation is
  refused (exit 2).

- **Kong: `ip-restriction` entries written as IPv4-mapped IPv6 networks are translated as Kong matches
  them.** Kong compares IPv4 clients with IPv4 entries only, whereas Ferrum's `ip_restriction` reads a
  mapped entry (`::ffff:a.b.c.d/96` or longer) as its IPv4 network. A mapped `allow` entry is now left
  out with a warning (`kong-ip-restriction-mapped`); when every allow entry is mapped, the plugin denies
  every client, as Kong does for IPv4 clients. A mapped `deny` entry is kept with a warning (stricter in
  Ferrum). A wider IPv6 `deny` entry holding mapped addresses (such as `::/0`) in a plugin with no IPv4
  entry and no allow list refuses the routes it applies to (error `kong-ip-restriction-ipv6-deny`, exit
  4): state what IPv4 clients get with an IPv4 entry in that plugin.

- **Istio: `VirtualService.spec.exportTo` is honoured.** A VirtualService is visible to a gateway only when it is exported to the namespace the gateway pods run in; one
  exported only to its own namespace (`exportTo: ["."]`) or to other namespaces answered 404 at a shared ingress
  gateway, but was migrated as a live Ferrum proxy with exit 0 and no report entry. The gateway pods' namespace is not
  in the input, so the Gateway-bound routes of a VirtualService with a restricted `exportTo` are now refused (error
  `istio-virtualservice-export`, exit 4). `exportTo: ["~"]` is not migrated (warning) and a malformed `exportTo` is
  not migrated (error); an omitted, empty or `*` export is unchanged.

### Fixed

- Kong `key-auth`, `basic-auth` and `jwt` now report that the backend loses Kong's `X-Consumer-ID`
  (consumer UUID) and `X-Credential-Identifier` upstream headers (warning `kong-consumer-headers`);
  Ferrum Edge sends only `X-Consumer-Username` and `X-Consumer-Custom-Id`. The `acl` caveat
  `kong-acl-header` (Kong's `X-Consumer-Groups` header is not reproduced) now fires whenever
  `hide_groups_header` is not `true`, including Kong's default, and is a warning instead of info.
  Before, it fired only for an explicit `hide_groups_header: false`, and the other headers were not
  reported at all.

- Envoy, Istio: header operations run in Envoy's order: route, virtual host, route configuration (reversed by
  `most_specific_header_mutations_wins`), and each level removes headers before it writes any. Forwarding routes always
  got the reverse order of the levels, and an Istio header named in both `set` and `remove` was removed instead of set.
  Routes whose configuration sends several values of one header (written twice at one level, or appended after another
  write) are now refused, because Ferrum keeps one value per header. A response header that Envoy appends is reported
  (warning `envoy-response-append`), and an empty header value without `keep_empty_value` is ignored as in Envoy.

- Envoy, Istio, NGINX: request ids are generated. An Envoy listener with `use_remote_address: true` and an Istio gateway
  write a new `x-request-id` over the client's, while migrated routes passed the client's on. These routes now get
  Ferrum's `correlation_id` plugin, and `%REQ(x-request-id)%` copies the new id instead of refusing the route. Envoy
  listeners that only add a missing id are reported (info `envoy-request-id`). A header set to NGINX's `$request_id`
  kept the client's value for the same reason; its routes get the plugin too.

- Envoy, Istio: `%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%` is the address of the connection, but it was
  translated to Ferrum's client IP, which differs behind trusted proxies or with the PROXY protocol. It is now
  translated only when every listener of an Envoy input takes the address of the connection as the client's. Otherwise,
  and in every Istio input, the route is refused.

- Istio, Envoy: header values are translated the way Envoy evaluates them. In Istio's `headers.request` and
  `headers.response`, `%%` now becomes `%`, a request value `%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%` or
  `%REQ(name)%` becomes the Ferrum template, and other `%...%` operators refuse the route (request) or omit the
  header with the warning `istio-response-header` (response). Before, Ferrum sent the text of the operator. For both
  sources, a request value that copies a header Envoy removes or writes first now refuses the route, and a response
  header with an operator is always omitted, because Ferrum has no templates in response headers.
- Istio, Envoy, Traefik: `$(` in a response header value is no longer written as `$$(`, which Ferrum sent to clients.
- Traefik: double-quoted strings in a rule are decoded as Go strings, so `\x41`, `\u0041`, `\t`, `\n` and octal escapes
  name the character Traefik matched. Before, only the backslash was dropped. A rule with an invalid escape or a
  single-quoted string, which Traefik rejects, is refused. Backquoted strings stay raw.
- Ten or more `headers` middlewares on one Traefik router run in the order of the router. Ferrum runs instances of one
  plugin in the textual order of their ids, in which `...-10` came before `...-2`. **The tenth and later ids of the
  same base, for every source and resource type, now end in `-a10`, `-a11`, ...** (`-b100` from the hundredth). Names
  are unchanged.

- Istio: every forwarding route of a Gateway now removes the request headers an Istio ingress gateway removes or
  overwrites itself, as `--from envoy` already did for an equivalent connection manager. Each route gets
  `request_transformer` rules, ahead of the VirtualService's own header operations, that remove
  `x-forwarded-client-cert`, Envoy's `x-envoy-*` control headers, `x-envoy-attempt-count` and
  `x-envoy-peer-metadata(-id)`, and set `x-envoy-external-address` to the client address. Before, the converter
  emitted nothing for them, and Ferrum forwards such headers unchanged. **A server that verifies client
  certificates (`MUTUAL`, `OPTIONAL_MUTUAL`) now also reports the error `istio-forward-client-cert` (exit 4)**: Istio
  writes the verified certificate into `x-forwarded-client-cert`, which Ferrum cannot, so the backend no longer
  receives the client's identity. Move that check to Ferrum (for example `mtls_auth`), or confirm that no backend
  reads the header.

- Envoy fields the converter does not know are no longer left out without a report. Every field that may appear in a
  listener, filter chain, connection manager, route configuration, virtual host, route, match, route action or
  cluster is now listed. A field that is set and not listed refuses what it belongs to (error
  `envoy-unsupported-field`, exit 4), and a known field whose behaviour Ferrum does not reproduce is named in a
  warning (`envoy-fields-omitted`). Inputs with such fields can now exit 4 where they exited 0: check what the
  field does, then remove it from a copy of the input if nothing depends on it. Headers that
  `append_x_forwarded_port` and `include_request_attempt_count` overwrite are removed from client requests.

- Envoy and NGINX routes that do not pass WebSocket upgrades to the backend no longer do so after the conversion.
  Ferrum tunnels them on every HTTP route, so those routes now answer a WebSocket upgrade with 403 (info
  `websocket-upgrades-blocked`). Envoy routes with an enabled `websocket` entry in `upgrade_configs`, and NGINX
  locations that set both `Upgrade` and `Connection`, are unchanged.

- Kong: the order between overlapping routes is now checked for every route, not only for regex paths. Kong prefers the
  route that matches on more attributes (hosts, paths, methods), Ferrum the one with the more specific host, so a route
  for `*.example.com` + `/admin` could lose its requests to a route for `app.example.com` alone, which has other plugins
  and another service. **Two overlapping routes that Kong and Ferrum order differently are now refused** (`route-refused`,
  exit 4), and so are pairs whose order in Kong depends on its `router_flavor` or on creation time, unless both handle
  requests identically. Give the routes the same attributes (for example the same `hosts`) or merge them in a copy of the
  input, then convert again.

- A refused route now stays closed for every host and path it matched. **More overlapping routes are refused, or get a
  404 guard, in such conversions** (most of them already exited 4); the report says what happened to each route.
  - One host name Ferrum cannot represent (`app.*`, a name with an underscore, some Envoy `domains`) no longer discards
    the route's other hosts: they keep their 503 placeholder (and an Envoy virtual host its 404 closure), and the routes
    that could receive requests for that name are refused. Before, the route got no placeholder at all.
  - Refused routes that share a host and path are replaced by one placeholder with the widest match among them, whatever
    their order (`/admin/` and `/admin`). Named hosts merged with a route for any host get a regex placeholder of their
    own, so a longer path of a route for any host no longer comes before it.
  - A route for any host on a sibling path of a string prefix (`/api-docs` next to `/api` on a named host) no longer
    receives that host's requests. This also applies when both routes are migrated.
  - Traefik: a router whose rule is not translated (over 4096 characters, more than 32 alternatives, nested too deep or
    not readable) gets a placeholder for the hosts and path the rule can match, or for everything when they cannot be
    read, and the more specific routes within it are refused.
  - Envoy and Istio: when a virtual host lists `*` and names of its own, another virtual host's routes for a wildcard
    over one of those names are refused, because Ferrum would send them that name's requests.

- Kong, Traefik and NGINX: migrated routes treat request headers from the client as the source did in more cases.
  Existing conversions change their `request_transformer` rules, so convert again.
  - Ferrum Edge generates only `X-Forwarded-For`, `-Proto` and `-Host`; the converter assumed that it owns every
    forwarding header. Kong routes now set or remove `X-Forwarded-Port`, `-Path` and `-Prefix` (warning
    `kong-forwarded-headers`), and Traefik routes remove `X-Forwarded-Port`, `-Server`, `-Uri`, `-Method`, `-Prefix` and
    `-Tls-Client-Cert(-Info)` before the router's own header rules (warning `traefik-forwarded-headers`). Both send the
    prefix a route strips as `X-Forwarded-Prefix`, as Kong and Traefik do.
  - NGINX: `proxy_set_header X-Forwarded-Port`, `X-Forwarded-Prefix` and `Forwarded` are translated, including the empty
    value that removes the header; the first and the last were ignored, and the second refused the route. `$server_port`
    is translated where the route has one port.
  - NGINX drops request headers with an underscore in their name by default. Ferrum removes such a spelling only of the
    headers it generates and of headers that `proxy_set_header` or `grpc_set_header` names, and passes the others on. The
    new warning `nginx-underscore-headers` reports this. It is an info when every server sets `underscores_in_headers on`
    or `ignore_invalid_headers off`.
  - Header rules in Envoy and Istio inputs may set `X-Forwarded-Port`, `X-Forwarded-Prefix` and `Forwarded` too.

- Kong: a key-auth key with a `ttl` is no longer migrated with `--include-secrets`. Ferrum keys never expire, so the
  temporary key became a permanent one, and the report only warned. `kong-keyauth-ttl` is now an error (exit 4): issue
  a new key in Ferrum and remove it when it should expire. Keys without a `ttl`, or with Kong's "never expires" value
  `0`, are migrated as before. The count in `credentials-withheld` no longer includes expiring keys.

- NGINX, Envoy, Istio and Traefik: the TLS versions, cipher suites and key exchange groups of the source's HTTPS listeners
  are kept. A listener that accepted only TLS 1.3, or only some suites, was migrated to Ferrum's defaults, which accept TLS
  1.2; NGINX, Envoy and Istio conversions did not mention it. The profile now sets `FERRUM_TLS_MIN_VERSION`,
  `FERRUM_TLS_CIPHER_SUITES` or `FERRUM_TLS_KEY_EXCHANGE_GROUPS` when Ferrum's defaults accept more than the source did
  (warning `listener-tls-policy`). **They apply to the whole gateway, also to connections to backends.**
  - Listeners with different limits get the strictest combination and an error (exit 4).
  - Limits Ferrum cannot keep refuse the routes (`<source>-listener-tls`, exit 4), among them Envoy's `require_sni: true`,
    `signature_algorithms`, `compliance_policies` and TLS context fields the converter does not know. An NGINX cipher
    string that cannot be evaluated (`PROFILE=SYSTEM`) is an error and leaves the routes live.
  - Envoy clusters whose `tls_params` accept less than Ferrum's defaults are refused; they were ignored.
  - A source listener without TLS 1.3 is reported (warning `listener-tls-max-version`).

- Istio: a `ServiceEntry` the ingress gateway cannot see no longer shapes the migrated destination. The translator
  used the first `ServiceEntry` in input order whose `hosts` covered a destination host, without reading
  `spec.exportTo`, so an entry exported only to its own or other namespaces, or to none (`["~"]`), could supply the
  upstream targets, port, `subjectAltNames` and DestinationRule namespace, and turn off Kubernetes service discovery,
  for a host the Istio gateway resolved elsewhere. Istio only uses entries exported to the gateway pods' namespace,
  which is not in the input. **Routes to a host declared by an entry with a restricted or malformed `exportTo` are now
  refused** (error `istio-serviceentry-export`, exit 4; `*` or `~` combined with other entries is malformed, as Istio's
  validation rejects it); an entry exported to `["~"]` is ignored (warning); several entries declaring the same host
  refuse the routes (error `istio-serviceentry-ambiguous`), except that an exact host takes precedence over wildcard
  hosts. A destination port the selected entry does not declare now refuses the route instead of reaching the entry's
  endpoints on that port. A destination without weight in a split is left out of the route, as Istio does: its
  ServiceEntry, port, DestinationRule and TLS settings no longer refuse the route. Upgrading: inputs that converted
  with exit 0 may now exit 4. If the gateway pods run in a namespace a restricted entry is exported to, set its
  `exportTo` to `["*"]` in a copy of the input; otherwise remove the entry. For an ambiguity, keep the one entry the
  gateway uses.

- An NGINX `return` text response now carries the effective `default_type` as its media type,
  instead of always `text/plain`. A `location = /health { default_type application/json; return 200
  '{}'; }` used to answer as `text/plain`. The type is inherited from `http`/`server`, and an exact
  location ending in `.html`, `.gif` or `.jpg` gets NGINX's built-in type. An inline `types` block
  is read; with an included types file (`include mime.types`), which is not read, a response whose
  type depends on the URI's extension is reported (`nginx-return-content-type`).

- An Envoy route matching on an empty `grpc: {}` message is now refused like any other gRPC matcher. The
  empty message still restricts the route to gRPC requests in Envoy, but the converter read it as absent
  and migrated the route for every request, so ordinary HTTP requests reached the gRPC backend instead of
  the HTTP fallback route. Empty repeated matchers (`headers: []`) still add no condition.

- Istio destination hosts with exactly two labels (`httpbin.org`, `legacy.corp`) are no longer rewritten to
  `<host>.svc.cluster.local`. Istio expands only a host without a dot, so a ServiceEntry declaring such a
  host was never matched: its endpoints were dropped and the route pointed at a name that does not resolve
  (502), with exit 0. Such hosts are now taken as written, and a two-label host that no ServiceEntry
  declares gets warning `istio-destination-host` instead of being read as `<service>.<namespace>`. An IPv6
  destination address is no longer expanded either.

- Kong upstream targets with `failover: true` (Kong 3.12+) are no longer added to the regular pool.
  Kong sends them traffic only when every regular target is unhealthy, but the converter emitted them
  as ordinary targets, so the standby took its share of traffic while the primary was healthy. They
  are now left out with a warning (`kong-upstream-failover`), since Ferrum has no standby targets; an
  upstream with only failover targets refuses its routes.

- An NGINX `proxy_pass`/`grpc_pass` whose host spells an `upstream` block's name in a different case
  (`http://pool` for `upstream Pool`) now uses that upstream block, as NGINX does. Before, it became a
  direct proxy to a host named `pool` on port 80, losing every server in the pool, with no report.
  Two `upstream` blocks whose names differ only in case are now rejected, as NGINX rejects them.

- With `--kubernetes-service-discovery`, an Istio destination whose Service port is only UDP (or SCTP) is
  now refused whatever else applies. The protocol check ran only on the discovery path, so a Service that
  kept its DNS name (`internalTrafficPolicy: Local`, `publishNotReadyAddresses`, ExternalName, or a
  weighted split) migrated with an HTTP upstream to a port Istio never serves over HTTP.

- Request body-size limits now follow one rule for every source. A source ceiling that Ferrum
  enforces as a streaming limit is migrated at the same size with a warning: the source buffers the
  body and refuses an oversized chunked upload with 413 before the backend sees it, while Ferrum
  forwards an unknown-length body until it passes the limit and then cuts it off. A source control
  Ferrum cannot enforce at all is refused. `--strict` turns the warnings into exit 4.
  - Kong `request-size-limiting` and NGINX `client_max_body_size` were migrated without a word and
    now warn (`kong-request-size-streaming`, `nginx-body-size-streaming`). Kong
    `require_content_length: true`, which has no Ferrum equivalent and was silently dropped, now
    refuses the route.
  - **Traefik `buffering.maxRequestBodyBytes` and the Envoy `buffer` filter (`max_request_bytes`)
    were refused and are now migrated routes with a warning**
    (`traefik-buffering-request-streaming`, `envoy-buffer-streaming`), emitting
    `request_size_limiting` with the same `max_bytes`. Buffering settings Ferrum cannot represent
    still refuse: an Envoy `buffer` filter with any other field or an unreadable limit, a per-route
    `BufferPerRoute` override, `direct_response`/static `redirect` routes behind the filter or a
    fault abort with it, a `buffer` filter alongside `grpc_web`, a
    Traefik `maxRequestBodyBytes`/`maxResponseBodyBytes` that is not a plain integer (such as
    `"+2048"`, previously dropped), and the existing Traefik `buffering` refusals. A Kong limit
    above `u64::MAX` bytes, which Ferrum cannot load, is refused too.
  - The Kong, Traefik and Envoy warnings also say when the limit exceeds Ferrum's 10 MiB default
    `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES`, which still applies on top of a route limit.

- NGINX and Kong inputs that omit upstream timeouts or retries now get the source's defaults instead
  of Ferrum's. Before, a pool with one dead server answered about half its requests with 502, and a
  response taking 30-60 s ended in 504, with exit 0 and no caveat.
  - **NGINX.** An omitted `proxy_`/`grpc_` connect, read or send timeout is written as NGINX's 60s
    default.
  - **NGINX `proxy_next_upstream`/`grpc_next_upstream`** are now migrated instead of being ignored
    as cosmetic (or, for `grpc_next_upstream`, refused). A `proxy_pass` to an `upstream` block with
    more than one server gets a `retry` block:
    - connection failures are retried on another server, as with NGINX's default `error timeout`;
    - `max_retries` is the number of servers minus one, capped by `*_next_upstream_tries`;
    - `http_5xx`/`403`/`404`/`429` conditions become status retries for idempotent methods;
    - `off` emits no retry;
    - `non_idempotent`, `invalid_header` and `*_next_upstream_timeout` are reported as not
      reproduced (`nginx-next-upstream`).
    - Failures after the connection (a reset, a response-header timeout), which NGINX and Kong also
      pass to the next server, are reported once per conversion (`nginx-next-upstream-post-connect`,
      `kong-retries-post-connect`).
    - A Ferrum `retry` block makes Ferrum buffer the whole request first, so `grpc_pass` routes and
      routes with `proxy_request_buffering off`, which NGINX streams, get no retry and a warning.
    - A route whose effective `client_max_body_size` is `0` (unlimited) or above 256 MiB gets no
      default `retry` block, with a warning naming the route (`nginx-next-upstream-body-size`): the
      buffered body could never fit Ferrum's request buffer budget. An explicit
      `proxy_next_upstream`/`proxy_next_upstream_tries` still gets one.
  - **Request buffering.** Routes that get a `retry` block covering connection failures (every
    default one) are no longer streamed: Ferrum holds the whole request body in memory before the
    first attempt (a status-only `retry` does so only for the methods it retries). Before, a `proxy_pass` route to a
    multi-server `upstream` block, and a Kong route whose service omits `retries`, streamed its
    body; now the whole upload must arrive within the
    route's `backend_read_timeout_ms` (else 408), and buffered bodies share
    `FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES` (256 MiB by default, across all requests), so a single
    larger upload is always refused. NGINX and Kong spool large bodies to disk. This is reported
    once per conversion (`nginx-next-upstream-buffering`, `kong-retries-buffering`), counting only
    the routes that reach the output, and `nginx-body-size-streaming` no longer claims those routes
    stream their body.
  - **NGINX implicit passive health.** NGINX's implicit `max_fails=1 fail_timeout=10s` is reported as
    not reproduced (`nginx-passive-health-default`). It is a warning when a route to the group carries
    the default 60s connect timeout, since a server that drops connection attempts then costs every
    request sent to it up to 60s; otherwise it is info.
  - **Kong.** An omitted service `connect_timeout`, `read_timeout` or `write_timeout` is written as
    60000 ms, and an omitted `retries` as 5. `retries: 0` still emits no retry. Kong streams `grpc`/`grpcs`
    services and routes with `request_buffering: false`, so their retries are no longer emitted (they
    would make Ferrum buffer the request) and are reported instead (`kong-grpc-retries`,
    `kong-request-buffering-retries`).
  - **`--strict`.** Because every forwarding Kong route now carries timeouts, Kong conversions
    report the `timeout-approximate` warning like the other sources, so `--strict` exits 4 for them.

- A Traefik router with a negative `priority` no longer ranks by its rule length. Traefik keeps an
  explicit negative priority, so a `priority: -1` catch-all loses to every other router. The
  converter replaced it with the rule length and deleted a higher-priority exact route as
  `route-shadowed`, sending its requests to the catch-all's backend. Only an omitted or zero priority
  now falls back to the rule length.

- Envoy `retry_policy` settings that Ferrum's retry config cannot carry now each raise an
  `envoy-retry` warning instead of disappearing: `per_try_timeout` and `per_try_idle_timeout`
  (with the parsed millisecond value), `retry_back_off` (Ferrum keeps its fixed 100 ms delay), and
  any other set field such as `retry_host_predicate` or `retriable_request_headers`. A retry count
  above Ferrum's maximum of 100 is now reported when it is capped, for Envoy and Istio alike
  (`envoy-retry`, `istio-retry`). A route's own `retry_policy` now replaces the virtual host's even
  when it is empty, and a policy without `retry_on` no longer becomes a connect-failure retry, since
  Envoy retries nothing for it.

- Upstreams whose Ferrum algorithm ignores target weights (`random`, `least_connections`,
  `least_latency`) but whose targets have unequal weights are now reported
  (warning `upstream-weights-ignored`). An NGINX `random` or `least_conn` upstream with `weight=9`
  and `weight=1` previously converted with no report, although Ferrum splits its traffic without
  regard to the weights. Applies to every source, except where the source's own selection ignores
  weights as well (Envoy and Istio `RANDOM`).
- Kong consistent-hashing upstreams with a `hash_fallback` other than `none` or `ip` (for example
  a fallback header) are now reported (warning `kong-hash-fallback`). Ferrum hashes on one key and
  uses the client IP when the primary header or cookie is missing, so requests without it can be
  balanced differently than in Kong. Before, the fallback was dropped without a caveat.

- Envoy and Istio routes with a weighted split no longer share another route's weighted pool when an
  unnamed route's generated name (`<virtual host>-route-1`, `<VirtualService>-http-1`) equals another
  route's explicit name. The second pool overwrote the first, so the first route silently sent all of its
  traffic to the second route's backends. Weighted pools are now keyed by their content (targets, TLS
  and policy), so routes with identical splits share one upstream and different splits never collide.

- Upstream target weights above Ferrum's 65535 limit are no longer clipped one by one, which
  flattened a 900000/100000 split to 65535/65535 (50/50, plain round robin) without a report.
  The whole upstream is now divided by its common divisor when that is exact (900000/100000 becomes
  9/1, info `upstream-weights-reduced`), and otherwise scaled proportionally with a warning
  (`upstream-weights-scaled`). Applies to every source.
- Traefik `h2c://` load-balancer servers are now reported (error `traefik-h2c-backend`, exit 4; the
  route is still emitted, because native gRPC to such a backend works unchanged). They
  became plain `http` targets with no caveat, but Ferrum uses HTTP/2 prior knowledge to a plaintext
  backend only for native gRPC requests. Every other request goes over HTTP/1.1, which an
  HTTP/2-only backend answers with an error, so Ferrum returns 502.

- Envoy endpoints marked `health_status: UNHEALTHY`, `TIMEOUT`, `DRAINING` or `DEGRADED` are no longer
  migrated as live targets. Envoy sends them no traffic while the healthy endpoints carry the load, but
  the converter ignored the field, so a drained host received an equal share of requests. They are now
  left out (info `envoy-endpoint-health`). The route is refused where Envoy would send part of the load
  elsewhere (DEGRADED fallback, failover priorities, panic routing below `healthy_panic_threshold`, a
  runtime-overridable threshold) or no endpoint is eligible, for an unreadable status, and for a
  `STRICT_DNS` priority mixing healthy and unhealthy names. A priority-0 tier that is all healthy but has
  `overprovisioning_factor` below 100 now also refuses, since Envoy spills part of its load to the
  failover tier.

- Traefik `weighted` services no longer drop children that omit `weight`. Traefik gives such a
  child weight 1, but the converter treated it as 0 and silently left it out of the merged upstream
  (a 3 + omitted split became 100/0). An explicit `weight: 0` still excludes the child, and a weight
  that is not a non-negative integer now refuses the route instead of being treated as 0.

- Envoy locality weights under `common_lb_config.locality_weighted_lb_config` are now migrated. Envoy
  splits traffic by locality `load_balancing_weight` first and by host weight inside the locality, but the
  converter read only host weights, so two single-host localities weighted 9 and 1 ran 50/50 instead of
  90/10. Each target's weight now carries both shares, with hosts grouped by locality identity as Envoy
  does. A locality without a weight gets no load while another has one, as in Envoy; a zero or unreadable
  locality weight and endpoint `health_status` in such a cluster refuse the route.

- An NGINX `proxy_pass` to an `upstream` block that sends NGINX's default `Host` (no
  `proxy_set_header Host`, or `Host $proxy_host`) is now reported (warning `nginx-upstream-host`).
  NGINX sends the upstream block's name, while Ferrum sends the selected target's address and port,
  so backends that rely on `Host` see a different value. Before, only an explicit custom `Host` was
  reported, although the default has the same effect.

## [1.1.0] - 2026-12-07

Targets **Ferrum Edge `v1.1.0`** (`2835498fa6b0f270ea3e1110553fed55e2fc3c0c`), replacing
`v1.0.1`. Use this release's output with Ferrum Edge `v1.1.0`.

### Security

- Kong services with `enabled: false` are no longer migrated as live forwarding routes. Their
  routes are omitted before precedence analysis with a value-free warning
  (`kong-service-disabled`) and counted under `skipped_source_routes`, matching Kong's behavior
  of treating disabled services' routes as non-existent. Non-boolean `enabled` values fail closed
  (`kong-service-enabled-invalid`), as do top-level routes with unresolved service references
  (`kong-route-service-unresolved`), remaining regex routes alongside omitted disabled routes
  (`kong-disabled-service-regex`), and mixed disabled `expression` routes
  (`kong-router-flavor-mixed`).
- **Listener settings could be overridden by the container environment.** Ferrum Edge reads
  `ferrum.conf` only for settings the environment does not set, and the official image sets
  `FERRUM_MODE=database`, `FERRUM_PROXY_HTTP_PORT=8000` and `FERRUM_PROXY_HTTPS_PORT=8443`. Run in
  file mode with the generated `ferrum.conf` alone, as the README and next steps showed, that image
  reopened the plaintext listener of an HTTPS-only (including mTLS) profile. The report now explains
  the precedence (`settings-env-precedence`: a warning when the profile disables the plaintext
  listener, info when it disables HTTPS; for `--run-mode cp`, what every data plane must set), and
  the next steps and README run Ferrum with `--mode file`, `--env-file ferrum.env` and the output
  owner's UID. Control-plane output now tells operators to generate the data planes' settings by
  repeating the conversion with the same options in `--run-mode dp` (listeners, frontend TLS, client CA), and the README says to deploy the files of
  one successful run together.
- **More credential-like header and query names are recognized.** Static values for names such as
  `X-Auth-Key`, `X-Upstream-Signature`, `X-UpstreamSignature`, `*-Sig`, `X-Upstream-Key`,
  `X-AccessKeyId`, `X-ClientAuth`, `X-Key2` and the `key=`/`sig=`/`user[key]=` query parameters
  were copied into the resources file without `--include-secrets`. The name test now matches
  unambiguous credential stems (`signature`, `passphrase`, `passcode`, `hmac`, `bearer`, `csrf`,
  `xsrf`, in addition to the existing words) anywhere, and tokenizes names across non-alphanumeric
  separators and camelCase boundaries (with trailing digits stripped) against explicit credential
  tokens (`auth`, `authn`, `authz`, `authentication`, `authorize`, `authenticate`, `key`/`keys`/
  `*key`, `sig`, `pwd`, `pass`, `jwt`, `cred`/`creds`, ...) while exempting standard challenge
  headers (`WWW-Authenticate`, `Proxy-Authenticate`) and leaving ordinary names (`X-Author`,
  `X-Authority`, `?author=`) unaffected. Static request header and query rules refuse the route,
  and a credential-like static response header rule is omitted with a warning while the route still
  migrates, across every source (Kong, NGINX, Traefik, Envoy and Istio). Runtime header references
  (NGINX `$http_<name>` and Envoy `%REQ(...)%`) now share a guard aligned with Ferrum Edge's
  `$(header.<name>)` template rules (unchanged in v1.1.0): non-credential key names such as
  `$http_idempotency_key` and `%REQ(Idempotency-Key)%` still migrate, while credential-bearing
  sources Edge rejects on load
  (such as `$http_x_hub_signature_256`, `$http_x_upstream_jwt`, `$http_x_client_pwd` and
  `$http_x_bearer`) are refused instead of emitting an invalid template.
- **Kong `regex_priority` and regex-vs-regex overlap enforcement (`GHSA-758v-c4f9-2hhx`).** Reads
  and validates `regex_priority`, reorders regex routes by Kong traditional-router precedence
  (`match_weight`, plain-host-only, `regex_priority` descending) where Ferrum's config-order regex
  matching can preserve it, and fails closed on ambiguous equal-precedence, conflicting
  host-tier/wildcard specificity, or non-covering method overlaps between regex routes.
- **Kong `request-termination`/`redirect` vs access-control ordering (`GHSA-pvhw-w355-wmrc`).**
  Evaluates effective global, service, and route control plugins together (preserving
  higher-priority global `redirect` over scoped `request-termination`) and fails closed whenever
  Kong's control-before-response order cannot be preserved by Ferrum's priority-125
  `request_termination`.
- **Traefik cross-protocol and `entryPoints` precedence isolation (`GHSA-j6g9-4v6g-g939`).**
  Evaluates router precedence per source protocol (TLS vs plaintext) and `entryPoints`, deleting a
  route as shadowed only when higher-priority coverage holds across every frontend it serves.
- **Traefik `passTLSClientCert` fail-closed refusal (`GHSA-xqm6-qfqr-w56c`).** Refuses routes
  using `passTLSClientCert` instead of omitting it with a warning, since Ferrum does not strip and
  repopulate incoming `X-Forwarded-Tls-Client-Cert*` headers from verified client certificates.
- **Istio `DestinationRule` lookup precedence and `exportTo` visibility (`GHSA-5q4p-62jq-x2rm`).**
  Reproduces Istio's gateway-namespace → service-namespace → mesh-root lookup with `exportTo`
  visibility filtering, longest-suffix wildcard specificity, and `workloadSelector` specificity
  ranking; fails closed on malformed `exportTo`, matching unsupported wildcards, ambiguous ties,
  non-disjoint `workloadSelector`s, or candidate gateway pod-namespace ambiguity.
- **Envoy `listener_filters` allowlist and legacy `per_filter_config` refusal
  (`GHSA-j928-ggr3-52fc`).** Allows only verified read-only inspectors (`tls_inspector`,
  `http_inspector`) alongside `proxy_protocol` and `original_dst`, fails closed on unknown listener
  filters, `filter_disabled` predicates, and `config_discovery` (ECDS), and refuses legacy
  `per_filter_config` maps.

### Added

- **`ferrum.env`**: `convert` also writes the profile's settings as an env file for
  `docker run --env-file`, Compose `env_file` and Kubernetes `envFrom`, with exactly the active
  settings of `ferrum.conf`. A value that these loaders do not all read literally (whitespace,
  quotes, `$`, `\`, `#`, backticks), or a line over 4096 bytes, cannot be written to an env file and
  rejects the input (exit 3).

### Changed

- **Ferrum Edge `v1.1.0` is the target release.** `FERRUM_EDGE_REFERENCE_COMMIT` (printed by
  `ferrum-migrate --version` and recorded as `ferrum_edge_reference_commit` in both reports), the
  CI schema checks and pinned release binary, the runtime acceptance harness's expected
  `ferrum-edge version` (`1.1.0`), and the `docker.io/ferrumedge/ferrum-edge:v1.1.0` image named
  in the next steps and the README now point at Ferrum Edge `v1.1.0`. Config structs, plugin
  validators and the settings inventory the mappings rely on are unchanged from `v1.0.1`; the
  forwarded-path join below is the one behavior change that affects converted output.
- **Forwarded path composition follows Ferrum Edge `v1.1.0`.** Edge now joins `backend_path` and
  the forwarded path with exactly one `/` (`/v1/` + `/x` is `/v1/x`; `v1.0.1` forwarded `/v1//x`).
  - NGINX `proxy_pass`, Envoy `prefix_rewrite` and Istio `rewrite.uri` values ending in `/` on a
    prefix that does not end in `/` (for example `location /dbl { proxy_pass http://b/deep/; }`)
    keep both slashes in the source (`/deep//x`) but one in Ferrum (`/deep/x`). This can no
    longer be reproduced and is now reported as a warning (`nginx-slash-mismatch`,
    `envoy-rewrite-slash`, `istio-rewrite-slash`); the bare prefix still forwards the URI as
    before.
  - Where the whole request path follows the value (an Envoy `prefix_rewrite` on an empty
    `prefix: ""`, or a Traefik `addPrefix` without `stripPrefix`), a value ending in `/` is
    emitted with one more `/` (`backend_path: /v1//`), so Ferrum keeps forwarding `/v1//x`
    exactly as the source does.
  - A Traefik `stripPrefix` followed by an `addPrefix` ending in `/` (`/v1//x` in Traefik) is
    now reported as `traefik-path-composition`.
  - Re-run the conversion for Ferrum Edge `v1.1.0` rather than reusing output generated for
    `v1.0.1`.
- Ferrum Edge `v1.1.0` refuses, with `401`, a request that repeats a configured query credential
  name (for example a `key_auth` `query:<name>` location migrated from Kong `key-auth` with
  `key_in_query`); converted routes inherit that stricter behavior.

### Fixed

- **Trailing-slash prefix routes (`/api/`)** no longer emit an unconditional bare-path `404` with
  exit `0` when another source route or NGINX's automatic redirect would have served `/api`:
  - NGINX prefix locations ending in `/` with `proxy_pass`/`grpc_pass` (and no explicit
    bare-path location in the same server) now emit an exact `301` redirect (`Location: /api/`)
    with warning `nginx-bare-path-redirect`.
  - Other trailing-slash prefixes keep the fail-closed exact `404` guard, but now report error
    `trailing-slash-bare-path` (exit `4`) naming the shadowed source route whenever any other
    source route could match the bare path; informational `trailing-slash-prefix` (exit `0`) is
    emitted only when no other source route could match it.
- **Envoy `UInt32Value` wrapper parsing (`#20`)**: Parses protobuf `UInt32Value` wrappers
  consistently across weighted clusters, endpoints, `retry_policy.num_retries`, and `health_checks`
  thresholds.
- **Envoy and Istio local-response headers and Istio redirect query preservation (`#21`)**:
  Applies supported response-header mutations (`remove` before `add`, honoring
  `most_specific_header_mutations_wins`, `keep_empty_value`, and post-mutation
  `Content-Type: text/plain` fallback) onto `request_termination` while refusing unrepresentable
  operations or `raw_value` bytes; refuses Istio redirects without a fixed `?query` in `uri` where
  Envoy preserves incoming query strings dynamically.
- **Kong `plugin.protocols` HTTP-vs-stream subsystem filtering (`#22`)**: Skips stream-only plugins
  (`tcp`, `tls`, `udp`, `tls_passthrough`) on HTTP/HTTPS routes (`kong-plugin-stream-only`) and
  fails closed on malformed or unrecognized `protocols` lists.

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
