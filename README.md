<p align="center">
  <img src="https://raw.githubusercontent.com/ferrum-edge/ferrum-migration/main/docs/ferrum_migration.png" alt="Ferrum Migration" width="400" />
</p>

<h1 align="center">Ferrum Migration</h1>

<p align="center"><b>Translate your config. Move to the Edge.</b></p>

<p align="center">
  <a href="#status"><img src="https://img.shields.io/badge/status-stable%20%281.x%29-brightgreen" alt="Status: stable (1.x)" /></a>
  <a href="https://github.com/ferrum-edge/ferrum-migration/actions/workflows/ci.yml"><img src="https://github.com/ferrum-edge/ferrum-migration/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="https://github.com/ferrum-edge/ferrum-migration/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20Noncommercial-blue" alt="License" /></a>
  <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue?logo=python&logoColor=white" alt="Python 3.11, 3.12, 3.13" />
  <img src="https://img.shields.io/badge/migrates%20from-Kong%20%7C%20NGINX%20%7C%20Traefik%20%7C%20Envoy%20%7C%20Istio%20%7C%20Tyk-orange" alt="Migrates from Kong, NGINX, Traefik, Envoy, Istio, Tyk" />
  <a href="https://github.com/ferrum-edge/ferrum-edge/releases/tag/v1.6.0"><img src="https://img.shields.io/badge/Ferrum%20Edge-v1.6.0-brightgreen" alt="Mappings verified against Ferrum Edge v1.6.0" /></a>
</p>

Offline, best-effort, **fail-closed** migration of existing gateway, reverse-proxy and
service-mesh configuration into [Ferrum Edge](https://github.com/ferrum-edge/ferrum-edge)
declarative config, so you can try Ferrum without rewriting every route by hand. The output is
a starting point for review, not a guaranteed equivalent of the source: whatever the tool
cannot reproduce is refused or reported.

| Source | Input accepted |
|---|---|
| Kong Gateway | DB-less `kong.yml` or a decK dump (`deck gateway dump`), YAML or JSON. Both share one schema, so `--from kong` handles either; no extra flag is needed, and the report states which flavor was detected. The tool never talks to a Kong database or Admin API. `kong.conf` is not read, so `ip-restriction` and `rate-limiting` by IP are refused unless you pass `--assert-kong-trusted-ips-empty` (see Options). |
| NGINX OSS | One `nginx.conf`-syntax file with an `http {}` block (or bare `server {}` blocks). Includes are never followed: each is an error in the report, except where the file cannot hold anything to migrate (`mime.types`, the module directory, an include inside an `events`, `types`, `map`, `geo` or `split_clients` block) and Debian's `proxy_params`, which is a warning. |
| Traefik OSS | Dynamic configuration for the file provider (`http` section), YAML, TOML or JSON. The static configuration (entryPoints) and other providers are not read, so forwarding routes are refused unless you pass `--assert-traefik-input-includes-effective-controls` (see Options). |
| Envoy | v3 static bootstrap (`static_resources`) with HTTP connection managers and inline `route_config`. |
| Istio | Networking CRDs (`Gateway`, `VirtualService`, `DestinationRule`, `ServiceEntry`) as multi-document YAML or a `kind: List`. This is an **ingress projection**: only Gateway-bound routes become Ferrum edge proxies. Mesh routing, sidecars and workload mTLS are reported, not migrated. |
| Tyk Gateway | Since `ferrum-migration` 1.5.0. API definitions, classic or Tyk OAS, together with `tyk.conf` and the policies in one JSON or YAML file (see [Use](#use)). `tyk.conf` decides how paths match; without it, APIs with endpoint settings are refused. API keys and users are in Redis and never part of the input. APIs with IP lists are refused unless you pass `--assert-tyk-clients-connect-directly` (see Options). |

It writes, into a private output directory:

* `resources.yaml`: Ferrum file-mode resources (proxies, upstreams, consumers, plugin_configs)
  with a `resource_counts` truncation seal.
* `ferrum.conf`: `KEY=value` settings for the run mode you pick (`file`, `database`, `cp`, `dp`).
  It contains no secrets. Values from the source (certificate, key and client CA paths, bind
  address) must be readable back unchanged by Ferrum's parser and must also fit `ferrum.env`
  (below); a value that does not (line breaks, other non-printable characters, or anything the env
  file cannot carry) rejects the input (exit 3) before anything is written.
* `ferrum.env`: the same settings as environment variables (`KEY=value`, no quoting), for
  `docker run --env-file`, Compose `env_file` and Kubernetes `envFrom`. **Ferrum Edge reads `ferrum.conf` only for
  settings the environment does not set**, and the official Ferrum Edge image sets
  `FERRUM_MODE=database` and `FERRUM_LOG_LEVEL=warn` in its environment. Images before `v1.2.0`, and
  many Compose and Kubernetes definitions, also set `FERRUM_PROXY_HTTP_PORT` or
  `FERRUM_PROXY_HTTPS_PORT`. Run with `ferrum.conf` alone, even with the mode selected on the command
  line (`--mode file`), such an environment reopens a listener the profile disables, for example
  serving HTTPS-only (including mTLS) routes over plaintext without a client certificate. Apply
  `ferrum.env` to the Ferrum process (see [Run the output](#run-the-output)). Env files have no
  portable quoting or escaping (Compose's default parser interpolates `$`, handles `\`, strips
  quotes and drops ` #` comments; Docker and Kubernetes keep every character), so a value containing
  whitespace, a quote, `$`, `\`, `#` or a backtick, or a line over 4096 bytes, cannot be written and
  rejects the input (exit 3). The line limit is this tool's own, not a limit of Docker, Compose or
  Kubernetes: `kubectl create configmap --from-env-file` can silently drop a line that is too long for it together with everything after it,
  at a length that depends on its version, so the tool stays far below that.
* `migration-report.md` and `migration-report.json`: every caveat, refusal and safe omission,
  plus next steps. These never contain credential values.

Mappings were verified against Ferrum Edge `v1.6.0` at
`2c97e5870c91b6bef1e553496b6722a6fdb5f832` (config structs, plugin validators, and the settings
inventory). See [docs/mappings.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/docs/mappings.md).

## Install

Python 3.11+ and PyYAML. See [Status](#status) and
[docs/compatibility.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/docs/compatibility.md)
for the `1.x` compatibility contract.

From a release tag (`vX.Y.Z`; see the
[releases](https://github.com/ferrum-edge/ferrum-migration/releases) and the
[changelog](https://github.com/ferrum-edge/ferrum-migration/blob/main/CHANGELOG.md)):

```bash
python -m pip install "ferrum-migration @ git+https://github.com/ferrum-edge/ferrum-migration@vX.Y.Z"
ferrum-migrate --version
```

Each GitHub release also carries the wheel, the sdist, a `SHA256SUMS` file and GitHub build
provenance attestations. To install a downloaded wheel only if both checks pass (on macOS,
use `shasum -a 256 -c -` in place of `sha256sum --strict -c -`):

```bash
wheel=ferrum_migration-X.Y.Z-py3-none-any.whl
grep -F "  $wheel" SHA256SUMS | sha256sum --strict -c - &&
  gh attestation verify "$wheel" -R ferrum-edge/ferrum-migration &&
  python -m pip install "$wheel"
```

From a checkout of this repository:

```bash
python -m pip install .            # or: python -m pip install -e .
```

From PyPI (publishing is configured for releases from `v1.0.1` onward via GitHub Actions
Trusted Publishing; `v1.0.0` is GitHub-only—see
[docs/releasing.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/docs/releasing.md)).
Once a release is listed on
[pypi.org/project/ferrum-migration](https://pypi.org/project/ferrum-migration/), install it with:

```bash
python -m pip install ferrum-migration        # or: python -m pip install ferrum-migration==X.Y.Z
```

With [Homebrew](https://github.com/ferrum-edge/homebrew-tap) on macOS (Apple Silicon and Intel) or Linux (x86_64 and
ARM64), which installs the PyPI sdist into a private Python 3.13 virtualenv:

```bash
brew install ferrum-edge/tap/ferrum-migration
ferrum-migrate --version
```

Use the fully qualified name the first time; it trusts just that formula. On Intel
Macs, Homebrew builds its Python first, which adds roughly 20 minutes to the first
install. The tap pins an exact release (`brew info ferrum-edge/tap/ferrum-migration`
shows it) and verifies it against a SHA-256 digest; that is not Apple notarization.
Installing through Homebrew does not change the
terms: PolyForm Noncommercial 1.0.0, with commercial use under a separate commercial
license (see [License](#license)).

## Use

List the sources, and see what a conversion would report without writing anything:

```bash
ferrum-migrate platforms
ferrum-migrate check kong.yaml --from kong
ferrum-migrate check - --from traefik --input-format toml --json < dynamic.toml
```

Standard input has no file name to recognize, so name the format of TOML input (without `--input-format`, `-` is read as
JSON if it is a JSON object or array, otherwise as YAML).

Convert with the command for your source. These are alternatives, each with its own new output directory:

```bash
# Kong; --assert-kong-trusted-ips-empty only if trusted_ips is empty (see Options)
ferrum-migrate convert kong.yaml --from kong --out ./ferrum-kong --assert-kong-trusted-ips-empty

# NGINX
ferrum-migrate convert nginx.conf --from nginx --out ./ferrum-nginx --tls-only

# Traefik; the statement only after the checklist under Options
ferrum-migrate convert dynamic.yml --from traefik --out ./ferrum-traefik --run-mode database \
    --assert-traefik-input-includes-effective-controls

# Envoy
ferrum-migrate convert envoy.yaml --from envoy --out ./ferrum-envoy

# Istio
ferrum-migrate convert istio.yaml --from istio --out ./ferrum-istio

# Tyk (ferrum-migration 1.5.0 or newer); first put tyk.conf, the policies and the API definitions
# into one file that only you can read
(umask 077; jq -s '{tyk_conf: .[0], policies: .[1], apis: .[2:]}' tyk.conf policies/policies.json apps/*.json > tyk.json)
ferrum-migrate convert tyk.json --from tyk --out ./ferrum-tyk
```

The Tyk example assumes a gateway that reads files. With a Dashboard, export the definitions from the gateway (`GET /tyk/apis`
and `GET /tyk/apis/oas`) and the policies (`GET /tyk/policies`), and build the same three keys. `tyk.json` contains the secrets
of `tyk.conf`: keep it private and delete it after the conversion. The tool copies none of them.

A conversion that fails leaves the files of an earlier run in place, so validate only what the conversion you just ran
wrote:

```bash
out=./ferrum-out        # a directory that does not exist yet
ferrum-migrate convert envoy.yaml --from envoy --out "$out"
code=$?
```

The report's next steps list what the output needs first. Put the certificate, key and CA files that it names in place.
For Basic authentication, set `FERRUM_BASIC_AUTH_HMAC_SECRET` to a unique random secret of at least 32 bytes, or
`FERRUM_BASIC_AUTH_HMAC_SECRET_FILE` to the path of a UTF-8 file that holds it (whitespace at the end does not count).
Then, with a `ferrum-edge` binary:

```bash
case $code in
  0|4) (cd "$out" && ferrum-edge validate --mode file --settings ferrum.conf --spec resources.yaml) ;;
  *)   echo "conversion failed with exit code $code; do not use $out" >&2 ;;
esac
```

Exit code 4 means that the output needs review: read `migration-report.md` and resolve its errors before you deploy,
even when validation passes. The sections below call the output directory `ferrum-out`.

### Run the output

Environment variables take precedence over `ferrum.conf`. On a host, run Ferrum in a shell where no
`FERRUM_*` variable is set except secrets (for example `FERRUM_BASIC_AUTH_HMAC_SECRET` or
`FERRUM_BASIC_AUTH_HMAC_SECRET_FILE`; Ferrum reads `*_FILE` variables only from the environment):

```bash
cd ferrum-out && ferrum-edge run --mode file --settings ferrum.conf --spec resources.yaml
```

In a container, apply `ferrum.env` so its values replace the image's built-in `FERRUM_MODE` and
`FERRUM_LOG_LEVEL` environment (the log level becomes `info`, the image sets `warn`).
The output directory and files are private to you (modes 0700 and
0600) and the image runs as UID 65532 by default, so run the container as your user. This assumes
the container sees the files with their host owner, as with rootful Docker and an unmapped bind
mount; with rootless Docker or `userns-remap`, IDs are translated, so make the mounted files
privately readable by the user the container actually runs as:

```bash
docker run --user "$(id -u):$(id -g)" --env-file ferrum-out/ferrum.env \
    -v "$PWD/ferrum-out":/cfg:ro docker.io/ferrumedge/ferrum-edge:v1.6.0 \
    run --mode file --settings /cfg/ferrum.conf --spec /cfg/resources.yaml
```

Also mount the certificate files at the paths the profile names (readable by that user), pass secret
variables with `-e` and mount the files that `*_FILE` variables name, and publish the ports the profile sets. With
Compose, list the file under `env_file` and set `user:` the same way.

Nothing else may set the variables `ferrum.env` sets. Remove or reconcile Compose `environment:`
entries (they win over `env_file`), Kubernetes `env` entries and later `envFrom` sources (they win
over earlier ones), and Ferrum's `FERRUM_*_SOURCE` aliases, which win over the `*_PATH` settings the
profile writes (for example `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_SOURCE` over
`FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH`). When you change an active setting later (database
type, gRPC bind address, certificate or CA paths), change it in `ferrum.env` as well as
`ferrum.conf`: the environment wins.

In Kubernetes, create a ConfigMap from it (`kubectl create configmap ferrum-settings
--from-env-file=ferrum.env`) and reference it with `envFrom`; do not also set the same variables in
`env`. When the profile disables a listener, the report says so (`settings-env-precedence`: a
warning when the plaintext listener is disabled, info when HTTPS is).

With `--run-mode cp`, `ferrum.env` configures the control plane only: it carries no listener,
frontend TLS or client CA setting. Repeat the conversion with the same input and options (for example
`--tls-only`), changing only `--run-mode cp` to `--run-mode dp` and writing to a fresh directory, and
apply that run's `ferrum.env` to every data plane before it serves the imported resources. When the migrated
routes were served on one protocol only, the report and next steps also name the listener variable
every data plane must set (`FERRUM_PROXY_HTTP_PORT=0` for HTTPS-only, `FERRUM_PROXY_HTTPS_PORT=0` for
plaintext-only).

Deploy the files of one successful run together. Files are replaced one by one, so a failed
`--force` run can leave new files next to old ones, and an old `ferrum.env` would override a new
`ferrum.conf`. Convert into a fresh directory, deploy its resources, `ferrum.conf` and `ferrum.env`
together, and recreate the container or Pods when the env file changes (environment variables are
read at start).

Options:

| Option | Meaning |
|---|---|
| `--run-mode file\|database\|cp\|dp` | Which Ferrum operating mode `ferrum.conf` targets (default `file`). For database/cp, validate in file mode, then import through Ferrum's documented Admin API. This tool does no network I/O. |
| `--tls-only` | Disable Ferrum's plaintext listener so routes that were HTTPS-only in the source can be migrated. This is chosen automatically when every migrated route requires HTTPS. Routes the source served over plaintext only are then refused (`frontend-protocol-scope`), because Ferrum would serve them on its HTTPS listener. |
| `--assert-traefik-input-includes-effective-controls` | Traefik only (refused with exit 2 for other sources). Your scoped statement, made after you verified the Traefik deployment, that the input includes every effective routing, TLS and access control that applies within the converted scope (static, dynamic or from another provider), or that no additional control applies. Checklist, for every converted router: **static entryPoints** (file, CLI flags or environment) used by it (named in `entryPoints`, or the default entryPoints of routers that name none) add no TLS (`http.tls`), middlewares (`http.middlewares`), redirections (`http.redirections`), forwarded-header or PROXY protocol trust (`forwardedHeaders`, `proxyProtocol`) or bind restriction (`address`), and routers naming no entryPoints share the entryPoint the other routers of their protocol use; **omitted TLS options**: no TLS options from another provider or file apply, in particular no `default` TLS options outside the input (Traefik applies them to TLS routers that name none and to connections whose SNI no router claims); **SNI option conflicts**: no router outside the input maps the same host names to other TLS options; **competing routers**: no router of another provider or file matches the same hosts and paths on those entryPoints; and no middleware, service or `serversTransport` outside the input applies. The tool cannot check any of this; it is your representation, not a validation. Without it, every Traefik route that would forward traffic is refused (`traefik-controls-unverified`). With it, the report carries a `traefik-controls-asserted` warning, and everything the input states still applies or refuses, whatever you state: router `tls` (HTTPS-only), the one global handshake policy (HTTPS routes are translated only under the `default` TLS options, reached by naming no options, an empty reference or exactly `default`; any other TLS options definition or reference, including a provider-qualified `default@file`, refuses every HTTPS route, `traefik-tls-options-scope`), `default` `clientAuth` and `sniStrict` (enabled `sniStrict` refuses every HTTPS route, `traefik-sni-strict`), unresolved references (other providers, undefined names), middlewares, and explicit `entryPoints` lists (routers that leave out the entryPoint the other routers of their protocol share are refused, `traefik-entrypoint-scope`). An input that itself contains a static `entryPoints` section stays refused (`traefik-entrypoints-in-input`), and an input with a typed field spelled other than canonically is rejected outright (exit 3; see Safety model). |
| `--assert-kong-trusted-ips-empty` | Kong only (refused with exit 2 for other sources). Your statement, made after you checked every Kong node that served the configuration, that Kong resolved no client address from trusted proxies: `trusted_ips` is empty (Kong's default; `kong.conf` or `KONG_TRUSTED_IPS`) and no `set_real_ip_from` is injected through `nginx_http_*` / `nginx_proxy_*` directives or a custom NGINX template. Kong evaluates `ip-restriction`, `rate-limiting` with `limit_by: ip` and upstream `hash_on: ip` against the client address that NGINX's realip module resolves from those settings (`trusted_ips`, `real_ip_header`, `real_ip_recursive`), which the declarative input does not contain. Ferrum evaluates the connection's address unless `FERRUM_TRUSTED_PROXIES` is set, which matches Kong only when `trusted_ips` is empty. Without the statement, those two plugins are refused wherever they apply (`kong-client-ip-unverified`, exit 4; a global one refuses every route) and `hash_on: ip` is reported (`kong-client-ip-hash`). With it, they are migrated as before and the report carries a `kong-trusted-ips-asserted` warning. The tool cannot check this; it is your representation. With a non-empty `trusted_ips`, do not pass it: configure `FERRUM_TRUSTED_PROXIES` (and `FERRUM_REAL_IP_HEADER`) to match and recreate the refused plugins by hand. Like the Traefik statement, it must be spelled out in full; an abbreviation is refused (exit 2). |
| `--assert-nginx-trusted-proxies-write-bare-addresses` | NGINX only (refused with exit 2 for other sources). Your statement, made after you checked every proxy listed in `set_real_ip_from`, that each one writes the client address as one bare IP address on every request: in a named `real_ip_header` (such as `X-Real-IP`) the header holds that address alone (no list, no brackets around an IPv6 address, no leading zeros); in `X-Forwarded-For` the proxy appends it as its own comma-separated entry (no port, no brackets, no leading zeros). NGINX also reads those other forms and evaluates the client address in them, whereas Ferrum then evaluates the proxy's address. Without the statement, routes whose `allow`/`deny` rules admit the trusted proxies or whose controls key on the client address (a deny list, a per-IP `limit_req`) report an error (`nginx-real-ip-fallback` or `nginx-real-ip-forwarded-for`, exit 4) and are still migrated. With it they report one `nginx-real-ip-asserted` warning instead. The tool cannot check it; it lifts no other error. Like the other statements, it must be spelled out in full; an abbreviation is refused (exit 2). |
| `--assert-tyk-clients-connect-directly` | Tyk only (refused with exit 2 for other sources). Your statement, made after you checked the network in front of every Tyk gateway, that clients connect to Tyk directly, without a load balancer, CDN or proxy in between, and send no `X-Real-IP` or `X-Forwarded-For` header. Tyk checks `allowed_ips` and `blacklisted_ips` against the address in these headers, whoever sent them; Ferrum checks the connection's address. Behind a load balancer whose address is on the allow list, the copied list would let every client in. Without the statement, every API with an IP list is refused (`tyk-client-ip-unverified`). With it, the lists are migrated and the report carries a `tyk-client-ip-asserted` warning. The tool cannot check it. Behind a load balancer, do not pass it: set `FERRUM_TRUSTED_PROXIES` and recreate the lists by hand. Like the other statements, it must be spelled out in full; an abbreviation is refused (exit 2). |
| `--kubernetes-service-discovery` | Istio only (refused with exit 2 for other sources). Resolve destinations that are in-cluster Kubernetes Services (`<name>.<namespace>.svc.cluster.local`, without a ServiceEntry or with the `Service` in the input) through Ferrum's Kubernetes service discovery: Ferrum lists the Service's EndpointSlices and balances across ready pods, as Istio's gateway does, instead of sending to the Service DNS name (its cluster IP). Include the Kubernetes `Service` objects in the input: they map the destination's Service port to the EndpointSlice port name. Discovery is used only where Ferrum reproduces Istio's endpoint set exactly; a destination whose Service is missing, an ExternalName, node-local (`internalTrafficPolicy: Local`), publishes not-ready addresses, has invalid names, or whose port is ambiguous keeps its DNS name (`istio-k8s-sd-port`), except that an ExternalName or an undeclared port refuses the route when a ServiceEntry covers the host too; a non-TCP Service port refuses the route; a weighted split over several destinations keeps DNS names (`istio-k8s-sd-weighted`). A headless Service refuses the route instead of keeping its DNS name, unless it has a `selector` and a TCP port with the same or no `targetPort`. The order of Services and ServiceEntries, and the refusals that hold without this option too, are in [docs/mappings.md](docs/mappings.md#istio-networking-crds). HTTPS destinations keep verifying the Service name (`backend_tls_sni`), unless the DestinationRule sets `sni`. Ferrum must then run in the cluster with permission to list `discovery.k8s.io` EndpointSlices. It verifies the API server against the mounted service-account CA (`/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`), together with `FERRUM_TLS_CA_BUNDLE_PATH` when that is set, so discovery needs no other TLS setting (`FERRUM_TLS_NO_VERIFY` turns this verification off too). The report spells this out (`kubernetes-service-discovery`). |
| `--include-secrets` | Explicit opt-in to write migratable plaintext credentials (Kong key-auth keys) into the resources file. Kong JWT secrets are never written (see Safety model). Output files are always mode `0600`; on POSIX, the output directory must be owned by you with no group/world access or extended ACLs, and when plaintext credentials are emitted a `.gitignore` containing `*` is also written. |
| `--strict` | Treat warnings as "review required" (exit 4). |
| `--max-input-bytes N` | Input size cap (default 8 MiB). |
| `--resources-format yaml\|json` | Output format for the resources file. A resources file of the other format already in the output directory is refused (exit 5), even with `--force`, because Ferrum discovers `resources.yaml` before `resources.json`. Pass `--spec` explicitly when you run Ferrum. |
| `--force` | Replace existing output files (atomic rename). |

There is no option to turn backend TLS verification off. The former `--allow-insecure-backend-tls` flag
is refused with exit code 2, and nothing is written.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Migrated; no error-level caveats (warnings allowed unless `--strict`). |
| 1 | Internal error. The exception text is never printed, because it could echo input. `no output was written` in the message means that it happened before `convert` started writing; `output may be incomplete` means that some or all files can be there. |
| 2 | Usage error. |
| 3 | Input rejected (syntax, duplicate keys, size/node/depth/alias limits, unsupported shape such as a Traefik typed field spelled other than canonically, or a Traefik router whose `parentRefs` is set to anything but an empty list); nothing written. |
| 4 | Review required. `convert` wrote its output, `check` printed its report and wrote nothing. The result contains items that need review: refused or fail-closed routes, unmigrated credentials, or approximations that are less strict (also warnings with `--strict`). |
| 5 | Output could not be written safely (existing files without `--force`, symlinked target, permissions, or a Ferrum size limit exceeded). Existing files and targets are checked before anything is written, but a failure during writing can leave the files published before it. |

After exit code 1 or 5, do not use the output directory: it can hold files of the failed run or of an earlier one.
Convert again into a fresh directory (see [Run the output](#run-the-output)).

## Safety model

The tool is conservative. When it cannot reproduce something faithfully, it fails closed
rather than opening routes or downgrading security:

* **Refused routes become placeholders.** A route that cannot be translated (unknown or
  unsupported auth/policy plugin, unrepresentable rewrite, HTTPS-only route in a mixed config, and so on)
  is replaced by a proxy with the same hosts, path and port. Its only plugin is
  `request_termination` (HTTP 503), which Ferrum runs before authentication. The refused
  traffic therefore cannot fall through to a broader, less protected route.
* **Unrepresentable matches poison overlaps.** Routes that match on headers, queries, SNI,
  regex hosts or similar cannot be expressed in Ferrum. Every route Ferrum would prefer for the
  overlapping requests is refused too. A route with one host name Ferrum cannot represent (such as
  `app.*`) keeps its placeholder on its other hosts, and every route that could receive requests
  for that name is refused.
* **Merged placeholders keep the widest match.** Routes that need the same host and path in Ferrum
  are refused and share one placeholder. It covers what each of them matched, whatever their order
  in the input.
* **Case-insensitive paths keep only their exact case.** Envoy `case_sensitive: false` and Istio
  `ignoreUriCase` matches stay migrated for their exact-case path, because Ferrum matches paths
  case-sensitively. Every other route that could receive their case variants (`/API` for `/api`) is
  refused instead of forwarding them; overlap checks compare such paths case-folded.
* **Precedence is checked, not assumed.** The tool checks first-match order (Envoy, Istio), router
  priorities (Traefik), route order (Kong) and regex-versus-prefix precedence (NGINX, Kong) against
  Ferrum's specificity order. Unreachable routes are dropped and contradictory pairs are refused.
* **Prefix semantics are guarded.** The source prefix matchers listed below match plain strings,
  so `/api` also matches `/apix`, while Ferrum matches by path segment. Where a broader route has a different
  policy, a `request_termination` guard (`trigger.path_prefix`) is added so `/apix` cannot
  reach it. Trailing-slash prefixes get an exact route for the bare path: for NGINX prefix
  locations with `proxy_pass`/`grpc_pass` (and no explicit bare-path location in the same
  server), an exact `301` redirect to `path/` (`nginx-bare-path-redirect` warning); for all
  other trailing-slash prefixes, an exact `404` guard (fail closed), with a
  `trailing-slash-bare-path` error (exit 4) whenever another source route could match the bare
  path and an informational `trailing-slash-prefix` note only when no other source route could. Routes are never
  widened to cover `/apix`. When `/apix` would not reach an equivalent route in Ferrum, the report
  carries a `prefix-string-siblings` error (exit 4) instead of a silent 404. This applies to NGINX
  prefix locations, Kong `paths`, Traefik `PathPrefix`, Envoy `prefix`, Tyk listen paths without
  `enable_strict_routes`, and Istio `uri.prefix`
  (except in VirtualServices Istio generates from Ingress or Gateway API resources, marked
  `internal.istio.io/route-semantics`, whose prefixes match by path segment like Ferrum's).
  It does not apply to Envoy `path_separated_prefix` (already segment-based), exact or regex
  matches, or prefixes ending in `/`. A refused route's placeholder is guarded the same way, so
  `/adminx` cannot reach a broader, open route when `/admin` was refused. If the broader route
  serves more hosts, the guard still applies to all of them and a `prefix-divergence-refused`
  error reports the extra 404s. A route for any host on such a sibling path (`/admin-tools` next to
  `/admin` on a named host) does not receive the named host's requests either. Regex routes that
  the source's priority kept away from such siblings (an NGINX `^~` prefix, an earlier Envoy/Istio
  prefix) are guarded the same way when no prefix route in the host tier catches the siblings
  first. For a refused route, or a competing regex route, a guard that cannot be scoped exactly is
  still added (fail closed) and reported.
* **No cross-host fallthrough.** An NGINX server, Envoy virtual host or Istio host never falls
  through to another host's routes. Ferrum can, so a host-only 404 route closes each such scope.
  When another host-only route overlaps a scope without closing exactly its host names, a regex
  route matching every path (`~/.*`, 404, emitted after the scope's own routes) closes it instead.
  If that is not possible either, the routes that would receive its unmatched requests are refused
  (`scope-closure-skipped`). A wildcard scope that covers another scope's narrower wildcard
  (`*.example.com` and `*.team.example.com`) has its routes refused (`nested-wildcard-scope`),
  because Ferrum's wildcard tier compares the path routes of every matching pattern. An NGINX
  default server whose own `server_name` another server on the same listener covers keeps its
  named routes instead of becoming a catch-all (error `nginx-default-server-named`; unknown host
  names are then not routed to it). Default-server roles are decided on the listeners Ferrum
  actually serves (dropped extra ports do not count). A server that is the default on only some of
  them keeps its named hosts (`nginx-default-server-listener`), and different default servers on
  the main plaintext and TLS listeners have their catch-all routes refused
  (`nginx-default-server-conflict`).
* **Credentials are handled narrowly.** The only credentials that can be carried over are Kong
  key-auth keys. They are written only with `--include-secrets`, and only where Ferrum's semantics
  match: key length minimums, no shared keys, and no expiry (a key with a `ttl` is not migrated,
  `kong-keyauth-ttl`, because Ferrum keys never expire). Kong HMAC JWT secrets are never written, not even
  with `--include-secrets` (`kong-jwt-credential-withheld`, or `kong-jwt-multiple-credentials`).
  Kong selects a JWT credential by its exact `key`. Ferrum's `jwt_auth` resolves the claim against
  every alias of a consumer (username, id, custom_id) and accepts the consumer-wide secret, so
  the one-to-one binding between a key and its secret cannot be reproduced. The `jwt_auth`
  plugin, the consumer and its other credentials are still migrated, so JWT authentication fails
  closed. A route that combines JWT with another authentication method is refused outright
  (`kong-auth-composition`), because the other method's credentials could still migrate. Issue a new random secret per consumer in Ferrum, and keep the Kong credential until
  clients have switched. No other source's credentials, and no other credential type, are portable.
  Password hashes (Kong basic-auth, htpasswd, Traefik `basicAuth`) cannot be converted.
  The matching auth plugin is emitted with no credentials, so nobody can authenticate until
  you create new Ferrum credentials. Consumers with consumer-scoped plugins or consumer groups
  are quarantined (credentials withheld). Kong input with `_transform: false` declares its
  credentials as stored (pre-transformed) values, so its key-auth keys and JWT secrets are never
  migrated. Static values for credential-like request headers or query parameters are never
  copied: the route is refused instead. Static values for credential-like response headers are not
  copied either: that response header rule is omitted with a warning, and the route otherwise
  migrates and serves traffic. A name is credential-like when it contains an unambiguous credential
  stem (`authorization`, `cookie`, `token`, `secret`, `password`, `passwd`, `apikey`, `api-key`,
  `session`, `credential`, `signature`, `passphrase`, `passcode`, `hmac`, `bearer`, `csrf` or
  `xsrf`), or when one of its tokens — split on non-alphanumeric separators (such as `-`, `_`, `.`,
  `[`, `]`) and camelCase boundaries, with trailing digits stripped — is a credential token
  (`auth`, `authn`, `authz`, `authentication`, `authorize`, `authenticate`, `key`, `keys`, `sig`,
  `pwd`, `pass`, `passkey`, `jwt`, `jws`, `jwe`, `cred`, `creds`, `pin`, `otp`, `totp`, `hotp`,
  `sid`, `sess`), ends with `key`, or combines a key-material qualifier with `key` (for example
  `Authorization`, `X-Api-Key`, `X-Auth-Key`, `X-Hub-Signature-256`, `X-UpstreamSignature`,
  `X-ClientAuth`, `X-AccessKeyId`, `X-Key2`, `Cookie`, `apikey=`, `key=`, `sig=`, `user[key]=`).
  Standard challenge headers (`WWW-Authenticate`, `Proxy-Authenticate`) are exempted, and ordinary
  names such as `X-Author`, `X-Authority`, `?author=`, `X-Design-Version` or `X-Keyboard-Layout`
  are unaffected. The static-value test still errs on the side of refusing: an ordinary header such
  as `X-Cache-Key` is refused too; set it in Ferrum after migration. Runtime header references
  (NGINX `$http_<name>` and Envoy `%REQ(<name>)%`) copy no static value into the output and align
  with Ferrum Edge's `$(header.<name>)` source guard: non-credential key names such as
  `$http_idempotency_key` or `%REQ(Idempotency-Key)%` still migrate to `$(header.idempotency-key)`,
  while credential-bearing sources that Ferrum Edge rejects on load (such as
  `$http_x_hub_signature_256`, `$http_x_upstream_jwt`, `$http_x_client_pwd`, `$http_x_bearer` or
  `%REQ(X-Hub-Signature-256)%`) are refused instead of emitting an invalid template.
* **Backend TLS verification is always on.** NGINX, Kong and Envoy often do not verify upstream
  certificates by default, and Traefik/Istio can skip verification. Ferrum output always verifies
  (`backend_tls_verify_server_cert: true`), and there is no opt-out. Requests to backends with
  private CAs fail closed until you provide the CA. CA paths named by the source must exist on the
  Ferrum host, because Ferrum checks them when it loads the config. A Kong service whose
  `ca_certificates` restrict backend trust is refused rather than falling back to Ferrum's default
  trust store.
* **Client-certificate trust is never merged.** Ferrum file mode has one frontend client CA bundle
  per listener. It is configured only when every migrated mTLS scope used the same CA file. Different
  CA bundles from separate servers/listeners are never concatenated: the affected routes are refused
  with a `frontend-client-ca-scope` error, and you configure a separate Ferrum frontend per trust boundary.
  Client-certificate requirements are never dropped as metadata. Istio `MUTUAL` servers with `subjectAltNames`,
  `verifyCertificateSpki`, `verifyCertificateHash` or `caCrl` are refused (`istio-client-ca`).
  When a plaintext and an HTTPS Istio server bind the same host, the shared routes keep the HTTPS
  server's client CA or refusal. A `match.port` route in such a shared projection is refused.
  When the two servers' host scopes overlap through different names (a wildcard and a host it
  covers) and the HTTPS server is stricter or routes depend on `match.port`, both projections are
  refused (`istio-shared-host-scope`). Separate Gateway bindings (other VirtualServices, or the same
  one through another Gateway) are checked together on the final plan, refused projections included:
  overlapping hosts served through different frontends (plaintext vs HTTPS, different client CA, or
  a refused frontend) refuse every projection involved (`istio-frontend-scope-conflict`).
* **Traefik HTTPS needs one global handshake policy.** Traefik chooses TLS options during the handshake, by
  SNI, for every path of an entryPoint at once, while Ferrum's HTTPS listener applies one policy to every
  connection. HTTPS routes are therefore translated only when every TLS router uses the `default` TLS options
  (or Traefik's built-in default) and the input defines no other TLS options. Traefik stores `default` globally,
  without a provider qualifier, so a router uses it only when its `tls.options` is unset, empty or exactly
  `default`. This is checked on every router of the input as written, before rule parsing or shadowing. Any other
  TLS options definition (used or not, including a differently cased `Default`), or a reference to named,
  provider-qualified (`default@file` included), malformed (such as `default@`), undefined or unreadable options,
  refuses every HTTPS route whatever its hosts or paths (`traefik-tls-options-scope`). Per-route SNI selection is not reconstructed and no partial SNI
  equivalence is claimed. Plaintext routes are unaffected, and refused HTTPS routes stay HTTPS-only placeholders.
  Under that policy, `default` `clientAuth` becomes the client CA of every HTTPS route, or refuses them all
  when it cannot be reproduced (several or inline CA files, unverified certificate types, malformed;
  `traefik-client-auth`). Enabled `sniStrict` in `default` is an admission control Ferrum's listener cannot
  reproduce, so every HTTPS route is refused (`traefik-sni-strict`).
* **TLS versions, cipher suites and curves follow the strictest source listener.** Ferrum has one TLS policy for the
  whole gateway, so `ferrum.conf` gets `FERRUM_TLS_MIN_VERSION`, `FERRUM_TLS_CIPHER_SUITES` or
  `FERRUM_TLS_KEY_EXCHANGE_GROUPS` when a source HTTPS listener accepted less than Ferrum's defaults do. They also apply
  to connections to backends (warning `listener-tls-policy`; an error when the source listeners differ). See
  [docs/mappings.md](docs/mappings.md#tls-limits-of-the-source-listeners).
* **Traefik typed fields must be spelled canonically.** Traefik's file provider matches the field names of its typed
  configuration case-insensitively (`TLS` and `clientauth` act like `tls` and `clientAuth`), while this tool reads
  only the canonical spelling Traefik documents. A typed field spelled in another letter case, or given more than
  once in different letter case, rejects the whole input (exit 3, nothing written), with or without
  `--assert-traefik-input-includes-effective-controls`. This covers the top-level sections, `http` and `tls`,
  routers and their `tls` block, TLS options (`clientAuth` included), certificates and stores, services, load
  balancers, weighted and mirroring services, `serversTransports`, the middleware type key and the configuration of
  every middleware type the tool translates. The error names the canonical field path only. Names of routers,
  services, middlewares, `serversTransports`, TLS options and stores are case-sensitive identifiers in Traefik and
  are never folded: `Backend` and `backend` are two services, and `Default` is not the `default` TLS options.
* **Traefik child routers are never migrated as root routes.** Traefik v3.6 runs a router whose `parentRefs` names
  parent routers inside those parents: after the parents' middlewares, and under the parents' entryPoint and TLS
  constraints. The tool does not translate this inheritance, and serving the child as an independent route would drop
  the parents' controls. A router with `parentRefs` absent or exactly an empty list (`[]`) is an ordinary root router.
  Any other value on any router of the input (a nonempty list, an explicit null, or any other shape) rejects the
  whole input (exit 3, nothing written), with or without `--assert-traefik-input-includes-effective-controls`. The
  error names the canonical field path and a router count only. Other spellings of `parentRefs` are rejected by the
  canonical spelling check above.
* **Each route is served only on the protocols the source used.** Ferrum serves every route on each
  listener its profile opens, whatever the host names, so host names that look disjoint, unknown hosts
  or a missing TLS setting prove nothing (Ferrum opens HTTPS on its default port as soon as a frontend
  certificate is configured). Every translator records which main frontends (plaintext, HTTPS) served
  each route, and the output opens only protocols that every live route was served on:
  both listeners when every live route was served on both. When a live route was plaintext-only,
  HTTPS-only routes are refused and HTTPS is disabled explicitly (`FERRUM_PROXY_HTTPS_PORT=0`, no
  frontend TLS settings; `frontend-https-disabled`). With `--tls-only` or HTTPS-only sources, the
  plaintext listener is disabled (`FERRUM_PROXY_HTTP_PORT=0`) and plaintext-only routes are refused. This
  holds even when the source's HTTPS listener was not migrated (Envoy RDS, skipped listeners). A route
  without that information refuses the whole plan (`frontend-protocol-unknown`). The rendered `ferrum.conf`
  is checked against the decision before anything is written, and `ferrum.env` carries exactly the same
  settings, because environment variables override `ferrum.conf`.
* **Traefik controls outside the input are never assumed.** The file provider input is dynamic configuration
  only. The entryPoints a router is attached to can add TLS, client certificate options, prepended middlewares,
  redirections, forwarded-header trust and bind restrictions; another provider can define the `default` TLS
  options, map the same hosts to other TLS options, or add competing routers. So a router without a `tls` block is
  not proven plaintext, and one with a `tls` block is not proven free of other controls. By default every Traefik
  route that would forward traffic is refused (503 placeholder, error `traefik-controls-unverified`, with the
  operator checklist). Only `--assert-traefik-input-includes-effective-controls`, given after you verified that the
  input includes every effective control within the converted scope (or that none is added), lets them forward;
  the tool records it as your unverified statement and still applies or refuses every control the input states.
* **Restricted listeners stay restricted.** NGINX `listen`, Envoy listener and Istio `Server.bind`
  addresses are reproduced only when every server shares one address (`FERRUM_PROXY_BIND_ADDRESS`).
  Otherwise the address-restricted servers (and Unix sockets) are skipped, never exposed on
  Ferrum's shared address.
* **Extra listeners are not migrated.** Ferrum's router selects host and path before it compares
  ports, and port-agnostic routes serve every HTTP listener, so a route scoped to an extra plaintext
  port (`listen_port`) cannot be kept apart from the main routes. Servers, Envoy listeners and Istio
  Gateway servers that only listen on another plaintext port get no proxy at all
  (`extra-listener-refused`), so Ferrum does not serve that port. The output never contains
  `listen_port`. A server that also listens on a main port is served on the main ports only.
* **Auth is not silently skipped.** Auth plugins, middlewares, directives and HTTP filters the
  tool cannot translate refuse their routes (see above). A Kong route whose effective policy (global,
  service and route plugins together) combines several authentication methods is refused
  (`kong-auth-composition`): Kong's composition and the consumer it selects are not proven
  equivalent in Ferrum, even when one method's credentials are withheld. One method per route is
  migrated as before. In addition, an Envoy route or virtual host whose
  `typed_per_filter_config` could enable or change an HTTP filter is refused. An Istio
  `AuthorizationPolicy`/`RequestAuthentication`/`EnvoyFilter`/`WasmPlugin` refuses a Gateway's
  routes unless it provably does not apply to the gateway pods, whatever namespace it lives in
  (neither the gateway pods' namespace nor their labels are part of the input). Only a `targetRef`
  to another resource, or a selector that pins one of the Gateway selector's label keys to another
  value, counts as proof. Extra label keys do not, and namespace-wide policies (no selector) always
  refuse.
  A Tyk API whose authentication method is not migrated is refused. Where API keys or Basic
  authentication are migrated, the route also asks for an ACL group of its own, because a Tyk key opens
  only the APIs it was issued for.
* **A Tyk endpoint setting is never dropped.** A setting without a Ferrum equivalent (such as a body
  transform) refuses the requests it applied to with 503 (`tyk-endpoint-refused`); the rest of the API is
  migrated. When the tool cannot tell which requests these are, the whole API is refused.
* **No secrets in diagnostics.** Parser errors keep positions but withhold quoted spans.
  Reports name resources and counts, never values. PEM blocks, vault references and Kubernetes
  Secrets are never read into output.
* **Bounded, offline input handling.** Inputs are read from one regular file with size, node,
  depth, alias, document, token and route ceilings. YAML duplicate keys, merge keys and unsafe
  tags are rejected, and multi-document input is accepted only for Istio. Includes are not
  followed. There is no network, database or subprocess use.

See [docs/design.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/docs/design.md) for details and [SECURITY.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/SECURITY.md) for reporting issues.

## Limitations (read before serving any traffic)

* This is a starting point for trying Ferrum, not a production-readiness check. **Review every
  error in the report** before serving real traffic.
* Behavior has been checked only with original synthetic fixtures: unit tests, `ferrum-edge
  validate` admission, and loopback runtime acceptance against Ferrum Edge v1.6.0. It has not
  been validated against real deployments, so equivalence with your source configuration is not
  established.
* The Tyk mappings are written from the source of Tyk Gateway 5.8 and 5.17. They were not compared with
  a running Tyk gateway.
* Only HTTP(S) reverse proxying is migrated. TCP/UDP/TLS-passthrough, mail, static file serving,
  dynamic xDS and Istio subsets (which need pod labels) are reported, not translated. Kubernetes service
  discovery is used only with `--kubernetes-service-discovery` (Istio).
* Ferrum file mode serves one default frontend certificate. With several source certificates
  you must pick one, or use a SAN certificate.
* Rate limits keep the average rate on each Ferrum node, but not burst/delay semantics. Kong, NGINX,
  Traefik and Tyk limits above 1,000,000 requests per window are lowered to that number. Kong
  `cluster`/`redis` policies, Traefik limits with `redis` and all Tyk limits and quotas become per-node
  limits, so several nodes can admit more in total, unless you configure Ferrum's Redis sync.
* Live databases are never migrated. Export Kong with decK first. Tyk keys, users and organisation limits
  stay in Redis: create consumers for them in Ferrum. For Ferrum database/cp
  mode, validate in file mode, then import through Ferrum's Admin API yourself. Convert the
  resources to JSON and drop the file-mode-only `resource_counts` key first. Then choose:
  `POST /batch` is an **additive**, all-or-nothing import next to existing configuration
  (1 MiB request limit). When you split a large import, keep each proxy in one request with its
  plugins: gateways can serve what one request stored before the next one arrives. `POST /restore?confirm=true` **replaces** the namespace's whole
  configuration, so take `GET /backup` first. On gateways that already serve traffic, send it
  with `If-Match` (from `GET /backup?conditional=true`); without it, a gateway that reloads while
  the restore runs can answer 404 on every route until its next reload. Neither import path is
  runtime-tested by this project.
* Istio output is an ingress projection only; it makes no claim about mesh behavior.
  `*.svc.cluster.local` destinations are emitted as plain DNS names that must resolve from the
  Ferrum host, unless `--kubernetes-service-discovery` is given (see Options).
* Ferrum answers 400 (`INVALID_ARGUMENT` to gRPC and gRPC-Web clients) to some request paths that other gateways
  serve: escaped spaces and other escaped characters that a path cannot hold unescaped (`%20`, `%7B`, non-ASCII text
  such as `%C3%A9`), encoded slashes (`%2F`), backslashes, `.` or `..` segments, empty segments (`//`) and `;` path
  parameters. Only `;` can be allowed, with
  `allow_path_parameters: true` on a proxy. Look for such paths in your access logs before the cutover (ferrum-edge
  [docs/request_path_canonicalization.md](https://github.com/ferrum-edge/ferrum-edge/blob/main/docs/request_path_canonicalization.md)).
* An NGINX regex `server_name` is not analysed; docs/design.md describes which routes are refused
  because of it.
* Every Ferrum behavior the mappings rely on is cited to Ferrum Edge source in
  [docs/mappings.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/docs/mappings.md)
  ("Resolved from Ferrum Edge source" and "Forwarded path composition").

## Development

```bash
python -m pip install -r requirements-ci.txt
python -m unittest discover -s tests -v
python -m unittest discover -s acceptance/tests -v      # runtime harness self-tests (stdlib only)
# optional, against Ferrum itself:
FERRUM_EDGE_SRC=../refs/ferrum-edge python -m unittest discover -s tests -p 'test_ferrum_reference.py' -v
FERRUM_EDGE_BIN=/path/to/ferrum-edge python -m unittest discover -s tests -p 'test_ferrum_reference.py' -v
# runtime acceptance on loopback against a checksum-verified ferrum-edge v1.6.0:
python acceptance/run.py --ferrum-bin /path/to/ferrum-edge --converter-env PYTHONPATH="$PWD/src"
```

The binary admission test generates a throwaway synthetic CA with `openssl` for fixtures that
name operator-supplied backend CA files. See [acceptance/README.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/acceptance/README.md) for
the runtime harness. CI runs it on Linux against the pinned published v1.6.0 binary.

Test fixtures under `tests/fixtures/` are original synthetic configurations; every credential
in them is a fake test string. See [CONTRIBUTING.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/CONTRIBUTING.md).

## Status

**Stable (`1.x`).** Ferrum Migration is a stable `1.x` release in the Ferrum 1.0 product family
(Ferrum Edge and its companion tools), following
[Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). Output is a starting point for
review and has been validated with synthetic fixtures rather than live deployments (see
Limitations).

* **`1.x` compatibility contract.** CLI subcommands, flags, exit codes `0` through `5`, output
  filenames, and `migration-report.json` (`schema_version: "1"`) follow the additive stability
  contract documented in
  [docs/compatibility.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/docs/compatibility.md)
  and recorded in the
  [changelog](https://github.com/ferrum-edge/ferrum-migration/blob/main/CHANGELOG.md). Fail-closed
  safety fixes are never considered breaking changes.
* **One target Edge release per version.** The output of this version targets Ferrum Edge
  **v1.6.0** (`2c97e5870c91b6bef1e553496b6722a6fdb5f832`). CI validates it against that
  exact release binary, verified against the release's checksum and a digest pinned in CI:
  every fixture's output must pass `ferrum-edge validate`, and the loopback runtime acceptance
  suite serves it with that binary. Other Edge versions are not validated; output may use
  settings or fields an older Edge lacks, and a newer Edge may behave differently. Two weekly,
  non-gating CI jobs detect drift early: one runs the same checks against Edge's newest
  published release, the other against the newest signed Edge `main` image, where it also
  checks the keys in every test fixture's output (one fixture set per source, including sticky
  cookie hashing) against Edge `main`'s source and files a tracking issue labelled
  `edge-main-drift` when anything fails. These key checks are fixture-based: they cover what
  the fixtures exercise.
* `ferrum-migrate --version` and both reports name the tool version and the Ferrum Edge
  commit the mappings were verified against.

Releases are `vX.Y.Z` Git tags with GitHub releases; see
[docs/releasing.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/docs/releasing.md).

## License

Ferrum Migration is licensed under the [PolyForm Noncommercial License 1.0.0](https://github.com/ferrum-edge/ferrum-migration/blob/main/LICENSE).
For commercial use, see [LICENSE-COMMERCIAL.md](https://github.com/ferrum-edge/ferrum-migration/blob/main/LICENSE-COMMERCIAL.md).
Ferrum Edge is a separate product governed by its own license; the terms here cover
Ferrum Migration only.

Kong, NGINX, Traefik, Envoy, Istio and Tyk are trademarks of their respective owners. This
project is not affiliated with them and contains no code from them.
