# Examples

The synthetic inputs used by the test suite double as examples. NGINX is a clean conversion.
Traefik (TOML) migrates its only route when you pass the statement the table names, and the route
still needs review. Every other example has at least one refused route, which answers with a
fail-closed 503 placeholder:

| Platform | Input | Expected exit | Highlights |
|---|---|---|---|
| Kong | [`tests/fixtures/kong/kong.yaml`](../tests/fixtures/kong/kong.yaml) | 4 | shared service plugins (key-auth, ACL), route rate limit, weighted upstream with health checks, CORS/transformer, oauth2 route → 503 placeholder, `/orders` guard on `/`, withheld keys, unconvertible basic-auth hashes |
| NGINX | [`tests/fixtures/nginx/nginx.conf`](../tests/fixtures/nginx/nginx.conf) | 0 | every route migrated, no refusal: HTTPS redirect → TLS-only, upstream with least_conn, `limit_req` → shared rate limit, allow/deny → ip_restriction, `return` → termination, body-size ceiling |
| Traefik | [`tests/fixtures/traefik/dynamic.yaml`](../tests/fixtures/traefik/dynamic.yaml) | 4 | with `--assert-traefik-input-includes-effective-controls`: DNF rule expansion, stripPrefix, security headers, weighted canary, header-matched router and `api@internal` refused. Without it: every forwarding router refused (`traefik-controls-unverified`) |
| Traefik (TOML) | [`tests/fixtures/traefik/dynamic.toml`](../tests/fixtures/traefik/dynamic.toml) | 4 | with the statement: every route migrated, no refusal (v2 multi-host rule, ipAllowList), but a `prefix-string-siblings` error to review. Without it: refused (`traefik-controls-unverified`) |
| Envoy | [`tests/fixtures/envoy/envoy.yaml`](../tests/fixtures/envoy/envoy.yaml) | 4 | first-match shadowing, weighted clusters + prefix_rewrite, direct_response, header-matched route refused, vhost 404 closure |
| Istio | [`tests/fixtures/istio/istio.yaml`](../tests/fixtures/istio/istio.yaml) | 4 | Gateway TLS, weighted destinations, DestinationRule TLS/LB, ServiceEntry endpoints, CORS, subset route refused, mesh VS and Secret ignored |
| Tyk (not in release 1.4.0) | [`tests/fixtures/tyk/tyk.json`](../tests/fixtures/tyk/tyk.json) | 4 | `tyk.conf`, seven APIs and a policy in one file: classic and OAS definitions, API key, Basic and JWT authentication, allow list, mock response, per-endpoint headers, timeout, rewrite and rate limit, URL versions, a body transform → 503 for that endpoint, GraphQL API refused |

Try them:

```bash
for p in kong:kong/kong.yaml nginx:nginx/nginx.conf traefik:traefik/dynamic.yaml envoy:envoy/envoy.yaml istio:istio/istio.yaml tyk:tyk/tyk.json; do
  platform=${p%%:*}; file=${p#*:}
  ferrum-migrate convert "tests/fixtures/$file" --from "$platform" --out "/tmp/ferrum-example-$platform" --force
done
less /tmp/ferrum-example-kong/migration-report.md

# The synthetic Traefik fixtures stand for deployments whose every effective routing, TLS and access control is in
# the input. For a real source, pass this only after verifying static entryPoints, TLS options of other providers
# (including 'default'), SNI option conflicts and competing routers (it is your statement, not verified):
ferrum-migrate convert tests/fixtures/traefik/dynamic.yaml --from traefik --out /tmp/ferrum-example-traefik-asserted \
  --force --assert-traefik-input-includes-effective-controls
```

Exit code 4 is expected for every example except NGINX. It means that the report has an error to
review, not always that a route was refused: compare `refused_routes` in the report's summary.
