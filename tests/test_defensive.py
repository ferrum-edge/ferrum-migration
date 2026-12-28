"""Regression tests for defensive guards (benign synthetic inputs only).

Each test pins one fail-closed property found in review: backend TLS
verification can never be turned off, stored/pre-transformed credentials and
static credential-like header values are never copied, per-route filter
re-enablement and gateway-workload policies refuse routes instead of being
silently skipped, and the database-import guidance distinguishes additive
batch import from full restore.
"""

import contextlib
import copy
import io
import json
import os
import tempfile
import textwrap
import unittest

import yaml

from helpers import codes, fixture_path, migrate, one_proxy, plugins_of, read_fixture, upstream_of

from ferrum_migration.cli import main
from ferrum_migration.envprofile import next_steps
from ferrum_migration.ferrum import _assert_backend_tls_verified
from ferrum_migration.sources.common import request_header_rule

ALL_FIXTURES = [("kong", ("kong", "kong.yaml"), "yaml"), ("nginx", ("nginx", "nginx.conf"), "nginx"),
                ("traefik", ("traefik", "dynamic.yaml"), "yaml"), ("traefik", ("traefik", "dynamic.toml"), "toml"),
                ("envoy", ("envoy", "envoy.yaml"), "yaml"), ("istio", ("istio", "istio.yaml"), "yaml"),
                ("tyk", ("tyk", "tyk.json"), "json")]


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


def everything(result, report) -> str:
    return json.dumps(result.config) + json.dumps([c.to_dict() for c in report.caveats])


def status(test, config, path, host=None):
    return one_proxy(test, config, path, host)["labels"]["ferrum-migration/status"]


class BackendTlsNeverInsecureTest(unittest.TestCase):
    def test_removed_insecure_flag_is_a_hard_refusal(self):
        with tempfile.TemporaryDirectory() as temp:
            out = os.path.join(temp, "out")
            for command in (("convert", fixture_path("kong", "kong.yaml"), "--from", "kong", "--out", out),
                            ("check", fixture_path("kong", "kong.yaml"), "--from", "kong")):
                code, stdout, stderr = run_cli(*command, "--allow-insecure-backend-tls")
                self.assertEqual(code, 2, stdout + stderr)
                self.assertIn("not supported", stderr)
                self.assertFalse(os.path.exists(out))

    def test_every_fixture_emits_only_verified_backend_tls(self):
        for platform, parts, fmt in ALL_FIXTURES:
            with self.subTest(fixture="/".join(parts)):
                # Traefik fixtures run with the operator's input-controls statement so their backends are emitted.
                result, _report, _plan = migrate(platform, read_fixture(*parts), fmt=fmt,
                                                 traefik_controls_asserted=platform == "traefik")
                for kind in ("proxies", "upstreams"):
                    for item in result.config[kind]:
                        self.assertIs(item.get("backend_tls_verify_server_cert", True), True, item["id"])

    def test_traefik_insecure_skip_verify_is_overridden(self):
        doc = yaml.safe_dump({"http": {
            "routers": {"r": {"rule": "PathPrefix(`/s`)", "service": "s"}},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "https://s.internal:8443"}],
                                                "serversTransport": "t"}}},
            "serversTransports": {"t": {"insecureSkipVerify": True}},
        }})
        result, report, _ = migrate("traefik", doc, traefik_controls_asserted=True)
        proxy = one_proxy(self, result.config, "/s")
        self.assertIs(proxy["backend_tls_verify_server_cert"], True)
        self.assertIn("backend-tls-verify-enabled", codes(report, "warning"))

    def test_istio_destination_rule_insecure_skip_verify_is_overridden(self):
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              selector: {istio: ingressgateway}
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: ["app.example.com"]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: app, namespace: default}
            spec:
              hosts: [app.example.com]
              gateways: [gw]
              http:
                - route: [{destination: {host: web, port: {number: 443}}}]
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: web, namespace: default}
            spec:
              host: web
              trafficPolicy: {tls: {mode: SIMPLE, insecureSkipVerify: true}}
        """)
        result, report, _ = migrate("istio", text)
        upstream = upstream_of(result.config, one_proxy(self, result.config, "/", "app.example.com"))
        self.assertIs(upstream["backend_tls_verify_server_cert"], True)
        self.assertIn("backend-tls-verify-enabled", codes(report, "warning"))

    def test_emitter_invariant_rejects_disabled_verification(self):
        with self.assertRaises(AssertionError):
            _assert_backend_tls_verified({"proxies": [{"id": "p", "backend_tls_verify_server_cert": False}],
                                          "upstreams": []})

    def test_operator_ca_reference_is_reported(self):
        result, report, _ = migrate("istio", read_fixture("istio", "istio.yaml"))
        self.assertIn("backend-tls-files", codes(report, "info"))
        catalog = upstream_of(result.config, one_proxy(self, result.config, "/catalog", "shop.example.com"))
        self.assertEqual(catalog["backend_tls_server_ca_cert_path"], "/etc/certs/internal-ca.pem")


class CredentialHandlingTest(unittest.TestCase):
    DECK = textwrap.dedent("""
        _format_version: "3.0"
        _info: {select_tags: [team-a]}
        _transform: false
        services:
          - name: s
            url: http://s.internal:8080
            routes: [{name: r, paths: [/k]}]
            plugins: [{name: key-auth}]
        consumers:
          - username: erin
            keyauth_credentials: [{key: test-only-stored-value-erin-0001}]
            jwt_secrets: [{key: erin, algorithm: HS256, secret: test-only-stored-jwt-value-erin-00000001}]
    """)

    def test_pretransformed_kong_credentials_are_never_reused(self):
        result, report, _ = migrate("kong", self.DECK, include_secrets=True)
        self.assertNotIn("credentials", result.config["consumers"][0])
        self.assertEqual(result.secrets_emitted, 0)
        self.assertIn("kong-transform", codes(report, "error"))
        text = everything(result, report)
        self.assertNotIn("test-only-stored-value-erin-0001", text)
        self.assertNotIn("test-only-stored-jwt-value-erin", text)

    def test_kong_input_flavor_is_stated(self):
        _result, report, _ = migrate("kong", self.DECK)
        flavor = [c.message for c in report.caveats if c.code == "kong-input-flavor"]
        self.assertEqual(len(flavor), 1)
        self.assertIn("decK dump", flavor[0])
        _result, report, _ = migrate("kong", read_fixture("kong", "kong.yaml"))
        self.assertIn("kong-input-flavor", codes(report, "info"))

    def test_nginx_static_authorization_header_is_refused_not_copied(self):
        result, report, _ = migrate("nginx", textwrap.dedent("""
            server {
                listen 80;
                location /a { proxy_set_header Authorization "Bearer test-only-static-token-0001"; proxy_pass http://a.internal:8080; }
                location /b { proxy_set_header X-Request-Id $request_id; proxy_pass http://b.internal:8080; }
            }
        """), fmt="nginx")
        self.assertEqual(status(self, result.config, "/a"), "refused")
        self.assertEqual(status(self, result.config, "/b"), "migrated")
        self.assertNotIn("test-only-static-token-0001", everything(result, report))

    def test_traefik_static_api_key_header_is_refused_not_copied(self):
        doc = yaml.safe_dump({"http": {
            "routers": {"r": {"rule": "PathPrefix(`/h`)", "service": "s", "middlewares": ["h"]}},
            "middlewares": {"h": {"headers": {"customRequestHeaders": {"X-Api-Key": "test-only-static-key-0002"}}}},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}},
        }})
        # With the input-controls statement, so the refusal shown is the credential rule's, not the default one.
        result, report, plan = migrate("traefik", doc, traefik_controls_asserted=True)
        self.assertEqual(status(self, result.config, "/h"), "refused")
        self.assertTrue(any("credential" in reason for reason in plan.routes[0].refusals))
        self.assertFalse(any("static entryPoints" in reason for reason in plan.routes[0].refusals))
        self.assertNotIn("test-only-static-key-0002", everything(result, report))

    def test_kong_static_query_credential_is_refused_not_copied(self):
        result, report, _ = migrate("kong", textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/q]}]
                plugins:
                  - name: request-transformer
                    config: {add: {querystring: ["apikey:test-only-static-query-0003"]}}
        """))
        self.assertEqual(status(self, result.config, "/q"), "refused")
        self.assertNotIn("test-only-static-query-0003", everything(result, report))


    def test_common_credential_names_are_refused_not_copied(self):
        # Names outside the original word list that commonly carry credentials: *-Key, *-Signature, *-Sig, auth*,
        # and the ?key= / ?sig= / ?signature= query parameters. Every one refuses its route and is never copied.
        cases = {"headers": ("X-Auth-Key", "X-Upstream-Signature", "X-Hub-Sig", "X-Upstream-Key",
                             "Ocp-Apim-Subscription-Key", "X-Functions-Key", "X-AccessKey", "X-Authn",
                             "X-Client-Pwd", "X-Pass", "X-Upstream-Jwt", "X-Hmac"),
                 "querystring": ("key", "sig", "signature", "X-Amz-Signature", "access_key")}
        for kind, names in cases.items():
            for name in names:
                with self.subTest(kind=kind, name=name):
                    value = "test-only-LEAKME-" + name.lower()
                    result, report, _ = migrate("kong", textwrap.dedent(f"""
                        _format_version: "3.0"
                        services:
                          - name: s
                            url: http://s.internal:8080
                            routes: [{{name: r, paths: [/q]}}]
                            plugins:
                              - name: request-transformer
                                config: {{add: {{{kind}: ["{name}:{value}"]}}}}
                    """))
                    self.assertEqual(status(self, result.config, "/q"), "refused")
                    self.assertNotIn(value, everything(result, report))

    def test_nginx_static_upstream_key_header_is_refused_not_copied(self):
        result, report, _ = migrate("nginx", textwrap.dedent("""
            server {
                listen 80;
                location /a { proxy_set_header X-Upstream-Key test-only-LEAKME-nginx-key-0004; proxy_pass http://a.internal:8080; }
                location /b { proxy_set_header X-Request-Id $request_id; proxy_pass http://b.internal:8080; }
            }
        """), fmt="nginx")
        self.assertEqual(status(self, result.config, "/a"), "refused")
        self.assertEqual(status(self, result.config, "/b"), "migrated")
        self.assertNotIn("test-only-LEAKME-nginx-key-0004", everything(result, report))

    def test_nginx_runtime_header_reference_with_key_part_is_still_migrated(self):
        # $http_* copies the client's header at request time: no value reaches the output, so only the narrower
        # credential-word test applies, while a static value for the same name is refused.
        result, report, _ = migrate("nginx", textwrap.dedent("""
            server {
                listen 80;
                location /a { proxy_set_header Idempotency-Key $http_idempotency_key; proxy_pass http://a.internal:8080; }
                location /b { proxy_set_header Idempotency-Key test-only-LEAKME-idem-0005; proxy_pass http://b.internal:8080; }
                location /c { proxy_set_header X-Upstream-Auth $http_authorization; proxy_pass http://c.internal:8080; }
            }
        """), fmt="nginx")
        self.assertEqual(status(self, result.config, "/a"), "migrated")
        self.assertIn("$(header.idempotency-key)", json.dumps(result.config))
        self.assertEqual(status(self, result.config, "/b"), "refused")
        self.assertNotIn("test-only-LEAKME-idem-0005", everything(result, report))
        self.assertNotEqual(status(self, result.config, "/c"), "migrated")

    def test_static_credential_like_response_header_is_omitted_route_still_serves(self):
        result, report, _ = migrate("nginx", textwrap.dedent("""
            server {
                listen 80;
                location /r {
                    add_header X-Upstream-Signature test-only-LEAKME-resp-sig-0006 always;
                    add_header X-Frame-Options DENY always;
                    proxy_pass http://r.internal:8080;
                }
            }
        """), fmt="nginx")
        self.assertEqual(status(self, result.config, "/r"), "migrated")
        self.assertNotIn("test-only-LEAKME-resp-sig-0006", everything(result, report))
        self.assertIn("nginx-add-header", codes(report, "warning"))
        rules = [rule for plugin in plugins_of(result.config, one_proxy(self, result.config, "/r"))
                 for rule in plugin.get("config", {}).get("rules", [])]
        self.assertIn({"operation": "update", "target": "header", "key": "x-frame-options", "value": "DENY"}, rules)
        self.assertNotIn("x-upstream-signature", json.dumps(rules))

    def test_traefik_static_auth_key_and_signature_headers_are_refused_not_copied(self):
        for name in ("X-Auth-Key", "X-Hub-Signature-256"):
            with self.subTest(name=name):
                value = "test-only-LEAKME-traefik-" + name.lower()
                doc = yaml.safe_dump({"http": {
                    "routers": {"r": {"rule": "PathPrefix(`/h`)", "service": "s", "middlewares": ["h"]}},
                    "middlewares": {"h": {"headers": {"customRequestHeaders": {name: value}}}},
                    "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}},
                }})
                result, report, plan = migrate("traefik", doc, traefik_controls_asserted=True)
                self.assertEqual(status(self, result.config, "/h"), "refused")
                self.assertTrue(any("credential" in reason for reason in plan.routes[0].refusals))
                self.assertNotIn(value, everything(result, report))

    def test_ordinary_names_are_still_copied(self):
        # Name parts are matched whole: "design", "keyboard" or "keyword" are not "sig" or "key" (a part that ends
        # with "key", such as "accesskey", is).
        result, report, _ = migrate("kong", textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/q]}]
                plugins:
                  - name: request-transformer
                    config:
                      add:
                        headers: ["X-Gateway:ferrum", "X-Design-Version:2", "X-Keyboard-Layout:us"]
                        querystring: ["lang:en", "keyword:none"]
        """))
        self.assertEqual(status(self, result.config, "/q"), "migrated")
        rules = [r for p in plugins_of(result.config, one_proxy(self, result.config, "/q"))
                 for r in p["config"].get("rules", [])]
        self.assertEqual(sorted(r["key"] for r in rules if not r["key"].startswith("x-forwarded-")),
                         ["keyword", "lang", "x-design-version", "x-gateway", "x-keyboard-layout"])

    def test_benign_auth_prefix_and_challenge_names_are_not_flagged(self):
        # Standard RFC 9110 WWW-Authenticate challenge header and ordinary "author"/"authority" names must not be
        # falsely flagged as credentials.
        nginx_result, nginx_report, _ = migrate("nginx", textwrap.dedent("""
            server {
                listen 80;
                location /chal {
                    add_header WWW-Authenticate 'Basic realm="api"' always;
                    proxy_pass http://a.internal:8080;
                }
            }
        """), fmt="nginx")
        self.assertEqual(status(self, nginx_result.config, "/chal"), "migrated")
        self.assertNotIn("nginx-add-header", codes(nginx_report, "warning"))
        nginx_rules = [r for p in plugins_of(nginx_result.config, one_proxy(self, nginx_result.config, "/chal"))
                       for r in p.get("config", {}).get("rules", [])]
        self.assertIn({"operation": "update", "target": "header", "key": "www-authenticate",
                       "value": 'Basic realm="api"'}, nginx_rules)

        kong_result, _kong_report, _ = migrate("kong", textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/docs]}]
                plugins:
                  - name: request-transformer
                    config:
                      add:
                        headers:
                          - "X-Author:docs-team"
                          - "X-Authority:docs.example.com"
                          - "X-Request-Id:req-1"
                          - "X-Correlation-Id:corr-1"
                          - "X-Tenant-Id:tenant-1"
                        querystring:
                          - "author:docs"
        """))
        self.assertEqual(status(self, kong_result.config, "/docs"), "migrated")
        kong_rules = [r for p in plugins_of(kong_result.config, one_proxy(self, kong_result.config, "/docs"))
                      for r in p.get("config", {}).get("rules", [])]
        self.assertEqual(sorted(r["key"] for r in kong_rules if not r["key"].startswith("x-forwarded-")),
                         ["author", "x-author", "x-authority", "x-correlation-id", "x-request-id", "x-tenant-id"])

    def test_camel_case_digit_and_bracket_credential_names_are_refused_not_copied(self):
        cases = {
            "headers": (
                "X-UpstreamSignature", "X-Signature256", "X-HmacSha256", "X-MyPassphrase", "X-Passcode",
                "X-ClientAuth", "X-ApiSig", "X-Key2", "X-AccessKeyId", "X-ClientJwt", "X-UserPwd",
                "X-Creds", "X-CSRF", "HTTPAuth",
            ),
            "querystring": ("user[key]", "sig1", "key2", "clientAuth"),
        }
        for kind, names in cases.items():
            for name in names:
                with self.subTest(kind=kind, name=name):
                    value = "test-only-LEAKME-var-" + "".join(ch for ch in name.lower() if ch.isalnum())
                    result, report, plan = migrate("kong", textwrap.dedent(f"""
                        _format_version: "3.0"
                        services:
                          - name: s
                            url: http://s.internal:8080
                            routes: [{{name: r, paths: [/q]}}]
                            plugins:
                              - name: request-transformer
                                config: {{add: {{{kind}: ["{name}:{value}"]}}}}
                    """))
                    self.assertEqual(status(self, result.config, "/q"), "refused")
                    self.assertTrue(any("credential" in reason for reason in plan.routes[0].refusals))
                    self.assertNotIn(value, everything(result, report))

    def test_nginx_runtime_template_guard_aligns_with_ferrum_edge(self):
        # Ferrum Edge v1.4.0 rejects sensitive $(header.<name>) sources at load time while allowing non-credential
        # key names such as idempotency-key.
        blocked = (
            "$http_x_hub_signature_256",
            "$http_x_upstream_jwt",
            "$http_x_client_pwd",
            "$http_x_passphrase",
            "$http_x_bearer",
            "$http_x_access_key",
        )
        locations = ["location /ok { proxy_set_header Idempotency-Key $http_idempotency_key; proxy_pass http://a.internal:8080; }"]
        for idx, var in enumerate(blocked):
            locations.append(f"location /b{idx} {{ proxy_set_header X-Forwarded-Copy {var}; proxy_pass http://a.internal:8080; }}")
        conf = "server {\n    listen 80;\n    " + "\n    ".join(locations) + "\n}\n"
        result, _report, _ = migrate("nginx", conf, fmt="nginx")
        self.assertEqual(status(self, result.config, "/ok"), "migrated")
        self.assertIn("$(header.idempotency-key)", json.dumps(result.config))
        for idx, var in enumerate(blocked):
            with self.subTest(var=var):
                self.assertEqual(status(self, result.config, f"/b{idx}"), "refused")
                header_name = var[len("$http_"):].replace("_", "-")
                self.assertNotIn(f"$(header.{header_name})", json.dumps(result.config))

    def _envoy_routes_doc(self, routes: list[dict]) -> str:
        doc = {
            "static_resources": {
                "listeners": [{
                    "name": "http",
                    "address": {"socket_address": {"address": "0.0.0.0", "port_value": 8080}},
                    "filter_chains": [{"filters": [{
                        "name": "envoy.filters.network.http_connection_manager",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                            "stat_prefix": "ingress",
                            "route_config": {
                                "name": "local_route",
                                "virtual_hosts": [{"name": "api", "domains": ["api.example.com"], "routes": routes}],
                            },
                            "http_filters": [{
                                "name": "envoy.filters.http.router",
                                "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"},
                            }],
                        },
                    }]}],
                }],
                "clusters": [{
                    "name": "svc",
                    "type": "STRICT_DNS",
                    "connect_timeout": "2s",
                    "lb_policy": "ROUND_ROBIN",
                    "load_assignment": {
                        "cluster_name": "svc",
                        "endpoints": [{"lb_endpoints": [{"endpoint": {"address": {
                            "socket_address": {"address": "svc.internal", "port_value": 8080},
                        }}}]}],
                    },
                }],
            }
        }
        return yaml.safe_dump(doc)

    def test_envoy_credential_headers_and_runtime_template_guard(self):
        req_secret = "test-only-LEAKME-envoy-req-key-0007"
        resp_secret = "test-only-LEAKME-envoy-resp-sig-0008"
        routes = [
            {
                "name": "req-cred",
                "match": {"prefix": "/req"},
                "route": {"cluster": "svc"},
                "request_headers_to_add": [{
                    "header": {"key": "X-Auth-Key", "value": req_secret},
                    "append_action": "OVERWRITE_IF_EXISTS_OR_ADD",
                }],
            },
            {
                "name": "resp-cred",
                "match": {"prefix": "/resp"},
                "route": {"cluster": "svc"},
                "response_headers_to_add": [
                    {"header": {"key": "X-Upstream-Signature", "value": resp_secret},
                     "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"},
                    {"header": {"key": "X-Frame-Options", "value": "DENY"},
                     "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"},
                ],
            },
            {
                "name": "req-idem-tpl",
                "match": {"prefix": "/idem"},
                "route": {"cluster": "svc"},
                "request_headers_to_add": [{
                    "header": {"key": "Idempotency-Key", "value": "%REQ(Idempotency-Key)%"},
                    "append_action": "OVERWRITE_IF_EXISTS_OR_ADD",
                }],
            },
            {
                "name": "req-sig-tpl",
                "match": {"prefix": "/sig-tpl"},
                "route": {"cluster": "svc"},
                "request_headers_to_add": [{
                    "header": {"key": "X-Copy", "value": "%REQ(X-Hub-Signature-256)%"},
                    "append_action": "OVERWRITE_IF_EXISTS_OR_ADD",
                }],
            },
            {
                "name": "req-jwt-tpl",
                "match": {"prefix": "/jwt-tpl"},
                "route": {"cluster": "svc"},
                "request_headers_to_add": [{
                    "header": {"key": "X-Copy", "value": "%REQ(X-Upstream-Jwt)%"},
                    "append_action": "OVERWRITE_IF_EXISTS_OR_ADD",
                }],
            },
        ]
        result, report, _ = migrate("envoy", self._envoy_routes_doc(routes))
        self.assertEqual(status(self, result.config, "/req", "api.example.com"), "refused")
        self.assertNotIn(req_secret, everything(result, report))

        self.assertEqual(status(self, result.config, "/resp", "api.example.com"), "migrated")
        self.assertNotIn(resp_secret, everything(result, report))
        self.assertIn("envoy-response-header", codes(report, "warning"))
        resp_rules = [r for p in plugins_of(result.config, one_proxy(self, result.config, "/resp", "api.example.com"))
                      for r in p.get("config", {}).get("rules", [])]
        self.assertIn({"operation": "update", "target": "header", "key": "x-frame-options", "value": "DENY"}, resp_rules)
        self.assertNotIn("x-upstream-signature", json.dumps(resp_rules))

        self.assertEqual(status(self, result.config, "/idem", "api.example.com"), "migrated")
        idem_rules = [r for p in plugins_of(result.config, one_proxy(self, result.config, "/idem", "api.example.com"))
                      for r in p.get("config", {}).get("rules", [])]
        self.assertIn({"operation": "update", "target": "header", "key": "idempotency-key",
                       "value": "$(header.idempotency-key)"}, idem_rules)

        self.assertEqual(status(self, result.config, "/sig-tpl", "api.example.com"), "refused")
        self.assertEqual(status(self, result.config, "/jwt-tpl", "api.example.com"), "refused")
        self.assertNotIn("$(header.x-hub-signature-256)", json.dumps(result.config))
        self.assertNotIn("$(header.x-upstream-jwt)", json.dumps(result.config))

    def test_istio_credential_headers_request_refused_and_response_omitted(self):
        req_secret = "test-only-LEAKME-istio-req-key-0009"
        resp_secret = "test-only-LEAKME-istio-resp-sig-0010"
        text = textwrap.dedent(f"""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {{name: gw, namespace: default}}
            spec:
              selector: {{istio: ingressgateway}}
              servers:
                - port: {{number: 80, name: http, protocol: HTTP}}
                  hosts: ["app.example.com"]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {{name: app, namespace: default}}
            spec:
              hosts: [app.example.com]
              gateways: [gw]
              http:
                - name: req-cred
                  match: [{{uri: {{prefix: /req}}}}]
                  headers:
                    request:
                      set:
                        X-Auth-Key: {req_secret}
                  route: [{{destination: {{host: web, port: {{number: 8080}}}}}}]
                - name: resp-cred
                  match: [{{uri: {{prefix: /resp}}}}]
                  headers:
                    response:
                      set:
                        X-Upstream-Signature: {resp_secret}
                        X-Frame-Options: DENY
                  route: [{{destination: {{host: web, port: {{number: 8080}}}}}}]
        """)
        result, report, _ = migrate("istio", text)
        self.assertEqual(status(self, result.config, "/req", "app.example.com"), "refused")
        self.assertNotIn(req_secret, everything(result, report))

        self.assertEqual(status(self, result.config, "/resp", "app.example.com"), "migrated")
        self.assertNotIn(resp_secret, everything(result, report))
        self.assertIn("istio-response-header", codes(report, "warning"))
        resp_rules = [r for p in plugins_of(result.config, one_proxy(self, result.config, "/resp", "app.example.com"))
                      for r in p.get("config", {}).get("rules", [])]
        self.assertIn({"operation": "update", "target": "header", "key": "x-frame-options", "value": "DENY"}, resp_rules)
        self.assertNotIn("x-upstream-signature", json.dumps(resp_rules))


class AuthNeverSilentlySkippedTest(unittest.TestCase):
    def envoy_doc(self):
        return yaml.safe_load(read_fixture("envoy", "envoy.yaml"))

    @staticmethod
    def hcm(doc):
        return doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]

    def test_envoy_per_route_filter_reenable_refuses_route(self):
        doc = self.envoy_doc()
        hcm = self.hcm(doc)
        hcm["http_filters"].insert(0, {"name": "envoy.filters.http.jwt_authn", "disabled": True,
                                       "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters."
                                                                 "http.jwt_authn.v3.JwtAuthentication"}})
        users = hcm["route_config"]["virtual_hosts"][0]["routes"][0]
        users["typed_per_filter_config"] = {"envoy.filters.http.jwt_authn": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig",
            "requirement_name": "synthetic"}}
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(status(self, result.config, "/users", "api.example.com"), "refused")
        self.assertIn("route-refused", codes(report, "error"))

    def test_envoy_disabled_filter_without_per_route_config_stays_migrated(self):
        doc = self.envoy_doc()
        self.hcm(doc)["http_filters"].insert(0, {"name": "envoy.filters.http.jwt_authn", "disabled": True})
        result, _report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(status(self, result.config, "/users", "api.example.com"), "migrated")

    def istio_with_policy(self, policy_ns: str, selector: dict | None) -> str:
        policy = {"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy",
                  "metadata": {"name": "gw-policy", "namespace": policy_ns},
                  "spec": {"action": "ALLOW", "rules": [{"from": [{"source": {"ipBlocks": ["192.0.2.0/24"]}}]}]}}
        if selector is not None:
            policy["spec"]["selector"] = {"matchLabels": selector}
        return read_fixture("istio", "istio.yaml") + "---\n" + yaml.safe_dump(policy)

    def test_istio_selector_policy_in_gateway_pod_namespace_refuses_routes(self):
        result, _report, _ = migrate("istio", self.istio_with_policy("istio-ingress", {"istio": "ingressgateway"}))
        statuses = {p["labels"]["ferrum-migration/status"] for p in result.config["proxies"] if "listen_path" in p}
        self.assertEqual(statuses, {"refused"})

    def test_istio_namespace_wide_policy_elsewhere_refuses_routes_and_requires_review(self):
        # The Gateway lives in "edge"; the gateway pods' namespace is not part of the input and is commonly
        # "istio-ingress". A namespace-wide policy there may apply to those pods, so the contract is fail closed:
        # every route of the Gateway becomes a 503 placeholder, nothing is forwarded, and the unknown scope is a
        # review error naming the policy.
        result, report, _ = migrate("istio", self.istio_with_policy("istio-ingress", None))
        scope_errors = [c for c in report.caveats if c.code == "istio-policy-scope-unknown"]
        self.assertTrue(scope_errors)
        self.assertTrue(all(c.severity == "error" for c in scope_errors))
        self.assertTrue(all("AuthorizationPolicy istio-ingress/gw-policy" in c.message for c in scope_errors))
        routed = [p for p in result.config["proxies"] if "listen_path" in p]
        self.assertTrue(routed)
        self.assertEqual({p["labels"]["ferrum-migration/status"] for p in routed}, {"refused"})
        cart = one_proxy(self, result.config, "/cart", "shop.example.com")
        self.assertEqual(cart["labels"]["ferrum-migration/status"], "refused")
        self.assertNotIn("upstream_id", cart)
        self.assertEqual([(p["plugin_name"], p["config"]["status_code"]) for p in plugins_of(result.config, cart)],
                         [("request_termination", 503)])
        self.assertEqual(result.config["upstreams"], [])
        self.assertEqual(result.stats["migrated_routes"], 0)
        refusals = [c.message for c in report.caveats if c.code == "route-refused" and "'cart-canary'" in c.ref]
        self.assertEqual(len(refusals), 1)
        self.assertIn("istio-ingress/gw-policy applies to this gateway's workloads", refusals[0])
        # In the Gateway's own namespace or the root namespace the policy applies too (same refusal), but its scope
        # is known, so no scope-unknown review error is raised.
        for namespace in ("edge", "istio-system"):
            with self.subTest(namespace=namespace):
                result, report, _ = migrate("istio", self.istio_with_policy(namespace, None))
                self.assertEqual(status(self, result.config, "/cart", "shop.example.com"), "refused")
                self.assertNotIn("istio-policy-scope-unknown", codes(report))


class ImportGuidanceTest(unittest.TestCase):
    def test_database_steps_distinguish_additive_batch_from_full_restore(self):
        text = " ".join(next_steps("database", "resources.yaml", False, False, 0))
        for needle in ("POST /batch", "additive", "POST /restore?confirm=true", "REPLACES", "GET /backup", "If-Match", "keep each proxy in one request",
                       "resource_counts", "has not runtime-tested"):
            self.assertIn(needle, text)
        file_text = " ".join(next_steps("file", "resources.yaml", False, False, 0))
        self.assertNotIn("/restore", file_text)


class ForwardedHeaderRuleTest(unittest.TestCase):
    def test_only_the_forwarding_headers_ferrum_generates_are_refused(self):
        for name in ("X-Forwarded-Port", "X-Forwarded-Prefix", "Forwarded"):
            rule, problem = request_header_rule("update", name, "synthetic")
            self.assertIsNone(problem)
            self.assertEqual(rule["key"], name.lower())
        for name in ("X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "x_forwarded_host", "Host"):
            self.assertIsNone(request_header_rule("update", name, "synthetic")[0])
            self.assertIsNotNone(request_header_rule("remove", name)[0])


if __name__ == "__main__":
    unittest.main()
