import json
import textwrap
import unittest

import yaml

from helpers import answer, assert_structurally_valid, codes, live_routes, migrate, one_proxy, own_plugins_of, plugin, \
    plugins_of, read_fixture, upstream_of

# A placeholder that decK fills in when it applies the file; the converter reads it as text.
DECK_SWITCH = '${{ env "DECK_SWITCH" | toBool }}'


class KongFixtureTest(unittest.TestCase):
    def setUp(self):
        self.result, self.report, self.plan = migrate("kong", read_fixture("kong", "kong.yaml"))
        self.config = self.result.config

    def test_structure(self):
        assert_structurally_valid(self, self.config)

    def test_service_route_backend_and_timeouts(self):
        proxy = one_proxy(self, self.config, "/orders")
        self.assertEqual(proxy["allowed_methods"], ["GET", "POST"])
        self.assertEqual((proxy["backend_scheme"], proxy["backend_host"], proxy["backend_port"]),
                         ("http", "orders.internal", 8080))
        self.assertEqual(proxy["backend_path"], "/v1")
        self.assertTrue(proxy["strip_listen_path"])
        self.assertFalse(proxy["preserve_host_header"])
        self.assertEqual(proxy["backend_connect_timeout_ms"], 5000)
        self.assertEqual(proxy["backend_read_timeout_ms"], 30000)
        self.assertEqual(proxy["retry"]["max_retries"], 3)

    def test_service_plugins_are_shared_route_plugin_is_scoped(self):
        proxy = one_proxy(self, self.config, "/orders")
        key_auth = plugin(self, self.config, proxy, "key_auth")
        self.assertEqual(key_auth["scope"], "proxy_group")
        self.assertEqual(key_auth["config"], {"key_location": "header:apikey", "hide_credentials": True})
        acl = plugin(self, self.config, proxy, "access_control")
        self.assertEqual(acl["config"], {"allowed_groups": ["engineering"]})
        rate = plugin(self, self.config, proxy, "rate_limiting")
        self.assertEqual(rate["scope"], "proxy")
        self.assertEqual(rate["config"]["limit_by"], "consumer")
        self.assertEqual(rate["config"]["limits"], [{"scope": "default", "requests_per_minute": 100}])

    def test_upstream_weights_health_and_trailing_slash(self):
        proxy = one_proxy(self, self.config, "/catalog", "shop.example.com")
        self.assertFalse(proxy["strip_listen_path"])
        upstream = upstream_of(self.config, proxy)
        self.assertEqual(upstream["algorithm"], "weighted_round_robin")
        self.assertEqual([(t["host"], t["port"], t["weight"]) for t in upstream["targets"]],
                         [("catalog-a.internal", 8080, 100), ("catalog-b.internal", 8080, 50)])
        self.assertEqual(upstream["health_checks"]["active"]["http_path"], "/healthz")
        bare = one_proxy(self, self.config, "=/catalog", "shop.example.com")
        self.assertEqual(plugin(self, self.config, bare, "request_termination")["config"]["status_code"], 404)

    def test_cors_and_transformer(self):
        proxy = one_proxy(self, self.config, "/catalog", "shop.example.com")
        cors = plugin(self, self.config, proxy, "cors")["config"]
        self.assertEqual(cors["allowed_origins"], ["https://shop.example.com"])
        self.assertEqual(cors["max_age"], 600)
        rules = plugin(self, self.config, proxy, "request_transformer")["config"]["rules"]
        self.assertIn({"operation": "remove", "target": "header", "key": "x-debug"}, rules)
        self.assertIn({"operation": "add", "target": "header", "key": "x-gateway", "value": "ferrum"}, rules)

    def test_untranslatable_plugin_becomes_fail_closed_placeholder(self):
        proxy = one_proxy(self, self.config, "/admin")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        names = [p["plugin_name"] for p in plugins_of(self.config, proxy)]
        self.assertEqual(names, ["request_termination"])
        self.assertEqual(plugins_of(self.config, proxy)[0]["config"]["status_code"], 503)
        self.assertIn("route-refused", codes(self.report, "error"))

    def test_prefix_divergence_guard_on_catch_all(self):
        # /admin is refused (oauth2); Kong sent /adminx to it, so /adminx must not reach the open "/" route either.
        root = one_proxy(self, self.config, "/")
        guards = [p for p in plugins_of(self.config, root) if p["plugin_name"] == "request_termination"]
        self.assertEqual([g["config"]["trigger"]["path_prefix"] for g in guards], ["/orders", "/admin"])

    def test_consumers_without_secrets(self):
        consumers = {c["username"]: c for c in self.config["consumers"]}
        self.assertEqual(consumers["alice"]["acl_groups"], ["engineering"])
        self.assertEqual(consumers["alice"]["custom_id"], "alice-001")
        self.assertNotIn("credentials", consumers["alice"])
        self.assertIn("credentials-withheld", codes(self.report, "warning"))
        self.assertIn("kong-basicauth-credentials", codes(self.report, "error"))
        dumped = yaml.safe_dump(self.config)
        self.assertNotIn("test-only-key-alice-0001", dumped)
        self.assertNotIn("test-only-password-hash-bob", dumped)

    def test_observability_plugin_omitted_safely(self):
        self.assertIn("kong-plugin-observability", codes(self.report, "info"))
        self.assertEqual([p for p in self.config["plugin_configs"] if p["scope"] == "global"], [])


class KongSecretsTest(unittest.TestCase):
    def test_include_secrets_only_in_resources_never_in_report(self):
        result, report, _plan = migrate("kong", read_fixture("kong", "kong.yaml"), include_secrets=True)
        consumers = {c["username"]: c for c in result.config["consumers"]}
        self.assertEqual(consumers["alice"]["credentials"], {"keyauth": [{"key": "test-only-key-alice-0001"}]})
        self.assertNotIn("credentials", consumers["bob"])
        self.assertIn("keyauth-weak", codes(report, "error"))
        self.assertEqual(result.secrets_emitted, 1)
        text = json.dumps([c.to_dict() for c in report.caveats])
        self.assertNotIn("test-only-key-alice-0001", text)
        self.assertNotIn("short-key", text)

    def test_duplicate_keys_are_not_migrated(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            consumers:
              - username: a
                keyauth_credentials: [{key: shared-test-key-000000001}]
              - username: b
                keyauth_credentials: [{key: shared-test-key-000000001}]
        """)
        result, report, _ = migrate("kong", text, include_secrets=True)
        self.assertTrue(all("credentials" not in c for c in result.config["consumers"]))
        self.assertIn("keyauth-duplicate", codes(report, "error"))

    @staticmethod
    def _keys(*credentials):
        return json.dumps({"_format_version": "3.0", "consumers": [
            {"username": "alice", "keyauth_credentials": list(credentials)}]})

    def test_expiring_keys_are_not_migrated(self):
        expiring, lasting = "test-only-key-expiring-000001", "test-only-key-lasting-0000001"
        for ttl in (60, 1, -1, "60", "0", 0.5, True, False, [], {}):
            for include_secrets in (True, False):
                with self.subTest(ttl=ttl, include_secrets=include_secrets):
                    result, report, plan = migrate("kong", self._keys({"key": expiring, "ttl": ttl}, {"key": lasting}),
                                                   fmt="json", include_secrets=include_secrets)
                    [consumer] = result.config["consumers"]
                    if include_secrets:
                        self.assertEqual(consumer["credentials"], {"keyauth": [{"key": lasting}]})
                    else:
                        self.assertNotIn("credentials", consumer)
                        # Only the lasting key can be had with --include-secrets.
                        self.assertEqual([item.withheld_secrets for item in plan.consumers], [1])
                    self.assertIn("kong-keyauth-ttl", codes(report, "error"))
                    self.assertNotIn(expiring, json.dumps(result.config))
                    self.assertNotIn(expiring, json.dumps([c.to_dict() for c in report.caveats]))

    def test_keys_without_an_expiry_are_migrated(self):
        key = "test-only-key-lasting-0000001"
        for ttl in ({}, {"ttl": 0}, {"ttl": None}):
            with self.subTest(ttl=ttl):
                result, report, _ = migrate("kong", self._keys({"key": key, **ttl}), fmt="json", include_secrets=True)
                self.assertEqual(result.config["consumers"][0]["credentials"], {"keyauth": [{"key": key}]})
                self.assertNotIn("kong-keyauth-ttl", codes(report))

    def test_jwt_plugin_migrated_but_single_hmac_credential_withheld(self):
        # Kong selects the credential by its exact key; Ferrum resolves any consumer alias and accepts the
        # consumer-wide secret. Without a one-to-one selector contract the (synthetic) secret is never written,
        # while the route keeps jwt_auth (fail closed) and the consumer's key-auth credential is still migrated.
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:80
                routes: [{name: r, paths: [/jwt]}]
                plugins:
                  - name: jwt
                    config: {claims_to_verify: [exp], uri_param_names: []}
            consumers:
              - username: carol
                keyauth_credentials: [{key: test-only-key-carol-00000001}]
                jwt_secrets:
                  - {key: carol-issuer, algorithm: HS256, secret: test-only-jwt-secret-carol-000000000001}
                  - {key: other, algorithm: RS256, rsa_public_key: not-a-real-key}
              - username: dan
                jwt_secrets:
                  - {key: dan, algorithm: HS256, secret: test-only-jwt-secret-dan-00000000000001}
        """)
        result, report, _ = migrate("kong", text, include_secrets=True)
        proxy = one_proxy(self, result.config, "/jwt")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        jwt = plugin(self, result.config, proxy, "jwt_auth")["config"]
        self.assertEqual(jwt["consumer_claim_field"], "iss")
        self.assertEqual(jwt["algorithm"], "HS256")
        self.assertTrue(jwt["require_exp"])
        consumers = {c["username"]: c for c in result.config["consumers"]}
        self.assertNotIn("custom_id", consumers["carol"])
        self.assertEqual(consumers["carol"]["credentials"], {"keyauth": [{"key": "test-only-key-carol-00000001"}]})
        # Even a key equal to the username is withheld: Ferrum would also accept the consumer's other aliases.
        self.assertNotIn("credentials", consumers["dan"])
        self.assertEqual(result.secrets_emitted, 1)
        self.assertNotIn("test-only-jwt-secret", json.dumps(result.config))
        self.assertIn("kong-jwt-credential", codes(report, "error"))
        withheld = [c.ref for c in report.caveats if c.code == "kong-jwt-credential-withheld"]
        self.assertEqual(sorted(withheld), ["kong consumer 'carol'", "kong consumer 'dan'"])
        self.assertNotIn("test-only-jwt-secret", json.dumps([c.to_dict() for c in report.caveats]))

    def test_several_jwt_credentials_on_one_consumer_are_withheld(self):
        # Kong binds each key claim to its own credential's secret; Ferrum would accept either secret for either
        # key once both sit on one consumer, so neither synthetic secret may be written.
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:80
                routes: [{name: r, paths: [/jwt]}]
                plugins:
                  - name: jwt
                    config: {claims_to_verify: [exp], uri_param_names: []}
            consumers:
              - username: erin
                jwt_secrets:
                  - {key: erin, algorithm: HS256, secret: test-only-jwt-secret-erin-primary-000001}
                  - {key: erin-partner, algorithm: HS256, secret: test-only-jwt-secret-erin-partner-00001}
        """)
        result, report, _ = migrate("kong", text, include_secrets=True)
        erin = result.config["consumers"][0]
        self.assertNotIn("credentials", erin)
        self.assertNotIn("custom_id", erin)
        self.assertEqual(result.secrets_emitted, 0)
        self.assertIn("kong-jwt-multiple-credentials", codes(report, "error"))
        self.assertNotIn("test-only-jwt-secret-erin", json.dumps(result.config))


class KongAuthCompositionTest(unittest.TestCase):
    # Static conversion-policy checks only (which routes are emitted live, refused or unchanged); no traffic.
    def test_service_and_route_auth_methods_together_are_refused(self):
        # Kong requires both methods here and authenticates the consumer of the plugin that runs last; Ferrum's
        # composition and principal selection differ, and withholding the JWT secret does not make the remaining
        # key-auth path equivalent. The single-method route on the same service stays as before.
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                plugins:
                  - name: key-auth
                    config: {key_names: [apikey], key_in_query: false}
                routes:
                  - name: both
                    paths: [/both]
                    plugins:
                      - name: jwt
                        config: {claims_to_verify: [exp], uri_param_names: []}
                  - name: key-only
                    paths: [/key]
        """)
        result, report, _ = migrate("kong", text)
        assert_structurally_valid(self, result.config)
        both = one_proxy(self, result.config, "/both")
        self.assertEqual(both["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual([p["plugin_name"] for p in plugins_of(result.config, both)], ["request_termination"])
        key_only = one_proxy(self, result.config, "/key")
        self.assertEqual(key_only["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, key_only, "key_auth")["scope"], "proxy_group")
        composition = [c.ref for c in report.caveats if c.code == "kong-auth-composition"]
        self.assertEqual(composition, ["kong route 'both'"])

    def test_global_auth_combined_with_another_scoped_method_is_refused(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            plugins:
              - name: basic-auth
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: r
                    paths: [/r]
                    plugins:
                      - name: key-auth
                        config: {key_names: [apikey], key_in_query: false}
        """)
        result, report, _ = migrate("kong", text)
        self.assertEqual(one_proxy(self, result.config, "/r")["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("kong-auth-composition", codes(report, "error"))

    def test_scoped_plugin_replacing_global_plugin_of_same_method_stays_single_method(self):
        # Kong's most specific key-auth wins, and Ferrum's proxy-scoped key_auth replaces the global key_auth of
        # the same name: one method in both, so the route migrates as before.
        text = textwrap.dedent("""
            _format_version: "3.0"
            plugins:
              - name: key-auth
                config: {key_names: [apikey]}
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: r
                    paths: [/r]
                    plugins:
                      - name: key-auth
                        config: {key_names: [x-key], key_in_query: false}
        """)
        result, report, _ = migrate("kong", text)
        proxy = one_proxy(self, result.config, "/r")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, proxy, "key_auth")["config"]["key_location"], "header:x-key")
        self.assertNotIn("kong-auth-composition", codes(report))


class KongFailClosedTest(unittest.TestCase):
    def test_header_matched_route_poisons_more_specific_overlaps(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - {name: special, paths: [/api], headers: {x-tenant: [gold]}}
                  - {name: deep, paths: [/api/v2]}
                  - {name: other, paths: [/other]}
        """)
        result, report, _ = migrate("kong", text)
        api = one_proxy(self, result.config, "/api")
        deep = one_proxy(self, result.config, "/api/v2")
        self.assertEqual(api["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(deep["labels"]["ferrum-migration/status"], "refused")
        other = one_proxy(self, result.config, "/other")
        self.assertEqual(other["labels"]["ferrum-migration/status"], "migrated")

    def test_global_untranslatable_plugin_refuses_everything(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/x]}]
            plugins:
              - name: openid-connect
                config: {issuer: https://idp.example}
        """)
        result, report, _ = migrate("kong", text)
        proxy = one_proxy(self, result.config, "/x")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("kong-plugin-refused", codes(report, "error"))

    def test_https_only_route_needs_tls_only(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - {name: secure, paths: [/secure], protocols: [https]}
                  - {name: plain, paths: [/plain]}
        """)
        result, report, _ = migrate("kong", text)
        self.assertEqual(one_proxy(self, result.config, "/secure")["labels"]["ferrum-migration/status"], "refused")
        self.assertFalse(result.tls_only)
        result, report, _ = migrate("kong", text, tls_only=True)
        self.assertEqual(one_proxy(self, result.config, "/secure")["labels"]["ferrum-migration/status"], "migrated")
        self.assertTrue(result.tls_only)

    def test_consumer_scoped_plugin_quarantines_consumer(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            consumers:
              - username: dave
                keyauth_credentials: [{key: test-only-key-dave-000001}]
                plugins:
                  - name: rate-limiting
                    config: {minute: 1000}
        """)
        result, report, _ = migrate("kong", text, include_secrets=True)
        self.assertNotIn("credentials", result.config["consumers"][0])
        self.assertIn("kong-consumer-quarantined", codes(report, "error"))

    def test_vault_reference_refuses_plugin(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/v]}]
                plugins:
                  - name: request-transformer
                    config: {add: {headers: ["x-token:{vault://env/token}"]}}
        """)
        result, report, _ = migrate("kong", text)
        self.assertEqual(one_proxy(self, result.config, "/v")["labels"]["ferrum-migration/status"], "refused")
        self.assertNotIn("vault://env/token", json.dumps([c.to_dict() for c in report.caveats]))

    def test_replace_operation_is_refused_not_downgraded(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/r]}]
                plugins:
                  - name: request-transformer
                    config: {replace: {headers: ["x-user:anonymous"]}}
        """)
        result, _report, _ = migrate("kong", text)
        self.assertEqual(one_proxy(self, result.config, "/r")["labels"]["ferrum-migration/status"], "refused")

    def test_rate_limit_day_window_refused(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/d]}]
                plugins: [{name: rate-limiting, config: {minute: 10, day: 1000}}]
        """)
        result, _report, _ = migrate("kong", text)
        self.assertEqual(one_proxy(self, result.config, "/d")["labels"]["ferrum-migration/status"], "refused")

    def test_https_backend_verification_is_enabled_by_default(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: https://secure.internal:8443
                routes: [{name: r, paths: [/t]}]
        """)
        result, report, _ = migrate("kong", text)
        self.assertIs(one_proxy(self, result.config, "/t")["backend_tls_verify_server_cert"], True)
        self.assertIn("backend-tls-verify-enabled", codes(report, "warning"))
        self.assertNotIn("backend-tls-unverified", codes(report))

    def test_restricted_ca_certificates_refuse_routes_instead_of_default_trust_store(self):
        # Synthetic CA reference only (no certificate material): the restricted trust set cannot be emitted,
        # so the route must fail closed rather than verify against Ferrum's broader default trust store.
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: pinned
                url: https://pinned.internal:8443
                tls_verify: true
                ca_certificates: ["00000000-0000-4000-8000-000000000001"]
                routes: [{name: pinned-route, paths: [/pinned/]}]
              - name: public
                url: https://public.internal:8443
                tls_verify: true
                routes: [{name: public-route, paths: [/public/]}]
            ca_certificates:
              - id: "00000000-0000-4000-8000-000000000001"
        """)
        result, report, _ = migrate("kong", text)
        pinned = one_proxy(self, result.config, "/pinned")
        self.assertEqual(pinned["labels"]["ferrum-migration/status"], "refused")
        self.assertNotIn("backend_tls_server_ca_cert_path", pinned)
        self.assertEqual([p["config"]["status_code"] for p in plugins_of(result.config, pinned)], [503])
        self.assertIn("kong-ca-certificates", codes(report, "error"))
        public = one_proxy(self, result.config, "/public")
        self.assertEqual(public["labels"]["ferrum-migration/status"], "migrated")
        self.assertIs(public["backend_tls_verify_server_cert"], True)


class KongPrefixSemanticsTest(unittest.TestCase):
    def test_string_prefix_path_siblings_are_reported_not_widened(self):
        # Kong's traditional routers match paths as plain string prefixes: /api also forwarded /apix.
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/api]}]
        """)
        result, report, _ = migrate("kong", text)
        self.assertEqual([p.get("listen_path") for p in result.config["proxies"]], ["/api"])
        self.assertIn("prefix-string-siblings", codes(report, "error"))

    def test_equivalent_unstripped_fallback_needs_no_sibling_report(self):
        # /apix falls back to the / route with the same service and policy, so Ferrum forwards it identically.
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - {name: root, paths: [/], strip_path: false}
                  - {name: api, paths: [/api], strip_path: false}
        """)
        _result, report, _ = migrate("kong", text)
        self.assertNotIn("prefix-string-siblings", codes(report))
        self.assertFalse(report.has_errors, [c.to_dict() for c in report.caveats if c.severity == "error"])


class KongHardeningTest(unittest.TestCase):
    def test_malformed_healthcheck_timeout_and_bool_statuses_do_not_crash_or_emit_invalid(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            upstreams:
              - name: pool
                targets: [{target: "10.0.0.1:8080", weight: 100}]
                healthchecks:
                  active:
                    timeout: "not-a-number"
                    healthy: {interval: 5, http_statuses: [true, 999]}
                  passive:
                    unhealthy: {http_failures: 3, http_statuses: [false, 502]}
            services:
              - name: s
                host: pool
                routes: [{name: r, paths: [/api/]}]
        """)
        result, _report, _ = migrate("kong", text)
        assert_structurally_valid(self, result.config)
        hc = result.config["upstreams"][0]["health_checks"]
        self.assertEqual(hc["active"]["timeout_ms"], 1000)
        self.assertNotIn("healthy_status_codes", hc["active"])
        self.assertNotIn("unhealthy_status_codes", hc["passive"])

    def test_malformed_protocols_and_plugin_lists_fail_closed(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: bad-proto
                    paths: [/p/]
                    protocols: [123]
                  - name: bad-keyauth
                    paths: [/k/]
                    plugins:
                      - name: key-auth
                        config: {key_names: [123]}
                  - name: bad-jwt
                    paths: [/j/]
                    plugins:
                      - name: jwt
                        config: {claims_to_verify: 123}
                  - name: bad-rt
                    paths: [/t/]
                    plugins:
                      - name: request-transformer
                        config: {remove: {headers: [123]}}
                  - name: bad-redirect
                    paths: [/r/]
                    plugins:
                      - name: redirect
                        config: {status_code: 999, location: "https://example.test/"}
        """)
        result, _report, _ = migrate("kong", text)
        assert_structurally_valid(self, result.config)
        for path in ("/p", "/k", "/j", "/t", "/r"):
            self.assertEqual(one_proxy(self, result.config, path)["labels"]["ferrum-migration/status"], "refused", path)
        # Top-level alternation regex refuses instead of mis-anchoring only the last branch.
        alt_text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: bad-alt-regex
                    paths: ["~/a|/b"]
                    strip_path: false
        """)
        alt_res, _alt_rep, _ = migrate("kong", alt_text)
        assert_structurally_valid(self, alt_res.config)
        self.assertEqual(one_proxy(self, alt_res.config, "~/a|/b")["labels"]["ferrum-migration/status"], "refused")
        # Untranslatable CORS (malformed origins, regex origins, preflight_continue: true, host-only/bare-IPv6
        # origins, or cors combined with request-termination) refuses fail-closed; single-origin default/leading-zero
        # ports wrap as {'exact': ...}, while multi-origin canonical lowercase URLs stay plain strings (matching
        # Kong's url.parse normalization); explicit methods: [] stays empty and headers: [] warns + defaults.
        cors_text = textwrap.dedent("""
            _format_version: "3.0"
            plugins:
              - name: cors
                config: {origins: ["https://global.example.test"], credentials: true}
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: bad-cors-local
                    paths: [/c/]
                    plugins:
                      - name: cors
                        config: {origins: [123]}
                  - name: bad-cors-passthrough
                    paths: [/cp/]
                    plugins:
                      - name: cors
                        config: {origins: ["https://ok.example.test"], preflight_continue: true}
                  - name: bad-cors-host-only
                    paths: [/host/]
                    plugins:
                      - name: cors
                        config: {origins: ["example.com"]}
                  - name: bad-cors-bare-v6
                    paths: [/v6/]
                    plugins:
                      - name: cors
                        config: {origins: ["http://::1"]}
                  - name: bad-cors-term
                    paths: [/term/]
                    plugins:
                      - name: cors
                        config: {origins: ["https://ok.example.test"]}
                      - name: request-termination
                        config: {status_code: 410, message: gone}
                  - name: null-and-default-port
                    paths: [/exact/]
                    plugins:
                      - name: cors
                        config: {origins: ["null", "https://app.example.test:443", "https://app.example.test:08443"], methods: [], headers: [], credentials: false}
                  - name: single-leading-zero-port
                    paths: [/zport/]
                    plugins:
                      - name: cors
                        config: {origins: ["https://app.example.test:08443"], headers: [X-App], credentials: false}
                  - name: inherits-global
                    paths: [/g/]
        """)
        cors_res, _cors_rep, _ = migrate("kong", cors_text)
        assert_structurally_valid(self, cors_res.config)
        for refused_path in ("/c", "/cp", "/host", "/v6", "/term"):
            self.assertEqual(one_proxy(self, cors_res.config, refused_path)["labels"]["ferrum-migration/status"],
                             "refused", refused_path)
        self.assertFalse(any(p["plugin_name"] == "cors" and p["scope"] == "global"
                             for p in cors_res.config["plugin_configs"]))
        exact_p = one_proxy(self, cors_res.config, "/exact")
        exact_cors = plugin(self, cors_res.config, exact_p, "cors")["config"]
        self.assertEqual(exact_cors["allowed_origins"],
                         [{"exact": "null"}, "https://app.example.test:443",
                          {"exact": "https://app.example.test:08443"}])
        self.assertEqual(exact_cors["unmatched_preflights"], "ignore")
        self.assertNotIn("allowed_methods", exact_cors)
        self.assertIn("authorization", [h.lower() for h in exact_cors["allowed_headers"]])
        zport_p = one_proxy(self, cors_res.config, "/zport")
        self.assertEqual(plugin(self, cors_res.config, zport_p, "cors")["config"]["allowed_origins"],
                         [{"exact": "https://app.example.test:08443"}])
        g_p = one_proxy(self, cors_res.config, "/g")
        g_cors = plugin(self, cors_res.config, g_p, "cors")["config"]
        self.assertEqual(g_cors["allowed_origins"], ["https://global.example.test"])
        self.assertEqual(g_cors["unmatched_preflights"], "ignore")

        # Isolated explicit empty headers: [] emits kong-cors-headers warning; global request-termination + cors refuses.
        empty_hdr_res, empty_hdr_rep, _ = migrate("kong", textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: r
                    paths: [/eh/]
                    plugins:
                      - name: cors
                        config: {origins: ["https://ok.example.test"], headers: []}
        """))
        self.assertIn("kong-cors-headers", codes(empty_hdr_rep, "warning"))
        eh_cors = plugin(self, empty_hdr_res.config, one_proxy(self, empty_hdr_res.config, "/eh"), "cors")["config"]
        self.assertIn("authorization", [h.lower() for h in eh_cors["allowed_headers"]])
        glob_term_res, _glob_term_rep, _ = migrate("kong", textwrap.dedent("""
            _format_version: "3.0"
            plugins:
              - name: request-termination
                config: {status_code: 503, message: maintenance}
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: r
                    paths: [/gt/]
                    plugins:
                      - name: cors
                        config: {origins: ["https://ok.example.test"]}
        """))
        self.assertEqual(one_proxy(self, glob_term_res.config, "/gt")["labels"]["ferrum-migration/status"], "refused")

    def test_top_level_consumer_group_plugin_quarantines_group_members(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            consumer_groups:
              - name: vip
                consumers: [alice]
            consumers:
              - username: alice
                keyauth_credentials: [{key: "synthetic-key-at-least-16-chars"}]
            plugins:
              - name: rate-limiting
                consumer_group: vip
                config: {minute: 100}
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/api/]}]
        """)
        result, report, _ = migrate("kong", text, include_secrets=True)
        self.assertEqual(result.secrets_emitted, 0)
        self.assertNotIn("credentials", result.config["consumers"][0])
        self.assertIn("kong-consumer-group", codes(report, "error"))

    def test_dbless_consumer_group_consumers_and_plugins_quarantine_members(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            consumer_groups:
              - id: grp-uuid-1
                name: gold
            consumers:
              - id: cons-uuid-1
                username: alice
                keyauth_credentials: [{key: "alice-synthetic-key-16-chars"}]
              - id: cons-uuid-2
                username: bob
                keyauth_credentials: [{key: "bob-synthetic-key-16-chars"}]
            consumer_group_consumers:
              - consumer: {id: cons-uuid-1}
                consumer_group: {id: grp-uuid-1}
            consumer_group_plugins:
              - name: rate-limiting
                consumer_group: gold
                config: {minute: 50}
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/api/]}]
        """)
        result, report, _ = migrate("kong", text, include_secrets=True)
        by_user = {c["username"]: c for c in result.config["consumers"]}
        self.assertNotIn("credentials", by_user["alice"])
        self.assertIn("credentials", by_user["bob"])
        self.assertIn("kong-consumer-group", codes(report, "error"))

    def test_health_check_huge_timeout_and_empty_redirect_location(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            upstreams:
              - name: up
                targets: [{target: 10.0.0.1:8080, weight: 100}]
                healthchecks:
                  active:
                    timeout: 1e308
                    healthy: {interval: 99999, successes: 1}
                    unhealthy: {interval: 10, http_failures: 2}
            services:
              - name: s
                url: http://up:8080
                routes:
                  - name: ok
                    paths: [/ok/]
                  - name: bad-redir
                    paths: [/go/]
                    plugins:
                      - name: redirect
                        config: {location: "", status_code: 301}
        """)
        result, _report, _ = migrate("kong", text)
        assert_structurally_valid(self, result.config)
        active = result.config["upstreams"][0]["health_checks"]["active"]
        self.assertEqual(active["timeout_ms"], 86_400_000)
        self.assertEqual(active["interval_seconds"], 3600)
        self.assertEqual(one_proxy(self, result.config, "/go")["labels"]["ferrum-migration/status"], "refused")

    def test_nested_consumer_group_plugins_top_level_acls_and_huge_int_timeout(self):
        # Nested consumer_group_plugins + top-level consumer_group_consumers quarantines member;
        # top-level acls attaches deny-list group to consumer.
        text = textwrap.dedent("""
            _format_version: "3.0"
            consumer_groups:
              - id: grp-1
                name: gold
                consumer_group_plugins:
                  - name: rate-limiting
                    config: {minute: 10}
            consumers:
              - id: c-alice
                username: alice
                keyauth_credentials: [{key: "alice-synthetic-key-16-chars"}]
              - id: c-bob
                username: bob
                keyauth_credentials: [{key: "bob-synthetic-key-16-chars"}]
            consumer_group_consumers:
              - consumer: {id: c-alice}
                consumer_group: {id: grp-1}
            acls:
              - consumer: {id: c-bob}
                group: blocked
            plugins:
              - name: key-auth
                config: {}
              - name: acl
                config: {deny: [blocked]}
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/api/]}]
        """)
        res, _rep, _ = migrate("kong", text, include_secrets=True)
        by_user = {c["username"]: c for c in res.config["consumers"]}
        self.assertNotIn("credentials", by_user["alice"])
        self.assertEqual(by_user["bob"]["acl_groups"], ["blocked"])

        # Unresolved consumer_group_consumers member fails closed on authenticated routes.
        unres = textwrap.dedent("""
            _format_version: "3.0"
            consumers:
              - username: alice
                keyauth_credentials: [{key: "alice-synthetic-key-16-chars"}]
            consumer_group_consumers:
              - consumer: {id: missing-consumer-uuid}
                consumer_group: gold
            plugins:
              - name: key-auth
                config: {}
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/api/]}]
        """)
        unres_res, _unres_rep, _ = migrate("kong", unres, include_secrets=True)
        self.assertEqual(one_proxy(self, unres_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")
        self.assertNotIn("credentials", unres_res.config["consumers"][0])

        # Huge JSON integer timeout (10**309) does not abort; >2048-byte http_path omits active check cleanly.
        huge_doc = {
            "_format_version": "3.0",
            "upstreams": [
                {"name": "up1", "targets": [{"target": "10.0.0.1:8080", "weight": 100}],
                 "healthchecks": {"active": {"timeout": 10 ** 309, "http_path": "/health",
                                             "healthy": {"interval": 5, "successes": 1}}}},
                {"name": "up2", "targets": [{"target": "10.0.0.2:8080", "weight": 100}],
                 "healthchecks": {"active": {"timeout": 1, "http_path": "/" + "a" * 2048,
                                             "healthy": {"interval": 5, "successes": 1}}}},
            ],
            "services": [
                {"name": "s1", "url": "http://up1:8080", "routes": [{"name": "r1", "paths": ["/a/"]}]},
                {"name": "s2", "url": "http://up2:8080", "routes": [{"name": "r2", "paths": ["/b/"]}]},
            ],
        }
        import json
        huge_res, _huge_rep, _ = migrate("kong", json.dumps(huge_doc), fmt="json")
        assert_structurally_valid(self, huge_res.config)
        by_up = {u["name"]: u for u in huge_res.config["upstreams"]}
        self.assertEqual(by_up["up1"]["health_checks"]["active"]["timeout_ms"], 86_400_000)
        self.assertNotIn("health_checks", by_up["up2"])

        # Typed ACL {consumer: {id: id-a}} must NOT grant the group to another consumer whose custom_id == id-a,
        # and undeclared consumer_group in consumer_group_plugins must fail closed on authenticated routes.
        typed_acl = textwrap.dedent("""
            _format_version: "3.0"
            consumers:
              - id: id-a
                username: alice
                keyauth_credentials: [{key: "alice-synthetic-key-16-chars"}]
              - id: id-b
                username: bob
                custom_id: id-a
                keyauth_credentials: [{key: "bob-synthetic-key-16-chars"}]
            acls:
              - consumer: {id: id-a}
                group: vip
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/api/]}]
        """)
        t_res, _t_rep, _ = migrate("kong", typed_acl, include_secrets=True)
        by_u = {c["username"]: c for c in t_res.config["consumers"]}
        self.assertEqual(by_u["alice"].get("acl_groups"), ["vip"])
        self.assertNotIn("acl_groups", by_u["bob"])

        undeclared_grp = textwrap.dedent("""
            _format_version: "3.0"
            consumers:
              - username: alice
                keyauth_credentials: [{key: "alice-synthetic-key-16-chars"}]
            consumer_group_plugins:
              - name: rate-limiting
                consumer_group: undeclared-group
                config: {minute: 5}
            plugins:
              - name: key-auth
                config: {}
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r, paths: [/api/]}]
        """)
        ug_res, _ug_rep, _ = migrate("kong", undeclared_grp, include_secrets=True)
        self.assertEqual(one_proxy(self, ug_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")
        self.assertNotIn("credentials", ug_res.config["consumers"][0])

        # Ambiguous/conflicting typed consumer ref ({id: id-a, username: bob}) or empty consumer ("") on a plugin
        # must never register globally; matched/all consumers are quarantined and authenticated routes fail closed.
        for bad_consumer in ("{id: id-a, username: bob}", '""'):
            with self.subTest(consumer=bad_consumer):
                ambig_plugin = textwrap.dedent(f"""
                    _format_version: "3.0"
                    consumers:
                      - id: id-a
                        username: alice
                        keyauth_credentials: [{{key: "alice-synthetic-key-16-chars"}}]
                      - id: id-b
                        username: bob
                        keyauth_credentials: [{{key: "bob-synthetic-key-16-chars"}}]
                    plugins:
                      - name: key-auth
                        config: {{}}
                      - name: rate-limiting
                        consumer: {bad_consumer}
                        config: {{minute: 5}}
                    services:
                      - name: s
                        url: http://s.internal:8080
                        routes: [{{name: r, paths: [/api/]}}]
                """)
                ap_res, ap_rep, _ = migrate("kong", ambig_plugin, include_secrets=True)
                self.assertEqual(one_proxy(self, ap_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("kong-consumer-quarantined", codes(ap_rep, "error"))
                for c in ap_res.config["consumers"]:
                    self.assertNotIn("credentials", c)


class KongExtendedPluginsAndConsumersTest(unittest.TestCase):
    def test_correlation_id_consumer_tags_and_fail_closed_plugins(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            consumers:
              - username: alice
                tags: [tier-gold, team-api, tier-gold, "{vault://env/secret}", "token=abc123", "api-key-prod"]
                hmacauth_credentials: [{username: alice-hmac, secret: test-only-hmac-secret}]
                oauth2_credentials: [{name: app, client_id: cid, client_secret: test-only-secret}]
                mtls_auth_credentials: [{subject_name: alice@example.test}]
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: ok
                    paths: [/ok/]
                    plugins:
                      - name: correlation-id
                        config: {header_name: X-Trace-ID, echo_downstream: true, generator: uuid#counter}
                  - name: bot-refused
                    paths: [/bot/]
                    plugins:
                      - name: bot-detection
                        config: {}
                  - name: grpc-web-refused
                    paths: [/grpc-web/]
                    plugins:
                      - name: grpc-web
                        config: {}
                  - name: cache-omitted
                    paths: [/cache/]
                    plugins:
                      - name: proxy-cache
                        config: {strategy: memory, cache_ttl: 60}
        """)
        result, report, _ = migrate("kong", text)
        assert_structurally_valid(self, result.config)

        # Free-form consumer tags are withheld by default (value-free warning) so UUID/credential-like tags can never
        # leak into labels; only migration provenance labels remain. Unsupported creds produce actionable errors.
        alice = result.config["consumers"][0]
        self.assertEqual(set(alice["labels"]), {"ferrum-migration/source", "ferrum-migration/ref"})
        dumped = json.dumps(result.config) + json.dumps([c.to_dict() for c in report.caveats])
        self.assertNotIn("test-only-hmac-secret", dumped)
        self.assertNotIn("test-only-secret", dumped)
        self.assertNotIn("vault://env/secret", dumped)
        self.assertNotIn("token=abc123", dumped)
        self.assertNotIn("api-key-prod", dumped)
        self.assertNotIn("tier-gold", dumped)
        self.assertIn("kong-consumer-tags-omitted", codes(report, "warning"))
        cred_errs = [c.message for c in report.caveats if c.code == "kong-credentials-unsupported"]
        self.assertEqual(len(cred_errs), 3)
        self.assertTrue(any("Draft-Cavage" in m for m in cred_errs))
        self.assertTrue(any("Authorization Server" in m for m in cred_errs))
        self.assertTrue(any("cert_field" in m for m in cred_errs))

        # Clean route emits correlation_id.
        ok = one_proxy(self, result.config, "/ok")
        self.assertEqual(ok["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, ok, "correlation_id")["config"],
                         {"header_name": "x-trace-id", "echo_downstream": True, "inbound_policy": "preserve"})
        self.assertIn("kong-correlation-id", codes(report, "warning"))

        # Fail-closed refusals for Kong bot-detection (different default list) and grpc-web (passes native gRPC).
        for path in ("/bot", "/grpc-web"):
            self.assertEqual(one_proxy(self, result.config, path)["labels"]["ferrum-migration/status"], "refused", path)

        # proxy-cache safely omitted (MIME allow-list mismatch / scoped override safety).
        cache_proxy = one_proxy(self, result.config, "/cache")
        self.assertEqual(cache_proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(own_plugins_of(result.config, cache_proxy), [])
        self.assertIn("kong-plugin-omitted", codes(report, "warning"))

        # Global correlation-id is resolved per route so an omitted scoped override (e.g. reserved header_name
        # X-Geo-Country) never activates the global correlation-id header on that overridden route.
        scoped_cid = textwrap.dedent("""
            _format_version: "3.0"
            plugins:
              - name: correlation-id
                config: {header_name: X-Audit-ID, echo_downstream: true, generator: uuid}
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: inherit
                    paths: [/inherit/]
                  - name: overridden
                    paths: [/overridden/]
                    plugins:
                      - name: correlation-id
                        config: {header_name: X-Geo-Country, echo_downstream: true, generator: uuid}
        """)
        sc_res, sc_rep, _ = migrate("kong", scoped_cid)
        inherit_p = one_proxy(self, sc_res.config, "/inherit")
        override_p = one_proxy(self, sc_res.config, "/overridden")
        self.assertEqual(plugin(self, sc_res.config, inherit_p, "correlation_id")["config"],
                         {"header_name": "x-audit-id", "echo_downstream": True, "inbound_policy": "preserve"})
        self.assertEqual(own_plugins_of(sc_res.config, override_p), [])
        self.assertFalse(any(p["plugin_name"] == "correlation_id" and p["scope"] == "global"
                             for p in sc_res.config["plugin_configs"]))
        self.assertIn("kong-correlation-id", codes(sc_rep, "warning"))

        # Restricted-protocol global correlation-id (https only): omitted with warning on all HTTP/HTTPS routes
        # because Kong's plugin iterator qualifies by subsystem and Ferrum correlation_id rejects triggers.
        proto_cid = textwrap.dedent("""
            _format_version: "3.0"
            plugins:
              - name: correlation-id
                protocols: [https]
                config: {header_name: X-Tls-ID, echo_downstream: false, generator: uuid}
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: plain
                    protocols: [http]
                    paths: [/plain/]
                  - name: both
                    protocols: [http, https]
                    paths: [/both/]
                  - name: tls
                    protocols: [https]
                    paths: [/tls/]
        """)
        pc_res, pc_rep, _ = migrate("kong", proto_cid)
        self.assertEqual(own_plugins_of(pc_res.config, one_proxy(self, pc_res.config, "/plain")), [])
        self.assertEqual(own_plugins_of(pc_res.config, one_proxy(self, pc_res.config, "/both")), [])
        self.assertIn("kong-correlation-id", codes(pc_rep, "warning"))
        tls_res, tls_rep, _ = migrate("kong", proto_cid, tls_only=True)
        tls_p = one_proxy(self, tls_res.config, "/tls")
        self.assertEqual(tls_p["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(own_plugins_of(tls_res.config, tls_p), [])
        self.assertIn("kong-correlation-id", codes(tls_rep, "warning"))

        # Default-protocol correlation-id migrates without any Ferrum trigger (Ferrum Edge v1.7.0 rejects triggers
        # on correlation_id, and omitting triggers keeps WebSocket upgrades over HTTP/HTTPS routes tagged);
        # stream-only protocols ([tcp]) are skipped, and a restricted route-level correlation-id suppresses the
        # global plugin and omits with a warning.
        default_cid = textwrap.dedent("""
            _format_version: "3.0"
            plugins:
              - name: correlation-id
                config: {header_name: X-Global-ID, echo_downstream: false, generator: uuid}
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: grpc-route
                    protocols: [grpc, grpcs]
                    paths: [/grpc/]
                  - name: http-route
                    protocols: [http, https]
                    paths: [/http/]
                  - name: narrowed-override
                    protocols: [http, https]
                    paths: [/narrow/]
                    plugins:
                      - name: correlation-id
                        protocols: [http]
                        config: {header_name: X-Narrow, echo_downstream: false, generator: uuid}
                  - name: tcp-noop-override
                    protocols: [http, https]
                    paths: [/tcp-noop/]
                    plugins:
                      - name: correlation-id
                        protocols: [tcp]
                        config: {header_name: X-Tcp, echo_downstream: false, generator: uuid}
        """)
        dc_res, dc_rep, _ = migrate("kong", default_cid)
        grpc_pl = plugin(self, dc_res.config, one_proxy(self, dc_res.config, "/grpc"), "correlation_id")
        self.assertEqual(grpc_pl["config"]["header_name"], "x-global-id")
        self.assertNotIn("trigger", grpc_pl)
        http_pl = plugin(self, dc_res.config, one_proxy(self, dc_res.config, "/http"), "correlation_id")
        self.assertEqual(http_pl["config"]["header_name"], "x-global-id")
        self.assertNotIn("trigger", http_pl)
        narrow_p = one_proxy(self, dc_res.config, "/narrow")
        self.assertEqual(narrow_p["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(own_plugins_of(dc_res.config, narrow_p), [])
        tcp_p = one_proxy(self, dc_res.config, "/tcp-noop")
        self.assertEqual(plugin(self, dc_res.config, tcp_p, "correlation_id")["config"]["header_name"], "x-global-id")
        self.assertIn("kong-correlation-id", codes(dc_rep, "warning"))


class KongV3HardeningTest(unittest.TestCase):
    def assert_placeholder_503(self, config, path):
        proxy = one_proxy(self, config, path)
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertNotIn("upstream_id", proxy)
        attached = plugins_of(self.config if hasattr(self, "config") else config, proxy)
        self.assertEqual([(p["plugin_name"], p["config"]["status_code"]) for p in attached],
                         [("request_termination", 503)])

    def test_plugin_with_partials_fails_closed_to_503_placeholder(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            partials:
              - name: shared-redis
                type: redis-ce
                config: {host: redis.internal, port: 6379}
            services:
              - name: svc-partial
                url: http://svc.internal:8080
                plugins:
                  - name: rate-limiting
                    config: {minute: 60}
                    partials: [{id: shared-redis}]
                routes:
                  - name: r-svc-partial
                    paths: [/svc-partial/]
              - name: svc-mixed
                url: http://svc.internal:8080
                routes:
                  - name: r-route-partial
                    paths: [/route-partial/]
                    plugins:
                      - name: key-auth
                        partials: [{id: shared-auth}]
                  - name: r-ok
                    paths: [/ok/]
        """)
        result, report, _ = migrate("kong", text)
        self.assert_placeholder_503(result.config, "/svc-partial")
        self.assert_placeholder_503(result.config, "/route-partial")
        self.assertEqual(one_proxy(self, result.config, "/ok")["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn("kong-plugin-partials", codes(report, "error"))
        self.assertIn("route-refused", codes(report, "error"))
        self.assertIn("kong-entity-unsupported", codes(report, "error"))
        refusals = " ".join(c.message for c in report.caveats if c.code == "route-refused")
        self.assertIn("Kong 3.x partials", refusals)

    def test_global_plugin_with_partials_refuses_all_routes(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            plugins:
              - name: rate-limiting
                config: {minute: 60}
                partials: [{id: shared-redis}]
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: r
                    paths: [/api/]
        """)
        result, report, _ = migrate("kong", text)
        self.assert_placeholder_503(result.config, "/api")
        self.assertIn("kong-plugin-refused", codes(report, "error"))
        self.assertEqual(result.stats["migrated_routes"], 0)

    def test_service_and_route_filter_chains_fail_closed_to_503_placeholder(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: svc-fc
                url: http://svc-fc.internal:8080
                filter_chains:
                  - name: wasm-auth
                    filters: [{name: auth-filter}]
                routes:
                  - name: r-svc-fc
                    paths: [/svc-fc/]
              - name: svc-ok
                url: http://svc-ok.internal:8080
                routes:
                  - name: r-route-fc
                    paths: [/route-fc/]
                    filter_chains:
                      - name: wasm-route
                        filters: [{name: route-filter}]
                  - name: r-clean
                    paths: [/clean/]
        """)
        result, report, _ = migrate("kong", text)
        self.assert_placeholder_503(result.config, "/svc-fc")
        self.assert_placeholder_503(result.config, "/route-fc")
        self.assertEqual(one_proxy(self, result.config, "/clean")["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn("kong-filter-chain-unsupported", codes(report, "error"))
        self.assertIn("route-refused", codes(report, "error"))

    def test_top_level_filter_chains_fail_closed(self):
        scoped = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s1
                url: http://s1.internal:8080
                routes: [{name: r1, paths: [/r1/]}]
              - name: s2
                url: http://s2.internal:8080
                routes:
                  - {name: r2, paths: [/r2/]}
                  - {name: r3, paths: [/r3/]}
            filter_chains:
              - name: fc-s1
                service: s1
                filters: [{name: wasm1}]
              - name: fc-r2
                route: r2
                filters: [{name: wasm2}]
        """)
        result, report, _ = migrate("kong", scoped)
        self.assert_placeholder_503(result.config, "/r1")
        self.assert_placeholder_503(result.config, "/r2")
        self.assertEqual(one_proxy(self, result.config, "/r3")["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn("kong-filter-chain-unsupported", codes(report, "error"))
        self.assertNotIn("kong-entity-unsupported", codes(report, "error"))

        global_fc = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s1
                url: http://s1.internal:8080
                routes: [{name: r1, paths: [/r1/]}]
            filter_chains:
              - name: fc-global
                filters: [{name: wasm-global}]
        """)
        g_res, g_rep, _ = migrate("kong", global_fc)
        self.assert_placeholder_503(g_res.config, "/r1")
        self.assertIn("kong-filter-chain-unsupported", codes(g_rep, "error"))

    def test_dynamic_plugin_ordering_refuses_all_active_plugins(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: r-ordered
                    paths: [/ordered/]
                    plugins:
                      - name: key-auth
                        ordering:
                          before:
                            access: [rate-limiting]
                  - name: r-obs-ordered
                    paths: [/obs/]
                    plugins:
                      - name: zipkin
                        ordering:
                          after:
                            access: [key-auth]
                      - name: key-auth
                  - name: r-empty-ordering
                    paths: [/empty/]
                    plugins:
                      - name: key-auth
                        ordering: {before: {}, after: {}}
        """)
        result, report, _ = migrate("kong", text)
        self.assert_placeholder_503(result.config, "/ordered")
        self.assert_placeholder_503(result.config, "/obs")
        self.assertEqual(one_proxy(self, result.config, "/empty")["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn("kong-plugin-ordering", codes(report, "error"))
        self.assertNotIn("kong-plugin-ordering", codes(report, "warning"))

    def test_dbless_plugins_partials_fail_closed(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            partials:
              - id: p-redis
                name: shared-redis
                type: redis-ce
                config: {host: redis.internal, port: 6379}
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: r-linked
                    paths: [/linked/]
                    plugins:
                      - id: pl-rate-1
                        name: rate-limiting
                        config: {minute: 60}
                  - name: r-clean
                    paths: [/clean/]
            plugins_partials:
              - plugin: pl-rate-1
                partial: p-redis
                path: config.redis
        """)
        result, report, _ = migrate("kong", text)
        self.assert_placeholder_503(result.config, "/linked")
        self.assertEqual(one_proxy(self, result.config, "/clean")["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn("kong-plugin-partials", codes(report, "error"))
        self.assertIn("route-refused", codes(report, "error"))

        unresolved = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r1, paths: [/r1/]}]
            plugins_partials:
              - plugin: missing-plugin-id
                partial: p-redis
        """)
        u_res, u_rep, _ = migrate("kong", unresolved)
        self.assert_placeholder_503(u_res.config, "/r1")
        self.assertIn("kong-plugin-partials", codes(u_rep, "error"))

        falsy_bad = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes: [{name: r1, paths: [/r1/]}]
            plugins_partials: ""
        """)
        fb_res, fb_rep, _ = migrate("kong", falsy_bad)
        self.assert_placeholder_503(fb_res.config, "/r1")
        self.assertIn("kong-plugin-partials", codes(fb_rep, "error"))

    def test_filter_chains_typed_refs_disabled_and_malformed_shapes(self):
        # Explicit {id: shared-val} must match route-b (whose id is shared-val), NOT route-a (whose name is shared-val).
        typed_ref = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - id: id-a
                    name: shared-val
                    paths: [/a/]
                  - id: shared-val
                    name: route-b
                    paths: [/b/]
                  - name: route-disabled-fc
                    paths: [/disabled/]
                    filter_chains:
                      - name: off-fc
                        enabled: false
                        filters: [{name: wasm-off}]
            filter_chains:
              - name: fc-by-id
                route: {id: shared-val}
                filters: [{name: wasm-auth}]
              - name: fc-top-disabled
                enabled: false
                route: {name: shared-val}
                filters: [{name: wasm-off}]
        """)
        res, rep, _ = migrate("kong", typed_ref)
        self.assertEqual(one_proxy(self, res.config, "/a")["labels"]["ferrum-migration/status"], "migrated")
        self.assert_placeholder_503(res.config, "/b")
        self.assertEqual(one_proxy(self, res.config, "/disabled")["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn("kong-filter-chain-unsupported", codes(rep, "error"))

        # Malformed falsy top-level filter_chains ("") and multiple unresolved entries fail closed with one global refusal.
        for bad_fc in ('""', "[{route: missing-1}, {route: missing-2}]"):
            with self.subTest(bad_fc=bad_fc):
                bad_text = textwrap.dedent(f"""
                    _format_version: "3.0"
                    services:
                      - name: s
                        url: http://s.internal:8080
                        routes: [{{name: r1, paths: [/r1/]}}]
                    filter_chains: {bad_fc}
                """)
                b_res, b_rep, b_plan = migrate("kong", bad_text)
                self.assert_placeholder_503(b_res.config, "/r1")
                self.assertIn("kong-filter-chain-unsupported", codes(b_rep, "error"))
                self.assertEqual(len(b_plan.global_refusals), 1)

    def test_flattened_id_vs_name_collision_binds_routes_plugins_and_filter_chains_strictly(self):
        # Service A has name="shared-svc"; Service B has id="shared-svc" and a Wasm filter chain + partial plugin.
        # Top-level route referencing service: {id: shared-svc} must bind to Service B (and be refused), NOT Service A.
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - id: svc-a-id
                name: shared-svc
                url: http://a.internal:8080
              - id: shared-svc
                name: svc-b
                url: http://b.internal:8080
            routes:
              - id: r-a-id
                name: shared-route
                service: {name: shared-svc}
                paths: [/a/]
              - id: shared-route
                name: r-b
                service: {id: shared-svc}
                paths: [/b/]
            filter_chains:
              - name: fc-b
                service: {id: shared-svc}
                filters: [{name: wasm-b}]
            plugins:
              - name: key-auth
                route: {id: shared-route}
                ordering:
                  before:
                    access: [rate-limiting]
        """)
        res, rep, _ = migrate("kong", text)
        self.assertEqual(one_proxy(self, res.config, "/a")["labels"]["ferrum-migration/status"], "migrated")
        self.assert_placeholder_503(res.config, "/b")
        self.assertIn("kong-filter-chain-unsupported", codes(rep, "error"))
        self.assertIn("kong-plugin-ordering", codes(rep, "error"))

        # Ambiguous untyped string ref on a top-level plugin matching both Service A (by name) and Service B (by id)
        # must fail closed globally.
        ambig = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - id: svc-a-id
                name: shared-svc
                url: http://a.internal:8080
                routes: [{name: r-a, paths: [/a/]}]
              - id: shared-svc
                name: svc-b
                url: http://b.internal:8080
                routes: [{name: r-b, paths: [/b/]}]
            plugins:
              - name: rate-limiting
                service: shared-svc
                partials: [{id: p-redis}]
        """)
        a_res, a_rep, _ = migrate("kong", ambig)
        self.assert_placeholder_503(a_res.config, "/a")
        self.assert_placeholder_503(a_res.config, "/b")
        self.assertIn("kong-plugin-orphan", codes(a_rep, "error"))

    def test_route_plus_service_plugin_beats_route_only_in_both_declaration_orders(self):
        route_service_plugin = {
            "name": "rate-limiting",
            "route": {"name": "r1"},
            "service": {"name": "s1"},
            "config": {"minute": 60},
            "partials": [{"id": "shared-redis"}],
        }
        route_only_plugin = {
            "name": "rate-limiting",
            "route": {"name": "r1"},
            "config": {"minute": 100},
        }
        for label, plugins in (
            ("route+service before route-only", [route_service_plugin, route_only_plugin]),
            ("route-only before route+service", [route_only_plugin, route_service_plugin]),
        ):
            with self.subTest(label):
                doc = {
                    "_format_version": "3.0",
                    "services": [{"name": "s1", "url": "http://s1.internal:8080"}],
                    "routes": [{"name": "r1", "service": {"name": "s1"}, "paths": ["/r1/"]}],
                    "plugins": plugins,
                }
                res, rep, _ = migrate("kong", yaml.safe_dump(doc))
                self.assert_placeholder_503(res.config, "/r1")
                self.assertIn("kong-plugin-partials", codes(rep, "error"))
                self.assertIn("route-refused", codes(rep, "error"))

        # Nested route plugins carrying an explicit `service` reference must also preserve Route+Service precedence
        # over a route-only plugin regardless of declaration order.
        nested_rs = {"name": "request-termination", "service": {"name": "s1"}, "config": {"status_code": 418}}
        nested_r = {"name": "request-termination", "config": {"status_code": 410}}
        for label, nested_plugins in (
            ("nested route+service before route-only", [nested_rs, nested_r]),
            ("nested route-only before route+service", [nested_r, nested_rs]),
        ):
            with self.subTest(label):
                doc = {
                    "_format_version": "3.0",
                    "services": [{
                        "name": "s1",
                        "url": "http://s1.internal:8080",
                        "routes": [{"name": "r1", "paths": ["/r1/"], "plugins": nested_plugins}],
                    }],
                }
                res, _rep, _ = migrate("kong", yaml.safe_dump(doc))
                proxy = one_proxy(self, res.config, "/r1")
                self.assertEqual(plugin(self, res.config, proxy, "request_termination")["config"]["status_code"], 418)

    def test_service_filter_chains_classified_once_across_many_routes(self):
        from unittest import mock
        from ferrum_migration.sources import kong as kong_mod

        doc = {
            "_format_version": "3.0",
            "services": [{
                "name": "s1",
                "url": "http://s1.internal:8080",
                "filter_chains": [{"name": f"fc-{i}", "enabled": False, "filters": [{"name": "wasm"}]} for i in range(64)],
                "routes": [{"name": f"r-{i}", "paths": [f"/r-{i}/"]} for i in range(64)],
            }],
        }
        calls = 0
        real_fn = kong_mod._active_filter_chains

        def counting_fn(raw):
            nonlocal calls
            if isinstance(raw, list) and len(raw) == 64:
                calls += 1
            return real_fn(raw)

        with mock.patch.object(kong_mod, "_active_filter_chains", side_effect=counting_fn):
            res, rep, _ = migrate("kong", yaml.safe_dump(doc))
        self.assertEqual(calls, 1)
        self.assertFalse(rep.has_errors)
        self.assertEqual(res.stats["migrated_routes"], 64)

    def test_consumer_scoped_deck_partials_emit_dedicated_code_and_quarantine(self):
        doc = {
            "_format_version": "3.0",
            "partials": [{
                "name": "shared-redis",
                "type": "redis-ce",
                "config": {"host": "redis.internal", "port": 6379},
            }],
            "services": [{
                "name": "s1",
                "url": "http://s1.internal:8080",
                "routes": [{"name": "r1", "paths": ["/r1/"]}],
            }],
            "consumers": [{
                "username": "alice",
                "keyauth_credentials": [{"key": "alice-secret-key-0123456789"}],
                "plugins": [{
                    "name": "rate-limiting",
                    "config": {"minute": 60},
                    "partials": [{"name": "shared-redis"}],
                }],
            }],
        }
        res, rep, _ = migrate("kong", yaml.safe_dump(doc), include_secrets=True)
        self.assertIn("kong-plugin-partials", codes(rep, "error"))
        self.assertIn("kong-consumer-quarantined", codes(rep, "error"))
        self.assertEqual(res.secrets_emitted, 0)
        self.assertEqual(len(res.config["consumers"]), 1)
        self.assertNotIn("credentials", res.config["consumers"][0])
        self.assertNotIn("alice-secret-key", yaml.safe_dump(res.config))

    def test_malformed_top_level_plugin_route_and_service_refs_fail_closed(self):
        for label, scope_field, bad_ref in (
            ("route list", "route", []),
            ("route non-str id", "route", {"id": False}),
            ("service list", "service", []),
            ("service non-str id", "service", {"id": False}),
        ):
            with self.subTest(label):
                doc = {
                    "_format_version": "3.0",
                    "services": [{
                        "name": "s1",
                        "url": "http://s1.internal:8080",
                        "routes": [{"name": "r1", "paths": ["/r1/"]}],
                    }],
                    "plugins": [{"name": "key-auth", scope_field: bad_ref}],
                }
                res, rep, _ = migrate("kong", yaml.safe_dump(doc))
                self.assert_placeholder_503(res.config, "/r1")
                self.assertIn("kong-plugin-orphan", codes(rep, "error"))

    def test_ambiguous_untyped_ref_resolution_is_constant_time(self):
        from ferrum_migration.sources.kong import _Kong

        many = list(range(500))
        self.assertIsNone(_Kong._unique_ref_match("dup", {"dup": many}, {}))
        self.assertIsNone(_Kong._unique_ref_match("dup", {"dup": [1]}, {"dup": [2]}))
        # Same entity referenced in both by_id and by_name resolves uniquely in O(1).
        self.assertEqual(_Kong._unique_ref_match("same", {"same": [7]}, {"same": [7]}), 7)
        self.assertIsNone(_Kong._unique_ref_match("missing", {"other": [1]}, {}))


class KongAuditFixesTest(unittest.TestCase):
    def test_a_verbose_comment_does_not_swallow_the_prefix_match(self):
        res, _rep, _ = migrate("kong", textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: svc
                url: http://app.internal:8080
                routes:
                  - { name: api, paths: ['~^(?x)/api # orders|items'], strip_path: false }
        """))
        self.assertEqual([p["listen_path"] for p in res.config["proxies"]], ["~(?x)/api .*"])

    def test_regex_priority_reorders_and_refuses_conflicting_overlaps(self):
        # GHSA-758v-c4f9-2hhx live repro: broad-regex (priority 0) declared before admin-regex (priority 100,
        # key-auth). Ferrum evaluates regexes in config array order, so admin-regex must be emitted first.
        repro = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: public-svc
                url: http://public.internal:8080
                routes:
                  - { name: broad-regex, paths: ["~^/api/.*"], strip_path: false, regex_priority: 0 }
              - name: admin-svc
                url: http://admin.internal:8080
                routes:
                  - name: admin-regex
                    paths: ["~^/api/admin/.*"]
                    strip_path: false
                    regex_priority: 100
                    plugins: [{ name: key-auth }]
        """)
        res, rep, _ = migrate("kong", repro)
        assert_structurally_valid(self, res.config)
        self.assertFalse(rep.has_errors)
        ids = [p["id"] for p in res.config["proxies"]]
        self.assertEqual(ids, ["kong-admin-regex", "kong-broad-regex"])
        admin_p = res.config["proxies"][0]
        broad_p = res.config["proxies"][1]
        self.assertEqual(admin_p["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(broad_p["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual([p["plugin_name"] for p in own_plugins_of(res.config, admin_p)], ["key_auth"])

        # Equal regex_priority on overlapping regex routes cannot be proven equivalent -> both refused.
        tied = repro.replace("regex_priority: 100", "regex_priority: 0")
        tied_res, tied_rep, _ = migrate("kong", tied)
        assert_structurally_valid(self, tied_res.config)
        self.assertTrue(tied_rep.has_errors)
        for p in tied_res.config["proxies"]:
            self.assertEqual(p["labels"]["ferrum-migration/status"], "refused")

        # Disjoint regex routes with equal regex_priority migrate cleanly.
        disjoint = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - { name: r1, paths: ["~^/v1/.*"], strip_path: false, regex_priority: 0 }
                  - { name: r2, paths: ["~^/v2/.*"], strip_path: false, regex_priority: 0 }
        """)
        disj_res, disj_rep, _ = migrate("kong", disjoint)
        assert_structurally_valid(self, disj_res.config)
        self.assertFalse(disj_rep.has_errors)
        self.assertEqual(len(disj_res.config["proxies"]), 2)

        # Wildcard host specificity conflict: broader wildcard with higher regex_priority beats narrower wildcard
        # in Kong, whereas Ferrum always prefers longer wildcard suffix -> both refused.
        wc_conflict = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: broad-wc
                    hosts: ["*.example.test"]
                    paths: ["~^/api/.*"]
                    strip_path: false
                    regex_priority: 100
                  - name: narrow-wc
                    hosts: ["*.sub.example.test"]
                    paths: ["~^/api/admin/.*"]
                    strip_path: false
                    regex_priority: 0
        """)
        wc_res, wc_rep, _ = migrate("kong", wc_conflict)
        assert_structurally_valid(self, wc_res.config)
        self.assertTrue(wc_rep.has_errors)
        for p in wc_res.config["proxies"]:
            self.assertEqual(p["labels"]["ferrum-migration/status"], "refused")

        # Method-restricted higher-priority regex overlapping a method-less regex: Ferrum checks allowed_methods
        # after routing and cannot fall through on non-matching methods -> both refused.
        method_conflict = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080
                routes:
                  - name: get-only
                    paths: ["~^/api/.*"]
                    methods: [GET]
                    strip_path: false
                    regex_priority: 100
                  - name: any-method
                    paths: ["~^/api/items/.*"]
                    strip_path: false
                    regex_priority: 0
        """)
        mc_res, mc_rep, _ = migrate("kong", method_conflict)
        assert_structurally_valid(self, mc_res.config)
        self.assertTrue(mc_rep.has_errors)
        for p in mc_res.config["proxies"]:
            self.assertEqual(p["labels"]["ferrum-migration/status"], "refused")

        # Non-integer regex_priority refuses fail-closed.
        bad_rp = repro.replace("regex_priority: 100", "regex_priority: high")
        bad_res, bad_rep, _ = migrate("kong", bad_rp)
        self.assertTrue(bad_rep.has_errors)
        bad_admin = next(p for p in bad_res.config["proxies"] if p["id"].startswith("kong-admin-regex"))
        self.assertEqual(bad_admin["labels"]["ferrum-migration/status"], "refused")

    def test_termination_and_redirect_refuse_preceding_global_and_scoped_controls(self):
        # GHSA-pvhw-w355-wmrc: scoped termination/redirect with global or scoped access controls must refuse
        # (never emit a live termination response that bypasses IP restriction, auth, ACL, or rate limits).
        for label, doc in (
            ("scoped-term-with-scoped-key-auth", {
                "_format_version": "3.0",
                "services": [{
                    "name": "s", "url": "http://s.internal:8080",
                    "routes": [{
                        "name": "r", "paths": ["/secret/"],
                        "plugins": [
                            {"name": "key-auth"},
                            {"name": "request-termination", "config": {"status_code": 200, "body": "secret"}},
                        ],
                    }],
                }],
            }),
            ("scoped-term-with-global-key-auth", {
                "_format_version": "3.0",
                "plugins": [{"name": "key-auth"}],
                "services": [{
                    "name": "s", "url": "http://s.internal:8080",
                    "routes": [{
                        "name": "r", "paths": ["/secret/"],
                        "plugins": [{"name": "request-termination", "config": {"status_code": 200, "body": "secret"}}],
                    }],
                }],
            }),
            ("scoped-redirect-with-global-ip-restriction", {
                "_format_version": "3.0",
                "plugins": [{"name": "ip-restriction", "config": {"allow": ["10.0.0.0/8"]}}],
                "services": [{
                    "name": "s", "url": "http://s.internal:8080",
                    "routes": [{
                        "name": "r", "paths": ["/secret/"],
                        "plugins": [{"name": "redirect", "config": {"status_code": 302, "location": "https://int.example.test/p"}}],
                    }],
                }],
            }),
            ("global-term-with-global-ip-restriction", {
                "_format_version": "3.0",
                "plugins": [
                    {"name": "ip-restriction", "config": {"allow": ["10.0.0.0/8"]}},
                    {"name": "request-termination", "config": {"status_code": 200, "body": "secret"}},
                ],
                "services": [{
                    "name": "s", "url": "http://s.internal:8080",
                    "routes": [{"name": "r", "paths": ["/secret/"]}],
                }],
            }),
        ):
            with self.subTest(case=label):
                res, rep, _ = migrate("kong", yaml.safe_dump(doc), kong_trusted_ips_empty=True)
                assert_structurally_valid(self, res.config)
                self.assertTrue(rep.has_errors)
                proxy = one_proxy(self, res.config, "/secret")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                term = plugin(self, res.config, proxy, "request_termination")["config"]
                self.assertEqual(term["status_code"], 503)
                # Global termination must not leak its protected body into global plugin_configs either.
                self.assertFalse(any(
                    p["plugin_name"] == "request_termination" and p["scope"] == "global"
                    for p in res.config["plugin_configs"]
                ))

        # Without the trusted_ips statement the global ip-restriction itself is refused, which must not let the
        # global termination through either.
        doc = {"_format_version": "3.0",
               "plugins": [{"name": "ip-restriction", "config": {"allow": ["10.0.0.0/8"]}},
                           {"name": "request-termination", "config": {"status_code": 200, "message": "protected"}}],
               "services": [{"name": "s", "url": "http://s.internal:8080",
                             "routes": [{"name": "r", "paths": ["/secret/"]}]}]}
        res, rep, _ = migrate("kong", yaml.safe_dump(doc))
        self.assertIn("kong-client-ip-unverified", codes(rep, "error"))
        self.assertIn("kong-termination-order", codes(rep, "error"))
        self.assertNotIn("protected", json.dumps(res.config))
        self.assertFalse(any(p["plugin_name"] == "request_termination" and p["scope"] == "global"
                             for p in res.config["plugin_configs"]))

        # Global request-termination with route-scoped ip-restriction refuses only the protected route.
        mixed_glob = {
            "_format_version": "3.0",
            "plugins": [{"name": "request-termination", "config": {"status_code": 410, "message": "gone"}}],
            "services": [{
                "name": "s", "url": "http://s.internal:8080",
                "routes": [
                    {"name": "protected", "paths": ["/priv/"],
                     "plugins": [{"name": "ip-restriction", "config": {"allow": ["10.0.0.0/8"]}}]},
                    {"name": "open", "paths": ["/pub/"]},
                ],
            }],
        }
        mg_res, mg_rep, _ = migrate("kong", yaml.safe_dump(mixed_glob), kong_trusted_ips_empty=True)
        assert_structurally_valid(self, mg_res.config)
        self.assertTrue(mg_rep.has_errors)
        self.assertEqual(one_proxy(self, mg_res.config, "/priv")["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, mg_res.config, "/pub")["labels"]["ferrum-migration/status"], "migrated")

        # Standalone request-termination (no controls) still migrates live as terminated.
        plain_term = {
            "_format_version": "3.0",
            "services": [{
                "name": "s", "url": "http://s.internal:8080",
                "routes": [{
                    "name": "maint", "paths": ["/maint/"],
                    "plugins": [{"name": "request-termination", "config": {"status_code": 503, "message": "down"}}],
                }],
            }],
        }
        pt_res, pt_rep, _ = migrate("kong", yaml.safe_dump(plain_term))
        self.assertFalse(pt_rep.has_errors)
        self.assertEqual(one_proxy(self, pt_res.config, "/maint")["labels"]["ferrum-migration/status"], "terminated")

        # Global redirect (priority 779) beats route-level request-termination (priority 2) in Kong; route
        # request-termination must NOT override global redirect, whereas route redirect DOES override it.
        glob_redir_doc = {
            "_format_version": "3.0",
            "plugins": [{"name": "redirect", "config": {"status_code": 301, "location": "https://global.example.test/"}}],
            "services": [{
                "name": "s", "url": "http://s.internal:8080",
                "routes": [
                    {
                        "name": "with-rt", "paths": ["/rt/"],
                        "plugins": [{"name": "request-termination", "config": {"status_code": 410, "message": "gone"}}],
                    },
                    {
                        "name": "with-redir", "paths": ["/rd/"],
                        "plugins": [{"name": "redirect", "config": {"status_code": 302, "location": "https://route.example.test/"}}],
                    },
                ],
            }],
        }
        gr_res, gr_rep, _ = migrate("kong", yaml.safe_dump(glob_redir_doc))
        assert_structurally_valid(self, gr_res.config)
        self.assertFalse(gr_rep.has_errors)
        rt_p = one_proxy(self, gr_res.config, "/rt")
        rt_term = plugin(self, gr_res.config, rt_p, "request_termination")["config"]
        self.assertEqual(rt_term["status_code"], 301)
        self.assertEqual(rt_term["headers"]["location"], "https://global.example.test/")
        rd_p = one_proxy(self, gr_res.config, "/rd")
        rd_term = plugin(self, gr_res.config, rd_p, "request_termination")["config"]
        self.assertEqual(rd_term["status_code"], 302)
        self.assertEqual(rd_term["headers"]["location"], "https://route.example.test/")

    def test_plugin_protocols_filter_stream_only_plugins_on_http_routes(self):
        # Issue #22: stream-only plugins (tcp/tls) never run in Kong's HTTP subsystem and must not be imported
        # onto HTTP routes (global or scoped), while HTTP-eligible protocols apply and malformed ones refuse.
        stream_doc = {
            "_format_version": "3.0",
            "plugins": [
                {"name": "ip-restriction", "protocols": ["tcp", "tls"], "config": {"allow": ["10.0.0.0/8"]}},
                {"name": "rate-limiting", "protocols": ["http", "tcp"], "config": {"minute": 60, "limit_by": "ip"}},
            ],
            "services": [{
                "name": "s", "url": "http://s.internal:8080",
                "routes": [
                    {
                        "name": "r-stream-override",
                        "paths": ["/a/"],
                        "plugins": [
                            {"name": "ip-restriction", "protocols": ["tcp"], "config": {"deny": ["192.0.2.1"]}},
                            {"name": "rate-limiting", "protocols": ["tls"], "config": {"minute": 5, "limit_by": "ip"}},
                        ],
                    },
                    {
                        "name": "r-http-proto",
                        "paths": ["/b/"],
                        "plugins": [
                            {"name": "ip-restriction", "protocols": ["http"], "config": {"allow": ["192.0.2.0/24"]}},
                        ],
                    },
                ],
            }],
        }
        res, rep, _ = migrate("kong", yaml.safe_dump(stream_doc), kong_trusted_ips_empty=True)
        assert_structurally_valid(self, res.config)
        self.assertFalse(rep.has_errors)
        self.assertIn("kong-plugin-stream-only", codes(rep, "info"))
        # Global stream-only ip-restriction was NOT emitted; global http+tcp rate-limiting WAS emitted.
        global_names = [p["plugin_name"] for p in res.config["plugin_configs"] if p["scope"] == "global"]
        self.assertEqual(global_names, ["rate_limiting"])
        # Route /a skipped its stream-only ip-restriction and rate-limiting (leaving no route plugins).
        pa = one_proxy(self, res.config, "/a")
        self.assertEqual(pa["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(own_plugins_of(res.config, pa), [])
        # Route /b kept its HTTP-eligible ip-restriction.
        pb = one_proxy(self, res.config, "/b")
        self.assertEqual([p["plugin_name"] for p in own_plugins_of(res.config, pb)], ["ip_restriction"])

        # Malformed or unrecognized plugin.protocols fails closed.
        for bad_protos in ([], ["bogus"], 42):
            with self.subTest(protocols=bad_protos):
                bad_doc = {
                    "_format_version": "3.0",
                    "services": [{
                        "name": "s", "url": "http://s.internal:8080",
                        "routes": [{
                            "name": "r", "paths": ["/r/"],
                            "plugins": [{"name": "ip-restriction", "protocols": bad_protos, "config": {"allow": ["10.0.0.0/8"]}}],
                        }],
                    }],
                }
                bres, brep, _ = migrate("kong", yaml.safe_dump(bad_doc))
                self.assertTrue(brep.has_errors)
                self.assertEqual(one_proxy(self, bres.config, "/r")["labels"]["ferrum-migration/status"], "refused")


class KongMalformedSettingTest(unittest.TestCase):
    """A setting that cannot be read refuses the route or is reported; it never just disappears."""

    def _convert(self, name, config):
        result, report, _ = migrate("kong", yaml.safe_dump({"_format_version": "3.0", "services": [{
            "name": "s", "url": "http://s.internal", "routes": [{"name": "r", "paths": ["/a"]}],
            "plugins": [{"name": name, "config": config}]}]}))
        return result, report, one_proxy(self, result.config, "/a")

    def test_response_transformations_that_are_dropped_are_reported(self):
        for config, names, kept in (
                ({"remove": {"headers": ["X-Trace", 1]}}, "remove", ["x-trace"]),
                ({"remove": {"headers": ["X-Trace", "X-Debug:v", "bad name"]}}, "remove", ["x-trace"]),
                ({"remove": {"headers": 5}}, "remove", []),
                ({"remove": ["X-Trace"], "rename": ["a:b"], "add": "a:b"}, "add, remove, rename", []),
                ({"replace": ["x"], "append": ["x"]}, "append, replace", []),
                ({"remove": {"headers": False}}, "remove", []),
                ({"remove": {"headers": 0}, "add": {"json": False}}, "add, remove", []),
                ({"add": 0, "rename": False}, "add, rename", []),
                ({"remove": {"headers": ["X-Trace"]}}, None, ["x-trace"]),
                ({"remove": {"headers": []}, "add": None}, None, []),
                ({section: {"headers": {}} for section in ("remove", "rename", "add")}, None, [])):
            with self.subTest(config=config):
                result, report, proxy = self._convert("response-transformer", config)
                removed = [rule["key"] for item in own_plugins_of(result.config, proxy)
                           if item["plugin_name"] == "response_transformer" for rule in item["config"]["rules"]]
                self.assertEqual(removed, kept)
                self.assertEqual([c.message for c in report.caveats if c.code == "kong-response-transformer"],
                                 [f"Some response transformations were not translated: {names}."] if names else [])

    def test_request_transformer_with_a_value_of_the_wrong_type_refuses(self):
        for section in ("remove", "add", "rename", "replace", "append"):
            for name in ("headers", "querystring", "body"):
                for value in (False, 0, 5):
                    with self.subTest(section=section, name=name, value=value):
                        _result, report, proxy = self._convert("request-transformer", {section: {name: value}})
                        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                        self.assertIn(f"'{section}' has a value of an unexpected type",
                                      " ".join(c.message for c in report.caveats))
        for value in ([], {}, None):  # an empty list, also as Lua writes it
            with self.subTest(value=value):
                config = {"remove": {"body": value, "headers": value, "querystring": ["a"]},
                          "rename": {"headers": value}, "add": {"querystring": value}}
                self.assertEqual(self._convert("request-transformer", config)[2]["labels"]["ferrum-migration/status"],
                                 "migrated")

    def test_access_list_of_the_wrong_type_refuses(self):
        for name, entry in (("ip-restriction", "192.0.2.1"), ("acl", "staff")):
            for allow in (False, 0):
                with self.subTest(name=name, allow=allow):
                    _result, report, proxy = self._convert(name, {"allow": allow, "deny": [entry]})
                    self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                    self.assertIn("allow/deny lists have unexpected types", " ".join(c.message for c in report.caveats))

    def test_switch_of_a_plugin_that_is_no_boolean_refuses(self):
        for name, switches, config in (
                ("key-auth", ("key_in_header", "key_in_query", "key_in_body", "hide_credentials"), {}),
                ("basic-auth", ("hide_credentials",), {}), ("jwt", ("secret_is_base64",), {}),
                ("acl", ("include_consumer_groups", "hide_groups_header"), {"allow": ["staff"]}),
                ("cors", ("credentials", "preflight_continue", "private_network"), {"origins": ["https://a.example"]}),
                ("rate-limiting", ("hide_client_headers",), {"minute": 5, "policy": "local"}),
                ("request-size-limiting", ("require_content_length",), {"allowed_payload_size": 5})):
            for switch in switches:
                for value in ("false", "true", 0, [], DECK_SWITCH):
                    with self.subTest(name=name, switch=switch, value=value):
                        _result, report, proxy = self._convert(name, {**config, switch: value})
                        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                        self.assertIn(f"{switch} is not true or false", " ".join(c.message for c in report.caveats))
                self.assertEqual(self._convert(name, {**config, switch: None})[2]["labels"]["ferrum-migration/status"],
                                 "migrated")

    def test_cors_credentials_follow_the_source(self):
        for value in (True, False):
            with self.subTest(value=value):
                result, _report, proxy = self._convert("cors", {
                    "origins": ["https://a.example"], "credentials": value, "private_network": value})
                config, = [item["config"] for item in own_plugins_of(result.config, proxy)
                           if item["plugin_name"] == "cors"]
                self.assertIs(config["allow_credentials"], value)
                self.assertIs(config["allow_private_network"], value)

    def test_plugin_whose_enabled_is_no_boolean_refuses(self):
        def convert(value, level):
            plugin = {"name": "cors", "enabled": value, "config": {"origins": ["https://a.example"]}}
            route = {"name": "r", "paths": ["/a"], **({"plugins": [plugin]} if level == "route" else {})}
            result, report, _ = migrate("kong", yaml.safe_dump({
                "_format_version": "3.0", "services": [{"name": "s", "url": "http://s.internal", "routes": [route]}],
                "plugins": [plugin] if level == "global" else []}))
            return report, one_proxy(self, result.config, "/a")["labels"]["ferrum-migration/status"]
        for level in ("route", "global"):
            for value in ("false", "true", 0, DECK_SWITCH):
                with self.subTest(level=level, value=value):
                    report, status = convert(value, level)
                    self.assertEqual(status, "refused")
                    self.assertIn("enabled is not true or false", " ".join(c.message for c in report.caveats))
            for value in (None, True, False):
                with self.subTest(level=level, value=value):
                    self.assertEqual(convert(value, level)[1], "migrated")

    def test_switch_of_a_route_that_is_no_boolean_refuses(self):
        def convert(name, value):
            result, report, _ = migrate("kong", yaml.safe_dump({"_format_version": "3.0", "services": [{
                "name": "s", "url": "http://s.internal", "routes": [{"name": "r", "paths": ["/a"], name: value}]}]}))
            return report, one_proxy(self, result.config, "/a")
        for name, field in (("strip_path", "strip_listen_path"), ("preserve_host", "preserve_host_header"),
                            ("request_buffering", None)):
            for value in ("false", "true", 0, DECK_SWITCH):
                with self.subTest(name=name, value=value):
                    report, proxy = convert(name, value)
                    self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                    self.assertIn(f"{name} is not true or false", " ".join(c.message for c in report.caveats))
            for value in (None, True, False):
                with self.subTest(name=name, value=value):
                    proxy = convert(name, value)[1]
                    self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                    if field and value is not None:
                        self.assertIs(proxy[field], value)

    def test_route_matcher_of_the_wrong_type_refuses(self):
        def convert(matchers):
            return migrate("kong", yaml.safe_dump({"_format_version": "3.0", "services": [{
                "name": "s", "url": "http://s.internal", "routes": [{"name": "r", "paths": ["/a"], **matchers}]}]}))
        for name in ("headers", "snis", "expression", "sources", "destinations"):
            with self.subTest(name=name):
                result, report, _ = convert({name: False})
                self.assertEqual(one_proxy(self, result.config, "/a")["labels"]["ferrum-migration/status"], "refused")
                self.assertIn(f"a {name} value of the wrong type", " ".join(c.message for c in report.caveats))
        result, _report, _ = convert({"headers": {}, "snis": [], "expression": None, "sources": {}})
        self.assertEqual(one_proxy(self, result.config, "/a")["labels"]["ferrum-migration/status"], "migrated")

    def test_jwt_lifetime_cap_of_any_form_refuses(self):
        for cap in (3600, 3600.5, 0.5, "soon"):
            with self.subTest(cap=cap):
                _result, report, proxy = self._convert("jwt", {"maximum_expiration": cap, "claims_to_verify": ["exp"]})
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("maximum_expiration", " ".join(c.message for c in report.caveats))
        for config in ({"maximum_expiration": 0}, {"maximum_expiration": 0.0}, {"maximum_expiration": None}):
            with self.subTest(config=config):
                self.assertEqual(self._convert("jwt", config)[2]["labels"]["ferrum-migration/status"], "migrated")

    def test_empty_list_of_credential_names_is_not_the_default(self):
        # Kong then looks for the credential nowhere, so Ferrum must not accept one in the default header.
        for name, setting, default in (("jwt", "header_names", "header:Authorization"),
                                       ("key-auth", "key_names", "header:apikey")):
            with self.subTest(name=name):
                result, _report, proxy = self._convert(name, {setting: []})
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertNotIn(default, json.dumps(result.config))
                result, _report, proxy = self._convert(name, {})
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertIn(default, json.dumps(result.config))


class KongRequestSizeStreamingTest(unittest.TestCase):
    # #33: Kong buffers the body and rejects an oversized chunked upload before the upstream; Ferrum streams it up
    # to max_bytes. The mapping must say so, and require_content_length (no Ferrum equivalent) fails closed.
    @staticmethod
    def _convert(config: dict):
        doc = {
            "_format_version": "3.0",
            "services": [{
                "name": "s", "url": "http://s.internal:8080",
                "routes": [{"name": "r", "paths": ["/up"],
                            "plugins": [{"name": "request-size-limiting", "config": config}]}],
            }],
        }
        return migrate("kong", yaml.safe_dump(doc))

    def test_request_size_limiting_reports_the_streaming_difference(self):
        result, report, _ = self._convert({"allowed_payload_size": 64, "size_unit": "kilobytes"})
        proxy = one_proxy(self, result.config, "/up")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, proxy, "request_size_limiting")["config"], {"max_bytes": 65536})
        self.assertIn("kong-request-size-streaming", codes(report, "warning"))
        # Kong's default 128 MB limit is above Ferrum's 10 MiB global default, which still applies.
        result, report, _ = self._convert({})
        msgs = [c.message for c in report.caveats if c.code == "kong-request-size-streaming"]
        self.assertEqual(len(msgs), 1)
        self.assertIn("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", msgs[0])

    def test_require_content_length_is_refused(self):
        result, report, _ = self._convert({"allowed_payload_size": 64, "size_unit": "kilobytes",
                                           "require_content_length": True})
        self.assertTrue(report.has_errors)
        self.assertEqual(one_proxy(self, result.config, "/up")["labels"]["ferrum-migration/status"], "refused")
        result, report, _ = self._convert({"allowed_payload_size": 64, "require_content_length": False})
        self.assertEqual(one_proxy(self, result.config, "/up")["labels"]["ferrum-migration/status"], "migrated")

    def test_limit_beyond_u64_is_refused(self):
        result, report, _ = self._convert({"allowed_payload_size": 1 << 44, "size_unit": "megabytes"})
        self.assertTrue(report.has_errors)
        self.assertEqual(one_proxy(self, result.config, "/up")["labels"]["ferrum-migration/status"], "refused")

class KongSourceDefaultsTest(unittest.TestCase):
    # #48: Kong's service schema defaults connect/read/write timeouts to 60000 ms and retries to 5. An omitted field
    # must carry Kong's default, not Ferrum's (5s/30s/30s, no retry).
    @staticmethod
    def _convert(**service_fields):
        service = {"name": "orders", "host": "orders.internal", "routes": [{"name": "r", "paths": ["/"]}]}
        service.update(service_fields)
        doc = {"_format_version": "3.0", "services": [service],
               "upstreams": [{"name": "orders.internal",
                              "targets": [{"target": "127.0.0.1:8080"}, {"target": "127.0.0.1:8081"}]}]}
        return migrate("kong", yaml.safe_dump(doc))

    def test_omitted_fields_use_kong_defaults(self):
        result, _, _ = self._convert()
        proxy = one_proxy(self, result.config, "/")
        self.assertEqual((proxy["backend_connect_timeout_ms"], proxy["backend_read_timeout_ms"],
                          proxy["backend_write_timeout_ms"]), (60000, 60000, 60000))
        self.assertEqual(proxy["retry"], {"max_retries": 5, "retry_on_connect_failure": True,
                                          "retryable_status_codes": []})

    def test_explicit_values_are_kept(self):
        result, _, _ = self._convert(retries=0, read_timeout=5000)
        proxy = one_proxy(self, result.config, "/")
        self.assertNotIn("retry", proxy)
        self.assertEqual((proxy["backend_connect_timeout_ms"], proxy["backend_read_timeout_ms"]), (60000, 5000))
        result, _, _ = self._convert(retries=2)
        self.assertEqual(one_proxy(self, result.config, "/")["retry"]["max_retries"], 2)

    def test_invalid_numbers_refuse_the_route(self):
        # Ferrum rejects the whole file for a negative retry count (u32); Kong's schema rejects each of these.
        for fields in ({"retries": -1}, {"retries": "many"}, {"retries": 1.5}, {"retries": True}, {"retries": 32768},
                       {"protocol": "grpc", "retries": -1}, {"connect_timeout": -1}, {"read_timeout": "soon"},
                       {"write_timeout": 0.5}, {"port": -1}, {"port": "http"}, {"port": 65536}):
            with self.subTest(fields=fields):
                result, report, _ = self._convert(**fields)
                proxy = one_proxy(self, result.config, "/")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertNotIn("retry", proxy)
                self.assertIn("route-refused", codes(report, "error"))

    def test_port_zero_uses_the_default_port(self):
        # Kong's schema accepts 0 and takes the port from an SRV record; it ignores the port of an upstream.
        for fields, port, reported in (({"port": 0}, 80, True), ({"port": 0, "protocol": "https"}, 443, True),
                                       ({"url": "http://orders.example.test:0"}, 80, True), ({}, 80, False)):
            with self.subTest(fields=fields):
                result, report, _ = self._convert(**{"host": "orders.example.test", **fields})
                proxy = one_proxy(self, result.config, "/")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(proxy["backend_port"], port)
                self.assertEqual("kong-port-zero" in codes(report, "warning"), reported)
        result, report, _ = self._convert(port=0)
        self.assertEqual(one_proxy(self, result.config, "/")["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("kong-port-zero", codes(report))

    def test_retry_count_boundaries(self):
        for retries, emitted, capped in ((1, 1, False), (100, 100, False), (101, 100, True), (32767, 100, True)):
            with self.subTest(retries=retries):
                result, report, _ = self._convert(retries=retries)
                self.assertEqual(one_proxy(self, result.config, "/")["retry"]["max_retries"], emitted)
                self.assertEqual("kong-retries-capped" in codes(report, "warning"), capped)

    def test_zero_timeout_is_reported(self):
        result, report, _ = self._convert(read_timeout=0)
        self.assertNotIn("backend_read_timeout_ms", one_proxy(self, result.config, "/"))
        self.assertIn("kong-timeout-zero", codes(report, "warning"))

    def test_invalid_target_weight_is_reported(self):
        for weight in (-1, "heavy", 1.5):
            with self.subTest(weight=weight):
                result, report, _ = migrate("kong", yaml.safe_dump({
                    "_format_version": "3.0",
                    "services": [{"name": "s", "host": "pool", "routes": [{"name": "r", "paths": ["/"]}]}],
                    "upstreams": [{"name": "pool", "targets": [{"target": "a.internal:80", "weight": weight},
                                                               {"target": "b.internal:80"},
                                                               {"target": "c.internal:80", "weight": 0}]}]}))
                self.assertEqual([t["host"] for t in result.config["upstreams"][0]["targets"]], ["b.internal"])
                self.assertIn("kong-target-invalid", codes(report, "error"))

    def test_unusable_health_check_numbers_are_reported(self):
        for checks in ({"active": {"healthy": {"interval": 0.5}}}, {"active": {"unhealthy": {"interval": -5}}},
                       {"passive": {"unhealthy": {"http_failures": -1}}}):
            with self.subTest(checks=checks):
                result, report, _ = migrate("kong", yaml.safe_dump({
                    "_format_version": "3.0",
                    "services": [{"name": "s", "host": "pool", "routes": [{"name": "r", "paths": ["/"]}]}],
                    "upstreams": [{"name": "pool", "healthchecks": checks, "targets": [{"target": "a.internal:80"}]}]}))
                self.assertNotIn("health_checks", result.config["upstreams"][0])
                self.assertIn("kong-health-checks", codes(report, "warning"))

    def test_rate_limit_above_the_ferrum_maximum_is_capped(self):
        for limit, capped in ((1_000_000, False), (1_000_001, True)):
            with self.subTest(limit=limit):
                result, report, _ = self._convert(plugins=[{"name": "rate-limiting", "config": {
                    "hour": limit, "limit_by": "service"}}])
                self.assertEqual(one_proxy(self, result.config, "/")["labels"]["ferrum-migration/status"], "migrated")
                plugin, = (p for p in result.config["plugin_configs"] if p["plugin_name"] == "rate_limiting")
                self.assertEqual(plugin["config"]["limits"][0]["requests_per_hour"], 1_000_000)
                messages = [c.message for c in report.ordered() if c.code == "kong-rate-limit-capped"]
                self.assertEqual(len(messages), int(capped))
                if capped:
                    self.assertIn("1000001 requests per hour", messages[0])
                    self.assertIn("lower number", messages[0])

    def test_capped_limit_makes_no_promise_across_nodes(self):
        for policy, shared in (("local", False), ("cluster", True), ("redis", True)):
            with self.subTest(policy=policy):
                _, report, _ = self._convert(plugins=[{"name": "rate-limiting", "config": {
                    "hour": 1_000_001, "limit_by": "service", "policy": policy}}])
                message, = (c.message for c in report.ordered() if c.code == "kong-rate-limit-capped")
                self.assertEqual("several Ferrum nodes can admit more in total" in message, shared)
                self.assertEqual("limited earlier" in message, not shared)
                self.assertNotIn("never later", message)

    def test_scoped_limit_overrides_a_capped_global_one(self):
        limiter = {"name": "rate-limiting", "config": {"hour": 1_000_001, "limit_by": "service"}}
        scoped = {"name": "rate-limiting", "config": {"hour": 50, "limit_by": "service"}}
        services = [{"name": "a", "host": "a.internal", "plugins": [scoped],
                     "routes": [{"name": "a", "paths": ["/a"]}]},
                    {"name": "b", "host": "b.internal", "routes": [{"name": "b", "paths": ["/b"]}]}]
        result, report, _ = migrate("kong", yaml.safe_dump({"_format_version": "3.0", "plugins": [limiter],
                                                            "services": services}))
        plugins = {p["id"]: p for p in result.config["plugin_configs"] if p["plugin_name"] == "rate_limiting"}
        for path, expected in (("/a", 50), ("/b", 1_000_000)):
            proxy = one_proxy(self, result.config, path)
            self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
            attached = {entry["plugin_config_id"] for entry in proxy["plugins"]}
            effective = [p for key, p in plugins.items() if key in attached] or \
                [p for p in plugins.values() if p["scope"] == "global"]
            self.assertEqual([p["config"]["limits"][0]["requests_per_hour"] for p in effective], [expected])
        self.assertIn("kong-rate-limit-capped", codes(report, "warning"))

    def test_post_connect_retries_are_reported(self):
        _, report, _ = self._convert()
        self.assertIn("kong-retries-post-connect", codes(report, "warning"))
        _, report, _ = self._convert(retries=0)
        self.assertNotIn("kong-retries-post-connect", codes(report))
        # A service whose only route drops its retries (request_buffering: false) has no migrated retries to describe.
        _, report, _ = self._convert(routes=[{"name": "r", "paths": ["/"], "request_buffering": False}])
        self.assertNotIn("kong-retries-post-connect", codes(report))

    def test_retry_buffering_is_reported_once(self):
        # A Ferrum retry block makes Ferrum hold the request body in memory before the first attempt (ferrum-edge
        # src/proxy/mod.rs: stream_request_body = !has_retry && ...); Kong streams it to the upstream or spools it.
        result, report, _ = self._convert(routes=[{"name": "r", "paths": ["/"]}, {"name": "s", "paths": ["/s"]}])
        self.assertIn("retry", one_proxy(self, result.config, "/s"))
        buffering = [c for c in report.caveats if c.code == "kong-retries-buffering"]
        self.assertEqual(len(buffering), 1)
        self.assertEqual(buffering[0].severity, "warning")
        for text in ("2 route(s)", "in memory", "408", "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES", "256 MiB",
                     "does not resolve gets 502"):
            self.assertIn(text, buffering[0].message)
        self.assertIn("retries: 0", buffering[0].action)
        self.assertEqual(sum(c.code == "kong-retries-post-connect" for c in report.caveats), 1)

    def test_refused_routes_are_not_counted(self):
        # Overlapping regex routes with equal precedence are refused after they are built; their retries never reach
        # the output, so neither retry caveat may describe them.
        _, report, _ = self._convert(routes=[{"name": "r", "paths": ["~/api/.*"], "strip_path": False},
                                             {"name": "s", "paths": ["~/api/v[0-9]"], "strip_path": False}])
        self.assertIn("route-refused", codes(report))
        self.assertFalse(codes(report) & {"kong-retries-buffering", "kong-retries-post-connect"})
        # The emitter refuses routes too (here two method-split routes on one path); the caveats are counted after it.
        _, report, _ = self._convert(routes=[{"name": "r", "paths": ["/"], "methods": ["GET"]},
                                             {"name": "s", "paths": ["/"], "methods": ["POST"]}])
        self.assertIn("route-refused", codes(report))
        self.assertFalse(codes(report) & {"kong-retries-buffering", "kong-retries-post-connect"})

    def test_no_buffering_warning_without_a_retry(self):
        for fields in ({"retries": 0}, {"protocol": "grpc"},
                       {"routes": [{"name": "r", "paths": ["/"], "request_buffering": False}]}):
            with self.subTest(fields=fields):
                result, report, _ = self._convert(**fields)
                self.assertNotIn("retry", one_proxy(self, result.config, "/"))
                self.assertNotIn("kong-retries-buffering", codes(report))

    def test_streamed_requests_get_no_retry(self):
        # A Ferrum retry block buffers the whole request before dispatch; Kong streams gRPC and routes with
        # request_buffering: false, so their retries are reported instead of emitted.
        for fields in ({"protocol": "grpc"}, {"protocol": "grpc", "retries": 3},
                       {"routes": [{"name": "r", "paths": ["/"], "request_buffering": False}]}):
            with self.subTest(fields=fields):
                result, report, _ = self._convert(**fields)
                proxy = one_proxy(self, result.config, "/")
                self.assertNotIn("retry", proxy)
                self.assertEqual(proxy["backend_read_timeout_ms"], 60000)
                self.assertTrue(codes(report, "warning") & {"kong-grpc-retries", "kong-request-buffering-retries"})


class KongRouteOrderTest(unittest.TestCase):
    # Kong orders routes by the number of attributes they match on, Ferrum by host first. Where the two pick different
    # routes for a request, neither route may forward it.
    APP, WILD = "app.example.test", "*.example.test"

    @staticmethod
    def _statuses(guarded: dict, plain: dict, version: str = "3.0", swap: bool = False, **guarded_fields):
        """Emitted status of both routes, and the report; the first route sits on another service with key-auth."""
        services = [
            {"name": "inside", "url": "http://inside.internal:8080",
             "routes": [{"name": "guarded", "plugins": [{"name": "key-auth"}], **guarded, **guarded_fields}]},
            {"name": "outside", "url": "http://outside.internal:8080", "routes": [{"name": "plain", **plain}]}]
        if swap:
            services.reverse()
        result, report, _ = migrate("kong", yaml.safe_dump({"_format_version": version, "services": services}))
        found = {}
        for proxy in result.config["proxies"]:
            status = proxy["labels"]["ferrum-migration/status"]
            if status in ("migrated", "refused"):  # not the synthetic 404 routes for sibling paths
                name = "guarded" if proxy["id"].startswith("kong-guarded") else "plain"
                found.setdefault(name, set()).add(status)
        return found.get("guarded"), found.get("plain"), report

    def _assert_statuses(self, status: str, guarded: dict, plain: dict, **kwargs):
        for swap in (False, True):
            with self.subTest(guarded=guarded, plain=plain, swap=swap, **kwargs):
                guarded_status, plain_status, report = self._statuses(guarded, plain, swap=swap, **kwargs)
                self.assertEqual((guarded_status, plain_status), ({status}, {status}))
                if status == "refused":
                    self.assertIn("route-refused", codes(report, "error"))

    def test_routes_both_gateways_order_alike_are_migrated(self):
        app, wild = {"hosts": [self.APP]}, {"hosts": [self.WILD]}
        for guarded, plain in (
            ({**app, "paths": ["/private"]}, {**app, "paths": ["/"]}),
            ({**app, "paths": ["/private"]}, {"paths": ["/"]}),
            ({**app, "paths": ["/private"]}, app),
            ({**app, "paths": ["/private"]}, {**app, "methods": ["GET"]}),
            (app, {"paths": ["/"]}),
            (app, {"methods": ["GET"]}),
            ({"paths": ["/private"]}, {"paths": ["/"]}),
            ({"paths": ["/private/reports"], "methods": ["GET"]}, {"paths": ["/private"]}),
            ({**wild, "paths": ["/private"]}, {"paths": ["/"]}),
            ({**wild, "paths": ["/private"]}, {**wild, "paths": ["/"]}),
            ({**wild, "paths": ["/private"]}, {"hosts": ["app.other.test"]}),
            ({"paths": ["/private"], "methods": ["GET"]}, {**app, "methods": ["POST"]}),
        ):
            self._assert_statuses("migrated", guarded, plain)

    def test_routes_the_gateways_order_differently_are_refused(self):
        app, wild = {"hosts": [self.APP]}, {"hosts": [self.WILD]}
        get = {"methods": ["GET"]}
        for guarded, plain in (
            ({**wild, "paths": ["/private"]}, app),
            ({**wild, "paths": ["/private"]}, {"hosts": ["App.Example.Test"]}),
            ({"paths": ["/private"], **get}, app),
            ({"paths": ["/private"], **get}, wild),
            ({**wild, "paths": ["/private"], **get}, {**app, "paths": ["/"]}),
            ({"paths": ["/private"], **get}, {"paths": ["/private/reports"]}),
            # Any path of a route counts on its own.
            ({**wild, "paths": ["/other", "/private"]}, app),
        ):
            self._assert_statuses("refused", guarded, plain)

    def test_an_order_that_depends_on_the_kong_router_is_refused(self):
        app, wild = {"hosts": [self.APP]}, {"hosts": [self.WILD]}
        for guarded, plain in (
            ({**wild, "paths": ["/private"]}, {**app, "methods": ["GET"]}),
            ({"paths": ["/private"]}, wild),
            ({**wild, "paths": ["/private/reports"]}, {**app, "paths": ["/private"]}),
            ({**wild, "paths": ["/private/reports"]}, {"hosts": ["*.app.example.test"], "paths": ["/private"]}),
        ):
            self._assert_statuses("refused", guarded, plain)

    def test_formats_before_3_follow_the_same_rules(self):
        app, wild = {"hosts": [self.APP]}, {"hosts": [self.WILD]}
        self._assert_statuses("migrated", {**app, "paths": ["/private"]}, app, version="2.1")
        self._assert_statuses("refused", {**wild, "paths": ["/private"]}, app, version="2.1")
        self._assert_statuses("refused", {**wild, "paths": ["/private"]}, {**app, "methods": ["GET"]}, version="2.1")
        # Some of the older Kong versions also order plain paths by regex_priority.
        longer = {"paths": ["/private/reports"], "regex_priority": 0}
        shorter = {"paths": ["/private"], "regex_priority": 5}
        self._assert_statuses("refused", longer, shorter, version="2.1")
        self._assert_statuses("migrated", longer, shorter, version="3.0")

    def test_regex_routes_follow_the_same_router_rules(self):
        by_host = {"hosts": [self.WILD], "paths": ["~/private/.*"], "strip_path": False, "regex_priority": 5}
        by_method = {"methods": ["GET"], "paths": ["~/private/r.*"], "strip_path": False, "regex_priority": 0}
        self._assert_statuses("migrated", by_host, by_method)
        self._assert_statuses("refused", {**by_host, "regex_priority": 0}, {**by_method, "regex_priority": 5})

    def test_routes_that_handle_requests_alike_are_migrated(self):
        def statuses(first: dict, second: dict) -> set[str]:
            routes = [{"name": "one", "hosts": [self.WILD], "paths": ["/private"], "strip_path": False, **first},
                      {"name": "two", "hosts": [self.APP], "strip_path": False, **second}]
            result, _, _ = migrate("kong", yaml.safe_dump({"_format_version": "3.0", "services": [
                {"name": "shop", "url": "http://shop.internal:8080", "routes": routes}]}))
            return {proxy["labels"]["ferrum-migration/status"] for proxy in result.config["proxies"]}

        self.assertEqual(statuses({}, {}), {"migrated"})
        for change in ({"strip_path": True}, {"preserve_host": True}, {"plugins": [{"name": "key-auth"}]},
                       {"plugins": [{"name": "ldap-auth"}]}, {"protocols": ["https"]}):
            with self.subTest(change=change):
                self.assertEqual(statuses(change, {}), {"refused"})


class KongConsumerHeadersTest(unittest.TestCase):
    # #34: Kong's auth plugins send X-Consumer-ID / X-Credential-Identifier upstream, and acl sends
    # X-Consumer-Groups unless hide_groups_header is true (default false). Ferrum sends only
    # X-Consumer-Username and X-Consumer-Custom-Id, so each migrated auth/acl plugin must say so.
    @staticmethod
    def _convert(plugins: list[dict]):
        doc = {
            "_format_version": "3.0",
            "consumers": [{"username": "test-only-alice", "acls": [{"group": "partners"}]}],
            "services": [{
                "name": "s", "url": "http://s.internal:8080",
                "routes": [{"name": "r", "paths": ["/r"], "plugins": plugins}],
            }],
        }
        return migrate("kong", yaml.safe_dump(doc))

    def test_each_auth_plugin_reports_the_missing_consumer_headers(self):
        for auth in (
            {"name": "key-auth", "config": {"key_names": ["apikey"]}},
            {"name": "basic-auth", "config": {}},
            {"name": "jwt", "config": {"uri_param_names": []}},
        ):
            with self.subTest(plugin=auth["name"]):
                result, report, _ = self._convert([auth])
                self.assertEqual(one_proxy(self, result.config, "/r")["labels"]["ferrum-migration/status"], "migrated")
                self.assertIn("kong-consumer-headers", codes(report, "warning"))
                caveat = next(c for c in report.caveats if c.code == "kong-consumer-headers")
                self.assertIn("X-Consumer-ID", caveat.message)
                self.assertIn("X-Credential-Identifier", caveat.message)

    def test_default_acl_reports_the_missing_groups_header(self):
        for config, reported in (
            ({"allow": ["partners"]}, True),
            ({"allow": ["partners"], "hide_groups_header": False}, True),
            ({"allow": ["partners"], "hide_groups_header": True}, False),
        ):
            with self.subTest(config=config):
                plugins = [{"name": "key-auth", "config": {"key_names": ["apikey"]}},
                           {"name": "acl", "config": config}]
                result, report, _ = self._convert(plugins)
                proxy = one_proxy(self, result.config, "/r")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual("kong-acl-header" in codes(report, "warning"), reported)
                self.assertNotIn("kong-acl-header", codes(report, "info"))

    def test_a_route_without_auth_has_no_consumer_header_caveat(self):
        _result, report, _ = self._convert([{"name": "cors", "config": {"origins": ["https://a.example"]}}])
        self.assertNotIn("kong-consumer-headers", codes(report))



class KongClientIpTest(unittest.TestCase):
    """Kong evaluates ip-restriction, rate-limiting by IP and hash_on: ip against the address NGINX's realip module
    resolves from kong.conf trusted_ips / real_ip_header / real_ip_recursive, which the declarative input does not
    contain. Ferrum uses the socket peer unless FERRUM_TRUSTED_PROXIES is set, which matches Kong only with an empty
    trusted_ips: without the operator's statement such controls are refused (fail closed)."""

    def doc(self, plugins=(), route_plugins=(), global_plugins=(), upstream=None):
        service = {"name": "admin", "url": "http://admin.internal:8080",
                   "routes": [{"name": "admin", "paths": ["/admin/"], "plugins": list(route_plugins)},
                              {"name": "public", "paths": ["/public/"]}],
                   "plugins": list(plugins)}
        document = {"_format_version": "3.0", "services": [service], "plugins": list(global_plugins)}
        if upstream is not None:
            service["host"] = "pool"
            service.pop("url")
            document["upstreams"] = [dict({"name": "pool", "targets": [{"target": "a.internal:8080"},
                                                                       {"target": "b.internal:8080"}]}, **upstream)]
        return yaml.safe_dump(document)

    def status(self, result, path):
        proxy = next(p for p in result.config["proxies"] if p["listen_path"].rstrip("/") == path)
        names = [plugin["plugin_name"] for plugin in own_plugins_of(result.config, proxy)]
        return proxy["labels"]["ferrum-migration/status"], names

    def test_ip_restriction_without_the_statement_is_refused(self):
        restriction = {"name": "ip-restriction", "config": {"allow": ["10.0.0.0/8"]}}
        for where in ("route", "service", "global"):
            with self.subTest(where=where):
                text = self.doc(route_plugins=[restriction] if where == "route" else (),
                                plugins=[restriction] if where == "service" else (),
                                global_plugins=[restriction] if where == "global" else ())
                result, report, _ = migrate("kong", text)
                self.assertIn("kong-client-ip-unverified", codes(report, "error"))
                [error] = [c for c in report.caveats if c.code == "kong-client-ip-unverified"]
                self.assertIn("--assert-kong-trusted-ips-empty", error.action)
                self.assertIn("trusted_ips", error.action)
                status, names = self.status(result, "/admin")
                self.assertEqual(status, "refused")
                self.assertNotIn("ip_restriction", names)
                public_status, _names = self.status(result, "/public")
                # A route the plugin does not apply to stays migrated.
                self.assertEqual(public_status, "migrated" if where == "route" else "refused")
                self.assertNotIn("ip_restriction", json.dumps(result.config["plugin_configs"]))

    def test_rate_limiting_by_ip_without_the_statement_is_refused(self):
        limit = {"name": "rate-limiting", "config": {"minute": 60, "limit_by": "ip"}}
        result, report, _ = migrate("kong", self.doc(route_plugins=[limit]))
        self.assertIn("kong-client-ip-unverified", codes(report, "error"))
        self.assertEqual(self.status(result, "/admin")[0], "refused")
        # Other limit_by values do not key on the client address by configuration.
        for limit_by in ("consumer", "service"):
            with self.subTest(limit_by=limit_by):
                limit = {"name": "rate-limiting", "config": {"minute": 60, "limit_by": limit_by}}
                result, report, _ = migrate("kong", self.doc(route_plugins=[limit]))
                self.assertNotIn("kong-client-ip-unverified", codes(report))
                self.assertEqual(self.status(result, "/admin"), ("migrated", ["rate_limiting"]))

    def test_statement_that_trusted_ips_is_empty_migrates_the_controls(self):
        restriction = {"name": "ip-restriction", "config": {"allow": ["10.0.0.0/8"], "deny": ["10.9.0.0/16"]}}
        limit = {"name": "rate-limiting", "config": {"minute": 60, "limit_by": "ip"}}
        result, report, plan = migrate("kong", self.doc(route_plugins=[restriction, limit]),
                                       kong_trusted_ips_empty=True)
        self.assertFalse(report.has_errors, report.caveats)
        self.assertIn("kong-trusted-ips-asserted", codes(report, "warning"))
        status, names = self.status(result, "/admin")
        self.assertEqual(status, "migrated")
        self.assertEqual(sorted(names), ["ip_restriction", "rate_limiting"])
        restriction_config = next(p for p in result.config["plugin_configs"] if p["plugin_name"] == "ip_restriction")
        self.assertEqual(restriction_config["config"], {"allow": ["10.0.0.0/8"], "deny": ["10.9.0.0/16"]})
        # The connection's address is what Kong evaluated: no trusted proxies are configured or suggested.
        self.assertEqual(plan.settings.trusted_proxies, [])
        # Without client-IP controls the statement is not relied on and not reported.
        _result, report, _ = migrate("kong", self.doc(), kong_trusted_ips_empty=True)
        self.assertNotIn("kong-trusted-ips-asserted", codes(report))

    def test_hash_on_ip_reports_the_dependency(self):
        upstream = {"algorithm": "consistent-hashing", "hash_on": "ip"}
        result, report, _ = migrate("kong", self.doc(upstream=upstream))
        self.assertIn("kong-client-ip-hash", codes(report, "warning"))
        self.assertFalse(report.has_errors, report.caveats)
        self.assertEqual(self.status(result, "/admin")[0], "migrated")
        result, report, _ = migrate("kong", self.doc(upstream=upstream), kong_trusted_ips_empty=True)
        self.assertNotIn("kong-client-ip-hash", codes(report))
        self.assertIn("kong-trusted-ips-asserted", codes(report, "warning"))

    def test_statement_field_keeps_positional_construction(self):
        from ferrum_migration.limits import Limits
        from ferrum_migration.report import Report
        from ferrum_migration.sources.common import SourceContext
        context = SourceContext(Report("kong", "x"), Limits(), False, False, True)
        self.assertTrue(context.kubernetes_service_discovery)
        self.assertFalse(context.kong_trusted_ips_empty)

    def test_input_without_client_ip_controls_is_unchanged(self):
        result, report, _ = migrate("kong", self.doc())
        self.assertFalse({"kong-client-ip-unverified", "kong-client-ip-hash", "kong-trusted-ips-asserted"}
                         & codes(report))
        self.assertEqual(self.status(result, "/admin")[0], "migrated")


class KongMappedIpEntriesTest(unittest.TestCase):
    """Kong's matcher compares an IPv4 client with IPv4 entries only and a mapped client (``::ffff:a.b.c.d``) with
    IPv6 entries only; Ferrum folds a mapped entry of /96 or longer, and a mapped client, into IPv4. The translation
    is never looser than Kong."""

    def convert(self, config, where="route"):
        restriction = {"name": "ip-restriction", "config": config}
        service = {"name": "admin", "url": "http://admin.internal:8080",
                   "routes": [{"name": "admin", "paths": ["/admin/"],
                               "plugins": [restriction] if where == "route" else []},
                              {"name": "public", "paths": ["/public/"]}]}
        document = {"_format_version": "3.0", "services": [service],
                    "plugins": [restriction] if where == "global" else []}
        return migrate("kong", yaml.safe_dump(document), kong_trusted_ips_empty=True)

    @staticmethod
    def restriction(result):
        proxy = next(p for p in result.config["proxies"] if p["listen_path"].rstrip("/") == "/admin")
        configs = [p["config"] for p in plugins_of(result.config, proxy) if p["plugin_name"] == "ip_restriction"]
        return proxy["labels"]["ferrum-migration/status"], configs

    def mapped_caveats(self, report):
        return [c for c in report.caveats if c.code == "kong-ip-restriction-mapped"]

    def test_mapped_allow_entries_kong_never_matches_are_left_out(self):
        cases = [
            # Before the fix the mapped entry was emitted and Ferrum read it as 10.0.0.0/8.
            ({"allow": ["::ffff:10.0.0.0/104", "192.0.2.1"]}, {"allow": ["192.0.2.1"]}, "::ffff:10.0.0.0/104"),
            ({"allow": ["::ffff:10.0.0.0/104", "2001:db8::/32", "192.0.2.0/24"], "deny": ["192.0.2.7"]},
             {"allow": ["2001:db8::/32", "192.0.2.0/24"], "deny": ["192.0.2.7"]}, "::ffff:10.0.0.0/104"),
            ({"allow": ["::FFFF:A00:1", "192.0.2.1"]}, {"allow": ["192.0.2.1"]}, "::ffff:10.0.0.1"),
            # Every allow entry mapped: Kong admits no IPv4 client, so the plugin denies every client.
            ({"allow": ["::ffff:10.0.0.0/104"]}, {"deny": ["0.0.0.0/0", "::/0"]}, "::ffff:10.0.0.0/104"),
            ({"allow": ["::ffff:0:0/96"], "deny": ["192.0.2.1"]}, {"deny": ["0.0.0.0/0", "::/0"]},
             "::ffff:0.0.0.0/96"),
            ({"allow": ["::ffff:10.0.0.0/104"], "deny": ["::/0"]}, {"deny": ["0.0.0.0/0", "::/0"]},
             "::ffff:10.0.0.0/104"),
        ]
        for config, expected, label in cases:
            with self.subTest(config=config):
                result, report, _ = self.convert(config)
                self.assertFalse(report.has_errors, report.caveats)
                self.assertEqual(self.restriction(result), ("migrated", [expected]))
                [warning] = self.mapped_caveats(report)
                self.assertEqual(warning.severity, "warning")
                self.assertIn(f"({label})", warning.message)

    def test_mapped_deny_entries_are_kept_as_stricter(self):
        cases = [
            ({"deny": ["::ffff:10.0.0.0/104"]}, {"deny": ["::ffff:10.0.0.0/104"]}),
            ({"deny": ["::ffff:a00:1", "192.0.2.0/24"]}, {"deny": ["::ffff:10.0.0.1", "192.0.2.0/24"]}),
            ({"allow": ["10.0.0.0/8"], "deny": ["::ffff:10.9.0.0/112"]},
             {"allow": ["10.0.0.0/8"], "deny": ["::ffff:10.9.0.0/112"]}),
            # Folded to 0.0.0.0/0 by Ferrum, so it also covers the mapped part of ::/0.
            ({"deny": ["::ffff:0:0/96", "::/0"]}, {"deny": ["::ffff:0.0.0.0/96", "::/0"]}),
        ]
        for config, expected in cases:
            with self.subTest(config=config):
                result, report, _ = self.convert(config)
                self.assertFalse(report.has_errors, report.caveats)
                self.assertEqual(self.restriction(result), ("migrated", [expected]))
                [warning] = self.mapped_caveats(report)
                self.assertIn("stricter", warning.message)

    def test_wide_ipv6_deny_without_ipv4_entries_is_refused(self):
        for deny in (["::/0"], ["::/80"], ["::fffe:0:0/95"], ["2001:db8::/32", "::/0"],
                     ["::ffff:10.0.0.0/104", "::/0"]):
            for where in ("route", "global"):
                with self.subTest(deny=deny, where=where):
                    result, report, _ = self.convert({"deny": deny}, where=where)
                    self.assertIn("kong-ip-restriction-ipv6-deny", codes(report, "error"))
                    [error] = [c for c in report.caveats if c.code == "kong-ip-restriction-ipv6-deny"]
                    self.assertIn("IPv4 entry", error.action)
                    self.assertEqual(self.restriction(result), ("refused", []))
                    self.assertNotIn("ip_restriction", json.dumps(result.config["plugin_configs"]))

    def test_wide_ipv6_deny_that_ferrum_reproduces_is_kept(self):
        cases = [
            # An IPv4 entry states what IPv4 clients get.
            {"deny": ["::/0", "192.0.2.0/24"]},
            {"allow": ["10.0.0.0/8"], "deny": ["::/0"]},
            {"deny": ["::/0", "0.0.0.0/0"]},
            # A non-empty allow list without IPv4 entries denies every IPv4 client in both.
            {"allow": ["2001:db8::/32"], "deny": ["::/0"]},
            # An IPv6 deny that holds no mapped address.
            {"deny": ["2001:db8::/32"]},
        ]
        for config in cases:
            with self.subTest(config=config):
                result, report, _ = self.convert(config)
                self.assertFalse(report.has_errors, report.caveats)
                self.assertEqual(self.restriction(result), ("migrated", [config]))
                self.assertEqual(self.mapped_caveats(report), [])


class KongFailoverTargetsTest(unittest.TestCase):
    # #38: Kong 3.12+ failover targets take traffic only when every regular target is unhealthy. Ferrum has no
    # standby targets, so they must not join the regular pool.
    @staticmethod
    def _convert(targets: list, algorithm: str = "round-robin"):
        doc = {
            "_format_version": "3.0",
            "services": [{"name": "shop", "host": "shop-pool",
                          "routes": [{"name": "r", "hosts": ["shop.example.com"]}]}],
            "upstreams": [{"name": "shop-pool", "algorithm": algorithm, "targets": targets}],
        }
        return migrate("kong", yaml.safe_dump(doc))

    def _targets(self, result):
        proxy = one_proxy(self, result.config, None, "shop.example.com")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return [(t["host"], t["port"]) for t in upstream_of(result.config, proxy)["targets"]]

    def test_failover_target_is_left_out_of_the_pool_with_a_warning(self):
        result, report, _ = self._convert([{"target": "127.0.0.1:62684", "weight": 100},
                                           {"target": "127.0.0.1:62685", "weight": 100, "failover": True}])
        self.assertEqual(self._targets(result), [("127.0.0.1", 62684)])
        self.assertIn("kong-upstream-failover", codes(report, "warning"))

    def test_regular_targets_control(self):
        for failover in (False, None):
            with self.subTest(failover=failover):
                second = {"target": "127.0.0.1:62685", "weight": 100}
                if failover is not None:
                    second["failover"] = failover
                result, report, _ = self._convert([{"target": "127.0.0.1:62684", "weight": 100}, second])
                self.assertEqual(self._targets(result), [("127.0.0.1", 62684), ("127.0.0.1", 62685)])
                self.assertNotIn("kong-upstream-failover", codes(report))

    def test_consistent_hashing_never_uses_failover_targets(self):
        # Kong ignores failover targets entirely with consistent-hashing, so leaving them out is exact.
        result, report, _ = self._convert([{"target": "127.0.0.1:62684"}, {"target": "127.0.0.1:62686"},
                                           {"target": "127.0.0.1:62685", "failover": True}],
                                          algorithm="consistent-hashing")
        self.assertEqual(self._targets(result), [("127.0.0.1", 62684), ("127.0.0.1", 62686)])
        self.assertNotIn("kong-upstream-failover", codes(report))

    def test_only_failover_targets_refuses_the_route(self):
        result, report, _ = self._convert([{"target": "127.0.0.1:62685", "failover": True}])
        proxy = one_proxy(self, result.config, None, "shop.example.com")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("kong-upstream-failover", codes(report, "warning"))

    def test_non_boolean_failover_is_not_added_to_the_pool(self):
        result, report, _ = self._convert([{"target": "127.0.0.1:62684"},
                                           {"target": "127.0.0.1:62685", "failover": "yes"}])
        self.assertEqual(self._targets(result), [("127.0.0.1", 62684)])
        self.assertIn("kong-target-invalid", codes(report, "error"))


class KongHashFallbackTest(unittest.TestCase):
    # #41: Kong hashes on hash_fallback when the primary header/cookie is missing. Ferrum hashes on one key and falls
    # back to the client IP, so a non-IP fallback must be reported.
    @staticmethod
    def _convert(**upstream_fields):
        upstream = {"name": "pool", "algorithm": "consistent-hashing", "hash_on": "header",
                    "hash_on_header": "X-Tenant",
                    "targets": [{"target": "a.example:8080"}, {"target": "b.example:8080"}]}
        upstream.update(upstream_fields)
        doc = {"_format_version": "3.0",
               "services": [{"name": "s", "host": "pool", "routes": [{"hosts": ["app.example"]}]}],
               "upstreams": [upstream]}
        return migrate("kong", yaml.safe_dump(doc))

    def test_header_fallback_is_reported(self):
        for header in ("X-Team", "X-Group"):
            with self.subTest(header=header):
                result, report, _ = self._convert(hash_fallback="header", hash_fallback_header=header)
                self.assertEqual(result.config["upstreams"][0]["hash_on"], "header:x-tenant")
                self.assertIn("kong-hash-fallback", codes(report, "warning"))

    def test_other_non_ip_fallbacks_are_reported(self):
        for fallback in ("consumer", "query_arg", "uri_capture", "path", "cookie"):
            with self.subTest(fallback=fallback):
                _, report, _ = self._convert(hash_fallback=fallback)
                self.assertIn("kong-hash-fallback", codes(report, "warning"))

    def test_ip_and_no_fallback_are_not_reported(self):
        # Ferrum falls back to the client IP when the header is missing, which is exactly hash_fallback: ip.
        for fields in ({}, {"hash_fallback": "none"}, {"hash_fallback": "ip"},
                       {"hash_on": "ip", "hash_on_header": None, "hash_fallback": "header",
                        "hash_fallback_header": "X-Team"}):
            with self.subTest(fields=fields):
                _, report, _ = self._convert(**fields)
                self.assertNotIn("kong-hash-fallback", codes(report))


class KongForwardedHeadersTest(unittest.TestCase):
    """Kong replaces the client's X-Forwarded-Port, -Path and -Prefix for every backend; Ferrum passes them on."""

    def convert(self, route, plugins=(), global_plugins=()):
        doc = {"_format_version": "3.0", "plugins": list(global_plugins), "services": [{
            "name": "s", "url": "http://s.internal:8080",
            "routes": [{"name": "r", "plugins": list(plugins), **route}]}]}
        result, report, _ = migrate("kong", json.dumps(doc), fmt="json")
        assert_structurally_valid(self, result.config)
        [proxy] = [p for p in result.config["proxies"] if p.get("backend_host") == "s.internal"]
        transformers = [p for p in plugins_of(result.config, proxy) if p["plugin_name"] == "request_transformer"]
        self.assertEqual(len(transformers), 1)
        return [(r["operation"], r["key"], r.get("value")) for r in transformers[0]["config"]["rules"]], result, report

    REMOVED = [("remove", "x-forwarded-port", None), ("remove", "x-forwarded-path", None)]

    def test_values_of_the_client_are_replaced(self):
        for route, prefix in (
            ({"paths": ["/api/"]}, ("update", "x-forwarded-prefix", "/api/")),
            ({"paths": ["/api/"], "strip_path": False}, ("remove", "x-forwarded-prefix", None)),
            ({"paths": ["/"]}, ("remove", "x-forwarded-prefix", None)),
            ({"hosts": ["app.example.test"]}, ("remove", "x-forwarded-prefix", None)),
            ({"paths": ["~/v[0-9]+$"], "strip_path": False}, ("remove", "x-forwarded-prefix", None)),
        ):
            with self.subTest(route=route):
                rules, _result, report = self.convert(route)
                self.assertEqual(rules, [*self.REMOVED, prefix])
                self.assertIn("kong-forwarded-headers", codes(report, "warning"))

    def test_rules_follow_the_transformer_of_the_route(self):
        # Kong writes these headers after its plugins ran, so a plugin's own value never reaches the backend.
        plugin_config = {"name": "request-transformer", "config": {
            "add": {"headers": ["X-Forwarded-Port:8443", "X-Gateway:kong"]}}}
        expected = [("add", "x-forwarded-port", "8443"), ("add", "x-gateway", "kong"), *self.REMOVED,
                    ("remove", "x-forwarded-prefix", None)]
        rules, _result, _report = self.convert({"paths": ["/"]}, plugins=[plugin_config])
        self.assertEqual(rules, expected)
        # A route's transformer replaces a global one in Ferrum, so the global rules move to the route.
        rules, _result, _report = self.convert({"paths": ["/"]}, global_plugins=[plugin_config])
        self.assertEqual(rules, expected)

    def test_routes_share_one_instance(self):
        doc = {"_format_version": "3.0", "services": [{"name": "s", "url": "http://s.internal:8080", "routes": [
            {"name": f"r{i}", "paths": [f"/r{i}/"], "strip_path": False} for i in range(3)]}]}
        result, _report, _ = migrate("kong", json.dumps(doc), fmt="json")
        self.assertEqual([p["scope"] for p in result.config["plugin_configs"]
                          if p["plugin_name"] == "request_transformer"], ["proxy_group"])


class KongRefusedRouteCoverageTest(unittest.TestCase):
    """The hosts and paths a refused route matched stay closed, whatever other routes share them."""

    def _convert(self, *routes):
        doc = {"_format_version": "3.0", "services": [{
            "name": "app", "url": "http://app.internal:8080",
            "routes": [{"protocols": ["http"], "strip_path": False, **route} for route in routes]}]}
        result, report, _ = migrate("kong", json.dumps(doc), fmt="json")
        assert_structurally_valid(self, result.config)
        return result.config, report

    def test_trailing_wildcard_host_keeps_the_other_hosts_closed(self):
        admin = {"name": "admin", "hosts": ["app.example.test", "app.*"], "paths": ["/admin/"],
                 "plugins": [{"name": "key-auth"}]}
        config, report = self._convert(admin, {"name": "main", "hosts": ["app.example.test"]},
                                       {"name": "shop", "hosts": ["app.example.org"], "paths": ["/shop"]})
        self.assertEqual(answer(config, "app.example.test", "/admin/users"), "refused")
        self.assertEqual(answer(config, "app.example.test", "/"), "migrated")
        self.assertEqual(answer(config, "app.example.org", "/shop"), "migrated")  # no path in common
        self.assertIn("route-refused", codes(report, "error"))
        # app.* also matches names under *.example.test.
        config, _ = self._convert(admin, {"name": "other", "hosts": ["*.example.test"], "paths": ["/admin/users"]})
        self.assertEqual(answer(config, "www.example.test", "/admin/users"), "refused")

    def test_named_host_merged_with_a_route_for_any_host_stays_closed(self):
        config, _ = self._convert(
            {"name": "admin", "hosts": ["admin.example.test"], "paths": ["/"], "plugins": [{"name": "key-auth"}]},
            {"name": "default", "paths": ["/"]},
            {"name": "api", "paths": ["/api/"]})
        for path in ("/", "/api/users"):
            self.assertEqual(answer(config, "admin.example.test", path), "refused")
        self.assertEqual(answer(config, "www.example.test", "/api/users"), "migrated")

    def test_sibling_path_of_a_named_route_is_not_served_by_a_route_for_any_host(self):
        config, report = self._convert(
            {"name": "api", "hosts": ["app.example.test"], "paths": ["/api"], "plugins": [{"name": "key-auth"}]},
            {"name": "docs", "paths": ["/api-docs"]})
        self.assertEqual(answer(config, "app.example.test", "/api/users"), "migrated")
        self.assertEqual(answer(config, "app.example.test", "/api-docs"), "prefix-guard")
        self.assertEqual(answer(config, "www.example.test", "/api-docs"), "migrated")
        self.assertIn("prefix-string-siblings", codes(report, "error"))


class KongUnrepresentableAccessControlTest(unittest.TestCase):
    """An access setting Ferrum cannot enforce refuses its route instead of being dropped from it."""

    @staticmethod
    def _convert(name, config, **kwargs):
        return migrate("kong", yaml.safe_dump({"_format_version": "3.0", "services": [{
            "name": "s", "url": "http://s.internal:8080", "routes": [
                {"name": "guarded", "paths": ["/guarded"], "plugins": [{"name": name, "config": config}]},
                {"name": "open", "paths": ["/open"]}]}]}), kong_trusted_ips_empty=True, **kwargs)

    def _assert_only_the_guarded_route_is_refused(self, name, config, reason):
        result, report, _ = self._convert(name, config)
        guarded = one_proxy(self, result.config, "/guarded")
        self.assertEqual(guarded["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(plugin(self, result.config, guarded, "request_termination")["config"]["status_code"], 503)
        self.assertEqual(one_proxy(self, result.config, "/open")["labels"]["ferrum-migration/status"], "migrated")
        refusals = [c.message for c in report.caveats if c.code == "route-refused" and c.severity == "error"]
        self.assertEqual(len(refusals), 1)
        self.assertIn(reason, refusals[0])

    def test_jwt_settings_that_would_verify_tokens_differently_refuse_the_route(self):
        for config, reason in (
                ({"secret_is_base64": True}, "secret_is_base64"),
                ({"maximum_expiration": 3600, "claims_to_verify": ["exp"]}, "maximum_expiration"),
                ({"header_names": ["authorization", "x-token"]}, "several token headers"),
                ({"header_names": ["x token"]}, "not a valid HTTP header token"),
                ({"claims_to_verify": {"exp": True}}, "claims_to_verify has unexpected types")):
            with self.subTest(config=config):
                self._assert_only_the_guarded_route_is_refused("jwt", config, reason)

    def test_jwt_requires_exactly_the_claims_kong_verified(self):
        # Kong rejects a token without a claim that claims_to_verify names; without the setting it checks neither.
        for claims, expected in ((None, (False, None)), (["exp"], (True, None)), (["nbf"], (False, True)),
                                 (["exp", "nbf"], (True, True))):
            with self.subTest(claims=claims):
                result, _report, _ = self._convert("jwt", {} if claims is None else {"claims_to_verify": claims})
                config = plugin(self, result.config, one_proxy(self, result.config, "/guarded"), "jwt_auth")["config"]
                self.assertEqual((config["require_exp"], config.get("require_nbf")), expected)

    def test_access_plugin_that_cannot_be_enforced_refuses_the_route(self):
        # One bad ip-restriction entry refuses the whole list: dropping only that entry would open a deny list.
        for name, config, reason in (
                ("key-auth", {"key_in_header": False, "key_in_query": False, "key_in_body": True},
                 "no key location is enabled"),
                ("key-auth", {"key_names": ["api key"]}, "not a valid header/query token"),
                ("key-auth", {"key_names": ["k1", "k2", "k3", "k4", "k5"]}, "more than 8 key locations"),
                ("acl", {}, "ACL without allow or deny groups"),
                ("acl", {"allow": 5}, "allow/deny lists have unexpected types"),
                ("acl", {"allow": ["staff"], "include_consumer_groups": True}, "include_consumer_groups"),
                ("rate-limiting", {}, "no rate-limit window configured"),
                ("rate-limiting", {"second": 5, "minute": 0}, "minute limit is not a positive integer"),
                ("rate-limiting", {"minute": True}, "minute limit is not a positive integer"),
                ("rate-limiting", {"minute": 5, "limit_by": "credential"}, "limit_by"),
                ("rate-limiting", {"minute": 5, "limit_by": "header", "header_name": "x-tenant"}, "limit_by"),
                ("ip-restriction", {}, "no allow or deny entries"),
                ("ip-restriction", {"allow": ["10.0.0.0/33"]}, "an IP/CIDR entry is not valid"),
                ("ip-restriction", {"deny": ["192.0.2.7", "not-an-address"]}, "an IP/CIDR entry is not valid")):
            with self.subTest(name=name, config=config):
                self._assert_only_the_guarded_route_is_refused(name, config, reason)

    def test_acl_membership_of_an_unknown_consumer_refuses_the_acl_routes(self):
        # The group belongs to someone the input does not show, so who passes the ACL is unknown.
        result, report, _ = migrate("kong", textwrap.dedent("""
            _format_version: "3.0"
            services:
            - name: s
              url: http://s.internal:8080
              routes:
              - name: guarded
                paths: [/guarded]
                plugins: [{name: key-auth}, {name: acl, config: {deny: [suspended]}}]
              - {name: open, paths: [/open]}
            consumers:
            - {username: alice, keyauth_credentials: [{key: test-only-key-alice-0001}]}
            acls: [{consumer: nobody, group: suspended}]
        """), include_secrets=True)
        self.assertIn("kong-acl-unresolved", codes(report, "error"))
        self.assertEqual(one_proxy(self, result.config, "/guarded")["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, result.config, "/open")["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(result.secrets_emitted, 0)
        self.assertNotIn("test-only-key-alice-0001", json.dumps(result.config))

    def test_expression_route_refuses_the_routes_it_may_take_requests_from(self):
        # The expression is not parsed, so it may match any request, and Kong may prefer it to every other route.
        result, report, _ = migrate("kong", textwrap.dedent("""
            _format_version: "3.0"
            services:
            - name: s
              url: http://s.internal:8080
              routes:
              - {name: by-path, paths: [/reports]}
              - {name: by-expression, expression: 'http.path ^= "/reports/private"', priority: 100}
        """))
        self.assertEqual(live_routes(result.config), [])
        for path in ("/reports", "/reports/private/1", "/elsewhere"):
            with self.subTest(path=path):
                self.assertEqual(answer(result.config, "any.example.test", path), "refused")
        self.assertIn("route-refused", codes(report, "error"))

    def test_response_transformer_keeps_header_rules_and_names_what_it_drops(self):
        result, report, _ = self._convert("response-transformer", {
            "remove": {"headers": ["X-Powered-By"], "json": ["password"]},
            "rename": {"headers": ["X-Old:X-New", "Set-Cookie:X-Session"]},
            "replace": {"headers": ["X-Env:prod"]},
            "add": {"headers": ["X-Frame-Options:DENY", "X-Api-Key:test-only-response-secret"]}})
        proxy = one_proxy(self, result.config, "/guarded")
        self.assertEqual(plugin(self, result.config, proxy, "response_transformer")["config"]["rules"], [
            {"operation": "remove", "target": "header", "key": "x-powered-by"},
            {"operation": "rename", "target": "header", "key": "x-old", "new_key": "x-new"},
            {"operation": "add", "target": "header", "key": "x-frame-options", "value": "DENY"}])
        messages = [c.message for c in report.caveats if c.code == "kong-response-transformer"]
        self.assertEqual(messages,
                         ["Some response transformations were not translated: add, json body, rename, replace."])
        self.assertNotIn("test-only-response-secret",
                         json.dumps([result.config, [c.to_dict() for c in report.caveats]]))


if __name__ == "__main__":
    unittest.main()
