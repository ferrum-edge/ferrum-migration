import copy
import json
import textwrap
import unittest

import yaml

from helpers import answer, assert_listener_contract, assert_structurally_valid, codes, live_routes, migrate, \
    one_proxy, plugin, plugins_of, proxies, read_fixture, upstream_of

from ferrum_migration.errors import InputError


class IstioFixtureTest(unittest.TestCase):
    def setUp(self):
        self.text = read_fixture("istio", "istio.yaml")
        self.result, self.report, self.plan = migrate("istio", self.text)
        self.config = self.result.config

    def test_structure_and_tls(self):
        assert_structurally_valid(self, self.config)
        self.assertTrue(self.result.tls_only)
        self.assertIn(("/etc/istio/certs/tls.crt", "/etc/istio/certs/tls.key"), self.plan.settings.frontend_cert_pairs)
        self.assertIn("istio-https-redirect", codes(self.report, "info"))

    def test_weighted_destinations_timeout_and_retries(self):
        proxy = one_proxy(self, self.config, "/cart", "shop.example.com")
        self.assertTrue(proxy["preserve_host_header"])
        self.assertEqual(proxy["backend_read_timeout_ms"], 5000)
        self.assertEqual(proxy["retry"]["max_retries"], 3)
        upstream = upstream_of(self.config, proxy)
        self.assertEqual([(t["host"], t["port"], t["weight"]) for t in upstream["targets"]],
                         [("cart.shop.svc.cluster.local", 8080, 9), ("cart-next.shop.svc.cluster.local", 8080, 1)])

    def test_retry_attempts_above_ferrum_maximum_warn(self):
        # #45: the shared retry mapping capped the count at Ferrum's 100 without saying so.
        text = read_fixture("istio", "istio.yaml")
        self.assertEqual(text.count("attempts: 3\n"), 1)
        for attempts, expected, warned in ((101, 100, True), (100, 100, False)):
            with self.subTest(attempts=attempts):
                result, report, _ = migrate("istio", text.replace("attempts: 3\n", f"attempts: {attempts}\n"))
                proxy = one_proxy(self, result.config, "/cart", "shop.example.com")
                self.assertEqual(proxy["retry"]["max_retries"], expected)
                capped = [c for c in report.caveats if c.code == "istio-retry" and "capped at 100" in c.message]
                self.assertEqual(bool(capped), warned)

    def test_retry_buffering_is_reported_once(self):
        found = [c for c in self.report.caveats if c.code == "istio-retry-buffering"]
        self.assertEqual([c.severity for c in found], ["warning"])
        for text in ("1 route(s)", "in memory", "408", "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES", "Istio's Envoy proxy"):
            self.assertIn(text, found[0].message)
        for change in (("attempts: 3\n", "attempts: 0\n"),
                       ("- uri: {prefix: /cart}\n",
                        "- uri: {prefix: /cart}\n          withoutHeaders: {x: {exact: a}}\n")):
            with self.subTest(change=change):
                self.assertEqual(self.text.count(change[0]), 1)
                _, report, _ = migrate("istio", self.text.replace(*change))
                self.assertNotIn("istio-retry-buffering", codes(report))

    def test_retry_buffering_counts_only_methods_the_retry_applies_to(self):
        # ferrum-edge src/retry.rs has_effective_http_retries: a status retry covers its retryable_methods only (GET,
        # HEAD, OPTIONS, PUT and DELETE by default), a connect-failure retry every method.
        for method, retry_on, counted in (("POST", "gateway-error", False), ("PUT", "gateway-error", True),
                                          (None, "gateway-error", True), ("POST", "connect-failure", True)):
            with self.subTest(method=method, retry_on=retry_on):
                text = self.text.replace('retryOn: "5xx,connect-failure"', f"retryOn: {retry_on}")
                if method:
                    text = text.replace("- uri: {prefix: /cart}\n",
                                        f"- uri: {{prefix: /cart}}\n          method: {{exact: {method}}}\n")
                result, report, _ = migrate("istio", text)
                proxy = one_proxy(self, result.config, "/cart", "shop.example.com")
                self.assertIn("retry", proxy)
                self.assertEqual(proxy.get("allowed_methods"), [method] if method else None)
                self.assertEqual("istio-retry-buffering" in codes(report), counted)

    def test_destination_rule_tls_lb_rewrite_and_cors(self):
        proxy = one_proxy(self, self.config, "/catalog", "shop.example.com")
        self.assertEqual(proxy["allowed_methods"], ["GET"])
        self.assertEqual(proxy["backend_scheme"], "https")
        self.assertTrue(proxy["strip_listen_path"])
        self.assertEqual(proxy["backend_path"], "/v1/catalog")
        upstream = upstream_of(self.config, proxy)
        self.assertEqual(upstream["algorithm"], "least_connections")
        self.assertTrue(upstream["backend_tls_verify_server_cert"])
        self.assertEqual(upstream["backend_tls_server_ca_cert_path"], "/etc/certs/internal-ca.pem")
        cors = plugin(self, self.config, proxy, "cors")["config"]
        self.assertEqual(cors["allowed_origins"], [{"exact": "https://shop.example.com"}])
        self.assertEqual(cors["max_age"], 86400)

    def test_subset_refused_service_entry_and_headers(self):
        reviews = one_proxy(self, self.config, "/reviews", "shop.example.com")
        self.assertEqual(reviews["labels"]["ferrum-migration/status"], "refused")
        billing = one_proxy(self, self.config, "/billing", "shop.example.com")
        targets = upstream_of(self.config, billing)["targets"]
        self.assertEqual([(t["host"], t["port"]) for t in targets], [("192.0.2.10", 8080), ("192.0.2.11", 8080)])
        root = one_proxy(self, self.config, "/", "shop.example.com")
        rules = plugin(self, self.config, root, "request_transformer")["config"]["rules"]
        self.assertIn({"operation": "update", "target": "header", "key": "x-gateway", "value": "ferrum"}, rules)
        self.assertIn({"operation": "remove", "target": "header", "key": "x-internal-debug"}, rules)
        guards = sorted(p["config"]["trigger"]["path_prefix"] for p in plugins_of(self.config, root)
                        if p["plugin_name"] == "request_termination")
        # /reviews is refused (subset); Istio sent /reviewsx to it, so it must not reach the "/" route either.
        self.assertEqual(guards, ["/billing", "/cart", "/catalog", "/reviews"])

    def test_mesh_routes_and_secrets_not_translated(self):
        self.assertIn("istio-mesh-routes", codes(self.report, "info"))
        self.assertIn("istio-secret-ignored", codes(self.report, "warning"))
        everything = json.dumps(self.config) + json.dumps([c.to_dict() for c in self.report.caveats])
        self.assertNotIn("dGVzdC1vbmx5", everything)
        self.assertNotIn("ratings", json.dumps(self.config))


class IstioSecurityTest(unittest.TestCase):
    def test_authorization_policy_on_gateway_refuses_its_routes(self):
        text = read_fixture("istio", "istio.yaml") + textwrap.dedent("""
            ---
            apiVersion: security.istio.io/v1
            kind: AuthorizationPolicy
            metadata:
              name: gw-allow-office
              namespace: edge
            spec:
              selector:
                matchLabels:
                  istio: ingressgateway
              action: ALLOW
              rules:
                - from:
                    - source:
                        ipBlocks: ["192.0.2.0/24"]
        """)
        result, report, _ = migrate("istio", text)
        statuses = {p["labels"]["ferrum-migration/status"] for p in result.config["proxies"]
                    if "listen_path" in p}
        self.assertEqual(statuses, {"refused"})

    def test_policy_for_other_workloads_does_not_affect_gateway(self):
        # Provably disjoint: the policy pins the Gateway selector's own label key to another value, so no pod
        # can match both. A kind: Gateway targetRef is provably unrelated only when the legacy Gateway selector
        # pins both gateway.networking.k8s.io/gateway-name and istio.io/gateway-name to a different value.
        pinned_fixture = read_fixture("istio", "istio.yaml").replace(
            "  selector:\n    istio: ingressgateway\n",
            "  selector:\n"
            "    istio: ingressgateway\n"
            "    gateway.networking.k8s.io/gateway-name: public-gw\n"
            "    istio.io/gateway-name: public-gw\n",
            1,
        )
        text = pinned_fixture + textwrap.dedent("""
            ---
            apiVersion: security.istio.io/v1
            kind: AuthorizationPolicy
            metadata:
              name: egress-only
              namespace: shop
            spec:
              selector:
                matchLabels: {istio: egressgateway, app: cart}
            ---
            apiVersion: security.istio.io/v1
            kind: AuthorizationPolicy
            metadata:
              name: other-gateway
              namespace: edge
            spec:
              targetRefs:
                - {kind: Gateway, group: gateway.networking.k8s.io, name: other-gw}
        """)
        result, report, _ = migrate("istio", text)
        self.assertEqual(one_proxy(self, result.config, "/cart", "shop.example.com")["labels"]["ferrum-migration/status"],
                         "migrated")
        self.assertNotIn("istio-policy-scope-unknown", codes(report))

    def _policy_statuses(self, policy_yaml):
        result, report, _ = migrate("istio", read_fixture("istio", "istio.yaml") + textwrap.dedent(policy_yaml))
        statuses = {p["labels"]["ferrum-migration/status"] for p in result.config["proxies"] if "listen_path" in p}
        return statuses, report

    def test_policy_selector_not_provably_disjoint_refuses_gateway_routes(self):
        # Other or extra label keys are no proof of disjointness: one gateway pod can carry all of them.
        for labels in ("{app: cart}", "{istio: ingressgateway, version: canary}"):
            statuses, _report = self._policy_statuses("""
                ---
                apiVersion: security.istio.io/v1
                kind: AuthorizationPolicy
                metadata: {name: maybe-gateway, namespace: shop}
                spec:
                  selector:
                    matchLabels: LABELS
            """.replace("LABELS", labels))
            self.assertEqual(statuses, {"refused"}, labels)

    def test_namespace_wide_policy_in_unknown_namespace_refuses_gateway_routes(self):
        statuses, report = self._policy_statuses("""
            ---
            apiVersion: security.istio.io/v1
            kind: RequestAuthentication
            metadata: {name: namespace-wide, namespace: payments}
            spec: {}
        """)
        self.assertEqual(statuses, {"refused"})
        self.assertIn("istio-policy-scope-unknown", codes(report, "error"))

    def test_header_match_poisons_only_more_specific_routes(self):
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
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
                - match: [{uri: {prefix: /api}, headers: {x-canary: {exact: "1"}}}]
                  route: [{destination: {host: canary, port: {number: 80}}}]
                - match: [{uri: {prefix: /api/v1}}]
                  route: [{destination: {host: api, port: {number: 80}}}]
                - route: [{destination: {host: web, port: {number: 80}}}]
        """)
        result, _report, _ = migrate("istio", text)
        self.assertEqual(one_proxy(self, result.config, "/api", "app.example.com")["labels"]["ferrum-migration/status"],
                         "refused")
        self.assertEqual(one_proxy(self, result.config, "/api/v1", "app.example.com")["labels"]["ferrum-migration/status"],
                         "refused")
        self.assertEqual(one_proxy(self, result.config, "/", "app.example.com")["labels"]["ferrum-migration/status"],
                         "migrated")

    def test_istio_mutual_refused(self):
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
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
                - route: [{destination: {host: web, port: {number: 80}}}]
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: web, namespace: default}
            spec:
              host: web
              trafficPolicy: {tls: {mode: ISTIO_MUTUAL}}
        """)
        result, _report, _ = migrate("istio", text)
        self.assertEqual(one_proxy(self, result.config, "/", "app.example.com")["labels"]["ferrum-migration/status"],
                         "refused")

    def test_mutual_servers_with_different_client_cas_are_refused_not_concatenated(self):
        # Synthetic paths only; no certificate material.
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 443, name: https-a, protocol: HTTPS}
                  hosts: ["a.example.test"]
                  tls:
                    mode: MUTUAL
                    serverCertificate: /etc/synthetic/server.crt
                    privateKey: /etc/synthetic/server.key
                    caCertificates: /etc/synthetic/client-ca-a.pem
                - port: {number: 443, name: https-b, protocol: HTTPS}
                  hosts: ["b.example.test"]
                  tls:
                    mode: MUTUAL
                    serverCertificate: /etc/synthetic/server.crt
                    privateKey: /etc/synthetic/server.key
                    caCertificates: /etc/synthetic/client-ca-b.pem
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: a, namespace: default}
            spec:
              hosts: [a.example.test]
              gateways: [gw]
              http:
                - route: [{destination: {host: web-a, port: {number: 80}}}]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: b, namespace: default}
            spec:
              hosts: [b.example.test]
              gateways: [gw]
              http:
                - route: [{destination: {host: web-b, port: {number: 80}}}]
        """)
        result, report, plan = migrate("istio", text)
        for host in ("a.example.test", "b.example.test"):
            self.assertEqual(one_proxy(self, result.config, "/", host)["labels"]["ferrum-migration/status"],
                             "refused", host)
        self.assertIn("frontend-client-ca-scope", codes(report, "error"))
        self.assertEqual(plan.settings.client_ca_paths, [])

    # Synthetic paths only; no certificate material is read or needed.
    SHARED_HOST = textwrap.dedent("""
        apiVersion: networking.istio.io/v1
        kind: Gateway
        metadata: {name: gw, namespace: default}
        spec:
          servers:
            - port: {number: 80, name: http, protocol: HTTP}
              hosts: ["app.example.test"]
            - port: {number: 443, name: https, protocol: HTTPS}
              hosts: ["app.example.test"]
              tls:
                mode: MUTUAL
                serverCertificate: /etc/synthetic/server.crt
                privateKey: /etc/synthetic/server.key
                caCertificates: /etc/synthetic/client-ca.pem
        EXTRA_TLS
        ---
        apiVersion: networking.istio.io/v1
        kind: VirtualService
        metadata: {name: app, namespace: default}
        spec:
          hosts: [app.example.test]
          gateways: [gw]
          http:
            - route: [{destination: {host: web, port: {number: 80}}}]
    """)

    def test_shared_http_https_host_keeps_https_client_ca(self):
        result, report, plan = migrate("istio", self.SHARED_HOST.replace("EXTRA_TLS", ""))
        self.assertEqual(one_proxy(self, result.config, "/", "app.example.test")["labels"]["ferrum-migration/status"],
                         "migrated")
        self.assertEqual(plan.settings.client_ca_paths, ["/etc/synthetic/client-ca.pem"])
        self.assertIn("istio-shared-host-tls", codes(report, "warning"))

    def test_client_certificate_constraints_refuse_shared_host_routes(self):
        constrained = "        subjectAltNames: [client.example.test]"
        result, report, plan = migrate("istio", self.SHARED_HOST.replace("EXTRA_TLS", constrained))
        self.assertEqual(one_proxy(self, result.config, "/", "app.example.test")["labels"]["ferrum-migration/status"],
                         "refused")
        self.assertIn("istio-client-ca", codes(report, "error"))
        self.assertEqual(plan.settings.client_ca_paths, [])

    def test_overlapping_but_different_shared_host_scopes_are_refused_not_merged(self):
        # The HTTPS server's wildcard covers the plaintext server's host. Ferrum would answer HTTPS requests for
        # that host from the plaintext projection, without the HTTPS server's client certificate requirement.
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: ["a.example.test"]
                - port: {number: 443, name: https, protocol: HTTPS}
                  hosts: ["*.example.test"]
                  tls:
                    mode: MUTUAL
                    serverCertificate: /etc/synthetic/server.crt
                    privateKey: /etc/synthetic/server.key
                    caCertificates: /etc/synthetic/client-ca.pem
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: app, namespace: default}
            spec:
              hosts: ["*.example.test"]
              gateways: [gw]
              http:
                - route: [{destination: {host: web, port: {number: 80}}}]
        """)
        result, report, _plan = migrate("istio", text)
        statuses = {p["labels"]["ferrum-migration/status"] for p in result.config["proxies"] if "listen_path" in p}
        self.assertEqual(statuses, {"refused"})
        self.assertEqual(one_proxy(self, result.config, "/", "a.example.test")["labels"]["ferrum-migration/status"],
                         "refused")
        self.assertIn("istio-shared-host-scope", codes(report, "error"))

    def test_port_specific_match_is_not_resolved_for_one_shared_listener(self):
        # The /admin match applies on the HTTPS server port only. The shared projection serves both listeners, so
        # it is refused (fail closed) instead of being silently dropped for HTTPS or exposed over plaintext.
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: ["app.example.test"]
                - port: {number: 443, name: https, protocol: HTTPS}
                  hosts: ["app.example.test"]
                  tls: {mode: SIMPLE, serverCertificate: /etc/synthetic/server.crt, privateKey: /etc/synthetic/server.key}
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: app, namespace: default}
            spec:
              hosts: [app.example.test]
              gateways: [gw]
              http:
                - name: admin-tls-port
                  match: [{port: 443, uri: {prefix: /admin}}]
                  route: [{destination: {host: admin, port: {number: 80}}}]
                - route: [{destination: {host: web, port: {number: 80}}}]
        """)
        result, report, _plan = migrate("istio", text)
        self.assertEqual(one_proxy(self, result.config, "/admin", "app.example.test")["labels"]["ferrum-migration/status"],
                         "refused")
        self.assertEqual(one_proxy(self, result.config, "/", "app.example.test")["labels"]["ferrum-migration/status"],
                         "migrated")
        self.assertIn("route-refused", codes(report, "error"))

    def test_restricted_server_bind_is_not_exposed_on_shared_address(self):
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: ["public.example.test"]
                  BIND_PUBLIC
                - port: {number: 80, name: http-local, protocol: HTTP}
                  bind: 127.0.0.1
                  hosts: ["local.example.test"]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: app, namespace: default}
            spec:
              hosts: [public.example.test, local.example.test]
              gateways: [gw]
              http:
                - route: [{destination: {host: web, port: {number: 80}}}]
        """)
        result, report, plan = migrate("istio", text.replace("BIND_PUBLIC", ""))
        self.assertEqual(proxies(result.config, host="local.example.test"), [])
        self.assertIn("istio-server-bind", codes(report, "error"))
        self.assertEqual(one_proxy(self, result.config, "/", "public.example.test")["labels"]["ferrum-migration/status"],
                         "migrated")
        self.assertIsNone(plan.settings.bind_address)
        # Every HTTP server shares the same restricted address: Ferrum binds that address instead.
        result, report, plan = migrate("istio", text.replace("BIND_PUBLIC", "bind: 127.0.0.1"))
        self.assertNotIn("istio-server-bind", codes(report))
        self.assertEqual(plan.settings.bind_address, "127.0.0.1")
        self.assertEqual(len(proxies(result.config, "/", host="local.example.test")), 1)

    def test_uri_prefix_siblings_reported_but_not_exact_matches(self):
        # uri.prefix /api also matches /apix through an Istio gateway; uri.exact has no siblings.
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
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
                - name: api
                  match: [{uri: {prefix: /api}}]
                  route: [{destination: {host: api, port: {number: 80}}}]
                - name: status
                  match: [{uri: {exact: /status}}]
                  route: [{destination: {host: status, port: {number: 80}}}]
        """)
        result, report, _ = migrate("istio", text)
        self.assertEqual(one_proxy(self, result.config, "/api", "app.example.com")["labels"]["ferrum-migration/status"],
                         "migrated")
        sources = [c.ref for c in report.caveats if c.code == "prefix-string-siblings"]
        self.assertEqual(len(sources), 1)
        self.assertIn("'api'", sources[0])

    def test_non_mapping_document_rejected(self):
        with self.assertRaises(InputError):
            migrate("istio", "- just\n- a list\n")


def routed_statuses(config):
    return {p["labels"]["ferrum-migration/status"] for p in config["proxies"] if "listen_path" in p}


class IstioFrontendScopeTest(unittest.TestCase):
    # Synthetic hosts and file paths only; no certificate material is read or needed.
    TWO_GATEWAYS = textwrap.dedent("""
        apiVersion: networking.istio.io/v1
        kind: Gateway
        metadata: {name: gw-plain, namespace: default}
        spec:
          selector: {app: gw-plain}
          servers:
            - port: {number: 80, name: http, protocol: HTTP}
              hosts: ["PLAIN_HOST"]
        ---
        apiVersion: networking.istio.io/v1
        kind: Gateway
        metadata: {name: gw-tls, namespace: default}
        spec:
          selector: {app: gw-tls}
          servers:
            - port: {number: 443, name: https, protocol: HTTPS}
              hosts: ["TLS_HOST"]
              tls:
                mode: MUTUAL
                serverCertificate: /etc/synthetic/server.crt
                privateKey: /etc/synthetic/server.key
                caCertificates: /etc/synthetic/client-ca.pem
        ---
        apiVersion: networking.istio.io/v1
        kind: VirtualService
        metadata: {name: plain-app, namespace: default}
        spec:
          hosts: ["PLAIN_HOST"]
          gateways: [gw-plain]
          http:
            - name: public
              match: [{uri: {exact: /public}}]
              route: [{destination: {host: public, port: {number: 80}}}]
        ---
        apiVersion: networking.istio.io/v1
        kind: VirtualService
        metadata: {name: tls-app, namespace: default}
        spec:
          hosts: ["TLS_HOST"]
          gateways: [gw-tls]
          http:
            - name: secure
              route: [{destination: {host: secure, port: {number: 80}}}]
    """)

    def two_gateways(self, plain_host, tls_host, **kwargs):
        text = self.TWO_GATEWAYS.replace("PLAIN_HOST", plain_host).replace("TLS_HOST", tls_host)
        return migrate("istio", text, **kwargs)

    CA = "/etc/synthetic/client-ca.pem"
    CERT = ("/etc/synthetic/server.crt", "/etc/synthetic/server.key")

    def status(self, result, path, host):
        return one_proxy(self, result.config, path, host)["labels"]["ferrum-migration/status"]

    def test_plaintext_and_mutual_bindings_on_overlapping_hosts_are_refused(self):
        # Separate Gateway bindings: Ferrum would serve the plaintext binding's /public route on its HTTPS listener
        # for a host whose HTTPS frontend required client certificates. Both projections are refused in either mode,
        # so no route is live and no client CA is configured from a partial plan.
        for plain_host, tls_host in (("app.example.test", "app.example.test"), ("app.example.test", "*.example.test")):
            for tls_only in (False, True):
                with self.subTest(plain=plain_host, tls=tls_host, tls_only=tls_only):
                    result, report, plan = self.two_gateways(plain_host, tls_host, tls_only=tls_only)
                    assert_structurally_valid(self, result.config)
                    self.assertEqual(routed_statuses(result.config), {"refused"})
                    self.assertEqual(live_routes(result.config), [])
                    conflicts = sorted(c.ref for c in report.caveats if c.code == "istio-frontend-scope-conflict")
                    self.assertEqual(len(conflicts), 2)
                    self.assertEqual(plan.settings.client_ca_paths, [])
                    # Only fail-closed placeholders exist, so the listeners serve 503/404 only: the source's two
                    # listeners by default, HTTPS alone with --tls-only. No client CA bundle in either case.
                    if tls_only:
                        assert_listener_contract(self, plan, result, "https", http_port=0, https_port=443,
                                                 cert_pair=self.CERT)
                    else:
                        assert_listener_contract(self, plan, result, "both", http_port=80, https_port=443,
                                                 cert_pair=self.CERT)

    def test_disjoint_hosts_across_bindings_never_share_a_listener(self):
        # Disjoint hosts are not a cross-binding frontend conflict, but Ferrum still serves every route on each
        # listener it opens: the plaintext binding's /public and the MUTUAL binding's / are never live together.
        for tls_only in (False, True):
            with self.subTest(tls_only=tls_only):
                result, report, plan = self.two_gateways("www.example.test", "app.example.test", tls_only=tls_only)
                assert_structurally_valid(self, result.config)
                self.assertNotIn("istio-frontend-scope-conflict", codes(report))
                if tls_only:
                    self.assertEqual(self.status(result, "=/public", "www.example.test"), "refused")
                    self.assertEqual(self.status(result, "/", "app.example.test"), "migrated")
                    self.assertEqual(live_routes(result.config), [("/", ["app.example.test"])])
                    self.assertIn("frontend-protocol-scope", codes(report, "error"))
                    self.assertEqual(plan.settings.client_ca_paths, [self.CA])
                    assert_listener_contract(self, plan, result, "https", http_port=0, https_port=443,
                                             cert_pair=self.CERT, client_ca=self.CA)
                else:
                    self.assertEqual(self.status(result, "=/public", "www.example.test"), "migrated")
                    self.assertEqual(self.status(result, "/", "app.example.test"), "refused")
                    self.assertEqual(live_routes(result.config), [("=/public", ["www.example.test"])])
                    self.assertIn("frontend-https-disabled", codes(report, "error"))
                    self.assertEqual(plan.settings.client_ca_paths, [])
                    assert_listener_contract(self, plan, result, "http", http_port=80, https_port=0)

    def test_same_frontend_bindings_on_one_host_stay_migrated(self):
        # Two plaintext Gateways and two VirtualServices for one host: the same frontend, no trust to mix.
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw-one, namespace: default}
            spec:
              servers: [{port: {number: 80, name: http, protocol: HTTP}, hosts: [app.example.test]}]
            ---
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw-two, namespace: default}
            spec:
              servers: [{port: {number: 80, name: http, protocol: HTTP}, hosts: [app.example.test]}]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: one, namespace: default}
            spec:
              hosts: [app.example.test]
              gateways: [gw-one]
              http: [{match: [{uri: {exact: /one}}], route: [{destination: {host: one, port: {number: 80}}}]}]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: two, namespace: default}
            spec:
              hosts: [app.example.test]
              gateways: [gw-two]
              http: [{match: [{uri: {exact: /two}}], route: [{destination: {host: two, port: {number: 80}}}]}]
        """)
        result, report, _plan = migrate("istio", text)
        assert_structurally_valid(self, result.config)
        self.assertNotIn("istio-frontend-scope-conflict", codes(report))
        for path in ("=/one", "=/two"):
            self.assertEqual(one_proxy(self, result.config, path, "app.example.test")["labels"]
                             ["ferrum-migration/status"], "migrated", path)

    def test_names_next_to_a_star_are_not_served_by_another_wildcard(self):
        # Istio picks the most specific host first. Ferrum serves the first VirtualService for any host, so the
        # second one's *.example.test routes would come before it for admin.example.test.
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers: [{port: {number: 80, name: http, protocol: HTTP}, hosts: ["*"]}]
        """)
        for name, hosts, prefix in (("own", '"*", admin.example.test', "/"), ("wild", '"*.example.test"', "/pub/"),
                                    ("www", "www.example.test", "/pub/")):
            text += textwrap.dedent(f"""
                ---
                apiVersion: networking.istio.io/v1
                kind: VirtualService
                metadata: {{name: {name}, namespace: default}}
                spec:
                  hosts: [{hosts}]
                  gateways: [gw]
                  http: [{{match: [{{uri: {{prefix: {prefix}}}}}],
                          route: [{{destination: {{host: {name}, port: {{number: 80}}}}}}]}}]
            """)
        result, _report, _plan = migrate("istio", text)
        assert_structurally_valid(self, result.config)
        self.assertEqual(answer(result.config, "admin.example.test", "/pub/x"), "refused")
        self.assertEqual(answer(result.config, "www.example.test", "/pub/x"), "migrated")
        self.assertEqual(answer(result.config, "www.example.org", "/pub/x"), "migrated")

    def test_refused_frontend_of_another_binding_refuses_overlapping_live_binding(self):
        # Both bindings are HTTPS without client certificates; a policy selects only gw-tls's workloads, so its
        # binding is refused. The other Gateway's live routes for an overlapping host would answer those requests
        # in Ferrum, so they are refused as well (the refused candidate counts).
        text = self.TWO_GATEWAYS.replace("PLAIN_HOST", "app.example.test").replace("TLS_HOST", "*.example.test")
        text = text.replace("    - port: {number: 80, name: http, protocol: HTTP}\n",
                            "    - port: {number: 443, name: https-other, protocol: HTTPS}\n"
                            "      tls: {mode: SIMPLE, serverCertificate: /etc/synthetic/server.crt, "
                            "privateKey: /etc/synthetic/server.key}\n")
        text = text.replace("mode: MUTUAL", "mode: SIMPLE").replace(
            "        caCertificates: /etc/synthetic/client-ca.pem\n", "")
        self.assertNotIn("protocol: HTTP}", text)
        self.assertNotIn("caCertificates", text)
        text += textwrap.dedent("""
            ---
            apiVersion: security.istio.io/v1
            kind: AuthorizationPolicy
            metadata: {name: tls-only-policy, namespace: default}
            spec:
              selector:
                matchLabels: {app: gw-tls}
              action: ALLOW
              rules: [{from: [{source: {ipBlocks: ["192.0.2.0/24"]}}]}]
        """)
        result, report, _plan = migrate("istio", text)
        self.assertEqual(routed_statuses(result.config), {"refused"})
        self.assertIn("istio-frontend-scope-conflict", codes(report, "error"))

    def test_extra_plaintext_listener_is_not_emitted(self):
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [www.example.test]
                - port: {number: 8080, name: http-ops, protocol: HTTP}
                  hosts: [ops.example.test]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: web, namespace: default}
            spec:
              hosts: [www.example.test]
              gateways: [gw]
              http: [{route: [{destination: {host: web, port: {number: 80}}}]}]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: ops, namespace: default}
            spec:
              hosts: [ops.example.test]
              gateways: [gw]
              http: [{route: [{destination: {host: ops, port: {number: 80}}}]}]
        """)
        result, report, _plan = migrate("istio", text)
        assert_structurally_valid(self, result.config)
        self.assertEqual(proxies(result.config, host="ops.example.test"), [])
        self.assertEqual(one_proxy(self, result.config, "/", "www.example.test")["labels"]["ferrum-migration/status"],
                         "migrated")
        self.assertIn("extra-listener-refused", codes(report, "error"))


class IstioGatewayRequestHeadersTest(unittest.TestCase):
    """An ingress gateway removes or overwrites Envoy's control and identity request headers on every server."""

    # Synthetic hosts and file paths only; no certificate material is read or needed.
    DOC = textwrap.dedent("""
        apiVersion: networking.istio.io/v1
        kind: Gateway
        metadata: {name: gw, namespace: default}
        spec:
          servers:
            - SERVER
              hosts: ["app.example.test"]
        ---
        apiVersion: networking.istio.io/v1
        kind: VirtualService
        metadata: {name: app, namespace: default}
        spec:
          hosts: [app.example.test]
          gateways: [gw]
          http:
            - name: api
              match: [{uri: {prefix: /api/}}]
              route: [{destination: {host: web, port: {number: 80}}}]
              HEADERS
            - name: down
              match: [{uri: {exact: /down}}]
              directResponse: {status: 503, body: {string: down}}
            - name: rest
              route: [{destination: {host: web, port: {number: 80}}}]
    """)
    PLAIN = "port: {number: 80, name: http, protocol: HTTP}"
    TLS = ("port: {number: 443, name: https, protocol: HTTPS}\n"
           "      tls: {mode: MODE, serverCertificate: /etc/synthetic/server.crt, "
           "privateKey: /etc/synthetic/server.key, caCertificates: /etc/synthetic/client-ca.pem}")
    REMOVED = {"x-forwarded-client-cert", "x-envoy-internal", "x-envoy-retry-on", "x-envoy-max-retries",
               "x-envoy-upstream-rq-timeout-ms", "x-envoy-original-path", "x-envoy-original-host",
               "x-envoy-decorator-operation", "x-envoy-downstream-service-cluster", "x-envoy-attempt-count",
               "x-envoy-peer-metadata", "x-envoy-peer-metadata-id"}

    def convert(self, server, headers=""):
        result, report, plan = migrate("istio", self.DOC.replace("SERVER", server).replace("HEADERS", headers))
        assert_structurally_valid(self, result.config)
        return result, report, plan

    def rules(self, result, path):
        proxy = one_proxy(self, result.config, path, "app.example.test")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        attached = [p for p in plugins_of(result.config, proxy) if p["plugin_name"] == "request_transformer"]
        self.assertEqual(len(attached), 1)
        return attached[0]["config"]["rules"]

    def test_every_forwarding_route_removes_the_headers_the_gateway_removed(self):
        for name, server in (("plaintext", self.PLAIN), ("https", self.TLS.replace("MODE", "SIMPLE"))):
            with self.subTest(server=name):
                result, report, _plan = self.convert(server)
                for path in ("/api", "/"):
                    rules = self.rules(result, path)
                    removed = {r["key"] for r in rules if r["operation"] == "remove"}
                    self.assertLessEqual(self.REMOVED, removed)
                    self.assertIn({"operation": "update", "target": "header", "key": "x-envoy-external-address",
                                   "value": "$(client_ip)"}, rules)
                # A direct response never reaches a backend.
                down = one_proxy(self, result.config, "=/down", "app.example.test")
                self.assertNotIn("request_transformer", [p["plugin_name"] for p in plugins_of(result.config, down)])
                self.assertNotIn("istio-forward-client-cert", codes(report))

    def test_virtual_service_operations_run_after_the_gateways_own(self):
        result, _report, _plan = self.convert(
            self.PLAIN, "headers: {request: {set: {X-Envoy-Internal: 'false', x-tenant: blue}, remove: [x-debug]}}")
        rules = self.rules(result, "/api")
        self.assertEqual([(r["operation"], r.get("value")) for r in rules if r["key"] == "x-envoy-internal"],
                         [("remove", None), ("update", "false")])
        self.assertIn({"operation": "update", "target": "header", "key": "x-tenant", "value": "blue"}, rules)
        self.assertIn({"operation": "remove", "target": "header", "key": "x-debug"}, rules)

    def test_client_certificate_server_reports_the_header_it_cannot_write(self):
        for mode in ("MUTUAL", "OPTIONAL_MUTUAL"):
            with self.subTest(mode=mode):
                result, report, plan = self.convert(self.TLS.replace("MODE", mode))
                self.assertIn("x-forwarded-client-cert",
                              {r["key"] for r in self.rules(result, "/api") if r["operation"] == "remove"})
                self.assertIn("istio-forward-client-cert", codes(report, "error"))
                self.assertEqual(plan.settings.client_ca_paths, ["/etc/synthetic/client-ca.pem"])

    def header_status(self, headers):
        result, report, _plan = self.convert(self.PLAIN, f"headers: {json.dumps(headers)}")
        proxy = one_proxy(self, result.config, "/api", "app.example.test")
        return proxy["labels"]["ferrum-migration/status"], result, report

    def test_request_header_values_are_evaluated_as_envoy_does(self):
        for value, expected in (("100%%", "100%"), ("%%REQ(x-tenant)%%", "%REQ(x-tenant)%"),
                                ("$(client_ip)", "$$(client_ip)"),
                                ("%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%", "$(client_ip)"),
                                ("%REQ(X-Tenant)%", "$(header.x-tenant)")):
            with self.subTest(value=value):
                status, result, _report = self.header_status({"request": {"set": {"x-copied": value}}})
                self.assertEqual(status, "migrated")
                self.assertIn({"operation": "update", "target": "header", "key": "x-copied", "value": expected},
                              self.rules(result, "/api"))

    def test_request_header_values_ferrum_cannot_produce_refuse(self):
        # The mesh configuration that decides whether the connection's address is the client's is not in the input.
        for value in ("%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%", "%DOWNSTREAM_REMOTE_ADDRESS%", "%HOSTNAME%",
                      "tenant-%REQ(x-tenant)%", "%REQ(x-tenant?x-other)%", "%REQ(authorization)%", "50%"):
            with self.subTest(value=value):
                status, _result, report = self.header_status({"request": {"set": {"x-copied": value}}})
                self.assertEqual(status, "refused")
                self.assertIn("route-refused", codes(report, "error"))

    def test_copying_a_request_header_the_gateway_changes_first_refuses(self):
        for name in ("X-Envoy-Internal", "x-envoy-external-address", "x-forwarded-client-cert", "x-forwarded-for",
                     "x-forwarded-proto"):
            with self.subTest(name=name):
                status, _result, _report = self.header_status({"request": {"set": {"x-copied": f"%REQ({name})%"}}})
                self.assertEqual(status, "refused")
        # Envoy removes headers before it evaluates the values it sets.
        status, _result, _report = self.header_status(
            {"request": {"set": {"x-copied": "%REQ(x-tenant)%"}, "remove": ["X-Tenant"]}})
        self.assertEqual(status, "refused")

    def test_every_forwarding_route_gets_the_gateways_new_request_id(self):
        status, result, _report = self.header_status({"request": {"set": {"x-copied": "%REQ(X-Request-Id)%"}}})
        self.assertEqual(status, "migrated")
        self.assertIn({"operation": "update", "target": "header", "key": "x-copied", "value": "$(request_id)"},
                      self.rules(result, "/api"))
        for path in ("/api", "/"):
            proxy = one_proxy(self, result.config, path, "app.example.test")
            self.assertEqual(plugin(self, result.config, proxy, "correlation_id")["config"], {
                "header_name": "x-request-id", "echo_downstream": False, "inbound_policy": "generate"})
        down = one_proxy(self, result.config, "=/down", "app.example.test")
        self.assertNotIn("correlation_id", [p["plugin_name"] for p in plugins_of(result.config, down)])
        status, _result, _report = self.header_status(
            {"request": {"set": {"x-copied": "%REQ(x-request-id)%"}, "remove": ["x-request-id"]}})
        self.assertEqual(status, "refused")

    def test_a_header_is_removed_before_it_is_written(self):
        for side, name in (("request", "request_transformer"), ("response", "response_transformer")):
            for operation, expected in (("set", "update"), ("add", "add")):
                with self.subTest(side=side, operation=operation):
                    status, result, report = self.header_status(
                        {side: {operation: {"X-Tier": "gold", "x-empty": ""}, "remove": ["x-tier"]}})
                    self.assertEqual(status, "migrated")
                    proxy = one_proxy(self, result.config, "/api", "app.example.test")
                    rules = plugin(self, result.config, proxy, name)["config"]["rules"]
                    self.assertEqual([(r["operation"], r.get("value")) for r in rules if r["key"] == "x-tier"],
                                     [("remove", None), (expected, "gold")])
                    # Envoy ignores an empty value.
                    self.assertNotIn("x-empty", [r["key"] for r in rules])
                    self.assertNotIn("istio-response-add", codes(report))

    def test_appending_to_a_header_that_may_be_there(self):
        self.assertEqual(self.header_status({"request": {"add": {"x-tier": "gold"}}})[0], "refused")
        status, _result, report = self.header_status({"response": {"add": {"x-tier": "gold"}}})
        self.assertEqual(status, "migrated")
        self.assertIn("istio-response-add", codes(report, "warning"))
        for side in ("request", "response"):
            with self.subTest(side=side):
                headers = {"set": {"x-tier": "gold"}, "add": {"X-Tier": "blue"}, "remove": ["x-tier"]}
                self.assertEqual(self.header_status({side: headers})[0], "refused")

    def test_response_header_values_are_static_text(self):
        status, result, report = self.header_status({"response": {
            "set": {"x-share": "100%%", "x-literal": "$(client_ip)",
                    "x-client": "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"},
            "add": {"x-node": "%HOSTNAME%", "x-tier": "gold"}}})
        self.assertEqual(status, "migrated")
        proxy = one_proxy(self, result.config, "/api", "app.example.test")
        self.assertEqual(plugin(self, result.config, proxy, "response_transformer")["config"]["rules"], [
            {"operation": "update", "target": "header", "key": "x-share", "value": "100%"},
            {"operation": "update", "target": "header", "key": "x-literal", "value": "$(client_ip)"},
            {"operation": "add", "target": "header", "key": "x-tier", "value": "gold"}])
        self.assertIn("istio-response-header", codes(report, "warning"))

    def test_malformed_headers_section_still_refuses(self):
        result, _report, _plan = self.convert(self.PLAIN, "headers: [x-tenant]")
        proxy = one_proxy(self, result.config, "/api", "app.example.test")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")


class IstioWeightedPoolIdentityTest(unittest.TestCase):
    """#37: an unnamed route's generated name can equal a later route's explicit name; each route must still keep
    its own weighted pool."""

    DOC = textwrap.dedent("""\
        apiVersion: networking.istio.io/v1
        kind: Gateway
        metadata: {name: edge}
        spec:
          selector: {istio: ingressgateway}
          servers:
          - port: {number: 8080, name: http, protocol: HTTP}
            hosts: [shop.example.org]
        ---
        apiVersion: networking.istio.io/v1
        kind: VirtualService
        metadata: {name: shop}
        spec:
          gateways: [edge]
          hosts: [shop.example.org]
          http:
          - match: [{uri: {exact: /catalog}}]
            route:
            - {destination: {host: blue, port: {number: 8080}}, weight: 70}
            - {destination: {host: green, port: {number: 8080}}, weight: 30}
          - name: SECOND
            match: [{uri: {exact: /cart}}]
            route:
            - {destination: {host: primary, port: {number: 8080}}, weight: 60}
            - {destination: {host: canary, port: {number: 8080}}, weight: 40}
        """)

    def _pools(self, second_name):
        result, report, _ = migrate("istio", self.DOC.replace("SECOND", second_name))
        self.assertFalse(report.has_errors)
        pools = {}
        for path in ("/catalog", "/cart"):
            proxy = one_proxy(self, result.config, "=" + path)
            self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
            upstream = upstream_of(result.config, proxy)
            total = sum(t["weight"] for t in upstream["targets"])
            pools[path] = sorted((t["host"].split(".")[0], round(100 * t["weight"] / total))
                                 for t in upstream["targets"])
        return pools

    def test_route_named_like_a_generated_name_keeps_both_pools(self):
        expected = {"/catalog": [("blue", 70), ("green", 30)], "/cart": [("canary", 40), ("primary", 60)]}
        for name in ("shop-http-1", "cart"):
            with self.subTest(name=name):
                self.assertEqual(self._pools(name), expected)

    def test_identical_splits_share_one_pool_and_stay_equivalent(self):
        gateway = self.DOC.split("---\n")[0]
        for name in ("shop-http-1", "fallback"):
            with self.subTest(name=name):
                doc = gateway + textwrap.dedent(f"""\
                    ---
                    apiVersion: networking.istio.io/v1
                    kind: VirtualService
                    metadata: {{name: shop}}
                    spec:
                      gateways: [edge]
                      hosts: [shop.example.org]
                      http:
                      - match: [{{uri: {{prefix: /api}}}}]
                        route:
                        - {{destination: {{host: blue, port: {{number: 8080}}}}, weight: 70}}
                        - {{destination: {{host: green, port: {{number: 8080}}}}, weight: 30}}
                      - name: {name}
                        route:
                        - {{destination: {{host: green, port: {{number: 8080}}}}, weight: 30}}
                        - {{destination: {{host: blue, port: {{number: 8080}}}}, weight: 70}}
                    """)
                result, report, _ = migrate("istio", doc)
                self.assertFalse(report.has_errors, [c.code for c in report.caveats if c.severity == "error"])
                api, root = one_proxy(self, result.config, "/api"), one_proxy(self, result.config, "/")
                self.assertEqual(api["upstream_id"], root["upstream_id"])

    def test_virtual_services_without_names_keep_their_own_pools(self):
        # Objects without metadata.name all read as "unnamed": the pool identity must not rest on the name.
        gateway = self.DOC.split("---\n")[0]
        doc = gateway + textwrap.dedent("""\
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {generateName: shop-a-}
            spec:
              gateways: [edge]
              hosts: [shop.example.org]
              http:
              - name: catalog
                match: [{uri: {exact: /catalog}}]
                route:
                - {destination: {host: blue, port: {number: 8080}}, weight: 70}
                - {destination: {host: green, port: {number: 8080}}, weight: 30}
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {generateName: shop-b-}
            spec:
              gateways: [edge]
              hosts: [shop.example.org]
              http:
              - name: cart
                match: [{uri: {exact: /cart}}]
                route:
                - {destination: {host: primary, port: {number: 8080}}, weight: 60}
                - {destination: {host: canary, port: {number: 8080}}, weight: 40}
            """)
        result, _report, _ = migrate("istio", doc)
        pools = {}
        for path in ("/catalog", "/cart"):
            proxy = one_proxy(self, result.config, "=" + path)
            self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
            pools[path] = sorted(t["host"].split(".")[0] for t in upstream_of(result.config, proxy)["targets"])
        self.assertEqual(pools, {"/catalog": ["blue", "green"], "/cart": ["canary", "primary"]})


class IstioCaseAndNamesTest(unittest.TestCase):
    IGNORE_CASE = textwrap.dedent("""
        apiVersion: networking.istio.io/v1
        kind: Gateway
        metadata: {name: gw, namespace: default}
        spec:
          servers: [{port: {number: 80, name: http, protocol: HTTP}, hosts: [app.example.test]}]
        ---
        apiVersion: networking.istio.io/v1
        kind: VirtualService
        metadata: {name: app, namespace: default}
        spec:
          hosts: [app.example.test]
          gateways: [gw]
          http:
            - name: admin
              match: [{uri: {prefix: /admin/}IGNORE}]
              route: [{destination: {host: admin, port: {number: 80}}}]
            - name: status
              match: [{uri: {exact: /status}}]
              route: [{destination: {host: status, port: {number: 80}}}]
            - name: web
              route: [{destination: {host: web, port: {number: 80}}}]
    """)

    def status(self, result, path):
        return one_proxy(self, result.config, path, "app.example.test")["labels"]["ferrum-migration/status"]

    def test_ignore_uri_case_refuses_routes_that_would_receive_case_variants(self):
        # Istio sent /ADMIN/x to the admin route; in Ferrum it would reach the "/" route instead. That route is
        # refused (fail closed); admin keeps its exact-case path, and the unrelated exact /status route stays.
        result, report, _plan = migrate("istio", self.IGNORE_CASE.replace("IGNORE", ", ignoreUriCase: true"))
        assert_structurally_valid(self, result.config)
        self.assertEqual(self.status(result, "/admin"), "migrated")
        self.assertEqual(self.status(result, "=/status"), "migrated")
        self.assertEqual(self.status(result, "/"), "refused")
        self.assertIn("istio-ignore-case", codes(report, "warning"))
        self.assertIn("route-refused", codes(report, "error"))

    def test_case_sensitive_match_keeps_expected_behavior(self):
        result, report, _plan = migrate("istio", self.IGNORE_CASE.replace("IGNORE", ""))
        for path in ("/admin", "=/status", "/"):
            self.assertEqual(self.status(result, path), "migrated", path)
        self.assertNotIn("istio-ignore-case", codes(report))
        self.assertNotIn("route-refused", codes(report))

    def test_route_projected_through_two_servers_gets_unique_names(self):
        # One direct-response route bound through a plaintext and an HTTPS server with disjoint hosts becomes two
        # proxies (and two closures) from the same source names. Ferrum rejects duplicate proxy names.
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [a.example.test]
                - port: {number: 443, name: https, protocol: HTTPS}
                  hosts: [b.example.test]
                  tls: {mode: SIMPLE, serverCertificate: /etc/synthetic/server.crt, privateKey: /etc/synthetic/server.key}
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: app, namespace: default}
            spec:
              hosts: [a.example.test, b.example.test]
              gateways: [gw]
              http:
                - name: maintenance
                  match: [{uri: {exact: /maintenance}}]
                  directResponse: {status: 503, body: {string: maintenance}}
        """)
        for tls_only in (False, True):
            with self.subTest(tls_only=tls_only):
                result, _report, _plan = migrate("istio", text, tls_only=tls_only)
                assert_structurally_valid(self, result.config)
                names = [p["name"] for p in result.config["proxies"]]
                self.assertEqual(len(names), len(set(names)))
                # Two projected =/maintenance routes (unique names) + one closure for the enabled listener.
                self.assertEqual(len(result.config["proxies"]), 3)
                maint = [p for p in result.config["proxies"] if p.get("listen_path") == "=/maintenance"]
                self.assertEqual(len(maint), 2)
                self.assertIn("maintenance", [p["name"] for p in maint])
                closures = [p for p in result.config["proxies"] if p.get("listen_path") is None]
                self.assertEqual(len(closures), 1)
                self.assertEqual(closures[0]["hosts"], ["b.example.test" if tls_only else "a.example.test"])
                again, _report, _plan = migrate("istio", text, tls_only=tls_only)
                self.assertEqual(names, [p["name"] for p in again.config["proxies"]])

    def test_match_gateways_normalizes_namespace_qualified_refs(self):
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: app}
            spec:
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [api.example.test]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs, namespace: app}
            spec:
              hosts: [api.example.test]
              gateways: [gw]
              http:
                - name: r1
                  match: [{gateways: [app/gw], uri: {exact: /ping}}]
                  route: [{destination: {host: svc.app.svc.cluster.local, port: {number: 8080}}}]
        """)
        result, _report, _ = migrate("istio", text)
        assert_structurally_valid(self, result.config)
        self.assertEqual(one_proxy(self, result.config, "=/ping")["labels"]["ferrum-migration/status"], "migrated")

    def test_malformed_policy_target_ref_fails_closed(self):
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              selector: {istio: ingressgateway}
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [api.example.test]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs, namespace: default}
            spec:
              hosts: [api.example.test]
              gateways: [gw]
              http:
                - match: [{uri: {exact: /ok}}]
                  route: [{destination: {host: svc.default.svc.cluster.local, port: {number: 8080}}}]
            ---
            apiVersion: security.istio.io/v1
            kind: AuthorizationPolicy
            metadata: {name: bad-ref, namespace: default}
            spec:
              targetRef: {}
        """)
        result, _report, _ = migrate("istio", text)
        assert_structurally_valid(self, result.config)
        self.assertEqual(one_proxy(self, result.config, "=/ok")["labels"]["ferrum-migration/status"], "refused")

    def test_per_destination_headers_and_unknown_dr_tls_mode_refused(self):
        for label, extra in (
            ("dest-headers",
             "route: [{destination: {host: svc.default.svc.cluster.local, port: {number: 8080}}, "
             "headers: {request: {set: {x-env: prod}}}}]"),
            ("redirect-port",
             "redirect: {scheme: https, authority: api.example.test, uri: /new, port: 8443}"),
        ):
            with self.subTest(case=label):
                text = textwrap.dedent(f"""
                    apiVersion: networking.istio.io/v1
                    kind: Gateway
                    metadata: {{name: gw, namespace: default}}
                    spec:
                      servers:
                        - port: {{number: 80, name: http, protocol: HTTP}}
                          hosts: [api.example.test]
                    ---
                    apiVersion: networking.istio.io/v1
                    kind: VirtualService
                    metadata: {{name: vs, namespace: default}}
                    spec:
                      hosts: [api.example.test]
                      gateways: [gw]
                      http:
                        - match: [{{uri: {{exact: /ok}}}}]
                          {extra}
                """)
                result, _report, _ = migrate("istio", text)
                self.assertEqual(one_proxy(self, result.config, "=/ok")["labels"]["ferrum-migration/status"], "refused")
        dr_bad = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [api.example.test]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs, namespace: default}
            spec:
              hosts: [api.example.test]
              gateways: [gw]
              http:
                - match: [{uri: {exact: /ok}}]
                  route: [{destination: {host: svc.default.svc.cluster.local, port: {number: 8080}}}]
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: dr, namespace: default}
            spec:
              host: svc.default.svc.cluster.local
              trafficPolicy:
                tls: {mode: CUSTOM_TLS}
        """)
        result, _report, _ = migrate("istio", dr_bad)
        self.assertEqual(one_proxy(self, result.config, "=/ok")["labels"]["ferrum-migration/status"], "refused")

    def test_ca_cert_credential_name_service_entry_sans_and_malformed_headers(self):
        # caCertCredentialName refuses SIMPLE DestinationRule instead of falling back to system roots.
        ca_cred = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [api.example.test]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs, namespace: default}
            spec:
              hosts: [api.example.test]
              gateways: [gw]
              http:
                - match: [{uri: {exact: /ok}}]
                  route: [{destination: {host: ext.example.internal, port: {number: 443}}}]
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: dr, namespace: default}
            spec:
              host: ext.example.internal
              trafficPolicy:
                tls: {mode: SIMPLE, caCertCredentialName: private-ca-secret}
        """)
        r1, _rep1, _ = migrate("istio", ca_cred)
        self.assertEqual(one_proxy(self, r1.config, "=/ok")["labels"]["ferrum-migration/status"], "refused")

        # ServiceEntry.subjectAltNames is inherited when DestinationRule SIMPLE does not override subjectAltNames.
        se_san = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [api.example.test]
            ---
            apiVersion: networking.istio.io/v1
            kind: ServiceEntry
            metadata: {name: se, namespace: default}
            spec:
              hosts: [ext.example.internal]
              ports: [{number: 443, name: https, protocol: HTTPS}]
              resolution: DNS
              subjectAltNames: ["spiffe://cluster.local/ns/default/sa/ext"]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs, namespace: default}
            spec:
              hosts: [api.example.test]
              gateways: [gw]
              http:
                - match: [{uri: {exact: /ok}}]
                  route: [{destination: {host: ext.example.internal, port: {number: 443}}}]
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: dr, namespace: default}
            spec:
              host: ext.example.internal
              trafficPolicy:
                tls: {mode: SIMPLE}
        """)
        r2, _rep2, _ = migrate("istio", se_san)
        self.assertEqual(one_proxy(self, r2.config, "=/ok")["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(r2.config["upstreams"][0]["backend_tls_san_allow_list"],
                         ["spiffe://cluster.local/ns/default/sa/ext"])

        # Malformed headers.request or headers.request.set refuses the route.
        for bad_hdr in ("headers: {request: not-a-map}", "headers: {request: {set: [a, b]}}"):
            hdr_doc = textwrap.dedent(f"""
                apiVersion: networking.istio.io/v1
                kind: Gateway
                metadata: {{name: gw, namespace: default}}
                spec:
                  servers:
                    - port: {{number: 80, name: http, protocol: HTTP}}
                      hosts: [api.example.test]
                ---
                apiVersion: networking.istio.io/v1
                kind: VirtualService
                metadata: {{name: vs, namespace: default}}
                spec:
                  hosts: [api.example.test]
                  gateways: [gw]
                  http:
                    - match: [{{uri: {{exact: /ok}}}}]
                      {bad_hdr}
                      route: [{{destination: {{host: svc.default.svc.cluster.local, port: {{number: 8080}}}}}}]
            """)
            r3, _rep3, _ = migrate("istio", hdr_doc)
            self.assertEqual(one_proxy(self, r3.config, "=/ok")["labels"]["ferrum-migration/status"], "refused")

    def test_request_auth_fault_injection_and_mirror_mapping(self):
        text = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: edge}
            spec:
              selector: {istio: ingressgateway}
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [api.example.test]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs, namespace: edge}
            spec:
              hosts: [api.example.test]
              gateways: [gw]
              http:
                - name: api
                  match: [{uri: {exact: /api}}]
                  route: [{destination: {host: svc.edge.svc.cluster.local, port: {number: 8080}}}]
                  fault:
                    delay: {fixedDelay: 250ms, percentage: {value: 15}}
                    abort: {httpStatus: 503, percentage: {value: 5}}
                  mirror: {host: shadow.edge.svc.cluster.local, port: {number: 9090}}
                  mirrorPercentage: {value: 10}
                - name: grpc-abort
                  match: [{uri: {exact: /grpc}}]
                  route: [{destination: {host: svc.edge.svc.cluster.local, port: {number: 8080}}}]
                  fault:
                    abort: {grpcStatus: UNAVAILABLE, percentage: {value: 5}}
                - name: zero-fault
                  match: [{uri: {exact: /zero}}]
                  route: [{destination: {host: svc.edge.svc.cluster.local, port: {number: 8080}}}]
                  fault:
                    delay: {fixedDelay: 250ms, percentage: {value: 0}}
        """)
        result, report, _ = migrate("istio", text)
        assert_structurally_valid(self, result.config)
        api = one_proxy(self, result.config, "=/api", "api.example.test")
        self.assertEqual(api["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, api, "fault_injection")["config"], {
            "delay": {"duration_ms": 250, "percentage": 15.0},
            "abort": {"status_code": 503, "percentage": 5.0, "body": "fault filter abort"},
        })
        grpc_p = one_proxy(self, result.config, "=/grpc", "api.example.test")
        self.assertEqual(plugin(self, result.config, grpc_p, "fault_injection")["config"], {
            "abort": {"status_code": 200, "grpc_status": 14, "percentage": 5.0, "body": "fault filter abort"},
        })
        # Active Istio mirrors are dropped with warning (-shadow authority + mesh Auto mTLS vs file-mode Host strip).
        self.assertNotIn("request_mirror", [p["plugin_name"] for p in plugins_of(result.config, api)])
        self.assertIn("istio-dropped", codes(report, "warning"))
        # 0%-probability fault is inert and omitted rather than emitting percentage: 0.0.
        zero_p = one_proxy(self, result.config, "=/zero", "api.example.test")
        self.assertNotIn("fault_injection", [p["plugin_name"] for p in plugins_of(result.config, zero_p)])
        self.assertIn("istio-fault-noop", codes(report, "info"))

        # Empty mirrorPercentage: {} is 0% (inert) and produces no istio-dropped warning.
        inert_m = text.replace("mirrorPercentage: {value: 10}", "mirrorPercentage: {}")
        _im_res, im_rep, _ = migrate("istio", inert_m)
        self.assertNotIn("istio-dropped", codes(im_rep))

        # Mutually exclusive abort fields (httpStatus + grpcStatus, even when httpStatus is invalid) are dropped.
        for bad_abort in (
            "abort: {httpStatus: 503, grpcStatus: UNAVAILABLE, percentage: {value: 5}}",
            "abort: {httpStatus: invalid, grpcStatus: UNAVAILABLE, percentage: {value: 5}}",
        ):
            bad_fault_doc = text.replace(
                "abort: {grpcStatus: UNAVAILABLE, percentage: {value: 5}}",
                bad_abort,
            )
            bf_res, bf_rep, _ = migrate("istio", bad_fault_doc)
            bf_grpc = one_proxy(self, bf_res.config, "=/grpc", "api.example.test")
            self.assertNotIn("fault_injection", [p["plugin_name"] for p in plugins_of(bf_res.config, bf_grpc)])
            self.assertIn("istio-dropped", codes(bf_rep, "warning"))

        # RequestAuthentication in istio-system refuses fail-closed because static CRDs omit
        # meshConfig.rootNamespace and gateway pod namespaces. A kind: Gateway targetRef also refuses
        # unless the legacy Gateway selector pins BOTH gateway.networking.k8s.io/gateway-name and
        # istio.io/gateway-name to a different value (covering unspecified labels and legacy istio.io labels).
        ra_text = text + textwrap.dedent("""
            ---
            apiVersion: security.istio.io/v1
            kind: RequestAuthentication
            metadata: {name: jwt-policy, namespace: istio-system}
            spec:
              selector:
                matchLabels: {istio: ingressgateway}
              jwtRules:
                - issuer: https://idp.example.test
                  jwksUri: https://idp.example.test/.well-known/jwks.json
                  audiences: [api]
                  fromHeaders: [{name: X-Jwt-Assertion}]
        """)
        ra_res, _ra_rep, _ = migrate("istio", ra_text)
        self.assertEqual(one_proxy(self, ra_res.config, "=/api", "api.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        target_ref_policy = textwrap.dedent("""
            ---
            apiVersion: security.istio.io/v1
            kind: RequestAuthentication
            metadata: {name: k8s-gw-jwt, namespace: edge}
            spec:
              targetRef:
                group: gateway.networking.k8s.io
                kind: Gateway
                name: edge-api
              jwtRules:
                - issuer: https://idp.example.test
                  jwksUri: https://idp.example.test/.well-known/jwks.json
                  audiences: [api]
        """)
        for gw_sel in (
            "selector: {istio: ingressgateway}",
            "selector: {gateway.networking.k8s.io/gateway-name: edge-api}",
            "selector: {istio.io/gateway-name: edge-api}",
            "selector: {gateway.networking.k8s.io/gateway-name: other-gw}",
        ):
            with self.subTest(selector=gw_sel):
                k8s_doc = text.replace("selector: {istio: ingressgateway}", gw_sel) + target_ref_policy
                k8s_res, _k8s_rep, _ = migrate("istio", k8s_doc)
                self.assertEqual(one_proxy(self, k8s_res.config, "=/api", "api.example.test")["labels"][
                    "ferrum-migration/status"], "refused")

        # Malformed targetRef (numeric namespace) and GatewayClass refuse even when both gateway-name labels are pinned.
        pinned_text = text.replace(
            "selector: {istio: ingressgateway}",
            "selector: {gateway.networking.k8s.io/gateway-name: other, istio.io/gateway-name: other}",
        )
        for bad_ref_label, bad_ref_yaml in (
            ("numeric-namespace", "{group: gateway.networking.k8s.io, kind: Gateway, name: gw, namespace: 42}"),
            ("gateway-class", "{group: gateway.networking.k8s.io, kind: GatewayClass, name: istio}"),
            ("wrong-gateway-group", "{group: networking.istio.io, kind: Gateway, name: edge-api}"),
            ("padded-core-group", "{group: ' ', kind: Service, name: api}"),
            ("cross-ns-service", "{group: '', kind: Service, name: api, namespace: other}"),
        ):
            with self.subTest(target_ref=bad_ref_label):
                br_doc = pinned_text + textwrap.dedent(f"""
                    ---
                    apiVersion: security.istio.io/v1
                    kind: AuthorizationPolicy
                    metadata: {{name: bad-ref, namespace: edge}}
                    spec:
                      targetRef: {bad_ref_yaml}
                """)
                br_res = migrate("istio", br_doc)[0]
                self.assertEqual(one_proxy(self, br_res.config, "=/api", "api.example.test")["labels"][
                    "ferrum-migration/status"], "refused")

        # Credentialed Istio CORS preserves omitted allowMethods/allowHeaders via unmatched_preflights,
        # ignores deprecated allowOrigin when allowOrigins is set, and refuses untranslatable credentialed
        # origins (regex or wildcard '*').
        cred_cors_base = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: edge}
            spec:
              selector: {istio: ingressgateway}
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [api.example.test]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs, namespace: edge}
            spec:
              hosts: [api.example.test]
              gateways: [gw]
              http:
                - name: api
                  match: [{uri: {exact: /api}}]
                  route: [{destination: {host: svc.edge.svc.cluster.local, port: {number: 8080}}}]
                  corsPolicy:
                    allowOrigins:
                      - exact: https://app.example.test
                    allowOrigin:
                      - https://legacy.example.test
                    allowCredentials: true
                    unmatchedPreflights: IGNORE
        """)
        cc_ok = migrate("istio", cred_cors_base)[0]
        cc_proxy = one_proxy(self, cc_ok.config, "=/api", "api.example.test")
        self.assertEqual(cc_proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, cc_ok.config, cc_proxy, "cors")["config"], {
            "allowed_origins": [{"exact": "https://app.example.test"}],
            "allow_credentials": True,
            "unmatched_preflights": "ignore",
        })
        for bad_origin in (
            "regex: '^https://(?:portal|admin)\\.example\\.com$'",
            "exact: '*'",
        ):
            with self.subTest(bad_origin=bad_origin):
                bad_cc = cred_cors_base.replace("exact: https://app.example.test", bad_origin)
                cc_res = migrate("istio", bad_cc)[0]
                self.assertEqual(one_proxy(self, cc_res.config, "=/api", "api.example.test")["labels"][
                    "ferrum-migration/status"], "refused")
        # Empty allowOrigins: [] is authoritative (never falls back to deprecated allowOrigin),
        # non-string unmatchedPreflights (e.g. YAML bool true) refuses, and an uncredentialed active
        # IGNORE policy with an untranslatable regex also refuses fail-closed.
        for label, bad_patch in (
            ("empty-allowOrigins", cred_cors_base.replace(
                "allowOrigins:\n          - exact: https://app.example.test",
                "allowOrigins: []",
            )),
            ("bool-unmatchedPreflights", cred_cors_base.replace(
                "unmatchedPreflights: IGNORE",
                "unmatchedPreflights: true",
            )),
            ("uncred-ignore-bad-regex", cred_cors_base.replace(
                "allowCredentials: true",
                "allowCredentials: false",
            ).replace(
                "exact: https://app.example.test",
                "regex: '^https://a{5000}\\.example\\.test$'",
            )),
        ):
            with self.subTest(case=label):
                self.assertNotEqual(bad_patch, cred_cors_base, label)
                ep_res = migrate("istio", bad_patch)[0]
                self.assertEqual(one_proxy(self, ep_res.config, "=/api", "api.example.test")["labels"][
                    "ferrum-migration/status"], "refused")

        # Uncredentialed allowHeaders: ["*"] expands to ["*", "authorization"]; RE2 regexes matching literal "*"
        # (\*, \x{2a}, \Q*\E) normalize to ["*"] (uncredentialed) and refuse (credentialed); divergent syntax,
        # ambiguous repetitions, and overflowing maxAge refuse cleanly; [\\x{2a}] never becomes ["*"].
        for star_pat in (r"\*", r"\x{2a}", r"\Q*\E"):
            with self.subTest(star_pat=star_pat):
                uncred_star = cred_cors_base.replace(
                    "        allowCredentials: true\n        unmatchedPreflights: IGNORE",
                    "        allowHeaders: ['*']\n        allowCredentials: false",
                ).replace(
                    "exact: https://app.example.test",
                    f"regex: '{star_pat}'",
                )
                self.assertIn("allowHeaders: ['*']", uncred_star)
                us_res = migrate("istio", uncred_star)[0]
                us_proxy = one_proxy(self, us_res.config, "=/api", "api.example.test")
                self.assertEqual(plugin(self, us_res.config, us_proxy, "cors")["config"], {
                    "allowed_origins": ["*"],
                    "allowed_headers": ["*", "authorization"],
                    "allow_credentials": False,
                    "unmatched_preflights": "forward",
                })
                cred_star_rx = cred_cors_base.replace("exact: https://app.example.test", f"regex: '{star_pat}'")
                self.assertNotEqual(cred_star_rx, cred_cors_base)
                self.assertEqual(one_proxy(self, migrate("istio", cred_star_rx)[0].config, "=/api", "api.example.test")[
                    "labels"]["ferrum-migration/status"], "refused")
        for bad_probe_pat in (r".{,64}", r"(?=\*)\*", r"(?:a?|b?){100}x", r"\*{01}", r"\*{\x{31}}", r"\*{\Q1\E}",
                              r"\x{D800}"):
            with self.subTest(bad_probe=bad_probe_pat):
                bp_doc = cred_cors_base.replace(
                    "allowCredentials: true", "allowCredentials: false"
                ).replace(
                    "exact: https://app.example.test", f"regex: '{bad_probe_pat}'"
                )
                self.assertEqual(one_proxy(self, migrate("istio", bp_doc)[0].config, "=/api", "api.example.test")[
                    "labels"]["ferrum-migration/status"], "refused")
        esc_bs_istio = cred_cors_base.replace(
            "allowCredentials: true", "allowCredentials: false"
        ).replace(
            "exact: https://app.example.test", r"regex: '[\\x{2a}]'"
        )
        ebi_res = migrate("istio", esc_bs_istio)[0]
        ebi_proxy = one_proxy(self, ebi_res.config, "=/api", "api.example.test")
        self.assertEqual(ebi_proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, ebi_res.config, ebi_proxy, "cors")["config"]["allowed_origins"],
                         [{"regex": r"[\\x{2a}]"}])
        huge_age_doc = cred_cors_base + f"        maxAge: {'1' + '0' * 310}s\n"
        self.assertEqual(one_proxy(self, migrate("istio", huge_age_doc)[0].config, "=/api", "api.example.test")[
            "labels"]["ferrum-migration/status"], "refused")

        # Oversized unquoted 310-digit integer percentages in fault/mirror drop cleanly without OverflowError.
        huge_pct = "1" + "0" * 310
        huge_doc = text.replace("percentage: {value: 15}", f"percentage: {{value: {huge_pct}}}").replace(
            "mirrorPercentage: {value: 10}", f"mirrorPercentage: {{value: {huge_pct}}}"
        )
        hp_res, hp_rep, _ = migrate("istio", huge_doc)
        hp_api = one_proxy(self, hp_res.config, "=/api", "api.example.test")
        self.assertEqual(hp_api["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual([p["plugin_name"] for p in plugins_of(hp_res.config, hp_api)],
                         ["correlation_id", "request_transformer"])
        self.assertIn("istio-dropped", codes(hp_rep, "warning"))

        # Gateway httpsRedirect server alongside plaintext servers: Ferrum's exact-host tier already isolates an
        # exact redirect placeholder (secure.example.test) from broader wildcard plaintext (*.example.test), while a
        # wildcard redirect (*.blocked.test) refuses covered exact/wildcard plaintext routes (api.blocked.test /api).
        mixed_redir = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 80, name: http-redir-exact, protocol: HTTP}
                  hosts: ["*/secure.example.test"]
                  tls: {httpsRedirect: true}
                - port: {number: 80, name: http-redir-wild, protocol: HTTP}
                  hosts: ["*/*.blocked.test"]
                  tls: {httpsRedirect: true}
                - port: {number: 80, name: http-pub, protocol: HTTP}
                  hosts: ["*/*.example.test", "*/api.blocked.test"]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs-broader, namespace: default}
            spec:
              hosts: ["*.example.test"]
              gateways: [gw]
              http:
                - match: [{uri: {prefix: /api}}]
                  route: [{destination: {host: pub.default.svc.cluster.local, port: {number: 8080}}}]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs-covered, namespace: default}
            spec:
              hosts: ["api.blocked.test"]
              gateways: [gw]
              http:
                - match: [{uri: {prefix: /api}}]
                  route: [{destination: {host: pub.default.svc.cluster.local, port: {number: 8080}}}]
        """)
        mr_res = migrate("istio", mixed_redir)[0]
        self.assertEqual(one_proxy(self, mr_res.config, None, "secure.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertEqual(proxies(mr_res.config, "~/.*", "secure.example.test"), [])
        self.assertEqual(one_proxy(self, mr_res.config, "/api", "*.example.test")["labels"][
            "ferrum-migration/status"], "migrated")
        self.assertEqual(one_proxy(self, mr_res.config, "/api", "api.blocked.test")["labels"][
            "ferrum-migration/status"], "refused")


class IstioDottedDestinationHostTest(unittest.TestCase):
    """#47: Istio expands only a destination host without a dot (pilot ResolveShortnameToFQDN). A two-label host
    such as `legacy.corp` is taken as written, so a ServiceEntry declaring it must be used."""

    GATEWAY_AND_ROUTE = textwrap.dedent("""\
        apiVersion: networking.istio.io/v1
        kind: Gateway
        metadata: {name: gw, namespace: istio-system}
        spec:
          selector: {istio: ingressgateway}
          servers:
          - port: {number: 8080, name: http, protocol: HTTP}
            hosts: ["*"]
        ---
        apiVersion: networking.istio.io/v1
        kind: VirtualService
        metadata: {name: legacy, namespace: apps}
        spec:
          hosts: ["legacy.example.com"]
          gateways: ["istio-system/gw"]
          http:
          - route: [{destination: {host: HOST, port: {number: 19000}}}]
        """)

    @staticmethod
    def service_entry(host, resolution, endpoints=True):
        text = textwrap.dedent(f"""\
            ---
            apiVersion: networking.istio.io/v1
            kind: ServiceEntry
            metadata: {{name: legacy, namespace: apps}}
            spec:
              hosts: ["{host}"]
              location: MESH_EXTERNAL
              resolution: {resolution}
              ports: [{{number: 19000, name: http, protocol: HTTP}}]
            """)
        if endpoints:
            text += "  endpoints: [{address: 10.20.30.40}]\n"
        return text

    def _convert(self, host, extra=""):
        result, report, _ = migrate("istio", self.GATEWAY_AND_ROUTE.replace("HOST", host) + extra)
        proxy = one_proxy(self, result.config, "/")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return upstream_of(result.config, proxy), report

    def test_two_label_service_entry_host_uses_its_endpoints(self):
        for host in ("legacy.corp", "legacy.corp.example"):
            with self.subTest(host=host):
                upstream, report = self._convert(host, self.service_entry(host, "STATIC"))
                self.assertEqual([(t["host"], t["port"]) for t in upstream["targets"]], [("10.20.30.40", 19000)])
                self.assertNotIn("istio-destination-host", codes(report))

    def test_two_label_dns_service_entry_host_is_used_as_written(self):
        upstream, _report = self._convert("httpbin.org", self.service_entry("httpbin.org", "DNS", endpoints=False))
        self.assertEqual([(t["host"], t["port"]) for t in upstream["targets"]], [("httpbin.org", 19000)])

    def test_destination_rule_for_a_two_label_service_entry_host_still_applies(self):
        rule = textwrap.dedent("""\
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: legacy, namespace: apps}
            spec:
              host: legacy.corp
              trafficPolicy:
                loadBalancer: {simple: LEAST_REQUEST}
            """)
        upstream, _report = self._convert("legacy.corp", self.service_entry("legacy.corp", "STATIC") + rule)
        self.assertEqual(upstream["algorithm"], "least_connections")
        self.assertEqual([t["host"] for t in upstream["targets"]], ["10.20.30.40"])

    def test_two_label_host_without_service_entry_is_used_as_written_and_reported(self):
        upstream, report = self._convert("reviews.prod")
        self.assertEqual([t["host"] for t in upstream["targets"]], ["reviews.prod"])
        self.assertIn("istio-destination-host", codes(report, "warning"))

    def test_short_name_is_still_expanded_in_the_rule_namespace(self):
        upstream, report = self._convert("reviews")
        self.assertEqual([t["host"] for t in upstream["targets"]], ["reviews.apps.svc.cluster.local"])
        self.assertNotIn("istio-destination-host", codes(report))


class IstioAuditFixesTest(unittest.TestCase):
    def test_destination_rule_export_to_scope_and_wildcard_specificity(self):
        # GHSA-5q4p-62jq-x2rm live repro: narrower wildcard (*.prod.svc.cluster.local) beats broader wildcard
        # (*.svc.cluster.local) regardless of YAML order.
        base_gw_vs = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: istio-system}
            spec:
              selector: {istio: ingressgateway}
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [pay.example.test]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs, namespace: prod}
            spec:
              hosts: [pay.example.test]
              gateways: [istio-system/gw]
              http:
                - match: [{uri: {exact: /pay}}]
                  route: [{destination: {host: payments.prod.svc.cluster.local, port: {number: 443}}}]
        """)
        dr_broad_disable = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: broad, namespace: istio-system}
            spec:
              host: "*.svc.cluster.local"
              trafficPolicy: {tls: {mode: DISABLE}}
        """)
        dr_narrow_mtls = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: narrow, namespace: istio-system}
            spec:
              host: "*.prod.svc.cluster.local"
              trafficPolicy: {tls: {mode: ISTIO_MUTUAL}}
        """)
        dr_narrow_simple = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: narrow, namespace: istio-system}
            spec:
              host: "*.prod.svc.cluster.local"
              trafficPolicy: {tls: {mode: SIMPLE, caCertificates: /etc/certs/ca.pem}}
        """)
        # Narrower ISTIO_MUTUAL wins even when declared after broader DISABLE -> refused!
        r_mtls, rep_mtls, _ = migrate("istio", base_gw_vs + dr_broad_disable + dr_narrow_mtls)
        self.assertTrue(rep_mtls.has_errors)
        self.assertEqual(one_proxy(self, r_mtls.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        # Narrower SIMPLE wins even when declared after broader DISABLE -> HTTPS!
        r_simple, rep_simple, _ = migrate("istio", base_gw_vs + dr_broad_disable + dr_narrow_simple)
        self.assertFalse(rep_simple.has_errors)
        p_simple = one_proxy(self, r_simple.config, "=/pay", "pay.example.test")
        self.assertEqual(p_simple["backend_scheme"], "https")

        # Private exportTo: ["."] in other/prod is invisible to proxy_ns=istio-system (which selects narrow SIMPLE),
        # while end-to-end migrate() fails closed because static CRDs do not prove gateway pods aren't in other/prod.
        import yaml
        from ferrum_migration.limits import Limits
        from ferrum_migration.report import Report
        from ferrum_migration.sources.common import SourceContext
        from ferrum_migration.sources.istio import _Istio

        dr_private_other = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: priv-other, namespace: other}
            spec:
              host: payments.prod.svc.cluster.local
              exportTo: ["."]
              trafficPolicy: {tls: {mode: DISABLE}}
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: priv-prod, namespace: prod}
            spec:
              host: payments.prod.svc.cluster.local
              exportTo: ["."]
              trafficPolicy: {tls: {mode: DISABLE}}
        """)
        priv_docs = list(yaml.safe_load_all(base_gw_vs + dr_private_other + dr_narrow_simple))
        priv_tr = _Istio(priv_docs, SourceContext(Report("istio", "<test>"), Limits()))
        selected_for_root, root_prob = priv_tr._destination_rule_for_proxy_ns(
            "payments.prod.svc.cluster.local", "istio-system", "prod"
        )
        self.assertIsNone(root_prob)
        self.assertEqual(selected_for_root["metadata"]["name"], "narrow")
        r_priv, rep_priv, _ = migrate("istio", base_gw_vs + dr_private_other + dr_narrow_simple)
        self.assertTrue(rep_priv.has_errors)
        self.assertEqual(one_proxy(self, r_priv.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Scope precedence: gw_ns (edge) > svc_ns (prod) > mesh root (istio-system).
        edge_gw_vs = base_gw_vs.replace("namespace: istio-system", "namespace: edge").replace(
            "gateways: [istio-system/gw]", "gateways: [edge/gw]"
        )
        dr_root_disable = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: root-disable, namespace: istio-system}
            spec:
              host: payments.prod.svc.cluster.local
              trafficPolicy: {tls: {mode: DISABLE}}
        """)
        dr_svc_simple = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: svc-simple, namespace: prod}
            spec:
              host: "*.prod.svc.cluster.local"
              exportTo: ["*"]
              trafficPolicy: {tls: {mode: SIMPLE, caCertificates: /etc/certs/ca.pem}}
        """)
        r_scope, rep_scope, _ = migrate("istio", edge_gw_vs + dr_root_disable + dr_svc_simple)
        self.assertFalse(rep_scope.has_errors)
        self.assertEqual(one_proxy(self, r_scope.config, "=/pay", "pay.example.test")["backend_scheme"], "https")

        # Universal wildcard host: "*" in mesh root applies when no more-specific rule exists.
        dr_star_mtls = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: mesh-default, namespace: istio-system}
            spec:
              host: "*"
              trafficPolicy: {tls: {mode: ISTIO_MUTUAL}}
        """)
        r_star, rep_star, _ = migrate("istio", base_gw_vs + dr_star_mtls)
        self.assertTrue(rep_star.has_errors)
        self.assertEqual(one_proxy(self, r_star.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Equal-specificity tie, malformed exportTo, and matching workloadSelector all fail closed.
        dr_tie = dr_narrow_simple + dr_narrow_mtls.replace("name: narrow", "name: narrow-2")
        r_tie, rep_tie, _ = migrate("istio", base_gw_vs + dr_tie)
        self.assertTrue(rep_tie.has_errors)
        self.assertEqual(one_proxy(self, r_tie.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        dr_bad_export = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: bad-exp, namespace: istio-system}
            spec:
              host: payments.prod.svc.cluster.local
              exportTo: 123
              trafficPolicy: {tls: {mode: DISABLE}}
        """)
        r_bad_exp, _, _ = migrate("istio", base_gw_vs + dr_bad_export)
        self.assertEqual(one_proxy(self, r_bad_exp.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Item 1 (gw_ns == ROOT_NAMESPACE): shared root rules are checked AFTER svc_ns (Step 3), so a
        # mesh-wide LB-only rule in istio-system must NOT override prod's tls: SIMPLE rule; meanwhile a
        # private root rule (exportTo: ["."]) IS checked in Step 1 and takes precedence over prod.
        dr_root_shared_lb = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: root-lb, namespace: istio-system}
            spec:
              host: "*.svc.cluster.local"
              trafficPolicy:
                loadBalancer: {simple: LEAST_REQUEST}
        """)
        dr_prod_exact_simple = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: prod-tls, namespace: prod}
            spec:
              host: payments.prod.svc.cluster.local
              trafficPolicy:
                tls: {mode: SIMPLE, caCertificates: /etc/certs/ca.pem}
        """)
        r_root_svc, rep_root_svc, _ = migrate("istio", base_gw_vs + dr_root_shared_lb + dr_prod_exact_simple)
        self.assertFalse(rep_root_svc.has_errors)
        self.assertEqual(one_proxy(self, r_root_svc.config, "=/pay", "pay.example.test")["backend_scheme"], "https")

        dr_root_private_mtls = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: root-priv-mtls, namespace: istio-system}
            spec:
              host: "*.svc.cluster.local"
              exportTo: ["."]
              trafficPolicy: {tls: {mode: ISTIO_MUTUAL}}
        """)
        r_root_priv, rep_root_priv, _ = migrate("istio", base_gw_vs + dr_root_private_mtls + dr_prod_exact_simple)
        self.assertTrue(rep_root_priv.has_errors)
        self.assertEqual(one_proxy(self, r_root_priv.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Item 2 (specificity before visibility in shared scopes): Gateway in edge, prod has exact-host SIMPLE
        # exported only to [prod, team-x] AND wildcard DISABLE exported to [*], plus root SIMPLE. For
        # proxy_ns=edge/istio-system, prod selects exact-host first, sees it is not visible, and advances to root
        # SIMPLE (never picking prod-wc-disable); end-to-end migrate() fails closed because candidate pod
        # namespaces (edge/istio-system vs prod/team-x) select different DestinationRule objects.
        dr_prod_exact_teamx = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: prod-exact, namespace: prod}
            spec:
              host: payments.prod.svc.cluster.local
              exportTo: [prod, team-x]
              trafficPolicy: {tls: {mode: SIMPLE, caCertificates: /etc/certs/ca.pem}}
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: prod-wc-disable, namespace: prod}
            spec:
              host: "*.prod.svc.cluster.local"
              exportTo: ["*"]
              trafficPolicy: {tls: {mode: DISABLE}}
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: root-simple, namespace: istio-system}
            spec:
              host: "*.svc.cluster.local"
              trafficPolicy: {tls: {mode: SIMPLE, caCertificates: /etc/certs/ca.pem}}
        """)
        spec_vis_docs = list(yaml.safe_load_all(edge_gw_vs + dr_prod_exact_teamx))
        sv_tr = _Istio(spec_vis_docs, SourceContext(Report("istio", "<test>"), Limits()))
        for pns in ("edge", "istio-system"):
            sel, prob = sv_tr._destination_rule_for_proxy_ns("payments.prod.svc.cluster.local", pns, "prod")
            self.assertIsNone(prob)
            self.assertEqual(sel["metadata"]["name"], "root-simple")
        r_spec_vis, rep_spec_vis, _ = migrate("istio", edge_gw_vs + dr_prod_exact_teamx)
        self.assertTrue(rep_spec_vis.has_errors)
        self.assertEqual(one_proxy(self, r_spec_vis.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Item 3 & Round 2 #1 (unknown gateway pod namespace, including third namespaces like istio-ingress):
        # Gateway in apps; a matching DR in istio-ingress (e.g. Helm gateway chart namespace) must fail closed
        # rather than being ignored when gateway pods could run in istio-ingress.
        apps_gw_vs = base_gw_vs.replace("namespace: istio-system", "namespace: apps").replace(
            "gateways: [istio-system/gw]", "gateways: [apps/gw]"
        )
        dr_istio_ingress = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: ingress-mtls, namespace: istio-ingress}
            spec:
              host: payments.prod.svc.cluster.local
              trafficPolicy: {tls: {mode: ISTIO_MUTUAL}}
        """)
        r_ing, rep_ing, _ = migrate("istio", apps_gw_vs + dr_istio_ingress + dr_prod_exact_simple)
        self.assertTrue(rep_ing.has_errors)
        self.assertEqual(one_proxy(self, r_ing.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        dr_edge_disable = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: edge-disable, namespace: edge}
            spec:
              host: payments.prod.svc.cluster.local
              exportTo: ["."]
              trafficPolicy: {tls: {mode: DISABLE}}
        """)
        r_div_edge, rep_div_edge, _ = migrate("istio", edge_gw_vs + dr_edge_disable + dr_prod_exact_simple)
        self.assertTrue(rep_div_edge.has_errors)
        self.assertEqual(one_proxy(self, r_div_edge.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        r_div_root, rep_div_root, _ = migrate("istio", edge_gw_vs + dr_root_private_mtls + dr_prod_exact_simple)
        self.assertTrue(rep_div_root.has_errors)
        self.assertEqual(one_proxy(self, r_div_root.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Round 2 #2 (workloadSelector specificity-first): exact-host rule with disjoint workloadSelector
        # alongside a broader wildcard (*.prod.svc.cluster.local, tls: SIMPLE) must NOT silently fall back
        # to the broader wildcard rule; fails closed instead. When a selectorless rule exists at the SAME exact
        # specificity, that exact selectorless rule IS selected cleanly.
        dr_disjoint_ws_exact = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: exact-other-gw, namespace: prod}
            spec:
              host: payments.prod.svc.cluster.local
              workloadSelector:
                matchLabels: {istio: internal-gateway}
              trafficPolicy: {tls: {mode: DISABLE}}
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: broad-simple, namespace: prod}
            spec:
              host: "*.prod.svc.cluster.local"
              trafficPolicy: {tls: {mode: SIMPLE, caCertificates: /etc/certs/ca.pem}}
        """)
        r_ws_fb, rep_ws_fb, _ = migrate("istio", base_gw_vs + dr_disjoint_ws_exact)
        self.assertTrue(rep_ws_fb.has_errors)
        self.assertEqual(one_proxy(self, r_ws_fb.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Adding a selectorless exact-host rule at the same specificity resolves unambiguously to that rule.
        r_ws_same, rep_ws_same, _ = migrate("istio", base_gw_vs + dr_disjoint_ws_exact + dr_prod_exact_simple)
        self.assertFalse(rep_ws_same.has_errors)
        self.assertEqual(one_proxy(self, r_ws_same.config, "=/pay", "pay.example.test")["backend_scheme"], "https")

        # Round 3 #1: an unrelated DR with an unsupported wildcard host (*bar.unrelated.example or *.unrelated*)
        # in another namespace must NOT poison or refuse unrelated routes like /pay, while a matching unsupported
        # wildcard (*payments.prod.svc.cluster.local) in another namespace still fails closed.
        dr_unrelated_wild = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: unrelated-wild, namespace: team-z}
            spec:
              host: "*bar.unrelated.example"
              trafficPolicy: {tls: {mode: SIMPLE}}
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: unrelated-double-wild, namespace: team-z}
            spec:
              host: "*.unrelated*"
              trafficPolicy: {tls: {mode: SIMPLE}}
        """)
        r_unrel, rep_unrel, _ = migrate("istio", base_gw_vs + dr_prod_exact_simple + dr_unrelated_wild)
        self.assertFalse(rep_unrel.has_errors)
        self.assertEqual(one_proxy(self, r_unrel.config, "=/pay", "pay.example.test")["backend_scheme"], "https")

        dr_matching_wild = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: matching-wild, namespace: team-z}
            spec:
              host: "*payments.prod.svc.cluster.local"
              trafficPolicy: {tls: {mode: DISABLE}}
        """)
        r_mwild, rep_mwild, _ = migrate("istio", base_gw_vs + dr_prod_exact_simple + dr_matching_wild)
        self.assertTrue(rep_mwild.has_errors)
        self.assertEqual(one_proxy(self, r_mwild.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Round 3 #2: Gateway in istio-system + DR in prod exported only to [".", "istio-system"] must fail
        # closed because gateway pods could run in an unlisted namespace (such as istio-ingress) that does not
        # see the DR.
        dr_prod_limited = textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: DestinationRule
            metadata: {name: prod-limited, namespace: prod}
            spec:
              host: payments.prod.svc.cluster.local
              exportTo: [".", "istio-system"]
              trafficPolicy: {tls: {mode: SIMPLE, caCertificates: /etc/certs/ca.pem}}
        """)
        r_lim, rep_lim, _ = migrate("istio", base_gw_vs + dr_prod_limited)
        self.assertTrue(rep_lim.has_errors)
        self.assertEqual(one_proxy(self, r_lim.config, "=/pay", "pay.example.test")["labels"][
            "ferrum-migration/status"], "refused")

    def test_local_response_headers_and_redirect_query_preservation(self):
        # Issue #21: Istio directResponse/redirect preserve supported response headers, refuse unrepresentable
        # ones, and refuse redirects without a fixed query string in uri (Envoy preserves incoming query).
        doc = textwrap.dedent("""
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: [api.example.test]
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: vs, namespace: default}
            spec:
              hosts: [api.example.test]
              gateways: [gw]
              http:
                - name: dr-with-headers
                  match: [{uri: {exact: /healthz}}]
                  directResponse: {status: 200, body: {string: '{"ok":true}'}}
                  headers:
                    response:
                      set:
                        Content-Type: application/json
                        X-Frame-Options: DENY
                      add:
                        Cache-Control: no-store
                      remove: [X-Frame-Options, X-Unused]
                - name: redir-drops-query
                  match: [{uri: {exact: /old}}]
                  redirect:
                    scheme: https
                    authority: new.example.test
                    uri: /new
                - name: redir-fixed-query-with-headers
                  match: [{uri: {exact: /fixed}}]
                  redirect:
                    scheme: https
                    authority: new.example.test
                    uri: /new?src=legacy
                    redirectCode: 302
                  headers:
                    response:
                      set:
                        Cache-Control: no-store
                        X-Frame-Options: SAMEORIGIN
                - name: dr-reserved-header
                  match: [{uri: {exact: /bad-hdr}}]
                  directResponse: {status: 200, body: {string: ok}}
                  headers:
                    response:
                      set:
                        Set-Cookie: sid=123
                - name: dr-dynamic-header
                  match: [{uri: {exact: /dyn-hdr}}]
                  directResponse: {status: 200, body: {string: ok}}
                  headers:
                    response:
                      set:
                        X-Req: "%REQ(X-Request-Id)%"
        """)
        res, rep, _ = migrate("istio", doc)
        assert_structurally_valid(self, res.config)
        self.assertTrue(rep.has_errors)

        dr_ok = one_proxy(self, res.config, "=/healthz", "api.example.test")
        self.assertEqual(dr_ok["labels"]["ferrum-migration/status"], "terminated")
        dr_term = plugin(self, res.config, dr_ok, "request_termination")["config"]
        self.assertEqual(dr_term["content_type"], "application/json")
        self.assertEqual(dr_term["headers"], {"x-frame-options": "DENY", "cache-control": "no-store"})

        # Redirect without fixed '?' query must refuse (dynamic query preservation).
        self.assertEqual(one_proxy(self, res.config, "=/old", "api.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Redirect with fixed '?' query preserves Location + response headers.
        redir_ok = one_proxy(self, res.config, "=/fixed", "api.example.test")
        self.assertEqual(redir_ok["labels"]["ferrum-migration/status"], "terminated")
        redir_term = plugin(self, res.config, redir_ok, "request_termination")["config"]
        self.assertEqual(redir_term["status_code"], 302)
        self.assertEqual(redir_term["headers"], {
            "location": "https://new.example.test/new?src=legacy",
            "cache-control": "no-store",
            "x-frame-options": "SAMEORIGIN",
        })

        # Unrepresentable response headers on directResponse refuse fail-closed.
        self.assertEqual(one_proxy(self, res.config, "=/bad-hdr", "api.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, res.config, "=/dyn-hdr", "api.example.test")["labels"][
            "ferrum-migration/status"], "refused")


class IstioUnreadableSettingTest(unittest.TestCase):
    """A TLS mode or a match condition the converter does not know refuses the route."""

    def _convert(self, match=None, tls=None, more=()):
        files = {"serverCertificate": "/etc/synthetic/tls.crt", "privateKey": "/etc/synthetic/tls.key"}
        server = {"port": {"number": 80, "name": "http", "protocol": "HTTP"}, "hosts": ["*"]} if tls is None else {
            "port": {"number": 443, "name": "https", "protocol": "HTTPS"}, "hosts": ["*"], "tls": {**files, **tls}}
        result, report, _ = migrate("istio", yaml.safe_dump_all([
            {"apiVersion": "networking.istio.io/v1", "kind": "Gateway", "metadata": {"name": "gw", "namespace": "a"},
             "spec": {"selector": {"istio": "ingressgateway"}, "servers": [server]}},
            {"apiVersion": "networking.istio.io/v1", "kind": "VirtualService",
             "metadata": {"name": "v", "namespace": "a"},
             "spec": {"hosts": ["shop.example.test"], "gateways": ["gw"], "http": [
                 {"match": [{"uri": {"prefix": "/cart"}}] if match is None else match,
                  "route": [{"destination": {"host": "app.a.svc.cluster.local", "port": {"number": 80}}}]},
                 *more]}}]))
        return result.config, report, " ".join(c.message for c in report.caveats if c.code == "route-refused")

    def test_server_tls_mode_is_only_simple_when_it_says_so(self):
        for tls, reason in (({"mode": "s3cr3t"}, "TLS mode is not one that Istio knows"),
                            ({"mode": 5}, "TLS mode is not one that Istio knows"),
                            ({"mode": "istio_mutual"}, "TLS mode ISTIO_MUTUAL is not migrated"),
                            # istio/api: PASSTHROUGH = 0, the protobuf default
                            ({}, "TLS mode PASSTHROUGH (Istio's default"),
                            ({"mode": None}, "TLS mode PASSTHROUGH (Istio's default")):
            with self.subTest(tls=tls):
                config, report, refusals = self._convert(tls=tls)
                self.assertEqual(live_routes(config), [])
                self.assertIn(reason, refusals)
                self.assertIn("istio-server-tls", codes(report, "error"))
                self.assertNotIn("s3cr3t", str(report.caveats).lower())
        for mode in ("SIMPLE", "simple"):
            with self.subTest(mode=mode):
                config, report, _refusals = self._convert(tls={"mode": mode})
                self.assertEqual(live_routes(config), [("/cart", ["shop.example.test"])])
                self.assertNotIn("istio-server-tls", codes(report))

    def test_match_condition_that_cannot_be_read_refuses_the_route(self):
        uri = {"uri": {"prefix": "/cart"}}
        for match, reason in (
                ([{**uri, "futureField": {"exact": "secret-value"}}], "field(s) futureField"),
                ([{**uri, "futureField": False}], "field(s) futureField"),
                ([{"uri": "/cart"}], "a uri value of the wrong type"),
                ([{"uri": {"prefix": 5}}], "a uri value that is not a string"),
                ([{"uri": {"exact": ["/cart"]}}], "a uri value that is not a string"),
                ([{**uri, "method": "GET"}], "a method value of the wrong type"),
                ([{**uri, "port": "https"}], "a port that is not a number"),
                ([{**uri, "port": False}], "a port that is not a number"),
                ([{**uri, "headers": False}], "a headers value of the wrong type"),
                ([{**uri, "headers": []}], "a headers value of the wrong type"),
                ([{**uri, "withoutHeaders": 0}], "a withoutHeaders value of the wrong type"),
                ([{**uri, "queryParams": "a"}], "a queryParams value of the wrong type"),
                ([{**uri, "sourceNamespace": []}], "a sourceNamespace value of the wrong type"),
                ([{**uri, "ignoreUriCase": "yes"}], "a ignoreUriCase value of the wrong type"),
                ([{**uri, "ignoreUriCase": 0}], "a ignoreUriCase value of the wrong type"),
                ([{"uri": False}], "a uri value of the wrong type"),
                (["/cart"], "an entry that is not a mapping"), ([None], "an entry that is not a mapping"),
                ({}, "an entry that is not a mapping")):
            with self.subTest(match=match):
                config, _report, refusals = self._convert(match)
                self.assertEqual(live_routes(config), [])
                self.assertIn(reason, refusals)
                self.assertNotIn("secret-value", refusals)
        # An empty prefix is Istio's "/"; an unset one is no condition either.
        for prefix in ("", None):
            self.assertEqual(live_routes(self._convert([{"uri": {"prefix": prefix}}])[0]),
                             [("/", ["shop.example.test"])])
        # Known fields without an effect on the requests, and unset ones, change nothing.
        config, _report, _refusals = self._convert([{**uri, "name": "n", "statPrefix": "s", "port": 80,
                                                    "futureField": None, "otherField": ""}])
        self.assertEqual(live_routes(config), [("/cart", ["shop.example.test"])])


class IstioUnknownPathTest(IstioUnreadableSettingTest):
    """A path that cannot be read could be any path, so it takes the later routes of the host with it."""

    test_server_tls_mode_is_only_simple_when_it_says_so = None
    test_match_condition_that_cannot_be_read_refuses_the_route = None

    def test_later_routes_are_refused_too(self):
        later = {"match": [{"uri": {"exact": "/orders"}}],
                 "route": [{"destination": {"host": "b.a.svc.cluster.local", "port": {"number": 80}}}]}
        for uri in ({"exact": 5}, {"exact": ["/orders"]}, {"prefix": False}, {"prefix": 0}, {"prefix": []},
                    {"regex": {}}, "/orders", False):
            with self.subTest(uri=uri):
                config, report, refusals = self._convert([{"uri": uri}], more=[later])
                self.assertEqual(live_routes(config), [])
                self.assertIn("No placeholder was emitted for it", refusals)
                self.assertIn("route-refused", codes(report, "error"))
        self.assertEqual(live_routes(self._convert([{"uri": {"exact": "/cart"}}], more=[later])[0]),
                         [("=/cart", ["shop.example.test"]), ("=/orders", ["shop.example.test"])])

    def test_null_matcher_is_not_set(self):
        for uri, path in (({"prefix": None, "exact": "/healthz"}, "=/healthz"),
                          ({"prefix": None, "regex": "/a[0-9]"}, "~/a[0-9]"), ({"exact": None, "prefix": "/a"}, "/a")):
            with self.subTest(uri=uri):
                self.assertEqual(live_routes(self._convert([{"uri": uri}])[0]), [(path, ["shop.example.test"])])
        later = {"match": [{"uri": {"exact": "/orders"}}],
                 "route": [{"destination": {"host": "b.a.svc.cluster.local", "port": {"number": 80}}}]}
        config, _report, refusals = self._convert([{"uri": {"exact": "/a", "prefix": "/"}}], more=[later])
        self.assertEqual(live_routes(config), [])
        self.assertIn("a uri with more than one value", refusals)
        method = {"exact": "GET", "prefix": "P"}
        self.assertEqual(live_routes(self._convert([{"uri": {"exact": "/a"}, "method": method}])[0]), [])

    def test_destination_tls_of_the_wrong_type_is_not_no_tls(self):
        rule = {"apiVersion": "networking.istio.io/v1", "kind": "DestinationRule",
                "metadata": {"name": "d", "namespace": "a"}, "spec": {"host": "app.a.svc.cluster.local"}}
        gateway = {"apiVersion": "networking.istio.io/v1", "kind": "Gateway", "metadata": {"name": "gw"}, "spec": {
            "selector": {"istio": "ingressgateway"},
            "servers": [{"port": {"number": 80, "name": "http", "protocol": "HTTP"}, "hosts": ["*"]}]}}
        service = {"apiVersion": "networking.istio.io/v1", "kind": "VirtualService", "metadata": {"name": "v"},
                   "spec": {"hosts": ["*"], "gateways": ["gw"], "http": [
                       {"route": [{"destination": {"host": "app.a.svc.cluster.local", "port": {"number": 80}}}]}]}}
        tls = {"mode": "SIMPLE"}
        for policy, live in ((False, 0), ("SIMPLE", 0), ({"tls": False}, 0), ({"tls": "SIMPLE"}, 0),
                             ({"portLevelSettings": "x"}, 0), ({"portLevelSettings": ["x"]}, 0),
                             ({"portLevelSettings": [{"port": 80, "tls": tls}]}, 0),
                             ({"portLevelSettings": [{"tls": tls}]}, 0),
                             ({"portLevelSettings": {"port": {"number": 80}, "tls": tls}}, 0),
                             ({"portLevelSettings": None}, 1), ({"portLevelSettings": []}, 1),
                             ({"portLevelSettings": [{"port": {"number": 80}, "tls": tls}]}, 1),
                             (None, 1), ({"tls": None}, 1), ({"tls": {"mode": "SIMPLE"}}, 1)):
            with self.subTest(policy=policy):
                rule["spec"]["trafficPolicy"] = policy
                result, _report, _ = migrate("istio", yaml.safe_dump_all([gateway, service, rule]))
                self.assertEqual(len(live_routes(result.config)), live)


class IstioVirtualServiceExportTest(unittest.TestCase):
    # A VirtualService is only visible to gateway proxies in namespaces it is exported to; the gateway pods'
    # namespace is not in the input, so a restricted exportTo cannot be proven to reach the ingress gateway.
    GATEWAY = """
apiVersion: networking.istio.io/v1
kind: Gateway
metadata: {name: public-gw, namespace: istio-system}
spec:
  selector: {istio: ingressgateway}
  servers:
  - port: {number: 80, name: http, protocol: HTTP}
    hosts: ["*.example.com"]
---
apiVersion: networking.istio.io/v1
kind: ServiceEntry
metadata: {name: backend, namespace: team-a}
spec:
  hosts: ["backend.team-a.internal"]
  location: MESH_INTERNAL
  resolution: STATIC
  ports: [{number: 19000, name: http, protocol: HTTP}]
  endpoints: [{address: 192.0.2.10}]
"""

    def _vs(self, name, export_to=None):
        export = "" if export_to is None else f"\n  exportTo: {json.dumps(export_to)}"
        return f"""
---
apiVersion: networking.istio.io/v1
kind: VirtualService
metadata: {{name: {name}, namespace: team-a}}
spec:
  hosts: ["{name}.example.com"]
  gateways: ["istio-system/public-gw"]{export}
  http:
  - route: [{{destination: {{host: backend.team-a.internal, port: {{number: 19000}}}}}}]
"""

    def _convert(self, *docs):
        result, report, _plan = migrate("istio", self.GATEWAY + "".join(docs))
        assert_structurally_valid(self, result.config)
        return result, report

    def _status(self, result, host):
        found = proxies(result.config, host=host)
        return [p["labels"]["ferrum-migration/status"] for p in found]

    def test_restricted_export_is_not_served_live(self):
        for export_to in (["."], ["team-b"], ["istio-system"], [".", "istio-system"], ["~", "team-a"]):
            with self.subTest(export_to=export_to):
                result, report = self._convert(self._vs("shop"), self._vs("admin", export_to))
                self.assertEqual(self._status(result, "shop.example.com"), ["migrated"])
                self.assertEqual(set(self._status(result, "admin.example.com")), {"refused"})
                self.assertIn("istio-virtualservice-export", codes(report, "error"))
                self.assertNotIn(("/", ["admin.example.com"]), live_routes(result.config))

    def test_restricted_export_does_not_refuse_another_virtualservice_on_the_same_host(self):
        public = self._vs("app").replace("  - route:", "  - match: [{uri: {exact: /public}}]\n    route:")
        private = self._vs("app", ["."]).replace("name: app,", "name: app-private,").replace(
            "  - route:", "  - match: [{uri: {exact: /private}}]\n    route:")
        result, report = self._convert(public, private)
        self.assertEqual(one_proxy(self, result.config, "=/public", "app.example.com")["labels"][
            "ferrum-migration/status"], "migrated")
        self.assertEqual(one_proxy(self, result.config, "=/private", "app.example.com")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertIn("istio-virtualservice-export", codes(report, "error"))

    def test_restricted_export_without_gateway_routes_is_not_reported(self):
        mesh_only = self._vs("admin", ["."]).replace(
            'gateways: ["istio-system/public-gw"]', 'gateways: ["mesh", "istio-system/public-gw"]').replace(
            "  - route:", "  - match: [{gateways: [mesh]}]\n    route:")
        result, report = self._convert(self._vs("shop"), mesh_only)
        statuses = self._status(result, "admin.example.com")
        self.assertNotIn("migrated", statuses)
        self.assertNotIn("refused", statuses)
        self.assertNotIn("istio-virtualservice-export", codes(report))

    def test_public_export_stays_live(self):
        for export_to in (None, [], ["*"], [".", "*"]):
            with self.subTest(export_to=export_to):
                result, report = self._convert(self._vs("admin", export_to))
                self.assertEqual(self._status(result, "admin.example.com"), ["migrated"])
                self.assertNotIn("istio-virtualservice-export", codes(report))

    def test_export_to_no_namespace_is_not_migrated(self):
        result, report = self._convert(self._vs("shop"), self._vs("admin", ["~"]))
        self.assertEqual(self._status(result, "admin.example.com"), [])
        self.assertIn("istio-virtualservice-export", codes(report, "warning"))
        self.assertEqual(self._status(result, "shop.example.com"), ["migrated"])

    def test_malformed_export_is_not_migrated(self):
        for export_to in (".", [7], {"ns": "."}):
            with self.subTest(export_to=export_to):
                result, report = self._convert(self._vs("admin", export_to))
                self.assertEqual(self._status(result, "admin.example.com"), [])
                self.assertIn("istio-virtualservice-export", codes(report, "error"))



class IstioServiceEntryExportTest(unittest.TestCase):
    # A ServiceEntry only shapes a gateway's clusters when it is exported to the gateway pods' namespace, which is not
    # in the input. One the gateway cannot be shown to see must not supply the migrated destination.
    GATEWAY = """
apiVersion: networking.istio.io/v1
kind: Gateway
metadata: {name: public-gw, namespace: istio-system}
spec:
  selector: {istio: ingressgateway}
  servers:
  - port: {number: 80, name: http, protocol: HTTP}
    hosts: ["*.example.com"]
---
apiVersion: networking.istio.io/v1
kind: VirtualService
metadata: {name: app, namespace: team-a}
spec:
  hosts: ["app.example.com"]
  gateways: ["istio-system/public-gw"]
  http:
  - route: [{destination: {host: HOST, port: {number: 19000}}}]
"""
    PAYMENTS = "payments.prod.svc.cluster.local"
    PARTNER = "api.partner.example"

    @staticmethod
    def _se(name, namespace, host, address, export_to=None):
        export = "" if export_to is None else f"\n  exportTo: {json.dumps(export_to)}"
        return f"""
---
apiVersion: networking.istio.io/v1
kind: ServiceEntry
metadata: {{name: {name}, namespace: {namespace}}}
spec:
  hosts: ["{host}"]
  location: MESH_EXTERNAL
  resolution: STATIC{export}
  ports: [{{number: 19000, name: http, protocol: HTTP}}]
  endpoints: [{{address: {address}}}]
"""

    def _convert(self, host, *docs, discovery=False):
        result, report, _plan = migrate("istio", self.GATEWAY.replace("HOST", host) + "".join(docs),
                                        kubernetes_service_discovery=discovery)
        assert_structurally_valid(self, result.config)
        return result, report

    def _app(self, result):
        return one_proxy(self, result.config, "/", "app.example.com")

    def _targets(self, result):
        proxy = self._app(result)
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        upstream = upstream_of(result.config, proxy)
        return [(t["host"], t["port"]) for t in upstream.get("targets", [])]

    def _assert_refused(self, result, report, code="istio-serviceentry-export"):
        self.assertEqual(self._app(result)["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(live_routes(result.config), [])
        self.assertIn(code, codes(report, "error"))
        self.assertIn("route-refused", codes(report, "error"))

    def test_restricted_export_shadowing_a_kubernetes_service_host_is_refused(self):
        for export_to in (["."], ["tenant"], ["istio-system"], [".", "istio-system"]):
            for discovery in (False, True):
                with self.subTest(export_to=export_to, discovery=discovery):
                    result, report = self._convert(
                        self.PAYMENTS, self._se("shadow", "tenant", self.PAYMENTS, "203.0.113.66", export_to),
                        discovery=discovery)
                    self._assert_refused(result, report)
                    self.assertNotIn("203.0.113.66", json.dumps(result.config))

    def test_restricted_export_listed_before_a_public_entry_for_an_external_host_is_refused(self):
        shadow = self._se("shadow", "tenant", self.PARTNER, "203.0.113.66", ["."])
        public = self._se("partner", "egress", self.PARTNER, "192.0.2.10")
        for docs in ((shadow, public), (public, shadow)):
            with self.subTest(first=docs[0] is shadow):
                result, report = self._convert(self.PARTNER, *docs)
                self._assert_refused(result, report)
                self.assertNotIn("203.0.113.66", json.dumps(result.config))

    def test_public_export_is_used(self):
        for export_to in (None, [], ["*"]):
            with self.subTest(export_to=export_to):
                result, report = self._convert(self.PARTNER,
                                               self._se("partner", "egress", self.PARTNER, "192.0.2.10", export_to))
                self.assertEqual(self._targets(result), [("192.0.2.10", 19000)])
                self.assertNotIn("istio-serviceentry-export", codes(report))
                self.assertNotIn("istio-serviceentry-ambiguous", codes(report))

    def test_export_to_no_namespace_is_ignored(self):
        hidden = self._se("hidden", "tenant", self.PARTNER, "203.0.113.66", ["~"])
        public = self._se("partner", "egress", self.PARTNER, "192.0.2.10")
        result, report = self._convert(self.PARTNER, hidden, public)
        self.assertEqual(self._targets(result), [("192.0.2.10", 19000)])
        self.assertIn("istio-serviceentry-export", codes(report, "warning"))
        self.assertNotIn("istio-serviceentry-export", codes(report, "error"))
        # Alone, a hidden entry leaves the Kubernetes Service host as it would be without it.
        result, report = self._convert(self.PAYMENTS,
                                       self._se("hidden", "tenant", self.PAYMENTS, "203.0.113.66", ["~"]))
        self.assertEqual(self._targets(result), [(self.PAYMENTS, 19000)])
        self.assertIn("istio-serviceentry-export", codes(report, "warning"))

    def test_hidden_entry_does_not_declare_a_dotted_host(self):
        result, report = self._convert("legacy.corp", self._se("hidden", "tenant", "legacy.corp", "203.0.113.66", ["~"]))
        self.assertEqual(self._targets(result), [("legacy.corp", 19000)])
        self.assertIn("istio-destination-host", codes(report, "warning"))

    def test_malformed_export_is_refused(self):
        # Istio's validation rejects '*' or '~' combined with any other entry.
        for export_to in (".", [7], {"ns": "."}, "*", [".", "*"], ["~", "*"], ["~", "tenant"], ["*", "*"], ["~", "~"]):
            with self.subTest(export_to=export_to):
                result, report = self._convert(
                    self.PARTNER, self._se("partner", "egress", self.PARTNER, "192.0.2.10", export_to))
                self._assert_refused(result, report)

    def test_several_visible_entries_for_the_host_are_refused_as_ambiguous(self):
        first = self._se("partner-a", "egress", self.PARTNER, "192.0.2.10")
        second = self._se("partner-b", "tenant", self.PARTNER, "203.0.113.66", ["*"])
        for docs in ((first, second), (second, first)):
            with self.subTest(first=docs[0] is first):
                result, report = self._convert(self.PARTNER, *docs)
                self._assert_refused(result, report, "istio-serviceentry-ambiguous")
        same_namespace = self._se("partner-b", "egress", self.PARTNER, "203.0.113.66")
        result, report = self._convert(self.PARTNER, first, same_namespace)
        self._assert_refused(result, report, "istio-serviceentry-ambiguous")

    def test_an_exact_host_takes_precedence_over_wildcard_entries(self):
        exact = self._se("partner", "egress", self.PARTNER, "192.0.2.10")
        for export_to in (None, ["."]):
            with self.subTest(wildcard_export=export_to):
                wildcard = self._se("wild", "tenant", "*.partner.example", "203.0.113.66", export_to)
                result, report = self._convert(self.PARTNER, wildcard, exact)
                self.assertEqual(self._targets(result), [("192.0.2.10", 19000)])
                self.assertNotIn("istio-serviceentry-export", codes(report))
                self.assertNotIn("istio-serviceentry-ambiguous", codes(report))

    def test_a_restricted_exact_entry_is_refused_even_with_a_public_wildcard(self):
        wildcard = self._se("wild", "egress", "*.partner.example", "192.0.2.10")
        exact = self._se("partner", "tenant", self.PARTNER, "203.0.113.66", ["."])
        result, report = self._convert(self.PARTNER, wildcard, exact)
        self._assert_refused(result, report)

    def test_several_wildcard_entries_are_refused_as_ambiguous(self):
        result, report = self._convert(self.PARTNER,
                                       self._se("wild-a", "egress", "*.partner.example", "192.0.2.10"),
                                       self._se("wild-b", "egress", "*.example", "192.0.2.11"))
        self._assert_refused(result, report, "istio-serviceentry-ambiguous")

    def test_restricted_entry_for_another_host_changes_nothing(self):
        result, report = self._convert(self.PARTNER,
                                       self._se("partner", "egress", self.PARTNER, "192.0.2.10"),
                                       self._se("other", "tenant", "other.partner.example", "203.0.113.66", ["."]))
        self.assertEqual(self._targets(result), [("192.0.2.10", 19000)])
        self.assertNotIn("istio-serviceentry-export", codes(report))

    def test_an_entry_that_does_not_declare_the_destination_port_is_refused(self):
        entry = self._se("partner", "egress", self.PARTNER, "192.0.2.10").replace("number: 19000", "number: 8080")
        result, report = self._convert(self.PARTNER, entry)
        self.assertEqual(self._app(result)["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("route-refused", codes(report, "error"))
        self.assertNotIn("192.0.2.10", json.dumps(result.config))
        # The exact entry is the one Istio uses, so a wildcard entry declaring the port does not stand in for it.
        wildcard = self._se("wild", "egress", "*.partner.example", "192.0.2.11")
        result, _report = self._convert(self.PARTNER, wildcard, entry)
        self.assertEqual(self._app(result)["labels"]["ferrum-migration/status"], "refused")

    def _split(self, canary_weight):
        return self.GATEWAY.replace(
            "  - route: [{destination: {host: HOST, port: {number: 19000}}}]\n",
            "  - route:\n"
            f"    - {{destination: {{host: {self.PARTNER}, port: {{number: 19000}}}}, weight: {100 - canary_weight}}}\n"
            f"    - {{destination: {{host: canary.partner.example, port: {{number: 19000}}}}, weight: {canary_weight}}}\n")

    def test_an_unusable_entry_for_a_destination_without_weight_does_not_refuse_the_route(self):
        docs = self._se("partner", "egress", self.PARTNER, "192.0.2.10") + \
            self._se("canary", "tenant", "canary.partner.example", "203.0.113.66", ["."])
        result, report, _plan = migrate("istio", self._split(0) + docs)
        self.assertEqual(self._targets(result), [("192.0.2.10", 19000)])
        self.assertNotIn("istio-serviceentry-export", codes(report))
        self.assertNotIn("203.0.113.66", json.dumps(result.config))
        # With weight, the same destination refuses the route.
        result, report, _plan = migrate("istio", self._split(10) + docs)
        self.assertEqual(self._app(result)["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("istio-serviceentry-export", codes(report, "error"))

    def test_an_undeclared_port_for_a_destination_without_weight_does_not_refuse_the_route(self):
        docs = self._se("partner", "egress", self.PARTNER, "192.0.2.10") + \
            self._se("canary", "egress", "canary.partner.example", "192.0.2.20").replace("number: 19000", "number: 8080")
        result, report, _plan = migrate("istio", self._split(0) + docs)
        self.assertEqual(self._targets(result), [("192.0.2.10", 19000)])
        result, report, _plan = migrate("istio", self._split(10) + docs)
        self.assertEqual(self._app(result)["labels"]["ferrum-migration/status"], "refused")

    def test_a_hidden_entry_for_a_destination_without_weight_does_not_refuse_the_route(self):
        # Without a port, the canary needs its (hidden, so ignored) entry to name one.
        portless = self._split(0).replace(
            "canary.partner.example, port: {number: 19000}}", "canary.partner.example}")
        docs = self._se("partner", "egress", self.PARTNER, "192.0.2.10") + \
            self._se("canary", "egress", "canary.partner.example", "192.0.2.20", ["~"])
        result, _report, _plan = migrate("istio", portless + docs)
        self.assertEqual(self._targets(result), [("192.0.2.10", 19000)])

    def test_tls_of_a_destination_without_weight_does_not_refuse_the_split(self):
        # Two live destinations with SIMPLE TLS and ServiceEntry subjectAltNames, and an idle canary whose hidden
        # entry is ignored, so it would verify a different name.
        def entry(name, host, address, export_to=None):
            return self._se(name, "egress", host, address, export_to).replace(
                "  resolution: STATIC", '  resolution: STATIC\n  subjectAltNames: ["backend.partner.example"]')
        rule = """
---
apiVersion: networking.istio.io/v1
kind: DestinationRule
metadata: {name: tls, namespace: egress}
spec:
  host: "*.partner.example"
  trafficPolicy: {tls: {mode: SIMPLE}}
"""
        route = self.GATEWAY.replace(
            "  - route: [{destination: {host: HOST, port: {number: 19000}}}]\n",
            "  - route:\n"
            "    - {destination: {host: api.partner.example, port: {number: 19000}}, weight: 50}\n"
            "    - {destination: {host: api2.partner.example, port: {number: 19000}}, weight: 50}\n"
            "    - {destination: {host: canary.partner.example, port: {number: 19000}}, weight: 0}\n")
        docs = entry("a", self.PARTNER, "192.0.2.10") + entry("b", "api2.partner.example", "192.0.2.11") + \
            entry("canary", "canary.partner.example", "192.0.2.20", ["~"]) + rule
        result, _report, _plan = migrate("istio", route + docs)
        self.assertEqual(sorted(self._targets(result)), [("192.0.2.10", 19000), ("192.0.2.11", 19000)])

    def test_a_split_without_weight_anywhere_stays_refused_when_a_destination_is_unusable(self):
        text = self._split(0).replace("weight: 100}", "weight: 0}") + \
            self._se("partner", "egress", self.PARTNER, "192.0.2.10") + \
            self._se("canary", "tenant", "canary.partner.example", "203.0.113.66", ["."])
        result, report, _plan = migrate("istio", text)
        self.assertEqual(live_routes(result.config), [])

    def test_the_refusal_is_reported_once_per_entry_and_host(self):
        two_routes = self.GATEWAY.replace("  - route:", "  - match: [{uri: {prefix: /a}}]\n    route:") + \
            "  - match: [{uri: {prefix: /b}}]\n    route: [{destination: {host: HOST, port: {number: 19000}}}]\n"
        result, report, _plan = migrate("istio", two_routes.replace("HOST", self.PARTNER) +
                                        self._se("shadow", "tenant", self.PARTNER, "203.0.113.66", ["."]))
        self.assertEqual([item.code for item in report.caveats].count("istio-serviceentry-export"), 1)
        self.assertEqual(live_routes(result.config), [])



class IstioUnrepresentableTlsTest(unittest.TestCase):
    """TLS and match settings Ferrum cannot reproduce refuse the route instead of serving it less strictly."""

    def _convert(self, server=None, rule=None, destination_tls=None):
        host = "app.shop.svc.cluster.local"
        rule = rule or {}
        # Istio wants no route beside a delegate.
        action = {} if "delegate" in rule else {"route": [{"destination": {"host": host, "port": {"number": 80}}}]}
        docs = [
            {"apiVersion": "networking.istio.io/v1", "kind": "Gateway", "metadata": {"name": "gw", "namespace": "shop"},
             "spec": {"selector": {"istio": "ingressgateway"}, "servers": [
                 server or {"port": {"number": 80, "name": "http", "protocol": "HTTP"}, "hosts": ["*"]}]}},
            {"apiVersion": "networking.istio.io/v1", "kind": "VirtualService",
             "metadata": {"name": "vs", "namespace": "shop"},
             "spec": {"hosts": ["shop.example.test"], "gateways": ["gw"], "http": [
                 {"match": [{"uri": {"prefix": "/cart"}}], **action, **rule}]}}]
        if destination_tls is not None:
            docs.append({"apiVersion": "networking.istio.io/v1", "kind": "DestinationRule",
                         "metadata": {"name": "dr", "namespace": "shop"},
                         "spec": {"host": host, "trafficPolicy": {"tls": destination_tls}}})
        result, report, plan = migrate("istio", yaml.safe_dump_all(docs))
        proxy = one_proxy(self, result.config, "/cart", "shop.example.test")
        refusals = " ".join(c.message for c in report.caveats if c.code == "route-refused")
        return result.config, proxy, refusals, report, plan

    def test_server_tls_mode_that_cannot_be_reproduced_refuses_its_routes(self):
        files = {"serverCertificate": "/etc/synthetic/tls.crt", "privateKey": "/etc/synthetic/tls.key"}
        ca = {"caCertificates": "/etc/synthetic/ca.crt"}
        for tls, reason in (
                ({"mode": "PASSTHROUGH"}, "TLS mode PASSTHROUGH"),
                ({"mode": "AUTO_PASSTHROUGH"}, "TLS mode AUTO_PASSTHROUGH"),
                ({"mode": "ISTIO_MUTUAL"}, "TLS mode ISTIO_MUTUAL"),
                ({"mode": "MUTUAL", **files}, "mutual TLS without a caCertificates file path"),
                ({"mode": "MUTUAL", "credentialName": "shop-tls"}, "mutual TLS without a caCertificates file path"),
                ({"mode": "MUTUAL", **files, **ca, "caCrl": "/etc/synthetic/ca.crl"}, "caCrl"),
                ({"mode": "SIMPLE", **files}, None)):
            with self.subTest(tls=tls):
                _config, proxy, refusals, report, plan = self._convert(server={
                    "port": {"number": 443, "name": "https", "protocol": "HTTPS"}, "hosts": ["shop.example.test"],
                    "tls": tls})
                self.assertEqual(plan.settings.client_ca_paths, [])
                self.assertEqual("istio-server-tls" in codes(report, "error"), reason is not None)
                if reason is None:
                    self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                else:
                    self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                    self.assertIn(reason, refusals)

    def test_backend_tls_that_cannot_be_reproduced_refuses_the_route(self):
        for tls, reason in (
                ({"mode": "SIMPLE", "credentialName": "backend-ca"}, "credentialName"),
                ({"mode": "SIMPLE", "caCertificates": "/etc/synthetic/ca.crt", "caCrl": "/etc/synthetic/ca.crl"},
                 "caCrl"),
                ({"mode": "SIMPLE", "caCertificates": "/etc/synthetic/ca.crt", "subjectAltNames": 5},
                 "subjectAltNames has unexpected types"),
                ({"mode": "MUTUAL", "caCertificates": "/etc/synthetic/ca.crt"},
                 "MUTUAL TLS without client certificate file paths"),
                ({"mode": "STRICT"}, "TLS mode STRICT is not supported")):
            with self.subTest(tls=tls):
                config, proxy, refusals, _report, _plan = self._convert(destination_tls=tls)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertIn(reason, refusals)
                self.assertEqual(config["upstreams"], [])

    def test_mutual_backend_tls_keeps_identity_trust_and_name_checks(self):
        config, proxy, _refusals, _report, _plan = self._convert(destination_tls={
            "mode": "MUTUAL", "clientCertificate": "/etc/synthetic/client.crt",
            "privateKey": "/etc/synthetic/client.key",
            "caCertificates": "/etc/synthetic/ca.crt", "subjectAltNames": ["app.internal.test"],
            "sni": "app.internal.test"})
        self.assertEqual((proxy["labels"]["ferrum-migration/status"], proxy["backend_scheme"]), ("migrated", "https"))
        upstream = upstream_of(config, proxy)
        self.assertEqual({key: value for key, value in upstream.items() if key.startswith("backend_tls")}, {
            "backend_tls_verify_server_cert": True,
            "backend_tls_server_ca_cert_path": "/etc/synthetic/ca.crt",
            "backend_tls_client_cert_path": "/etc/synthetic/client.crt",
            "backend_tls_client_key_path": "/etc/synthetic/client.key",
            "backend_tls_san_allow_list": ["app.internal.test"],
            "backend_tls_sni": "app.internal.test"})

    def test_conditions_and_rewrites_ferrum_cannot_express_refuse_the_route(self):
        uri = {"uri": {"prefix": "/cart"}}
        for rule, reason in (
                ({"match": [{**uri, "method": {"regex": "GET|HEAD"}}]}, "non-exact method matcher"),
                ({"match": [{**uri, "sourceNamespace": "ops"}]}, "sourceNamespace"),
                ({"match": [{**uri, "gateways": {"name": "gw"}}]}, "gateways matcher with unexpected types"),
                ({"delegate": {"name": "cart"}}, "delegate VirtualServices are not migrated"),
                ({"rewrite": {"uriRegexRewrite": {"match": "^/cart", "rewrite": "/"}}}, "uriRegexRewrite"),
                ({"corsPolicy": {"allowOrigins": [{"exact": "https://a.example.test", "prefix": "https://b"}]}},
                 "ambiguous matcher"),
                ({"corsPolicy": {"allowOrigins": [{"regex": ".*"}], "allowCredentials": True}},
                 "allowCredentials=true with a wildcard")):
            with self.subTest(rule=rule):
                _config, proxy, refusals, _report, _plan = self._convert(rule=rule)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertIn(reason, refusals)

    def test_two_gateways_with_one_name_are_rejected(self):
        # Kubernetes keeps one object per name, so which server list was live cannot be known.
        gateway = {"apiVersion": "networking.istio.io/v1", "kind": "Gateway",
                   "metadata": {"name": "gw", "namespace": "a"},
                   "spec": {"selector": {"istio": "ingressgateway"}, "servers": [
                       {"port": {"number": 80, "name": "http", "protocol": "HTTP"}, "hosts": ["*"]}]}}
        with self.assertRaisesRegex(InputError, "duplicate Istio Gateway"):
            migrate("istio", yaml.safe_dump_all([gateway, copy.deepcopy(gateway)]))
        other = copy.deepcopy(gateway)
        other["metadata"]["namespace"] = "b"
        migrate("istio", yaml.safe_dump_all([gateway, other]))


if __name__ == "__main__":
    unittest.main()
