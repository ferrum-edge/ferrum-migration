"""Tests for bare-path handling on trailing-slash prefix routes (issue #15)."""

from __future__ import annotations

import textwrap
import time
import unittest

from ferrum_migration.ferrum import EmitOptions, emit
from ferrum_migration.model import BackendRef, HostScope, Plan, RouteSpec
from ferrum_migration.report import Report
from helpers import assert_structurally_valid, codes, migrate, one_proxy, plugin


class TrailingSlashBarePathTest(unittest.TestCase):
    # ------------------------------------------------------------ NGINX 301

    def test_nginx_proxy_pass_trailing_slash_emits_301_and_warning(self):
        cfg = """
        server {
            listen 80;
            server_name api.example.test;
            location /api/ { proxy_pass http://echo-a:8080; }
            location / { proxy_pass http://echo-c:8080; }
        }
        """
        result, report, _ = migrate("nginx", cfg, fmt="nginx")
        assert_structurally_valid(self, result.config)
        bare = one_proxy(self, result.config, "=/api")
        term = plugin(self, result.config, bare, "request_termination")["config"]
        self.assertEqual(term["status_code"], 301)
        self.assertEqual(term["headers"], {"location": "/api/"})
        self.assertEqual(term["body"], "")
        self.assertIn("nginx-bare-path-redirect", codes(report, "warning"))
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertEqual(report.count("error"), 0)

    def test_nginx_grpc_pass_trailing_slash_emits_301(self):
        cfg = """
        server {
            listen 80;
            location /rpc/ { grpc_pass grpc://echo-a:50051; }
        }
        """
        result, report, _ = migrate("nginx", cfg, fmt="nginx")
        assert_structurally_valid(self, result.config)
        bare = one_proxy(self, result.config, "=/rpc")
        term = plugin(self, result.config, bare, "request_termination")["config"]
        self.assertEqual(term["status_code"], 301)
        self.assertEqual(term["headers"], {"location": "/rpc/"})
        self.assertIn("nginx-bare-path-redirect", codes(report, "warning"))

    def test_nginx_explicit_exact_bare_location_beats_auto_redirect(self):
        cfg = """
        server {
            listen 80;
            server_name api.example.test;
            location = /api { return 200 "exact-bare"; }
            location /api/ { proxy_pass http://echo-a:8080; }
        }
        """
        result, report, _ = migrate("nginx", cfg, fmt="nginx")
        assert_structurally_valid(self, result.config)
        bare = one_proxy(self, result.config, "=/api")
        term = plugin(self, result.config, bare, "request_termination")["config"]
        self.assertEqual(term["status_code"], 200)
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_nginx_return_only_trailing_slash_with_fallback_errors_fail_closed(self):
        cfg = """
        server {
            listen 80;
            server_name api.example.test;
            location /api/ { return 200 "under-api"; }
            location / { proxy_pass http://echo-c:8080; }
        }
        """
        result, report, _ = migrate("nginx", cfg, fmt="nginx")
        assert_structurally_valid(self, result.config)
        bare = one_proxy(self, result.config, "=/api")
        term = plugin(self, result.config, bare, "request_termination")["config"]
        self.assertEqual(term["status_code"], 404)
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertNotIn("nginx-bare-path-redirect", codes(report))

    def test_nginx_return_only_trailing_slash_without_fallback_stays_info(self):
        cfg = """
        server {
            listen 80;
            server_name api.example.test;
            location /api/ { return 200 "under-api"; }
        }
        """
        result, report, _ = migrate("nginx", cfg, fmt="nginx")
        assert_structurally_valid(self, result.config)
        bare = one_proxy(self, result.config, "=/api")
        term = plugin(self, result.config, bare, "request_termination")["config"]
        self.assertEqual(term["status_code"], 404)
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertEqual(report.count("error"), 0)

    def test_nginx_return_only_trailing_slash_ignores_other_server_fallback(self):
        cfg = """
        server {
            listen 80;
            server_name a.example.test;
            location /api/ { return 200 "under-api"; }
        }
        server {
            listen 80 default_server;
            location / { proxy_pass http://echo-c:8080; }
        }
        """
        result, report, _ = migrate("nginx", cfg, fmt="nginx")
        assert_structurally_valid(self, result.config)
        bare = one_proxy(self, result.config, "=/api", "a.example.test")
        term = plugin(self, result.config, bare, "request_termination")["config"]
        self.assertEqual(term["status_code"], 404)
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))

    # ------------------------------------------------------------ Kong

    def test_kong_trailing_slash_with_root_fallback_reports_error_and_keeps_404(self):
        cfg = """
        _format_version: "3.0"
        services:
          - name: api
            url: http://echo-a:8080
            routes: [{name: api, paths: ["/api/"], strip_path: false}]
          - name: web
            url: http://echo-c:8080
            routes: [{name: web, paths: ["/"], strip_path: false}]
        """
        result, report, _ = migrate("kong", cfg)
        assert_structurally_valid(self, result.config)
        bare = one_proxy(self, result.config, "=/api")
        self.assertEqual(plugin(self, result.config, bare, "request_termination")["config"]["status_code"], 404)
        errs = [c for c in report.caveats if c.severity == "error" and c.code == "trailing-slash-bare-path"]
        self.assertEqual(len(errs), 1)
        self.assertIn("kong route 'web'", errs[0].message)
        self.assertNotIn("trailing-slash-prefix", codes(report, "info"))

    def test_kong_trailing_slash_without_fallback_stays_info_exit_0(self):
        cfg = """
        _format_version: "3.0"
        services:
          - name: api
            url: http://echo-a:8080
            routes: [{name: api, paths: ["/api/"], strip_path: false}]
        """
        result, report, _ = migrate("kong", cfg)
        assert_structurally_valid(self, result.config)
        bare = one_proxy(self, result.config, "=/api")
        self.assertEqual(plugin(self, result.config, bare, "request_termination")["config"]["status_code"], 404)
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        self.assertEqual(report.count("error"), 0)

    def test_kong_method_disjoint_fallback_still_errors(self):
        # The bare-path 404 guard is method-agnostic, so it shadows POST /api on the fallback too.
        cfg = """
        _format_version: "3.0"
        services:
          - name: api
            url: http://echo-a:8080
            routes: [{name: api, paths: ["/api/"], methods: [GET], strip_path: false}]
          - name: web
            url: http://echo-c:8080
            routes: [{name: web, paths: ["/"], methods: [POST], strip_path: false}]
        """
        result, report, _ = migrate("kong", cfg)
        assert_structurally_valid(self, result.config)
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))

    def test_kong_host_tier_scoping(self):
        # Named /api/ in Kong falls through to catch-all / -> shadowed by named =/api guard -> error.
        named_with_catchall = """
        _format_version: "3.0"
        services:
          - name: api
            url: http://echo-a:8080
            routes: [{name: api, hosts: ["api.example.test"], paths: ["/api/"], strip_path: false}]
          - name: web
            url: http://echo-c:8080
            routes: [{name: web, paths: ["/"], strip_path: false}]
        """
        _, report, _ = migrate("kong", named_with_catchall)
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))

        # Catch-all /api/ with named-host / -> Ferrum serves named-host tier 0 before catch-all tier 2 -> info only.
        catchall_with_named = """
        _format_version: "3.0"
        services:
          - name: api
            url: http://echo-a:8080
            routes: [{name: api, paths: ["/api/"], strip_path: false}]
          - name: web
            url: http://echo-c:8080
            routes: [{name: web, hosts: ["other.example.test"], paths: ["/"], strip_path: false}]
        """
        _, report2, _ = migrate("kong", catchall_with_named)
        self.assertNotIn("trailing-slash-bare-path", codes(report2, "error"))
        self.assertIn("trailing-slash-prefix", codes(report2, "info"))

    # ------------------------------------------------------------ Envoy / Istio / Traefik

    def test_envoy_trailing_slash_same_vhost_fallback_errors_and_closed_vhost_does_not(self):
        same_vh = """
        static_resources:
          listeners:
            - name: http
              address: {socket_address: {address: 0.0.0.0, port_value: 80}}
              filter_chains:
                - filters:
                    - name: envoy.filters.network.http_connection_manager
                      typed_config:
                        "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                        stat_prefix: http
                        route_config:
                          name: r
                          virtual_hosts:
                            - name: with_fb
                              domains: ["fb.example.test"]
                              routes:
                                - match: {prefix: "/api/"}
                                  route: {cluster: svc_a}
                                - match: {prefix: "/"}
                                  route: {cluster: svc_c}
                        http_filters:
                          - name: envoy.filters.http.router
                            typed_config:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
          clusters:
            - name: svc_a
              type: STRICT_DNS
              load_assignment:
                cluster_name: svc_a
                endpoints: [{lb_endpoints: [{endpoint: {address: {socket_address: {address: echo-a, port_value: 8080}}}}]}]
            - name: svc_c
              type: STRICT_DNS
              load_assignment:
                cluster_name: svc_c
                endpoints: [{lb_endpoints: [{endpoint: {address: {socket_address: {address: echo-c, port_value: 8080}}}}]}]
        """
        res1, rep1, _ = migrate("envoy", same_vh)
        assert_structurally_valid(self, res1.config)
        errs = [c for c in rep1.caveats if c.severity == "error" and c.code == "trailing-slash-bare-path"]
        self.assertEqual(len(errs), 1)
        self.assertIn("/api", errs[0].message)

        isolated_vh = """
        static_resources:
          listeners:
            - name: http
              address: {socket_address: {address: 0.0.0.0, port_value: 80}}
              filter_chains:
                - filters:
                    - name: envoy.filters.network.http_connection_manager
                      typed_config:
                        "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                        stat_prefix: http
                        route_config:
                          name: r
                          virtual_hosts:
                            - name: isolated
                              domains: ["iso.example.test"]
                              routes:
                                - match: {prefix: "/only/"}
                                  route: {cluster: svc_a}
                            - name: catchall
                              domains: ["*"]
                              routes:
                                - match: {prefix: "/"}
                                  route: {cluster: svc_c}
                        http_filters:
                          - name: envoy.filters.http.router
                            typed_config:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
          clusters:
            - name: svc_a
              type: STRICT_DNS
              load_assignment:
                cluster_name: svc_a
                endpoints: [{lb_endpoints: [{endpoint: {address: {socket_address: {address: echo-a, port_value: 8080}}}}]}]
            - name: svc_c
              type: STRICT_DNS
              load_assignment:
                cluster_name: svc_c
                endpoints: [{lb_endpoints: [{endpoint: {address: {socket_address: {address: echo-c, port_value: 8080}}}}]}]
        """
        res2, rep2, _ = migrate("envoy", isolated_vh)
        assert_structurally_valid(self, res2.config)
        self.assertNotIn("trailing-slash-bare-path", codes(rep2, "error"))
        self.assertIn("trailing-slash-prefix", codes(rep2, "info"))

    def test_envoy_segment_vs_string_prefix_fallback(self):
        def build(fallback_match: str) -> str:
            return f"""
            static_resources:
              listeners:
                - name: http
                  address: {{socket_address: {{address: 0.0.0.0, port_value: 80}}}}
                  filter_chains:
                    - filters:
                        - name: envoy.filters.network.http_connection_manager
                          typed_config:
                            "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                            stat_prefix: http
                            route_config:
                              name: r
                              virtual_hosts:
                                - name: app
                                  domains: ["app.example.test"]
                                  routes:
                                    - match: {{prefix: "/api/"}}
                                      route: {{cluster: svc_a}}
                                    - match: {{{fallback_match}}}
                                      route: {{cluster: svc_c}}
                            http_filters:
                              - name: envoy.filters.http.router
                                typed_config:
                                  "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
              clusters:
                - name: svc_a
                  type: STRICT_DNS
                  load_assignment:
                    cluster_name: svc_a
                    endpoints: [{{lb_endpoints: [{{endpoint: {{address: {{socket_address: {{address: echo-a, port_value: 8080}}}}}}}}]}}]
                - name: svc_c
                  type: STRICT_DNS
                  load_assignment:
                    cluster_name: svc_c
                    endpoints: [{{lb_endpoints: [{{endpoint: {{address: {{socket_address: {{address: echo-c, port_value: 8080}}}}}}}}]}}]
            """

        _, seg_report, _ = migrate("envoy", build('path_separated_prefix: "/a"'))
        self.assertNotIn("trailing-slash-bare-path", codes(seg_report, "error"))
        self.assertIn("trailing-slash-prefix", codes(seg_report, "info"))

        _, str_report, _ = migrate("envoy", build('prefix: "/a"'))
        self.assertIn("trailing-slash-bare-path", codes(str_report, "error"))

    def test_istio_trailing_slash_with_matchless_fallback_errors(self):
        cfg = textwrap.dedent("""\
            apiVersion: networking.istio.io/v1beta1
            kind: Gateway
            metadata: {name: gw}
            spec:
              selector: {istio: ingressgateway}
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: ["app.example.test"]
            ---
            apiVersion: networking.istio.io/v1beta1
            kind: VirtualService
            metadata: {name: vs}
            spec:
              hosts: ["app.example.test"]
              gateways: [gw]
              http:
                - match: [{uri: {prefix: /api/}}]
                  route: [{destination: {host: echo-a, port: {number: 8080}}}]
                - route: [{destination: {host: echo-c, port: {number: 8080}}}]
        """)
        result, report, _ = migrate("istio", cfg)
        assert_structurally_valid(self, result.config)
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))

    def test_traefik_trailing_slash_with_root_fallback_errors(self):
        cfg = """
        http:
          routers:
            api:
              rule: "Host(`app.example.test`) && PathPrefix(`/api/`)"
              service: svc-a
            web:
              rule: "Host(`app.example.test`) && PathPrefix(`/`)"
              service: svc-c
          services:
            svc-a:
              loadBalancer:
                servers: [{url: "http://echo-a:8080"}]
            svc-c:
              loadBalancer:
                servers: [{url: "http://echo-c:8080"}]
        """
        result, report, _ = migrate("traefik", cfg, traefik_controls_asserted=True)
        assert_structurally_valid(self, result.config)
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))

    # ------------------------------------------------------------ Regex & perf

    def test_regex_fallback_matching_vs_disjoint(self):
        def run_with_regex(pattern: str) -> Report:
            plan = Plan(platform="generic")
            plan.routes = [
                RouteSpec(ref="api", name="api", hosts=["app.example.test"], kind="prefix", path="/api/",
                          prefix_semantics="string", protocols=frozenset({"http"}),
                          backend=BackendRef("http", "echo-a", 8080)),
                RouteSpec(ref="rx", name="rx", hosts=["app.example.test"], kind="regex", path=pattern,
                          protocols=frozenset({"http"}),
                          backend=BackendRef("http", "echo-c", 8080)),
            ]
            rep = Report("generic", "test")
            emit(plan, EmitOptions(), rep)
            return rep

        self.assertIn("trailing-slash-bare-path", codes(run_with_regex("/a.*"), "error"))
        self.assertIn("trailing-slash-bare-path", codes(run_with_regex("/v2/.*|/api"), "error"))
        disjoint_rep = run_with_regex("/v2/.*")
        self.assertNotIn("trailing-slash-bare-path", codes(disjoint_rep, "error"))
        self.assertIn("trailing-slash-prefix", codes(disjoint_rep, "info"))

    def test_linear_time_for_many_disjoint_routes_and_many_hosts(self):
        plan = Plan(platform="generic")
        for i in range(2000):
            plan.routes.append(
                RouteSpec(ref=f"r-{i}", name=f"r-{i}", hosts=[f"h{i}.example.test"], kind="prefix",
                          path=f"/svc-{i}/", prefix_semantics="string", protocols=frozenset({"http"}),
                          backend=BackendRef("http", "echo-a", 8080))
            )
            plan.routes.append(
                RouteSpec(ref=f"fb-{i}", name=f"fb-{i}", hosts=[f"h{i}.example.test"], kind="prefix",
                          path="/", prefix_semantics="string", protocols=frozenset({"http"}),
                          backend=BackendRef("http", "echo-c", 8080))
            )
        rep = Report("generic", "perf")
        start = time.monotonic()
        emit(plan, EmitOptions(), rep)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 10.0)
        errs = [c for c in rep.caveats if c.severity == "error" and c.code == "trailing-slash-bare-path"]
        self.assertEqual(len(errs), 2000)

    def test_linear_time_with_many_closed_host_scopes_and_catchall_routes(self):
        # Exercises both previously quadratic paths: pre-merged closed host sets and skipping catch-all
        # routes when every guard host is closed.
        plan = Plan(platform="generic")
        for i in range(1500):
            host = f"s{i}.example.test"
            plan.host_scopes.append(HostScope(ref=f"scope-{i}", hosts=[host]))
            plan.routes.append(
                RouteSpec(ref=f"r-{i}", name=f"r-{i}", hosts=[host], kind="prefix",
                          path="/api/", prefix_semantics="string", protocols=frozenset({"http"}),
                          backend=BackendRef("http", "echo-a", 8080))
            )
        for j in range(1000):
            plan.routes.append(
                RouteSpec(ref=f"ca-{j}", name=f"ca-{j}", hosts=[], kind="regex",
                          path=f"(?:^/unused-{j}/.*)", protocols=frozenset({"http"}),
                          backend=BackendRef("http", "echo-c", 8080))
            )
        rep = Report("generic", "perf-closed")
        start = time.monotonic()
        emit(plan, EmitOptions(), rep)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 5.0)
        self.assertNotIn("trailing-slash-bare-path", codes(rep, "error"))
        infos = [c for c in rep.caveats if c.severity == "info" and c.code == "trailing-slash-prefix"]
        self.assertEqual(len(infos), 1500)

    def test_nginx_bare_prefix_and_caret_locations_disable_auto_redirect(self):
        for loc in ("location /api", "location ^~ /api"):
            with self.subTest(loc=loc):
                cfg = f"""
                server {{
                    listen 80;
                    {loc} {{ proxy_pass http://echo-c:8080; }}
                    location /api/ {{ proxy_pass http://echo-a:8080; }}
                }}
                """
                _, report, _ = migrate("nginx", cfg, fmt="nginx")
                self.assertNotIn("nginx-bare-path-redirect", codes(report))

    def test_nginx_regex_location_does_not_suppress_auto_redirect(self):
        cfg = """
        server {
            listen 80;
            location ^~ /api/ { proxy_pass http://echo-a:8080; }
            location ~ ^/other$ { proxy_pass http://echo-c:8080; }
        }
        """
        result, report, _ = migrate("nginx", cfg, fmt="nginx")
        assert_structurally_valid(self, result.config)
        bare = one_proxy(self, result.config, "=/api")
        term = plugin(self, result.config, bare, "request_termination")["config"]
        self.assertEqual(term["status_code"], 301)
        self.assertIn("nginx-bare-path-redirect", codes(report, "warning"))

    def test_wildcard_host_and_closed_scope_interaction(self):
        # Open-scope exact host under wildcard fallback -> error.
        plan_open = Plan(platform="generic")
        plan_open.routes = [
            RouteSpec(ref="api", name="api", hosts=["a.example.test"], kind="prefix", path="/api/",
                      prefix_semantics="string", protocols=frozenset({"http"}),
                      backend=BackendRef("http", "echo-a", 8080)),
            RouteSpec(ref="wc", name="wc", hosts=["*.example.test"], kind="prefix", path="/",
                      prefix_semantics="string", protocols=frozenset({"http"}),
                      backend=BackendRef("http", "echo-c", 8080)),
        ]
        rep_open = Report("generic", "wc-open")
        emit(plan_open, EmitOptions(), rep_open)
        self.assertIn("trailing-slash-bare-path", codes(rep_open, "error"))

        # Closed-scope exact host does not fall through to wildcard fallback -> info only.
        plan_closed = Plan(platform="generic")
        plan_closed.host_scopes.append(HostScope(ref="scope-a", hosts=["a.example.test"]))
        plan_closed.routes = [
            RouteSpec(ref="api", name="api", hosts=["a.example.test"], kind="prefix", path="/api/",
                      prefix_semantics="string", protocols=frozenset({"http"}),
                      backend=BackendRef("http", "echo-a", 8080)),
            RouteSpec(ref="wc", name="wc", hosts=["*.example.test"], kind="prefix", path="/",
                      prefix_semantics="string", protocols=frozenset({"http"}),
                      backend=BackendRef("http", "echo-c", 8080)),
        ]
        rep_closed = Report("generic", "wc-closed")
        emit(plan_closed, EmitOptions(), rep_closed)
        self.assertNotIn("trailing-slash-bare-path", codes(rep_closed, "error"))
        self.assertIn("trailing-slash-prefix", codes(rep_closed, "info"))


if __name__ == "__main__":
    unittest.main()
