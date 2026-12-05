"""The bare path of a trailing-slash prefix route (``/api`` for ``/api/``) keeps the source's answer (issue #15)."""
import textwrap
import unittest

from helpers import assert_structurally_valid, codes, migrate, one_proxy, proxies

from ferrum_migration.ferrum import EmitOptions, emit
from ferrum_migration.model import BackendRef, Plan, RouteSpec
from ferrum_migration.report import Report

HTTP = frozenset({"http"})


def kong(text):
    return migrate("kong", textwrap.dedent(text))


def nginx(text):
    return migrate("nginx", textwrap.dedent(text), fmt="nginx")


def spec(name, path, kind="prefix", hosts=None, **kwargs):
    route = RouteSpec(ref=f"test route {name}", name=name, hosts=list(hosts or []), kind=kind, path=path,
                      protocols=HTTP, backend=BackendRef("http", f"{name}.internal", 8080))
    for key, value in kwargs.items():
        setattr(route, key, value)
    return route


def emit_plan(platform, routes):
    report = Report(platform, "synthetic")
    result = emit(Plan(platform=platform, routes=routes), EmitOptions(), report)
    return result, report


def status(proxy):
    return proxy["labels"]["ferrum-migration/status"]


class BarePathTest(unittest.TestCase):
    def test_kong_fallback_that_served_the_bare_path_is_an_error_not_info(self):
        result, report, _ = kong("""
            _format_version: "3.0"
            services:
              - name: api
                url: http://echo-a:8080
                routes: [{name: api, paths: ["/api/"], strip_path: false}]
              - name: web
                url: http://echo-c:8080
                routes: [{name: web, paths: ["/"], strip_path: false}]
        """)
        assert_structurally_valid(self, result.config)
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertNotIn("trailing-slash-prefix", codes(report))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("kong route 'web'", caveat.message)
        # Still fail closed: the guard keeps /api off the /api/ route's backend.
        guard = one_proxy(self, result.config, "=/api")
        self.assertEqual(status(guard), "exact-guard")
        self.assertEqual(one_proxy(self, result.config, "/api")["backend_host"], "echo-a")

    def test_kong_without_a_fallback_keeps_the_informational_404_guard(self):
        result, report, _ = kong("""
            _format_version: "3.0"
            services:
              - name: api
                url: http://echo-a:8080
                routes: [{name: api, paths: ["/api/"], strip_path: false}]
              - name: other
                url: http://echo-c:8080
                routes: [{name: other, paths: ["/other/"], strip_path: false}]
        """)
        self.assertFalse(report.has_errors, [c.to_dict() for c in report.caveats if c.severity == "error"])
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        self.assertEqual(status(one_proxy(self, result.config, "=/api")), "exact-guard")

    def test_kong_fallback_on_other_hosts_does_not_count(self):
        result, report, _ = kong("""
            _format_version: "3.0"
            services:
              - name: api
                url: http://echo-a:8080
                routes: [{name: api, hosts: [a.example.test], methods: [GET], paths: ["/api/"], strip_path: false}]
              - name: web
                url: http://echo-c:8080
                routes:
                  - {name: other-host, hosts: [b.example.test], paths: ["/"], strip_path: false}
        """)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))

    def test_kong_fallback_with_other_methods_counts(self):
        # The guard answers every method, so a POST-only fallback that served POST /api is changed to 404 too.
        result, report, _ = kong("""
            _format_version: "3.0"
            services:
              - name: api
                url: http://echo-a:8080
                routes: [{name: api, hosts: [a.example.test], methods: [GET], paths: ["/api/"], strip_path: false}]
              - name: web
                url: http://echo-c:8080
                routes:
                  - {name: other-method, hosts: [a.example.test], methods: [POST], paths: ["/"], strip_path: false}
        """)
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertNotIn("trailing-slash-prefix", codes(report))
        self.assertTrue(report.has_errors)  # exit 4

    def test_nginx_proxy_location_redirects_the_bare_path(self):
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                server_name api.example.com;
                location /api/ { proxy_pass http://echo-a:8080; }
                location / { proxy_pass http://echo-c:8080; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertFalse(report.has_errors, [c.to_dict() for c in report.caveats if c.severity == "error"])
        self.assertIn("nginx-bare-path-redirect", codes(report, "warning"))
        self.assertNotIn("trailing-slash-prefix", codes(report))
        redirect = one_proxy(self, result.config, "=/api")
        self.assertEqual(status(redirect), "exact-redirect")
        termination = next(p for p in result.config["plugin_configs"]
                           if p["id"] in {ref["plugin_config_id"] for ref in redirect["plugins"]}
                           and p["plugin_name"] == "request_termination")
        self.assertEqual(termination["config"]["status_code"], 301)
        self.assertEqual(termination["config"]["headers"], {"location": "/api/"})

    def test_nginx_redirect_reports_query_and_body_size_differences(self):
        _, report, _ = nginx("""
            http {
              server {
                listen 8080;
                location /api/ { proxy_pass http://echo-a:8080; }
              }
            }
        """)
        caveat = next(c for c in report.caveats if c.code == "nginx-bare-path-redirect")
        self.assertIn("client_max_body_size", caveat.message)
        self.assertIn("413", caveat.message)
        self.assertIn("absolute_redirect off", caveat.message)
        self.assertIn("grpc-status 13", caveat.message)

    def test_nginx_shared_location_node_redirects_from_the_exact_sibling(self):
        # `location = /api/` and `location /api/` share one location tree node; it redirects /api when either passes
        # requests on, so the bare path gets the 301 even though the prefix location only returns 410.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                server_name api.example.com;
                location = /api/ { proxy_pass http://echo-a:8080; }
                location /api/ { return 410; }
                location / { proxy_pass http://echo-c:8080; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("nginx-bare-path-redirect", codes(report, "warning"))
        self.assertEqual(status(one_proxy(self, result.config, "=/api")), "exact-redirect")
        # An exact `location = /api/` alone also redirects /api, which Ferrum's exact /api/ never matches.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                server_name api.example.com;
                location = /api/ { proxy_pass http://echo-a:8080; }
                location / { proxy_pass http://echo-c:8080; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertEqual(status(one_proxy(self, result.config, "=/api")), "exact-redirect")

    def test_nginx_explicit_exact_bare_location_keeps_precedence(self):
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                server_name api.example.com;
                location = /api { return 204; }
                location = /api/ { proxy_pass http://echo-a:8080; }
                location /api/ { proxy_pass http://echo-a:8080; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        self.assertFalse(report.has_errors, [c.to_dict() for c in report.caveats if c.severity == "error"])
        bare = one_proxy(self, result.config, "=/api")
        self.assertNotIn(status(bare), ("exact-redirect", "exact-guard"))

    def test_nginx_proxy_location_with_return_or_deny_still_redirects(self):
        # auto_redirect comes from proxy_pass in the location; NGINX answers the bare path 301 in the find-config
        # phase, before `return` (rewrite phase) or `deny` (access phase) runs.
        for label, directive in (("return", "return 410;"), ("deny", "deny all;")):
            with self.subTest(label):
                result, report, _ = nginx(f"""
                    http {{
                      server {{
                        listen 8080;
                        server_name api.example.com;
                        location /api/ {{ {directive} proxy_pass http://echo-a:8080; }}
                        location / {{ proxy_pass http://echo-c:8080; }}
                      }}
                    }}
                """)
                assert_structurally_valid(self, result.config)
                self.assertIn("nginx-bare-path-redirect", codes(report, "warning"))
                self.assertNotIn("trailing-slash-bare-path", codes(report))
                self.assertEqual(status(one_proxy(self, result.config, "=/api")), "exact-redirect")

    def test_nginx_routes_of_another_server_do_not_count(self):
        # NGINX selects the server block by Host first: the default server's `location /` never answered
        # requests for the named server's host.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080 default_server;
                location / { return 200 ok; }
              }
              server {
                listen 8080;
                server_name named.example.test;
                location /gone/ { return 410; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        self.assertEqual(status(one_proxy(self, result.config, "=/gone", "named.example.test")), "exact-guard")

    def test_nginx_return_location_is_not_redirected(self):
        # auto_redirect is set only for locations that pass requests on (proxy_pass and similar), not for `return`.
        _, report, _ = nginx("""
            http {
              server {
                listen 8080;
                server_name api.example.com;
                location /gone/ { return 410; }
                location / { proxy_pass http://echo-c:8080; }
              }
            }
        """)
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))

    def test_generic_sources_check_every_route_that_could_match(self):
        cases = {
            "segment prefix /": (spec("all", "/", prefix_semantics="segment"), True),
            "string prefix /a": (spec("a", "/a"), True),
            "string prefix /apx": (spec("apx", "/apx"), False),
            "segment prefix /ap": (spec("ap", "/ap", prefix_semantics="segment"), False),
            "regex ^/ap.*": (spec("rx", "^/ap.*", kind="regex"), True),
            "regex ^/ap (anchored, cannot match /api)": (spec("rx", "^/ap", kind="regex"), False),
            "regex /api/[0-9]+": (spec("rx", "/api/[0-9]+", kind="regex"), False),
            "regex /a(pi|x)": (spec("rx", "/a(pi|x)", kind="regex"), True),
            "regex ^/x": (spec("rx", "^/x", kind="regex"), False),
            "404 fallback": (spec("nf", "/", termination={"status_code": 404, "headers": {}, "body": ""}), False),
            "other host": (spec("oh", "/", hosts=["other.example.test"]), False),
        }
        for label, case in cases.items():
            other, served = case
            with self.subTest(label):
                api = spec("api", "/api", hosts=["a.example.test"], trailing_slash=True)
                result, report = emit_plan("envoy", [api, other])
                assert_structurally_valid(self, result.config)
                if served:
                    self.assertIn("trailing-slash-bare-path", codes(report, "error"))
                else:
                    self.assertNotIn("trailing-slash-bare-path", codes(report))
                    self.assertIn("trailing-slash-prefix", codes(report, "info"))
                guards = [p for p in proxies(result.config, "=/api", "a.example.test") if status(p) == "exact-guard"]
                self.assertEqual(len(guards), 1)

    def test_first_match_404_that_certainly_wins_ends_the_lookup(self):
        def vhost_routes(*routes):
            for route in routes:
                route.source_vhost = "vh"
            return list(routes)

        not_found = {"status_code": 404, "headers": {}, "body": ""}
        api = spec("api", "/api/", trailing_slash=True)
        api.path = "/api"
        # Envoy order: /api/ -> backend, /a -> 404, / -> 200. Envoy answers /api with the /a route's 404.
        _, report = emit_plan("envoy", vhost_routes(api, spec("a", "/a", termination=not_found), spec("root", "/")))
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        # The same 404 route with a method condition does not certainly win: the later route may have answered.
        api = spec("api", "/api", trailing_slash=True)
        _, report = emit_plan("envoy", vhost_routes(api, spec("a", "/a", termination=not_found, methods=["GET"]),
                                                    spec("root", "/")))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("may not have answered", caveat.message)
        # A non-404 route that certainly matches first is named definitively.
        api = spec("api", "/api", trailing_slash=True)
        _, report = emit_plan("envoy", vhost_routes(api, spec("root", "/")))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("did not answer it with 404", caveat.message)
        self.assertIn("test route root, the first route matching it", caveat.message)
        # Routes of another Envoy virtual host never answered this one's requests.
        api = spec("api", "/api", trailing_slash=True)
        other = spec("root", "/")
        other.source_vhost = "other"
        _, report = emit_plan("envoy", vhost_routes(api) + [other])
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_envoy_regex_that_cannot_match_the_bare_path_does_not_count(self):
        api = spec("new", "/products/new", trailing_slash=True)
        numbered = spec("num", "/products/[0-9]+", kind="regex")
        for route in (api, numbered):
            route.source_vhost = "vh"
        _, report = emit_plan("envoy", [api, numbered])
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))

    def test_many_virtual_hosts_with_fallbacks_are_indexed_per_virtual_host(self):
        import time
        not_found = {"status_code": 404, "headers": {}, "body": ""}
        routes = []
        for i in range(8000):
            api = spec(f"a{i}", f"/svc{i}", hosts=[f"h{i}.example.test"], trailing_slash=True)
            root = spec(f"r{i}", "/", hosts=[f"h{i}.example.test"], termination=not_found)
            api.source_vhost = root.source_vhost = f"vh{i}"
            routes += [api, root]
        started = time.monotonic()
        _, report = emit_plan("envoy", routes)
        self.assertLess(time.monotonic() - started, 5)  # 0.6 s; scanning every virtual host's fallback took 7.5 s
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_many_disjoint_trailing_slash_routes_are_indexed(self):
        import time
        routes = [spec(f"r{i}", f"/svc{i}", trailing_slash=True) for i in range(8000)]
        started = time.monotonic()
        _, report = emit_plan("kong", routes)
        self.assertLess(time.monotonic() - started, 5)  # 0.4 s; one plan scan per guard took 34 s
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_skipped_routes_do_not_count(self):
        api = spec("api", "/api", trailing_slash=True)
        skipped = spec("old", "/", skip=True, skip_reason="test")
        _, report = emit_plan("envoy", [api, skipped])
        self.assertNotIn("trailing-slash-bare-path", codes(report))


if __name__ == "__main__":
    unittest.main()
