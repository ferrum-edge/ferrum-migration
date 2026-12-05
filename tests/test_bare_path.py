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

    def test_kong_fallback_on_other_hosts_or_methods_does_not_count(self):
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
                  - {name: other-method, hosts: [a.example.test], methods: [POST], paths: ["/"], strip_path: false}
        """)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))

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
            "regex ^/ap": (spec("rx", "^/ap", kind="regex"), True),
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

    def test_skipped_routes_do_not_count(self):
        api = spec("api", "/api", trailing_slash=True)
        skipped = spec("old", "/", skip=True, skip_reason="test")
        _, report = emit_plan("envoy", [api, skipped])
        self.assertNotIn("trailing-slash-bare-path", codes(report))


if __name__ == "__main__":
    unittest.main()
