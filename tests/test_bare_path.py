"""The bare path of a trailing-slash prefix route (``/api`` for ``/api/``) keeps the source's answer (issue #15)."""
import json
import textwrap
import unittest

import yaml

from helpers import assert_structurally_valid, codes, migrate, one_proxy, plugins_of, proxies

from ferrum_migration.errors import InputError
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
    #: How the bare-path warning starts Envoy's 403 for an upgrade request to a route it selects.
    UPGRADE_EXCEPTION = "an upgrade request (an Upgrade header, such as a WebSocket handshake) that "

    def bare_404_exceptions(self, report):
        """The exceptions of each trailing-slash-bare-path-404 warning other than Envoy's 403 for an upgrade request
        to a route it selects."""
        found = []
        for caveat in report.caveats:
            if caveat.code == "trailing-slash-bare-path-404":
                text = caveat.message.split(", except: ", 1)[1].split(". Ferrum matches ", 1)[0]
                found += [part for part in text.split("; and ") if not part.startswith(self.UPGRADE_EXCEPTION)]
        return found

    def assert_upgrade_only_404(self, report):
        """The source answered the bare path with a route's 404, except an upgrade request: one warning, no info."""
        self.assertNotIn("trailing-slash-prefix", codes(report))
        caveats = [c for c in report.caveats if c.code == "trailing-slash-bare-path-404"]
        self.assertTrue(caveats)
        self.assertTrue(all(self.UPGRADE_EXCEPTION in c.message and c.severity == "warning" for c in caveats))
        self.assertEqual(self.bare_404_exceptions(report), [])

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

    def test_kong_fallback_with_unrepresentable_hosts_counts(self):
        # Kong 3.10 answered GET /api with Host example.com from the example.* fallback (418): a source host the
        # conversion cannot represent may overlap the guard's hosts, so the 404 is not certain.
        result, report, _ = kong("""
            _format_version: "3.0"
            services:
              - name: api
                url: http://echo-a:8080
                routes: [{name: api, hosts: [example.com], paths: ["/api/"], strip_path: false}]
              - name: web
                url: http://echo-c:8080
                routes:
                  - name: fallback
                    hosts: ["example.*"]
                    paths: ["/"]
                    plugins: [{name: request-termination, config: {status_code: 418, message: fallback}}]
        """)
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertEqual(caveat.severity, "error")
        self.assertIn("fallback", caveat.message)
        self.assertNotIn("trailing-slash-prefix", codes(report))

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
        # NGINX 1.31.10 answers a gRPC-Web POST /api with 301; Edge v1.0.1 with HTTP 200 and grpc-status 13 in a
        # gRPC-Web trailer frame (Location kept).
        self.assertIn("gRPC-Web request", caveat.message)
        self.assertIn("grpc-status 13 in a gRPC-Web trailer frame", caveat.message)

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
        # The other direction with a refused prefix sibling: NGINX 1.31 redirects /api (the node passes requests on
        # through the prefix location) before limit_except runs, to the live exact location's 410.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                server_name api.example.com;
                location = /api/ { return 410; }
                location /api/ { proxy_pass http://echo-a:8080; limit_except GET { deny all; } }
                location / { proxy_pass http://echo-c:8080; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertIn("nginx-bare-path-redirect", codes(report, "warning"))
        self.assertEqual(status(one_proxy(self, result.config, "=/api")), "exact-redirect")
        self.assertEqual(status(one_proxy(self, result.config, "=/api/")), "terminated")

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
        self.assertIn("nginx-bare-path-404", codes(report, "warning"))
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
                elif label == "404 fallback":
                    # The route Envoy selects answers 404, except an upgrade request (403).
                    self.assertNotIn("trailing-slash-bare-path", codes(report))
                    self.assert_upgrade_only_404(report)
                else:
                    # A routing miss: Envoy's 404 for no route, for an upgrade request too.
                    self.assertNotIn("trailing-slash-bare-path", codes(report))
                    self.assertIn("trailing-slash-prefix", codes(report, "info"))
                guards = [p for p in proxies(result.config, "=/api", "a.example.test") if status(p) == "exact-guard"]
                self.assertEqual(len(guards), 1)

    def test_first_match_404_that_certainly_wins_ends_the_lookup(self):
        def vhost_routes(*routes):
            for route in routes:
                route.source_vhost = route.source_order_scope = "vh"
            return list(routes)

        not_found = {"status_code": 404, "headers": {}, "body": ""}
        api = spec("api", "/api/", trailing_slash=True)
        api.path = "/api"
        # Envoy order: /api/ -> backend, /a -> 404, / -> 200. Envoy answers /api with the /a route's 404.
        _, report = emit_plan("envoy", vhost_routes(api, spec("a", "/a", termination=not_found), spec("root", "/")))
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assert_upgrade_only_404(report)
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
        self.assertIn("test route root, the route the source selects for it", caveat.message)
        # Routes of another Envoy virtual host never answered this one's requests.
        api = spec("api", "/api", trailing_slash=True)
        other = spec("root", "/")
        other.source_vhost = other.source_order_scope = "other"
        _, report = emit_plan("envoy", vhost_routes(api) + [other])
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_envoy_regex_that_cannot_match_the_bare_path_does_not_count(self):
        api = spec("new", "/products/new", trailing_slash=True)
        numbered = spec("num", "/products/[0-9]+", kind="regex")
        for route in (api, numbered):
            route.source_vhost = route.source_order_scope = "vh"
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
            api.source_vhost = root.source_vhost = api.source_order_scope = root.source_order_scope = f"vh{i}"
            routes += [api, root]
        started = time.monotonic()
        _, report = emit_plan("envoy", routes)
        self.assertLess(time.monotonic() - started, 5)  # 0.6 s; scanning every virtual host's fallback took 7.5 s
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_regex_evaluation_stays_conservative_where_engines_may_differ(self):
        # Python folds U+0130 together with 'i' under IGNORECASE; RE2 does not, so Envoy's (?i)/ap[^\u0130] matches
        # /api. Non-ASCII patterns are never evaluated: the regex may have answered the bare path.
        api = spec("api", "/api", trailing_slash=True)
        rx = spec("rx", "(?i)/ap[^\u0130]", kind="regex")
        for route in (api, rx):
            route.source_vhost = route.source_order_scope = "vh"
        _, report = emit_plan("envoy", [api, rx])
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))

    def test_regex_evaluation_work_is_bounded(self):
        import time
        from ferrum_migration.ferrum import _regex_certainly_misses
        started = time.monotonic()
        self.assertTrue(_regex_certainly_misses("/" + "a?" * 200 + "a{0,200}" + ".*" * 50 + "z", "/" + "a" * 1000))
        self.assertTrue(_regex_certainly_misses("(/a?){1,30}", "/x") is False)  # groups: unknown, never evaluated
        self.assertLess(time.monotonic() - started, 5)

    def test_nginx_location_named_like_the_bare_path_is_selected_not_redirected(self):
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                server_name api.example.com;
                location /api { return 204; }
                location = /api/ { proxy_pass http://echo-a:8080; }
                location / { proxy_pass http://echo-c:8080; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        self.assertNotIn("nginx-bare-path-redirect-lost", codes(report))
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertEqual(proxies(result.config, "=/api"), [])
        self.assertEqual(status(one_proxy(self, result.config, "/api")), "terminated")  # its return 204

    def test_nginx_redirect_blocked_by_another_servers_exact_route_is_reported(self):
        for default_slash in (True, False):
            with self.subTest(default_server_has_the_slash_location=default_slash):
                slash = "location = /docs/ { proxy_pass http://echo-a:8080; }"
                bare = "location = /docs { return 204; }"
                result, report, _ = nginx(f"""
                    http {{
                      server {{
                        listen 8080 default_server;
                        {slash if default_slash else bare}
                      }}
                      server {{
                        listen 8080;
                        server_name named.example.test;
                        {bare if default_slash else slash}
                      }}
                    }}
                """)
                assert_structurally_valid(self, result.config)
                self.assertIn("nginx-bare-path-redirect-lost", codes(report, "error"))
                # Both explicit locations stay.
                self.assertEqual([status(p) for p in proxies(result.config, "=/docs/")], ["migrated"])
                self.assertEqual([status(p) for p in proxies(result.config, "=/docs")], ["terminated"])
        # An internal exact location answers its bare path with 404 (NGINX 1.31), not a redirect: the conflict is
        # reported as a lost 404.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080 default_server;
                location = /docs { return 204; }
              }
              server {
                listen 8080;
                server_name named.example.test;
                location = /docs/ { internal; proxy_pass http://echo-a:8080; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertNotIn("nginx-bare-path-redirect-lost", codes(report))
        message = next(c.message for c in report.caveats if c.code == "trailing-slash-guard-conflict")
        self.assertIn("404", message)
        # A migrated prefix location /docs/ that passes requests on: NGINX redirects /docs with 301 (NGINX 1.31,
        # in either server's role), so the conflict that refuses the prefix reports the lost 301, not a 404.
        for default_prefix in (True, False):
            with self.subTest(default_server_has_the_prefix=default_prefix):
                prefix = "location /docs/ { proxy_pass http://echo-a:8080; }"
                bare = "location = /docs { return 204; }"
                result, report, _ = nginx(f"""
                    http {{
                      server {{
                        listen 8080 default_server;
                        {prefix if default_prefix else bare}
                      }}
                      server {{
                        listen 8080;
                        server_name named.example.test;
                        {bare if default_prefix else prefix}
                      }}
                    }}
                """)
                assert_structurally_valid(self, result.config)
                message = next(c.message for c in report.caveats if c.code == "trailing-slash-guard-conflict")
                self.assertIn("301 redirect", message)
                self.assertNotIn("404", message)
                self.assertIn("NGINX's 301 redirect of /docs to /docs/", message)
                self.assertEqual([status(p) for p in proxies(result.config, "/docs")], ["refused"])
                self.assertEqual([status(p) for p in proxies(result.config, "=/docs")], ["terminated"])
        # Control: a prefix location that does not pass requests on (return 410) gets no redirect from NGINX, so
        # the lost guard is the 404.
        result, report, _ = nginx("""
            http {
              server { listen 8080 default_server; location /docs/ { return 410; } }
              server { listen 8080; server_name named.example.test; location = /docs { return 204; } }
            }
        """)
        message = next(c.message for c in report.caveats if c.code == "trailing-slash-guard-conflict")
        self.assertIn("catch-all 404 guard", message)
        # NGINX 1.31.10: an unread include in the node's `location = /docs/` (holding `internal`) makes NGINX answer
        # /docs with 404, and an error_page for 301 on the prefix location (`=418 /replacement`) replaces the 301 with
        # 418. Neither conflict claims a lost 301: the unread include makes the answer unknown, and the error_page
        # one names the error_page's response.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080 default_server;
                location /docs/ { proxy_pass http://echo-a:8080; }
                location = /docs/ { include /etc/nginx/review-local.inc; proxy_pass http://echo-a:8080; }
              }
              server { listen 8080; server_name named.example.test; location = /docs { return 204; } }
            }
        """)
        conflicts = [c.message for c in report.caveats
                     if c.code in ("trailing-slash-guard-conflict", "nginx-bare-path-redirect-lost")]
        self.assertTrue(conflicts)
        self.assertNotIn("nginx-bare-path-redirect-lost", codes(report))
        for message in conflicts:
            self.assertIn("unknown", message)
            self.assertNotIn("301 redirect of", message)
        result, report, _ = nginx("""
            http {
              server {
                listen 8080 default_server;
                location /docs/ { error_page 301 =418 /replacement; proxy_pass http://echo-a:8080; }
              }
              server { listen 8080; server_name named.example.test; location = /docs { return 204; } }
            }
        """)
        message = next(c.message for c in report.caveats if c.code == "trailing-slash-guard-conflict")
        self.assertIn("error_page for 301", message)
        self.assertNotIn("301 redirect of", message)
        self.assertEqual([status(p) for p in proxies(result.config, "/docs")], ["refused"])
        # NGINX 1.31.10, another server's `location = /docs { return 204; }` occupying the slot: the default server
        # answers /docs with 418 when the node's exact sibling is internal with `error_page 404 =418 /replacement`,
        # and when a server-level rewrite sends /docs to /replacement before location selection. The conflicts do
        # not claim a lost 404 or 301: they name the error_page, or call the answer unknown.
        replacement = "location = /replacement { return 418; }"
        for name, server in (
                ("internal error_page", "location /docs/ { proxy_pass http://echo-a:8080; } "
                                        "location = /docs/ { internal; error_page 404 =418 /replacement; "
                                        "proxy_pass http://echo-a:8080; } " + replacement),
                ("server rewrite, prefix", "rewrite ^/docs$ /replacement last; "
                                           "location /docs/ { proxy_pass http://echo-a:8080; } " + replacement),
                ("server rewrite, exact", "rewrite ^/docs$ /replacement last; "
                                          "location = /docs/ { proxy_pass http://echo-a:8080; } " + replacement)):
            with self.subTest(conflict=name):
                result, report, _ = nginx(f"""
                    http {{
                      server {{ listen 8080 default_server; {server} }}
                      server {{ listen 8080; server_name named.example.test; location = /docs {{ return 204; }} }}
                    }}
                """)
                conflicts = [c.message for c in report.caveats
                             if c.code in ("trailing-slash-guard-conflict", "nginx-bare-path-redirect-lost")]
                self.assertTrue(conflicts)
                self.assertNotIn("nginx-bare-path-redirect-lost", codes(report))
                for message in conflicts:
                    self.assertNotIn("404 guard", message)
                    self.assertNotIn("with 404 (", message)
                    self.assertNotIn("301 redirect of", message)
                    self.assertIn("error_page for 404" if name == "internal error_page" else "unknown", message)
        # NGINX 1.31.10: `client_max_body_size 1` with `error_page 413 =418 /replacement` on the redirecting location
        # (prefix or exact) answers a two-byte POST to /docs with 418 and a one-byte one with 301, checked before the
        # redirect. The conflicts name that error_page beside the 301; with `client_max_body_size 0` (no check) the
        # plain 301 is the answer.
        for shape in ("location /docs/", "location = /docs/"):
            for limit in ("1", "0"):
                with self.subTest(location=shape, client_max_body_size=limit):
                    result, report, _ = nginx(f"""
                        http {{
                          server {{
                            listen 8080 default_server;
                            {shape} {{ client_max_body_size {limit}; error_page 413 =418 /replacement;
                                       proxy_pass http://echo-a:8080; }}
                            location = /replacement {{ return 418; }}
                          }}
                          server {{ listen 8080; server_name named.example.test; location = /docs {{ return 204; }} }}
                        }}
                    """)
                    conflicts = [c.message for c in report.caveats
                                 if c.code in ("trailing-slash-guard-conflict", "nginx-bare-path-redirect-lost")]
                    self.assertTrue(conflicts)
                    for message in conflicts:
                        if limit == "1":
                            self.assertIn("error_page for 413", message)
                            self.assertIn("client_max_body_size (1, checked before the redirect)", message)
                            self.assertNotIn("301 redirect of", message)
                        else:
                            self.assertNotIn("error_page for 413", message)
                            self.assertIn("301 redirect", message)

    def test_nginx_longest_prefix_404_is_the_sources_answer(self):
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                server_name api.example.com;
                location /section/api/ { return 410; }
                location = /section { return 404; }
                location /section/ { return 404; }
                location / { proxy_pass http://echo-c:8080; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("nginx-bare-path-404", codes(report, "warning"))
        # A regex location that may match first (no ^~ on the longest prefix) leaves the answer unproven.
        gone = {"status_code": 410, "headers": {}, "body": ""}
        not_found = {"status_code": 404, "headers": {}, "body": ""}
        for caret, expected_error in ((False, True), (True, False)):
            with self.subTest(caret=caret):
                api = spec("api", "/section/api", trailing_slash=True, termination=gone)
                section = spec("section", "/section", trailing_slash=True, termination=not_found)
                section.caret = caret
                rx = spec("rx", "/sect.*", kind="regex")
                for route in (api, section, rx):
                    route.source_vhost = "server-1"
                _, report = emit_plan("nginx", [api, section, rx])
                messages = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path"]
                self.assertEqual(any("bare path /section/api " in m for m in messages), expected_error, messages)

    def test_istio_first_match_404_in_one_virtual_service_is_the_sources_answer(self):
        def istio(extra_vs=""):
            return migrate("istio", textwrap.dedent("""
                apiVersion: networking.istio.io/v1
                kind: Gateway
                metadata: {name: gw, namespace: default}
                spec:
                  servers:
                    - port: {number: 80, name: http, protocol: HTTP}
                      hosts: [a.example.test]
                ---
                apiVersion: networking.istio.io/v1
                kind: VirtualService
                metadata: {name: app, namespace: default}
                spec:
                  hosts: [a.example.test]
                  gateways: [gw]
                  http:
                    - match: [{uri: {prefix: /section/api/}}]
                      directResponse: {status: 410, body: {string: gone}}
                    - match: [{uri: {exact: /section}}]
                      directResponse: {status: 404, body: {string: none}}
                    - match: [{uri: {prefix: /section/}}]
                      directResponse: {status: 404, body: {string: none}}
                    - route: [{destination: {host: web.default.svc.cluster.local, port: {number: 8080}}}]
            """) + extra_vs)

        result, report, _ = istio()
        assert_structurally_valid(self, result.config)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        # A second VirtualService for the same host is merged in an order the input does not fix.
        _, report, _ = istio(textwrap.dedent("""
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: other, namespace: default}
            spec:
              hosts: [a.example.test]
              gateways: [gw]
              http:
                - match: [{uri: {prefix: /sect}}]
                  route: [{destination: {host: web.default.svc.cluster.local, port: {number: 8080}}}]
        """))
        messages = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path"]
        self.assertTrue(any("bare path /section/api " in m for m in messages), messages)

    def test_envoy_upgrade_to_a_selected_404_route_is_reported(self):
        # Envoy 1.39.1, catch-all virtual host with normalize_path, a `/api/` prefix answering 410 and a `^/api$`
        # regex answering 404 "Retired endpoint": a plain GET /api gets that 404, and a WebSocket upgrade to /api
        # gets 403 from the connection manager once the route is selected (no upgrade_configs). The guard answers the
        # copied 404 to both, so the report states the difference (a warning: --strict exits 4).
        api = {"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}}
        retired = {"name": "retired", "match": {"safe_regex": {"regex": "^/api$"}},
                   "direct_response": {"status": 404, "body": {"inline_string": "Retired endpoint"}}}
        result, report = self.envoy_with([api, retired], hcm_fields={"normalize_path": True})[:2]
        self.assert_upgrade_only_404(report)
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("that envoy route 'retired' in ", caveat.message)
        self.assertIn("gets 403 from Envoy's HTTP connection manager", caveat.message)
        self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
        # Control: a routing miss (no route matches /api) gets the router's 404 for an upgrade request too.
        result, report = self.envoy_with([api], hcm_fields={"normalize_path": True})[:2]
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        self.assertNotIn("trailing-slash-bare-path-404", codes(report))
        self.assertFalse(any(self.UPGRADE_EXCEPTION in c.message for c in report.caveats))
        # Control: a later route that matches /api and answers otherwise stays an error.
        teapot = {"name": "teapot", "match": {"prefix": "/"}, "direct_response": {"status": 418}}
        report = self.envoy_with([api, teapot], hcm_fields={"normalize_path": True})[1]
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        # Istio runs the same connection manager: a selected directResponse 404 is reported the same way (one ordered
        # list: /api/ -> 410, /a -> 404, / -> backend).
        not_found = {"status_code": 404, "headers": {}, "body": ""}
        routes = [spec("api", "/api", trailing_slash=True), spec("a", "/a", termination=not_found), spec("root", "/")]
        for item in routes:
            item.source_vhost = item.source_order_scope = "vh"
        report = emit_plan("istio", routes)[1]
        self.assert_upgrade_only_404(report)

    def test_envoy_upgrade_to_a_404_route_a_spelling_selects_is_reported(self):
        # Envoy 1.39.1 without normalize_path: a `/api/` prefix answering 410 and a `^/ap[^i]69$` regex answering a
        # bodyless 404. A plain GET gets 404 on /api (no route) and on /ap%69 (the regex), but a WebSocket upgrade to
        # /ap%69 selects the regex route and gets 403 from the connection manager, while one to /api gets the
        # router's 404. Edge v1.0.1 answers both with the guard's 404, so the report states the difference (a
        # warning: --strict exits 4).
        api = {"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}}
        spelled = {"name": "spelled", "match": {"safe_regex": {"regex": "^/ap[^i]69$"}},
                   "direct_response": {"status": 404}}
        result, report = self.envoy_with([api, spelled])[:2]
        self.assert_upgrade_only_404(report)
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("writes /api with percent-escapes", caveat.message)
        self.assertIn("can match envoy route 'spelled' in ", caveat.message)
        self.assertIn("and get 403 from Envoy's HTTP connection manager", caveat.message)
        self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
        # Control: a true routing miss (no route matches /api or a spelling of it) gets the router's 404 for an
        # upgrade request too: no warning.
        report = self.envoy_with([api])[1]
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        self.assertNotIn("trailing-slash-bare-path-404", codes(report))
        self.assertFalse(any(self.UPGRADE_EXCEPTION in c.message for c in report.caveats))
        # With normalize_path, Envoy decodes /ap%69 to /api before routing: no spelling reaches the regex.
        report = self.envoy_with([api, spelled], hcm_fields={"normalize_path": True})[1]
        self.assertNotIn("trailing-slash-bare-path-404", codes(report))
        self.assertFalse(any(self.UPGRADE_EXCEPTION in c.message for c in report.caveats))

    def test_istio_routes_after_a_certain_match_are_not_fetched(self):
        # One Gateway-bound VirtualService (Istio's routes are looked up by host): n `/api/item-N/` prefixes, a 404
        # regex that certainly matches every bare path, and n later 418 regexes. The candidates are read lazily in
        # source order, so those after the certain 404 are not fetched (5015373 fetched and sorted all of them per
        # guard: 10,100 entries at n=100, 160,400 at n=400, of which only the evaluated ones were charged).
        from unittest import mock
        import ferrum_migration.ferrum as ferrum_module

        def run(n):
            rules = [f"- match: [{{uri: {{prefix: /api/item-{i:05d}/}}}}]\n"
                     f"  directResponse: {{status: 410, body: {{string: gone}}}}" for i in range(n)]
            rules.append("- match: [{uri: {regex: '/api/item-[0-9]+'}}]\n"
                         "  directResponse: {status: 404, body: {string: retired}}")
            rules += [f"- match: [{{uri: {{regex: '/api/item-[a-z]+Q{i:05d}'}}}}]\n"
                      f"  directResponse: {{status: 418, body: {{string: tea}}}}" for i in range(n)]
            doc = textwrap.dedent("""\
                apiVersion: networking.istio.io/v1
                kind: Gateway
                metadata: {name: gw, namespace: default}
                spec:
                  selector: {istio: ingressgateway}
                  servers:
                    - port: {number: 80, name: http, protocol: HTTP}
                      hosts: [a.example.test]
                ---
                apiVersion: networking.istio.io/v1
                kind: VirtualService
                metadata: {name: app, namespace: default}
                spec:
                  hosts: [a.example.test]
                  gateways: [gw]
                  http:
                """) + textwrap.indent("\n".join(rules), "    ") + "\n"
            real_ordered, real_candidates = ferrum_module._BarePathIndex.ordered, ferrum_module._BarePathIndex.candidates
            read = [0]

            def ordered(index, bare):
                for entry in real_ordered(index, bare):
                    read[0] += 1
                    yield entry

            def candidates(index, bare, regex=True, before=None):
                found = real_candidates(index, bare, regex, before)
                read[0] += len(found)
                return found

            with mock.patch.object(ferrum_module._BarePathIndex, "ordered", ordered), \
                    mock.patch.object(ferrum_module._BarePathIndex, "candidates", candidates):
                result, report, _ = migrate("istio", doc)
            self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
            for i in (0, n - 1):
                self.assertIn("retired", json.dumps(self.guard_termination(result.config, f"=/api/item-{i:05d}")))
            return read[0]

        self.assertLess(run(100), 1000)
        self.assertLess(run(400), 4000)
        # A second VirtualService for the same host makes two ordered lists, merged in an order the input does not
        # fix: every candidate is then read, and each read counts toward the route-check bound, so the entries read
        # stay near the bound (past it, the guards report it).
        second = textwrap.dedent("""\
            ---
            apiVersion: networking.istio.io/v1
            kind: VirtualService
            metadata: {name: other, namespace: default}
            spec:
              hosts: [a.example.test]
              gateways: [gw]
              http:
                - match: [{uri: {prefix: /other/}}]
                  directResponse: {status: 410, body: {string: other}}
            """)
        with mock.patch.object(ferrum_module, "_MAX_ROUTE_CHECKS", 2000):
            real_ordered = ferrum_module._BarePathIndex.ordered
            read = [0]

            def ordered_mixed(index, bare):
                for entry in real_ordered(index, bare):
                    read[0] += 1
                    yield entry

            n = 400
            rules = [f"- match: [{{uri: {{prefix: /api/item-{i:05d}/}}}}]\n"
                     f"  directResponse: {{status: 410, body: {{string: gone}}}}" for i in range(n)]
            rules.append("- match: [{uri: {regex: '/api/item-[0-9]+'}}]\n"
                         "  directResponse: {status: 404, body: {string: retired}}")
            rules += [f"- match: [{{uri: {{regex: '/api/item-[a-z]+Q{i:05d}'}}}}]\n"
                      f"  directResponse: {{status: 418, body: {{string: tea}}}}" for i in range(n)]
            doc = textwrap.dedent("""\
                apiVersion: networking.istio.io/v1
                kind: Gateway
                metadata: {name: gw, namespace: default}
                spec:
                  selector: {istio: ingressgateway}
                  servers:
                    - port: {number: 80, name: http, protocol: HTTP}
                      hosts: [a.example.test]
                ---
                apiVersion: networking.istio.io/v1
                kind: VirtualService
                metadata: {name: app, namespace: default}
                spec:
                  hosts: [a.example.test]
                  gateways: [gw]
                  http:
                """) + textwrap.indent("\n".join(rules), "    ") + "\n" + second
            with mock.patch.object(ferrum_module._BarePathIndex, "ordered", ordered_mixed):
                _, report, _ = migrate("istio", doc)
        self.assertLess(read[0], 2000 + 4 * n)
        self.assertTrue(any("reached its bound of 2,000 route checks" in c.message for c in report.caveats))
        # With the two VirtualServices on 40 shared hosts, Istio's routes are indexed under each host, so a guard
        # reads every route once per host: each repeated read counts toward the bound too (fe6cc46 read 28,280
        # entries for 1,996 charged checks).
        n = 100
        aliases = ", ".join(f"h{i:03d}.example.test" for i in range(40))
        rules = [f"- match: [{{uri: {{prefix: /api/item-{i:05d}/}}}}]\n"
                 f"  directResponse: {{status: 410, body: {{string: gone}}}}" for i in range(n)]
        rules.append("- match: [{uri: {regex: '/api/item-[0-9]+'}}]\n"
                     "  directResponse: {status: 404, body: {string: retired}}")
        others = [f"- match: [{{uri: {{regex: '/api/item-[a-z]+Q{i:05d}'}}}}]\n"
                  f"  directResponse: {{status: 418, body: {{string: tea}}}}" for i in range(n)]

        def service(name, items):
            return textwrap.dedent(f"""\
                ---
                apiVersion: networking.istio.io/v1
                kind: VirtualService
                metadata: {{name: {name}, namespace: default}}
                spec:
                  hosts: [{aliases}]
                  gateways: [gw]
                  http:
                """) + textwrap.indent("\n".join(items), "    ") + "\n"

        doc = textwrap.dedent("""\
            apiVersion: networking.istio.io/v1
            kind: Gateway
            metadata: {name: gw, namespace: default}
            spec:
              selector: {istio: ingressgateway}
              servers:
                - port: {number: 80, name: http, protocol: HTTP}
                  hosts: ["*"]
            """) + service("app", rules) + service("other", others)
        with mock.patch.object(ferrum_module, "_MAX_ROUTE_CHECKS", 2000):
            read = [0]
            with mock.patch.object(ferrum_module._BarePathIndex, "ordered", ordered_mixed):
                _, report, _ = migrate("istio", doc)
        self.assertLess(read[0], 2000 + 4 * n)
        self.assertTrue(any("reached its bound of 2,000 route checks" in c.message for c in report.caveats))

    def test_istio_method_limited_exact_route_keeps_the_fallback_for_other_methods(self):
        # The exact /api rule matches GET only: Envoy sends POST /api on to the next rule that matches (the
        # unconditional fallback, 418), while Ferrum selects the exact route for every method and answers 405.
        teapot = "- directResponse: {status: 418, body: {string: teapot}}\n"

        def istio(exact_match, fallback=teapot):
            rules = textwrap.indent(textwrap.dedent(f"""
                - match: [{{uri: {{prefix: /api/}}}}]
                  directResponse: {{status: 410, body: {{string: gone}}}}
                - match: [{exact_match}]
                  directResponse: {{status: 404, body: {{string: none}}}}
            """) + (fallback or ""), "    ")
            return migrate("istio", textwrap.dedent("""
                apiVersion: networking.istio.io/v1
                kind: Gateway
                metadata: {name: gw, namespace: default}
                spec:
                  servers:
                    - port: {number: 80, name: http, protocol: HTTP}
                      hosts: [a.example.test]
                ---
                apiVersion: networking.istio.io/v1
                kind: VirtualService
                metadata: {name: app, namespace: default}
                spec:
                  hosts: [a.example.test]
                  gateways: [gw]
                  http:
            """) + rules)

        result, report, _ = istio("{uri: {exact: /api}, method: {exact: GET}}")
        assert_structurally_valid(self, result.config)
        errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error"]
        self.assertTrue(any("405" in c.message and "GET" in c.message for c in errors), errors)
        # A fallback that answers 404 itself is the source's answer for the other methods too (its body and headers
        # are lost behind Ferrum's 405), and so is a fallback for another method than the exact route's.
        get_only = "{uri: {exact: /api}, method: {exact: GET}}"
        for fallback in ("- directResponse: {status: 404, body: {string: custom fallback 404}}\n",
                         "- match: [{method: {exact: POST}}]\n  directResponse: {status: 418, body: {string: teapot}}\n"):
            with self.subTest(fallback=fallback):
                result, report, _ = istio(get_only, fallback)
                assert_structurally_valid(self, result.config)
                errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertTrue(any("405" in c.message for c in errors), errors)
        # Controls: an unconditional exact route answers every method in both; without a fallback the other methods
        # get 404 in the source (405 in Ferrum: only the status differs), and so they do when the only fallback
        # matches the exact route's own method (GET), which never reaches it.
        for exact_match, fallback in (("{uri: {exact: /api}}", teapot), (get_only, None),
                                      (get_only, "- match: [{method: {exact: GET}}]\n"
                                                 "  directResponse: {status: 418, body: {string: teapot}}\n")):
            with self.subTest(exact_match=exact_match, fallback=fallback):
                result, report, _ = istio(exact_match, fallback)
                assert_structurally_valid(self, result.config)
                self.assertFalse([c for c in report.caveats if c.code == "trailing-slash-bare-path"
                                  and c.severity == "error"])

    def test_method_limited_exact_route_is_checked_per_host(self):
        # Ferrum selects each host's own exact route: an unconditional exact /api on b.example.test does not keep the
        # GET-only exact /api on a.example.test from losing a.example.test's fallback for other methods.
        def traefik(b_rule):
            doc = {"http": {
                "routers": {
                    "api": {"rule": "(Host(`a.example.test`) || Host(`b.example.test`)) && PathPrefix(`/api/`)",
                            "service": "svc"},
                    "a-exact": {"rule": "Host(`a.example.test`) && Path(`/api`) && Method(`GET`)", "service": "svc"},
                    "a-fallback": {"rule": "Host(`a.example.test`) && PathPrefix(`/`)", "service": "svc",
                                   "priority": 1},
                    "b-exact": {"rule": b_rule, "service": "svc"},
                },
                "services": {"svc": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:8080"}]}}},
            }}
            return migrate("traefik", yaml.safe_dump(doc), traefik_controls_asserted=True)

        def bare_path_errors(report):
            return [c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error"]

        result, report, _ = traefik("Host(`b.example.test`) && Path(`/api`)")
        assert_structurally_valid(self, result.config)
        self.assertTrue(any("405" in c.message and "GET" in c.message for c in bare_path_errors(report)),
                        bare_path_errors(report))
        # Control: the same GET-only exact route on b.example.test, which has no fallback, adds nothing for b.
        result, report, _ = traefik("Host(`b.example.test`) && Path(`/api`) && Method(`GET`)")
        self.assertEqual(len(bare_path_errors(report)), 1, bare_path_errors(report))

        # Ferrum also selects an exact host's route before a wildcard's exact route, or the wildcard route's own
        # guard. Traefik answers POST /api on a.example.test from the wildcard exact route, or from the
        # wildcard fallback; Edge v1.0.1 answers 405 with Allow: GET from the GET-only exact route.
        def routers(**extra):
            doc = {"http": {"routers": {
                "a-exact": {"rule": "Host(`a.example.test`) && Path(`/api`) && Method(`GET`)", "service": "svc",
                            "priority": 40}, **extra},
                "services": {"svc": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:8080"}]}}}}}
            return migrate("traefik", yaml.safe_dump(doc), traefik_controls_asserted=True)

        wildcard_api = {"rule": "Host(`*.example.test`) && PathPrefix(`/api/`)", "service": "svc", "priority": 30}
        for name, extra in (
                ("wildcard exact route", {"api": wildcard_api, "wild-exact": {
                    "rule": "Host(`*.example.test`) && Path(`/api`)", "service": "svc", "priority": 20}}),
                ("wildcard fallback", {"api": wildcard_api, "wild-fallback": {
                    "rule": "Host(`*.example.test`) && PathPrefix(`/`)", "service": "svc", "priority": 1}})):
            with self.subTest(name):
                result, report, _ = routers(**extra)
                assert_structurally_valid(self, result.config)
                self.assertTrue(any("405" in c.message and "GET" in c.message for c in bare_path_errors(report)),
                                [c.message for c in report.caveats])
        # Control: the GET-only exact route on a host outside the wildcard is not checked for it.
        doc = {"http": {"routers": {
            "a-exact": {"rule": "Host(`a.other.test`) && Path(`/api`) && Method(`GET`)", "service": "svc",
                        "priority": 40},
            "api": wildcard_api,
            "wild-exact": {"rule": "Host(`*.example.test`) && Path(`/api`)", "service": "svc", "priority": 20}},
            "services": {"svc": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:8080"}]}}}}}
        result, report, _ = migrate("traefik", yaml.safe_dump(doc), traefik_controls_asserted=True)
        self.assertEqual(bare_path_errors(report), [])

    def test_many_disjoint_trailing_slash_routes_are_indexed(self):
        import time
        routes = [spec(f"r{i}", f"/svc{i}", trailing_slash=True) for i in range(8000)]
        started = time.monotonic()
        _, report = emit_plan("kong", routes)
        self.assertLess(time.monotonic() - started, 5)  # 0.4 s; one plan scan per guard took 34 s
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_nginx_error_page_for_the_redirect_is_an_error(self):
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                server_name api.example.com;
                location /api/ { error_page 301 = /replacement; proxy_pass http://echo-a:8080; }
                location = /replacement { return 204; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        # NGINX answers /api with the replacement's 204, not the 301 Ferrum sends.
        self.assertIn("nginx-bare-path-error-page", codes(report, "error"))
        self.assertEqual(status(one_proxy(self, result.config, "=/api")), "exact-redirect")
        # Status codes are compared by value (NGINX reads 0301 as 301).
        _, report, _ = nginx("""
            http {
              server {
                listen 8080;
                location /custom/ { error_page 0301 = /replacement; proxy_pass http://echo-a:8080; }
                location = /replacement { return 418; }
              }
            }
        """)
        self.assertIn("nginx-bare-path-error-page", codes(report, "error"))
        # Inherited from the server level when the location has none of its own.
        _, report, _ = nginx("""
            http {
              server {
                listen 8080;
                error_page 301 302 /moved.html;
                location /api/ { proxy_pass http://echo-a:8080; }
              }
            }
        """)
        self.assertIn("nginx-bare-path-error-page", codes(report, "error"))
        # A location's own error_page replaces the inherited ones (none for 301 here).
        _, report, _ = nginx("""
            http {
              server {
                listen 8080;
                error_page 301 /moved.html;
                location /api/ { error_page 502 /oops.html; proxy_pass http://echo-a:8080; }
              }
            }
        """)
        self.assertNotIn("nginx-bare-path-error-page", codes(report))
        self.assertFalse(report.has_errors, [c.to_dict() for c in report.caveats if c.severity == "error"])

    def test_nginx_error_page_that_changes_the_404_is_an_error(self):
        def run(server_level, root_location, extra=""):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    {server_level}
                    location /api/ {{ return 410; }}
                    {root_location}
                    location = /replacement {{ return 204; }}
                    {extra}
                  }}
                }}
            """)

        # The longest prefix location / answers 404, and its error_page answers with the replacement's 204.
        _, report, _ = run("", "location / { error_page 404 = /replacement; return 404; }")
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("error_page for 404", caveat.message)
        self.assertIn("may not have answered", caveat.message)
        # A local handler without '=' keeps 404 only while it succeeds: here it answers 418 (NGINX 1.31: 418).
        _, report, _ = run("", "location / { error_page 404 /teapot; return 404; }", "location = /teapot { return 418; }")
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        # Status codes are compared by value (NGINX reads 0404 as 404).
        _, report, _ = run("", "location / { error_page 0404 = /replacement; return 404; }")
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        # Inherited from the server level.
        _, report, _ = run("error_page 404 = /replacement;", "location / { return 404; }")
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        # No location matches /api: the server's error_page applies.
        _, report, _ = run("error_page 404 =200 /replacement;", "")
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("when no location matches", caveat.message)
        # A redirect target changes the status (302) too.
        _, report, _ = run("", "location / { error_page 404 https://example.com/; return 404; }")
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        # A 'return 404 "text"' is sent as it is: NGINX 1.31 answers it with the text despite the error_page.
        result, report, _ = run("error_page 404 = /replacement;", 'location / { return 404 "Retired"; }')
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("Retired", json.dumps(self.guard_termination(result.config)))
        # Error pages for other statuses leave the 404 alone.
        _, report, _ = run("error_page 500 502 /oops.html;", "location / { return 404; }")
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("nginx-bare-path-404", codes(report, "warning"))

    def test_nginx_redirect_sends_the_locations_static_add_headers(self):
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                server_name api.example.com;
                location /api/ {
                  add_header X-Route-Version 7 always;
                  add_header X-Cache-Hint static;
                  add_header X-Empty "";
                  add_header X-Served-By $hostname;
                  add_header Location /elsewhere;
                  proxy_pass http://echo-a:8080;
                }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        redirect = one_proxy(self, result.config, "=/api")
        termination = next(p for p in result.config["plugin_configs"]
                           if p["id"] in {ref["plugin_config_id"] for ref in redirect["plugins"]}
                           and p["plugin_name"] == "request_termination")
        # NGINX sends add_header with a 301 even without 'always'.
        self.assertEqual(termination["config"]["headers"],
                         {"location": "/api/", "x-route-version": "7", "x-cache-hint": "static"})
        caveat = next(c for c in report.caveats if c.code == "nginx-bare-path-redirect-headers")
        self.assertIn("X-Served-By (uses variables)", caveat.message)
        self.assertIn("Location (", caveat.message)
        # The server's add_header applies when the location has none; an exact sibling's configuration answers.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                add_header X-Server yes;
                location /api/ { proxy_pass http://echo-a:8080; }
                location = /api/ { add_header X-Exact yes; proxy_pass http://echo-a:8080; }
              }
            }
        """)
        redirect = one_proxy(self, result.config, "=/api")
        termination = next(p for p in result.config["plugin_configs"]
                           if p["id"] in {ref["plugin_config_id"] for ref in redirect["plugins"]}
                           and p["plugin_name"] == "request_termination")
        self.assertEqual(termination["config"]["headers"], {"location": "/api/", "x-exact": "yes"})
        self.assertNotIn("nginx-bare-path-redirect-headers", codes(report))

    def test_envoy_proven_regex_404_is_the_sources_answer(self):
        import copy

        import yaml
        from helpers import read_fixture
        doc = yaml.safe_load(read_fixture("envoy", "envoy.yaml"))
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        # The virtual host's domain names no port; with ports ignored in host matching and trailing dots removed,
        # every request for its host reaches it (see test_envoy_port_qualified_virtual_host_404_is_not_copied).
        hcm["route_config"]["ignore_port_in_host_matching"] = True
        hcm["strip_trailing_host_dot"] = True
        vhost = hcm["route_config"]["virtual_hosts"][0]
        vhost["routes"] = [
            {"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 201}},
            {"name": "exact-api", "match": {"safe_regex": {"regex": "^/api$"}}, "direct_response": {"status": 404}},
            {"name": "rest", "match": {"safe_regex": {"regex": "/.*"}}, "direct_response": {"status": 204}},
        ]
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        # Envoy 1.39 answers /api with the second route's 404: the regex certainly matches it and comes first.
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assert_upgrade_only_404(report)
        # Envoy already answers a native gRPC request's local 404 with HTTP 200 and grpc-status 12: no wire change.
        note = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404").message
        self.assertIn("from Envoy as from Ferrum", note)
        self.assertNotIn("instead of the 404", note)
        # Envoy 1.39 sends that bodyless 404 without a Content-Type; the guard (Edge v1.0.1) sends text/plain, which
        # the report says.
        warning = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-response")
        self.assertIn("without a Content-Type", warning.message)
        # Without the proven 404, the later regex answers it.
        later = copy.deepcopy(doc)
        hcm = later["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        del hcm["route_config"]["virtual_hosts"][0]["routes"][1]
        _, report, _ = migrate("envoy", yaml.safe_dump(later))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("the route the source selects for it", caveat.message)

    def test_envoy_routes_after_an_unconditional_404_never_answer(self):
        import yaml
        from helpers import read_fixture
        doc = yaml.safe_load(read_fixture("envoy", "envoy.yaml"))
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["route_config"]["ignore_port_in_host_matching"] = True  # every request for the host reaches it
        hcm["strip_trailing_host_dot"] = True
        vhost = hcm["route_config"]["virtual_hosts"][0]

        def run(second_status):
            vhost["routes"] = [
                {"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 201}},
                {"name": "grouped", "match": {"safe_regex": {"regex": "/ap(i|x)"}},
                 "direct_response": {"status": second_status}},
                {"name": "exact-api", "match": {"safe_regex": {"regex": "^/api$"}}, "direct_response": {"status": 404}},
                {"name": "rest", "match": {"safe_regex": {"regex": "/.*"}}, "direct_response": {"status": 204}},
            ]
            return migrate("envoy", yaml.safe_dump(doc))[1]

        # Envoy 1.39 answers /api with 404 whichever 404 regex matches first; /.* comes after a certain match for
        # /api, but not for a percent-encoded spelling of it such as /ap%69, which `^/api$` does not match and /.*
        # answers with 204 (Envoy matches the path as received), while the guard answers it 404: reported.
        report = run(404)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("is not matched by envoy route 'exact-api'", caveat.message)
        self.assertIn("can match envoy route 'rest'", caveat.message)
        self.assertIn("percent-escapes (such as '/%61pi')", caveat.message)
        # An earlier possible match with another status keeps the error.
        report = run(200)
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("may not have answered", caveat.message)
        # 404 routes with their own bodies, none proven to answer: Envoy 1.39 answers /api with the grouped regex's
        # body, which the guard cannot select, so the generic 404 is reported (not silently emitted).
        vhost["routes"] = [
            {"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 201}},
            {"name": "grouped", "match": {"safe_regex": {"regex": "^/ap(i|x)$"}},
             "direct_response": {"status": 404, "body": {"inline_string": "Grouped retirement"}}},
            {"name": "exact-api", "match": {"safe_regex": {"regex": "^/api$"}},
             "direct_response": {"status": 404, "body": {"inline_string": "Exact retirement"}}},
        ]
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertEqual(caveat.severity, "warning")
        self.assertIn("grouped", caveat.message)
        self.assertIn("own 404 response", caveat.message)
        # Body-less 404 routes where the grouped one also sends a response header (Envoy 1.39 sends it with the 404):
        # the same warning.
        vhost["routes"][1]["direct_response"] = {"status": 404}
        vhost["routes"][1]["response_headers_to_add"] = [{"header": {"key": "x-route-version", "value": "7"}}]
        vhost["routes"][2]["direct_response"] = {"status": 404}
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("grouped", caveat.message)
        # Control: without that header the body-less 404s are the source's 404 (no warning).
        del vhost["routes"][1]["response_headers_to_add"]
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(self.bare_404_exceptions(report), [])
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_regex_verdict_is_three_way(self):
        from ferrum_migration.ferrum import _regex_certainly_matches, _regex_certainly_misses
        self.assertTrue(_regex_certainly_matches("^/api$", "/api"))
        self.assertTrue(_regex_certainly_matches("/.*", "/api"))
        self.assertTrue(_regex_certainly_misses("^/api$", "/apix"))
        # Unknown (groups) is neither a proven match nor a proven miss.
        self.assertFalse(_regex_certainly_matches("(/api)", "/api"))
        self.assertFalse(_regex_certainly_misses("(/api)", "/api"))

    def test_regex_verdict_agrees_with_a_backtracking_engine(self):
        # The evaluator holds each run of optional or repeated elements by its first state and reads stretches of
        # identical elements at once (so `[a-z]{0,999}` costs one test per character): on random patterns of the
        # evaluated subset (bounded and unbounded repeats of literals, classes and '.') and random paths, every
        # proven verdict agrees with Python's re, and a spelling of a path that matches is never proven to miss.
        import random
        import re
        from ferrum_migration.ferrum import _regex_may_match_spelling, _regex_verdict
        rng = random.Random(59)
        atoms = ["a", "b", "/", "[ab]", "[^a]", ".", "[a-c]", "%", "1"]
        quantifiers = ["", "", "?", "*", "+", "{2}", "{0,3}", "{1,}", "{0,40}"]
        for _ in range(1500):
            pattern = "^" + "".join(rng.choice(atoms) + rng.choice(quantifiers) for _ in range(rng.randint(1, 6))) + "$"
            for _ in range(6):
                path = "".join(rng.choice("ab/c1") for _ in range(rng.randint(0, 9)))
                verdict = _regex_verdict(pattern, path)
                with self.subTest(pattern=pattern, path=path):
                    self.assertIn(verdict, (True, False))
                    self.assertEqual(verdict, re.fullmatch(pattern[1:-1], path, re.ASCII) is not None)
                    spelled = path.replace("a", "%61", 1)
                    if "%" not in path and re.fullmatch(pattern[1:-1], spelled, re.ASCII) is not None:
                        self.assertTrue(_regex_may_match_spelling(pattern, path))

    def test_many_hosts_sharing_a_fallback_path_are_indexed_by_host(self):
        import time
        routes = []
        for i in range(4000):
            routes += [spec(f"a{i}", "/api", hosts=[f"h{i}.example.test"], trailing_slash=True),
                       spec(f"r{i}", "/", hosts=[f"h{i}.example.test"])]
        routes.append(spec("wild", "/", hosts=["*.wild.test"]))
        routes.append(spec("wa", "/api", hosts=["x.wild.test"], trailing_slash=True))
        started = time.monotonic()
        _, report = emit_plan("kong", routes)
        self.assertLess(time.monotonic() - started, 10)
        messages = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path"]
        # Every guard names its own host's fallback, and a wildcard fallback covering a guard host still counts.
        self.assertEqual(len(messages), 4001)
        self.assertIn("test route r17,", next(m for m in messages if "test route r17," in m))
        self.assertTrue(any("test route wild," in m for m in messages), messages[-1])
        # Catch-all guards against host-scoped fallbacks: only routes that do not answer 404 are enumerated, and the
        # first one found ends the lookup (sources without a precedence proof).
        not_found = {"status_code": 404, "headers": {}, "body": ""}
        for termination in (None, not_found):
            routes = []
            for i in range(4000):
                routes += [spec(f"a{i}", f"/api{i}", trailing_slash=True),
                           spec(f"r{i}", "/", hosts=[f"h{i}.example.test"], termination=termination)]
            started = time.monotonic()
            _, report = emit_plan("kong", routes)
            self.assertLess(time.monotonic() - started, 10)  # 0.5 s; enumerating every fallback per guard took 16 s
            errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path"]
            self.assertEqual(len(errors), 0 if termination else 4000)
            # A host-scoped fallback's own 404 can answer it on that host: the response difference is reported.
            responses = [c for c in report.caveats if c.code == "trailing-slash-bare-path-404"]
            self.assertEqual(len(responses), 4000 if termination else 0)
        # The 404 responders are read lazily: each catch-all guard stops after two relevant fallbacks instead of
        # collecting all 4000 (16 million candidate entries in total).
        from unittest import mock
        import ferrum_migration.ferrum as ferrum_module
        real_iter = ferrum_module._BarePathIndex.iter_candidates
        real_list = ferrum_module._BarePathIndex.candidates
        produced = [0]

        def counting(index, bare):
            for other in real_iter(index, bare):
                produced[0] += 1
                yield other

        def listing(index, bare):
            found = real_list(index, bare)
            produced[0] += len(found)
            return found

        with mock.patch.object(ferrum_module._BarePathIndex, "iter_candidates", counting), \
                mock.patch.object(ferrum_module._BarePathIndex, "candidates", listing):
            emit_plan("kong", routes)
        self.assertLess(produced[0], 4000 * 10)

    def test_nginx_end_anchored_regex_locations_are_indexed_by_suffix(self):
        # NGINX regex locations constrained only at the end (`~ asset-0001$`) are translated with a leading `.*`, so
        # they have no literal prefix; indexed by their literal suffix, a guard examines only those whose suffix the
        # bare path ends with, instead of every one (400 x 400 regex evaluations before).
        from unittest import mock
        import ferrum_migration.ferrum as ferrum_module

        locations = "".join(f"    location ^~ /api-{i:04d}/ {{ return 410; }}\n"
                            f"    location ~ asset-{i:04d}$ {{ return 410; }}\n" for i in range(400))
        config = ("http {\n  server {\n    listen 8080;\n" + locations
                  + "    location ~* /API-0007$ { return 200 x; }\n  }\n}\n")
        real = ferrum_module._regex_verdict
        calls = [0]

        def counting(pattern, path):
            calls[0] += 1
            return real(pattern, path)

        with mock.patch.object(ferrum_module, "_regex_verdict", side_effect=counting):
            result, report, _ = nginx(config)
        self.assertLess(calls[0], 4000)
        # Control: the case-insensitive regex location whose suffix the bare path ends with is still examined, and
        # NGINX answers /api-0007 from it (200), so the guard is reported.
        errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path"]
        self.assertEqual(len(errors), 1)
        self.assertIn("/api-0007", errors[0].message)
        guards = [p for p in result.config["proxies"] if str(p.get("listen_path", "")).startswith("=/api-")]
        self.assertEqual(len(guards), 400)

    def test_nginx_regex_locations_are_not_evaluated_after_a_certain_caret_winner(self):
        # A matching `^~ /asset-` location is selected for every /asset-NNNN, so NGINX never tries the regex
        # locations: unanchored ones (`~ feature-NNNN`, not narrowed by any suffix) are neither evaluated nor fetched
        # from the index (N x N evaluations, then N x N traversed candidates, before).
        from unittest import mock
        import ferrum_migration.ferrum as ferrum_module

        def run(n, extra=""):
            locations = "".join(f"    location ^~ /asset-{i:04d}/ {{ return 410; }}\n"
                                f"    location ~ feature-{i:04d} {{ return 418 Feature; }}\n" for i in range(n))
            config = ("http {\n  server {\n    listen 8080;\n    client_max_body_size 0;\n"
                      '    location ^~ /asset- { return 404 "Retired"; }\n' + extra + locations + "  }\n}\n")
            real = ferrum_module._regex_verdict
            real_candidates = ferrum_module._BarePathIndex.candidates
            calls = [0]
            traversed = [0]

            def counting(pattern, path):
                calls[0] += 1
                return real(pattern, path)

            def listing(index, bare, *args, **kwargs):
                found = real_candidates(index, bare, *args, **kwargs)
                traversed[0] += sum(1 for _, other in found if other.kind == "regex")
                return found

            with mock.patch.object(ferrum_module, "_regex_verdict", side_effect=counting), \
                    mock.patch.object(ferrum_module._BarePathIndex, "candidates", autospec=True, side_effect=listing):
                result, report, _ = nginx(config)
            self.traversed = traversed[0]
            return calls[0], result, report

        calls, result, report = run(100)
        self.assertLess(calls, 1000)
        self.assertLess(self.traversed, 1000)
        calls_large, _, _ = run(400)
        self.assertLess(calls_large, 4000)
        self.assertLess(self.traversed, 4000)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        guard = self.guard_termination(result.config, "=/asset-0007")
        self.assertEqual(guard["status_code"], 404)
        # Control: for /other no static location certainly wins, so NGINX tries the regex locations and they are
        # evaluated (once each).
        calls, _, _ = run(20, "    location ^~ /other/ { return 410; }\n")
        self.assertGreaterEqual(calls, 20)

    def test_nginx_regex_locations_after_a_certain_regex_match_are_not_evaluated(self):
        # NGINX tries regex locations in source order and selects the first that matches: with `~ "^/api-[0-9]+$"`
        # (a 404) before N `^~ /api-NNNN/` and N unanchored `~ test-NNNN` locations, the first regex certainly
        # matches every /api-NNNN, so the later regexes are neither evaluated nor read from the index (N x N
        # evaluations before: 10,000 at N = 100). Earlier regexes that may match are still evaluated (the control).
        from unittest import mock
        import ferrum_migration.ferrum as ferrum_module

        class CountingList(list):
            def __iter__(self):
                for entry in list.__iter__(self):
                    read[0] += 1
                    yield entry

        read = [0]

        def run(n, before=""):
            locations = "".join(f"    location ^~ /api-{i:04d}/ {{ return 410; }}\n"
                                f"    location ~ test-{i:04d} {{ return 418 Test; }}\n" for i in range(n))
            config = ("http {\n  server {\n    listen 8080;\n    client_max_body_size 0;\n" + before
                      + '    location ~ "^/api-[0-9]+$" { return 404 "Retired"; }\n' + locations + "  }\n}\n")
            real = ferrum_module._regex_verdict
            real_buckets = ferrum_module._BarePathIndex.buckets
            calls = [0]
            read[0] = 0

            def counting(pattern, path):
                calls[0] += 1
                return real(pattern, path)

            def buckets(index, bare):
                return [CountingList(bucket) for bucket in real_buckets(index, bare)]

            with mock.patch.object(ferrum_module, "_regex_verdict", side_effect=counting), \
                    mock.patch.object(ferrum_module._BarePathIndex, "buckets", autospec=True, side_effect=buckets):
                result, report, _ = nginx(config)
            return calls[0], read[0], result, report

        for n in (100, 400):
            with self.subTest(n=n):
                calls, reads, result, report = run(n)
                self.assertLess(calls, 10 * n)
                self.assertLess(reads, 10 * n)
                self.assertNotIn("trailing-slash-bare-path", codes(report))
                guard = self.guard_termination(result.config, "=/api-0007")
                self.assertEqual((guard["status_code"], guard.get("body")), (404, "Retired"))
        # Control: an earlier unanchored regex that may match /api-NNNN (`~ api-` matches it) is evaluated and keeps
        # the answer unproven.
        calls, _, _, report = run(20, "    location ~ api- { return 418 Earlier; }\n")
        self.assertGreaterEqual(calls, 20)
        self.assertIn("trailing-slash-bare-path", codes(report))

    def test_kong_disabled_routes_are_not_bare_path_candidates(self):
        # Routes of a disabled Kong service are never selected, so they are not indexed for bare-path lookups: with
        # many slash prefixes and many host-scoped `/` routes on a disabled service, no guard visits them (before,
        # every guard enumerated every one of them).
        from unittest import mock
        import ferrum_migration.ferrum as ferrum_module

        n = 100
        api_routes = "".join(f"      - {{name: api-{i}, paths: [/api-{i:03d}/], strip_path: false}}\n" for i in range(n))
        legacy_routes = "".join(f"      - {{name: legacy-{i}, hosts: [h{i}.example.test], paths: [/]}}\n"
                                for i in range(n))
        text = ('_format_version: "3.0"\nservices:\n  - name: api\n    url: http://echo-a:8080\n    routes:\n'
                + api_routes + "  - name: legacy\n    url: http://legacy.internal:8080\n    enabled: false\n"
                "    routes:\n" + legacy_routes)
        visits = [0, 0]
        lookup_class = ferrum_module._BarePathLookup
        originals = {name: getattr(lookup_class, name) for name in ("iter_candidates", "answering_candidates")}

        def counting(name):
            def wrapper(self, *args):
                for other in originals[name](self, *args):
                    visits[0] += 1
                    visits[1] += other.source_never_selected
                    yield other
            return wrapper

        with mock.patch.object(lookup_class, "iter_candidates", counting("iter_candidates")), \
                mock.patch.object(lookup_class, "answering_candidates", counting("answering_candidates")):
            result, report, _ = kong(text)
        self.assertEqual(visits[1], 0)
        self.assertLess(visits[0], 10 * n)
        guards = [p for p in result.config["proxies"] if str(p.get("listen_path", "")).startswith("=/api-")]
        self.assertEqual(len(guards), n)

    def test_nginx_regex_with_a_hex_escape_stays_a_bare_path_candidate(self):
        # NGINX 1.31 answers GET /api from the first matching regex location, `ap\x69$` (418): the suffix index must
        # not file it under `69`, or the guard would copy the later `^/api$` location's 404 without reporting it.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                client_max_body_size 0;
                location ^~ /api/ { return 410; }
                location ~ "ap\\x69$" { return 418 "Hex regex"; }
                location ~ ^/api$ { return 404 "Fallback regex"; }
              }
            }
        """)
        errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path"]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].severity, "error")
        self.assertIn("/api", errors[0].message)

    def test_regex_literal_suffix(self):
        from ferrum_migration.ferrum import _regex_literal_suffix as suffix
        self.assertEqual(suffix(".*asset-0001"), "asset-0001")
        self.assertEqual(suffix(".*asset-0001$"), "asset-0001")
        self.assertEqual(suffix("(?i).*/API-7"), "/API-7")
        self.assertEqual(suffix(r".*a\.b"), "a.b")
        self.assertEqual(suffix("/x/(a|b)c"), "c")
        # Not proven: a quantified or class end, an escape class, an inline flag group, a top-level alternation,
        # an escaped '$' kept literal only when escaped.
        for pattern in (".*ab?", ".*ab*", ".*a{2}", ".*[ab]", r".*\d", "(?s).*ab", ".*a|.*b", r".*\\", ".*a."):
            with self.subTest(pattern=pattern):
                self.assertEqual(suffix(pattern), "")
        self.assertEqual(suffix(r".*a\$"), "a$")
        # An escape is read whole, from the start of the pattern: a hex, braced, octal, Unicode or quoting escape
        # proves no suffix (`ap\x69` ends with `api`, not `69`), a class escape or a class resets it, and a literal
        # after them still counts.
        for pattern in (r".*ap\x69", r".*ap\x{69}", r".*ap\151", r".*\p{L}a", r".*\QA\E", r".*a\N{U+41}", r".*\cA"):
            with self.subTest(pattern=pattern):
                self.assertEqual(suffix(pattern), "")
        self.assertEqual(suffix(r".*\d+/users"), "/users")
        self.assertEqual(suffix(r".*[x\]]a"), "a")
        self.assertEqual(suffix(r".*[]a]b"), "b")

    def test_kong_termination_after_other_plugins_is_not_a_certain_404(self):
        def run(plugins):
            return kong(f"""
                _format_version: "3.0"
                services:
                  - name: api
                    url: http://echo-a:8080
                    routes: [{{name: api, paths: ["/api/"], strip_path: false}}]
                  - name: web
                    url: http://echo-c:8080
                    routes:
                      - name: web
                        paths: ["/"]
                        protocols: [http, https]
                        plugins: {plugins}
                consumers: [{{username: alice}}]
            """)

        # key-auth runs before request-termination in Kong: GET /api without a key gets 401 (Kong 3.10).
        _, report, _ = run("[{name: key-auth}, {name: request-termination, config: {status_code: 404}}]")
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("kong route 'web'", caveat.message)
        # A plugin this conversion refuses runs before it as well: bot-detection answers 403 to a denied user agent
        # (Kong 3.10).
        _, report, _ = run("[{name: bot-detection, config: {deny: [curl]}}, "
                           "{name: request-termination, config: {status_code: 404}}]")
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertEqual(caveat.severity, "error")
        self.assertIn("kong route 'web'", caveat.message)
        # A termination with a `condition` (Kong 3.15 and later skip the plugin when it is false, and the request is
        # forwarded): not a certain 404, so the guard reports the route and does not copy its body.
        result, report, _ = run("[{name: request-termination, condition: 'http.headers.x_block == \"true\"', "
                                "config: {status_code: 404, content_type: text/plain, body: Retired endpoint}}]")
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertEqual(caveat.severity, "error")
        self.assertIn("kong route 'web'", caveat.message)
        guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/api")
        termination = next(pl["config"] for pl in plugins_of(result.config, guard)
                           if pl["plugin_name"] == "request_termination")
        self.assertNotEqual(termination.get("body"), "Retired endpoint")
        # Control: an unconditional 404 termination is the source's 404.
        _, report, _ = run("[{name: request-termination, config: {status_code: 404}}]")
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))

    def test_kong_fallback_message_404_difference_is_reported(self):
        # Kong 3.10 answers GET /api from a fallback with `message: Retired` with {"message":"Retired"} and
        # Content-Type application/json; charset=utf-8. The guard (Edge v1.0.1) sends the translated message
        # response, {"message":"Retired","status_code":404} with application/json: copied, and the difference reported.
        result, report, _ = kong("""
            _format_version: "3.0"
            services:
              - name: api
                url: http://echo-a:8080
                routes: [{name: api, paths: ["/api/"], strip_path: false}]
              - name: web
                url: http://echo-c:8080
                routes:
                  - name: web
                    paths: ["/"]
                    protocols: [http, https]
                    plugins: [{name: request-termination, config: {status_code: 404, message: Retired}}]
        """)
        self.assertFalse(report.has_errors, report.caveats)
        guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/api")
        termination = next(pl["config"] for pl in plugins_of(result.config, guard)
                           if pl["plugin_name"] == "request_termination")
        self.assertEqual((termination["status_code"], termination.get("message")), (404, "Retired"))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-response")
        self.assertIn("status_code field", caveat.message)
        self.assertIn("charset=utf-8", caveat.message)

    def test_kong_copied_404_reports_reserved_character_spellings(self):
        # Kong's router decodes percent-encoded unreserved characters only: Kong 3.10 answers GET /retired:item/next
        # with the parent route's 404 body and GET /retired%3Aitem/next with its no-route 404, while Ferrum decodes
        # both to the guard's path (Edge v1.0.1 sends the copied body for both). The copied 404 is reported as
        # reaching that spelling; a bare path without a reserved character carries no such warning.
        def run(child, parent):
            return kong(f"""
                _format_version: "3.0"
                services:
                  - name: api
                    url: http://echo-a:8080
                    routes:
                      - {{name: child, paths: ["{child}"], strip_path: false, protocols: [http, https]}}
                      - name: parent
                        paths: ["{parent}"]
                        protocols: [http, https]
                        plugins: [{{name: request-termination, config: {{status_code: 404, content_type: text/plain,
                                   body: Literal retirement}}}}]
            """)

        result, report, _ = run("/retired:item/next/", "/retired:item/")
        self.assertFalse(report.has_errors, report.caveats)
        guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/retired:item/next")
        self.assertIn("Literal retirement", json.dumps(plugins_of(result.config, guard)))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-spelling")
        self.assertEqual(caveat.severity, "warning")
        self.assertIn("/retired%3Aitem/next matches too", caveat.message)
        self.assertIn("reserved character", caveat.message)
        result, report, _ = run("/retired/next/", "/retired/")
        self.assertIn("Literal retirement", json.dumps(result.config))
        self.assertNotIn("trailing-slash-bare-path-spelling", codes(report))

    def test_kong_host_scoped_copy_reports_the_hosts_kong_does_not_match(self):
        # Kong 3.10 matches a route's hosts only as written: with /api/ and the 404 fallback on the same hosts, it
        # sends the fallback's body for Host api.example.test (with or without a port) and its own no-route JSON for
        # 'api.example.test.' and 'API.EXAMPLE.TEST', also for a wildcard host ('x.wild.test.'). Ferrum Edge v1.0.1
        # sends the copied body for all of them: the copy is kept and the exception reported. An unrestricted
        # fallback answers every spelling in Kong (the control).
        def run(hosts):
            field = f"hosts: [{hosts}], " if hosts else ""
            return kong(f"""
                _format_version: "3.0"
                services:
                  - name: api
                    url: http://echo-a:8080
                    routes: [{{name: api, {field}paths: ["/api/"], strip_path: false, protocols: [http, https]}}]
                  - name: web
                    url: http://echo-c:8080
                    routes:
                      - {{name: web, {field}paths: ["/"], protocols: [http, https],
                         plugins: [{{name: request-termination, config: {{status_code: 404, content_type: text/plain,
                                     body: Fallback}}}}]}}
            """)

        for hosts, example in (("api.example.test", "'api.example.test.' or 'API.EXAMPLE.TEST'"),
                               ("'*.wild.test'", "'a.wild.test.' or 'A.WILD.TEST'")):
            with self.subTest(hosts=hosts):
                result, report, _ = run(hosts)
                self.assertFalse(report.has_errors, report.caveats)
                guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/api")
                self.assertIn("Fallback", json.dumps(plugins_of(result.config, guard)))
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
                self.assertIn("trailing dot or in other letter case", caveat.message)
                self.assertIn(example, caveat.message)
                self.assertIn("kong route 'web''s 404 response", caveat.message)
                self.assertNotIn("trailing-slash-prefix", codes(report))
        result, report, _ = run("")
        self.assertNotIn("trailing-slash-bare-path-404", codes(report))
        self.assertIn("kong route 'web''s 404 response", next(c.message for c in report.caveats
                                                             if c.code == "trailing-slash-prefix"))

    def test_kong_host_spellings_are_reported_only_for_a_copied_response(self):
        # Two slash prefixes and a 700 KiB 404 fallback, all on api.example.test: the first guard copies the
        # fallback's body and reports the Host spellings Kong matches to no route; the second answers Ferrum's
        # generic 404 past the copy budget (reported), which stands for Kong's own 404 for those spellings too, so
        # it reports no copied response for them.
        body = "k" * (700 * 1024)
        result, report, _ = kong(f"""
            _format_version: "3.0"
            services:
              - name: api
                url: http://echo-a:8080
                routes:
                  - {{name: a, hosts: [api.example.test], paths: ["/a/"], strip_path: false, protocols: [http, https]}}
                  - {{name: b, hosts: [api.example.test], paths: ["/b/"], strip_path: false, protocols: [http, https]}}
              - name: web
                url: http://echo-c:8080
                routes:
                  - {{name: web, hosts: [api.example.test], paths: ["/"], protocols: [http, https],
                     plugins: [{{name: request-termination, config: {{status_code: 404, content_type: text/plain,
                                 body: {body}}}}}]}}
        """)
        kept = [path for path in ("=/a", "=/b") if body in json.dumps(
            plugins_of(result.config, next(p for p in result.config["proxies"] if p.get("listen_path") == path)))]
        self.assertEqual(len(kept), 1)
        by_ref: dict[str, set[str]] = {}
        messages: dict[str, list[str]] = {}
        for caveat in report.caveats:
            if caveat.code.startswith("trailing-slash"):
                by_ref.setdefault(caveat.ref, set()).add(caveat.code)
                messages.setdefault(caveat.ref, []).append(caveat.message)
        copied_ref = next(ref for ref, found in messages.items() if not any("copy budget" in m for m in found))
        budget_ref = next(ref for ref, found in messages.items() if any("copy budget" in m for m in found))
        self.assertIn("trailing-slash-bare-path-404", by_ref[copied_ref])
        self.assertTrue(any("trailing dot" in m and "sends the copied response" in m for m in messages[copied_ref]))
        self.assertNotIn("trailing-slash-bare-path-404", by_ref[budget_ref])
        self.assertFalse(any("sends the copied response" in m for m in messages[budget_ref]), messages[budget_ref])
        self.assertIn("trailing-slash-prefix", by_ref[budget_ref])

    def test_kong_termination_content_type_follows_kongs_charset(self):
        # Kong's default NGINX configuration (nginx_http_charset UTF-8) adds '; charset=UTF-8' to a
        # request-termination Content-Type without parameters of NGINX's default charset types, whatever its letter
        # case (Kong 3.10: text/plain, TEXT/PLAIN, text/html, text/xml, text/vnd.wap.wml, application/javascript,
        # application/rss+xml), and not to text/css, application/json or a value with parameters; with
        # nginx_http_charset off it sends the type as configured. That runtime setting is not in the declarative
        # file: the translated (and copied) response keeps the configured value, and a guard that copies it
        # reports the default configuration's charset. A body without content_type has no Content-Type at all
        # (reported too).
        def run(content_type):
            field = f"content_type: '{content_type}', " if content_type else ""
            return kong(f"""
                _format_version: "3.0"
                services:
                  - name: api
                    url: http://echo-a:8080
                    routes: [{{name: api, paths: ["/api/"], strip_path: false}}]
                  - name: web
                    url: http://echo-c:8080
                    routes:
                      - {{name: web, paths: ["/"], protocols: [http, https],
                         plugins: [{{name: request-termination, config: {{status_code: 404, {field}body: Retired}}}}]}}
            """)

        for configured, charset in (("text/plain", True), ("TEXT/PLAIN", True), ("application/rss+xml", True),
                                    ("text/plain; charset=iso-8859-1", False), ("text/plain; format=flowed", False),
                                    ("text/css", False), ("application/json", False)):
            with self.subTest(content_type=configured):
                result, report, _ = run(configured)
                self.assertFalse(report.has_errors, report.caveats)
                notes = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path-response"]
                self.assertEqual(any("nginx_http_charset UTF-8" in m and f"'{configured}; charset=UTF-8'" in m
                                     for m in notes), charset, notes)
                sent = configured
                guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/api")
                termination = next(pl["config"] for pl in plugins_of(result.config, guard)
                                   if pl["plugin_name"] == "request_termination")
                self.assertEqual((termination["content_type"], termination["body"]), (sent, "Retired"))
        result, report, _ = run("")
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-response")
        self.assertIn("without a Content-Type header", caveat.message)

    def test_kong_fallback_404_response_is_kept(self):
        # The only route that can match /api is an unconditional fallback answering its own 404: Kong 3.10 sends its
        # configured body at GET /api, and the bare-path route sends the same translated response.
        def run(match, web_fields="", web_url="url: http://echo-c:8080"):
            return kong(f"""
                _format_version: "3.0"
                services:
                  - name: api
                    url: http://echo-a:8080
                    routes: [{{name: api, paths: ["/api/"], strip_path: false}}]
                  - name: web
                    {web_url}{web_fields}
                    routes:
                      - name: web
                        {match}
                        protocols: [http, https]
                        plugins: [{{name: request-termination, config: {{status_code: 404, content_type: text/plain,
                                   body: Retired endpoint}}}}]
            """)

        result, report, _ = run('paths: ["/"]')
        self.assertFalse(report.has_errors, report.caveats)
        # (Only the note on the charset Kong's default NGINX configuration adds to text/plain.)
        self.assertEqual([c.message for c in report.caveats if c.code == "trailing-slash-bare-path-response"
                          and "nginx_http_charset" not in c.message], [])
        guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/api")
        termination = next(pl["config"] for pl in plugins_of(result.config, guard)
                           if pl["plugin_name"] == "request_termination")
        self.assertEqual((termination["status_code"], termination["body"]), (404, "Retired endpoint"))
        self.assertIn("kong route 'web''s 404 response", next(c.message for c in report.caveats
                                                             if c.code == "trailing-slash-prefix"))
        # The same fallback on a disabled service: Kong's router leaves the route out, so Kong 3.10 answers GET /api
        # with its route-miss 404 and the guard does not copy the disabled route's response.
        result, report, _ = run('paths: ["/"]', "\n                    enabled: false")
        self.assertFalse(report.has_errors, report.caveats)
        guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/api")
        termination = next(pl["config"] for pl in plugins_of(result.config, guard)
                           if pl["plugin_name"] == "request_termination")
        self.assertEqual(termination["status_code"], 404)
        self.assertNotEqual(termination.get("body"), "Retired endpoint")
        self.assertNotIn("kong route 'web'", next(c.message for c in report.caveats
                                                  if c.code == "trailing-slash-prefix"))
        # A disabled service whose protocol is not verified as an HTTP-subsystem one (Kong may install its routes
        # without it): its 404 is not a certain answer, so the guard keeps the generic 404 and reports the route.
        result, report, _ = run('paths: ["/"]', "\n                    enabled: false\n                    protocol: tcp")
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertEqual(caveat.severity, "error")
        self.assertIn("kong route 'web'", caveat.message)
        guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/api")
        termination = next(pl["config"] for pl in plugins_of(result.config, guard)
                           if pl["plugin_name"] == "request_termination")
        self.assertNotEqual(termination.get("body"), "Retired endpoint")
        # A disabled service whose protocol is a list or a mapping (Kong's schema rejects both), with or without a
        # url: not verified either, and the conversion completes with the same report.
        for web_url in ("url: http://echo-c:8080", "host: echo-c"):
            for protocol in ("[http]", "{a: http}"):
                with self.subTest(web_url=web_url, protocol=protocol):
                    result, report, _ = run('paths: ["/"]', f"\n                    enabled: false\n"
                                            f"                    protocol: {protocol}", web_url)
                    caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
                    self.assertEqual(caveat.severity, "error")
                    self.assertIn("kong route 'web'", caveat.message)
        # A fallback that matches only some requests (GET only): its 404 or a 404 for no route (POST), so the
        # response difference is reported and the guard answers Ferrum's generic 404.
        result, report, _ = run('paths: ["/"]\n                        methods: [GET]')
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertEqual(caveat.severity, "warning")
        self.assertIn("kong route 'web'", caveat.message)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/api")
        termination = next(pl["config"] for pl in plugins_of(result.config, guard)
                           if pl["plugin_name"] == "request_termination")
        self.assertNotEqual(termination.get("body"), "Retired endpoint")
        # A fallback on one host of a catch-all guard: Kong 3.10 sends its body on a.example.test and its route-miss
        # 404 on other hosts, so the guard keeps Ferrum's generic 404 and the difference is reported.
        result, report, _ = run('paths: ["/"]\n                        hosts: [a.example.test]')
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("kong route 'web'", caveat.message)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/api")
        termination = next(pl["config"] for pl in plugins_of(result.config, guard)
                           if pl["plugin_name"] == "request_termination")
        self.assertNotEqual(termination.get("body"), "Retired endpoint")

    def test_nginx_404_exceptions_are_reported(self):
        def run(server_level, root_location):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    {server_level}
                    location /api/ {{ return 410; }}
                    {root_location}
                  }}
                }}
            """)

        # The answering location's body limit is checked first: POST /api with a 2-byte body gets 413 (NGINX 1.31).
        _, report, _ = run("", "location / { client_max_body_size 1; return 404; }")
        caveat = next(c for c in report.caveats if c.code == "nginx-bare-path-404")
        self.assertIn("client_max_body_size (1)", caveat.message)
        self.assertNotIn("static handler", caveat.message)
        self.assertFalse(report.has_errors)
        # Inherited from the server level, and the default 1m.
        _, report, _ = run("client_max_body_size 2k;", "location / { return 404; }")
        self.assertIn("client_max_body_size (2k)", next(c for c in report.caveats if c.code == "nginx-bare-path-404").message)
        _, report, _ = run("", "location / { return 404; }")
        self.assertIn("client_max_body_size (1m)", next(c for c in report.caveats if c.code == "nginx-bare-path-404").message)
        # No location matches: the implicit static handler answers (PUT gets 405 in NGINX 1.31, and a directory of
        # that name under the document root gets a 301 to the path with '/').
        _, report, _ = run("client_max_body_size 0;", "")
        caveat = next(c for c in report.caveats if c.code == "nginx-bare-path-404")
        self.assertIn("405", caveat.message)
        self.assertIn("directory", caveat.message)
        self.assertIn("directory", caveat.action)
        self.assertNotIn("client_max_body_size", caveat.message)
        # Unlimited bodies and a location that answers: the 404 is the source's answer.
        _, report, _ = run("client_max_body_size 0;", "location / { return 404; }")
        self.assertNotIn("nginx-bare-path-404", codes(report))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))

    def test_nginx_server_access_rules_answer_an_unmatched_bare_path(self):
        def run(server_level):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {server_level}
                    location /restricted/ {{ return 410; }}
                  }}
                }}
            """)

        # No location matches /restricted: the server's deny answers 403 (NGINX 1.31).
        _, report, _ = run("deny all;")
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("access rules", caveat.message)
        # Control: without server-level access rules only the static-handler difference is reported.
        _, report, _ = run("")
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("nginx-bare-path-404", codes(report, "warning"))

    def test_envoy_local_reply_mapper_can_rewrite_the_no_route_404(self):
        import yaml
        from helpers import read_fixture

        def run(local_reply):
            doc = yaml.safe_load(read_fixture("envoy", "envoy.yaml"))
            hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
            hcm["route_config"]["virtual_hosts"][0]["routes"] = [
                {"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}]
            hcm["strip_any_host_port"] = True  # every request for the virtual host's domain reaches it
            hcm["strip_trailing_host_dot"] = True
            if local_reply:
                hcm["local_reply_config"] = {"mappers": [{
                    "filter": {"status_code_filter": {"comparison": {
                        "op": "EQ", "value": {"default_value": 404, "runtime_key": "bare.404"}}}},
                    "status_code": 418}]}
            return migrate("envoy", yaml.safe_dump(doc))[1]

        # Envoy 1.39 answers GET /api with the mapper's 418.
        caveat = next(c for c in run(True).caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("local_reply_config", caveat.message)
        report = run(False)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))

    def test_proven_404_response_is_copied_and_grpc_is_qualified(self):
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                client_max_body_size 0;
                location /api/ { return 410; }
                location / { return 404 "The bare API endpoint has been retired."; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        guard = one_proxy(self, result.config, "=/api")
        termination = next(p for p in result.config["plugin_configs"]
                           if p["id"] in {ref["plugin_config_id"] for ref in guard["plugins"]}
                           and p["plugin_name"] == "request_termination")
        self.assertEqual(termination["config"]["status_code"], 404)
        self.assertIn("The bare API endpoint has been retired.", json.dumps(termination["config"]))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-prefix")
        self.assertIn("grpc-status 12", caveat.message)
        self.assertIn("404 response", caveat.message)

    def test_nginx_redirect_body_limit_note_uses_the_locations_limit(self):
        def message(limit):
            _, report, _ = nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    location /api/ {{ client_max_body_size {limit}; proxy_pass http://echo-a:8080; }}
                  }}
                }}
            """)
            return next(c for c in report.caveats if c.code == "nginx-bare-path-redirect").message

        self.assertNotIn("client_max_body_size", message("0"))
        self.assertIn("client_max_body_size (8k)", message("8k"))

    def test_skipped_routes_do_not_count(self):
        api = spec("api", "/api", trailing_slash=True)
        skipped = spec("old", "/", skip=True, skip_reason="test")
        _, report = emit_plan("envoy", [api, skipped])
        self.assertNotIn("trailing-slash-bare-path", codes(report))


    @staticmethod
    def guard_termination(config, path="=/api"):
        guard = next(p for p in config["proxies"] if p.get("listen_path") == path)
        ids = {ref["plugin_config_id"] for ref in guard["plugins"]}
        return next(p["config"] for p in config["plugin_configs"]
                    if p["id"] in ids and p["plugin_name"] == "request_termination")

    def envoy_with(self, routes, http_filter=None, domains=("*",), extra_vhosts=(), hcm_fields=None,
                   route_config_fields=None, bootstrap_fields=None):
        import yaml
        from helpers import read_fixture
        doc = yaml.safe_load(read_fixture("envoy", "envoy.yaml"))
        doc.update(bootstrap_fields or {})
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm.update(hcm_fields or {})
        hcm["route_config"].update(route_config_fields or {})
        hcm["route_config"]["virtual_hosts"][0]["routes"] = routes
        hcm["route_config"]["virtual_hosts"] = hcm["route_config"]["virtual_hosts"][:1] + list(extra_vhosts)
        hcm["route_config"]["virtual_hosts"][0]["domains"] = list(domains)
        for entry in reversed(http_filter if isinstance(http_filter, list) else [http_filter]):
            if entry is not None:
                hcm["http_filters"].insert(0, entry)
        return migrate("envoy", yaml.safe_dump(doc))

    def test_envoy_grpc_web_bare_path_difference_is_reported(self):
        # With grpc_web in the HTTP connection manager, Envoy 1.39 answers a gRPC-Web POST to /bare from the proven
        # direct 404 with HTTP 404 and grpc-status in the headers; without it, with the plain 404 response. The guard
        # (Edge v1.0.1) answers HTTP 200 with a trailer frame either way. The filter is read from the connection
        # manager, so a slash route with a direct response (not forwarding) reports it too.
        grpc_web = {"name": "envoy.filters.http.grpc_web", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb"}}
        rest = {"name": "rest", "match": {"safe_regex": {"regex": "^/bare$"}},
                "direct_response": {"status": 404, "body": {"inline_string": "Retired endpoint"}}}
        for slash in ({"name": "api", "match": {"prefix": "/bare/"}, "route": {"cluster": "users_service"}},
                      {"name": "api", "match": {"prefix": "/bare/"},
                       "direct_response": {"status": 410, "body": {"inline_string": "Slash"}}}):
            with self.subTest(slash=slash):
                report = self.envoy_with([slash, rest], grpc_web)[1]
                messages = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path-response"]
                self.assertTrue(any("grpc_web filter applies" in m for m in messages), messages)
                # Without the filter: no warning, and the note states the difference (Envoy's plain 404).
                report = self.envoy_with([slash, rest])[1]
                self.assertFalse(any("grpc_web filter applies" in c.message for c in report.caveats))
                note = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
                self.assertIn("gRPC-Web trailer frame", note.message)
                self.assertIn("plain 404 response without its grpc_web filter", note.message)
        # A proven non-404 answer (Envoy 1.39: HTTP 418 with grpc-status 2 for a gRPC-Web request): the error reports
        # it, and the warning states only the guard's framing, not a source 404.
        teapot = dict(rest, direct_response={"status": 418, "body": {"inline_string": "Teapot"}})
        report = self.envoy_with([{"name": "api", "match": {"prefix": "/bare/"}, "route": {"cluster": "users_service"}},
                                  teapot], grpc_web)[1]
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        message = next(c.message for c in report.caveats
                       if c.code == "trailing-slash-bare-path-response" and "grpc_web" in c.message)
        self.assertNotIn("as HTTP 404", message)
        self.assertIn("reported separately", message)

    def test_envoy_grpc_web_note_is_qualified_when_a_filter_can_answer_otherwise(self):
        # grpc_web followed by a pass-through health_check filter matching /bare: Envoy 1.39.1 answers a gRPC-Web
        # request with HTTP 404 and grpc-status 12 (the direct 404) while healthy and HTTP 503 after the health check
        # fails. The warning and the note describe the 404 only where Envoy sends it; the 503 is reported apart.
        grpc_web = {"name": "envoy.filters.http.grpc_web", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb"}}
        health = {"name": "envoy.filters.http.health_check", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck",
            "pass_through_mode": True, "headers": [{"name": ":path", "string_match": {"exact": "/bare"}}]}}
        rest = {"name": "rest", "match": {"safe_regex": {"regex": "^/bare$"}},
                "direct_response": {"status": 404, "body": {"inline_string": "Retired endpoint"}}}
        slash = {"name": "api", "match": {"prefix": "/bare/"}, "route": {"cluster": "users_service"}}
        report = self.envoy_with([slash, rest], [grpc_web, health])[1]
        exception = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("503", exception.message)
        self.assertIn("Where Envoy sends this 404", exception.message)
        warning = next(c.message for c in report.caveats
                       if c.code == "trailing-slash-bare-path-response" and "grpc_web filter applies" in c.message)
        self.assertIn("where Envoy sends that 404 for it", warning)
        self.assertIn("reported separately", warning)

    def test_envoy_routes_after_a_certain_match_are_not_evaluated(self):
        # One Envoy virtual host: N literal `/api/item-NNNN/` routes (410), then `path_separated_prefix: /api` (a
        # 404 with a body, which certainly matches every `/api/item-NNNN` bare path), then N `/.*feature-NNNN.*`
        # regex routes (418), which other paths still reach. Every guard copies the 404 and the regex routes after
        # the certain match are not evaluated for it (quadratic before).
        from unittest import mock
        import ferrum_migration.ferrum as ferrum_module

        def run(n):
            routes = [{"name": f"item-{i:04d}", "match": {"prefix": f"/api/item-{i:04d}/"},
                       "direct_response": {"status": 410, "body": {"inline_string": "Gone"}}} for i in range(n)]
            routes.append({"name": "api", "match": {"path_separated_prefix": "/api"},
                           "direct_response": {"status": 404, "body": {"inline_string": "Retired API"}}})
            routes += [{"name": f"feature-{i:04d}", "match": {"safe_regex": {"regex": f"/.*feature-{i:04d}.*"}},
                        "direct_response": {"status": 418, "body": {"inline_string": "Teapot"}}} for i in range(n)]
            real = ferrum_module._regex_verdict
            calls = [0]

            def counting(pattern, path):
                calls[0] += 1
                return real(pattern, path)

            with mock.patch.object(ferrum_module, "_regex_verdict", side_effect=counting):
                result, report, _ = self.envoy_with(routes)
            self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
            for i in (0, n - 1):
                self.assertEqual(self.guard_termination(result.config, f"=/api/item-{i:04d}")["status_code"], 404)
                self.assertIn("Retired API", json.dumps(self.guard_termination(result.config,
                                                                               f"=/api/item-{i:04d}")))
            # The regex routes stay live for the paths they match.
            self.assertTrue(any(proxy.get("listen_path") == "~/.*feature-0000.*" for proxy in proxies(result.config)))
            return calls[0]

        self.assertLess(run(100), 1000)
        self.assertLess(run(400), 4000)

    def test_envoy_routes_after_a_certain_regex_match_are_not_fetched(self):
        # The same shape with the common 404 as a regex route (`/api/item-[0-9]+`, which certainly matches every
        # bare path): the candidates after it are neither evaluated nor fetched (the index is read in source order,
        # lazily), so the entries read per guard stay bounded (quadratic before: 640,000 at 800 guards).
        from unittest import mock
        import ferrum_migration.ferrum as ferrum_module

        def run(n):
            routes = [{"name": f"item-{i:04d}", "match": {"prefix": f"/api/item-{i:04d}/"},
                       "direct_response": {"status": 410, "body": {"inline_string": "Gone"}}} for i in range(n)]
            routes.append({"name": "api", "match": {"safe_regex": {"regex": "/api/item-[0-9]+"}},
                           "direct_response": {"status": 404, "body": {"inline_string": "Retired API"}}})
            routes += [{"name": f"feature-{i:04d}", "match": {"safe_regex": {"regex": f"/.*feature-{i:04d}.*"}},
                        "direct_response": {"status": 418, "body": {"inline_string": "Teapot"}}} for i in range(n)]
            real = ferrum_module._BarePathIndex.ordered
            read = [0]

            def counting(index, bare):
                for entry in real(index, bare):
                    read[0] += 1
                    yield entry

            with mock.patch.object(ferrum_module._BarePathIndex, "ordered", counting):
                result, report, _ = self.envoy_with(routes)
            self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
            for i in (0, n - 1):
                self.assertIn("Retired API", json.dumps(self.guard_termination(result.config,
                                                                               f"=/api/item-{i:04d}")))
            self.assertTrue(any(proxy.get("listen_path") == "~/.*feature-0000.*" for proxy in proxies(result.config)))
            return read[0]

        self.assertLess(run(100), 1000)
        self.assertLess(run(400), 4000)
        self.assertLess(run(800), 8000)

        # On a named domain with default authority handling, Envoy may send requests for the host to another virtual
        # host: the lookup for one is made through the listener's virtual hosts by host, so with this single virtual
        # host it reads no route entry (it walked the shared regex bucket per guard before: 640,800 entries at 800
        # guards), and the copied 404 is not proven (error).
        def alternate(n, extra=()):
            routes = [{"name": f"item-{i:04d}", "match": {"prefix": f"/api/item-{i:04d}/"},
                       "direct_response": {"status": 410, "body": {"inline_string": "Gone"}}} for i in range(n)]
            routes.append({"name": "api", "match": {"safe_regex": {"regex": "/api/item-[0-9]+"}},
                           "direct_response": {"status": 404, "body": {"inline_string": "Retired API"}}})
            routes += [{"name": f"feature-{i:04d}", "match": {"safe_regex": {"regex": f"/.*feature-{i:04d}.*"}},
                        "direct_response": {"status": 418, "body": {"inline_string": "Teapot"}}} for i in range(n)]
            real = ferrum_module._BarePathIndex.iter_candidates
            read = [0]

            def counting(index, bare):
                for entry in real(index, bare):
                    read[0] += 1
                    yield entry

            with mock.patch.object(ferrum_module._BarePathIndex, "iter_candidates", counting):
                result, report, _ = self.envoy_with(routes, domains=["api.example.test"], extra_vhosts=list(extra))
            errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error"]
            self.assertEqual(len(errors), n)
            return read[0]

        self.assertEqual(alternate(100), 0)
        self.assertEqual(alternate(800), 0)

        # With a vhost_header every virtual host of the listener can be selected, and its routes are looked up in one
        # listener index: the guard's own virtual host's entries there are skipped, not read (every index entry read
        # is counted: 10,100 at N = 100 before, all of them the guard's own regex routes), and the copied 404 is
        # still not proven (error).
        def own_entries(n):
            routes = [{"name": f"item-{i:04d}", "match": {"prefix": f"/api/item-{i:04d}/"},
                       "direct_response": {"status": 410, "body": {"inline_string": "Gone"}}} for i in range(n)]
            routes.append({"name": "api", "match": {"safe_regex": {"regex": "/api/item-[0-9]+"}},
                           "direct_response": {"status": 404, "body": {"inline_string": "Retired API"}}})
            routes += [{"name": f"feature-{i:04d}", "match": {"safe_regex": {"regex": f"/.*feature-{i:04d}.*"}},
                        "direct_response": {"status": 418, "body": {"inline_string": "Teapot"}}} for i in range(n)]
            real_init = ferrum_module._BarePathLookup.__init__
            read = [0]

            class CountingList(list):
                def __iter__(self):
                    for item in list.__iter__(self):
                        read[0] += 1
                        yield item

                def __getitem__(self, position):
                    read[0] += 1
                    return list.__getitem__(self, position)

            def init(lookup, plan):
                real_init(lookup, plan)
                for index in lookup.routes_by_listener.values():
                    for owner in (index, index.regex):
                        if owner is None:
                            continue
                        owner.always = CountingList(owner.always)
                        for table in (owner.by_prefix, owner.by_prefix_folded, owner.by_suffix,
                                      owner.by_suffix_folded):
                            for key in table:
                                table[key] = CountingList(table[key])

            with mock.patch.object(ferrum_module._BarePathLookup, "__init__", init):
                result, report, _ = self.envoy_with(routes, domains=["api.example.test"],
                                                    route_config_fields={"vhost_header": "x-tenant-host"})
            errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error"]
            self.assertEqual(len(errors), n)
            return read[0]

        for n in (100, 400, 800):
            self.assertLessEqual(own_entries(n), 40 * n)
        # With other virtual hosts on the listener, only those whose hosts can overlap the guard's are read: a
        # virtual host for another name adds nothing per guard.
        other = {"name": "other", "domains": ["other.example.test"], "routes": [
            {"name": "other", "match": {"prefix": "/"}, "direct_response": {"status": 418}}]}
        self.assertEqual(alternate(400, [other]), 0)

        # N virtual hosts for distinct exact hosts, each with a `/api/` route, beside N virtual hosts that require
        # TLS for other names: the require_tls entries are read once, to index them by host, and each guard reads
        # only its own virtual host from the listener's host indexes (the entries were read per guard before:
        # 640,000 at N = 800).
        def disjoint(n):
            vhosts = [{"name": f"api-{i:04d}", "domains": [f"api-{i:04d}.example.test"], "routes": [
                {"name": f"api-{i:04d}", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}]}
                for i in range(1, n)]
            vhosts += [{"name": f"secure-{i:04d}", "domains": [f"secure-{i:04d}.example.test"], "require_tls": "ALL",
                        "routes": []} for i in range(n)]
            real_keys = ferrum_module._VhostHostIndex.keys
            real_init = ferrum_module._BarePathLookup.__init__
            keys_read, tls_read = [0], [0]

            class CountingList(list):
                def __iter__(self):
                    for item in list.__iter__(self):
                        tls_read[0] += 1
                        yield item

            def init(lookup, plan):
                # The route configuration's require_tls list (one object shared by its routes), counted as iterated.
                wrapped = {}
                for spec in plan.routes:
                    entries = spec.source_listener_preempting_vhosts
                    if entries:
                        if id(entries) not in wrapped:
                            wrapped[id(entries)] = CountingList(entries)
                        spec.source_listener_preempting_vhosts = wrapped[id(entries)]
                real_init(lookup, plan)

            def keys(index, guard_hosts, every=False):
                found = real_keys(index, guard_hosts, every)
                keys_read[0] += len(found)
                return found

            api = [{"name": "api-0000", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}]
            with mock.patch.object(ferrum_module._BarePathLookup, "__init__", init), \
                    mock.patch.object(ferrum_module._VhostHostIndex, "keys", keys):
                result, report, _ = self.envoy_with(api, domains=["api-0000.example.test"], extra_vhosts=vhosts)
            self.assertEqual([c for c in report.caveats if c.code == "trailing-slash-bare-path"], [])
            self.assertEqual(sum(c.code == "trailing-slash-prefix" for c in report.caveats), n)
            return tls_read[0], keys_read[0]

        for n in (100, 400, 800):
            tls_read, keys_read = disjoint(n)
            self.assertLessEqual(tls_read, n)
            self.assertLessEqual(keys_read, n)

        # With a vhost_header every virtual host of the listener can be selected: its routes are looked up in one
        # listener index, one path lookup per guard (N virtual hosts with one `/api-NNNN/` route each: it made
        # N - 1 per guard before, 639,200 at N = 800, none yielding a route).
        def by_header(n):
            vhosts = [{"name": f"api-{i:04d}", "domains": [f"api-{i:04d}.example.test"], "routes": [
                {"name": f"api-{i:04d}", "match": {"prefix": f"/api-{i:04d}/"}, "route": {"cluster": "users_service"}}]}
                for i in range(1, n)]
            real = ferrum_module._BarePathIndex.iter_candidates
            calls = [0]

            def counting(index, bare):
                calls[0] += 1
                yield from real(index, bare)

            api = [{"name": "api-0000", "match": {"prefix": "/api-0000/"}, "route": {"cluster": "users_service"}}]
            with mock.patch.object(ferrum_module._BarePathIndex, "iter_candidates", counting):
                result, report, _ = self.envoy_with(api, domains=["api-0000.example.test"], extra_vhosts=vhosts,
                                                    route_config_fields={"vhost_header": "x-tenant-host"})
            self.assertEqual([c for c in report.caveats if c.code == "trailing-slash-bare-path"], [])
            self.assertEqual(sum(c.code == "trailing-slash-prefix" for c in report.caveats), n)
            return calls[0]

        for n in (100, 400, 800):
            self.assertLessEqual(by_header(n), n)

    def test_envoy_port_qualified_virtual_host_404_is_not_copied(self):
        # Envoy matches the request authority's port against the domains: a virtual host for `api.example.test:8080`
        # answers only requests carrying that port, and one for `api.example.test` only requests without a port
        # (Envoy 1.39.1: authorities `api.example.test:8090`, and `api.example.test` for the first, reach the `*`
        # virtual host's 418), while Ferrum's guard matches the host whatever the port. The 404 body is not copied:
        # the guard answers Ferrum's generic 404 and the difference is an error. With
        # `ignore_port_in_host_matching: true` (or `strip_any_host_port: true`), Envoy selects the virtual host for
        # its domain without a port whatever the authority's port.
        # Envoy also compares the authority as received: `api.example.test.` (trailing dot) reaches the `*` virtual
        # host unless the connection manager sets `strip_trailing_host_dot: true`. And with the route configuration's
        # `vhost_header`, Envoy selects every virtual host by that header, whatever the authority. Only with ports
        # ignored, trailing dots removed and no vhost_header is the proven 404 copied.
        routes = [{"name": "api", "match": {"prefix": "/api/"},
                   "direct_response": {"status": 410, "body": {"inline_string": "Gone"}}},
                  {"name": "bare", "match": {"safe_regex": {"regex": "^/api$"}},
                   "direct_response": {"status": 404, "body": {"inline_string": "Retired API on port 8080"}}}]
        teapot = {"name": "rest", "domains": ["*"], "routes": [
            {"name": "rest", "match": {"prefix": "/"},
             "direct_response": {"status": 418, "body": {"inline_string": "Teapot"}}}]}
        dot = {"strip_trailing_host_dot": True}
        ignored = {"ignore_port_in_host_matching": True}
        port, trailing, header = "request authority's port", "does not match a domain without one", "x-tenant-host"
        dotted = "domain ending in a dot"
        for domains, hcm_fields, route_config_fields, reasons in (
                (["api.example.test:8080"], dot, None, {port}),
                (["api.example.test", "api.example.test:8080"], dot, None, {port}),
                (["api.example.test"], dot, None, {port}),
                (["api.example.test"], dot, {"ignore_port_in_host_matching": False}, {port}),
                (["api.example.test"], dict(dot, strip_matching_host_port=True), None, {port}),
                (["api.example.test:8080"], dot, ignored, {port}),
                (["api.example.test", "api.example.test:8080"], dict(dot, strip_any_host_port=True), None, {port}),
                # The authority's trailing dot.
                (["api.example.test"], None, None, {port, trailing}),
                (["api.example.test"], None, ignored, {trailing}),
                (["api.example.test"], {"strip_any_host_port": True, "strip_trailing_host_dot": False}, None,
                 {trailing}),
                # A domain ending in a dot (Envoy 1.39.1: with the dot stripped from the authority, neither
                # `api.example.test` nor `api.example.test.` reaches it).
                (["api.example.test."], dot, ignored, {dotted}),
                (["api.example.test.", "api.example.test:8080"], dot, ignored, {port, dotted}),
                (["api.example.test.:8080"], dot, None, {port, dotted}),
                # Another header selects the virtual host (the catch-all one too, next to a named one: below).
                (["api.example.test"], dot, dict(ignored, vhost_header="x-tenant-host"), {header})):
            with self.subTest(domains=domains, hcm=hcm_fields, route_config=route_config_fields):
                # Envoy allows one '*' domain per route configuration: no catch-all next to a '*' virtual host.
                result, report, _ = self.envoy_with(routes, domains=domains,
                                                    extra_vhosts=[] if "*" in domains else [teapot],
                                                    hcm_fields=hcm_fields, route_config_fields=route_config_fields)
                termination = self.guard_termination(result.config)
                self.assertEqual(termination["status_code"], 404)
                self.assertNotIn("Retired API", json.dumps(termination))
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(len(messages), 1, messages)
                self.assertEqual({r for r in (port, trailing, header, dotted) if r in messages[0]}, reasons, messages)
        # With a vhost_header and a named virtual host beside the catch-all, Envoy selects by the header: the
        # catch-all's 404 is not copied.
        named = {"name": "rest", "domains": ["other.example.test"], "routes": [
            {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 418}}]}
        result, report, _ = self.envoy_with(routes, domains=["*"], extra_vhosts=[named],
                                            route_config_fields={"vhost_header": "x-tenant-host"})
        self.assertNotIn("Retired API", json.dumps(self.guard_termination(result.config)))
        self.assertTrue(any(header in c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"))
        # Controls: ports ignored in host matching and trailing dots removed (or a catch-all virtual host without a
        # vhost_header; an empty vhost_header is unset; and a vhost_header on a route configuration with only the
        # catch-all, which Envoy returns before reading the header: Envoy 1.39.1 sends the custom 404 with the header
        # absent and with `x-tenant-host: other.test`): the proven 404 is copied, without an error.
        for domains, hcm_fields, route_config_fields in (
                (["api.example.test"], dot, ignored),
                (["api.example.test.", "api.example.test"], dot, ignored),  # the undotted domain takes every request
                (["api.example.test"], dict(dot, strip_any_host_port=True), None),
                (["*"], None, None),
                (["*"], None, {"vhost_header": ""}),
                (["*"], None, {"vhost_header": "x-tenant-host"})):
            with self.subTest(domains=domains, hcm=hcm_fields, route_config=route_config_fields):
                # Envoy allows one '*' domain per route configuration: no catch-all next to a '*' virtual host.
                result, report, _ = self.envoy_with(routes, domains=domains,
                                                    extra_vhosts=[] if "*" in domains else [teapot],
                                                    hcm_fields=hcm_fields, route_config_fields=route_config_fields)
                self.assertIn("Retired API on port 8080", json.dumps(self.guard_termination(result.config)))
                self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))

    def test_envoy_virtual_host_selection_misses_keep_the_generic_404(self):
        # When the requests Envoy may send elsewhere (another port, a trailing dot, another vhost_header value) reach
        # no route that may match the bare path, Envoy answers them with its own 404 for no route, as it answers the
        # bare path in this virtual host (Envoy 1.39.1 and Edge v1.0.1: 404 for `api.example.test`,
        # `api.example.test.`, `api.example.test:8080` and another host). The guard's generic 404 is proven: no
        # error. Another virtual host with no route for the bare path is a miss too; one with a route that may match
        # it is an error, and so is a 404 response copied from this virtual host (those requests get Envoy's own).
        api = [{"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}]
        other = {"name": "other", "domains": ["*"], "routes": [
            {"name": "other", "match": {"prefix": "/other/"}, "direct_response": {"status": 418}}]}
        catch_all = {"name": "rest", "domains": ["*"], "routes": [
            {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 418}}]}
        for extra, route_config_fields in (((), None), ((), {"vhost_header": "x-tenant-host"}), ((other,), None),
                                           ((other,), {"vhost_header": "x-tenant-host"})):
            with self.subTest(extra=len(extra), route_config=route_config_fields):
                result, report, _ = self.envoy_with(api, domains=["api.example.test"], extra_vhosts=list(extra),
                                                    route_config_fields=route_config_fields)
                self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
                self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
                self.assertIn("trailing-slash-prefix", codes(report, "info"))
        result, report, _ = self.envoy_with(api, domains=["api.example.test"], extra_vhosts=[catch_all])
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error")
        self.assertIn("another virtual host", caveat.message)
        self.assertIn("rest", caveat.message)
        copied = api + [{"name": "bare", "match": {"safe_regex": {"regex": "^/api$"}},
                         "direct_response": {"status": 404, "body": {"inline_string": "Retired API"}}}]
        result, report, _ = self.envoy_with(copied, domains=["api.example.test"])
        self.assertNotIn("Retired API", json.dumps(self.guard_termination(result.config)))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error")
        self.assertIn("reach no virtual host", caveat.message)
        # The same with a pass-through health_check filter matching /api (a 404 with exceptions): Envoy 1.39.1 sends
        # Retired API for `api.example.test` and its own empty 404 for `api.example.test.` and
        # `api.example.test:8080`, so the response is not copied either.
        health = {"name": "envoy.filters.http.health_check", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck",
            "pass_through_mode": True, "headers": [{"name": ":path", "string_match": {"exact": "/api"}}]}}
        result, report, _ = self.envoy_with(copied, health, domains=["api.example.test"])
        self.assertNotIn("Retired API", json.dumps(self.guard_termination(result.config)))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error")
        self.assertIn("reach no virtual host", caveat.message)
        # Another virtual host that requires TLS redirects a plaintext request to HTTPS before matching routes, even
        # without any (Envoy 1.39.1: 301 for `api.example.test.` and `api.example.test:8080`, which select the `*`
        # one, and 301 for `api.example.test.` with a virtual host for `api.example.test.`, which Ferrum's guard
        # matches as `api.example.test`): an error. One for another host is never selected for the guard's host: no
        # error.
        for domains, error in ((["*"], True), (["api.example.test."], True), (["other.example.test"], False),
                               (["other.example.test."], False)):
            with self.subTest(tls_domains=domains):
                tls_only = {"name": "secure", "domains": domains, "require_tls": "ALL", "routes": []}
                result, report, _ = self.envoy_with(api, domains=["api.example.test"], extra_vhosts=[tls_only])
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                if error:
                    self.assertTrue(any("require_tls" in m and "secure" in m for m in messages), messages)
                else:
                    self.assertEqual(messages, [])
        # require_tls as its enum number (Envoy 1.39.1 accepts `require_tls: 2` and redirects `api.example.test.`
        # with 301), EXTERNAL_ONLY (1) too; NONE (0) does not redirect.
        for value, error in (("ALL", True), (2, True), ("EXTERNAL_ONLY", True), (1, True), ("NONE", False),
                             (0, False)):
            with self.subTest(require_tls=value):
                tls_only = {"name": "secure", "domains": ["api.example.test."], "require_tls": value, "routes": []}
                result, report, _ = self.envoy_with(api, domains=["api.example.test"], extra_vhosts=[tls_only])
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(any("require_tls" in m and "secure" in m for m in messages), error, messages)
        # A domain no request authority carries is never selected: with request ports stripped
        # (`ignore_port_in_host_matching: true`), a domain with a port (Envoy 1.39.1 and Edge v1.0.1: 404 for
        # `api.example.test`, `api.example.test.`, `api.example.test:8888` and `api.example.test.:8888`); with
        # `strip_trailing_host_dot: true`, a domain ending in a dot. With ports kept, the port-qualified one is selected
        # for that port: an error.
        # With `strip_matching_host_port: true` the connection manager removes the listener's own port (8080) from
        # the authority: a domain with that port is never selected (Envoy 1.39.1: 404 with or without `:8080`), one
        # with another port is (301 for `api.example.test:8888`).
        for domain, route_config_fields, hcm_fields, error in (
                ("api.example.test:8888", {"ignore_port_in_host_matching": True}, None, False),
                ("api.example.test:8888", None, None, True),
                ("api.example.test.", None, {"strip_trailing_host_dot": True}, False),
                ("api.example.test:8080", None, {"strip_matching_host_port": True}, False),
                ("api.example.test:8888", None, {"strip_matching_host_port": True}, True)):
            with self.subTest(unreachable=domain, route_config=route_config_fields, hcm=hcm_fields):
                tls_only = {"name": "secure", "domains": [domain], "require_tls": "ALL", "routes": []}
                result, report, _ = self.envoy_with(api, domains=["api.example.test"], extra_vhosts=[tls_only],
                                                    route_config_fields=route_config_fields, hcm_fields=hcm_fields)
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(any("require_tls" in m and "secure" in m for m in messages), error, messages)
                if not error:
                    self.assertIn("trailing-slash-prefix", codes(report, "info"))
        # The guard's own virtual host when no request authority selects it (its only domain has a port, and request
        # ports are stripped): its routes answer nothing, a later `/` 418 route included (Envoy 1.39.1 and Edge
        # v1.0.1: 404 for `api.example.test`, `api.example.test.` and `api.example.test:8888`), so the generic guard
        # is proven: no error.
        fallback = [{"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}},
                    {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 418}}]
        result, report, _ = self.envoy_with(fallback, domains=["api.example.test:8888"],
                                            route_config_fields={"ignore_port_in_host_matching": True})
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        # Listing both spellings of the host (`api.example.test` and `api.example.test.`) makes a dotted authority
        # select this virtual host too (Envoy 1.39.1 and Edge v1.0.1: 404 for either spelling, with or without a
        # port, next to a `*` virtual host's `/` 418): with ports ignored, no selection reason and no error; with one
        # spelling, the catch-all can answer the dotted one (an error).
        for domains, error in ((["api.example.test", "api.example.test."], False), (["api.example.test"], True)):
            with self.subTest(dotted_alias=domains):
                result, report, _ = self.envoy_with(api, domains=domains, extra_vhosts=[catch_all],
                                                    route_config_fields={"ignore_port_in_host_matching": True})
                self.assertEqual("trailing-slash-bare-path" in codes(report, "error"), error)
        # A virtual host with a match tree (`matcher`) instead of routes is not read, so it may answer: Envoy 1.39.1
        # answers 418 from its `on_no_match` route for `api.example.test.` and `api.example.test:8888`, where Edge
        # v1.0.1 answers the guard's 404. An error; one for another host is never selected.
        tree = {"on_no_match": {"action": {"name": "route", "typed_config": {
            "@type": "type.googleapis.com/envoy.config.route.v3.Route", "match": {"prefix": "/"},
            "direct_response": {"status": 418, "body": {"inline_string": "Alternate match tree"}}}}}}
        for domains, error in ((["*"], True), (["other.example.test"], False)):
            with self.subTest(matcher_domains=domains):
                fallback = {"name": "fallback-tree", "domains": domains, "matcher": tree}
                result, report, _ = self.envoy_with(api, domains=["api.example.test"], extra_vhosts=[fallback])
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(any("match tree" in m and "fallback-tree" in m for m in messages), error, messages)
                # The match tree itself is not migrated (Envoy 1.39.1 answers 418 for `other.test` too): an error.
                self.assertIn("envoy-vhost-matcher", codes(report, "error"))
        # The same for another virtual host with a route that may match the bare path: one for `api.example.test.`
        # takes the authority `api.example.test.` (a 418 there), which Ferrum's guard answers: an error.
        for domains, error in ((["api.example.test."], True), (["other.example.test."], False)):
            with self.subTest(other_domains=domains):
                dotted = dict(catch_all, domains=domains)
                result, report, _ = self.envoy_with(api, domains=["api.example.test"], extra_vhosts=[dotted])
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                if error:
                    self.assertTrue(any("another virtual host" in m and "rest" in m for m in messages), messages)
                else:
                    self.assertEqual(messages, [])

    def test_envoy_wildcard_guard_reads_only_overlapping_virtual_hosts(self):
        # A guard on a wildcard host is checked against the other virtual hosts whose hosts can overlap it, not every
        # virtual host of the listener: Envoy 1.39.1 and Edge v1.0.1 both answer 404 for `GET /api` with
        # `a.example.test`, `a.example.test.` and `a.example.test:8080`, and 418 on `a.separate.test`, for a `/api/`
        # route on `*.example.test` and a `/` direct 418 on `*.separate.test`. No error then; a virtual host for a
        # host under the wildcard, or for a wildcard covering it, can take those requests (a narrower wildcard
        # under it refuses the route: nested-wildcard-scope).
        api = [{"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}]
        for domains, error in ((["*.separate.test"], False), (["example.test"], False), (["a.separate.test"], False),
                               (["a.example.test"], True), (["a.example.test."], True),
                               (["*.test"], True), (["*.example.test."], True)):
            with self.subTest(other=domains):
                other = {"name": "rest", "domains": domains, "routes": [
                    {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 418}}]}
                result, report, _ = self.envoy_with(api, domains=["*.example.test"], extra_vhosts=[other])
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                if error:
                    self.assertTrue(any("another virtual host" in m and "rest" in m for m in messages), messages)
                else:
                    self.assertEqual(messages, [])
                    self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
                    self.assertIn("trailing-slash-prefix", codes(report, "info"))
        # With a vhost_header, Envoy selects every virtual host by that header: the disjoint one counts.
        other = {"name": "rest", "domains": ["*.separate.test"], "routes": [
            {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 418}}]}
        result, report, _ = self.envoy_with(api, domains=["*.example.test"], extra_vhosts=[other],
                                            route_config_fields={"vhost_header": "x-tenant-host"})
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))

    def test_envoy_more_specific_virtual_host_preempts_an_unconditioned_guard(self):
        # Envoy selects an exact domain before a wildcard and anything before the `*` catch-all, so a guard whose own
        # virtual host has no selection reason (a catch-all, or a wildcard listed with and without the dot under
        # ignore_port_in_host_matching) still loses some requests for its hosts to a more specific virtual host. One
        # that redirects plaintext to HTTPS (require_tls) answers them before routes, even with none: Envoy 1.39.1
        # answers 301 for `GET /api` with `api.example.test` next to a `*` `/api/` 410 route, and 301 for
        # `api.example.test.` only next to `*.example.test`/`*.example.test.` (404 for `api.example.test`,
        # `x.example.test` and `api.example.test:8888`), where Edge v1.0.1 answers the guard's 404: an error. A less
        # specific one (a catch-all next to a wildcard, a shorter wildcard), or one for disjoint hosts, never takes
        # them: no error.
        api = [{"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}}]
        ignore_ports = {"ignore_port_in_host_matching": True}
        wildcard = ["*.example.test", "*.example.test."]
        for guard_domains, tls_domains, error in (
                (["*"], ["api.example.test"], True), (["*"], ["*.example.test"], True),
                (wildcard, ["api.example.test."], True), (wildcard, ["api.example.test"], True),
                (wildcard, ["*"], False), (wildcard, ["*.test"], False),
                (wildcard, ["api.other.test"], False)):
            with self.subTest(guard=guard_domains, tls=tls_domains):
                tls_only = {"name": "secure", "domains": tls_domains, "require_tls": "ALL", "routes": []}
                result, report, _ = self.envoy_with(api, domains=guard_domains, extra_vhosts=[tls_only],
                                                    route_config_fields=ignore_ports)
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(any("more specific virtual host" in m and "require_tls" in m and "secure" in m
                                     for m in messages), error, messages)
                if not error:
                    self.assertEqual(messages, [])
                    self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
        # A narrower wildcard under the guard's refuses the route itself (nested-wildcard-scope): no guard.
        result, report, _ = self.envoy_with(api, domains=wildcard, extra_vhosts=[
            {"name": "secure", "domains": ["*.a.example.test"], "require_tls": "ALL", "routes": []}],
            route_config_fields=ignore_ports)
        self.assertIn("nested-wildcard-scope", codes(report, "error"))
        # The same with an unread match tree; a domain no authority selects (a port, with ports ignored) is no
        # preemption.
        tree = {"on_no_match": {"action": {"name": "route", "typed_config": {
            "@type": "type.googleapis.com/envoy.config.route.v3.Route", "match": {"prefix": "/"},
            "direct_response": {"status": 418}}}}}
        result, report, _ = self.envoy_with(api, domains=["*"], extra_vhosts=[
            {"name": "tree", "domains": ["api.example.test"], "matcher": tree}])
        self.assertTrue(any("more specific virtual host" in c.message and "match tree" in c.message
                            for c in report.caveats if c.code == "trailing-slash-bare-path"))
        result, report, _ = self.envoy_with(api, domains=["*"], extra_vhosts=[
            {"name": "secure", "domains": ["api.example.test:8888"], "require_tls": "ALL", "routes": []}],
            route_config_fields=ignore_ports)
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))

    def test_envoy_tls_listener_require_tls_reads_the_forwarded_proto(self):
        # On a TLS listener Envoy's require_tls checks X-Forwarded-Proto, which the connection manager keeps from the
        # client unless it sets use_remote_address without trusted hops: Envoy 1.39.1 answers 301 for `GET /api`
        # with `X-Forwarded-Proto: http` on `secure.example.test` (a more specific `require_tls: ALL` virtual host
        # without routes next to a `*` `/api/` 410), and 404 without the header or for another host; with
        # use_remote_address 404 always, and with it plus xff_num_trusted_hops: 1 the 301 again. The same for the
        # guard's own virtual host when it requires TLS (301 with the header). Edge v1.0.1 answers 404.
        import yaml
        from helpers import read_fixture
        api = [{"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}}]

        def tls_listener(vhosts, hcm_fields=None):
            doc = yaml.safe_load(read_fixture("envoy", "envoy.yaml"))
            chain = doc["static_resources"]["listeners"][0]["filter_chains"][0]
            chain["transport_socket"] = {"name": "envoy.transport_sockets.tls", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                "common_tls_context": {"tls_certificates": [{
                    "certificate_chain": {"filename": "/etc/envoy/cert.pem"},
                    "private_key": {"filename": "/etc/envoy/key.pem"}}]}}}
            hcm = chain["filters"][0]["typed_config"]
            hcm.update(hcm_fields or {})
            hcm["route_config"]["virtual_hosts"] = vhosts
            return migrate("envoy", yaml.safe_dump(doc))
        secure = {"name": "secure", "domains": ["secure.example.test"], "require_tls": "ALL", "routes": []}
        for hcm_fields, error in ((None, True), ({"use_remote_address": True}, False),
                                  ({"use_remote_address": True, "xff_num_trusted_hops": 1}, True)):
            with self.subTest(hcm=hcm_fields):
                result, report, _ = tls_listener([{"name": "any", "domains": ["*"], "routes": api}, secure],
                                                 hcm_fields)
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(any("X-Forwarded-Proto" in m and "secure" in m for m in messages), error, messages)
                if not error:
                    self.assertEqual(messages, [])
        for value, error in (("ALL", True), ("EXTERNAL_ONLY", True), ("NONE", False)):
            with self.subTest(own=value):
                result, report, _ = tls_listener([{"name": "own", "domains": ["*"], "require_tls": value,
                                                   "routes": api}])
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(any("own virtual host" in m and "X-Forwarded-Proto" in m for m in messages), error,
                                 messages)
        # The connection manager's scheme_header_transformation sets the scheme and X-Forwarded-Proto after that:
        # Envoy 1.39.1 answers 301 for every request to `secure.example.test` with `http` (with use_remote_address,
        # and whatever the client sends), and 404 with `https` (even with a client `X-Forwarded-Proto: http`).
        for hcm_fields, error in (
                ({"use_remote_address": True, "scheme_header_transformation": {"scheme_to_overwrite": "http"}}, True),
                ({"scheme_header_transformation": {"scheme_to_overwrite": "http"}}, True),
                ({"useRemoteAddress": True, "schemeHeaderTransformation": {"schemeToOverwrite": "http"}}, True),
                ({"scheme_header_transformation": {"scheme_to_overwrite": "https"}}, False),
                ({"use_remote_address": True, "xff_num_trusted_hops": 1,
                  "scheme_header_transformation": {"scheme_to_overwrite": "https"}}, False),
                ({"use_remote_address": True, "scheme_header_transformation": {"scheme_to_overwrite": ""}}, False)):
            with self.subTest(overwrite=hcm_fields):
                result, report, _ = tls_listener([{"name": "any", "domains": ["*"], "routes": api}, secure],
                                                 hcm_fields)
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(any("secure" in m and "X-Forwarded-Proto" in m for m in messages), error, messages)
                if error:
                    self.assertTrue(any("scheme_header_transformation" in m for m in messages), messages)
                else:
                    self.assertEqual(messages, [])
        overwrite_http = {"use_remote_address": True,
                          "scheme_header_transformation": {"scheme_to_overwrite": "http"}}
        result, report, _ = tls_listener([{"name": "own", "domains": ["*"], "require_tls": "ALL", "routes": api}],
                                         overwrite_http)
        self.assertTrue(any("own virtual host" in c.message and "scheme_header_transformation" in c.message
                            for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error"))
        # On a plaintext listener `https` suppresses the redirect too (Envoy 1.39.1: 404 for secure.example.test);
        # `http` keeps it.
        for overwrite, error in (("https", False), ("http", True)):
            with self.subTest(plaintext_overwrite=overwrite):
                result, report, _ = self.envoy_with(api, extra_vhosts=[secure], hcm_fields={
                    "scheme_header_transformation": {"scheme_to_overwrite": overwrite}})
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(any("secure" in m for m in messages), error, messages)
        # ... and the require_tls virtual host's routes answer plaintext requests there (Envoy 1.39.1: 418 from its
        # `/` route for GET /api on secure.example.test), so they are converted for plaintext like any other: the
        # route is not refused, and Ferrum prefers it to the catch-all's guard for that host.
        teapot = dict(secure, routes=[{"name": "teapot", "match": {"prefix": "/"},
                                       "direct_response": {"status": 418, "body": {"inline_string": "Teapot"}}}])
        retired = api + [{"name": "retired", "match": {"safe_regex": {"regex": "^/api$"}},
                          "direct_response": {"status": 404, "body": {"inline_string": "Retired API"}}}]
        for overwrite, served in (("https", True), (None, False)):
            with self.subTest(plaintext_named_route=overwrite):
                fields = {"scheme_header_transformation": {"scheme_to_overwrite": overwrite}} if overwrite else None
                result, report, _ = self.envoy_with(retired, extra_vhosts=[teapot], hcm_fields=fields)
                teapot_refused = any(c.code == "route-refused" and "teapot" in c.ref for c in report.caveats)
                live = [p for p in proxies(result.config) if "secure.example.test" in (p.get("hosts") or [])]
                self.assertEqual(bool(live) and not teapot_refused, served, (live, teapot_refused))
        # EXTERNAL_ONLY redirects only external-classified requests (Envoy 1.39.1: an internal peer gets the route's
        # 404 under an http overwrite), so the reason says so; ALL redirects every request.
        for value, wording in (("ALL", "redirects every request to HTTPS"),
                               ("EXTERNAL_ONLY", "classifies as external")):
            with self.subTest(overwrite_wording=value):
                result, report, _ = tls_listener([{"name": "own", "domains": ["*"], "require_tls": value,
                                                   "routes": api}], overwrite_http)
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertTrue(any(wording in m for m in messages), messages)
                if value == "EXTERNAL_ONLY":
                    self.assertFalse(any("redirects every request to HTTPS" in m for m in messages), messages)

    def test_envoy_connection_manager_processing_before_route_lookup_keeps_the_404_uncertain(self):
        # An original IP detection extension that rejects (custom_header with reject_with_status): Envoy 1.39.1
        # answers GET /api with 400 without the header and 404 with an address; Edge v1.0.1 answers 404. Early
        # header mutations, not read, change headers before route lookup. Controls: custom_header without
        # reject_with_status and the xff extension do not reject.
        api = [{"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}}]
        custom = "type.googleapis.com/envoy.extensions.http.original_ip_detection.custom_header.v3.CustomHeaderConfig"
        xff = "type.googleapis.com/envoy.extensions.http.original_ip_detection.xff.v3.XffConfig"

        def detection(typed):
            return {"original_ip_detection_extensions": [{"name": "detect", "typed_config": typed}]}
        for fields, error in (
                (detection({"@type": custom, "header_name": "x-original-ip",
                            "reject_with_status": {"code": "BadRequest"}}), True),
                (detection({"@type": "type.googleapis.com/example.v3.Unknown"}), True),
                ({"early_header_mutation_extensions": [{"name": "mutate", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.http.early_header_mutation.header_mutation.v3."
                             "HeaderMutation"}}]}, True),
                (detection({"@type": custom, "header_name": "x-original-ip"}), False),
                (detection({"@type": xff, "xff_num_trusted_hops": 1}), False),
                (None, False)):
            with self.subTest(fields=fields):
                result, report, _ = self.envoy_with(api, hcm_fields=fields)
                errors = [c.message for c in report.caveats
                          if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(bool(errors), error, errors)
                self.assertEqual("envoy-hcm-pre-route" in codes(report, "warning"), error)
                if error:
                    self.assertTrue(all("before route lookup" in m for m in errors), errors)
                else:
                    self.assertIn("trailing-slash-prefix", codes(report, "info"))

    def test_envoy_more_specific_lookup_stops_at_the_first_answer(self):
        # A wildcard virtual host (`*.example.test` and `*.example.test.`, ports ignored) with N disjoint `/aNNNN/`
        # routes beside N `require_tls` virtual hosts for exact hosts under it: each guard reads virtual hosts lazily
        # and stops at the first that answers (it materialized all N per guard before: 640,000 at N = 800).
        # Every entry read from the index's lists is counted, so an eager lookup that builds its whole answer counts
        # all of it even when its caller reads only the first key.
        from unittest import mock
        from ferrum_migration import ferrum as ferrum_module
        real_init = ferrum_module._VhostHostIndex.__init__
        real_under = ferrum_module._VhostHostIndex._under

        def overlapping(n):
            visited = [0]

            class CountingList(list):
                def __iter__(self):
                    for item in super().__iter__():
                        visited[0] += 1
                        yield item

            class CountingDict(dict):
                def setdefault(self, key, default=None):
                    if default is not None and not isinstance(default, list):
                        return super().setdefault(key, default)  # (not a list of virtual hosts: a position)
                    return super().setdefault(key, CountingList(default or ()))

            def counting_init(index, *args):
                real_init(index, *args)
                for name, value in list(vars(index).items()):
                    if isinstance(value, list):
                        setattr(index, name, CountingList(value))
                    elif isinstance(value, dict):
                        setattr(index, name, CountingDict(value))

            def counting_under(index, wildcard, suffix):
                # (The domain-suffix tables are built on the first wildcard lookup: their entries are counted as read.)
                return CountingList(real_under(index, wildcard, suffix))
            routes = [{"name": f"a{i:04d}", "match": {"prefix": f"/a{i:04d}/"}, "direct_response": {"status": 410}}
                      for i in range(n)]
            vhosts = [{"name": f"secure-{i:04d}", "domains": [f"s{i:04d}.example.test"], "require_tls": "ALL",
                       "routes": []} for i in range(n)]
            with mock.patch.object(ferrum_module._VhostHostIndex, "__init__", counting_init), \
                    mock.patch.object(ferrum_module._VhostHostIndex, "_under", counting_under):
                result, report, _ = self.envoy_with(routes, domains=["*.example.test", "*.example.test."],
                                                    extra_vhosts=vhosts,
                                                    route_config_fields={"ignore_port_in_host_matching": True})
            self.assertEqual(sum(c.code == "trailing-slash-bare-path" and c.severity == "error"
                                 for c in report.caveats), n)
            return visited[0]
        for n in (100, 400, 800):
            self.assertLessEqual(overlapping(n), 2 * n)

    def test_envoy_compressed_404_is_reported_when_copied(self):
        # With the connection manager's gzip compressor, Envoy 1.39.1 compresses an 1,800-byte text/plain direct 404
        # selected for the bare path (Content-Encoding: gzip and Vary: Accept-Encoding for a client accepting gzip;
        # Vary alone otherwise), while the copied guard response is sent uncompressed: a response difference.
        gzip = {"name": "envoy.filters.http.compressor", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor",
            "compressor_library": {"name": "gzip", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip"}}}}
        routes = [{"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}},
                  {"name": "bare", "match": {"safe_regex": {"regex": "^/api$"}},
                   "direct_response": {"status": 404, "body": {"inline_string": "R" * 1800}}}]
        result, report, _ = self.envoy_with(routes, gzip)
        self.assertTrue(any("compress" in c.message and "Vary" in c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path-response"))
        result, report, _ = self.envoy_with(routes)
        self.assertFalse(any("compress" in c.message for c in report.caveats
                             if c.code == "trailing-slash-bare-path-response"))

    def test_envoy_vhost_header_reachability_follows_the_route_configuration_port_stripping(self):
        # With a vhost_header, Envoy compares that header's value with the domains after the route configuration's
        # ignore_port_in_host_matching removes its port (the connection manager's rewrites apply to the authority
        # only): a `require_tls` virtual host whose only domain has a port is then never selected. Envoy 1.39.1 and
        # Edge v1.0.1 both answer 404 for `GET /api` with x-tenant-host `other.example.test:8888`,
        # `other.example.test` and `api.example.test`: the guard's 404 stays (the vhost_header reason itself is still
        # reported, since Ferrum matches the Host). With ports kept, Envoy answers 301 for `other.example.test:8888`:
        # the secure virtual host is named. strip_any_host_port (a connection manager rewrite) does not make it
        # unreachable.
        api = [{"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}}]
        tls_only = {"name": "secure", "domains": ["other.example.test:8888"], "require_tls": "ALL", "routes": []}
        for route_config_fields, hcm_fields, named in (
                ({"vhost_header": "x-tenant-host", "ignore_port_in_host_matching": True}, None, False),
                ({"vhost_header": "x-tenant-host"}, None, True),
                ({"vhost_header": "x-tenant-host"}, {"strip_any_host_port": True}, True)):
            with self.subTest(route_config=route_config_fields, hcm=hcm_fields):
                result, report, _ = self.envoy_with(api, domains=["api.example.test"], extra_vhosts=[tls_only],
                                                    route_config_fields=route_config_fields, hcm_fields=hcm_fields)
                messages = [c.message for c in report.caveats
                            if c.code == "trailing-slash-bare-path" and c.severity == "error"]
                self.assertEqual(any("secure" in m for m in messages), named, messages)
        # A route of a virtual host no header value selects is not looked up either (the listener index holds only
        # reachable virtual hosts' routes).
        rest = {"name": "rest", "domains": ["other.example.test:8888"], "routes": [
            {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 418}}]}
        result, report, _ = self.envoy_with(api, domains=["api.example.test"], extra_vhosts=[rest],
                                            route_config_fields={"vhost_header": "x-tenant-host",
                                                                 "ignore_port_in_host_matching": True})
        self.assertFalse(any("rest" in c.message for c in report.caveats if c.code == "trailing-slash-bare-path"))

    def test_envoy_reachable_domains_keep_first_seen_order_in_linear_time(self):
        # A virtual host's reachable hosts are deduplicated in first-seen order with a set (on 5566cbf each host scanned
        # the hosts kept so far: 20,000 distinct domains took 0.76 seconds). Aliases that reduce to one host after
        # port handling (a port Ferrum's host matching drops, a letter case) are kept once; a port the request
        # authority never carries leaves the domain out.
        import time
        api = [{"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}]
        _, _, plan = self.envoy_with(api, domains=["b.example.test:8080", "a.example.test", "B.example.test",
                                                   "a.example.test:9090", "c.example.test"])
        route = next(r for r in plan.routes if r.path == "/api")
        self.assertEqual(route.source_vhost_reachable_hosts, ["b.example.test", "a.example.test", "c.example.test"])
        _, _, plan = self.envoy_with(api, domains=["b.example.test:8080", "a.example.test", "a.example.test:9090"],
                                     route_config_fields={"ignore_port_in_host_matching": True})
        route = next(r for r in plan.routes if r.path == "/api")
        self.assertEqual(route.source_vhost_reachable_hosts, ["a.example.test"])
        from unittest import mock
        from ferrum_migration.sources import envoy as envoy_source
        spent = []
        inner = envoy_source._Envoy.run

        def timed(self):
            started = time.monotonic()
            try:
                return inner(self)
            finally:
                spent.append(time.monotonic() - started)

        domains = [f"h{k}.example.test" for k in range(40000)] + [f"H{k}.example.test:8080" for k in range(0, 40000, 7)]
        with mock.patch.object(envoy_source._Envoy, "run", timed):
            _, _, plan = self.envoy_with(api, domains=domains)
        route = next(r for r in plan.routes if r.path == "/api")
        self.assertEqual(len(route.source_vhost_reachable_hosts), 40000)
        self.assertEqual(route.source_vhost_reachable_hosts[:2], ["h0.example.test", "h1.example.test"])
        self.assertLess(spent[0], 1.0)  # the translation alone (4.5 seconds on 5566cbf)

    def test_envoy_cookie_condition_is_not_an_unconditional_answer(self):
        # Envoy 1.39.1 matches a route's `cookies` against the request: next to a `/api/` 410 route, a `^/api$`
        # direct 404 ("Cookie retirement") with `cookies: [{name: retired, string_match: {exact: "yes"}}]` and a later
        # `/.*` 418, it answers 418 for `GET /api` without the cookie (or with `retired=no`) and the 404 with
        # `retired=yes`. Edge v1.0.1 answered the copied 404 for all three. The cookie condition cannot be expressed:
        # the route is refused, and so is any other match field this conversion does not read.
        routes = [{"name": "api", "match": {"prefix": "/api/"},
                   "direct_response": {"status": 410, "body": {"inline_string": "Gone"}}},
                  {"name": "cookie", "match": {"safe_regex": {"regex": "^/api$"},
                                               "cookies": [{"name": "retired", "string_match": {"exact": "yes"}}]},
                   "direct_response": {"status": 404, "body": {"inline_string": "Cookie retirement"}}},
                  {"name": "rest", "match": {"safe_regex": {"regex": "/.*"}},
                   "direct_response": {"status": 418, "body": {"inline_string": "Teapot"}}}]
        result, report, _ = self.envoy_with(routes)
        self.assertNotIn("Cookie retirement", json.dumps(result.config))
        self.assertTrue(any("matches on cookies" in c.message for c in report.caveats if c.code == "route-refused"))
        unknown = [dict(routes[0]), {"name": "future", "match": {"prefix": "/x/", "future_condition": {"a": 1}},
                                     "direct_response": {"status": 404}}]
        result, report, _ = self.envoy_with(unknown)
        self.assertTrue(any("matches on future_condition, which this conversion does not read" in c.message
                            for c in report.caveats if c.code == "route-refused"))

    def test_envoy_copied_404_reports_other_spellings_of_the_bare_path(self):
        # Ferrum canonicalizes the request path before routing, so the guard's exact route for /api also answers
        # /ap%69 (Edge v1.0.1), while Envoy 1.39 matches `^/api$` against the path as received (no normalize_path):
        # /ap%69 reaches the catch-all's 418 there. The copied 404 is reported as reaching those spellings too.
        routes = [{"name": "api", "match": {"prefix": "/api/"},
                   "direct_response": {"status": 410, "body": {"inline_string": "Gone"}}},
                  {"name": "bare", "match": {"safe_regex": {"regex": "^/api$"}},
                   "direct_response": {"status": 404, "body": {"inline_string": "Retired API"}}},
                  {"name": "rest", "match": {"safe_regex": {"regex": "/.*"}},
                   "direct_response": {"status": 418, "body": {"inline_string": "Teapot"}}}]
        result, report, _ = self.envoy_with(routes)
        self.assertIn("Retired API", json.dumps(self.guard_termination(result.config)))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-spelling")
        self.assertEqual(caveat.severity, "warning")
        self.assertIn("/ap%69 matches too", caveat.message)
        self.assertIn("bare", caveat.message)
        self.assertIn("decodes percent-escapes", caveat.message)
        self.assertNotIn("dot segment", caveat.message)
        # A bare path without a letter or digit: the example encodes its last other character (Edge v1.0.1 answers
        # /%2D from the guard, and rejects /-/. with 400, so a dot segment is no example).
        punctuation = [{"name": "dash", "match": {"prefix": "/-/"},
                        "direct_response": {"status": 410, "body": {"inline_string": "Gone"}}},
                       {"name": "bare", "match": {"safe_regex": {"regex": "^/-$"}},
                        "direct_response": {"status": 404, "body": {"inline_string": "Retired dash"}}},
                       routes[2]]
        result, report, _ = self.envoy_with(punctuation)
        self.assertIn("Retired dash", json.dumps(self.guard_termination(result.config, "=/-")))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-spelling")
        self.assertIn("so /%2D matches too", caveat.message)
        self.assertNotIn("/-/.", caveat.message)
        # Control: the generic 404 (no copied response) carries no such warning.
        result, report, _ = self.envoy_with([routes[0], routes[2]])
        self.assertNotIn("trailing-slash-bare-path-spelling", codes(report))

    def test_envoy_generic_404_reports_routes_a_spelling_of_the_bare_path_can_reach(self):
        # One catch-all virtual host (normalize_path false): `prefix: /api/` (410), then a route that matches a
        # percent-encoded spelling of /api but not /api itself. Envoy 1.39.1 answers /api with 404 and /ap%69 with
        # 418 from `^/ap[^i]69$`; Edge v1.0.1 decodes /ap%69 to /api and the guard answers it 404. The 404 is not
        # proven for every request the guard receives: reported (warning), naming the route and a spelling.
        api = {"name": "api", "match": {"prefix": "/api/"},
               "direct_response": {"status": 410, "body": {"inline_string": "Gone"}}}

        def teapot(match):
            return {"name": "teapot", "match": match,
                    "direct_response": {"status": 418, "body": {"inline_string": "Teapot"}}}

        # (Routes whose path holds a literal percent-escape are refused with the routes they overlap: not migrated.)
        for match, example in (({"safe_regex": {"regex": "^/ap[^i]69$"}}, "/ap%69"),
                               ({"safe_regex": {"regex": "^/[^a]61pi$"}}, "/%61pi"),
                               ({"safe_regex": {"regex": "(?i)^/AP[^I]69$"}}, "/ap%69"),
                               ({"safe_regex": {"regex": "^/ap.69$"}}, "/ap%69"),
                               ({"safe_regex": {"regex": "^/[^a]61[^p]70[^i]69$"}}, None)):
            with self.subTest(match=match):
                result, report, _ = self.envoy_with([api, teapot(match)])
                self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
                self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
                self.assertIn("can match envoy route 'teapot'", caveat.message)
                self.assertIn("does not match /api itself", caveat.message)
                if example:
                    self.assertIn(f"(such as {example!r})", caveat.message)
                self.assertNotIn("trailing-slash-prefix", codes(report))
        # Controls: matchers no request the guard receives satisfies (another path, /ap%6A is /apj, an encoded '/'
        # that Edge v1.0.1 answers 400, another letter case in a case-sensitive pattern), and the same route after a
        # '/' catch-all that answers every spelling first.
        for match in ({"safe_regex": {"regex": "^/zzz[^i]69$"}}, {"safe_regex": {"regex": "^/ap[^i]6[Aa]$"}},
                      {"safe_regex": {"regex": "^/AP[^I]69$"}}, {"safe_regex": {"regex": "^/api/.*$"}}):
            with self.subTest(control=match):
                result, report, _ = self.envoy_with([api, teapot(match)])
                self.assertNotIn("trailing-slash-bare-path-404", codes(report))
                self.assertIn("trailing-slash-prefix", codes(report, "info"))
        section = {"name": "section", "match": {"prefix": "/section/api/"},
                   "direct_response": {"status": 410, "body": {"inline_string": "Gone"}}}
        result, report, _ = self.envoy_with([section, teapot({"safe_regex": {"regex": "^/section[^/]2[Ff]api$"}})])
        self.assertNotIn("trailing-slash-bare-path-404", codes(report))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        catch_all = {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 404}}
        result, report, _ = self.envoy_with([api, catch_all, teapot({"safe_regex": {"regex": "^/ap[^i]69$"}})])
        self.assertEqual(self.bare_404_exceptions(report), [])
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        # A regex route without a literal prefix, found by the suffix a spelling ends with (`69`, from /ap%69).
        result, report, _ = self.envoy_with([api, teapot({"safe_regex": {"regex": "(?i)^.*[^I]69$"}})])
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("can match envoy route 'teapot'", caveat.message)
        # Another virtual host that a request for the guard's hosts may reach (a vhost_header): a route there that
        # matches a spelling of /api is an error, as one matching /api itself is.
        other = {"name": "other", "domains": ["*"], "routes": [teapot({"safe_regex": {"regex": "^/ap[^i]69$"}})]}
        result, report, _ = self.envoy_with([api], domains=["api.example.test"], extra_vhosts=[other],
                                            route_config_fields={"vhost_header": "x-tenant-host"})
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error")
        self.assertIn("can match a percent-encoded spelling of it ('/ap%69')", caveat.message)
        # normalize_path decodes the escapes of unreserved characters before routing: no spelling reaches it.
        result, report, _ = self.envoy_with([api], domains=["api.example.test"], extra_vhosts=[other],
                                            route_config_fields={"vhost_header": "x-tenant-host"},
                                            hcm_fields={"normalize_path": True})
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        result, report, _ = self.envoy_with([api, teapot({"safe_regex": {"regex": "^/ap[^i]69$"}})],
                                            hcm_fields={"normalize_path": True})
        self.assertNotIn("trailing-slash-bare-path-404", codes(report))

    def test_envoy_hcm_fault_abort_applies_to_a_spelling_no_route_matches(self):
        # One catch-all virtual host (normalize_path false), an HCM fault filter aborting with 503 at 100%, and routes
        # with empty per-route HTTPFault overrides: `prefix: /api/` (410), `^/ap(i|x)$` (404), `^/api$` (404). Envoy
        # 1.39.1 answers /api with 404 but /ap%69 and /%61pi with 503: no route matches them, and the filter-level
        # abort applies. Edge v1.0.1 decodes both to /api, and the guard answers 404. Reported (error).
        typed = "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault"
        fault = {"name": "envoy.filters.http.fault", "typed_config": {
            "@type": typed, "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}}}}

        def route(name, match, status):
            return {"name": name, "match": match, "direct_response": {"status": status},
                    "typed_per_filter_config": {"envoy.filters.http.fault": {"@type": typed}}}

        api = route("api", {"prefix": "/api/"}, 410)
        either = route("either", {"safe_regex": {"regex": "^/ap(i|x)$"}}, 404)
        exact = route("exact", {"safe_regex": {"regex": "^/api$"}}, 404)
        report = self.envoy_with([api, either, exact], fault)[1]
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error")
        self.assertIn("HCM fault filter can abort a request that writes /api with percent-escapes (such as '/%61pi')",
                      caveat.message)
        self.assertIn("(which no route read certainly matches) can match no route", caveat.message)
        self.assertNotIn("trailing-slash-prefix", codes(report))
        # Without the filter-level abort, the same routes answer every spelling with Envoy's 404 (no error).
        report = self.envoy_with([api, either, exact])[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        # Controls: an unconditional '/' route with an empty override matches every spelling, so the filter-level
        # abort never applies (Envoy 1.39.1: 404 for /api, /ap%69 and /%61pi); a bare path of slashes alone has no
        # other spelling.
        rest = route("rest", {"prefix": "/"}, 404)
        report = self.envoy_with([api, rest], fault)[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assert_upgrade_only_404(report)
        report = self.envoy_with([api, either, rest], fault)[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        # normalize_path: true decodes the unreserved escapes before routing, so `^/api$` matches /ap%69 and /%61pi
        # too (Envoy 1.39.1: 404 for all three): no error, and no spelling warning for the proven winner.
        report = self.envoy_with([api, exact], fault, hcm_fields={"normalize_path": True})[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertNotIn("trailing-slash-bare-path-spelling", codes(report))
        report = self.envoy_with([api, exact], fault)[1]
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        # (A reserved character stays encoded under normalize_path: its spellings still reach routing.)
        colon = route("colon", {"prefix": "/a:b/"}, 410)
        report = self.envoy_with([colon, route("colon-exact", {"safe_regex": {"regex": "^/a:b$"}}, 404)], fault,
                                 hcm_fields={"normalize_path": True})[1]
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        # normalize_path false, then a later bodyless `^/.*$` 404 (empty override) that matches every spelling the
        # earlier routes miss (Envoy 1.39.1: 404 for all three): no error. Without it (above): the error.
        everything = route("everything", {"safe_regex": {"regex": "^/.*$"}}, 404)
        report = self.envoy_with([api, exact, everything], fault)[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertEqual(self.bare_404_exceptions(report), [])
        # A later catch-all with its own answer still answers those spellings otherwise (reported, not an error).
        teapot = route("teapot", {"safe_regex": {"regex": "^/.*$"}}, 418)
        report = self.envoy_with([api, exact, teapot], fault)[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertIn("trailing-slash-bare-path-spelling", codes(report, "warning"))
        report = self.envoy_with([api, either, exact, teapot], fault)[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("can match envoy route 'teapot'", caveat.message)
        # Without a winner, a later bodyless `^/.*$` 404 answers as no route does: only a route's 403 for an upgrade
        # request is reported.
        report = self.envoy_with([api, either, exact, everything], fault)[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertEqual(self.bare_404_exceptions(report), [])

    def test_envoy_fault_abort_reaches_requests_no_virtual_host_matches(self):
        # One virtual host for api.example.test (normalize_path true), an HCM fault filter aborting with 503 at 100%,
        # and `/api/` (410), `^/ap(i|x)$` and `^/.*$` (bodyless 404s), all with empty per-route overrides. Envoy
        # 1.39.1 answers /api with 404 for Host api.example.test, but with the filter's 503 for api.example.test:8080
        # and api.example.test. (no virtual host, so no route, matches them); Edge v1.0.1 sends the guard's 404 for
        # all three. Reported (error). With ignore_port_in_host_matching and strip_trailing_host_dot, Envoy answers
        # all three with 404: nothing to report.
        typed = "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault"
        fault = {"name": "envoy.filters.http.fault", "typed_config": {
            "@type": typed, "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}}}}

        def route(name, match, status):
            return {"name": name, "match": match, "direct_response": {"status": status},
                    "typed_per_filter_config": {"envoy.filters.http.fault": {"@type": typed}}}

        routes = [route("api", {"prefix": "/api/"}, 410), route("either", {"safe_regex": {"regex": "^/ap(i|x)$"}}, 404),
                  route("everything", {"safe_regex": {"regex": "^/.*$"}}, 404)]
        report = self.envoy_with(routes, fault, domains=["api.example.test"], hcm_fields={"normalize_path": True})[1]
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error")
        self.assertIn("reach no virtual host, so no route matches them, and the HCM fault filter can abort them",
                      caveat.message)
        report = self.envoy_with(routes, fault, domains=["api.example.test"],
                                 hcm_fields={"normalize_path": True, "strip_trailing_host_dot": True},
                                 route_config_fields={"ignore_port_in_host_matching": True})[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertEqual(self.bare_404_exceptions(report), [])
        # Without the filter-level abort, such requests get Envoy's own 404 for no route, as from the guard.
        report = self.envoy_with(routes, domains=["api.example.test"], hcm_fields={"normalize_path": True})[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))

    def test_envoy_spellings_covered_jointly_by_later_routes_are_routed(self):
        # normalize_path false, the HCM abort, empty per-route overrides: `/api/` (410), `^/api$` and `^/.*[0-9].*$`
        # (bodyless 404s). `^/api$` matches /api and the second regex every escaped spelling (each escape of a, p or i
        # holds a digit): Envoy 1.39.1 answers /api, /%61pi, /ap%69 and /%61%70%69 with 404. No error. Without the
        # second regex, the escaped requests get 503 (reported; covered in the test above).
        typed = "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault"
        fault = {"name": "envoy.filters.http.fault", "typed_config": {
            "@type": typed, "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}}}}

        def route(name, match, status):
            return {"name": name, "match": match, "direct_response": {"status": status},
                    "typed_per_filter_config": {"envoy.filters.http.fault": {"@type": typed}}}

        api = route("api", {"prefix": "/api/"}, 410)
        report = self.envoy_with([api, route("exact", {"safe_regex": {"regex": "^/api$"}}, 404),
                                  route("digit", {"safe_regex": {"regex": "^/.*[0-9].*$"}}, 404)], fault)[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        # Later routes that cover the spellings only together (a regex with a literal '%' is refused, so `[^a-z]`
        # stands in for it): those starting /%61 by `^/[^a-z]6.*$`, /ap%69 by `^/ap[^a-z]69$`, and those starting
        # /a%70 (/a%70i, /a%70%69) by `^/a[^a-z]70.*$` only when it is added.
        head = [api, route("either", {"safe_regex": {"regex": "^/ap(i|x)$"}}, 404),
                route("exact", {"safe_regex": {"regex": "^/api$"}}, 404),
                route("first", {"safe_regex": {"regex": "^/[^a-z]6.*$"}}, 404),
                route("third", {"safe_regex": {"regex": "^/ap[^a-z]69$"}}, 404)]
        report = self.envoy_with(head, fault)[1]
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and c.severity == "error")
        self.assertIn("(such as '/a%70i')", caveat.message)
        report = self.envoy_with(head + [route("second", {"safe_regex": {"regex": "^/a[^a-z]70.*$"}}, 404)], fault)[1]
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        # Without the filter: a spelling the earlier routes match together does not reach a later route, so no 404
        # warning for `^/.*$` (418) after them, but one when the earlier routes leave /a%70i to it.
        for entry in head:
            entry.pop("typed_per_filter_config", None)
        teapot = {"name": "teapot", "match": {"safe_regex": {"regex": "^/.*$"}}, "direct_response": {"status": 418}}
        second = {"name": "second", "match": {"safe_regex": {"regex": "^/a[^a-z]70.*$"}},
                  "direct_response": {"status": 404}}
        report = self.envoy_with(head + [second, teapot])[1]
        self.assertEqual(self.bare_404_exceptions(report), [])
        report = self.envoy_with(head + [teapot])[1]
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("(such as '/a%70i')", caveat.message)

    def test_envoy_normalize_path_leaves_only_reserved_escapes(self):
        # normalize_path true: Envoy 1.39.1 decodes /%61:b to /a:b before routing, and keeps /a%3Ab and /a%3ab as
        # written. `/a:b/` (410) and `^/[^a]61:b$` (418): Envoy answers /a:b, /%61:b, /a%3Ab and /%61%3A%62 with
        # 404 (nothing to report); `^/a[^:]3Ab$` (418) answers /a%3Ab and /%61%3A%62 (reported, with '/a%3Ab').
        def route(name, match, status):
            return {"name": name, "match": match, "direct_response": {"status": status}}

        normalized = {"normalize_path": True}
        colon = route("colon", {"prefix": "/a:b/"}, 410)
        report = self.envoy_with([colon, route("teapot", {"safe_regex": {"regex": "^/[^a]61:b$"}}, 418)],
                                 hcm_fields=normalized)[1]
        self.assertNotIn("trailing-slash-bare-path-404", codes(report))
        for regex, example in (("^/a[^:]3Ab$", "/a%3Ab"), ("^/a[^:]3ab$", "/a%3ab")):
            with self.subTest(regex=regex):
                report = self.envoy_with([colon, route("teapot", {"safe_regex": {"regex": regex}}, 418)],
                                         hcm_fields=normalized)[1]
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
                self.assertIn(f"(such as {example!r})", caveat.message)
        # A proven winner: the spelling named is one that reaches routing (the reserved character escaped).
        report = self.envoy_with([colon, route("exact", {"safe_regex": {"regex": "^/a:b$"}}, 404)],
                                 hcm_fields=normalized)[1]
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-spelling")
        self.assertIn("so /a%3Ab matches too", caveat.message)
        # A typed_header_validation_config can replace normalize_path where Envoy runs the universal header
        # validator (its default validator's skip_path_normalization leaves /ap%69 as written), so with one the
        # normalization is not established: a regex that only an encoded spelling reaches is reported. Control:
        # normalize_path alone proves /ap%69 is decoded to /api.
        api = route("api", {"prefix": "/api/"}, 410)
        encoded = route("teapot", {"safe_regex": {"regex": "^/ap[^i]69$"}}, 418)
        validator = {"name": "envoy.http.header_validators.envoy_default", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.http.header_validators.envoy_default.v3."
                     "HeaderValidatorConfig",
            "uri_path_normalization_options": {"skip_path_normalization": True}}}
        report = self.envoy_with([api, encoded], hcm_fields=dict(normalized,
                                                                 typed_header_validation_config=validator))[1]
        self.assertIn("trailing-slash-bare-path-404", codes(report))
        report = self.envoy_with([api, encoded], hcm_fields=normalized)[1]
        self.assertNotIn("trailing-slash-bare-path-404", codes(report))

    def test_envoy_spelling_scan_cap_honors_a_later_route_that_matches_every_spelling(self):
        # `/api/` (410), bodyless 404s `^/ap(i|x)$` and `^/.*$`, then N 418 routes `^/ap[0...0i]$`. Envoy 1.39.1
        # answers /api, /ap%69 and /%61pi with 404 (`^/.*$` matches every spelling `^/ap(i|x)$` misses), so the later
        # routes are never reached, on either side of the scan cap (64 entries).
        def route(name, regex, status):
            return {"name": name, "match": {"safe_regex": {"regex": regex}}, "direct_response": {"status": status}}

        api = {"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}}
        for count in (64, 65):
            later = [route(f"t{i}", "^/ap[" + "0" * i + "i]$", 418) for i in range(1, count + 1)]
            with self.subTest(count=count):
                report = self.envoy_with([api, route("either", "^/ap(i|x)$", 404), route("everything", "^/.*$", 404)]
                                         + later)[1]
                self.assertEqual(self.bare_404_exceptions(report), [])
                self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
                # Control: after `^/ap(i|x)$` and `^/api$`, N routes `^/ap[0...0]$` that match no spelling of /api:
                # 64 are proven; past the cap, one is assumed to (reported).
                later = [route(f"t{i}", "^/ap[" + "0" * i + "]$", 418) for i in range(1, count + 1)]
                report = self.envoy_with([api, route("either", "^/ap(i|x)$", 404), route("exact", "^/api$", 404)]
                                         + later)[1]
                if count == 64:
                    self.assertEqual(self.bare_404_exceptions(report), [])
                else:
                    caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
                    self.assertIn("more than 64 of them, not all checked", caveat.message)

    def test_envoy_spelling_scan_work_is_bounded_with_shared_regexes(self):
        # A long bare path (about 200 characters) after an unproven `(a|b)$` regex and a regex matching it literally
        # (bodyless 404s), then 64 shared bodyless 404 regexes. `^/.*[A<k>][X].*$` needs an 'X', which no spelling of
        # the bare path has: such a route is not collected for the joint coverage checks (the scan recomputed their
        # product for each). Routes that each match some spellings (`^/.*.7<h>.*$`, an escape of 's', 't' or 'v')
        # are collected, and the checks of the guard together stop at the work bound. The automaton transitions are
        # counted.
        from unittest import mock
        from ferrum_migration import ferrum
        _MAX_WORK = 100_000
        steps = [0]
        original = ferrum._spelling_acceptor

        def counting(route):
            acceptor = original(route)
            if acceptor is None:
                return None
            step, start, accepts = acceptor

            def counted(states, char, meter=None):
                steps[0] += 1
                return step(states, char, meter)
            return counted, start, accepts

        def route(name, regex):
            return {"name": name, "match": {"safe_regex": {"regex": regex}}, "direct_response": {"status": 404}}

        path = "/svc-" + "segment-" * 24 + "end"
        head = [{"name": "svc", "match": {"prefix": path + "/"}, "direct_response": {"status": 410}},
                route("either", "^" + path[:-1] + "(a|b)$"), route("exact", "^" + path + "$")]
        for name, shared, bound in (
                ("miss", [route(f"s{k}", f"^/.*[A{k}][X].*$") for k in range(64)], 20_000),
                ("partial", [route(f"s{k}", "^/.*.7" + "0123456789abcdef"[k % 16] + ".*" * (1 + k // 16) + "$")
                             for k in range(64)], 250_000)):
            with self.subTest(shared=name):
                steps[0] = 0
                with mock.patch.object(ferrum, "_spelling_acceptor", counting):
                    report = self.envoy_with(head + shared)[1]
                self.assertLess(steps[0], bound, name)
                self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        # Routes that answer otherwise (418) are first evaluated over every spelling at once (the regex precheck),
        # which spends the same budget. 32 shared 418 regexes with a wide bounded repeat that need a 'Q' no spelling
        # has: each run of identical optional elements is read as one state (on d829577 the scan read about 84
        # million regex states and took 13 seconds; Envoy 1.39.1 answers no spelling of the bare path from them, so
        # nothing is reported). The states each regex step reads are counted.
        regex_states = [0]
        original_program = ferrum._regex_program

        def counting_program(pattern):
            program = original_program(pattern)
            if program is None:
                return None
            step, start, accepting = program

            def counted(states, char, meter=None):
                regex_states[0] += len(states)
                return step(states, char, meter)
            return counted, start, accepting

        teapots = [{"name": f"t{k}", "match": {"safe_regex": {"regex": "^/svc-[^/]{0,999}Q" + "Q" * k + "$"}},
                    "direct_response": {"status": 418}} for k in range(32)]
        with mock.patch.object(ferrum, "_regex_program", counting_program):
            report = self.envoy_with(head[:1] + teapots)[1]
        self.assertLess(regex_states[0], 200_000)
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        # The precheck spends from the guard's budget (the element tests its steps run): once the budget is spent
        # the answer is unknown, so the route may match (conservative). A pattern that needs a character no spelling
        # has (the 'Q') is a proven miss without evaluation, whatever the budget left; one that needs a '/' just
        # before its last character (every character it needs occurs in some spelling, and its last element accepts
        # the last character of one) is evaluated.
        from ferrum_migration.ferrum import _regex_may_match_spelling
        pattern = "^/svc-[a-z0-9-]{0,99}[ab]{0,99}/[a-z0-9]$"
        self.assertFalse(_regex_may_match_spelling(pattern, path, [_MAX_WORK]))
        self.assertTrue(_regex_may_match_spelling(pattern, path, [50]))
        self.assertTrue(_regex_may_match_spelling(pattern, path, [-1]))
        for budget in ([_MAX_WORK], [50], [-1]):
            self.assertFalse(_regex_may_match_spelling("^/svc-[a-z0-9-]{0,99}[ab]{0,99}Q$", path, budget))

    def test_envoy_literal_path_verdicts_share_the_guard_budget(self):
        # Guards for slash prefixes /p<g> followed by 200 'a', next to 32 disjoint 418 regexes with an overlapping
        # bounded repeat, `^/p[0-9]+[a-z]{0,200}[a-z]{100}...$` (up to about 100 active runs, each ending in another
        # mandatory element). The regex states each step reads are counted.
        from unittest import mock
        from ferrum_migration import ferrum
        regex_states = [0]
        original_program = ferrum._regex_program

        def counting_program(pattern):
            program = original_program(pattern)
            if program is None:
                return None
            step, start, accepting = program

            def counted(states, char, meter=None):
                regex_states[0] += len(states)
                return step(states, char, meter)
            return counted, start, accepting

        def run(end, guards=4):
            head = [{"name": f"p{g}", "match": {"prefix": f"/p{g}" + "a" * 200 + "/"},
                     "direct_response": {"status": 410}} for g in range(guards)]
            teapots = [{"name": f"t{k}", "match": {"safe_regex": {
                "regex": "^/p[0-9]+[a-z]{0,200}[a-z]{100}" + end(k) + "$"}}, "direct_response": {"status": 418}}
                for k in range(32)]
            regex_states[0] = 0
            with mock.patch.object(ferrum, "_regex_program", counting_program):
                return self.envoy_with(head + teapots)[1]

        # A literal no spelling of the bare paths has (Z), or a last element no spelling's last character matches
        # ([YZ]): the mandatory elements rule every regex out without evaluation, for the bare path and its
        # spellings (on 648ab16 each guard read about 0.6 million states and reported a spelling at its bound).
        for name, end in (("literal", lambda k: f"Z{{{k + 1}}}"), ("class", lambda k: f"[YZ]{{{k + 1}}}")):
            with self.subTest(needs=name):
                report = run(end)
                self.assertEqual(regex_states[0], 0)
                self.assertNotIn("trailing-slash-bare-path-404", codes(report))
                self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        # Only evaluation rules them out: a [b-z] more than 64 elements from the end (past the edge tests) for the
        # bare path, or one element from the end for its spellings. The literal-path proofs of a guard share one
        # budget (as its spelling checks share theirs): past it the answer is unknown, reported as such.
        for name, end, code in (("spelling", lambda k: f"[b-z][a-z]{{{k + 1}}}", "trailing-slash-bare-path-404"),
                                ("verdict", lambda k: f"[b-z][a-z]{{{66 + k}}}", "trailing-slash-bare-path")):
            with self.subTest(evaluated=name):
                report = run(end)
                self.assertLess(regex_states[0], 4 * 3 * ferrum._MAX_VERDICT_WORK)
                caveats = [c for c in report.caveats if c.code == code]
                self.assertEqual(len(caveats), 4)
                for caveat in caveats:
                    self.assertIn("unknown: Ferrum's evaluation of their patterns stopped at its work bound",
                                  caveat.message)
        # Identical conversions in one process give identical resources and caveats: proven verdicts are reused
        # within their guard only, so a later conversion never starts from an earlier one's proofs (with one
        # process-wide cache, the guards' budgets went further on each run until the unknown answers became proofs).
        def converted():
            result, report, _ = self.envoy_with(
                [{"name": f"p{g}", "match": {"prefix": f"/p{g}" + "a" * 200 + "/"}, "direct_response": {"status": 410}}
                 for g in range(4)]
                + [{"name": f"t{k}", "match": {"safe_regex": {"regex": f"^/p[0-9]+[a-z]{{0,200}}[a-z]{{100}}[b-z]"
                                                                        f"[a-z]{{{66 + k}}}$"}},
                    "direct_response": {"status": 418}} for k in range(32)])
            return (json.dumps(result.config, sort_keys=True),
                    sorted((c.code, c.severity, c.ref or "", c.message) for c in report.caveats))
        first = converted()
        self.assertIn("trailing-slash-bare-path", [code for code, *_ in first[1]])
        for attempt in range(7):
            with self.subTest(repeat=attempt + 1):
                self.assertEqual(converted(), first)
        # The verdict itself: proven within a fresh budget, unknown once the guard's budget is spent (noted on the
        # guard's scope), and a proven verdict is reused without work.
        from ferrum_migration.ferrum import _GUARD_WORK, _GuardWork, _regex_verdict
        pattern, path = "^/p[0-9]+[a-z]{0,200}[a-z]{100}[b-z][a-z]{66}$", "/p0" + "a" * 200
        scope = _GuardWork(verdict_budget=[50])
        token = _GUARD_WORK.set(scope)
        try:
            self.assertIsNone(_regex_verdict(pattern, path))
            self.assertTrue(scope.unknown)
        finally:
            _GUARD_WORK.reset(token)
        self.assertIs(_regex_verdict(pattern, path), False)  # outside a guard: a budget of its own
        scope = _GuardWork()
        token = _GUARD_WORK.set(scope)
        try:
            self.assertIs(_regex_verdict(pattern, path), False)
            scope.verdict_budget[0] = -1
            self.assertIs(_regex_verdict(pattern, path), False)  # reused within the guard
            self.assertFalse(scope.unknown)
            self.assertIs(_regex_verdict("^/p[0-9]+[a-z]{0,200}Z$", path), False)  # its literals rule it out
            self.assertIs(_regex_verdict("^/p[0-9]+[a-z]{0,200}$", path), None)  # evaluation needed: budget spent
        finally:
            _GUARD_WORK.reset(token)
        # Another guard starts without them: the same verdict is unknown once its own budget is spent.
        scope = _GuardWork(verdict_budget=[-1])
        token = _GUARD_WORK.set(scope)
        try:
            self.assertIsNone(_regex_verdict(pattern, path))
        finally:
            _GUARD_WORK.reset(token)
        # The literal requirements are sound: they never rule out a path Python's engine matches.
        import random
        import re
        from ferrum_migration.ferrum import _regex_needs
        rng = random.Random(60)
        atoms = ["a", "b", "/", "[ab]", "[^/]", ".", "\\.", "[YZ]"]
        for _ in range(3000):
            regex = "^" + "".join(rng.choice(atoms) + rng.choice(["", "", "?", "*", "+", "{0,2}", "{2}"])
                                  for _ in range(rng.randint(1, 6))) + "$"
            needs = _regex_needs(regex)
            if needs is None:
                continue
            for _ in range(5):
                candidate = "".join(rng.choice("ab/.YZ") for _ in range(rng.randint(0, 8)))
                if re.fullmatch(regex, candidate):
                    self.assertTrue(needs.admits(candidate), (regex, candidate))

    def test_regex_metadata_is_built_once_per_conversion(self):
        # More distinct regexes than a bounded cache holds (1,050 here, each a candidate for every guard by its
        # literal prefix /svc-, each ruled out by its mandatory 'Z'): their parse and literal requirements are built
        # once per conversion, not once per guard, and no regex program is built for the spelling checks, since the
        # literal requirements are checked first (on c8434b8: 8,400 program builds and 16,800 parses for 8 guards).
        from unittest import mock
        from ferrum_migration import ferrum
        builds = {"_regex_program": 0, "_regex_elements": 0, "_regex_needs": 0}
        patches = []
        for name in builds:
            inner = getattr(ferrum, name).__wrapped__

            def counting(pattern, inner=inner, name=name):
                builds[name] += 1
                return inner(pattern)
            patches.append(mock.patch.object(getattr(ferrum, name), "__wrapped__", counting))
        routes = [{"name": f"p{g}", "match": {"prefix": f"/svc-{g:04d}/"}, "direct_response": {"status": 410}}
                  for g in range(8)]
        routes += [{"name": f"r{k}", "match": {"safe_regex": {"regex": f"^/svc-[^/]{{0,999}}Z{k:04d}$"}},
                    "direct_response": {"status": 418}} for k in range(1050)]
        for patch in patches:
            patch.start()
        try:
            result, report, _ = self.envoy_with(routes)
        finally:
            for patch in patches:
                patch.stop()
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertEqual(builds["_regex_program"], 0)
        self.assertLessEqual(builds["_regex_elements"], 1050)
        self.assertLessEqual(builds["_regex_needs"], 1050)
        # Each conversion reads its own patterns: a second one builds them again (nothing is kept across them).
        for patch in patches:
            patch.start()
        try:
            self.envoy_with(routes[:8] + routes[8:18])
        finally:
            for patch in patches:
                patch.stop()
        self.assertEqual(builds["_regex_elements"], 1060)

    def test_spelling_facts_are_read_once_per_bare_path(self):
        # Long bare paths (/svc-NNNN-<380 a>) and a large candidate set every guard shares (each regex has the literal
        # prefix /svc- and a mandatory Q that rules out every spelling): the characters, ends and length of a bare
        # path's spellings are read once per path in the conversion, not once per candidate regex (on 0d4dffb the
        # spelling alphabet was built twice per guard and candidate: 9,600 times here, 320,400 for 400 x 400).
        from unittest import mock
        from ferrum_migration import ferrum
        calls = [0]
        inner = ferrum._spelling_alphabet

        def counting(*args, **kwargs):
            calls[0] += 1
            return inner(*args, **kwargs)
        guards, regexes = 40, 120
        routes = [{"name": f"p{g}", "match": {"prefix": f"/svc-{g:04d}-{'a' * 380}/"}, "route": {"cluster": "users_service"}}
                  for g in range(guards)]
        routes += [{"name": f"r{k}", "match": {"safe_regex": {"regex": "^/svc-[^/]{0,480}Q[0-9][%05d]{0}$" % k}},
                    "direct_response": {"status": 418}} for k in range(regexes)]
        with mock.patch.object(ferrum, "_spelling_alphabet", counting):
            result, report, _ = self.envoy_with(routes)
        assert_structurally_valid(self, result.config)
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertEqual(len(proxies(result.config, "=/svc-0000-" + "a" * 380)), 1)
        self.assertLessEqual(calls[0], 3 * guards)

    def test_route_checks_are_bounded_per_conversion(self):
        # The guards of one conversion share a bound on route checks (each check of a candidate route costs one, however
        # cheaply it is ruled out, and the regex work of each guard's own budgets counts too): past it, every later
        # guard's answer is unknown, so it answers 404 with error trailing-slash-bare-path. Lowered here to show it;
        # 400 guards sharing 400 candidates fit the real bound (1,280,000 checks), and with 3,200 of each the bare-path
        # pass stays about 2 s (21 s on 0d4dffb for 400 of each).
        from unittest import mock
        from ferrum_migration import ferrum
        guards, regexes = 12, 30
        routes = [{"name": f"p{g}", "match": {"prefix": f"/svc-{g:04d}-{'a' * 40}/"}, "route": {"cluster": "users_service"}}
                  for g in range(guards)]
        routes += [{"name": f"r{k}", "match": {"safe_regex": {"regex": "^/svc-[^/]{0,80}Q[0-9][%05d]{0}$" % k}},
                    "direct_response": {"status": 418}} for k in range(regexes)]
        result, report, _ = self.envoy_with(routes)
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        with mock.patch.object(ferrum, "_MAX_ROUTE_CHECKS", 1000):
            first, first_report, _ = self.envoy_with(routes)
            again, again_report, _ = self.envoy_with(routes)
        bounded = [c for c in first_report.caveats if c.code == "trailing-slash-bare-path"]
        self.assertTrue(bounded)
        self.assertLess(len(bounded), guards)  # the guards before the bound keep their analysis
        for caveat in bounded:
            self.assertIn("reached its bound of 1,000 route checks", caveat.message)
        self.assertEqual([(c.code, c.message) for c in first_report.caveats],
                         [(c.code, c.message) for c in again_report.caveats])  # deterministic
        assert_structurally_valid(self, first.config)
        self.assertEqual(len(proxies(first.config, "=/svc-0011-" + "a" * 40)), 1)
        # NGINX 1.31.10: the indexed answers stay past the bound. A default server whose guards spend it, and a second
        # server whose proxying `location /api/` and `location = /exact/` get NGINX's 301 for /api and /exact (a
        # `/` location answering 204 would otherwise serve them): both keep their 301 redirect routes.
        locations = "".join(f"location ^~ /svc-{g:04d}/ {{ return 410; }} location ~ ^/svc-[0-9]*Q{g:04d}$ {{ return 418; }} "
                            for g in range(30))
        with mock.patch.object(ferrum, "_MAX_ROUTE_CHECKS", 50):
            result, report, _ = nginx(f"""
                http {{
                  server {{ listen 8080 default_server; {locations} }}
                  server {{
                    listen 8080;
                    server_name api.example.test;
                    location /api/ {{ proxy_pass http://echo-a:8080; }}
                    location = /exact/ {{ proxy_pass http://echo-a:8080; }}
                    location / {{ return 204; }}
                  }}
                }}
            """)
        self.assertTrue(any("reached its bound of 50 route checks" in c.message for c in report.caveats))
        for path in ("=/api", "=/exact"):
            redirect = one_proxy(self, result.config, path)
            self.assertEqual(status(redirect), "exact-redirect")

    def test_alternate_virtual_hosts_without_candidates_are_not_visited(self):
        # A wildcard virtual host's guards (a selection reason: Envoy matches the authority's port) consider every
        # other virtual host of the listener inside the wildcard. When none has a route that may match the bare path
        # (one lookup in the listener's index shows it), none is visited: on 8a23e17 each guard looked up every one
        # (30 x 30 here, 160,400 lookups and 12.8 s of emission for 400 of each), now two per guard at most.
        from unittest import mock
        import yaml
        from helpers import read_fixture
        from ferrum_migration import ferrum
        lookups = [0]
        inner = ferrum._BarePathIndex.spelling_buckets

        def counting(index, bare):
            lookups[0] += 1
            return inner(index, bare)
        n = 30
        doc = yaml.safe_load(read_fixture("envoy", "envoy.yaml"))
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        template = hcm["route_config"]["virtual_hosts"][0]
        wild = dict(template, name="wild", domains=["*.example.test"],
                    routes=[{"name": f"p{k}", "match": {"prefix": f"/p{k:04d}-{'a' * 380}/"},
                             "route": {"cluster": "users_service"}} for k in range(n)])
        hcm["route_config"]["virtual_hosts"] = [wild] + [
            dict(template, name=f"h{v}", domains=[f"h{v:04d}.example.test"],
                 routes=[{"name": f"o{v}", "match": {"path": f"/other-{v:04d}"}, "direct_response": {"status": 418}}])
            for v in range(n)]
        with mock.patch.object(ferrum._BarePathIndex, "spelling_buckets", counting):
            result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertEqual(len(proxies(result.config, "=/p0000-" + "a" * 380)), 1)
        self.assertLessEqual(lookups[0], 2 * n)
        # A route of another virtual host that may match the bare path is still found (error).
        hcm["route_config"]["virtual_hosts"][5]["routes"].append(
            {"name": "x", "match": {"path": "/p0003-" + "a" * 380}, "direct_response": {"status": 418}})
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path"]
        self.assertEqual(len(errors), 1)
        self.assertIn("/p0003-", errors[0].message)

    def test_listener_precheck_skips_the_guards_own_routes(self):
        # The listener-wide precheck for other virtual hosts skips the guard's own routes by their source-order range
        # (two bisections per bucket) instead of reading them: on cc1b998 a virtual host with n slash prefixes, a
        # regex 404 for their bare paths and n later regexes sharing their literal prefix read every regex per guard
        # (10,100 entries at n=100, 160,400 at 400). The reads are counted in the index buckets themselves.
        from unittest import mock
        from helpers import read_fixture
        from ferrum_migration import ferrum
        reads = [0]

        class Counted(list):
            def __iter__(self):
                for item in list.__iter__(self):
                    reads[0] += 1
                    yield item

            def __getitem__(self, position):
                reads[0] += 1
                return list.__getitem__(self, position)
        inner = ferrum._BarePathIndex.spelling_buckets

        def counting(index, bare):
            return [Counted(bucket) for bucket in inner(index, bare)]
        n = 60
        doc = yaml.safe_load(read_fixture("envoy", "envoy.yaml"))
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        template = hcm["route_config"]["virtual_hosts"][0]
        api = dict(template, name="api", domains=["api.example.test"], routes=(
            [{"name": f"p{k}", "match": {"prefix": f"/api/item-{k:04d}/"}, "route": {"cluster": "users_service"}}
             for k in range(n)]
            + [{"name": "gone", "match": {"safe_regex": {"regex": "/api/item-[0-9]+"}}, "direct_response": {"status": 404}}]
            + [{"name": f"r{k}", "match": {"safe_regex": {"regex": f"/api/item-[a-z]+Q{k:04d}"}},
                "route": {"cluster": "users_service"}} for k in range(n)]))
        other = dict(template, name="other", domains=["other.example.test"],
                     routes=[{"name": "o", "match": {"path": "/disjoint"}, "direct_response": {"status": 418}}])
        hcm["route_config"]["virtual_hosts"] = [api, other]
        with mock.patch.object(ferrum._BarePathIndex, "spelling_buckets", counting):
            result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        self.assertLessEqual(reads[0], 20 * n)  # 3,660 on cc1b998

    def test_alternate_virtual_hosts_stop_at_the_route_check_bound(self):
        # Past the conversion's bound, no other virtual host's route is checked for a later guard (on cc1b998 the
        # alternate scan went on: 20 checks after the bound here, and the guard that spent it was reported as
        # analysed); each guard past it reports the bound.
        from unittest import mock
        from helpers import read_fixture
        from ferrum_migration import ferrum
        late = [0]
        inner = ferrum._other_route_answer

        def counting(*args, **kwargs):
            if ferrum._route_checks_spent():
                late[0] += 1
            return inner(*args, **kwargs)
        doc = yaml.safe_load(read_fixture("envoy", "envoy.yaml"))
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        template = hcm["route_config"]["virtual_hosts"][0]
        wild = dict(template, name="wild", domains=["*.example.test"],
                    routes=[{"name": f"p{k}", "match": {"prefix": f"/svc-{k:04d}/"}, "route": {"cluster": "users_service"}}
                            for k in range(12)])
        alternate = dict(template, name="h", domains=["h.example.test"],
                         routes=[{"name": f"x{k}", "match": {"safe_regex": {"regex": f"/svc-[0-9]+Q{k:04d}"}},
                                  "direct_response": {"status": 418}} for k in range(32)])
        hcm["route_config"]["virtual_hosts"] = [wild, alternate]
        with mock.patch.object(ferrum, "_MAX_ROUTE_CHECKS", 50), \
                mock.patch.object(ferrum, "_other_route_answer", counting):
            result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        self.assertEqual(late[0], 0)
        errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path"]
        self.assertEqual(len(errors), 12)
        self.assertNotIn("trailing-slash-prefix", codes(report))
        self.assertTrue(all("route checks" in c.message for c in errors))

    def test_nginx_includes_recognized_by_name_leave_the_bare_path_answer_unknown(self):
        # A location-level include recognized by its name (mime.types, proxy_params) is not read either, and the file
        # can hold any location directive: NGINX 1.31.10 answers /api with 404 when such a mime.types holds
        # `internal;`. The bare path's answer is unknown: 404 guard with an error, no redirect.
        for include in ("/case/mime.types", "mime.types", "proxy_params", "/etc/nginx/proxy_params"):
            with self.subTest(include=include):
                result, report, _ = nginx(f"""
                    http {{
                      server {{
                        listen 8080;
                        location /api/ {{ include {include}; proxy_pass http://echo-a:8080; }}
                      }}
                    }}
                """)
                assert_structurally_valid(self, result.config)
                self.assertNotIn("nginx-bare-path-redirect", codes(report))
                self.assertIn("trailing-slash-bare-path", codes(report, "error"))
                self.assertNotEqual(status(one_proxy(self, result.config, "=/api")), "exact-redirect")

    def test_nginx_unread_prefix_sibling_keeps_the_exact_locations_redirect(self):
        # NGINX 1.31.10: `location = /api/` that passes requests on beside `location /api/ { include ...; }` answers
        # /api with 301 (the exact location is selected for it and sets the node's redirect; the include cannot change
        # that) and /api/x from the prefix location. The redirect is added; the prefix location stays refused.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                location = /api/ { proxy_pass http://echo-a:8080; }
                location /api/ { include /case/local.conf; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertEqual(status(one_proxy(self, result.config, "=/api")), "exact-redirect")
        self.assertIn("nginx-bare-path-redirect", codes(report))
        # The exact location itself unread, the prefix one passing requests on: the location selected for /api is
        # unread, so the answer is unknown: 503 with an error, whichever location is declared first, for an include
        # recognized by name or not, and whatever the exact location's own directive.
        for include in ("/case/local.conf", "/case/mime.types"):
            for own in ("proxy_pass http://echo-a:8080;", "return 410;"):
                exact_location = f"location = /api/ {{ include {include}; {own} }}"
                prefix_location = "location /api/ { proxy_pass http://echo-a:8080; }"
                for order in ((exact_location, prefix_location), (prefix_location, exact_location)):
                    with self.subTest(include=include, own=own, exact_first=order[0] is exact_location):
                        result, report, _ = nginx("http { server { listen 8080; " + " ".join(order) + " } }")
                        assert_structurally_valid(self, result.config)
                        self.assertEqual(status(one_proxy(self, result.config, "=/api")), "refused")
                        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
                        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        # The same node proof in a slot conflict: another server's `location = /api` blocks the redirect of the
        # default server (NGINX 1.31.10: 301 there, 204 in the named server), which is reported as the lost 301.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080 default_server;
                location = /api/ { proxy_pass http://echo-a:8080; }
                location /api/ { include /case/local.conf; }
              }
              server { listen 8080; server_name named.example.test; location = /api { return 204; } }
            }
        """)
        assert_structurally_valid(self, result.config)
        lost = [c for c in report.caveats if c.code == "nginx-bare-path-redirect-lost"]
        self.assertEqual(len(lost), 1)
        self.assertIn("301 redirect", lost[0].message)
        self.assertNotIn("unknown", lost[0].message)

    def test_nginx_server_level_include_leaves_the_bare_path_answer_unknown(self):
        # A server-level include is not read, even one recognized by name: it can hold a `return` that runs in the
        # server rewrite phase, before location selection (NGINX 1.31.10 answers /api with 418 for an included
        # `return 418 ...;`). The bare path gets the 404 guard with an error, not the redirect.
        for include in ("/case/mime.types", "mime.types", "proxy_params", "/case/local.conf"):
            with self.subTest(include=include):
                result, report, _ = nginx(f"""
                    http {{
                      server {{
                        listen 8080;
                        include {include};
                        location /api/ {{ proxy_pass http://echo-a:8080; }}
                        location / {{ return 204; }}
                      }}
                    }}
                """)
                assert_structurally_valid(self, result.config)
                self.assertNotIn("nginx-bare-path-redirect", codes(report))
                self.assertIn("trailing-slash-bare-path", codes(report, "error"))
                for proxy in proxies(result.config, "=/api"):
                    self.assertNotEqual(status(proxy), "exact-redirect")

    def test_nginx_http_level_mime_types_leaves_the_bare_path_answer_unknown(self):
        # An http-level `include mime.types` (NGINX's default nginx.conf) is taken as the types map, which Ferrum does
        # not use, without being read, and `include proxy_params` as the Debian/Ubuntu proxy headers; an error_page in
        # either, which every location inherits, replaces NGINX's answer for a bare path (NGINX 1.31.10 answers /api
        # with 418 for `error_page 301 = /replacement;` there, next to a types map or to proxy_set_header Host
        # $http_host). So a bare path NGINX would redirect gets an exact route answering 503 (fail closed) with error
        # trailing-slash-bare-path, naming the include and how to establish the answer, and no redirect.
        remedies = {"mime.types": "removing a mime.types include",
                    "proxy_params": "replacing a proxy_params include with its proxy_set_header directives"}
        for target in ("mime.types", "/etc/nginx/mime.types", "proxy_params", "/etc/nginx/proxy_params",
                       "/etc/nginx/mime.types; include proxy_params"):
            with self.subTest(include=target):
                result, report, _ = nginx(f"""
                    http {{
                      include {target};
                      server {{
                        listen 8080;
                        location /api/ {{ proxy_pass http://echo-a:8080; }}
                        location = /replacement {{ return 418 "Inherited response"; }}
                      }}
                    }}
                """)
                assert_structurally_valid(self, result.config)
                self.assertNotIn("nginx-bare-path-redirect", codes(report))
                errors = [item for item in report.ordered()
                          if item.code == "trailing-slash-bare-path" and item.severity == "error"]
                self.assertEqual(len(errors), 1)
                for name, remedy in remedies.items():
                    self.assertEqual(name in target, remedy in errors[0].message, name)
                self.assertIn(f"includes {target.split(';')[0]}", errors[0].message)
                self.assertEqual(status(one_proxy(self, result.config, "=/api")), "refused")
        # Scoped to the bare-path answers it can change: without a trailing-slash prefix there is no diagnostic
        # (strict mode stays clean), and without the include the redirect is kept.
        result, report, _ = nginx("""
            http {
              include /etc/nginx/mime.types;
              server { listen 8080; location = /healthz { return 200 "ok"; } }
            }
        """)
        self.assertEqual([item.code for item in report.ordered() if item.severity in ("error", "warning")], [])
        result, report, _ = nginx("""
            http {
              include proxy_params;
              server { listen 8080; location = /healthz { return 200 "ok"; } }
            }
        """)
        self.assertEqual([item.code for item in report.ordered() if item.severity in ("error", "warning")],
                         ["nginx-proxy-params"])
        result, report, _ = nginx("""
            http { server { listen 8080; location /api/ { proxy_pass http://echo-a:8080; } } }
        """)
        self.assertEqual(status(one_proxy(self, result.config, "=/api")), "exact-redirect")
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_nginx_unread_include_phrase_is_formatted_once_and_kept_per_conversion(self):
        # The include phrase is formatted once per conversion, whatever the number of guards, and kept only in the
        # conversion's own caches: repeated conversions retain nothing (on 5566cbf a process-wide cache kept every
        # conversion's include tuple, 1.05 MiB after one conversion of 10,000 includes and 13.12 MiB after 12).
        import gc
        import tracemalloc
        from unittest import mock
        from ferrum_migration import ferrum
        text = "http { " + " ".join(f"include /etc/nginx/m{k}/mime.types;" for k in range(2000)) + \
            " server { listen 8080; " + " ".join(f"location /api{k}/ {{ proxy_pass http://echo-a:8080; }}"
                                                for k in range(50)) + " } }"
        formatted = []
        inner = ferrum._join_words

        def counting(words):
            if "the MIME types map" in words:
                formatted.append(1)
            return inner(words)

        with mock.patch.object(ferrum, "_join_words", counting):
            _, report, _ = nginx(text)
        self.assertEqual(len([c for c in report.caveats if c.code == "trailing-slash-bare-path"]), 50)
        self.assertEqual(len(formatted), 1)
        tracemalloc.start()
        try:
            nginx(text)
            gc.collect()
            after_one = tracemalloc.get_traced_memory()[0]
            for _ in range(6):
                nginx(text)
            gc.collect()
            after_seven = tracemalloc.get_traced_memory()[0]
        finally:
            tracemalloc.stop()
        self.assertLess(after_seven - after_one, 64 * 1024)

    def test_nginx_server_access_rules_are_read_once_per_server(self):
        # Whether a server's allow/deny rules can deny is computed once for the server, not per location (on 5566cbf
        # 8,000 server-level rules and 8,000 locations read 64 million entries); the first matching rule still decides.
        from unittest import mock
        from ferrum_migration.sources import nginx as nginx_source
        read = []
        inner = nginx_source._access_can_deny

        def counting(entries):
            read.append(len(entries))
            return inner(entries)

        rules = " ".join(f"allow 10.0.{k // 250}.{k % 250};" for k in range(200))
        text = ("http { server { listen 8080; " + rules + " "
                + " ".join(f"location = /x{k} {{ allow all; return 204; }}" for k in range(100))
                + " location /api/ { proxy_pass http://echo-a:8080; } } "
                "server { listen 8081; allow all; deny 10.0.0.1; location /api/ { proxy_pass http://echo-a:8080; } "
                "location /b/ { proxy_pass http://echo-a:8080; } } }")
        with mock.patch.object(nginx_source, "_access_can_deny", counting):
            result, report, plan = nginx(text)
        self.assertEqual(len(read), 2)  # one per server
        self.assertLessEqual(sum(read), 202)
        # Only allow rules (no deny): nothing denied; `allow all` before `deny`: the first match allows everything.
        self.assertEqual({route.source_server_access_control for route in plan.routes}, {False})
        self.assertEqual(len(plan.routes), 103)
        # A deny first: every location of the server sees it.
        _, _, plan = nginx("http { server { listen 8080; deny 10.0.0.1; allow all; "
                           "location /api/ { proxy_pass http://echo-a:8080; } "
                           "location = /x { allow all; return 204; } } }")
        self.assertEqual({route.source_server_access_control for route in plan.routes}, {True})

    def test_nginx_unread_include_diagnostics_stay_bounded(self):
        # Every guard's error names the http-level includes, but at most two of them (the others are counted), from
        # one phrase per configuration: the report grows with the number of guards, not with includes times guards
        # (on 3503da8, 192 mime.types includes and 192 slash locations made 1,650,623 bytes of report JSON).
        def report_bytes(includes, guards):
            text = "http { " + " ".join(f"include /etc/nginx/m{k}/mime.types;" for k in range(includes)) + \
                " server { listen 8080; " + " ".join(f"location /api{k}/ {{ proxy_pass http://echo-a:8080; }}"
                                                    for k in range(guards)) + " } }"
            _, report, _ = nginx(text)
            errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path"]
            self.assertEqual(len(errors), guards)
            return len(json.dumps([[c.code, c.ref, c.message, c.action] for c in report.caveats]))
        few, many = report_bytes(1, 192), report_bytes(192, 192)
        self.assertLess(many, few * 1.2)
        self.assertLess(report_bytes(192, 96) * 1.8, many)  # linear in the guards
        _, report, _ = nginx("http { include a/mime.types; include b/mime.types; include proxy_params; "
                             "server { listen 8080; location /api/ { proxy_pass http://echo-a:8080; } } }")
        message = next(c.message for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("includes a/mime.types, b/mime.types and 1 other such file(s)", message)
        self.assertIn("replacing a proxy_params include", message)
        self.assertIn("could replace", message)

    def test_nginx_unknown_scope_answer_does_not_depend_on_location_order(self):
        # Under an unread http-level include or server-level include, NGINX's answer for /api is unknown for every
        # location of the server: `location /api/` (passing requests on) and `location = /api/` share the node NGINX
        # selects for /api (NGINX 1.31.10 redirects /api in both declaration orders when the include holds only the
        # types map). The same exact route answering 503 is added whichever is converted first (on 9c2e57a, 404 with
        # the prefix first and 503 with the exact one first); without the include both orders keep the redirect.
        prefix = "location /api/ { proxy_pass http://echo-a:8080; }"
        exact = 'location = /api/ { return 410 "Slash"; }'
        for http_include, server_include in (("include /etc/nginx/mime.types;", ""), ("include proxy_params;", ""),
                                             ("", "include extra.conf;")):
            for first, second in ((prefix, exact), (exact, prefix)):
                with self.subTest(http=http_include, server=server_include, first=first[:16]):
                    result, report, _ = nginx(f"""
                        http {{
                          {http_include}
                          server {{ listen 8080; {server_include} {first} {second} }}
                        }}
                    """)
                    assert_structurally_valid(self, result.config)
                    self.assertEqual(status(one_proxy(self, result.config, "=/api")), "refused")
                    self.assertIn("trailing-slash-bare-path", codes(report, "error"))
                    self.assertNotIn("nginx-bare-path-redirect", codes(report))
        for first, second in ((prefix, exact), (exact, prefix)):
            with self.subTest(control=first[:16]):
                result, report, _ = nginx(f"http {{ server {{ listen 8080; {first} {second} }} }}")
                self.assertEqual(status(one_proxy(self, result.config, "=/api")), "exact-redirect")
                self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_own_candidate_scan_stops_at_the_route_check_bound(self):
        # The bound is checked before each of the guard's own candidates is read: past it no candidate route is
        # checked against the bare path (on a266c01, 61 and 1,021 checks after the bound for Envoy with 32 and 512
        # regexes, 29 and 509 for NGINX, whose guard was reported as an ordinary 404), and the guard reports it.
        from unittest import mock
        from helpers import read_fixture
        from ferrum_migration import ferrum
        late = [0]
        inner = ferrum._source_may_match_bare

        def counting(*args, **kwargs):
            if ferrum._route_checks_spent():
                late[0] += 1
            return inner(*args, **kwargs)
        n = 64
        locations = "location ^~ /svc-0000/ { return 410; } " + " ".join(
            f"location ~ ^/svc-[0-9]*Q{k:04d}$ {{ return 418; }}" for k in range(n))
        doc = yaml.safe_load(read_fixture("envoy", "envoy.yaml"))
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        virtual_host = hcm["route_config"]["virtual_hosts"][0]
        virtual_host["routes"] = [{"name": "p", "match": {"prefix": "/svc-0000/"}, "route": {"cluster": "users_service"}}] + [
            {"name": f"x{k}", "match": {"safe_regex": {"regex": f"/svc-[0-9]*Q{k:04d}"}}, "direct_response": {"status": 418}}
            for k in range(n)]
        hcm["route_config"]["virtual_hosts"] = [virtual_host]
        for platform, convert in (("nginx", lambda: nginx("http { server { listen 8080; " + locations + " } }")),
                                  ("envoy", lambda: migrate("envoy", yaml.safe_dump(doc)))):
            with self.subTest(platform=platform):
                late[0] = 0
                with mock.patch.object(ferrum, "_MAX_ROUTE_CHECKS", 5), \
                        mock.patch.object(ferrum, "_source_may_match_bare", counting):
                    result, report, _ = convert()
                assert_structurally_valid(self, result.config)
                self.assertEqual(late[0], 0)
                errors = [c for c in report.caveats if c.code == "trailing-slash-bare-path"]
                self.assertEqual(len(errors), 1)
                self.assertIn("bound of 5 route checks", errors[0].message)

    def test_host_scoped_index_reads_only_overlapping_hosts(self):
        # A wildcard guard reads the routes whose hosts can overlap its own (any-host routes, exact hosts and
        # wildcards under its suffix, wildcards above it), never fewer: random host sets against the overlap rule.
        import random
        from ferrum_migration import ferrum, matching
        rng = random.Random(7)
        labels = ["a", "b", "example", "test", "x"]

        def host():
            name = ".".join(rng.choice(labels) for _ in range(rng.randint(1, 4)))
            return ("*." + name) if rng.random() < 0.4 else name
        routes = []
        for k in range(300):
            hosts = None if rng.random() < 0.05 else [host() for _ in range(rng.randint(0, 2))]
            routes.append((k, spec(f"r{k}", "/")))
            routes[-1][1].hosts = hosts
        index = ferrum._HostScopedBarePathIndex(routes)
        for _ in range(300):
            guard_hosts = [host() for _ in range(rng.randint(1, 2))]
            read = {id(other) for found in index.indexes(guard_hosts) for _, other in found.candidates("/x")}
            for _, other in routes:
                if matching.hosts_overlap(guard_hosts, other.hosts):
                    self.assertIn(id(other), read, (guard_hosts, other.hosts))

        # Kong: n slash prefixes on *.example.test and n `/` routes on disjoint exact hosts: the guards read none of
        # the disjoint routes (on cd54254 they read all n x n, uncharged).
        import json as json_module
        from unittest import mock
        n = 200
        services = [{"name": "api", "url": "http://api.internal:8080",
                     "routes": [{"name": f"a{k}", "hosts": ["*.example.test"], "paths": [f"/api-{k}/"],
                                 "strip_path": False} for k in range(n)]}]
        services += [{"name": f"s{k}", "url": "http://other.internal:8080",
                      "routes": [{"name": f"r{k}", "hosts": [f"p{k}.separate.test"], "paths": ["/"],
                                  "strip_path": False}]} for k in range(n)]
        checks, entries = [0], [0]
        inner, inner_buckets = ferrum._charge_route_check, ferrum._BarePathIndex._buckets

        def counting():
            checks[0] += 1
            inner()

        def counting_buckets(self, *args, **kwargs):
            found = inner_buckets(self, *args, **kwargs)
            entries[0] += sum(map(len, found))
            return found
        with mock.patch.object(ferrum, "_charge_route_check", counting), \
                mock.patch.object(ferrum._BarePathIndex, "_buckets", counting_buckets):
            result, report, _ = migrate("kong", json_module.dumps({"_format_version": "3.0", "services": services}))
        assert_structurally_valid(self, result.config)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertLess(checks[0], 10 * n)
        self.assertLess(entries[0], 10 * n)

    def test_host_scoped_index_builds_suffix_tables_only_for_wildcard_guards(self):
        # The routes under a domain suffix are indexed only when a wildcard guard asks, and only for the suffixes of
        # the index's own wildcard hosts (and any other suffix asked): exact hosts with many labels cost nothing per
        # label otherwise (on 8b44ca2 every ancestor suffix of every host was kept, 285 MiB for 1,250 routes with
        # four 90-label aliases each).
        import json as json_module
        from unittest import mock
        from ferrum_migration import ferrum
        built = []
        inner = ferrum._HostScopedBarePathIndex.__init__

        def recording(self, *args):
            inner(self, *args)
            built.append(self)

        def convert(guard_host, n=200):
            labels = ".".join(["x"] * 90)
            services = [{"name": "api", "url": "http://api.internal:8080",
                         "routes": [{"name": "a", "hosts": [guard_host], "paths": ["/api/"], "strip_path": False}]}]
            services += [{"name": f"s{k}", "url": "http://other.internal:8080",
                          "routes": [{"name": f"r{k}", "hosts": [f"{labels}.h{k}-{j}.test" for j in range(4)],
                                      "paths": ["/"], "strip_path": False}]} for k in range(n)]
            built.clear()
            with mock.patch.object(ferrum._HostScopedBarePathIndex, "__init__", recording):
                result, report, _ = migrate("kong", json_module.dumps({"_format_version": "3.0", "services": services}))
            assert_structurally_valid(self, result.config)
            return result, report

        convert("guard.test")
        self.assertTrue(built)
        for index in built:
            self.assertIsNone(index._exact_under)  # no wildcard lookup: nothing built per label
            self.assertEqual(index._wildcard_under, {})
        convert("*.guard.test")
        for index in built:
            if index._exact_under is not None:
                # Only the guard's suffix (no host is under it): one key per table, no entries.
                self.assertEqual(set(index._exact_under), {".guard.test"})
                self.assertEqual(sum(map(len, index._exact_under.values())), 0)
                self.assertEqual(set(index._wildcard_under), {".guard.test"})

    def test_envoy_vhost_lookup_stops_at_the_first_answer_without_enumerating_every_host(self):
        # A wildcard guard's lookup reads the virtual hosts under its suffix lazily, each once, and stops at the first
        # that answers: 300 slash prefixes on *.example.test beside 300 exact virtual hosts with 21 aliases each, the
        # first answering `/` and the others on disjoint exact paths, read one key per guard (on 5a597f1 every guard
        # enumerated all 300 first, and each virtual host once per alias). A virtual host with many aliases under a
        # suffix is listed once in its table.
        import yaml as yaml_module
        from unittest import mock
        from helpers import read_fixture
        from ferrum_migration import ferrum
        yielded = []
        inner = ferrum._VhostHostIndex.iter_keys

        def counting(self, *args, **kwargs):
            for key in inner(self, *args, **kwargs):
                yielded.append(key)
                yield key

        doc = yaml_module.safe_load(read_fixture("envoy", "envoy.yaml"))
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["route_config"]["virtual_hosts"] = [
            {"name": "guard", "domains": ["*.example.test"],
             "routes": [{"match": {"prefix": f"/p{k}/"}, "route": {"cluster": "users_service"}} for k in range(300)]},
            {"name": "h0", "domains": ["h0.example.test"] + [f"a{j}.h0.example.test" for j in range(20)],
             "routes": [{"match": {"prefix": "/"}, "route": {"cluster": "users_service"}}]}] + [
            {"name": f"h{k}", "domains": [f"h{k}.example.test"] + [f"a{j}.h{k}.example.test" for j in range(20)],
             "routes": [{"match": {"path": f"/q{k}"}, "route": {"cluster": "users_service"}}]} for k in range(1, 300)]
        with mock.patch.object(ferrum._VhostHostIndex, "iter_keys", counting):
            result, report, _ = migrate("envoy", yaml_module.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        guards = [c for c in report.caveats if c.code == "trailing-slash-bare-path"]
        self.assertTrue(guards)
        self.assertEqual(len(guards), 300)
        self.assertLess(len(yielded), 3 * 300)
        index = ferrum._VhostHostIndex()
        for k in range(50):
            index.add(f"v{k}", [f"a{j}.v{k}.example.test" for j in range(20)])
        self.assertEqual(index._under(False, ".example.test"), [f"v{k}" for k in range(50)])

    def test_envoy_vhost_keys_repeated_across_guard_domains_count_toward_the_bound(self):
        # A guard with many wildcard domains reads one alternate virtual host once per domain it has an alias under;
        # each repeated key counts as a route check before it is discarded, so the walk ends at the conversion's
        # bound: 100 slash prefixes on 24 disjoint wildcard domains, 100 path-disjoint virtual hosts with one alias
        # under each, and a `/` route on a disjoint host that passes the listener-wide precheck. With the bound at
        # 20,000 checks the lookup stops near it (on d4e1863 it read 118,842 keys, the repeats uncharged).
        import yaml as yaml_module
        from unittest import mock
        from helpers import read_fixture
        from ferrum_migration import ferrum
        yielded = []
        inner = ferrum._VhostHostIndex.iter_keys

        def counting(self, *args, **kwargs):
            for key in inner(self, *args, **kwargs):
                yielded.append(key)
                yield key

        doc = yaml_module.safe_load(read_fixture("envoy", "envoy.yaml"))
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        domains = [f"d{i}.test" for i in range(24)]
        hcm["route_config"]["virtual_hosts"] = [
            {"name": "guard", "domains": [f"*.{domain}" for domain in domains],
             "routes": [{"match": {"prefix": f"/p{k}/"}, "route": {"cluster": "users_service"}} for k in range(100)]},
            {"name": "other", "domains": ["other.test"],
             "routes": [{"match": {"prefix": "/"}, "route": {"cluster": "users_service"}}]}] + [
            {"name": f"v{k}", "domains": [f"v{k}.{domain}" for domain in domains],
             "routes": [{"match": {"path": f"/q{k}"}, "route": {"cluster": "users_service"}}]} for k in range(100)]
        with mock.patch.object(ferrum, "_MAX_ROUTE_CHECKS", 20_000), \
                mock.patch.object(ferrum._VhostHostIndex, "iter_keys", counting):
            result, report, _ = migrate("envoy", yaml_module.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        self.assertLess(len(yielded), 21_000)
        messages = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path"]
        self.assertTrue(any("bound of 20,000 route checks" in message for message in messages), messages[:3])

    def test_envoy_listener_index_builds_suffix_tables_only_for_wildcard_guards(self):
        # The same for the virtual hosts of an Envoy listener (and the listener's preempting virtual hosts): no
        # domain-suffix table before a wildcard guard asks, and then only its own suffix's (on 9c2e57a every ancestor
        # suffix of every domain was kept, 129 MiB for 1,250 virtual hosts with four 90-label domains each).
        import yaml as yaml_module
        from unittest import mock
        from helpers import read_fixture
        from ferrum_migration import ferrum
        built = []
        inner = ferrum._VhostHostIndex.__init__

        def recording(self, *args):
            inner(self, *args)
            built.append(self)

        def convert(guard_host, n=200):
            labels = ".".join(["x"] * 90)
            doc = yaml_module.safe_load(read_fixture("envoy", "envoy.yaml"))
            hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
            hcm["route_config"]["virtual_hosts"] = [
                {"name": "guard", "domains": [guard_host],
                 "routes": [{"match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}]}] + [
                {"name": f"v{k}", "domains": [f"{labels}.h{k}-{j}.test" for j in range(4)],
                 "routes": [{"match": {"prefix": "/"}, "route": {"cluster": "users_service"}}]} for k in range(n)]
            built.clear()
            with mock.patch.object(ferrum._VhostHostIndex, "__init__", recording):
                result, report, _ = migrate("envoy", yaml_module.safe_dump(doc))
            assert_structurally_valid(self, result.config)
            return result, report

        result, _ = convert("guard.test")
        self.assertTrue(built)
        self.assertEqual(status(one_proxy(self, result.config, "=/api")), "exact-guard")
        for index in built:
            self.assertIsNone(index._exact_under)  # no wildcard lookup: nothing built per label
            self.assertEqual(index._wildcard_under, {})
        result, _ = convert("*.guard.test")
        self.assertTrue(any(index._exact_under is not None for index in built))
        for index in built:
            if index._exact_under is not None:
                # Only the guard's own suffix: one key per table (no other virtual host is under it).
                self.assertEqual(set(index._exact_under), {".guard.test"})
                self.assertEqual(sum(map(len, index._exact_under.values())), 0)
                self.assertEqual(set(index._wildcard_under), {".guard.test"})

    def test_compiled_regex_programs_stay_compact_across_virtual_hosts(self):
        # Eight virtual hosts, each with a proxying /api/ prefix and sixteen distinct direct-response regexes whose
        # wide bounded repeats are only ruled out for /api by evaluation, so every regex program is built and kept
        # for the conversion. Each keeps a few values per stretch of identical elements, not per expanded
        # repetition: the conversion's traced peak stays a few MiB (30.7 MiB on a6adb3e, which kept every element
        # of each [xy]{0,999}[xz]{0,999}; with 64 such hosts of 64 routes its peak RSS was 1,028 MiB, 129 MiB now).
        import tracemalloc
        from unittest import mock
        from ferrum_migration import ferrum
        builds = [0]
        inner = ferrum._regex_program.__wrapped__

        def counting(pattern):
            builds[0] += 1
            return inner(pattern)

        def host_routes(v):
            return [{"name": f"api{v}", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}] + [
                {"name": f"r{v}-{k}", "match": {"safe_regex": {
                    "regex": "^/ap[xy]{0,999}[xz]{0,999}[0-9][i][%05d]{0}$" % (v * 16 + k)}},
                 "direct_response": {"status": 418}} for k in range(16)]
        extra = [{"name": f"vh{v}", "domains": [f"h{v}.example.test"], "routes": host_routes(v)} for v in range(1, 8)]
        tracemalloc.start()
        try:
            with mock.patch.object(ferrum._regex_program, "__wrapped__", counting):
                result, report, _ = self.envoy_with(host_routes(0), domains=("h0.example.test",),
                                                    extra_vhosts=extra)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(builds[0], 128)
        self.assertEqual(result.stats["proxies"], 152)
        self.assertLess(peak, 8 * 2 ** 20)
        # The compact form reads as the expanded one did: a wide repeat is one stretch, and the verdicts hold.
        runs, fold = ferrum._regex_elements("^/ap[xy]{0,999}[xz]{0,999}[0-9][i][00001]{0}$")
        self.assertEqual(runs, (("/", "one", 1), ("a", "one", 1), ("p", "one", 1), ("[xy]", "opt", 999),
                                ("[xz]", "opt", 999), ("[0-9]", "one", 1), ("[i]", "one", 1)))
        self.assertFalse(fold)
        self.assertTrue(ferrum._regex_verdict("^/ap[xy]{0,999}[xz]{0,999}[0-9][i]$", "/apxxz7i"))
        self.assertFalse(ferrum._regex_verdict("^/ap[xy]{0,999}[xz]{0,999}[0-9][i]$", "/api"))

    def test_concurrent_conversions_do_not_charge_each_other(self):
        # Each regex step charges the meter its caller passes, so work another conversion does in between (here,
        # a whole conversion run at the first step of a precheck) does not spend this guard's budget: the precheck
        # proves the same miss with the same budget left as when it runs alone.
        from unittest import mock
        from ferrum_migration import ferrum
        from ferrum_migration.ferrum import _regex_may_match_spelling
        path = "/svc-" + "segment-" * 24 + "end"
        pattern = "^/svc-[a-z0-9-]{0,99}[ab]{0,99}/[a-z0-9]$"
        alone = [100_000]
        self.assertFalse(_regex_may_match_spelling(pattern, path, alone))
        original_program = ferrum._regex_program
        interleaved = [False]

        def interleaving_program(regex):
            program = original_program(regex)
            if program is None or regex != pattern:
                return program
            step, start, accepting = program

            def interleaving(states, char, meter=None):
                if not interleaved[0]:
                    interleaved[0] = True
                    other = [{"name": "svc", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}}] + [
                        {"name": f"t{k}", "match": {"safe_regex": {"regex": f"^/ap[a-z]{{0,99}}[b-z]{{{k + 1}}}$"}},
                         "direct_response": {"status": 418}} for k in range(16)]
                    self.envoy_with(other)
                return step(states, char, meter)
            return interleaving, start, accepting

        ferrum._regex_program.cache_clear()
        budget = [100_000]
        with mock.patch.object(ferrum, "_regex_program", interleaving_program):
            self.assertFalse(_regex_may_match_spelling(pattern, path, budget))
        self.assertTrue(interleaved[0])
        self.assertEqual(budget, alone)

    def test_envoy_folded_suffix_regex_matches_escapes_of_uppercase_characters(self):
        # `prefix: /apJ/` (410) and `(?i)^.*[^J]4A$` (418): Envoy 1.39.1 answers /apJ with 404 and both /ap%4A and
        # /ap%4a with 418 (the escape of 'J' is %4A, whatever the pattern's case folding); Edge v1.0.1 decodes both
        # to /apJ (404 from the guard). Reported.
        report = self.envoy_with([
            {"name": "apj", "match": {"prefix": "/apJ/"}, "direct_response": {"status": 410}},
            {"name": "teapot", "match": {"safe_regex": {"regex": "(?i)^.*[^J]4A$"}},
             "direct_response": {"status": 418}}])[1]
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("can match envoy route 'teapot'", caveat.message)
        from ferrum_migration.ferrum import _BarePathIndex
        index = _BarePathIndex([(0, spec("upper", "(?i)^.*4A$", kind="regex")),
                                (1, spec("lower", "(?i)^.*4a$", kind="regex")),
                                (2, spec("letter", "(?i)^.*J$", kind="regex")),
                                (3, spec("other", "(?i)^.*6A$", kind="regex"))])
        found = {route.name for bucket in index.spelling_buckets("/apJ") for _, route in bucket}
        self.assertEqual(found, {"upper", "lower", "letter"})

    def test_bare_path_indexes_are_built_only_for_a_guard(self):
        # NGINX regex locations `~ <long suffix>$` and no trailing-slash location: no guard, so no bare-path index
        # (nor spelling trie) is built. Each index used to allocate a dict per suffix character.
        from unittest import mock
        import ferrum_migration.ferrum as ferrum_module
        locations = "".join(f"    location ~ {'download-' * 48}asset-{i:06d}$ {{ return 418; }}\n" for i in range(200))
        config = f"events {{}}\nhttp {{\n  server {{\n    listen 8080;\n{locations}  }}\n}}\n"
        built = [0]
        real = ferrum_module._BarePathLookup.__init__

        def counting(self, plan):
            built[0] += 1
            real(self, plan)

        with mock.patch.object(ferrum_module._BarePathLookup, "__init__", counting):
            result, report, _ = migrate("nginx", config, fmt="nginx")
        self.assertEqual(len([p for p in result.config["proxies"] if "asset-" in str(p)]), 200)
        self.assertEqual(built[0], 0)
        # A spelling trie holds at most twice as many nodes as suffixes, whatever their length.
        from ferrum_migration.ferrum import _suffix_radix_trie

        def nodes(trie):
            return 1 + sum(nodes(child) for key, (_, child) in ((k, v) for k, v in trie.items() if k))

        suffixes = {f"{'download-' * 48}asset-{i:06d}": [] for i in range(200)}
        self.assertLessEqual(nodes(_suffix_radix_trie(suffixes)), 2 * len(suffixes) + 1)

    def test_envoy_later_route_is_reported_only_for_a_spelling_the_covering_route_misses(self):
        # `prefix: /api/` (410), `^/ap(i|x)$` and `^/api$` (404), then a 418 route. Envoy 1.39.1 answers /api, /ap%69
        # and /%61pi with 404 when the last route is `^/ap[i]$` (it matches the literal /api alone, which the earlier
        # routes answer): nothing to report. With `^/ap[^i]69$`, /ap%69 gets 418 (reported, with that spelling as
        # the example) while /%61pi still gets 404.
        def route(name, match, status):
            return {"name": name, "match": match, "direct_response": {"status": status}}

        head = [route("api", {"prefix": "/api/"}, 410), route("either", {"safe_regex": {"regex": "^/ap(i|x)$"}}, 404),
                route("exact", {"safe_regex": {"regex": "^/api$"}}, 404)]
        result, report, _ = self.envoy_with(head + [route("teapot", {"safe_regex": {"regex": "^/ap[i]$"}}, 418)])
        self.assertEqual(self.bare_404_exceptions(report), [])
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
        for regex, example in (("^/ap[^i]69$", "/ap%69"), ("^/[^a]61pi$", "/%61pi"), ("^/ap[^j]6[aA]$", None),
                               ("^/.*[^a-z].*$", "/%61pi"), ("^/a.*$", "/a%70i")):
            with self.subTest(regex=regex):
                report = self.envoy_with(head + [route("teapot", {"safe_regex": {"regex": regex}}, 418)])[1]
                if example is None:
                    self.assertEqual(self.bare_404_exceptions(report), [])
                    continue
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
                self.assertIn(f"(such as {example!r}) is not matched by envoy route 'exact' in", caveat.message)
                self.assertIn("can match envoy route 'teapot'", caveat.message)

    def test_envoy_spelling_examples_do_not_depend_on_the_hash_seed(self):
        # `prefix: /apj/` and a later `^/ap[^j]6[aA]$`: both /ap%6A and /ap%6a reach it; the report names the
        # uppercase one whatever PYTHONHASHSEED is.
        import os
        import subprocess
        import sys

        import ferrum_migration
        script = textwrap.dedent("""
            import sys
            sys.path.insert(0, sys.argv[1])
            from ferrum_migration.ferrum import _spelling_example
            from test_bare_path import spec
            print(_spelling_example(spec("t", "^/ap[^j]6[aA]$", kind="regex"), "/apj"))
        """)
        tests_dir = os.path.dirname(os.path.abspath(__file__))
        src = os.path.dirname(os.path.dirname(os.path.abspath(ferrum_migration.__file__)))
        seen = set()
        for seed in ("1", "2", "3"):
            env = dict(os.environ, PYTHONHASHSEED=seed, PYTHONPATH=os.pathsep.join([src, tests_dir]))
            seen.add(subprocess.run([sys.executable, "-c", script, src], env=env, check=True, capture_output=True,
                                    text=True).stdout.strip())
        self.assertEqual(seen, {"/ap%6A"})
        report = self.envoy_with([
            {"name": "apj", "match": {"prefix": "/apj/"}, "direct_response": {"status": 410}},
            {"name": "teapot", "match": {"safe_regex": {"regex": "^/ap[^j]6[aA]$"}},
             "direct_response": {"status": 418}}])[1]
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
        self.assertIn("(such as '/ap%6A')", caveat.message)

    def test_envoy_disjoint_suffix_regexes_are_not_evaluated_for_every_guard(self):
        # N prefixes `/api-NNNNi/` (410) and N regex routes `^.*zzz-NNNNi$` (418) in one catch-all virtual host: no
        # spelling of a bare path ends with a regex route's whole suffix, so no regex route is a candidate for a
        # guard. Looking them up by the last character alone evaluated all N for every guard (160,000 at N = 400).
        from unittest import mock
        import ferrum_migration.ferrum as ferrum_module

        def run(n):
            routes = [{"name": f"api-{i:04d}", "match": {"prefix": f"/api-{i:04d}i/"},
                       "direct_response": {"status": 410}} for i in range(n)]
            routes += [{"name": f"zzz-{i:04d}", "match": {"safe_regex": {"regex": f"^.*zzz-{i:04d}i$"}},
                        "direct_response": {"status": 418}} for i in range(n)]
            real = ferrum_module._regex_may_match_spelling
            calls = [0]

            def counting(pattern, bare):
                calls[0] += 1
                return real(pattern, bare)

            with mock.patch.object(ferrum_module, "_regex_may_match_spelling", side_effect=counting):
                result, report, _ = self.envoy_with(routes)
            self.assertNotIn("trailing-slash-bare-path-404", codes(report))
            self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
            self.assertEqual(self.guard_termination(result.config, f"=/api-{n - 1:04d}i")["status_code"], 404)
            return calls[0]

        self.assertLess(run(100), 200)
        self.assertLess(run(400), 800)
        # The trie lookup still finds a regex route whose suffix a spelling ends with, inside an escape included.
        from ferrum_migration.ferrum import _BarePathIndex
        index = _BarePathIndex([(0, spec("hex", "^.*%69$", kind="regex")), (1, spec("nine", "^.*9$", kind="regex")),
                                (2, spec("upper", "^.*6A$", kind="regex")), (3, spec("folded", "(?i)^.*P%6[9]$",
                                                                                     kind="regex")),
                                (4, spec("miss", "^.*zzz-i$", kind="regex")), (5, spec("slash", "^.*%2F$",
                                                                                       kind="regex"))])
        found = {route.name for bucket in index.spelling_buckets("/api") for _, route in bucket}
        self.assertEqual(found - {"hex", "folded", "slash"}, {"nine"})
        found = {route.name for bucket in index.spelling_buckets("/apj") for _, route in bucket}
        self.assertIn("upper", found)
        self.assertNotIn("nine", found)
        self.assertNotIn("miss", found)

    def test_spelled_path_helpers(self):
        from ferrum_migration.ferrum import _guard_spelling_matches, _regex_may_match_spelling
        for pattern, bare in (("^/ap[^i]69$", "/api"), ("^/api$", "/api"), ("^/%61%70%69$", "/api"),
                              ("(?i)^/AP%69$", "/api"), ("^/a(p|q)i$", "/api"), ("^/section/ap%6[9]$", "/section/api"),
                              ("^/.*%.*$", "/api")):
            with self.subTest(pattern=pattern):
                self.assertTrue(_regex_may_match_spelling(pattern, bare))
        # Proven misses: another path, an encoded '/' (never received), an escape of another character, letter case.
        for pattern, bare in (("^/zzz.*$", "/api"), ("^/section%2[Ff]api$", "/section/api"), ("^/ap%6A$", "/api"),
                              ("^/AP%69$", "/api"), ("^/api/.+$", "/api")):
            with self.subTest(miss=pattern):
                self.assertFalse(_regex_may_match_spelling(pattern, bare))
        self.assertFalse(_guard_spelling_matches("/section%2Fapi", "/section/api", prefix=False))
        self.assertFalse(_guard_spelling_matches("/section%2f", "/section/api", prefix=True))
        self.assertTrue(_guard_spelling_matches("/section/ap%69", "/section/api", prefix=False))
        self.assertTrue(_guard_spelling_matches("/%61P", "/api", prefix=True, fold=True))
        self.assertFalse(_guard_spelling_matches("/%41pi", "/api", prefix=False, fold=True))

    def test_percent_encoded_spelling_examples_decode_to_the_path(self):
        from urllib.parse import unquote

        from ferrum_migration.ferrum import _percent_encoded_spelling
        for path, spelling in (("/api", "/ap%69"), ("/-", "/%2D"), ("/a-", "/%61-"), ("/-_", "/-%5F"),
                               ("/v1.", "/v%31."), ("/\u00e9", "/%C3%A9")):
            with self.subTest(path=path):
                self.assertEqual(_percent_encoded_spelling(path), spelling)
                self.assertEqual(unquote(spelling), path)

    def test_refused_404_response_is_not_copied_to_the_guard(self):
        big = "x" * (1024 * 1024)
        result, report, _ = self.envoy_with([
            {"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}},
            {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 404, "body": {"inline_string": big}}},
        ])
        # The fallback's termination exceeds Ferrum's config limit and is refused; the guard must stay loadable.
        assert_structurally_valid(self, result.config)
        self.assertTrue(all(len(json.dumps(p["config"])) < 1024 * 1024 for p in result.config["plugin_configs"]))
        self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
        self.assertNotIn(big, json.dumps(self.guard_termination(result.config)))
        self.assertIn("trailing-slash-bare-path-response", codes(report, "warning"))
        # Control: a representable 404 body is still copied without that warning.
        result, report, _ = self.envoy_with([
            {"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}},
            {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 404, "body": {"inline_string": "gone"}}},
        ])
        self.assertIn("gone", json.dumps(self.guard_termination(result.config)))
        self.assertNotIn("trailing-slash-bare-path-response", codes(report))

    def test_envoy_hcm_fault_abort_can_answer_the_no_route_request(self):
        def fault(abort=None, delay=None, disabled=False):
            typed = {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault"}
            if abort is not None:
                typed["abort"] = abort
            if delay is not None:
                typed["delay"] = delay
            entry = {"name": "envoy.filters.http.fault", "typed_config": typed}
            if disabled:
                entry["disabled"] = True
            return entry

        routes = [{"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}]
        abort = {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}}
        # Envoy 1.39 answers GET /api with the HCM fault filter's 503 although no route matches.
        report = self.envoy_with(routes, fault(abort=abort))[1]
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("fault filter", caveat.message)
        # A disabled filter, a 0% abort and a delay-only fault do not change the 404.
        for entry in (fault(abort=abort, disabled=True),
                      fault(abort={"http_status": 503, "percentage": {"numerator": 0}}),
                      fault(delay={"fixed_delay": "1s", "percentage": {"numerator": 100, "denominator": "HUNDRED"}})):
            with self.subTest(entry=entry):
                report = self.envoy_with(routes, entry)[1]
                self.assertNotIn("trailing-slash-bare-path", codes(report))
                self.assertIn("trailing-slash-prefix", codes(report, "info"))

    def test_nginx_server_limit_req_is_reported_for_an_unmatched_bare_path(self):
        def message(http_level, server_level):
            _, report, _ = nginx(f"""
                http {{
                  limit_req_zone $binary_remote_addr zone=bare:1m rate=1r/m;
                  {http_level}
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {server_level}
                    location /review-missing/ {{ return 410 retired; }}
                  }}
                }}
            """)
            return next(c for c in report.caveats if c.code == "nginx-bare-path-404").message

        # NGINX 1.31 answers the third GET /review-missing within a minute with the limiter's status.
        self.assertIn("limit_req", message("", "limit_req zone=bare; limit_req_status 429;"))
        self.assertIn("limit_req", message("limit_req zone=bare;", ""))
        self.assertNotIn("limit_req", message("", ""))

    def test_nginx_always_headers_are_sent_with_the_bare_path_404(self):
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                client_max_body_size 0;
                location /api/ { return 410; }
                location / {
                  add_header X-Route-Version 7 always;
                  add_header X-Only-On-Success 1;
                  add_header X-Request $request_id always;
                  return 404 "Retired endpoint";
                }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        termination = self.guard_termination(result.config)
        self.assertEqual(termination.get("headers"), {"x-route-version": "7"})
        self.assertIn("Retired endpoint", json.dumps(termination))
        caveat = next(c for c in report.caveats if c.code == "nginx-bare-path-404-headers")
        self.assertIn("X-Request", caveat.message)
        self.assertNotIn("X-Only-On-Success", caveat.message)
        # No location matches: the server's 'always' headers go with the static handler's 404.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                client_max_body_size 0;
                add_header X-Server-Policy strict always;
                add_header X-Success-Only 1;
                location /api/ { return 410; }
              }
            }
        """)
        self.assertEqual(self.guard_termination(result.config).get("headers"), {"x-server-policy": "strict"})
        self.assertNotIn("nginx-bare-path-404-headers", codes(report))


    def test_nginx_credential_like_always_header_is_not_copied(self):
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                client_max_body_size 0;
                location /api/ { return 410; }
                location / {
                  add_header X-Api-Key zq-secret-value-8812 always;
                  add_header X-Route-Version 7 always;
                  return 404 "Retired endpoint";
                }
              }
            }
        """)
        self.assertEqual(self.guard_termination(result.config).get("headers"), {"x-route-version": "7"})
        self.assertNotIn("zq-secret-value-8812", json.dumps(result.config))
        caveat = next(c for c in report.caveats if c.code == "nginx-bare-path-404-headers")
        self.assertIn("x-api-key", caveat.message.lower())
        self.assertNotIn("zq-secret-value-8812", json.dumps([c.to_dict() for c in report.caveats]))

    def test_kong_tls_only_404_fallback_is_not_a_certain_404(self):
        def run(protocols):
            return kong(f"""
                _format_version: "3.0"
                services:
                  - name: api
                    url: http://echo-a:8080
                    routes: [{{name: api, paths: ["/api/"], strip_path: false}}]
                  - name: web
                    url: http://echo-c:8080
                    routes:
                      - name: web
                        paths: ["/"]
                        {protocols}
                        plugins: [{{name: request-termination, config: {{status_code: 404, message: gone}}}}]
            """)

        # Kong 3.10 answers plaintext GET /api with 426 from the HTTPS-only fallback (404 over HTTPS), and with 415
        # from a gRPC fallback to a request that is not gRPC (before request-termination runs).
        for protocols in ("protocols: [https]", "protocols: [grpc]", "protocols: [grpc, grpcs]"):
            with self.subTest(protocols=protocols):
                _, report, _ = run(protocols)
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
                self.assertEqual(caveat.severity, "error")
                self.assertIn("kong route 'web'", caveat.message)
        # Omitted protocols: Kong 3.10 defaults them to http and https (404 for GET /api), Kong 3.16 to https alone
        # (426 for plaintext GET /api, 404 over HTTPS); the version is not in the file, so not a certain 404.
        _, report, _ = run("")
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertEqual(caveat.severity, "error")
        self.assertIn("kong route 'web'", caveat.message)
        # Control: the same fallback with explicit http and https is Kong's 404 in every version.
        _, report, _ = run("protocols: [http, https]")
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))

    def test_nginx_return_without_text_is_a_generated_error_page(self):
        def run(fallback):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    location /api/ {{ return 410; }}
                    location / {{ {fallback} }}
                  }}
                }}
            """)[1]

        # NGINX 1.31 sends its built-in HTML 404 page for 'return 404;'.
        caveat = next(c for c in run("return 404;").caveats if c.code == "trailing-slash-bare-path-response")
        self.assertIn("HTML error page", caveat.message)
        self.assertNotIn("trailing-slash-bare-path-response", codes(run('return 404 "Retired endpoint";')))

    def test_envoy_direct_response_headers_are_reported_when_copied(self):
        def run(extra):
            route = {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 404}}
            route.update(extra)
            return self.envoy_with([
                {"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}, route])[1]

        # Envoy 1.39 sends x-route-version with the direct 404 for GET /api.
        report = run({"response_headers_to_add": [{"header": {"key": "x-route-version", "value": "7"}}]})
        messages = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path-response"]
        self.assertTrue(any("response_headers_to_add" in m for m in messages), messages)
        # A bodyless direct 404 is sent by Envoy 1.39 without a Content-Type, and by the guard (Edge v1.0.1) with
        # text/plain: reported too. With a body, both send text/plain and nothing is reported.
        caveat = next(c for c in run({}).caveats if c.code == "trailing-slash-bare-path-response")
        self.assertIn("without a Content-Type", caveat.message)
        self.assertNotIn("trailing-slash-bare-path-response", codes(run(
            {"direct_response": {"status": 404, "body": {"inline_string": "Gone"}}})))
        # Envoy 1.39 sends {"reason":"Gone"} with Content-Type application/json for an empty inline body with a
        # body_format: the format is reported, and the bodyless claim is not made.
        for direct in ({"status": 404, "body": {"inline_string": ""}, "body_format": {"json_format": {"reason": "Gone"}}},
                       {"status": 404, "body_format": {"json_format": {"reason": "Gone"}}}):
            with self.subTest(direct=direct):
                messages = [c.message for c in run({"direct_response": direct}).caveats
                            if c.code == "trailing-slash-bare-path-response"]
                self.assertTrue(any("body_format" in m for m in messages), messages)
                self.assertFalse(any("without a Content-Type" in m for m in messages), messages)
        # Response header operations (which can set the Content-Type) leave the bodyless claim out too.
        messages = [c.message for c in run({"response_headers_to_add": [
            {"header": {"key": "content-type", "value": "application/problem+json"}}]}).caveats
            if c.code == "trailing-slash-bare-path-response"]
        self.assertTrue(any("response_headers_to_add" in m for m in messages), messages)
        self.assertFalse(any("without a Content-Type" in m for m in messages), messages)

    def test_envoy_direct_response_body_format_is_reported_when_copied(self):
        def run(direct):
            return self.envoy_with([
                {"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}},
                {"name": "rest", "match": {"prefix": "/"}, "direct_response": direct}])[1]

        # Envoy 1.39 answers GET /api with JSON built from the format (the requested path included).
        report = run({"status": 404, "body": {"inline_string": "Original body"},
                      "body_format": {"json_format": {"message": "%LOCAL_REPLY_BODY%", "path": "%REQ(:PATH)%"}}})
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-response")
        self.assertIn("body_format", caveat.message)
        self.assertNotIn("trailing-slash-bare-path-response",
                         codes(run({"status": 404, "body": {"inline_string": "Original body"}})))


    def test_envoy_health_check_filter_can_answer_the_bare_path(self):
        def health(headers, **extra):
            typed = {"@type": "type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck",
                     "pass_through_mode": False, "headers": headers}
            typed.update(extra)
            return {"name": "envoy.filters.http.health_check", "typed_config": typed}

        routes = [{"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}}]
        # Envoy 1.39 answers GET /api with 200 from a health check filter matching it.
        # The exact route added for /api also receives its percent-encoded spellings (Ferrum Edge v1.0.1 decodes
        # /ap%69 and /%61pi to /api), with or without a query: with normalize_path false Envoy 1.39.1 answers
        # GET /ap%69 with 200 from a health check matching it exactly, and GET /%61pi from one with the prefix /%61.
        for headers in ([{"name": ":path", "string_match": {"exact": "/api"}}],
                        [{"name": ":path", "exact_match": "/api"}],
                        [{"name": "x-envoy-livenessprobe", "present_match": True}],
                        [{"name": ":path", "string_match": {"exact": "/ap%69"}}],
                        [{"name": ":path", "string_match": {"exact": "/ap%69?probe=1"}}],
                        [{"name": ":path", "string_match": {"exact": "/%61%70%69"}}],
                        [{"name": ":path", "string_match": {"prefix": "/%61"}}],
                        [{"name": ":path", "string_match": {"prefix": "/ap%6"}}],
                        [{"name": ":path", "prefix_match": "/api?"}],
                        # An empty legacy exact_match is a presence match in Envoy (1.39.1 answers /api and /ap%69
                        # with 200 from it).
                        [{"name": ":path", "exact_match": ""}]):
            with self.subTest(headers=headers):
                report = self.envoy_with(routes, health(headers))[1]
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
                self.assertIn("health_check", caveat.message)
        # Controls: a matcher that excludes /api (also when encoded: /ap%6A is /apj, and paths are case-sensitive),
        # and a disabled filter.
        controls = [health([{"name": ":path", "string_match": {"exact": "/healthz"}}]),
                    health([{"name": ":path", "exact_match": "/healthz"}]),
                    health([{"name": ":path", "string_match": {"exact": "/ap%6A"}}]),
                    health([{"name": ":path", "string_match": {"exact": "/AP%49"}}]),
                    health([{"name": ":path", "string_match": {"prefix": "/api/"}}]),
                    health([{"name": ":path", "string_match": {"exact": "/api%3Fx"}}]),
                    dict(health([{"name": ":path", "string_match": {"exact": "/api"}}]), disabled=True),
                    health([{"name": ":path", "string_match": {"exact": "/healthz"}}], pass_through_mode=True)]
        for entry in controls:
            with self.subTest(entry=entry):
                report = self.envoy_with(routes, entry)[1]
                self.assertNotIn("trailing-slash-bare-path", codes(report))
                self.assertNotIn("trailing-slash-bare-path-404", codes(report))
        # An encoded '/' is never received by the guard: Edge v1.0.1 answers /section%2Fapi and /section%2fapi with
        # 400 before routing (Envoy 1.39.1 answers them 200 from the health check), so a matcher on it excludes
        # /section/api; an encoded letter still reaches it.
        section = [{"name": "section", "match": {"prefix": "/section/api/"}, "route": {"cluster": "users_service"}}]
        for exact, reaches in (("/section%2Fapi", False), ("/section%2fapi", False), ("/section/ap%69", True)):
            with self.subTest(exact=exact):
                report = self.envoy_with(section, health([{"name": ":path", "string_match": {"exact": exact}}]))[1]
                self.assertEqual("trailing-slash-bare-path" in codes(report, "error"), reaches)
        # The HCM's normalize_path runs before the filter reads the path: it decodes the escapes of unreserved
        # characters and keeps the others as written. Envoy 1.39.1 with it answers /api, /ap%69 and /%61pi with 404
        # from a matcher for /ap%69 (normalize_path false: 200 for /ap%69, above), and /a%3Ab with 200 from a matcher
        # for /a%3Ab (a reserved escape, kept; /a%3ab gets 404); a matcher for /api still answers all three (200).
        normalize = {"normalize_path": True}
        for slash, exact, reaches in (("/api/", "/ap%69", False), ("/api/", "/%61pi", False), ("/api/", "/api", True),
                                      ("/a:b/", "/a%3Ab", True), ("/a:b/", "/a%3ab", True), ("/a:b/", "/%61:b", False)):
            with self.subTest(normalized=exact):
                prefix = [{"name": "api", "match": {"prefix": slash}, "route": {"cluster": "users_service"}}]
                report = self.envoy_with(prefix, health([{"name": ":path", "string_match": {"exact": exact}}]),
                                         hcm_fields=normalize)[1]
                self.assertEqual("trailing-slash-bare-path" in codes(report, "error"), reaches)
        # Without normalize_path on the connection manager, Envoy reads the runtime key
        # http_connection_manager.normalize_path when it loads it. Envoy 1.39.1 answers /ap%69 with 404 from a
        # matcher for /ap%69 when a static layer sets it to 100 (flat or nested, also before an admin layer), and
        # with 200 when it is 0, when a disk layer after it sets 0, or when the connection manager sets
        # normalize_path false. A null normalize_path is an unset wrapper (404 with the static 100), and a string
        # value is read as a number: 404 with "100", "100.5" and "1e2", 200 with "0" and "abc".
        key = "http_connection_manager.normalize_path"
        static = {"name": "static", "static_layer": {key: 100}}
        nested = {"name": "static", "static_layer": {"http_connection_manager": {"normalize_path": 100}}}
        admin = {"name": "admin", "admin_layer": {}}
        disk = {"name": "disk", "disk_layer": {"symlink_root": "/srv/runtime/current", "subdirectory": "envoy"}}
        def text(value):
            return [{"name": "static", "static_layer": {key: value}}]

        for layers, hcm, reaches in (([static], None, False), ([nested, admin], None, False),
                                     ([{"name": "static", "static_layer": {key: 0}}], None, True),
                                     ([static, disk], None, True), ([static], {"normalize_path": False}, True),
                                     (None, None, True), ([static], {"normalize_path": None}, False),
                                     (text("100"), None, False), (text("100.5"), None, False),
                                     (text("1e2"), None, False), (text("0"), None, True), (text("abc"), None, True)):
            with self.subTest(runtime=layers, hcm=hcm):
                bootstrap = {"layered_runtime": {"layers": layers}} if layers is not None else None
                report = self.envoy_with(routes, health([{"name": ":path", "string_match": {"exact": "/ap%69"}}]),
                                         hcm_fields=hcm, bootstrap_fields=bootstrap)[1]
                self.assertEqual("trailing-slash-bare-path" in codes(report, "error"), reaches)
        # Pass-through mode answers 404 while healthy and 503 after POST /healthcheck/fail (Envoy 1.39): reported.
        # Envoy builds its cache only for a cache_time of at least 1 ms: Envoy 1.39.1 answers /api with 404 alike
        # with cache_time omitted, 0s and 0.0004s, so those are pass-through too; a 5s cache is read as answering.
        for cache_time in (None, "0s", "0.0004s", {"seconds": 0, "nanos": 400000}, "5s"):
            with self.subTest(cache_time=cache_time):
                extra = {"pass_through_mode": True}
                if cache_time is not None:
                    extra["cache_time"] = cache_time
                report = self.envoy_with(routes, health([{"name": ":path", "string_match": {"exact": "/api"}}],
                                                        **extra))[1]
                if cache_time == "5s":
                    self.assertIn("trailing-slash-bare-path", codes(report, "error"))
                    continue
                self.assertNotIn("trailing-slash-bare-path", codes(report))
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-404")
                self.assertIn("503", caveat.message)

    def test_envoy_route_fault_abort_preempts_a_direct_404(self):
        def run(per_filter):
            fallback = {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 404}}
            if per_filter:
                fallback["typed_per_filter_config"] = {"envoy.filters.http.fault": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                    "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}}}}
            inert = {"name": "envoy.filters.http.fault", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                "abort": {"http_status": 503, "percentage": {"numerator": 0}}}}
            return self.envoy_with([{"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}},
                                    fallback], inert)[1]

        # Envoy 1.39 answers GET /api with the route's 503 abort. Route selection is proven, the abort replaces the
        # 404 only when it fires (a percentage or header condition), so the wording is conditional.
        caveat = next(c for c in run(True).caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("envoy route 'rest'", caveat.message)
        self.assertIn("may not have answered", caveat.message)
        report = run(False)
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_envoy_unread_per_route_filter_can_preempt_a_direct_404(self):
        # Envoy 1.39: a buffer filter disabled in the HCM and enabled for the fallback with BufferPerRoute answers a
        # request body over its limit with 413 before the direct 404.
        def run(per_filter):
            fallback = {"name": "rest", "match": {"prefix": "/"}, "direct_response": {"status": 404}}
            if per_filter:
                fallback["typed_per_filter_config"] = {"envoy.filters.http.buffer": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute",
                    "buffer": {"max_request_bytes": 4}}}
            buffer = {"name": "envoy.filters.http.buffer", "disabled": True, "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer",
                "max_request_bytes": 1024}}
            return self.envoy_with([{"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}},
                                    fallback], buffer)[1]

        report = run(True)
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and "api" in c.ref)
        self.assertIn("envoy route 'rest'", caveat.message)
        self.assertNotIn("trailing-slash-prefix", codes(report))
        report = run(False)
        self.assertNotIn("trailing-slash-bare-path", codes(report))

    def test_envoy_grpc_only_fallback_is_conditional(self):
        # Envoy 1.39: a gRPC-only route (grpc: {}) does not answer an ordinary GET /api, which reaches the later
        # ^/api$ route (204). Its empty matcher is a condition: the later route is kept, and the gRPC-only 404 is not
        # copied as the certain answer for /api.
        result, report, _ = self.envoy_with([
            {"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 201}},
            {"name": "grpc-only", "match": {"prefix": "/", "grpc": {}}, "direct_response": {"status": 404}},
            {"name": "exact-api", "match": {"safe_regex": {"regex": "^/api$"}}, "direct_response": {"status": 204}},
        ])
        assert_structurally_valid(self, result.config)
        self.assertEqual(status(one_proxy(self, result.config, "~^/api$")), "terminated")
        self.assertNotIn("trailing-slash-prefix", codes(report))
        caveat = next(c for c in report.caveats if c.code == "route-refused" and "grpc-only" in c.ref)
        self.assertIn("grpc", caveat.message)
        self.assertFalse([p for p in result.config["proxies"]
                          if p.get("listen_path") == "=/api" and status(p) != "refused"])

    def test_envoy_route_fault_override_wins_over_the_hcm_abort(self):
        hcm_abort = {"name": "envoy.filters.http.fault", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
            "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}}}}

        def run(override):
            fallback = {"name": "rest", "match": {"prefix": "/"},
                        "direct_response": {"status": 404, "body": {"inline_string": "Gone"}}}
            if override:
                fallback["typed_per_filter_config"] = {"envoy.filters.http.fault": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault"}}
            return self.envoy_with([{"name": "api", "match": {"prefix": "/api/"}, "route": {"cluster": "users_service"}},
                                    fallback], hcm_abort)

        # Envoy 1.39 selects the fallback and its empty override disables the abort: 404 'Gone'.
        result, report, _ = run(True)
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("Gone", json.dumps(self.guard_termination(result.config)))
        # Without the override the HCM abort applies to the selected fallback too.
        self.assertIn("trailing-slash-bare-path", codes(run(False)[1], "error"))

    def test_envoy_route_coverage_without_a_proven_winner_disables_the_hcm_abort(self):
        hcm_abort = {"name": "envoy.filters.http.fault", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
            "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}}}}
        empty = {"envoy.filters.http.fault": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault"}}

        def run(override_all=True):
            routes = [
                {"name": "api", "match": {"prefix": "/api/"}, "direct_response": {"status": 410}},
                {"name": "grouped", "match": {"safe_regex": {"regex": "/ap(i|x)"}}, "direct_response": {"status": 404}},
                {"name": "rest", "match": {"safe_regex": {"regex": "/.*"}}, "direct_response": {"status": 404}},
            ]
            for route in routes if override_all else routes[:2]:
                route["typed_per_filter_config"] = empty
            return self.envoy_with(routes, hcm_abort)

        # Envoy 1.39 answers GET /api with 404: one of the two regex routes must match, and both disable the abort,
        # although which one matches is not proven here.
        result, report, _ = run()
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
        # Control: when the last candidate keeps the HCM abort, its 404 is not certain.
        self.assertIn("trailing-slash-bare-path", codes(run(override_all=False)[1], "error"))

    def test_nginx_default_type_of_a_copied_404_is_reported(self):
        def run(http_level):
            return nginx(f"""
                http {{
                  {http_level}
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    location /api/ {{ return 410; }}
                    location / {{ return 404 '{{"error": "retired"}}'; }}
                  }}
                }}
            """)[1]

        # NGINX 1.31 sends the body with the inherited default_type.
        caveat = next(c for c in run("default_type application/json;").caveats
                      if c.code == "trailing-slash-bare-path-response")
        self.assertIn("application/json", caveat.message)
        self.assertNotIn("trailing-slash-bare-path-response", codes(run("default_type text/plain;")))
        self.assertNotIn("trailing-slash-bare-path-response", codes(run("")))

    def test_nginx_inherited_gzip_of_a_copied_404_is_reported(self):
        def run(server_level):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {server_level}
                    location /api/ {{ return 410 "Retired"; }}
                    location / {{ return 404 "Retired endpoint"; }}
                  }}
                }}
            """)[1]

        # NGINX 1.31 sends Content-Encoding: gzip for GET /api with Accept-Encoding: gzip.
        report = run("gzip on; gzip_types text/plain; gzip_min_length 1;")
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-response")
        self.assertIn("gzip", caveat.message)
        self.assertNotIn("trailing-slash-bare-path-response", codes(run("gzip off;")))
        self.assertNotIn("trailing-slash-bare-path-response", codes(run("")))

    def test_nginx_uri_extension_content_type_is_reported(self):
        def run(location):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    types {{ application/json json; }}
                    location {location} {{ return 410 "Retired"; }}
                    location / {{ return 404 '{{"error": "gone"}}'; }}
                  }}
                }}
            """)[1]

        # NGINX 1.31 sends the body for GET /api.json as application/json (types, before default_type).
        caveat = next(c for c in run("/api.json/").caveats if c.code == "trailing-slash-bare-path-response")
        self.assertIn("extension", caveat.message)
        self.assertNotIn("trailing-slash-bare-path-response", codes(run("/api/")))


    def test_nginx_internal_exact_sibling_answers_404_not_a_redirect(self):
        def run(exact, prefix='return 410 "Retired";'):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    location = /api/ {{ {exact} }}
                    location /api/ {{ {prefix} }}
                  }}
                }}
            """)

        # NGINX 1.31 answers an external GET /api with 404: the node's exact location is internal.
        result, report, _ = run("internal; proxy_pass http://127.0.0.1:8080;")
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        termination = self.guard_termination(result.config)
        self.assertEqual(termination["status_code"], 404)
        self.assertNotIn("location", termination.get("headers", {}))
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        # Its error_page for 404 can change that status.
        _, report, _ = run("internal; error_page 404 = /x; proxy_pass http://127.0.0.1:8080;")
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        # Control: without internal, the node redirects.
        _, report, _ = run("proxy_pass http://127.0.0.1:8080;")
        self.assertIn("nginx-bare-path-redirect", codes(report, "warning"))

    def test_nginx_refused_exact_location_still_answers_its_bare_path(self):
        def run(exact, extra=""):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    location = /api/ {{ {exact} }}
                    {extra}
                    location / {{ proxy_pass http://127.0.0.1:9000; }}
                  }}
                }}
            """)

        # NGINX 1.31 answers an external GET /api with 404 (the node's exact location is internal); without a guard
        # Ferrum sent it to the / fallback.
        result, report, _ = run("internal; proxy_pass http://127.0.0.1:8080;")
        assert_structurally_valid(self, result.config)
        self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
        # NGINX's 404 is its built-in HTML page; Ferrum's is JSON, and gRPC gets 200 with grpc-status 12.
        message = next(c.message for c in report.caveats if c.code == "trailing-slash-prefix")
        self.assertIn("HTML", message)
        self.assertIn("grpc-status 12", message)
        # Its error_page for 404 can change that answer (NGINX 1.31 sends the replacement's response): a 404 guard
        # with error trailing-slash-bare-path, whichever location of the shared node is declared first.
        exact = "location = /api/ { internal; error_page 404 = /x; proxy_pass http://127.0.0.1:8080; }"
        prefix = 'location /api/ { return 410 "Retired"; }'
        for first, second in ((exact, prefix), (prefix, exact)):
            with self.subTest(first=first):
                result, report, _ = nginx(f"""
                    http {{
                      server {{
                        listen 8080;
                        client_max_body_size 0;
                        {first}
                        {second}
                        location / {{ proxy_pass http://127.0.0.1:9000; }}
                      }}
                    }}
                """)
                assert_structurally_valid(self, result.config)
                self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
                self.assertIn("trailing-slash-bare-path", codes(report, "error"))
        # A refused location that redirects: the 301 is kept (it leads to the refused placeholder).
        result, report, _ = run("proxy_pass http://127.0.0.1:8080; limit_except GET { deny all; }")
        self.assertEqual(self.guard_termination(result.config)["status_code"], 301)
        # NGINX's 301 has its built-in HTML body; Ferrum's is empty.
        message = next(c.message for c in report.caveats if c.code == "nginx-bare-path-redirect")
        self.assertIn("HTML", message)
        # Control: a location named like the bare path is selected instead and keeps its own answer.
        for extra in ('location = /api { return 200 "bare"; }', 'location /api { return 200 "bare"; }'):
            with self.subTest(extra=extra):
                result, _, _ = run("internal; proxy_pass http://127.0.0.1:8080;", extra)
                bare = [proxy for proxy in proxies(result.config) if proxy.get("listen_path") in ("=/api", "/api")]
                self.assertEqual(len(bare), 1, bare)
                self.assertNotIn("Not found", json.dumps(bare))

    def test_nginx_nested_locations_leave_the_bare_path_answer_unknown(self):
        def run(rest):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    location /api/ {{ return 410 "Retired"; }}
                    location / {{ {rest} }}
                  }}
                }}
            """)[1]

        # NGINX 1.31 answers GET /api with 200 from the nested exact location of the / prefix it selects.
        report = run('location = /api { return 200 "nested"; } return 404;')
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("nested", caveat.message)
        self.assertNotIn("trailing-slash-prefix", codes(report, "info"))
        # Control: without nested locations the 404 is the source's answer.
        report = run("return 404;")
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        # A longer prefix location that certainly matches is selected instead of the parent, whose nested locations
        # are then never searched: NGINX 1.31 answers GET /nested with the 404 of ^~ /nest.
        for modifier in ("^~ ", ""):
            with self.subTest(modifier=modifier):
                result, report, _ = nginx(f"""
                    http {{
                      server {{
                        listen 8080;
                        client_max_body_size 0;
                        location /nested/ {{ return 410 "Retired"; }}
                        location {modifier}/nest {{ return 404 "from selected prefix"; }}
                        location / {{ location = /nested {{ return 201; }} return 404; }}
                      }}
                    }}
                """)
                self.assertNotIn("trailing-slash-bare-path", codes(report))
                self.assertIn("from selected prefix", json.dumps(self.guard_termination(result.config, "=/nested")))
        # A regex location that may be selected carries nested locations: unknown (synthetic routes; the NGINX
        # translator refuses a server mixing such regex and prefix locations).
        not_found = {"status_code": 404, "headers": {}, "body": ""}
        for nested_regex, expected_error in ((True, True), (False, False)):
            with self.subTest(nested_regex=nested_regex):
                api = spec("api", "/api", trailing_slash=True, termination={"status_code": 410, "headers": {},
                                                                              "body": ""})
                rx = spec("rx", "/a.*", kind="regex")
                if nested_regex:
                    rx.refusals.append("nested locations are not migrated")
                root = spec("root", "/", termination=not_found)
                for route in (api, rx, root):
                    route.source_vhost = "server-1"
                _, report = emit_plan("nginx", [api, rx, root])
                messages = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path"]
                self.assertEqual(any("nested" in m for m in messages), expected_error, messages)

    def test_istio_direct_response_headers_are_reported_when_copied(self):
        def run(headers):
            return migrate("istio", textwrap.dedent(f"""
                apiVersion: networking.istio.io/v1
                kind: Gateway
                metadata: {{name: gw, namespace: default}}
                spec:
                  servers:
                    - port: {{number: 80, name: http, protocol: HTTP}}
                      hosts: [a.example.test]
                ---
                apiVersion: networking.istio.io/v1
                kind: VirtualService
                metadata: {{name: app, namespace: default}}
                spec:
                  hosts: [a.example.test]
                  gateways: [gw]
                  http:
                    - match: [{{uri: {{prefix: /api/}}}}]
                      route: [{{destination: {{host: web.default.svc.cluster.local, port: {{number: 8080}}}}}}]
                    - directResponse: {{status: 404, body: {{string: none}}}}
                      {headers}
            """))[1]

        # Istio sends the headers.response operations with the direct response (Content-Type included).
        report = run('headers: {response: {set: {content-type: application/json, x-route-version: "7"}}}')
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path-response")
        self.assertIn("headers.response", caveat.message)
        self.assertNotIn("trailing-slash-bare-path-response", codes(run("")))

    def test_nginx_inherited_add_headers_are_kept_once_per_scope(self):
        headers = "".join(f"add_header X-H{i} v{i} always;\n" for i in range(50))
        locations = "".join(f"location /p{i}/ {{ proxy_pass http://127.0.0.1:8080; }}\n" for i in range(50))
        _, _, plan = nginx(f"""
            http {{
              server {{
                listen 8080;
                client_max_body_size 0;
                {headers}
                {locations}
              }}
            }}
        """)
        # Every location inherits the server's list: one shared list, not a copy per location.
        lists = {id(route.source_add_headers) for route in plan.routes} \
            | {id(route.source_server_add_headers) for route in plan.routes}
        self.assertEqual(len(lists), 1)
        self.assertEqual(len(plan.routes[0].source_add_headers), 50)

    def test_nginx_error_page_for_the_servers_own_answers_is_an_error(self):
        def run(server):
            return nginx(f"""
                http {{
                  limit_req_zone $binary_remote_addr zone=z:1m rate=1r/m;
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {server}
                    location /api/ {{ return 410 "Retired"; }}
                  }}
                }}
            """)[1]

        # NGINX 1.31 answers the second GET /api over the rate from the error_page for limit_req's status.
        for server in ("limit_req zone=z; limit_req_status 429; error_page 429 = /busy;",
                       "limit_req zone=z; error_page 503 = /busy;",
                       "error_page 405 = /busy;"):
            with self.subTest(server=server):
                caveat = next(c for c in run(server).caveats if c.code == "trailing-slash-bare-path")
                self.assertIn("error_page", caveat.message)
        # Control: an error_page for another status leaves the 404 (with the limiter's status in the exceptions).
        report = run("limit_req zone=z; limit_req_status 429; error_page 503 = /busy;")
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        message = next(c.message for c in report.caveats if c.code == "nginx-bare-path-404")
        self.assertIn("429", message)

    def test_nginx_leading_zero_and_overlong_status_codes(self):
        # NGINX reads 0429 as 429; a numeric code with more than three significant digits is no HTTP status (NGINX
        # rejects it): an input error for error_page, an unreadable limit_req_status, never an internal error.
        def run(server):
            return nginx(f"""
                http {{
                  limit_req_zone $binary_remote_addr zone=z:1m rate=1r/m;
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {server}
                    location /api/ {{ return 410 "Retired"; }}
                  }}
                }}
            """)

        caveat = next(c for c in run("limit_req zone=z; limit_req_status 0429; error_page 0429 = /busy;")[1].caveats
                      if c.code == "trailing-slash-bare-path")
        self.assertIn("error_page", caveat.message)
        overlong = "4" * 4400
        with self.assertRaises(InputError):
            run(f"error_page {overlong} = /busy;")
        with self.assertRaises(InputError):
            run("error_page 1404 = /busy;")
        result, report, _ = run(f"limit_req zone=z; limit_req_status {overlong};")
        assert_structurally_valid(self, result.config)

    def test_nginx_rewrite_directives_before_the_fallback_return_keep_the_404_uncertain(self):
        # NGINX 1.31 answers POST /api from the 'if' (418) and GET /api with the fallback's 404: the 404 is not
        # certain, so it is reported as an error, not as a body/header difference.
        def run(fallback):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    location /api/ {{ return 204; }}
                    location / {{ {fallback} }}
                  }}
                }}
            """)

        for fallback in ('if ($request_method = POST) { return 418 "Conditional"; } return 404 "Fallback";',
                         'rewrite ^/api$ /other last; return 404 "Fallback";',
                         # 'break' ends rewrite processing: the content handler answers (200 image/gif here).
                         'break; return 404 "Retired"; empty_gif;'):
            with self.subTest(fallback=fallback):
                result, report, _ = run(fallback)
                self.assertNotIn("trailing-slash-prefix", codes(report, "info"))
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and "/api/" in c.ref)
                self.assertIn("rewrite", caveat.message)
                self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
        # Controls: an unconditional 404, and an 'if' after the return (never reached).
        for fallback in ('return 404 "Fallback";', 'return 404 "Fallback"; if ($request_method = POST) { return 418; }'):
            with self.subTest(control=fallback):
                result, report, _ = run(fallback)
                self.assertFalse([c for c in report.caveats if c.code == "trailing-slash-bare-path" and "/api/" in c.ref])
                self.assertEqual(self.guard_termination(result.config)["status_code"], 404)

    def test_nginx_limit_except_on_the_selected_fallback_keeps_the_404_uncertain(self):
        # NGINX 1.31.10 selects the limit_except block's configuration for the methods it excludes when it selects
        # the location: GET /api gets the fallback's 404 "Gone", POST /api 403 from `deny all`. Edge v1.0.1 answered
        # 404 for both from the guard, so the 404 is not certain (error), whether the location is selected or only
        # may be. An internal location answers 404 before that.
        def run(fallback, extra=""):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    location /api/ {{ return 410 "slash"; }}
                    {fallback}
                    {extra}
                  }}
                }}
            """)

        for fallback in ('location ^~ /ap { limit_except GET { deny all; } return 404 "Gone"; }',
                         'location / { limit_except GET HEAD { deny all; } return 404 "Gone"; }'):
            with self.subTest(fallback=fallback):
                result, report, _ = run(fallback)
                self.assertNotIn("trailing-slash-prefix", codes(report, "info"))
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and "/api/" in c.ref)
                self.assertEqual(caveat.severity, "error")
                self.assertIn("limit_except", caveat.message)
                self.assertNotIn("Gone", json.dumps(self.guard_termination(result.config)))
        # Controls: the same fallback without limit_except, limit_except in another location, and an internal one.
        for fallback, extra in (('location ^~ /ap { return 404 "Gone"; }', ""),
                                ('location ^~ /ap { return 404 "Gone"; }',
                                 'location /other/ { limit_except GET { deny all; } return 204; }'),
                                ('location ^~ /ap { internal; limit_except GET { deny all; } return 404 "Gone"; }',
                                 "")):
            with self.subTest(control=fallback, extra=extra):
                result, report, _ = run(fallback, extra)
                self.assertFalse([c for c in report.caveats if c.code == "trailing-slash-bare-path"
                                  and c.severity == "error" and "/api/" in c.ref])
                self.assertEqual(self.guard_termination(result.config)["status_code"], 404)

    def test_nginx_bare_path_redirect_is_confined_to_its_listeners(self):
        # NGINX 1.31: the plaintext default server answers /api with 204, the HTTPS default server's exact
        # location = /api/ redirects it. Ferrum serves an exact route on every listener it opens, so the 301 would
        # reach plaintext clients too: a fail-closed 503 is added instead.
        result, report, _ = nginx("""
            http {
              server { listen 80 default_server; location / { return 204; } }
              server {
                listen 443 ssl default_server;
                ssl_certificate /etc/synthetic/server.crt;
                ssl_certificate_key /etc/synthetic/server.key;
                location = /api/ { proxy_pass http://127.0.0.1:9000; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        termination = self.guard_termination(result.config)
        self.assertEqual(termination["status_code"], 503)
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("every listener", caveat.message)
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        # Counted as a fail-closed placeholder, not as a synthetic 404.
        guard = one_proxy(self, result.config, "=/api")
        self.assertEqual(status(guard), "refused")
        self.assertEqual(result.stats["synthetic_404_routes"], 0)
        self.assertGreaterEqual(result.stats["fail_closed_placeholders"], 2)
        # The internal variant: NGINX's 404 (with the HTTPS server's 'always' headers) is that server's answer too.
        result, report, _ = nginx("""
            http {
              server { listen 80 default_server; location / { return 204; } }
              server {
                listen 443 ssl default_server;
                ssl_certificate /etc/synthetic/server.crt;
                ssl_certificate_key /etc/synthetic/server.key;
                add_header X-Secure-Only yes always;
                location = /api/ { internal; proxy_pass http://127.0.0.1:9000; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        termination = self.guard_termination(result.config)
        self.assertEqual(termination["status_code"], 503)
        self.assertNotIn("x-secure-only", json.dumps(termination).lower())

    def test_nginx_bare_path_redirect_needs_the_servers_client_certificate_policy(self):
        # NGINX verifies client certificates before selecting a location: a redirect from a refused exact location
        # is only emitted when Ferrum enforces that server's client CA.
        def run(servers):
            return nginx("http {\n" + servers + "\n}")

        def server(name, ca, location):
            verify = f"ssl_client_certificate {ca}; ssl_verify_client on;" if ca else ""
            return (f"server {{ listen 443 ssl; server_name {name}; ssl_certificate /etc/synthetic/server.crt; "
                    f"ssl_certificate_key /etc/synthetic/server.key; {verify} {location} }}")

        exact = "location = /api/ { proxy_pass http://127.0.0.1:9000; }"
        refused_exact = "location = /api/ { proxy_pass http://127.0.0.1:9000; limit_except GET { deny all; } }"
        other = "location /other/ { proxy_pass http://127.0.0.1:9001; }"
        cases = {
            "conflicting CAs": server("a.example.test", "/etc/synthetic/ca-a.pem", exact)
            + server("b.example.test", "/etc/synthetic/ca-b.pem", other),
            "CA used only by a refused location": server("a.example.test", "/etc/synthetic/ca-a.pem", refused_exact)
            + server("b.example.test", "", other),
            # Revocation checking Ferrum cannot reproduce: the server's routes are refused for it.
            "revocation checking": server("a.example.test", "/etc/synthetic/ca-a.pem",
                                          "ssl_crl /etc/synthetic/ca-a.crl; " + exact)
            + server("b.example.test", "/etc/synthetic/ca-a.pem", other),
        }
        for label, servers in cases.items():
            with self.subTest(label):
                result, report, _ = run(servers)
                assert_structurally_valid(self, result.config)
                guard = next(p for p in result.config["proxies"] if p.get("listen_path") == "=/api")
                self.assertEqual(status(guard), "refused")
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
                self.assertIn("client-certificate", caveat.message)
        # Control: one shared CA that Ferrum enforces keeps the redirect.
        result, report, _ = run(server("a.example.test", "/etc/synthetic/ca-a.pem", refused_exact)
                                + server("b.example.test", "/etc/synthetic/ca-a.pem", other))
        self.assertEqual(self.guard_termination(result.config)["status_code"], 301)

    def test_nginx_bare_path_answer_follows_server_admission_refusals(self):
        # A refusal of how the location's server admits requests (SNI handshake rejection on the TLS listener, an
        # address-specific listener sharing the port) applies to the bare-path answer taken from that server too: a
        # fail-closed 503, not the 301 or the internal location's 404 with that server's headers.
        tls = "ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key;"
        cases = {
            "ssl_reject_handshake": f"""
                server {{ listen 443 ssl default_server; ssl_reject_handshake on; }}
                server {{ listen 80; listen 443 ssl; server_name docs.example.test; {tls}
                         add_header X-Docs yes always;
                         location = /docs/ {{ proxy_pass http://127.0.0.1:9000; }} }}""",
            "ssl_reject_handshake, internal": f"""
                server {{ listen 443 ssl default_server; ssl_reject_handshake on; }}
                server {{ listen 80; listen 443 ssl; server_name docs.example.test; {tls}
                         add_header X-Docs yes always;
                         location = /docs/ {{ internal; proxy_pass http://127.0.0.1:9000; }} }}""",
            "address-specific listener": """
                server { listen 127.0.0.1:80; server_name a.example.test; location / { return 204; } }
                server { listen 80; listen 443 ssl; server_name docs.example.test; add_header X-Docs yes always;
                         ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key;
                         location = /docs/ { proxy_pass http://127.0.0.1:9000; } }""",
        }
        for label, servers in cases.items():
            with self.subTest(label):
                result, report, _ = nginx("http {" + servers + "\n}")
                assert_structurally_valid(self, result.config)
                guard = one_proxy(self, result.config, "=/docs")
                self.assertEqual(status(guard), "refused")
                termination = self.guard_termination(result.config, "=/docs")
                self.assertEqual(termination["status_code"], 503)
                self.assertNotIn("x-docs", json.dumps(termination).lower())
                self.assertNotIn("nginx-bare-path-redirect", codes(report))
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
                self.assertIn("admits requests", caveat.message)
        # A host-ownership refusal is recorded for a location already refused for its own reasons: another server
        # owns the host names it overlaps ($hostname can be docs.example.test), so NGINX may answer /docs there.
        owner = f"""
                server {{ listen 80; listen 443 ssl; server_name $hostname; {tls} location / {{ return 418; }} }}"""
        for location in ("location = /docs/ { proxy_pass http://127.0.0.1:9000; limit_except GET { deny all; } }",
                         "location = /docs/ { internal; proxy_pass http://127.0.0.1:9000; "
                         "limit_except GET { deny all; } }"):
            with self.subTest(owned=location):
                result, report, _ = nginx("http {" + owner + f"""
                server {{ listen 80; listen 443 ssl; server_name *.example.test; {tls}
                         add_header X-Docs yes always; {location} }}
                }}""")
                assert_structurally_valid(self, result.config)
                termination = self.guard_termination(result.config, "=/docs")
                self.assertEqual(termination["status_code"], 503)
                self.assertNotIn("x-docs", json.dumps(termination).lower())
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
                self.assertIn("admits requests", caveat.message)
        # So is a nested wildcard scope's refusal of the broader server: NGINX sends app.deep.example.test to the
        # narrower server (410 for /docs), never to the broader one, whether its exact location was live or already
        # refused for its own reasons (internal).
        for location in ("location = /docs/ { proxy_pass http://127.0.0.1:8081; }",
                         "location = /docs/ { internal; proxy_pass http://127.0.0.1:8081; }"):
            with self.subTest(nested_wildcard=location):
                result, report, _ = nginx(f"""
                http {{
                  server {{ listen 80 default_server; location = /healthz {{ return 204; }} }}
                  server {{ listen 80; server_name *.example.test; add_header X-Route-Label broader always;
                           {location} }}
                  server {{ listen 80; server_name *.deep.example.test; location / {{ return 410 "Narrow scope"; }} }}
                }}""")
                assert_structurally_valid(self, result.config)
                self.assertIn("nested-wildcard-scope", codes(report))
                termination = self.guard_termination(result.config, "=/docs")
                self.assertEqual(termination["status_code"], 503)
                self.assertNotIn("x-route-label", json.dumps(termination).lower())
                self.assertNotIn("nginx-bare-path-redirect", codes(report))
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
                self.assertIn("admits requests", caveat.message)
        # Control: a location-local refusal on an admitted frontend keeps NGINX's 301 for the bare path.
        result, report, _ = nginx(f"""
            http {{
              server {{ listen 80; listen 443 ssl; server_name docs.example.test; {tls}
                       location = /docs/ {{ proxy_pass http://127.0.0.1:9000; limit_except GET {{ deny all; }} }} }}
            }}
        """)
        assert_structurally_valid(self, result.config)
        self.assertEqual(self.guard_termination(result.config, "=/docs")["status_code"], 301)

    def test_shared_fallback_404_is_validated_once(self):
        # Many guards share one large source 404: it is validated once, however many guards fall past the copy
        # budget (the work does not grow with the number of guards).
        from unittest import mock
        import ferrum_migration.ferrum as emitter
        body = "x" * (300 * 1024)

        def validations(count):
            routes = [{"name": f"p{i}", "match": {"prefix": f"/p{i}/"}, "route": {"cluster": "users_service"}}
                      for i in range(count)]
            routes.append({"name": "rest", "match": {"prefix": "/"},
                           "direct_response": {"status": 404, "body": {"inline_string": body}}})
            original = emitter.validate_termination_config
            seen = []

            def counting(termination):
                if isinstance(termination, dict) and termination.get("body") == body:
                    seen.append(1)
                return original(termination)

            with mock.patch.object(emitter, "validate_termination_config", side_effect=counting):
                result, report, _ = self.envoy_with(routes)
            assert_structurally_valid(self, result.config)
            return len(seen)

        self.assertEqual(validations(10), validations(40))

    def test_distinct_404_responses_share_the_inherited_header_preparation(self):
        # Each bare path /item-NNNN-v1 is answered by its own `return 404 "Retired NNNN"`, and every one inherits the
        # same N server-level 'add_header ... always' headers: the headers are prepared once for all responses (the
        # labels of those past Ferrum's header limit included), not once per response (N x N retained before).
        from unittest import mock
        import ferrum_migration.ferrum as emitter

        def run(n):
            headers = "".join(f"add_header X-H{i:04d} v always;\n" for i in range(n))
            locations = "".join(f'location /item-{i:04d}-v1/ {{ return 410; }}\n'
                                f'location /item-{i:04d} {{ return 404 "Retired {i:04d}"; }}\n' for i in range(n))
            config = ("http {\n server {\n listen 8080;\n client_max_body_size 0;\n" + headers + locations
                      + " }\n}\n")
            original = emitter._nginx_404_guard_headers
            with mock.patch.object(emitter, "_nginx_404_guard_headers", side_effect=original) as prepared, \
                    mock.patch.object(emitter._HeaderAdder, "problem", autospec=True,
                                      side_effect=emitter._HeaderAdder.problem) as checks:
                result, report, _ = nginx(config)
            return prepared.call_count, checks.call_count, result, report

        small = run(40)
        large = run(160)
        self.assertEqual(small[0], 1)
        self.assertEqual(large[0], 1)
        self.assertLessEqual(large[1], 160)
        assert_structurally_valid(self, large[2].config)
        guard = self.guard_termination(large[2].config, "=/item-0007-v1")
        self.assertEqual((guard["status_code"], guard.get("body")), (404, "Retired 0007"))
        self.assertEqual(guard["headers"].get("x-h0000"), "v")
        self.assertIn("nginx-bare-path-404-headers", codes(large[3], "warning"))

    def test_distinct_404_responses_are_not_serialized_with_the_headers_per_response(self):
        # N bare paths each answered by its own short `return 404`, all inheriting 32 'add_header ... always' headers
        # of 4,000 bytes: the header block is validated and measured once, and each response's combined size is a
        # sum, so no response is serialized with the block once the copy budget is spent (on 5dba693 each distinct
        # response was validated and serialized with the full block twice: 2N serializations of about 128 KB).
        import json as json_module
        from unittest import mock
        value = "v" * 4000
        headers = "".join(f"add_header X-H{i:02d} {value} always;\n" for i in range(32))
        locations = "".join(f'location /item-{i:04d}-v1/ {{ return 410; }}\n'
                            f'location /item-{i:04d} {{ return 404 "Retired {i:04d}"; }}\n' for i in range(300))
        config = "http {\n server {\n listen 8080;\n" + headers + locations + " }\n}\n"
        large = []
        original = json_module.dumps

        def counting(*args, **kwargs):
            text = original(*args, **kwargs)
            if len(text) > 100_000 and kwargs.get("sort_keys"):
                large.append(len(text))  # (the copy budget's measure; each location's own route is validated once)
            return text

        with mock.patch.object(json_module, "dumps", side_effect=counting):
            result, report, _ = nginx(config)
        self.assertLess(len(large), 20, f"{len(large)} copy-budget serializations past 100 KB")
        assert_structurally_valid(self, result.config)
        # The first guards keep the headers within the budget; the rest answer Ferrum's generic 404.
        kept = self.guard_termination(result.config, "=/item-0000-v1")
        self.assertEqual((kept["status_code"], kept.get("body")), (404, "Retired 0000"))
        self.assertEqual(kept["headers"].get("x-h00"), value)
        self.assertIn("trailing-slash-bare-path-response", codes(report, "warning"))

    def test_shared_404_with_inherited_headers_is_serialized_once_past_the_budget(self):
        # One large `location / { return 404 ...; }` inheriting an 'add_header ... always' header answers the bare
        # paths of N `location /item-NNNN/` blocks. Only the first guard fits it in the copy budget; the combined
        # response (body and headers) is validated and serialized a fixed number of times, not once per guard.
        from unittest import mock
        import ferrum_migration.ferrum as emitter
        body = "r" * (700 * 1024)

        def run(n):
            locations = "".join(f"location /item-{i:04d}/ {{ return 410; }}\n" for i in range(n))
            config = ("http {\n server {\n listen 8080;\n client_max_body_size 0;\n"
                      "add_header X-Route-Version 7 always;\n" + f'location / {{ return 404 "{body}"; }}\n'
                      + locations + " }\n}\n")
            seen = {"dumps": 0, "validate": 0}
            dumps, validate = emitter.json.dumps, emitter.validate_termination_config

            def counting_dumps(value, *args, **kwargs):
                if isinstance(value, dict) and value.get("body") == body:
                    seen["dumps"] += 1
                return dumps(value, *args, **kwargs)

            def counting_validate(termination):
                if isinstance(termination, dict) and termination.get("body") == body:
                    seen["validate"] += 1
                return validate(termination)

            with mock.patch.object(emitter.json, "dumps", side_effect=counting_dumps), \
                    mock.patch.object(emitter, "validate_termination_config", side_effect=counting_validate):
                result, report, _ = nginx(config)
            return seen, result, report

        small, _, _ = run(20)
        large, result, report = run(120)
        self.assertEqual(small, large)
        assert_structurally_valid(self, result.config)
        kept = [i for i in range(120)
                if body in json.dumps(self.guard_termination(result.config, f"=/item-{i:04d}"))]
        self.assertEqual(len(kept), 1)
        guard = self.guard_termination(result.config, f"=/item-{kept[0]:04d}")
        self.assertEqual(guard["headers"].get("x-route-version"), "7")
        self.assertTrue(any("copy budget" in c.message for c in report.caveats))

    def test_bare_path_pass_memory_stays_linear_with_distinct_responses_and_inherited_headers(self):
        # N distinct `return 404` responses each inheriting the same N 'add_header ... always' headers: what the pass
        # keeps per response is of fixed size (each outcome builds its own equal header tuples, which must not be
        # kept per response). Eight times N gives roughly eight times the peak allocations, not sixty-four.
        import tracemalloc
        from unittest import mock
        import ferrum_migration.ferrum as emitter

        def peak(n):
            headers = "".join(f"add_header X-H{i:04d} v always;\n" for i in range(n))
            locations = "".join(f'location /item-{i:04d}-v1/ {{ return 410; }}\n'
                                f'location /item-{i:04d} {{ return 404 "Retired {i:04d}"; }}\n' for i in range(n))
            config = ("http {\n server {\n listen 8080;\n client_max_body_size 0;\n" + headers + locations
                      + " }\n}\n")
            real = emitter._add_trailing_slash_placeholders
            seen = []

            def measured(*args, **kwargs):
                tracemalloc.start()
                try:
                    return real(*args, **kwargs)
                finally:
                    seen.append(tracemalloc.get_traced_memory()[1])
                    tracemalloc.stop()

            with mock.patch.object(emitter, "_add_trailing_slash_placeholders", side_effect=measured):
                nginx(config)
            return seen[0]

        small, large = peak(50), peak(400)
        self.assertLess(large, 14 * small)  # about 8.7x measured (f2c2e76, keyed per response: about 30x)

    def test_bare_path_header_work_stays_linear_with_one_shared_header_list(self):
        # N guards, N distinct 404 responders (or N redirecting locations, with paths of N different lengths) and one
        # inherited list of N 'add_header' entries (with variables, or static values, which a 301 sends): the list is
        # normalized and its labels built once per preparation, and which headers fit next to a Location is decided
        # once for the list (not once per guard or per Location length), so four times N visits about four times
        # the entries, not sixteen.
        from unittest import mock
        import ferrum_migration.ferrum as emitter

        def visits(n, kind):
            value = "$host" if kind != "static" else "v"
            headers = "".join(f"add_header X-H{i:04d} {value} always;\n" for i in range(n))
            if kind == "404":
                locations = "".join(f'location /item-{i:04d}-v1/ {{ return 410; }}\n'
                                    f'location /item-{i:04d} {{ return 404 "Retired {i:04d}"; }}\n' for i in range(n))
            else:
                # Paths of n different lengths (/p0000a/, /p0001aa/, ...): Locations of n different sizes.
                locations = "".join(f"location /p{i:04d}{'a' * (1 + i % 400)}/ {{ proxy_pass http://127.0.0.1:9000; }}\n"
                                    for i in range(n))
            seen = [0]
            always, guard = emitter._always_headers, emitter._nginx_404_guard_headers
            plan, fit = emitter._nginx_redirect_header_plan, emitter._fit_nginx_redirect_headers

            def counted_always(entries):
                seen[0] += len(entries or ())
                return always(entries)

            def counted_guard(response, header_sets):
                seen[0] += sum(len(entries) for entries in header_sets)
                return guard(response, header_sets)

            def counted_plan(source):
                seen[0] += len(source.source_add_headers or ())
                return plan(source)

            def counted_fit(location, eligible):
                seen[0] += len(eligible)
                return fit(location, eligible)

            with mock.patch.object(emitter, "_always_headers", side_effect=counted_always), \
                    mock.patch.object(emitter, "_nginx_404_guard_headers", side_effect=counted_guard), \
                    mock.patch.object(emitter, "_nginx_redirect_header_plan", side_effect=counted_plan), \
                    mock.patch.object(emitter, "_fit_nginx_redirect_headers", side_effect=counted_fit):
                result, report, _ = nginx("http {\n server {\n listen 8080;\n client_max_body_size 0;\n" + headers
                                          + locations + " }\n}\n")
            code = "nginx-bare-path-404-headers" if kind == "404" else "nginx-bare-path-redirect-headers"
            self.assertEqual(sum(1 for c in report.caveats if c.code == code), n)
            if kind == "static":
                # Ferrum sends at most 32 termination headers: the Location and the first 31 static ones.
                guards = [p for p in proxies(result.config) if p.get("listen_path", "").startswith("=/p")]
                self.assertEqual(len(guards), n)
                sent = {len(self.guard_termination(result.config, g["listen_path"])["headers"]) for g in guards}
                self.assertEqual(sent, {32})
            return seen[0]

        for kind in ("404", "variables", "static"):
            with self.subTest(kind=kind):
                small, large = visits(100, kind), visits(400, kind)
                self.assertGreater(small, 0)
                self.assertLessEqual(large, 5 * small)  # quadratic work would visit sixteen times as many

    def test_shared_bare_path_headers_are_prepared_once(self):
        # Guards inheriting one server's 'add_header' set share one prepared response and its size: the work does not
        # grow with the number of guards, before or after the copy budget runs out.
        from unittest import mock
        import ferrum_migration.ferrum as emitter
        value = "a" * 3000
        headers = "\n".join(f"add_header X-H{n} {value} always;" for n in range(24))

        def run(location_body, root):
            locations = "\n".join(f"location /p{i}/ {{ {location_body} }}" for i in range(60))
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {headers}
                    {locations}
                    {root}
                  }}
                }}
            """)

        for location_body, root, helper, status in (
                ("return 204;", "", "_nginx_404_guard_headers", 404),
                ("return 204;", 'location / { return 404 "Gone"; }', "_nginx_404_guard_headers", 404),
                ("proxy_pass http://127.0.0.1:9000;", "", "_nginx_redirect_header_plan", 301)):
            with self.subTest(root=root, status=status):
                original = getattr(emitter, helper)
                with mock.patch.object(emitter, helper, side_effect=original) as prepared, \
                        mock.patch.object(emitter._HeaderAdder, "problem", autospec=True,
                                          side_effect=emitter._HeaderAdder.problem) as checks:
                    result, report, _ = run(location_body, root)
                # One preparation per response (a redirect's once for the add_header list, whatever the Location
                # lengths: /p0/ and /p10/ here; its fit is checked for the shortest and longest Location), not per
                # guard.
                self.assertLessEqual(prepared.call_count, 2 if status == 404 else 1)
                self.assertLessEqual(checks.call_count, 2 * 24)
                assert_structurally_valid(self, result.config)
                guards = [self.guard_termination(result.config, f"=/p{i}") for i in range(60)]
                self.assertTrue(all(g["status_code"] == status for g in guards))
                with_header = sum(1 for g in guards if "x-h0" in g.get("headers", {}))
                self.assertGreater(with_header, 0)
                self.assertLess(with_header, 60)

    def test_redirect_header_fit_depends_on_the_location_size_only(self):
        # Which eligible headers fit next to a Location is decided by the response size: a header that fits next to
        # a short Location can be left out next to a long one (Ferrum's 1 MiB config limit), and the shortest and
        # longest Locations bound every other one.
        import ferrum_migration.ferrum as emitter
        eligible = [(f"x-b{n:02d}-" + "n" * 34000, "v", f"x-b{n:02d}") for n in range(30)]
        base = emitter._termination_size({"status_code": 301, "body": "", "headers": {
            "location": "/p/", **{name: value for name, value, _ in eligible}}})
        last = emitter.MAX_PLUGIN_CONFIG_BYTES - base - len('"x-last-":"v",')
        eligible.append(("x-last-" + "m" * last, "v", "x-last"))
        short, short_dropped = emitter._fit_nginx_redirect_headers("/p/", eligible)
        long, long_dropped = emitter._fit_nginx_redirect_headers("/" + "p" * 300 + "/", eligible)
        self.assertEqual((len(short), short_dropped), (31, []))
        self.assertEqual(len(long), 30)
        self.assertEqual(long_dropped, ["x-last (not representable on a Ferrum termination response)"])
        self.assertEqual(emitter._fit_nginx_redirect_headers(emitter._SHORTEST_REDIRECT, eligible)[0], short)
        self.assertEqual(emitter._fit_nginx_redirect_headers(emitter._LONGEST_REDIRECT, eligible)[0], long)

    def test_bare_path_header_diagnostics_stay_bounded(self):
        def run(headers, location):
            locations = "".join(f"location /p{i}/ {{ {location} }}\n" for i in range(100))
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {headers}
                    {locations}
                  }}
                }}
            """)[1]

        many = "".join(f"add_header X-H{i} $host always;\n" for i in range(60))
        long_name = "add_header X-Ferrum-" + "a" * 1000 + " v always;\n"
        for headers, location, code in ((many, 'return 410 "Retired";', "nginx-bare-path-404-headers"),
                                        (long_name, 'return 410 "Retired";', "nginx-bare-path-404-headers"),
                                        (many, "proxy_pass http://127.0.0.1:8080;", "nginx-bare-path-redirect-headers"),
                                        (long_name, "proxy_pass http://127.0.0.1:8080;",
                                         "nginx-bare-path-redirect-headers")):
            with self.subTest(headers=headers[:30], location=location):
                caveats = [c for c in run(headers, location).caveats if c.code == code]
                self.assertEqual(len(caveats), 100)
                if headers is many:
                    self.assertIn("and 50 more", caveats[0].message)
                # The shared list is spelled out once; later guards refer to it.
                for caveat in caveats[1:]:
                    self.assertIn("the same", caveat.message)
                self.assertTrue(all("a" * 120 not in c.message for c in caveats))
                self.assertLess(sum(len(c.message) for c in caveats), 100 * 400)

    def test_nginx_refused_prefix_location_still_redirects_its_bare_path(self):
        # NGINX 1.31 answers GET /api with 301 Location: /api/ for a prefix location that passes requests on, in the
        # find-config phase, before its limit_except (which the conversion refuses) runs: the 301 is kept for /api
        # and the slash path keeps its refused placeholder.
        def run(extra="", server=""):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    absolute_redirect off;
                    {server}
                    location /api/ {{ limit_except GET {{ deny all; }} proxy_pass http://127.0.0.1:1; }}
                    {extra}
                    location / {{ proxy_pass http://127.0.0.1:9000; }}
                  }}
                }}
            """)
        result, report, _ = run()
        assert_structurally_valid(self, result.config)
        guard = self.guard_termination(result.config)
        self.assertEqual((guard["status_code"], guard["headers"]["location"]), (301, "/api/"))
        self.assertIn("nginx-bare-path-redirect", codes(report, "warning"))
        self.assertEqual(self.guard_termination(result.config, "/api")["status_code"], 503)  # the placeholder
        # A server-level rewrite runs before location selection: the answer for /api is not certain (503).
        result, report, _ = run(server="rewrite ^/api$ /replacement last; location = /replacement { return 204; }")
        self.assertEqual(self.guard_termination(result.config)["status_code"], 503)
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        # Control: a location named like the bare path is selected instead; no redirect is added for it.
        result, report, _ = run(extra='location = /api { return 200 "bare"; }')
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        bare = [proxy for proxy in proxies(result.config) if proxy.get("listen_path") == "=/api"]
        self.assertEqual(len(bare), 1, bare)

    def test_nginx_location_name_with_an_empty_segment_is_refused_without_a_redirect(self):
        # `location /api//` keeps an empty segment once its trailing '/' is set aside. NGINX (merge_slashes on) never
        # selects it for a canonical request path and redirects /api/ to /api//, which Ferrum Edge rejects (400) and
        # NGINX merges back to /api/; no migrated slash path can follow that redirect. The location is refused as
        # written (previously it became the prefix /api/, matching /api/x too), no 301 is synthesized for /api/, and
        # the overlapping catch-all keeps a fail-closed placeholder.
        for name in ("/api//", "^~ /api//", "/api///", "= /api//"):
            with self.subTest(name=name):
                result, report, _ = nginx(f"""
                    http {{
                      server {{
                        listen 8080;
                        location {name} {{ proxy_pass http://127.0.0.1:1; }}
                        location / {{ proxy_pass http://127.0.0.1:9000; }}
                      }}
                    }}
                """)
                assert_structurally_valid(self, result.config)
                self.assertNotIn("nginx-bare-path-redirect", codes(report))
                self.assertFalse(any(proxy.get("listen_path", "").startswith(("/api", "=/api"))
                                     for proxy in proxies(result.config)), proxies(result.config))
                refusals = [c.message for c in report.caveats if c.code == "route-refused"]
                self.assertTrue(any("contains empty segments" in m for m in refusals), refusals)
                self.assertEqual(self.guard_termination(result.config, "/")["status_code"], 503)
        # Control: a single trailing slash keeps the prefix and its redirect.
        result, report, _ = nginx("""
            http { server { listen 8080; location /api/ { proxy_pass http://127.0.0.1:1; } } }
        """)
        self.assertEqual(self.guard_termination(result.config)["headers"]["location"], "/api/")

    def test_nginx_unread_location_include_leaves_the_bare_path_refused(self):
        # An include the conversion does not read can hold `internal` (NGINX 1.31 then answers both /inc and /inc/
        # with 404) or anything else the find-config phase acts on: no redirect is added for the bare path, which
        # stays refused (the prefix placeholder's 503), and an exact location's bare path is reported.
        def run(location):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {location}
                    location / {{ proxy_pass http://127.0.0.1:9000; }}
                  }}
                }}
            """)
        result, report, _ = run("location /inc/ { include /etc/nginx/review-local.inc; proxy_pass http://127.0.0.1:1; }")
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        self.assertEqual(self.guard_termination(result.config, "/inc")["status_code"], 503)
        self.assertFalse(any(proxy.get("listen_path") == "=/inc" for proxy in proxies(result.config)))
        result, report, _ = run("location = /inc/ { include /etc/nginx/review-local.inc; proxy_pass http://127.0.0.1:1; }")
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("did not read", caveat.message)

    def test_bare_path_redirect_is_refused_where_a_host_scope_could_not_be_closed(self):
        # The `*.example.test` scope cannot be closed (the `a.example.test` host-only route overlaps it), so its
        # unmatched requests reach the default server's catch-all routes, which are refused. NGINX 1.31.10 answers
        # GET /docs for b.example.test with 404 from the wildcard server; the default server's 301 (with its
        # add_header) must not reach it: the bare path gets a 503 route with an error, the location live or refused.
        def run(location_extra="", wildcard=True):
            wildcard_server = ("server { listen 8080; server_name *.example.test; "
                               'location /special/ { return 200 "wild"; } }') if wildcard else ""
            return nginx(f"""
                http {{
                  server {{
                    listen 8080 default_server;
                    absolute_redirect off;
                    location = /docs/ {{
                      add_header X-Default-Route default;
                      proxy_pass http://127.0.0.1:9000;
                      {location_extra}
                    }}
                    location ~ ^/.*$ {{ return 204; }}
                  }}
                  server {{ listen 8080; server_name a.example.test; return 200 "a"; }}
                  {wildcard_server}
                }}
            """)
        for extra in ("", "limit_except GET { deny all; }"):
            with self.subTest(extra=extra):
                result, report, _ = run(extra)
                self.assertIn("scope-closure-skipped", codes(report, "error"))
                self.assertNotIn("nginx-bare-path-redirect", codes(report))
                guard = self.guard_termination(result.config, "=/docs")
                self.assertEqual(guard["status_code"], 503)
                self.assertNotIn("x-default-route", json.dumps(guard).lower())
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
                self.assertIn("could not close the host scope", caveat.message)
        # Control: without the wildcard server every scope is closed, and the redirect is added.
        result, report, _ = run(wildcard=False)
        self.assertNotIn("scope-closure-skipped", codes(report))
        self.assertIn("nginx-bare-path-redirect", codes(report))
        self.assertEqual(self.guard_termination(result.config, "=/docs")["status_code"], 301)

    def test_nginx_unread_include_can_hold_the_only_passing_directive_of_an_exact_slash_location(self):
        # NGINX 1.31.10 redirects GET /inc to /inc/ (301) when the unread include of `location = /inc/` holds
        # proxy_pass; without an added route Ferrum answers /inc from `location /` (204). The bare path stays
        # refused (503) with a path-specific error; an explicit location for /inc is kept as the answer.
        def run(extra=""):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    location = /inc/ {{ include /etc/nginx/review-pass.conf; }}
                    {extra}
                    location / {{ return 204; }}
                  }}
                }}
            """)
        result, report, _ = run()
        bare = [proxy for proxy in proxies(result.config) if proxy.get("listen_path") == "=/inc"]
        self.assertEqual(len(bare), 1, bare)
        self.assertEqual(self.guard_termination(result.config, "=/inc")["status_code"], 503)
        caveats = [c for c in report.caveats if c.code == "trailing-slash-bare-path" and "/inc " in c.message]
        self.assertEqual(len(caveats), 1, [c.message for c in report.caveats])
        self.assertEqual(caveats[0].severity, "error")
        self.assertIn("did not read", caveats[0].message)
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        # Control: a location named like the bare path is selected for it; no guard is added.
        result, report, _ = run('location = /inc { return 200 "bare"; }')
        bare = [proxy for proxy in proxies(result.config) if proxy.get("listen_path") == "=/inc"]
        self.assertEqual(len(bare), 1, bare)
        self.assertFalse(any(c.code == "trailing-slash-bare-path" and "/inc " in c.message for c in report.caveats))

    def test_nginx_unread_include_in_the_selected_bare_path_location_is_reported(self):
        # NGINX selects `^~ /ap` for /api (the slash location does not match it); its unread include can answer
        # otherwise (NGINX 1.31 returned the include's 418). The bare path keeps the 404 guard, and the report says
        # the answer may differ instead of claiming an unchanged 404. Internal: the include can define an error_page.
        def run(location):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    location ^~ /api/ {{ return 410 "Slash"; }}
                    {location}
                  }}
                }}
            """)
        for location in ('location ^~ /ap { include /etc/nginx/review-local.inc; return 404 "Retired"; }',
                         "location ^~ /ap { internal; include /etc/nginx/review-local.inc; }",
                         'location /ap { include /etc/nginx/review-local.inc; return 404 "Retired"; }'):
            with self.subTest(location=location):
                result, report, _ = run(location)
                self.assertEqual(self.guard_termination(result.config, "=/api")["status_code"], 404)
                self.assertNotIn("trailing-slash-prefix", codes(report, "info"))
                caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
                self.assertEqual(caveat.severity, "error")
                self.assertIn("did not read", caveat.message)
        # Control: the same location without the include answers the bare path with its own 404.
        result, report, _ = run('location ^~ /ap { return 404 "Retired"; }')
        self.assertNotIn("trailing-slash-bare-path", codes(report))
        self.assertIn("Retired", json.dumps(self.guard_termination(result.config, "=/api")))

    def test_nginx_refused_internal_prefix_location_answers_its_bare_path_with_404(self):
        # NGINX 1.31 answers GET /api (and /api/) with 404 for an internal location: the bare path gets the 404 (with
        # the 'always' headers), the slash path keeps the refused placeholder. An error_page for 404 can change
        # that answer: reported.
        def run(extra=""):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    add_header X-Route-Version 7 always;
                    location /api/ {{ internal; limit_except GET {{ deny all; }} proxy_pass http://127.0.0.1:1; {extra} }}
                    location / {{ proxy_pass http://127.0.0.1:9000; }}
                  }}
                }}
            """)
        result, report, _ = run()
        guard = self.guard_termination(result.config)
        self.assertEqual(guard["status_code"], 404)
        self.assertEqual(guard.get("headers", {}).get("x-route-version"), "7")
        self.assertEqual(self.guard_termination(result.config, "/api")["status_code"], 503)
        self.assertIn("trailing-slash-prefix", codes(report, "info"))
        result, report, _ = run("error_page 404 = /x;")
        self.assertEqual(self.guard_termination(result.config)["status_code"], 404)
        self.assertIn("trailing-slash-bare-path", codes(report, "error"))

    def test_nginx_server_rewrite_before_a_refused_exact_location_is_uncertain(self):
        # NGINX 1.31 answers GET /api with 204: the server-level rewrite runs before location selection, so the
        # exact location's automatic redirect never happens.
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                client_max_body_size 0;
                rewrite ^/api$ /replacement last;
                location = /replacement { return 204; }
                location = /api/ { proxy_pass http://127.0.0.1:8080; }
              }
            }
        """)
        assert_structurally_valid(self, result.config)
        self.assertEqual(self.guard_termination(result.config)["status_code"], 503)
        self.assertNotIn("nginx-bare-path-redirect", codes(report))
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path")
        self.assertIn("rewrite", caveat.message)

    def test_nginx_add_header_inherit_leaves_the_copied_headers_unknown(self):
        result, report, _ = nginx("""
            http {
              server {
                listen 8080;
                client_max_body_size 0;
                add_header X-Route-Label inherited always;
                location = /api/ { add_header_inherit off; proxy_pass http://127.0.0.1:8080; }
                location = /b/ { proxy_pass http://127.0.0.1:8080; }
              }
            }
        """)
        # NGINX 1.31 sends the 301 for /api without the header, and the 301 for /b with it.
        self.assertNotIn("x-route-label", self.guard_termination(result.config)["headers"])
        self.assertEqual(self.guard_termination(result.config, "=/b")["headers"].get("x-route-label"), "inherited")
        messages = [c.message for c in report.caveats if c.code == "nginx-bare-path-redirect-headers"]
        self.assertTrue(any("add_header_inherit" in m for m in messages), messages)

    def test_nginx_inherited_error_pages_are_kept_once_per_scope(self):
        locations = "".join(f"location /p{i}/ {{ proxy_pass http://127.0.0.1:8080; }}\n" for i in range(20))
        _, _, plan = nginx(f"""
            http {{
              server {{
                listen 8080;
                client_max_body_size 0;
                error_page 500 502 503 504 /50x.html;
                {locations}
              }}
            }}
        """)
        sets = {id(route.source_error_pages) for route in plan.routes} \
            | {id(route.source_server_error_pages) for route in plan.routes}
        self.assertEqual(len(sets), 1)
        self.assertEqual(plan.routes[0].source_error_pages, frozenset({500, 502, 503, 504}))

    def test_copied_404_responses_share_one_budget(self):
        # Every guard carries its own copy of the fallback's response: the total is bounded, past which guards answer
        # Ferrum's generic 404 with a warning.
        body = "x" * (200 * 1024)
        routes = [{"name": f"p{i}", "match": {"prefix": f"/p{i}/"}, "route": {"cluster": "users_service"}}
                  for i in range(12)]
        routes.append({"name": "rest", "match": {"prefix": "/"},
                       "direct_response": {"status": 404, "body": {"inline_string": body}}})
        result, report, _ = self.envoy_with(routes)
        assert_structurally_valid(self, result.config)
        copies = sum(1 for i in range(12) if body in json.dumps(self.guard_termination(result.config, f"=/p{i}")))
        self.assertGreater(copies, 0)
        self.assertLessEqual(copies * len(body), 1024 * 1024)
        self.assertLess(copies, 12)
        messages = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path-response"]
        self.assertTrue(any("budget" in m for m in messages), messages)
        for i in range(12):
            self.assertEqual(self.guard_termination(result.config, f"=/p{i}")["status_code"], 404)
        # Every guard reports the spellings Envoy matches as received, naming what it actually sends.
        spellings = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path-spelling"]
        self.assertEqual(len(spellings), 12)
        self.assertEqual(sum("sends Ferrum's generic 404" in m for m in spellings), 12 - copies)
        self.assertEqual(sum("'s 404 response to every" in m for m in spellings), copies)

    def test_response_differences_are_reported_only_for_the_guard_that_copies(self):
        # One 700 KiB `return 404` under `default_type application/json` answers both bare paths: the first guard
        # copies it (and reports how the copied response differs), the second answers Ferrum's generic 404 past the
        # budget and reports only that.
        body = "t" * (700 * 1024)
        result, report, _ = nginx(f"""
            http {{
              server {{
                listen 8080;
                client_max_body_size 0;
                default_type application/json;
                location /a/ {{ return 204; }}
                location /b/ {{ return 204; }}
                location / {{ return 404 "{body}"; }}
              }}
            }}
        """)
        assert_structurally_valid(self, result.config)
        kept = [path for path in ("=/a", "=/b") if body in json.dumps(self.guard_termination(result.config, path))]
        self.assertEqual(len(kept), 1)
        by_ref: dict[str, list[str]] = {}
        for caveat in report.caveats:
            if caveat.code == "trailing-slash-bare-path-response":
                by_ref.setdefault(caveat.ref, []).append(caveat.message)
        self.assertEqual(len(by_ref), 2, by_ref)
        for messages in by_ref.values():
            budget = any("copy budget" in m for m in messages)
            difference = any("which differs" in m or "Content-Type" in m for m in messages)
            self.assertNotEqual(budget, difference, messages)  # one or the other, never both

    def test_copied_nginx_headers_share_the_budget(self):
        # Server-level headers are inherited by every location, so each guard would repeat them: they count toward
        # the same budget, for the 404 guards and for the 301 redirects (whose status and Location always stay).
        value = "v" * 4000  # 24 headers of 4000 bytes (each within Ferrum's header value limit)
        headers = "\n".join(f"add_header X-Big-{n} {value}{n:02d} always;" for n in range(24))

        def run(location_body, root):
            locations = "\n".join(f"location /p{i}/ {{ {location_body} }}" for i in range(12))
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {headers}
                    {locations}
                    {root}
                  }}
                }}
            """)

        result, report, _ = run('return 410 "Retired";', 'location / { return 404 "Gone"; }')
        assert_structurally_valid(self, result.config)
        guards = [self.guard_termination(result.config, f"=/p{i}") for i in range(12)]
        self.assertTrue(all(g["status_code"] == 404 for g in guards))
        with_header = sum(1 for g in guards if "x-big-0" in g.get("headers", {}))
        self.assertGreater(with_header, 0)
        self.assertLess(with_header, 12)
        self.assertLessEqual(with_header * 24 * len(value), 1024 * 1024)
        messages = [c.message for c in report.caveats if c.code == "trailing-slash-bare-path-response"]
        self.assertTrue(any("budget" in m for m in messages), messages)
        # The source answered with its own text ('return 404 "Gone"'), never NGINX's built-in HTML page.
        self.assertFalse([c.message for c in report.caveats if "built-in HTML" in c.message])
        # The redirect variant keeps every 301 and Location and lists the headers it could not copy.
        result, report, _ = run("proxy_pass http://127.0.0.1:9000;", "")
        assert_structurally_valid(self, result.config)
        redirects = [self.guard_termination(result.config, f"=/p{i}") for i in range(12)]
        self.assertTrue(all(r["status_code"] == 301 and r["headers"]["location"] == f"/p{i}/"
                            for i, r in enumerate(redirects)))
        with_header = sum(1 for r in redirects if "x-big-0" in r["headers"])
        self.assertGreater(with_header, 0)
        self.assertLess(with_header, 12)
        self.assertLessEqual(with_header * 24 * len(value), 1024 * 1024)
        messages = [c.message for c in report.caveats if c.code == "nginx-bare-path-redirect-headers"]
        self.assertTrue(any("budget" in m for m in messages), messages)

    def test_nginx_msie_refresh_on_the_redirecting_location_is_an_error(self):
        # NGINX 1.31.10 answers GET /legacy with 301 for an ordinary client and, with `msie_refresh on` on the
        # redirecting location, with 200 and an HTML meta refresh (no Location) for a User-Agent naming MSIE 6.0;
        # Ferrum's guard answers 301 to both. The emitted redirect and the slot-conflict diagnosis both name it.
        def run(directives, other_server=""):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080 default_server;
                    location /legacy/ {{ {directives} proxy_pass http://127.0.0.1:9000; }}
                    location / {{ return 418; }}
                  }}
                  {other_server}
                }}
            """)

        result, report, _ = run("msie_refresh on;")
        assert_structurally_valid(self, result.config)
        caveat = next(c for c in report.caveats if c.code == "nginx-bare-path-error-page")
        self.assertIn("msie_refresh", caveat.message)
        self.assertIn("MSIE", caveat.message)
        self.assertEqual(status(one_proxy(self, result.config, "=/legacy")), "exact-redirect")
        conflict = "server { listen 8080; server_name named.example.test; location = /legacy { return 204; } }"
        result, report, _ = run("msie_refresh on;", conflict)
        message = next(c.message for c in report.caveats
                       if c.code in ("trailing-slash-guard-conflict", "nginx-bare-path-redirect-lost"))
        self.assertIn("msie_refresh", message)
        self.assertNotIn("301 redirect of", message)
        # With an error_page for 301 too, NGINX 1.31.10 answers the error_page's 418 to both clients: it applies a
        # matching error_page before the redirect refresh, which can follow only where the error_page answers with
        # a redirect itself (an external URL). Both diagnostics say so.
        result, report, _ = run("msie_refresh on; error_page 301 =418 /replacement;")
        messages = [c.message for c in report.caveats if c.code == "nginx-bare-path-error-page"]
        self.assertTrue(any("error_page for 301" in m and "msie_refresh" not in m for m in messages), messages)
        refresh = next(m for m in messages if "msie_refresh" in m)
        self.assertIn("where its error_page for 301 answers with a redirect itself", refresh)
        _, report, _ = run("msie_refresh on; error_page 301 =418 /replacement;", conflict)
        message = next(c.message for c in report.caveats
                       if c.code in ("trailing-slash-guard-conflict", "nginx-bare-path-redirect-lost"))
        self.assertIn("error_page for 301", message)
        self.assertIn("where that error_page answers with a redirect", message)
        # Controls: without msie_refresh, and with it off, the 301 is the answer for every client.
        for directives in ("", "msie_refresh off;", "msie_refresh OFF;"):
            with self.subTest(control=directives):
                _, report, _ = run(directives)
                self.assertNotIn("nginx-bare-path-error-page", codes(report))
                _, report, _ = run(directives, conflict)
                message = next(c.message for c in report.caveats
                               if c.code in ("trailing-slash-guard-conflict", "nginx-bare-path-redirect-lost"))
                self.assertIn("301 redirect", message)
                self.assertNotIn("msie_refresh", message)

    def test_nginx_error_page_for_413_is_an_error(self):
        def run(api, root=""):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    location /api/ {{ {api} }}
                    {root}
                    location = /replacement {{ client_max_body_size 0; return 200 "Replacement"; }}
                  }}
                }}
            """)[1]

        # NGINX 1.31 answers a POST /api with a 2-byte Content-Length with the error_page's 200, before the 301.
        report = run("client_max_body_size 1; error_page 413 = /replacement; proxy_pass http://127.0.0.1:9000;")
        caveat = next(c for c in report.caveats if c.code == "nginx-bare-path-error-page")
        self.assertIn("413", caveat.message)
        self.assertIn("Content-Length", next(c for c in report.caveats if c.code == "nginx-bare-path-redirect").message)
        # The location answering the bare path's 404 has one too.
        report = run('client_max_body_size 0; return 410 "Retired";',
                     'location / { client_max_body_size 1; error_page 413 = /replacement; return 404 "Gone"; }')
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path" and "/api/" in c.ref)
        self.assertIn("413", caveat.message)
        # Controls: no body limit, or no error_page for 413.
        report = run("client_max_body_size 0; error_page 413 = /replacement; proxy_pass http://127.0.0.1:9000;")
        self.assertNotIn("nginx-bare-path-error-page", codes(report))
        report = run('client_max_body_size 0; return 410 "Retired";',
                     'location / { client_max_body_size 1; return 404 "Gone"; }')
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        self.assertIn("Content-Length", next(c for c in report.caveats if c.code == "nginx-bare-path-404").message)

    def test_nginx_allow_only_rules_keep_the_404(self):
        def run(rules):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {rules}
                    location /api/ {{ return 410 "Retired"; }}
                  }}
                }}
            """)[1]

        # NGINX 1.31 answers GET /api with 404 under 'allow all'.
        for rules in ("allow all;", "allow 10.0.0.0/8;", "allow 10.0.0.0/8; allow all; deny 10.1.0.0/16;"):
            with self.subTest(rules=rules):
                self.assertNotIn("trailing-slash-bare-path", codes(run(rules), "error"))
        for rules in ("deny all;", "allow 10.0.0.0/8; deny all;"):
            with self.subTest(rules=rules):
                caveat = next(c for c in run(rules).caveats if c.code == "trailing-slash-bare-path")
                self.assertIn("access rules", caveat.message)

    def test_nginx_regex_location_selected_for_the_bare_path(self):
        def run(regexes):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    location ^~ /api/ {{ return 410 "Retired"; }}
                    {regexes}
                  }}
                }}
            """)

        # NGINX 1.31 selects the regex location for GET /api and sends its 404 body.
        result, report, _ = run('location ~ ^/api$ { return 404 "From regex"; }')
        self.assertIn("From regex", json.dumps(self.guard_termination(result.config)))
        self.assertNotIn("nginx-bare-path-404", codes(report))
        self.assertNotIn("trailing-slash-bare-path", codes(report, "error"))
        # A proven miss is not a candidate: no location matches, so the static handler note stays.
        result, report, _ = run('location ~ ^/other$ { return 404 "From regex"; }')
        self.assertNotIn("From regex", json.dumps(self.guard_termination(result.config)))
        self.assertIn("static handler", next(c for c in report.caveats if c.code == "nginx-bare-path-404").message)
        # An earlier regex that may match (not provably) leaves the selection unproven: nothing is copied.
        result, report, _ = run('location ~ ^/api\\b { return 404 "Earlier"; }\n'
                                'location ~ ^/api$ { return 404 "From regex"; }')
        self.assertNotIn("From regex", json.dumps(self.guard_termination(result.config)))
        self.assertNotIn("Earlier", json.dumps(self.guard_termination(result.config)))

    def test_nginx_inherited_charset_of_a_copied_404_is_reported(self):
        def run(server_level):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    {server_level}
                    location /api/ {{ return 410 "Retired"; }}
                    location / {{ return 404 "Gone"; }}
                  }}
                }}
            """)[1]

        # NGINX 1.31 sends Content-Type: text/plain; charset=utf-8 for GET /api.
        caveat = next(c for c in run("charset utf-8;").caveats if c.code == "trailing-slash-bare-path-response")
        self.assertIn("charset=utf-8", caveat.message)
        self.assertNotIn("trailing-slash-bare-path-response", codes(run("charset off;")))
        self.assertNotIn("trailing-slash-bare-path-response", codes(run("")))

    def test_nginx_internal_location_selected_for_the_bare_path_answers_404(self):
        def run(root):
            return nginx(f"""
                http {{
                  server {{
                    listen 8080;
                    client_max_body_size 0;
                    location /api/ {{ return 410 "Retired"; }}
                    location / {{ {root} }}
                    location = /replacement {{ return 418 "Replacement"; }}
                  }}
                }}
            """)

        # NGINX 1.31 answers an external GET /api with 418: selecting the internal '/' gives a special-response 404,
        # whose error_page runs before the location's own return.
        _, report, _ = run('internal; error_page 404 = /replacement; return 404 "Configured body";')
        caveat = next(c for c in report.caveats if c.code == "trailing-slash-bare-path"
                      and "/api/" in c.ref and "internal" in c.message)
        self.assertIn("error_page", caveat.message)
        # Without an error_page it is NGINX's own 404, not the location's configured answer.
        for root in ('internal; return 404 "Configured body";', 'internal; return 410 "Gone";',
                     "internal; proxy_pass http://127.0.0.1:9000;"):
            with self.subTest(root=root):
                result, report, _ = run(root)
                guard = [c for c in report.caveats if c.code == "trailing-slash-bare-path" and "/api/" in c.ref]
                self.assertEqual(guard, [])
                termination = self.guard_termination(result.config)
                self.assertEqual(termination["status_code"], 404)
                self.assertNotIn("Configured body", json.dumps(termination))
        # Control: without internal, the location's own 404 text is the answer and is copied.
        result, report, _ = run('return 404 "Configured body";')
        self.assertIn("Configured body", json.dumps(self.guard_termination(result.config)))

if __name__ == "__main__":
    unittest.main()
