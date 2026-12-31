import contextlib
import io
import ipaddress
import itertools
import json
import os
import tempfile
import textwrap
import unittest
from unittest import mock

from helpers import answer, assert_listener_contract, assert_structurally_valid, codes, live_routes, migrate, \
    one_proxy, plugin, plugins_of, proxies, read_fixture, upstream_of

from ferrum_migration import util
from ferrum_migration.cli import main as cli_main
from ferrum_migration.envprofile import render
from ferrum_migration.errors import InputError
from ferrum_migration.limits import Limits
from ferrum_migration.sources.nginx import parse, tokenize


def nginx(text, **kwargs):
    return migrate("nginx", textwrap.dedent(text), fmt="nginx", **kwargs)


class NginxFixtureTest(unittest.TestCase):
    def setUp(self):
        self.result, self.report, self.plan = migrate("nginx", read_fixture("nginx", "nginx.conf"), fmt="nginx")
        self.config = self.result.config

    def test_structure_and_clean_exit(self):
        assert_structurally_valid(self, self.config)
        self.assertFalse(self.report.has_errors, [c.to_dict() for c in self.report.caveats if c.severity == "error"])

    def test_https_redirect_server_becomes_tls_only(self):
        self.assertTrue(self.result.tls_only)
        self.assertIn("nginx-https-redirect", codes(self.report, "info"))
        self.assertEqual(self.plan.settings.main_https_port, 443)
        self.assertIn(("/etc/nginx/tls/example.crt", "/etc/nginx/tls/example.key"),
                      self.plan.settings.frontend_cert_pairs)

    def test_upstream_location_with_strip_and_rate_limit(self):
        proxy = one_proxy(self, self.config, "/api")
        self.assertTrue(proxy["strip_listen_path"])
        self.assertNotIn("backend_path", proxy)
        self.assertTrue(proxy["preserve_host_header"])
        self.assertEqual(proxy["backend_read_timeout_ms"], 60000)
        upstream = upstream_of(self.config, proxy)
        self.assertEqual(upstream["algorithm"], "least_connections")
        self.assertEqual([(t["host"], t["weight"]) for t in upstream["targets"]], [("10.0.0.11", 2), ("10.0.0.12", 1)])
        # least_conn weighs servers in NGINX; Ferrum's least_connections does not, which is reported.
        self.assertIn("upstream-weights-ignored", codes(self.report, "warning"))
        rate = plugin(self, self.config, proxy, "rate_limiting")
        self.assertEqual(rate["scope"], "proxy_group")
        self.assertEqual(rate["config"]["limits"], [{"scope": "default", "requests_per_second": 20}])
        self.assertEqual(plugin(self, self.config, proxy, "request_size_limiting")["config"]["max_bytes"], 10 * 1024 ** 2)
        hsts = plugin(self, self.config, proxy, "response_transformer")["config"]["rules"]
        self.assertIn({"operation": "update", "target": "header", "key": "strict-transport-security",
                       "value": "max-age=31536000"}, hsts)

    def test_allow_deny_becomes_ip_restriction(self):
        proxy = one_proxy(self, self.config, "/internal")
        self.assertFalse(proxy["strip_listen_path"])
        self.assertEqual(plugin(self, self.config, proxy, "ip_restriction")["config"], {"allow": ["10.0.0.0/8"]})

    def test_returns_and_deny_all_become_terminations(self):
        health = one_proxy(self, self.config, "=/healthz")
        config = plugin(self, self.config, health, "request_termination")["config"]
        self.assertEqual((config["status_code"], config["body"]), (200, "ok"))
        private = one_proxy(self, self.config, "/private")
        self.assertEqual(plugin(self, self.config, private, "request_termination")["config"]["status_code"], 403)

    def test_locally_answered_locations_send_the_server_headers(self):
        for path in ("=/healthz", "/private"):
            with self.subTest(path=path):
                config = plugin(self, self.config, one_proxy(self, self.config, path), "request_termination")["config"]
                self.assertEqual(config["headers"], {"strict-transport-security": "max-age=31536000"})

    def test_body_size_ceiling(self):
        self.assertEqual(self.plan.settings.max_request_body_bytes, 100 * 1024 ** 2)
        uploads = one_proxy(self, self.config, "/uploads")
        self.assertEqual(uploads["backend_host"], "uploads.internal")
        self.assertNotIn("request_size_limiting", [p["plugin_name"] for p in plugins_of(self.config, uploads)])


class NginxSemanticsTest(unittest.TestCase):
    def test_regex_and_prefix_overlap_refuses_whole_server(self):
        result, report, _ = nginx("""
            server {
                listen 80;
                server_name a.example.com;
                location / { proxy_pass http://app.internal:8080; }
                location ~ \\.php$ { proxy_pass http://php.internal:9000; }
            }
        """)
        self.assertTrue(result.config["proxies"])
        for proxy in result.config["proxies"]:
            self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("route-refused", codes(report, "error"))

    def test_a_verbose_comment_does_not_swallow_the_prefix_match(self):
        result, _report, _ = nginx("""
            server {
                listen 80;
                location ~ "^(?x)/api # orders|items" { proxy_pass http://app.internal:8080; }
            }
        """)
        self.assertEqual(live_routes(result.config), [("~(?x)/api .*", [])])

    def test_include_is_never_followed(self):
        result, _report, _ = nginx("""
            server {
                listen 80;
                location /x { include snippets/auth.conf; proxy_pass http://a.internal:1; }
            }
        """)
        self.assertEqual(one_proxy(self, result.config, "/x")["labels"]["ferrum-migration/status"], "refused")

    def _include_lines(self, report):
        """Lines of the includes reported as not followed; each is an error of its own."""
        found = [c for c in report.caveats if c.code == "nginx-include-not-followed"]
        self.assertEqual({c.severity for c in found} - {"error"}, set())
        return [c.ref for c in found]

    def test_stock_nginx_conf_reports_the_site_files_it_does_not_read(self):
        # Debian's nginx.conf: every server is in an included file, so the output is empty.
        result, report, _ = nginx("""
            user www-data;
            include /etc/nginx/modules-enabled/*.conf;
            events { worker_connections 768; }
            http {
                include /etc/nginx/mime.types;
                include /etc/nginx/conf.d/*.conf;
                include /etc/nginx/sites-enabled/*;
            }
        """)
        self.assertEqual(result.config["proxies"], [])
        self.assertEqual(self._include_lines(report), ["nginx include (line 7)", "nginx include (line 8)"])
        assumed = [c for c in report.caveats if c.code == "nginx-include-assumed"]
        self.assertEqual([c.severity for c in assumed], ["info"])
        self.assertIn("Line(s) 3, 6.", assumed[0].message)

    def test_include_that_is_not_followed_is_reported_in_every_block(self):
        served = "location /x { proxy_pass http://a.internal:1; }"
        for name, text in (
                ("main", "include x.conf; http { server { listen 80; %s } }" % served),
                ("http", "http { include x.conf; server { listen 80; %s } }" % served),
                ("http without server", "http { include x.conf; }"),
                ("bare file", "include x.conf; server { listen 80; %s }" % served),
                ("bare file without server", "include x.conf;"),
                ("server", "http { server { listen 80; include x.conf; %s } }" % served),
                ("server without location", "http { server { listen 80; include x.conf; } }"),
                ("location", "http { server { listen 80; location /x { include x.conf; } } }"),
                ("nested location", "http { server { listen 80; location /x { location /x/y { include x.conf; } } } }"),
                ("if", "http { server { listen 80; if ($host = a) { include x.conf; } %s } }" % served),
                ("limit_except", "http { server { listen 80; location /x { limit_except GET { include x.conf; } } } }"),
                ("unused upstream", "http { upstream u { server a:1; include x.conf; } server { listen 80; %s } }"
                 % served)):
            with self.subTest(name):
                _result, report, _ = nginx(text)
                self.assertEqual(self._include_lines(report), ["nginx include (line 1)"])

    def test_upstream_with_an_include_refuses_its_routes(self):
        # The file may hold more servers or another balancing method, so the visible servers are not the pool.
        result, report, _ = nginx("""
            upstream u { server a.internal:1; include peers.conf; }
            server { listen 80; location /x { proxy_pass http://u; } }
        """)
        self.assertEqual(one_proxy(self, result.config, "/x")["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(result.config["upstreams"], [])
        self.assertEqual(self._include_lines(report), ["nginx include (line 2)"])

    def test_upstream_with_an_include_is_read_once(self):
        locations = "".join(f"location /r{number} {{ proxy_pass http://u; }} " for number in range(5))
        with mock.patch("ferrum_migration.util.split_host_port", wraps=util.split_host_port) as split:
            result, _report, _ = nginx("upstream u { server a.internal:1; include peers.conf; } "
                                       f"server {{ listen 80; {locations} }}")
        self.assertEqual([call.args[0] for call in split.call_args_list].count("a.internal:1"), 1)
        self.assertEqual({one_proxy(self, result.config, f"/r{number}")["labels"]["ferrum-migration/status"]
                          for number in range(5)}, {"refused"})

    def test_include_that_can_hide_nothing_is_only_an_info(self):
        for text in ("include /etc/nginx/modules-enabled/*.conf; http { %s }",
                     "include /etc/nginx/modules-enabled/*.conf; %s", "include mime.types; %s",
                     "include /usr/share/nginx/modules/*.conf; http { %s }",
                     "http { include mime.types; %s }", "http { types { include extra.types; } %s }",
                     "events { include events.conf; } http { %s }",
                     "http { map $http_a $b { include a.map; } %s }", "http { geo $g { include geo.conf; } %s }",
                     "http { split_clients $arg_a $s { include split.conf; } %s }"):
            with self.subTest(text=text):
                served = "server { listen 80; location /x { proxy_pass http://a.internal:1; } }"
                result, report, _ = nginx(text % served)
                self.assertEqual(live_routes(result.config), [("/x", [])])
                self.assertEqual(self._include_lines(report), [])
                self.assertEqual([c.severity for c in report.caveats if c.code == "nginx-include-assumed"], ["info"])
        message = next(c.message for c in nginx("include x.conf; server { listen 80; }")[1].caveats
                       if c.code == "nginx-include-not-followed")
        self.assertIn("The include at the top level was not followed", message)
        # The names count only where the packages use them: elsewhere the file can hold anything.
        for text in ("http { include /etc/nginx/modules-enabled/*.conf; }", "include mime.types; http { }",
                     "include /etc/nginx/conf.d/modules/*.conf; http { }"):
            with self.subTest(text=text):
                self.assertEqual(self._include_lines(nginx(text)[1]), ["nginx include (line 1)"])
        for target in ("/etc/nginx/conf.d/modules/access.conf", "/etc/nginx/conf.d/modules/*.conf", "modules/*.conf",
                       "/etc/nginx/modules-enabled/access.conf", "/srv/modules-enabled/*.conf"):
            with self.subTest(target=target):  # it may hold "deny all;" for every server
                result, report, _ = nginx("include %s; server { listen 80; location /x { proxy_pass "
                                          "http://a.internal:1; } }" % target)
                self.assertEqual(live_routes(result.config), [])
                self.assertEqual(self._include_lines(report), ["nginx include (line 1)"])

    def test_blocks_outside_http_are_reported(self):
        for text, ref in (("stream { server { listen 53; proxy_pass a:53; } }", "nginx stream (line 1)"),
                          ("mail { server { listen 25; } }", "nginx mail (line 1)"),
                          ("http { } server { listen 80; return 200; }", "nginx server (line 1)")):
            with self.subTest(text=text):
                _result, report, _ = nginx(text)
                self.assertEqual([c.ref for c in report.caveats if c.code == "nginx-context-unsupported"
                                  and c.severity == "error"], [ref])

    def test_two_includes_on_one_line_of_a_block_are_one_entry(self):
        _result, report, _ = nginx("http { include a.conf; include b.conf; }\nserver { listen 80; include c.conf; }")
        self.assertEqual(self._include_lines(report), ["nginx include (line 1)", "nginx include (line 2)"])

    def test_variable_that_the_input_defines_is_not_the_built_in_one(self):
        # NGINX lets map, geo, set and named groups define $http_region; it is then no request header.
        use = "proxy_set_header X-Region $http_region;"
        for name, http, server, location in (
                ("map", "map $host $http_region { default east; }", "", use),
                ("map with an include", "map $host $http_region { include sites.map; default east; }", "", use),
                ("upper case", "map $host $HTTP_Region { default east; }", "", use),
                ("braces", "map $host $http_region { default east; }", "", use.replace("http_region", "{http_region}")),
                ("geo", "geo $http_region { default east; }", "", use),
                ("geo of an address", "geo $arg_ip $http_region { default east; }", "", use),
                ("split_clients", "split_clients $arg_id $http_region { 50% a; * b; }", "", use),
                ("set", "", "set $http_region east;", use),
                ("set in the location", "", "", "set $http_region east; " + use),
                ("server_name", "", "server_name ~^(?<http_region>[a-z]+)[.]example[.]test$;", use),
                ("rewrite", "", "", "rewrite ^/(?<http_region>[a-z]+)$ /b break; " + use),
                ("if", "", "if ($arg_a ~* '^(?<http_region>[a-z]+)$') { return 403; }", use),
                ("map pattern", "map $arg_a $b { ~^(?<http_region>[a-z]+)$ x; default y; }", "", use),
                ("proxy_redirect", "", "proxy_redirect '~^http://(?<http_region>[a-z]+)/' /;", use)):
            with self.subTest(name):
                result, report, _ = nginx("http { %s server { listen 80; %s location = /x { proxy_pass "
                                          "http://a.internal:1; %s } } }" % (http, server, location))
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("route-refused", codes(report, "error"))
                self.assertNotIn("header.region", json.dumps(result.config))
        result, _report, _ = nginx("server { listen 80; location ~ '^/(?P<http_region>[a-z]+)/x$' { proxy_pass "
                                   "http://a.internal:1; %s } }" % use)
        self.assertEqual(live_routes(result.config), [])
        # NGINX has one set of variables for all servers and locations.
        for other in ("proxy_cookie_flags ~^(?<http_region>.+)$ secure;",
                      "proxy_cookie_path ~^/(?<http_region>.+)$ /;", "proxy_cookie_domain ~^(?<http_region>.+)$ a;"):
            with self.subTest(other=other):
                result, _report, _ = nginx("server { listen 80; location @other { proxy_pass http://b.internal:1; %s } "
                                           "location = /x { proxy_pass http://a.internal:1; %s } }" % (other, use))
                self.assertEqual(live_routes(result.config), [])
        for other in ("rewrite ^/(?<http_region>[a-z]+)$ /b break;",
                      "if ($arg_a ~* '^(?<http_region>[a-z]+)$') { return 403; }",
                      "server_name ~^(?<http_region>[a-z]+)[.]example[.]test$;"):
            with self.subTest(other=other):
                result, _report, _ = nginx("http { server { listen 80; server_name a.example; location = /x { "
                                           "proxy_pass http://a.internal:1; %s } } server { listen 81; %s } }"
                                           % (use, other))
                self.assertNotIn("header.region", json.dumps(result.config))
        # A header that nothing in the input defines is still the request's own: a named group in other text is no
        # pattern, the rows of a map are no directives, and stream and mail have variables of their own.
        for outside, http, server in (
                ("", "map $host $http_other { default east; }", ""),
                ("", "", "add_header X-Debug '(?<http_region>east)';"),
                ("", "map $arg_command $command { set $http_region; default east; }", ""),
                ("", "map $arg_command $command { '(?<http_region>east)' a; default b; }", ""),
                ("stream { map $ssl_preread_server_name $http_region { default east; } }", "", ""),
                ("mail { server { listen 25; set $http_region east; } }", "", "")):
            with self.subTest(outside=outside, http=http, server=server):
                result, _report, _ = nginx("%s http { %s server { listen 80; %s location = /x { proxy_pass "
                                           "http://a.internal:1; %s } } }" % (outside, http, server, use))
                self.assertEqual(live_routes(result.config), [("=/x", [])])
                self.assertIn("header.region", json.dumps(result.config))

    def test_dollar_sign_in_literal_text_is_not_a_variable(self):
        # NGINX compares a location as it is written, also when the input defines a variable of that name.
        for own in ("", "map $host $metadata { default x; }"):
            for location, path in (("= /odata/$metadata", "/odata/$metadata"),
                                   ("^~ /odata/$metadata", "/odata/$metadata"),
                                   ("/odata/$metadata/", "/odata/$metadata/x")):
                with self.subTest(own=own, location=location):
                    result, _report, _ = nginx(
                        "http { %s server { listen 80; server_name a.example; location %s { deny all; } "
                        "location /odata/ { proxy_pass http://b.internal:1; } } }" % (own, location))
                    self.assertEqual(answer(result.config, "a.example", path), "terminated")
                    self.assertEqual(answer(result.config, "a.example", "/odata/x"), "migrated")
                    self.assertNotIn("$input", json.dumps(result.config))

    def test_own_http_host_is_not_the_clients_host(self):
        for http, preserved in (("", True), ("map $uri $http_host { default internal.example; }", False)):
            with self.subTest(http=http):
                result, report, _ = nginx("http { %s server { listen 80; location = /x { proxy_pass "
                                          "http://a.internal:1; proxy_set_header Host $http_host; } } }" % http)
                self.assertEqual(one_proxy(self, result.config, "=/x")["preserve_host_header"], preserved)
                self.assertEqual("nginx-host-override" in codes(report, "warning"), not preserved)

        # A redirect to the input's own $http_host is not the upgrade to HTTPS of the same host.
        for http, folded in (("", True), ("map $uri $http_host { default other.example; }", False)):
            for block in ("return 301 https://$http_host$request_uri;",
                          "location / { return 301 https://$http_host$request_uri; }"):
                with self.subTest(http=http, block=block):
                    _result, report, _ = nginx(
                        "http { %s server { listen 443 ssl; ssl_certificate a; ssl_certificate_key b; server_name "
                        "a.example; location / { proxy_pass http://a.internal:1; } } server { listen 80; server_name "
                        "a.example; %s } }" % (http, block))
                    self.assertEqual("nginx-redirect-refused" in codes(report, "error"), not folded)

    def test_every_use_of_an_own_variable_is_refused_or_reported(self):
        plain = "location = /x { proxy_pass http://a.internal:1; %s }"
        for prefix in ("arg", "cookie", "http"):
            for block in (plain % "proxy_set_header X-A $V;", plain % "add_header X-A $V;",
                          plain % "limit_req zone=z;", plain % "if ($V) { return 403; }",
                          "location = /x { return 200 $V; }", "location = /x { return 302 https://$V/; }",
                          "location = /x { proxy_pass http://$V; }"):
                with self.subTest(prefix=prefix, block=block):
                    text = ("http { map $host $V { include x.map; default 1; } limit_req_zone $V zone=z:1m rate=5r/s; "
                            "server { listen 80; %s } }" % block).replace("$V", f"${prefix}_x")
                    result, report, _ = nginx(text)
                    self.assertTrue(live_routes(result.config) == [] or codes(report, "error")
                                    or "nginx-add-header" in codes(report, "warning"), codes(report))
                    for built_in in ("header.x", "query.x", "cookie.x", "$input"):
                        self.assertNotIn(built_in, json.dumps(result.config))

    def test_lua_blocks_rejected(self):
        with self.assertRaises(InputError):
            nginx("""
                server { listen 80; location / { content_by_lua_block { ngx.say("hi") } } }
            """)

    def test_default_server_catch_all_and_host_scope_closure(self):
        result, report, _ = nginx("""
            server { listen 80 default_server; return 444; }
            server {
                listen 80;
                server_name api.example.com;
                location /v1/ { proxy_pass http://api.internal:8080/; }
            }
        """)
        catch_all = one_proxy(self, result.config, "/")
        self.assertNotIn("hosts", catch_all)
        self.assertEqual(plugin(self, result.config, catch_all, "request_termination")["config"]["status_code"], 403)
        closure = [p for p in result.config["proxies"] if "listen_path" not in p]
        self.assertEqual(len(closure), 1)
        self.assertEqual(closure[0]["hosts"], ["api.example.com"])
        self.assertEqual(plugin(self, result.config, closure[0], "request_termination")["config"]["status_code"], 404)
        self.assertIn("nginx-return-444", codes(report, "warning"))

    def test_named_default_server_keeps_its_named_tier(self):
        # NGINX sends app.example.test to the default server (exact name beats the wildcard). As a Ferrum catch-all,
        # /api/ for that host would reach the wildcard server's "/" route without the IP restriction.
        result, report, _ = nginx("""
            server {
                listen 80 default_server;
                server_name app.example.test;
                location /api/ { allow 10.0.0.0/8; deny all; proxy_pass http://app.internal:8080; }
            }
            server {
                listen 80;
                server_name *.example.test;
                location / { proxy_pass http://wild.internal:8080; }
            }
        """)
        api = one_proxy(self, result.config, "/api", "app.example.test")
        self.assertEqual(api["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, api, "ip_restriction")["config"], {"allow": ["10.0.0.0/8"]})
        self.assertEqual([p for p in proxies(result.config, "/api") if "hosts" not in p], [])
        closure = [p for p in proxies(result.config, host="app.example.test") if "listen_path" not in p]
        self.assertEqual(len(closure), 1)
        self.assertIn("nginx-default-server-named", codes(report, "error"))

    def test_named_default_server_without_competing_names_stays_catch_all(self):
        result, report, _ = nginx("""
            server {
                listen 80 default_server;
                server_name app.example.test;
                location /api/ { proxy_pass http://app.internal:8080; }
            }
            server {
                listen 80;
                server_name other.example.test;
                location / { proxy_pass http://other.internal:8080; }
            }
        """)
        self.assertNotIn("hosts", one_proxy(self, result.config, "/api"))
        self.assertNotIn("nginx-default-server-named", codes(report))

    def test_default_server_on_a_dropped_extra_port_is_not_a_catch_all(self):
        # side is the default server only on 8080, which Ferrum does not serve for it; on port 80 the main server
        # is the default. It must keep its own server_name instead of taking every unknown host on port 80.
        result, _report, _ = nginx("""
            server { listen 80; server_name main.example.test; location / { proxy_pass http://main.internal:8080; } }
            server {
                listen 80;
                listen 8080 default_server;
                server_name side.example.test;
                location /side/ { proxy_pass http://side.internal:8080; }
            }
        """)
        side = one_proxy(self, result.config, "/side", "side.example.test")
        self.assertEqual(side["hosts"], ["side.example.test"])
        self.assertEqual([p for p in proxies(result.config, "/side") if "hosts" not in p], [])

    def test_mixed_default_ownership_keeps_named_hosts(self):
        result, report, _ = nginx("""
            server {
                listen 80 default_server;
                listen 443 ssl;
                server_name a.example.test;
                ssl_certificate /etc/synthetic/server.crt;
                ssl_certificate_key /etc/synthetic/server.key;
                location /a/ { proxy_pass http://a.internal:8080; }
            }
            server {
                listen 443 ssl default_server;
                server_name b.example.test;
                ssl_certificate /etc/synthetic/server.crt;
                ssl_certificate_key /etc/synthetic/server.key;
                location /b/ { proxy_pass http://b.internal:8080; }
            }
        """, tls_only=True)
        self.assertEqual(one_proxy(self, result.config, "/a", "a.example.test")["hosts"], ["a.example.test"])
        self.assertIn("nginx-default-server-listener", codes(report, "error"))

    def test_different_default_servers_on_main_listeners_are_refused(self):
        result, report, _ = nginx("""
            server { listen 80; location /a/ { proxy_pass http://a.internal:8080; } }
            server {
                listen 443 ssl;
                ssl_certificate /etc/synthetic/server.crt;
                ssl_certificate_key /etc/synthetic/server.key;
                location /b/ { proxy_pass http://b.internal:8080; }
            }
        """, tls_only=True)
        self.assertEqual(one_proxy(self, result.config, "/a")["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, result.config, "/b")["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("nginx-default-server-conflict", codes(report, "error"))

    def test_nested_wildcard_scope_routes_are_refused(self):
        # NGINX sends x.team.example.test only to the narrower wildcard server. Ferrum's wildcard tier would let
        # the broader server's /api route answer it, so that route is refused instead of only reported.
        result, report, _ = nginx("""
            server { listen 80 default_server; return 444; }
            server { listen 80; server_name *.example.test; location /api/ { proxy_pass http://broad.internal:8080; } }
            server { listen 80; server_name *.team.example.test; location /app/ { proxy_pass http://team.internal:8080; } }
        """)
        broad = one_proxy(self, result.config, "/api", "*.example.test")
        self.assertEqual(broad["labels"]["ferrum-migration/status"], "refused")
        team = one_proxy(self, result.config, "/app", "*.team.example.test")
        self.assertEqual(team["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn("nested-wildcard-scope", codes(report, "error"))
        assert_structurally_valid(self, result.config)

    def test_wildcard_scope_with_nested_exact_scope_gets_a_closure(self):
        # The exact server's host-only closure overlaps the wildcard, so the wildcard scope is closed with a
        # catch-any regex 404 instead of being left to fall through to the default server.
        result, report, _ = nginx("""
            server { listen 80 default_server; return 444; }
            server { listen 80; server_name api.example.test; location /v1/ { proxy_pass http://api.internal:8080; } }
            server { listen 80; server_name *.example.test; location /shop/ { proxy_pass http://shop.internal:8080; } }
        """)
        closure = one_proxy(self, result.config, "~/.*", "*.example.test")
        self.assertEqual(plugin(self, result.config, closure, "request_termination")["config"]["status_code"], 404)
        self.assertNotIn("scope-closure-skipped", codes(report))
        catch_all = one_proxy(self, result.config, "/")
        self.assertNotEqual(catch_all["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, result.config, "/shop", "*.example.test")["labels"]["ferrum-migration/status"],
                         "migrated")
        assert_structurally_valid(self, result.config)

    def test_caret_prefix_siblings_cannot_reach_a_regex_location(self):
        # ^~ /static stops NGINX's regex search for every path starting with /static (also /staticx.php).
        # In Ferrum such a sibling would reach the regex route, so that route is guarded for /static.
        result, _report, _ = nginx("""
            server {
                listen 80;
                server_name app.example.test;
                location ^~ /static { proxy_pass http://static.internal:8080; }
                location ~ \\.php$ { proxy_pass http://php.internal:9000; }
            }
        """)
        # The only server is the default server, so its routes are catch-all (no hosts).
        self.assertEqual(one_proxy(self, result.config, "/static")["labels"]["ferrum-migration/status"], "migrated")
        regex = one_proxy(self, result.config, "~.*\\.php")
        guards = [p["config"]["trigger"]["path_prefix"] for p in plugins_of(result.config, regex)
                  if p["plugin_name"] == "request_termination" and "trigger" in p["config"]]
        self.assertEqual(guards, ["/static"])

    def test_loopback_listener_is_not_exposed(self):
        result, report, _ = nginx("""
            server { listen 127.0.0.1:8081; server_name admin.local; location / { proxy_pass http://127.0.0.1:9000; } }
            server { listen 80; server_name www.example.com; location / { proxy_pass http://web.internal:8080; } }
        """)
        self.assertEqual(proxies(result.config, host="admin.local"), [])
        self.assertIn("nginx-bind-address", codes(report, "error"))

    def test_extra_plaintext_listener_is_refused_not_port_scoped(self):
        # Ferrum ranks host/path before ports and serves port-agnostic routes on every listener, so a listen_port
        # route for 8081 could not be isolated from the main server's routes. The extra listener is not migrated
        # at all (no proxy, not even a placeholder), while the main single-listener server stays as before.
        result, report, _ = nginx("""
            server { listen 80; server_name www.example.com; location / { proxy_pass http://web.internal:8080; } }
            server { listen 8081; server_name ops.example.com; location / { proxy_pass http://ops.internal:8080; } }
        """)
        assert_structurally_valid(self, result.config)
        self.assertEqual([p for p in result.config["proxies"] if "listen_port" in p], [])
        self.assertEqual(proxies(result.config, host="ops.example.com"), [])
        self.assertNotIn("ops.internal", json.dumps(result.config))
        # www is the only (default) server on port 80: a catch-all route, migrated as before.
        main = one_proxy(self, result.config, "/")
        self.assertEqual((main["labels"]["ferrum-migration/status"], main["backend_host"]), ("migrated", "web.internal"))
        self.assertIn("extra-listener-refused", codes(report, "error"))

    def test_access_rules_never_loosen(self):
        result, report, _ = nginx("""
            server {
                listen 80;
                location /a { allow 10.1.0.0/16; deny 10.0.0.0/8; proxy_pass http://x.internal:1; }
            }
        """)
        proxy = one_proxy(self, result.config, "/a")
        self.assertEqual(plugin(self, result.config, proxy, "ip_restriction")["config"], {"deny": ["10.0.0.0/8"]})
        self.assertIn("nginx-access-rules", codes(report, "warning"))

    def access(self, rules):
        """The /a location's migrated access rules: ("rules", config), ("deny-all", None) or ("refused", reasons),
        with the nginx-access-rules warnings."""
        result, report, plan = nginx(f"""
            server {{
                listen 80;
                location /a {{ {rules} proxy_pass http://x.internal:1; }}
            }}
        """)
        route = next(route for route in plan.routes if route.path == "/a")
        notes = [item.message for item in report.caveats if item.code == "nginx-access-rules"]
        if route.refusals:
            self.assertIn("route-refused", codes(report, "error"))
            self.assertEqual(one_proxy(self, result.config, "/a")["labels"]["ferrum-migration/status"], "refused")
            return ("refused", route.refusals), notes
        if route.termination:
            self.assertEqual(route.termination["status_code"], 403)
            return ("deny-all", None), notes
        configs = [p.config for p in route.plugins if p.name == "ip_restriction"]
        return ("rules", configs[0] if configs else None), notes

    def test_ipv4_mapped_allow_entries_nginx_never_matches_are_left_out(self):
        # ngx_http_access_module compares IPv4 clients, and IPv4-mapped clients at a level with an IPv4 rule ('all'
        # is one), with the IPv4 rules only, so a mapped allow entry next to 'deny all' admits nobody. Ferrum folds
        # it into its IPv4 network (src/plugins/ip_restriction.rs) and would admit 10.0.0.0/8.
        outcome, notes = self.access("allow ::ffff:10.0.0.0/104; deny all;")
        self.assertEqual(outcome, ("deny-all", None))
        self.assertEqual(len(notes), 1)
        self.assertIn("::ffff:10.0.0.0/104", notes[0])
        self.assertIn("left out", notes[0])
        # Next to other entries only the mapped one goes; IPv6 entries, also wide ones, apply to IPv6 clients alike.
        outcome, notes = self.access("allow ::ffff:10.0.0.1; allow 192.0.2.0/24; allow 2001:db8::/32; allow ::/80; "
                                     "deny all;")
        self.assertEqual(outcome, ("rules", {"allow": ["192.0.2.0/24", "2001:db8::/32", "::/80"]}))
        self.assertEqual(len(notes), 1)
        self.assertIn("::ffff:10.0.0.1/128", notes[0])
        for rules in ("allow ::ffff:0:0/96; deny all;", "allow ::ffff:0.0.0.0/96; allow 2001:db8::/32; deny all;"):
            with self.subTest(rules=rules):
                outcome, notes = self.access(rules)
                self.assertNotIn("::ffff", str(outcome))
                self.assertEqual(len(notes), 1)

    def test_ipv4_mapped_deny_entries_are_kept_as_stricter(self):
        # Ferrum also denies their IPv4 addresses to IPv4 clients; NGINX matches at most IPv4-mapped clients.
        for rules, config in (("deny ::ffff:192.0.2.0/120; allow all;", {"deny": ["::ffff:c000:200/120"]}),
                              ("deny ::ffff:192.0.2.0/120;", {"deny": ["::ffff:c000:200/120"]}),
                              ("deny ::ffff:0:0/96; deny 2001:db8::/32;",
                               {"deny": ["::ffff:0:0/96", "2001:db8::/32"]}),
                              ("deny ::ffff:192.0.2.0/120; allow 10.0.0.0/8; deny all;",
                               {"allow": ["10.0.0.0/8"], "deny": ["::ffff:c000:200/120"]})):
            with self.subTest(rules=rules):
                outcome, notes = self.access(rules)
                self.assertEqual(outcome[0], "rules")
                # Compared as networks: Python versions render IPv4-mapped addresses differently.
                self.assertEqual({key: [ipaddress.ip_network(value) for value in values]
                                  for key, values in outcome[1].items()},
                                 {key: [ipaddress.ip_network(value) for value in values]
                                  for key, values in config.items()})
                self.assertTrue(any("stricter" in note and "IPv4-mapped" in note for note in notes), notes)

    def test_wide_ipv6_deny_without_ipv4_rules_is_refused(self):
        # At a level without an IPv4 rule NGINX compares IPv4-mapped clients (a dual-stack listener, a forwarded
        # mapped address) with the IPv6 rules, so these deny them; Ferrum compares them as IPv4 addresses, which no
        # IPv6 entry matches.
        for rules in ("deny ::/0;", "deny ::/80;", "deny ::ffc0:0:0/90;",
                      "allow ::ffff:10.0.0.0/104; deny ::/0;", "allow 2001:db8::/32; deny ::/0;"):
            with self.subTest(rules=rules):
                outcome, _notes = self.access(rules)
                self.assertEqual(outcome[0], "refused")
                self.assertTrue(any("IPv4-mapped" in reason for reason in outcome[1]), outcome)
        # NGINX answers 'return' before the access phase: such a location under the same rules is not refused.
        result, report, plan = nginx("""
            server {
                listen 80;
                deny ::/0;
                location = /health { return 200 ok; }
                location /a { proxy_pass http://x.internal:1; }
            }
        """)
        health = next(route for route in plan.routes if route.path == "/health")
        self.assertEqual(health.refusals, [])
        self.assertTrue(next(route for route in plan.routes if route.path == "/a").refusals)
        # An entry NGINX rejects outright still refuses it, in either order (the source would not load).
        for rules in ("deny ::/0; allow 192.0.2.0/33;", "allow 192.0.2.0/33; deny ::/0;"):
            with self.subTest(rules=rules):
                _result, _report, plan = nginx(f"""
                    server {{
                        listen 80;
                        location = /health {{ {rules} return 200 ok; }}
                    }}
                """)
                self.assertTrue(next(route for route in plan.routes if route.path == "/health").refusals)
        # With an IPv4 rule at the level, mapped clients are compared with the IPv4 rules in both: kept as before.
        for rules, config in (("deny ::/0; allow all;", {"deny": ["::/0"]}),
                              ("deny ::/80; deny 192.0.2.1;", {"deny": ["::/80", "192.0.2.1"]}),
                              ("deny ::/0; allow 10.0.0.0/8; deny all;", {"allow": ["10.0.0.0/8"], "deny": ["::/0"]}),
                              ("deny 2001:db8::/32;", {"deny": ["2001:db8::/32"]})):
            with self.subTest(rules=rules):
                outcome, notes = self.access(rules)
                self.assertEqual(outcome, ("rules", config))
                self.assertFalse(any("IPv4-mapped" in note for note in notes), notes)

    def test_basic_auth_is_fail_closed(self):
        result, report, _ = nginx("""
            server {
                listen 80;
                location /admin {
                    auth_basic "restricted";
                    auth_basic_user_file /etc/nginx/htpasswd;
                    proxy_pass http://admin.internal:8080;
                }
            }
        """)
        proxy = one_proxy(self, result.config, "/admin")
        self.assertEqual(plugin(self, result.config, proxy, "basic_auth")["config"], {"hide_credentials": False})
        self.assertTrue(result.basic_auth_used)
        self.assertIn("nginx-basic-auth", codes(report, "error"))

    def test_if_inside_location_is_refused_not_dropped(self):
        result, _report, _ = nginx("""
            server {
                listen 80;
                location /w { if ($request_method = POST) { return 405; } proxy_pass http://w.internal:1; }
            }
        """)
        self.assertEqual(one_proxy(self, result.config, "/w")["labels"]["ferrum-migration/status"], "refused")

    def test_unknown_directive_refuses_location(self):
        result, _report, _ = nginx("""
            server { listen 80; location /s { secure_link $arg_md5; proxy_pass http://s.internal:1; } }
        """)
        self.assertEqual(one_proxy(self, result.config, "/s")["labels"]["ferrum-migration/status"], "refused")

    def test_string_prefix_siblings_are_reported_not_widened(self):
        # location /api also matches /apix in NGINX; Ferrum's segment prefix does not. The route must stay
        # exactly /api (no widening) and the unrouted sibling paths must be a review error, not a silent 404.
        result, report, _ = nginx("""
            server {
                listen 80;
                location /api { proxy_pass http://api.internal:8080; }
            }
        """)
        proxy = one_proxy(self, result.config, "/api")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual([p.get("listen_path") for p in result.config["proxies"]], ["/api"])
        self.assertIn("prefix-string-siblings", codes(report, "error"))

    def test_locations_on_one_ferrum_path_stay_closed_in_any_order(self):
        # /admin/ and /admin need one Ferrum path. Their placeholder keeps what NGINX matched for both, /admin.php
        # included, and location order means nothing to NGINX.
        locations = ("location /admin/ { deny all; proxy_pass http://app.internal:8080; }",
                     "location /admin { deny all; proxy_pass http://app.internal:8080; }",
                     "location / { proxy_pass http://app.internal:8080; }")
        for order in itertools.permutations(locations):
            with self.subTest(order=[location.split()[1] for location in order]):
                result, _, _ = nginx("http { server { listen 80; server_name app.example.test; "
                                     + " ".join(order) + " } }")
                assert_structurally_valid(self, result.config)
                self.assertEqual([answer(result.config, "app.example.test", path)
                                  for path in ("/admin", "/admin/x", "/admin.php", "/shop")],
                                 ["refused", "refused", "guard", "migrated"])

    def test_name_ferrum_cannot_represent_is_not_served_by_a_wildcard_server(self):
        result, report, _ = nginx("""
            http {
                server {
                    listen 80;
                    server_name admin_x.example.test admin.example.test;
                    location / { deny all; proxy_pass http://app.internal:8080; }
                }
                server {
                    listen 80;
                    server_name *.example.test;
                    location /shop/ { proxy_pass http://app.internal:8080; }
                }
                server {
                    listen 80;
                    server_name www.example.test;
                    location /shop/ { proxy_pass http://app.internal:8080; }
                }
                server {
                    listen 80 default_server;
                    server_name _;
                    location = /health { return 200 ok; }
                }
            }
        """)
        assert_structurally_valid(self, result.config)
        for host in ("admin.example.test", "other.example.test"):
            self.assertEqual(answer(result.config, host, "/shop/x"), "refused", host)
        self.assertEqual(answer(result.config, "www.example.test", "/shop/x"), "migrated")
        self.assertIn("route-refused", codes(report, "error"))

    def test_string_prefix_siblings_with_equivalent_fallback_are_not_reported(self):
        # /apix falls back to location / with the same backend and policy, so Ferrum forwards it the same way.
        _result, report, _ = nginx("""
            server {
                listen 80;
                location / { proxy_pass http://app.internal:8080; }
                location /api { proxy_pass http://app.internal:8080; }
                location /v1/ { proxy_pass http://v1.internal:8080; }
            }
        """)
        self.assertNotIn("prefix-string-siblings", codes(report))
        self.assertFalse(report.has_errors, [c.to_dict() for c in report.caveats if c.severity == "error"])

    def test_string_prefix_sibling_error_sets_review_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "nginx.conf")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("server { listen 80; location /api { proxy_pass http://api.internal:8080; } }\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = cli_main(["check", path, "--from", "nginx", "--json"])
        self.assertEqual(code, 4)
        errors = {c["code"] for c in json.loads(out.getvalue())["caveats"] if c["severity"] == "error"}
        self.assertIn("prefix-string-siblings", errors)

    def test_parse_errors_are_positioned_and_value_free(self):
        with self.assertRaises(InputError) as caught:
            parse('http { server { set $token "super-secret-value ; } }', Limits())
        self.assertNotIn("super-secret-value", str(caught.exception))
        self.assertIn("line", str(caught.exception))

    def test_block_depth_limit(self):
        text = "a {" * 40 + "}" * 40
        with self.assertRaises(InputError):
            parse(text, Limits())


class NginxClientCaScopeTest(unittest.TestCase):
    # Synthetic paths only: no certificate material is read, written or needed.
    SERVERS = """
        server {
            listen 443 ssl;
            server_name a.example.test;
            ssl_certificate /etc/synthetic/server.crt;
            ssl_certificate_key /etc/synthetic/server.key;
            ssl_client_certificate CA_A;
            ssl_verify_client on; ssl_verify_depth 6;
            location /a/ { proxy_pass http://a.internal:8080; }
        }
        server {
            listen 443 ssl;
            server_name b.example.test;
            ssl_certificate /etc/synthetic/server.crt;
            ssl_certificate_key /etc/synthetic/server.key;
            ssl_client_certificate CA_B;
            ssl_verify_client on; ssl_verify_depth 6;
            location /b/ { proxy_pass http://b.internal:8080; }
        }
        server {
            listen 443 ssl;
            server_name open.example.test;
            ssl_certificate /etc/synthetic/server.crt;
            ssl_certificate_key /etc/synthetic/server.key;
            location /open/ { proxy_pass http://open.internal:8080; }
        }
    """

    def status(self, result, path):
        return one_proxy(self, result.config, path)["labels"]["ferrum-migration/status"]

    def profile(self, result, plan):
        return render("file", "nginx", plan.settings, result.tls_only, result.basic_auth_used, "resources.yaml")

    def test_different_client_cas_are_refused_not_concatenated(self):
        result, report, plan = nginx(self.SERVERS.replace("CA_A", "/etc/synthetic/client-ca-a.pem")
                                     .replace("CA_B", "/etc/synthetic/client-ca-b.pem"))
        self.assertEqual(self.status(result, "/a"), "refused")
        self.assertEqual(self.status(result, "/b"), "refused")
        self.assertEqual(self.status(result, "/open"), "migrated")
        self.assertIn("frontend-client-ca-scope", codes(report, "error"))
        self.assertEqual(plan.settings.client_ca_paths, [])
        conf = self.profile(result, plan)
        self.assertNotIn("FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH=", conf)
        self.assertNotIn("concatenate them into one file", conf)
        self.assertNotIn("client-ca-a.pem", conf)
        self.assertIn("REVIEW REQUIRED (frontend-client-ca-scope)", conf)

    def test_one_shared_client_ca_is_configured(self):
        ca = "/etc/synthetic/client-ca.pem"
        result, report, plan = nginx(self.SERVERS.replace("CA_A", ca).replace("CA_B", ca))
        for path in ("/a", "/b", "/open"):
            self.assertEqual(self.status(result, path), "migrated", path)
        self.assertEqual(plan.settings.client_ca_paths, [ca])
        self.assertNotIn("frontend-client-ca-scope", codes(report))
        self.assertIn("frontend-client-ca-shared", codes(report, "warning"))
        self.assertIn(f"FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH={ca}", self.profile(result, plan).splitlines())

    def test_inherited_verify_without_client_ca_file_is_refused(self):
        result, report, plan = nginx("""
            http {
                ssl_verify_client on; ssl_verify_depth 6;
                server {
                    listen 443 ssl;
                    server_name m.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /m/ { proxy_pass http://m.internal:8080; }
                }
            }
        """)
        self.assertEqual(self.status(result, "/m"), "refused")
        self.assertIn("nginx-client-ca", codes(report, "error"))
        self.assertEqual(plan.settings.client_ca_paths, [])


class NginxFrontendScopeTest(unittest.TestCase):
    # Synthetic paths only: no certificate material is read, written or needed.
    CA = "/etc/synthetic/client-ca.pem"
    DEFAULT = """
        server {
            listen 80 default_server;
            listen 443 ssl default_server;
            ssl_certificate /etc/synthetic/server.crt;
            ssl_certificate_key /etc/synthetic/server.key;
            return 444;
        }
    """
    SECURE = """
        server {
            listen 443 ssl;
            server_name app.example.test;
            ssl_certificate /etc/synthetic/server.crt;
            ssl_certificate_key /etc/synthetic/server.key;
            ssl_client_certificate /etc/synthetic/client-ca.pem;
            ssl_verify_client on; ssl_verify_depth 6;
            location /secure/ { proxy_pass http://secure.internal:8080; }
        }
    """

    def status(self, result, path, host=None):
        return one_proxy(self, result.config, path, host)["labels"]["ferrum-migration/status"]

    def test_plaintext_only_server_overlapping_https_server_never_shares_a_listener(self):
        # Ferrum serves port-agnostic routes on every listener it opens, so the plaintext-only server's routes must
        # never be live on an HTTPS listener (where the source required a client CA for this host), and the HTTPS
        # server's routes never on the plaintext listener. The default server listens on both and stays live.
        plain = """
            server {
                listen 80;
                server_name app.example.test;
                location /plain/ { proxy_pass http://plain.internal:8080; }
            }
        """
        for tls_only in (False, True):
            with self.subTest(tls_only=tls_only):
                result, report, plan = nginx(self.DEFAULT + plain + self.SECURE, tls_only=tls_only)
                assert_structurally_valid(self, result.config)
                self.assertNotIn("nginx-frontend-scope-conflict", codes(report))
                # return 444 on the default server (both listeners) becomes a live catch-all 403 termination.
                self.assertEqual(self.status(result, "/"), "terminated")
                if tls_only:
                    # Plaintext-only /plain is refused in the report and pruned so it does not override the active
                    # HTTPS host scope's 404 closure on /plain/.
                    self.assertEqual(proxies(result.config, "/plain", "app.example.test"), [])
                    self.assertEqual(self.status(result, None, "app.example.test"), "scope-default")
                    self.assertEqual(self.status(result, "/secure", "app.example.test"), "migrated")
                    self.assertEqual(live_routes(result.config), [("/secure", ["app.example.test"])])
                    self.assertIn("frontend-protocol-scope", codes(report, "error"))
                    self.assertIn("route-refused", codes(report, "error"))
                    # The one client CA now also applies to the default server's 403 over HTTPS (stricter).
                    self.assertEqual(plan.settings.client_ca_paths, [self.CA])
                    self.assertIn("frontend-client-ca-shared", codes(report, "warning"))
                    assert_listener_contract(self, plan, result, "https", http_port=0, https_port=443,
                                             cert_pair=("/etc/synthetic/server.crt", "/etc/synthetic/server.key"),
                                             client_ca=self.CA)
                else:
                    self.assertEqual(self.status(result, "/plain", "app.example.test"), "migrated")
                    self.assertEqual(proxies(result.config, "/secure", "app.example.test"), [])
                    self.assertEqual(self.status(result, None, "app.example.test"), "scope-default")
                    self.assertEqual(live_routes(result.config), [("/plain", ["app.example.test"])])
                    self.assertIn("frontend-https-disabled", codes(report, "error"))
                    self.assertIn("route-refused", codes(report, "error"))
                    self.assertEqual(plan.settings.client_ca_paths, [])
                    assert_listener_contract(self, plan, result, "http", http_port=80, https_port=0)

    def test_https_scopes_behind_a_redirect_keep_their_single_frontend(self):
        # The plaintext server only redirects (not emitted) and the default server serves both listeners, so no
        # plaintext-only scope remains: the HTTPS server and its one client CA are migrated as before.
        redirect = """
            server { listen 80; server_name app.example.test; return 301 https://$host$request_uri; }
        """
        result, report, plan = nginx(self.DEFAULT + redirect + self.SECURE, tls_only=True)
        assert_structurally_valid(self, result.config)
        self.assertEqual(self.status(result, "/secure", "app.example.test"), "migrated")
        self.assertNotEqual(self.status(result, "/"), "refused")
        self.assertNotIn("nginx-frontend-scope-conflict", codes(report))
        self.assertEqual(plan.settings.client_ca_paths, [self.CA])

    def test_ssl_reject_handshake_on_default_tls_server_refuses_all_https_routes(self):
        conf = """
        server { listen 443 ssl default_server; ssl_reject_handshake on; }
        server {
            listen 443 ssl; server_name app.example.test;
            ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key;
            location /api/ { proxy_pass http://app.internal:8080; }
        }
        """
        result, report, _ = nginx(conf)
        assert_structurally_valid(self, result.config)
        self.assertEqual(self.status(result, "/api", "app.example.test"), "refused")
        self.assertIn("nginx-ssl-reject-handshake", codes(report, "error"))

    def test_ssl_crl_and_ssl_ocsp_refuse_mtls_server(self):
        for directive in ("ssl_crl /etc/synthetic/crl.pem;", "ssl_ocsp on;"):
            with self.subTest(directive=directive):
                conf = f"""
                server {{
                    listen 443 ssl; server_name app.example.test;
                    ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key;
                    ssl_client_certificate /etc/synthetic/client-ca.pem; ssl_verify_client on; ssl_verify_depth 6;
                    {directive}
                    location /api/ {{ proxy_pass http://app.internal:8080; }}
                }}
                """
                result, report, _ = nginx(conf)
                assert_structurally_valid(self, result.config)
                self.assertEqual(self.status(result, "/api"), "refused")
                self.assertIn("nginx-client-ca", codes(report, "error"))

    def test_inline_or_variable_backend_tls_material_refuses_route(self):
        cases = (
            "proxy_ssl_trusted_certificate data:$ca;",
            "proxy_ssl_certificate /etc/c.pem;",
            "proxy_ssl_certificate $cert; proxy_ssl_certificate_key /etc/k.key;",
        )
        for tls_lines in cases:
            with self.subTest(tls=tls_lines):
                conf = f"""
                server {{
                    listen 80; server_name app.example.test;
                    location /api/ {{
                        proxy_ssl_verify on;
                        {tls_lines}
                        proxy_pass https://app.internal:8443;
                    }}
                }}
                """
                result, report, _ = nginx(conf)
                assert_structurally_valid(self, result.config)
                self.assertEqual(self.status(result, "/api"), "refused")
                self.assertIn("route-refused", codes(report, "error"))

    def test_named_ssl_reject_handshake_without_locations_refuses_default_tls_server(self):
        conf = """
        server {
            listen 443 ssl default_server;
            ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key;
            location / { proxy_pass http://app.internal:8080; }
        }
        server {
            listen 443 ssl; server_name blocked.example.test;
            ssl_reject_handshake on;
        }
        """
        result, report, _ = nginx(conf)
        assert_structurally_valid(self, result.config)
        self.assertEqual(live_routes(result.config), [])
        self.assertEqual(self.status(result, "/"), "refused")
        self.assertIn("nginx-ssl-reject-handshake", codes(report, "error"))

    def test_proxy_ssl_name_preserved_or_refused_when_dynamic(self):
        # Static proxy_ssl_name without proxy_ssl_server_name on is preserved on a 1-target upstream.
        static_conf = """
        server {
            listen 80; server_name app.example.test;
            location /api/ {
                proxy_ssl_verify on;
                proxy_ssl_name api.internal.test;
                proxy_pass https://10.0.0.5:8443;
            }
        }
        """
        result, _report, _ = nginx(static_conf)
        assert_structurally_valid(self, result.config)
        self.assertEqual(self.status(result, "/api"), "migrated")
        self.assertEqual(len(result.config["upstreams"]), 1)
        self.assertEqual(result.config["upstreams"][0]["backend_tls_sni"], "api.internal.test")
        # Dynamic proxy_ssl_name refuses the route (never silently replaced with dial target).
        dyn_conf = """
        server {
            listen 80; server_name app.example.test;
            location /api/ {
                proxy_ssl_verify on;
                proxy_ssl_name $host;
                proxy_pass https://10.0.0.5:8443;
            }
        }
        """
        dyn_res, dyn_rep, _ = nginx(dyn_conf)
        assert_structurally_valid(self, dyn_res.config)
        self.assertEqual(self.status(dyn_res, "/api"), "refused")
        self.assertIn("route-refused", codes(dyn_rep, "error"))

    def test_shared_tls_socket_handshake_rejection_and_separate_grpc_proxy_ssl(self):
        # listen 443 default_server without explicit `ssl` shares the TLS socket with `listen 443 ssl;`.
        shared_conf = """
        server {
            listen 443 default_server;
            ssl_reject_handshake on;
        }
        server {
            listen 443 ssl; server_name app.example.test;
            ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key;
            location /api/ { proxy_pass http://app.internal:8080; }
        }
        """
        res, rep, _ = nginx(shared_conf)
        assert_structurally_valid(self, res.config)
        self.assertEqual(live_routes(res.config), [])
        self.assertIn("nginx-ssl-reject-handshake", codes(rep, "error"))

        # proxy_ssl_name and grpc_ssl_name must not overwrite each other.
        sep_conf = """
        server {
            listen 80; server_name app.example.test;
            proxy_ssl_name secure.internal.test;
            grpc_ssl_name grpc.internal.test;
            location /http/ {
                proxy_ssl_verify on;
                proxy_pass https://10.0.0.5:8443;
            }
            location /grpc/ {
                grpc_ssl_verify on;
                grpc_pass grpcs://10.0.0.6:8443;
            }
        }
        """
        sep_res, _sep_rep, _ = nginx(sep_conf)
        assert_structurally_valid(self, sep_res.config)
        snis = {u["targets"][0]["host"]: u["backend_tls_sni"] for u in sep_res.config["upstreams"]}
        self.assertEqual(snis, {"10.0.0.5": "secure.internal.test", "10.0.0.6": "grpc.internal.test"})

        # UDP QUIC on 443 must not turn a separate plaintext TCP listen 443 into HTTPS.
        quic_conf = """
        server {
            listen 443 quic;
            ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key;
            server_name h3.example.test;
            location /h3/ { proxy_pass http://h3.internal:8080; }
        }
        server {
            listen 443;
            server_name plain.example.test;
            location /plain/ { proxy_pass http://plain.internal:8080; }
        }
        """
        q_res, _q_rep, q_plan = nginx(quic_conf)
        assert_structurally_valid(self, q_res.config)
        plain_routes = [r for r in q_plan.routes if r.path == "/plain"]
        self.assertEqual(len(plain_routes), 1)
        self.assertFalse(plain_routes[0].requires_tls)
        self.assertEqual(plain_routes[0].protocols, frozenset({"http"}))

        # IPv4 wildcard TLS listen 443 ssl must not turn a separate IPv6 wildcard plaintext listen [::]:443 into HTTPS.
        v4v6_conf = """
        server {
            listen 443 ssl;
            ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key;
            server_name tls.example.test;
            location /tls/ { proxy_pass http://tls.internal:8080; }
        }
        server {
            listen [::]:443;
            server_name v6plain.example.test;
            location /v6/ { proxy_pass http://v6.internal:8080; }
        }
        """
        v_res, v_rep, v_plan = nginx(v4v6_conf)
        assert_structurally_valid(self, v_res.config)
        v6_routes = [r for r in v_plan.routes if r.path == "/v6"]
        self.assertEqual(len(v6_routes), 1)
        self.assertFalse(v6_routes[0].requires_tls)
        self.assertEqual(v6_routes[0].protocols, frozenset({"http"}))
        # Because both HTTP and HTTPS elected port 443, the profile disables HTTPS so Ferrum never gets overlapping binds.
        self.assertEqual(v_res.frontend_protocols, "http")
        self.assertIn("frontend-port-conflict", codes(v_rep, "error"))

    def test_gzip_directives_map_to_compression_plugin_with_inheritance(self):
        conf = """
        http {
            gzip on;
            gzip_proxied any;
            gzip_http_version 1.0;
            gzip_comp_level 6;
            gzip_min_length 1k;
            gzip_types application/json text/plain;
            server {
                listen 80;
                server_name app.example.test;
                location /api/ {
                    proxy_pass http://api.internal:8080;
                }
                location /nogzip/ {
                    gzip off;
                    proxy_pass http://raw.internal:8080;
                }
                location /wild/ {
                    gzip_types *;
                    proxy_pass http://wild.internal:8080;
                }
                location /typewild/ {
                    gzip_types text/*;
                    proxy_pass http://typewild.internal:8080;
                }
                location /disabled-ua/ {
                    gzip_disable "msie6";
                    proxy_pass http://ua.internal:8080;
                }
            }
        }
        """
        result, report, _ = nginx(conf)
        assert_structurally_valid(self, result.config)
        api = one_proxy(self, result.config, "/api")
        comp = plugin(self, result.config, api, "compression")["config"]
        self.assertEqual(comp, {
            "algorithms": ["gzip"],
            "min_content_length": 1024,
            "content_types": ["text/html", "application/json", "text/plain"],
            "gzip_level": 6,
            "remove_accept_encoding": False,
            "weaken_strong_etag": True,
        })
        for path in ("/nogzip", "/wild", "/typewild", "/disabled-ua"):
            p = one_proxy(self, result.config, path)
            self.assertNotIn("compression", [pl["plugin_name"] for pl in plugins_of(result.config, p)], path)
        self.assertIn("nginx-gzip", codes(report, "warning"))

        # Default gzip_proxied (off) or default gzip_http_version (1.1) omits compression rather than widening.
        for extra in ("", "gzip_proxied any;"):
            default_conf = f"""
            server {{
                listen 80;
                server_name def.example.test;
                gzip on;
                {extra}
                location /html/ {{ proxy_pass http://html.internal:8080; }}
            }}
            """
            dp_res, dp_rep, _ = nginx(default_conf)
            dp_p = one_proxy(self, dp_res.config, "/html")
            self.assertNotIn("compression", [pl["plugin_name"] for pl in plugins_of(dp_res.config, dp_p)])
            self.assertIn("nginx-gzip", codes(dp_rep, "warning"))

        # Explicit gzip_proxied any + gzip_http_version 1.0 without gzip_types compresses ONLY text/html
        # and emits NGINX's explicit defaults (min_content_length: 20, gzip_level: 1).
        html_only_conf = """
        server {
            listen 80;
            server_name def.example.test;
            gzip on;
            gzip_proxied any;
            gzip_http_version 1.0;
            location /html/ { proxy_pass http://html.internal:8080; }
        }
        """
        def_res, def_rep, _ = nginx(html_only_conf)
        html_p = one_proxy(self, def_res.config, "/html")
        self.assertEqual(plugin(self, def_res.config, html_p, "compression")["config"], {
            "algorithms": ["gzip"], "min_content_length": 20, "content_types": ["text/html"],
            "gzip_level": 1, "remove_accept_encoding": False, "weaken_strong_etag": True,
        })
        self.assertIn("nginx-gzip", codes(def_rep, "warning"))

        # gzip_min_length exceeding u64::MAX, Python's int digit limit, or missing arguments omits compression cleanly.
        for min_directive in ("gzip_min_length 18446744073709551616;", f"gzip_min_length {'9' * 4400};",
                              "gzip_min_length;"):
            huge_min_conf = f"""
            server {{
                listen 80;
                server_name def.example.test;
                gzip on;
                gzip_proxied any;
                gzip_http_version 1.0;
                {min_directive}
                location /html/ {{ proxy_pass http://html.internal:8080; }}
            }}
            """
            hm_res, hm_rep, _ = nginx(huge_min_conf)
            # Only the WebSocket block that every location without an Upgrade header gets.
            self.assertEqual([p["plugin_name"] for p in plugins_of(hm_res.config,
                                                                   one_proxy(self, hm_res.config, "/html"))],
                             ["request_termination"])
            self.assertIn("nginx-gzip", codes(hm_rep, "warning"))

        # Malformed or huge proxy_read_timeout values do not backtrack catastrophically or crash int() (and warn).
        for bad_to in ("1" * 37 + "x", "9" * 4400 + "s"):
            bad_to_conf = f"""
            server {{
                listen 80;
                server_name to.example.test;
                proxy_read_timeout {bad_to};
                location /api/ {{ proxy_pass http://api.internal:8080; }}
            }}
            """
            bt_res, bt_rep, _ = nginx(bad_to_conf)
            self.assertEqual(one_proxy(self, bt_res.config, "/api")["labels"][
                "ferrum-migration/status"], "migrated")
            self.assertIn("nginx-timeout", codes(bt_rep, "warning"))
        # Valid spaced compound NGINX timeout ("1m 500ms") is parsed accurately.
        spaced_to_res, _spaced_rep, _ = nginx("""
            server {
                listen 80;
                server_name to.example.test;
                proxy_read_timeout "1m 500ms";
                location /api/ { proxy_pass http://api.internal:8080; }
            }
        """)
        self.assertEqual(one_proxy(self, spaced_to_res.config, "/api")["backend_read_timeout_ms"],
                         60_500)

        # Static HTTPS redirect location on a mixed plaintext server stays a live 301 termination (not refused);
        # 1-arg `return https://$host$request_uri;` folds cleanly alongside a live HTTPS server.
        mixed_static_res, _ms_rep, _ = nginx("""
            server {
                listen 80;
                server_name a.example.test;
                location / { proxy_pass http://app.internal:8080; }
                location = /login { return 301 https://auth.example.test/login; }
            }
        """)
        login_p = one_proxy(self, mixed_static_res.config, "=/login")
        self.assertEqual(login_p["labels"]["ferrum-migration/status"], "terminated")
        self.assertEqual(plugin(self, mixed_static_res.config, login_p, "request_termination")["config"]["status_code"],
                         301)
        one_arg_res, one_arg_rep, _ = nginx("""
            server {
                listen 80;
                server_name a.example.test;
                return https://$host$request_uri;
            }
            server {
                listen 443 ssl;
                server_name a.example.test;
                ssl_certificate /etc/certs/tls.crt;
                ssl_certificate_key /etc/certs/tls.key;
                location /api/ { proxy_pass http://app.internal:8080; }
            }
        """)
        self.assertTrue(one_arg_res.tls_only)
        self.assertIn("nginx-https-redirect", codes(one_arg_rep, "info"))
        # Plaintext server returning a static fixed HTTPS destination (not a $request_uri scheme upgrade) stays a
        # static 301 host-only termination route even alongside a default server; fail_timeout > 86400s clamps
        # regardless of flag order (max_fails before or after fail_timeout).
        for flags in ("max_fails=2 fail_timeout=2d", "fail_timeout=2d max_fails=2"):
            fixed_dest_res, fixed_dest_rep, _ = nginx(f"""
                upstream slow {{
                    server 10.0.0.1:8080 {flags};
                }}
                server {{
                    listen 80;
                    server_name legacy.example.test;
                    return 301 https://auth.example.test/login;
                }}
                server {{
                    listen 80 default_server;
                    location /api/ {{ proxy_pass http://slow; }}
                }}
            """)
            legacy_p = one_proxy(self, fixed_dest_res.config, None, "legacy.example.test")
            self.assertEqual(legacy_p["labels"]["ferrum-migration/status"], "terminated")
            self.assertEqual(proxies(fixed_dest_res.config, "~/.*", "legacy.example.test"), [])
            self.assertEqual(plugin(self, fixed_dest_res.config, legacy_p, "request_termination")["config"]["headers"][
                "location"], "https://auth.example.test/login")
            passive = fixed_dest_res.config["upstreams"][0]["health_checks"]["passive"]
            self.assertEqual(passive["unhealthy_window_seconds"], 86_400)
            self.assertEqual(passive["healthy_after_seconds"], 86_400)
            self.assertTrue(any(c.code == "nginx-passive-health" and "86400" in c.message
                                for c in fixed_dest_rep.caveats))

        # Redirect-only plaintext server alongside a wildcard/default plaintext server stays as a refused host-only
        # placeholder without any shadowing ~/.* 404 closure, so the default server's '/' stays live for other hosts.
        mixed_redir_conf = """
        server {
            listen 80;
            server_name secure.example.test;
            return 301 https://$host$request_uri;
        }
        server {
            listen 80 default_server;
            location / { proxy_pass http://public.internal:8080; }
        }
        """
        mr_res, _mr_rep, _ = nginx(mixed_redir_conf)
        self.assertEqual(one_proxy(self, mr_res.config, None, "secure.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertEqual(proxies(mr_res.config, "~/.*", "secure.example.test"), [])
        catchall = [p for p in proxies(mr_res.config, "/") if "hosts" not in p]
        self.assertEqual(len(catchall), 1)
        self.assertEqual(catchall[0]["labels"]["ferrum-migration/status"], "migrated")
        # Mixed upstream passive health thresholds (1000 vs 1001) are compared BEFORE clamping and omitted with warning.
        mixed_hc_res, mixed_hc_rep, _ = nginx("""
            upstream mixed {
                server 10.0.0.1:8080 max_fails=1000 fail_timeout=10s;
                server 10.0.0.2:8080 max_fails=1001 fail_timeout=10s;
            }
            server {
                listen 80;
                location /api/ { proxy_pass http://mixed; }
            }
        """)
        self.assertNotIn("health_checks", mixed_hc_res.config["upstreams"][0])
        self.assertIn("nginx-passive-health", codes(mixed_hc_rep, "warning"))
        # Refused named HTTP server alongside a separate empty HTTP default and live catch-all HTTPS '/' in TLS-only
        # mode omits both the colliding '/' placeholder, the shadowing '/extra' placeholder, and the HTTP-only scope
        # closure so Ferrum validates cleanly and HTTPS forwards plain.example.test to the live HTTPS default.
        http_named_https_default = """
        server { listen 80 default_server; }
        server {
            listen 80;
            server_name plain.example.test;
            location / { proxy_pass http://plain.internal:8080; }
            location /extra/ { proxy_pass http://plain.internal:8080; }
        }
        server {
            listen 443 ssl default_server;
            ssl_certificate /etc/synthetic/server.crt;
            ssl_certificate_key /etc/synthetic/server.key;
            location / { proxy_pass http://tls.internal:8080; }
        }
        """
        hn_res, hn_rep, _ = nginx(http_named_https_default, tls_only=True)
        assert_structurally_valid(self, hn_res.config)
        self.assertIn("frontend-protocol-scope", codes(hn_rep, "error"))
        self.assertNotIn("nginx-default-server-conflict", codes(hn_rep))
        self.assertEqual(len(hn_res.config["proxies"]), 1)
        root_proxy = hn_res.config["proxies"][0]
        self.assertEqual(root_proxy.get("listen_path"), "/")
        self.assertNotIn("hosts", root_proxy)
        self.assertEqual(root_proxy["labels"]["ferrum-migration/status"], "migrated")
        # A dual-listener server that redirects HTTP via `if ($scheme = http)` owns its hostname on HTTP: in
        # HTTP-only mode its HostScope stays active so HTTP requests for that host fail closed (404) instead of
        # reaching the plaintext default backend.
        redirect_owner_conf = """
        server {
            listen 80 default_server;
            location / { proxy_pass http://public.internal:8080; }
        }
        server {
            listen 80;
            listen 443 ssl;
            server_name secure.example.test;
            ssl_certificate /etc/synthetic/server.crt;
            ssl_certificate_key /etc/synthetic/server.key;
            if ($scheme = http) { return 301 https://$host$request_uri; }
            location = /secure { proxy_pass http://secure.internal:8080; }
        }
        """
        ro_res, _ro_rep, _ = nginx(redirect_owner_conf)
        assert_structurally_valid(self, ro_res.config)
        self.assertEqual(ro_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, ro_res.config, None, "secure.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")
        # Same even when the dual-listener redirect server has no location blocks at all.
        ro_noloc_res, _ro_noloc_rep, _ = nginx(
            redirect_owner_conf.replace("location = /secure { proxy_pass http://secure.internal:8080; }", "")
        )
        assert_structurally_valid(self, ro_noloc_res.config)
        self.assertEqual(ro_noloc_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, ro_noloc_res.config, None, "secure.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")
        # An HTTP-only location-less server alongside a dual-listener default disables HTTPS in default mode
        # (frontend-https-disabled) and omits its HTTP-only closure in --tls-only mode so live HTTPS is not blocked.
        http_noloc_dual_conf = """
        server {
            listen 80 default_server;
            listen 443 ssl default_server;
            ssl_certificate /etc/synthetic/server.crt;
            ssl_certificate_key /etc/synthetic/server.key;
            location / { proxy_pass http://dual.internal:8080; }
        }
        server {
            listen 80;
            server_name plainonly.example.test;
        }
        """
        hn_def, hn_def_rep, _ = nginx(http_noloc_dual_conf)
        assert_structurally_valid(self, hn_def.config)
        self.assertEqual(hn_def.frontend_protocols, "http")
        self.assertIn("frontend-https-disabled", codes(hn_def_rep, "error"))
        self.assertEqual(one_proxy(self, hn_def.config, None, "plainonly.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")
        hn_tls, _hn_tls_rep, _ = nginx(http_noloc_dual_conf, tls_only=True)
        assert_structurally_valid(self, hn_tls.config)
        self.assertEqual(hn_tls.frontend_protocols, "https")
        self.assertEqual(proxies(hn_tls.config, None, "plainonly.example.test"), [])
        self.assertEqual(one_proxy(self, hn_tls.config, "/")["labels"]["ferrum-migration/status"], "migrated")
        # Symmetric location-less servers (same hostname on both HTTP and HTTPS) keep both listeners open.
        sym_noloc_conf = http_noloc_dual_conf + """
        server {
            listen 443 ssl;
            server_name plainonly.example.test;
            ssl_certificate /etc/synthetic/server.crt;
            ssl_certificate_key /etc/synthetic/server.key;
        }
        """
        sym_res, sym_rep, _ = nginx(sym_noloc_conf)
        assert_structurally_valid(self, sym_res.config)
        self.assertEqual(sym_res.frontend_protocols, "both")
        self.assertNotIn("frontend-https-disabled", codes(sym_rep))
        self.assertEqual(one_proxy(self, sym_res.config, None, "plainonly.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")

    def test_merge_slashes_off_warns_and_ssl_conf_command_refuses_https(self):
        res_tls, rep_tls, _ = nginx("""
            http {
                merge_slashes off;
                server {
                    listen 443 ssl;
                    server_name a.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
                    location /api/ { proxy_pass http://a.internal:8080; }
                }
            }
        """)
        proxy = one_proxy(self, res_tls.config, "/api")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(plugin(self, res_tls.config, proxy, "request_termination")["config"]["status_code"], 503)
        self.assertIn("nginx-merge-slashes", codes(rep_tls, "warning"))
        self.assertIn("with HTTP 400 or, for a gRPC request, INVALID_ARGUMENT",
                      " ".join(c.message for c in rep_tls.caveats if c.code == "nginx-merge-slashes"))
        self.assertIn("nginx-ssl-conf-command", codes(rep_tls, "error"))
        self.assertIn("route-refused", codes(rep_tls, "error"))

        # Plaintext server with merge_slashes off still migrates with warning; merge_slashes on does not warn.
        res_plain, rep_plain, _ = nginx("""
            http {
                merge_slashes off;
                server {
                    listen 80;
                    server_name a.example.test;
                    location /api/ { proxy_pass http://a.internal:8080; }
                }
            }
        """)
        self.assertEqual(one_proxy(self, res_plain.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn("nginx-merge-slashes", codes(rep_plain, "warning"))
        self.assertFalse(rep_plain.has_errors)

        res_on, rep_on, _ = nginx("""
            http {
                merge_slashes on;
                server {
                    listen 80;
                    server_name a.example.test;
                    location /api/ { proxy_pass http://a.internal:8080; }
                }
            }
        """)
        self.assertEqual(one_proxy(self, res_on.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("nginx-merge-slashes", codes(rep_on))
        self.assertNotIn("nginx-ssl-conf-command", codes(rep_on))

    def test_inherited_http_ssl_on_classifies_server_as_tls_and_enforces_ssl_conf_command(self):
        # Single server inheriting `ssl on;` from http {} must be classified as TLS and refused on ssl_conf_command.
        single_res, single_rep, _ = nginx("""
            http {
                ssl on;
                ssl_conf_command MinProtocol TLSv1.3;
                server {
                    listen 443;
                    server_name tls.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /secure/ { proxy_pass http://s.internal:8080; }
                }
            }
        """)
        self.assertEqual(one_proxy(self, single_res.config, "/secure")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertIn("nginx-ssl-conf-command", codes(single_rep, "error"))

        # With explicit default servers, a server inheriting `ssl on` is refused while one setting `ssl off` stays
        # plaintext and migrated.
        res, rep, _ = nginx("""
            http {
                ssl on;
                ssl_conf_command MinProtocol TLSv1.3;
                server {
                    listen 80 default_server;
                    ssl off;
                    return 444;
                }
                server {
                    listen 443 default_server;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    return 444;
                }
                server {
                    listen 443;
                    server_name tls.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /secure/ { proxy_pass http://s.internal:8080; }
                }
                server {
                    listen 80;
                    ssl off;
                    server_name plain.example.test;
                    location /plain/ { proxy_pass http://p.internal:8080; }
                }
            }
        """)
        self.assertEqual(one_proxy(self, res.config, "/secure", "tls.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, res.config, "/plain", "plain.example.test")["labels"][
            "ferrum-migration/status"], "migrated")
        self.assertEqual(res.frontend_protocols, "http")
        self.assertIn("nginx-ssl-conf-command", codes(rep, "error"))

    def test_mixed_listener_ssl_conf_command_keeps_http_and_drops_https(self):
        conf = """
            http {
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name mixed.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
                    location /api/ { proxy_pass http://a.internal:8080; }
                }
            }
        """
        # Default mode: HTTPS is dropped (not served with weakened TLS), HTTP remains migrated, error reported.
        res_http, rep_http, _ = nginx(conf)
        self.assertEqual(one_proxy(self, res_http.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(res_http.frontend_protocols, "http")
        self.assertIn("nginx-ssl-conf-command", codes(rep_http, "error"))
        # --tls-only mode: route must NOT be served over HTTPS (refused fail-closed as 503 placeholder).
        res_tls, rep_tls, _ = nginx(conf, tls_only=True)
        self.assertEqual(one_proxy(self, res_tls.config, "/api")["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("nginx-ssl-conf-command", codes(rep_tls, "error"))
        self.assertIn("frontend-protocol-scope", codes(rep_tls, "error"))

    def test_default_server_ssl_conf_command_refuses_shared_socket_sibling(self):
        res, rep, _ = nginx("""
            http {
                server {
                    listen 443 ssl default_server;
                    server_name default.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /def/ { proxy_pass http://d.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name sibling.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /sib/ { proxy_pass http://s.internal:8080; }
                }
            }
        """)
        self.assertEqual(one_proxy(self, res.config, "/sib", "sibling.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertIn("nginx-ssl-conf-command", codes(rep, "error"))

    def test_mixed_server_dropped_https_keeps_https_scope_and_http_default_ownership(self):
        # 1. Under --tls-only, a mixed server with ssl_conf_command must keep its HTTPS host scope & placeholder
        #    so app.example.test never falls through to a live *.example.test wildcard server.
        wildcard_conf = """
            http {
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name app.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /api/ { proxy_pass http://app.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name *.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location / { proxy_pass http://wild.internal:8080; }
                }
            }
        """
        w_res, w_rep, _ = nginx(wildcard_conf, tls_only=True)
        self.assertEqual(one_proxy(self, w_res.config, "/api", "app.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        closures = [p for p in proxies(w_res.config, host="app.example.test") if "listen_path" not in p]
        self.assertEqual(len(closures), 1)
        self.assertIn("nginx-ssl-conf-command", codes(w_rep, "error"))
        # Synthetic HTTPS placeholder copy must not inflate source_routes or refused_routes while still counting
        # as an emitted fail-closed placeholder (2 source locations total, both refused under tls_only).
        self.assertEqual(w_res.stats["source_routes"], 2)
        self.assertEqual(w_res.stats["refused_routes"], 2)
        self.assertEqual(w_res.stats["fail_closed_placeholders"], 2)

        # 2. A mixed server with BOTH an exact name AND a regex in server_name that drops HTTPS must preserve the
        #    exact HTTPS host scope AND poison overlapping HTTPS siblings for the unrepresentable regex under --tls-only.
        regex_mixed_conf = """
            http {
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name app.example.test ~^api-[0-9]+\\.example\\.test$;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /api/ { proxy_pass http://app.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name *.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location / { proxy_pass http://wild.internal:8080; }
                    location /outside/ { proxy_pass http://outside.internal:8080; }
                }
            }
        """
        rx_res, rx_rep, _ = nginx(regex_mixed_conf, tls_only=True)
        self.assertEqual(one_proxy(self, rx_res.config, "/api", "app.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, rx_res.config, "/", "*.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, rx_res.config, "/outside", "*.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertIn("nginx-ssl-conf-command", codes(rx_rep, "error"))

        # Even a location-less mixed server with a regex server_name poisons sibling HTTPS routes across all paths.
        rx_noloc_conf = """
            http {
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name ~^api-[0-9]+\\.example\\.test$;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                }
                server {
                    listen 443 ssl default_server;
                    server_name other.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /outside/ { proxy_pass http://outside.internal:8080; }
                }
            }
        """
        rx_noloc_res, _rx_noloc_rep, _ = nginx(rx_noloc_conf, tls_only=True)
        self.assertEqual(one_proxy(self, rx_noloc_res.config, "/outside")["labels"][
            "ferrum-migration/status"], "refused")

        # An HTTPS-only server with ssl_conf_command + regex server_name must likewise poison sibling HTTPS routes
        # across all paths (both when it has only /api/ and when it has no locations).
        for label, loc_block in (("narrow-location", "location /api/ { proxy_pass http://api.internal:8080; }"),
                                 ("no-locations", "")):
            with self.subTest(https_only_regex=label):
                https_rx_conf = f"""
                    http {{
                        server {{
                            listen 443 ssl;
                            server_name app.example.test ~^api-[0-9]+\\.example\\.test$;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            ssl_conf_command MinProtocol TLSv1.3;
                            {loc_block}
                        }}
                        server {{
                            listen 443 ssl default_server;
                            server_name other.example.test;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            location /outside/ {{ proxy_pass http://outside.internal:8080; }}
                        }}
                    }}
                """
                h_res, h_rep, _ = nginx(https_rx_conf, tls_only=True)
                self.assertEqual(one_proxy(self, h_res.config, "/outside")["labels"][
                    "ferrum-migration/status"], "refused")
                self.assertIn("nginx-ssl-conf-command", codes(h_rep, "error"))

    def test_bind_conflict_and_http_only_regex_refuse_sibling_fallbacks_and_scale_linearly(self):
        from unittest import mock
        from ferrum_migration import ferrum, matching
        from ferrum_migration.model import RouteSpec

        # 1. Address-specific server on main HTTPS port (127.0.0.1:443) must poison wildcard-bound sibling /outside/.
        bind_conf = """
            http {
                server {
                    listen 127.0.0.1:443 ssl;
                    server_name ~^api-[0-9]+\\.example\\.test$;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /api/ { proxy_pass http://api.internal:8080; }
                }
                server {
                    listen 443 ssl default_server;
                    server_name other.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /outside/ { proxy_pass http://outside.internal:8080; }
                }
            }
        """
        b_res, b_rep, _ = nginx(bind_conf, tls_only=True)
        self.assertEqual(one_proxy(self, b_res.config, "/outside")["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("nginx-bind-address", codes(b_rep, "error"))

        # Exact-host address-specific server overlapping a non-default wildcard sibling must refuse that wildcard too.
        bind_wild_conf = """
            http {
                server {
                    listen 127.0.0.1:443 ssl;
                    server_name secret.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /secret/ { proxy_pass http://secret.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name *.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /outside/ { proxy_pass http://outside.internal:8080; }
                }
                server {
                    listen 443 ssl default_server;
                    server_name fallback.other.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location / { proxy_pass http://def.internal:8080; }
                }
            }
        """
        bw_res, _bw_rep, _ = nginx(bind_wild_conf, tls_only=True)
        self.assertEqual(one_proxy(self, bw_res.config, "/outside", "*.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertEqual(proxies(bw_res.config, host="secret.example.test"), [])

        # 2. Mixed HTTP+HTTPS regex server whose HTTPS side is dropped for ssl_conf_command (leaving HTTP-only output)
        #    must still refuse an HTTP fallback /outside/ outside its narrow /api/ location.
        http_only_rx_conf = """
            http {
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name ~^api-[0-9]+\\.example\\.test$;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /api/ { proxy_pass http://api.internal:8080; }
                }
                server {
                    listen 80 default_server;
                    server_name other.example.test;
                    location /outside/ { proxy_pass http://outside.internal:8080; }
                }
            }
        """
        h_res, _h_rep, _ = nginx(http_only_rx_conf)
        self.assertEqual(h_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, h_res.config, "/outside")["labels"]["ferrum-migration/status"], "refused")

        # 3. Scaling: 64 locationless regex servers + 1 fallback must stay bounded (not O(N^2) overlap checks).
        counts = []
        for n in (16, 32, 64):
            blocks = [
                f"""server {{
                    listen 443 ssl;
                    server_name ~^svc-{i}\\.example\\.test$;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                }}"""
                for i in range(n)
            ]
            blocks.append("""server {
                listen 443 ssl default_server;
                server_name fallback.example.test;
                ssl_certificate /etc/synthetic/server.crt;
                ssl_certificate_key /etc/synthetic/server.key;
                location /outside/ { proxy_pass http://outside.internal:8080; }
            }""")
            conf = "http {\n" + "\n".join(blocks) + "\n}\n"
            calls = 0
            real_overlaps = matching.route_overlaps

            def counting_overlaps(a, b):
                nonlocal calls
                calls += 1
                return real_overlaps(a, b)

            with mock.patch.object(matching, "route_overlaps", side_effect=counting_overlaps):
                s_res, _s_rep, _ = nginx(conf, tls_only=True)
            self.assertEqual(one_proxy(self, s_res.config, "/outside")["labels"]["ferrum-migration/status"], "refused")
            counts.append(calls)
        self.assertLessEqual(counts[-1], 10, f"expected bounded overlap checks, got {counts}")

        # Direct _poison() scaling: 64 equivalent unrepresentable markers -> 1 overlap check & 1 refusal reason.
        fallback = RouteSpec(ref="fallback", name="fallback", hosts=[], kind="prefix", path="/outside",
                             protocols=frozenset({"https"}))
        markers = [
            RouteSpec(ref=f"m-{i}", name=f"m-{i}", hosts=None, kind="prefix", path="/",
                      protocols=frozenset({"https"}), extra_conditions=True, refusals=["unrepresentable"])
            for i in range(64)
        ]
        direct_calls = 0
        real_overlaps = matching.route_overlaps

        def count_direct(a, b):
            nonlocal direct_calls
            direct_calls += 1
            return real_overlaps(a, b)

        with mock.patch.object(matching, "route_overlaps", side_effect=count_direct):
            ferrum._poison(markers + [fallback], mode="https")
        self.assertEqual(direct_calls, 1)
        self.assertEqual(len(fallback.refusals), 1)

    def test_exact_alias_with_regex_bind_default_unix_socket_scaling_and_marker_stats(self):
        from unittest import mock
        from ferrum_migration import matching

        # 1. Exact alias alongside a regex server_name must block a live *.example.test sibling on /outside/.
        alias_rx_conf = """
            http {
                server {
                    listen 80;
                    server_name private.example.test ~^api-[0-9]+\\.example\\.test$;
                    location /api/ { proxy_pass http://priv.internal:8080; }
                }
                server {
                    listen 80;
                    server_name *.example.test;
                    location /outside/ { proxy_pass http://wild.internal:8080; }
                }
                server {
                    listen 80 default_server;
                    server_name fallback.other.test;
                    location / { proxy_pass http://def.internal:8080; }
                }
            }
        """
        a_res, _a_rep, _ = nginx(alias_rx_conf)
        self.assertEqual(one_proxy(self, a_res.config, "/outside", "*.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # 2. A skipped 127.0.0.1:80 default server (returning 404) must also refuse a named wildcard-bound sibling
        #    on port 80, because NGINX selects destination address before Host header.
        bind_named_conf = """
            http {
                server {
                    listen 127.0.0.1:80 default_server;
                    server_name _;
                    return 404;
                }
                server {
                    listen 80;
                    server_name public.example.test;
                    location / { proxy_pass http://pub.internal:8080; }
                }
                server {
                    listen 80 default_server;
                    server_name other.example.test;
                    location /other/ { proxy_pass http://other.internal:8080; }
                }
            }
        """
        bn_res, bn_rep, _ = nginx(bind_named_conf)
        self.assertEqual(one_proxy(self, bn_res.config, "/", "public.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertIn("nginx-bind-address", codes(bn_rep, "error"))

        # 3. Server with a Unix socket AND a valid TCP listen 80 must retain its TCP ownership before skipping.
        unix_tcp_conf = """
            http {
                server {
                    listen unix:/run/app.sock;
                    listen 80;
                    server_name private.example.test;
                    location /secret/ { proxy_pass http://sec.internal:8080; }
                }
                server {
                    listen 80;
                    server_name *.example.test;
                    location /outside/ { proxy_pass http://wild.internal:8080; }
                }
                server {
                    listen 80 default_server;
                    server_name def.other.test;
                    location / { proxy_pass http://def.internal:8080; }
                }
            }
        """
        u_res, u_rep, _ = nginx(unix_tcp_conf)
        self.assertIn("nginx-listen-invalid", codes(u_rep, "error"))
        self.assertEqual(one_proxy(self, u_res.config, "/outside", "*.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # 4. Synthetic ownership markers must NOT inflate source_routes or refused_routes for a locationless server.
        noloc_rx_conf = """
            http {
                server {
                    listen 443 ssl;
                    server_name ~^only-[0-9]+\\.example\\.test$;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                }
            }
        """
        nl_res, _nl_rep, _ = nginx(noloc_rx_conf, tls_only=True)
        self.assertEqual(nl_res.stats["source_routes"], 0)
        self.assertEqual(nl_res.stats["refused_routes"], 0)

        # 5. Scaling with populated locations AND many named exact/wildcard + catch-all sibling routes across
        #    increasing sizes (16, 32, 64): measure BOTH route_overlaps AND ownership lookup work (_parent_suffixes
        #    and hosts_overlap) to prove linear scaling, plus independent length/dot boundary unit tests.
        from ferrum_migration.model import HostOwnershipIndex, MAX_INDEXED_HOST_DOTS, MAX_INDEXED_HOST_LEN

        # Independent boundary tests for HostOwnershipIndex length (255) and dot-count (127) caps.
        idx_ok_len = HostOwnershipIndex()
        idx_ok_len.add("ok", ["a" * MAX_INDEXED_HOST_LEN])
        self.assertFalse(idx_ok_len.has_unindexable)
        idx_over_len = HostOwnershipIndex()
        idx_over_len.add("over", ["a" * (MAX_INDEXED_HOST_LEN + 1)])
        self.assertTrue(idx_over_len.has_unindexable)
        self.assertTrue(idx_over_len.overlaps(["any.example.test"]))

        # Dot-count boundary isolated strictly below the 255-char length limit (128 <= 255 and 129 <= 255).
        ok_dots_host = "." * MAX_INDEXED_HOST_DOTS + "x"
        over_dots_host = "." * (MAX_INDEXED_HOST_DOTS + 1) + "x"
        self.assertLessEqual(len(over_dots_host), MAX_INDEXED_HOST_LEN)
        idx_ok_dots = HostOwnershipIndex()
        idx_ok_dots.add("ok", [ok_dots_host])
        self.assertFalse(idx_ok_dots.has_unindexable)
        idx_over_dots = HostOwnershipIndex()
        idx_over_dots.add("over", [over_dots_host])
        self.assertTrue(idx_over_dots.has_unindexable)
        self.assertTrue(idx_over_dots.overlaps(["any.example.test"]))

        overlap_counts = []
        suffix_counts = []
        for n in (16, 32, 64):
            rx_servers = [
                f"""server {{
                    listen 443 ssl;
                    server_name priv-{i}.example.test ~^svc-{i}\\.example\\.test$;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /loc-{i}/ {{ proxy_pass http://svc{i}.internal:8080; }}
                }}"""
                for i in range(n)
            ]
            for i in range(n):
                host = f"*.sub-{i}.other.test" if i % 2 else f"named-{i}.other.test"
                rx_servers.append(f"""server {{
                    listen 443 ssl;
                    server_name {host};
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /named-{i}/ {{ proxy_pass http://named{i}.internal:8080; }}
                }}""")
            fb_locs = "\n".join(f"location /fb-{i}/ {{ proxy_pass http://fb{i}.internal:8080; }}" for i in range(n))
            rx_servers.append(f"""server {{
                listen 443 ssl default_server;
                server_name fallback.other.test;
                ssl_certificate /etc/synthetic/server.crt;
                ssl_certificate_key /etc/synthetic/server.key;
                {fb_locs}
            }}""")
            overlap_calls = 0
            suffix_calls = 0
            real_overlaps = matching.route_overlaps
            real_parent_suffixes = HostOwnershipIndex._parent_suffixes

            def count_overlaps(a, b):
                nonlocal overlap_calls
                overlap_calls += 1
                return real_overlaps(a, b)

            def count_suffixes(name):
                nonlocal suffix_calls
                suffix_calls += 1
                return real_parent_suffixes(name)

            with mock.patch.object(matching, "route_overlaps", side_effect=count_overlaps), \
                 mock.patch.object(HostOwnershipIndex, "_parent_suffixes", staticmethod(count_suffixes)):
                pop_res, _pop_rep, _ = nginx("http {\n" + "\n".join(rx_servers) + "\n}\n", tls_only=True)
            self.assertEqual(one_proxy(self, pop_res.config, "/fb-0")["labels"]["ferrum-migration/status"], "refused")
            self.assertEqual(one_proxy(self, pop_res.config, "/named-0", "named-0.other.test")["labels"][
                "ferrum-migration/status"], "migrated")
            overlap_counts.append(overlap_calls)
            suffix_counts.append(suffix_calls)
        # 4x input growth (16 -> 64) must stay linear (<= 5x), never quadratic (~16x).
        self.assertLessEqual(overlap_counts[-1], overlap_counts[0] * 5, f"nonlinear overlaps: {overlap_counts}")
        self.assertLessEqual(suffix_counts[-1], suffix_counts[0] * 5, f"nonlinear ownership lookups: {suffix_counts}")

        # 6. Distinct all-path groups with the same protocol (source path_ok=False PCRE lookahead + synthetic '/')
        #    must NOT mutually subsume each other and leave the default '/' fallback live.
        pcre_rx_conf = """
            http {
                server {
                    listen 80;
                    server_name ~^api-[0-9]+\\.example\\.test$;
                    location ~ ^/(?!admin) { proxy_pass http://api.internal:8080; }
                }
                server {
                    listen 80 default_server;
                    server_name fallback.other.test;
                    location / { proxy_pass http://def.internal:8080; }
                }
            }
        """
        pcre_res, _pcre_rep, _ = nginx(pcre_rx_conf)
        self.assertEqual(one_proxy(self, pcre_res.config, "/")["labels"]["ferrum-migration/status"], "refused")

        # 7. HTTPS-only regex server with exact alias (with a SEPARATE clean TLS default server so *.example.test
        #    is otherwise eligible for HTTPS) must refuse *.example.test ONLY when HTTPS is open, NOT when closed.
        from ferrum_migration import ferrum
        closed_https_conf = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name tlsdef.other.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /tlsdef/ { proxy_pass http://tlsdef.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name private.example.test ~^api-[0-9]+\\.example\\.test$;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /api/ { proxy_pass http://priv.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name *.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /outside/ { proxy_pass http://wild.internal:8080; }
                }
                server {
                    listen 80 default_server;
                    server_name plain.other.test;
                    location /plain/ { proxy_pass http://plain.internal:8080; }
                }
            }
        """
        # Confirm *.example.test is genuinely eligible for HTTPS when ownership refusals are bypassed.
        with mock.patch.object(ferrum, "_apply_protocol_ownership_refusals"):
            bypass_res, _bp_rep, _ = nginx(closed_https_conf, tls_only=True)
        self.assertEqual(one_proxy(self, bypass_res.config, "/outside", "*.example.test")["labels"][
            "ferrum-migration/status"], "migrated")

        http_only_res, _ho_rep, _ = nginx(closed_https_conf)
        self.assertEqual(http_only_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, http_only_res.config, "/outside", "*.example.test")["labels"][
            "ferrum-migration/status"], "migrated")
        https_open_res, https_open_rep, _ = nginx(closed_https_conf, tls_only=True)
        self.assertEqual(https_open_res.frontend_protocols, "https")
        self.assertEqual(one_proxy(self, https_open_res.config, "/outside", "*.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertTrue(any("virtual-server ownership cannot be preserved" in c.message for c in https_open_rep.caveats))

        # Equivalent open/closed pair for collapsed_protocols (127.0.0.1:443 collapses HTTPS only, never HTTP-only output).
        collapsed_https_conf = """
            http {
                server {
                    listen 127.0.0.1:443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    return 404;
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name dual.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /dual/ { proxy_pass http://dual.internal:8080; }
                }
                server {
                    listen 80 default_server;
                    server_name plain.other.test;
                    location /plain/ { proxy_pass http://plain.internal:8080; }
                }
            }
        """
        col_http_res, _ch_rep, _ = nginx(collapsed_https_conf)
        self.assertEqual(col_http_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, col_http_res.config, "/dual", "dual.example.test")["labels"][
            "ferrum-migration/status"], "migrated")
        col_https_res, col_https_rep, _ = nginx(collapsed_https_conf, tls_only=True)
        self.assertEqual(col_https_res.frontend_protocols, "https")
        self.assertEqual(one_proxy(self, col_https_res.config, "/dual", "dual.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertTrue(any("address-specific listener" in c.message for c in col_https_rep.caveats))

        # 8. Specific bind on an EXTRA port (127.0.0.1:8080) alongside wildcard listen 80 must NOT collapse port 80
        #    for unrelated named routes; only the skipped server's own hosts/default ownership is retained.
        extra_bind_conf = """
            http {
                server {
                    listen 80 default_server;
                    server_name def.other.test;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
                server {
                    listen 80;
                    listen 127.0.0.1:8080;
                    server_name skipped.example.test;
                    location /skip/ { proxy_pass http://skip.internal:8080; }
                }
                server {
                    listen 80;
                    server_name unrelated.other.test;
                    location /ok/ { proxy_pass http://ok.internal:8080; }
                }
                server {
                    listen 80;
                    server_name *.example.test;
                    location /wild/ { proxy_pass http://wild.internal:8080; }
                }
            }
        """
        eb_res, eb_rep, _ = nginx(extra_bind_conf)
        self.assertIn("nginx-bind-address", codes(eb_rep, "error"))
        self.assertEqual(one_proxy(self, eb_res.config, "/ok", "unrelated.other.test")["labels"][
            "ferrum-migration/status"], "migrated")
        self.assertEqual(one_proxy(self, eb_res.config, "/wild", "*.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # 9. Oversized dot-heavy server_name token must not allocate quadratic suffixes and stays fail-closed.
        oversized_host = "a." * 2000 + "example.test"
        oversized_conf = f"""
            http {{
                server {{
                    listen 80;
                    server_name {oversized_host} ~^rx\\.example\\.test$;
                    location /api/ {{ proxy_pass http://api.internal:8080; }}
                }}
                server {{
                    listen 80;
                    server_name sibling.other.test;
                    location /ok/ {{ proxy_pass http://ok.internal:8080; }}
                }}
                server {{
                    listen 80 default_server;
                    server_name def.other.test;
                    location / {{ proxy_pass http://def.internal:8080; }}
                }}
            }}
        """
        ov_res, _ov_rep, ov_plan = nginx(oversized_conf)
        self.assertTrue(ov_plan.owned_hosts_by_proto["http"].has_unindexable)
        self.assertEqual(one_proxy(self, ov_res.config, "/ok", "sibling.other.test")["labels"][
            "ferrum-migration/status"], "refused")

        # 10. server_name $hostname (unresolved runtime exact owner) must refuse both named siblings and catch-all,
        #     both on normal servers and on skipped servers retaining a valid main TCP listener.
        for label, extra_listen in (("normal", ""), ("unix-skipped", "listen unix:/run/host.sock;")):
            with self.subTest(dollar_hostname=label):
                dh_conf = f"""
                    http {{
                        server {{
                            {extra_listen}
                            listen 80;
                            server_name $hostname;
                            location /host/ {{ proxy_pass http://host.internal:8080; }}
                        }}
                        server {{
                            listen 80;
                            server_name app.example.test;
                            location /app/ {{ proxy_pass http://app.internal:8080; }}
                        }}
                        server {{
                            listen 80 default_server;
                            server_name def.other.test;
                            location / {{ proxy_pass http://def.internal:8080; }}
                        }}
                    }}
                """
                dh_res, _dh_rep, _ = nginx(dh_conf)
                self.assertEqual(one_proxy(self, dh_res.config, "/app", "app.example.test")["labels"][
                    "ferrum-migration/status"], "refused")
                self.assertEqual(one_proxy(self, dh_res.config, "/")["labels"][
                    "ferrum-migration/status"], "refused")

        # 11. Dropping HTTPS for ssl_conf_command on the first server must refuse a later duplicate virtual host
        #     with the same exact server_name on a different path (/b/).
        dup_tls_conf = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name def.other.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /a/ { proxy_pass http://a.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /b/ { proxy_pass http://b.internal:8080; }
                }
            }
        """
        dup_res, _dup_rep, _ = nginx(dup_tls_conf, tls_only=True)
        self.assertEqual(one_proxy(self, dup_res.config, "/a", "dup.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, dup_res.config, "/b", "dup.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Reverse order: clean first owner MUST stay migrated even when a later duplicate carries ssl_conf_command.
        dup_rev_conf = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name def.other.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ { proxy_pass http://a.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /b/ { proxy_pass http://b.internal:8080; }
                }
            }
        """
        dup_rev_res, _dup_rev_rep, _ = nginx(dup_rev_conf, tls_only=True)
        self.assertEqual(one_proxy(self, dup_rev_res.config, "/a", "dup.example.test")["labels"][
            "ferrum-migration/status"], "migrated")
        # Shadowed later duplicate on HTTPS is suppressed and never forwards to b.internal.
        self.assertEqual(proxies(dup_rev_res.config, "/b", "dup.example.test"), [])
        self.assertNotIn("b.internal", json.dumps(dup_rev_res.config))

        # 12. Separate IPv4 default (return 404) and IPv6-only default (proxy_pass): IPv6-only server must NOT
        #     migrate as a live catch-all onto Ferrum's default IPv4 bind.
        v4_v6_defaults_conf = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                    return 404;
                }
                server {
                    listen [::]:80 default_server;
                    server_name v6only.example.test;
                    location / { proxy_pass http://v6.internal:8080; }
                }
            }
        """
        v6_res, v6_rep, _ = nginx(v4_v6_defaults_conf)
        self.assertIn("nginx-bind-address", codes(v6_rep, "error"))
        # IPv4 default (return 404) stays intact on IPv4 while IPv6-only server is completely omitted.
        self.assertEqual(one_proxy(self, v6_res.config, "/")["labels"]["ferrum-migration/status"], "terminated")
        # IPv6-only backend and host must never be migrated onto Ferrum's IPv4 bind.
        self.assertNotIn("v6.internal", json.dumps(v6_res.config))
        self.assertNotIn("v6only.example.test", json.dumps(v6_res.config))

        # 13. Split-family server (IPv4 HTTP listen 80 + IPv6-only HTTPS listen [::]:443 ssl):
        #     HTTP migrates cleanly on IPv4 in default mode without claiming HTTPS, and under --tls-only
        #     the IPv6-only HTTPS side must NEVER stay live on Ferrum's IPv4 HTTPS listener.
        split_fam_conf = """
            http {
                server {
                    listen 80;
                    listen [::]:443 ssl;
                    server_name split.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://split.internal:8080; }
                }
            }
        """
        sf_default_res, sf_default_rep, _ = nginx(split_fam_conf)
        self.assertIn("nginx-bind-address", codes(sf_default_rep, "error"))
        self.assertEqual(sf_default_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, sf_default_res.config, "/app")["labels"]["ferrum-migration/status"], "migrated")

        sf_tls_res, sf_tls_rep, _ = nginx(split_fam_conf, tls_only=True)
        self.assertIn("nginx-bind-address", codes(sf_tls_rep, "error"))
        self.assertEqual(one_proxy(self, sf_tls_res.config, "/app")["labels"]["ferrum-migration/status"], "refused")
        self.assertNotIn("split.internal", json.dumps(sf_tls_res.config))

        # 14. Identical-path HTTPS duplicates in both declaration orders (clean first vs affected first,
        #     including HTTPS-only and mixed later affected duplicates) and cross-family IPv6/IPv4 duplicate.
        for label, second_listens in (("https-only-dup", "listen 443 ssl;"),
                                      ("mixed-dup", "listen 80; listen 443 ssl;")):
            with self.subTest(same_path_clean_first=label):
                same_clean_first = f"""
                    http {{
                        server {{
                            listen 443 ssl default_server;
                            server_name def.other.test;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            location /def/ {{ proxy_pass http://def.internal:8080; }}
                        }}
                        server {{
                            listen 443 ssl;
                            server_name dup.example.test;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            location /same/ {{ proxy_pass http://first.internal:8080; }}
                        }}
                        server {{
                            {second_listens}
                            server_name dup.example.test;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            ssl_conf_command MinProtocol TLSv1.3;
                            location /same/ {{ proxy_pass http://second.internal:8080; }}
                        }}
                    }}
                """
                scf_res, _scf_rep, _ = nginx(same_clean_first, tls_only=True)
                p = one_proxy(self, scf_res.config, "/same", "dup.example.test")
                self.assertEqual(p["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(p["backend_host"], "first.internal")

        same_affected_first = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name def.other.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /same/ { proxy_pass http://first.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /same/ { proxy_pass http://second.internal:8080; }
                }
            }
        """
        saf_res, _saf_rep, _ = nginx(same_affected_first, tls_only=True)
        self.assertEqual(one_proxy(self, saf_res.config, "/same", "dup.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # Earlier clean IPv6-only declaration must NOT mask the first IPv4 affected owner and let a later IPv4 dup live.
        cross_family_dup = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name def.other.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
                server {
                    listen [::]:443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /v6/ { proxy_pass http://v6.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /a/ { proxy_pass http://a.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /b/ { proxy_pass http://b.internal:8080; }
                }
            }
        """
        cfd_res, _cfd_rep, _ = nginx(cross_family_dup, tls_only=True)
        self.assertEqual(one_proxy(self, cfd_res.config, "/b", "dup.example.test")["labels"][
            "ferrum-migration/status"], "refused")

        # 3. An HTTP-default mixed server with `server_name _;` whose HTTPS side is dropped for ssl_conf_command
        #    must retain its HTTP default ownership and working HTTP catch-all route even when another server is the
        #    HTTPS default with its own routes.
        def_conf = """
            http {
                server {
                    listen 80 default_server;
                    listen 443 ssl;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location / { proxy_pass http://httpdef.internal:8080; }
                }
                server {
                    listen 443 ssl default_server;
                    server_name other.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /other/ { proxy_pass http://other.internal:8080; }
                }
            }
        """
        d_res, d_rep, _ = nginx(def_conf)
        self.assertEqual(one_proxy(self, d_res.config, "/")["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(proxies(d_res.config, "/other"), [])
        self.assertEqual(d_res.frontend_protocols, "http")
        self.assertIn("nginx-ssl-conf-command", codes(d_rep, "error"))
        self.assertIn("frontend-https-disabled", codes(d_rep, "error"))
        self.assertNotIn("nginx-unreachable-server", codes(d_rep))
        self.assertNotIn("nginx-default-server-conflict", codes(d_rep))

    def test_legacy_ssl_on_sibling_does_not_flip_ssl_off_default_socket(self):
        # On a shared socket, an ssl off default server keeps the socket plaintext even if a sibling inherits ssl on.
        res, rep, _ = nginx("""
            http {
                ssl on;
                server {
                    listen 80 default_server;
                    ssl off;
                    server_name def.example.test;
                    location /def/ { proxy_pass http://d.internal:8080; }
                }
                server {
                    listen 80;
                    server_name sib.example.test;
                    location /sib/ { proxy_pass http://s.internal:8080; }
                }
            }
        """)
        self.assertEqual(res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, res.config, "/sib", "sib.example.test")["labels"][
            "ferrum-migration/status"], "migrated")
        self.assertFalse(rep.has_errors)

    def test_round12_mixed_shadowing_dot_shorthand_quic_family_and_regex_isolation(self):
        # 1. Mixed HTTP+HTTPS later duplicate shadowed on HTTPS:
        #    (a) Different path (/b/): under --tls-only, /b/ must NOT forward on HTTPS.
        #    (b) Identical path (/same/) with ssl_conf_command + HTTP->HTTPS redirect: under --tls-only,
        #        the earlier clean HTTPS owner's /same/ must remain migrated to first.internal!
        default_tls = """
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
        """
        mixed_diff_path = f"""
            http {{
                {default_tls}
                server {{
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ {{ proxy_pass http://first.internal:8080; }}
                }}
                server {{
                    listen 80;
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /b/ {{ proxy_pass http://second.internal:8080; }}
                }}
            }}
        """
        md_res, _md_rep, _ = nginx(mixed_diff_path, tls_only=True)
        p_a = one_proxy(self, md_res.config, "/a", "dup.example.test")
        self.assertEqual(p_a["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_a["backend_host"], "first.internal")
        # Later mixed duplicate was demoted to HTTP-only, so under --tls-only /b/ is refused in the report and pruned
        # so it neither forwards to second.internal nor overrides first's HTTPS 404 closure on /b/.
        self.assertIn("route-refused", codes(_md_rep, "error"))
        self.assertEqual(proxies(md_res.config, "/b", "dup.example.test"), [])
        self.assertEqual(one_proxy(self, md_res.config, None, "dup.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")
        self.assertNotIn("second.internal", json.dumps(md_res.config))

        mixed_redirect_same_path = f"""
            http {{
                {default_tls}
                server {{
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /same/ {{ proxy_pass http://first.internal:8080; }}
                }}
                server {{
                    listen 80;
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    if ($scheme = http) {{ return 301 https://$host$request_uri; }}
                    location /same/ {{ proxy_pass http://second.internal:8080; }}
                }}
            }}
        """
        mr_res, _mr_rep, _ = nginx(mixed_redirect_same_path, tls_only=True)
        p_same = one_proxy(self, mr_res.config, "/same", "dup.example.test")
        self.assertEqual(p_same["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_same["backend_host"], "first.internal")
        self.assertNotIn("second.internal", json.dumps(mr_res.config))
        # In default mode (HTTP+HTTPS), second.internal must still never be served live over plaintext HTTP.
        mr_def_res, _mr_def_rep, _ = nginx(mixed_redirect_same_path)
        self.assertNotIn("second.internal", json.dumps(mr_def_res.config))

        # 2. `.example.test` shorthand resolved as an atomic unit before expansion in both declaration orders:
        #    (a) `example.test` first, `.example.test` second -> NGINX rejects `.example.test` as a unit,
        #        so NEITHER `example.test` NOR `*.example.test` goes to second.internal.
        dot_second = f"""
            http {{
                {default_tls}
                server {{
                    listen 443 ssl;
                    server_name example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ {{ proxy_pass http://first.internal:8080; }}
                }}
                server {{
                    listen 443 ssl;
                    server_name .example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /b/ {{ proxy_pass http://second.internal:8080; }}
                }}
            }}
        """
        ds_res, ds_rep, _ = nginx(dot_second, tls_only=True)
        self.assertEqual(one_proxy(self, ds_res.config, "/a", "example.test")["backend_host"], "first.internal")
        self.assertEqual(proxies(ds_res.config, "/b"), [])
        self.assertNotIn("*.example.test", json.dumps(ds_res.config))
        self.assertNotIn("second.internal", json.dumps(ds_res.config))
        self.assertIn("nginx-duplicate-server-name", codes(ds_rep, "warning"))

        #    (b) `.example.test` first, `example.test` and `*.example.test` second -> first owner keeps both
        #        apex and subdomain; neither later duplicate leaks.
        dot_first = f"""
            http {{
                {default_tls}
                server {{
                    listen 443 ssl;
                    server_name .example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ {{ proxy_pass http://first.internal:8080; }}
                }}
                server {{
                    listen 443 ssl;
                    server_name example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /b/ {{ proxy_pass http://second.internal:8080; }}
                }}
                server {{
                    listen 443 ssl;
                    server_name *.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /c/ {{ proxy_pass http://third.internal:8080; }}
                }}
            }}
        """
        df_res, _df_rep, _ = nginx(dot_first, tls_only=True)
        p_apex = one_proxy(self, df_res.config, "/a", "example.test")
        p_sub = one_proxy(self, df_res.config, "/a", "*.example.test")
        self.assertEqual(p_apex["backend_host"], "first.internal")
        self.assertEqual(p_sub["backend_host"], "first.internal")
        self.assertNotIn("second.internal", json.dumps(df_res.config))
        self.assertNotIn("third.internal", json.dumps(df_res.config))

        # 3. Separate `listen 443 ssl` and `listen 443 quic` sharing a hostname (both declaration orders):
        #    TCP HTTPS route stays migrated; QUIC-only route is refused (503) and never exposed over TCP HTTPS.
        for quic_first in (False, True):
            with self.subTest(quic_first=quic_first):
                tcp_blk = """
                    server {
                        listen 443 ssl;
                        server_name app.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /tcp/ { proxy_pass http://tcp.internal:8080; }
                    }
                """
                quic_blk = """
                    server {
                        listen 443 quic;
                        server_name app.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /quic/ { proxy_pass http://quic.internal:8080; }
                    }
                """
                q_conf = f"http {{ {(quic_blk + tcp_blk) if quic_first else (tcp_blk + quic_blk)} }}"
                q_res, q_rep, q_plan = nginx(q_conf, tls_only=True)
                self.assertIn("nginx-quic-only", codes(q_rep, "error"))
                self.assertNotIn("nginx-default-server-named", codes(q_rep))
                p_tcp = one_proxy(self, q_res.config, "/tcp")
                self.assertEqual(p_tcp["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(p_tcp["backend_host"], "tcp.internal")
                self.assertEqual(proxies(q_res.config, "/quic"), [])
                self.assertNotIn("quic.internal", json.dumps(q_res.config))
                self.assertFalse(q_plan.settings.http3)

        # 4. Foreign-family IPv6-only HTTPS sharing IDENTICAL host and path with clean IPv4 HTTPS (both orders):
        #    IPv4 route stays migrated; IPv6-only route is excluded with nginx-bind-address diagnostic.
        for v6_first in (False, True):
            with self.subTest(v6_first=v6_first):
                v4_blk = """
                    server {
                        listen 443 ssl;
                        server_name dup.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /same/ { proxy_pass http://v4.internal:8080; }
                    }
                """
                v6_blk = """
                    server {
                        listen [::]:443 ssl;
                        server_name dup.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /same/ { proxy_pass http://v6.internal:8080; }
                    }
                """
                fam_conf = f"http {{ {(v6_blk + v4_blk) if v6_first else (v4_blk + v6_blk)} }}"
                fam_res, fam_rep, _ = nginx(fam_conf, tls_only=True)
                self.assertIn("nginx-bind-address", codes(fam_rep, "error"))
                self.assertNotIn("nginx-default-server-named", codes(fam_rep))
                p_v4 = one_proxy(self, fam_res.config, "/same")
                self.assertEqual(p_v4["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(p_v4["backend_host"], "v4.internal")
                self.assertNotIn("v6.internal", json.dumps(fam_res.config))

        # 5. Split-family default (IPv4 HTTP default + IPv6-only HTTPS) alongside separate IPv4 HTTPS default:
        #    disjoint single-listener defaults must NOT be falsely refused by default-server conflict check.
        split_defaults = """
            http {
                server {
                    listen 80 default_server;
                    listen [::]:443 ssl;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ { proxy_pass http://httpdef.internal:8080; }
                }
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /b/ { proxy_pass http://httpsdef.internal:8080; }
                }
            }
        """
        sd_http_res, sd_http_rep, _ = nginx(split_defaults)
        self.assertEqual(sd_http_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, sd_http_res.config, "/a")["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("nginx-default-server-conflict", codes(sd_http_rep))

        sd_tls_res, sd_tls_rep, _ = nginx(split_defaults, tls_only=True)
        self.assertEqual(sd_tls_res.frontend_protocols, "https")
        self.assertEqual(one_proxy(self, sd_tls_res.config, "/b")["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("nginx-default-server-conflict", codes(sd_tls_rep))

        # 6. Later affected vhost with shadowed exact alias + regex must NOT poison earlier clean exact owner.
        regex_later = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name def.other.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /same/ { proxy_pass http://first.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name dup.example.test ~^rx\\.example\\.test$;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                    location /same/ { proxy_pass http://second.internal:8080; }
                }
            }
        """
        rl_res, _rl_rep, _ = nginx(regex_later, tls_only=True)
        p_clean = one_proxy(self, rl_res.config, "/same", "dup.example.test")
        self.assertEqual(p_clean["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_clean["backend_host"], "first.internal")
        # Catch-all fallback for unmatched/regex hosts is still refused (fail closed).
        self.assertEqual(one_proxy(self, rl_res.config, "/def")["labels"]["ferrum-migration/status"], "refused")
        self.assertNotIn("def.internal", json.dumps(rl_res.config))
        self.assertNotIn("second.internal", json.dumps(rl_res.config))

    def test_round13_ngx_hash_token_order_quic_port_election_and_foreign_family_isolation(self):
        # 1a. Within-server `server_name example.test .example.test;` in one non-default server:
        #     NGINX 1.28.0 inserts `example.test`, then rejects `.example.test` on exact-hash collision
        #     so subdomains go to the default server and `*.example.test` MUST NOT be emitted as a live alias.
        within_server_dot = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name example.test .example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://app.internal:8080; }
                }
            }
        """
        ws_res, _ws_rep, _ = nginx(within_server_dot, tls_only=True)
        p_app = one_proxy(self, ws_res.config, "/app", "example.test")
        self.assertEqual(p_app["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_app["backend_host"], "app.internal")
        self.assertEqual(p_app["hosts"], ["example.test"])
        self.assertNotIn("*.example.test", json.dumps(ws_res.config))

        # 1b. Separate servers `*.example.test`, `.example.test`, then `example.test`:
        #     NGINX reserves `example.test` when attempting `.example.test` BEFORE failing on `*.example.test`,
        #     so BOTH Server 2 AND Server 3 are rejected (apex falls through to default, NOT Server 3!).
        three_server_reserve = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name *.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /wc/ { proxy_pass http://wc.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name .example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /dot/ { proxy_pass http://dot.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /apex/ { proxy_pass http://apex.internal:8080; }
                }
            }
        """
        ts_res, _ts_rep, _ = nginx(three_server_reserve, tls_only=True)
        p_wc = one_proxy(self, ts_res.config, "/wc", "*.example.test")
        self.assertEqual(p_wc["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_wc["backend_host"], "wc.internal")
        self.assertNotIn("dot.internal", json.dumps(ts_res.config))
        self.assertNotIn("apex.internal", json.dumps(ts_res.config))
        self.assertEqual(proxies(ts_res.config, "/apex", "example.test"), [])

        # 2a. Separate `listen 443 ssl` and `listen 443 quic` sharing IDENTICAL host and path (both orders):
        #     TCP HTTPS route stays migrated; QUIC-only server is omitted with nginx-quic-only diagnostic.
        for quic_first in (False, True):
            with self.subTest(quic_same_path_first=quic_first):
                def_blk = """
                    server {
                        listen 443 ssl default_server;
                        server_name _;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /def/ { proxy_pass http://def.internal:8080; }
                    }
                """
                tcp_blk = """
                    server {
                        listen 443 ssl;
                        server_name app.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /same/ { proxy_pass http://tcp.internal:8080; }
                    }
                """
                quic_blk = """
                    server {
                        listen 443 quic;
                        server_name app.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /same/ { proxy_pass http://quic.internal:8080; }
                    }
                """
                q_conf = f"http {{ {def_blk} {(quic_blk + tcp_blk) if quic_first else (tcp_blk + quic_blk)} }}"
                q_res, q_rep, q_plan = nginx(q_conf, tls_only=True)
                self.assertIn("nginx-quic-only", codes(q_rep, "error"))
                self.assertNotIn("nginx-default-server-named", codes(q_rep))
                p_same = one_proxy(self, q_res.config, "/same", "app.example.test")
                self.assertEqual(p_same["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(p_same["backend_host"], "tcp.internal")
                self.assertNotIn("quic.internal", json.dumps(q_res.config))
                self.assertFalse(q_plan.settings.http3)

        # 2b. QUIC listeners on 8443 must NOT outvote usable TCP HTTPS port 443 during port election.
        quic_vote_conf = """
            http {
                server {
                    listen 8443 quic;
                    server_name q1.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /q1/ { proxy_pass http://q1.internal:8080; }
                }
                server {
                    listen 8443 quic;
                    server_name q2.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /q2/ { proxy_pass http://q2.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name tcp.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /tcp/ { proxy_pass http://tcp.internal:8080; }
                }
            }
        """
        qv_res, _qv_rep, qv_plan = nginx(quic_vote_conf, tls_only=True)
        self.assertEqual(qv_plan.settings.main_https_port, 443)
        self.assertEqual(one_proxy(self, qv_res.config, "/tcp")["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("q1.internal", json.dumps(qv_res.config))
        self.assertNotIn("q2.internal", json.dumps(qv_res.config))

        # 3a. Specific foreign-family `[::1]:443 ssl` alongside IPv4 `listen 443 ssl` (both orders, same path):
        #     must NOT trigger bind-conflict poisoning on IPv4; IPv4 route stays migrated with nginx-bind-address.
        for v6_first in (False, True):
            with self.subTest(v6_loopback_first=v6_first):
                v4_blk = """
                    server {
                        listen 443 ssl;
                        server_name dup.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /same/ { proxy_pass http://v4.internal:8080; }
                    }
                """
                v6_blk = """
                    server {
                        listen [::1]:443 ssl;
                        server_name dup.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /same/ { proxy_pass http://v6.internal:8080; }
                    }
                """
                lb_conf = f"http {{ {(v6_blk + v4_blk) if v6_first else (v4_blk + v6_blk)} }}"
                lb_res, lb_rep, _ = nginx(lb_conf, tls_only=True)
                self.assertIn("nginx-bind-address", codes(lb_rep, "error"))
                p_v4 = one_proxy(self, lb_res.config, "/same")
                self.assertEqual(p_v4["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(p_v4["backend_host"], "v4.internal")
                self.assertNotIn("v6.internal", json.dumps(lb_res.config))
                self.assertNotIn("nginx-default-server-named", codes(lb_rep))

        # 3b. Foreign-family `[::]:443 ssl` with `ssl_reject_handshake on` must NOT refuse valid IPv4 HTTPS routes.
        v6_reject_hs = """
            http {
                server {
                    listen 443 ssl;
                    server_name app.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://v4.internal:8080; }
                }
                server {
                    listen [::]:443 ssl default_server;
                    server_name _;
                    ssl_reject_handshake on;
                }
            }
        """
        rhs_res, rhs_rep, _ = nginx(v6_reject_hs, tls_only=True)
        self.assertIn("nginx-bind-address", codes(rhs_rep, "error"))
        self.assertNotIn("nginx-ssl-reject-handshake", codes(rhs_rep))
        p_rhs = one_proxy(self, rhs_res.config, "/app")
        self.assertEqual(p_rhs["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_rhs["backend_host"], "v4.internal")

    def test_round14_shorthand_wildcard_bind_default_http3_and_offport_diagnostics(self):
        # 1a. `server_name example.test .example.test *.example.test;` in one non-default server:
        #     NGINX rejects `.example.test` on `example.test`, leaves `*.example.test` unreserved, and accepts the
        #     final `*.example.test`. Both `example.test` and `*.example.test` MUST be emitted live.
        recover_wc_conf = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name example.test .example.test *.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://app.internal:8080; }
                }
            }
        """
        rw_res, _rw_rep, _ = nginx(recover_wc_conf, tls_only=True)
        p_rw = one_proxy(self, rw_res.config, "/app", "example.test")
        self.assertEqual(p_rw["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_rw["backend_host"], "app.internal")
        self.assertEqual(p_rw["hosts"], ["example.test", "*.example.test"])

        # 1b. Within-server `server_name *.example.test .example.test example.test;`:
        #     `.example.test` reserves `example.test` before failing on `*.example.test`, so the trailing
        #     `example.test` is ALSO rejected; only `*.example.test` is emitted live.
        reserve_apex_within = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name *.example.test .example.test example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://app.internal:8080; }
                }
            }
        """
        raw_res, _raw_rep, _ = nginx(reserve_apex_within, tls_only=True)
        p_raw = one_proxy(self, raw_res.config, "/app", "*.example.test")
        self.assertEqual(p_raw["hosts"], ["*.example.test"])
        self.assertEqual(proxies(raw_res.config, "/app", "example.test"), [])

        # 2. Omitted listeners (`[::1]:443 ssl` or `443 quic`) must NOT disqualify a valid `127.0.0.1:443 ssl` bind.
        for label, extra_listen, expected_code in (
            ("ipv6-loopback", "listen [::1]:443 ssl;", "nginx-bind-address"),
            ("quic-only", "listen 443 quic;", "nginx-quic-only"),
        ):
            with self.subTest(retained_tcp_bind=label):
                bind_conf = f"""
                    http {{
                        server {{
                            listen 127.0.0.1:443 ssl;
                            server_name app.example.test;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            location /app/ {{ proxy_pass http://v4.internal:8080; }}
                        }}
                        server {{
                            {extra_listen}
                            server_name other.example.test;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            location /other/ {{ proxy_pass http://other.internal:8080; }}
                        }}
                    }}
                """
                b_res, b_rep, b_plan = nginx(bind_conf, tls_only=True)
                self.assertEqual(b_plan.settings.bind_address, "127.0.0.1")
                self.assertIn(expected_code, codes(b_rep, "error"))
                p_b = one_proxy(self, b_res.config, "/app")
                self.assertEqual(p_b["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(p_b["backend_host"], "v4.internal")
                self.assertNotIn("other.internal", json.dumps(b_res.config))

        # 3. Default server named `example.test` keeps its catch-all fallback when a later vhost's `.example.test`
        #    shorthand is rejected by NGINX on exact-hash collision.
        def_rejected_dot = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://first.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name .example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /later/ { proxy_pass http://second.internal:8080; }
                }
            }
        """
        drd_res, drd_rep, _ = nginx(def_rejected_dot, tls_only=True)
        p_def = one_proxy(self, drd_res.config, "/app")
        self.assertEqual(p_def["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_def["backend_host"], "first.internal")
        self.assertNotIn("hosts", p_def)
        self.assertNotIn("nginx-default-server-named", codes(drd_rep))
        self.assertNotIn("second.internal", json.dumps(drd_res.config))

        # 4. HTTP/3 suggestion honors inherited `http3 off` and is enabled ONLY when QUIC covers ALL retained HTTPS.
        for label, h3_conf, expect_h3 in (
            ("inherited-http3-off", """
                http {
                    http3 off;
                    server {
                        listen 443 ssl;
                        listen 443 quic;
                        server_name a.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /a/ { proxy_pass http://a.internal:8080; }
                    }
                }
            """, False),
            ("server-http3-off", """
                http {
                    server {
                        listen 443 ssl;
                        listen 443 quic;
                        http3 off;
                        server_name a.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /a/ { proxy_pass http://a.internal:8080; }
                    }
                }
            """, False),
            ("mixed-dual-and-tcp-only", """
                http {
                    server {
                        listen 443 ssl;
                        listen 443 quic;
                        server_name a.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /a/ { proxy_pass http://a.internal:8080; }
                    }
                    server {
                        listen 443 ssl;
                        server_name b.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /b/ { proxy_pass http://b.internal:8080; }
                    }
                }
            """, False),
            ("all-retained-dual-quic", """
                http {
                    server {
                        listen 443 ssl;
                        listen 443 quic;
                        server_name a.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /a/ { proxy_pass http://a.internal:8080; }
                    }
                    server {
                        listen 443 ssl;
                        listen 443 quic;
                        server_name b.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /b/ { proxy_pass http://b.internal:8080; }
                    }
                }
            """, True),
        ):
            with self.subTest(http3_coverage=label):
                _h_res, _h_rep, h_plan = nginx(h3_conf, tls_only=True)
                self.assertEqual(h_plan.settings.http3, expect_h3)

        # 5. Off-port QUIC-only (`8443 quic`) and off-port foreign-family (`[::]:8443 ssl`) retain specific errors.
        for label, off_listen, expect_code in (
            ("offport-quic", "listen 8443 quic;", "nginx-quic-only"),
            ("offport-v6", "listen [::]:8443 ssl;", "nginx-bind-address"),
        ):
            with self.subTest(offport=label):
                off_conf = f"""
                    http {{
                        server {{
                            listen 443 ssl;
                            server_name tcp.example.test;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            location /tcp/ {{ proxy_pass http://tcp.internal:8080; }}
                        }}
                        server {{
                            {off_listen}
                            server_name off.example.test;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            location /off/ {{ proxy_pass http://off.internal:8080; }}
                        }}
                    }}
                """
                o_res, o_rep, _ = nginx(off_conf, tls_only=True)
                self.assertIn(expect_code, codes(o_rep, "error"))
                self.assertNotIn("nginx-tls-port", codes(o_rep))
                self.assertEqual(one_proxy(self, o_res.config, "/tcp")["labels"]["ferrum-migration/status"], "migrated")
                self.assertNotIn("off.internal", json.dumps(o_res.config))

    def test_round15_dual_stack_unix_peer_http3_bind_mixed_offport_and_precompute_scale(self):
        # 1. Dual-stack `listen [::]:443 ssl ipv6only=off;` accepts IPv4 in NGINX: retain the IPv4 route cleanly
        #    and warn about unpreserved IPv6 coverage instead of refusing it as foreign-family-only.
        dual_stack_conf = """
            http {
                server {
                    listen [::]:443 ssl ipv6only=off;
                    server_name example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://app.internal:8080; }
                }
            }
        """
        ds_res, ds_rep, _ = nginx(dual_stack_conf, tls_only=True)
        self.assertFalse(ds_rep.has_errors)
        self.assertIn("nginx-dual-stack-ipv6", codes(ds_rep, "warning"))
        self.assertNotIn("nginx-bind-address", codes(ds_rep))
        p_ds = one_proxy(self, ds_res.config, "/app")
        self.assertEqual(p_ds["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_ds["backend_host"], "app.internal")

        # 2. Skipped server (unix listener + valid TCP 443) whose `.example.test` shorthand is rejected by an
        #    earlier `default_server` named `example.test` must NOT emit 404 HostScope guards over the default.
        unix_peer_conf = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    return 204;
                }
                server {
                    listen unix:/tmp/a.sock;
                    listen 443 ssl;
                    server_name .example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location / { proxy_pass http://second.internal:8080; }
                }
            }
        """
        up_res, up_rep, _ = nginx(unix_peer_conf, tls_only=True)
        self.assertIn("nginx-listen-invalid", codes(up_rep, "error"))
        self.assertNotIn("nginx-default-server-named", codes(up_rep))
        self.assertEqual(len(up_res.config["proxies"]), 1)
        p_def = up_res.config["proxies"][0]
        self.assertEqual(p_def["labels"]["ferrum-migration/status"], "terminated")
        self.assertNotIn("hosts", p_def)
        self.assertNotIn("second.internal", json.dumps(up_res.config))

        # 3. HTTP/3 suggestion must NOT widen coverage for loopback-only QUIC or mismatched QUIC default ownership.
        for label, h3_conf in (
            ("wildcard-tcp-loopback-quic", """
                http {
                    server {
                        listen 443 ssl;
                        listen 127.0.0.1:443 quic;
                        server_name app.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /app/ { proxy_pass http://app.internal:8080; }
                    }
                }
            """),
            ("tcp-catchall-separate-quic-default-http3-off", """
                http {
                    server {
                        listen 443 ssl default_server;
                        listen 443 quic;
                        server_name app.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /app/ { proxy_pass http://app.internal:8080; }
                    }
                    server {
                        listen 443 quic default_server;
                        http3 off;
                        server_name _;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        return 444;
                    }
                }
            """),
            ("tcp-default-differs-from-quic-default", """
                http {
                    server {
                        listen 443 ssl default_server;
                        listen 443 quic;
                        server_name a.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /a/ { proxy_pass http://a.internal:8080; }
                    }
                    server {
                        listen 443 ssl;
                        listen 443 quic default_server;
                        server_name b.example.test;
                        ssl_certificate /etc/synthetic/server.crt;
                        ssl_certificate_key /etc/synthetic/server.key;
                        location /b/ { proxy_pass http://b.internal:8080; }
                    }
                }
            """),
        ):
            with self.subTest(http3_no_widening=label):
                _res, _rep, h3_plan = nginx(h3_conf, tls_only=True)
                self.assertFalse(h3_plan.settings.http3)

        # 4. Mixed off-port listeners (`[::]:8443 ssl` + `8443 quic`) have NO listener that is BOTH TCP and
        #    in the retained family: must emit specific bind-address + quic-only errors, NOT generic nginx-tls-port.
        mixed_offport = """
            http {
                server {
                    listen 443 ssl;
                    server_name tcp.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /tcp/ { proxy_pass http://tcp.internal:8080; }
                }
                server {
                    listen [::]:8443 ssl;
                    listen 8443 quic;
                    server_name off.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /off/ { proxy_pass http://off.internal:8080; }
                }
            }
        """
        mo_res, mo_rep, _ = nginx(mixed_offport, tls_only=True)
        self.assertIn("nginx-bind-address", codes(mo_rep, "error"))
        self.assertIn("nginx-quic-only", codes(mo_rep, "error"))
        self.assertNotIn("nginx-tls-port", codes(mo_rep))
        self.assertEqual(one_proxy(self, mo_res.config, "/tcp")["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("off.internal", json.dumps(mo_res.config))

        # 5. Hostname precomputation stays bounded to elected TCP sockets even with 400 names x 400 off-port listens.
        import tracemalloc
        many_listens = "\n".join(f"listen {10000 + i} ssl;" for i in range(400))
        many_names = " ".join(f"h{i}.example.test" for i in range(400))
        scale_conf = f"""
            http {{
                server {{
                    listen 443 ssl;
                    server_name main.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /main/ {{ proxy_pass http://main.internal:8080; }}
                }}
                server {{
                    {many_listens}
                    server_name {many_names};
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /off/ {{ proxy_pass http://off.internal:8080; }}
                }}
            }}
        """
        tracemalloc.start()
        try:
            sc_res, _sc_rep, _ = nginx(scale_conf, tls_only=True)
            _cur, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 8 * 1024 * 1024)
        self.assertEqual(one_proxy(self, sc_res.config, "/main")["labels"]["ferrum-migration/status"], "migrated")

    def test_round16_quic_override_mixed_default_offport_bind_guard_and_http3_named_default(self):
        # 1. Wildcard TCP+QUIC :443 plus address-specific `127.0.0.1:443 quic` with `http3 off` must NOT suggest HTTP/3.
        quic_addr_override = """
            http {
                server {
                    listen 443 ssl;
                    listen 443 quic;
                    server_name app.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://app.internal:8080; }
                }
                server {
                    listen 127.0.0.1:443 quic;
                    http3 off;
                    server_name app.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://local.internal:8080; }
                }
            }
        """
        _qo_res, _qo_rep, qo_plan = nginx(quic_addr_override, tls_only=True)
        self.assertFalse(qo_plan.settings.http3)

        # 2. Earlier HTTPS vhost owning the sole name of a later mixed HTTP/HTTPS `default_server`:
        #    under `--tls-only`, the later default's working HTTPS fallback MUST stay migrated (not 503).
        mixed_dup_default = """
            http {
                server {
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ { proxy_pass http://first.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl default_server;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://def.internal:8080; }
                }
            }
        """
        mdd_res, _mdd_rep, _ = nginx(mixed_dup_default, tls_only=True)
        p_first = one_proxy(self, mdd_res.config, "/a", "dup.example.test")
        self.assertEqual(p_first["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_first["backend_host"], "first.internal")
        p_def = one_proxy(self, mdd_res.config, "/def")
        self.assertEqual(p_def["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_def["backend_host"], "def.internal")
        self.assertNotIn("hosts", p_def)

        # 3. `*.example.test` server with `listen 443 ssl; listen 127.0.0.1:8443 ssl;` emits a port-443 wildcard
        #    404 guard; the port-443 default named `a.example.test` MUST retain its exact `hosts=["a.example.test"]`
        #    tier so the wildcard guard does NOT override exact `a.example.test` traffic.
        offport_bind_wildcard = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name a.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ { proxy_pass http://a.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    listen 127.0.0.1:8443 ssl;
                    server_name *.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /wc/ { proxy_pass http://wc.internal:8080; }
                }
            }
        """
        obw_res, obw_rep, _ = nginx(offport_bind_wildcard, tls_only=True)
        self.assertIn("nginx-default-server-named", codes(obw_rep, "error"))
        self.assertIn("nginx-bind-address", codes(obw_rep, "error"))
        p_exact = one_proxy(self, obw_res.config, "/a", "a.example.test")
        self.assertEqual(p_exact["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_exact["backend_host"], "a.internal")
        self.assertEqual(p_exact["hosts"], ["a.example.test"])
        self.assertNotIn("wc.internal", json.dumps(obw_res.config))

        # 4. TCP default named `a.example.test` (emitted as named due to `*.example.test` overlap) while
        #    `*.example.test` is the QUIC default on :443 -> source TCP and QUIC defaults differ -> http3 is False.
        named_tcp_vs_quic_def = """
            http {
                server {
                    listen 443 ssl default_server;
                    listen 443 quic;
                    server_name a.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ { proxy_pass http://a.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    listen 443 quic default_server;
                    server_name *.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /wc/ { proxy_pass http://wc.internal:8080; }
                }
            }
        """
        _ntq_res, _ntq_rep, ntq_plan = nginx(named_tcp_vs_quic_def, tls_only=True)
        self.assertFalse(ntq_plan.settings.http3)

        # 5. Mixed off-port (`[::]:8443 ssl` + `8443 quic`) emits accurate non-contradictory diagnostics.
        mixed_offport = """
            http {
                server {
                    listen 443 ssl;
                    server_name tcp.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /tcp/ { proxy_pass http://tcp.internal:8080; }
                }
                server {
                    listen [::]:8443 ssl;
                    listen 8443 quic;
                    server_name off.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /off/ { proxy_pass http://off.internal:8080; }
                }
            }
        """
        _mo_res, mo_rep, _ = nginx(mixed_offport, tls_only=True)
        msgs = {c.code: c.message for c in mo_rep.caveats if c.severity == "error"}
        self.assertIn("nginx-bind-address", msgs)
        self.assertIn("nginx-quic-only", msgs)
        self.assertIn("retained address family has only QUIC", msgs["nginx-bind-address"])
        self.assertIn("another address family", msgs["nginx-quic-only"])

    def test_round17_tls_only_mixed_default_udp_scale_and_foreign_quic_diagnostics(self):
        # 1. Mixed HTTP/HTTPS `default_server` whose sole name is owned by an earlier HTTPS vhost, alongside a
        #    separate `listen 80 default_server`:
        #    * Under `--tls-only`: earlier vhost's named tier `/a/` stays migrated AND the later server's
        #      HTTPS catch-all `/fallback/` stays migrated (not 503!).
        #    * In default mode (HTTP): HTTP default `/httpdef/` and named HTTP `/fallback/` stay migrated.
        split_default_dup = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                    location /httpdef/ { proxy_pass http://httpdef.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ { proxy_pass http://first.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl default_server;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /fallback/ { proxy_pass http://def.internal:8080; }
                }
            }
        """
        tls_res, _tls_rep, _ = nginx(split_default_dup, tls_only=True)
        self.assertEqual(tls_res.frontend_protocols, "https")
        p_named = one_proxy(self, tls_res.config, "/a", "dup.example.test")
        self.assertEqual(p_named["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_named["backend_host"], "first.internal")
        p_fb = one_proxy(self, tls_res.config, "/fallback")
        self.assertEqual(p_fb["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_fb["backend_host"], "def.internal")
        self.assertNotIn("hosts", p_fb)
        self.assertNotIn("httpdef.internal", json.dumps(tls_res.config))

        http_res, _http_rep, _ = nginx(split_default_dup)
        self.assertEqual(http_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, http_res.config, "/httpdef")["backend_host"], "httpdef.internal")
        self.assertEqual(one_proxy(self, http_res.config, "/fallback", "dup.example.test")["backend_host"],
                         "def.internal")
        self.assertNotIn("first.internal", json.dumps(http_res.config))

        # 2. HTTP/3 parity selects the effective UDP address BEFORE indexing hostnames so 600 names x 600
        #    address-specific UDP listeners return early with low peak memory.
        import tracemalloc
        many_udp = "\n".join(f"listen 127.0.{(i // 250) + 1}.{(i % 250) + 1}:443 quic;" for i in range(600))
        many_names = " ".join(f"h{i}.example.test" for i in range(600))
        udp_scale_conf = f"""
            http {{
                server {{
                    listen 443 ssl;
                    listen 443 quic;
                    server_name main.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /main/ {{ proxy_pass http://main.internal:8080; }}
                }}
                server {{
                    {many_udp}
                    server_name {many_names};
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /u/ {{ proxy_pass http://u.internal:8080; }}
                }}
            }}
        """
        tracemalloc.start()
        try:
            _us_res, _us_rep, us_plan = nginx(udp_scale_conf, tls_only=True)
            _cur, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertFalse(us_plan.settings.http3)
        self.assertLess(peak, 8 * 1024 * 1024)

        # 3. Off-port foreign-family QUIC-only (`listen [::]:8443 quic;`) must NOT falsely claim a foreign-family
        #    TCP TLS listener or a retained-family QUIC listener exist.
        foreign_quic_offport = """
            http {
                server {
                    listen 443 ssl;
                    server_name tcp.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /tcp/ { proxy_pass http://tcp.internal:8080; }
                }
                server {
                    listen [::]:8443 quic;
                    server_name off.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /off/ { proxy_pass http://off.internal:8080; }
                }
            }
        """
        _fq_res, fq_rep, _ = nginx(foreign_quic_offport, tls_only=True)
        fq_msgs = {c.code: c.message for c in fq_rep.caveats if c.severity == "error"}
        self.assertIn("nginx-bind-address", fq_msgs)
        self.assertIn("nginx-quic-only", fq_msgs)
        self.assertNotIn("TCP TLS listener is on a different", fq_msgs["nginx-bind-address"])
        self.assertNotIn("retained address family has only QUIC", fq_msgs["nginx-bind-address"])
        self.assertNotIn("TCP TLS listener is on another", fq_msgs["nginx-quic-only"])

    def test_round18_redirect_split_default_http3_host_scopes_and_deferred_caveat(self):
        # 1 & 3. Mixed HTTP/HTTPS `default_server` with `if ($scheme = http) { return 301 https://$host$request_uri; }`
        #        whose sole name is owned by an earlier HTTPS vhost, alongside a separate `listen 80 default_server`:
        #        * Under `--tls-only`: earlier vhost `/a/` stays migrated, HTTPS fallback `/fallback/` stays migrated
        #          (NOT 503 from the HTTP redirect `if`), and the report emits `nginx-default-server` (NOT the
        #          misleading `nginx-default-server-listener` claiming unknown hosts cannot reach it).
        #        * Under default HTTP mode: HTTP default `/httpdef/` stays migrated, the mixed server's HTTP route
        #          is refused (never serves `def.internal` over plaintext HTTP), and `nginx-default-server-listener`
        #          accurately reports that unknown HTTP hosts are not routed to it.
        redirect_split_default = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                    location /httpdef/ { proxy_pass http://httpdef.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ { proxy_pass http://first.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl default_server;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    if ($scheme = http) { return 301 https://$host$request_uri; }
                    location /fallback/ { proxy_pass http://fallback.internal:8080; }
                }
            }
        """
        tls_res, tls_rep, _ = nginx(redirect_split_default, tls_only=True)
        self.assertEqual(tls_res.frontend_protocols, "https")
        p_a = one_proxy(self, tls_res.config, "/a", "dup.example.test")
        self.assertEqual(p_a["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_a["backend_host"], "first.internal")
        p_fb = one_proxy(self, tls_res.config, "/fallback")
        self.assertEqual(p_fb["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_fb["backend_host"], "fallback.internal")
        self.assertNotIn("hosts", p_fb)
        self.assertNotIn("nginx-default-server-listener", codes(tls_rep))
        self.assertIn("nginx-default-server", codes(tls_rep, "info"))

        http_res, http_rep, _ = nginx(redirect_split_default)
        self.assertEqual(http_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, http_res.config, "/httpdef")["backend_host"], "httpdef.internal")
        self.assertEqual(one_proxy(self, http_res.config, "/fallback", "dup.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertNotIn("fallback.internal", json.dumps(http_res.config))
        self.assertIn("nginx-default-server-listener", codes(http_rep, "error"))

        # Without `if ($scheme = http)`, --tls-only must also omit `nginx-default-server-listener`.
        plain_split_default = redirect_split_default.replace(
            "if ($scheme = http) { return 301 https://$host$request_uri; }", ""
        )
        _pt_res, pt_rep, _ = nginx(plain_split_default, tls_only=True)
        self.assertNotIn("nginx-default-server-listener", codes(pt_rep))
        self.assertIn("nginx-default-server", codes(pt_rep, "info"))
        _ph_res, ph_rep, _ = nginx(plain_split_default)
        self.assertIn("nginx-default-server-listener", codes(ph_rep, "error"))

        # 2. HTTP/3 parity must check ALL effective TCP HTTPS HostScopes (including servers with no locations).
        tcp_only_scope_conf = """
            http {
                server {
                    listen 443 ssl;
                    listen 443 quic;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /main/ { proxy_pass http://main.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name tcp.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                }
            }
        """
        _ts_res, _ts_rep, ts_plan = nginx(tcp_only_scope_conf, tls_only=True)
        self.assertFalse(ts_plan.settings.http3)

        dual_scope_conf = """
            http {
                server {
                    listen 443 ssl;
                    listen 443 quic;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /main/ { proxy_pass http://main.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    listen 443 quic;
                    server_name dual.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                }
            }
        """
        _ds_res, _ds_rep, ds_plan = nginx(dual_scope_conf, tls_only=True)
        self.assertTrue(ds_plan.settings.http3)

    def test_round19_split_http_redirect_dropped_tls_http3_scope_and_final_candidate_caveat(self):
        # 1. Reversed split HTTP default with `if ($scheme = http) { return 301 https://$host$request_uri; }`:
        #    HTTP fallback projection MUST be refused (for both `location` and server-level `return`),
        #    while under `--tls-only` the HTTPS named tier stays migrated.
        for label, body, path in (
            ("location", "location /fallback/ { proxy_pass http://fallback.internal:8080; }", "/fallback"),
            ("return", "return 200 'secret';", "/"),
        ):
            with self.subTest(split_http_default_redirect=label):
                rev_conf = f"""
                    http {{
                        server {{
                            listen 80;
                            server_name dup.example.test;
                            location /a/ {{ proxy_pass http://first.internal:8080; }}
                        }}
                        server {{
                            listen 443 ssl default_server;
                            server_name _;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            location /tlsdef/ {{ proxy_pass http://tlsdef.internal:8080; }}
                        }}
                        server {{
                            listen 80 default_server;
                            listen 443 ssl;
                            server_name dup.example.test;
                            ssl_certificate /etc/synthetic/server.crt;
                            ssl_certificate_key /etc/synthetic/server.key;
                            if ($scheme = http) {{ return 301 https://$host$request_uri; }}
                            {body}
                        }}
                    }}
                """
                http_res, _http_rep, _ = nginx(rev_conf)
                self.assertEqual(http_res.frontend_protocols, "http")
                self.assertEqual(one_proxy(self, http_res.config, path)["labels"]["ferrum-migration/status"], "refused")
                self.assertNotIn("fallback.internal", json.dumps(http_res.config))

                tls_res, _tls_rep, _ = nginx(rev_conf, tls_only=True)
                self.assertEqual(tls_res.frontend_protocols, "https")
                expected_path = None if label == "return" else path
                p_https = one_proxy(self, tls_res.config, expected_path, "dup.example.test")
                self.assertEqual(p_https["labels"]["ferrum-migration/status"],
                                 "terminated" if label == "return" else "migrated")

        # 2. HTTP/3 parity must also catch HTTPS HostScope closures created after dropping TLS (`ssl_conf_command`
        #    on a mixed server with no locations).
        dropped_tls_scope_conf = """
            http {
                server {
                    listen 443 ssl;
                    listen 443 quic;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /main/ { proxy_pass http://main.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name dropped.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    ssl_conf_command MinProtocol TLSv1.3;
                }
            }
        """
        _dt_res, _dt_rep, dt_plan = nginx(dropped_tls_scope_conf, tls_only=True)
        self.assertFalse(dt_plan.settings.http3)

        # 3. Deferred listener-default caveat must reflect actual surviving routes:
        #    (a) Location-less split default under --tls-only must NOT emit `nginx-default-server` info.
        no_loc_split = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                    location /httpdef/ { proxy_pass http://httpdef.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ { proxy_pass http://first.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl default_server;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                }
            }
        """
        _nl_res, nl_rep, _ = nginx(no_loc_split, tls_only=True)
        default_refs = [c.ref for c in nl_rep.caveats if c.code == "nginx-default-server"]
        self.assertFalse(any("dup.example.test" in r for r in default_refs))

        #    (b) In HTTP mode when the split server's named HTTP route was refused (e.g. `if ($scheme = http)`),
        #        `nginx-default-server-listener` must NOT claim it was migrated for its own server_name hosts.
        refused_named_http = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                    location /httpdef/ { proxy_pass http://httpdef.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /a/ { proxy_pass http://first.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl default_server;
                    server_name dup.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    if ($scheme = http) { return 301 https://$host$request_uri; }
                    location /fallback/ { proxy_pass http://fallback.internal:8080; }
                }
            }
        """
        _rn_res, rn_rep, _ = nginx(refused_named_http)
        listener_msgs = [c.message for c in rn_rep.caveats if c.code == "nginx-default-server-listener"]
        self.assertEqual(len(listener_msgs), 1)
        self.assertIn("no named routes survived", listener_msgs[0])
        self.assertNotIn("migrated for its own server_name hosts only", listener_msgs[0])

    def test_round20_asymmetric_protocol_aliases_and_partial_default_auth_request_caveat(self):
        # 1. Mixed server owning `a.example.test` and `b.example.test` on HTTPS while an earlier HTTP-only server
        #    owns `a.example.test` on port 80:
        #    * Under `--tls-only`: BOTH `a.example.test` and `b.example.test` stay on the mixed server's HTTPS route
        #      AND its `scope-default` 404 closure covers `a.example.test` so requests for `a.example.test` NEVER
        #      fall through to the unrelated HTTPS default backend!
        #    * Under default HTTP mode: `a.example.test` routes to the earlier HTTP-only server while `b.example.test`
        #      routes to the mixed server.
        asym_alias_conf = """
            http {
                server {
                    listen 80;
                    server_name a.example.test;
                    location /http-a/ { proxy_pass http://http-a.internal:8080; }
                }
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://https-def.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name a.example.test b.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://mixed.internal:8080; }
                }
            }
        """
        tls_res, _tls_rep, _ = nginx(asym_alias_conf, tls_only=True)
        self.assertEqual(tls_res.frontend_protocols, "https")
        p_a = one_proxy(self, tls_res.config, "/app", "a.example.test")
        self.assertEqual(p_a["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(p_a["backend_host"], "mixed.internal")
        self.assertEqual(p_a["hosts"], ["a.example.test", "b.example.test"])
        # Scope-default 404 closure protects `a.example.test` from falling through to `https-def.internal`.
        closures = [p for p in proxies(tls_res.config, host="a.example.test")
                    if p["labels"]["ferrum-migration/status"] == "scope-default"]
        self.assertEqual(len(closures), 1)
        self.assertEqual(closures[0]["hosts"], ["a.example.test", "b.example.test"])

        http_res, _http_rep, _ = nginx(asym_alias_conf)
        self.assertEqual(http_res.frontend_protocols, "http")
        p_b = one_proxy(self, http_res.config, "/app", "b.example.test")
        self.assertEqual(p_b["hosts"], ["b.example.test"])
        self.assertEqual(p_b["backend_host"], "mixed.internal")

        # Same asymmetric alias scenario with a shared HTTP/HTTPS default server: both HTTP `a.example.test` and
        # `b.example.test` migrate cleanly in default mode AND HTTPS `a.example.test`+`b.example.test` in `--tls-only`.
        asym_shared_def = """
            http {
                server {
                    listen 80 default_server;
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://shared-def.internal:8080; }
                }
                server {
                    listen 80;
                    server_name a.example.test;
                    location /http-a/ { proxy_pass http://http-a.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name a.example.test b.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://mixed.internal:8080; }
                }
            }
        """
        sh_http_res, _sh_http_rep, _ = nginx(asym_shared_def)
        self.assertEqual(sh_http_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, sh_http_res.config, "/http-a", "a.example.test")["backend_host"],
                         "http-a.internal")
        self.assertEqual(one_proxy(self, sh_http_res.config, "/app", "b.example.test")["hosts"], ["b.example.test"])
        sh_tls_res, _sh_tls_rep, _ = nginx(asym_shared_def, tls_only=True)
        self.assertEqual(one_proxy(self, sh_tls_res.config, "/app", "a.example.test")["hosts"],
                         ["a.example.test", "b.example.test"])

        # 2. Partial-listener default (non-split) whose named route is refused by `auth_request`:
        #    `nginx-default-server-listener` must say `no named routes survived`, NOT that it migrated for its hosts.
        partial_refused_conf = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                    location /httpdef/ { proxy_pass http://httpdef.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl default_server;
                    server_name app.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /secret/ {
                        auth_request /auth;
                        proxy_pass http://secret.internal:8080;
                    }
                }
            }
        """
        _pr_res, pr_rep, _ = nginx(partial_refused_conf)
        msgs = [c.message for c in pr_rep.caveats if c.code == "nginx-default-server-listener"]
        self.assertEqual(len(msgs), 1)
        self.assertIn("no named routes survived", msgs[0])
        self.assertNotIn("migrated for its own server_name hosts only", msgs[0])

    def test_round21_unnamed_partial_default_and_root_placeholder_scope_closure(self):
        # 1. Unnamed (`server_name _;`) dual-listener server that is default ONLY on HTTPS must not be dropped as
        #    unreachable: under `--tls-only` its catch-all fallback stays live on HTTPS, and in default HTTP mode
        #    it reports `nginx-default-server-listener` ("no named routes survived").
        unnamed_https_partial = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                    location /http-def/ { proxy_pass http://http-def.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /https-fallback/ { proxy_pass http://https-fb.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name a.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://app.internal:8080; }
                }
            }
        """
        tls_res, tls_rep, _ = nginx(unnamed_https_partial, tls_only=True)
        assert_structurally_valid(self, tls_res.config)
        self.assertEqual(tls_res.frontend_protocols, "https")
        fb = one_proxy(self, tls_res.config, "/https-fallback")
        self.assertEqual(fb["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("hosts", fb)
        self.assertEqual(fb["backend_host"], "https-fb.internal")
        self.assertIn("nginx-default-server", codes(tls_rep, "info"))
        self.assertNotIn("nginx-unreachable-server", codes(tls_rep))

        http_res, http_rep, _ = nginx(unnamed_https_partial)
        assert_structurally_valid(self, http_res.config)
        self.assertEqual(http_res.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, http_res.config, "/http-def")["labels"]["ferrum-migration/status"], "migrated")
        listener_msgs = [c.message for c in http_rep.caveats if c.code == "nginx-default-server-listener"]
        self.assertEqual(len(listener_msgs), 1)
        self.assertIn("no named routes survived", listener_msgs[0])

        # With an HTTP redirect default server, auto-TLS-only folds HTTP away and serves the HTTPS fallback cleanly.
        unnamed_https_redir = unnamed_https_partial.replace(
            "location /http-def/ { proxy_pass http://http-def.internal:8080; }",
            "return 301 https://$host$request_uri;",
        )
        redir_res, redir_rep, _ = nginx(unnamed_https_redir)
        assert_structurally_valid(self, redir_res.config)
        self.assertEqual(redir_res.frontend_protocols, "https")
        self.assertEqual(codes(redir_rep, "error"), set())
        self.assertEqual(one_proxy(self, redir_res.config, "/https-fallback")["labels"]["ferrum-migration/status"],
                         "migrated")

        # Symmetric: unnamed dual-listener server that is default ONLY on HTTP.
        unnamed_http_partial = """
            http {
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /https-def/ { proxy_pass http://https-def.internal:8080; }
                }
                server {
                    listen 80 default_server;
                    listen 443 ssl;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /http-fallback/ { proxy_pass http://http-fb.internal:8080; }
                }
                server {
                    listen 80;
                    server_name a.example.test;
                    location /app/ { proxy_pass http://app.internal:8080; }
                }
            }
        """
        uh_http, uh_http_rep, _ = nginx(unnamed_http_partial)
        assert_structurally_valid(self, uh_http.config)
        self.assertEqual(uh_http.frontend_protocols, "http")
        hfb = one_proxy(self, uh_http.config, "/http-fallback")
        self.assertEqual(hfb["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("hosts", hfb)
        self.assertIn("nginx-default-server", codes(uh_http_rep, "info"))
        uh_tls, uh_tls_rep, _ = nginx(unnamed_http_partial, tls_only=True)
        assert_structurally_valid(self, uh_tls.config)
        self.assertIn("nginx-default-server-listener", codes(uh_tls_rep, "error"))

        # 2. HTTP-only root (`location /`) placeholder on `a.example.test` must NOT override the mixed server's
        #    HTTPS `scope-default` 404 closure on `a.example.test/default/` under `--tls-only`.
        root_override_conf = """
            http {
                server {
                    listen 80 default_server;
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /default/ { proxy_pass http://shared-def.internal:8080; }
                }
                server {
                    listen 80;
                    server_name a.example.test;
                    location / { proxy_pass http://http-a.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name a.example.test b.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://mixed.internal:8080; }
                }
            }
        """
        ro_tls, _ro_tls_rep, _ = nginx(root_override_conf, tls_only=True)
        assert_structurally_valid(self, ro_tls.config)
        self.assertEqual(ro_tls.frontend_protocols, "https")
        self.assertEqual(proxies(ro_tls.config, "/", "a.example.test"), [])
        self.assertEqual(one_proxy(self, ro_tls.config, "/app", "a.example.test")["hosts"],
                         ["a.example.test", "b.example.test"])
        closures = [p for p in proxies(ro_tls.config, host="a.example.test")
                    if p["labels"]["ferrum-migration/status"] == "scope-default"]
        self.assertEqual(len(closures), 1)
        self.assertEqual(closures[0]["hosts"], ["a.example.test", "b.example.test"])

        ro_http, _ro_http_rep, _ = nginx(root_override_conf)
        assert_structurally_valid(self, ro_http.config)
        self.assertEqual(ro_http.frontend_protocols, "http")
        self.assertEqual(one_proxy(self, ro_http.config, "/", "a.example.test")["backend_host"], "http-a.internal")
        self.assertEqual(one_proxy(self, ro_http.config, "/app", "b.example.test")["hosts"], ["b.example.test"])

        # Multi-alias HTTP-only root server (`a.example.test` owned on HTTPS, `c.example.test` unowned, no live
        # default route): prune `a.example.test` from the `/` 503 placeholder while keeping `c.example.test` refused.
        partial_prune_conf = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                }
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                }
                server {
                    listen 80;
                    server_name a.example.test c.example.test;
                    location / { proxy_pass http://http-ac.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl;
                    server_name a.example.test b.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://mixed.internal:8080; }
                }
            }
        """
        pp_tls, _pp_tls_rep, _ = nginx(partial_prune_conf, tls_only=True)
        assert_structurally_valid(self, pp_tls.config)
        self.assertEqual(proxies(pp_tls.config, "/", "a.example.test"), [])
        p_c = one_proxy(self, pp_tls.config, "/", "c.example.test")
        self.assertEqual(p_c["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(p_c["hosts"], ["c.example.test"])
        pp_closures = [p for p in proxies(pp_tls.config, host="a.example.test")
                       if p["labels"]["ferrum-migration/status"] == "scope-default"]
        self.assertEqual(len(pp_closures), 1)
        self.assertEqual(pp_closures[0]["hosts"], ["a.example.test", "b.example.test"])

    def test_round22_off_protocol_root_exact_root_and_broader_wildcard_closures(self):
        # 1. HTTP-only root route refused during translation (`try_files $uri =404`) must not suppress the
        #    single-host HTTPS scope's 404 closure under `--tls-only`.
        try_files_conf = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                }
                server {
                    listen 80;
                    server_name a.example.test;
                    location / { try_files $uri =404; }
                }
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                }
                server {
                    listen 443 ssl;
                    server_name a.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://app.internal:8080; }
                }
            }
        """
        tf_res, tf_rep, _ = nginx(try_files_conf, tls_only=True)
        assert_structurally_valid(self, tf_res.config)
        self.assertIn("route-refused", codes(tf_rep, "error"))
        self.assertEqual(proxies(tf_res.config, "/", "a.example.test"), [])
        self.assertEqual(one_proxy(self, tf_res.config, None, "a.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")

        # 2. HTTP-only exact root (`location = /`) must not override the active HTTPS scope's 404 closure at `/`.
        exact_root_conf = try_files_conf.replace(
            "location / { try_files $uri =404; }",
            "location = / { proxy_pass http://http-root.internal:8080; }",
        )
        er_res, _er_rep, _ = nginx(exact_root_conf, tls_only=True)
        assert_structurally_valid(self, er_res.config)
        self.assertEqual(proxies(er_res.config, "=/", "a.example.test"), [])
        self.assertEqual(one_proxy(self, er_res.config, None, "a.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")

        # 3. Broader HTTP-only wildcard root (`*.example.test`) must not override a narrower active HTTPS wildcard
        #    scope (`*.sub.example.test`) because Ferrum evaluates all wildcard path routes before wildcard closures.
        broad_wild_conf = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                }
                server {
                    listen 80;
                    server_name *.example.test;
                    location / { proxy_pass http://http-wild.internal:8080; }
                }
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                }
                server {
                    listen 443 ssl;
                    server_name *.sub.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://sub.internal:8080; }
                }
            }
        """
        bw_res, _bw_rep, _ = nginx(broad_wild_conf, tls_only=True)
        assert_structurally_valid(self, bw_res.config)
        self.assertEqual(proxies(bw_res.config, "/", "*.example.test"), [])
        self.assertEqual(one_proxy(self, bw_res.config, None, "*.sub.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")

        # 4. Catch-all HTTP-only root (`location /`) must not override a live HTTPS default server's 404 at `/missing`.
        catchall_root_conf = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                    location / { proxy_pass http://http-def.internal:8080; }
                }
                server {
                    listen 80;
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://https-def.internal:8080; }
                }
            }
        """
        cr_res, _cr_rep, _ = nginx(catchall_root_conf, tls_only=True)
        assert_structurally_valid(self, cr_res.config)
        self.assertEqual(proxies(cr_res.config, "/"), [])
        self.assertEqual(one_proxy(self, cr_res.config, "/def")["labels"]["ferrum-migration/status"], "migrated")

    def test_round23_locationless_https_scope_and_nonroot_off_protocol_placeholders(self):
        # 1. Location-less HTTPS host scope with no route candidates at all still prunes an HTTP-only root
        #    placeholder on the same host so its `scope-default` 404 closure is emitted under `--tls-only`.
        noloc_https = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                }
                server {
                    listen 80;
                    server_name a.example.test;
                    location / { try_files $uri =404; }
                }
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                }
                server {
                    listen 443 ssl;
                    server_name a.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                }
            }
        """
        nl_res, nl_rep, _ = nginx(noloc_https, tls_only=True)
        assert_structurally_valid(self, nl_res.config)
        self.assertIn("route-refused", codes(nl_rep, "error"))
        self.assertEqual(proxies(nl_res.config, "/", "a.example.test"), [])
        self.assertEqual(one_proxy(self, nl_res.config, None, "a.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")

        # 2. Non-root HTTP-only placeholders (`location = /legacy` and `location /legacy/`) must not override the
        #    active HTTPS host scope's 404 closure (with or without an active HTTPS catch-all).
        nonroot_conf = """
            http {
                server {
                    listen 80 default_server;
                    server_name _;
                }
                server {
                    listen 80;
                    server_name a.example.test;
                    location = /legacy { proxy_pass http://legacy-exact.internal:8080; }
                    location /legacy/ { proxy_pass http://legacy-prefix.internal:8080; }
                }
                server {
                    listen 80;
                    server_name only-http.example.test;
                    location = /legacy { proxy_pass http://only-http.internal:8080; }
                }
                server {
                    listen 443 ssl default_server;
                    server_name _;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /def/ { proxy_pass http://https-def.internal:8080; }
                }
                server {
                    listen 443 ssl;
                    server_name a.example.test;
                    ssl_certificate /etc/synthetic/server.crt;
                    ssl_certificate_key /etc/synthetic/server.key;
                    location /app/ { proxy_pass http://app.internal:8080; }
                }
            }
        """
        nr_res, nr_rep, _ = nginx(nonroot_conf, tls_only=True)
        assert_structurally_valid(self, nr_res.config)
        self.assertIn("route-refused", codes(nr_rep, "error"))
        self.assertEqual(proxies(nr_res.config, "=/legacy", "a.example.test"), [])
        self.assertEqual(proxies(nr_res.config, "/legacy", "a.example.test"), [])
        self.assertEqual(proxies(nr_res.config, "=/legacy", "only-http.example.test"), [])
        self.assertEqual(one_proxy(self, nr_res.config, None, "a.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")
        self.assertEqual(one_proxy(self, nr_res.config, "/def")["labels"]["ferrum-migration/status"], "migrated")

        # Same non-root pruning for `a.example.test` when there is NO live HTTPS catch-all route.
        nr_nocatch_res, _nr_nocatch_rep, _ = nginx(
            nonroot_conf.replace("location /def/ { proxy_pass http://https-def.internal:8080; }", ""),
            tls_only=True,
        )
        assert_structurally_valid(self, nr_nocatch_res.config)
        self.assertEqual(proxies(nr_nocatch_res.config, "=/legacy", "a.example.test"), [])
        self.assertEqual(proxies(nr_nocatch_res.config, "/legacy", "a.example.test"), [])
        self.assertEqual(one_proxy(self, nr_nocatch_res.config, None, "a.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")
        # Unowned HTTP-only host `only-http.example.test` keeps its fail-closed 503 when no HTTPS catch-all exists.
        self.assertEqual(one_proxy(self, nr_nocatch_res.config, "=/legacy", "only-http.example.test")["labels"][
            "ferrum-migration/status"], "refused")


class NginxRateLimitMaximumTest(unittest.TestCase):
    # Edge refuses the whole file for a limit above 1,000,000 per window (src/plugins/utils/rate_limit.rs).
    @staticmethod
    def _convert(rate: str):
        return nginx(f"""
            http {{
              limit_req_zone $binary_remote_addr zone=z:10m rate={rate};
              server {{
                listen 80;
                server_name a.example.test;
                location = /api {{ limit_req zone=z burst=5000000; proxy_pass http://b.internal:8080; }}
              }}
            }}
        """)

    def test_rate_above_the_maximum_is_capped_and_reported(self):
        for rate, window, number, quantity in (
            ("1000000r/s", "requests_per_second", 1_000_000, None),
            ("1000001r/s", "requests_per_second", 1_000_000, "1000001 requests per second"),
            ("90000000r/m", "requests_per_minute", 1_000_000, "90000000 requests per minute"),
        ):
            with self.subTest(rate=rate):
                result, report, _ = self._convert(rate)
                proxy = one_proxy(self, result.config, "=/api")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(plugin(self, result.config, proxy, "rate_limiting")["config"]["limits"],
                                 [{"scope": "default", window: number}])
                capped = [c for c in report.caveats if c.code == "nginx-rate-limit-capped"]
                self.assertEqual([c.severity for c in capped], ["warning"] if quantity else [])
                if quantity:
                    self.assertIn(quantity, capped[0].message)
                burst = next(c.message for c in report.caveats if c.code == "nginx-limit-req")
                self.assertEqual("same average rate" in burst, quantity is None)
                self.assertEqual("lowered rate" in burst, quantity is not None)

    def test_unreadable_rate_is_refused(self):
        result, report, _ = self._convert("9" * 5000 + "r/s")
        self.assertEqual(one_proxy(self, result.config, "=/api")["labels"]["ferrum-migration/status"], "refused")
        self.assertNotIn("nginx-rate-limit-capped", codes(report))


class NginxSourceDefaultsTest(unittest.TestCase):
    # #48: NGINX applies 60s proxy timeouts and passes a failed request to the next server of an upstream block
    # (proxy_next_upstream error timeout) even when nothing is written; Ferrum's defaults are 5s/30s/30s and no retry.
    @staticmethod
    def _convert(location: str, servers: str = "server 127.0.0.1:18081; server 127.0.0.1:18082;", extra: str = ""):
        return nginx("""\
            events {}
            http {
              upstream pool { %s }
              server {
                listen 8000;
                %s
                location / { %s }
              }
            }
            """ % (servers, extra, location))

    def _proxy(self, result):
        proxy = one_proxy(self, result.config, "/")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return proxy

    def test_omitted_timeouts_and_next_upstream_use_nginx_defaults(self):
        result, report, _ = self._convert("proxy_pass http://pool;")
        proxy = self._proxy(result)
        self.assertEqual((proxy["backend_connect_timeout_ms"], proxy["backend_read_timeout_ms"],
                          proxy["backend_write_timeout_ms"]), (60000, 60000, 60000))
        self.assertEqual(proxy["retry"], {"max_retries": 1, "retry_on_connect_failure": True,
                                          "retryable_status_codes": []})
        # With the default 60s connect timeout, a server that drops connection attempts costs every request sent to
        # it up to 60s, where NGINX skips it for 10s after one failure: a warning, not a note.
        self.assertIn("nginx-passive-health-default", codes(report, "warning"))

    def test_passive_health_default_is_info_with_explicit_connect_timeout(self):
        _, report, _ = self._convert("proxy_pass http://pool;", extra="proxy_connect_timeout 2s;")
        self.assertIn("nginx-passive-health-default", codes(report, "info"))
        self.assertNotIn("nginx-passive-health-default", codes(report, "warning"))

    def test_explicit_timeout_is_kept(self):
        result, _, _ = self._convert("proxy_pass http://pool;", extra="proxy_read_timeout 5s;")
        proxy = self._proxy(result)
        self.assertEqual((proxy["backend_connect_timeout_ms"], proxy["backend_read_timeout_ms"]), (60000, 5000))

    def test_next_upstream_off_disables_retry(self):
        for directive in ("proxy_next_upstream off;", "proxy_next_upstream_tries 1;"):
            with self.subTest(directive=directive):
                result, report, _ = self._convert("proxy_pass http://pool; " + directive)
                self.assertNotIn("retry", self._proxy(result))
                self.assertNotIn("nginx-directive-omitted", codes(report))

    def test_tries_caps_the_retries(self):
        four = " ".join(f"server 127.0.0.1:1808{i};" for i in range(1, 5))
        result, _, _ = self._convert("proxy_pass http://pool;", servers=four)
        self.assertEqual(self._proxy(result)["retry"]["max_retries"], 3)
        result, _, _ = self._convert("proxy_pass http://pool; proxy_next_upstream_tries 2;", servers=four)
        self.assertEqual(self._proxy(result)["retry"]["max_retries"], 1)

    def test_status_conditions_become_status_retries(self):
        result, _, _ = self._convert("proxy_pass http://pool; proxy_next_upstream error http_503 http_502;")
        retry = self._proxy(result)["retry"]
        self.assertEqual(retry["retryable_status_codes"], [502, 503])
        self.assertTrue(retry["retry_on_connect_failure"])
        self.assertNotIn("POST", retry["retryable_methods"])
        # non_idempotent is not reproduced (stricter): POST/PATCH are never status-retried, so a request the backend
        # may already have processed is not replayed (also not after Ferrum's own 504 on a read timeout).
        result, report, _ = self._convert("proxy_pass http://pool; proxy_next_upstream http_504 non_idempotent;")
        retry = self._proxy(result)["retry"]
        self.assertFalse(retry["retry_on_connect_failure"])
        self.assertNotIn("POST", retry["retryable_methods"])
        self.assertIn("nginx-next-upstream", codes(report, "warning"))

    def test_invalid_header_is_reported(self):
        result, report, _ = self._convert("proxy_pass http://pool; proxy_next_upstream error timeout invalid_header;")
        self.assertTrue(self._proxy(result)["retry"]["retry_on_connect_failure"])
        self.assertIn("nginx-next-upstream", codes(report, "warning"))
        # invalid_header alone gives no retry block, but the lost failover is still reported.
        result, report, _ = self._convert("proxy_pass http://pool; proxy_next_upstream invalid_header;")
        self.assertNotIn("retry", self._proxy(result))
        self.assertIn("nginx-next-upstream", codes(report, "warning"))

    def test_conditions_are_case_insensitive(self):
        # NGINX parses the flags case-insensitively: OFF in the location overrides the server's policy.
        result, report, _ = self._convert("proxy_pass http://pool; proxy_next_upstream OFF;",
                                          extra="proxy_next_upstream error timeout http_503;")
        self.assertNotIn("retry", self._proxy(result))
        self.assertNotIn("nginx-next-upstream", codes(report))

    def test_repeated_directives_combine(self):
        # NGINX ORs the flags of repeated directives in one context, and off wins.
        result, _, _ = self._convert("proxy_pass http://pool; proxy_next_upstream off; "
                                     "proxy_next_upstream error timeout;")
        self.assertNotIn("retry", self._proxy(result))
        result, _, _ = self._convert("proxy_pass http://pool; proxy_next_upstream error timeout; "
                                     "proxy_next_upstream http_502;")
        retry = self._proxy(result)["retry"]
        self.assertTrue(retry["retry_on_connect_failure"])
        self.assertEqual(retry["retryable_status_codes"], [502])

    def test_http_504_without_timeout_is_reported(self):
        _, report, _ = self._convert("proxy_pass http://pool; proxy_next_upstream error http_504;")
        msgs = [c.message for c in report.caveats if c.code == "nginx-next-upstream"]
        self.assertTrue(any("http_504" in m for m in msgs))
        _, report, _ = self._convert("proxy_pass http://pool; proxy_next_upstream error timeout http_504;")
        self.assertNotIn("nginx-next-upstream", codes(report))

    def test_http_502_without_error_is_reported(self):
        _, report, _ = self._convert("proxy_pass http://pool; proxy_next_upstream timeout http_502;")
        msgs = [c.message for c in report.caveats if c.code == "nginx-next-upstream"]
        self.assertTrue(any("http_502" in m for m in msgs))
        _, report, _ = self._convert("proxy_pass http://pool; proxy_next_upstream error timeout http_502;")
        self.assertNotIn("nginx-next-upstream", codes(report))

    def test_repeated_status_conditions_are_deduplicated(self):
        result, _, _ = self._convert("proxy_pass http://pool; proxy_next_upstream error timeout http_503; "
                                     "proxy_next_upstream http_503;")
        self.assertEqual(self._proxy(result)["retry"]["retryable_status_codes"], [503])

    def test_post_connect_failover_is_reported_once(self):
        result, report, _ = nginx("""\
            events {}
            http {
              upstream pool { server 127.0.0.1:18081; server 127.0.0.1:18082; }
              server {
                listen 8000;
                location /a/ { proxy_pass http://pool; }
                location /b/ { proxy_pass http://pool; }
              }
            }
            """)
        self.assertEqual(sum(1 for c in report.caveats if c.code == "nginx-next-upstream-post-connect"), 1)
        _, report, _ = self._convert("proxy_pass http://pool; proxy_next_upstream off;")
        self.assertNotIn("nginx-next-upstream-post-connect", codes(report))

    def test_unrepresentable_condition_details_are_reported(self):
        for directive in ("proxy_next_upstream timeout;", "proxy_next_upstream error;",
                          "proxy_next_upstream_timeout 1s;"):
            with self.subTest(directive=directive):
                result, report, _ = self._convert("proxy_pass http://pool; " + directive)
                self.assertTrue(self._proxy(result)["retry"]["retry_on_connect_failure"])
                self.assertIn("nginx-next-upstream", codes(report, "warning"))
        result, report, _ = self._convert("proxy_pass http://pool;")
        self.assertNotIn("nginx-next-upstream", codes(report))

    def test_streamed_request_bodies_get_no_retry(self):
        # A Ferrum retry block buffers the whole request before dispatch; NGINX streams with
        # proxy_request_buffering off, so the failover is reported instead of emitted.
        result, report, _ = self._convert("proxy_pass http://pool; proxy_request_buffering off;")
        self.assertNotIn("retry", self._proxy(result))
        self.assertIn("nginx-next-upstream", codes(report, "warning"))

    def test_proxy_and_grpc_timeouts_are_separate(self):
        result, _, _ = self._convert("grpc_pass grpc://pool;", extra="proxy_read_timeout 5s;")
        self.assertEqual(self._proxy(result)["backend_read_timeout_ms"], 60000)
        result, _, _ = self._convert("grpc_pass grpc://pool;", extra="grpc_read_timeout 5s;")
        self.assertEqual(self._proxy(result)["backend_read_timeout_ms"], 5000)
        result, _, _ = self._convert("proxy_pass http://pool;", extra="grpc_read_timeout 5s;")
        self.assertEqual(self._proxy(result)["backend_read_timeout_ms"], 60000)

    def test_single_server_backup_and_direct_backends_get_no_retry(self):
        cases = [("proxy_pass http://pool;", "server 127.0.0.1:18081;"),
                 ("proxy_pass http://pool;", "server 127.0.0.1:18081; server 127.0.0.1:18082 backup;"),
                 ("proxy_pass http://127.0.0.1:18081;", "server 127.0.0.1:18081; server 127.0.0.1:18082;")]
        for location, servers in cases:
            with self.subTest(location=location, servers=servers):
                result, _, _ = self._convert(location, servers=servers)
                proxy = self._proxy(result)
                self.assertNotIn("retry", proxy)
                self.assertEqual(proxy["backend_read_timeout_ms"], 60000)

    def test_grpc_next_upstream(self):
        # grpc_pass streams the request; a Ferrum retry block would buffer it and break streaming RPCs, so NGINX's
        # default failover is reported, not emitted.
        result, report, _ = self._convert("grpc_pass grpc://pool;")
        self.assertNotIn("retry", self._proxy(result))
        self.assertIn("nginx-next-upstream", codes(report, "warning"))
        result, report, _ = self._convert("grpc_pass grpc://pool; grpc_next_upstream off;")
        self.assertNotIn("retry", self._proxy(result))
        self.assertNotIn("nginx-next-upstream", codes(report))

    def test_explicit_passive_health_has_no_default_note(self):
        result, report, _ = self._convert(
            "proxy_pass http://pool;", servers="server 127.0.0.1:18081 max_fails=2; server 127.0.0.1:18082 max_fails=2;")
        self.assertNotIn("nginx-passive-health-default", codes(report))

    # A Ferrum retry block makes Ferrum hold the request body in memory before the first attempt (ferrum-edge
    # src/proxy/mod.rs: stream_request_body = !has_retry && ...), within backend_read_timeout_ms (408) and the shared
    # FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES budget (256 MiB by default).
    @staticmethod
    def _two_locations(first: str, second: str, extra: str = ""):
        return nginx("""\
            events {}
            http {
              upstream pool { server 127.0.0.1:18081; server 127.0.0.1:18082; }
              server {
                listen 8000;
                %s
                location /a/ { %s }
                location /b/ { %s }
              }
            }
            """ % (extra, first, second))

    def _buffering(self, report):
        return [c for c in report.caveats if c.code == "nginx-next-upstream-buffering"]

    def test_retry_buffering_is_reported_once(self):
        result, report, _ = self._two_locations("proxy_pass http://pool;", "proxy_pass http://pool;")
        self.assertIn("retry", one_proxy(self, result.config, "/a"))
        self.assertIn("retry", one_proxy(self, result.config, "/b"))
        buffering = self._buffering(report)
        self.assertEqual(len(buffering), 1)
        self.assertEqual(buffering[0].severity, "warning")
        for text in ("2 route(s)", "in memory", "408", "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES", "256 MiB"):
            self.assertIn(text, buffering[0].message)
        self.assertIn("proxy_next_upstream off", buffering[0].action)

    def test_no_buffering_warning_without_a_retry(self):
        for location in ("proxy_pass http://pool; proxy_next_upstream off;", "proxy_pass http://127.0.0.1:18081;",
                         "grpc_pass grpc://pool;"):
            with self.subTest(location=location):
                result, report, _ = self._convert(location)
                self.assertNotIn("retry", self._proxy(result))
                self.assertNotIn("nginx-next-upstream-buffering", codes(report))

    def test_large_body_route_gets_no_default_retry(self):
        # A buffered upload above the 256 MiB budget is always refused; NGINX spools it to disk. Where only NGINX's
        # implicit default asks for the failover, it is left off and reported for the route.
        for size in ("0", "2g", "257m"):
            with self.subTest(size=size):
                result, report, _ = self._two_locations(f"client_max_body_size {size}; proxy_pass http://pool;",
                                                        "proxy_pass http://127.0.0.1:18081;")
                self.assertNotIn("retry", one_proxy(self, result.config, "/a"))
                skipped = [c for c in report.caveats if c.code == "nginx-next-upstream-body-size"]
                self.assertEqual(len(skipped), 1)
                self.assertEqual(skipped[0].severity, "warning")
                self.assertIn("/a/", skipped[0].ref)
                self.assertIn("FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES", skipped[0].message)
                self.assertNotIn("nginx-next-upstream-buffering", codes(report))
        # At the budget the default failover is kept.
        result, report, _ = self._convert("client_max_body_size 256m; proxy_pass http://pool;")
        self.assertIn("retry", self._proxy(result))
        self.assertNotIn("nginx-next-upstream-body-size", codes(report))

    def test_explicit_next_upstream_keeps_the_retry_for_large_bodies(self):
        for directive in ("proxy_next_upstream error timeout;", "proxy_next_upstream_tries 0;"):
            with self.subTest(directive=directive):
                result, report, _ = self._convert(f"client_max_body_size 2g; proxy_pass http://pool; {directive}")
                self.assertEqual(self._proxy(result)["retry"]["max_retries"], 1)
                self.assertNotIn("nginx-next-upstream-body-size", codes(report))
                self.assertEqual(len(self._buffering(report)), 1)
        # An explicit setting at the server level counts too.
        result, report, _ = self._convert("client_max_body_size 2g; proxy_pass http://pool;",
                                          extra="proxy_next_upstream error timeout;")
        self.assertIn("retry", self._proxy(result))
        self.assertNotIn("nginx-next-upstream-body-size", codes(report))

    def test_body_size_streaming_caveat_skips_retry_routes(self):
        # A route with a retry block collects the body first, so the streaming caveat must not claim it streams.
        _, report, _ = self._convert("proxy_pass http://pool;")
        self.assertNotIn("nginx-body-size-streaming", codes(report))
        _, report, _ = self._two_locations("proxy_pass http://pool;", "proxy_pass http://127.0.0.1:18081;")
        streaming = [c for c in report.caveats if c.code == "nginx-body-size-streaming"]
        self.assertEqual(len(streaming), 1)
        self.assertIn("1 of 2 route(s)", streaming[0].message)
        # A status-only retry applies to NGINX's idempotent methods only, so a POST on that route still streams.
        _, report, _ = self._convert("proxy_pass http://pool; proxy_next_upstream http_503;")
        streaming = [c for c in report.caveats if c.code == "nginx-body-size-streaming"]
        self.assertEqual(len(streaming), 1)
        self.assertNotIn("route(s): routes", streaming[0].message)

    def test_caveats_count_only_routes_the_emitter_keeps(self):
        # The port 8080 server is an extra listener the emitter refuses: its default retry and 60s connect timeout
        # never reach the output, so neither the buffering warning nor the passive-health warning may count it.
        result, report, _ = nginx("""\
            events {}
            http {
              upstream pool { server 127.0.0.1:18081; server 127.0.0.1:18082; }
              server { listen 80; location / { proxy_pass http://pool; proxy_next_upstream off;
                                                proxy_connect_timeout 2s; } }
              server { listen 8080; location / { proxy_pass http://pool; } }
            }
            """)
        self.assertIn("extra-listener-refused", codes(report))
        self.assertNotIn("retry", one_proxy(self, result.config, "/"))
        self.assertFalse(codes(report) & {"nginx-next-upstream-buffering", "nginx-next-upstream-post-connect"})
        self.assertIn("nginx-passive-health-default", codes(report, "info"))
        self.assertNotIn("nginx-passive-health-default", codes(report, "warning"))

    def test_emitter_refusals_drop_body_size_and_passive_health_caveats(self):
        # Only the port 80 server is emitted. When it is a direct backend, the pool on the refused port 8080 is not
        # in the output, so no passive-health caveat describes it. When it uses the pool's default retry, every
        # emitted route collects its body, so the streaming caveat must not claim "1 of 2 route(s)" stream.
        text = """\
            events {}
            http {
              upstream pool { server 127.0.0.1:18081; server 127.0.0.1:18082; }
              server { listen 80; location / { proxy_pass %s; } }
              server { listen 8080; location / { proxy_pass %s; } }
            }
            """
        _, report, _ = nginx(text % ("http://127.0.0.1:18089", "http://pool"))
        self.assertIn("extra-listener-refused", codes(report))
        self.assertNotIn("nginx-passive-health-default", codes(report))
        self.assertIn("nginx-body-size-streaming", codes(report))
        _, report, _ = nginx(text % ("http://pool", "http://127.0.0.1:18089"))
        self.assertIn("extra-listener-refused", codes(report))
        self.assertNotIn("nginx-body-size-streaming", codes(report))
        self.assertIn("nginx-next-upstream-buffering", codes(report))

    def test_passive_health_names_both_directives_for_a_shared_upstream(self):
        # One upstream block used by proxy_pass https:// and grpc_pass grpcs:// with different TLS names becomes two
        # Ferrum upstreams with one source ref; the single caveat names both connect timeout directives.
        _, report, plan = nginx("""\
            events {}
            http {
              upstream pool { server 127.0.0.1:18081; server 127.0.0.1:18082; }
              server {
                listen 8000;
                location /a/ { proxy_pass https://pool; proxy_ssl_verify on; proxy_ssl_name a.test;
                               proxy_ssl_server_name on; proxy_ssl_trusted_certificate /etc/ca.pem; }
                location /b/ { grpc_pass grpcs://pool; grpc_ssl_verify on; grpc_ssl_name b.test;
                               grpc_ssl_server_name on; grpc_ssl_trusted_certificate /etc/ca.pem; }
              }
            }
            """)
        self.assertEqual(len(plan.upstreams), 2)
        notes = [c for c in report.caveats if c.code == "nginx-passive-health-default"]
        self.assertEqual(len(notes), 1)
        self.assertIn("grpc_connect_timeout", notes[0].action)
        self.assertIn("proxy_connect_timeout", notes[0].action)

    def test_passive_health_warning_names_the_grpc_directive(self):
        _, report, _ = self._convert("grpc_pass grpc://pool;")
        note = next(c for c in report.caveats if c.code == "nginx-passive-health-default")
        self.assertEqual(note.severity, "warning")
        self.assertIn("grpc_connect_timeout", note.action)
        self.assertNotIn("proxy_connect_timeout", note.action)

    def test_passive_health_note_does_not_promise_a_skipped_failover(self):
        _, report, _ = self._convert("client_max_body_size 512m; proxy_pass http://pool;")
        self.assertIn("nginx-next-upstream-body-size", codes(report))
        note = next(c for c in report.caveats if c.code == "nginx-passive-health-default")
        self.assertNotIn("unless next_upstream is off", note.message)
        self.assertIn("only on routes that got a retry block", note.message)


class NginxLargeWeightTest(unittest.TestCase):
    """Weights above Ferrum's 65535 limit are fitted for the whole upstream, never clipped one by one."""

    @staticmethod
    def _conf(blue, green, extra=""):
        return f"""
            events {{}}
            http {{
              upstream shop {{
                {extra}
                server blue.example.com:8080 weight={blue};
                server green.example.com:8080 weight={green};
              }}
              server {{
                listen 80;
                server_name shop.example.com;
                location / {{ proxy_pass http://shop; }}
              }}
            }}
        """

    def _convert(self, blue, green, extra=""):
        result, report, _ = nginx(self._conf(blue, green, extra))
        proxy = one_proxy(self, result.config, "/")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        upstream = upstream_of(result.config, proxy)
        return upstream, report

    def test_reducible_large_weights_keep_the_exact_ratio(self):
        large, report = self._convert(900000, 100000)
        small, small_report = self._convert(9, 1)
        self.assertEqual([t["weight"] for t in large["targets"]], [9, 1])
        self.assertEqual(large["algorithm"], "weighted_round_robin")
        self.assertEqual(large["targets"], small["targets"])
        self.assertEqual(large["algorithm"], small["algorithm"])
        self.assertIn("upstream-weights-reduced", codes(report, "info"))
        self.assertNotIn("upstream-weights-scaled", codes(report))
        self.assertNotIn("upstream-weights-reduced", codes(small_report))

    def test_irreducible_large_weights_are_scaled_with_a_warning(self):
        upstream, report = self._convert(900001, 100000)
        blue, green = (t["weight"] for t in upstream["targets"])
        self.assertEqual(upstream["algorithm"], "weighted_round_robin")
        self.assertEqual(blue, 65535)
        self.assertLessEqual(max(blue, green), 65535)
        self.assertAlmostEqual(green / (blue + green), 100000 / 1000001, places=4)
        self.assertIn("upstream-weights-scaled", codes(report, "warning"))

    def test_tiny_share_next_to_huge_weight_keeps_its_target(self):
        upstream, report = self._convert(10 ** 12 + 1, 1)
        self.assertEqual([t["weight"] for t in upstream["targets"]], [65535, 1])
        self.assertIn("upstream-weights-scaled", codes(report, "warning"))

    def test_shared_upstream_is_fitted_once(self):
        conf = self._conf(900001, 100000).replace(
            "location / { proxy_pass http://shop; }",
            "location / { proxy_pass http://shop; }\n                location /b/ { proxy_pass http://shop; }")
        result, report, _ = nginx(conf)
        first = upstream_of(result.config, one_proxy(self, result.config, "/"))
        second = upstream_of(result.config, one_proxy(self, result.config, "/b"))
        self.assertEqual(first["targets"], second["targets"])
        self.assertEqual([t["weight"] for t in first["targets"]], [65535, 7282])
        self.assertEqual([c.code for c in report.caveats].count("upstream-weights-scaled"), 1)

    def test_fit_target_weights(self):
        self.assertEqual(util.fit_target_weights([]), ([], "unchanged"))
        self.assertEqual(util.fit_target_weights([0, 5]), ([1, 5], "unchanged"))
        self.assertEqual(util.fit_target_weights([200000, 300000, 100000]), ([2, 3, 1], "reduced"))
        self.assertEqual(util.fit_target_weights([131070, 1]), ([65535, 1], "scaled"))
        self.assertEqual(util.fit_target_weights([10 ** 30, 10 ** 29 + 1]), ([65535, 6554], "scaled"))

    def test_weights_at_the_limit_are_untouched(self):
        upstream, report = self._convert(65535, 3)
        self.assertEqual([t["weight"] for t in upstream["targets"]], [65535, 3])
        self.assertFalse({"upstream-weights-reduced", "upstream-weights-scaled"} & codes(report))


class NginxUpstreamHostTest(unittest.TestCase):
    # #49: for proxy_pass to an upstream block NGINX sends Host: <block name> ($proxy_host); Ferrum sends the selected
    # target's authority. The default and an explicit $proxy_host must be reported like a custom Host.
    @staticmethod
    def _convert(location: str, upstream: str = "upstream api.internal.example.com { server 10.0.0.5:8080; }"):
        return nginx("""\
            events {}
            http {
              %s
              server {
                listen 8000;
                location / { %s }
              }
            }
            """ % (upstream, location))

    def test_default_and_proxy_host_are_reported(self):
        for location in ("proxy_pass http://api.internal.example.com;",
                         "proxy_set_header Host $proxy_host; proxy_pass http://api.internal.example.com;"):
            with self.subTest(location=location):
                result, report, _ = self._convert(location)
                self.assertFalse(one_proxy(self, result.config, "/")["preserve_host_header"])
                self.assertIn("nginx-upstream-host", codes(report, "warning"))

    def test_client_host_is_preserved_without_warning(self):
        result, report, _ = self._convert("proxy_set_header Host $host; proxy_pass http://api.internal.example.com;")
        self.assertTrue(one_proxy(self, result.config, "/")["preserve_host_header"])
        self.assertNotIn("nginx-upstream-host", codes(report))

    def test_direct_proxy_pass_is_not_reported(self):
        result, report, _ = self._convert("proxy_pass http://10.0.0.5:8080;")
        self.assertNotIn("nginx-upstream-host", codes(report))

    def test_server_named_like_the_block_on_the_default_port_is_not_reported(self):
        _, report, _ = self._convert("proxy_pass http://api.internal.example.com;",
                                     "upstream api.internal.example.com { server api.internal.example.com; }")
        self.assertNotIn("nginx-upstream-host", codes(report))
        _, report, _ = self._convert("proxy_pass http://api.internal.example.com;",
                                     "upstream api.internal.example.com { server api.internal.example.com:8080; }")
        self.assertIn("nginx-upstream-host", codes(report, "warning"))
        # NGINX keeps a trailing dot in $proxy_host; Ferrum drops it from the target host.
        _, report, _ = self._convert("proxy_pass http://api.internal.example.com.;",
                                     "upstream api.internal.example.com. { server api.internal.example.com.; }")
        self.assertIn("nginx-upstream-host", codes(report, "warning"))

    def test_custom_host_keeps_its_own_warning(self):
        _, report, _ = self._convert("proxy_set_header Host tenant-a.internal.example.com; "
                                     "proxy_pass http://api.internal.example.com;")
        self.assertIn("nginx-host-override", codes(report, "warning"))
        self.assertNotIn("nginx-upstream-host", codes(report))


class NginxWeightBlindAlgorithmTest(unittest.TestCase):
    """random, least_conn and ip_hash use server weights in NGINX; their Ferrum algorithms do not."""

    @staticmethod
    def _conf(directive, blue=9, green=1):
        return f"""
            events {{}}
            http {{
              upstream shop {{
                {directive}
                server blue.example.com:8080 weight={blue};
                server green.example.com:8080 weight={green};
              }}
              server {{
                listen 80;
                server_name shop.example.com;
                location / {{ proxy_pass http://shop; }}
              }}
            }}
        """

    def _convert(self, directive, blue=9, green=1):
        result, report, _ = nginx(self._conf(directive, blue, green))
        proxy = one_proxy(self, result.config, "/")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return upstream_of(result.config, proxy), report

    def test_unequal_weights_with_weight_blind_algorithm_are_reported(self):
        for directive, algorithm in (("random;", "random"), ("least_conn;", "least_connections")):
            with self.subTest(directive=directive):
                upstream, report = self._convert(directive)
                self.assertEqual(upstream["algorithm"], algorithm)
                self.assertEqual([t["weight"] for t in upstream["targets"]], [9, 1])
                ignored = [c for c in report.caveats if c.code == "upstream-weights-ignored"]
                self.assertEqual(len(ignored), 1)
                self.assertEqual(ignored[0].severity, "warning")
                self.assertIn("nginx upstream 'shop'", ignored[0].ref)
                self.assertIn(algorithm, ignored[0].message)

    def test_equal_weights_are_not_reported(self):
        for directive in ("random;", "least_conn;"):
            with self.subTest(directive=directive):
                _upstream, report = self._convert(directive, 3, 3)
                self.assertNotIn("upstream-weights-ignored", codes(report))

    def test_hashing_by_weight_is_not_reported(self):
        # Ferrum gives a target a share of the hash ring in proportion to its weight, as NGINX does.
        for directive in ("ip_hash;", "hash $remote_addr;", "hash $remote_addr consistent;"):
            with self.subTest(directive=directive):
                upstream, report = self._convert(directive)
                self.assertEqual((upstream["algorithm"], upstream["hash_on"]), ("consistent_hashing", "ip"))
                self.assertEqual([t["weight"] for t in upstream["targets"]], [9, 1])
                self.assertNotIn("upstream-weights-ignored", codes(report))

    def test_default_weighted_round_robin_is_not_reported(self):
        upstream, report = self._convert("")
        self.assertEqual(upstream["algorithm"], "weighted_round_robin")
        self.assertNotIn("upstream-weights-ignored", codes(report))



class NginxReturnContentTypeTest(unittest.TestCase):
    # #40: NGINX gives a `return` text response the types-map type of the URI's extension, else default_type
    # (inherited; built-in default text/plain). The converter always answered text/plain.
    @staticmethod
    def _convert(http_extra: str, server_extra: str, location: str):
        return nginx("""\
            events {}
            http {
              %s
              server {
                listen 8000;
                %s
                %s
              }
            }
            """ % (http_extra, server_extra, location))

    def _content_type(self, result, path):
        proxy = one_proxy(self, result.config, path)
        return plugin(self, result.config, proxy, "request_termination")["config"]["content_type"]

    def test_local_default_type(self):
        result, report, _ = self._convert("", "", "location = /health { default_type application/json; "
                                                  "return 200 '{}'; }")
        self.assertEqual(self._content_type(result, "=/health"), "application/json")
        self.assertNotIn("nginx-return-content-type", codes(report))

    def test_inherited_default_type(self):
        for http_extra, server_extra in (("default_type application/json;", ""),
                                         ("default_type text/html;", "default_type application/json;")):
            with self.subTest(http=http_extra, server=server_extra):
                result, _, _ = self._convert(http_extra, server_extra, "location = /health { return 200 '{}'; }")
                self.assertEqual(self._content_type(result, "=/health"), "application/json")

    def test_server_level_return(self):
        result, _, _ = self._convert("", "default_type application/json; return 200 '{}';", "")
        self.assertEqual(self._content_type(result, "/"), "application/json")

    def test_plain_text_control(self):
        result, report, _ = self._convert("", "", "location = /health { return 200 'ok'; }")
        self.assertEqual(self._content_type(result, "=/health"), "text/plain")
        self.assertNotIn("nginx-return-content-type", codes(report))

    def test_builtin_types_for_an_exact_extension(self):
        result, _, _ = self._convert("", "", "location = /index.html { return 200 'hi'; }")
        self.assertEqual(self._content_type(result, "=/index.html"), "text/html")

    def test_types_map_dependence_is_reported(self):
        # mime.types is not read: an exact location with an extension, or any non-exact location, can get a type
        # from the map that Ferrum does not reproduce.
        result, report, _ = self._convert("include mime.types; default_type application/octet-stream;", "",
                                          "location = /data.json { return 200 '{}'; }")
        self.assertEqual(self._content_type(result, "=/data.json"), "application/octet-stream")
        self.assertIn("nginx-return-content-type", codes(report, "warning"))
        result, report, _ = self._convert("include mime.types; default_type application/json;", "",
                                          "location /api/ { return 200 '{}'; }")
        self.assertEqual(self._content_type(result, "/api"), "application/json")
        self.assertIn("nginx-return-content-type", codes(report, "info"))
        result, report, _ = self._convert("include mime.types; default_type application/json;", "",
                                          "location = /health { return 200 '{}'; }")
        self.assertNotIn("nginx-return-content-type", codes(report))

    def test_empty_default_type_only_affects_return_responses(self):
        # NGINX accepts any string; an unrepresentable one refuses only a return response that uses it.
        result, _, _ = self._convert('default_type "";', "",
                                     "location /api/ { proxy_pass http://127.0.0.1:8080; } "
                                     "location = /json { default_type application/json; return 200 '{}'; } "
                                     "location = /bare { return 200 'x'; }")
        status = {p.get("listen_path"): p["labels"]["ferrum-migration/status"] for p in result.config["proxies"]}
        self.assertEqual(status["/api"], "migrated")
        self.assertEqual(self._content_type(result, "=/json"), "application/json")
        self.assertEqual(status["=/bare"], "refused")

    def test_default_type_whitespace_and_escapes(self):
        # Ferrum accepts surrounding whitespace in content_type, but no line break.
        result, _, _ = self._convert("", "", "location = /a { default_type 'application/json '; return 200 '{}'; }")
        self.assertEqual(self._content_type(result, "=/a").strip(), "application/json")
        result, _, _ = self._convert("", "types { 'application/x\\ty' json; }",
                                     "location = /b { default_type 'application/json; profile=\\\"x\\\"'; "
                                     "return 200 '{}'; } location = /b.json { return 200 '{}'; }")
        self.assertEqual(self._content_type(result, "=/b"), 'application/json; profile="x"')
        self.assertEqual(self._content_type(result, "=/b.json"), "application/x\ty")
        result, _, _ = self._convert("", "", "location = /c { default_type 'a/b\\nc'; return 200 '{}'; }")
        self.assertEqual(one_proxy(self, result.config, "=/c")["labels"]["ferrum-migration/status"], "refused")

    def test_inline_and_empty_types_blocks(self):
        # An inline types block is read; an empty one turns extension mapping off (no caveat).
        result, report, _ = self._convert("include mime.types;", "types { application/json json; }",
                                          "location = /data.json { return 200 '{}'; }")
        self.assertEqual(self._content_type(result, "=/data.json"), "application/json")
        self.assertNotIn("nginx-return-content-type", codes(report))
        result, report, _ = self._convert("include mime.types;", "",
                                          "location = /file.jpg { types {} default_type application/octet-stream; "
                                          "return 200 'test'; }")
        self.assertEqual(self._content_type(result, "=/file.jpg"), "application/octet-stream")
        self.assertNotIn("nginx-return-content-type", codes(report))

    def test_status_only_return_does_not_consult_types(self):
        for location in ("location = /error.json { return 404; }",
                         'location = /error.json { default_type ""; return 404 ""; }'):
            with self.subTest(location=location):
                result, report, _ = self._convert("include mime.types;", "", location)
                self.assertEqual(self._content_type(result, "=/error.json"), "text/plain")
                self.assertNotIn("nginx-return-content-type", codes(report))

    def test_unread_types_files_are_reported(self):
        # An include inside a types block, or mime.types next to an inline block, may map the extension.
        for http_extra, server_extra in (("", "types { include custom.types; }"),
                                         ("", "types { text/plain json; } include mime.types;")):
            with self.subTest(http=http_extra, server=server_extra):
                _, report, _ = self._convert(http_extra, server_extra, "location = /data.json { return 200 '{}'; }")
                self.assertIn("nginx-return-content-type", codes(report, "warning"))

    def test_builtin_types_on_a_non_exact_location_are_noted(self):
        _, report, _ = self._convert("", "", "location ~ [.]html$ { default_type application/json; "
                                             "return 200 '{}'; }")
        self.assertIn("nginx-return-content-type", codes(report, "info"))

    def test_leading_dot_is_not_an_extension(self):
        result, _, _ = self._convert("", "", "location = /.html { default_type application/json; "
                                             "return 200 '{}'; }")
        self.assertEqual(self._content_type(result, "=/.html"), "application/json")
        _, report, _ = self._convert("include mime.types;", "", "location = /.env { return 200 'x'; }")
        self.assertNotIn("nginx-return-content-type", codes(report))


class NginxBackendAndBandwidthLimitTest(unittest.TestCase):
    """Limits NGINX applies to upstream servers and responses that Ferrum has no setting for."""

    @staticmethod
    def _convert(servers: str, location_extra: str = "", server_extra: str = ""):
        return nginx("""\
            events {}
            http {
              upstream pool { %s }
              server {
                listen 80;
                server_name a.example.test;
                %s
                location /x/ { %s proxy_pass http://pool; }
              }
            }
            """ % (servers, server_extra, location_extra))

    def _hosts(self, result):
        assert_structurally_valid(self, result.config)
        return [t["host"] for t in upstream_of(result.config, one_proxy(self, result.config, "/x"))["targets"]]

    def test_max_conns_is_an_error(self):
        result, report, _ = self._convert("server a.internal:8080 max_conns=1; server b.internal:8080;")
        self.assertEqual(self._hosts(result), ["a.internal", "b.internal"])
        self.assertIn("nginx-upstream-max-conns", codes(report, "error"))

    def test_max_conns_without_effect_is_not_reported(self):
        for servers in ("server a.internal:8080 max_conns=0; server b.internal:8080;",
                        "server a.internal:8080; server b.internal:8080; server c.internal:8080 max_conns=5 down;"):
            with self.subTest(servers=servers):
                result, report, _ = self._convert(servers)
                self.assertEqual(self._hosts(result), ["a.internal", "b.internal"])
                self.assertNotIn("nginx-upstream-max-conns", codes(report))
                self.assertFalse(report.has_errors)

    def test_draining_server_gets_no_target(self):
        result, report, _ = self._convert("server a.internal:8080; server b.internal:8080; "
                                          "server c.internal:8080 drain;")
        self.assertEqual(self._hosts(result), ["a.internal", "b.internal"])
        self.assertIn("nginx-upstream-drain", codes(report, "warning"))

    def test_only_draining_servers_leave_no_live_route(self):
        result, report, _ = self._convert("server c.internal:8080 drain;")
        self.assertEqual(live_routes(result.config), [])
        self.assertTrue(report.has_errors)

    def test_servers_from_srv_records_leave_no_live_route(self):
        result, report, _ = self._convert("server a.internal service=http resolve; server b.internal:8080;")
        self.assertEqual(live_routes(result.config), [])
        self.assertIn("nginx-upstream-service", codes(report, "error"))

    def test_other_server_parameters_are_named(self):
        result, report, _ = self._convert("server a.internal:8080 weight=2 slow_start=30s resolve; "
                                          "server b.internal:8080 route=test-only-route;")
        self.assertEqual(self._hosts(result), ["a.internal", "b.internal"])
        messages = [c.message for c in report.caveats if c.code == "nginx-upstream-server-parameter"]
        self.assertEqual(len(messages), 2)
        self.assertIn("slow_start", messages[0])
        self.assertIn("route", messages[1])
        self.assertNotIn("test-only-route", " ".join(messages))

    def test_limit_rate_is_an_error(self):
        for extra in ({"location_extra": "limit_rate 100k;"}, {"server_extra": "limit_rate 1m;"},
                      {"location_extra": "limit_rate $rate;"}):
            with self.subTest(**extra):
                result, report, _ = self._convert("server a.internal:8080;", **extra)
                self.assertEqual([path for path, _hosts in live_routes(result.config)], ["/x"])
                self.assertIn("nginx-limit-rate", codes(report, "error"))
                self.assertNotIn("nginx-directive-omitted", codes(report))

    def test_limit_rate_of_a_block_is_reported_once(self):
        result, report, _ = nginx("""\
            server {
              listen 80;
              limit_rate 100k;
              location /x/ { proxy_pass http://app.internal:8080; }
              location /y/ { proxy_pass http://app.internal:8080; }
              location /z/ { limit_rate 1k; proxy_pass http://app.internal:8080; }
            }
            """)
        refs = [c.ref for c in report.caveats if c.code == "nginx-limit-rate"]
        self.assertEqual(len(refs), 2)
        self.assertTrue(refs[0].startswith("nginx server"))
        self.assertIn("/z/", refs[1])

    def test_limit_rate_without_effect_is_not_reported(self):
        for extra in (("limit_rate 0;", ""), ("limit_rate_after 500k;", ""), ("limit_rate 0;", "limit_rate 100k;"),
                      ("", "location = /ok { limit_rate 1k; return 200 ok; }")):
            with self.subTest(extra=extra):
                _, report, _ = self._convert("server a.internal:8080;", *extra)
                self.assertNotIn("nginx-limit-rate", codes(report))
                self.assertNotIn("nginx-directive-omitted", codes(report))
                self.assertFalse(report.has_errors)
                skipped = " ".join(c.message for c in report.caveats
                                   if (c.severity, c.code) == ("info", "nginx-directives-skipped"))
                self.assertEqual("limit_rate_after" in skipped, "limit_rate_after" in extra[0])


class NginxTokenEscapeTest(unittest.TestCase):
    """The escapes NGINX decodes in a token, with or without quotes."""

    def test_escapes_are_decoded_once(self):
        for written, value in ((r"\t", "\t"), (r"\r", "\r"), (r"\n", "\n"), (r"\"", '"'), (r"\'", "'"), (r"\\", "\\"),
                               (r"\\t", r"\t"), (r"\.", r"\."), (r"\d", r"\d"), (r"\$", r"\$"), (r"\;", r"\;"),
                               (r"\ ", r"\ ")):
            for quote in ("", '"', "'"):
                with self.subTest(written=written, quote=quote):
                    tokens = tokenize(f"name {quote}a{written}b{quote};", Limits())
                    self.assertEqual([token for token, _line, _special in tokens], ["name", f"a{value}b", ";"])

    def test_header_values(self):
        for answer, name in (("return 200 ok;", "request_termination"),
                             ("proxy_hide_header Content-Security-Policy; proxy_pass http://app.internal:8080;",
                              "response_transformer")):
            for written, severity in ((r"default-src\t'none'", None), (r"default-src 'none'\r\nX-Env: a", "error")):
                with self.subTest(answer=answer, written=written):
                    result, report, _ = nginx("""\
                        server {
                          listen 80;
                          location /x/ { add_header Content-Security-Policy "%s" always; %s }
                        }
                        """ % (written, answer))
                    assert_structurally_valid(self, result.config)
                    self.assertEqual([c.severity for c in report.caveats if c.code == "nginx-add-header"],
                                     [severity] if severity else [])
                    output = json.dumps(result.config)
                    self.assertEqual(json.dumps("default-src\t'none'") in output, severity is None)
                    self.assertNotIn("X-Env", output)
                    if severity is None:
                        plugin(self, result.config, one_proxy(self, result.config, "/x"), name)

    def test_return_text(self):
        result, _, _ = nginx(r"""
            server { listen 80; location = /x { return 200 "a\n\"b\"\n"; } }
            """)
        config = plugin(self, result.config, one_proxy(self, result.config, "=/x"), "request_termination")["config"]
        self.assertEqual(config["body"], 'a\n"b"\n')


class NginxLocalAnswerHeaderTest(unittest.TestCase):
    """``add_header`` on a response NGINX sends itself: ``return`` and ``deny all``."""

    @staticmethod
    def _convert(location: str, server_extra: str = ""):
        return nginx("""\
            server {
              listen 80;
              server_name a.example.test;
              %s
              %s
            }
            """ % (server_extra, location))

    def _config(self, result, path="/x"):
        assert_structurally_valid(self, result.config)
        return plugin(self, result.config, one_proxy(self, result.config, path), "request_termination")["config"]

    def _headers(self, location: str, server_extra: str = "", path: str = "/x"):
        result, report, _ = self._convert(location, server_extra)
        self.assertFalse(report.has_errors)
        self.assertNotIn("nginx-add-header", codes(report))
        return self._config(result, path).get("headers")

    def test_fixed_values_are_sent(self):
        for answer_directive, status_code in (("return 200 ok;", 200), ("return 403;", 403), ("deny all;", 403)):
            with self.subTest(answer=answer_directive):
                result, report, _ = self._convert(
                    "location /x/ { add_header X-Frame-Options DENY always; "
                    "add_header Content-Security-Policy \"default-src 'none'\" always; %s }" % answer_directive)
                config = self._config(result)
                self.assertEqual(config["status_code"], status_code)
                self.assertEqual(config["headers"], {"x-frame-options": "DENY",
                                                     "content-security-policy": "default-src 'none'"})
                self.assertFalse(report.has_errors)

    def test_redirect_keeps_its_location(self):
        headers = self._headers("location /x/ { add_header X-Frame-Options DENY; "
                                "return 302 https://b.example.test/new; }")
        self.assertEqual(headers, {"location": "https://b.example.test/new", "x-frame-options": "DENY"})

    def test_status_decides_without_always(self):
        header = "add_header X-Frame-Options DENY;"
        self.assertEqual(self._headers("location /x/ { %s return 200 ok; }" % header), {"x-frame-options": "DENY"})
        for answer_directive in ("return 403;", "return 503 busy;", "deny all;"):
            with self.subTest(answer=answer_directive):
                self.assertIsNone(self._headers("location /x/ { %s %s }" % (header, answer_directive)))

    def test_inherited_and_replaced_headers(self):
        inherited = "add_header X-Frame-Options DENY always;"
        self.assertEqual(self._headers("location /x/ { deny all; }", inherited), {"x-frame-options": "DENY"})
        # A level with its own add_header does not inherit the ones above.
        self.assertEqual(self._headers("location /x/ { add_header X-Env test always; deny all; }", inherited),
                         {"x-env": "test"})

    def test_server_level_return(self):
        self.assertEqual(self._headers("", "add_header X-Frame-Options DENY; return 200 ok;", path="/"),
                         {"x-frame-options": "DENY"})

    def test_empty_value_sends_no_header(self):
        self.assertIsNone(self._headers("location /x/ { add_header X-Frame-Options '' always; deny all; }"))

    def test_repeated_header(self):
        same = "add_header X-Frame-Options DENY always; add_header x-frame-options DENY always;"
        self.assertEqual(self._headers("location /x/ { %s deny all; }" % same), {"x-frame-options": "DENY"})
        result, report, _ = self._convert("location /x/ { add_header Permissions-Policy camera=() always; "
                                          "add_header Permissions-Policy usb=() always; deny all; }")
        self.assertEqual(self._config(result)["headers"], {"permissions-policy": "camera=()"})
        self.assertIn("nginx-add-header", codes(report, "error"))

    def test_repeated_list_header_is_joined(self):
        lines = ("add_header Cache-Control max-age=3600; add_header cache-control no-cache; "
                 "add_header Content-Security-Policy \"default-src 'none'\"; "
                 "add_header Content-Security-Policy \"img-src 'self'\"; add_header Cache-Control private;")
        joined = {"cache-control": "max-age=3600, no-cache, private",
                  "content-security-policy": "default-src 'none', img-src 'self'"}
        self.assertEqual(self._headers("location /x/ { %s return 200 ok; }" % lines), joined)
        rules, report = self._rules(lines)
        self.assertEqual(rules, [("update", name, value) for name, value in joined.items()])
        self.assertNotIn("nginx-add-header", codes(report))
        # request_termination accepts at most 4096 bytes for one value.
        result, report, _ = self._convert("location /x/ { add_header Cache-Control no-store always; "
                                          "add_header Cache-Control x=%s always; deny all; }" % ("a" * 4090))
        self.assertEqual(self._config(result)["headers"], {"cache-control": "no-store"})
        self.assertEqual([c.severity for c in report.caveats if c.code == "nginx-add-header"], ["warning"])
        result, report, _ = self._convert("location /x/ { add_header Cache-Control x=%s always; "
                                          "add_header Cache-Control no-store always; deny all; }" % ("a" * 4090))
        self.assertIn("nginx-add-header", codes(report, "error"))
        # A line that repeats the whole value adds nothing.
        self.assertEqual(self._headers("location /x/ { add_header Cache-Control a; add_header Cache-Control b; "
                                       "add_header Cache-Control 'a, b'; return 200 ok; }"), {"cache-control": "a, b"})

    def test_repeated_origin_permission_is_not_sent(self):
        # A browser refuses a response that has the header twice, whatever the values are.
        for name in ("Access-Control-Allow-Origin", "access-control-allow-credentials"):
            for second in ("true", "'*'", "$origin"):
                with self.subTest(name=name, second=second):
                    lines = f"add_header {name} true always; add_header {name} {second} always;"
                    result, report, _ = self._convert("location /x/ { %s add_header X-Env a always; deny all; }" % lines)
                    self.assertEqual(self._config(result)["headers"], {"x-env": "a"})
                    self.assertEqual([c.severity for c in report.caveats if c.code == "nginx-add-header"], ["warning"])
                    rules, report = self._rules(lines)
                    self.assertEqual(rules, [("remove", name.lower(), None)])
                    self.assertFalse(report.has_errors)
        once = "add_header Access-Control-Allow-Origin https://a.test; add_header Access-Control-Allow-Origin '';"
        self.assertEqual(self._headers("location /x/ { %s return 200 ok; }" % once),
                         {"access-control-allow-origin": "https://a.test"})

    def test_lost_protection_header_is_an_error(self):
        value = "\"script-src 'nonce-$request_id'\""
        for answer_directive in ("return 200 ok;", "deny all;", "proxy_pass http://app.internal:8080;"):
            with self.subTest(answer=answer_directive):
                result, report, _ = self._convert("location /x/ { add_header Content-Security-Policy %s always; %s }"
                                                  % (value, answer_directive))
                self.assertIn("nginx-add-header", codes(report, "error"))
                self.assertNotEqual(one_proxy(self, result.config, "/x")["labels"]["ferrum-migration/status"],
                                    "refused")
                caveat = next(c for c in report.caveats if c.code == "nginx-add-header")
                self.assertIn("Content-Security-Policy", caveat.message)
                self.assertNotIn("nonce", caveat.message + caveat.action)

    def test_other_lost_headers_are_a_warning(self):
        for header in ("X-Trace $request_id", "X-Upstream-Signature test-only-signature-0001", "Set-Cookie a=b",
                       "Content-Type text/html", "X-Ferrum-Note x"):
            with self.subTest(header=header):
                result, report, _ = self._convert("location /x/ { add_header %s always; deny all; }" % header)
                self.assertNotIn("headers", self._config(result))
                self.assertIn("nginx-add-header", codes(report, "warning"))
                self.assertFalse(report.has_errors)

    def test_more_headers_than_ferrum_sends(self):
        rules = " ".join("add_header X-Env-%d test always;" % index for index in range(33))
        result, report, _ = self._convert("location /x/ { %s deny all; }" % rules)
        self.assertEqual(len(self._config(result)["headers"]), 32)
        self.assertIn("nginx-add-header", codes(report, "warning"))
        self.assertFalse(report.has_errors)

    def test_return_444_sends_no_headers(self):
        result, report, _ = self._convert("location /x/ { return 444; }",
                                          "add_header X-Frame-Options DENY always; "
                                          "add_header Content-Security-Policy $csp always;")
        config = self._config(result)
        self.assertEqual(config["status_code"], 403)
        self.assertNotIn("headers", config)

    def _generated(self, server_extra: str, location: str, names: str = "a.example.test"):
        """Convert a server that is not the default one; returns the config of the answer for each generated route."""
        result, report, _ = nginx("""\
            server { listen 80 default_server; server_name z.example.test; location = /z { return 200 ok; } }
            server {
              listen 80;
              server_name %s;
              %s
              %s
            }
            """ % (names, server_extra, location))
        assert_structurally_valid(self, result.config)
        answers = {}
        for proxy in result.config["proxies"]:
            if proxy["labels"]["ferrum-migration/status"] in ("scope-default", "exact-guard"):
                answers[proxy.get("listen_path")] = plugin(self, result.config, proxy, "request_termination")["config"]
        return answers, report

    def test_generated_answers_send_the_headers(self):
        server = "add_header X-Frame-Options DENY always; add_header X-Env test;"
        proxied = "location /x/ { proxy_pass http://app.internal:8080; }"
        always = {"x-frame-options": "DENY"}
        answers, report = self._generated(server, proxied)
        self.assertEqual(answers["=/x"]["headers"], {"location": "/x/", "x-frame-options": "DENY", "x-env": "test"})
        self.assertEqual((answers[None]["status_code"], answers[None]["headers"]), (404, always))
        self.assertFalse(report.has_errors)
        answers, _ = self._generated(server, "location /x/ { return 200 ok; }")
        self.assertEqual((answers["=/x"]["status_code"], answers["=/x"]["headers"]), (404, always))
        # The redirect belongs to the location, the 404 to the server.
        answers, _ = self._generated(server, "location /x/ { add_header X-Own 1; proxy_pass http://app.internal; }")
        self.assertEqual(answers["=/x"]["headers"], {"location": "/x/", "x-own": "1"})
        self.assertEqual(answers[None]["headers"], always)

    def test_overlapping_scope_is_closed_with_the_headers(self):
        answers, _ = self._generated("add_header X-Frame-Options DENY always;",
                                     "location /x/ { proxy_pass http://app.internal; } } "
                                     "server { listen 80; server_name *.example.test; return 200 ok;",
                                     names="*.b.example.test")
        self.assertEqual(answers["~/.*"]["headers"], {"x-frame-options": "DENY"})

    def test_default_server_answers_unmatched_paths_with_its_headers(self):
        proxied = "location /x/ { proxy_pass http://app.internal:8080; }"
        result, report, _ = self._convert(proxied, "add_header X-Frame-Options DENY always;")
        config = self._config(result, "~/(?:.*)")
        self.assertEqual((config["status_code"], config["headers"]), (404, {"x-frame-options": "DENY"}))
        self.assertEqual(result.config["proxies"][-1]["listen_path"], "~/(?:.*)")  # regex routes are tried in order
        self.assertFalse(report.has_errors)
        for location, header in ((proxied, "add_header X-Frame-Options DENY;"), (proxied, ""),
                                 ("location / { proxy_pass http://app.internal; }", "add_header X-Env 1 always;")):
            with self.subTest(location=location, header=header):
                result, _, _ = self._convert(location, header)
                self.assertNotIn("~/(?:.*)", [proxy.get("listen_path") for proxy in result.config["proxies"]])

    def test_default_answer_keeps_its_path_apart_from_a_named_regex(self):
        result, report, _ = nginx("""\
            server { listen 80 default_server; add_header X-Frame-Options DENY always; location = /z { return 200 ok; } }
            server { listen 80; server_name a.example.test; location ~ ^/(?:.*)$ { return 200 a; } }
            """)
        assert_structurally_valid(self, result.config)
        last = result.config["proxies"][-1]
        self.assertEqual((last["listen_path"], last.get("hosts")), ("~/(?:(?:.*))", None))
        self.assertEqual(self._config(result, last["listen_path"])["headers"], {"x-frame-options": "DENY"})
        self.assertFalse(report.has_errors)

    def test_default_server_without_locations_answers_with_its_headers(self):
        result, report, _ = nginx("""\
            server { listen 80 default_server; add_header X-Frame-Options DENY always; root /srv; }
            server { listen 80; server_name a.example.test; location / { proxy_pass http://app.internal:8080; } }
            """)
        self.assertEqual(self._config(result, "~/(?:.*)")["headers"], {"x-frame-options": "DENY"})
        self.assertFalse(report.has_errors)

    def _two_defaults(self, plain: str, tls: str, named: str = "listen 80; listen 443 ssl;"):
        """Convert different default servers for the two main listeners; returns the headers of the shared 404."""
        certificate = "ssl_certificate /etc/tls/a.crt; ssl_certificate_key /etc/tls/a.key;"
        result, report, _ = nginx(f"""\
            server {{ listen 80 default_server; {plain} }}
            server {{ listen 443 ssl default_server; {certificate} {tls} }}
            server {{ {named} {certificate} server_name a.example.test; location / {{ return 200 ok; }} }}
            """)
        assert_structurally_valid(self, result.config)
        entries = [(c.severity, c.message) for c in report.caveats if c.code == "nginx-add-header"]
        if not any(proxy.get("listen_path") == "~/(?:.*)" for proxy in result.config["proxies"]):
            return None, entries
        return self._config(result, "~/(?:.*)")["headers"], entries

    def test_two_default_servers_share_one_answer(self):
        shared, own = "add_header X-Env a always; ", "add_header %s always;"
        for location in ("", "location = /z { return 200 ok; }"):
            for header, severity in (("Clear-Site-Data '\"cookies\"'", "error"), ("X-Own a", "warning")):
                with self.subTest(location=location, header=header):
                    plain, tls = f"{shared} {own % header} {location}", f"{shared} {location}"
                    for servers in ((plain, tls), (tls, plain)):
                        headers, ((reported, message),) = self._two_defaults(*servers)
                        self.assertEqual(headers, {"x-env": "a"})
                        self.assertEqual(reported, severity)
                        self.assertIn(header.split()[0].lower(), message)
        headers, entries = self._two_defaults(own % "X-Env a", own % "X-Env b")
        self.assertIsNone(headers)
        self.assertEqual([severity for severity, _message in entries], ["warning"])
        # Ferrum does not open the plaintext listener here, so its default server does not count.
        headers, entries = self._two_defaults(own % "X-Env a", own % "X-Frame-Options DENY", "listen 443 ssl;")
        self.assertEqual((headers, entries), ({"x-frame-options": "DENY"}, []))

    def test_header_lost_on_a_generated_answer(self):
        server = "add_header Content-Security-Policy $csp always;"
        own = "add_header X-Own 1; proxy_pass http://app.internal;"
        _, report = self._generated(server, "location /x/ { %s }" % own)
        self.assertIn("nginx-add-header", codes(report, "error"))
        # Here the location answers every path, so the server's header is never sent.
        _, report = self._generated(server, "location / { %s }" % own)
        self.assertNotIn("nginx-add-header", codes(report))
        _, report = self._generated("", "location /x/ { add_header Content-Security-Policy $csp; "
                                        "proxy_pass http://app.internal; }")
        self.assertEqual([c.severity for c in report.caveats if c.code == "nginx-add-header"], ["error"])

    def _rules(self, location: str):
        result, report, _ = self._convert("location /x/ { %s proxy_pass http://app.internal:8080; }" % location)
        assert_structurally_valid(self, result.config)
        rules = plugin(self, result.config, one_proxy(self, result.config, "/x"), "response_transformer")["config"]
        return [(rule["operation"], rule["key"], rule.get("value")) for rule in rules["rules"]], report

    def test_proxied_route_sends_one_value_for_each_header(self):
        rules, report = self._rules("add_header Permissions-Policy camera=() always; "
                                    "add_header permissions-policy usb=() always;")
        self.assertEqual(rules, [("update", "permissions-policy", "camera=()")])
        self.assertIn("nginx-add-header", codes(report, "error"))
        rules, report = self._rules("add_header X-Env a always; add_header X-Env b always;")
        self.assertEqual(rules, [("update", "x-env", "a")])
        self.assertIn("nginx-add-header", codes(report, "warning"))
        self.assertFalse(report.has_errors)
        rules, report = self._rules("add_header X-Frame-Options DENY always; add_header x-frame-options DENY always; "
                                    "add_header X-Env '' always;")
        self.assertEqual(rules, [("update", "x-frame-options", "DENY")])
        self.assertNotIn("nginx-add-header", codes(report))

    def test_hidden_backend_header_is_replaced(self):
        rules, report = self._rules("proxy_hide_header X-Frame-Options; add_header X-Frame-Options DENY always;")
        self.assertEqual(rules, [("remove", "x-frame-options", None), ("update", "x-frame-options", "DENY")])
        self.assertFalse(report.has_errors)

    def _error_messages(self, code: str, locations: str, server_extra: str = ""):
        _, report, _ = self._convert(locations, server_extra)
        return [(c.severity, c.message) for c in report.caveats if c.code == code]

    def test_value_that_may_replace_a_stricter_one_is_an_error(self):
        proxied = "location /x/ { add_header %s always; %s proxy_pass http://app.internal:8080; }"
        for header in ("X-Frame-Options SAMEORIGIN", "Content-Security-Policy \"img-src 'self'\"",
                       "Cache-Control no-cache", "Referrer-Policy 'no-referrer, origin'",
                       "Strict-Transport-Security max-age=60", "Access-Control-Allow-Origin https://b.test"):
            name = header.split()[0]
            with self.subTest(header=header):
                (severity, message), = self._error_messages("nginx-add-header-replaced", proxied % (header, ""))
                self.assertEqual(severity, "error")
                self.assertIn(name.lower(), message)
                self.assertEqual(self._error_messages("nginx-add-header-replaced", proxied % (
                    header, "proxy_hide_header %s;" % name.upper())), [])
                self.assertEqual(len(self._error_messages("nginx-add-header-replaced", proxied % (
                    header, "grpc_hide_header %s;" % name))), 1)
        for header in ("X-Frame-Options deny", "X-Content-Type-Options nosniff", "Referrer-Policy no-referrer",
                       "Cache-Control 'max-age=0, no-store'", "X-Env a", "Access-Control-Allow-Methods GET"):
            with self.subTest(header=header):
                _, report, _ = self._convert(proxied % (header, ""))
                self.assertFalse(report.has_errors)

    def test_replaced_headers_share_one_entry(self):
        routes = " ".join("location /x%d/ { add_header Permissions-Policy usb=(%s) always; %s "
                          "proxy_pass http://app.internal:8080; }"
                          % (index, "" if index else "self", "add_header Referrer-Policy origin always;" * (index == 2))
                          for index in range(3))
        (severity, message), = self._error_messages("nginx-add-header-replaced", routes)
        self.assertEqual(severity, "error")
        self.assertIn("permissions-policy, referrer-policy.", message)
        # Neither an answer of the gateway nor a refused route replaces a value of the backend.
        for location in ("location /x/ { add_header Permissions-Policy usb=() always; deny all; }",
                         "location /x/ { add_header Permissions-Policy usb=() always; if ($a) { return 403; } "
                         "proxy_pass http://app.internal:8080; }"):
            with self.subTest(location=location):
                self.assertEqual(self._error_messages("nginx-add-header-replaced", location), [])

    def test_origin_permission_on_error_answers_is_an_error(self):
        lines = "add_header Access-Control-Allow-Origin '*'%s; add_header Access-Control-Allow-Methods GET%s;"
        routes = " ".join("location /x%d/ { %%s proxy_pass http://app.internal:8080; }" % index for index in range(2))
        without = lines % ("", "")
        (severity, message), = self._error_messages("nginx-add-header-always", routes % (without, without))
        self.assertEqual(severity, "error")
        self.assertIn("access-control-allow-origin, access-control-allow-methods", message)
        always = lines % (" always", " always")
        self.assertEqual(self._error_messages("nginx-add-header-always", routes % (always, always)), [])
        # Other headers stay a warning, for each location.
        entries = self._error_messages("nginx-add-header-always", routes % (without + " add_header X-Env a;", always))
        self.assertEqual(sorted(severity for severity, _message in entries), ["error", "warning"])

    def test_empty_value_clears_a_validator_of_the_backend(self):
        rules, report = self._rules("add_header ETag '' always; add_header last-modified ''; add_header X-Env '';")
        self.assertEqual(rules, [("remove", "etag", None), ("remove", "last-modified", None)])
        self.assertFalse(report.has_errors)

    def test_last_line_for_a_validator_counts(self):
        remove, update = [("remove", "etag", None)], [("update", "etag", "b")]
        for lines, rules, always, other in (
                ("add_header ETag a always; add_header etag '' always;", remove, {}, {}),
                ("add_header ETag a; add_header ETag '' always;", remove, {}, {}),
                ("add_header ETag a always; add_header ETag '';", remove, {}, {"etag": "a"}),
                *((f"add_header ETag {first} always; add_header ETag b always;", update, {"etag": "b"}, {"etag": "b"})
                  for first in ("''", "a", "$a"))):
            with self.subTest(lines=lines):
                found, report = self._rules(lines)
                self.assertEqual(found, rules)
                self.assertNotIn("nginx-add-header", codes(report))
                for status, headers in ((200, always), (500, other)):
                    result, _report, _ = self._convert(f"location = /x {{ {lines} return {status} text; }}")
                    config = plugin(self, result.config, one_proxy(self, result.config, "=/x"), "request_termination")
                    self.assertEqual(config["config"].get("headers", {}), headers)

    def test_cleared_validator_without_always_is_reported(self):
        for lines, reported in (("add_header ETag '';", True), ("add_header Last-Modified '';", True),
                                ("add_header ETag '' always;", False),
                                ("add_header X-Env ''; add_header X-A a always;", False),
                                ("add_header ETag a; add_header ETag '' always;", False),
                                ("add_header ETag ''; proxy_hide_header ETag;", False),
                                ("add_header ETag a; proxy_hide_header ETag;", True)):
            with self.subTest(lines=lines):
                _rules, report = self._rules(lines)
                self.assertEqual("nginx-add-header-always" in codes(report, "warning"), reported)

    def test_hidden_headers_follow_the_proxy_module(self):
        for directive, target, removed in (("proxy_hide_header", "proxy_pass http", True),
                                           ("grpc_hide_header", "proxy_pass http", False),
                                           ("proxy_hide_header", "grpc_pass grpc", False),
                                           ("grpc_hide_header", "grpc_pass grpc", True)):
            with self.subTest(directive=directive, target=target):
                result, report, _ = self._convert("location /x/ { add_header X-Env a always; %s://app.internal:8080; }"
                                                  % target, "%s X-Internal;" % directive)
                self.assertFalse(report.has_errors)
                config = plugin(self, result.config, one_proxy(self, result.config, "/x"), "response_transformer")
                removals = [rule["key"] for rule in config["config"]["rules"] if rule["operation"] == "remove"]
                self.assertEqual(removals, ["x-internal"] if removed else [])

    def test_only_a_lost_restriction_is_an_error(self):
        many = " ".join("add_header X-Env-%d test always;" % index for index in range(32))
        for lost, severity in (("Cache-Control no-store", "error"), ("Cache-Control 'max-age=0, Private'", "error"),
                               ("Cache-Control 'public, max-age=60'", "warning"), ("Origin-Agent-Cluster ?1", "error"),
                               ("Origin-Agent-Cluster ?0", "warning"), ("Document-Policy document-write=?0", "error")):
            name = lost.split()[0]
            for extra in (many, "add_header %s other always;" % name)[:1 if name == "Cache-Control" else 2]:
                with self.subTest(lost=lost, extra=extra[:40]):
                    _, report, _ = self._convert("location /x/ { %s add_header %s always; deny all; }" % (extra, lost))
                    self.assertEqual([c.severity for c in report.caveats if c.code == "nginx-add-header"], [severity])
        for answer in ("deny all;", "proxy_pass http://app.internal:8080;"):
            with self.subTest(answer=answer):  # the value could be no-store
                _, report, _ = self._convert("location /x/ { add_header Cache-Control $cache always; %s }" % answer)
                self.assertIn("nginx-add-header", codes(report, "error"))

    def test_reports_withhold_a_name_that_looks_like_a_token(self):
        name = "testonly0" * 5
        long = "x" * 5000
        for answer, header in (("deny all;", f"{name} {long}"), ("deny all;", f"grpc-{name} a"),
                               ("deny all;", f"{name} a always; add_header {name} b"), ("deny all;", f"{name} $a"),
                               ("proxy_pass http://app.internal;", f"x-ferrum-{name} a"),
                               ("proxy_pass http://app.internal;", f"{name} a; add_header {name} b"),
                               ("proxy_set_header %s \u00e9; proxy_pass http://app.internal;" % name, "X-Env a")):
            with self.subTest(answer=answer[:20], header=header[:60]):
                result, report, _ = self._convert("location /x/ { add_header %s always; %s }" % (header, answer))
                texts = (json.dumps(report.to_json_obj(result.stats, [])), report.to_markdown(result.stats, []))
                for text in texts:
                    self.assertNotIn(name, text)
                    self.assertIn("<redacted>", text)

    def test_lost_headers_share_an_entry(self):
        rules = " ".join("add_header X-Env-%d $request_id always;" % index for index in range(25))
        locations = " ".join("location /x%d/ { deny all; }" % index for index in range(5))
        _, report, _ = self._convert(locations, rules)
        messages = [c.message for c in report.caveats if c.code == "nginx-add-header"]
        self.assertEqual(len(messages), 1)
        self.assertIn("X-Env-0, X-Env-1", messages[0])
        self.assertIn("and 15 more", messages[0])


class NginxBodySizeStreamingTest(unittest.TestCase):
    # #33: NGINX buffers the body and rejects an oversized chunked upload before the backend; Ferrum's body limits
    # stream it up to the limit. A migrated limit must say so, as Traefik and Envoy are refused for the same gap.
    def test_a_migrated_body_limit_reports_the_streaming_difference(self):
        text = textwrap.dedent("""
            events {}
            http {
              server {
                listen 8080;
                location /other/ { proxy_pass http://sink.internal:8080; }
                location /up/ { client_max_body_size 64k; proxy_pass http://sink.internal:8080; }
              }
            }
        """)
        result, report, plan = nginx(text)
        self.assertEqual(plan.settings.max_request_body_bytes, 1024 * 1024)
        up = one_proxy(self, result.config, "/up")
        self.assertEqual(plugin(self, result.config, up, "request_size_limiting")["config"], {"max_bytes": 64 * 1024})
        self.assertIn("nginx-body-size-streaming", codes(report, "warning"))
        caveat = next(c for c in report.caveats if c.code == "nginx-body-size-streaming")
        self.assertIn("chunked", caveat.message)
        self.assertEqual(sum(c.code == "nginx-body-size-streaming" for c in report.caveats), 1)

    def test_no_body_limit_means_no_streaming_caveat(self):
        text = textwrap.dedent("""
            events {}
            http {
              client_max_body_size 0;
              server {
                listen 8080;
                location /up/ { proxy_pass http://sink.internal:8080; }
              }
            }
        """)
        _result, report, plan = nginx(text)
        self.assertIsNone(plan.settings.max_request_body_bytes)
        self.assertNotIn("nginx-body-size-streaming", codes(report))


class NginxSslVerifyDepthTest(unittest.TestCase):
    # ssl_verify_depth bounds the client certificate chain; Ferrum Edge has no such setting (rustls-webpki, at most
    # 6 intermediate CAs). Synthetic paths only: no certificate material is read.
    @staticmethod
    def _conf(server_extra="", http_extra="", verify="on"):
        return f"""
            events {{}}
            http {{
              {http_extra}
              server {{
                listen 443 ssl;
                server_name api.example.test;
                ssl_certificate /etc/synthetic/server.crt;
                ssl_certificate_key /etc/synthetic/server.key;
                ssl_client_certificate /etc/synthetic/client-ca.pem;
                ssl_verify_client {verify};
                {server_extra}
                location /partners/ {{ proxy_pass http://partners.internal:8080; }}
              }}
            }}
        """

    def status(self, result):
        return one_proxy(self, result.config, "/partners")["labels"]["ferrum-migration/status"]

    def test_explicit_depth_below_ferrum_limit_refuses(self):
        for server_extra, http_extra in (("ssl_verify_depth 1;", ""), ("ssl_verify_depth 0;", ""),
                                         ("ssl_verify_depth 5;", ""), ("", "ssl_verify_depth 2;")):
            with self.subTest(server=server_extra, http=http_extra):
                result, report, plan = nginx(self._conf(server_extra, http_extra))
                self.assertEqual(self.status(result), "refused")
                self.assertIn("nginx-ssl-verify-depth", codes(report, "error"))
                self.assertEqual(plan.settings.client_ca_paths, [])

    def test_optional_verification_is_checked_too(self):
        result, report, _plan = nginx(self._conf("ssl_verify_depth 1;", verify="optional"))
        self.assertEqual(self.status(result), "refused")
        self.assertIn("nginx-ssl-verify-depth", codes(report, "error"))

    def test_server_depth_overrides_http_depth(self):
        result, report, _plan = nginx(self._conf("ssl_verify_depth 8;", "ssl_verify_depth 1;"))
        self.assertEqual(self.status(result), "migrated")
        self.assertIn("nginx-ssl-verify-depth", codes(report, "warning"))
        self.assertNotIn("nginx-ssl-verify-depth", codes(report, "error"))

    def test_depth_at_or_above_ferrum_limit_migrates(self):
        for depth in (6, 10):
            with self.subTest(depth=depth):
                result, report, plan = nginx(self._conf(f"ssl_verify_depth {depth};"))
                self.assertEqual(self.status(result), "migrated")
                self.assertFalse(report.has_errors)
                self.assertEqual(plan.settings.client_ca_paths, ["/etc/synthetic/client-ca.pem"])
                # Deeper than Ferrum's limit is stricter in Ferrum and only reported then.
                self.assertEqual("nginx-ssl-verify-depth" in codes(report, "warning"), depth > 6)

    def test_implicit_default_depth_refuses(self):
        # NGINX's default ssl_verify_depth 1 is the same control as an explicit one.
        result, report, plan = nginx(self._conf())
        self.assertEqual(self.status(result), "refused")
        self.assertIn("nginx-ssl-verify-depth", codes(report, "error"))
        self.assertEqual(plan.settings.client_ca_paths, [])

    def test_invalid_depth_refuses(self):
        for value in ("deep", "-1"):
            with self.subTest(value=value):
                result, report, _plan = nginx(self._conf(f"ssl_verify_depth {value};"))
                self.assertEqual(self.status(result), "refused")
                self.assertIn("nginx-ssl-verify-depth", codes(report, "error"))

    def test_depth_without_client_verification_is_inert(self):
        result, report, _plan = nginx(self._conf("ssl_verify_depth 1;", verify="off"))
        self.assertEqual(self.status(result), "migrated")
        self.assertNotIn("nginx-ssl-verify-depth", codes(report))

    def test_optional_no_ca_still_enforces_the_depth(self):
        # A too-long chain is not one of the verification errors optional_no_ca tolerates.
        result, report, _plan = nginx(self._conf("ssl_verify_depth 1;", verify="optional_no_ca"))
        self.assertEqual(self.status(result), "refused")
        self.assertIn("nginx-ssl-verify-depth", codes(report, "error"))

    def test_unknown_ssl_and_gzip_directives_are_not_skipped(self):
        for directive in ("ssl_future_client_policy strict;", "gzip_future on;"):
            with self.subTest(directive=directive):
                result, report, _plan = nginx(self._conf(f"ssl_verify_depth 6; {directive}"))
                self.assertEqual(self.status(result), "refused")
                self.assertTrue(report.has_errors)

    def test_known_harmless_ssl_directives_still_migrate(self):
        extra = ("ssl_verify_depth 6; ssl_session_ticket_key /etc/synthetic/ticket.key; ssl_stapling_file "
                 "/etc/synthetic/ocsp.der; ssl_certificate_cache max=10; gzip_static on;")
        result, report, _plan = nginx(self._conf(extra))
        self.assertEqual(self.status(result), "migrated")
        self.assertFalse(report.has_errors)


class NginxUpstreamNameCaseTest(unittest.TestCase):
    # #39: NGINX resolves `proxy_pass http://pool` to `upstream Pool` (names compare ASCII case-insensitively), so the
    # pool must not turn into a direct host on port 80.
    @staticmethod
    def _convert(upstreams: str, target: str):
        conf = textwrap.dedent("""\
            events {}
            http {
              %s
              server {
                listen 127.0.0.1:18080;
                location / { proxy_pass %s; }
              }
            }
            """) % (upstreams, target)
        return migrate("nginx", conf, fmt="nginx")

    POOL = "upstream Pool { server 127.0.0.1:18081; server 127.0.0.1:18082; }"

    def test_both_spellings_resolve_to_the_upstream_block(self):
        for target in ("http://Pool", "http://pool", "http://POOL"):
            with self.subTest(target=target):
                result, _, _ = self._convert(self.POOL, target)
                proxy = one_proxy(self, result.config, "/")
                self.assertNotIn("backend_host", proxy)
                upstream = upstream_of(result.config, proxy)
                self.assertEqual(upstream["name"], "Pool")
                self.assertEqual([(t["host"], t["port"]) for t in upstream["targets"]],
                                 [("127.0.0.1", 18081), ("127.0.0.1", 18082)])

    def test_mixed_spellings_share_one_upstream(self):
        conf = textwrap.dedent("""\
            events {}
            http {
              upstream Pool { server 127.0.0.1:18081; server 127.0.0.1:18082; }
              server {
                listen 127.0.0.1:18080;
                location /a/ { proxy_pass http://pool; }
                location /b/ { proxy_pass http://POOL; }
              }
            }
            """)
        result, _, _ = migrate("nginx", conf, fmt="nginx")
        self.assertEqual(len(result.config["upstreams"]), 1)

    def test_direct_hostname_control(self):
        result, _, _ = self._convert(self.POOL, "http://api.example.com")
        proxy = one_proxy(self, result.config, "/")
        self.assertEqual((proxy["backend_host"], proxy["backend_port"]), ("api.example.com", 80))

    def test_case_only_duplicate_group_is_rejected(self):
        # NGINX refuses to start: `duplicate upstream "pool"`.
        with self.assertRaises(InputError):
            self._convert(self.POOL + " upstream pool { server 127.0.0.1:18083; }", "http://pool")


class NginxRequestHeaderTest(unittest.TestCase):
    """proxy_set_header rules, and the request headers NGINX drops for the underscore in their name."""

    def convert(self, *headers, http="", server="listen 80;", other=""):
        location = " ".join(f"proxy_set_header {header};" for header in headers)
        result, report, _ = nginx(f"http {{ {http} server {{ {server} server_name app.example.test; "
                                  f"location / {{ {location} proxy_pass http://app.internal:8080; }} }} {other} }}")
        assert_structurally_valid(self, result.config)
        [(status, proxy)] = [(p["labels"]["ferrum-migration/status"], p) for p in result.config["proxies"]
                             if p.get("backend_host") == "app.internal"
                             or p["labels"]["ferrum-migration/status"] == "refused"]
        rules = [(rule["operation"], rule["key"], rule.get("value")) for item in plugins_of(result.config, proxy)
                 if item["plugin_name"] == "request_transformer" for rule in item["config"]["rules"]]
        return status, rules, report

    def underscore_severities(self, report):
        return [c.severity for c in report.caveats if c.code == "nginx-underscore-headers"]

    def test_one_rule_covers_the_underscore_spellings(self):
        # Ferrum removes X_Role when a rule names X-Role, so no rule per spelling is needed.
        status, rules, report = self.convert('X-Remote-User ""', "X-Role public", 'X-A-B-C-D-E-F-G ""')
        self.assertEqual(status, "migrated")
        self.assertEqual(rules, [("remove", "x-remote-user", None), ("update", "x-role", "public"),
                                 ("remove", "x-a-b-c-d-e-f-g", None)])
        self.assertEqual(self.underscore_severities(report), ["warning"])

    def test_headers_ferrum_sets_need_no_rule(self):
        status, rules, _report = self.convert("X-Forwarded-For $proxy_add_x_forwarded_for", "X-Real-IP $remote_addr")
        self.assertEqual((status, rules), ("migrated", []))

    def test_spelling_with_its_own_directive_keeps_its_value(self):
        _status, rules, report = self.convert("X-Role public", "X_Role internal")
        self.assertEqual(rules, [("update", "x-role", "public"), ("update", "x_role", "internal")])
        self.assertNotIn("request-header-spellings", codes(report))

    def test_accepted_underscore_names_are_reported_as_a_note(self):
        for http, server, other in (
            ("underscores_in_headers on;", "listen 80;", ""),
            ("ignore_invalid_headers off;", "listen 80;", ""),
            ("", "listen 80; underscores_in_headers on;", ""),
        ):
            with self.subTest(http=http, server=server):
                _status, rules, report = self.convert('X-Remote-User ""', http=http, server=server, other=other)
                self.assertEqual(rules, [("remove", "x-remote-user", None)])
                self.assertEqual(self.underscore_severities(report), ["info"])
        # One server that drops them decides for all: NGINX may read the default server's setting.
        for http, setting in (("", ""), ("underscores_in_headers on;", "underscores_in_headers off;")):
            other = f"server {{ listen 80; server_name b.example.test; {setting} return 204; }}"
            with self.subTest(http=http, other=other):
                _status, _rules, report = self.convert('X-Remote-User ""', http=http, other=other,
                                                       server="listen 80; underscores_in_headers on;")
                self.assertEqual(self.underscore_severities(report), ["warning"])

    def test_forwarding_headers_ferrum_does_not_generate_are_translated(self):
        for header, rule in (
            ('Forwarded ""', ("remove", "forwarded", None)),
            ('X-Forwarded-Prefix ""', ("remove", "x-forwarded-prefix", None)),
            ("X-Forwarded-Prefix /app", ("update", "x-forwarded-prefix", "/app")),
            ("X-Forwarded-Port 443", ("update", "x-forwarded-port", "443")),
            ("X-Forwarded-Port $server_port", ("update", "x-forwarded-port", "8088")),
            ("X-Port $server_port", ("update", "x-port", "8088")),
            ("X-Forwarded-Port $http_x_forwarded_port", ("update", "x-forwarded-port", "$(header.x-forwarded-port)")),
            ('X-Real-IP ""', ("remove", "x-real-ip", None)),
        ):
            with self.subTest(header=header):
                status, rules, report = self.convert(header, server="listen 8088;")
                self.assertEqual(status, "migrated")
                self.assertIn(rule, rules)
                self.assertNotIn("nginx-forwarded-headers", codes(report))

    def test_forwarding_value_that_is_not_reproduced_removes_the_header(self):
        # $server_port differs between the listeners of this server; $scheme inside a value is not translated.
        both = "listen 80; listen 443 ssl; ssl_certificate /etc/synthetic/server.crt; " \
               "ssl_certificate_key /etc/synthetic/server.key;"
        for header, name in (("X-Forwarded-Port $server_port", "x-forwarded-port"),
                             ('Forwarded "proto=$scheme"', "forwarded")):
            with self.subTest(header=header):
                status, rules, report = self.convert(header, server=both)
                self.assertEqual(status, "migrated")
                self.assertEqual([rule for rule in rules if rule[1] == name], [("remove", name, None)])
                self.assertIn("nginx-forwarded-headers", codes(report, "warning"))
        # Any other header keeps refusing the route.
        self.assertEqual(self.convert("X-Port $server_port", server=both)[0], "refused")

    def test_request_id_is_generated(self):
        # Ferrum resolves $(request_id) only on a route with a correlation_id plugin.
        result, _report, _ = nginx("""
            server {
                listen 80;
                location /ids {
                    proxy_set_header X-Request-Id $request_id;
                    proxy_set_header X-Trace $request_id;
                    proxy_pass http://ids.internal:8080;
                }
                location /plain { proxy_set_header X-Role public; proxy_pass http://plain.internal:8080; }
            }
        """)
        assert_structurally_valid(self, result.config)
        ids = one_proxy(self, result.config, "/ids")
        self.assertEqual(ids["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, ids, "correlation_id")["config"], {
            "header_name": "x-request-id", "echo_downstream": False, "inbound_policy": "generate"})
        rules = plugin(self, result.config, ids, "request_transformer")["config"]["rules"]
        self.assertIn({"operation": "update", "target": "header", "key": "x-trace", "value": "$(request_id)"}, rules)
        plain = one_proxy(self, result.config, "/plain")
        self.assertNotIn("correlation_id", [p["plugin_name"] for p in plugins_of(result.config, plain)])

    def test_request_id_in_a_header_ferrum_cannot_write_it_to_refuses(self):
        self.assertEqual(self.convert("X-Request-Id $request_id")[0], "migrated")
        self.assertEqual(self.convert("traceparent $request_id")[0], "refused")


class NginxUnrepresentableAccessTest(unittest.TestCase):
    """Access rules, limits and location matching that Ferrum cannot reproduce refuse the location."""

    PASS = "proxy_pass http://app.internal:8080;"

    def _refusal(self, location, listen_path, server="", http=""):
        result, report, _ = nginx(f"""
            http {{
                {http}
                server {{ listen 80; {server} {location} location = /open {{ {self.PASS} }} }}
            }}
        """, nginx_bare_addresses_asserted=True)
        proxy = one_proxy(self, result.config, listen_path)
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(plugin(self, result.config, proxy, "request_termination")["config"]["status_code"], 503)
        return " ".join(c.message for c in report.caveats if c.code == "route-refused" and "/open" not in c.ref)

    def test_satisfy_any_is_never_read_as_satisfy_all(self):
        rules = "allow 10.0.0.0/8; deny all; auth_basic staff; auth_basic_user_file /etc/synthetic/htpasswd;"
        self.assertIn("satisfy any", self._refusal(f"location /in {{ satisfy any; {rules} {self.PASS} }}", "/in"))
        self.assertIn("satisfy any", self._refusal(f"location /in {{ {self.PASS} }}", "/in", f"satisfy any; {rules}"))
        # With satisfy all, NGINX's default, both controls apply, as they do in Ferrum.
        result, _report, _ = nginx(f"server {{ listen 80; location /in {{ satisfy all; {rules} {self.PASS} }} }}",
                                   nginx_bare_addresses_asserted=True)
        proxy = one_proxy(self, result.config, "/in")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, proxy, "ip_restriction")["config"], {"allow": ["10.0.0.0/8"]})
        plugin(self, result.config, proxy, "basic_auth")

    def test_limit_req_that_cannot_be_enforced_refuses_the_location(self):
        location = f"location /api {{ limit_req zone=z; {self.PASS} }}"
        for http, reason in (
                ("", "limit_req references an unknown zone"),
                ("limit_req_zone $http_x_tenant zone=z:1m rate=10r/s;", "zone key or rate"),
                ("limit_req_zone $binary_remote_addr zone=z:1m rate=ten;", "zone key or rate"),
                ("limit_req_zone $binary_remote_addr zone=z:1m rate=10r/s; limit_req_dry_run on;",
                 "limit_req_dry_run")):
            with self.subTest(http=http):
                self.assertIn(reason, self._refusal(location, "/api", http=http))

    def test_regex_with_top_level_alternation_is_not_anchored_as_one_branch(self):
        # Ferrum anchors the whole pattern, whereas each branch of ^/admin|/internal has its own (or no) anchor.
        self.assertIn("top-level alternation",
                      self._refusal(f"location ~ ^/admin|/internal {{ {self.PASS} }}", "~^/admin|/internal"))
        result, _report, _ = nginx(f"server {{ listen 80; location ~ ^/(admin|internal)/x$ {{ {self.PASS} }} }}")
        self.assertEqual(live_routes(result.config), [("~/(admin|internal)/x", [])])

    def test_nested_location_refuses_its_parent(self):
        # The nested block has its own access rules; the parent's route would answer its requests without them.
        self.assertIn("nested locations", self._refusal(
            f"location /docs {{ {self.PASS} location /docs/private {{ deny all; }} }}", "/docs"))

    def test_malformed_structure_is_rejected(self):
        for text, reason in (
                ("http { server { listen 80;", "missing '}'"),
                ("http { } }", "unexpected '}'"),
                ("http { server { listen 80 } }", "missing ';'"),
                ('http { server { server_name "a; } }', "unterminated quoted string"),
                ("http { } http { }", "more than one http block"),
                ("location / { return 200; }", "must be inside a server block")):
            with self.subTest(text=text):
                with self.assertRaises(InputError) as caught:
                    nginx(text)
                self.assertIn(reason, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
