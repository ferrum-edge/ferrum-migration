"""Forwarded-path composition and client-IP settings, as resolved from Ferrum Edge source.

Ferrum forwards ``backend_path`` followed by the request path after the proxy's listen path, joined with
exactly one ``/`` (inserted when neither side has one, the remainder's dropped when both do; Ferrum Edge
v1.5.0 ``with_backend_path_parts`` / ``backend_path_layout`` in ``src/proxy/mod.rs``). The emitter forms
the listen path from a source prefix minus one trailing ``/``. Each source derives the ``backend_path`` that
reproduces its own composition, and reports a composition it cannot reproduce.
"""

import textwrap
import unittest

import yaml

from helpers import codes, migrate, one_proxy

from ferrum_migration.envprofile import render, render_env
from ferrum_migration.sources.common import replaced_prefix_backend_path, replaced_prefix_keeps_double_slash
from test_envoy import bootstrap_with_routes


def join(backend_path: str | None, remaining: str) -> str:
    """Edge's join of a backend path and the forwarded remainder (mirror of backend_path_layout)."""
    backend = backend_path or ""
    if not backend and not remaining:
        return "/"
    if backend.endswith("/") and remaining.startswith("/"):
        remaining = remaining[1:]  # exactly one '/' between them (Ferrum Edge v1.5.0, issue #7567)
    combined = backend + ("/" if backend and remaining and not backend.endswith("/")
                          and not remaining.startswith("/") else "") + remaining
    return combined if combined.startswith("/") else "/" + combined


def compose(listen_path: str, backend_path: str | None, request: str) -> str:
    """Edge's forwarded path for a strip_listen_path prefix proxy."""
    return join(backend_path, request[len(listen_path):])


def nginx(text):
    return migrate("nginx", textwrap.dedent(text), fmt="nginx")


class ReplacedPrefixTest(unittest.TestCase):
    """The helper reproduces "replace the matched prefix" (NGINX URI, Envoy prefix_rewrite, Istio rewrite)."""

    CASES = [
        # (source prefix, rewrite, requests)
        ("/api/", "/v1/", ["/api/x", "/api/"]),
        ("/api", "/v1", ["/api/x", "/api"]),
        ("/api/", "/", ["/api/x", "/api/"]),
        ("/", "/v1/", ["/x", "/"]),
    ]

    def test_exact_reproduction(self):
        for prefix, rewrite, requests in self.CASES:
            backend, exact = replaced_prefix_backend_path("prefix", prefix, rewrite)
            self.assertTrue(exact, (prefix, rewrite))
            listen = prefix[:-1] if prefix != "/" and prefix.endswith("/") else prefix
            for request in requests:
                with self.subTest(prefix=prefix, rewrite=rewrite, request=request):
                    source = rewrite + request[len(prefix):]
                    self.assertEqual(compose(listen, backend, request), source)

    def test_slash_mismatch_is_reported_as_inexact(self):
        self.assertEqual(replaced_prefix_backend_path("prefix", "/api/", "/v1"), ("/v1", False))
        self.assertEqual(replaced_prefix_backend_path("prefix", "/", "/v1"), ("/v1", False))
        self.assertEqual(replaced_prefix_backend_path("exact", "/e", "/x/"), ("/x/", True))
        for prefix, rewrite in (("/api/", "/v1"), ("/", "/v1")):
            self.assertFalse(replaced_prefix_keeps_double_slash("prefix", prefix, rewrite), (prefix, rewrite))

    def test_kept_double_slash_is_reported_as_inexact(self):
        # The source keeps both slashes (/v1/ + /x = /v1//x); Ferrum Edge v1.5.0 joins them with one.
        for prefix, rewrite in (("/api", "/v1/"), ("/api", "/")):
            with self.subTest(prefix=prefix, rewrite=rewrite):
                backend, exact = replaced_prefix_backend_path("prefix", prefix, rewrite)
                self.assertEqual((backend, exact), (rewrite, False))
                self.assertTrue(replaced_prefix_keeps_double_slash("prefix", prefix, rewrite))
                self.assertNotEqual(compose(prefix, backend, prefix + "/x"), rewrite + "/x")
                self.assertEqual(compose(prefix, backend, prefix), rewrite)  # the bare prefix still matches
        self.assertFalse(replaced_prefix_keeps_double_slash("exact", "/e", "/x/"))


class NginxPathTest(unittest.TestCase):
    def test_trailing_slashes_follow_nginx(self):
        result, report, _plan = nginx("""
            server { listen 80; server_name app.example.test;
              location /svc/ { proxy_pass http://a.internal:8080/inner/; }
              location = /exact { proxy_pass http://a.internal:8080/target/; }
            }
            """)
        svc = one_proxy(self, result.config, "/svc")
        self.assertEqual(svc["backend_path"], "/inner")
        self.assertEqual(compose("/svc", svc["backend_path"], "/svc/"), "/inner/")  # was /inner before the fix
        exact = one_proxy(self, result.config, "=/exact")
        self.assertEqual(exact["backend_path"], "/target/")
        self.assertNotIn("nginx-exact-rewrite", codes(report))
        self.assertNotIn("nginx-slash-mismatch", codes(report))

    def test_missing_slash_in_uri_is_reported(self):
        _result, report, _plan = nginx("""
            server { listen 80; server_name app.example.test;
              location /svc/ { proxy_pass http://a.internal:8080/inner; } }
            """)
        self.assertIn("nginx-slash-mismatch", codes(report))

    def test_kept_double_slash_in_uri_is_reported(self):
        # NGINX forwards /dbl/x as /deep//x; Ferrum Edge v1.5.0 forwards /deep/x.
        result, report, _plan = nginx("""
            server { listen 80; server_name app.example.test;
              location /dbl { proxy_pass http://a.internal:8080/deep/; } }
            """)
        proxy = one_proxy(self, result.config, "/dbl")
        self.assertEqual(proxy["backend_path"], "/deep/")
        self.assertEqual(compose("/dbl", proxy["backend_path"], "/dbl"), "/deep/")
        self.assertEqual(compose("/dbl", proxy["backend_path"], "/dbl/x"), "/deep/x")
        mismatches = [c for c in report.caveats if c.code == "nginx-slash-mismatch"]
        self.assertEqual(len(mismatches), 1)
        self.assertIn("/v1//x", mismatches[0].message)


class EnvoyPathTest(unittest.TestCase):
    def test_prefix_rewrite(self):
        doc = bootstrap_with_routes([
            {"name": "a", "match": {"prefix": "/api/"}, "route": {"cluster": "c", "prefix_rewrite": "/v1/"}},
            {"name": "b", "match": {"path_separated_prefix": "/raw"}, "route": {"cluster": "c", "prefix_rewrite": "/"}},
        ])
        result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "/api", "app.example.test")["backend_path"], "/v1")
        raw = one_proxy(self, result.config, "/raw", "app.example.test")
        self.assertEqual(raw["backend_path"], "/")
        # Envoy: "/" + "/x" = "//x"; Ferrum Edge v1.5.0 joins with one slash, which is reported.
        self.assertEqual(compose("/raw", raw["backend_path"], "/raw/x"), "/x")
        self.assertIn("envoy-rewrite-slash", codes(report))
        self.assertNotIn("envoy-exact-rewrite", codes(report))

    def test_empty_rewrite_is_unset_and_empty_prefix_prepends(self):
        doc = bootstrap_with_routes([
            {"name": "keep", "match": {"prefix": "/keep"}, "route": {"cluster": "c", "prefix_rewrite": ""}},
            {"name": "all", "match": {"prefix": ""}, "route": {"cluster": "c", "prefix_rewrite": "/v1/"}},
        ])
        result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
        keep = one_proxy(self, result.config, "/keep", "app.example.test")
        self.assertFalse(keep["strip_listen_path"])  # Envoy: an empty prefix_rewrite is unset
        self.assertNotIn("backend_path", keep)
        catch_all = one_proxy(self, result.config, "/", "app.example.test")
        self.assertFalse(catch_all["strip_listen_path"])  # the empty matched prefix is replaced: no stripping
        # Envoy: "/v1/" + "/x" = "/v1//x". Ferrum joins the backend path and the unstripped path (which always
        # starts with '/') with one slash, so the backend path carries the extra one.
        self.assertEqual(catch_all["backend_path"], "/v1//")
        self.assertEqual(join(catch_all["backend_path"], "/x"), "/v1//x")
        self.assertEqual(join(catch_all["backend_path"], "/"), "/v1//")
        self.assertNotIn("envoy-rewrite-slash", codes(report))

    def test_proxy_protocol_options(self):
        def listener_with(config):
            doc = bootstrap_with_routes([{"name": "r", "match": {"prefix": "/"}, "route": {"cluster": "c"}}])
            doc["static_resources"]["listeners"][0]["listener_filters"] = [{
                "name": "envoy.filters.listener.proxy_protocol",
                "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3."
                                          "ProxyProtocol", **config}}]
            result, report, plan = migrate("envoy", yaml.safe_dump(doc))
            return render("file", "envoy", plan.settings, result.tls_only, result.basic_auth_used,
                          "resources.yaml").splitlines(), report

        lines, report = listener_with({"allow_requests_without_proxy_protocol": True})
        self.assertFalse([line for line in lines if line.startswith("# FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP=")])
        self.assertIn("envoy-proxy-protocol-optional", codes(report))
        lines, _report = listener_with({"disallowed_versions": ["V1"]})
        self.assertIn("# FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP=v2", lines)
        lines, _report = listener_with({})
        self.assertIn("# FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP=auto", lines)


class TraefikPathTest(unittest.TestCase):
    def convert(self, middlewares, rule):
        doc = {"http": {
            "routers": {"r": {"rule": rule, "service": "s", "middlewares": list(middlewares)}},
            "middlewares": middlewares,
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:8080"}]}}}}}
        return migrate("traefik", yaml.safe_dump(doc), traefik_controls_asserted=True)

    def test_strip_prefix_below_a_trailing_slash_route(self):
        result, _report, _plan = self.convert({"strip": {"stripPrefix": {"prefixes": ["/api"]}}},
                                              "PathPrefix(`/api/v1/`)")
        proxy = one_proxy(self, result.config, "/api/v1")
        self.assertEqual(proxy["backend_path"], "/v1")
        self.assertEqual(compose("/api/v1", proxy["backend_path"], "/api/v1/x"), "/v1/x")  # Traefik: "/v1/x"

    def test_add_prefix_keeps_its_trailing_slash(self):
        result, report, _plan = self.convert({"add": {"addPrefix": {"prefix": "/v1/"}}}, "PathPrefix(`/api`)")
        proxy = one_proxy(self, result.config, "/api")
        # Traefik: "/v1/" + "/api/x" = "/v1//api/x". Ferrum joins the backend path and the unstripped path with
        # one slash, so the backend path carries the extra one.
        self.assertEqual(proxy["backend_path"], "/v1//")
        self.assertEqual(join(proxy["backend_path"], "/api/x"), "/v1//api/x")
        self.assertNotIn("traefik-path-composition", codes(report))

    def test_strip_and_add_with_a_trailing_slash_is_reported(self):
        # Traefik: /api/x -> strip /api -> /x -> add /v1/ -> /v1//x; Ferrum Edge v1.5.0 forwards /v1/x.
        result, report, _plan = self.convert({"strip": {"stripPrefix": {"prefixes": ["/api"]}},
                                              "add": {"addPrefix": {"prefix": "/v1/"}}}, "PathPrefix(`/api`)")
        proxy = one_proxy(self, result.config, "/api")
        self.assertEqual(compose("/api", proxy["backend_path"], "/api/x"), "/v1/x")
        self.assertIn("traefik-path-composition", codes(report))

    def test_strip_and_add_with_a_doubled_slash_is_representable(self):
        # Traefik: /api/orders/x -> strip /api -> /orders/x -> add /v1/ -> /v1//orders/x. Edge appends the
        # backend path verbatim, so the empty segment is emitted, not refused.
        result, report, _plan = self.convert({"strip": {"stripPrefix": {"prefixes": ["/api"]}},
                                              "add": {"addPrefix": {"prefix": "/v1/"}}}, "PathPrefix(`/api/orders`)")
        proxy = one_proxy(self, result.config, "/api/orders")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(proxy["backend_path"], "/v1//orders")
        self.assertEqual(compose("/api/orders", proxy["backend_path"], "/api/orders/x"), "/v1//orders/x")
        self.assertNotIn("traefik-path-composition", codes(report))

    def test_bare_route_path_follows_force_slash(self):
        middlewares = {"strip": {"stripPrefix": {"prefixes": ["/api"]}}, "add": {"addPrefix": {"prefix": "/v1"}}}
        # forceSlash false (Traefik v3.8 default): /api strips to "" and /v1 + "" = /v1, exactly as Ferrum.
        result, report, _plan = self.convert(middlewares, "PathPrefix(`/api`)")
        proxy = one_proxy(self, result.config, "/api")
        self.assertEqual(compose("/api", proxy["backend_path"], "/api"), "/v1")
        self.assertEqual(compose("/api", proxy["backend_path"], "/api/x"), "/v1/x")
        self.assertNotIn("traefik-path-composition", codes(report))
        # forceSlash true: /api strips to "/" and Traefik sends /v1/, which Ferrum cannot (it sends /v1).
        middlewares["strip"]["stripPrefix"]["forceSlash"] = True
        _result, report, _plan = self.convert(middlewares, "PathPrefix(`/api`)")
        self.assertIn("traefik-path-composition", codes(report))

    def test_force_slash_on_an_exact_route_is_exact(self):
        middlewares = {"strip": {"stripPrefix": {"prefixes": ["/api"], "forceSlash": True}},
                       "add": {"addPrefix": {"prefix": "/v1"}}}
        result, report, _plan = self.convert(middlewares, "Path(`/api`)")
        proxy = one_proxy(self, result.config, "=/api")
        self.assertEqual(proxy["backend_path"], "/v1/")  # Traefik: /v1 + "/" (forceSlash)
        self.assertNotIn("traefik-path-composition", codes(report))


class KongPathTest(unittest.TestCase):
    def test_service_path_trailing_slash_follows_path_handling_v0(self):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080/v1/
                routes: [{name: r, paths: [/orders]}]
            """)
        result, _report, _plan = migrate("kong", text)
        proxy = one_proxy(self, result.config, "/orders")
        self.assertEqual(proxy["backend_path"], "/v1")
        # Kong v0: "/orders" -> "/v1", "/orders/x" -> "/v1/x"
        self.assertEqual(compose("/orders", proxy["backend_path"], "/orders"), "/v1")
        self.assertEqual(compose("/orders", proxy["backend_path"], "/orders/x"), "/v1/x")

    def kong(self, route):
        text = textwrap.dedent("""
            _format_version: "3.0"
            services:
              - name: s
                url: http://s.internal:8080/v1
                routes: [ROUTE]
            """).replace("ROUTE", route)
        return migrate("kong", text)

    def test_unstripped_root_request_is_reported(self):
        # Kong v0 forwards "/" as /v1 wherever Ferrum would not strip the root slash (it sends /v1/).
        for route in ("{name: r, paths: [/], strip_path: false}",
                      "{name: r, hosts: [app.example.test]}",
                      "{name: r, hosts: [app.example.test], strip_path: false}",
                      '{name: r, paths: ["~^/$"], strip_path: false}'):
            with self.subTest(route=route):
                _result, report, _plan = self.kong(route)
                self.assertIn("kong-path-composition", codes(report))

    def test_stripped_root_route_is_exact(self):
        # paths: [/] with strip: Kong and Ferrum both strip "/" and forward /v1 for "/".
        _result, report, _plan = self.kong("{name: r, paths: [/]}")
        self.assertNotIn("kong-path-composition", codes(report))


class IstioRouteSemanticsTest(unittest.TestCase):
    def convert(self, annotations):
        meta = {"name": "app", "namespace": "default"}
        if annotations:
            meta["annotations"] = annotations
        docs = [
            {"apiVersion": "networking.istio.io/v1", "kind": "Gateway", "metadata": {"name": "gw", "namespace": "default"},
             "spec": {"servers": [{"port": {"number": 80, "name": "http", "protocol": "HTTP"},
                                   "hosts": ["app.example.test"]}]}},
            {"apiVersion": "networking.istio.io/v1", "kind": "VirtualService", "metadata": meta,
             "spec": {"hosts": ["app.example.test"], "gateways": ["gw"], "http": [
                 {"name": "api", "match": [{"uri": {"prefix": "/api/"}}],
                  "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]},
                 {"name": "rest", "route": [{"destination": {"host": "web.default.svc.cluster.local", "port": {"number": 8080}}}]}]}},
        ]
        return migrate("istio", yaml.safe_dump_all(docs))

    def test_generated_virtual_service_uses_segment_prefixes(self):
        result, report, plan = self.convert({"internal.istio.io/route-semantics": "gateway"})
        api = [r for r in plan.routes if r.name == "api"][0]
        self.assertEqual((api.kind, api.path, api.prefix_semantics), ("prefix", "/api", "segment"))
        self.assertIn("/api", [p.get("listen_path") for p in result.config["proxies"]])
        self.assertNotIn("prefix-string-siblings", codes(report))

    def test_disjoint_segment_prefixes_both_forward(self):
        # /api before /apix: Istio's path-separated prefixes (and Ferrum's segments) never share a request.
        docs = [
            {"apiVersion": "networking.istio.io/v1", "kind": "Gateway", "metadata": {"name": "gw", "namespace": "default"},
             "spec": {"servers": [{"port": {"number": 80, "name": "http", "protocol": "HTTP"},
                                   "hosts": ["app.example.test"]}]}},
            {"apiVersion": "networking.istio.io/v1", "kind": "VirtualService",
             "metadata": {"name": "app", "namespace": "default",
                          "annotations": {"internal.istio.io/route-semantics": "ingress"}},
             "spec": {"hosts": ["app.example.test"], "gateways": ["gw"], "http": [
                 {"name": "api", "match": [{"uri": {"prefix": "/api"}}],
                  "route": [{"destination": {"host": "api.default.svc.cluster.local", "port": {"number": 8080}}}]},
                 {"name": "apix", "match": [{"uri": {"prefix": "/apix"}}],
                  "route": [{"destination": {"host": "apix.default.svc.cluster.local", "port": {"number": 8080}}}]}]}},
        ]
        result, _report, _plan = migrate("istio", yaml.safe_dump_all(docs))
        for path in ("/api", "/apix"):
            proxy = one_proxy(self, result.config, path, "app.example.test")
            self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated", path)

    def test_ordinary_virtual_service_keeps_string_prefixes(self):
        _result, _report, plan = self.convert(None)
        api = [r for r in plan.routes if r.name == "api"][0]
        self.assertEqual(api.prefix_semantics, "string")


class ClientIpSettingsTest(unittest.TestCase):
    def conf(self, text):
        result, report, plan = nginx(text)
        return render("file", "nginx", plan.settings, result.tls_only, result.basic_auth_used, "resources.yaml"), \
            report

    def test_trusted_proxies_are_ips_or_cidrs_only(self):
        conf, report = self.conf("""
            http {
              set_real_ip_from 10.0.0.1;
              set_real_ip_from 192.168.1.5/24;
              set_real_ip_from unix:;
              set_real_ip_from proxy.example.test;
              real_ip_header X-Forwarded-For;
              real_ip_recursive on;
              server { listen 80; server_name app.example.test; location / { proxy_pass http://a.internal:8080; } }
            }
            """)
        self.assertIn("# FERRUM_TRUSTED_PROXIES=10.0.0.1,192.168.1.0/24", conf.splitlines())
        self.assertNotIn("FERRUM_REAL_IP_HEADER", conf)
        self.assertIn("nginx-real-ip-source", codes(report))

    def test_forwarded_for_without_recursion_is_not_suggested(self):
        # real_ip_recursive off (default): NGINX uses the last XFF address even when trusted; Ferrum skips it.
        conf, report = self.conf("""
            http {
              set_real_ip_from 10.0.0.0/8;
              real_ip_header X-Forwarded-For;
              server { listen 80; server_name app.example.test; location / { proxy_pass http://a.internal:8080; } }
            }
            """)
        self.assertNotIn("FERRUM_TRUSTED_PROXIES=", conf)
        self.assertIn("nginx-real-ip-recursive", codes(report))

    def test_default_header_is_x_real_ip(self):
        conf, report = self.conf("""
            http {
              set_real_ip_from 10.0.0.0/8;
              server { listen 80; server_name app.example.test; location / { proxy_pass http://a.internal:8080; } }
            }
            """)
        lines = conf.splitlines()
        self.assertIn("# FERRUM_REAL_IP_HEADER=X-Real-IP", lines)
        self.assertIn("# FERRUM_TRUSTED_PROXIES=10.0.0.0/8", lines)
        self.assertIn("nginx-real-ip-fallback", codes(report))

    def test_proxy_protocol_real_ip_source(self):
        conf, _report = self.conf("""
            http {
              set_real_ip_from 10.0.0.0/8;
              real_ip_header proxy_protocol;
              server { listen 80 proxy_protocol; server_name app.example.test;
                       location / { proxy_pass http://a.internal:8080; } }
            }
            """)
        lines = conf.splitlines()
        self.assertIn("# FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS=10.0.0.0/8", lines)
        self.assertNotIn("FERRUM_TRUSTED_PROXIES=", conf)

    def test_real_ip_header_and_proxy_protocol(self):
        conf, _report = self.conf("""
            http {
              set_real_ip_from 10.0.0.0/8;
              real_ip_header X-Real-IP;
              server { listen 80 proxy_protocol; server_name app.example.test;
                       location / { proxy_pass http://a.internal:8080; } }
            }
            """)
        lines = conf.splitlines()
        self.assertIn("# FERRUM_REAL_IP_HEADER=X-Real-IP", lines)
        self.assertIn("# FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP=auto", lines)
        self.assertNotIn("# FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP=true", lines)


class RealIpScopeTest(unittest.TestCase):
    """NGINX resolves the client address from trusted proxies (ngx_http_realip_module) before the access and
    limit_req phases; Ferrum's ip_restriction and IP rate limits use the socket peer unless FERRUM_TRUSTED_PROXIES
    is set. Migrated client-IP controls behind set_real_ip_from therefore get active settings when Ferrum can
    reproduce the resolution, and are refused (error, exit 4) otherwise, in every scope. real_ip directives in
    server/location scope are never ignored silently."""

    ADMIN = """
        location /admin/ {
          allow 10.0.0.0/8;
          deny all;
          proxy_pass http://admin.internal:8080;
        }
        location / { proxy_pass http://app.internal:8080; }
    """
    XFF = """
        set_real_ip_from 10.99.0.0/24;
        real_ip_header X-Forwarded-For;
        real_ip_recursive on;
    """

    def convert(self, http_extra="", server_extra="", locations=None, mode="file", servers=None, asserted=False):
        body = servers if servers is not None else f"""
              server {{
                listen 80;
                server_name api.example.test;
                {server_extra}
                {locations if locations is not None else self.ADMIN}
              }}"""
        result, report, plan = migrate("nginx", textwrap.dedent(f"http {{ {http_extra} {body} }}"), fmt="nginx",
                                       nginx_bare_addresses_asserted=asserted)
        conf = render(mode, "nginx", plan.settings, result.tls_only, result.basic_auth_used, "resources.yaml")
        return report, conf, result

    def refused(self, report):
        return sorted(item.ref for item in report.caveats
                      if item.code == "nginx-real-ip-ip-controls" and item.severity == "error")

    def admin_restricted(self, result):
        admin = [p for p in result.config["proxies"] if p["name"].endswith("-/admin/")]
        self.assertEqual(len(admin), 1)
        status = admin[0]["labels"]["ferrum-migration/status"]
        names = [plugin["plugin_name"] for plugin in result.config.get("plugin_configs", [])
                 if plugin.get("proxy_id") == admin[0]["id"]]
        return status, names

    def assert_active(self, conf, proxies, header=None):
        lines = conf.splitlines()
        self.assertIn(f"FERRUM_TRUSTED_PROXIES={proxies}", lines, conf)
        if header:
            self.assertIn(f"FERRUM_REAL_IP_HEADER={header}", lines, conf)
        else:
            self.assertNotIn("FERRUM_REAL_IP_HEADER", conf)
        env = render_env(conf, "file")
        self.assertIn(f"FERRUM_TRUSTED_PROXIES={proxies}", env.splitlines())

    def assert_reported(self, report, header):
        """The report names the header setting only when the profile sets it."""
        text = [item.message for item in report.caveats if item.code == "nginx-real-ip" and "requires" in item.message]
        self.assertEqual(len(text), 1)
        self.assertIn("FERRUM_TRUSTED_PROXIES", text[0])
        self.assertEqual("FERRUM_REAL_IP_HEADER" in text[0], header)

    def test_server_scope_real_ip_with_access_rules_gets_active_settings(self):
        report, conf, result = self.convert(server_extra=self.XFF)
        self.assert_active(conf, "10.99.0.0/24")
        self.assert_reported(report, header=False)
        self.assertEqual(self.refused(report), [])
        self.assertIn("nginx-real-ip-scope", codes(report, "warning"))
        status, names = self.admin_restricted(result)
        self.assertEqual(status, "migrated")
        self.assertIn("ip_restriction", names)

    def test_location_scope_real_ip_with_access_rules_gets_active_settings(self):
        report, conf, _result = self.convert(locations="""
            location /admin/ {
              set_real_ip_from 10.99.0.0/24;
              real_ip_header X-Real-IP;
              allow 10.0.0.0/8;
              deny all;
              proxy_pass http://admin.internal:8080;
            }
        """)
        self.assert_active(conf, "10.99.0.0/24", "X-Real-IP")
        self.assert_reported(report, header=True)
        self.assertIn("nginx-real-ip-scope", codes(report, "warning"))

    def test_http_scope_real_ip_with_access_rules_gets_active_settings(self):
        report, conf, _result = self.convert(http_extra=self.XFF)
        self.assert_active(conf, "10.99.0.0/24")
        self.assertNotIn("nginx-real-ip-scope", codes(report))
        # The only error is the bare-address requirement of X-Forwarded-For (see below).
        self.assertEqual(self.errors(report), [("nginx-real-ip-forwarded-for", "/admin/")], report.caveats)

    def errors(self, report):
        """(code, location path) of every error other than the route-refused summary."""
        return sorted((item.code, item.ref.split(" location ", 1)[-1].split(" ", 1)[0].strip("'"))
                      for item in report.caveats if item.severity == "error" and item.code != "route-refused")

    def test_control_plane_profile_requires_the_settings_on_data_planes(self):
        _report, conf, _result = self.convert(http_extra=self.XFF, mode="cp")
        self.assertIn("# FERRUM_TRUSTED_PROXIES=10.99.0.0/24", conf.splitlines())
        self.assertIn("REQUIRED on every data plane", conf)
        _report, conf, _result = self.convert(http_extra=self.XFF, mode="dp")
        self.assertIn("FERRUM_TRUSTED_PROXIES=10.99.0.0/24", conf.splitlines())

    def test_suggestions_are_not_written_for_a_control_plane(self):
        plain = "server { listen 80; server_name b.example.test; location / { proxy_pass http://b.internal; } }"
        for mode, written in (("file", True), ("dp", True), ("cp", False)):
            with self.subTest(mode=mode):
                report, conf, _result = self.convert(http_extra=self.XFF, servers=plain, mode=mode)
                self.assertEqual("FERRUM_TRUSTED_PROXIES" in conf, written)
                messages = [item.message for item in report.caveats if item.code == "nginx-real-ip"]
                self.assertEqual(["not in a cp profile" in message for message in messages], [True])

    def test_scopes_that_disagree_refuse_the_routes_behind_proxies(self):
        report, conf, result = self.convert(servers=f"""
            server {{ listen 80; server_name api.example.test; {self.XFF} {self.ADMIN} }}
            server {{ listen 80; server_name other.example.test;
                     location /ops/ {{ allow 192.0.2.0/24; deny all; proxy_pass http://ops.internal:8080; }} }}
        """)
        refs = self.refused(report)
        self.assertEqual(len(refs), 1, report.caveats)
        self.assertIn("/admin/", refs[0])
        self.assertIn("route-refused", codes(report, "error"))
        self.assertNotIn("FERRUM_TRUSTED_PROXIES=", conf)
        status, names = self.admin_restricted(result)
        self.assertNotEqual(status, "migrated")
        self.assertNotIn("ip_restriction", names)
        # The route without set_real_ip_from keeps its socket-peer semantics.
        ops = [p for p in result.config["proxies"] if p["name"].endswith("-/ops/")]
        self.assertEqual(ops[0]["labels"]["ferrum-migration/status"], "migrated")

    def test_location_redeclaring_trusted_proxies_disagrees(self):
        # set_real_ip_from is an array directive: a location declaring its own replaces the server's list.
        report, _conf, _result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24;", locations="""
            location /a/ { allow 10.0.0.0/8; deny all; proxy_pass http://a.internal:8080; }
            location /b/ { set_real_ip_from 192.0.2.1; allow 10.0.0.0/8; deny all; proxy_pass http://b.internal:8080; }
        """)
        self.assertEqual(len(self.refused(report)), 2, report.caveats)

    def test_unreproducible_resolution_refuses_the_routes(self):
        for extra in ("set_real_ip_from 10.99.0.0/24; real_ip_header X-Forwarded-For;",  # recursive off
                      "set_real_ip_from 10.99.0.0/24; set_real_ip_from unix:;",
                      "set_real_ip_from 10.99.0.0/24; real_ip_header proxy_protocol;"):
            with self.subTest(extra=extra):
                report, conf, _result = self.convert(server_extra=extra)
                self.assertEqual(len(self.refused(report)), 1, report.caveats)
                active = "\n".join(line for line in conf.splitlines() if not line.startswith("#"))
                self.assertNotIn("FERRUM_TRUSTED_PROXIES=", conf)
                self.assertNotIn("FERRUM_FRONTEND_PROXY_PROTOCOL", active)

    def test_proxy_protocol_refusal_points_at_the_proxy_protocol_settings(self):
        report, conf, _result = self.convert(
            http_extra="set_real_ip_from 10.99.0.0/24; real_ip_header proxy_protocol;",
            servers=f"server {{ listen 80 proxy_protocol; server_name api.example.test; {self.ADMIN} }}")
        errors = [item for item in report.caveats if item.code == "nginx-real-ip-ip-controls"]
        self.assertEqual(len(errors), 1, report.caveats)
        self.assertIn("FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS", errors[0].action)
        self.assertNotIn("FERRUM_TRUSTED_PROXIES", errors[0].action)
        lines = conf.splitlines()
        # The commented suggestion keeps the source's addresses, and only the listener the source had.
        self.assertIn("# FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS=10.99.0.0/24", lines, conf)
        self.assertIn("# FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP=auto", lines, conf)
        self.assertNotIn("FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS", conf)
        self.assertNotIn("FERRUM_TRUSTED_PROXIES", conf)
        # The same when another server's route evaluates the socket peer.
        socket_peer_report, conf, _result = self.convert(
            http_extra="set_real_ip_from 10.99.0.0/24; real_ip_header proxy_protocol;",
            servers=f"""
                server {{ listen 80 proxy_protocol; server_name api.example.test; {self.ADMIN} }}
                server {{ listen 80 proxy_protocol; server_name other.example.test; real_ip_header X_Client_IP;
                         location /ops/ {{ allow 192.0.2.0/24; deny all; proxy_pass http://ops.internal:8080; }} }}
            """)
        errors = [item for item in socket_peer_report.caveats if item.code == "nginx-real-ip-ip-controls"]
        self.assertEqual(len(errors), 1, socket_peer_report.caveats)
        self.assertIn("FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS", errors[0].action)
        self.assertIn("# FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS=10.99.0.0/24", conf.splitlines(), conf)
        # Servers trusting different PROXY sources still get the PROXY protocol action.
        report, conf, _result = self.convert(
            http_extra="real_ip_header proxy_protocol;",
            servers=f"""
                server {{ listen 80 proxy_protocol; server_name api.example.test; set_real_ip_from 10.99.0.0/24;
                         {self.ADMIN} }}
                server {{ listen 80 proxy_protocol; server_name other.example.test; set_real_ip_from 10.98.0.0/24;
                         location /ops/ {{ allow 192.0.2.0/24; deny all; proxy_pass http://ops.internal:8080; }} }}
            """)
        errors = [item for item in report.caveats if item.code == "nginx-real-ip-ip-controls"]
        self.assertEqual(len(errors), 2, report.caveats)
        for error in errors:
            self.assertIn("FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS", error.action)
            self.assertNotIn("FERRUM_TRUSTED_PROXIES", error.action)
            self.assertNotIn("lists the source's values", error.action)

    def test_ip_rate_limit_behind_real_ip_counts_as_a_client_ip_control(self):
        report, conf, _result = self.convert(
            http_extra="limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;",
            server_extra="set_real_ip_from 10.99.0.0/24; real_ip_header X-Forwarded-For;",
            locations="location / { limit_req zone=perip; proxy_pass http://app.internal:8080; }")
        self.assertEqual(len(self.refused(report)), 1, report.caveats)
        report, conf, _result = self.convert(
            http_extra="limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;",
            server_extra="set_real_ip_from 10.99.0.0/24;",
            locations="location / { limit_req zone=perip; proxy_pass http://app.internal:8080; }")
        self.assert_active(conf, "10.99.0.0/24", "X-Real-IP")

    def test_without_client_ip_controls_settings_stay_suggestions(self):
        report, conf, _result = self.convert(
            http_extra="limit_req_zone $server_name zone=svc:10m rate=10r/s;",
            server_extra="set_real_ip_from 10.99.0.0/24;",
            locations="location / { limit_req zone=svc; proxy_pass http://app.internal:8080; }")
        self.assertEqual(self.refused(report), [])
        self.assertNotIn("FERRUM_TRUSTED_PROXIES=", "\n".join(
            line for line in conf.splitlines() if not line.startswith("#")))
        # Not silent: the server-scope directive is reported.
        self.assertIn("nginx-real-ip-scope", codes(report, "warning"))

    def test_equivalent_scopes_agree(self):
        # The same trusted sources in another order, and the header name in another case, resolve the same way.
        report, conf, _result = self.convert(servers="""
            server { listen 80; server_name api.example.test;
                     set_real_ip_from 10.99.0.0/24; set_real_ip_from 192.0.2.1; real_ip_header X-Real-IP;
                     location /admin/ { allow 10.0.0.0/8; deny all; proxy_pass http://admin.internal:8080; } }
            server { listen 80; server_name other.example.test;
                     set_real_ip_from 192.0.2.1; set_real_ip_from 10.99.0.0/24; real_ip_header x-real-ip;
                     location /ops/ { allow 10.0.0.0/8; deny all; proxy_pass http://ops.internal:8080; } }
        """)
        self.assertEqual(self.refused(report), [])
        self.assertIn("FERRUM_TRUSTED_PROXIES=", conf)
        # Another spelling of the same network is the same source.
        report, conf, _result = self.convert(servers="""
            server { listen 80; server_name api.example.test; set_real_ip_from 192.0.2.1; set_real_ip_from 2001:db8::1;
                     location /admin/ { allow 10.0.0.0/8; deny all; proxy_pass http://admin.internal:8080; } }
            server { listen 80; server_name other.example.test;
                     set_real_ip_from 192.0.2.1/32; set_real_ip_from 2001:0db8:0:0::1/128;
                     location /ops/ { allow 10.0.0.0/8; deny all; proxy_pass http://ops.internal:8080; } }
        """)
        self.assertEqual(self.refused(report), [])
        self.assertIn("FERRUM_TRUSTED_PROXIES=", conf)

    def test_a_location_overriding_its_servers_resolution_is_refused(self):
        # NGINX applies the server's realip configuration in the post-read phase and skips the location's when
        # that already replaced the address, so the location's own header is not what decides.
        report, conf, _result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24; real_ip_header X-Edge-IP;",
                                             locations="""
            location /admin/ { real_ip_header X-Region-IP; allow 10.0.0.0/8; deny all;
                               proxy_pass http://admin.internal:8080; }
        """)
        self.assertEqual(len(self.refused(report)), 1, report.caveats)
        self.assertNotIn("FERRUM_REAL_IP_HEADER=", conf)
        # A location that only repeats its server's configuration is not an override.
        report, conf, _result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24;", locations="""
            location /admin/ { set_real_ip_from 10.99.0.0/24; real_ip_header x-real-ip; allow 10.0.0.0/8; deny all;
                               proxy_pass http://admin.internal:8080; }
        """)
        self.assertEqual(self.refused(report), [])
        self.assert_active(conf, "10.99.0.0/24", "x-real-ip")

    def test_equivalent_spellings_render_alike(self):
        for spelling in ("192.0.2.1", "192.0.2.1/32"):
            _report, conf, _result = self.convert(server_extra=f"set_real_ip_from {spelling};")
            self.assert_active(conf, "192.0.2.1", "X-Real-IP")

    def test_routes_the_emitter_drops_do_not_take_part(self):
        # A server only on an extra plaintext listener is never migrated (extra-listener-refused), so its
        # different resolution does not refuse the main listener's route.
        report, conf, _result = self.convert(servers=f"""
            server {{ listen 80; server_name api.example.test; {self.XFF} {self.ADMIN} }}
            server {{ listen 8081; server_name other.example.test;
                     location /ops/ {{ allow 192.0.2.0/24; deny all; proxy_pass http://ops.internal:8080; }} }}
        """)
        self.assertIn("extra-listener-refused", codes(report, "error"))
        self.assertEqual(self.refused(report), [])
        self.assert_active(conf, "10.99.0.0/24")

    def test_settings_too_long_for_the_env_file_refuse_instead_of_failing(self):
        sources = " ".join(f"set_real_ip_from 10.{i // 250}.{i % 250}.1;" for i in range(420))
        report, conf, _result = self.convert(server_extra=sources)
        self.assertEqual(len(self.refused(report)), 1, report.caveats)
        self.assertNotIn("FERRUM_TRUSTED_PROXIES=", "\n".join(
            line for line in conf.splitlines() if not line.startswith("#")))
        render_env(conf, "file")

    def test_forwarded_for_trusting_every_address_is_refused(self):
        # When every X-Forwarded-For address is trusted, NGINX takes the leftmost one and Ferrum keeps the
        # connecting proxy's. A catch-all trusted network makes every client address trusted.
        for network in ("0.0.0.0/0", "::/0"):
            with self.subTest(network=network):
                report, conf, result = self.convert(server_extra=f"""
                    set_real_ip_from {network}; real_ip_header X-Forwarded-For; real_ip_recursive on;""")
                self.assertEqual(len(self.refused(report)), 1, report.caveats)
                self.assertNotIn("FERRUM_TRUSTED_PROXIES=", "\n".join(
                    line for line in conf.splitlines() if not line.startswith("#")))
                status, names = self.admin_restricted(result)
                self.assertNotEqual(status, "migrated")
                self.assertNotIn("ip_restriction", names)
        # A per-IP limit_req behind a catch-all is refused too.
        report, conf, _result = self.convert(
            http_extra="limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;",
            server_extra="set_real_ip_from 0.0.0.0/0; real_ip_header X-Forwarded-For; real_ip_recursive on;",
            locations="location / { limit_req zone=perip; proxy_pass http://app.internal:8080; }")
        self.assertEqual(len(self.refused(report)), 1, report.caveats)
        # A named single-address header is taken from a trusted peer by both: a catch-all keeps its meaning.
        report, conf, _result = self.convert(server_extra="set_real_ip_from 0.0.0.0/0; real_ip_header X-Real-IP;")
        self.assertEqual(self.refused(report), [])
        self.assert_active(conf, "0.0.0.0/0", "X-Real-IP")

    def test_forwarded_for_trusted_networks_compare_as_ferrum_matches_them(self):
        xff = "real_ip_header X-Forwarded-For; real_ip_recursive on;"
        # A union spanning a whole family is a catch-all (Ferrum's cidr_list_permits_all).
        report, conf, _result = self.convert(
            server_extra="set_real_ip_from 0.0.0.0/1; set_real_ip_from 128.0.0.0/1;" + xff)
        self.assertEqual(len(self.refused(report)), 1, report.caveats)
        # Rules are compared in the form Ferrum's ip_restriction matches them (src/plugins/ip_restriction.rs): a
        # migrated IPv4-mapped deny entry is its IPv4 address there, so this one splits the trusted 10.99.0.0/24.
        report, conf, _result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24;" + xff, locations="""
            location /admin/ { deny ::ffff:10.99.0.7; allow all; proxy_pass http://admin.internal:8080; }
        """)
        self.assertEqual(len(self.refused(report)), 1, report.caveats)
        # A mapped allow entry next to 'deny all' is left out (NGINX never matches it there), so this location
        # denies everyone and depends on no client address.
        report, conf, result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24;" + xff, locations="""
            location /admin/ { allow ::ffff:10.99.0.7; deny all; proxy_pass http://admin.internal:8080; }
        """)
        self.assertEqual(self.refused(report), [], report.caveats)
        self.assertNotIn("ip_restriction", self.admin_restricted(result)[1])
        # A trusted IPv4-mapped network whose addresses the scope's IPv4 entries already trust is kept, and the allow
        # list is compared with both as one network.
        report, conf, _result = self.convert(
            server_extra="set_real_ip_from 10.99.0.0/24; set_real_ip_from ::ffff:10.99.0.0/120;" + xff)
        self.assertEqual(self.refused(report), [], report.caveats)
        self.assert_active(conf, "10.99.0.0/24,::ffff:10.99.0.0/120")

    def test_trusted_entries_ferrum_reads_differently_are_left_out(self):
        # The converter leaves out a trusted IPv6 entry that holds IPv4-mapped addresses the IPv4 entries do not
        # trust (a mapped network, or a wider one such as ::/80): NGINX matches IPv4 and mapped peers against IPv4
        # entries only, so it trusts none of them there. A zone index fails Ferrum's strict parser.
        for entry in ("::ffff:10.98.0.0/120", "fe80::1%2", "::/80"):
            with self.subTest(entry=entry):
                report, conf, _result = self.convert(server_extra=f"set_real_ip_from 10.99.0.0/24; "
                                                                  f"set_real_ip_from {entry};")
                self.assertIn("nginx-real-ip-source", codes(report, "warning"))
                self.assertEqual(len(self.refused(report)), 1, report.caveats)
                self.assertNotIn("FERRUM_TRUSTED_PROXIES=", "\n".join(
                    line for line in conf.splitlines() if not line.startswith("#")))

    def test_header_nginx_never_reads_keeps_the_connection_address(self):
        # ignore_invalid_headers / underscores_in_headers are NGINX's defaults: it never sees these request headers
        # and keeps the connection's address. An explicit empty name matches no header at all. Ferrum without
        # trusted proxies evaluates the connection's address too.
        for header in ("X_Client_IP", "X.Client.IP", '""'):
            with self.subTest(header=header):
                report, conf, result = self.convert(
                    server_extra=f"set_real_ip_from 10.99.0.0/24; real_ip_header {header};")
                self.assertEqual(self.refused(report), [], report.caveats)
                self.assertFalse(report.has_errors, report.caveats)
                self.assertIn("nginx-real-ip-source", codes(report, "warning"))
                self.assertNotIn("FERRUM_REAL_IP_HEADER", conf)
                self.assertNotIn("FERRUM_TRUSTED_PROXIES", conf)
                status, names = self.admin_restricted(result)
                self.assertEqual(status, "migrated")
                self.assertIn("ip_restriction", names)
        # It resolves like a server without set_real_ip_from, so the two agree.
        report, conf, _result = self.convert(servers=f"""
            server {{ listen 80; server_name api.example.test; set_real_ip_from 10.99.0.0/24;
                     real_ip_header X_Client_IP; {self.ADMIN} }}
            server {{ listen 80; server_name other.example.test;
                     location /ops/ {{ allow 192.0.2.0/24; deny all; proxy_pass http://ops.internal:8080; }} }}
        """)
        self.assertEqual(self.refused(report), [], report.caveats)
        # NGINX recognizes proxy_protocol only in that spelling: another letter case is an ordinary header name with
        # an underscore, which NGINX never reads by default.
        report, conf, _result = self.convert(
            server_extra="listen 8080 proxy_protocol; set_real_ip_from 10.99.0.0/24; real_ip_header PROXY_PROTOCOL;")
        self.assertEqual(self.refused(report), [], report.caveats)
        self.assertNotIn("FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS=10.99.0.0/24", conf)
        # Where the input lets NGINX read such names, they are not translated.
        for relax, header in (("underscores_in_headers on;", "X_Client_IP"),
                              ("ignore_invalid_headers off;", "X.Client.IP"),
                              ("underscores_in_headers on;", "PROXY_PROTOCOL")):
            with self.subTest(relax=relax):
                report, conf, _result = self.convert(
                    server_extra=f"{relax} set_real_ip_from 10.99.0.0/24; real_ip_header {header};")
                self.assertEqual(len(self.refused(report)), 1, report.caveats)
                self.assertNotIn("FERRUM_REAL_IP_HEADER=", conf)

    def test_location_header_nginx_never_reads_leaves_its_servers_resolution(self):
        # NGINX applies the server's realip configuration first; the location's own never replaces the address, so
        # the server's alone decides for this route.
        report, conf, result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24; real_ip_header X-Edge-IP;",
                                            locations="""
            location /admin/ { real_ip_header X_Client_IP; allow 10.0.0.0/8; deny all;
                               proxy_pass http://admin.internal:8080; }
        """)
        self.assertEqual(self.refused(report), [], report.caveats)
        self.assert_active(conf, "10.99.0.0/24", "X-Edge-IP")
        self.assertEqual(self.admin_restricted(result)[0], "migrated")

    def test_empty_header_name_keeps_the_name_merged_from_above(self):
        # real_ip_header "" names an ordinary header with an empty name; NGINX's merge then keeps the header name
        # an enclosing level set, so this location reads X-Edge-IP from its own trusted source.
        report, conf, _result = self.convert(server_extra="real_ip_header X-Edge-IP;", locations="""
            location /admin/ { set_real_ip_from 10.99.0.7; real_ip_header ""; allow 10.0.0.0/8; deny all;
                               proxy_pass http://admin.internal:8080; }
        """)
        self.assertEqual(self.refused(report), [], report.caveats)
        self.assert_active(conf, "10.99.0.7", "X-Edge-IP")
        # The name is inherited even through a level that selects X-Real-IP.
        report, conf, _result = self.convert(http_extra="real_ip_header X-Edge-IP;",
                                             server_extra="real_ip_header X-Real-IP;", locations="""
            location /admin/ { set_real_ip_from 10.99.0.7; real_ip_header ""; allow 10.0.0.0/8; deny all;
                               proxy_pass http://admin.internal:8080; }
        """)
        self.assert_active(conf, "10.99.0.7", "X-Edge-IP")

    def test_catch_all_sources_of_both_families_with_a_named_header(self):
        # 0.0.0.0/0 already trusts every IPv4 peer, so ::/0 covering the IPv4-mapped addresses trusts nothing more.
        report, conf, _result = self.convert(
            server_extra="set_real_ip_from 0.0.0.0/0; set_real_ip_from ::/0; real_ip_header X-Real-IP;")
        self.assertEqual(self.refused(report), [], report.caveats)
        self.assert_active(conf, "0.0.0.0/0,::/0", "X-Real-IP")
        self.assertNotIn("nginx-real-ip-source", codes(report))

    def test_named_header_reports_address_lists_without_recursion(self):
        report, _conf, _result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24; real_ip_header X-Orig-For;")
        messages = [item.message for item in report.caveats
                    if item.code == "nginx-real-ip-fallback" and item.severity == "warning"]
        self.assertEqual(len(messages), 1, report.caveats)
        self.assertIn("address list", messages[0])
        self.assertIn("commas or spaces", messages[0])

    def test_named_header_value_requirement_is_an_error_where_it_fails_open(self):
        # A trusted proxy that writes a list (or a bracketed or leading-zero address) into the named header: NGINX
        # evaluates the address it finds, Ferrum the proxy's. Where the controls admit the proxy or key on the client
        # address, the route stays migrated with its active settings and an error the operator clears by checking
        # the proxies.
        named = "set_real_ip_from 10.99.0.0/24; real_ip_header X-Real-IP;"
        for rules in ("allow 10.0.0.0/8; deny all;",      # the allow list holds the proxies' network
                      "allow 10.99.0.0/25; deny all;",    # it holds some of them
                      "deny 203.0.113.0/24; allow all;",  # a deny list never matches the proxies
                      "deny 203.0.113.7;"):
            with self.subTest(rules=rules):
                report, conf, result = self.convert(server_extra=named, locations=f"""
                    location /admin/ {{ {rules} proxy_pass http://admin.internal:8080; }}
                """)
                self.assertEqual(self.errors(report), [("nginx-real-ip-fallback", "/admin/")], report.caveats)
                error = next(item for item in report.caveats
                             if item.code == "nginx-real-ip-fallback" and item.severity == "error")
                self.assertIn("--assert-nginx-trusted-proxies-write-bare-addresses", error.action)
                self.assertIn("address list", error.message)
                self.assert_active(conf, "10.99.0.0/24", "X-Real-IP")
                self.assertEqual(self.admin_restricted(result)[0], "migrated")
        # A per-IP limit_req keys every client behind such a proxy by the proxy.
        report, _conf, _result = self.convert(
            http_extra="limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;", server_extra=named,
            locations="location /api/ { limit_req zone=perip; proxy_pass http://app.internal:8080; }")
        self.assertEqual(self.errors(report), [("nginx-real-ip-fallback", "/api/")], report.caveats)
        # Rules that reject every trusted address deny the fallback: stricter than NGINX, the warning only.
        report, conf, _result = self.convert(server_extra=named, locations="""
            location /admin/ { allow 192.0.2.0/24; deny all; proxy_pass http://admin.internal:8080; }
        """)
        self.assertFalse(report.has_errors, report.caveats)
        self.assertIn("nginx-real-ip-fallback", codes(report, "warning"))
        self.assert_active(conf, "10.99.0.0/24", "X-Real-IP")
        # Without client-IP controls the settings stay suggestions and nothing is an error.
        report, _conf, _result = self.convert(server_extra=named,
                                              locations="location / { proxy_pass http://app.internal:8080; }")
        self.assertFalse(report.has_errors, report.caveats)

    def test_bare_address_statement_turns_the_errors_into_one_warning(self):
        named = "set_real_ip_from 10.99.0.0/24; real_ip_header X-Real-IP;"
        for server_extra, code in ((named, "nginx-real-ip-fallback"), (self.XFF, "nginx-real-ip-forwarded-for")):
            with self.subTest(code=code):
                report, _conf, _result = self.convert(server_extra=server_extra)
                self.assertEqual(self.errors(report), [(code, "/admin/")], report.caveats)
                report, conf, result = self.convert(server_extra=server_extra, asserted=True)
                self.assertFalse(report.has_errors, report.caveats)
                warnings = [item for item in report.caveats if item.code == "nginx-real-ip-asserted"]
                self.assertEqual([item.severity for item in warnings], ["warning"], report.caveats)
                self.assertIn("1 route(s)", warnings[0].message)
                self.assertEqual(self.admin_restricted(result)[0], "migrated")
        # It lifts nothing else: a per-IP limit behind a trusted range keeps its own error.
        report, _conf, _result = self.convert(
            http_extra="limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;", server_extra=self.XFF,
            locations="location /api/ { limit_req zone=perip; proxy_pass http://app.internal:8080; }", asserted=True)
        self.assertEqual(self.errors(report), [("nginx-real-ip-limit-req", "/api/")], report.caveats)
        # Not relied on: reported as information.
        report, _conf, _result = self.convert(server_extra=named, asserted=True, locations="""
            location /admin/ { allow 192.0.2.0/24; deny all; proxy_pass http://admin.internal:8080; }
        """)
        self.assertFalse(report.has_errors, report.caveats)
        self.assertEqual([item.severity for item in report.caveats if item.code == "nginx-real-ip-asserted"],
                         ["info"])

    def test_forwarded_for_header_name_is_case_sensitive(self):
        # NGINX treats only "X-Forwarded-For" as the list header; another spelling is an ordinary header read from
        # its first field line, whereas Ferrum reads every X-Forwarded-For line.
        report, conf, _result = self.convert(
            server_extra="set_real_ip_from 10.99.0.0/24; real_ip_header x-forwarded-for; real_ip_recursive on;")
        self.assertEqual(len(self.refused(report)), 1, report.caveats)
        self.assertNotIn("FERRUM_TRUSTED_PROXIES=", "\n".join(
            line for line in conf.splitlines() if not line.startswith("#")))
        # Two servers that differ only in that spelling do not resolve the same way.
        report, conf, _result = self.convert(servers=f"""
            server {{ listen 80; server_name api.example.test; {self.XFF} {self.ADMIN} }}
            server {{ listen 80; server_name other.example.test;
                     set_real_ip_from 10.99.0.0/24; real_ip_header x-forwarded-for; real_ip_recursive on;
                     location /ops/ {{ allow 10.0.0.0/8; deny all; proxy_pass http://ops.internal:8080; }} }}
        """)
        self.assertEqual(len(self.refused(report)), 2, report.caveats)

    def test_forwarded_for_bare_address_requirement_is_an_error_where_it_fails_open(self):
        # A balancer that appends address:port (Application Gateway style) to X-Forwarded-For: NGINX evaluates the
        # address, Ferrum the balancer's. Where the controls admit the balancer (or key on the client address), the
        # route stays migrated with its active settings and an error the operator clears by checking the proxies.
        fail_open = (
            "allow 10.0.0.0/8; deny all;",          # the allow list holds the balancer's network
            "deny 203.0.113.0/24; allow all;",      # a deny list never matches the balancer
            "deny 203.0.113.7;",
        )
        for rules in fail_open:
            with self.subTest(rules=rules):
                report, conf, result = self.convert(server_extra=self.XFF, locations=f"""
                    location /admin/ {{ {rules} proxy_pass http://admin.internal:8080; }}
                """)
                self.assertEqual(self.errors(report), [("nginx-real-ip-forwarded-for", "/admin/")], report.caveats)
                error = next(item for item in report.caveats if item.code == "nginx-real-ip-forwarded-for")
                self.assertIn("bare address", error.action)
                self.assertIn("address:port", error.message)
                self.assert_active(conf, "10.99.0.0/24")
                self.assertEqual(self.admin_restricted(result)[0], "migrated")
        # A per-IP limit_req keys every client behind such a balancer by the balancer, even behind single
        # addresses.
        report, conf, _result = self.convert(
            http_extra="limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;",
            server_extra="set_real_ip_from 10.99.0.7; real_ip_header X-Forwarded-For; real_ip_recursive on;",
            locations="location /api/ { limit_req zone=perip; proxy_pass http://app.internal:8080; }")
        self.assertEqual(self.errors(report), [("nginx-real-ip-forwarded-for", "/api/")], report.caveats)
        # Rules that reject every trusted address deny the fallback: stricter than NGINX, a warning.
        report, conf, _result = self.convert(server_extra=self.XFF, locations="""
            location /admin/ { allow 192.0.2.0/24; deny all; proxy_pass http://admin.internal:8080; }
        """)
        self.assertFalse(report.has_errors, report.caveats)
        self.assertIn("nginx-real-ip-forwarded-for", codes(report, "warning"))
        self.assert_active(conf, "10.99.0.0/24")
        # A named single-address header is not affected.
        report, _conf, _result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24;")
        self.assertNotIn("nginx-real-ip-forwarded-for", codes(report))

    def test_allow_list_behind_a_balancer_exits_for_review_unless_the_operator_states_bare_addresses(self):
        import contextlib
        import io
        import json
        import os
        import tempfile

        from ferrum_migration.cli import main as cli_main
        flag = "--assert-nginx-trusted-proxies-write-bare-addresses"

        def check(realip, *extra, platform="nginx"):
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "nginx.conf")
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(f"events {{}} http {{ server {{ listen 80; server_name api.example.test; {realip} "
                                 f"{self.ADMIN} }} }}\n")
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli_main(["check", path, "--from", platform, "--json", *extra])
            caveats = json.loads(out.getvalue())["caveats"] if out.getvalue() else []
            return code, {c["code"] for c in caveats if c["severity"] == "error"}, err.getvalue()

        named = "set_real_ip_from 10.99.0.0/24; real_ip_header X-Real-IP;"
        for realip, code in ((self.XFF, "nginx-real-ip-forwarded-for"), (named, "nginx-real-ip-fallback")):
            with self.subTest(code=code):
                self.assertEqual(check(realip)[:2], (4, {code}))
                self.assertEqual(check(realip, flag)[:2], (0, set()))
                # A statement is never taken from an abbreviation.
                for abbreviated in ("--assert-nginx-trusted-proxies", "--assert-nginx"):
                    exit_code, _errors, stderr = check(realip, abbreviated)
                    self.assertEqual(exit_code, 2)
                    self.assertIn("spelled out in full", stderr)
        # Refused for other sources.
        exit_code, _errors, stderr = check(named, flag, platform="kong")
        self.assertEqual(exit_code, 2)
        self.assertIn("only to --from nginx", stderr)

    def test_routes_refused_by_ssl_reject_handshake_do_not_take_part(self):
        # The HTTPS server's socket-peer allow-list is refused by ssl_reject_handshake anyway, so it must not refuse
        # the plaintext server's route behind trusted proxies.
        report, conf, result = self.convert(servers=f"""
            server {{ listen 80; server_name api.example.test; {self.XFF} {self.ADMIN} }}
            server {{ listen 443 ssl default_server; ssl_reject_handshake on; }}
            server {{ listen 443 ssl; server_name other.example.test;
                     ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key;
                     location /ops/ {{ allow 192.0.2.0/24; deny all; proxy_pass http://ops.internal:8080; }} }}
        """)
        self.assertIn("nginx-ssl-reject-handshake", codes(report, "error"))
        self.assertEqual(self.refused(report), [], report.caveats)
        self.assert_active(conf, "10.99.0.0/24")
        self.assertEqual(self.admin_restricted(result)[0], "migrated")

    def test_forwarded_for_access_rules_splitting_the_trusted_networks_are_refused(self):
        xff = "real_ip_header X-Forwarded-For; real_ip_recursive on;"
        refused_cases = (
            # Internal client 10.1.2.3 forwarded by a balancer in 10.99.0.0/24: NGINX evaluates 10.1.2.3 (denied),
            # Ferrum the balancer (allowed).
            ("set_real_ip_from 10.0.0.0/8;", "allow 10.99.0.0/24; deny all;"),
            ("set_real_ip_from 10.0.0.0/8;", "deny 10.1.0.0/16; allow all;"),
            # The rule holds the IPv4 network but not the IPv6 one.
            ("set_real_ip_from 10.99.0.0/24; set_real_ip_from 2001:db8::/32;", "allow 10.0.0.0/8; deny all;"),
            # Two trusted networks, the rule holds only one of them.
            ("set_real_ip_from 10.99.0.0/24; set_real_ip_from 192.0.2.0/24;", "allow 10.0.0.0/8; deny all;"),
        )
        for sources, rules in refused_cases:
            with self.subTest(sources=sources, rules=rules):
                report, conf, result = self.convert(server_extra=sources + xff, locations=f"""
                    location /admin/ {{ {rules} proxy_pass http://admin.internal:8080; }}
                """)
                self.assertEqual(len(self.refused(report)), 1, report.caveats)
                self.assertNotIn("FERRUM_TRUSTED_PROXIES=", "\n".join(
                    line for line in conf.splitlines() if not line.startswith("#")))
                status, names = self.admin_restricted(result)
                self.assertNotEqual(status, "migrated")
                self.assertNotIn("ip_restriction", names)
        # Rules that hold every trusted network, or none of them, decide alike for every trusted address.
        kept_cases = (
            ("set_real_ip_from 10.99.0.0/24;", "allow 10.0.0.0/8; deny all;"),
            ("set_real_ip_from 10.99.0.0/24;", "allow 192.0.2.0/24; deny all;"),
            ("set_real_ip_from 10.99.0.0/24; set_real_ip_from 2001:db8::/32;",
             "deny 203.0.113.7; allow 10.0.0.0/8; allow 2001:db8::/32; deny all;"),
        )
        for sources, rules in kept_cases:
            with self.subTest(sources=sources, rules=rules):
                report, conf, result = self.convert(server_extra=sources + xff, locations=f"""
                    location /admin/ {{ {rules} proxy_pass http://admin.internal:8080; }}
                """)
                self.assertEqual(self.refused(report), [])
                # Only the bare-address requirement, where the rules admit the trusted addresses.
                expected = [] if rules.startswith("allow 192.0.2.0/24") else [("nginx-real-ip-forwarded-for",
                                                                                 "/admin/")]
                self.assertEqual(self.errors(report), expected, report.caveats)
                self.assertIn("FERRUM_TRUSTED_PROXIES=", conf)
                self.assertEqual(self.admin_restricted(result)[0], "migrated")

    def test_only_the_routes_splitting_the_trusted_networks_are_refused(self):
        report, conf, result = self.convert(
            server_extra="set_real_ip_from 10.0.0.0/8; real_ip_header X-Forwarded-For; real_ip_recursive on;",
            locations="""
                location /admin/ { allow 10.99.0.0/24; deny all; proxy_pass http://admin.internal:8080; }
                location /ops/ { allow 10.0.0.0/8; deny all; proxy_pass http://ops.internal:8080; }
            """)
        refs = self.refused(report)
        self.assertEqual(len(refs), 1, report.caveats)
        self.assertIn("/admin/", refs[0])
        self.assert_active(conf, "10.0.0.0/8")
        ops = [p for p in result.config["proxies"] if p["name"].endswith("-/ops/")]
        self.assertEqual(ops[0]["labels"]["ferrum-migration/status"], "migrated")

    def test_forwarded_for_ip_rate_limit_behind_a_trusted_range_is_an_error(self):
        def limits(report):
            return [item for item in report.caveats if item.code == "nginx-real-ip-limit-req"]

        report, conf, result = self.convert(
            http_extra="limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;",
            server_extra="set_real_ip_from 10.99.0.0/24; real_ip_header X-Forwarded-For; real_ip_recursive on;",
            locations="location /api/ { limit_req zone=perip; proxy_pass http://app.internal:8080; }")
        self.assertEqual([item.severity for item in limits(report)], ["error"], report.caveats)
        self.assertTrue(report.has_errors)
        self.assertEqual(self.refused(report), [])
        self.assert_active(conf, "10.99.0.0/24")
        # Single trusted addresses are the proxies themselves: no client shares their address.
        report, conf, _result = self.convert(
            http_extra="limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;",
            server_extra="set_real_ip_from 10.99.0.7; set_real_ip_from 10.99.0.8; real_ip_header X-Forwarded-For; "
                         "real_ip_recursive on;",
            locations="location /api/ { limit_req zone=perip; proxy_pass http://app.internal:8080; }")
        self.assertEqual(limits(report), [])
        self.assertEqual(self.errors(report), [("nginx-real-ip-forwarded-for", "/api/")], report.caveats)
        # A named single-address header does not depend on which trusted address is used.
        report, _conf, _result = self.convert(
            http_extra="limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;",
            server_extra="set_real_ip_from 10.99.0.0/24;",
            locations="location /api/ { limit_req zone=perip; proxy_pass http://app.internal:8080; }")
        self.assertEqual(limits(report), [])

    def test_control_plane_profile_writes_the_header_cp_and_dp_must_share(self):
        # Ferrum's control plane refuses a data plane whose FERRUM_REAL_IP_HEADER differs from its own.
        _report, conf, _result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24; real_ip_header X-Edge-IP;")
        _report, cp, _result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24; real_ip_header X-Edge-IP;",
                                            mode="cp")
        _report, dp, _result = self.convert(server_extra="set_real_ip_from 10.99.0.0/24; real_ip_header X-Edge-IP;",
                                            mode="dp")
        for profile, mode in ((cp, "cp"), (dp, "dp")):
            self.assertIn("FERRUM_REAL_IP_HEADER=X-Edge-IP", profile.splitlines(), profile)
            self.assertIn("FERRUM_REAL_IP_HEADER=X-Edge-IP", render_env(profile, mode).splitlines())
        self.assertIn("# FERRUM_TRUSTED_PROXIES=10.99.0.0/24", cp.splitlines())
        self.assertIn("FERRUM_TRUSTED_PROXIES=10.99.0.0/24", dp.splitlines())
        self.assertIn("every CP and DP", cp)

    def test_scope_warning_once_per_block(self):
        # The report keeps one caveat per (severity, code, ref, message).
        report, _conf, _result = self.convert(
            server_extra="set_real_ip_from 10.99.0.0/24; set_real_ip_from 192.0.2.1; real_ip_header X-Real-IP;")
        self.assertEqual(len([item for item in report.caveats if item.code == "nginx-real-ip-scope"]), 1,
                         report.caveats)

    def test_real_ip_recursive_is_read_not_ignored(self):
        from ferrum_migration.sources import nginx as nginx_source
        self.assertNotIn("real_ip_recursive", nginx_source.SAFE_IGNORED)

    def test_without_real_ip_access_rules_are_unchanged(self):
        report, conf, _result = self.convert()
        self.assertNotIn("nginx-real-ip-ip-controls", codes(report))
        self.assertNotIn("nginx-real-ip-scope", codes(report))
        self.assertNotIn("FERRUM_TRUSTED_PROXIES", conf)


class StatusWordingTest(unittest.TestCase):
    def test_stable_1_x_status_wording(self):
        import os
        from helpers import ROOT
        for name in ("README.md", os.path.join("docs", "releasing.md"), os.path.join("docs", "compatibility.md")):
            with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
                text = handle.read()
            with self.subTest(name=name):
                self.assertIn("a stable `1.x` release", text)
                self.assertNotIn("stays on `0.x`", text)
                self.assertNotIn("currently a `0.x` preview", text)
                self.assertNotIn("preview (0.x)", text)
                self.assertNotIn("v0.9.21", text)
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as handle:
            changelog = handle.read()
        self.assertNotIn("currently a **preview** on `0.x`", changelog)
        self.assertNotIn("v0.9.21", changelog)
        self.assertNotIn("## [0.1.0]", changelog)


if __name__ == "__main__":
    unittest.main()
