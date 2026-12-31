"""WebSocket upgrades: Ferrum tunnels them on every HTTP route, so a route that did not pass them answers 403."""

import textwrap
import unittest

import yaml

from helpers import assert_structurally_valid, codes, migrate, one_proxy, plugins_of
from test_envoy import bootstrap_with_routes, minimal_bootstrap

TRIGGER = {"when": {"match": {"protocol": ["websocket"]}}}


class WebSocketTestCase(unittest.TestCase):
    def blocks(self, result, path):
        """The WebSocket 403 instances attached to the route on ``path``."""
        assert_structurally_valid(self, result.config)
        proxy = one_proxy(self, result.config, path)
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return [p for p in plugins_of(result.config, proxy) if p.get("trigger") == TRIGGER]

    def assert_blocked(self, result, report, path="/api"):
        blocks = self.blocks(result, path)
        self.assertEqual([(p["plugin_name"], p["config"]["status_code"]) for p in blocks],
                         [("request_termination", 403)])
        self.assertIn("websocket-upgrades-blocked", codes(report, "info"))

    def assert_passed(self, result, report, path="/api"):
        self.assertEqual(self.blocks(result, path), [])
        self.assertNotIn("websocket-upgrades-blocked", codes(report))


class EnvoyWebSocketTest(WebSocketTestCase):
    def convert(self, hcm_upgrades=None, route_upgrades=None):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        if hcm_upgrades is not None:
            hcm["upgrade_configs"] = hcm_upgrades
        if route_upgrades is not None:
            hcm["route_config"]["virtual_hosts"][0]["routes"][0]["route"]["upgrade_configs"] = route_upgrades
        result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
        return result, report

    def test_upgrades_are_blocked_unless_enabled(self):
        off = {"upgrade_type": "websocket", "enabled": False}
        for hcm_upgrades, route_upgrades in (
            (None, None), ([], []), ([off], None), ([{"upgrade_type": "websocket", "enabled": {"value": False}}], None),
            ([{"upgrade_type": "websocket", "enabled": "maybe"}], None),
            ([{"upgrade_type": "websocket"}], [off]), ([{"upgrade_type": "CONNECT"}], None),
        ):
            with self.subTest(hcm=hcm_upgrades, route=route_upgrades):
                result, report = self.convert(hcm_upgrades, route_upgrades)
                self.assert_blocked(result, report)
                self.assertFalse(report.has_errors, report.caveats)

    def test_enabled_upgrades_pass(self):
        on = {"upgrade_type": "websocket"}
        for hcm_upgrades, route_upgrades in (
            ([on], None), ([{"upgrade_type": "WebSocket", "enabled": {"value": True}}], None), (None, [on]),
            ([{"upgrade_type": "websocket", "enabled": False}], [on]), ([on], [{"upgrade_type": "CONNECT"}]),
        ):
            with self.subTest(hcm=hcm_upgrades, route=route_upgrades):
                result, report = self.convert(hcm_upgrades, route_upgrades)
                self.assert_passed(result, report)
                self.assertFalse(report.has_errors, report.caveats)

    def test_upgrade_with_its_own_filters_is_blocked_with_an_error(self):
        result, report = self.convert([{"upgrade_type": "websocket", "filters": [
            {"name": "envoy.filters.http.jwt_authn"}, {"name": "envoy.filters.http.router"}]}])
        self.assert_blocked(result, report)
        self.assertIn("envoy-upgrade-filters", codes(report, "error"))

    def test_other_upgrade_types_are_reported(self):
        _result, report = self.convert([{"upgrade_type": "websocket"}, {"upgrade_type": "spdy/3.1"}])
        self.assertIn("envoy-upgrade-type", codes(report, "warning"))
        _result, report = self.convert([{"upgrade_type": "websocket"}, {"upgrade_type": "spdy/3.1", "enabled": False}])
        self.assertNotIn("envoy-upgrade-type", codes(report))

    def test_routes_share_one_instance_and_keep_their_prefix_guards(self):
        doc = bootstrap_with_routes([
            {"name": "api", "match": {"prefix": "/api"}, "route": {"cluster": "c", "prefix_rewrite": "/v1"}},
            {"name": "root", "match": {"prefix": "/"}, "route": {"cluster": "c"}}])
        result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
        self.assert_blocked(result, report)
        self.assert_blocked(result, report, "/")
        self.assertEqual(self.blocks(result, "/api"), self.blocks(result, "/"))
        self.assertEqual([p["scope"] for p in self.blocks(result, "/")], ["proxy_group"])
        root = one_proxy(self, result.config, "/")
        self.assertEqual([p["config"]["trigger"] for p in plugins_of(result.config, root)
                          if p["plugin_name"] == "request_termination" and "trigger" not in p],
                         [{"path_prefix": "/api"}])

    def test_static_responses_get_no_block(self):
        doc = bootstrap_with_routes([{"name": "deny", "match": {"path_separated_prefix": "/deny"},
                                      "direct_response": {"status": 403}}])
        result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(len(plugins_of(result.config, one_proxy(self, result.config, "/deny"))), 1)
        self.assertNotIn("websocket-upgrades-blocked", codes(report))


class NginxWebSocketTest(WebSocketTestCase):
    def convert(self, location, server="", target="proxy_pass http://app.internal:8080", http=""):
        return migrate("nginx", textwrap.dedent(f"""
            events {{}}
            http {{
              {http}
              server {{
                listen 80;
                server_name app.example.test;
                {server}
                location /api/ {{ {target}; {location} }}
              }}
            }}
            """), fmt="nginx")[:2]

    def test_upgrade_is_blocked_unless_both_headers_are_forwarded(self):
        for location in ("", "proxy_set_header Upgrade $http_upgrade;", "proxy_set_header Connection upgrade;",
                         "proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection '';",
                         "proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection close;",
                         "proxy_set_header Upgrade ''; proxy_set_header Connection upgrade;",
                         "proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection no-upgrade;",
                         "proxy_set_header Upgrade not-websocket; proxy_set_header Connection upgrade;"):
            with self.subTest(location=location):
                result, report = self.convert(location)
                self.assert_blocked(result, report)
                self.assertNotIn("nginx-websocket-headers", codes(report))

    def test_forwarded_upgrade_passes(self):
        for location in ("proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection 'upgrade';",
                         "proxy_set_header upgrade $http_upgrade; proxy_set_header connection Upgrade;",
                         "proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade;",
                         "proxy_set_header Upgrade websocket; proxy_set_header Connection $http_connection;"):
            with self.subTest(location=location):
                result, report = self.convert(location)
                self.assert_passed(result, report)
                self.assertIn("nginx-websocket-headers", codes(report, "info"))

    USUAL = "proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade;"

    def test_usual_maps_pass(self):
        for http in ("map $http_upgrade $connection_upgrade { default upgrade; '' close; }",
                     "map $http_upgrade $connection_upgrade { default upgrade; '' ''; }",
                     "map ${http_upgrade} $connection_upgrade { '' close; default upgrade; }",
                     "map $http_upgrade $connection_upgrade { ~*^websocket$ upgrade; default close; }",
                     "map $http_upgrade $connection_upgrade { websocket Upgrade; default close; }",
                     r"map $http_upgrade $connection_upgrade { \websocket upgrade; default close; }",
                     r"map $http_upgrade $connection_upgrade { \default close; \~websocket close; default upgrade; }",
                     "map $http_upgrade $connection_upgrade { ~^$ close; default upgrade; }",
                     "map $http_upgrade $connection_upgrade { default 'keep-alive, Upgrade'; '' close; }",
                     "map $http_connection $connection_upgrade { ~*upgrade $http_connection; default keep-alive; }"):
            for location in (self.USUAL, self.USUAL.replace("$connection_upgrade", "${connection_upgrade}"),
                             self.USUAL.replace("$connection_upgrade", "'keep-alive, $connection_upgrade'")):
                with self.subTest(http=http, location=location):
                    result, report = self.convert(location, http=http)
                    self.assert_passed(result, report)
                    self.assertNotIn("nginx-websocket-unknown", codes(report))

    def test_map_that_does_not_pass_the_upgrade_is_blocked(self):
        for http in ("map $http_upgrade $connection_upgrade { default close; }",
                     "map $http_upgrade $connection_upgrade { websocket close; default upgrade; }",
                     "map $http_upgrade $connection_upgrade { '' upgrade; }",
                     "map $http_upgrade $connection_upgrade { ~^WebSocket$ no; default close; }",
                     "map $http_upgrade $connection_upgrade { default no-upgrade; }"):
            with self.subTest(http=http):
                result, report = self.convert(self.USUAL, http=http)
                self.assert_blocked(result, report)
                self.assertNotIn("nginx-websocket-unknown", codes(report))

    def test_variable_with_an_unknown_value_is_blocked_with_a_warning(self):
        upgrade = "proxy_set_header Upgrade $ws; proxy_set_header Connection upgrade;"
        for http, server, location in (
                ("map $host $ws { include upgrade.map; default ''; }", "", upgrade),
                ("map $host $ws { app.example.test $http_upgrade; default ''; }", "", upgrade),
                ("geo $ws { default websocket; }", "", upgrade),
                ("", "", upgrade),  # defined in a file that the input does not hold
                ("map $host $http_upgrade { include upgrade.map; }", "", self.USUAL),
                ("map $http_upgrade $connection_upgrade { include upgrade.map; default upgrade; }", "", self.USUAL),
                # Clients may write both values in any case, and other options before or after "upgrade".
                ("map $http_upgrade $ws { ~^WebSocket$ ''; default $http_upgrade; }", "", upgrade),
                ("map $http_upgrade $ws { ~SOCKET ''; default $http_upgrade; }", "", upgrade),
                ("map $http_upgrade $connection_upgrade { ~^websocket$ upgrade; default close; }", "", self.USUAL),
                ("map $http_connection $connection_upgrade { ~*upgrade$ upgrade; default close; }", "", self.USUAL),
                ("map $http_connection $ws { ~*^upgrade $http_upgrade; '~*, upgrade' $http_upgrade; default ''; }", "",
                 upgrade),
                ("map $http_connection $connection_upgrade { upgrade upgrade; default close; }", "", self.USUAL),
                ("map $http_connection $connection_upgrade { ~Upgrade upgrade; default close; }", "", self.USUAL),
                ("map $http_upgrade $connection_upgrade { ~w.b upgrade; default close; }", "", self.USUAL),
                ("", "", self.USUAL.replace("$connection_upgrade", "pre$connection_upgrade")),
                # The input's own $http_upgrade and $http_connection are not the request's headers.
                ("map $host $http_upgrade { default ''; } map $http_upgrade $connection_upgrade { '' close; default "
                 "upgrade; }", "", self.USUAL.replace("$http_upgrade", "websocket")),
                ("map $host $http_connection { default close; } map $http_upgrade $connection_upgrade { default "
                 "$http_connection; }", "", self.USUAL)):
            with self.subTest(http=http, server=server, location=location):
                result, report = self.convert(location, server, http=http)
                self.assert_blocked(result, report)
                self.assertIn("nginx-websocket-unknown", codes(report, "warning"))

    def test_inherited_headers_count(self):
        server = "proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade;"
        result, report = self.convert("", server)
        self.assert_passed(result, report)
        # NGINX drops the inherited list when a location sets any proxy_set_header itself.
        result, report = self.convert("proxy_set_header X-App one;", server)
        self.assert_blocked(result, report)

    def test_grpc_locations_are_blocked(self):
        result, report = self.convert("", target="grpc_pass grpc://app.internal:50051")
        self.assert_blocked(result, report)


if __name__ == "__main__":
    unittest.main()
