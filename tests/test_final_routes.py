"""Report entries and upstream settings come only from routes that reach the output, and never miss one that does."""

import copy
import unittest

import yaml

from helpers import assert_structurally_valid, codes, live_routes, migrate, one_proxy, upstream_of

TYPE = "type.googleapis.com/envoy.extensions."


def named(report, code, fragment=""):
    """Whether an error with ``code`` holds ``fragment``."""
    return any(item.severity == "error" and item.code == code and fragment in item.message for item in report.caveats)


class EnvoyFinalRoutesTest(unittest.TestCase):
    COOKIE = {"name": "s", "ttl": "60s", "path": "/"}

    @staticmethod
    def listener(routes, port=80, tls=False):
        """``routes`` holds (match, action) pairs, or such a list for each domain; a string matches a path prefix."""
        domains = routes if isinstance(routes, dict) else {"*": routes}
        chain = {"filters": [{"name": "envoy.filters.network.http_connection_manager", "typed_config": {
            "route_config": {"virtual_hosts": [{"name": domain, "domains": [domain], "routes": [
                {"match": {"path_separated_prefix": match} if isinstance(match, str) else match,
                 "route": copy.deepcopy(action)} for match, action in pairs]} for domain, pairs in domains.items()]},
            "http_filters": [{"name": "envoy.filters.http.router"}]}}]}
        if tls:
            chain["transport_socket"] = {"name": "envoy.transport_sockets.tls", "typed_config": {
                "@type": TYPE + "transport_sockets.tls.v3.DownstreamTlsContext",
                "common_tls_context": {"tls_certificates": [{"certificate_chain": {"filename": "/etc/synthetic/a.crt"},
                                                             "private_key": {"filename": "/etc/synthetic/a.key"}}]}}}
        return {"name": f"l{port}", "filter_chains": [chain],
                "address": {"socket_address": {"address": "0.0.0.0", "port_value": port}}}

    def convert(self, *listeners, clusters=None, **options):
        clusters = [{"name": name, "type": "STRICT_DNS", **copy.deepcopy(fields), "load_assignment": {
            "endpoints": [{"lb_endpoints": [{"endpoint": {"address": {"socket_address": {
                "address": f"{name}.internal", "port_value": 80}}}}]}]}}
            for name, fields in {"ok": {}, **(clusters or {})}.items()]
        result, report, _ = migrate("envoy", yaml.safe_dump({"static_resources": {
            "listeners": list(listeners), "clusters": clusters}}), **options)
        assert_structurally_valid(self, result.config)
        return result.config, report

    def hashed(self, *attributes, **cookie):
        cookie = {**self.COOKIE, "attributes": [{"name": name} for name in attributes], **cookie}
        return {"cluster": "c", "hash_policy": [{"cookie": cookie}]}

    def assert_cookie(self, config, report, path, expected, conflict=None):
        self.assertEqual(upstream_of(config, one_proxy(self, config, path))["hash_on_cookie_config"],
                         {"http_only": True, "ttl_seconds": 60, **expected})
        self.assertEqual([item.severity for item in report.caveats if item.code == "envoy-hash-cookie-conflict"],
                         [conflict] if conflict else [])

    def test_cookie_settings_come_from_a_live_route(self):
        clusters = {"c": {"lb_policy": "RING_HASH"}}
        weak, strict = self.hashed(), self.hashed("Secure", path="/admin")
        restricted = {"path": "/admin", "secure": True}
        for reason, listeners, options in (
                ("plaintext routes with an HTTPS-only profile",
                 [self.listener([("/a", weak)]), self.listener([("/b", strict)], 443, tls=True)], {"tls_only": True}),
                ("a listener on another plaintext port",
                 [self.listener([("/a", weak)], 8080), self.listener([("/b", strict), ("/c", {"cluster": "ok"})])], {}),
                ("a path that Ferrum cannot match",
                 [self.listener({"a.example.com": [({"safe_regex": {"regex": "/a(?!/b)"}}, weak)],
                                 "b.example.com": [("/b", strict)]})], {}),
                ("a setting that cannot be migrated",
                 [self.listener([("/a", {**weak, "future_field": 1}), ("/b", strict)])], {}),
                ("a path that an earlier route takes",
                 [self.listener([("/a", {"cluster": "ok"}), ("/a/old", weak), ("/b", strict)])], {})):
            with self.subTest(reason=reason):
                config, report = self.convert(*listeners, clusters=clusters, **options)
                self.assertEqual(len(config["upstreams"]), len(live_routes(config)))
                self.assert_cookie(config, report, "/b", restricted)

    def test_conflicts_between_live_routes_are_reported(self):
        clusters = {"c": {"lb_policy": "RING_HASH"}}
        weak, strict = self.hashed(), self.hashed("Secure", path="/admin")
        dead = {**self.hashed(path="/dead"), "future_field": 1}
        restricted = {"path": "/admin", "secure": True}
        for actions, kept, conflict in (((dead, weak, strict), {"path": "/"}, "error"),
                                        ((dead, strict, weak), restricted, "warning"),
                                        ((dead, strict, strict), restricted, None)):
            with self.subTest(conflict=conflict):
                routes = list(zip(("/a", "/b", "/d"), actions))
                config, report = self.convert(self.listener(routes), clusters=clusters)
                self.assert_cookie(config, report, "/b" if dead in actions else "/a", kept, conflict)


if __name__ == "__main__":
    unittest.main()
