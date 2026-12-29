"""Report entries and upstream settings come only from routes that reach the output, and never miss one that does."""

import contextlib
import copy
import unittest
from unittest import mock

import yaml

from helpers import assert_structurally_valid, codes, live_routes, migrate, one_proxy, upstream_of
from ferrum_migration.report import Report
from ferrum_migration.sources.common import cookie_attributes, hash_cookie_attributes

TYPE = "type.googleapis.com/envoy.extensions."


def named(report, code, fragment=""):
    """Whether an error with ``code`` holds ``fragment``."""
    return any(item.severity == "error" and item.code == code and fragment in item.message for item in report.caveats)


@contextlib.contextmanager
def added_entries():
    """The code of every entry handed to the report, in a list that also counts repeated ones."""
    found, add = [], Report.add

    def record(report, severity, code, *rest):
        found.append(code)
        add(report, severity, code, *rest)

    with mock.patch.object(Report, "add", record):
        yield found


class EnvoyFinalRoutesTest(unittest.TestCase):
    COOKIE = {"name": "s", "ttl": "60s", "path": "/"}
    TCP_CHECK = {"timeout": "1s", "interval": "5s", "unhealthy_threshold": 1, "healthy_threshold": 1}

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

    def cases(self):
        """(code, part of the message, action, clusters) of every entry about an upstream or its use."""
        def tls(config=None, **common):
            return {"c": {"transport_socket": {"name": "envoy.transport_sockets.tls", "typed_config": {
                "@type": TYPE + "transport_sockets.tls.v3.UpstreamTlsContext", **(config or {}),
                "common_tls_context": {"validation_context": {"trusted_ca": {"filename": "/etc/synthetic/ca.pem"}},
                                       **common}}}}}
        plain = {"cluster": "c"}
        split = {"weighted_clusters": {"clusters": [{"name": name, "weight": 50} for name in ("c", "d")]}}
        check = {"health_checks": [{**self.TCP_CHECK, "tcp_health_check": {}}]}
        weaker = {"health_checks": [{**self.TCP_CHECK, "tcp_health_check": {
            "send": {"text": "50"}, "receive": [{"text": "4F"}]}}]}
        cookie = {"cookie": {**self.COOKIE, "attributes": [{"name": "Partitioned"}]}}
        return (
            ("envoy-hash", "Partitioned", {**plain, "hash_policy": [cookie]}, {"c": {"lb_policy": "RING_HASH"}}),
            ("envoy-upstream-tls", "max_session_keys", plain, tls({"max_session_keys": 0})),
            ("envoy-upstream-tls", "alpn_protocols", plain, tls(alpn_protocols=["http/1.1"])),
            ("envoy-upstream-tls", "alpn_protocols", split,
             {**tls(), "d": tls(alpn_protocols=["http/1.1"])["c"]}),
            ("envoy-health", "do not have the same one", split, {"c": check, "d": {}}),
            ("envoy-health", "receive", plain, {"c": weaker}),
            ("envoy-health", "receive", split, {"c": check, "d": weaker}))

    def test_entries_need_a_live_route(self):
        everything, ok = {"prefix": "/"}, {"cluster": "ok"}
        for code, fragment, action, clusters in self.cases():
            refused = {**action, "future_field": 1}
            for reported, routes in (
                    (True, [("/x", action)]),
                    (True, [("/x", action), ("/x/old", action)]),  # the second is unreachable
                    (True, [("/x", action), ("/y", refused)]), (True, [("/y", refused), ("/x", action)]),
                    (False, [(everything, ok), ("/x", action)]),
                    (False, [("/y", refused), ("/x", ok)])):
                with self.subTest(code=code, fragment=fragment, routes=[match for match, _action in routes]):
                    config, report = self.convert(self.listener(routes), clusters=clusters)
                    self.assertEqual(named(report, code, fragment), reported)
                    self.assertEqual(len(live_routes(config)), 1)
                    if routes[0][0] is everything:
                        self.assertEqual(codes(report, "error"), set())

    def test_entries_of_a_shared_upstream_are_added_once(self):
        action, clusters = next((action, clusters) for _code, fragment, action, clusters in self.cases()
                                if fragment == "max_session_keys")
        split = {"weighted_clusters": {"clusters": [{"name": "c", "weight": 1} for _number in range(30)]}}
        for shared in (action, split):
            with self.subTest(action=next(iter(shared))), added_entries() as found:
                config, _report = self.convert(self.listener([(f"/r{number}", shared) for number in range(20)]),
                                               clusters=clusters)
                self.assertEqual(len(live_routes(config)), 20)
                self.assertEqual(found.count("envoy-upstream-tls"), 1)

    def test_entries_follow_the_listeners_that_ferrum_opens(self):
        for code, fragment, action, clusters in self.cases():
            for plain, secure, reported in ((action, {"cluster": "ok"}, False), ({"cluster": "ok"}, action, True),
                                            (action, action, True)):
                with self.subTest(code=code, fragment=fragment, reported=reported):
                    config, report = self.convert(self.listener([("/a", plain)]),
                                                  self.listener([("/b", secure)], 443, tls=True),
                                                  clusters=clusters, tls_only=True)
                    self.assertEqual([path for path, _hosts in live_routes(config)], ["/b"])
                    self.assertEqual(named(report, code, fragment), reported)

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


class IstioFinalRoutesTest(unittest.TestCase):
    PARTITIONED = {"loadBalancer": {"consistentHash": {"httpCookie": {
        "name": "s", "ttl": "0s", "path": "/", "attributes": [{"name": "Partitioned"}]}}}}

    def convert(self, routes, policies=None):
        """``routes`` holds (path prefix, {service: weight}, fields); ``policies`` holds the traffic policies."""
        def resource(kind, name, spec):
            return {"apiVersion": "networking.istio.io/v1", "kind": kind,
                    "metadata": {"name": name, "namespace": "istio-system"}, "spec": spec}
        http = [{"match": [{"uri": {"prefix": prefix}}], "route": [
            {"destination": {"host": f"{name}.example.net", "port": {"number": 80}}, "weight": weight}
            for name, weight in destinations.items()], **fields} for prefix, destinations, fields in routes]
        docs = [resource("Gateway", "gw", {"selector": {"istio": "ingressgateway"}, "servers": [
            {"port": {"number": 80, "name": "http", "protocol": "HTTP"}, "hosts": ["a.example.com"]}]}),
                resource("VirtualService", "a", {"hosts": ["a.example.com"], "gateways": ["gw"], "http": http})]
        for name in ("b", "c"):
            docs.append(resource("ServiceEntry", name, {
                "hosts": [f"{name}.example.net"], "ports": [{"number": 80, "name": "http", "protocol": "HTTP"}],
                "resolution": "STATIC", "endpoints": [{"address": "10.0.0.1"}, {"address": "10.0.0.2"}]}))
        for name, policy in (policies or {}).items():
            docs.append(resource("DestinationRule", name, {"host": f"{name}.example.net", "trafficPolicy": policy}))
        result, report, _ = migrate("istio", yaml.safe_dump_all(docs))
        assert_structurally_valid(self, result.config)
        return result.config, report

    def test_cookie_attributes_need_a_route_that_issues_the_cookie(self):
        both, refused = {"b": 50, "c": 50}, {"corsPolicy": {"allowCredentials": "yes"}}
        for reported, routes in (
                (True, [("/", {"b": 100}, {})]), (True, [("/", {"b": 100, "c": 0}, {})]),
                (False, [("/", both, {})]), (False, [("/", {"b": 0, "c": 100}, {})]),
                (False, [("/", {"c": 100}, {}), ("/old", {"b": 100}, {})]),
                (False, [("/x", {"b": 100}, refused), ("/y", {"c": 100}, {})]),
                (True, [("/", {"b": 100}, {}), ("/old", {"b": 100}, {})]),
                (True, [("/x", {"b": 100}, refused), ("/y", {"b": 100}, {})]),
                (True, [("/x", both, {}), ("/y", {"b": 100}, {})])):
            with self.subTest(routes=routes):
                config, report = self.convert(routes, {"b": self.PARTITIONED})
                self.assertTrue(live_routes(config))
                self.assertEqual(named(report, "istio-hash", "Partitioned"), reported)
                self.assertEqual(any("hash_on_cookie_config" in item for item in config["upstreams"]), reported)

    def test_cookie_attributes_of_a_shared_destination(self):
        policy = copy.deepcopy(self.PARTITIONED)
        policy["loadBalancer"]["consistentHash"]["httpCookie"]["attributes"] = [
            {"name": "Secure", "zone": "a"}, {"name": "HttpOnly", "zone": "b"}, {"name": "HttpOnly", "area": "c"},
            *({"name": f"extra-{number:02}"} for number in range(40))]
        source = "ferrum_migration.sources.istio."
        for host, services in (("b", ["b"] * 20), ("*", [f"s{number:02}" for number in range(20)])):
            with self.subTest(host=host), \
                    mock.patch(source + "hash_cookie_attributes", side_effect=hash_cookie_attributes) as settings, \
                    mock.patch(source + "cookie_attributes", side_effect=cookie_attributes) as fields:
                config, report = self.convert([(f"/{number:02}", {service: 100}, {})
                                               for number, service in enumerate(services)], {host: policy})
                self.assertEqual((settings.call_count, fields.call_count), (1, 1))
                destinations = len(set(services))
                self.assertEqual([item["hash_on_cookie_config"]["secure"] for item in config["upstreams"]],
                                 [True] * destinations)
                lost = {item.ref: item.message for item in report.caveats if item.code == "istio-hash"}
                self.assertEqual(len(lost), 20)
                for message in lost.values():
                    self.assertIn("extra-00, extra-01, extra-02, extra-03, extra-04, extra-05 and 34 more", message)
                # One entry for each set of fields and destination, in the order of the attributes.
                self.assertEqual([item.message.partition(" are not")[0].rpartition(" ")[2] for item in report.caveats
                                  if "httpCookie.attributes field(s)" in item.message], ["zone", "area"] * destinations)

    def test_retry_limits_need_a_live_route(self):
        limited = {"retries": {"attempts": 3, "retryOn": "connect-failure", "perTryTimeout": "2s"}}
        refused = {**limited, "corsPolicy": {"allowCredentials": "yes"}}
        for fragment, policies in (("perTryTimeout", {}), ("retryBudget", {"b": {"retryBudget": {}}})):
            for reported, routes in (
                    (True, [("/", limited)]), (True, [("/x", refused), ("/y", limited)]),
                    (True, [("/", limited), ("/old", limited)]),
                    (False, [("/", {}), ("/old", limited)]), (False, [("/x", refused), ("/y", {})])):
                with self.subTest(fragment=fragment, routes=routes):
                    config, report = self.convert([(path, {"b": 100}, fields) for path, fields in routes], policies)
                    self.assertEqual(len(live_routes(config)), 1)
                    self.assertEqual(named(report, "istio-retry", fragment), reported)


class NginxFinalRoutesTest(unittest.TestCase):
    def convert(self, servers, upstream="server a.internal:8080;", **options):
        result, report, _ = migrate("nginx", f"http {{ upstream pool {{ {upstream} }} {servers} }}", "nginx", **options)
        assert_structurally_valid(self, result.config)
        return [path for path, _hosts in live_routes(result.config)], report

    def test_entries_need_a_live_route(self):
        for code, setting, upstream in (
                ("nginx-limit-rate", "limit_rate 100k;", "server a.internal:8080;"),
                ("nginx-upstream-max-conns", "", "server a.internal:8080 max_conns=5;"),
                ("nginx-add-header", "add_header Content-Security-Policy $policy;", "server a.internal:8080;")):
            live = f"location /x/ {{ {setting} proxy_pass http://pool; }}"
            refused = f"location /y/ {{ {setting} limit_conn z 1; proxy_pass http://pool; }}"
            other = "location /z/ { proxy_pass http://b.internal:8080; }"
            regex = "location ~ /x/v1 { proxy_pass http://b.internal:8080; }"
            for locations, paths, reported in ((live, ["/x"], True), (live + refused, ["/x"], True),
                                               (refused + live, ["/x"], True), (refused + other, ["/z"], False),
                                               (live + regex, [], False)):
                with self.subTest(code=code, locations=locations):
                    found, report = self.convert(f"server {{ listen 80; {locations} }}", upstream)
                    self.assertEqual(found, paths)
                    self.assertEqual(named(report, code), reported)
            for plain, secure, reported in ((live, other, False), (live, live, True), (other, live, True)):
                with self.subTest(code=code, plain=plain, secure=secure):
                    found, report = self.convert(
                        "ssl_certificate /a.crt; ssl_certificate_key /a.key; server { listen 80 default_server; "
                        "listen 443 ssl default_server; return 404; } server { listen 80; server_name a.example.com; "
                        f"{plain} }} server {{ listen 443 ssl; server_name b.example.com; {secure} }}",
                        upstream, tls_only=True)
                    self.assertEqual(found, ["/z" if secure is other else "/x"])
                    self.assertEqual(named(report, code), reported)

    def test_entries_of_shared_blocks_are_added_once(self):
        locations = "".join(f"location /r{number}/ {{ proxy_pass http://pool; }} " for number in range(20))
        with added_entries() as found:
            paths, _report = self.convert(
                "server { listen 80; add_header Content-Security-Policy $policy always; add_header X-A $a always; "
                f"{locations} }}", f"server a.internal:8080 {'max_conns=5 ' * 30}; server b.internal:8080 max_conns=5;")
        self.assertEqual(len(paths), 20)
        self.assertEqual(found.count("nginx-upstream-max-conns"), 1)
        # Each route holds the two entries of its scope. The redirects and the 404 share the entries of the server.
        self.assertLessEqual(found.count("nginx-add-header"), 20 * 2 + 3 * 2)

    def test_connection_limit_needs_a_migrated_upstream(self):
        for server in ("b.internal service=http resolve", "unix:/run/app.sock", "b.internal:99999"):
            with self.subTest(server=server):
                found, report = self.convert("server { listen 80; location /x/ { proxy_pass http://pool; } }",
                                             f"server a.internal:8080 max_conns=5; server {server};")
                self.assertEqual(found, [])
                self.assertIn("route-refused", codes(report, "error"))
                self.assertNotIn("nginx-upstream-max-conns", codes(report))

    def test_lost_headers_of_an_answer_need_a_live_route(self):
        for extra, reported in (("", True), ("limit_conn z 1; if ($slow) { return 503; }", False)):
            with self.subTest(extra=extra):
                _found, report = self.convert("server { listen 80; location = /x { add_header X-Frame-Options $frame; "
                                              f"{extra} return 200 ok; }} }}")
                self.assertEqual(named(report, "nginx-add-header"), reported)


class KongFinalRoutesTest(unittest.TestCase):
    LIVE, REFUSED = {}, {"snis": ["a.example.com"]}

    def convert(self, routes, plugins=(), upstream=None):
        """``routes`` holds (fields, plugins); the routes match /r0, /r1 and so on."""
        doc = {"_format_version": "3.0", "plugins": list(plugins),
               "upstreams": [{"name": "pool", "targets": [{"target": "10.0.0.1:80"}], **(upstream or {})}],
               "services": [{"name": "s", "host": "pool", "port": 80, "protocol": "http", "routes": [
                   {"name": f"r{number}", "paths": [f"/r{number}"], "hosts": [f"{number}.example.com"], **fields,
                    "plugins": list(own)} for number, (fields, own) in enumerate(routes)]}]}
        result, report, _ = migrate("kong", yaml.safe_dump(doc))
        self.assertEqual(len(live_routes(result.config)), sum(fields is self.LIVE for fields, _own in routes))
        return report

    def test_login_protection_needs_a_live_route(self):
        plain = [{"name": "basic-auth", "config": {}}]
        limited = [{"name": "basic-auth", "config": {"brute_force_protection": {"strategy": "memory"}}}]
        for routes, plugins, reported in (
                ([(self.LIVE, limited)], (), True), ([(self.REFUSED, limited)], (), False),
                ([(self.REFUSED, limited), (self.LIVE, plain)], (), False),
                ([(self.REFUSED, limited), (self.LIVE, limited)], (), True),
                ([(self.LIVE, limited), (self.REFUSED, plain)], (), True),
                # A plugin of the route replaces the global one.
                ([(self.LIVE, ())], limited, True), ([(self.LIVE, plain)], limited, False),
                ([(self.LIVE, plain), (self.LIVE, ())], limited, True), ([(self.REFUSED, ())], limited, False)):
            with self.subTest(routes=routes, plugins=plugins):
                report = self.convert(routes, plugins)
                self.assertEqual(named(report, "kong-basic-auth-brute-force"), reported)

    def test_entries_of_shared_plugins_and_upstreams_are_added_once(self):
        limited = [{"name": "basic-auth", "config": {"brute_force_protection": {"strategy": "memory"}}}]
        with added_entries() as found:
            self.convert([(self.LIVE, ())] * 20, limited, {"healthchecks": {"threshold": 20}})
        self.assertEqual(found.count("kong-basic-auth-brute-force"), 1)
        self.assertEqual(found.count("kong-health-threshold"), 1)

    def test_health_threshold_needs_a_live_route(self):
        for routes, reported in (((self.LIVE,), True), ((self.REFUSED,), False), ((self.REFUSED, self.LIVE), True),
                                 ((self.LIVE, self.REFUSED), True)):
            with self.subTest(routes=routes):
                report = self.convert([(fields, ()) for fields in routes],
                                      upstream={"healthchecks": {"threshold": 20}})
                self.assertEqual(named(report, "kong-health-threshold"), reported)


if __name__ == "__main__":
    unittest.main()
