import itertools
import json
import textwrap
import unittest

import yaml

from helpers import answer, assert_structurally_valid, codes, live_routes, migrate, one_proxy, own_plugins_of, plugin, \
    plugins_of, proxies, read_fixture, rendered_profile, upstream_of

from ferrum_migration.errors import InputError
from ferrum_migration.limits import Limits
from ferrum_migration.report import Report
from ferrum_migration.sources.common import SourceContext
from ferrum_migration.sources.traefik import CONTROLS_ASSERTION_FLAG, RuleError, evaluate_term, \
    parent_refs_violations, rule_envelope, rule_to_dnf, translate, typed_field_problems


def asserted(text, **kwargs):
    """Convert with the operator's statement (``--assert-traefik-input-includes-effective-controls``).

    Used for the mapping tests below: their synthetic inputs stand for deployments whose every effective routing, TLS
    and access control within the converted scope is in the input: static entryPoints (named, or the defaults) add
    no TLS, client options, middlewares, redirections, forwarded-header trust or bind restriction, and no other
    provider adds TLS options (no 'default' outside the input), SNI option conflicts or competing routers. Default
    behavior without the statement is covered by TraefikInputControlsTest.
    """
    return migrate("traefik", text, traefik_controls_asserted=True, **kwargs)


class TraefikRuleTest(unittest.TestCase):
    def test_dnf_expansion_and_v2_multi_args(self):
        terms = rule_to_dnf("Host(`a.example.com`, `b.example.com`) && (PathPrefix(`/x`) || Path(`/y`))", 32)
        self.assertEqual(len(terms), 4)
        evaluated = [evaluate_term(term) for term in terms]
        self.assertIn({"hosts": {"a.example.com"}, "kind": "prefix", "path": "/x", "methods": None, "extra": []},
                      evaluated)

    def test_negation_and_header_are_extra_conditions(self):
        term = rule_to_dnf("!Host(`a.example.com`) && Header(`X`, `1`)", 32)[0]
        self.assertEqual(sorted(evaluate_term(term)["extra"]), ["Header matcher", "negation"])

    def test_contradictory_hosts_are_unsatisfiable(self):
        term = rule_to_dnf("Host(`a.example.com`) && Host(`b.example.com`)", 32)[0]
        self.assertIsNone(evaluate_term(term))

    def test_only_combined_matchers_count_as_alternatives(self):
        hosts = ", ".join(f"`h{number}.example.com`" for number in range(33))
        self.assertEqual(len(rule_to_dnf(f"Host({hosts})", 32)), 33)
        for rule in (f"Host({hosts}) && Path(`/x`)", f"Host({hosts}) || Path(`/x`)"):
            with self.assertRaises(RuleError):
                rule_to_dnf(rule, 32)

    def test_bad_rules_raise(self):
        for rule in ("Host(`a`", "Host(a)", "&& Host(`a`)", "(" * 40 + "Host(`a`)" + ")" * 40):
            with self.assertRaises(RuleError):
                rule_to_dnf(rule, 32)

    def test_double_quoted_strings_are_go_strings(self):
        for literal, expected in (
            ('"/api"', "/api"),
            (r'"\x2fapi"', "/api"),
            (r'"/\u0061pi"', "/api"),
            (r'"/\U00000061pi"', "/api"),
            (r'"\057api"', "/api"),
            (r'"/a\\x41"', r"/a\x41"),
            (r'"/\"a\""', '/"a"'),
            (r'"/\a\b\f\n\r\t\v"', "/\a\b\f\n\r\t\v"),
            (r'"/\xc3\xa9"', "/\u00e9"),
            ('"/\u00e9"', "/\u00e9"),
        ):
            with self.subTest(literal=literal):
                self.assertEqual(evaluate_term(rule_to_dnf(f"Path({literal})", 32)[0])["path"], expected)

    def test_backquoted_strings_are_raw(self):
        for literal, expected in ((r"`/a\x41\n\"`", r'/a\x41\n\"'), (r"`/a\q`", r"/a\q"), ("`/a\rb`", "/ab")):
            with self.subTest(literal=literal):
                self.assertEqual(evaluate_term(rule_to_dnf(f"Path({literal})", 32)[0])["path"], expected)

    def test_strings_go_rejects_raise(self):
        for literal in (r'"/\q"', r'"/\x4"', r'"/\x4g"', r'"/\u004"', r'"/\ud800"', r'"/\U00110000"', r'"/\UFFFFFFFF"',
                        r'"/\47"', r'"/\089"', r'"/\400"', r'"/\'"', r'"/\xff"', '"/a\nb"', "'/a'", "'/'"):
            with self.subTest(literal=literal):
                with self.assertRaises(RuleError):
                    rule_to_dnf(f"Path({literal})", 32)
                self.assertEqual(rule_envelope(f"Host(`a.example.com`) && Path({literal})"), ([], "/"))

    def test_envelope_of_a_rule_that_is_not_translated(self):
        for rule, expected in (
            ("Host(`A.example.com`, `b.example.com`) && PathPrefix(`/x`)", (["a.example.com", "b.example.com"], "/x")),
            ("(Host(`a.example.com`) && Path(`/x/y`)) || (Host(`b.example.com`) && Path(`/x/y`))",
             (["a.example.com", "b.example.com"], "/x/y")),
            ("Host(`a.example.com`) && (Host(`a.example.com`) || Host(`b.example.com`)) && PathPrefix(`/x`) "
             "&& PathPrefix(`/x/y`)", (["a.example.com"], "/x/y")),
            ("Host(`a.example.com`) && !PathPrefix(`/x`)", (["a.example.com"], "/")),
            ("Host(`a.example.com`) || PathPrefix(`/x`)", ([], "/")),
            ("HostRegexp(`.*`) && PathPrefix(`/x`)", ([], "/x")),
            ("Host(a.example.com)", ([], "/")),
            ("(" * 40 + "Host(`a.example.com`)" + ")" * 40, ([], "/")),
        ):
            with self.subTest(rule=rule[:60]):
                self.assertEqual(rule_envelope(rule), expected)

    def test_expansion_cap(self):
        rule = " && ".join(f"(PathPrefix(`/a{i}`) || PathPrefix(`/b{i}`))" for i in range(8))
        with self.assertRaises(RuleError):
            rule_to_dnf(rule, 32)


class TraefikUntranslatedRuleTest(unittest.TestCase):
    """A router whose rule is not translated keeps every request it may match away from the other routers."""

    HOST = "Host(`app.example.test`)"

    def _convert(self, routers):
        doc = {"http": {
            "routers": {name: {"service": "app", **router} for name, router in routers.items()},
            "middlewares": {"local-only": {"ipAllowList": {"sourceRange": ["127.0.0.1/32"]}}},
            "services": {"app": {"loadBalancer": {"servers": [{"url": "http://app.internal:8080"}]}}}}}
        result, report, _ = asserted(json.dumps(doc), fmt="json")
        assert_structurally_valid(self, result.config)
        return result.config, report

    def test_fallback_routers_do_not_receive_its_requests(self):
        many = " || ".join(["Host(`app.example.test`)"] + [f"Host(`h{i}.example.test`)" for i in range(40)])
        for label, rule, hosts_known in (
            ("long", self.HOST + " && PathPrefix(`/`)" * 300, True),
            ("alternatives", f"({many}) && PathPrefix(`/`)", True),
            ("nested", "(" * 40 + self.HOST + ")" * 40, False),
            ("unreadable", "Host(app.example.test)", False),
        ):
            for fallback in (self.HOST, self.HOST + " && PathPrefix(`/`)", self.HOST + " && PathPrefix(`/users`)",
                             "PathPrefix(`/`)", "PathPrefix(`/users`)"):
                with self.subTest(rule=label, fallback=fallback):
                    config, report = self._convert({
                        "protected": {"rule": rule, "priority": 100, "middlewares": ["local-only"]},
                        "fallback": {"rule": fallback, "priority": 1},
                        "other": {"rule": "Host(`other.example.org`)", "priority": 2}})
                    self.assertEqual(answer(config, "app.example.test", "/users/1"), "refused")
                    self.assertEqual(answer(config, "other.example.org", "/users/1"),
                                     "migrated" if hosts_known else "refused")
                    self.assertIn("route-refused", codes(report, "error"))

    def test_escapes_in_a_rule_name_the_host_and_path_traefik_matched(self):
        config, report = self._convert({
            "app": {"rule": r'Host("app\x2eexample\u002etest") && PathPrefix("/\141dmin/")'}})
        self.assertEqual([answer(config, "app.example.test", path) for path in ("/admin/x", "/shop")],
                         ["migrated", "none"])
        self.assertFalse(report.has_errors)
        for rule in (r'Host("app.example.test") && PathPrefix("/\d")', r'Host("\tapp.example.test")'):
            with self.subTest(rule=rule):
                config, report = self._convert({"app": {"rule": rule}})
                self.assertEqual(answer(config, "app.example.test", "/d"), "refused")
                self.assertIn("route-refused", codes(report, "error"))

    def test_only_the_path_it_may_match_is_closed(self):
        config, _ = self._convert({
            "protected": {"rule": self.HOST + " && PathPrefix(`/admin`)" * 300, "priority": 100},
            "fallback": {"rule": self.HOST, "priority": 1}})
        self.assertEqual([answer(config, "app.example.test", path) for path in ("/admin/x", "/admin.php", "/shop")],
                         ["refused", "guard", "migrated"])

    def test_routers_on_one_ferrum_path_stay_closed_in_any_order(self):
        rules = {"dir": self.HOST + " && PathPrefix(`/admin/`)", "plain": self.HOST + " && PathPrefix(`/admin`)",
                 "root": self.HOST}
        for order in itertools.permutations(rules):
            with self.subTest(order=order):
                config, _ = self._convert({name: {"rule": rules[name]} for name in order})
                self.assertEqual([answer(config, "app.example.test", path)
                                  for path in ("/admin", "/admin/x", "/admin.php", "/shop")],
                                 ["refused", "refused", "guard", "migrated"])


class TraefikFixtureTest(unittest.TestCase):
    def setUp(self):
        self.result, self.report, _ = asserted(read_fixture("traefik", "dynamic.yaml"))
        self.config = self.result.config

    def test_structure(self):
        assert_structurally_valid(self, self.config)
        self.assertTrue(self.result.tls_only)
        self.assertIn("traefik-https-redirect", codes(self.report, "info"))

    def test_strip_prefix_headers_and_rate_limit(self):
        proxy = one_proxy(self, self.config, "/api", "app.example.com")
        self.assertTrue(proxy["strip_listen_path"])
        self.assertTrue(proxy["preserve_host_header"])
        upstream = upstream_of(self.config, proxy)
        self.assertEqual(len(upstream["targets"]), 2)
        self.assertEqual(upstream["health_checks"]["active"],
                         {"http_path": "/health", "interval_seconds": 10, "timeout_ms": 3000,
                          "healthy_status_codes": list(range(200, 400))})
        request_rules = plugin(self, self.config, proxy, "request_transformer")["config"]["rules"]
        self.assertIn({"operation": "update", "target": "header", "key": "x-gateway", "value": "ferrum"}, request_rules)
        self.assertIn({"operation": "remove", "target": "header", "key": "x-debug"}, request_rules)
        response_rules = plugin(self, self.config, proxy, "response_transformer")["config"]["rules"]
        keys = {rule["key"]: rule.get("value") for rule in response_rules}
        self.assertEqual(keys["strict-transport-security"], "max-age=31536000; includeSubDomains")
        self.assertEqual(keys["x-frame-options"], "DENY")
        self.assertEqual(keys["x-content-type-options"], "nosniff")
        rate = plugin(self, self.config, proxy, "rate_limiting")["config"]
        self.assertEqual(rate, {"limit_by": "ip", "limits": [{"scope": "default", "requests_per_minute": 50}]})

    def test_host_only_root_with_guards(self):
        root = [p for p in proxies(self.config, host="app.example.com") if "listen_path" not in p]
        self.assertEqual(len(root), 1)
        self.assertEqual(root[0]["backend_host"], "frontend.internal")
        self.assertFalse(root[0]["preserve_host_header"])
        guards = sorted(p["config"]["trigger"]["path_prefix"] for p in plugins_of(self.config, root[0])
                        if p["plugin_name"] == "request_termination")
        # /admin is refused (Header matcher); its string-prefix siblings must not reach the host-only root.
        self.assertEqual(guards, ["/admin", "/api", "/beta", "/v2"])

    def test_weighted_canary_shares_one_upstream(self):
        v2 = one_proxy(self, self.config, "/v2", "app.example.com")
        beta = one_proxy(self, self.config, "/beta", "app.example.com")
        self.assertEqual(v2["upstream_id"], beta["upstream_id"])
        upstream = upstream_of(self.config, v2)
        self.assertEqual(upstream["algorithm"], "weighted_round_robin")
        self.assertEqual([t["weight"] for t in upstream["targets"]], [9, 1])

    def test_header_matcher_and_internal_service_refused(self):
        admin = one_proxy(self, self.config, "/admin", "app.example.com")
        self.assertEqual(admin["labels"]["ferrum-migration/status"], "refused")
        dashboard = proxies(self.config, host="traefik.example.com")
        self.assertEqual(len(dashboard), 1)
        self.assertEqual(dashboard[0]["labels"]["ferrum-migration/status"], "refused")


class TraefikSemanticsTest(unittest.TestCase):
    def test_toml_v2_hosts_and_ip_allow_list(self):
        result, report, _ = asserted(read_fixture("traefik", "dynamic.toml"), fmt="toml")
        proxy = one_proxy(self, result.config, "/api")
        self.assertEqual(proxy["hosts"], ["a.example.com", "b.example.com"])
        self.assertFalse(proxy["strip_listen_path"])
        self.assertEqual(plugin(self, result.config, proxy, "ip_restriction")["config"],
                         {"allow": ["192.0.2.0/24", "2001:db8::/32"]})
        # The only review item is the string-prefix sibling report: Traefik's PathPrefix(`/api`) also forwarded
        # /apix, which this output answers with 404.
        self.assertEqual({c.code for c in report.caveats if c.severity == "error"}, {"prefix-string-siblings"})

    def _doc(self, routers, middlewares=None):
        return yaml.safe_dump({"http": {
            "routers": routers,
            "middlewares": middlewares or {},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}},
        }})

    def test_allowed_hosts_from_several_middlewares_never_broaden(self):
        # Each headers middleware checks its own allowedHosts; the later, broader list must not replace the
        # earlier one that rejects a.example.test.
        router = {"r": {"rule": "Host(`a.example.test`) && Path(`/x`)", "service": "s",
                        "middlewares": ["narrow", "broad"]}}
        middlewares = {"narrow": {"headers": {"allowedHosts": ["b.example.test"]}},
                       "broad": {"headers": {"allowedHosts": ["a.example.test", "b.example.test"]}}}
        result, _report, _ = asserted(self._doc(router, middlewares))
        self.assertEqual(one_proxy(self, result.config, "=/x", "a.example.test")["labels"]["ferrum-migration/status"],
                         "refused")
        # One list covering the router host is a no-op, unless hostsProxyHeaders also subjects other headers to it.
        result, _report, _ = asserted(self._doc(router, {
            "narrow": {"headers": {"allowedHosts": ["a.example.test"]}}, "broad": {"headers": {}}}))
        self.assertEqual(one_proxy(self, result.config, "=/x", "a.example.test")["labels"]["ferrum-migration/status"],
                         "migrated")
        result, _report, _ = asserted(self._doc(router, {
            "narrow": {"headers": {"allowedHosts": ["a.example.test"], "hostsProxyHeaders": ["X-Forwarded-Host"]}},
            "broad": {"headers": {}}}))
        self.assertEqual(one_proxy(self, result.config, "=/x", "a.example.test")["labels"]["ferrum-migration/status"],
                         "refused")

    def test_higher_priority_catch_all_shadows_specific_router(self):
        result, report, _ = asserted(self._doc({
            "catchall": {"rule": "PathPrefix(`/`)", "priority": 1000, "service": "s"},
            "api": {"rule": "PathPrefix(`/api`)", "service": "s"},
        }))
        self.assertEqual(proxies(result.config, "/api"), [])
        self.assertIn("route-shadowed", codes(report, "warning"))

    def test_equal_priority_overlap_is_refused(self):
        result, _report, _ = asserted(self._doc({
            "a": {"rule": "PathPrefix(`/a`)", "priority": 10, "service": "s"},
            "b": {"rule": "PathPrefix(`/a/b`)", "priority": 10, "service": "s"},
        }))
        for proxy in result.config["proxies"]:
            self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")

    def test_forward_auth_is_refused(self):
        result, _report, _ = asserted(self._doc(
            {"r": {"rule": "PathPrefix(`/p`)", "service": "s", "middlewares": ["auth"]}},
            {"auth": {"forwardAuth": {"address": "http://auth.internal/check"}}}))
        self.assertEqual(one_proxy(self, result.config, "/p")["labels"]["ferrum-migration/status"], "refused")

    def test_basic_auth_users_never_echoed(self):
        fake_hash = "test:$apr1$fakefake$0123456789abcdefghijkl"
        result, report, _ = asserted(self._doc(
            {"r": {"rule": "PathPrefix(`/b`)", "service": "s", "middlewares": ["ba"]}},
            {"ba": {"basicAuth": {"users": [fake_hash], "removeHeader": True}}}))
        proxy = one_proxy(self, result.config, "/b")
        self.assertEqual(plugin(self, result.config, proxy, "basic_auth")["config"], {"hide_credentials": True})
        self.assertNotIn("fakefake", json.dumps(result.config))
        self.assertNotIn("fakefake", json.dumps([c.to_dict() for c in report.caveats]))

    def test_ip_strategy_refused(self):
        result, _report, _ = asserted(self._doc(
            {"r": {"rule": "PathPrefix(`/i`)", "service": "s", "middlewares": ["ip"]}},
            {"ip": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"], "ipStrategy": {"depth": 1}}}}))
        self.assertEqual(one_proxy(self, result.config, "/i")["labels"]["ferrum-migration/status"], "refused")

    def test_conditional_strip_prefix_refused(self):
        result, _report, _ = asserted(self._doc(
            {"r": {"rule": "PathPrefix(`/api`)", "service": "s", "middlewares": ["strip"]}},
            {"strip": {"stripPrefix": {"prefixes": ["/api/v1"]}}}))
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "refused")

    def test_strip_prefix_shorter_than_route_uses_backend_path(self):
        result, _report, _ = asserted(self._doc(
            {"r": {"rule": "PathPrefix(`/api/v1`)", "service": "s", "middlewares": ["strip"]}},
            {"strip": {"stripPrefix": {"prefixes": ["/api"]}}}))
        proxy = one_proxy(self, result.config, "/api/v1")
        self.assertTrue(proxy["strip_listen_path"])
        self.assertEqual(proxy["backend_path"], "/v1")

    def test_path_prefix_siblings_are_reported_not_widened(self):
        result, report, _ = asserted(self._doc({"r": {"rule": "PathPrefix(`/api`)", "service": "s"}}))
        self.assertEqual([p.get("listen_path") for p in result.config["proxies"]], ["/api"])
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn("prefix-string-siblings", codes(report, "error"))

    def test_exact_path_and_trailing_slash_prefix_have_no_sibling_report(self):
        # Path(`/status`) is exact; PathPrefix(`/api/`) siblings all continue at a '/' boundary.
        _result, report, _ = asserted(self._doc({
            "status": {"rule": "Path(`/status`)", "service": "s"},
            "api": {"rule": "PathPrefix(`/api/`)", "service": "s"},
        }))
        self.assertNotIn("prefix-string-siblings", codes(report))


class TraefikServersTransportTest(unittest.TestCase):
    def _doc(self, services, transports, router_service="split"):
        return yaml.safe_dump({"http": {
            "routers": {"r": {"rule": "PathPrefix(`/w`)", "service": router_service}},
            "services": services,
            "serversTransports": transports,
        }})

    def _weighted(self, transport_a, transport_b):
        services = {
            "split": {"weighted": {"services": [{"name": "a", "weight": 3}, {"name": "b", "weight": 1}]}},
            "a": {"loadBalancer": {"servers": [{"url": "http://a.internal:80"}]}},
            "b": {"loadBalancer": {"servers": [{"url": "http://b.internal:80"}]}},
        }
        if transport_a:
            services["a"]["loadBalancer"]["serversTransport"] = transport_a
        if transport_b:
            services["b"]["loadBalancer"]["serversTransport"] = transport_b
        return services

    TIMEOUTS = {"forwardingTimeouts": {"dialTimeout": "2s", "responseHeaderTimeout": "7s"}}

    def test_weighted_children_keep_agreeing_forwarding_timeouts(self):
        result, report, _ = asserted(self._doc(self._weighted("t", "t"), {"t": self.TIMEOUTS}))
        proxy = one_proxy(self, result.config, "/w")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual((proxy["backend_connect_timeout_ms"], proxy["backend_read_timeout_ms"]), (2000, 7000))
        self.assertIn("timeout-approximate", codes(report, "warning"))

    def test_weighted_children_with_different_timeouts_are_refused(self):
        result, report, _ = asserted(self._doc(self._weighted("t", None), {"t": self.TIMEOUTS}))
        self.assertEqual(one_proxy(self, result.config, "/w")["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("route-refused", codes(report, "error"))

    def test_weighted_child_with_undefined_transport_is_refused(self):
        result, _report, _ = asserted(self._doc(self._weighted("missing", "missing"), {}))
        self.assertEqual(one_proxy(self, result.config, "/w")["labels"]["ferrum-migration/status"], "refused")

    def test_identity_controls_are_refused_for_direct_and_weighted_backends(self):
        direct = {"d": {"loadBalancer": {"servers": [{"url": "https://d.internal:443"}], "serversTransport": "pin"}}}
        result, _report, _ = asserted(self._doc(
            direct, {"pin": {"peerCertURI": "spiffe://example.test/backend"}}, router_service="d"))
        self.assertEqual(one_proxy(self, result.config, "/w")["labels"]["ferrum-migration/status"], "refused")
        result, _report, _ = asserted(self._doc(
            self._weighted("id", "id"), {"id": {"spiffe": {"ids": ["spiffe://example.test/backend"]}}}))
        self.assertEqual(one_proxy(self, result.config, "/w")["labels"]["ferrum-migration/status"], "refused")
        # Several pinned roots cannot be expressed; Ferrum's default trust store would trust more CAs.
        result, _report, _ = asserted(self._doc(
            direct, {"pin": {"rootCAs": ["/etc/test-only/ca-a.pem", "/etc/test-only/ca-b.pem"]}}, router_service="d"))
        self.assertEqual(one_proxy(self, result.config, "/w")["labels"]["ferrum-migration/status"], "refused")


class TraefikWeightedChildWeightTest(unittest.TestCase):
    """Traefik's WRRService.SetDefaults gives an omitted child weight the value 1; an explicit 0 excludes the child."""

    def _convert(self, children):
        doc = yaml.safe_dump({"http": {
            "routers": {"r": {"rule": "PathPrefix(`/w`)", "service": "split"}},
            "services": {
                "split": {"weighted": {"services": children}},
                "blue": {"loadBalancer": {"servers": [{"url": "http://blue.internal:80"}]}},
                "green": {"loadBalancer": {"servers": [{"url": "http://green.internal:80"}]}},
            },
        }})
        result, report, _ = asserted(doc)
        return one_proxy(self, result.config, "/w"), result.config, report

    def _targets(self, config, proxy):
        return {t["host"]: t["weight"] for t in upstream_of(config, proxy)["targets"]}

    def test_omitted_weight_defaults_to_one(self):
        omitted, config, report = self._convert([{"name": "blue", "weight": 3}, {"name": "green"}])
        explicit, explicit_config, _ = self._convert([{"name": "blue", "weight": 3}, {"name": "green", "weight": 1}])
        self.assertEqual(omitted["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(self._targets(config, omitted), {"blue.internal": 3, "green.internal": 1})
        self.assertEqual(self._targets(config, omitted), self._targets(explicit_config, explicit))
        self.assertNotIn("route-refused", codes(report))

    def test_all_weights_omitted_split_evenly(self):
        proxy, config, _ = self._convert([{"name": "blue"}, {"name": "green"}])
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(self._targets(config, proxy), {"blue.internal": 1, "green.internal": 1})

    def test_explicit_null_weight_defaults_to_one(self):
        proxy, config, _ = self._convert([{"name": "blue", "weight": 3}, {"name": "green", "weight": None}])
        self.assertEqual(self._targets(config, proxy), {"blue.internal": 3, "green.internal": 1})

    def test_explicit_zero_weight_still_excludes_child(self):
        proxy, config, _ = self._convert([{"name": "blue", "weight": 3}, {"name": "green", "weight": 0}])
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(set(self._targets(config, proxy)), {"blue.internal"})
        proxy, _config, _ = self._convert([{"name": "blue", "weight": 0}, {"name": "green", "weight": 0}])
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")

    def test_invalid_weight_refuses_route(self):
        for bad in ("heavy", -1, 1.5, True, [1]):
            with self.subTest(weight=bad):
                proxy, _config, report = self._convert([{"name": "blue", "weight": 3}, {"name": "green", "weight": bad}])
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("route-refused", codes(report, "error"))


class TraefikClientAuthTest(unittest.TestCase):
    """The default TLS options' clientAuth becomes the frontend client CA of every HTTPS route, or refuses them all;
    it is never dropped. (Other TLS options refuse HTTPS through the handshake scope; see TraefikHandshakeScopeTest.)"""

    CA = "/etc/test-only/client-ca.pem"  # synthetic path; never read by the tool

    def _doc(self, routers, options=None):
        doc = {"http": {"routers": routers,
                        "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}}}
        if options is not None:
            doc["tls"] = {"options": options}
        return yaml.safe_dump(doc)

    def _status(self, result, path, host=None):
        return one_proxy(self, result.config, path, host)["labels"]["ferrum-migration/status"]

    def test_default_client_auth_is_preserved_for_every_https_route(self):
        # One homogeneous handshake policy: routers naming no options, an empty reference (Traefik treats it as
        # unset) and routers naming exactly 'default', on different hosts and paths, all get the default options'
        # client CA. (A qualified 'default@file' is a different name: see TraefikHandshakeScopeTest.)
        routers = {
            "implicit": {"rule": "Host(`m.example.test`) && Path(`/m`)", "service": "s", "tls": {}},
            "explicit": {"rule": "Host(`n.example.test`) && Path(`/n`)", "service": "s",
                         "tls": {"options": "default"}},
            "empty": {"rule": "Host(`o.example.test`) && Path(`/o`)", "service": "s",
                      "tls": {"options": ""}},
        }
        result, report, plan = asserted(self._doc(routers, {"default": {"clientAuth": {
            "caFiles": [self.CA], "clientAuthType": "RequireAndVerifyClientCert"}}}))
        for path, host in (("=/m", "m.example.test"), ("=/n", "n.example.test"), ("=/o", "o.example.test")):
            self.assertEqual(self._status(result, path, host), "migrated", path)
        self.assertEqual(plan.settings.client_ca_paths, [self.CA])
        self.assertTrue(result.tls_only)
        self.assertNotIn("traefik-client-auth", codes(report))
        self.assertNotIn("traefik-tls-options-scope", codes(report))
        # Optional verification becomes mandatory (stricter), with a warning.
        _result, report, plan = asserted(self._doc(routers, {"default": {"clientAuth": {
            "caFiles": [self.CA], "clientAuthType": "VerifyClientCertIfGiven"}}}))
        self.assertEqual(plan.settings.client_ca_paths, [self.CA])
        self.assertIn("traefik-mtls-optional", codes(report, "warning"))

    def test_default_option_client_auth_applies_to_routers_without_options(self):
        # caFiles without clientAuthType: Traefik requires and verifies client certificates.
        result, _report, plan = asserted(self._doc(
            {"r": {"rule": "Host(`d.example.test`)", "service": "s", "tls": {}}},
            {"default": {"clientAuth": {"caFiles": [self.CA]}}}))
        self.assertEqual(self._status(result, None, "d.example.test"), "migrated")
        self.assertEqual(plan.settings.client_ca_paths, [self.CA])

    def test_unreproducible_default_client_auth_refuses_every_https_route(self):
        cases = {
            "several CA files": {"clientAuth": {"caFiles": [self.CA, "/etc/test-only/other-ca.pem"]}},
            "unverified certificates": {"clientAuth": {"clientAuthType": "RequireAnyClientCert"}},
            "malformed clientAuth": {"clientAuth": "yes"},
            "malformed entry": "yes",
        }
        for label, default in cases.items():
            with self.subTest(label):
                result, report, plan = asserted(self._doc({
                    "u": {"rule": "Host(`u.example.test`) && Path(`/u`)", "service": "s", "tls": {}},
                    "v": {"rule": "Host(`v.example.test`) && Path(`/v`)", "service": "s",
                          "tls": {"options": "default"}},
                }, {"default": default}))
                self.assertEqual(self._status(result, "=/u", "u.example.test"), "refused")
                self.assertEqual(self._status(result, "=/v", "v.example.test"), "refused")
                self.assertEqual(plan.settings.client_ca_paths, [])
                self.assertIn("traefik-client-auth", codes(report, "error"))
                self.assertIn("route-refused", codes(report, "error"))

    def test_plaintext_and_tls_routers_without_client_auth_are_unaffected(self):
        options = {"default": {"minVersion": "VersionTLS12"}}
        for router_tls in (None, {}):
            with self.subTest(tls=router_tls):
                router = {"rule": "Host(`p.example.test`) && Path(`/p`)", "service": "s"}
                if router_tls is not None:
                    router["tls"] = router_tls
                result, report, plan = asserted(self._doc({"r": router}, options))
                self.assertEqual(self._status(result, "=/p", "p.example.test"), "migrated")
                self.assertEqual(plan.settings.client_ca_paths, [])
                self.assertNotIn("traefik-client-auth", codes(report))
                self.assertNotIn("traefik-tls-options-scope", codes(report))


class TraefikSniStrictTest(unittest.TestCase):
    """Enabled sniStrict in the default TLS options is an admission control: every HTTPS route is refused, with or
    without the operator's statement; it is never dropped as a TLS tuning setting. (sniStrict in any other TLS options
    refuses HTTPS through the handshake scope; see TraefikHandshakeScopeTest.)"""

    SERVICE = {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}

    def _doc(self, routers, options):
        return yaml.safe_dump({"http": {"routers": routers, "services": self.SERVICE}, "tls": {"options": options}})

    def _status(self, result, path, host):
        return one_proxy(self, result.config, path, host)["labels"]["ferrum-migration/status"]

    @staticmethod
    def _router(host, path, tls):
        return {"rule": f"Host(`{host}`) && Path(`{path}`)", "service": "s", "tls": tls}

    def test_explicit_reference_to_strict_default_refuses_the_route_even_with_the_statement(self):
        # Only the exact unqualified reference reaches the strict default; 'default@file' refuses through the
        # handshake scope instead (TraefikHandshakeScopeTest).
        for reference in ("default",):
            with self.subTest(reference=reference):
                result, report, plan = asserted(self._doc(
                    {"r": self._router("s.example.test", "/s", {"options": reference})},
                    {"default": {"sniStrict": True, "minVersion": "VersionTLS12"}}))
                self.assertEqual(self._status(result, "=/s", "s.example.test"), "refused")
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("traefik-sni-strict", codes(report, "error"))
                self.assertIn("route-refused", codes(report, "error"))
                self.assertNotIn("traefik-tls-options-scope", codes(report))
                self.assertTrue(any("sniStrict" in reason for reason in plan.routes[0].refusals))

    def test_strict_default_options_refuse_every_https_route(self):
        # Routers naming no options and routers referencing 'default' explicitly, on different hosts, all use it.
        result, report, _plan = asserted(self._doc({
            "implicit": self._router("d.example.test", "/implicit", {}),
            "explicit": self._router("d.example.test", "/explicit", {"options": "default"}),
            "other-host": self._router("o.example.test", "/other", {}),
        }, {"default": {"sniStrict": True}}))
        for path, host in (("=/implicit", "d.example.test"), ("=/explicit", "d.example.test"),
                           ("=/other", "o.example.test")):
            self.assertEqual(self._status(result, path, host), "refused", path)
        self.assertEqual(live_routes(result.config), [])
        self.assertIn("traefik-sni-strict", codes(report, "error"))

    def test_unreadable_sni_strict_is_refused(self):
        result, report, _plan = asserted(self._doc({"r": self._router("u.example.test", "/u", {})},
                                                   {"default": {"sniStrict": "yes"}}))
        self.assertEqual(self._status(result, "=/u", "u.example.test"), "refused")
        self.assertIn("traefik-sni-strict", codes(report, "error"))

    def test_ordinary_tls_options_without_strict_sni_stay_migrated(self):
        options_cases = {
            "sniStrict false": {"default": {"sniStrict": False, "minVersion": "VersionTLS12"}},
            "sniStrict absent": {"default": {"minVersion": "VersionTLS12"}},
            "empty default entry": {"default": None},
        }
        for label, options in options_cases.items():
            with self.subTest(label):
                result, report, _plan = asserted(self._doc({"r": self._router("t.example.test", "/t", {})}, options))
                self.assertEqual(self._status(result, "=/t", "t.example.test"), "migrated")
                self.assertNotIn("traefik-sni-strict", codes(report))
                self.assertNotIn("traefik-tls-options-scope", codes(report))

    def test_plaintext_routers_are_not_subject_to_sni_strict(self):
        router = {"rule": "Host(`p.example.test`) && Path(`/p`)", "service": "s"}
        result, report, _plan = asserted(self._doc({"r": router}, {"default": {"sniStrict": True}}))
        self.assertEqual(self._status(result, "=/p", "p.example.test"), "migrated")
        self.assertNotIn("traefik-sni-strict", codes(report))


class TraefikHandshakeScopeTest(unittest.TestCase):
    """HTTPS is translated only under one global 'default' handshake policy. Any other TLS options in the input (a
    definition, used or not, or a named, provider-scoped, undefined or unreadable reference on any router as written)
    refuse every HTTPS route, whatever the hosts or paths and with or without the operator's statement. Plaintext
    routes are unaffected, and refused HTTPS routes are never moved to the plaintext listener."""

    SERVICE = {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}

    def _doc(self, routers, options=None):
        doc = {"http": {"routers": routers, "services": self.SERVICE}}
        if options is not None:
            doc["tls"] = {"options": options}
        return yaml.safe_dump(doc)

    def _status(self, result, path, host):
        return one_proxy(self, result.config, path, host)["labels"]["ferrum-migration/status"]

    @staticmethod
    def _router(host, path, tls=None):
        router = {"rule": f"Host(`{host}`) && Path(`{path}`)", "service": "s"}
        if tls is not None:
            router["tls"] = tls
        return router

    def _assert_https_refused(self, result, report, plan, hosts_paths):
        for path, host in hosts_paths:
            self.assertEqual(self._status(result, path, host), "refused", path)
        self.assertIn("traefik-tls-options-scope", codes(report, "error"))
        https = [spec for spec in plan.routes if spec.requires_tls]
        self.assertTrue(https)
        for spec in https:
            # Still HTTPS-only placeholders: never broadened to the plaintext listener.
            self.assertEqual(spec.protocols, frozenset({"https"}))
            self.assertTrue(any("global 'default' TLS handshake policy" in reason for reason in spec.refusals))

    def test_named_options_refuse_every_https_route_on_distinct_hosts_and_paths(self):
        result, report, plan = asserted(self._doc({
            "named": self._router("a.example.test", "/a", {"options": "relaxed"}),
            "implicit": self._router("b.example.test", "/b", {}),
            "explicit": self._router("c.example.test", "/c", {"options": "default"}),
            "plain": self._router("p.example.test", "/p"),
        }, {"default": {"minVersion": "VersionTLS12"}, "relaxed": {"minVersion": "VersionTLS13"}}))
        self._assert_https_refused(result, report, plan, (("=/a", "a.example.test"), ("=/b", "b.example.test"),
                                                          ("=/c", "c.example.test")))
        # Independent plaintext stays live on the plaintext listener only.
        self.assertEqual(self._status(result, "=/p", "p.example.test"), "migrated")
        self.assertEqual(live_routes(result.config), [("=/p", ["p.example.test"])])
        self.assertEqual(result.frontend_protocols, "http")
        self.assertNotIn("traefik-sni-strict", codes(report))
        self.assertNotIn("traefik-client-auth", codes(report))

    def test_unused_named_definitions_refuse_https(self):
        # No reachability analysis: a definition no router names still refuses HTTPS.
        cases = {
            "spare relaxed": {"spare": {"minVersion": "VersionTLS12"}},
            "spare strict": {"default": {}, "spare": {"sniStrict": True}},
            "spare client auth": {"spare": {"clientAuth": {"caFiles": ["/etc/test-only/ca.pem"]}}},
        }
        for label, options in cases.items():
            with self.subTest(label):
                result, report, plan = asserted(self._doc({"r": self._router("t.example.test", "/t", {})}, options))
                self._assert_https_refused(result, report, plan, (("=/t", "t.example.test"),))
                self.assertEqual(live_routes(result.config), [])
                self.assertEqual(plan.settings.client_ca_paths, [])

    def test_unresolved_or_unreadable_references_refuse_every_https_route(self):
        cases = {
            "other provider": ({"options": "mtls@kubernetescrd"}, None),
            "default of another provider": ({"options": "default@kubernetescrd"}, None),
            # Traefik stores the global default unqualified, so a qualified reference names another set.
            "default qualified by the file provider": ({"options": "default@file"}, None),
            "default with an empty provider suffix": ({"options": "default@"}, None),
            "qualifier without a name": ({"options": "@file"}, None),
            # TLS options names are case-sensitive: this is not the global default.
            "default in another letter case": ({"options": "Default"}, None),
            "undefined name": ({"options": "missing"}, None),
            "non-string reference": ({"options": ["default"]}, None),
            "unreadable tls block": ("yes", None),
            "unreadable tls.options section": ({}, ["default"]),
        }
        for label, (odd_tls, options) in cases.items():
            with self.subTest(label):
                result, report, plan = asserted(self._doc({
                    "odd": self._router("o.example.test", "/o", odd_tls),
                    "ordinary": self._router("n.example.test", "/n", {}),
                }, options))
                self._assert_https_refused(result, report, plan, (("=/o", "o.example.test"),
                                                                  ("=/n", "n.example.test")))

    def test_qualified_default_reference_never_inherits_the_default_options(self):
        # The input's 'default' options carry an ordinary client CA. Routers naming none or exactly 'default' would use
        # it, but 'default@file' does not name the global default, so every HTTPS route is refused instead and no
        # client CA is configured; the plaintext router is unaffected.
        ca = "/etc/test-only/client-ca.pem"  # synthetic path; never read by the tool
        for options in ({"default": {"clientAuth": {"caFiles": [ca]}}}, None):
            with self.subTest(default_defined=options is not None):
                result, report, plan = asserted(self._doc({
                    "implicit": self._router("a.example.test", "/a", {}),
                    "qualified": self._router("b.example.test", "/b", {"options": "default@file"}),
                    "plain": self._router("p.example.test", "/p"),
                }, options))
                self._assert_https_refused(result, report, plan, (("=/a", "a.example.test"),
                                                                  ("=/b", "b.example.test")))
                self.assertEqual(plan.settings.client_ca_paths, [])
                self.assertEqual(live_routes(result.config), [("=/p", ["p.example.test"])])
                self.assertEqual(result.frontend_protocols, "http")
                self.assertNotIn("traefik-client-auth", codes(report))

    def test_scope_is_decided_on_routers_before_parsing_early_exits_and_shadowing(self):
        # Routers that never become routes still name the TLS options Traefik loaded for the frontend.
        ordinary = {"ordinary": self._router("n.example.test", "/n", {})}
        cases = {
            "router without a rule": {"norule": {"service": "s", "tls": {"options": "elsewhere"}}},
            "router that is not a mapping": {"broken": "not a router"},
            "unparseable rule": {"bad": {"rule": "Host(`x.example.test`", "service": "s",
                                         "tls": {"options": "elsewhere"}}},
            "unsatisfiable rule": {"never": {"rule": "Host(`x.example.test`) && Host(`y.example.test`)",
                                             "service": "s", "tls": {"options": "elsewhere"}}},
            "shadowed router": {"wide": {"rule": "Host(`n.example.test`) && PathPrefix(`/`)", "priority": 1000,
                                         "service": "s", "tls": {}},
                                "narrow": {"rule": "Host(`n.example.test`) && Path(`/n`)", "service": "s",
                                           "tls": {"options": "elsewhere"}}},
        }
        for label, routers in cases.items():
            with self.subTest(label):
                merged = {**ordinary, **routers} if label != "shadowed router" else routers
                result, report, plan = asserted(self._doc(merged))
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("traefik-tls-options-scope", codes(report, "error"))
                for spec in plan.routes:
                    if spec.requires_tls and not spec.skip:
                        self.assertTrue(any("global 'default' TLS handshake policy" in reason
                                            for reason in spec.refusals), spec.ref)

    def test_scope_refusal_applies_without_the_statement(self):
        result, report, plan = migrate("traefik", self._doc({
            "named": self._router("a.example.test", "/a", {"options": "relaxed"}),
            "plain": self._router("p.example.test", "/p"),
        }, {"relaxed": {"minVersion": "VersionTLS12"}}))
        self.assertEqual(live_routes(result.config), [])
        self.assertIn("traefik-tls-options-scope", codes(report, "error"))
        self.assertIn("traefik-controls-unverified", codes(report, "error"))
        [https] = [spec for spec in plan.routes if spec.requires_tls]
        self.assertTrue(any("global 'default' TLS handshake policy" in reason for reason in https.refusals))

    def test_plaintext_only_input_ignores_tls_options(self):
        result, report, _plan = asserted(self._doc({"plain": self._router("p.example.test", "/p")},
                                                   {"relaxed": {"minVersion": "VersionTLS12"}}))
        self.assertEqual(self._status(result, "=/p", "p.example.test"), "migrated")
        self.assertNotIn("traefik-tls-options-scope", codes(report))

    def test_builtin_default_without_tls_options_stays_supported(self):
        result, report, plan = asserted(self._doc({
            "a": self._router("a.example.test", "/a", {}),
            "b": self._router("b.example.test", "/b", {"options": "default"}),
        }))
        self.assertEqual(sorted(live_routes(result.config)),
                         [("=/a", ["a.example.test"]), ("=/b", ["b.example.test"])])
        self.assertTrue(result.tls_only)
        self.assertEqual(plan.settings.client_ca_paths, [])
        self.assertIn("traefik-tls-default-options", codes(report, "info"))
        self.assertNotIn("traefik-tls-options-scope", codes(report))


class TraefikInputControlsTest(unittest.TestCase):
    """Controls outside the dynamic input (static entryPoints, other providers' TLS options and routers): no
    forwarding without the operator's explicit statement that the input includes every effective control."""

    SERVICE = {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}
    ROUTERS = {
        "plaintext, no entryPoints": {"rule": "Host(`p.example.test`) && Path(`/p`)", "service": "s"},
        "plaintext, named entryPoint": {"rule": "Host(`p.example.test`) && Path(`/p`)", "service": "s",
                                        "entryPoints": ["web"]},
        "explicit tls": {"rule": "Host(`p.example.test`) && Path(`/p`)", "service": "s", "tls": {},
                         "entryPoints": ["websecure"]},
    }

    def _doc(self, routers, middlewares=None):
        http = {"routers": routers, "services": self.SERVICE}
        if middlewares:
            http["middlewares"] = middlewares
        return yaml.safe_dump({"http": http})

    @staticmethod
    def _status(proxy):
        return proxy["labels"]["ferrum-migration/status"]

    def test_default_refuses_every_forwarding_router(self):
        for label, router in self.ROUTERS.items():
            with self.subTest(label):
                result, report, plan = migrate("traefik", self._doc({"r": router}))
                proxy = one_proxy(self, result.config, "=/p", "p.example.test")
                self.assertEqual(self._status(proxy), "refused")
                self.assertEqual([(p["plugin_name"], p["config"]["status_code"])
                                  for p in plugins_of(result.config, proxy)], [("request_termination", 503)])
                self.assertEqual(live_routes(result.config), [])
                self.assertEqual(result.stats["migrated_routes"], 0)
                self.assertIn("traefik-controls-unverified", codes(report, "error"))
                self.assertNotIn("traefik-controls-asserted", codes(report))
                self.assertTrue(any("static entryPoints" in reason for reason in plan.routes[0].refusals))

    def test_default_refusal_names_the_remediation_without_calling_it_validation(self):
        _result, report, _plan = migrate("traefik", self._doc({"r": self.ROUTERS["plaintext, no entryPoints"]}))
        [caveat] = [c for c in report.caveats if c.code == "traefik-controls-unverified"]
        self.assertEqual(caveat.severity, "error")
        self.assertIn(CONTROLS_ASSERTION_FLAG, caveat.action)
        self.assertIn("cannot verify", caveat.action)
        # The operator checklist names every kind of control outside the input, not only static entryPoints.
        for item in ("static entryPoints", "omitted TLS options", "'default' TLS options", "SNI option conflicts",
                     "competing routers"):
            self.assertIn(item, caveat.action)
        self.assertNotIn("p.example.test", caveat.message + caveat.action)

    def test_tls_router_without_options_requires_the_statement(self):
        # A TLS router that names no options uses the 'default' TLS options, which another provider may define
        # outside the input. Without the statement it is refused; with it Traefik's built-in default is taken, and
        # the report says that rests on the operator's statement.
        router = {"r": self.ROUTERS["explicit tls"]}
        result, report, _plan = migrate("traefik", self._doc(router))
        self.assertEqual(self._status(one_proxy(self, result.config, "=/p", "p.example.test")), "refused")
        self.assertIn("traefik-controls-unverified", codes(report, "error"))
        result, report, plan = asserted(self._doc(router))
        self.assertEqual(self._status(one_proxy(self, result.config, "=/p", "p.example.test")), "migrated")
        self.assertEqual(plan.settings.client_ca_paths, [])
        [note] = [c for c in report.caveats if c.code == "traefik-tls-default-options"]
        self.assertIn(CONTROLS_ASSERTION_FLAG, note.message)

    def test_default_refuses_the_real_fixtures(self):
        for name, fmt in (("dynamic.yaml", "yaml"), ("dynamic.toml", "toml")):
            with self.subTest(name):
                result, report, _plan = migrate("traefik", read_fixture("traefik", name), fmt=fmt)
                assert_structurally_valid(self, result.config)
                self.assertEqual(live_routes(result.config), [])
                self.assertEqual(result.config["upstreams"], [])
                self.assertIn("traefik-controls-unverified", codes(report, "error"))

    def test_assertion_restores_the_dynamic_mapping(self):
        for label, router in self.ROUTERS.items():
            with self.subTest(label):
                result, report, _plan = asserted(self._doc({"r": router}))
                self.assertEqual(self._status(one_proxy(self, result.config, "=/p", "p.example.test")), "migrated")
                self.assertNotIn("traefik-controls-unverified", codes(report))
                self.assertIn("traefik-controls-asserted", codes(report, "warning"))
                # The router's own tls block still decides the frontend: HTTPS-only output for the tls router.
                self.assertEqual(result.tls_only, "tls" in router)

    def test_assertion_is_reported_as_unverified(self):
        _result, report, _plan = asserted(self._doc({"r": self.ROUTERS["plaintext, no entryPoints"]}))
        [caveat] = [c for c in report.caveats if c.code == "traefik-controls-asserted"]
        self.assertIn(CONTROLS_ASSERTION_FLAG, caveat.message)
        self.assertIn("cannot verify", caveat.message)
        self.assertIn("includes every effective routing, TLS and access control", caveat.message)

    def test_assertion_never_overrides_restrictions_stated_in_the_input(self):
        base = {"rule": "Host(`p.example.test`) && Path(`/p`)", "service": "s"}
        cases = {
            "TLS options from another provider": ({**base, "tls": {"options": "mtls@kubernetescrd"}}, None),
            "untranslatable middleware": ({**base, "middlewares": ["auth"]},
                                          {"auth": {"forwardAuth": {"address": "http://auth.internal/check"}}}),
            "malformed entryPoints": ({**base, "entryPoints": [""]}, None),
            "non-string entryPoints": ({**base, "entryPoints": [{"name": "web"}]}, None),
        }
        for label, (router, middlewares) in cases.items():
            with self.subTest(label):
                result, report, _plan = asserted(self._doc({"r": router}, middlewares))
                self.assertEqual(self._status(one_proxy(self, result.config, "=/p", "p.example.test")), "refused")
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("route-refused", codes(report, "error"))

    def test_assertion_never_overrides_static_entrypoints_stated_in_the_input(self):
        # A static entryPoints section in the input is not translated; the assertion cannot speak over it.
        text = yaml.safe_dump({
            "entryPoints": {"web": {"address": ":80", "http": {"redirections": {"entryPoint": {"to": "websecure"}}}}},
            "http": {"routers": {"r": self.ROUTERS["plaintext, named entryPoint"]}, "services": self.SERVICE},
        })
        result, report, _plan = asserted(text)
        self.assertEqual(self._status(one_proxy(self, result.config, "=/p", "p.example.test")), "refused")
        self.assertEqual(live_routes(result.config), [])
        self.assertIn("traefik-entrypoints-in-input", codes(report, "error"))
        self.assertNotIn("traefik-controls-asserted", codes(report))

    def test_assertion_keeps_router_tls_as_https_only(self):
        result, report, _plan = asserted(self._doc({
            "plain": {"rule": "Host(`p.example.test`) && Path(`/plain`)", "service": "s", "entryPoints": ["web"]},
            "secure": {"rule": "Host(`p.example.test`) && Path(`/secure`)", "service": "s", "tls": {},
                       "entryPoints": ["websecure"]},
        }))
        self.assertEqual(self._status(one_proxy(self, result.config, "=/plain", "p.example.test")), "migrated")
        # Never exposed on the plaintext listener; the separate HTTPS entryPoint is not an entryPoint-scope conflict.
        self.assertEqual(self._status(one_proxy(self, result.config, "=/secure", "p.example.test")), "refused")
        self.assertEqual(result.frontend_protocols, "http")
        self.assertNotIn("traefik-entrypoint-scope", codes(report))

    def test_assertion_keeps_explicit_entrypoint_lists(self):
        def router(path, entrypoints=None):
            spec = {"rule": f"Host(`e.example.test`) && Path(`{path}`)", "service": "s"}
            if entrypoints is not None:
                spec["entryPoints"] = entrypoints
            return spec

        result, report, plan = asserted(self._doc({
            "a": router("/a", ["web"]),
            "b": router("/b", ["web", "metrics"]),
            "c": router("/c", ["admin"]),
            "d": router("/d"),
        }))
        statuses = {path: self._status(one_proxy(self, result.config, f"={path}", "e.example.test"))
                    for path in ("/a", "/b", "/c", "/d")}
        # web is the entryPoint the plaintext routers share; admin-only router c was never served there.
        self.assertEqual(statuses, {"/a": "migrated", "/b": "migrated", "/c": "refused", "/d": "migrated"})
        self.assertIn("traefik-entrypoint-scope", codes(report, "error"))
        refused = next(spec for spec in plan.routes if spec.name == "c")
        self.assertTrue(any("leave out web" in reason for reason in refused.refusals))


class TraefikCanonicalSchemaTest(unittest.TestCase):
    """Traefik matches typed field names case-insensitively; this converter reads canonical spellings only.

    A typed field spelled in another letter case, or given in several letter cases, rejects the whole input (exit 3,
    nothing built), with or without the operator's statement. Resource names stay case-sensitive and are never folded.

    Benign synthetic inputs only: one ordinary HTTPS router under the default TLS options (client CA, sniStrict off),
    reached through a chain to a headers middleware and a load balancer with a serversTransport.
    """

    CA = "/etc/test-only/client-ca.pem"  # synthetic paths; never read by the tool
    BACKEND_CA = "/etc/test-only/backend-ca.pem"

    def _base(self):
        return {
            "http": {
                "routers": {"router-zq": {"rule": "Host(`c.example.test`) && Path(`/c`)", "service": "svc-zq",
                                          "middlewares": ["guard-zq"], "tls": {"options": "default"}}},
                "middlewares": {"guard-zq": {"chain": {"middlewares": ["hosts-zq"]}},
                                "hosts-zq": {"headers": {"allowedHosts": ["c.example.test"]}}},
                "services": {"svc-zq": {"loadBalancer": {"servers": [{"url": "https://s.internal:443"}],
                                                         "serversTransport": "transport-zq"}}},
                "serversTransports": {"transport-zq": {"rootCAs": [self.BACKEND_CA]}},
            },
            "tls": {
                "certificates": [{"certFile": "/etc/test-only/server.crt", "keyFile": "/etc/test-only/server.key"}],
                "options": {"default": {"clientAuth": {"caFiles": [self.CA],
                                                       "clientAuthType": "RequireAndVerifyClientCert"},
                                        "sniStrict": False}},
            },
        }

    @staticmethod
    def _parent(doc, path):
        node = doc
        for key in path:  # mapping keys, or list indexes
            node = node[key]
        return node

    # (label, path to the mapping holding the field, canonical key, other spelling, expected value-free path)
    RESPELLED = (
        ("top-level http section", (), "http", "HTTP", "http"),
        ("top-level tls section", (), "tls", "Tls", "tls"),
        ("http routers", ("http",), "routers", "Routers", "http.routers"),
        ("http middlewares", ("http",), "middlewares", "Middlewares", "http.middlewares"),
        ("http services", ("http",), "services", "Services", "http.services"),
        ("http serversTransports", ("http",), "serversTransports", "serverstransports", "http.serversTransports"),
        ("router rule", ("http", "routers", "router-zq"), "rule", "Rule", "http.routers.<name>.rule"),
        ("router tls", ("http", "routers", "router-zq"), "tls", "TLS", "http.routers.<name>.tls"),
        ("router middlewares", ("http", "routers", "router-zq"), "middlewares", "Middlewares",
         "http.routers.<name>.middlewares"),
        ("router tls options", ("http", "routers", "router-zq", "tls"), "options", "Options",
         "http.routers.<name>.tls.options"),
        ("tls options section", ("tls",), "options", "Options", "tls.options"),
        ("tls certificate file", ("tls", "certificates", 0), "certFile", "CertFile", "tls.certificates[].certFile"),
        ("default clientAuth", ("tls", "options", "default"), "clientAuth", "ClientAuth",
         "tls.options.<name>.clientAuth"),
        ("clientAuth caFiles", ("tls", "options", "default", "clientAuth"), "caFiles", "CAFiles",
         "tls.options.<name>.clientAuth.caFiles"),
        ("clientAuth type", ("tls", "options", "default", "clientAuth"), "clientAuthType", "clientauthtype",
         "tls.options.<name>.clientAuth.clientAuthType"),
        ("default sniStrict", ("tls", "options", "default"), "sniStrict", "SniStrict", "tls.options.<name>.sniStrict"),
        ("service loadBalancer", ("http", "services", "svc-zq"), "loadBalancer", "LoadBalancer",
         "http.services.<name>.loadBalancer"),
        ("loadBalancer servers", ("http", "services", "svc-zq", "loadBalancer"), "servers", "Servers",
         "http.services.<name>.loadBalancer.servers"),
        ("loadBalancer serversTransport", ("http", "services", "svc-zq", "loadBalancer"), "serversTransport",
         "ServersTransport", "http.services.<name>.loadBalancer.serversTransport"),
        ("transport rootCAs", ("http", "serversTransports", "transport-zq"), "rootCAs", "RootCAs",
         "http.serversTransports.<name>.rootCAs"),
        ("middleware type chain", ("http", "middlewares", "guard-zq"), "chain", "Chain",
         "http.middlewares.<name>.chain"),
        ("chain middlewares", ("http", "middlewares", "guard-zq", "chain"), "middlewares", "Middlewares",
         "http.middlewares.<name>.chain.middlewares"),
        ("middleware type headers", ("http", "middlewares", "hosts-zq"), "headers", "Headers",
         "http.middlewares.<name>.headers"),
        ("headers allowedHosts", ("http", "middlewares", "hosts-zq", "headers"), "allowedHosts", "AllowedHosts",
         "http.middlewares.<name>.headers.allowedHosts"),
    )

    def _assert_rejected(self, doc, expected_path):
        text = yaml.safe_dump(doc)
        for controls_asserted in (True, False):
            with self.subTest(controls_asserted=controls_asserted):
                with self.assertRaises(InputError) as caught:
                    migrate("traefik", text, traefik_controls_asserted=controls_asserted)
                message = str(caught.exception)
                self.assertIn(expected_path, message)
                # Value-free: canonical names and placeholders only, never input values or resource names.
                for value in (self.CA, self.BACKEND_CA, "c.example.test", "-zq"):
                    self.assertNotIn(value, message)

    def test_canonical_input_converts_with_every_control(self):
        doc = self._base()
        self.assertEqual(typed_field_problems(doc), [])
        result, report, plan = asserted(yaml.safe_dump(doc))
        proxy = one_proxy(self, result.config, "=/c", "c.example.test")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(proxy["backend_tls_server_ca_cert_path"], self.BACKEND_CA)
        self.assertEqual(plan.settings.client_ca_paths, [self.CA])
        self.assertTrue(result.tls_only)
        self.assertNotIn("traefik-tls-options-scope", codes(report))

    def test_existing_fixtures_use_canonical_spellings(self):
        self.assertEqual(typed_field_problems(yaml.safe_load(read_fixture("traefik", "dynamic.yaml"))), [])

    def test_other_letter_case_rejects_the_whole_input(self):
        for label, path, canonical, other, expected in self.RESPELLED:
            with self.subTest(label):
                doc = self._base()
                parent = self._parent(doc, path)
                parent[other] = parent.pop(canonical)
                self.assertIn(expected, typed_field_problems(doc))
                self._assert_rejected(doc, expected)

    def test_case_equivalent_duplicates_reject_the_whole_input(self):
        cases = (
            ("router tls given twice", ("http", "routers", "router-zq"), "TLS", {}, "http.routers.<name>.tls"),
            ("sniStrict given twice", ("tls", "options", "default"), "SniStrict", True,
             "tls.options.<name>.sniStrict"),
            ("http section given twice", (), "Http", {}, "http"),
            ("middleware type given twice", ("http", "middlewares", "hosts-zq"), "Headers", {},
             "http.middlewares.<name>.headers"),
        )
        for label, path, other, value, expected in cases:
            with self.subTest(label):
                doc = self._base()
                self._parent(doc, path)[other] = value
                self._assert_rejected(doc, expected)

    def test_resource_names_stay_case_sensitive(self):
        # Router, service, middleware and serversTransport names that differ only in letter case are separate
        # resources: none is folded, rejected or merged, and references resolve by exact name only.
        doc = {"http": {
            "routers": {
                "Api": {"rule": "Host(`u.example.test`) && Path(`/u`)", "service": "Backend"},
                "api": {"rule": "Host(`l.example.test`) && Path(`/l`)", "service": "backend",
                        "middlewares": ["Tag-Request"]},
                "mismatch": {"rule": "Host(`m.example.test`) && Path(`/m`)", "service": "backend",
                             "middlewares": ["tag-request"]},
            },
            "middlewares": {"Tag-Request": {"headers": {"customRequestHeaders": {"X-Migration-Test": "lower"}}}},
            "services": {
                "Backend": {"loadBalancer": {"servers": [{"url": "https://upper.internal:443"}],
                                             "serversTransport": "Pinned"}},
                "backend": {"loadBalancer": {"servers": [{"url": "http://lower.internal:80"}]}},
            },
            "serversTransports": {"Pinned": {"rootCAs": [self.BACKEND_CA]}},
        }}
        self.assertEqual(typed_field_problems(doc), [])
        result, _report, _plan = asserted(yaml.safe_dump(doc))
        upper = one_proxy(self, result.config, "=/u", "u.example.test")
        lower = one_proxy(self, result.config, "=/l", "l.example.test")
        self.assertEqual([p["labels"]["ferrum-migration/status"] for p in (upper, lower)], ["migrated", "migrated"])
        self.assertEqual((upper["backend_host"], upper["backend_tls_server_ca_cert_path"]),
                         ("upper.internal", self.BACKEND_CA))
        self.assertEqual(lower["backend_host"], "lower.internal")
        rules = plugin(self, result.config, lower, "request_transformer")["config"]["rules"]
        self.assertIn({"operation": "update", "target": "header", "key": "x-migration-test", "value": "lower"}, rules)
        # 'tag-request' is not 'Tag-Request': the reference is undefined, so that router is refused.
        mismatch = one_proxy(self, result.config, "=/m", "m.example.test")
        self.assertEqual(mismatch["labels"]["ferrum-migration/status"], "refused")

    def test_tls_option_and_store_names_stay_case_sensitive(self):
        router = {"rule": "Host(`t.example.test`) && Path(`/t`)", "service": "s", "tls": {}}
        service = {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}
        # 'Default' is a named TLS options set, not the global default: HTTPS is refused through the handshake scope,
        # and its settings are not read as the default's.
        doc = {"http": {"routers": {"r": router}, "services": service},
               "tls": {"options": {"Default": {"sniStrict": True}}}}
        self.assertEqual(typed_field_problems(doc), [])
        result, report, _plan = asserted(yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "=/t", "t.example.test")["labels"]["ferrum-migration/status"],
                         "refused")
        self.assertIn("traefik-tls-options-scope", codes(report, "error"))
        self.assertNotIn("traefik-sni-strict", codes(report))
        # Only the store named exactly 'default' supplies the default certificate.
        pair = {"certFile": "/etc/test-only/server.crt", "keyFile": "/etc/test-only/server.key"}
        for store, expected in (("default", [("/etc/test-only/server.crt", "/etc/test-only/server.key")]),
                                ("Default", [])):
            with self.subTest(store=store):
                doc = {"http": {"routers": {"r": router}, "services": service},
                       "tls": {"stores": {store: {"defaultCertificate": pair}}}}
                self.assertEqual(typed_field_problems(doc), [])
                _result, _report, plan = asserted(yaml.safe_dump(doc))
                self.assertEqual(plan.settings.frontend_cert_pairs, expected)

    def test_unread_certificate_leaves_the_choice_to_the_operator(self):
        pair = {"certFile": "/etc/test-only/server.crt", "keyFile": "/etc/test-only/server.key"}
        inline = {key: "-----BEGIN SYNTHETIC-----" for key in pair}
        for tls, router_tls, unread, error in (
            ({}, {}, False, False),
            ({"certificates": [pair, inline]}, {}, True, True),
            ({"stores": {"default": {"defaultCertificate": inline}}}, {}, True, True),
            ({"stores": {"other": {"defaultCertificate": inline}}}, {}, False, False),
            ({"stores": {"default": {"defaultGeneratedCert": {"resolver": "le"}}}}, {}, True, False),
            ({}, {"certResolver": "le"}, True, False),
        ):
            with self.subTest(tls=tls, router_tls=router_tls):
                doc = {"http": {"routers": {"r": {"rule": "Host(`a.example.test`)", "service": "s", "tls": router_tls}},
                                "services": {"s": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}}},
                       "tls": {"certificates": [pair], **tls}}
                result, report, plan = asserted(yaml.safe_dump(doc))
                self.assertEqual(plan.settings.frontend_cert_pairs, [(pair["certFile"], pair["keyFile"])])
                self.assertEqual("traefik-inline-cert" in codes(report, "error"), error)
                profile = rendered_profile(plan, result)[0]
                self.assertEqual("The source used several certificates" in profile, unread)
                self.assertEqual(pair["certFile"] in profile, not unread)
                self.assertNotIn("SYNTHETIC", profile)


class TraefikParentRefsTest(unittest.TestCase):
    """Router ``parentRefs`` (Traefik v3.6 multi-layer routing) is never projected as an independent root route.

    Absent or exactly ``[]``: an ordinary root router. Anything else on any router of the input as written (a nonempty
    list, an explicit null, another shape) rejects the whole input (exit 3) before any route, report entry or profile
    setting is built, with or without the operator's statement. Benign structural inputs only: plain routers and a
    synthetic load balancer; no parent middleware or inherited routing is modelled.
    """

    SERVICE = {"svc-zq": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}
    VALUES = ("parent-zq", "c.example.test", "s.internal", "svc-zq", "router-zq", "sibling-zq")

    def _router(self, parent_refs=..., path="/c"):
        router = {"rule": f"Host(`c.example.test`) && Path(`{path}`)", "service": "svc-zq"}
        if parent_refs is not ...:
            router["parentRefs"] = parent_refs
        return router

    def _doc(self, routers):
        return {"http": {"routers": routers, "services": self.SERVICE}}

    def _assert_rejected(self, doc, fmt="yaml", text=None):
        text = text if text is not None else (json.dumps(doc) if fmt == "json" else yaml.safe_dump(doc))
        for controls_asserted in (True, False):
            with self.subTest(controls_asserted=controls_asserted):
                report = Report("traefik", "test-input")
                context = SourceContext(report=report, limits=Limits(),
                                        traefik_controls_asserted=controls_asserted)
                with self.assertRaises(InputError) as caught:
                    translate(text, fmt, context)
                message = str(caught.exception)
                self.assertIn("http.routers.<name>.parentRefs", message)
                for value in self.VALUES:
                    self.assertNotIn(value, message)
                # Preflight: nothing was built or reported before the rejection.
                self.assertEqual(report.caveats, [])

    def test_absent_and_empty_list_stay_ordinary_roots(self):
        for label, parent_refs in (("absent", ...), ("empty list", [])):
            with self.subTest(label):
                doc = self._doc({"router-zq": self._router(parent_refs)})
                self.assertEqual(parent_refs_violations(doc), 0)
                self.assertEqual(typed_field_problems(doc), [])
                result, report, _plan = asserted(yaml.safe_dump(doc))
                proxy = one_proxy(self, result.config, "=/c", "c.example.test")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                assert_structurally_valid(self, result.config)
                self.assertIn("traefik-controls-asserted", codes(report, "warning"))

    def test_empty_list_is_accepted_in_json_and_toml(self):
        doc = self._doc({"router-zq": self._router([])})
        toml_text = textwrap.dedent("""\
            [http.routers.router-zq]
            rule = "Host(`c.example.test`) && Path(`/c`)"
            service = "svc-zq"
            parentRefs = []

            [[http.services.svc-zq.loadBalancer.servers]]
            url = "http://s.internal:80"
            """)
        for fmt, text in (("json", json.dumps(doc)), ("toml", toml_text)):
            with self.subTest(fmt=fmt):
                result, _report, _plan = asserted(text, fmt=fmt)
                self.assertEqual(live_routes(result.config), [("=/c", ["c.example.test"])])

    def test_nonempty_parent_refs_reject_the_whole_input(self):
        cases = {
            "one parent": ["parent-zq"],
            "several parents": ["parent-zq", "sibling-zq"],
            "provider-qualified parent": ["parent-zq@file"],
        }
        for label, parent_refs in cases.items():
            with self.subTest(label):
                doc = self._doc({"router-zq": self._router(parent_refs),
                                 "sibling-zq": self._router(path="/d")})
                self.assertEqual(parent_refs_violations(doc), 1)
                self._assert_rejected(doc)
                self._assert_rejected(doc, fmt="json")

    def test_nonempty_parent_refs_on_routers_that_would_be_skipped_still_reject(self):
        # Checked on every router as written: no rule, unparseable or unsatisfiable rules do not hide it.
        cases = {
            "router without a rule": {"service": "svc-zq", "parentRefs": ["parent-zq"]},
            "unparseable rule": {"rule": "Host(`c.example.test`", "service": "svc-zq", "parentRefs": ["parent-zq"]},
            "unsatisfiable rule": {"rule": "Host(`c.example.test`) && Host(`d.example.test`)", "service": "svc-zq",
                                   "parentRefs": ["parent-zq"]},
        }
        for label, router in cases.items():
            with self.subTest(label):
                self._assert_rejected(self._doc({"router-zq": self._router(), "sibling-zq": router}))

    def test_null_and_malformed_parent_refs_reject_the_whole_input(self):
        cases = {
            "explicit null": None,
            "bare string": "parent-zq",
            "empty string": "",
            "mapping": {"name": "parent-zq"},
            "empty mapping": {},
            "boolean": False,
            "number": 0,
            "list with an empty name": [""],
            "list with a null": [None],
            "list with a non-string": [1],
            "nested list": [[]],
        }
        for label, parent_refs in cases.items():
            with self.subTest(label):
                doc = self._doc({"router-zq": self._router(parent_refs)})
                self.assertEqual(parent_refs_violations(doc), 1)
                self._assert_rejected(doc)

    def test_rejection_precedes_every_other_section(self):
        # A tcp section would normally add a report entry; the preflight runs first, so nothing is reported.
        doc = self._doc({"router-zq": self._router(["parent-zq"])})
        doc["tcp"] = {"routers": {}}
        self._assert_rejected(doc)

    def test_canonical_spelling_gate_still_covers_parent_refs_variants(self):
        # Other letter cases are rejected by the canonical schema gate, even with an empty-list value.
        for other in ("ParentRefs", "parentrefs", "PARENTREFS", "parentREFS"):
            with self.subTest(other=other):
                router = self._router()
                router[other] = []
                doc = self._doc({"router-zq": router})
                self.assertIn("http.routers.<name>.parentRefs", typed_field_problems(doc))
                for controls_asserted in (True, False):
                    with self.assertRaises(InputError) as caught:
                        migrate("traefik", yaml.safe_dump(doc), traefik_controls_asserted=controls_asserted)
                    self.assertIn("http.routers.<name>.parentRefs", str(caught.exception))
                    self.assertIn("letter case", str(caught.exception))
        # Given twice in different letter case, both empty: still rejected by the gate.
        router = self._router([])
        router["ParentRefs"] = []
        doc = self._doc({"router-zq": router})
        self.assertIn("http.routers.<name>.parentRefs", typed_field_problems(doc))
        with self.assertRaises(InputError):
            asserted(yaml.safe_dump(doc))
        # The helper folds the key too, in case it is ever called without the gate.
        router = self._router()
        router["ParentRefs"] = ["parent-zq"]
        self.assertEqual(parent_refs_violations(self._doc({"router-zq": router})), 1)


class TraefikHardeningTest(unittest.TestCase):
    def test_mirroring_external_or_internal_provider_service_is_refused(self):
        for target in ("svc@docker", "api@internal"):
            with self.subTest(target=target):
                doc = {
                    "http": {
                        "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                        "services": {
                            "svc": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:8080"}]}},
                            "m": {"mirroring": {"service": target, "mirrors": []}},
                        },
                    }
                }
                result, report, _ = asserted(yaml.safe_dump(doc))
                assert_structurally_valid(self, result.config)
                self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("route-refused", codes(report, "error"))

    def test_malformed_chain_middleware_refuses_route(self):
        for bad_chain in ({"chain": "not-a-dict"}, {"chain": {"middlewares": [123]}}):
            with self.subTest(chain=bad_chain):
                doc = {
                    "http": {
                        "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "svc",
                                          "middlewares": ["ch"]}},
                        "middlewares": {"ch": bad_chain},
                        "services": {"svc": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:8080"}]}}},
                    }
                }
                result, report, _ = asserted(yaml.safe_dump(doc))
                assert_structurally_valid(self, result.config)
                self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("route-refused", codes(report, "error"))

    def test_multiple_add_prefix_and_add_before_strip_refused(self):
        for mws in (["a1", "a2"], ["a1", "sp"]):
            with self.subTest(mws=mws):
                doc = {
                    "http": {
                        "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "svc",
                                          "middlewares": mws}},
                        "middlewares": {
                            "a1": {"addPrefix": {"prefix": "/v1"}},
                            "a2": {"addPrefix": {"prefix": "/v2"}},
                            "sp": {"stripPrefix": {"prefixes": ["/v1/api"]}},
                        },
                        "services": {"svc": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:8080"}]}}},
                    }
                }
                result, report, _ = asserted(yaml.safe_dump(doc))
                assert_structurally_valid(self, result.config)
                self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("route-refused", codes(report, "error"))

    def test_single_server_https_with_server_name_promotes_to_upstream(self):
        doc = {
            "http": {
                "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "svc"}},
                "services": {
                    "svc": {"loadBalancer": {"servers": [{"url": "https://10.0.0.1:8443"}],
                                             "serversTransport": "t1"}},
                },
                "serversTransports": {"t1": {"serverName": "backend.internal.test"}},
            }
        }
        result, _report, _ = asserted(yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(len(result.config["upstreams"]), 1)
        self.assertEqual(result.config["upstreams"][0]["backend_tls_sni"], "backend.internal.test")

    def test_compress_grpc_web_response_size_limiting_and_request_mirror(self):
        doc = {
            "http": {
                "routers": {
                    "r": {
                        "rule": "Host(`a.example.test`) && PathPrefix(`/api/`)",
                        "service": "mirrored",
                        "middlewares": ["comp"],
                    },
                    "r_buf": {
                        "rule": "Host(`a.example.test`) && PathPrefix(`/buf/`)",
                        "service": "main",
                        "middlewares": ["buf"],
                    },
                    "r_gw": {
                        "rule": "Host(`a.example.test`) && PathPrefix(`/grpc/`)",
                        "service": "main",
                        "middlewares": ["gw"],
                    },
                    "r_reqbuf": {
                        "rule": "Host(`a.example.test`) && PathPrefix(`/upload/`)",
                        "service": "main",
                        "middlewares": ["reqbuf"],
                    },
                    "r_excl": {
                        "rule": "Host(`a.example.test`) && PathPrefix(`/excl/`)",
                        "service": "mirrored_body",
                        "middlewares": ["comp_excl"],
                    },
                    "r_defmin": {
                        "rule": "Host(`a.example.test`) && PathPrefix(`/defmin/`)",
                        "service": "mirrored_passhost",
                        "middlewares": ["comp_defmin"],
                    },
                },
                "middlewares": {
                    "comp": {
                        "compress": {
                            "encodings": ["br", "gzip"],
                            "minResponseBodyBytes": 2048,
                            "includedContentTypes": ["application/json", "text/plain"],
                        }
                    },
                    "comp_defmin": {"compress": {"encodings": ["gzip"]}},
                    "comp_excl": {
                        "compress": {
                            "encodings": ["gzip"],
                            "excludedContentTypes": ["text/html"],
                        }
                    },
                    "gw": {"grpcWeb": {"allowOrigins": ["https://app.example.test"]}},
                    "buf": {"buffering": {"maxResponseBodyBytes": 4194304}},
                    "reqbuf": {"buffering": {"maxRequestBodyBytes": 1048576}},
                },
                "services": {
                    "mirrored": {
                        "mirroring": {
                            "service": "main",
                            "mirrorBody": False,
                            "mirrors": [{"name": "shadow", "percent": 25}],
                        }
                    },
                    "mirrored_body": {
                        "mirroring": {
                            "service": "main",
                            "mirrorBody": True,
                            "maxBodySize": 65536,
                            "mirrors": [{"name": "shadow", "percent": 25}],
                        }
                    },
                    "mirrored_passhost": {
                        "mirroring": {
                            "service": "main",
                            "mirrorBody": False,
                            "mirrors": [{"name": "shadow_passhost", "percent": 25}],
                        }
                    },
                    "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                    "shadow": {"loadBalancer": {"passHostHeader": False,
                                                "servers": [{"url": "http://shadow.internal:9090"}]}},
                    "shadow_passhost": {"loadBalancer": {"servers": [{"url": "http://shadow.internal:9090"}]}},
                },
            }
        }
        result, report, _ = asserted(yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        proxy = one_proxy(self, result.config, "/api", "a.example.test")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, proxy, "compression")["config"], {
            "algorithms": ["br", "gzip"],
            "min_content_length": 2048,
            "content_types": ["application/json", "text/plain"],
            "remove_accept_encoding": False,
        })
        buf_proxy = one_proxy(self, result.config, "/buf", "a.example.test")
        self.assertEqual(buf_proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, buf_proxy, "response_size_limiting")["config"],
                         {"max_bytes": 4194304, "require_buffered_check": True})
        self.assertIn("traefik-buffering", codes(report, "warning"))
        self.assertEqual(plugin(self, result.config, proxy, "request_mirror")["config"], {
            "mirror_host": "shadow.internal",
            "mirror_port": 9090,
            "mirror_protocol": "http",
            "allow_plaintext": True,
            "percentage": 25.0,
            "mirror_request_body": False,
        })
        # Traefik grpcWeb is refused fail-closed.
        self.assertEqual(one_proxy(self, result.config, "/grpc", "a.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        # buffering.maxRequestBodyBytes migrates to the same request_size_limiting ceiling with a streaming warning.
        upload = one_proxy(self, result.config, "/upload", "a.example.test")
        self.assertEqual(upload["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, upload, "request_size_limiting")["config"], {"max_bytes": 1048576})
        self.assertIn("traefik-buffering-request-streaming", codes(report, "warning"))
        # Omitted or 0 minResponseBodyBytes defaults explicitly to Traefik's 1024 bytes, remove_accept_encoding is
        # false, and omitted encodings defaults to Traefik v3.8's ["gzip", "br", "zstd"]; mirror with default
        # passHostHeader (true) is dropped so Host is never silently changed.
        defmin = one_proxy(self, result.config, "/defmin", "a.example.test")
        self.assertEqual(plugin(self, result.config, defmin, "compression")["config"], {
            "algorithms": ["gzip"], "min_content_length": 1024, "remove_accept_encoding": False,
        })
        defenc_doc = yaml.safe_dump({
            "http": {
                "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/v3/`)", "service": "main",
                                  "middlewares": ["c"]}},
                "middlewares": {"c": {"compress": {"minResponseBodyBytes": -10, "includedContentTypes": [],
                                                   "encodings": []}}},
                "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
            }
        })
        defenc_res, defenc_rep, _ = asserted(defenc_doc)
        self.assertEqual(plugin(self, defenc_res.config, one_proxy(self, defenc_res.config, "/v3", "a.example.test"),
                                "compression")["config"], {
            "algorithms": ["gzip", "br", "zstd"], "min_content_length": 1024, "remove_accept_encoding": False,
        })
        self.assertIn("traefik-compress", codes(defenc_rep, "warning"))
        self.assertNotIn("request_mirror", [p["plugin_name"] for p in plugins_of(result.config, defmin)])
        # excludedContentTypes omits compression; body-enabled mirror (mirrorBody: true) is dropped so Ferrum's
        # body-mirroring ceiling never returns 413 on chunked uploads that Traefik forwarded unmirrored.
        excl = one_proxy(self, result.config, "/excl", "a.example.test")
        self.assertEqual(own_plugins_of(result.config, excl), [])
        self.assertIn("traefik-compress", codes(report, "warning"))
        self.assertIn("traefik-mirroring", codes(report, "warning"))
        # Wildcard/invalid media types (*/*, */json, text/*, application/vnd.*+json) omit compression (never widen).
        for bad_ct in ("*/*", "*/json", "text/*", "application/vnd.*+json"):
            bad_ct_doc = yaml.safe_dump({
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["c"]}},
                    "middlewares": {"c": {"compress": {"includedContentTypes": [bad_ct]}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            })
            ct_res, ct_rep, _ = asserted(bad_ct_doc)
            ct_p = one_proxy(self, ct_res.config, "/api", "a.example.test")
            self.assertEqual(own_plugins_of(ct_res.config, ct_p), [], bad_ct)
            self.assertIn("traefik-compress", codes(ct_rep, "warning"))
        # Mirror on a path-rewriting route (stripPrefix) or HTTPS mirror with insecureSkipVerify: true is dropped;
        # buffering.maxResponseBodyBytes ordered before compress (including via chain) is refused.
        for label, extra_doc in (
            ("strip-prefix-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m",
                                      "middlewares": ["sp"]}},
                    "middlewares": {"sp": {"stripPrefix": {"prefixes": ["/api"]}}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False,
                                                    "servers": [{"url": "http://shadow.internal:9090"}]}},
                    },
                }
            }),
            ("insecure-skip-verify-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "insec",
                                                    "servers": [{"url": "https://shadow.internal:9443"}]}},
                    },
                    "serversTransports": {"insec": {"insecureSkipVerify": True}},
                }
            }),
            ("h2c-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False,
                                                    "servers": [{"url": "h2c://shadow.internal:9090"}]}},
                    },
                }
            }),
            ("healthcheck-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False,
                                                    "healthCheck": {"path": "/ready"},
                                                    "servers": [{"url": "http://shadow.internal:9090"}]}},
                    },
                }
            }),
            ("timeout-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "fast",
                                                    "servers": [{"url": "http://shadow.internal:9090"}]}},
                    },
                    "serversTransports": {"fast": {"forwardingTimeouts": {"responseHeaderTimeout": "100ms"}}},
                }
            }),
            ("subms-timeout-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "subms",
                                                    "servers": [{"url": "http://shadow.internal:9090"}]}},
                    },
                    "serversTransports": {"subms": {"forwardingTimeouts": {"responseHeaderTimeout": "100us"}}},
                }
            }),
            ("overflow-timeout-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "big",
                                                    "servers": [{"url": "http://shadow.internal:9090"}]}},
                    },
                    "serversTransports": {"big": {"forwardingTimeouts": {"responseHeaderTimeout": "1" + "0" * 310 + "s"}}},
                }
            }),
            ("scoped-ipv6-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False,
                                                    "servers": [{"url": "http://[fe80::1%25eth0]:9090"}]}},
                    },
                }
            }),
            ("abbreviated-ipv4-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False,
                                                    "servers": [{"url": "http://127.1:9090"}]}},
                    },
                }
            }),
            ("passive-healthcheck-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "passiveHealthCheck": {},
                                                    "servers": [{"url": "http://shadow.internal:9090"}]}},
                    },
                }
            }),
            ("disable-http2-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "no_h2",
                                                    "servers": [{"url": "https://shadow.internal:9443"}]}},
                    },
                    "serversTransports": {"no_h2": {"disableHTTP2": True}},
                }
            }),
            ("punycode-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False,
                                                    "servers": [{"url": "https://xn--a.pt:9443"}]}},
                    },
                }
            }),
            ("shadow-service-middleware", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "middlewares": {"guard": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"middlewares": ["guard"],
                                   "loadBalancer": {"passHostHeader": False,
                                                    "servers": [{"url": "http://shadow.internal:9090"}]}},
                    },
                }
            }),
            ("transport-read-idle-timeout-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "t",
                                                    "servers": [{"url": "https://shadow.internal:9443"}]}},
                    },
                    "serversTransports": {"t": {"forwardingTimeouts": {"readIdleTimeout": "10s"}}},
                }
            }),
            ("transport-read-timeout-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "t",
                                                    "servers": [{"url": "https://shadow.internal:9443"}]}},
                    },
                    "serversTransports": {"t": {"forwardingTimeouts": {"readTimeout": "5s"}}},
                }
            }),
            ("transport-idle-conn-zero-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "t",
                                                    "servers": [{"url": "https://shadow.internal:9443"}]}},
                    },
                    "serversTransports": {"t": {"forwardingTimeouts": {"idleConnTimeout": "0s"}}},
                }
            }),
            ("transport-max-idle-conns-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "t",
                                                    "servers": [{"url": "https://shadow.internal:9443"}]}},
                    },
                    "serversTransports": {"t": {"maxIdleConnsPerHost": -1}},
                }
            }),
            ("transport-peer-cert-sans-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "t",
                                                    "servers": [{"url": "https://shadow.internal:9443"}]}},
                    },
                    "serversTransports": {"t": {"peerCertSANs": ["shadow.internal"]}},
                }
            }),
            ("transport-min-version-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "t",
                                                    "servers": [{"url": "https://shadow.internal:9443"}]}},
                    },
                    "serversTransports": {"t": {"minVersion": "VersionTLS13"}},
                }
            }),
            ("huge-percent-mirror", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 10**310}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False,
                                                    "servers": [{"url": "http://shadow.internal:9090"}]}},
                    },
                }
            }),
        ):
            with self.subTest(case=label):
                mr_res, mr_rep, _ = asserted(yaml.safe_dump(extra_doc))
                mr_p = one_proxy(self, mr_res.config, "/api", "a.example.test")
                self.assertEqual(mr_p["labels"]["ferrum-migration/status"], "migrated")
                self.assertNotIn("request_mirror", [p["plugin_name"] for p in plugins_of(mr_res.config, mr_p)])
                self.assertIn("traefik-mirroring", codes(mr_rep, "warning"))
                if label in ("subms-timeout-mirror", "overflow-timeout-mirror"):
                    msgs = [c.message for c in mr_rep.caveats if c.code == "traefik-mirroring"]
                    self.assertTrue(any("forwardingTimeouts" in m for m in msgs), msgs)
                if label == "disable-http2-mirror":
                    msgs = [c.message for c in mr_rep.caveats if c.code == "traefik-mirroring"]
                    self.assertTrue(any("disableHTTP2" in m for m in msgs), msgs)
        # A mirror to an address Ferrum does not connect to refuses the route, as one does for a backend.
        blocked_res, blocked_rep, _ = asserted(yaml.safe_dump({"http": {
            "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
            "services": {
                "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                    "mirrors": [{"name": "shadow", "percent": 25}]}},
                "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                "shadow": {"loadBalancer": {"passHostHeader": False,
                                            "servers": [{"url": "http://169.254.169.254:80"}]}}}}}))
        blocked = one_proxy(self, blocked_res.config, "/api", "a.example.test")
        self.assertEqual(blocked["labels"]["ferrum-migration/status"], "refused")
        self.assertTrue(any("mirror target 169.254.169.254" in c.message for c in blocked_rep.caveats
                            if c.severity == "error"))
        # Equivalent zero durations (0m, +0s, 0μs) on zero-default fields do NOT refuse primary routes or drop
        # eligible mirrors; disableRequestBuffer/disableResponseBuffer: true keep buffering limits inactive.
        for zero_dur in ("0m", "+0s", "0\u03bcs"):
            zero_tm_doc = yaml.safe_dump({
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m",
                                      "middlewares": ["disbuf"]}},
                    "middlewares": {"disbuf": {"buffering": {
                        "maxRequestBodyBytes": 1048576, "disableRequestBuffer": True,
                        "maxResponseBodyBytes": 1048576, "disableResponseBuffer": True,
                    }}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"serversTransport": "zero",
                                                  "servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "serversTransport": "zero",
                                                    "servers": [{"url": "http://shadow.internal:9090"}]}},
                    },
                    "serversTransports": {"zero": {"forwardingTimeouts": {
                        "responseHeaderTimeout": zero_dur, "readTimeout": zero_dur,
                    }}},
                }
            })
            zt_res = asserted(zero_tm_doc)[0]
            zt_p = one_proxy(self, zt_res.config, "/api", "a.example.test")
            self.assertEqual(zt_p["labels"]["ferrum-migration/status"], "migrated", zero_dur)
            self.assertEqual([p["plugin_name"] for p in own_plugins_of(zt_res.config, zt_p)], ["request_mirror"])
            self.assertEqual(plugin(self, zt_res.config, zt_p, "request_mirror")["config"]["mirror_host"],
                             "shadow.internal")
        # Buffering > 10 MiB warns about SSE rejection and raising FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES.
        big_buf = yaml.safe_dump({
            "http": {
                "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/big/`)", "service": "main",
                                  "middlewares": ["b"]}},
                "middlewares": {"b": {"buffering": {"maxResponseBodyBytes": 20 * 1024 * 1024}}},
                "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
            }
        })
        bb_res, bb_rep, _ = asserted(big_buf)
        self.assertEqual(one_proxy(self, bb_res.config, "/big", "a.example.test")["labels"][
            "ferrum-migration/status"], "migrated")
        bb_msgs = [c.message for c in bb_rep.caveats if c.code == "traefik-buffering"]
        self.assertTrue(any("text/event-stream" in m and "FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES" in m for m in bb_msgs),
                        bb_msgs)
        # Combining buffering.maxResponseBodyBytes and compress in EITHER order (including via chain) refuses.
        for order in (["buf", "comp"], ["comp", "buf"]):
            with self.subTest(order=order):
                combo_doc = yaml.safe_dump({
                    "http": {
                        "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                          "middlewares": ["ch"]}},
                        "middlewares": {
                            "ch": {"chain": {"middlewares": order}},
                            "buf": {"buffering": {"maxResponseBodyBytes": 1048576}},
                            "comp": {"compress": {"encodings": ["gzip"]}},
                        },
                        "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                    }
                })
                bc_res, _bc_rep, _ = asserted(combo_doc)
                self.assertEqual(one_proxy(self, bc_res.config, "/api", "a.example.test")["labels"][
                    "ferrum-migration/status"], "refused")
        # Service-level middlewares (Traefik v3.8+) on primary/mirroring services and serversTransport TLS
        # restrictions (peerCertSANs, minVersion, maxVersion, cipherSuites) refuse fail-closed.
        for label, bad_doc in (
            ("primary-service-mw", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "middlewares": {"guard": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}}},
                    "services": {"main": {"middlewares": ["guard"],
                                          "loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("mirroring-service-mw", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}},
                    "middlewares": {"guard": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}}},
                    "services": {
                        "m": {"middlewares": ["guard"],
                              "mirroring": {"service": "main", "mirrorBody": False, "mirrors": []}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                    },
                }
            }),
            ("transport-peerCertSANs", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "https://main.internal:8443"}]}}},
                    "serversTransports": {"t": {"peerCertSANs": ["main.internal"]}},
                }
            }),
            ("transport-minVersion", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "https://main.internal:8443"}]}}},
                    "serversTransports": {"t": {"minVersion": "VersionTLS13"}},
                }
            }),
            ("transport-cipherSuites", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "https://main.internal:8443"}]}}},
                    "serversTransports": {"t": {"cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]}},
                }
            }),
            ("transport-empty-spiffe", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "https://main.internal:8443"}]}}},
                    "serversTransports": {"t": {"spiffe": {}}},
                }
            }),
            ("transport-readTimeout", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "https://main.internal:8443"}]}}},
                    "serversTransports": {"t": {"forwardingTimeouts": {"readTimeout": "5s"}}},
                }
            }),
            ("buffering-over-u64", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["b"]}},
                    "middlewares": {"b": {"buffering": {"maxResponseBodyBytes": 1 << 64}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("buffering-retry-with-disable", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["b"]}},
                    "middlewares": {"b": {"buffering": {"retryExpression": "IsNetworkError()",
                                                        "disableResponseBuffer": True}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("compress-include-and-exclude", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["c"]}},
                    "middlewares": {"c": {"compress": {"includedContentTypes": ["text/plain"],
                                                       "excludedContentTypes": ["text/html"]}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("compress-bad-default-encoding", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["c"]}},
                    "middlewares": {"c": {"compress": {"encodings": ["gzip"], "defaultEncoding": "zstd"}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("compress-uppercase-encoding", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["c"]}},
                    "middlewares": {"c": {"compress": {"encodings": ["GZIP"]}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("headers-cors-regex-refused", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["h"]}},
                    "middlewares": {"h": {"headers": {"accessControlAllowOriginListRegex": ["^https://.*\\.example$"]}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("headers-cors-add-vary-only", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["h"]}},
                    "middlewares": {"h": {"headers": {"addVaryHeader": True}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("headers-cors-max-age-zero-only", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["h"]}},
                    "middlewares": {"h": {"headers": {"accessControlMaxAge": 0}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("headers-cors-regex-with-https-redirect", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["h", "redir"]}},
                    "middlewares": {
                        "h": {"headers": {"accessControlAllowOriginListRegex": ["^https://.*\\.example$"]}},
                        "redir": {"redirectScheme": {"scheme": "https"}},
                    },
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("transport-subms-header-timeout", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "http://main.internal:8080"}]}}},
                    "serversTransports": {"t": {"forwardingTimeouts": {"responseHeaderTimeout": "100\u03bcs"}}},
                }
            }),
            ("transport-subms-750us-timeout", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "http://main.internal:8080"}]}}},
                    "serversTransports": {"t": {"forwardingTimeouts": {"dialTimeout": "750us"}}},
                }
            }),
            ("headers-cors-cred-star-origin", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["h"]}},
                    "middlewares": {"h": {"headers": {"accessControlAllowOriginList": ["*"],
                                                      "accessControlAllowCredentials": True}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("headers-cors-cred-star-headers", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["h"]}},
                    "middlewares": {"h": {"headers": {"accessControlAllowOriginList": ["https://app.example.test"],
                                                      "accessControlAllowHeaders": ["*"],
                                                      "accessControlAllowCredentials": True}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("headers-cors-valid-with-https-redirect", {
                "http": {
                    "routers": {
                        "r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                              "priority": 100, "middlewares": ["h", "redir"]},
                        "fallback": {"rule": "Host(`a.example.test`)", "service": "main", "priority": 10},
                    },
                    "middlewares": {
                        "h": {"headers": {"accessControlAllowOriginList": ["https://app.example.test"]}},
                        "redir": {"redirectScheme": {"scheme": "https"}},
                    },
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("transport-subms-999999-9ns-timeout", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "http://main.internal:8080"}]}}},
                    "serversTransports": {"t": {"forwardingTimeouts": {"dialTimeout": "999999.9ns"}}},
                }
            }),
            ("transport-unitless-float-timeout", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "http://main.internal:8080"}]}}},
                    "serversTransports": {"t": {"forwardingTimeouts": {"dialTimeout": "0.25"}}},
                }
            }),
            ("transport-compound-subms-truncation", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "http://main.internal:8080"}]}}},
                    "serversTransports": {"t": {"forwardingTimeouts": {"dialTimeout": "999999ns0.6ns0.6ns"}}},
                }
            }),
            ("transport-decimal-overflow-timeout", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                    "services": {"main": {"loadBalancer": {"serversTransport": "t",
                                                           "servers": [{"url": "http://main.internal:8080"}]}}},
                    "serversTransports": {"t": {"forwardingTimeouts": {"dialTimeout": "9" * 5000 + "s"}}},
                }
            }),
            ("headers-strip-origin-before-cors", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["strip_origin", "cors_mw"]}},
                    "middlewares": {
                        "strip_origin": {"headers": {"customRequestHeaders": {"Origin": ""}}},
                        "cors_mw": {"headers": {"accessControlAllowOriginList": ["https://app.example.test"]}},
                    },
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("headers-strip-origin-same-mw-cors", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["cors_mw"]}},
                    "middlewares": {
                        "cors_mw": {"headers": {"customRequestHeaders": {"Origin": ""},
                                                "accessControlAllowOriginList": ["https://app.example.test"]}},
                    },
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("headers-mutate-acrm-before-cors", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["add_acrm", "cors_mw"]}},
                    "middlewares": {
                        "add_acrm": {"headers": {"customRequestHeaders": {"Access-Control-Request-Method": "POST"}}},
                        "cors_mw": {"headers": {"accessControlAllowOriginList": ["https://app.example.test"]}},
                    },
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("redirect-scheme-with-refused-sni-strict-https", {
                "tls": {"options": {"default": {"sniStrict": True}}},
                "http": {
                    "routers": {
                        "r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                              "middlewares": ["redir"]},
                        "tls_r": {"rule": "Host(`a.example.test`) && PathPrefix(`/tls/`)", "service": "main",
                                  "tls": {}},
                    },
                    "middlewares": {"redir": {"redirectScheme": {"scheme": "https"}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("headers-multiple-active-cors", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["cors1", "cors2"]}},
                    "middlewares": {
                        "cors1": {"headers": {"accessControlAllowOriginList": ["https://a.example.test"]}},
                        "cors2": {"headers": {"accessControlAllowOriginList": ["https://b.example.test"]}},
                    },
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("headers-strip-origin-after-cors", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["cors_mw", "strip_origin"]}},
                    "middlewares": {
                        "cors_mw": {"headers": {"accessControlAllowOriginList": ["https://app.example.test"]}},
                        "strip_origin": {"headers": {"customRequestHeaders": {"Origin": ""}}},
                    },
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("redirect-scheme-default-port-on-tls", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "tls": {}, "middlewares": ["redir"]}},
                    "middlewares": {"redir": {"redirectScheme": {"scheme": "https", "port": "443"}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("redirect-scheme-custom-port-on-tls", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "tls": {}, "middlewares": ["redir"]}},
                    "middlewares": {"redir": {"redirectScheme": {"scheme": "https", "port": "9443"}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
            ("redirect-scheme-only-without-https-router", {
                "http": {
                    "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                      "middlewares": ["redir"]}},
                    "middlewares": {"redir": {"redirectScheme": {"scheme": "https"}}},
                    "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
                }
            }),
        ):
            with self.subTest(case=label):
                res_bad, _rep_bad, _ = asserted(yaml.safe_dump(bad_doc))
                self.assertEqual(one_proxy(self, res_bad.config, "/api", "a.example.test")["labels"][
                    "ferrum-migration/status"], "refused")
        # Traefik literal CORS origins ('*.example.test', 'null') emit exact matchers with unmatched_preflights:
        # ignore so omitted allow-lists never inherit Ferrum's permissive defaults; active buffering.retryExpression
        # warns via traefik-buffering-retry; healthCheck clamps interval/timeout, carries status, and omits non-GET.
        cors_lit_doc = yaml.safe_dump({
            "http": {
                "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/c/`)", "service": "main",
                                  "middlewares": ["h", "b"]}},
                "middlewares": {
                    "h": {"headers": {"accessControlAllowOriginList": ["*.example.test", "null"]}},
                    "b": {"buffering": {"maxResponseBodyBytes": 1024, "retryExpression": "IsNetworkError()"}},
                },
                "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
            }
        })
        cl_res, cl_rep, _ = asserted(cors_lit_doc)
        cl_p = one_proxy(self, cl_res.config, "/c", "a.example.test")
        self.assertEqual(plugin(self, cl_res.config, cl_p, "cors")["config"], {
            "allowed_origins": [{"exact": "*.example.test"}, {"exact": "null"}],
            "unmatched_preflights": "ignore",
        })
        self.assertIn("traefik-buffering-retry", codes(cl_rep, "warning"))
        # Health-check interval and timeout clamp to Ferrum bounds (3600s and MAX_TIMEOUT_MS), status carries over,
        # HTTPS backend inherits use_tls=True, empty method "" is accepted as GET, and lowercase "get"/HEAD omit.
        hc_doc = yaml.safe_dump({
            "http": {
                "routers": {
                    "r": {"rule": "Host(`a.example.test`) && PathPrefix(`/hc/`)", "service": "main"},
                    "r_head": {"rule": "Host(`a.example.test`) && PathPrefix(`/head/`)", "service": "head_svc"},
                    "r_lower": {"rule": "Host(`a.example.test`) && PathPrefix(`/lower/`)", "service": "lower_svc"},
                },
                "services": {
                    "main": {"loadBalancer": {
                        "healthCheck": {"path": "/healthz", "method": "", "interval": "2h", "timeout": "48h",
                                        "status": 204},
                        "servers": [{"url": "https://main.internal:8443"}],
                    }},
                    "head_svc": {"loadBalancer": {
                        "healthCheck": {"path": "/healthz", "method": "HEAD", "status": 204},
                        "servers": [{"url": "http://head.internal:8080"}],
                    }},
                    "lower_svc": {"loadBalancer": {
                        "healthCheck": {"path": "/healthz", "method": "get"},
                        "servers": [{"url": "http://lower.internal:8080"}],
                    }},
                },
            }
        })
        hc_res, hc_rep, _ = asserted(hc_doc)
        hc_active = hc_res.config["upstreams"][0]["health_checks"]["active"]
        self.assertEqual(hc_active["interval_seconds"], 3600)
        self.assertEqual(hc_active["timeout_ms"], 86_400_000)
        self.assertEqual(hc_active["healthy_status_codes"], [204])
        self.assertIs(hc_active["use_tls"], True)
        self.assertEqual(len(hc_res.config["upstreams"]), 1)
        self.assertIn("traefik-health", codes(hc_rep, "warning"))
        # compress.minResponseBodyBytes above u64::MAX omits compression cleanly instead of emitting invalid config.
        over_comp_doc = yaml.safe_dump({
            "http": {
                "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main",
                                  "middlewares": ["c"]}},
                "middlewares": {"c": {"compress": {"minResponseBodyBytes": 1 << 64}}},
                "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
            }
        })
        oc_res, oc_rep, _ = asserted(over_comp_doc)
        self.assertEqual(own_plugins_of(oc_res.config, one_proxy(self, oc_res.config, "/api", "a.example.test")), [])
        self.assertIn("traefik-compress", codes(oc_rep, "warning"))
        # Isolated pathless gRPC healthCheck emits a traefik-health warning; pathless HTTP healthCheck: {} maps to
        # '/' with Traefik's 200-399 healthy status range.
        grpc_only_res, grpc_only_rep, _ = asserted(yaml.safe_dump({
            "http": {
                "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main"}},
                "services": {"main": {"loadBalancer": {
                    "healthCheck": {"mode": "grpc"},
                    "servers": [{"url": "http://main.internal:8080"}],
                }}},
            }
        }))
        self.assertEqual(grpc_only_res.config["upstreams"], [])
        self.assertIn("traefik-health", codes(grpc_only_rep, "warning"))
        http_hc_res, _http_hc_rep, _ = asserted(yaml.safe_dump({
            "http": {
                "routers": {"r2": {"rule": "Host(`a.example.test`) && PathPrefix(`/http/`)", "service": "http_hc"}},
                "services": {"http_hc": {"loadBalancer": {
                    "healthCheck": {},
                    "servers": [{"url": "http://hc.internal:8080"}],
                }}},
            }
        }))
        self.assertEqual(len(http_hc_res.config["upstreams"]), 1)
        hc_act = http_hc_res.config["upstreams"][0]["health_checks"]["active"]
        self.assertEqual(hc_act["http_path"], "/")
        self.assertEqual(hc_act["healthy_status_codes"], list(range(200, 400)))
        # redirectScheme: {scheme: https, port: "443"} on a plaintext router folds into TLS-only alongside a live
        # HTTPS router (and does NOT emit traefik-https-redirect when the controls assertion is absent and the HTTPS
        # router is refused by _outside_controls).
        redir_443_doc = yaml.safe_dump({
            "http": {
                "routers": {
                    "plain_redir": {"rule": "Host(`a.example.test`)", "service": "main", "middlewares": ["r443"]},
                    "tls_ok": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "main", "tls": {}},
                },
                "middlewares": {"r443": {"redirectScheme": {"scheme": "https", "port": "443"}}},
                "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
            }
        })
        r443_res, r443_rep, _ = asserted(redir_443_doc)
        self.assertTrue(r443_res.tls_only)
        self.assertIn("traefik-https-redirect", codes(r443_rep, "info"))
        self.assertEqual(one_proxy(self, r443_res.config, "/api", "a.example.test")["labels"][
            "ferrum-migration/status"], "migrated")
        unasserted_res, unasserted_rep, _ = migrate("traefik", redir_443_doc)
        self.assertNotIn("traefik-https-redirect", codes(unasserted_rep, "info"))
        self.assertEqual(live_routes(unasserted_res.config), [])
        # When colliding HTTPS routes collapse to a 503 placeholder in _resolve_conflicts, deferred redirects with
        # uncanonical (/legacy;v=1) or 500-byte exact paths (501 bytes serialized with '=') are NOT folded and are
        # validated cleanly so no invalid listen_path is ever emitted.
        path_500 = "/" + "a" * 499
        conflict_https_doc = yaml.safe_dump({
            "http": {
                "routers": {
                    "plain_redir_semi": {"rule": "Host(`a.example.test`) && Path(`/legacy;v=1`)", "service": "main",
                                         "middlewares": ["r443"]},
                    "plain_redir_500": {"rule": f"Host(`a.example.test`) && Path(`{path_500}`)", "service": "main",
                                        "middlewares": ["r443"]},
                    "tls_get": {"rule": "Host(`a.example.test`) && Path(`/api`) && Method(`GET`)", "service": "main",
                                "tls": {}},
                    "tls_post": {"rule": "Host(`a.example.test`) && Path(`/api`) && Method(`POST`)", "service": "main",
                                 "tls": {}},
                },
                "middlewares": {"r443": {"redirectScheme": {"scheme": "https"}}},
                "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
            }
        })
        ch_res, ch_rep, _ = asserted(conflict_https_doc)
        assert_structurally_valid(self, ch_res.config)
        self.assertNotIn("traefik-https-redirect", codes(ch_rep, "info"))
        self.assertEqual(live_routes(ch_res.config), [])
        for proxy in ch_res.config["proxies"]:
            if "listen_path" in proxy:
                self.assertLessEqual(len(proxy["listen_path"].encode("utf-8")), 500)
                self.assertNotIn(";", proxy["listen_path"])
        # Canonical schema gate checks newly supported compress/grpcWeb/mirror/v3.8 fields.
        for bad_case in (
            {"http": {"middlewares": {"c": {"compress": {"Encodings": ["gzip"]}}}}},
            {"http": {"services": {"s": {"Middlewares": ["m"]}}}},
            {"http": {"serversTransports": {"t": {"peercertsans": ["a.internal"]}}}},
        ):
            with self.assertRaises(InputError):
                asserted(yaml.safe_dump(bad_case))


class TraefikAuditFixesTest(unittest.TestCase):
    def test_plaintext_mirror_names_the_fips_mode_that_refuses_it(self):
        # Ferrum Edge v1.6.0 refuses request_mirror.allow_plaintext with FERRUM_FIPS_MODE=enforce
        # (src/fips/policy.rs), so the report says it for the mirrors that need the option and are in the output, and
        # only for them: not for a loopback IP address, and not for a mirror that a path rewrite removes.
        for url, rewrite, plaintext in (("http://shadow.internal:9090", False, True),
                                        ("http://shadow.internal:9090", True, False),
                                        ("https://shadow.internal:9443", False, False),
                                        ("http://127.0.0.1:9090", False, False)):
            with self.subTest(url=url, rewrite=rewrite):
                router = {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "m"}
                if rewrite:
                    router["middlewares"] = ["strip"]
                result, report, _ = asserted(yaml.safe_dump({"http": {
                    "routers": {"r": router},
                    "middlewares": {"strip": {"stripPrefix": {"prefixes": ["/api"]}}},
                    "services": {
                        "m": {"mirroring": {"service": "main", "mirrorBody": False,
                                            "mirrors": [{"name": "shadow", "percent": 20}]}},
                        "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                        "shadow": {"loadBalancer": {"passHostHeader": False, "servers": [{"url": url}]}}}}}))
                proxy = one_proxy(self, result.config, "/api", "a.example.test")
                if rewrite:
                    self.assertNotIn("request_mirror", yaml.safe_dump(result.config))
                else:
                    config = plugin(self, result.config, proxy, "request_mirror")["config"]
                    self.assertEqual(config.get("allow_plaintext", False), plaintext)
                caveats = [c for c in report.caveats if c.code == "traefik-mirroring"]
                self.assertEqual({c.severity for c in caveats}, {"warning"})
                fips = [c for c in caveats if "FERRUM_FIPS_MODE=enforce" in c.message]
                self.assertEqual([(c.ref, "https://" in (c.action or "")) for c in fips],
                                 [("traefik service 'm'", True)] if plaintext else [])

    def test_plaintext_mirror_warning_counts_services_with_a_redacted_name(self):
        # Both names look like keys, so the report shows "<redacted>" for both; the count still covers each mirror.
        names = ["A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "Z1y2X3w4V5u6T7s8R9q0P1o2N3m4L5k6J7i8"]
        services = {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                    "shadow": {"loadBalancer": {"passHostHeader": False,
                                                "servers": [{"url": "http://shadow.internal:9090"}]}}}
        services |= {name: {"mirroring": {"service": "main", "mirrorBody": False,
                                          "mirrors": [{"name": "shadow", "percent": 20}]}} for name in names}
        _, report, _ = asserted(yaml.safe_dump({"http": {
            "routers": {f"r{i}": {"rule": f"Host(`{i}.example.test`) && PathPrefix(`/api/`)", "service": name}
                        for i, name in enumerate(names)},
            "services": services}}))
        fips, = [c for c in report.caveats if "FERRUM_FIPS_MODE=enforce" in c.message]
        self.assertEqual(fips.ref, "traefik service '<redacted>'")
        self.assertTrue(fips.message.startswith("2 mirror(s) in the output use plain HTTP"), fips.message)

    def test_cross_protocol_and_entrypoint_precedence_never_shadows(self):
        # GHSA-j6g9-4v6g-g939 live repro: a higher-priority HTTPS router must NEVER shadow/delete a protected
        # HTTP router and expose its path to an unauthenticated HTTP catch-all.
        repro = yaml.safe_dump({
            "http": {
                "routers": {
                    "https-root": {
                        "rule": "Host(`api.example.com`) && PathPrefix(`/`)",
                        "priority": 100,
                        "service": "app-svc",
                        "tls": {},
                    },
                    "http-admin": {
                        "rule": "Host(`api.example.com`) && PathPrefix(`/admin/`)",
                        "priority": 50,
                        "middlewares": ["admin-auth"],
                        "service": "admin-svc",
                    },
                    "http-public": {
                        "rule": "PathPrefix(`/`)",
                        "priority": 10,
                        "service": "public-svc",
                    },
                },
                "middlewares": {"admin-auth": {"basicAuth": {"users": ["admin:$apr1$xyz"]}}},
                "services": {
                    "app-svc": {"loadBalancer": {"servers": [{"url": "http://app.internal:8080"}]}},
                    "admin-svc": {"loadBalancer": {"servers": [{"url": "http://admin.internal:8080"}]}},
                    "public-svc": {"loadBalancer": {"servers": [{"url": "http://public.internal:8080"}]}},
                },
            }
        })
        res, rep, _ = asserted(repro)
        assert_structurally_valid(self, res.config)
        self.assertNotIn("route-shadowed", codes(rep, "warning"))
        admin_p = one_proxy(self, res.config, "/admin", "api.example.com")
        self.assertEqual(admin_p["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual([p["plugin_name"] for p in own_plugins_of(res.config, admin_p)], ["basic_auth"])

        # Symmetrically under --tls-only, a higher-priority plaintext router must NEVER shadow/delete an HTTPS router.
        sym = yaml.safe_dump({
            "http": {
                "routers": {
                    "http-root": {
                        "rule": "Host(`api.example.com`) && PathPrefix(`/`)",
                        "priority": 100,
                        "service": "public-svc",
                    },
                    "https-admin": {
                        "rule": "Host(`api.example.com`) && PathPrefix(`/admin/`)",
                        "priority": 50,
                        "service": "admin-svc",
                        "tls": {},
                    },
                },
                "services": {
                    "admin-svc": {"loadBalancer": {"servers": [{"url": "http://admin.internal:8080"}]}},
                    "public-svc": {"loadBalancer": {"servers": [{"url": "http://public.internal:8080"}]}},
                },
            }
        })
        tls_res, tls_rep, _ = asserted(sym, tls_only=True)
        assert_structurally_valid(self, tls_res.config)
        self.assertNotIn("route-shadowed", codes(tls_rep, "warning"))
        tls_admin = one_proxy(self, tls_res.config, "/admin", "api.example.com")
        self.assertEqual(tls_admin["labels"]["ferrum-migration/status"], "migrated")

        # Partial entrypoint overlap: higher-priority router on [web] does NOT cover lower-priority router on
        # [web, web2], so the lower-priority router must NOT be deleted as route-shadowed (refused instead).
        partial_ep = yaml.safe_dump({
            "http": {
                "routers": {
                    "broad": {
                        "rule": "Host(`api.example.com`) && PathPrefix(`/`)",
                        "priority": 100,
                        "entryPoints": ["web"],
                        "service": "s",
                    },
                    "narrow": {
                        "rule": "Host(`api.example.com`) && PathPrefix(`/admin/`)",
                        "priority": 50,
                        "entryPoints": ["web", "web2"],
                        "service": "s",
                    },
                },
                "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:8080"}]}}},
            }
        })
        pe_res, pe_rep, _ = asserted(partial_ep)
        self.assertNotIn("route-shadowed", codes(pe_rep, "warning"))
        self.assertEqual(one_proxy(self, pe_res.config, "/admin", "api.example.com")["labels"][
            "ferrum-migration/status"], "refused")

        # Disjoint entryPoints on same protocol do not shadow each other.
        disjoint_ep = yaml.safe_dump({
            "http": {
                "routers": {
                    "broad": {
                        "rule": "Host(`api.example.com`) && PathPrefix(`/`)",
                        "priority": 100,
                        "entryPoints": ["web"],
                        "service": "s",
                    },
                    "other-ep": {
                        "rule": "Host(`api.example.com`) && PathPrefix(`/admin/`)",
                        "priority": 50,
                        "entryPoints": ["internal"],
                        "service": "s",
                    },
                },
                "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:8080"}]}}},
            }
        })
        de_res, de_rep, _ = asserted(disjoint_ep)
        self.assertNotIn("route-shadowed", codes(de_rep, "warning"))
        self.assertIn("traefik-entrypoint-scope", codes(de_rep, "error"))

    def test_pass_tls_client_cert_refuses_fail_closed(self):
        # GHSA-xqm6-qfqr-w56c: passTLSClientCert strips and populates X-Forwarded-Tls-Client-Cert* headers;
        # dropping it would let clients spoof identity headers to the backend -> must refuse fail-closed.
        for label, middlewares, router_mws in (
            ("direct", {"mtls-hdr": {"passTLSClientCert": {"pem": True}}}, ["mtls-hdr"]),
            ("chained", {
                "mtls-hdr": {"passTLSClientCert": {"pem": True}},
                "ch": {"chain": {"middlewares": ["mtls-hdr"]}},
            }, ["ch"]),
        ):
            with self.subTest(case=label):
                doc = yaml.safe_dump({
                    "http": {
                        "routers": {
                            "r": {
                                "rule": "Host(`api.example.com`) && PathPrefix(`/secure/`)",
                                "middlewares": router_mws,
                                "service": "s",
                                "tls": {},
                            }
                        },
                        "middlewares": middlewares,
                        "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:8080"}]}}},
                    }
                })
                res, rep, _ = asserted(doc, tls_only=True)
                assert_structurally_valid(self, res.config)
                self.assertTrue(rep.has_errors)
                self.assertEqual(one_proxy(self, res.config, "/secure", "api.example.com")["labels"][
                    "ferrum-migration/status"], "refused")
                self.assertNotIn("traefik-middleware-omitted", codes(rep, "warning"))


class TraefikH2cBackendTest(unittest.TestCase):
    # #44: Ferrum has no h2c backend scheme; an ordinary (non-gRPC) request to a plaintext backend goes over HTTP/1.1,
    # which an HTTP/2-only backend rejects. The transport change must be reported.
    @staticmethod
    def _convert(*urls):
        doc = {"http": {"routers": {"r": {"rule": "Path(`/items`)", "service": "s"}},
                        "services": {"s": {"loadBalancer": {"servers": [{"url": url} for url in urls]}}}}}
        return asserted(json.dumps(doc), fmt="json")

    def test_h2c_server_is_reported(self):
        result, report, _ = self._convert("h2c://127.0.0.1:18381")
        proxy = one_proxy(self, result.config, "=/items")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(proxy["backend_scheme"], "http")
        self.assertIn("traefik-h2c-backend", codes(report, "error"))
        self.assertNotIn("traefik-h2c-backend", codes(report, "warning"))

    def test_mixed_h2c_and_http_pool_is_reported(self):
        _, report, _ = self._convert("h2c://127.0.0.1:18381", "http://127.0.0.1:18382")
        self.assertIn("traefik-h2c-backend", codes(report, "error"))
        self.assertNotIn("traefik-h2c-backend", codes(report, "warning"))

    def test_plain_http_control(self):
        _, report, _ = self._convert("http://127.0.0.1:18381")
        self.assertNotIn("traefik-h2c-backend", codes(report))


class TraefikRetryAndRateLimitTest(unittest.TestCase):
    @staticmethod
    def _convert(middlewares: dict, chains: dict[str, list[str]] | None = None):
        chains = chains if chains is not None else {"/a": list(middlewares)}
        return asserted(yaml.safe_dump({"http": {
            "routers": {f"r{index}": {"rule": f"Host(`a.example.test`) && PathPrefix(`{path}/`)", "service": "main",
                                      "middlewares": chain} for index, (path, chain) in enumerate(chains.items())},
            "middlewares": middlewares,
            "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
        }}))

    def _limit(self, rate_limit: dict):
        result, report, _ = self._convert({"m": {"rateLimit": rate_limit}})
        proxy = one_proxy(self, result.config, "/a", "a.example.test")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        limit = dict(plugin(self, result.config, proxy, "rate_limiting")["config"]["limits"][0])
        self.assertEqual(limit.pop("scope"), "default")
        return limit, [c for c in report.caveats if c.code == "traefik-rate-limit-capped"]

    def test_rate_above_ferrum_maximum_is_capped_and_reported(self):
        # Edge refuses the whole file for a limit above 1,000,000 (src/plugins/utils/rate_limit.rs).
        for fields, expected, quantity in (
            ({"average": 1_000_001}, {"requests_per_second": 1_000_000}, "1000001 requests per second"),
            ({"average": 2_000_000, "period": "1m"}, {"requests_per_minute": 1_000_000}, "2000000 requests per minute"),
            ({"average": 2_000_000, "period": "1h"}, {"requests_per_hour": 1_000_000}, "2000000 requests per hour"),
            ({"average": 2_000_000, "period": "10s"}, {"window_seconds": 10, "max_requests": 1_000_000},
             "2000000 requests per 10 seconds"),
            ({"average": 10 ** 18}, {"requests_per_second": 1_000_000}, "allowed 1000000000000000000 requests per"),
            ({"average": 10 ** 18 + 1}, {"requests_per_second": 1_000_000}, "more than 10^18 requests per second"),
        ):
            with self.subTest(fields=fields):
                limit, capped = self._limit(fields)
                self.assertEqual(limit, expected)
                self.assertEqual([c.severity for c in capped], ["warning"])
                self.assertIn(quantity, capped[0].message)
                self.assertIn("Both gateways count on each node", capped[0].message)

    def test_redis_rate_limit_is_an_error_with_and_without_a_cap(self):
        # Traefik counts across instances with redis, Ferrum on each node: the same loss as Kong's redis policy.
        redis = {"endpoints": ["redis.internal:6379"]}
        for average, options, shared in ((50, redis, True), (2_000_000, redis, True), (50, {}, True),
                                         (50, None, False)):
            with self.subTest(average=average, redis=options):
                _, report, _ = self._convert({"m": {"rateLimit": {"average": average, "redis": options}}})
                self.assertEqual("traefik-rate-limit-policy" in codes(report, "error"), shared)
                self.assertEqual(report.has_errors, shared)
                capped = [c.message for c in report.caveats if c.code == "traefik-rate-limit-capped"]
                self.assertEqual(len(capped), int(average > 1_000_000))
                for message in capped:
                    self.assertNotIn("Both gateways", message)
                    self.assertIn("can admit more in total (traefik-rate-limit-policy)", message)

    def test_burst_caveat_does_not_claim_the_same_rate_after_a_cap(self):
        for average, same in ((1_000_000, True), (1_000_001, False)):
            with self.subTest(average=average):
                _, report, _ = self._convert({"m": {"rateLimit": {"average": average}}})
                message = next(c.message for c in report.caveats if c.code == "traefik-rate-limit")
                self.assertEqual("same average rate" in message, same)
                self.assertEqual("lowered rate" in message, not same)

    def test_retry_fields_ferrum_cannot_keep_are_reported(self):
        for fields, retried, texts in (
            ({}, True, []),
            ({"status": [], "timeout": 0, "initialInterval": "0s", "disableRetryOnNetworkError": False,
              "maxRequestBodyBytes": 4096, "retryNonIdempotentMethod": True}, True, []),
            ({"status": ["502-504"]}, True, ["only adds retries for failed connections"]),
            ({"status": ["503"], "maxRequestBodyBytes": 4096, "retryNonIdempotentMethod": True}, True,
             ["(retryNonIdempotentMethod, which"]),
            ({"status": ["503"], "disableRetryOnNetworkError": True}, False, ["this middleware adds no retry"]),
            # Traefik's file decoder reads a scalar's text with strconv.ParseBool.
            ({"status": ["503"], "disableRetryOnNetworkError": "true"}, False, ["this middleware adds no retry"]),
            ({"status": ["503"], "disableRetryOnNetworkError": 1}, False, ["this middleware adds no retry"]),
            ({"status": ["503"], "disableRetryOnNetworkError": "false"}, True, ["only adds retries for failed"]),
            ({"disableRetryOnNetworkError": "false"}, True, []),
            ({"disableRetryOnNetworkError": 0}, True, []),
            ({"timeout": "2s"}, True, ["timeout is not migrated"]),
            ({"timeout": "100us"}, True, ["timeout is not migrated"]),
            ({"initialInterval": "250ms"}, True, ["initialInterval is not migrated"]),
            ({"initialInterval": "100us"}, True, ["initialInterval is not migrated"]),
        ):
            with self.subTest(fields=fields):
                result, report, _ = self._convert({"m": {"retry": {"attempts": 3, **fields}}})
                proxy = one_proxy(self, result.config, "/a", "a.example.test")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual("retry" in proxy, retried)
                self.assertEqual("traefik-retry-buffering" in codes(report), retried)
                found = [c for c in report.caveats if c.code == "traefik-retry"]
                self.assertEqual([c.severity for c in found], ["warning"] * len(texts))
                for caveat, text in zip(found, texts):
                    self.assertIn(text, caveat.message)

    def test_lost_retry_body_limit_is_reported(self):
        # The limit applies only when the middleware collects the body: with status, more than one attempt and a value
        # that is not negative.
        for fields, reported in (({"status": ["503"], "maxRequestBodyBytes": 4096}, True),
                                 ({"status": ["503"], "maxRequestBodyBytes": 0}, True),
                                 ({"status": ["503"], "maxRequestBodyBytes": 4096,
                                   "disableRetryOnNetworkError": True}, True),
                                 ({"status": ["503"], "maxRequestBodyBytes": -1}, False),
                                 ({"status": ["503"]}, False),
                                 ({"maxRequestBodyBytes": 4096}, False),
                                 ({"status": ["503"], "maxRequestBodyBytes": 4096, "attempts": 1}, False)):
            with self.subTest(fields=fields):
                _, report, _ = self._convert({"m": {"retry": {"attempts": 3, **fields}}})
                self.assertEqual("traefik-retry-body-limit" in codes(report, "warning"), reported)

    def test_status_retry_caveat_speaks_of_its_own_middleware(self):
        middlewares = {"net": {"retry": {"attempts": 3}},
                       "stat": {"retry": {"attempts": 2, "status": ["503"], "disableRetryOnNetworkError": True}}}
        for chain in (["net", "stat"], ["stat", "net"]):
            with self.subTest(chain=chain):
                result, report, _ = self._convert(middlewares, {"/a": chain})
                self.assertEqual(one_proxy(self, result.config, "/a", "a.example.test")["retry"]["max_retries"], 2)
                messages = [c.message for c in report.caveats if c.code == "traefik-retry"]
                self.assertEqual(len(messages), 1)
                self.assertIn("this middleware adds no retry in Ferrum", messages[0])
                self.assertNotIn("the route is not retried", messages[0])

    def test_retry_that_traefik_rejects_refuses_the_route(self):
        # retry.go New() returns an error for these, so Traefik does not serve the router; a number the tool cannot
        # read is refused as for buffering. Every cause is named.
        no_status, no_attempts = "disableRetryOnNetworkError without status", "no positive attempts"
        no_bool, no_size = "retry.disableRetryOnNetworkError is not a boolean", \
            "retry.maxRequestBodyBytes is not a plain integer"
        for retry, reasons in (
            ({"attempts": 3, "disableRetryOnNetworkError": True}, [no_status]),
            ({"attempts": 1, "disableRetryOnNetworkError": True}, [no_status]),
            ({}, [no_attempts]),
            ({"attempts": None}, [no_attempts]),
            ({"attempts": 0}, [no_attempts]),
            ({"attempts": -1}, [no_attempts]),
            ({"attempts": "lots"}, ["retry.attempts is not a plain integer"]),
            ({"attempts": 2.5}, ["retry.attempts is not a plain integer"]),
            ({"attempts": 0, "disableRetryOnNetworkError": True}, [no_status, no_attempts]),
            ({"attempts": 3, "disableRetryOnNetworkError": "yes"}, [no_bool]),
            ({"attempts": 3, "disableRetryOnNetworkError": "yes", "status": ["503"]}, [no_bool]),
            ({"attempts": 3, "status": ["503"], "maxRequestBodyBytes": "lots"}, [no_size]),
        ):
            for middlewares, chain in (({"m": {"retry": retry}}, ["m"]),
                                       ({"m": {"retry": retry}, "c": {"chain": {"middlewares": ["m"]}}}, ["c"])):
                with self.subTest(retry=retry, chain=chain):
                    result, report, _ = self._convert(middlewares, {"/a": chain})
                    proxy = one_proxy(self, result.config, "/a", "a.example.test")
                    self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                    self.assertNotIn("retry", proxy)
                    refused = " ".join(c.message for c in report.caveats if c.code == "route-refused")
                    self.assertEqual([r for r in (no_status, no_attempts, "retry.attempts is not a plain integer",
                                                 no_bool, no_size)
                                      if r in refused], reasons)

    def test_misspelled_retry_field_is_rejected(self):
        with self.assertRaises(InputError):
            self._convert({"m": {"retry": {"attempts": 3, "disableretryonnetworkerror": True, "status": ["503"]}}})

    def test_rate_at_ferrum_maximum_is_kept_silently(self):
        for fields, expected in (({"average": 1_000_000, "burst": 5_000_000}, {"requests_per_second": 1_000_000}),
                                 ({"average": 1_000_000, "period": "10s"},
                                  {"window_seconds": 10, "max_requests": 1_000_000})):
            with self.subTest(fields=fields):
                self.assertEqual(self._limit(fields), (expected, []))

    def test_attempts_count_the_first_try(self):
        # Traefik retry.go: attempts is the number of tries in total; Ferrum's max_retries counts those after the first.
        for attempts, retries, capped in ((1, None, False), (2, 1, False), (101, 100, False), (102, 100, True)):
            with self.subTest(attempts=attempts):
                result, report, _ = self._convert({"m": {"retry": {"attempts": attempts}}})
                proxy = one_proxy(self, result.config, "/a", "a.example.test")
                self.assertEqual(proxy.get("retry", {}).get("max_retries"), retries)
                self.assertEqual("traefik-retries-capped" in codes(report, "warning"), capped)
                self.assertEqual("traefik-retry-buffering" in codes(report), retries is not None)

    def _buffering(self, middlewares: dict, chains: dict[str, list[str]]):
        _, report, _ = self._convert(middlewares, chains)
        return [c for c in report.caveats if c.code == "traefik-retry-buffering"]

    def test_retry_buffering_is_reported_once(self):
        found = self._buffering({"m": {"retry": {"attempts": 3}}}, {"/a": ["m"], "/b": ["m"], "/c": []})
        self.assertEqual([c.severity for c in found], ["warning"])
        for text in ("2 route(s)", "in memory", "408", "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES", "Traefik streams",
                     "gRPC", "because it lists status"):
            self.assertIn(text, found[0].message)

    def test_retry_buffering_counts_buffered_routes_when_traefik_accepts_bodies_ferrum_refuses(self):
        # Traefik spools to disk, so with a ceiling above Ferrum's default 256 MiB memory budget, or with none, it
        # accepts uploads that Ferrum refuses.
        retry = {"m": {"retry": {"attempts": 3}}}
        refused = {**retry, "auth": {"forwardAuth": {"address": "http://auth.internal"}}}
        self.assertEqual(self._buffering(refused, {"/a": ["m", "auth"]}), [])
        for size, disabled, reported in ((1048576, False, False), (256 * 1024 * 1024, False, False),
                                         (256 * 1024 * 1024 + 1, False, True), (0, False, True),
                                         (1048576, True, True)):
            with self.subTest(size=size, disabled=disabled):
                buffered = {**retry, "b": {"buffering": {"maxRequestBodyBytes": size,
                                                         "disableRequestBuffer": disabled}}}
                self.assertEqual(len(self._buffering(buffered, {"/a": ["b", "m"]})), int(reported))
                mixed = self._buffering(buffered, {"/a": ["b", "m"], "/b": ["m"]})
                self.assertIn(f"{1 + reported} route(s)", mixed[0].message)


class TraefikMalformedNumberTest(unittest.TestCase):
    def _convert(self, middleware):
        result, report, _ = asserted(yaml.safe_dump({"http": {
            "routers": {"r": {"rule": "PathPrefix(`/a`)", "service": "s", "middlewares": ["m"]}},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:8080"}]}}},
            "middlewares": {"m": middleware}}}))
        proxy = one_proxy(self, result.config, "/a")
        return result, report, proxy, proxy["labels"]["ferrum-migration/status"]

    def test_rate_limit_that_cannot_be_read_is_not_no_limit(self):
        for average in ("ten", 10.5, True, "", [10]):
            with self.subTest(average=average):
                _result, report, _proxy, status = self._convert({"rateLimit": {"average": average}})
                self.assertEqual(status, "refused")
                self.assertIn("rateLimit average is not a whole number",
                              " ".join(c.message for c in report.caveats if c.code == "route-refused"))
                self.assertNotIn("traefik-rate-limit-off", codes(report))
        for config in ({"average": 0}, {"average": -1}, {"average": None}, {"burst": 5}):  # Traefik: no limit
            with self.subTest(config=config):
                _result, report, _proxy, status = self._convert({"rateLimit": config})
                self.assertEqual(status, "migrated")
                self.assertIn("traefik-rate-limit-off", codes(report, "info"))

    def test_middleware_that_is_not_a_mapping_refuses(self):
        for name, value in (("rateLimit", False), ("rateLimit", 5), ("rateLimit", []), ("rateLimit", True),
                            ("ipAllowList", False), ("basicAuth", True), ("headers", "x"), ("compress", 5)):
            with self.subTest(name=name, value=value):
                _result, report, _proxy, status = self._convert({name: value})
                self.assertEqual(status, "refused")
                self.assertIn("middleware m config is not a mapping",
                              " ".join(c.message for c in report.caveats if c.code == "route-refused"))
        _result, report, _proxy, status = self._convert({"rateLimit": {"average": 10, "sourceCriterion": False}})
        self.assertEqual(status, "refused")
        self.assertIn("rateLimit sourceCriterion is not a mapping", " ".join(c.message for c in report.caveats))
        # Traefik's file format allows this for the middlewares whose settings are all optional (file:"allowEmpty").
        for name in ("compress", "contentType"):
            self.assertEqual(self._convert({name: True})[3], "migrated", name)

    def test_rate_limit_values_that_traefik_accepts(self):
        for config in ({"average": "+10"}, {"average": 10, "period": "0s"}, {"average": 10, "period": 0},
                       {"average": 10, "period": "1s"}):
            with self.subTest(config=config):
                result, _report, proxy, status = self._convert({"rateLimit": config})
                self.assertEqual(status, "migrated")
                self.assertEqual(plugin(self, result.config, proxy, "rate_limiting")["config"]["limits"],
                                 [{"scope": "default", "requests_per_second": 10}])
        for config in ({"average": "+-10"}, {"average": "+"}, {"average": 10, "period": "-1s"},
                       {"average": 10, "period": False}):
            with self.subTest(config=config):
                self.assertEqual(self._convert({"rateLimit": config})[3], "refused")

    def test_rate_limit_period_is_compared_exactly(self):
        for period, reason in (("1.0004s", "not a whole number of seconds"), ("1s1ns", "not a whole number of seconds"),
                               ("24h0.0004s", "not a whole number of seconds"), ("24h1s", "longer than a day")):
            with self.subTest(period=period):
                _result, report, _proxy, status = self._convert({"rateLimit": {"average": 10, "period": period}})
                self.assertEqual(status, "refused")
                self.assertIn(reason, " ".join(c.message for c in report.caveats if c.code == "route-refused"))
        for period, limit in (("1000ms", {"requests_per_second": 10}),
                              ("24h", {"window_seconds": 86400, "max_requests": 10})):
            with self.subTest(period=period):
                result, _report, proxy, status = self._convert({"rateLimit": {"average": 10, "period": period}})
                self.assertEqual(status, "migrated")
                self.assertEqual(plugin(self, result.config, proxy, "rate_limiting")["config"]["limits"],
                                 [{"scope": "default", **limit}])

    def test_hsts_age_that_cannot_be_read_is_reported(self):
        _result, report, _proxy, status = self._convert({"headers": {"stsSeconds": "a year"}})
        self.assertEqual(status, "migrated")
        self.assertIn("stsSeconds is not a whole number",
                      " ".join(c.message for c in report.caveats if c.code == "traefik-response-header"))
        self.assertNotIn("traefik-response-header", codes(self._convert({"headers": {"stsSeconds": 0}})[1]))

    def test_security_headers_are_read_like_traefik_does(self):
        def sent(config):
            result, report, proxy, status = self._convert({"headers": config})
            self.assertEqual(status, "migrated")
            rules = [rule for item in own_plugins_of(result.config, proxy)
                     if item["plugin_name"] == "response_transformer" for rule in item["config"]["rules"]]
            return {rule["key"]: rule["value"] for rule in rules}, report

        for config, value in (
                ({"stsSeconds": "+600"}, "max-age=600"),
                ({"stsSeconds": 600, "stsIncludeSubdomains": "false", "stsPreload": "0"}, "max-age=600"),
                ({"stsSeconds": "600", "stsIncludeSubdomains": "true", "stsPreload": True},
                 "max-age=600; includeSubDomains; preload")):
            with self.subTest(config=config):
                headers, report = sent(config)
                self.assertEqual(headers, {"strict-transport-security": value})
                self.assertNotIn("traefik-response-header", codes(report))
        for name in ("frameDeny", "contentTypeNosniff", "browserXssFilter"):
            with self.subTest(name=name):
                self.assertEqual(sent({name: "false", "stsSeconds": 600})[0],
                                 {"strict-transport-security": "max-age=600"})
                self.assertEqual(len(sent({name: "true"})[0]), 1)
        headers, report = sent({"stsSeconds": 600, "stsPreload": "maybe"})
        self.assertEqual(headers, {"strict-transport-security": "max-age=600"})
        self.assertIn("stsPreload is not true or false",
                      " ".join(c.message for c in report.caveats if c.code == "traefik-response-header"))


class TraefikQuotedBooleanTest(unittest.TestCase):
    # Traefik's file decoder reads a boolean from the scalar's text (strconv.ParseBool), so "true" means true. Read as
    # false, it left the credentials header in place or wrote a cookie without Secure.
    @staticmethod
    def _convert(middleware=None, cookie=None):
        balancer = {"servers": [{"url": f"http://{host}.internal:8080"} for host in ("a", "b")]}
        http = {"routers": {"r": {"rule": "PathPrefix(`/a`)", "service": "main"}},
                "services": {"main": {"loadBalancer": balancer}}}
        if middleware is not None:
            http["middlewares"] = {"m": middleware, "add": {"addPrefix": {"prefix": "/v1"}}}
            http["routers"]["r"]["middlewares"] = ["m", "add"]
        if cookie is not None:
            balancer["sticky"] = {"cookie": cookie}
        return asserted(yaml.safe_dump({"http": http}))

    def _cases(self, build, read):
        for value, expected in (("true", True), ("false", False), (True, True), (False, False), (None, False)):
            with self.subTest(value=value):
                result, _, _ = self._convert(**build(value))
                proxy = one_proxy(self, result.config, "/a")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(read(result, proxy), expected)

    def _refused(self, build, reason):
        result, report, _ = self._convert(**build("yes"))
        proxy = one_proxy(self, result.config, "/a")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertIn(reason, " ".join(c.message for c in report.caveats if c.code == "route-refused"))

    def test_basic_auth_remove_header(self):
        def build(value):
            return {"middleware": {"basicAuth": {"users": ["test:$apr1$fake"], "removeHeader": value}}}
        self._cases(build, lambda result, proxy: plugin(self, result.config, proxy, "basic_auth")["config"][
            "hide_credentials"])
        self._refused(build, "basicAuth.removeHeader is not a boolean")

    def test_strip_prefix_force_slash(self):
        def build(value):
            return {"middleware": {"stripPrefix": {"prefixes": ["/a"], "forceSlash": value}}}
        # /a strips to "/" with forceSlash, so Traefik sends /v1/ where Ferrum sends /v1; without it both send /v1.
        for value, forced in (("true", True), (True, True), ("false", False), (False, False)):
            with self.subTest(value=value):
                _, report, _ = self._convert(**build(value))
                self.assertEqual("traefik-path-composition" in codes(report), forced)
        self._refused(build, "stripPrefix.forceSlash is not a boolean")

    def test_sticky_cookie_flags(self):
        for flag, key in (("secure", "secure"), ("httpOnly", "http_only")):
            with self.subTest(flag=flag):
                def build(value, flag=flag):
                    return {"cookie": {"name": "affinity", flag: value}}
                self._cases(build, lambda result, _proxy, key=key: result.config["upstreams"][0][
                    "hash_on_cookie_config"][key])
                self._refused(build, f"sticky cookie {flag} is not a boolean")

    def test_pass_host_header(self):
        def convert(value, weighted):
            balancer = {"loadBalancer": {"servers": [{"url": "http://a.internal:8080"}], "passHostHeader": value}}
            services = {"main": balancer}
            if weighted:
                services = {"main": {"weighted": {"services": [{"name": "child"}]}}, "child": balancer}
            router = {"rule": "PathPrefix(`/a`)", "service": "main"}
            return asserted(yaml.safe_dump({"http": {"routers": {"r": router}, "services": services}}))

        for weighted in (False, True):
            for value, expected in (("false", False), (False, False), ("true", True), (True, True), (None, True)):
                with self.subTest(weighted=weighted, value=value):
                    result, _, _ = convert(value, weighted)
                    self.assertEqual(one_proxy(self, result.config, "/a")["preserve_host_header"], expected)
            with self.subTest(weighted=weighted, value="no"):
                result, report, _ = convert("no", weighted)
                proxy = one_proxy(self, result.config, "/a")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("loadBalancer.passHostHeader is not a boolean",
                              " ".join(c.message for c in report.caveats if c.code == "route-refused"))


class TraefikBufferingRequestStreamingTest(unittest.TestCase):
    # #33: buffering.maxRequestBodyBytes is a body-size ceiling Ferrum enforces as a streaming limit, so it migrates
    # to request_size_limiting at the same size with a warning; buffering controls Ferrum cannot represent refuse.
    @staticmethod
    def _convert(middlewares: dict, chain: list[str]):
        return asserted(yaml.safe_dump({"http": {
            "routers": {"r": {"rule": "Host(`a.example.test`) && PathPrefix(`/up/`)", "service": "main",
                              "middlewares": chain}},
            "middlewares": middlewares,
            "services": {"main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}}},
        }}))

    def test_max_request_body_bytes_migrates_with_streaming_warning(self):
        result, report, _ = self._convert({"b": {"buffering": {"maxRequestBodyBytes": 2048}}}, ["b"])
        proxy = one_proxy(self, result.config, "/up", "a.example.test")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, proxy, "request_size_limiting")["config"], {"max_bytes": 2048})
        msgs = [c.message for c in report.caveats if c.code == "traefik-buffering-request-streaming"]
        self.assertEqual(len(msgs), 1)
        self.assertIn("traefik-buffering-request-streaming", codes(report, "warning"))
        self.assertNotIn("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", msgs[0])
        self.assertFalse(report.has_errors)

    def test_limit_above_ferrum_global_default_says_so(self):
        _result, report, _ = self._convert({"b": {"buffering": {"maxRequestBodyBytes": 20 * 1024 * 1024}}}, ["b"])
        msgs = [c.message for c in report.caveats if c.code == "traefik-buffering-request-streaming"]
        self.assertEqual(len(msgs), 1)
        self.assertIn("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", msgs[0])

    def test_chained_buffering_keeps_the_strictest_limit(self):
        result, _report, _ = self._convert({"b1": {"buffering": {"maxRequestBodyBytes": 4096}},
                                            "b2": {"buffering": {"maxRequestBodyBytes": 1024}}}, ["b1", "b2"])
        proxy = one_proxy(self, result.config, "/up", "a.example.test")
        limits = [p for p in plugins_of(result.config, proxy) if p["plugin_name"] == "request_size_limiting"]
        self.assertEqual([p["config"] for p in limits], [{"max_bytes": 1024}])

    def test_disabled_request_buffer_emits_no_limit(self):
        result, report, _ = self._convert({"b": {"buffering": {"maxRequestBodyBytes": 2048,
                                                               "disableRequestBuffer": True}}}, ["b"])
        proxy = one_proxy(self, result.config, "/up", "a.example.test")
        self.assertNotIn("request_size_limiting", [p["plugin_name"] for p in plugins_of(result.config, proxy)])
        self.assertNotIn("traefik-buffering-request-streaming", codes(report))

    def test_unrepresentable_buffering_controls_still_refuse(self):
        for name, cfg in (
            ("over-u64", {"maxRequestBodyBytes": 1 << 64}),
            ("retry-with-disable", {"maxRequestBodyBytes": 2048, "retryExpression": "IsNetworkError()",
                                    "disableResponseBuffer": True}),
            ("non-bool-disable", {"maxRequestBodyBytes": 2048, "disableResponseBuffer": "yes"}),
            ("unreadable-request-limit", {"maxRequestBodyBytes": "+2048"}),
            ("unreadable-response-limit", {"maxRequestBodyBytes": 2048, "maxResponseBodyBytes": "+1024"}),
        ):
            with self.subTest(name):
                result, report, _ = self._convert({"b": {"buffering": cfg}}, ["b"])
                self.assertTrue(report.has_errors)
                self.assertEqual(one_proxy(self, result.config, "/up", "a.example.test")["labels"][
                    "ferrum-migration/status"], "refused")


class TraefikNegativePriorityTest(unittest.TestCase):
    # #43: Traefik replaces only an omitted or zero priority with the rule length. A negative priority ranks below
    # every other router, so it must not become the rule length and shadow the exact route.
    @staticmethod
    def _convert(catchall_priority, items_priority):
        catchall = {"rule": "PathPrefix(`/`)", "service": "blue"}
        items = {"rule": "Path(`/items`)", "service": "green"}
        if catchall_priority is not None:
            catchall["priority"] = catchall_priority
        if items_priority is not None:
            items["priority"] = items_priority
        doc = {"http": {
            "routers": {"catchall": catchall, "items": items},
            "services": {
                "blue": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:64003"}]}},
                "green": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:64004"}]}},
            },
        }}
        return asserted(json.dumps(doc), fmt="json")

    def _items_backend_port(self, result):
        proxy = one_proxy(self, result.config, "=/items")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return proxy["backend_port"]

    def test_negative_priority_catch_all_does_not_shadow_the_exact_route(self):
        result, report, _ = self._convert(-1, 1)
        self.assertEqual(self._items_backend_port(result), 64004)
        self.assertNotIn("route-shadowed", codes(report))
        self.assertEqual(one_proxy(self, result.config, "/")["backend_port"], 64003)

    def test_zero_and_omitted_priority_use_the_rule_length(self):
        # Zero or omitted: the catch-all ranks by its rule length (15 for PathPrefix(`/`)), above items' explicit 1,
        # so Traefik sends /items to blue and the exact route is shadowed.
        for catchall_priority in (0, None):
            with self.subTest(catchall=catchall_priority):
                result, report, _ = self._convert(catchall_priority, 1)
                self.assertEqual(proxies(result.config, "=/items"), [])
                self.assertIn("route-shadowed", codes(report, "warning"))

    def test_higher_explicit_priority_still_shadows(self):
        result, report, _ = self._convert(2, 1)
        self.assertEqual(proxies(result.config, "=/items"), [])
        self.assertIn("route-shadowed", codes(report, "warning"))


class TraefikForwardedHeadersTest(unittest.TestCase):
    """Traefik removes forwarding headers of untrusted clients before its middlewares run; Ferrum passes most on."""

    def rules(self, rule, middlewares=None):
        doc = {"http": {
            "routers": {"r": {"rule": rule, "service": "s", "middlewares": list(middlewares or {})}},
            "middlewares": middlewares or {"unused": {"addPrefix": {"prefix": "/unused"}}},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:8080"}]}}}}}
        result, report, _ = asserted(json.dumps(doc), fmt="json")
        assert_structurally_valid(self, result.config)
        [proxy] = [p for p in result.config["proxies"] if p.get("backend_host") == "s.internal"
                   and p["labels"]["ferrum-migration/status"] == "migrated"]
        found = [r for p in plugins_of(result.config, proxy) if p["plugin_name"] == "request_transformer"
                 for r in p["config"]["rules"]]
        return [(r["operation"], r["key"], r.get("value")) for r in found], report

    REMOVED = [("remove", f"x-forwarded-{name}", None)
               for name in ("port", "server", "uri", "method", "tls-client-cert", "tls-client-cert-info")]

    def test_values_of_the_client_are_removed(self):
        rules, report = self.rules("PathPrefix(`/api/`)")
        self.assertEqual(rules, [*self.REMOVED, ("remove", "x-forwarded-prefix", None)])
        self.assertIn("traefik-forwarded-headers", codes(report, "warning"))

    def test_stripped_prefix_is_sent(self):
        rules, _report = self.rules("PathPrefix(`/api/`)", {"strip": {"stripPrefix": {"prefixes": ["/api"]}}})
        self.assertEqual(rules, [*self.REMOVED, ("update", "x-forwarded-prefix", "/api")])

    def test_values_of_a_headers_middleware_are_kept(self):
        rules, _report = self.rules("PathPrefix(`/api/`)", {"port": {"headers": {"customRequestHeaders": {
            "X-Forwarded-Port": "8443", "X-Forwarded-Prefix": "/public"}}}})
        self.assertEqual(rules, [*self.REMOVED, ("remove", "x-forwarded-prefix", None),
                                 ("update", "x-forwarded-port", "8443"), ("update", "x-forwarded-prefix", "/public")])

    def test_many_headers_middlewares_run_in_the_order_of_the_router(self):
        names = [f"step{number}" for number in range(1, 13)]
        doc = {"http": {
            "routers": {"r": {"rule": "PathPrefix(`/api/`)", "service": "s", "middlewares": names}},
            "middlewares": {name: {"headers": {"customRequestHeaders": {"X-Step": name},
                                               "customResponseHeaders": {"X-Step": name}}} for name in names},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:8080"}]}}}}}
        result, _report, _ = asserted(json.dumps(doc), fmt="json")
        assert_structurally_valid(self, result.config)
        [proxy] = [p for p in result.config["proxies"] if p.get("backend_host") == "s.internal"]
        for kind in ("request_transformer", "response_transformer"):
            with self.subTest(plugin=kind):
                # Ferrum runs the instances in the byte order of their ids.
                instances = sorted((p for p in plugins_of(result.config, proxy) if p["plugin_name"] == kind),
                                   key=lambda p: p["id"].encode())
                self.assertEqual([r["value"] for p in instances for r in p["config"]["rules"] if r["key"] == "x-step"],
                                 names)


class TraefikUnrepresentableMiddlewareTest(unittest.TestCase):
    """A middleware Ferrum cannot reproduce refuses its router; it is never skipped while the route stays live."""

    def _refusal(self, middlewares, chain, path="/guarded"):
        result, report, _ = asserted(yaml.safe_dump({"http": {
            "routers": {"guarded": {"rule": f"PathPrefix(`{path}`)", "service": "s", "middlewares": chain},
                        "open": {"rule": "PathPrefix(`/open`)", "service": "s"}},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:8080"}]}}},
            "middlewares": middlewares}}))
        self.assertEqual(live_routes(result.config), [("/open", [])])
        guarded = one_proxy(self, result.config, path)
        self.assertEqual(plugin(self, result.config, guarded, "request_termination")["config"]["status_code"], 503)
        refusals = [c.message for c in report.caveats if c.code == "route-refused" and c.severity == "error"]
        self.assertEqual(len(refusals), 1)
        return refusals[0]

    def test_middleware_that_cannot_be_resolved_refuses_the_router(self):
        for middlewares, chain, reason in (
                ({}, ["auth@kubernetescrd"], "middleware from provider kubernetescrd is not in the input"),
                ({"outer": {"chain": {"middlewares": ["auth@docker"]}}}, ["outer"],
                 "middleware from provider docker is not in the input"),
                ({"outer": {"chain": {"middlewares": ["missing"]}}}, ["outer"], "middleware missing is undefined"),
                ({"a": {"chain": {"middlewares": ["b"]}}, "b": {"chain": {"middlewares": ["a"]}}}, ["a"],
                 "middleware chain cycle"),
                ({}, 5, "middlewares list has unexpected types")):
            with self.subTest(middlewares=middlewares, chain=chain):
                self.assertIn(reason, self._refusal(middlewares, chain))

    def test_access_settings_ferrum_cannot_enforce_refuse_the_router(self):
        users = ["alice:$2y$05$test-only-not-a-hash"]
        for middleware, reason in (
                ({"basicAuth": {"users": users, "headerField": "X-User"}}, "basicAuth headerField"),
                ({"digestAuth": {"users": users}}, "digestAuth has no safe Ferrum equivalent"),
                ({"ipAllowList": {"sourceRange": []}}, "sourceRange is empty or invalid"),
                ({"ipAllowList": {"sourceRange": ["10.0.0.0/8", "10.0.0.0/33"]}}, "sourceRange is empty or invalid"),
                ({"rateLimit": {"average": 10, "sourceCriterion": {"requestHeaderName": "X-Tenant"}}},
                 "sourceCriterion"),
                ({"rateLimit": {"average": 10, "sourceCriterion": {"requestHost": True}}}, "sourceCriterion"),
                ({"rateLimit": {"average": 10, "sourceCriterion": {"ipStrategy": {"depth": 1}}}}, "sourceCriterion"),
                ({"rateLimit": {"average": 10, "period": "500ms"}}, "not a whole number of seconds"),
                ({"rateLimit": {"average": 10, "period": "48h"}}, "longer than a day"),
                ({"inFlightReq": {"amount": 10}}, "inFlightReq has no safe Ferrum equivalent"),
                ({"headers": {"sslRedirect": True}}, "headers.sslRedirect")):
            with self.subTest(middleware=middleware):
                refusal = self._refusal({"m": middleware}, ["m"])
                self.assertIn(reason, refusal)
                self.assertNotIn("test-only-not-a-hash", refusal)

    def test_path_rewrites_ferrum_cannot_reproduce_refuse_the_router(self):
        # Ferrum strips whole segments once: /abc minus /a would otherwise reach the backend as a different path.
        for middlewares, path, reason in (
                ({"m": {"stripPrefix": {"prefixes": ["/a"]}}}, "/abc", "splits a path segment"),
                ({"m": {"stripPrefix": {"prefixes": ["/a"]}}, "n": {"stripPrefix": {"prefixes": ["/b"]}}}, "/a/b",
                 "several stripPrefix"),
                ({"m": {"stripPrefixRegex": {"regex": ["/a"]}}}, "/a", "stripPrefixRegex"),
                ({"m": {"replacePath": {"path": "/x"}}}, "/a", "replacePath")):
            with self.subTest(middlewares=middlewares, path=path):
                self.assertIn(reason, self._refusal(middlewares, list(middlewares), path))

    def test_requests_of_a_refused_rule_do_not_reach_the_catch_all(self):
        # Traefik's PathPrefix also matches /admin.php, which no /admin placeholder answers in Ferrum: the catch-all
        # needs a guard for it. A template rule has no path of its own to refuse, so it takes the catch-all with it.
        guarded = {"/admin/users/1": "refused", "/admin.php": "guard", "/shop": "migrated"}
        for router, answers in (
                ({"rule": "PathPrefix(`/admin`) && PathPrefix(`/admin/users`)"}, guarded),
                ({"rule": "PathPrefix(`/admin`) && ClientIP(`192.0.2.0/24`)"}, guarded),
                ({"rule": "Path(`/admin/{id}`)", "ruleSyntax": "v2"}, {"/admin/7": "refused"})):
            with self.subTest(router=router):
                result, _report, _ = asserted(yaml.safe_dump({"http": {
                    "routers": {"admin": {**router, "service": "s"},
                                "all": {"rule": "PathPrefix(`/`)", "service": "s"}},
                    "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:8080"}]}}}}}))
                self.assertEqual({path: answer(result.config, "any.example.test", path) for path in answers}, answers)


if __name__ == "__main__":
    unittest.main()
