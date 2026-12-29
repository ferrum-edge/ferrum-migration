"""Envoy hash policies, load balancer settings, health checks and listener certificates."""

import copy
import unittest

import yaml

from helpers import (assert_structurally_valid, codes, live_routes, migrate, one_proxy, rendered_profile,
                     upstream_of)
from test_envoy import minimal_bootstrap

TYPE = "type.googleapis.com/"
TLS = {"name": "envoy.transport_sockets.tls", "typed_config": {
    "@type": TYPE + "envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext", "sni": "c.internal",
    "common_tls_context": {"validation_context": {"trusted_ca": {"filename": "/etc/ca.pem"}}}}}


def messages(report, code, *severities):
    return " | ".join(item.message for item in report.caveats
                      if item.code == code and item.severity in (severities or ("info", "warning", "error")))


class EnvoyLoadBalancingCase(unittest.TestCase):
    def convert(self, cluster=None, action=None, endpoint=None, clusters=("c",)):
        """The minimal bootstrap with these fields added to every cluster, its endpoint and the route action."""
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        resources = doc["static_resources"]
        base = resources["clusters"][0]
        base.update(copy.deepcopy(cluster or {}))
        base["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"].update(copy.deepcopy(endpoint or {}))
        resources["clusters"] = [{**copy.deepcopy(base), "name": name} for name in clusters]
        hcm = resources["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        route = hcm["route_config"]["virtual_hosts"][0]["routes"][0]["route"]
        if len(clusters) > 1:
            route.clear()
            route["weighted_clusters"] = {"clusters": [{"name": name, "weight": 50} for name in clusters]}
        route.update(copy.deepcopy(action or {}))
        result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        return result, report

    def upstream(self, result):
        return upstream_of(result.config, one_proxy(self, result.config, "/api"))


class EnvoyHashPolicyTest(EnvoyLoadBalancingCase):
    HEADER = {"header": {"header_name": "X-U"}}
    COOKIE = {"cookie": {"name": "s", "ttl": "0s", "path": "/"}}

    def hashed(self, *policies, **options):
        cluster = {"lb_policy": options.pop("lb_policy", "RING_HASH")}
        return self.convert(cluster, {"hash_policy": list(policies)}, **options)

    def test_further_policies_are_reported(self):
        for policies, hash_on, used in (
            (({**self.HEADER, "terminal": True}, self.COOKIE), "header:x-u", 1),
            (({"query_parameter": {"name": "u"}}, self.HEADER), "header:x-u", 2),
            (({"filter_state": {"key": "k"}}, {"connection_properties": {"source_ip": True}}), "ip", 2),
            (({"cookie": {"name": "app"}}, self.HEADER), "header:x-u", 2),
        ):
            with self.subTest(policies=policies):
                result, report = self.hashed(*policies)
                upstream = self.upstream(result)
                self.assertEqual((upstream["algorithm"], upstream["hash_on"]), ("consistent_hashing", hash_on))
                self.assertIn("The route has 2 hash_policy entries", messages(report, "envoy-hash"))
                self.assertIn(f"only entry {used} is used", messages(report, "envoy-hash"))

    def test_one_policy_is_not_reported(self):
        for policy in (self.HEADER, {**self.HEADER, "terminal": True}, self.COOKIE):
            with self.subTest(policy=policy):
                _result, report = self.hashed(policy)
                self.assertNotIn("envoy-hash", codes(report))
                self.assertNotIn("envoy-fields-omitted", codes(report))

    def test_policies_without_an_equivalent_fall_back_to_round_robin(self):
        result, report = self.hashed({"query_parameter": {"name": "u"}}, {"filter_state": {"key": "k"}})
        self.assertEqual(self.upstream(result)["algorithm"], "round_robin")
        self.assertIn("without a route hash policy that Ferrum can use", messages(report, "envoy-hash"))
        self.assertNotIn("is used.", messages(report, "envoy-hash"))

    def test_policies_that_no_cluster_uses_are_not_reported(self):
        result, report = self.hashed(self.HEADER, self.COOKIE, lb_policy="ROUND_ROBIN")
        self.assertEqual(self.upstream(result)["algorithm"], "round_robin")
        self.assertNotIn("envoy-hash", codes(report))

    def test_stickiness_lost_in_a_split_is_reported(self):
        for lb_policy, reported in (("MAGLEV", True), ("ROUND_ROBIN", False)):
            with self.subTest(lb_policy=lb_policy):
                result, report = self.hashed(self.HEADER, self.COOKIE, lb_policy=lb_policy, clusters=("c", "d"))
                self.assertEqual(self.upstream(result)["algorithm"], "weighted_round_robin")
                self.assertEqual("stickiness is lost" in messages(report, "envoy-hash"), reported)
                self.assertNotIn("Ferrum hashes on one key", messages(report, "envoy-hash"))

    def test_rewritten_hash_header_is_reported(self):
        rewrite = {"pattern": {"regex": "^(.*)-.*$"}, "substitution": "secret-value"}
        _result, report = self.hashed({"header": {"header_name": "X-U", "regex_rewrite": rewrite}})
        self.assertIn("hash_policy header field(s) regex_rewrite", messages(report, "envoy-fields-omitted"))
        self.assertNotIn("secret-value", messages(report, "envoy-fields-omitted"))

    def test_cookie_attributes_are_kept(self):
        for attributes, kept in (
            ([{"name": "Secure"}, {"name": "SameSite", "value": "Strict"}], {"secure": True, "same_site": "Strict"}),
            ([{"name": "secure", "value": ""}, {"name": "samesite", "value": "lax"}, {"name": "HttpOnly"}],
             {"secure": True, "same_site": "Lax"}),
            ([{"name": "Domain", "value": "example.com"}], {"domain": "example.com"}),
            ([], {}),
        ):
            with self.subTest(attributes=attributes):
                # The first entry has no equivalent, so the cookie is the key.
                result, report = self.hashed({"query_parameter": {"name": "u"}},
                                             {"cookie": {**self.COOKIE["cookie"], "attributes": attributes}})
                self.assertEqual(self.upstream(result)["hash_on_cookie_config"],
                                 {"path": "/", "http_only": True, "session_cookie": True, **kept})
                self.assertEqual(messages(report, "envoy-hash", "error"), "")

    def test_cookie_attributes_that_ferrum_cannot_set_are_errors(self):
        for attribute in ({"name": "Partitioned"}, {"name": "SameSite", "value": "secret-value"}, {"name": "SameSite"},
                          {"name": "Domain", "value": "secret value"}):
            cookie = {"cookie": {**self.COOKIE["cookie"], "attributes": [attribute, {"name": "Secure"}]}}
            with self.subTest(attribute=attribute):
                result, report = self.hashed(cookie)
                self.assertIs(self.upstream(result)["hash_on_cookie_config"]["secure"], True)
                self.assertIn(f"attribute(s) {attribute['name']} are not migrated", messages(report, "envoy-hash", "error"))
                self.assertNotIn("secret", messages(report, "envoy-hash"))
                _result, report = self.hashed(cookie, lb_policy="ROUND_ROBIN")  # no cookie is issued
                self.assertNotIn("envoy-hash", codes(report))

    def test_cookie_of_the_application_is_not_issued(self):
        reads = {"cookie": {"name": "s"}}
        for policies in (({**reads, "terminal": True}, self.COOKIE), (self.COOKIE, reads)):
            with self.subTest(policies=policies):
                result, report = self.hashed(*policies)
                self.assertEqual(self.upstream(result)["algorithm"], "round_robin")
                self.assertIn("Another hash_policy entry reads the same cookie without a ttl",
                              messages(report, "envoy-hash", "warning"))
        for policy, hash_on in ((self.HEADER, "header:x-u"), ({"cookie": {**self.COOKIE["cookie"], "name": "t"}},
                                                              "cookie:t")):
            with self.subTest(hash_on=hash_on):
                result, _report = self.hashed(reads, self.COOKIE, policy)
                self.assertEqual(self.upstream(result)["hash_on"], hash_on)

    def share_cookie(self, first, second, split=(), split_first=False, match=None):
        """Two routes that hash one cookie into the cluster; ``split`` names the clusters of the second route.

        ``split_first`` puts that route first, and ``match`` adds fields to its match. Returns the configuration and
        the report.
        """
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        clusters = doc["static_resources"]["clusters"]
        clusters[0]["lb_policy"] = "RING_HASH"
        clusters += [{**copy.deepcopy(clusters[0]), "name": name} for name in split if name != "c"]
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        target = {"weighted_clusters": {"clusters": [{"name": name, "weight": 50} for name in split]}} if split \
            else {"cluster": "c"}
        routes = [
            {"match": {"path_separated_prefix": path, **extra},
             "route": {**action, "hash_policy": [{"cookie": {**self.COOKIE["cookie"], **cookie}}]}}
            for path, extra, action, cookie in (("/api", {}, {"cluster": "c"}, first),
                                                ("/b", match or {}, target, second))]
        hcm["route_config"]["virtual_hosts"][0]["routes"] = routes[::-1] if split_first else routes
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        return result.config, report

    def test_shared_cookie_with_weaker_settings_is_an_error(self):
        def attribute(name, value=None):
            return {"attributes": [{"name": name, **({"value": value} if value else {})}]}
        secure, strict, lax, none = (attribute("Secure"), attribute("SameSite", "Strict"), attribute("SameSite", "Lax"),
                                     attribute("SameSite", "None"))
        domain, subdomain, other = (attribute("Domain", value) for value in (
            "example.com", "shop.Example.com", "notexample.com"))
        for first, second, severity in (
            ({}, secure, "error"), (secure, {}, "warning"), (secure, strict, "error"),
            (lax, strict, "error"), (strict, lax, "warning"), ({}, lax, "error"), (none, {}, "error"),
            ({}, none, "warning"),
            (domain, {}, "error"), ({}, domain, "warning"),
            (domain, subdomain, "error"), (subdomain, domain, "warning"),
            (domain, other, "error"), (other, domain, "error"),
            ({"path": "/"}, {"path": "/a"}, "error"), ({"path": "/a"}, {"path": "/"}, "warning"),
            ({"path": "/a"}, {"path": "/a/b"}, "error"), ({"path": "/a/b"}, {"path": "/a"}, "warning"),
            ({"path": "/ab"}, {"path": "/a"}, "error"), ({"path": "/a"}, {"path": "/a/"}, "error"),
            ({"path": "/a/"}, {"path": "/a"}, "warning"), ({"ttl": "9s"}, {"ttl": "5s"}, "warning"),
            (secure, secure, None),
        ):
            with self.subTest(first=first, second=second):
                self.assertEqual({item.severity for item in self.share_cookie(first, second)[1].caveats
                                  if item.code == "envoy-hash-cookie-conflict"}, {severity} - {None})

    def test_cookie_that_a_split_does_not_issue_is_no_conflict(self):
        secure = {"attributes": [{"name": "Secure"}]}
        self.assertNotIn("envoy-hash-cookie-conflict", codes(self.share_cookie({}, secure, split=("c", "d"))[1]))
        self.assertIn("envoy-hash-cookie-conflict", codes(self.share_cookie({}, secure, split=("c",))[1], "error"))

    def test_cookie_settings_come_from_a_route_that_uses_them(self):
        for options in ({"split": ("c", "d")}, {"split": ("c", "d"), "split_first": True},
                        # The other route is refused.
                        {"match": {"cookies": [{"name": "x"}]}},
                        {"match": {"cookies": [{"name": "x"}]}, "split_first": True}):
            with self.subTest(options=options):
                config, report = self.share_cookie({"path": "/api"}, {"path": "/other"}, **options)
                upstream = upstream_of(config, one_proxy(self, config, "/api"))
                self.assertEqual(upstream["hash_on_cookie_config"]["path"], "/api")
                self.assertNotIn("envoy-hash-cookie-conflict", codes(report))

    def test_unknown_fields_refuse_the_route(self):
        for policies in (({"future_field": {"x": 1}},), (self.HEADER, {"future_field": {"x": 1}}),
                         ({"connection_properties": {"source_ip": True, "future_field": 1}},),
                         ({"header": {"header_name": "X-U", "future_field": 1}},),
                         ({"cookie": {"name": "s", "ttl": "0s", "future_field": 1}},),
                         ({"query_parameter": {"name": "u", "future_field": True}}, self.HEADER),
                         ({"filter_state": {"key": "u", "future_field": True}}, self.HEADER),
                         ({"cookie": {"name": "s", "ttl": "0s", "attributes": [
                             {"name": "Secure", "future_field": 1}]}},)):
            with self.subTest(policies=policies):
                result, report = self.hashed(*policies)
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("future_field", " ".join(item.message for item in report.caveats))


class EnvoyCommonLbConfigTest(EnvoyLoadBalancingCase):
    def test_settings_without_an_equivalent_are_reported(self):
        for config, named in (
            ({"zone_aware_lb_config": {"routing_enabled": {"value": 100}, "min_cluster_size": 3}},
             "common_lb_config zone_aware_lb_config field(s) min_cluster_size, routing_enabled"),
            ({"consistent_hashing_lb_config": {"hash_balance_factor": 120}},
             "common_lb_config field(s) consistent_hashing_lb_config"),
        ):
            with self.subTest(config=config):
                result, report = self.convert({"common_lb_config": config})
                self.assertEqual(len(live_routes(result.config)), 1)
                self.assertIn(named, messages(report, "envoy-fields-omitted"))

    def test_harmless_and_unset_settings_are_not_reported(self):
        for config in ({"zone_aware_lb_config": {"fail_traffic_on_panic": False}}, {"zone_aware_lb_config": {}},
                       {"healthy_panic_threshold": {"value": 50}, "update_merge_window": "1s",
                        "close_connections_on_host_set_change": True, "locality_weighted_lb_config": {}}):
            with self.subTest(config=config):
                result, report = self.convert({"common_lb_config": config})
                self.assertEqual(len(live_routes(result.config)), 1)
                self.assertNotIn("envoy-fields-omitted", codes(report))

    def test_unknown_fields_refuse_the_cluster(self):
        for config in ({"future_field": {"x": 1}}, {"zone_aware_lb_config": {"future_field": True}},
                       {"locality_weighted_lb_config": {"future_field": True}},
                       {"healthy_panic_threshold": {"value": 0, "future_field": True}}):
            with self.subTest(config=config):
                result, report = self.convert({"common_lb_config": config})
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("future_field", messages(report, "route-refused"))

    def test_panic_threshold_that_cannot_be_read_refuses_the_cluster(self):
        for value, read in (("half", False), (150, False), ("20", True), ("12.5", True)):
            with self.subTest(value=value):
                result, report = self.convert({"common_lb_config": {"healthy_panic_threshold": {"value": value}}})
                self.assertEqual(len(live_routes(result.config)), int(read))
                self.assertEqual("invalid healthy_panic_threshold" in messages(report, "route-refused"), not read)

    def test_nested_messages_are_checked(self):
        for breakers in ({"future_field": 1}, {"thresholds": [{"max_requests": 5, "future_field": 1}]},
                         {"per_host_thresholds": [{"max_connections": 5, "future_field": 1}]}):
            with self.subTest(breakers=breakers):
                result, report = self.convert({"circuit_breakers": breakers})
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("future_field", messages(report, "route-refused"))
        for policy, locality, named in (({"future_field": 1}, None, "load_assignment policy field(s) future_field"),
                                        (None, {"zone": "a", "future_field": 1}, "locality field(s) future_field"),
                                        ({"drop_overloads": [{"category": "secret-value"}]}, {"zone": "a"}, None)):
            with self.subTest(policy=policy, locality=locality):
                assignment = minimal_bootstrap({"prefix": "/"})["static_resources"]["clusters"][0]["load_assignment"]
                assignment["endpoints"][0]["locality"] = locality
                result, report = self.convert({"load_assignment": {**assignment, "policy": policy}})
                self.assertEqual(live_routes(result.config) == [], named is not None)
                self.assertIn(named or "", messages(report, "route-refused"))
                self.assertEqual("load_assignment policy field(s) drop_overloads"
                                 in messages(report, "envoy-fields-omitted"), named is None)


class EnvoyCertificatesTest(unittest.TestCase):
    def _convert(self, names, extra=()):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc["static_resources"]["listeners"][0]["filter_chains"][0]["transport_socket"] = {
            "name": "envoy.transport_sockets.tls", "typed_config": {
                "@type": TYPE + "envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                "common_tls_context": {"tls_certificates": [
                    {"certificate_chain": {"filename": f"/etc/synthetic/{name}.crt"},
                     "private_key": {"filename": f"/etc/synthetic/{name}.key"}} for name in names] + list(extra)}}}
        result, report, plan = migrate("envoy", yaml.safe_dump(doc), tls_only=True)
        return rendered_profile(plan, result)[0], report, plan

    def test_several_certificates_leave_the_choice_to_the_operator(self):
        profile, report, plan = self._convert(("a", "b"))
        self.assertEqual(plan.settings.frontend_cert_pairs, [
            (f"/etc/synthetic/{name}.crt", f"/etc/synthetic/{name}.key") for name in ("a", "b")])
        self.assertIn("2 certificates", messages(report, "envoy-certificates"))
        self.assertIn("The source used 2 certificates", profile)
        self.assertNotIn("/etc/synthetic/a.crt", profile)

    def test_a_certificate_next_to_an_inline_one_is_not_chosen(self):
        inline = {"certificate_chain": {"inline_string": "secret-value"}, "private_key": {"inline_string": "secret-value"}}
        profile, report, _plan = self._convert(("a",), extra=(inline,))
        self.assertIn("envoy-certificates", codes(report, "warning"))
        self.assertIn("envoy-inline-tls", codes(report, "error"))
        self.assertIn("The source used several certificates", profile)
        self.assertNotIn("/etc/synthetic/a.crt", profile)
        self.assertNotIn("secret-value", profile)

    def test_one_certificate_is_written_to_the_profile(self):
        profile, report, _plan = self._convert(("a",))
        self.assertNotIn("envoy-certificates", codes(report))
        self.assertIn("/etc/synthetic/a.crt", profile)


class EnvoyHealthCheckTest(EnvoyLoadBalancingCase):
    BASE = {"timeout": "2s", "interval": "5s", "healthy_threshold": 2, "unhealthy_threshold": 3}
    COMMON = {"timeout_ms": 2000, "interval_seconds": 5, "healthy_threshold": 2, "unhealthy_threshold": 3}

    def checked(self, check, cluster=None, **options):
        return self.convert({**(cluster or {}), "health_checks": [{**self.BASE, **check}]}, **options)

    def active(self, result):
        return self.upstream(result)["health_checks"]["active"]

    def test_tcp_check(self):
        result, report = self.checked({"tcp_health_check": {}})
        self.assertEqual(self.active(result), {**self.COMMON, "probe_type": "tcp"})
        self.assertEqual(messages(report, "envoy-health"), "Active health checks mapped approximately.")
        _result, report = self.checked({"tcp_health_check": {"send": {"text": "50494E47"}}})
        self.assertNotIn("envoy-health", codes(report, "error"))  # without receive, Envoy only connects, too
        for check, cluster, missing in (
            ({"send": {"text": "50494E47"}, "receive": [{"text": "504F4E47"}]}, {},
             "tcp_health_check field(s) receive"),
            ({}, {"transport_socket": TLS}, "the TLS handshake"),
        ):
            with self.subTest(missing=missing):
                result, report = self.checked({"tcp_health_check": check}, cluster)
                self.assertEqual(self.active(result)["probe_type"], "tcp")
                self.assertIn("Ferrum's TCP probe only opens a connection. Ferrum's health check cannot include "
                              + missing, messages(report, "envoy-health", "error"))

    def test_grpc_check(self):
        result, _report = self.checked({"grpc_health_check": {}})
        self.assertEqual(self.active(result), {**self.COMMON, "probe_type": "grpc"})
        result, report = self.checked({"grpc_health_check": {"service_name": "s", "authority": "a.example.com"}},
                                      {"transport_socket": TLS})
        self.assertEqual(self.active(result), {**self.COMMON, "probe_type": "grpc", "grpc_service_name": "s",
                                               "use_tls": True})
        self.assertIn("grpc_health_check field(s) authority. It asks the target address, so its result can differ.",
                      messages(report, "envoy-health", "warning"))
        self.assertNotIn("a.example.com", messages(report, "envoy-health"))

    def test_expected_statuses(self):
        for statuses, expected in ((None, [200]), ([], [200]), ([{"start": 204, "end": 205}], [204]),
                                   ([{"start": "200", "end": "202"}, {"start": 201, "end": 203}], [200, 201, 202]),
                                   ([{"start": 100, "end": 600}], list(range(100, 600)))):
            with self.subTest(statuses=statuses):
                result, _report = self.checked({"http_health_check": {"path": "/healthz",
                                                                      "expected_statuses": statuses}})
                self.assertEqual(self.active(result), {**self.COMMON, "http_path": "/healthz",
                                                       "healthy_status_codes": expected})
        for statuses in ([{"start": 204}], [{"start": 204, "end": 204}], [{"start": 99, "end": 200}],
                         [{"start": 500, "end": 601}], ["200"], {"start": 200, "end": 201}):
            with self.subTest(statuses=statuses):
                result, report = self.checked({"http_health_check": {"path": "/healthz",
                                                                     "expected_statuses": statuses}})
                self.assertNotIn("health_checks", self.upstream(result))
                self.assertIn("expected_statuses is invalid", messages(report, "envoy-health", "error"))

    def test_fields_without_an_equivalent_are_named(self):
        http = {"path": "/healthz", "host": "secret-value", "method": "HEAD", "codec_client_type": "HTTP2",
                "future_field": "secret-value"}
        result, report = self.checked({"http_health_check": http, "unhealthy_interval": "1s", "alt_port": 8081},
                                      endpoint={"health_check_config": {"port_value": 8081, "hostname": "secret-value"}})
        self.assertEqual(self.active(result)["http_path"], "/healthz")
        self.assertIn("no setting for health_checks field(s) unhealthy_interval; http_health_check field(s) "
                      "codec_client_type, host, method; endpoint health_check_config field(s) hostname. It asks the "
                      "target address with GET, so its result can differ.",
                      messages(report, "envoy-health", "warning"))
        # These can decide which endpoints count as healthy.
        self.assertIn("cannot include health_checks field(s) alt_port; http_health_check field(s) future_field; "
                      "endpoint "
                      "health_check_config field(s) port_value, so", messages(report, "envoy-health", "error"))
        self.assertNotIn("secret-value", messages(report, "envoy-health"))

    def test_probe_timing_is_named(self):
        _result, report = self.checked({"http_health_check": {"path": "/healthz"}, "interval_jitter": "1s",
                                        "reuse_connection": False})
        self.assertIn("health_checks field(s) interval_jitter, reuse_connection.", messages(report, "envoy-health"))
        self.assertNotIn("envoy-health", codes(report, "error"))

    def test_every_omitted_field_is_named(self):
        timing = ["healthy_edge_interval", "initial_jitter", "interval_jitter", "interval_jitter_percent",
                  "no_traffic_interval", "unhealthy_edge_interval", "unhealthy_interval"]
        unknown = [f"future_{number}" for number in range(9)]
        _result, report = self.checked({"tcp_health_check": {}, **dict.fromkeys(timing, "77s"),
                                        **dict.fromkeys(unknown, "secret-value")})
        self.assertIn(f"health_checks field(s) {', '.join(timing)}.", messages(report, "envoy-health", "warning"))
        self.assertIn(f"health_checks field(s) {', '.join(unknown)}, so", messages(report, "envoy-health", "error"))
        self.assertNotIn("secret-value", messages(report, "envoy-health"))
        self.assertNotIn("77", messages(report, "envoy-health"))

    def test_threshold_differences_are_reported(self):
        for check, counted in (({"http_health_check": {"path": "/healthz"}}, True), ({"grpc_health_check": {}}, True),
                               ({"tcp_health_check": {}}, False)):
            for threshold in (1, 3):
                with self.subTest(check=check, threshold=threshold):
                    result, report = self.checked({**check, "unhealthy_threshold": threshold})
                    self.assertEqual(self.active(result)["unhealthy_threshold"], threshold)
                    self.assertEqual("Ferrum counts every failed probe" in messages(report, "envoy-health", "warning"),
                                     counted and threshold > 1)
        for name, value, lowered in (("healthy_threshold", 10_001, True), ("unhealthy_threshold", 10_001, True),
                                     ("healthy_threshold", 10_000, False)):
            with self.subTest(name=name, value=value):
                result, report = self.checked({"tcp_health_check": {}, name: value})
                self.assertEqual(self.active(result)[name], 10_000)
                self.assertEqual(f"check's {name} was lowered to 10000" in messages(report, "envoy-health", "warning"),
                                 lowered)

    def test_unknown_field_of_expected_statuses_is_an_error(self):
        _result, report = self.checked({"http_health_check": {"path": "/healthz", "expected_statuses": [
            {"start": 200, "end": 201, "future_field": 1}]}})
        self.assertIn("expected_statuses entry field(s) future_field", messages(report, "envoy-health", "error"))

    def test_cluster_that_stops_serving_is_an_error(self):
        http = {"http_health_check": {"path": "/healthz"}}
        for config, expected in (({"healthy_panic_threshold": {"value": 0}}, "when no endpoint is healthy"),
                                 ({"healthy_panic_threshold": {}}, "when no endpoint is healthy"),
                                 ({"zone_aware_lb_config": {"fail_traffic_on_panic": True}},
                                  "when too few endpoints are healthy"),
                                 ({"healthy_panic_threshold": {"value": 20}}, None), ({}, None)):
            with self.subTest(config=config):
                _result, report = self.checked(http, {"common_lb_config": config})
                self.assertEqual("envoy-health" in codes(report, "error"), expected is not None)
                self.assertIn(expected or "", messages(report, "envoy-health", "error"))
        _result, report = self.convert({"common_lb_config": {"healthy_panic_threshold": {"value": 0}}})
        self.assertNotIn("envoy-health", codes(report))  # no check takes an endpoint out

    def test_several_checks_are_an_error(self):
        checks = [{**self.BASE, "http_health_check": {"path": path}} for path in ("/a", "/b")]
        result, report = self.convert({"health_checks": checks})
        self.assertEqual(self.active(result)["http_path"], "/a")
        self.assertIn("The cluster has 2 health checks.", messages(report, "envoy-health", "error"))

    def test_defaults_are_not_named(self):
        assignment = minimal_bootstrap({"prefix": "/"})["static_resources"]["clusters"][0]["load_assignment"]
        endpoint = assignment["endpoints"][0]["lb_endpoints"][0]["endpoint"]
        port = endpoint["address"]["socket_address"]["port_value"]
        _result, report = self.checked(
            {"http_health_check": {"path": "/healthz", "method": "GET", "codec_client_type": "HTTP1"},
             "reuse_connection": True, "always_log_health_check_failures": True, "unhealthy_threshold": 1},
            endpoint={"health_check_config": {"port_value": port, "disable_active_health_check": False}})
        self.assertEqual(messages(report, "envoy-health"), "Active health checks mapped approximately.")

    def test_check_without_an_equivalent_is_reported(self):
        for check in ({"custom_health_check": {"name": "envoy.health_checkers.redis"}}, {}, {"http_health_check": {}}):
            with self.subTest(check=check):
                result, report = self.checked(check)
                self.assertNotIn("health_checks", self.upstream(result))
                self.assertIn("is not an HTTP, TCP or gRPC check", messages(report, "envoy-health", "error"))

    def split(self, first, second):
        """Two weighted clusters with these health checks each."""
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        resources = doc["static_resources"]
        cluster = resources["clusters"][0]
        for name, checks in (("d", second), ("c", first)):
            resources["clusters"].append({**copy.deepcopy(cluster), "name": name,
                                          "health_checks": [{**self.BASE, **check} for check in checks]})
        del resources["clusters"][0]
        hcm = resources["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["route_config"]["virtual_hosts"][0]["routes"][0]["route"] = {"weighted_clusters": {"clusters": [
            {"name": "c", "weight": 50}, {"name": "d", "weight": 50}]}}
        result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
        return self.upstream(result), report

    def test_checks_lost_in_a_split_are_reported(self):
        tcp, custom = {"tcp_health_check": {}}, {"custom_health_check": {"name": "envoy.health_checkers.redis"}}
        for first, second in (([tcp], []), ([tcp], [{**tcp, "interval": "9s"}]), ([custom], [custom]), ([custom], [])):
            with self.subTest(first=first, second=second):
                upstream, report = self.split(first, second)
                self.assertNotIn("health_checks", upstream)
                self.assertIn("are not migrated for this route", messages(report, "envoy-health", "error"))
        self.assertNotIn("envoy-health", codes(self.split([], [])[1]))

    def test_split_keeps_a_check_that_its_clusters_share(self):
        upstream, report = self.split([{"tcp_health_check": {}}], [{"tcp_health_check": {}}])
        self.assertEqual(upstream["health_checks"]["active"]["probe_type"], "tcp")
        self.assertNotIn("envoy-health", codes(report, "error"))
        weaker = {"tcp_health_check": {"send": {"text": "50"}, "receive": [{"text": "4F"}]}}
        upstream, report = self.split([weaker], [{"tcp_health_check": {}}])
        self.assertIn("active", upstream["health_checks"])
        self.assertIn("receive", messages(report, "envoy-health", "error"))

    def test_split_names_the_lost_fields_of_every_cluster(self):
        http = {"path": "/healthz"}
        _upstream, report = self.split([{"http_health_check": {**http, "host": "a.example.com"}}],
                                       [{"http_health_check": {**http, "method": "HEAD"}}])
        for ref, name in (("envoy cluster 'c'", "host"), ("envoy cluster 'd'", "method")):
            self.assertIn(f"http_health_check field(s) {name}.", " ".join(
                item.message for item in report.caveats if (item.ref, item.severity) == (ref, "warning")))

    def test_criteria_lost_with_the_checks_of_a_split_are_named(self):
        http, tcp = {"http_health_check": {"path": "/healthz"}}, {"tcp_health_check": {}}
        weaker = {"tcp_health_check": {"send": {"text": "50"}, "receive": [{"text": "4F"}]}}
        for first, second, ref, named in ((weaker, http, "c", "tcp_health_check field(s) receive"),
                                          (http, weaker, "d", "tcp_health_check field(s) receive"),
                                          ({**http, "alt_port": 8081}, tcp, "c", "health_checks field(s) alt_port")):
            with self.subTest(first=first, second=second):
                upstream, report = self.split([first], [second])
                self.assertNotIn("health_checks", upstream)
                self.assertIn("weighted clusters' active health checks are not migrated",
                              messages(report, "envoy-health", "error"))
                named_for = {item.ref for item in report.caveats if item.severity == "error" and named in item.message}
                self.assertEqual(named_for, {f"envoy cluster '{ref}'"})

    def test_splits_of_routes_with_one_name_keep_their_reports(self):
        weaker = {"send": {"text": "50"}, "receive": [{"text": "4F"}]}
        for checks in ((weaker, {}), ({}, weaker)):
            with self.subTest(checks=checks):
                doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                resources = doc["static_resources"]
                cluster = resources["clusters"].pop()
                hcm = resources["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
                routes = hcm["route_config"]["virtual_hosts"][0]["routes"] = []
                for number, check in enumerate(checks):
                    names = [f"c{number}", f"d{number}"]
                    resources["clusters"] += [{**copy.deepcopy(cluster), "name": name,
                                               "health_checks": [{**self.BASE, "tcp_health_check": check}]}
                                              for name in names]
                    routes.append({"name": "r", "match": {"path_separated_prefix": f"/p{number}"}, "route": {
                        "weighted_clusters": {"clusters": [{"name": name, "weight": 50} for name in names]}}})
                _result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
                self.assertIn("receive", messages(report, "envoy-health", "error"))

    def test_check_of_a_cluster_without_weight_is_no_error(self):
        weights = {"weighted_clusters": {"clusters": [{"name": "c", "weight": 0}, {"name": "d", "weight": 100}]}}
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        resources = doc["static_resources"]
        first = resources["clusters"][0]
        resources["clusters"].append({**copy.deepcopy(first), "name": "d"})
        first["health_checks"] = [{**self.BASE, "custom_health_check": {"name": "envoy.health_checkers.redis"}}]
        hcm = resources["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["route_config"]["virtual_hosts"][0]["routes"][0]["route"] = weights
        _result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
        self.assertNotIn("envoy-health", codes(report, "error"))


if __name__ == "__main__":
    unittest.main()
