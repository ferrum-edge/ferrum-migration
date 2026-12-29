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


def messages(report, code):
    return " | ".join(item.message for item in report.caveats if item.code == code)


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

    def test_unknown_fields_refuse_the_route(self):
        for policies in (({"future_field": {"x": 1}},), (self.HEADER, {"future_field": {"x": 1}}),
                         ({"header": {"header_name": "X-U", "future_field": 1}},),
                         ({"cookie": {"name": "s", "ttl": "0s", "future_field": 1}},)):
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
        for config in ({"future_field": {"x": 1}}, {"zone_aware_lb_config": {"future_field": True}}):
            with self.subTest(config=config):
                result, report = self.convert({"common_lb_config": config})
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("future_field", messages(report, "route-refused"))


class EnvoyCertificatesTest(unittest.TestCase):
    def _convert(self, names):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc["static_resources"]["listeners"][0]["filter_chains"][0]["transport_socket"] = {
            "name": "envoy.transport_sockets.tls", "typed_config": {
                "@type": TYPE + "envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                "common_tls_context": {"tls_certificates": [
                    {"certificate_chain": {"filename": f"/etc/synthetic/{name}.crt"},
                     "private_key": {"filename": f"/etc/synthetic/{name}.key"}} for name in names]}}}
        result, report, plan = migrate("envoy", yaml.safe_dump(doc), tls_only=True)
        return rendered_profile(plan, result)[0], report, plan

    def test_several_certificates_leave_the_choice_to_the_operator(self):
        profile, report, plan = self._convert(("a", "b"))
        self.assertEqual(plan.settings.frontend_cert_pairs, [
            (f"/etc/synthetic/{name}.crt", f"/etc/synthetic/{name}.key") for name in ("a", "b")])
        self.assertIn("2 certificates", messages(report, "envoy-certificates"))
        self.assertIn("The source used 2 certificates", profile)
        self.assertNotIn("/etc/synthetic/a.crt", profile)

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
        result, report = self.checked({"tcp_health_check": {"send": {"text": "50494E47"},
                                                            "receive": [{"text": "504F4E47"}]}})
        self.assertEqual(self.active(result)["probe_type"], "tcp")
        self.assertIn("tcp_health_check field(s) receive, send", messages(report, "envoy-health"))

    def test_grpc_check(self):
        result, _report = self.checked({"grpc_health_check": {}})
        self.assertEqual(self.active(result), {**self.COMMON, "probe_type": "grpc"})
        result, report = self.checked({"grpc_health_check": {"service_name": "s", "authority": "a.example.com"}},
                                      {"transport_socket": TLS})
        self.assertEqual(self.active(result), {**self.COMMON, "probe_type": "grpc", "grpc_service_name": "s",
                                               "use_tls": True})
        self.assertIn("grpc_health_check field(s) authority", messages(report, "envoy-health"))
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
                self.assertIn("expected_statuses is invalid", messages(report, "envoy-health"))

    def test_fields_without_an_equivalent_are_named(self):
        http = {"path": "/healthz", "host": "secret-value", "method": "HEAD", "codec_client_type": "HTTP2",
                "future_field": "secret-value"}
        result, report = self.checked({"http_health_check": http, "unhealthy_interval": "1s", "alt_port": 8081},
                                      endpoint={"health_check_config": {"port_value": 8081, "hostname": "secret-value"}})
        self.assertEqual(self.active(result)["http_path"], "/healthz")
        text = messages(report, "envoy-health")
        for named in ("health_checks field(s) alt_port, unhealthy_interval;",
                      "http_health_check field(s) codec_client_type, future_field, host, method;",
                      "endpoint health_check_config field(s) hostname, port_value."):
            self.assertIn(named, text)
        self.assertNotIn("secret-value", text)

    def test_defaults_are_not_named(self):
        assignment = minimal_bootstrap({"prefix": "/"})["static_resources"]["clusters"][0]["load_assignment"]
        endpoint = assignment["endpoints"][0]["lb_endpoints"][0]["endpoint"]
        port = endpoint["address"]["socket_address"]["port_value"]
        _result, report = self.checked(
            {"http_health_check": {"path": "/healthz", "method": "GET", "codec_client_type": "HTTP1"},
             "reuse_connection": True, "interval_jitter": "1s", "always_log_health_check_failures": True},
            endpoint={"health_check_config": {"port_value": port, "disable_active_health_check": False}})
        self.assertEqual(messages(report, "envoy-health"), "Active health checks mapped approximately.")

    def test_check_without_an_equivalent_is_reported(self):
        for check in ({"custom_health_check": {"name": "envoy.health_checkers.redis"}}, {}, {"http_health_check": {}}):
            with self.subTest(check=check):
                result, report = self.checked(check)
                self.assertNotIn("health_checks", self.upstream(result))
                self.assertIn("is not an HTTP, TCP or gRPC check", messages(report, "envoy-health"))

    def test_checks_lost_in_a_split_are_reported(self):
        result, report = self.checked({"tcp_health_check": {}}, clusters=("c", "d"))
        self.assertNotIn("health_checks", self.upstream(result))
        self.assertIn("are not migrated for this route", messages(report, "envoy-health"))
        _result, report = self.convert(clusters=("c", "d"))
        self.assertNotIn("envoy-health", codes(report))


if __name__ == "__main__":
    unittest.main()
