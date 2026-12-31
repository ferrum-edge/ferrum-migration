import copy
import json
import unittest

import yaml

from helpers import answer, assert_listener_contract, assert_structurally_valid, codes, live_routes, migrate, \
    one_proxy, plugin, plugins_of, proxies, read_fixture, upstream_of

from ferrum_migration.errors import InputError


class EnvoyFixtureTest(unittest.TestCase):
    def setUp(self):
        self.result, self.report, self.plan = migrate("envoy", read_fixture("envoy", "envoy.yaml"))
        self.config = self.result.config

    def test_structure(self):
        assert_structurally_valid(self, self.config)
        self.assertFalse(self.result.tls_only)
        self.assertEqual(self.plan.settings.main_http_port, 8080)

    def test_route_cluster_timeouts_and_retries(self):
        proxy = one_proxy(self, self.config, "/users", "api.example.com")
        self.assertTrue(proxy["preserve_host_header"])
        self.assertEqual(proxy["backend_read_timeout_ms"], 10000)
        self.assertEqual(proxy["backend_connect_timeout_ms"], 2000)
        self.assertEqual(proxy["retry"]["max_retries"], 2)
        self.assertTrue(proxy["retry"]["retry_on_connect_failure"])
        self.assertEqual(len(proxy["retry"]["retryable_status_codes"]), 100)
        upstream = upstream_of(self.config, proxy)
        self.assertEqual(upstream["targets"], [{"host": "users.internal", "port": 8080, "weight": 1}])

    def test_shadowed_route_not_emitted(self):
        self.assertEqual(proxies(self.config, "/users/v2"), [])
        self.assertIn("route-shadowed", codes(self.report, "warning"))

    def test_weighted_clusters_and_prefix_rewrite(self):
        proxy = one_proxy(self, self.config, "/orders", "api.example.com")
        self.assertTrue(proxy["strip_listen_path"])
        self.assertEqual(proxy["backend_path"], "/api/orders")
        upstream = upstream_of(self.config, proxy)
        self.assertEqual([(t["host"], t["weight"]) for t in upstream["targets"]], [("10.0.1.10", 4), ("10.0.1.20", 1)])

    def test_direct_response_and_header_match(self):
        health = one_proxy(self, self.config, "=/healthz", "api.example.com")
        self.assertEqual(plugin(self, self.config, health, "request_termination")["config"]["body"], "ok")
        beta = one_proxy(self, self.config, "/beta", "api.example.com")
        self.assertEqual(beta["labels"]["ferrum-migration/status"], "refused")
        catch_all = one_proxy(self, self.config, "/")
        self.assertEqual(catch_all["labels"]["ferrum-migration/status"], "migrated")

    def test_virtual_host_closure_prevents_fallthrough(self):
        closure = [p for p in proxies(self.config, host="api.example.com") if "listen_path" not in p]
        self.assertEqual(len(closure), 1)
        self.assertEqual(plugin(self, self.config, closure[0], "request_termination")["config"]["status_code"], 404)
        self.assertNotIn("prefix-divergence", codes(self.report))


class EnvoyRetryTimingTest(unittest.TestCase):
    # #45: retry_policy timing settings and capped retry counts were dropped without a word. Ferrum's RetryConfig
    # carries only a count, conditions and a backoff strategy, so each lost setting gets its own envoy-retry warning.
    @staticmethod
    def _convert(retry_policy, timeout=None):
        doc = minimal_bootstrap({"path": "/items"})
        route = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["routes"][0]["route"]
        route["retry_policy"] = retry_policy
        if timeout is not None:
            route["timeout"] = timeout
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        messages = [c.message for c in report.caveats if c.code == "envoy-retry"]
        return result, messages

    def _retry(self, retry_policy, timeout=None):
        result, messages = self._convert(retry_policy, timeout)
        proxy = one_proxy(self, result.config, "=/items")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return proxy, messages

    CONTROL = {"retry_on": "5xx", "num_retries": 1}

    def test_control_policy_has_no_retry_warning(self):
        proxy, messages = self._retry(dict(self.CONTROL))
        self.assertEqual(proxy["retry"]["max_retries"], 1)
        self.assertEqual(messages, [])

    def test_per_try_timeout_warns_with_its_value(self):
        for raw in ("0.100s", {"seconds": 0, "nanos": 100_000_000}):
            with self.subTest(raw=raw):
                proxy, messages = self._retry({**self.CONTROL, "per_try_timeout": raw})
                self.assertEqual(proxy["retry"]["max_retries"], 1)
                self.assertEqual(len(messages), 1)
                self.assertIn("per_try_timeout of 100 ms", messages[0])

    def test_per_try_timeout_warns_even_without_retries(self):
        # Envoy bounds the only attempt with it, so the deadline is lost even when nothing is retried.
        proxy, messages = self._retry({"retry_on": "5xx", "num_retries": 0, "per_try_timeout": "0.1s"})
        self.assertNotIn("retry", proxy)
        self.assertEqual(len(messages), 1)
        self.assertIn("per_try_timeout", messages[0])

    def test_zero_per_try_timeout_is_silent(self):
        for raw in ("0s", {"seconds": 0}):
            with self.subTest(raw=raw):
                _proxy, messages = self._retry({**self.CONTROL, "per_try_timeout": raw})
                self.assertEqual(messages, [])

    def test_per_try_timeout_warns_whatever_the_route_timeout(self):
        # A per-try deadline at or above the configured route timeout still warns: a client's
        # x-envoy-upstream-rq-timeout-ms header or a gRPC timeout can lift Envoy's overall deadline above it.
        for per_try, timeout in (("15s", None), ("20s", "5s"), ("20s", "0s"), ("2s", "5s")):
            with self.subTest(per_try=per_try, timeout=timeout):
                _proxy, messages = self._retry({**self.CONTROL, "per_try_timeout": per_try}, timeout)
                self.assertEqual(len(messages), 1)
                self.assertIn("per_try_timeout", messages[0])

    def test_invalid_per_try_timeout_warns(self):
        _proxy, messages = self._retry({**self.CONTROL, "per_try_timeout": "soon"})
        self.assertEqual(len(messages), 1)
        self.assertIn("per_try_timeout is invalid", messages[0])
        self.assertNotIn("soon", messages[0])

    def test_per_try_idle_timeout_warns(self):
        _proxy, messages = self._retry({**self.CONTROL, "per_try_idle_timeout": "0.25s"})
        self.assertEqual(len(messages), 1)
        self.assertIn("per_try_idle_timeout of 250 ms", messages[0])
        _proxy, messages = self._retry({**self.CONTROL, "per_try_idle_timeout": "0s"})
        self.assertEqual(messages, [])

    def test_retry_back_off_warns_and_keeps_ferrum_default(self):
        for back_off, expected in (({"base_interval": "1s"}, "1000 ms base, 10000 ms cap"),
                                   ({"base_interval": "0.2s", "max_interval": "3s"}, "200 ms base, 3000 ms cap")):
            with self.subTest(back_off=back_off):
                proxy, messages = self._retry({**self.CONTROL, "retry_back_off": back_off})
                self.assertNotIn("backoff", proxy["retry"])
                self.assertEqual(len(messages), 1)
                self.assertIn("retry_back_off", messages[0])
                self.assertIn(expected, messages[0])

    def test_back_off_and_retry_fields_are_moot_without_retries(self):
        proxy, messages = self._retry({"retry_on": "5xx", "num_retries": 0, "retry_back_off": {"base_interval": "1s"},
                                       "retry_host_predicate": [{"name": "envoy.retry_host_predicates.previous_hosts"}]})
        self.assertNotIn("retry", proxy)
        self.assertEqual(messages, [])

    def test_fields_still_warn_when_ferrum_cannot_retry_the_condition(self):
        # Envoy retries on retriable-headers; Ferrum emits no retry, and the settings that shaped it are named too.
        proxy, messages = self._retry({"retry_on": "retriable-headers", "num_retries": 2,
                                       "retriable_headers": [{"name": "x-retry", "present_match": True}],
                                       "retry_back_off": {"base_interval": "1s"}})
        self.assertNotIn("retry", proxy)
        self.assertTrue(any("retriable-headers" in m and "no Ferrum equivalent" in m for m in messages))
        self.assertTrue(any("retry_back_off" in m and "not retried in Ferrum" in m for m in messages))
        self.assertTrue(any("retriable_headers" in m and "not retried in Ferrum" in m for m in messages))

    def test_route_policy_replaces_virtual_host_policy_even_when_empty(self):
        doc = minimal_bootstrap({"path": "/items"})
        vhost = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]
        vhost["retry_policy"] = {"retry_on": "5xx", "num_retries": 101, "per_try_timeout": "1s"}
        vhost["routes"][0]["route"]["retry_policy"] = {}
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertNotIn("retry", one_proxy(self, result.config, "=/items"))
        self.assertNotIn("envoy-retry", codes(report))
        vhost["routes"][0]["route"]["retry_policy"] = None  # null is unset, so the virtual host's policy applies
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "=/items")["retry"]["max_retries"], 100)
        messages = [c.message for c in report.caveats if c.code == "envoy-retry"]
        self.assertTrue(any("capped at 100" in m for m in messages))
        self.assertTrue(any("per_try_timeout" in m for m in messages))

    def test_policy_without_retry_on_retries_nothing(self):
        # Envoy only retries for request headers then, so no Ferrum retry, but a per-try deadline still applies.
        proxy, messages = self._retry({"num_retries": 3, "retry_back_off": {"base_interval": "1s"}})
        self.assertNotIn("retry", proxy)
        self.assertEqual(messages, [])
        proxy, messages = self._retry({"num_retries": 3, "per_try_timeout": "0.5s"})
        self.assertNotIn("retry", proxy)
        self.assertEqual(len(messages), 1)
        self.assertIn("per_try_timeout of 500 ms", messages[0])

    def test_other_retry_fields_are_named(self):
        policy = {**self.CONTROL,
                  "retry_host_predicate": [{"name": "envoy.retry_host_predicates.previous_hosts"}],
                  "host_selection_retry_max_attempts": 3,
                  "retriable_request_headers": [{"name": ":method", "string_match": {"exact": "GET"}}],
                  "rate_limited_retry_back_off": {"reset_headers": [{"name": "Retry-After"}],
                                                   "max_interval": "60s"}}
        _proxy, messages = self._retry(policy)
        self.assertEqual(len(messages), 1)
        for name in ("host_selection_retry_max_attempts", "rate_limited_retry_back_off",
                     "retriable_request_headers", "retry_host_predicate"):
            self.assertIn(name, messages[0])
        self.assertNotIn("Retry-After", messages[0])

    def test_inert_retry_fields_are_silent(self):
        policy = {**self.CONTROL, "host_selection_retry_max_attempts": 1, "retriable_headers": [],
                  "retriable_status_codes": [503]}
        _proxy, messages = self._retry(policy)
        self.assertEqual(messages, [])

    def test_retry_count_above_ferrum_maximum_warns(self):
        proxy, messages = self._retry({"retry_on": "5xx", "num_retries": 101})
        self.assertEqual(proxy["retry"]["max_retries"], 100)
        self.assertEqual(len(messages), 1)
        self.assertIn("retry count 101", messages[0])
        self.assertIn("capped at 100", messages[0])
        proxy, messages = self._retry({"retry_on": "5xx", "num_retries": 100})
        self.assertEqual(proxy["retry"]["max_retries"], 100)
        self.assertEqual(messages, [])

    def test_virtual_host_policy_warns_too(self):
        doc = minimal_bootstrap({"path": "/items"})
        vhost = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]
        vhost["retry_policy"] = {**self.CONTROL, "perTryTimeout": "0.1s"}
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "=/items")["retry"]["max_retries"], 1)
        self.assertTrue(any("per_try_timeout" in c.message for c in report.caveats if c.code == "envoy-retry"))


class EnvoySemanticsTest(unittest.TestCase):
    def setUp(self):
        self.base = yaml.safe_load(read_fixture("envoy", "envoy.yaml"))

    def run_doc(self, doc, **kwargs):
        return migrate("envoy", yaml.safe_dump(doc), **kwargs)

    def hcm(self, doc):
        return doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]

    def test_unknown_http_filter_refuses_every_route(self):
        doc = copy.deepcopy(self.base)
        self.hcm(doc)["http_filters"].insert(0, {
            "name": "envoy.filters.http.ext_authz",
            "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz"}})
        result, report, _ = self.run_doc(doc)
        migrated = [p for p in result.config["proxies"] if p["labels"]["ferrum-migration/status"] == "migrated"]
        self.assertEqual(migrated, [])

    def test_regex_before_overlapping_prefix_is_refused(self):
        doc = copy.deepcopy(self.base)
        routes = self.hcm(doc)["route_config"]["virtual_hosts"][0]["routes"]
        routes.insert(0, {"name": "rx", "match": {"safe_regex": {"regex": "/users/[0-9]+"}},
                          "route": {"cluster": "users_service"}})
        result, _report, _ = self.run_doc(doc)
        users = one_proxy(self, result.config, "/users", "api.example.com")
        self.assertEqual(users["labels"]["ferrum-migration/status"], "refused")

    def test_inline_key_material_never_echoed(self):
        doc = copy.deepcopy(self.base)
        chain = doc["static_resources"]["listeners"][0]["filter_chains"][0]
        chain["transport_socket"] = {
            "name": "envoy.transport_sockets.tls",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                "common_tls_context": {"tls_certificates": [{
                    "certificate_chain": {"inline_string": "-----BEGIN CERTIFICATE-----\nTESTONLYCERT\n"},
                    "private_key": {"inline_string": "-----BEGIN PRIVATE KEY-----\nTESTONLYKEYMATERIAL\n"}}]}}}
        result, report, plan = self.run_doc(doc)
        self.assertIn("envoy-inline-tls", codes(report, "error"))
        everything = json.dumps(result.config) + json.dumps([c.to_dict() for c in report.caveats]) + repr(plan.settings)
        self.assertNotIn("TESTONLYKEYMATERIAL", everything)
        self.assertTrue(result.tls_only)

    def test_upstream_tls_without_validation_is_verified(self):
        doc = copy.deepcopy(self.base)
        cluster = doc["static_resources"]["clusters"][0]
        cluster["transport_socket"] = {
            "name": "envoy.transport_sockets.tls",
            "typed_config": {"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                             "sni": "users.internal"}}
        result, report, _ = self.run_doc(doc)
        upstream = upstream_of(result.config, one_proxy(self, result.config, "/users", "api.example.com"))
        self.assertTrue(upstream["backend_tls_verify_server_cert"])
        self.assertEqual(upstream["backend_tls_sni"], "users.internal")
        self.assertIn("backend-tls-verify-enabled", codes(report, "warning"))

    def test_active_health_checks_use_the_transport_of_the_cluster(self):
        tls = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext"
        raw_buffer = "type.googleapis.com/envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer"
        for label, socket, expected in (
            ("tls", {"name": "envoy.transport_sockets.tls", "typed_config": {"@type": tls, "sni": "c.internal"}}, True),
            ("raw_buffer", {"name": "envoy.transport_sockets.raw_buffer", "typed_config": {"@type": raw_buffer}}, None),
            ("none", None, None),
        ):
            with self.subTest(transport=label):
                doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                cluster = doc["static_resources"]["clusters"][0]
                cluster["health_checks"] = [{"interval": "10s", "timeout": "2s", "healthy_threshold": 2,
                                             "unhealthy_threshold": 3, "http_health_check": {"path": "/healthz"}}]
                if socket:
                    cluster["transport_socket"] = socket
                result, _, _ = self.run_doc(doc)
                assert_structurally_valid(self, result.config)
                proxy = one_proxy(self, result.config, "/api")
                self.assertEqual(proxy["backend_scheme"], "https" if expected else "http")
                active = upstream_of(result.config, proxy)["health_checks"]["active"]
                self.assertIs(active.get("use_tls"), expected)

    def health_checked(self, *checks, cluster=None, endpoint=None):
        """Convert one route to a cluster with these health checks; returns the active check and the report."""
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        target = doc["static_resources"]["clusters"][0]
        target.update(cluster or {}, health_checks=[{"interval": "10s", "timeout": "2s", "healthy_threshold": 2,
                                                     "unhealthy_threshold": 3, **check} for check in checks])
        target["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"].update(endpoint or {})
        result, report, _ = self.run_doc(doc)
        assert_structurally_valid(self, result.config)
        upstream = upstream_of(result.config, one_proxy(self, result.config, "/api"))
        return (upstream.get("health_checks") or {}).get("active"), report

    def test_health_check_success_codes(self):
        # Envoy's ranges are half-open and only 200 counts without one; Ferrum's own default also takes 302.
        for statuses, expected in ((None, [200]), ([], [200]), ([{"start": 204, "end": 205}], [204]),
                                   ([{"start": "200", "end": "202"}, {"start": 201, "end": 203}], [200, 201, 202]),
                                   ([{"start": 100, "end": 600}], list(range(100, 600)))):
            with self.subTest(statuses=statuses):
                active, report = self.health_checked({"http_health_check": {"path": "/z",
                                                                            "expected_statuses": statuses}})
                self.assertEqual(active["healthy_status_codes"], expected)
                self.assertFalse(report.has_errors)
        for statuses in ([{"start": 204}], [{"start": 204, "end": 204}], [{"start": 99, "end": 200}],
                         [{"start": 500, "end": 601}], ["200"], {"start": 200, "end": 201}):
            with self.subTest(statuses=statuses):
                active, report = self.health_checked({"http_health_check": {"path": "/z",
                                                                            "expected_statuses": statuses}})
                self.assertIsNone(active)
                self.assertIn("envoy-health", codes(report, "error"))

    def test_health_checks_that_are_not_migrated_are_reported(self):
        http = {"http_health_check": {"path": "/z"}}
        for checks, path in (
            (({"custom_health_check": {"name": "redis"}},), None), (({"http_health_check": {"path": "z"}},), None),
            ((http, {"http_health_check": {"path": "/other"}}), "/z"),
        ):
            with self.subTest(checks=checks):
                active, report = self.health_checked(*checks)
                self.assertEqual(active and active["http_path"], path)
                self.assertEqual(len([c for c in report.caveats if (c.code, c.severity) == ("envoy-health", "error")]),
                                 1)

    def test_health_check_settings_without_an_equivalent_are_named(self):
        def named(severity, *args, **kwargs):
            active, report = self.health_checked(*args, **kwargs)
            self.assertEqual(active["http_path"], "/z")
            return " ".join(c.message for c in report.caveats if (c.code, c.severity) == ("envoy-health", severity))

        # Another port or an expected reply decides what counts as healthy.
        checked = {"http_health_check": {"path": "/z", "receive": [{"text": "4F4B"}]}, "alt_port": 8081}
        text = named("error", checked, endpoint={"health_check_config": {"port_value": 8081}})
        for name in ("alt_port", "receive", "port_value"):
            self.assertIn(name, text)
        checked = {"http_health_check": {"path": "/z", "host": "test-only.example.com", "method": "HEAD"}}
        text = named("warning", checked)
        self.assertIn("http_health_check field(s) host, method", text)
        self.assertNotIn("test-only", text)
        self.assertEqual(named("error", checked), "")
        # Values that ask for what Ferrum does anyway.
        checked = {"http_health_check": {"path": "/z", "method": "GET", "codec_client_type": "HTTP1"},
                   "reuse_connection": True, "unhealthy_threshold": 1}
        self.assertEqual(named("warning", checked, endpoint={"health_check_config": {"port_value": 80}}),
                         "Active health checks mapped approximately.")

    def test_weighted_clusters_keep_a_health_check_they_share(self):
        tls = {"transport_socket": {"name": "envoy.transport_sockets.tls", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
            "sni": "app.internal"}}}
        check = {"interval": "10s", "timeout": "2s", "healthy_threshold": 2, "unhealthy_threshold": 3,
                 "http_health_check": {"path": "/z"}}
        for label, second, kept in (("same", [check], True), ("other path", [
                {**check, "http_health_check": {"path": "/other"}}], False), ("none", [], False)):
            with self.subTest(second=label):
                doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                clusters = doc["static_resources"]["clusters"]
                clusters[0].update(copy.deepcopy(tls), health_checks=[check])
                other = copy.deepcopy(clusters[0])
                other.update(name="d", health_checks=second)
                other["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]["socket_address"][
                    "address"] = "d.internal"
                clusters.append(other)
                self.hcm(doc)["route_config"]["virtual_hosts"][0]["routes"][0]["route"] = {"weighted_clusters": {
                    "clusters": [{"name": "c", "weight": 50}, {"name": "d", "weight": 50}]}}
                result, report, _ = self.run_doc(doc)
                assert_structurally_valid(self, result.config)
                upstream = upstream_of(result.config, one_proxy(self, result.config, "/api"))
                self.assertEqual(len(upstream["targets"]), 2)
                if kept:
                    self.assertEqual(upstream["health_checks"]["active"]["http_path"], "/z")
                    self.assertIs(upstream["health_checks"]["active"]["use_tls"], True)
                    self.assertNotIn("envoy-health", codes(report, "error"))
                else:
                    self.assertNotIn("health_checks", upstream)
                    self.assertIn("envoy-health", codes(report, "error"))

    def test_weighted_cluster_without_weight_does_not_restrict_the_route(self):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        unused = copy.deepcopy(doc["static_resources"]["clusters"][0])
        unused.update(name="d", connect_timeout="1s", transport_socket={
            "name": "envoy.transport_sockets.tls", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                "enforce_rsa_key_usage": True}})
        doc["static_resources"]["clusters"].append(unused)
        route = self.hcm(doc)["route_config"]["virtual_hosts"][0]["routes"][0]
        for weight in ({}, {"weight": 0}, {"weight": {"value": 0}}):
            for prefix, status in (({}, "migrated"), ({"runtime_key_prefix": "routing.canary"}, "refused")):
                with self.subTest(weight=weight, prefix=prefix):
                    route["route"] = {"weighted_clusters": {"clusters": [
                        {"name": "c", "weight": 100}, {"name": "d", "host_rewrite_literal": "d.internal", **weight}],
                        **prefix}}
                    result, report, _ = self.run_doc(doc)
                    proxy = one_proxy(self, result.config, "/api")
                    self.assertEqual(proxy["labels"]["ferrum-migration/status"], status)
                    self.assertEqual(report.has_errors, status == "refused")

    def test_dynamic_resources_reported(self):
        doc = copy.deepcopy(self.base)
        doc["dynamic_resources"] = {"ads_config": {"api_type": "GRPC"}}
        _result, report, _ = self.run_doc(doc)
        self.assertIn("envoy-xds", codes(report, "error"))


def minimal_bootstrap(match):
    return {"static_resources": {
        "listeners": [{"name": "l", "address": {"socket_address": {"address": "0.0.0.0", "port_value": 8080}},
                       "filter_chains": [{"filters": [{
                           "name": "envoy.filters.network.http_connection_manager",
                           "typed_config": {"route_config": {"virtual_hosts": [
                               {"name": "v", "domains": ["*"],
                                "routes": [{"name": "r", "match": match, "route": {"cluster": "c"}}]}]},
                               "http_filters": [{"name": "envoy.filters.http.router"}]}}]}]}],
        "clusters": [{"name": "c", "type": "STRICT_DNS", "load_assignment": {"endpoints": [{"lb_endpoints": [
            {"endpoint": {"address": {"socket_address": {"address": "c.internal", "port_value": 80}}}}]}]}}]}}


def with_client_cert_listener(doc, validation_context):
    """Make the minimal bootstrap's listener require client certificates (synthetic file paths only)."""
    chain = doc["static_resources"]["listeners"][0]["filter_chains"][0]
    chain["transport_socket"] = {"name": "envoy.transport_sockets.tls", "typed_config": {
        "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
        "require_client_certificate": True,
        "common_tls_context": {
            "tls_certificates": [{"certificate_chain": {"filename": "/etc/synthetic/server.crt"},
                                  "private_key": {"filename": "/etc/synthetic/server.key"}}],
            "validation_context": validation_context}}}
    return doc


class EnvoyClientCaTest(unittest.TestCase):
    def test_file_client_ca_is_configured(self):
        doc = with_client_cert_listener(minimal_bootstrap({"path_separated_prefix": "/api"}),
                                        {"trusted_ca": {"filename": "/etc/synthetic/client-ca.pem"}})
        result, _report, plan = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plan.settings.client_ca_paths, ["/etc/synthetic/client-ca.pem"])

    def test_client_certificate_constraints_beyond_ca_refuse_listener_routes(self):
        doc = with_client_cert_listener(minimal_bootstrap({"path_separated_prefix": "/api"}), {
            "trusted_ca": {"filename": "/etc/synthetic/client-ca.pem"},
            "match_typed_subject_alt_names": [{"san_type": "DNS", "matcher": {"exact": "client.example.test"}}]})
        result, report, plan = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("envoy-client-ca", codes(report, "error"))
        self.assertEqual(plan.settings.client_ca_paths, [])


def two_listener_bootstrap(plain_domains, tls_domains, client_ca=None):
    """A main plaintext listener (/plain) and a main HTTPS listener (/secure). Synthetic file paths only."""
    doc = minimal_bootstrap({"path_separated_prefix": "/plain"})
    listeners = doc["static_resources"]["listeners"]
    secure = copy.deepcopy(listeners[0])
    secure["name"] = "tls"
    secure["address"]["socket_address"]["port_value"] = 8443
    listeners.append(secure)
    for listener, domains, path in ((listeners[0], plain_domains, "/plain"), (secure, tls_domains, "/secure")):
        vhost = listener["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"][0]
        vhost["domains"] = list(domains)
        vhost["routes"][0]["match"] = {"path_separated_prefix": path}
    context = {"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
               "common_tls_context": {"tls_certificates": [
                   {"certificate_chain": {"filename": "/etc/synthetic/server.crt"},
                    "private_key": {"filename": "/etc/synthetic/server.key"}}]}}
    if client_ca:
        context["require_client_certificate"] = True
        context["common_tls_context"]["validation_context"] = {"trusted_ca": {"filename": client_ca}}
    secure["filter_chains"][0]["transport_socket"] = {"name": "envoy.transport_sockets.tls", "typed_config": context}
    return doc


class EnvoyFrontendScopeTest(unittest.TestCase):
    CA = "/etc/synthetic/client-ca.pem"
    CERT = ("/etc/synthetic/server.crt", "/etc/synthetic/server.key")

    def status(self, result, path, host):
        return one_proxy(self, result.config, path, host)["labels"]["ferrum-migration/status"]

    def check_listener_split(self, plain_domains, tls_only):
        """A plaintext listener (/plain) and an HTTPS listener with a client CA (/secure) never share a listener.

        Ferrum serves every port-agnostic route on each listener it opens, whatever the host names, so host overlap
        or disjointness proves nothing. Default: the plaintext listener's routes stay live, the HTTPS-only routes
        become placeholders, and the profile disables HTTPS explicitly (no certificate, no client CA). --tls-only: the
        HTTPS listener's routes stay live with their one client CA, the plaintext-only routes become placeholders, and
        the profile disables the plaintext listener.
        """
        doc = two_listener_bootstrap(plain_domains, ("app.example.test",), client_ca=self.CA)
        result, report, plan = migrate("envoy", yaml.safe_dump(doc), tls_only=tls_only)
        assert_structurally_valid(self, result.config)
        plain_host = None if plain_domains == ("*",) else plain_domains[0]
        self.assertNotIn("envoy-frontend-scope-conflict", codes(report))
        if tls_only:
            if plain_host == "app.example.test":
                # Disabled plaintext route on a host owned by HTTPS is refused in the report and omitted so it does
                # not override the active HTTPS scope's 404 closure on /plain.
                self.assertEqual(proxies(result.config, "/plain", plain_host), [])
                self.assertEqual(self.status(result, None, "app.example.test"), "scope-default")
            else:
                self.assertEqual(self.status(result, "/plain", plain_host), "refused")
            self.assertEqual(self.status(result, "/secure", "app.example.test"), "migrated")
            self.assertEqual(live_routes(result.config), [("/secure", ["app.example.test"])])
            self.assertIn("frontend-protocol-scope", codes(report, "error"))
            self.assertIn("route-refused", codes(report, "error"))
            self.assertEqual(plan.settings.client_ca_paths, [self.CA])
            assert_listener_contract(self, plan, result, "https", http_port=0, https_port=8443,
                                     cert_pair=self.CERT, client_ca=self.CA)
        else:
            self.assertEqual(self.status(result, "/plain", plain_host), "migrated")
            if plain_host in ("app.example.test", None):
                # Active HTTP listener owns app.example.test (directly or via catch-all), so the disabled HTTPS
                # /secure route is refused in the report and omitted rather than turning HTTP /secure into 503.
                self.assertEqual(proxies(result.config, "/secure", "app.example.test"), [])
            else:
                self.assertEqual(self.status(result, "/secure", "app.example.test"), "refused")
            self.assertEqual(live_routes(result.config), [("/plain", [plain_host] if plain_host else [])])
            self.assertIn("frontend-https-disabled", codes(report, "error"))
            self.assertIn("route-refused", codes(report, "error"))
            self.assertEqual(plan.settings.client_ca_paths, [])
            assert_listener_contract(self, plan, result, "http", http_port=8080, https_port=0)

    def test_plaintext_and_https_listeners_with_overlapping_hosts_never_share_a_listener(self):
        for plain_domains in (("app.example.test",), ("*",)):
            for tls_only in (False, True):
                with self.subTest(plain_domains=plain_domains, tls_only=tls_only):
                    self.check_listener_split(plain_domains, tls_only)

    def test_disjoint_hosts_on_plaintext_and_https_listeners_never_share_a_listener(self):
        # Disjoint host names do not keep Ferrum's listeners apart: the same contract as for overlapping hosts.
        for tls_only in (False, True):
            with self.subTest(tls_only=tls_only):
                self.check_listener_split(("www.example.test",), tls_only)

    def test_single_listener_plans_are_unchanged(self):
        # Overlapping virtual hosts of one listener share one frontend; the emitter's checks apply as before.
        _result, report, _plan = migrate("envoy", read_fixture("envoy", "envoy.yaml"))
        self.assertNotIn("envoy-frontend-scope-conflict", codes(report))
        doc = with_client_cert_listener(minimal_bootstrap({"path_separated_prefix": "/api"}),
                                        {"trusted_ca": {"filename": self.CA}})
        result, report, plan = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("envoy-frontend-scope-conflict", codes(report))
        self.assertEqual(plan.settings.client_ca_paths, [self.CA])


def bootstrap_with_routes(routes, domains=("app.example.test",)):
    doc = minimal_bootstrap({"prefix": "/"})
    vhost = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
        "route_config"]["virtual_hosts"][0]
    vhost["domains"] = list(domains)
    vhost["routes"] = routes
    return doc


class EnvoyCaseSensitivityTest(unittest.TestCase):
    def routes(self, case_sensitive):
        admin_match = {"prefix": "/admin/"}
        if case_sensitive is not None:
            admin_match["case_sensitive"] = case_sensitive
        return [{"name": "admin", "match": admin_match, "route": {"cluster": "c"}},
                {"name": "status", "match": {"path": "/status"}, "route": {"cluster": "c"}},
                {"name": "rest", "match": {"prefix": "/"}, "route": {"cluster": "c"}}]

    def status(self, result, path):
        return one_proxy(self, result.config, path, "app.example.test")["labels"]["ferrum-migration/status"]

    def test_case_insensitive_prefix_refuses_routes_that_would_receive_case_variants(self):
        # Envoy sent /ADMIN/x to the admin route; Ferrum would hand it to the broader "/" route. That route is
        # refused (fail closed); admin keeps its exact-case path and the unrelated exact /status route stays.
        for domains in (("app.example.test",), ("*",)):
            with self.subTest(domains=domains):
                result, report, _ = migrate("envoy", yaml.safe_dump(bootstrap_with_routes(self.routes(False), domains)))
                assert_structurally_valid(self, result.config)
                host = None if domains == ("*",) else "app.example.test"
                by_path = {p["listen_path"]: p["labels"]["ferrum-migration/status"]
                           for p in proxies(result.config, host=host) if "listen_path" in p}
                self.assertEqual(by_path["/admin"], "migrated")
                self.assertEqual(by_path["=/status"], "migrated")
                self.assertEqual(by_path["/"], "refused")
                self.assertIn("envoy-case-insensitive", codes(report, "warning"))

    def test_case_sensitive_routes_keep_expected_behavior(self):
        for case_sensitive in (None, True):
            with self.subTest(case_sensitive=case_sensitive):
                result, report, _ = migrate("envoy", yaml.safe_dump(bootstrap_with_routes(self.routes(case_sensitive))))
                for path in ("/admin", "=/status", "/"):
                    self.assertEqual(self.status(result, path), "migrated", path)
                self.assertNotIn("envoy-case-insensitive", codes(report))
                self.assertNotIn("route-refused", codes(report))

    def test_segment_exact_disjointness_is_not_applied_across_case_semantics(self):
        # A case-insensitive path_separated_prefix /api also matched /API first in Envoy, so a later exact /API is
        # unreachable there; it must not become a live Ferrum route that receives /API.
        routes = [{"name": "api", "match": {"path_separated_prefix": "/api", "case_sensitive": False},
                   "route": {"cluster": "c"}},
                  {"name": "upper", "match": {"path": "/API"}, "route": {"cluster": "c"}}]
        result, report, _ = migrate("envoy", yaml.safe_dump(bootstrap_with_routes(routes)))
        self.assertEqual(proxies(result.config, "=/API"), [])
        self.assertIn("route-shadowed", codes(report, "warning"))
        self.assertEqual(self.status(result, "/api"), "migrated")

    def test_regex_alternation_has_no_literal_prefix_proof_for_case_variants(self):
        # The first branch's literal (/other) says nothing about the later branch, which can match case variants of
        # the case-insensitive /admin/ route. A regex without top-level alternation keeps its literal-prefix proof.
        routes = [{"name": "admin", "match": {"prefix": "/admin/", "case_sensitive": False}, "route": {"cluster": "c"}},
                  {"name": "alt", "match": {"safe_regex": {"regex": "/other|/ADMIN/.*"}}, "route": {"cluster": "c"}},
                  {"name": "other", "match": {"safe_regex": {"regex": "/other/[0-9]+"}}, "route": {"cluster": "c"}}]
        result, _report, _ = migrate("envoy", yaml.safe_dump(bootstrap_with_routes(routes)))
        assert_structurally_valid(self, result.config)
        self.assertEqual(self.status(result, "~/other|/ADMIN/.*"), "refused")
        self.assertEqual(self.status(result, "~/other/[0-9]+"), "migrated")
        self.assertEqual(self.status(result, "/admin"), "migrated")


class EnvoyPrefixSemanticsTest(unittest.TestCase):
    def test_string_prefix_siblings_are_reported_not_widened(self):
        # match.prefix /api also matches /apix in Envoy; Ferrum's segment prefix does not.
        result, report, _ = migrate("envoy", yaml.safe_dump(minimal_bootstrap({"prefix": "/api"})))
        self.assertEqual([p.get("listen_path") for p in result.config["proxies"]], ["/api"])
        self.assertIn("prefix-string-siblings", codes(report, "error"))

    def test_path_separated_prefix_is_segment_based(self):
        result, report, _ = migrate("envoy", yaml.safe_dump(minimal_bootstrap({"path_separated_prefix": "/api"})))
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("prefix-string-siblings", codes(report))

    def test_disjoint_segment_prefix_and_exact_path_both_migrate(self):
        # path_separated_prefix /api never matches /apix in Envoy or in Ferrum, so first-match order is irrelevant.
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        routes = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["routes"]
        routes.append({"name": "apix", "match": {"path": "/apix"}, "route": {"cluster": "c"}})
        routes.append({"name": "api-child", "match": {"path": "/api/v1"}, "route": {"cluster": "c"}})
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(one_proxy(self, result.config, "=/apix")["labels"]["ferrum-migration/status"], "migrated")
        # An exact path under the segment prefix is still covered by it (unreachable in Envoy): not emitted.
        self.assertEqual(proxies(result.config, "=/api/v1"), [])
        self.assertNotIn("route-refused", codes(report))


    def test_path_that_is_not_a_string_refuses_the_route(self):
        for match in ({"prefix": 5}, {"prefix": False}, {"prefix": 0}, {"prefix": []}, {"path": ["/a"]},
                      {"path_separated_prefix": True}, {"safe_regex": {"regex": 5}}, {"safe_regex": {}}):
            with self.subTest(match=match):
                result, report, _plan = migrate("envoy", yaml.safe_dump(minimal_bootstrap(match)))
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("the path to match is not a string",
                              " ".join(c.message for c in report.caveats if c.code == "route-refused"))
        result, _report, _plan = migrate("envoy", yaml.safe_dump(minimal_bootstrap({"prefix": ""})))
        self.assertEqual(live_routes(result.config), [("/", [])])

    def test_null_matcher_is_not_set(self):
        for match, path in (({"prefix": None, "path": "/healthz"}, "=/healthz"),
                            ({"prefix": None, "path_separated_prefix": "/a"}, "/a"),
                            ({"path": None, "safe_regex": {"regex": "/a[0-9]"}}, "~/a[0-9]")):
            with self.subTest(match=match):
                result, _report, _plan = migrate("envoy", yaml.safe_dump(minimal_bootstrap(match)))
                self.assertEqual(live_routes(result.config), [(path, [])])
        for match, reason in (({"prefix": "/", "path": "/a"}, "sets more than one path"),
                              ({"path": "/a", "safe_regex": {"regex": "/b"}}, "sets more than one path"),
                              ({"safe_regex": None, "path_separated_prefix": "/a", "connect_matcher": {}},
                               "sets more than one path"),
                              ({"prefix": "/a", "path_match_policy": {"name": "t"}}, "sets more than one path"),
                              ({"prefix": None}, "route match type is not supported")):
            with self.subTest(match=match):
                result, report, _plan = migrate("envoy", yaml.safe_dump(minimal_bootstrap(match)))
                self.assertEqual(live_routes(result.config), [])
                self.assertIn(reason, " ".join(c.message for c in report.caveats if c.code == "route-refused"))

    def test_condition_of_the_wrong_type_refuses_the_route(self):
        for key, value in (("headers", False), ("headers", {}), ("query_parameters", 0), ("dynamic_metadata", ""),
                           ("tls_context", [])):
            with self.subTest(key=key, value=value):
                result, report, _plan = migrate("envoy", yaml.safe_dump(minimal_bootstrap({"path": "/a", key: value})))
                self.assertEqual(live_routes(result.config), [])
                self.assertIn(f"{key} in the route match has a value of the wrong type",
                              " ".join(c.message for c in report.caveats if c.code == "route-refused"))
        result, _report, _plan = migrate("envoy", yaml.safe_dump(minimal_bootstrap({"path": "/a", "headers": []})))
        self.assertEqual(live_routes(result.config), [("=/a", [])])

    def test_route_that_is_not_a_mapping_keeps_later_routes_from_its_requests(self):
        later = {"name": "r", "match": {"path": "/a"}, "route": {"cluster": "c"}}
        for entry in ("deny", None, 5):
            with self.subTest(entry=entry):
                result, report, _plan = migrate("envoy", yaml.safe_dump(bootstrap_with_routes([entry, later])))
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("route-refused", codes(report, "error"))


class EnvoyHardeningTest(unittest.TestCase):
    def test_optional_downstream_validation_context_is_not_dropped(self):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc["static_resources"]["listeners"][0]["filter_chains"][0]["transport_socket"] = {
            "name": "envoy.transport_sockets.tls",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                "common_tls_context": {
                    "tls_certificates": [{"certificate_chain": {"filename": "/etc/s.crt"},
                                          "private_key": {"filename": "/etc/s.key"}}],
                    "validation_context": {"trusted_ca": {"filename": "/etc/ca.pem"}},
                },
            },
        }
        result, report, plan = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        self.assertEqual(plan.settings.client_ca_paths, ["/etc/ca.pem"])
        self.assertIn("envoy-mtls-optional", codes(report, "warning"))
        # Optional validation with extra CRL constraint must refuse rather than silently drop.
        doc["static_resources"]["listeners"][0]["filter_chains"][0]["transport_socket"]["typed_config"][
            "common_tls_context"]["validation_context"]["crl"] = {"filename": "/etc/crl.pem"}
        result2, report2, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result2.config, "/api")["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("envoy-client-ca", codes(report2, "error"))

    def test_upstream_tls_constraints_and_non_tls_transport_socket_refused(self):
        for label, patch in (
            ("crl", {"transport_socket": {"name": "envoy.transport_sockets.tls", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                "common_tls_context": {"validation_context": {
                    "trusted_ca": {"filename": "/etc/ca.pem"}, "crl": {"filename": "/etc/crl.pem"}}}}}}),
            ("email-san", {"transport_socket": {"name": "envoy.transport_sockets.tls", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                "common_tls_context": {"validation_context": {
                    "trusted_ca": {"filename": "/etc/ca.pem"},
                    "match_typed_subject_alt_names": [{"san_type": "EMAIL", "matcher": {"exact": "a@b.test"}}]}}}}}),
            ("alts", {"transport_socket": {"name": "envoy.transport_sockets.alts", "typed_config": {}}}),
            ("matches", {"transport_socket_matches": [{"name": "m"}]}),
        ):
            with self.subTest(case=label):
                doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                doc["static_resources"]["clusters"][0].update(patch)
                result, report, _ = migrate("envoy", yaml.safe_dump(doc))
                assert_structurally_valid(self, result.config)
                self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("route-refused", codes(report, "error"))

    def _convert_virtual_hosts(self, *virtual_hosts):
        """(domains, path prefix, denied?) per virtual host."""
        doc = minimal_bootstrap({"prefix": "/"})
        doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]["route_config"][
            "virtual_hosts"] = [
                {"name": f"v{number}", "domains": domains, "routes": [
                    {"name": f"r{number}", "match": {"prefix": prefix},
                     **({"direct_response": {"status": 403}} if denied else {"route": {"cluster": "c"}})}]}
                for number, (domains, prefix, denied) in enumerate(virtual_hosts)]
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        return result.config, report

    def test_unrepresentable_domain_keeps_the_other_domains_closed(self):
        config, report = self._convert_virtual_hosts((["admin.example.test", "admin.*"], "/", True),
                                                     (["*.example.test"], "/", False))
        self.assertIn("envoy-domains", codes(report, "error"))
        self.assertEqual(answer(config, "admin.example.test", "/users"), "refused")
        # Envoy prefers *.example.test to admin.*, so the wildcard's routes are not affected.
        self.assertEqual(answer(config, "www.example.test", "/users"), "migrated")
        self.assertEqual(answer(config, "admin.example.org", "/users"), "none")
        # Unmatched paths of the valid domain stay inside its virtual host too.
        config, _ = self._convert_virtual_hosts((["admin.example.test", "admin.*"], "/api", True),
                                                (["*.example.test"], "/", False))
        self.assertEqual(answer(config, "admin.example.test", "/api/users"), "refused")
        self.assertEqual(answer(config, "admin.example.test", "/other"), "scope-default")

    def test_wildcard_domain_does_not_serve_a_name_ferrum_cannot_represent(self):
        for name in ("admin_x.example.test", "*-admin.example.test"):
            with self.subTest(name=name):
                config, _ = self._convert_virtual_hosts((["admin.example.test", name], "/api/", True),
                                                        (["*.example.test"], "/api/", False),
                                                        (["www.example.test"], "/api/", False))
                for host in ("admin.example.test", "other.example.test"):
                    self.assertEqual(answer(config, host, "/api/users"), "refused", host)
                self.assertEqual(answer(config, "www.example.test", "/api/users"), "migrated")

    def test_domains_next_to_a_star_are_not_served_by_another_wildcard(self):
        config, _ = self._convert_virtual_hosts((["*", "admin.example.test"], "/", False),
                                                (["*.example.test"], "/pub/", False),
                                                (["www.example.test"], "/pub/", False))
        self.assertEqual(answer(config, "admin.example.test", "/pub/x"), "refused")
        self.assertEqual(answer(config, "www.example.test", "/pub/x"), "migrated")
        self.assertEqual(answer(config, "www.example.org", "/pub/x"), "migrated")

    def test_empty_vhost_domains_refused_not_catch_all(self):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["domains"] = []
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        self.assertEqual(live_routes(result.config), [])
        self.assertIn("envoy-domains", codes(report, "error"))

    def test_weighted_cluster_overrides_and_connect_timeout_independently(self):
        # Positive control: two weighted clusters with matching connect_timeout and no overrides migrate cleanly.
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc["static_resources"]["clusters"][0]["connect_timeout"] = "2s"
        doc["static_resources"]["clusters"].append({
            "name": "c2", "type": "STATIC", "connect_timeout": "2s",
            "load_assignment": {"endpoints": [{"lb_endpoints": [{"endpoint": {"address": {"socket_address": {
                "address": "10.0.0.2", "port_value": 8080}}}}]}]},
        })
        route = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["routes"][0]
        route["route"] = {"weighted_clusters": {"clusters": [
            {"name": "c", "weight": 50},
            {"name": "c2", "weight": 50},
        ]}}
        ok_res, _ok_rep, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, ok_res.config)
        self.assertEqual(one_proxy(self, ok_res.config, "/api")["labels"]["ferrum-migration/status"], "migrated")

        # Per-cluster request_headers_to_remove refuses even when connect_timeout matches.
        route["route"]["weighted_clusters"]["clusters"][0]["request_headers_to_remove"] = ["x-auth"]
        hdr_res, _hdr_rep, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, hdr_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")

        # Removing the header override but making connect_timeout differ refuses independently.
        del route["route"]["weighted_clusters"]["clusters"][0]["request_headers_to_remove"]
        doc["static_resources"]["clusters"][0]["connect_timeout"] = "5s"
        to_res, _to_rep, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, to_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")

    def test_identical_mixed_domains_remain_migrated(self):
        doc = minimal_bootstrap({"path": "/api"})
        vhost = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]
        vhost["domains"] = ["api.example.com", "*.example.com"]
        vhost["routes"].append({"match": {"prefix": "/"}, "route": {"cluster": "c"}})
        result, _report, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        self.assertEqual(one_proxy(self, result.config, "=/api")["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(one_proxy(self, result.config, "/")["labels"]["ferrum-migration/status"], "migrated")

    def test_envoy_san_precedence_type_match_malformed_bools_and_raw_buffer_type(self):
        # Typed SANs override deprecated match_subject_alt_names (retired SAN must NOT be emitted).
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc["static_resources"]["clusters"][0]["transport_socket"] = {
            "name": "envoy.transport_sockets.tls",
            "typed_config": {"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                             "common_tls_context": {"validation_context": {
                                 "trusted_ca": {"filename": "/etc/ca.pem"},
                                 "match_subject_alt_names": [{"exact": "retired.example.test"}],
                                 "match_typed_subject_alt_names": [
                                     {"san_type": "DNS", "matcher": {"exact": "active.example.test"}}
                                 ]}}}}
        res, _rep, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(res.config["upstreams"][0]["backend_tls_san_allow_list"], ["active.example.test"])

        # SAN type mismatch (DNS declared with IP literal) or ignore_case: true refused.
        for bad_typed in (
            [{"san_type": "DNS", "matcher": {"exact": "10.0.0.1"}}],
            [{"san_type": "DNS", "matcher": {"exact": "active.example.test", "ignore_case": True}}],
        ):
            doc2 = minimal_bootstrap({"path_separated_prefix": "/api"})
            doc2["static_resources"]["clusters"][0]["transport_socket"] = {
                "name": "envoy.transport_sockets.tls",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                    "common_tls_context": {"validation_context": {
                        "trusted_ca": {"filename": "/etc/ca.pem"},
                        "match_typed_subject_alt_names": bad_typed}}}}
            r2, _rep2, _ = migrate("envoy", yaml.safe_dump(doc2))
            self.assertEqual(one_proxy(self, r2.config, "/api")["labels"]["ferrum-migration/status"], "refused")

        # Transport socket named raw_buffer or with /raw_buffer/ URL prefix wrapping another message type is refused.
        for sock in (
            {"name": "envoy.transport_sockets.raw_buffer",
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.transport_sockets.alts.v3.Alts"}},
            {"name": "envoy.transport_sockets.http_11_proxy",
             "typed_config": {"@type": "example.invalid/raw_buffer/envoy.extensions.transport_sockets.http_11_proxy.v3.Http11ProxyUpstreamTransport"}},
        ):
            doc3 = minimal_bootstrap({"path_separated_prefix": "/api"})
            doc3["static_resources"]["clusters"][0]["transport_socket"] = sock
            r3, _rep3, _ = migrate("envoy", yaml.safe_dump(doc3))
            self.assertEqual(one_proxy(self, r3.config, "/api")["labels"]["ferrum-migration/status"], "refused")

        # Exact URI SAN matcher refused (case-sensitive in Envoy vs case-insensitive SPIFFE trust domain in Ferrum).
        doc_uri = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc_uri["static_resources"]["clusters"][0]["transport_socket"] = {
            "name": "envoy.transport_sockets.tls",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                "common_tls_context": {"validation_context": {
                    "trusted_ca": {"filename": "/etc/ca.pem"},
                    "match_typed_subject_alt_names": [
                        {"san_type": "URI", "matcher": {"exact": "spiffe://trust.example/workload"}}
                    ]}}}}
        r_uri, _rep_uri, _ = migrate("envoy", yaml.safe_dump(doc_uri))
        self.assertEqual(one_proxy(self, r_uri.config, "/api")["labels"]["ferrum-migration/status"], "refused")

        # Protobuf final message type RawBuffer is classified as plaintext even if the URL prefix contains
        # 'transport_sockets.tls'; active health thresholds up to 10_000 are preserved.
        doc_rb = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc_rb["static_resources"]["clusters"][0]["transport_socket"] = {
            "name": "custom",
            "typed_config": {
                "@type": "example.invalid/transport_sockets.tls/envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer"
            },
        }
        doc_rb["static_resources"]["clusters"][0]["health_checks"] = [
            {"interval": "10s", "timeout": "2s", "healthy_threshold": 2000, "unhealthy_threshold": 3000,
             "http_health_check": {"path": "/healthz"}}
        ]
        r_rb, _rep_rb, _ = migrate("envoy", yaml.safe_dump(doc_rb))
        self.assertEqual(one_proxy(self, r_rb.config, "/api")["backend_scheme"], "http")
        hc = r_rb.config["upstreams"][0]["health_checks"]["active"]
        self.assertEqual(hc["healthy_threshold"], 2000)
        self.assertEqual(hc["unhealthy_threshold"], 3000)

        # Malformed require_client_certificate: "true" refuses TLS routes (never treated as absent).
        doc4 = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc4["static_resources"]["listeners"][0]["filter_chains"][0]["transport_socket"] = {
            "name": "envoy.transport_sockets.tls",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                "require_client_certificate": "true",
                "common_tls_context": {"tls_certificates": [
                    {"certificate_chain": {"filename": "/etc/s.crt"}, "private_key": {"filename": "/etc/s.key"}}
                ]}}}
        r4, rep4, _ = migrate("envoy", yaml.safe_dump(doc4))
        self.assertEqual(one_proxy(self, r4.config, "/api")["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("envoy-client-ca", codes(rep4, "error"))

        # CORS allow_credentials: {value: false} decodes to False (not truthy dict).
        doc5 = minimal_bootstrap({"path_separated_prefix": "/api"})
        hcm = doc5["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["http_filters"].insert(0, {"name": "envoy.filters.http.cors"})
        hcm["route_config"]["virtual_hosts"][0]["cors"] = {
            "allow_origin_string_match": [{"exact": "https://app.example.test"}],
            "allow_credentials": {"value": False},
        }
        r5, _rep5, _ = migrate("envoy", yaml.safe_dump(doc5))
        cors_plugins = [p for p in r5.config["plugin_configs"] if p["plugin_name"] == "cors"]
        self.assertEqual(len(cors_plugins), 1)
        self.assertFalse(cors_plugins[0]["config"].get("allow_credentials", False))

    def test_grpc_web_compressor_fault_jwt_authn_and_request_mirror_policies(self):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc["static_resources"]["clusters"].append({
            "name": "shadow", "type": "STRICT_DNS",
            "load_assignment": {"endpoints": [{"lb_endpoints": [
                {"endpoint": {"address": {"socket_address": {"address": "shadow.internal", "port_value": 9000}}}}
            ]}]},
        })
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["http_filters"] = [
            {"name": "envoy.filters.http.grpc_web",
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb"}},
            {"name": "envoy.filters.http.compressor",
             "typed_config": {
                 "@type": "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor",
                 "compressor_library": {"name": "text_optimized", "typed_config": {
                     "@type": "type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip"
                 }},
                 "response_direction_config": {
                     "common_config": {"min_content_length": 512, "content_type": ["application/json", "text/plain"]},
                     "remove_accept_encoding_header": True,
                 },
             }},
            {"name": "envoy.filters.http.fault",
             "typed_config": {
                 "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                 "delay": {"fixed_delay": "0.5s", "percentage": {"numerator": 10, "denominator": "HUNDRED"}},
                 "abort": {"http_status": 503, "percentage": {"numerator": 5, "denominator": "HUNDRED"}},
             }},
            {"name": "envoy.filters.http.router"},
        ]
        route = hcm["route_config"]["virtual_hosts"][0]["routes"][0]
        route["route"]["request_mirror_policies"] = [{
            "cluster": "shadow",
            "runtime_fraction": {"default_value": {"numerator": 2500, "denominator": "TEN_THOUSAND"}},
        }]
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        api = one_proxy(self, result.config, "/api")
        self.assertEqual(api["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, api, "grpc_web")["config"], {})
        self.assertEqual(plugin(self, result.config, api, "compression")["config"], {
            "algorithms": ["gzip"], "min_content_length": 512,
            "content_types": ["application/json", "text/plain"], "remove_accept_encoding": True,
        })
        self.assertEqual(plugin(self, result.config, api, "fault_injection")["config"], {
            "delay": {"duration_ms": 500, "percentage": 10.0},
            "abort": {"status_code": 503, "percentage": 5.0, "body": "fault filter abort"},
        })
        # Active Envoy mirrors are dropped with warning (Envoy -shadow authority vs Ferrum file-mode Host strip).
        self.assertNotIn("request_mirror", [p["plugin_name"] for p in result.config["plugin_configs"]])
        self.assertIn("envoy-mirror", codes(report, "warning"))
        # Empty runtime_fraction: {} is 0% (inert) and produces no mirror warning.
        inert_mirror = minimal_bootstrap({"path_separated_prefix": "/api"})
        inert_mirror["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["routes"][0]["route"]["request_mirror_policies"] = [
            {"cluster": "c", "runtime_fraction": {}}
        ]
        _im_res, im_rep, _ = migrate("envoy", yaml.safe_dump(inert_mirror))
        self.assertNotIn("envoy-mirror", codes(im_rep))

        # Omitted Envoy compressor remove_accept_encoding_header and min_content_length emit Envoy defaults
        # (false and 30 bytes) rather than inheriting Ferrum's defaults (true and 256 bytes); malformed UInt32Value
        # like "--1" refuses cleanly rather than crashing.
        comp_def = minimal_bootstrap({"path_separated_prefix": "/api"})
        comp_def["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "http_filters"] = [
            {"name": "envoy.filters.http.compressor",
             "typed_config": {
                 "@type": "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor",
                 "compressor_library": {"name": "gzip", "typed_config": {
                     "@type": "type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip"}},
             }},
            {"name": "envoy.filters.http.router"},
        ]
        cd_res, cd_rep, _ = migrate("envoy", yaml.safe_dump(comp_def))
        cd_cfg = plugin(self, cd_res.config, one_proxy(self, cd_res.config, "/api"), "compression")["config"]
        self.assertEqual(cd_cfg["algorithms"], ["gzip"])
        self.assertEqual(cd_cfg["min_content_length"], 30)
        self.assertIs(cd_cfg["remove_accept_encoding"], False)
        self.assertIn("application/xml", cd_cfg["content_types"])
        self.assertIn("application/grpc-web+proto", cd_cfg["content_types"])
        self.assertEqual(len(cd_cfg["content_types"]), 20)
        self.assertIn("envoy-compressor", codes(cd_rep, "warning"))
        # Explicit min_content_length: 0 also normalizes to Envoy's 30-byte default.
        comp_zero = copy.deepcopy(comp_def)
        comp_zero["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "http_filters"][0]["typed_config"]["response_direction_config"] = {
            "common_config": {"min_content_length": 0},
        }
        cz_res = migrate("envoy", yaml.safe_dump(comp_zero))[0]
        self.assertEqual(plugin(self, cz_res.config, one_proxy(self, cz_res.config, "/api"), "compression")[
            "config"]["min_content_length"], 30)
        # Inherited vhost / route_config request_mirror_policies emit envoy-mirror warnings.
        inh_mirror = minimal_bootstrap({"path_separated_prefix": "/api"})
        inh_mirror["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["request_mirror_policies"] = [{"cluster": "shadow"}]
        _ihm_res, ihm_rep, _ = migrate("envoy", yaml.safe_dump(inh_mirror))
        self.assertIn("envoy-mirror", codes(ihm_rep, "warning"))
        # Multiple compressor HTTP filters in one HCM (whether both active or one active + one disabled via
        # common_config.enabled.default_value: false) refuse fail-closed because Envoy's client-order
        # Accept-Encoding tie-breaking, inter-filter header removal, and disabled-compressor registry
        # participation cannot be proven equivalent to one Ferrum compression plugin.
        multi_comp = minimal_bootstrap({"path_separated_prefix": "/api"})
        mchcm = multi_comp["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        mchcm["http_filters"] = [
            {"name": "comp-gzip", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor",
                "compressor_library": {"name": "gzip", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip"}},
                "response_direction_config": {"common_config": {"min_content_length": 128, "content_type": ["text/plain"]}},
            }},
            {"name": "comp-br", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor",
                "compressor_library": {"name": "brotli", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.compression.brotli.compressor.v3.Brotli"}},
                "response_direction_config": {"common_config": {"min_content_length": 128, "content_type": ["text/plain"]}},
            }},
            {"name": "envoy.filters.http.router"},
        ]
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(multi_comp))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")
        disabled_sibling = copy.deepcopy(multi_comp)
        disabled_sibling["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "http_filters"][1]["typed_config"]["response_direction_config"]["common_config"]["enabled"] = {
            "default_value": False
        }
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(disabled_sibling))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")
        # Even when the active compressor has a wildcard-only content_type (omitted if alone), pairing it with
        # a disabled sibling still refuses because Envoy still registers and invokes the active filter.
        wild_plus_disabled = copy.deepcopy(disabled_sibling)
        wild_plus_disabled["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "http_filters"][0]["typed_config"]["response_direction_config"]["common_config"]["content_type"] = [
            "text/*"
        ]
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(wild_plus_disabled))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")

        for bad_min_val in ("--1", "9" * 4301):
            comp_bad_min = copy.deepcopy(comp_def)
            comp_bad_min["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
                "http_filters"][0]["typed_config"]["response_direction_config"] = {
                "common_config": {"min_content_length": {"value": bad_min_val}},
            }
            self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(comp_bad_min))[0].config, "/api")[
                "labels"]["ferrum-migration/status"], "refused", len(bad_min_val))

        # Opaque protobuf Structs (metadata.filterMetadata, typedFilterMetadata Struct Any, and node.metadata)
        # keep arbitrary keys untouched without duplicate-spelling collisions.
        opaque_meta = minimal_bootstrap({"path_separated_prefix": "/api"})
        opaque_meta["node"] = {"id": "edge-1", "metadata": {"tenantId": "a", "tenant_id": "b"}}
        opaque_meta["static_resources"]["clusters"][0]["metadata"] = {
            "filterMetadata": {"envoy.lb": {"tenantId": "a", "tenant_id": "b"}},
            "typedFilterMetadata": {
                "envoy.lb": {
                    "@type": "type.googleapis.com/google.protobuf.Struct",
                    "value": {"tenantId": "a", "tenant_id": "b"},
                }
            },
        }
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(opaque_meta))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "migrated")

        # Fail-closed regressions:
        # 1) Misnamed ext_authz, dynamic config_discovery, and jwt_authn (including camelCase protobuf JSON
        #    aliases httpFilters / typedPerFilterConfig) all refuse fail-closed; duplicate aliases raise InputError.
        for bad_filter in (
            {"name": "envoy.filters.http.grpc_web",
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz"}},
            {"name": "envoy.filters.http.grpc_web",
             "config_discovery": {"config_source": {"ads": {}}}},
            {"name": "envoy.filters.http.jwt_authn",
             "typed_config": {
                 "@type": "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication",
                 "providers": {"idp": {"issuer": "https://idp.example.test", "audiences": ["api"]}},
                 "rules": [{"match": {"prefix": "/"}, "requires": {"provider_name": "idp"}}],
             }},
        ):
            misnamed = minimal_bootstrap({"path_separated_prefix": "/api"})
            misnamed["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
                "http_filters"] = [bad_filter, {"name": "envoy.filters.http.router"}]
            self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(misnamed))[0].config, "/api")[
                "labels"]["ferrum-migration/status"], "refused")
        camel_hcm = minimal_bootstrap({"path_separated_prefix": "/api"})
        chcm_raw = camel_hcm["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        del chcm_raw["http_filters"]
        chcm_raw["httpFilters"] = [
            {"name": "envoy.filters.http.jwt_authn",
             "typedConfig": {
                 "@type": "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication",
                 "providers": {"idp": {"issuer": "https://idp.example.test", "audiences": ["api"]}},
                 "rules": [{"match": {"prefix": "/"}, "requires": {"providerName": "idp"}}],
             }},
            {"name": "envoy.filters.http.router"},
        ]
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(camel_hcm))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")
        camel_per_route = minimal_bootstrap({"path_separated_prefix": "/api"})
        cpr = camel_per_route["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        del cpr["http_filters"]
        cpr["httpFilters"] = [
            {"name": "myJwtFilter", "disabled": True,
             "typedConfig": {"@type": "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication"}},
            {"name": "envoy.filters.http.router"},
        ]
        cpr["route_config"]["virtual_hosts"][0]["routes"][0]["typedPerFilterConfig"] = {
            "myJwtFilter": {"@type": "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig"}
        }
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(camel_per_route))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")
        dup_spelling = minimal_bootstrap({"path_separated_prefix": "/api"})
        dup_spelling["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "httpFilters"] = [{"name": "envoy.filters.http.router"}]
        with self.assertRaises(InputError):
            migrate("envoy", yaml.safe_dump(dup_spelling))
        # 2) Disabled jwt_authn named with "cors" enabled via typed_per_filter_config must refuse.
        cors_jwt = minimal_bootstrap({"path_separated_prefix": "/api"})
        chcm = cors_jwt["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        chcm["http_filters"] = [
            {"name": "custom_cors_jwt", "disabled": True,
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication"}},
            {"name": "envoy.filters.http.router"},
        ]
        chcm["route_config"]["virtual_hosts"][0]["routes"][0]["typed_per_filter_config"] = {
            "custom_cors_jwt": {"@type": "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig"}
        }
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(cors_jwt))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")
        # 5) Fault filter regressions: max_active_faults: 0 and header matchers refuse; 0% fault omits only without
        #    runtime layers, and ANY fault filter (including positive delay + 0% abort) refuses under layered_runtime.
        for bad_fault in (
            {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
             "abort": {"http_status": 503, "percentage": {"numerator": 5, "denominator": "HUNDRED"}},
             "max_active_faults": 0},
            {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
             "abort": {"http_status": 503, "percentage": {"numerator": 5, "denominator": "HUNDRED"}},
             "headers": [{"name": "x-chaos", "exact_match": "1"}]},
        ):
            bf = minimal_bootstrap({"path_separated_prefix": "/api"})
            bf["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
                "http_filters"] = [
                {"name": "envoy.filters.http.fault", "typed_config": bad_fault},
                {"name": "envoy.filters.http.router"},
            ]
            bf_res = migrate("envoy", yaml.safe_dump(bf))[0]
            self.assertEqual(one_proxy(self, bf_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")
        # 0% faults (explicit numerator 0, empty {}, or denominator-only {denominator: HUNDRED}) are inert;
        # malformed explicit numerator refuses.
        for inert_pct in (
            {"numerator": 0, "denominator": "HUNDRED"},
            {},
            {"denominator": "HUNDRED"},
        ):
            zero_fault = minimal_bootstrap({"path_separated_prefix": "/api"})
            zero_fault["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
                "http_filters"] = [
                {"name": "envoy.filters.http.fault",
                 "typed_config": {
                     "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                     "abort": {"http_status": 503, "percentage": inert_pct},
                 }},
                {"name": "envoy.filters.http.router"},
            ]
            zf_res, zf_rep, _ = migrate("envoy", yaml.safe_dump(zero_fault))
            self.assertEqual(one_proxy(self, zf_res.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
            # Only the connection manager's request-header sanitization and WebSocket block remain (no
            # fault_injection).
            self.assertEqual([p["plugin_name"] for p in zf_res.config["plugin_configs"]],
                             ["request_transformer", "request_termination"])
            self.assertIn("envoy-fault-noop", codes(zf_rep, "info"))
        # Numeric protobuf enum denominator (0 -> HUNDRED) migrates cleanly, while malformed or >100%
        # (including 310-digit quoted) numerators refuse without crashing.
        num_enum_fault = minimal_bootstrap({"path_separated_prefix": "/api"})
        num_enum_fault["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "http_filters"] = [
            {"name": "envoy.filters.http.fault",
             "typed_config": {
                 "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                 "abort": {"http_status": 503, "percentage": {"numerator": 10, "denominator": 0}},
             }},
            {"name": "envoy.filters.http.router"},
        ]
        ne_res = migrate("envoy", yaml.safe_dump(num_enum_fault))[0]
        self.assertEqual(plugin(self, ne_res.config, one_proxy(self, ne_res.config, "/api"), "fault_injection")[
            "config"], {"abort": {"status_code": 503, "percentage": 10.0, "body": "fault filter abort"}})
        for bad_num in ("bad", "--1", "1" + "0" * 310):
            bad_num_fault = minimal_bootstrap({"path_separated_prefix": "/api"})
            bad_num_fault["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
                "http_filters"] = [
                {"name": "envoy.filters.http.fault",
                 "typed_config": {
                     "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                     "abort": {"http_status": 503, "percentage": {"numerator": bad_num, "denominator": "HUNDRED"}},
                 }},
                {"name": "envoy.filters.http.router"},
            ]
            self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(bad_num_fault))[0].config, "/api")[
                "labels"]["ferrum-migration/status"], "refused", bad_num[:12])
        for rt_fault in (
            {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
             "abort": {"http_status": 503, "percentage": {"numerator": 0, "denominator": "HUNDRED"}}},
            {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
             "delay": {"fixed_delay": "0.1s", "percentage": {"numerator": 10, "denominator": "HUNDRED"}},
             "abort": {"http_status": 503, "percentage": {"numerator": 0, "denominator": "HUNDRED"}}},
        ):
            rt_doc = minimal_bootstrap({"path_separated_prefix": "/api"})
            rt_doc["layered_runtime"] = {"layers": [{"name": "static", "static_layer": {}}]}
            rt_doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
                "http_filters"] = [
                {"name": "envoy.filters.http.fault", "typed_config": rt_fault},
                {"name": "envoy.filters.http.router"},
            ]
            self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(rt_doc))[0].config, "/api")[
                "labels"]["ferrum-migration/status"], "refused")
        # 6) Shadow-only CORS, route.cors override disabling credentialed vhost CORS, and wildcard-only compressor.
        shadow_cors = minimal_bootstrap({"path_separated_prefix": "/api"})
        shcm = shadow_cors["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        shcm["http_filters"].insert(0, {"name": "envoy.filters.http.cors"})
        shcm["route_config"]["virtual_hosts"][0]["cors"] = {
            "allow_origin_string_match": [{"exact": "https://app.example.test"}],
            "allow_credentials": {"value": True},
        }
        # RouteAction route.cors with filter_enabled: 0% must override the credentialed vhost CORS.
        shcm["route_config"]["virtual_hosts"][0]["routes"][0]["route"]["cors"] = {
            "allow_origin_string_match": [{"exact": "https://app.example.test"}],
            "filter_enabled": {"default_value": {"numerator": 0, "denominator": "HUNDRED"}},
            "shadow_enabled": {"default_value": {"numerator": 100, "denominator": "HUNDRED"}},
        }
        sc_res, sc_rep, _ = migrate("envoy", yaml.safe_dump(shadow_cors))
        # No cors plugin; only the connection manager's request-header sanitization and WebSocket block remain.
        self.assertEqual([p["plugin_name"] for p in sc_res.config["plugin_configs"]],
                         ["request_transformer", "request_termination"])
        self.assertIn("envoy-cors-inactive", codes(sc_rep, "info"))
        # A single wildcard-only Envoy compressor refuses fail-closed (Envoy still compresses responses without
        # Content-Type and can strip Accept-Encoding via remove_accept_encoding_header: true).
        wild_comp = minimal_bootstrap({"path_separated_prefix": "/api"})
        wild_comp["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "http_filters"].insert(0, {
                "name": "envoy.filters.http.compressor",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor",
                    "compressor_library": {"name": "gzip", "typed_config": {
                        "@type": "type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip"}},
                    "response_direction_config": {
                        "common_config": {"content_type": ["text/*"]},
                        "remove_accept_encoding_header": True,
                    },
                },
            })
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(wild_comp))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")
        # 7) Envoy cors_filter.cc precedence regressions:
        #    (A) vhost FilterConfig{disabled: true} disables CORS even when a stale legacy route.cors exists.
        #    (B) route_config typed CorsPolicy overrides stale legacy route.cors.
        #    (C) route typed CorsPolicy inherits narrower allow_methods from vhost typed CorsPolicy.
        dis_cors = minimal_bootstrap({"path_separated_prefix": "/api"})
        dhcm = dis_cors["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        dhcm["http_filters"].insert(0, {"name": "envoy.filters.http.cors"})
        dhcm["route_config"]["virtual_hosts"][0]["typed_per_filter_config"] = {
            "envoy.filters.http.cors": {
                "@type": "type.googleapis.com/envoy.config.route.v3.FilterConfig",
                "disabled": True,
            }
        }
        dhcm["route_config"]["virtual_hosts"][0]["routes"][0]["route"]["cors"] = {
            "allow_origin_string_match": [{"exact": "https://partner.example.net"}],
            "allow_credentials": {"value": True},
        }
        dis_res, dis_rep, _ = migrate("envoy", yaml.safe_dump(dis_cors))
        self.assertEqual([p["plugin_name"] for p in dis_res.config["plugin_configs"]],
                         ["request_transformer", "request_termination"])
        self.assertIn("envoy-cors-inactive", codes(dis_rep, "info"))

        typed_over_legacy = minimal_bootstrap({"path_separated_prefix": "/api"})
        thcm = typed_over_legacy["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        thcm["http_filters"].insert(0, {"name": "envoy.filters.http.cors"})
        thcm["route_config"]["typed_per_filter_config"] = {
            "envoy.filters.http.cors": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                "allow_origin_string_match": [{"exact": "https://app.example.com"}],
                "allow_methods": "GET",
            }
        }
        thcm["route_config"]["virtual_hosts"][0]["routes"][0]["route"]["cors"] = {
            "allow_origin_string_match": [{"exact": "https://partner.example.net"}],
            "allow_credentials": {"value": True},
        }
        tol_res, _tol_rep, _ = migrate("envoy", yaml.safe_dump(typed_over_legacy))
        tol_cors = plugin(self, tol_res.config, one_proxy(self, tol_res.config, "/api"), "cors")["config"]
        self.assertEqual(tol_cors["allowed_origins"], [{"exact": "https://app.example.com"}])
        self.assertEqual(tol_cors["allowed_methods"], ["GET"])
        self.assertEqual(tol_cors["unmatched_preflights"], "forward")
        self.assertNotIn("allowed_headers", tol_cors)
        self.assertNotIn("max_age", tol_cors)
        self.assertFalse(tol_cors.get("allow_credentials", False))

        typed_inherit = copy.deepcopy(typed_over_legacy)
        ihcm = typed_inherit["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        ihcm["route_config"]["virtual_hosts"][0]["routes"][0]["typed_per_filter_config"] = {
            "envoy.filters.http.cors": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                "allow_origin_string_match": [{"exact": "https://route.example.com"}],
            }
        }
        ti_res, _ti_rep, _ = migrate("envoy", yaml.safe_dump(typed_inherit))
        ti_cors = plugin(self, ti_res.config, one_proxy(self, ti_res.config, "/api"), "cors")["config"]
        self.assertEqual(ti_cors["allowed_origins"], [{"exact": "https://route.example.com"}])
        self.assertEqual(ti_cors["allowed_methods"], ["GET"])
        self.assertEqual(ti_cors["unmatched_preflights"], "forward")

        # (D) Inherited allow_credentials: true combined with non-boundary prefix, regex origin (PSL-sensitive), or
        #     wildcard '*' in allow_methods / allow_headers / expose_headers refuses; non-credentialed allow_headers:
        #     "*" emits ["*", "authorization"] for Fetch bearer-token preflights; duplicate cors filters refuse.
        for bad_override in (
            {"allow_origin_string_match": [{"prefix": "https://preview.example.test"}]},
            {"allow_origin_string_match": [{"safe_regex": {"regex": r"https://.*\.vercel\.app"}}]},
            {"allow_origin_string_match": [{"safe_regex": {"regex": r"https://[a-z]{2,}\.com"}}]},
            {"allow_origin_string_match": [{"exact": "https://app.example.test"}], "allow_methods": "*"},
            {"allow_origin_string_match": [{"exact": "https://app.example.test"}], "allow_headers": "*"},
            {"allow_origin_string_match": [{"exact": "https://app.example.test"}], "expose_headers": "*"},
        ):
            cred_bad = copy.deepcopy(typed_inherit)
            ch = cred_bad["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
            ch["route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"]["allow_credentials"] = {"value": True}
            ch["route_config"]["virtual_hosts"][0]["routes"][0]["typed_per_filter_config"]["envoy.filters.http.cors"] = {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                **bad_override,
            }
            cp_res, _cp_rep, _ = migrate("envoy", yaml.safe_dump(cred_bad))
            self.assertEqual(one_proxy(self, cp_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")

        non_cred_star = copy.deepcopy(typed_over_legacy)
        nc_hcm = non_cred_star["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        nc_hcm["route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"]["allow_headers"] = "*"
        nc_res, _nc_rep, _ = migrate("envoy", yaml.safe_dump(non_cred_star))
        nc_cors = plugin(self, nc_res.config, one_proxy(self, nc_res.config, "/api"), "cors")["config"]
        self.assertEqual(nc_cors["allowed_headers"], ["*", "authorization"])

        # Mixed ("*, X-Trace") and padded (" * ") allow_headers must NOT add authorization;
        # max_age at u64::MAX migrates while u64::MAX + 1 omits/refuses cleanly.
        for raw_hdrs, expected_hdrs in (("*, X-Trace", ["*", "X-Trace"]), (" * ", ["*"])):
            nc_hcm["route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"]["allow_headers"] = raw_hdrs
            mix_res, _mix_rep, _ = migrate("envoy", yaml.safe_dump(non_cred_star))
            mix_cors = plugin(self, mix_res.config, one_proxy(self, mix_res.config, "/api"), "cors")["config"]
            self.assertEqual(mix_cors["allowed_headers"], expected_hdrs, raw_hdrs)
        max_ok = copy.deepcopy(non_cred_star)
        mo_cors = max_ok["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"]
        mo_cors["max_age"] = "18446744073709551615"
        self.assertEqual(plugin(self, migrate("envoy", yaml.safe_dump(max_ok))[0].config,
                                one_proxy(self, migrate("envoy", yaml.safe_dump(max_ok))[0].config, "/api"),
                                "cors")["config"]["max_age"], 18446744073709551615)
        mo_cors["max_age"] = "18446744073709551616"
        over_res, _over_rep, _ = migrate("envoy", yaml.safe_dump(max_ok))
        self.assertEqual(one_proxy(self, over_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")
        self.assertFalse(any(p["plugin_name"] == "cors" for p in over_res.config["plugin_configs"]))
        for bad_rx in (
            r"https://(a(b(c(d(e(f(g(h(i(j(app\.example\.test)))))))))))",
            r"x|a(?:x|a(?:x|a(?:x|a(?:x|a(?:x|ab+)+)+)+)+)+",
            r"^https://(?:[a])" + "(?:" * 26 + "pp" + ")" * 26 + r"\.example\.test$",
            "https://portal(?:" + "[ab]01" * 70 + "){0,64}[.]example[.]test",
            "https://(?:a|" + "()" * 200 + r"b){64}\.example\.test",
            r"^https://{tenant}\.example\.test$",
            r"^https://a{,3}\.example\.test$",
            r"^https://.{64}.{64}\.example\.test$",
            r"^https://a{5000}\.example\.test$",
            r"^https://a{5000000000}\.example\.test$",
            r"^https://[a[]\.example\.test$",
            r"^https://[\<]app\.example\.test$",
            r"^https://\<app\.example\.test$",
            r"^https://[\b]app\.example\.test$",
        ):
            with self.subTest(regex=bad_rx):
                nc_hcm["route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"][
                    "allow_origin_string_match"] = [{"safe_regex": {"regex": bad_rx}}]
                nest_res, _nest_rep, _ = migrate("envoy", yaml.safe_dump(non_cred_star))
                self.assertEqual(one_proxy(self, nest_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")
                self.assertFalse(any(p["plugin_name"] == "cors" for p in nest_res.config["plugin_configs"]))
        # Active Envoy CORS with ignoreCase (even uncredentialed + forward_not_matching_preflights: false)
        # refuses fail-closed rather than dropping CORS and forwarding preflights to the backend.
        nc_hcm["route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"][
            "allow_origin_string_match"] = [{"exact": "https://APP.example.test", "ignoreCase": True}]
        nc_hcm["route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"][
            "forward_not_matching_preflights"] = {"value": False}
        ic_res, _ic_rep, _ = migrate("envoy", yaml.safe_dump(non_cred_star))
        self.assertEqual(one_proxy(self, ic_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")
        self.assertFalse(any(p["plugin_name"] == "cors" for p in ic_res.config["plugin_configs"]))
        del nc_hcm["route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"][
            "forward_not_matching_preflights"]
        for cred_bad_matcher in (
            {"exact": "https://APP.example.test", "ignoreCase": True},
            {"exact": "*"},
        ):
            cred_ic = copy.deepcopy(non_cred_star)
            ci_cors = cred_ic["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
                "route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"]
            ci_cors["allow_headers"] = "X-Trace"
            ci_cors["allow_credentials"] = {"value": True}
            ci_cors["allow_origin_string_match"] = [cred_bad_matcher]
            self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(cred_ic))[0].config, "/api")[
                "labels"]["ferrum-migration/status"], "refused")
        nc_hcm["route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"][
            "allow_origin_string_match"] = [{"safe_regex": {"regex": r"^https://([a-z0-9-]+\.)?example\.test$"}}]
        ok_rx_res, _ok_rx_rep, _ = migrate("envoy", yaml.safe_dump(non_cred_star))
        self.assertEqual(plugin(self, ok_rx_res.config, one_proxy(self, ok_rx_res.config, "/api"), "cors")["config"][
            "allowed_origins"], [{"regex": r"^https://([a-z0-9-]+\.)?example\.test$"}])

        # Fault ordered BEFORE cors in http_filters refuses (Envoy aborts preflight before CORS),
        # whereas cors before fault migrates cleanly.
        for order_label, filters, expected_status in (
            ("fault-before-cors", [
                {"name": "envoy.filters.http.fault",
                 "typed_config": {
                     "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                     "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}},
                 }},
                {"name": "envoy.filters.http.cors"},
                {"name": "envoy.filters.http.router"},
            ], "refused"),
            ("cors-before-fault", [
                {"name": "envoy.filters.http.cors"},
                {"name": "envoy.filters.http.fault",
                 "typed_config": {
                     "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                     "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}},
                 }},
                {"name": "envoy.filters.http.router"},
            ], "migrated"),
        ):
            with self.subTest(order=order_label):
                fc_doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                fc_hcm = fc_doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
                fc_hcm["http_filters"] = filters
                fc_hcm["route_config"]["typed_per_filter_config"] = {
                    "envoy.filters.http.cors": {
                        "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                        "allow_origin_string_match": [{"exact": "https://app.example.test"}],
                    }
                }
                fc_res = migrate("envoy", yaml.safe_dump(fc_doc))[0]
                self.assertEqual(one_proxy(self, fc_res.config, "/api")["labels"]["ferrum-migration/status"],
                                 expected_status)

        two_cors = minimal_bootstrap({"path_separated_prefix": "/api"})
        tchcm = two_cors["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        tchcm["http_filters"] = [
            {"name": "cors-a", "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.Cors"}},
            {"name": "cors-b", "disabled": True,
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.Cors"}},
            {"name": "envoy.filters.http.router"},
        ]
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(two_cors))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")

        # (E) Active HCM fault filter on direct_response or HTTP-to-HTTPS redirect refuses (never folded away),
        #     and multiple fault filters in one HCM refuse (so disabling fault-b cannot erase fault-a).
        fault_term = minimal_bootstrap({"path": "/healthz"})
        fhcm = fault_term["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        fhcm["http_filters"] = [
            {"name": "envoy.filters.http.fault",
             "typed_config": {
                 "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                 "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}},
             }},
            {"name": "envoy.filters.http.router"},
        ]
        fhcm["route_config"]["virtual_hosts"][0]["routes"] = [
            {"name": "dr", "match": {"path": "/healthz"}, "direct_response": {"status": 200}},
            {"name": "redir", "match": {"prefix": "/"}, "redirect": {"https_redirect": True}},
        ]
        ft_res, _ft_rep, _ = migrate("envoy", yaml.safe_dump(fault_term))
        self.assertEqual(one_proxy(self, ft_res.config, "=/healthz")["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, ft_res.config, "/")["labels"]["ferrum-migration/status"], "refused")
        # Pure HTTP-to-HTTPS redirect vhost under an active fault is refused rather than silently folded away.
        fhcm["route_config"]["virtual_hosts"][0]["routes"] = [
            {"name": "redir", "match": {"prefix": "/"}, "redirect": {"https_redirect": True}},
        ]
        fr_res, _fr_rep, _ = migrate("envoy", yaml.safe_dump(fault_term))
        self.assertEqual(one_proxy(self, fr_res.config, "/")["labels"]["ferrum-migration/status"], "refused")
        # Two fault filters (fault-a active, fault-b disabled on route) refuse the whole HCM.
        two_faults = minimal_bootstrap({"path": "/healthz"})
        tfhcm = two_faults["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        tfhcm["http_filters"] = [
            {"name": "fault-a",
             "typed_config": {
                 "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                 "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}},
             }},
            {"name": "fault-b", "disabled": True,
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault"}},
            {"name": "envoy.filters.http.router"},
        ]
        tfhcm["route_config"]["virtual_hosts"][0]["routes"][0]["typed_per_filter_config"] = {
            "fault-b": {"@type": "type.googleapis.com/envoy.config.route.v3.FilterConfig", "disabled": True}
        }
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(two_faults))[0].config, "=/healthz")[
            "labels"]["ferrum-migration/status"], "refused")


        # A route that disables an untranslatable vhost fault (raw or wrapped in FilterConfig.config) or
        # an untranslatable HCM fault via FilterConfig{disabled: true} migrates cleanly; grpc_web ordered
        # before fault with explicit grpc_status refuses; origin regex matching literal '*' normalizes to
        # ['*'] when uncredentialed and refuses when credentialed.
        for label, hcm_fault_cfg, vhost_fault_cfg in (
            ("raw-vhost-fault",
             {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault"},
             {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
              "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}},
              "headers": [{"name": "x-chaos", "exact_match": "1"}]}),
            ("wrapped-vhost-fault",
             {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault"},
             {"@type": "type.googleapis.com/envoy.config.route.v3.FilterConfig",
              "config": {
                  "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                  "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}},
                  "headers": [{"name": "x-chaos", "exact_match": "1"}],
              }}),
            ("untranslatable-hcm-fault",
             {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
              "abort": {"http_status": 503, "percentage": {"numerator": 100, "denominator": "HUNDRED"}},
              "headers": [{"name": "x-chaos", "exact_match": "1"}]},
             None),
        ):
            with self.subTest(fault_disable=label):
                dis_fault = minimal_bootstrap({"path_separated_prefix": "/api"})
                dfhcm = dis_fault["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
                dfhcm["http_filters"] = [
                    {"name": "envoy.filters.http.fault", "typed_config": hcm_fault_cfg},
                    {"name": "envoy.filters.http.router"},
                ]
                if vhost_fault_cfg is not None:
                    dfhcm["route_config"]["virtual_hosts"][0]["typed_per_filter_config"] = {
                        "envoy.filters.http.fault": vhost_fault_cfg,
                    }
                dfhcm["route_config"]["virtual_hosts"][0]["routes"][0]["typed_per_filter_config"] = {
                    "envoy.filters.http.fault": {
                        "@type": "type.googleapis.com/envoy.config.route.v3.FilterConfig",
                        "disabled": True,
                    }
                }
                df_res = migrate("envoy", yaml.safe_dump(dis_fault))[0]
                self.assertEqual(one_proxy(self, df_res.config, "/api")["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual([p["plugin_name"] for p in df_res.config["plugin_configs"]],
                                 ["request_transformer", "request_termination"])

        gw_fault = minimal_bootstrap({"path_separated_prefix": "/api"})
        gfhcm = gw_fault["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        gfhcm["http_filters"] = [
            {"name": "envoy.filters.http.grpc_web",
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb"}},
            {"name": "envoy.filters.http.fault",
             "typed_config": {
                 "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                 "abort": {"grpc_status": 7, "percentage": {"numerator": 100, "denominator": "HUNDRED"}},
             }},
            {"name": "envoy.filters.http.router"},
        ]
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(gw_fault))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")
        # Standalone gRPC-status fault (without grpc_web ahead of it) emits HTTP status_code 200 matching Envoy.
        grpc_fault = copy.deepcopy(gw_fault)
        grpc_fault["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "http_filters"].pop(0)
        gf_res = migrate("envoy", yaml.safe_dump(grpc_fault))[0]
        self.assertEqual(plugin(self, gf_res.config, one_proxy(self, gf_res.config, "/api"), "fault_injection")[
            "config"], {"abort": {"status_code": 200, "grpc_status": 7, "percentage": 100.0,
                                  "body": "fault filter abort"}})
        # HCM local_reply_config refuses routes with active fault aborts, direct_response, or redirects.
        lr_fault = copy.deepcopy(grpc_fault)
        lr_fault["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "local_reply_config"] = {"body_format": {"text_format": "custom"}}
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(lr_fault))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")
        lr_local = minimal_bootstrap({"path": "/healthz"})
        llhcm = lr_local["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        llhcm["local_reply_config"] = {"body_format": {"json_format": {"msg": "%LOCAL_REPLY_BODY%"}}}
        llhcm["route_config"]["virtual_hosts"][0]["routes"] = [
            {"name": "dr", "match": {"path": "/healthz"}, "direct_response": {"status": 200}},
            {"name": "redir", "match": {"prefix": "/"}, "redirect": {"https_redirect": True}},
        ]
        ll_res, ll_rep, _ = migrate("envoy", yaml.safe_dump(lr_local))
        self.assertEqual(one_proxy(self, ll_res.config, "=/healthz")["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, ll_res.config, "/")["labels"]["ferrum-migration/status"], "refused")
        self.assertIn("envoy-local-reply", codes(ll_rep, "warning"))

        for star_pattern in (r"\*", r"\x{2a}", r"\Q*\E", r"(?:a?|\*?){30}"):
            with self.subTest(star_pattern=star_pattern):
                star_rx = minimal_bootstrap({"path_separated_prefix": "/api"})
                srhcm = star_rx["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
                srhcm["http_filters"] = [{"name": "envoy.filters.http.cors"}, {"name": "envoy.filters.http.router"}]
                srhcm["route_config"]["typed_per_filter_config"] = {
                    "envoy.filters.http.cors": {
                        "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                        "allow_origin_string_match": [{"safe_regex": {"regex": star_pattern}}],
                        "allow_credentials": {"value": False},
                    }
                }
                sr_res = migrate("envoy", yaml.safe_dump(star_rx))[0]
                self.assertEqual(plugin(self, sr_res.config, one_proxy(self, sr_res.config, "/api"), "cors")["config"][
                    "allowed_origins"], ["*"])
                srhcm["route_config"]["typed_per_filter_config"]["envoy.filters.http.cors"]["allow_credentials"] = {
                    "value": True
                }
                self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(star_rx))[0].config, "/api")[
                    "labels"]["ferrum-migration/status"], "refused")
        # Divergent/unsupported RE2/Python syntax and over-budget repetitions refuse (never turn into allow-all);
        # linear-time star probe evaluates backtracking-heavy valid Rust regexes without hanging, and escaped
        # backslash before x{2a} ([\\x{2a}]) must NOT match literal '*'.
        for probe_err_pattern in (r".{,64}", r"(?=\*)\*", r"(?:a?|b?){100}x", r"\*{01}", r"\*{\x{31}}",
                                  r"\*{\Q1\E}", r"\x{D800}"):
            with self.subTest(probe_err=probe_err_pattern):
                pe_doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                pehcm = pe_doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
                pehcm["http_filters"] = [{"name": "envoy.filters.http.cors"}, {"name": "envoy.filters.http.router"}]
                pehcm["route_config"]["typed_per_filter_config"] = {
                    "envoy.filters.http.cors": {
                        "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                        "allow_origin_string_match": [{"safe_regex": {"regex": probe_err_pattern}}],
                        "allow_credentials": {"value": False},
                    }
                }
                self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(pe_doc))[0].config, "/api")[
                    "labels"]["ferrum-migration/status"], "refused")
        # More than 64 origin matchers refuse immediately (even if exact '*' is present) before probing.
        many_doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        mhcm = many_doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        mhcm["http_filters"] = [{"name": "envoy.filters.http.cors"}, {"name": "envoy.filters.http.router"}]
        mhcm["route_config"]["typed_per_filter_config"] = {
            "envoy.filters.http.cors": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                "allow_origin_string_match": [{"exact": "*"}] + [{"exact": f"https://o{i}.example.test"} for i in range(64)],
                "allow_credentials": {"value": False},
            }
        }
        self.assertEqual(one_proxy(self, migrate("envoy", yaml.safe_dump(many_doc))[0].config, "/api")[
            "labels"]["ferrum-migration/status"], "refused")
        # Inherited allow_private_network_access maps to allow_private_network, and routes sharing the same
        # effective Envoy CORS policy deduplicate into one proxy_group PluginConfig.
        pna_doc = minimal_bootstrap({"path_separated_prefix": "/a"})
        pna_hcm = pna_doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        pna_hcm["http_filters"] = [{"name": "envoy.filters.http.cors"}, {"name": "envoy.filters.http.router"}]
        pna_hcm["route_config"]["typed_per_filter_config"] = {
            "envoy.filters.http.cors": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                "allow_origin_string_match": [{"exact": "https://app.example.test"}],
                "allow_private_network_access": {"value": True},
            }
        }
        pna_hcm["route_config"]["virtual_hosts"][0]["routes"].append(
            {"name": "r2", "match": {"path_separated_prefix": "/b"}, "route": {"cluster": "c"}}
        )
        pna_res = migrate("envoy", yaml.safe_dump(pna_doc))[0]
        cors_pcs = [pc for pc in pna_res.config["plugin_configs"] if pc["plugin_name"] == "cors"]
        self.assertEqual(len(cors_pcs), 1)
        self.assertEqual(cors_pcs[0]["scope"], "proxy_group")
        self.assertIs(cors_pcs[0]["config"]["allow_private_network"], True)
        for non_star_rx in (r"(?:a?|b?){30}x", r"a?" * 30 + "x", r"^https://([a-z0-9-]+\.)*example\.com$", r"[\\x{2a}]"):
            with self.subTest(non_star=non_star_rx):
                ns_doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                nshcm = ns_doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
                nshcm["http_filters"] = [{"name": "envoy.filters.http.cors"}, {"name": "envoy.filters.http.router"}]
                nshcm["route_config"]["typed_per_filter_config"] = {
                    "envoy.filters.http.cors": {
                        "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                        "allow_origin_string_match": [{"safe_regex": {"regex": non_star_rx}}],
                        "allow_credentials": {"value": False},
                    }
                }
                ns_res = migrate("envoy", yaml.safe_dump(ns_doc))[0]
                ns_p = one_proxy(self, ns_res.config, "/api")
                self.assertEqual(ns_p["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(plugin(self, ns_res.config, ns_p, "cors")["config"]["allowed_origins"],
                                 [{"regex": non_star_rx}])

        # Pure plaintext redirect vhost alongside a plaintext wildcard vhost stays as a refused placeholder so
        # plaintext traffic for the redirected host cannot fall through to the wildcard backend.
        mixed_redir = minimal_bootstrap({"prefix": "/"})
        mrhcm = mixed_redir["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        mrhcm["route_config"]["virtual_hosts"] = [
            {"name": "redir_vh", "domains": ["secure.example.test"],
             "routes": [{"name": "r", "match": {"prefix": "/"}, "redirect": {"https_redirect": True}}]},
            {"name": "catchall_vh", "domains": ["*"],
             "routes": [{"name": "c", "match": {"prefix": "/"}, "route": {"cluster": "c"}}]},
        ]
        mr_res = migrate("envoy", yaml.safe_dump(mixed_redir))[0]
        self.assertEqual(one_proxy(self, mr_res.config, None, "secure.example.test")["labels"][
            "ferrum-migration/status"], "refused")
        self.assertEqual(proxies(mr_res.config, "~/.*", "secure.example.test"), [])
        catchall = [p for p in proxies(mr_res.config, "/") if "hosts" not in p]
        self.assertEqual(len(catchall), 1)
        self.assertEqual(catchall[0]["labels"]["ferrum-migration/status"], "migrated")

        # Custom port_redirect (9443) alongside a live HTTPS listener does NOT fold away; it refuses fail-closed.
        port_redir = minimal_bootstrap({"prefix": "/"})
        port_redir["static_resources"]["listeners"] = [
            {
                "name": "plain",
                "address": {"socket_address": {"address": "0.0.0.0", "port_value": 80}},
                "filter_chains": [{"filters": [{
                    "name": "envoy.filters.network.http_connection_manager",
                    "typed_config": {
                        "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                        "stat_prefix": "plain",
                        "http_filters": [{"name": "envoy.filters.http.router"}],
                        "route_config": {"virtual_hosts": [{
                            "name": "redir_vh", "domains": ["app.example.test"],
                            "routes": [{"name": "r", "match": {"prefix": "/"},
                                        "redirect": {"https_redirect": True, "port_redirect": 9443}}],
                        }]},
                    },
                }]}],
            },
            {
                "name": "tls",
                "address": {"socket_address": {"address": "0.0.0.0", "port_value": 443}},
                "filter_chains": [{
                    "transport_socket": {
                        "name": "envoy.transport_sockets.tls",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                            "common_tls_context": {"tls_certificates": [{
                                "certificate_chain": {"filename": "/etc/certs/tls.crt"},
                                "private_key": {"filename": "/etc/certs/tls.key"},
                            }]},
                        },
                    },
                    "filters": [{
                        "name": "envoy.filters.network.http_connection_manager",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                            "stat_prefix": "tls",
                            "http_filters": [{"name": "envoy.filters.http.router"}],
                            "route_config": {"virtual_hosts": [{
                                "name": "tls_vh", "domains": ["app.example.test"],
                                "routes": [{"name": "api", "match": {"path_separated_prefix": "/api"},
                                            "route": {"cluster": "c"}}],
                            }]},
                        },
                    }],
                }],
            },
        ]
        pr_res, pr_rep, _ = migrate("envoy", yaml.safe_dump(port_redir))
        self.assertNotIn("envoy-https-redirect", codes(pr_rep, "info"))
        self.assertIn("route-refused", codes(pr_rep, "error"))
        # Plaintext listener is disabled on the HTTPS-only profile, so its root placeholder is pruned rather than
        # overriding the HTTPS virtual host's 404 scope-default closure.
        self.assertEqual(proxies(pr_res.config, "/", "app.example.test"), [])
        self.assertEqual(one_proxy(self, pr_res.config, None, "app.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")
        # port_redirect: 0 (proto3 unset) folds cleanly alongside live HTTPS, whereas an active buffer filter
        # (which can locally return 413 before the redirect) prevents folding.
        zero_redir = copy.deepcopy(port_redir)
        zero_redir["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["routes"][0]["redirect"]["port_redirect"] = 0
        zr_res, zr_rep, _ = migrate("envoy", yaml.safe_dump(zero_redir))
        self.assertTrue(zr_res.tls_only)
        self.assertIn("envoy-https-redirect", codes(zr_rep, "info"))
        buf_redir = copy.deepcopy(zero_redir)
        buf_redir["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "http_filters"] = [
            {"name": "envoy.filters.http.buffer",
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer",
                              "max_request_bytes": {"value": 1024}}},
            {"name": "envoy.filters.http.router"},
        ]
        br_res, br_rep, _ = migrate("envoy", yaml.safe_dump(buf_redir))
        self.assertNotIn("envoy-https-redirect", codes(br_rep, "info"))
        self.assertIn("route-refused", codes(br_rep, "error"))
        self.assertEqual(one_proxy(self, br_res.config, None, "app.example.test")["labels"][
            "ferrum-migration/status"], "scope-default")
        # Active buffer filter (including wrapped {value: N}) also refuses static redirects and direct_response routes.
        buf_static = minimal_bootstrap({"path": "/old"})
        bshcm = buf_static["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        bshcm["http_filters"] = [
            {"name": "envoy.filters.http.buffer",
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer",
                              "max_request_bytes": {"value": 1024}}},
            {"name": "envoy.filters.http.router"},
        ]
        bshcm["route_config"]["virtual_hosts"][0]["routes"] = [
            {"name": "static_redir", "match": {"path": "/old"},
             "redirect": {"scheme_redirect": "https", "host_redirect": "new.example.test",
                          "path_redirect": "/new", "strip_query": True}},
            {"name": "direct_ok", "match": {"path": "/healthz"},
             "direct_response": {"status": 200, "body": {"inline_string": "ok"}}},
        ]
        bs_res = migrate("envoy", yaml.safe_dump(buf_static))[0]
        self.assertEqual(one_proxy(self, bs_res.config, "=/old")["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(one_proxy(self, bs_res.config, "=/healthz")["labels"]["ferrum-migration/status"], "refused")
        # Multiple Unicode \w shorthands exceed Ferrum's 64 KiB CORS regex compilation limit -> refused.
        w_cors = minimal_bootstrap({"path_separated_prefix": "/cors-w"})
        whcm = w_cors["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        whcm["http_filters"] = [{"name": "envoy.filters.http.cors"}, {"name": "envoy.filters.http.router"}]
        whcm["route_config"]["virtual_hosts"][0]["routes"][0]["typed_per_filter_config"] = {
            "envoy.filters.http.cors": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                "allow_credentials": {"value": False},
                "allow_origin_string_match": [{"safe_regex": {"regex": r"https://\w\.\w\.\w\.example\.test"}}],
            }
        }
        w_res = migrate("envoy", yaml.safe_dump(w_cors))[0]
        self.assertEqual(one_proxy(self, w_res.config, "/cors-w")["labels"]["ferrum-migration/status"], "refused")
        # Two \d shorthands stay well under Ferrum's 64 KiB CORS regex compilation limit -> migrated.
        d_cors = copy.deepcopy(w_cors)
        d_cors["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["routes"][0]["typed_per_filter_config"]["envoy.filters.http.cors"][
            "allow_origin_string_match"] = [{"safe_regex": {"regex": r"https://app\d+\.example\.com:\d+"}}]
        d_res = migrate("envoy", yaml.safe_dump(d_cors))[0]
        self.assertEqual(one_proxy(self, d_res.config, "/cors-w")["labels"]["ferrum-migration/status"], "migrated")

    def test_tls_only_plaintext_exact_and_case_insensitive_routes_do_not_shadow_or_poison_https(self):
        # Plaintext named exact =/extra (including case_sensitive: false) must neither poison a live HTTPS catch-all
        # '/' nor shadow a live HTTPS named or wildcard '/' route in --tls-only mode.
        for tls_domains in (["*"], ["plain.example.test"], ["*.example.test"]):
            with self.subTest(tls_domains=tls_domains):
                doc = {
                    "static_resources": {
                        "clusters": [{
                            "name": "c", "type": "STRICT_DNS",
                            "load_assignment": {"endpoints": [{"lb_endpoints": [{
                                "endpoint": {"address": {"socket_address": {"address": "app.internal", "port_value": 8080}}}
                            }]}]},
                        }],
                        "listeners": [
                            {
                                "name": "http",
                                "address": {"socket_address": {"address": "0.0.0.0", "port_value": 80}},
                                "filter_chains": [{"filters": [{
                                    "name": "envoy.filters.network.http_connection_manager",
                                    "typed_config": {
                                        "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                                        "stat_prefix": "http",
                                        "http_filters": [{"name": "envoy.filters.http.router"}],
                                        "route_config": {"virtual_hosts": [{
                                            "name": "plain_vh", "domains": ["plain.example.test"],
                                            "routes": [{"name": "extra", "match": {"path": "/extra", "case_sensitive": False},
                                                        "route": {"cluster": "c"}}],
                                        }]},
                                    },
                                }]}],
                            },
                            {
                                "name": "tls",
                                "address": {"socket_address": {"address": "0.0.0.0", "port_value": 443}},
                                "filter_chains": [{
                                    "transport_socket": {
                                        "name": "envoy.transport_sockets.tls",
                                        "typed_config": {
                                            "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                                            "common_tls_context": {"tls_certificates": [{
                                                "certificate_chain": {"filename": "/etc/certs/tls.crt"},
                                                "private_key": {"filename": "/etc/certs/tls.key"},
                                            }]},
                                        },
                                    },
                                    "filters": [{
                                        "name": "envoy.filters.network.http_connection_manager",
                                        "typed_config": {
                                            "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                                            "stat_prefix": "tls",
                                            "http_filters": [{"name": "envoy.filters.http.router"}],
                                            "route_config": {"virtual_hosts": [{
                                                "name": "tls_vh", "domains": tls_domains,
                                                "routes": [{"name": "root", "match": {"prefix": "/"}, "route": {"cluster": "c"}}],
                                            }]},
                                        },
                                    }],
                                }],
                            },
                        ],
                    }
                }
                res, _rep, _ = migrate("envoy", yaml.safe_dump(doc), tls_only=True)
                assert_structurally_valid(self, res.config)
                self.assertEqual(proxies(res.config, "=/extra"), [])
                root_p = one_proxy(self, res.config, "/")
                self.assertEqual(root_p["labels"]["ferrum-migration/status"], "migrated")

    def test_poison_key_distinguishes_prefix_semantics_in_both_route_orders(self):
        # Two header-conditional /api routes (one path_separated_prefix, one string prefix) followed by exact /apix:
        # putting the segment-prefix route first must NEVER collapse the string-prefix route into it and leave /apix live.
        seg_route = {
            "name": "seg-hdr",
            "match": {"path_separated_prefix": "/api", "headers": [{"name": "x-env", "exact_match": "a"}]},
            "route": {"cluster": "c"},
        }
        str_route = {
            "name": "str-hdr",
            "match": {"prefix": "/api", "headers": [{"name": "x-env", "exact_match": "b"}]},
            "route": {"cluster": "c"},
        }
        exact_apix = {
            "name": "exact-apix",
            "match": {"path": "/apix"},
            "route": {"cluster": "c"},
        }
        for label, routes in (
            ("segment-before-string", [seg_route, str_route, exact_apix]),
            ("string-before-segment", [str_route, seg_route, exact_apix]),
        ):
            with self.subTest(label):
                doc = minimal_bootstrap({"prefix": "/"})
                hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
                hcm["route_config"]["virtual_hosts"][0]["routes"] = routes
                res, _rep, _ = migrate("envoy", yaml.safe_dump(doc))
                self.assertEqual(
                    one_proxy(self, res.config, "=/apix")["labels"]["ferrum-migration/status"],
                    "refused",
                )


class EnvoyWeightedPoolIdentityTest(unittest.TestCase):
    """#37: an unnamed route's generated name (`<vhost>-route-1`) can equal another route's explicit name; each
    route must still keep its own weighted pool."""

    def _pools(self, second_name):
        def cluster(name, address):
            return {"name": name, "type": "STATIC", "load_assignment": {"endpoints": [{"lb_endpoints": [
                {"endpoint": {"address": {"socket_address": {"address": address, "port_value": 80}}}}]}]}}

        def split(first, second):
            return {"weighted_clusters": {"clusters": [{"name": first, "weight": 50}, {"name": second, "weight": 50}]}}

        doc = minimal_bootstrap({"prefix": "/"})
        vhost = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]
        vhost["name"] = "app"
        vhost["routes"] = [{"match": {"path": "/catalog"}, "route": split("a", "b")},
                           {"name": second_name, "match": {"path": "/cart"}, "route": split("c", "d")}]
        doc["static_resources"]["clusters"] = [cluster("a", "10.0.0.1"), cluster("b", "10.0.0.2"),
                                               cluster("c", "10.0.0.3"), cluster("d", "10.0.0.4")]
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertFalse(report.has_errors)
        pools = {}
        for path in ("/catalog", "/cart"):
            proxy = one_proxy(self, result.config, "=" + path)
            self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
            pools[path] = sorted(t["host"] for t in upstream_of(result.config, proxy)["targets"])
        return pools

    def test_route_named_like_a_generated_name_keeps_both_pools(self):
        expected = {"/catalog": ["10.0.0.1", "10.0.0.2"], "/cart": ["10.0.0.3", "10.0.0.4"]}
        for name in ("app-route-1", "cart"):
            with self.subTest(name=name):
                self.assertEqual(self._pools(name), expected)

    def test_identical_splits_share_one_pool_and_stay_equivalent(self):
        # /apix reaches the / fallback in Envoy and Ferrum alike when both routes forward the same way, whatever the
        # second route is called, so no fail-closed guard is needed.
        for name in ("app-route-1", "fallback"):
            with self.subTest(name=name):
                doc = minimal_bootstrap({"prefix": "/"})
                vhost = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
                    "route_config"]["virtual_hosts"][0]
                vhost["name"] = "app"
                split = {"weighted_clusters": {"clusters": [{"name": "a", "weight": 70}, {"name": "b", "weight": 30}]}}
                # The same split, listed in the other order.
                reversed_split = {"weighted_clusters": {"clusters": [{"name": "b", "weight": 30},
                                                                     {"name": "a", "weight": 70}]}}
                vhost["routes"] = [{"match": {"prefix": "/api"}, "route": split},
                                   {"name": name, "match": {"prefix": "/"}, "route": reversed_split}]
                doc["static_resources"]["clusters"] = [
                    {"name": c, "type": "STATIC", "load_assignment": {"endpoints": [{"lb_endpoints": [
                        {"endpoint": {"address": {"socket_address": {"address": ip, "port_value": 80}}}}]}]}}
                    for c, ip in (("a", "10.0.0.1"), ("b", "10.0.0.2"))]
                result, report, _ = migrate("envoy", yaml.safe_dump(doc))
                self.assertFalse(report.has_errors, [c.code for c in report.caveats if c.severity == "error"])
                api, root = one_proxy(self, result.config, "/api"), one_proxy(self, result.config, "/")
                self.assertEqual(api["upstream_id"], root["upstream_id"])


class EnvoyAuditFixesTest(unittest.TestCase):
    def test_listener_filters_allowlist_and_legacy_per_filter_config_refusal(self):
        # GHSA-j928-ggr3-52fc: unknown listener filters (like local_ratelimit) fail closed; verified read-only
        # inspectors (tls_inspector, http_inspector) stay allowed; legacy per_filter_config is refused.
        for label, lfilter in (
            ("local-ratelimit-by-name", {"name": "envoy.filters.listener.local_ratelimit"}),
            ("local-ratelimit-by-type", {
                "name": "envoy.filters.listener.tls_inspector",  # spoofed name with different @type
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.listener.local_ratelimit.v3.LocalRateLimit",
                    "stat_prefix": "rl",
                },
            }),
            ("proxy-protocol-filter-disabled", {
                "name": "envoy.filters.listener.proxy_protocol",
                "filter_disabled": {"not_match": {"any_match": True}},
            }),
            ("listener-config-discovery", {
                "name": "envoy.filters.listener.tls_inspector",
                "config_discovery": {"config_source": {"ads": {}}, "type_urls": []},
            }),
        ):
            with self.subTest(listener_filter=label):
                doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                doc["static_resources"]["listeners"][0]["listener_filters"] = [lfilter]
                res, rep, _ = migrate("envoy", yaml.safe_dump(doc))
                self.assertIn("envoy-listener-filter-unsupported", codes(rep, "error"))
                self.assertEqual(res.config["proxies"], [])

        # Verified read-only inspectors migrate cleanly.
        insp_doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        insp_doc["static_resources"]["listeners"][0]["listener_filters"] = [
            {"name": "envoy.filters.listener.tls_inspector"},
            {"name": "envoy.filters.listener.http_inspector"},
        ]
        insp_res, insp_rep, _ = migrate("envoy", yaml.safe_dump(insp_doc))
        assert_structurally_valid(self, insp_res.config)
        self.assertFalse(insp_rep.has_errors)
        self.assertEqual(one_proxy(self, insp_res.config, "/api")["labels"]["ferrum-migration/status"], "migrated")

        # Legacy per_filter_config on route_config, virtual_host, route, or weighted_clusters refuses fail-closed.
        for level in ("route_config", "vhost", "route", "weighted"):
            with self.subTest(per_filter_config=level):
                doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
                pfc = {"envoy.filters.http.jwt_authn": {"disabled": False}}
                if level == "route_config":
                    hcm["route_config"]["per_filter_config"] = pfc
                elif level == "vhost":
                    hcm["route_config"]["virtual_hosts"][0]["per_filter_config"] = pfc
                elif level == "route":
                    hcm["route_config"]["virtual_hosts"][0]["routes"][0]["per_filter_config"] = pfc
                else:
                    hcm["route_config"]["virtual_hosts"][0]["routes"][0]["route"] = {
                        "weighted_clusters": {
                            "clusters": [{"name": "c", "weight": 100, "per_filter_config": pfc}],
                        }
                    }
                res, rep, _ = migrate("envoy", yaml.safe_dump(doc))
                self.assertTrue(rep.has_errors)
                self.assertEqual(one_proxy(self, res.config, "/api")["labels"]["ferrum-migration/status"], "refused")

    def test_proto_uint32_wrappers_across_weights_retries_and_health_checks(self):
        # Issue #20: UInt32Value {value: N} wrappers are accepted across weighted clusters, endpoints,
        # retry_policy.num_retries, and health_checks thresholds, distinguishing missing, zero, and invalid.
        doc = minimal_bootstrap({"path_separated_prefix": "/split"})
        doc["static_resources"]["clusters"].append({
            "name": "c2",
            "type": "STATIC",
            "load_assignment": {
                "cluster_name": "c2",
                "endpoints": [{"lb_endpoints": [{
                    "endpoint": {"address": {"socket_address": {"address": "10.0.0.2", "port_value": 8080}}},
                    "load_balancing_weight": {"value": 5},
                }]}],
            },
            "health_checks": [{
                "interval": "10s",
                "timeout": "2s",
                "healthy_threshold": {"value": 3},
                "unhealthy_threshold": {"value": 4},
                "http_health_check": {"path": "/healthz"},
            }],
        })
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["route_config"]["virtual_hosts"][0]["routes"] = [
            {
                "name": "split",
                "match": {"path_separated_prefix": "/split"},
                "route": {
                    "weighted_clusters": {
                        "clusters": [
                            {"name": "c", "weight": 10},
                            {"name": "c2", "weight": {"value": 90}},
                        ]
                    },
                    "retry_policy": {"retry_on": "5xx", "num_retries": {"value": 4}},
                },
            },
            {
                "name": "c2-direct",
                "match": {"path_separated_prefix": "/c2"},
                "route": {
                    "cluster": "c2",
                    "retry_policy": {"retry_on": "5xx", "num_retries": {"value": 0}},
                },
            },
        ]
        res, rep, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, res.config)
        self.assertEqual(codes(rep, "error"), {"envoy-health"})  # the split loses the health checks of c2

        split_p = one_proxy(self, res.config, "/split")
        self.assertEqual(split_p["retry"]["max_retries"], 4)
        split_up = next(u for u in res.config["upstreams"] if u["id"] == split_p["upstream_id"])
        weights_by_host = {t["host"]: t["weight"] for t in split_up["targets"]}
        self.assertEqual(weights_by_host, {"10.0.0.2": 9, "c.internal": 1})

        c2_p = one_proxy(self, res.config, "/c2")
        self.assertNotIn("retry", c2_p)  # explicit num_retries: {value: 0} disables retries
        c2_up = next(u for u in res.config["upstreams"] if u["id"] == c2_p["upstream_id"])
        self.assertEqual(c2_up["targets"][0]["weight"], 5)
        self.assertEqual(c2_up["health_checks"]["active"]["healthy_threshold"], 3)
        self.assertEqual(c2_up["health_checks"]["active"]["unhealthy_threshold"], 4)

        # Zero/invalid UInt32Value wrappers fail cleanly (do not silently fall back to 1).
        bad_ep = minimal_bootstrap({"path_separated_prefix": "/api"})
        bad_ep["static_resources"]["clusters"][0]["load_assignment"]["endpoints"][0]["lb_endpoints"][0][
            "load_balancing_weight"] = {"value": 0}
        bad_ep_res, _, _ = migrate("envoy", yaml.safe_dump(bad_ep))
        self.assertEqual(one_proxy(self, bad_ep_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")

        bad_wt = minimal_bootstrap({"path_separated_prefix": "/api"})
        bad_wt["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["routes"][0]["route"] = {
            "weighted_clusters": {"clusters": [{"name": "c", "weight": {"bad": 50}}]}
        }
        bad_wt_res, _, _ = migrate("envoy", yaml.safe_dump(bad_wt))
        self.assertEqual(one_proxy(self, bad_wt_res.config, "/api")["labels"]["ferrum-migration/status"], "refused")

        bad_hc = minimal_bootstrap({"path_separated_prefix": "/api"})
        bad_hc["static_resources"]["clusters"][0]["health_checks"] = [{
            "interval": "10s", "timeout": "2s",
            "healthy_threshold": {"value": 0}, "unhealthy_threshold": {"value": 2},
            "http_health_check": {"path": "/healthz"},
        }]
        bad_hc_res, bad_hc_rep, _ = migrate("envoy", yaml.safe_dump(bad_hc))
        self.assertIn("envoy-health", codes(bad_hc_rep, "error"))
        self.assertNotIn("health_checks", bad_hc_res.config["upstreams"][0])

    def test_local_response_headers_on_direct_response_and_redirect(self):
        # Issue #21: direct_response and redirect apply response_headers_to_add/remove across route, vhost, and
        # route_config (Envoy order: route -> vhost -> route_config) and refuse unrepresentable operations.
        doc = minimal_bootstrap({"path": "/healthz"})
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["route_config"]["response_headers_to_add"] = [
            {"header": {"key": "X-Global", "value": "from-rc"}, "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"},
            {"header": {"key": "X-Override", "value": "rc-wins"}, "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"},
        ]
        vhost = hcm["route_config"]["virtual_hosts"][0]
        vhost["response_headers_to_add"] = [
            {"header": {"key": "X-Frame-Options", "value": "DENY"}, "append": {"value": False}},
            # Empty value without keep_empty_value is skipped in Envoy; with keep_empty_value: true is emitted.
            {"header": {"key": "X-Skipped-Empty", "value": ""}},
            {"header": {"key": "X-Kept-Empty", "value": ""}, "keep_empty_value": True},
        ]
        # Remove runs BEFORE add at each level: removing X-Frame-Options at vhost still leaves vhost's
        # X-Frame-Options: DENY intact, while removing X-Route-Temp strips the header added at route level.
        vhost["response_headers_to_remove"] = ["X-Frame-Options", "X-Route-Temp", "X-Absent-Upstream-Header"]
        vhost["routes"] = [
            {
                "name": "dr-ok",
                "match": {"path": "/healthz"},
                "direct_response": {"status": 200, "body": {"inline_string": '{"status":"ok"}'}},
                "response_headers_to_add": [
                    {"header": {"key": "Content-Type", "value": "application/json"}, "append_action": "ADD_IF_ABSENT"},
                    {"header": {"key": "X-Override", "value": "route-first"}, "append": False},
                    {"header": {"key": "X-Route-Temp", "value": "temp"}, "append": False},
                    {"header": {"key": "Cache-Control", "value": "no-store"}},
                ],
                "response_headers_to_remove": ["Content-Type"],
            },
            {
                "name": "dr-ct-overwrite-if-exists",
                "match": {"path": "/ct-keep-default"},
                "direct_response": {"status": 200, "body": {"inline_string": "ok"}},
                "response_headers_to_add": [
                    {"header": {"key": "Content-Type", "value": "application/json"},
                     "append_action": "OVERWRITE_IF_EXISTS"},
                ],
            },
            {
                "name": "redir-ok",
                "match": {"path": "/old"},
                "redirect": {
                    "scheme_redirect": "https",
                    "host_redirect": "new.example.test",
                    "path_redirect": "/new",
                    "strip_query": True,
                    "response_code": "FOUND",
                },
                "response_headers_to_add": [
                    {"header": {"key": "Cache-Control", "value": "max-age=60"}, "append": False},
                ],
            },
            {
                "name": "dr-dynamic",
                "match": {"path": "/dyn"},
                "direct_response": {"status": 200, "body": {"inline_string": "ok"}},
                "response_headers_to_add": [
                    {"header": {"key": "X-Req-Id", "value": "%REQ(X-Request-Id)%"}},
                ],
            },
            {
                "name": "dr-raw-value",
                "match": {"path": "/raw"},
                "direct_response": {"status": 200, "body": {"inline_string": "ok"}},
                "response_headers_to_add": [
                    {"header": {"key": "X-Bin", "raw_value": "YWJj"}},
                ],
            },
            {
                "name": "dr-reserved",
                "match": {"path": "/cookie"},
                "direct_response": {"status": 200, "body": {"inline_string": "ok"}},
                "response_headers_to_add": [
                    {"header": {"key": "Set-Cookie", "value": "a=1"}, "append": False},
                ],
            },
            {
                "name": "dr-remove-ct",
                "match": {"path": "/noct"},
                "direct_response": {"status": 200, "body": {"inline_string": "ok"}},
                "response_headers_to_remove": ["Content-Type"],
            },
        ]
        res, rep, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, res.config)
        self.assertTrue(rep.has_errors)

        dr_p = one_proxy(self, res.config, "=/healthz")
        self.assertEqual(dr_p["labels"]["ferrum-migration/status"], "terminated")
        dr_term = plugin(self, res.config, dr_p, "request_termination")["config"]
        self.assertEqual(dr_term["content_type"], "application/json")
        self.assertEqual(dr_term["headers"], {
            "x-global": "from-rc",
            "x-override": "rc-wins",
            "x-frame-options": "DENY",
            "x-kept-empty": "",
            "cache-control": "no-store",
        })

        # OVERWRITE_IF_EXISTS on Content-Type does NOT trigger before fallback text/plain is applied.
        ct_def_p = one_proxy(self, res.config, "=/ct-keep-default")
        self.assertEqual(ct_def_p["labels"]["ferrum-migration/status"], "terminated")
        self.assertEqual(plugin(self, res.config, ct_def_p, "request_termination")["config"]["content_type"],
                         "text/plain")

        redir_p = one_proxy(self, res.config, "=/old")
        self.assertEqual(redir_p["labels"]["ferrum-migration/status"], "terminated")
        redir_term = plugin(self, res.config, redir_p, "request_termination")["config"]
        self.assertEqual(redir_term["status_code"], 302)
        self.assertEqual(redir_term["headers"]["location"], "https://new.example.test/new")
        self.assertEqual(redir_term["headers"]["cache-control"], "max-age=60")
        self.assertEqual(redir_term["headers"]["x-frame-options"], "DENY")

        for refused_path in ("=/dyn", "=/raw", "=/cookie", "=/noct"):
            self.assertEqual(one_proxy(self, res.config, refused_path)["labels"]["ferrum-migration/status"],
                             "refused", refused_path)

        # most_specific_header_mutations_wins: true reverses level order so Route overwrites RouteConfiguration.
        msw_doc = minimal_bootstrap({"path": "/msw"})
        msw_hcm = msw_doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        msw_hcm["route_config"]["most_specific_header_mutations_wins"] = True
        msw_hcm["route_config"]["response_headers_to_add"] = [
            {"header": {"key": "X-Override", "value": "from-rc"}, "append": False},
        ]
        msw_hcm["route_config"]["virtual_hosts"][0]["routes"] = [{
            "name": "msw-dr",
            "match": {"path": "/msw"},
            "direct_response": {"status": 200, "body": {"inline_string": "ok"}},
            "response_headers_to_add": [
                {"header": {"key": "X-Override", "value": "route-wins"}, "append": False},
            ],
        }]
        msw_res, msw_rep, _ = migrate("envoy", yaml.safe_dump(msw_doc))
        self.assertFalse(msw_rep.has_errors)
        msw_p = one_proxy(self, msw_res.config, "=/msw")
        self.assertEqual(plugin(self, msw_res.config, msw_p, "request_termination")["config"]["headers"],
                         {"x-override": "route-wins"})


def _locality(weight, *hosts, host_weights=None, zone=None):
    entry = {"lb_endpoints": [
        {"endpoint": {"address": {"socket_address": {"address": host, "port_value": 80}}},
         **({"load_balancing_weight": host_weights[i]} if host_weights else {})}
        for i, host in enumerate(hosts)]}
    if weight is not None:
        entry["load_balancing_weight"] = weight
    # Envoy registers a locality weight only for a block with a locality identity; default to one per first host.
    entry["locality"] = {"zone": zone or hosts[0]}
    return entry


class EnvoyLocalityWeightTest(unittest.TestCase):
    """#36: with locality_weighted_lb_config Envoy splits traffic by locality weight first, then by host weight
    inside the locality; the split must survive as Ferrum target weights."""

    def _convert(self, localities, weighted=True, policy=None):
        doc = minimal_bootstrap({"prefix": "/"})
        cluster = doc["static_resources"]["clusters"][0]
        cluster["type"] = "STATIC"
        cluster["load_assignment"] = {"cluster_name": "c", "endpoints": localities}
        if weighted:
            cluster["common_lb_config"] = {"locality_weighted_lb_config": {}}
        if policy:
            cluster["lb_policy"] = policy
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        return result, report, one_proxy(self, result.config, "/")

    def _weights(self, result, proxy):
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        upstream = upstream_of(result.config, proxy)
        return upstream, {t["host"]: t["weight"] for t in upstream["targets"]}

    def test_single_host_localities_keep_their_weights(self):
        # The issue's case: weights 9 and 1 on the localities give Envoy a 90/10 split.
        result, _report, proxy = self._convert([_locality(9, "10.0.0.1"), _locality(1, "10.0.0.2")])
        upstream, weights = self._weights(result, proxy)
        self.assertEqual(weights, {"10.0.0.1": 9, "10.0.0.2": 1})
        self.assertEqual(upstream["algorithm"], "weighted_round_robin")

    def test_unequal_host_counts_and_host_weights_inside_localities(self):
        # Equal localities: the single host of b takes half; a's two hosts share the other half.
        result, _report, proxy = self._convert([_locality(1, "10.0.0.1", "10.0.0.2"), _locality(1, "10.0.0.3")])
        self.assertEqual(self._weights(result, proxy)[1], {"10.0.0.1": 1, "10.0.0.2": 1, "10.0.0.3": 2})
        # Host weights 3:1 inside a, a and b weighted 1:1: shares 37.5% / 12.5% / 50%.
        result, _report, proxy = self._convert([_locality(1, "10.0.0.1", "10.0.0.2", host_weights=[3, 1]),
                                                _locality(1, "10.0.0.3")])
        self.assertEqual(self._weights(result, proxy)[1], {"10.0.0.1": 3, "10.0.0.2": 1, "10.0.0.3": 4})

    def test_locality_weights_are_ignored_without_the_policy(self):
        # Control: Envoy ignores locality weights unless locality-weighted balancing is configured.
        result, _report, proxy = self._convert([_locality(9, "10.0.0.1"), _locality(1, "10.0.0.2")], weighted=False)
        self.assertEqual(self._weights(result, proxy)[1], {"10.0.0.1": 1, "10.0.0.2": 1})
        # Control: endpoint weights 9 and 1 inside one locality.
        result, _report, proxy = self._convert([_locality(None, "10.0.0.1", "10.0.0.2", host_weights=[9, 1])],
                                               weighted=False)
        self.assertEqual(self._weights(result, proxy)[1], {"10.0.0.1": 9, "10.0.0.2": 1})

    def test_locality_without_weight_gets_no_load(self):
        result, report, proxy = self._convert([_locality(9, "10.0.0.1"), _locality(None, "10.0.0.2")])
        self.assertEqual(list(self._weights(result, proxy)[1]), ["10.0.0.1"])
        self.assertNotIn("envoy-locality-health", codes(report))
        # Envoy falls back to the unweighted locality when health checks take the weighted ones out.
        doc_extra = [_locality(9, "10.0.0.1"), _locality(None, "10.0.0.2")]
        doc = minimal_bootstrap({"prefix": "/"})
        cluster = doc["static_resources"]["clusters"][0]
        cluster.update(type="STATIC", common_lb_config={"locality_weighted_lb_config": {}},
                       load_assignment={"endpoints": doc_extra},
                       health_checks=[{"timeout": "1s", "interval": "5s", "unhealthy_threshold": 2,
                                       "healthy_threshold": 2, "http_health_check": {"path": "/healthz"}}])
        _result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertIn("envoy-locality-health", codes(report, "warning"))

    def test_without_any_weighted_locality_envoy_balances_hosts_as_usual(self):
        # No locality weight registered: Envoy builds no locality scheduler and picks among all hosts.
        result, report, proxy = self._convert([_locality(None, "10.0.0.1"), _locality(None, "10.0.0.2", "10.0.0.3")])
        self.assertEqual(self._weights(result, proxy)[1], {"10.0.0.1": 1, "10.0.0.2": 1, "10.0.0.3": 1})
        self.assertFalse(report.has_errors)
        # A weight on a block without a locality identity is not registered either.
        blocks = [_locality(9, "10.0.0.1"), _locality(1, "10.0.0.2")]
        for block in blocks:
            del block["locality"]
        result, _report, proxy = self._convert(blocks)
        self.assertEqual(self._weights(result, proxy)[1], {"10.0.0.1": 1, "10.0.0.2": 1})

    def test_random_without_locality_weights_picks_hosts_uniformly(self):
        result, _report, proxy = self._convert([_locality(None, "10.0.0.1", "10.0.0.2", host_weights=[9, 1])],
                                               policy="RANDOM")
        self.assertEqual(self._weights(result, proxy)[1], {"10.0.0.1": 1, "10.0.0.2": 1})

    def test_hash_policies_without_locality_weights_route_nothing(self):
        for policy in ("RING_HASH", "MAGLEV", 2, 5):
            with self.subTest(policy=policy):
                _result, report, proxy = self._convert([_locality(None, "10.0.0.1"), _locality(None, "10.0.0.2")],
                                                       policy=policy)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertTrue(report.has_errors)

    def test_left_out_localities_disable_outlier_detection_and_dns_fallback_is_reported(self):
        doc = minimal_bootstrap({"prefix": "/"})
        cluster = doc["static_resources"]["clusters"][0]
        cluster.update(type="STATIC", common_lb_config={"locality_weighted_lb_config": {}},
                       load_assignment={"endpoints": [_locality(1, "10.0.0.1", "10.0.0.2"),
                                                      _locality(None, "10.0.0.3", "10.0.0.4")]},
                       outlier_detection={"consecutive_5xx": 3, "max_ejection_percent": 25,
                                          "enforcing_success_rate": 0})
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        upstream = upstream_of(result.config, one_proxy(self, result.config, "/"))
        self.assertEqual(sorted(t["host"] for t in upstream["targets"]), ["10.0.0.1", "10.0.0.2"])
        self.assertNotIn("passive", upstream.get("health_checks") or {})
        self.assertIn("envoy-outlier-locality", codes(report, "warning"))
        # A DNS cluster can lose its weighted hosts through resolution alone, falling back to unweighted ones.
        _result, report, _proxy = self._convert([_locality(1, "a.internal"), _locality(None, "b.internal")])
        self.assertNotIn("envoy-locality-health", codes(report))
        doc = minimal_bootstrap({"prefix": "/"})
        doc["static_resources"]["clusters"][0].update(
            common_lb_config={"locality_weighted_lb_config": {}},
            load_assignment={"endpoints": [_locality(1, "a.internal"), _locality(None, "b.internal")]})
        _result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertIn("envoy-locality-health", codes(report, "warning"))

    def test_empty_locality_fields_equal_absent_ones(self):
        first = _locality(9, "10.0.0.1", zone="a")
        second = _locality(None, "10.0.0.2", zone="a")
        second["locality"]["region"] = ""
        result, _report, proxy = self._convert([first, second, _locality(1, "10.0.0.3", zone="b")])
        # One locality a (weight 9, two hosts) and b (weight 1): 45% / 45% / 10%.
        self.assertEqual(self._weights(result, proxy)[1], {"10.0.0.1": 9, "10.0.0.2": 9, "10.0.0.3": 2})

    def test_blocks_with_the_same_locality_form_one_locality(self):
        # Hosts are grouped by locality identity; the later block's weight replaces the earlier one's.
        result, _report, proxy = self._convert([_locality(5, "10.0.0.1", zone="a"), _locality(3, "10.0.0.2", zone="a"),
                                                _locality(1, "10.0.0.3", zone="b")])
        # Locality a (weight 3) holds two hosts, b (weight 1) one: shares 37.5% / 37.5% / 25%.
        self.assertEqual(self._weights(result, proxy)[1], {"10.0.0.1": 3, "10.0.0.2": 3, "10.0.0.3": 2})

    def test_unrepresentable_locality_settings_refuse(self):
        for localities in ([_locality(0, "10.0.0.1"), _locality(1, "10.0.0.2")],
                           [_locality("heavy", "10.0.0.1"), _locality(1, "10.0.0.2")]):
            with self.subTest(localities=localities):
                _result, report, proxy = self._convert(localities)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        # Envoy scales a locality's weight by its healthy share; endpoint health is not folded in here.
        unhealthy = _locality(9, "10.0.0.1", "10.0.0.2")
        unhealthy["lb_endpoints"][1]["health_status"] = "UNHEALTHY"
        _result, report, proxy = self._convert([unhealthy, _locality(1, "10.0.0.3")])
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")

    def test_random_policy_still_weighs_localities(self):
        # Envoy RANDOM picks the locality by weight, then a host uniformly: Ferrum's random cannot, so it is reported.
        result, report, proxy = self._convert([_locality(9, "10.0.0.1"), _locality(1, "10.0.0.2")], policy="RANDOM")
        upstream, weights = self._weights(result, proxy)
        self.assertEqual(upstream["algorithm"], "random")
        self.assertEqual(weights, {"10.0.0.1": 9, "10.0.0.2": 1})
        self.assertIn("upstream-weights-ignored", codes(report, "warning"))

    def test_locality_weighting_with_a_failover_tier_and_weighted_priority_health(self):
        # #35 with #36: Envoy's priority checks count host weights, and only then are the eligible priority-0
        # hosts' localities folded into the target weights.
        def cluster(name, localities, policy=None, lb_policy=None):
            failover = {"priority": 1, "locality": {"zone": "standby"}, "load_balancing_weight": 5,
                        "lb_endpoints": [_endpoint("10.0.9.1"), _endpoint("10.0.9.2", "UNHEALTHY")]}
            raw = {"name": name, "type": "STATIC", "common_lb_config": {"locality_weighted_lb_config": {}},
                   "load_assignment": {"cluster_name": name, "endpoints": localities + [failover],
                                       "policy": {"weighted_priority_health": True, **(policy or {})}}}
            if lb_policy:
                raw["lb_policy"] = lb_policy
            return raw

        def convert(*clusters, route=None):
            doc = minimal_bootstrap({"prefix": "/"})
            doc["static_resources"]["clusters"] = list(clusters)
            if route:
                doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
                    "route_config"]["virtual_hosts"][0]["routes"][0]["route"] = route
            result, report, _ = migrate("envoy", yaml.safe_dump(doc))
            return result, report, one_proxy(self, result.config, "/")

        # A healthy priority 0 takes all of the load: the failover tier stays idle and the locality weights fold
        # (locality a 9 with host weights 1:3, locality b 1).
        result, report, proxy = convert(cluster("c", [_locality(9, "10.0.0.1", "10.0.0.2", host_weights=[1, 3]),
                                                      _locality(1, "10.0.0.3")]))
        self.assertEqual(self._weights(result, proxy)[1], {"10.0.0.1": 9, "10.0.0.2": 27, "10.0.0.3": 4})
        self.assertIn("envoy-priority", codes(report, "warning"))
        self.assertFalse(report.has_errors)
        # By weight 10 of 11 priority-0 hosts are healthy, so weighted_priority_health alone would keep every request
        # on priority 0; under locality weighting Envoy also rescales the locality, so the route is refused.
        unhealthy = _locality(9, "10.0.0.1", "10.0.0.2", host_weights=[9, 1])
        unhealthy["lb_endpoints"][1]["health_status"] = "UNHEALTHY"
        _result, report, proxy = convert(cluster("c", [unhealthy, _locality(1, "10.0.0.3")]))
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertTrue(report.has_errors)
        # Below an overprovisioning factor of 100 the healthy priority 0 spills part of its load to the failover tier.
        _result, report, proxy = convert(cluster("c", [_locality(9, "10.0.0.1"), _locality(1, "10.0.0.2")],
                                                 policy={"overprovisioning_factor": 90}))
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        # A weighted_clusters child without weight gets no requests, so its refusal does not matter unless the runtime
        # can give it a weight.
        healthy = cluster("c", [_locality(1, "10.0.0.1")])
        split = {"weighted_clusters": {"clusters": [{"name": "c", "weight": 100}, {"name": "d", "weight": 0}]}}
        result, report, proxy = convert(healthy, cluster("d", [_locality(9, "10.0.1.1"), _locality(1, "10.0.1.2")],
                                                         policy={"overprovisioning_factor": 90}), route=split)
        self.assertEqual(list(self._weights(result, proxy)[1]), ["10.0.0.1"])
        self.assertFalse(report.has_errors)
        hashed = cluster("d", [_locality(None, "10.0.1.1")], lb_policy="RING_HASH")
        _result, report, proxy = convert(healthy, hashed, route=split)
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        split["weighted_clusters"]["runtime_key_prefix"] = "routing.canary"
        _result, report, proxy = convert(healthy, hashed, route=split)
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")


class EnvoyWeightBlindAlgorithmTest(unittest.TestCase):
    """LEAST_REQUEST weighs endpoints in Envoy, RANDOM does not; Ferrum's mapped algorithms never do."""

    def _convert(self, policy):
        doc = minimal_bootstrap({"prefix": "/"})
        cluster = doc["static_resources"]["clusters"][0]
        cluster["type"] = "STATIC"
        cluster["lb_policy"] = policy
        cluster["load_assignment"] = {"cluster_name": "c", "endpoints": [{"lb_endpoints": [
            {"endpoint": {"address": {"socket_address": {"address": "10.0.0.1", "port_value": 80}}},
             "load_balancing_weight": 9},
            {"endpoint": {"address": {"socket_address": {"address": "10.0.0.2", "port_value": 80}}},
             "load_balancing_weight": 1}]}]}
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        proxy = one_proxy(self, result.config, "/")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return upstream_of(result.config, proxy), report

    def test_least_request_with_unequal_weights_is_reported(self):
        upstream, report = self._convert("LEAST_REQUEST")
        self.assertEqual(upstream["algorithm"], "least_connections")
        self.assertIn("upstream-weights-ignored", codes(report, "warning"))

    def test_random_is_unweighted_in_envoy_too(self):
        upstream, report = self._convert("RANDOM")
        self.assertEqual(upstream["algorithm"], "random")
        self.assertEqual([t["weight"] for t in upstream["targets"]], [9, 1])
        self.assertNotIn("upstream-weights-ignored", codes(report))


def _endpoint(address, status=None, key="health_status", weight=None):
    entry = {"endpoint": {"address": {"socket_address": {"address": address, "port_value": 80}}}}
    if status is not None:
        entry[key] = status
    if weight is not None:
        entry["load_balancing_weight"] = weight
    return entry


class EnvoyEndpointHealthStatusTest(unittest.TestCase):
    """#35: Envoy sends no traffic to UNHEALTHY, TIMEOUT or DRAINING endpoints (and DEGRADED ones only as a
    fallback), so they must not become live Ferrum targets; Envoy fallback routing Ferrum cannot reproduce
    (panic, degraded or failover-priority spill-over) refuses the route."""

    def _convert(self, endpoints, cluster_type="STATIC", failover=None, cluster_extra=None, policy=None):
        doc = minimal_bootstrap({"prefix": "/"})
        cluster = doc["static_resources"]["clusters"][0]
        cluster["type"] = cluster_type
        localities = [{"lb_endpoints": endpoints}]
        if failover:
            localities.append({"priority": 1, "lb_endpoints": failover})
        cluster["load_assignment"] = {"cluster_name": "c", "endpoints": localities}
        if policy is not None:
            cluster["load_assignment"]["policy"] = policy
        cluster.update(cluster_extra or {})
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        return result, report, one_proxy(self, result.config, "/")

    def _hosts(self, result, proxy):
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return [t["host"] for t in upstream_of(result.config, proxy)["targets"]]

    def _assert_refused(self, report, proxy):
        self.assertTrue(report.has_errors)
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")

    def test_missing_healthy_and_unknown_status_keep_every_endpoint(self):
        for status in (None, "HEALTHY", "UNKNOWN", 1, 0):
            with self.subTest(status=status):
                result, report, proxy = self._convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2", status)])
                self.assertEqual(self._hosts(result, proxy), ["10.0.0.1", "10.0.0.2"])
                self.assertNotIn("envoy-endpoint-health", codes(report))

    def test_unavailable_endpoint_is_left_out(self):
        # The issue's case: one healthy and one DRAINING (or UNHEALTHY) endpoint; Envoy sends 100/0.
        for status in ("DRAINING", "UNHEALTHY", "TIMEOUT", 2, 3, 4):
            for key in ("health_status", "healthStatus"):
                with self.subTest(status=status, key=key):
                    result, report, proxy = self._convert([_endpoint("10.0.0.1"),
                                                           _endpoint("10.0.0.2", status, key)])
                    self.assertEqual(self._hosts(result, proxy), ["10.0.0.1"])
                    self.assertIn("envoy-endpoint-health", codes(report, "info"))
                    self.assertFalse(report.has_errors)

    def test_drained_hosts_do_not_count_toward_the_panic_threshold(self):
        # DRAINING hosts are excluded from Envoy's host count: one healthy host of three is still 100% healthy.
        result, _report, proxy = self._convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2", "DRAINING"),
                                                _endpoint("10.0.0.3", "DRAINING")])
        self.assertEqual(self._hosts(result, proxy), ["10.0.0.1"])

    def test_all_endpoints_unavailable_refuses(self):
        for status in ("DRAINING", "UNHEALTHY"):
            for threshold in (None, {"value": 0}):
                with self.subTest(status=status, threshold=threshold):
                    extra = {} if threshold is None else {"common_lb_config": {"healthy_panic_threshold": threshold}}
                    _result, report, proxy = self._convert(
                        [_endpoint("10.0.0.1", status), _endpoint("10.0.0.2", status)], cluster_extra=extra)
                    self._assert_refused(report, proxy)

    def test_panic_routing_refuses_and_a_disabled_panic_threshold_keeps_the_healthy_host(self):
        endpoints = [_endpoint("10.0.0.1"), _endpoint("10.0.0.2", "UNHEALTHY"), _endpoint("10.0.0.3", "UNHEALTHY")]
        # 1 of 3 healthy is under Envoy's default 50% panic threshold: Envoy routes to all three hosts.
        _result, report, proxy = self._convert(endpoints)
        self._assert_refused(report, proxy)
        result, report, proxy = self._convert(endpoints, cluster_extra={
            "common_lb_config": {"healthy_panic_threshold": {"value": 0}}})
        self.assertEqual(self._hosts(result, proxy), ["10.0.0.1"])
        self.assertFalse(report.has_errors)

    def test_degraded_endpoints(self):
        # 3 healthy of 4 is 105% after the 1.4 overprovisioning factor: the DEGRADED host gets nothing.
        result, report, proxy = self._convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2"), _endpoint("10.0.0.3"),
                                               _endpoint("10.0.0.4", "DEGRADED")])
        self.assertEqual(self._hosts(result, proxy), ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        self.assertIn("envoy-endpoint-health", codes(report, "info"))
        # 1 healthy of 2 is 70%: Envoy sends the remaining 30% to the DEGRADED host.
        _result, report, proxy = self._convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2", 5)])
        self._assert_refused(report, proxy)
        # Without the default overprovisioning headroom the same 3-of-4 split also spills to the DEGRADED host.
        _result, report, proxy = self._convert(
            [_endpoint("10.0.0.1"), _endpoint("10.0.0.2"), _endpoint("10.0.0.3"), _endpoint("10.0.0.4", "DEGRADED")],
            policy={"overprovisioning_factor": 100})
        self._assert_refused(report, proxy)

    def test_weighted_priority_health_uses_endpoint_weights(self):
        endpoints = [_endpoint("10.0.0.1", weight=9), _endpoint("10.0.0.2", "UNHEALTHY", weight=1),
                     _endpoint("10.0.0.3", "DEGRADED", weight=1)]
        # Counted by hosts, 1 healthy of 3 is 46%: the DEGRADED host takes part of the load.
        _result, report, proxy = self._convert(endpoints)
        self._assert_refused(report, proxy)
        # Weighted, 9 of 11 is 114%: the healthy host carries everything.
        result, _report, proxy = self._convert(endpoints, policy={"weighted_priority_health": True})
        self.assertEqual(self._hosts(result, proxy), ["10.0.0.1"])

    def test_spill_over_to_a_failover_priority_refuses(self):
        endpoints = [_endpoint("10.0.0.1"), _endpoint("10.0.0.2", "UNHEALTHY")]
        _result, report, proxy = self._convert(endpoints, failover=[_endpoint("10.0.1.1")])
        self._assert_refused(report, proxy)
        # Fully healthy priority 0 (the drained host is not counted): the failover tier stays idle, as before.
        result, report, proxy = self._convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2", "DRAINING")],
                                              failover=[_endpoint("10.0.1.1")])
        self.assertEqual(self._hosts(result, proxy), ["10.0.0.1"])
        self.assertIn("envoy-priority", codes(report, "warning"))

    def test_failover_tiers_follow_envoy_load_distribution(self):
        # An entirely unhealthy standby has no availability: Envoy keeps all the load on the healthy primary host.
        result, _report, proxy = self._convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2", "UNHEALTHY")],
                                               failover=[_endpoint("10.0.1.1", "UNHEALTHY")])
        self.assertEqual(self._hosts(result, proxy), ["10.0.0.1"])
        # A priority 0 without healthy hosts sends everything to the (unmigrated) failover priority.
        _result, report, proxy = self._convert([_endpoint("10.0.0.1", "UNHEALTHY")],
                                               failover=[_endpoint("10.0.1.1")])
        self._assert_refused(report, proxy)
        # Below a 100% overprovisioning factor even an all-healthy priority 0 spills over to the failover tier.
        healthy = [_endpoint("10.0.0.1"), _endpoint("10.0.0.2")]
        _result, report, proxy = self._convert(healthy, failover=[_endpoint("10.0.1.1")],
                                               policy={"overprovisioning_factor": 50})
        self._assert_refused(report, proxy)
        result, _report, proxy = self._convert(healthy, failover=[_endpoint("10.0.1.1")])
        self.assertEqual(self._hosts(result, proxy), ["10.0.0.1", "10.0.0.2"])

    def test_runtime_can_override_the_panic_threshold(self):
        def convert(endpoints):
            doc = minimal_bootstrap({"prefix": "/"})
            doc["layered_runtime"] = {"layers": [{"name": "static", "static_layer": {
                "upstream.healthy_panic_threshold": 60}}]}
            cluster = doc["static_resources"]["clusters"][0]
            cluster["type"] = "STATIC"
            cluster["load_assignment"] = {"endpoints": [{"lb_endpoints": endpoints}]}
            result, report, _ = migrate("envoy", yaml.safe_dump(doc))
            return result, report, one_proxy(self, result.config, "/")

        # 1 of 2 healthy is below 100% availability, where a runtime panic threshold of 60% would apply.
        _result, report, proxy = convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2", "UNHEALTHY")])
        self._assert_refused(report, proxy)
        # A drained host is not counted, so the healthy host still has full availability and no panic can apply.
        result, _report, proxy = convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2", "DRAINING")])
        self.assertEqual(self._hosts(result, proxy), ["10.0.0.1"])

    def test_degraded_fallback_under_health_checks_is_reported(self):
        endpoints = [_endpoint("10.0.0.1"), _endpoint("10.0.0.2"), _endpoint("10.0.0.3"),
                     _endpoint("10.0.0.4", "DEGRADED")]
        result, report, proxy = self._convert(endpoints, cluster_extra={"health_checks": [{
            "timeout": "1s", "interval": "5s", "unhealthy_threshold": 2, "healthy_threshold": 2,
            "http_health_check": {"path": "/healthz"}}]})
        self.assertEqual(self._hosts(result, proxy), ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        self.assertIn("envoy-endpoint-degraded", codes(report, "warning"))
        _result, report, _proxy = self._convert(endpoints)
        self.assertNotIn("envoy-endpoint-degraded", codes(report))

    def test_outlier_detection_is_not_migrated_when_endpoints_are_left_out(self):
        # Envoy's ejection cap counts every host, including the left-out ones.
        outlier = {"outlier_detection": {"consecutive_5xx": 3, "max_ejection_percent": 40,
                                         "enforcing_success_rate": 0}}
        result, report, proxy = self._convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2"),
                                               _endpoint("10.0.0.3", "DRAINING")], cluster_extra=outlier)
        upstream = upstream_of(result.config, proxy)
        self.assertEqual([t["host"] for t in upstream["targets"]], ["10.0.0.1", "10.0.0.2"])
        self.assertNotIn("passive", upstream.get("health_checks") or {})
        self.assertIn("envoy-outlier-health-status", codes(report, "warning"))

    def test_unreadable_status_or_policy_refuses(self):
        for status in ("draining", "BROKEN", 9, True, {"value": 3}):
            with self.subTest(status=status):
                _result, report, proxy = self._convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2", status)])
                self._assert_refused(report, proxy)
        unhealthy = [_endpoint("10.0.0.1"), _endpoint("10.0.0.2", "UNHEALTHY")]
        for extra in ({"common_lb_config": {"healthy_panic_threshold": {"value": "half"}}},
                      {"common_lb_config": {"healthy_panic_threshold": {"value": 150}}}):
            with self.subTest(extra=extra):
                _result, report, proxy = self._convert(unhealthy, cluster_extra=extra)
                self._assert_refused(report, proxy)
        _result, report, proxy = self._convert(unhealthy, policy={"overprovisioning_factor": 0})
        self._assert_refused(report, proxy)

    def test_strict_dns_cluster_with_unavailable_endpoint_refuses(self):
        # A name can resolve to several hosts, so a priority mixing healthy and unhealthy names has an unknown
        # healthy share.
        _result, report, proxy = self._convert([_endpoint("a.internal"), _endpoint("b.internal", "UNHEALTHY")],
                                               cluster_type="STRICT_DNS")
        self._assert_refused(report, proxy)
        # DRAINING hosts are not counted, so the healthy names keep full availability whatever they resolve to.
        result, _report, proxy = self._convert([_endpoint("a.internal"), _endpoint("b.internal", "DRAINING")],
                                               cluster_type="STRICT_DNS")
        self.assertEqual(self._hosts(result, proxy), ["a.internal"])
        result, _report, proxy = self._convert([_endpoint("a.internal"), _endpoint("b.internal", "HEALTHY")],
                                               cluster_type="STRICT_DNS")
        self.assertEqual(self._hosts(result, proxy), ["a.internal", "b.internal"])

    def test_hash_table_policies_send_degraded_load_to_healthy_hosts(self):
        # Ring hash and Maglev tables hold only healthy hosts, so a DEGRADED host never receives requests.
        for policy in ("RING_HASH", "MAGLEV"):
            with self.subTest(policy=policy):
                result, report, proxy = self._convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2", "DEGRADED")],
                                                      cluster_extra={"lb_policy": policy})
                self.assertEqual(self._hosts(result, proxy), ["10.0.0.1"])
                self.assertFalse(report.has_errors)
        # A typed load_balancing_policy takes precedence over lb_policy in Envoy: no hash-table exception.
        _result, report, proxy = self._convert([_endpoint("10.0.0.1"), _endpoint("10.0.0.2", "DEGRADED")],
                                               cluster_extra={"lb_policy": "RING_HASH", "load_balancing_policy": {
                                                   "policies": [{"typed_extension_config": {
                                                       "name": "rr", "typed_config": {"@type": "type.googleapis.com/"
                                                       "envoy.extensions.load_balancing_policies.round_robin.v3."
                                                       "RoundRobin"}}}]}})
        self._assert_refused(report, proxy)

    def test_strict_dns_failover_tier_does_not_matter_while_priority_zero_is_healthy(self):
        result, _report, proxy = self._convert([_endpoint("a.internal")], cluster_type="STRICT_DNS",
                                               failover=[_endpoint("b.internal"), _endpoint("c.internal", "UNHEALTHY")])
        self.assertEqual(self._hosts(result, proxy), ["a.internal"])

    def test_zero_weight_cluster_without_eligible_endpoints_is_ignored(self):
        doc = minimal_bootstrap({"prefix": "/"})
        route = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["routes"][0]
        route["route"] = {"weighted_clusters": {"clusters": [{"name": "c", "weight": 100}, {"name": "d", "weight": 0}]}}
        doc["static_resources"]["clusters"] = [
            {"name": "c", "type": "STATIC", "load_assignment": {"endpoints": [{"lb_endpoints": [
                _endpoint("10.0.0.1")]}]}},
            {"name": "d", "type": "STATIC", "load_assignment": {"endpoints": [{"lb_endpoints": [
                _endpoint("10.0.1.1", "DRAINING")]}]}}]
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(self._hosts(result, one_proxy(self, result.config, "/")), ["10.0.0.1"])
        self.assertFalse(report.has_errors)
        # With traffic, or with runtime-overridable weights, the same canary refuses the route.
        for change in ({"clusters": [{"name": "c", "weight": 100}, {"name": "d", "weight": 10}]},
                       {"clusters": [{"name": "c", "weight": 100}, {"name": "d", "weight": 0}],
                        "runtime_key_prefix": "routing.canary"}):
            with self.subTest(change=change):
                route["route"]["weighted_clusters"].update(change)
                result, report, _ = migrate("envoy", yaml.safe_dump(doc))
                self._assert_refused(report, one_proxy(self, result.config, "/"))

    def test_weighted_clusters_merge_only_eligible_endpoints(self):
        doc = minimal_bootstrap({"prefix": "/"})
        route = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]["routes"][0]
        route["route"] = {"weighted_clusters": {"clusters": [{"name": "c", "weight": 50}, {"name": "d", "weight": 50}]}}
        doc["static_resources"]["clusters"] = [
            {"name": "c", "type": "STATIC", "load_assignment": {"endpoints": [{"lb_endpoints": [
                _endpoint("10.0.0.1"), _endpoint("10.0.0.2", "DRAINING")]}]}},
            {"name": "d", "type": "STATIC", "load_assignment": {"endpoints": [{"lb_endpoints": [
                _endpoint("10.0.1.1")]}]}}]
        result, _report, _ = migrate("envoy", yaml.safe_dump(doc))
        proxy = one_proxy(self, result.config, "/")
        self.assertEqual(sorted(self._hosts(result, proxy)), ["10.0.0.1", "10.0.1.1"])


class EnvoyBufferStreamingTest(unittest.TestCase):
    # #33: the buffer filter's max_request_bytes is a body-size ceiling Ferrum enforces as a streaming limit, so it
    # migrates to request_size_limiting at the same size with a warning; fields Ferrum cannot represent refuse.
    @staticmethod
    def _convert(*buffer_configs, route_override=None):
        doc = minimal_bootstrap({"path_separated_prefix": "/up"})
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["http_filters"] = [
            {"name": f"envoy.filters.http.buffer{i}",
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer", **cfg}}
            for i, cfg in enumerate(buffer_configs)
        ] + [{"name": "envoy.filters.http.router"}]
        if route_override is not None:
            hcm["route_config"]["virtual_hosts"][0]["routes"][0]["typed_per_filter_config"] = {
                "envoy.filters.http.buffer0": route_override}
        return migrate("envoy", yaml.safe_dump(doc))

    def test_max_request_bytes_migrates_with_streaming_warning(self):
        for raw in (4096, {"value": 4096}):
            with self.subTest(raw=raw):
                result, report, _ = self._convert({"max_request_bytes": raw})
                proxy = one_proxy(self, result.config, "/up")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(plugin(self, result.config, proxy, "request_size_limiting")["config"],
                                 {"max_bytes": 4096})
                self.assertIn("envoy-buffer-streaming", codes(report, "warning"))
                self.assertFalse(report.has_errors)

    def test_limit_above_ferrum_global_default_says_so(self):
        _result, report, _ = self._convert({"max_request_bytes": 64 * 1024 * 1024})
        msgs = [c.message for c in report.caveats if c.code == "envoy-buffer-streaming"]
        self.assertEqual(len(msgs), 1)
        self.assertIn("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", msgs[0])

    def test_retry_buffering_counts_a_buffer_filter_only_when_it_accepts_bodies_ferrum_refuses(self):
        # A Ferrum retry block holds the body in memory before the first attempt; Envoy streams it unless its buffer
        # filter collects it. A filter above Ferrum's default 256 MiB budget accepts uploads that Ferrum refuses.
        def convert(buffer_bytes=None, retry=None, refused=False):
            doc = minimal_bootstrap({"path_separated_prefix": "/up"})
            hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
            routes = hcm["route_config"]["virtual_hosts"][0]["routes"]
            routes[0]["route"]["retry_policy"] = retry or {"retry_on": "connect-failure"}
            if refused:
                routes[0]["route"]["regex_rewrite"] = {"pattern": {"regex": "a"}, "substitution": "b"}
            routes.append({"match": {"path_separated_prefix": "/two"}, "route": dict(routes[0]["route"])})
            hcm["http_filters"] = [{"name": "envoy.filters.http.router"}]
            if buffer_bytes:
                hcm["http_filters"].insert(0, {"name": "envoy.filters.http.buffer", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer",
                    "max_request_bytes": buffer_bytes}})
            _, report, _ = migrate("envoy", yaml.safe_dump(doc))
            return [c for c in report.caveats if c.code == "envoy-retry-buffering"]

        for options in ({}, {"buffer_bytes": 256 * 1024 * 1024 + 1}):
            with self.subTest(options=options):
                found = convert(**options)
                self.assertEqual([c.severity for c in found], ["warning"])
                for text in ("2 route(s)", "in memory", "408", "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES",
                             "unless a buffer filter collects it first", "DEADLINE_EXCEEDED instead of 408",
                             "RESOURCE_EXHAUSTED instead of 503 or 413"):
                    self.assertIn(text, found[0].message)
        for options in ({"buffer_bytes": 4096}, {"refused": True},
                        {"retry": {"retry_on": "connect-failure", "num_retries": 0}}):
            with self.subTest(options=options):
                self.assertEqual(convert(**options), [])

    def test_several_buffer_filters_keep_the_strictest_limit(self):
        result, _report, _ = self._convert({"max_request_bytes": 8192}, {"max_request_bytes": 1024})
        self.assertEqual(plugin(self, result.config, one_proxy(self, result.config, "/up"),
                                "request_size_limiting")["config"], {"max_bytes": 1024})

    def test_unrepresentable_buffer_configuration_still_refuses(self):
        for name, cfg in (
            ("unknown-field", {"max_request_bytes": 4096, "max_request_time": "5s"}),
            ("zero", {"max_request_bytes": 0}),
            ("missing", {}),
            ("not-a-number", {"max_request_bytes": "lots"}),
        ):
            with self.subTest(name):
                result, report, _ = self._convert(cfg)
                self.assertTrue(report.has_errors)
                self.assertNotIn("envoy-buffer-streaming", codes(report))
                self.assertEqual(one_proxy(self, result.config, "/up")["labels"]["ferrum-migration/status"],
                                 "refused")

    @staticmethod
    def _convert_with(filters):
        doc = minimal_bootstrap({"path_separated_prefix": "/up"})
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["http_filters"] = filters + [{"name": "envoy.filters.http.router"}]
        return migrate("envoy", yaml.safe_dump(doc))

    _BUFFER = {"name": "envoy.filters.http.buffer",
               "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer",
                                "max_request_bytes": 4096}}
    _GRPC_WEB = {"name": "envoy.filters.http.grpc_web",
                 "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb"}}
    _FAULT_ABORT = {"name": "envoy.filters.http.fault",
                    "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                                     "abort": {"http_status": 503,
                                               "percentage": {"numerator": 100, "denominator": "HUNDRED"}}}}

    def test_buffer_with_grpc_web_refuses(self):
        # After grpc_web, Envoy's buffer measures the decoded body, not the bytes Ferrum's limit counts.
        for filters in ([self._GRPC_WEB, self._BUFFER], [self._BUFFER, self._GRPC_WEB]):
            with self.subTest(order=[f["name"] for f in filters]):
                result, report, _ = self._convert_with(filters)
                self.assertTrue(report.has_errors)
                self.assertEqual(one_proxy(self, result.config, "/up")["labels"]["ferrum-migration/status"],
                                 "refused")

    def test_buffer_with_a_fault_abort_refuses(self):
        # Envoy answers whichever filter comes first (413 or the abort); Ferrum checks a declared length before
        # the abort and the abort before a streamed body, so neither order is reproduced.
        for filters in ([self._BUFFER, self._FAULT_ABORT], [self._FAULT_ABORT, self._BUFFER]):
            with self.subTest(order=[f["name"] for f in filters]):
                result, report, _ = self._convert_with(filters)
                self.assertTrue(report.has_errors)
                self.assertEqual(one_proxy(self, result.config, "/up")["labels"]["ferrum-migration/status"],
                                 "refused")

    def test_per_route_buffer_override_refuses(self):
        result, report, _ = self._convert({"max_request_bytes": 4096}, route_override={
            "@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute", "disabled": True})
        self.assertTrue(report.has_errors)
        self.assertEqual(one_proxy(self, result.config, "/up")["labels"]["ferrum-migration/status"], "refused")



class EnvoyEmptyMessageMatcherTest(unittest.TestCase):
    """#46: `grpc: {}` is an empty message that still restricts the route to gRPC requests; it must refuse like a
    non-empty gRPC matcher instead of being read as absent. Empty repeated matchers still add no condition."""

    def _convert(self, extra_match):
        doc = minimal_bootstrap({"path_separated_prefix": "/orders", **extra_match})
        vhost = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"][
            "route_config"]["virtual_hosts"][0]
        vhost["routes"].append({"name": "ordinary", "match": {"prefix": "/"}, "route": {"cluster": "c"}})
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        return result, report, one_proxy(self, result.config, "/orders")

    def test_empty_message_matchers_refuse_the_route(self):
        for extra in ({"grpc": {}}, {"grpc": {"unused": True}}, {"runtime_fraction": {}}):
            with self.subTest(extra=extra):
                _result, report, proxy = self._convert(extra)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertTrue(report.has_errors)

    def test_absent_null_and_empty_repeated_matchers_still_migrate(self):
        for extra in ({}, {"grpc": None}, {"headers": []}, {"query_parameters": []}, {"dynamic_metadata": []},
                      {"tls_context": {}}):
            with self.subTest(extra=extra):
                _result, report, proxy = self._convert(extra)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertFalse(report.has_errors)


class EnvoyRequestSanitizationTest(unittest.TestCase):
    """Envoy's connection manager strips or overwrites request headers a backend may trust; Ferrum forwards them."""

    @staticmethod
    def _hcm(doc):
        return doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]

    def _convert(self, mtls=False, route_headers=None, **hcm_fields):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        if mtls:
            doc = with_client_cert_listener(doc, {"trusted_ca": {"filename": "/etc/synthetic/client-ca.pem"}})
        hcm = self._hcm(doc)
        internal_only = hcm_fields.pop("internal_only_headers", None)
        if internal_only is not None:
            hcm["route_config"]["internal_only_headers"] = internal_only
        if route_headers:
            hcm["route_config"]["virtual_hosts"][0]["routes"][0]["request_headers_to_add"] = route_headers
        hcm.update(hcm_fields)
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        return result, report, one_proxy(self, result.config, "/api")

    def _rules(self, result, proxy):
        return plugin(self, result.config, proxy, "request_transformer")["config"]["rules"]

    def _removed(self, result, proxy):
        return [r["key"] for r in self._rules(result, proxy) if r["operation"] == "remove"]

    def test_default_connection_manager_strips_envoy_internal_and_xfcc(self):
        result, report, proxy = self._convert()
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        removed = self._removed(result, proxy)
        for header in ("x-envoy-internal", "x-forwarded-client-cert", "x-envoy-retry-on", "x-envoy-ip-tags",
                       "x-envoy-upstream-rq-timeout-ms", "x-envoy-max-retries"):
            self.assertIn(header, removed)
        # Edge-only sanitization needs use_remote_address.
        self.assertNotIn("x-envoy-downstream-service-cluster", removed)
        self.assertNotIn("x-envoy-external-address", [r["key"] for r in self._rules(result, proxy)])
        self.assertFalse(report.has_errors)
        self.assertNotIn("envoy-internal-requests", codes(report))

    def test_edge_listener_with_internal_only_headers(self):
        result, report, proxy = self._convert(
            use_remote_address=True,
            internal_address_config={"cidr_ranges": [{"address_prefix": "10.0.0.0", "prefix_len": 8}]},
            internal_only_headers=["X-Internal-Role"])
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        removed = self._removed(result, proxy)
        for header in ("x-internal-role", "x-envoy-internal", "x-forwarded-client-cert",
                       "x-envoy-downstream-service-cluster", "x-envoy-downstream-service-node",
                       "x-envoy-decorator-operation", "x-envoy-original-path"):
            self.assertIn(header, removed)
        self.assertIn({"operation": "update", "target": "header", "key": "x-envoy-external-address",
                       "value": "$(client_ip)"}, self._rules(result, proxy))
        self.assertIn("envoy-internal-requests", codes(report, "warning"))
        self.assertFalse(report.has_errors)

    def test_protobuf_bool_and_camel_case_spellings(self):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        hcm = self._hcm(doc)
        hcm["useRemoteAddress"] = {"value": True}
        hcm["route_config"]["internalOnlyHeaders"] = ["x-internal-role"]
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        proxy = one_proxy(self, result.config, "/api")
        removed = self._removed(result, proxy)
        self.assertIn("x-internal-role", removed)
        self.assertIn("x-envoy-original-host", removed)

    def test_internal_only_headers_alone_warn(self):
        _result, report, _proxy = self._convert(internal_only_headers=["x-internal-role"])
        self.assertIn("envoy-internal-requests", codes(report, "warning"))

    def test_sanitization_runs_before_the_routes_own_header_operations(self):
        result, _report, proxy = self._convert(
            internal_only_headers=["x-internal-role"],
            route_headers=[{"header": {"key": "x-internal-role", "value": "gateway"},
                            "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}])
        keyed = [(r["operation"], r["key"]) for r in self._rules(result, proxy) if r["key"] == "x-internal-role"]
        self.assertEqual(keyed, [("remove", "x-internal-role"), ("update", "x-internal-role")])

    def test_internal_only_header_removed_before_external_address_is_set(self):
        # Envoy removes internal_only_headers before it writes x-envoy-external-address on edge requests.
        result, _report, proxy = self._convert(use_remote_address=True,
                                               internal_only_headers=["x-envoy-external-address"])
        keyed = [(r["operation"], r["key"]) for r in self._rules(result, proxy)
                 if r["key"] == "x-envoy-external-address"]
        self.assertEqual(keyed, [("remove", "x-envoy-external-address"), ("update", "x-envoy-external-address")])

    def test_internal_only_header_a_ferrum_plugin_reads_first_refuses(self):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        hcm = self._hcm(doc)
        hcm["http_filters"].insert(0, {"name": "envoy.filters.http.cors"})
        hcm["route_config"]["virtual_hosts"][0]["cors"] = {
            "allow_origin_string_match": [{"exact": "https://app.example.test"}]}
        hcm["route_config"]["internal_only_headers"] = ["Origin"]
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "refused")
        self.assertTrue(report.has_errors)
        # Without the cors plugin the same header is just removed.
        _result, report, proxy = self._convert(internal_only_headers=["Origin"])
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")

    def test_internal_only_gateway_owned_header_refuses(self):
        _result, report, proxy = self._convert(internal_only_headers=["X-Forwarded-For"])
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertTrue(report.has_errors)

    def test_header_prefix_renames_the_sanitized_envoy_headers(self):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        doc["header_prefix"] = "X-Acme"
        self._hcm(doc)["use_remote_address"] = True
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        proxy = one_proxy(self, result.config, "/api")
        keys = [r["key"] for r in self._rules(result, proxy)]
        self.assertIn("x-acme-internal", keys)
        self.assertIn("x-acme-external-address", keys)
        self.assertIn("x-acme-upstream-stream-duration-ms", keys)
        self.assertFalse([k for k in keys if k.startswith("x-envoy-")])
        doc["header_prefix"] = "bad prefix"
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "refused")

    def test_copying_a_sanitized_header_into_another_refuses(self):
        # Ferrum templates read the client's original headers; Envoy's %REQ()% reads them after sanitization.
        for source in ("x-internal-role", "x-forwarded-client-cert", "x-envoy-external-address"):
            with self.subTest(source=source):
                _result, report, proxy = self._convert(
                    use_remote_address=True, internal_only_headers=["x-internal-role"],
                    route_headers=[{"header": {"key": "x-copied", "value": f"%REQ({source})%"},
                                    "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}])
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        # A header the connection manager leaves alone can still be copied.
        result, _report, proxy = self._convert(
            route_headers=[{"header": {"key": "x-copied", "value": "%REQ(x-tenant)%"},
                            "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}])
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn({"operation": "update", "target": "header", "key": "x-copied", "value": "$(header.x-tenant)"},
                      self._rules(result, proxy))

    def test_copying_a_header_an_edge_listener_writes_refuses(self):
        for source in ("x-forwarded-for", "x-forwarded-proto"):
            headers = [{"header": {"key": "x-copied", "value": f"%REQ({source})%"},
                        "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}]
            for edge, status in ((True, "refused"), (False, "migrated")):
                with self.subTest(source=source, edge=edge):
                    _result, _report, proxy = self._convert(use_remote_address=edge, route_headers=headers)
                    self.assertEqual(proxy["labels"]["ferrum-migration/status"], status)

    def test_copying_a_header_changed_at_an_earlier_step_refuses(self):
        add, remove = "request_headers_to_add", "request_headers_to_remove"
        copy, write = ({"header": {"key": key, "value": value}, "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}
                       for key, value in (("x-copied", "%REQ(X-Tenant)%"), ("X-Tenant", "blue")))
        # Envoy evaluates route, virtual host, route configuration; each level removes, evaluates, then writes.
        for copied_at, changed_at, field, value, most_specific_wins, status in (
            ("route", "route", remove, "X-Tenant", False, "refused"),
            ("config", "route", remove, "x-tenant", False, "refused"),
            ("route", "config", remove, "x-tenant", False, "migrated"),
            ("route", "config", remove, "x-tenant", True, "refused"),
            ("vhost", "route", add, write, False, "refused"),
            ("vhost", "route", add, write, True, "migrated"),
            ("route", "route", add, write, False, "migrated"),
        ):
            with self.subTest(copied_at=copied_at, changed_at=changed_at, field=field, wins=most_specific_wins):
                doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                config = self._hcm(doc)["route_config"]
                vhost = config["virtual_hosts"][0]
                levels = {"config": config, "vhost": vhost, "route": vhost["routes"][0]}
                levels[copied_at][add] = [copy]
                levels[changed_at].setdefault(field, []).append(value)
                if most_specific_wins:
                    config["most_specific_header_mutations_wins"] = True
                result, _report, _ = migrate("envoy", yaml.safe_dump(doc))
                proxy = one_proxy(self, result.config, "/api")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], status)

    def test_response_header_values_are_static_text(self):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        self._hcm(doc)["route_config"]["virtual_hosts"][0]["routes"][0]["response_headers_to_add"] = [
            {"header": {"key": key, "value": value}, "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}
            for key, value in (("x-share", "100%%"), ("x-literal", "$(client_ip)"), ("x-tenant", "%REQ(x-tenant)%"),
                               ("x-client", "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"))]
        result, report, _ = migrate("envoy", yaml.safe_dump(doc))
        proxy = one_proxy(self, result.config, "/api")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, proxy, "response_transformer")["config"]["rules"], [
            {"operation": "update", "target": "header", "key": "x-share", "value": "100%"},
            {"operation": "update", "target": "header", "key": "x-literal", "value": "$(client_ip)"}])
        self.assertIn("envoy-response-header", codes(report, "warning"))

    REQUEST_ID = {"header_name": "x-request-id", "echo_downstream": False, "inbound_policy": "generate"}
    COPY_REQUEST_ID = [{"header": {"key": "x-copied", "value": "%REQ(X-Request-Id)%"},
                        "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}]

    def _copied(self, result, proxy):
        return [r["value"] for r in self._rules(result, proxy) if r["key"] == "x-copied"]

    def test_edge_listener_replaces_the_clients_request_id(self):
        result, report, proxy = self._convert(use_remote_address=True, route_headers=self.COPY_REQUEST_ID)
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(plugin(self, result.config, proxy, "correlation_id")["config"], self.REQUEST_ID)
        self.assertEqual(self._copied(result, proxy), ["$(request_id)"])
        self.assertNotIn("envoy-request-id", codes(report))

    def test_listener_that_keeps_the_clients_request_id_gets_no_new_one(self):
        for fields, reported in (({}, True), ({"use_remote_address": False}, True),
                                 ({"use_remote_address": True, "preserve_external_request_id": True}, True),
                                 ({"use_remote_address": True, "generate_request_id": {"value": False}}, False)):
            with self.subTest(fields=fields):
                result, report, proxy = self._convert(route_headers=self.COPY_REQUEST_ID, **fields)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertNotIn("correlation_id", [p["plugin_name"] for p in plugins_of(result.config, proxy)])
                self.assertEqual(self._copied(result, proxy), ["$(header.x-request-id)"])
                self.assertEqual("envoy-request-id" in codes(report, "info"), reported)

    def test_copying_a_removed_request_id_refuses(self):
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        self._hcm(doc)["use_remote_address"] = True
        route = self._hcm(doc)["route_config"]["virtual_hosts"][0]["routes"][0]
        route["request_headers_to_add"] = self.COPY_REQUEST_ID
        for removed, status in (("x-other", "migrated"), ("X-Request-Id", "refused")):
            with self.subTest(removed=removed):
                route["request_headers_to_remove"] = [removed]
                result, _report, _ = migrate("envoy", yaml.safe_dump(doc))
                self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], status)

    def test_address_of_the_connection_needs_listeners_without_trusted_proxies(self):
        headers = [{"header": {"key": "x-peer", "value": "%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%"},
                    "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}]

        def bootstrap(**fields):
            doc = minimal_bootstrap({"path_separated_prefix": "/api"})
            self._hcm(doc)["route_config"]["virtual_hosts"][0]["routes"][0]["request_headers_to_add"] = headers
            self._hcm(doc).update(fields)
            return doc

        def add_listener(doc, **fields):
            other = minimal_bootstrap({"path_separated_prefix": "/other"})
            self._hcm(other).update(fields)
            [listener] = other["static_resources"]["listeners"]
            listener["name"] = "other"
            listener["address"]["socket_address"]["port_value"] = 8081
            doc["static_resources"]["listeners"].append(listener)
            return doc

        proxied = bootstrap(use_remote_address=True)
        proxied["static_resources"]["listeners"][0]["listener_filters"] = [{
            "name": "envoy.filters.listener.proxy_protocol", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol"}}]
        for name, doc, kept in (
            ("edge", bootstrap(use_remote_address=True), True),
            ("no trusted hops", bootstrap(use_remote_address={"value": True}, xff_num_trusted_hops=0), True),
            ("two edge listeners", add_listener(bootstrap(use_remote_address=True), use_remote_address=True), True),
            ("not an edge", bootstrap(), False),
            ("trusted hop", bootstrap(use_remote_address=True, xff_num_trusted_hops=1), False),
            ("PROXY protocol", proxied, False),
            ("another listener", add_listener(bootstrap(use_remote_address=True)), False),
        ):
            with self.subTest(name=name):
                result, _report, plan = migrate("envoy", yaml.safe_dump(doc))
                refusals = " ".join(reason for route in plan.routes for reason in route.refusals)
                self.assertEqual("address of the connection" in refusals, not kept)
                proxy = one_proxy(self, result.config, "/api")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated" if kept else "refused")
                self.assertEqual({"operation": "update", "target": "header", "key": "x-peer", "value": "$(client_ip)"}
                                 in [rule for item in plugins_of(result.config, proxy)
                                     for rule in item["config"].get("rules", [])], kept)

    def test_add_user_agent_is_reported(self):
        _result, report, _proxy = self._convert(use_remote_address=True, add_user_agent=True)
        self.assertIn("envoy-user-agent", codes(report, "warning"))

    def test_invalid_internal_only_headers_refuse(self):
        for value in (["bad header"], "x-internal-role", [7]):
            with self.subTest(value=value):
                _result, report, proxy = self._convert(internal_only_headers=value)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertTrue(report.has_errors)

    def test_xfcc_without_client_certificates_is_removed_in_every_mode_but_always_forward_only(self):
        for mode in ("SANITIZE", "FORWARD_ONLY", "APPEND_FORWARD", "SANITIZE_SET", 0, 1, 2, 3):
            with self.subTest(mode=mode):
                result, report, proxy = self._convert(forward_client_cert_details=mode)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertIn("x-forwarded-client-cert", self._removed(result, proxy))
                self.assertFalse(report.has_errors)
        for mode in ("ALWAYS_FORWARD_ONLY", 4):
            with self.subTest(mode=mode):
                result, _report, proxy = self._convert(forward_client_cert_details=mode)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertNotIn("x-forwarded-client-cert", self._removed(result, proxy))

    def test_xfcc_set_from_the_client_certificate_refuses(self):
        for mode in ("SANITIZE_SET", "APPEND_FORWARD", 2, 3):
            with self.subTest(mode=mode):
                _result, report, proxy = self._convert(
                    mtls=True, forward_client_cert_details=mode,
                    set_current_client_cert_details={"subject": True, "uri": True})
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("envoy-forward-client-cert", codes(report, "error"))

    def test_xfcc_on_client_certificate_listener(self):
        result, report, proxy = self._convert(mtls=True)
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertIn("x-forwarded-client-cert", self._removed(result, proxy))
        self.assertFalse(report.has_errors)
        for mode in ("FORWARD_ONLY", "ALWAYS_FORWARD_ONLY"):
            with self.subTest(mode=mode):
                result, report, proxy = self._convert(mtls=True, forward_client_cert_details=mode)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertNotIn("x-forwarded-client-cert", self._removed(result, proxy))
                self.assertNotIn("envoy-forward-client-cert", codes(report))

    def test_unknown_xfcc_handling_refuses(self):
        for fields in ({"forward_client_cert_details": "BOGUS"}, {"forward_client_cert_details": True},
                       {"forward_client_cert_details": 9}, {"forward_client_cert_details": {"x": 1}},
                       {"forward_client_cert_matcher": {"matcher_list": {"matchers": []}}}):
            with self.subTest(fields=fields):
                _result, report, proxy = self._convert(**copy.deepcopy(fields))
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("envoy-forward-client-cert", codes(report, "error"))


class EnvoyHeaderEvaluationTest(unittest.TestCase):
    """Route, virtual host and route configuration each remove, then write; Ferrum runs one ordered list of rules."""

    OVERWRITE, ABSENT, APPEND = "OVERWRITE_IF_EXISTS_OR_ADD", "ADD_IF_ABSENT", "APPEND_IF_EXISTS_OR_ADD"
    TRANSFORMERS = (("request", "request_transformer"), ("response", "response_transformer"))

    @staticmethod
    def write(value, action=OVERWRITE, key="X-Tier", **fields):
        return {"header": {"key": key, "value": value}, "append_action": action, **fields}

    def convert(self, side, most_specific_wins=None, action=None, **levels):
        """``levels``: ``route``, ``vhost`` and ``config`` as ``(names to remove, headers to add)``."""
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        config = EnvoyRequestSanitizationTest._hcm(doc)["route_config"]
        vhost = config["virtual_hosts"][0]
        route = vhost["routes"][0]
        if action:
            del route["route"]
            route.update(action)
        if most_specific_wins is not None:
            config["most_specific_header_mutations_wins"] = most_specific_wins
        for name, (remove, add) in levels.items():
            level = {"route": route, "vhost": vhost, "config": config}[name]
            level[f"{side}_headers_to_remove"], level[f"{side}_headers_to_add"] = remove, add
        result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        proxy = one_proxy(self, result.config, "/api")
        rules = [(rule["operation"], rule.get("value")) for item in plugins_of(result.config, proxy)
                 if item["plugin_name"] == dict(self.TRANSFORMERS)[side] for rule in item["config"]["rules"]
                 if rule["key"] == "x-tier"]
        return proxy["labels"]["ferrum-migration/status"], rules, report

    def test_levels_run_in_envoys_order(self):
        levels = {name: ([], [self.write(name)]) for name in ("route", "vhost", "config")}
        for side, _transformer in self.TRANSFORMERS:
            for wins, order in ((None, ["route", "vhost", "config"]), (False, ["route", "vhost", "config"]),
                                (True, ["config", "vhost", "route"])):
                with self.subTest(side=side, wins=wins):
                    status, rules, _report = self.convert(side, wins, **levels)
                    self.assertEqual(status, "migrated")
                    self.assertEqual(rules, [("update", name) for name in order])

    def test_a_later_level_removes_what_an_earlier_one_wrote(self):
        levels = {"route": ([], [self.write("gold")]), "vhost": (["x-tier"], [])}
        for side, _transformer in self.TRANSFORMERS:
            for wins, expected in ((False, [("update", "gold"), ("remove", None)]),
                                   (True, [("remove", None), ("update", "gold")])):
                with self.subTest(side=side, wins=wins):
                    status, rules, _report = self.convert(side, wins, **levels)
                    self.assertEqual((status, rules), ("migrated", expected))

    def test_a_level_removes_before_it_writes(self):
        # A removed header is missing, so appending to it is the same as adding it.
        for side, _transformer in self.TRANSFORMERS:
            for action, operation in ((self.OVERWRITE, "update"), (self.ABSENT, "add"), (self.APPEND, "add")):
                with self.subTest(side=side, action=action):
                    status, rules, report = self.convert(
                        side, route=(["x-tier"], [self.write("gold", action)]))
                    self.assertEqual((status, rules), ("migrated", [("remove", None), (operation, "gold")]))
                    self.assertNotIn("envoy-response-append", codes(report))

    def test_appending_to_a_value_that_may_be_there(self):
        level = ([], [self.write("gold", self.APPEND)])
        self.assertEqual(self.convert("request", route=level)[0], "refused")
        status, rules, report = self.convert("response", route=level)
        self.assertEqual((status, rules), ("migrated", [("add", "gold")]))
        self.assertIn("envoy-response-append", codes(report, "warning"))
        # Both values come from the configuration: Envoy always sends two.
        for side, _transformer in self.TRANSFORMERS:
            with self.subTest(side=side):
                status, _rules, _report = self.convert(side, route=([], [self.write("gold")]), vhost=level)
                self.assertEqual(status, "refused")

    def test_several_writes_of_one_header_at_one_level(self):
        # Envoy looks up which headers exist before the level writes any.
        local = {"direct_response": {"status": 200, "body": {"inline_string": "ok"}}}
        for actions in ((self.OVERWRITE, self.APPEND), (self.APPEND, self.OVERWRITE), (self.APPEND, self.APPEND),
                        (self.OVERWRITE, self.ABSENT), (self.ABSENT, self.ABSENT)):
            level = ([], [self.write(str(index), action) for index, action in enumerate(actions)])
            for side, action in (("request", None), ("response", None), ("response", local)):
                with self.subTest(actions=actions, side=side, local=action is not None):
                    self.assertEqual(self.convert(side, action=action, route=level)[0], "refused")
        level = ([], [self.write("first"), self.write("second")])
        for side, _transformer in self.TRANSFORMERS:
            with self.subTest(side=side):
                status, rules, _report = self.convert(side, route=level)
                self.assertEqual((status, rules), ("migrated", [("update", "first"), ("update", "second")]))

    def test_empty_values(self):
        for side, _transformer in self.TRANSFORMERS:
            for fields, expected in (({}, []), ({"keep_empty_value": True}, [("update", "")])):
                with self.subTest(side=side, fields=fields):
                    status, rules, _report = self.convert(side, route=([], [self.write("", **fields)]))
                    self.assertEqual((status, rules), ("migrated", expected))
        # Without the copied header Envoy sends an empty one; Ferrum sends none.
        for fields, expected in (({}, "migrated"), ({"keep_empty_value": True}, "refused")):
            with self.subTest(fields=fields):
                status, _rules, _report = self.convert("request", route=([], [self.write("%REQ(x-a)%", **fields)]))
                self.assertEqual(status, expected)

    def test_unreadable_settings_are_not_guessed(self):
        levels = {"route": ([], [self.write("gold")])}
        for side, _transformer in self.TRANSFORMERS:
            with self.subTest(side=side):
                self.assertEqual(self.convert(side, "yes", **levels)[0], "refused")
        for fields in ({"append": "no", "append_action": None}, {"append": False}):
            level = ([], [self.write("gold", **fields)])
            with self.subTest(fields=fields):
                self.assertEqual(self.convert("request", route=level)[0], "refused")
                status, rules, report = self.convert("response", route=level)
                self.assertEqual((status, rules), ("migrated", []))
                self.assertIn("envoy-response-header", codes(report, "warning"))



class EnvoyUnmigratedListenerTest(unittest.TestCase):
    """What decides whether a request may pass before the route table is never dropped while the routes stay live."""

    @staticmethod
    def _listener(doc):
        return doc["static_resources"]["listeners"][0]

    def test_listener_that_selects_or_filters_connections_is_skipped(self):
        rbac = {"name": "envoy.filters.network.rbac", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.network.rbac.v3.RBAC", "stat_prefix": "x"}}
        original_dst = {"name": "envoy.filters.listener.original_dst", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.listener.original_dst.v3.OriginalDst"}}

        def source_ranges(listener):
            listener["filter_chains"][0]["filter_chain_match"] = {
                "source_prefix_ranges": [{"address_prefix": "192.0.2.0", "prefix_len": 24}]}

        for name, change, code in (
                ("source ranges", source_ranges, "envoy-filter-chain-match"),
                ("two chains", lambda item: item["filter_chains"].append(copy.deepcopy(item["filter_chains"][0])),
                 "envoy-filter-chains"),
                ("network rbac", lambda item: item["filter_chains"][0]["filters"].insert(0, rbac),
                 "envoy-network-filters"),
                ("original_dst", lambda item: item.update(listener_filters=[original_dst]), "envoy-original-dst")):
            with self.subTest(name):
                doc = minimal_bootstrap({"path_separated_prefix": "/api"})
                change(self._listener(doc))
                result, report, _ = migrate("envoy", yaml.safe_dump(doc))
                self.assertEqual(live_routes(result.config), [])
                self.assertIn(code, codes(report, "error"))
        result, _report, _ = migrate("envoy", yaml.safe_dump(minimal_bootstrap({"path_separated_prefix": "/api"})))
        self.assertEqual(live_routes(result.config), [("/api", [])])

    def test_client_certificate_trust_outside_the_input_refuses_the_routes(self):
        file_ca = {"trusted_ca": {"filename": "/etc/synthetic/client-ca.pem"}}
        # Optional validation (require_client_certificate unset) also refuses when the trust comes from elsewhere;
        # without any trust source, only a required certificate does.
        for name, required, context in (
                ("sds", False, {"validation_context_sds_secret_config": {"name": "client-ca"}}),
                ("combined", False, {"combined_validation_context": {
                    "default_validation_context": file_ca,
                    "validation_context_sds_secret_config": {"name": "client-ca"}}}),
                ("no ca", True, {})):
            with self.subTest(name):
                doc = with_client_cert_listener(minimal_bootstrap({"path_separated_prefix": "/api"}), file_ca)
                downstream = self._listener(doc)["filter_chains"][0]["transport_socket"]["typed_config"]
                if not required:
                    del downstream["require_client_certificate"]
                tls = downstream["common_tls_context"]
                del tls["validation_context"]
                tls.update(context)
                result, report, plan = migrate("envoy", yaml.safe_dump(doc))
                self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "refused")
                self.assertIn("envoy-client-ca", codes(report, "error"))
                self.assertEqual(plan.settings.client_ca_paths, [])


if __name__ == "__main__":
    unittest.main()
