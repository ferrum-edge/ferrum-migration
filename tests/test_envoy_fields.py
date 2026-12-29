"""Envoy fields the translator does not read: a field that is not known to be harmless refuses what it belongs to."""

import copy
import unittest

import yaml

from helpers import assert_structurally_valid, codes, live_routes, migrate, one_proxy, plugin, upstream_of
from test_envoy import bootstrap_with_routes, minimal_bootstrap

TYPE = "type.googleapis.com/"


def listener(doc):
    return doc["static_resources"]["listeners"][0]


def chain(doc):
    return listener(doc)["filter_chains"][0]


def network_filter(doc):
    return chain(doc)["filters"][0]


def hcm(doc):
    return network_filter(doc)["typed_config"]


def common_http(doc):
    return hcm(doc).setdefault("common_http_protocol_options", {})


def http1(doc):
    return hcm(doc).setdefault("http_protocol_options", {})


def http_filter(doc):
    return hcm(doc)["http_filters"][0]


def router(doc):
    return http_filter(doc).setdefault("typed_config", {
        "@type": TYPE + "envoy.extensions.filters.http.router.v3.Router"})


def route_config(doc):
    return hcm(doc)["route_config"]


def vhost(doc):
    return route_config(doc)["virtual_hosts"][0]


def route(doc):
    return vhost(doc)["routes"][0]


def match(doc):
    return route(doc)["match"]


def action(doc):
    return route(doc)["route"]


def weighted(doc):
    if "weighted_clusters" not in action(doc):
        route(doc)["route"] = {"weighted_clusters": {"clusters": [{"name": "c", "weight": 1}]}}
    return action(doc)["weighted_clusters"]


def cluster_weight(doc):
    return weighted(doc)["clusters"][0]


def cluster(doc):
    return doc["static_resources"]["clusters"][0]


def upstream_tls(doc):
    return cluster(doc).setdefault("transport_socket", {"name": "envoy.transport_sockets.tls", "typed_config": {
        "@type": TYPE + "envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext", "sni": "c.internal",
        "common_tls_context": {"validation_context": {"trusted_ca": {"filename": "/etc/ca.pem"}}}}})["typed_config"]


def upstream_common_tls(doc):
    return upstream_tls(doc)["common_tls_context"]


def upstream_validation(doc):
    return upstream_common_tls(doc)["validation_context"]


def upstream_tls_params(doc):
    return upstream_common_tls(doc).setdefault("tls_params", {})


def upstream_ca(doc):
    return upstream_validation(doc)["trusted_ca"]


CLIENT_CERTIFICATE = {"certificate_chain": {"filename": "/etc/c.pem"}, "private_key": {"filename": "/etc/c.key"}}


def upstream_certificate(doc):
    return upstream_common_tls(doc).setdefault("tls_certificates", [dict(CLIENT_CERTIFICATE)])[0]


def http_protocol_options(doc):
    return cluster(doc).setdefault("typed_extension_protocol_options", {}).setdefault(
        "envoy.extensions.upstreams.http.v3.HttpProtocolOptions", {
            "@type": TYPE + "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"})


def auto_sni_options(doc):
    return cluster(doc).setdefault("upstream_http_protocol_options", {})


def listener_address(doc):
    return listener(doc)["address"]["socket_address"]


def load_assignment(doc):
    return cluster(doc)["load_assignment"]


def locality(doc):
    return load_assignment(doc)["endpoints"][0]


def lb_endpoint(doc):
    return locality(doc)["lb_endpoints"][0]


def endpoint(doc):
    return lb_endpoint(doc)["endpoint"]


def endpoint_address(doc):
    return endpoint(doc)["address"]["socket_address"]


LEVELS = (listener, chain, network_filter, hcm, common_http, http1, http_filter, router, route_config, vhost, route,
          match, action, weighted, cluster_weight, cluster, upstream_tls, upstream_common_tls, upstream_validation,
          upstream_tls_params, upstream_ca, upstream_certificate, http_protocol_options, auto_sni_options,
          listener_address, load_assignment, locality, lb_endpoint, endpoint, endpoint_address)


class EnvoyFieldsTest(unittest.TestCase):
    def convert(self, *changes):
        """Convert the minimal bootstrap after ``(level, fields)`` changes; returns result, report and plan."""
        doc = minimal_bootstrap({"path_separated_prefix": "/api"})
        for level, fields in changes:
            level(doc).update(copy.deepcopy(fields))
        result, report, plan = migrate("envoy", yaml.safe_dump(doc))
        assert_structurally_valid(self, result.config)
        return result, report, plan

    def assert_not_forwarded(self, result, report, field):
        self.assertEqual(live_routes(result.config), [])
        messages = [item.message for item in report.caveats if item.severity == "error"]
        self.assertTrue(any(field in message for message in messages), messages)

    def assert_migrated(self, result, report):
        self.assertEqual([path for path, _hosts in live_routes(result.config)], ["/api"])
        self.assertFalse(report.has_errors, report.caveats)

    def test_unknown_field_refuses_at_every_level(self):
        for level in LEVELS:
            for fields in ({"future_field": {"x": 1}}, {"futureField": {"x": 1}}, {"future_field": {}},
                           {"future_field": False}):
                with self.subTest(level=level.__name__, fields=fields):
                    result, report, _plan = self.convert((level, fields))
                    self.assert_not_forwarded(result, report, "future_field")

    def test_unset_unknown_field_changes_nothing(self):
        for level in LEVELS:
            for value in (None, "", []):
                with self.subTest(level=level.__name__, value=value):
                    result, report, _plan = self.convert((level, {"future_field": value}))
                    self.assert_migrated(result, report)

    def test_report_names_fields_without_values(self):
        _result, report, _plan = self.convert((hcm, {"future_field": {"x": "synthetic-value"}}))
        self.assertIn("envoy-unsupported-field", codes(report, "error"))
        self.assertFalse(any("synthetic-value" in item.message for item in report.caveats))

    def test_listener_settings_that_select_connections_skip_the_listener(self):
        source_ip = {"matcher_tree": {
            "input": {"name": "ip", "typed_config": {
                "@type": TYPE + "envoy.extensions.matching.common_inputs.network.v3.SourceIPInput"}},
            "exact_match_map": {"map": {"192.0.2.7": {"action": {"name": "internal"}}}}}}
        for level, fields in (
            (listener, {"filter_chain_matcher": source_ip}),
            (listener, {"default_filter_chain": {"filters": []}}),
            (listener, {"fcds_config": {}}),
            (listener, {"bind_to_port": False}),
            (listener, {"bind_to_port": {"value": False}}),
            (listener, {"deprecated_v1": {"bind_to_port": False}}),
            (listener, {"use_original_dst": True}),
            (listener, {"socket_options": [{"level": 1, "name": 25, "buf_value": "ZXRoMQ=="}]}),
            (listener, {"api_listener": {}}),
            (chain, {"tls_context": {"require_client_certificate": True}}),
            (chain, {"transport_socket": {"name": "envoy.transport_sockets.tls",
                                          "config": {"require_client_certificate": True}}}),
            (chain, {"transport_socket": {"name": "envoy.transport_sockets.tap", "typed_config": {
                "@type": TYPE + "envoy.extensions.transport_sockets.tap.v3.Tap"}}}),
        ):
            with self.subTest(fields=fields):
                result, report, _plan = self.convert((level, fields))
                self.assertEqual(live_routes(result.config), [])
                self.assertIn("envoy-unsupported-field", codes(report, "error"))

    def test_harmless_listener_settings_migrate(self):
        for level, fields in (
            (listener, {"bind_to_port": True, "use_original_dst": False, "enable_reuse_port": True,
                        "per_connection_buffer_limit_bytes": 32768, "traffic_direction": "INBOUND",
                        "socket_options": [{"level": 1, "name": 9, "int_value": 1}]}),
            (chain, {"name": "main", "transport_socket": {"name": "envoy.transport_sockets.raw_buffer"}}),
            (chain, {"transport_socket": {"name": "plain", "typed_config": {
                "@type": TYPE + "envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer"}}}),
        ):
            with self.subTest(fields=fields):
                result, report, _plan = self.convert((level, fields))
                self.assert_migrated(result, report)

    def test_use_proxy_proto_suggests_proxy_protocol(self):
        result, report, plan = self.convert((chain, {"use_proxy_proto": True}))
        self.assert_migrated(result, report)
        self.assertTrue(plan.settings.proxy_protocol)
        self.assertIn("envoy-proxy-protocol", codes(report, "warning"))

    def test_connection_manager_settings_that_reject_or_change_requests_refuse(self):
        mutation = [{"name": "strip", "typed_config": {
            "@type": TYPE + "envoy.extensions.http.early_header_mutation.header_mutation.v3.HeaderMutation",
            "mutations": [{"remove": "x-remote-user"}]}}]
        custom_header = [{"name": "header", "typed_config": {
            "@type": TYPE + "envoy.extensions.http.original_ip_detection.custom_header.v3.CustomHeaderConfig",
            "header_name": "x-client", "reject_with_status": {"code": "Forbidden"}}}]
        upstream_filter = [{"name": "envoy.filters.http.header_mutation"}]
        for level, fields, named in (
            (hcm, {"early_header_mutation_extensions": mutation}, "early_header_mutation_extensions"),
            (hcm, {"original_ip_detection_extensions": custom_header}, "original_ip_detection_extensions"),
            (hcm, {"typed_header_validation_config": {"name": "strict"}}, "typed_header_validation_config"),
            (common_http, {"headers_with_underscores_action": "REJECT_REQUEST"}, "headers_with_underscores_action"),
            (common_http, {"headers_with_underscores_action": "DROP_HEADER"}, "headers_with_underscores_action"),
            (common_http, {"headers_with_underscores_action": 1}, "headers_with_underscores_action"),
            (common_http, {"headers_with_underscores_action": True}, "headers_with_underscores_action"),
            (http1, {"ignore_http_11_upgrade": [{"exact": "websocket"}]}, "ignore_http_11_upgrade"),
            (router, {"upstream_http_filters": upstream_filter}, "upstream_http_filters"),
            (route_config, {"vhds": {"config_source": {"ads": {}}}}, "vhds"),
            (route_config, {"vhost_header": "x-tenant-host"}, "vhost_header"),
            (route_config, {"ignore_path_parameters_in_path_matching": True},
             "ignore_path_parameters_in_path_matching"),
            (route_config, {"route_specifiers": [{"name": "drop"}]}, "route_specifiers"),
            (vhost, {"matcher": {"matcher_list": {"matchers": []}}}, "matcher"),
            (vhost, {"require_tls": "SOMETIMES"}, "require_tls"),
            (action, {"path_rewrite": "/internal%REQ(x-suffix)%"}, "path_rewrite"),
            (weighted, {"header_name": "x-variant"}, "header_name"),
        ):
            with self.subTest(level=level.__name__, fields=fields):
                result, report, _plan = self.convert((level, fields))
                self.assert_not_forwarded(result, report, named)

    def test_cookie_match_refuses_the_route_and_what_it_shadows(self):
        cookies = [{"name": "staff", "string_match": {"exact": "yes"}}]
        doc = bootstrap_with_routes([
            {"name": "staff", "match": {"path_separated_prefix": "/admin", "cookies": cookies},
             "route": {"cluster": "c"}},
            {"name": "rest", "match": {"path_separated_prefix": "/admin"}, "route": {"cluster": "c"}},
            {"name": "other", "match": {"path_separated_prefix": "/app"}, "route": {"cluster": "c"}}])
        result, report, _plan = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual([path for path, _hosts in live_routes(result.config)], ["/app"])
        self.assertTrue(report.has_errors)

    def test_cluster_settings_that_select_endpoints_refuse(self):
        subset_policy = {"policies": [{"typed_extension_config": {"name": "subset", "typed_config": {
            "@type": TYPE + "envoy.extensions.load_balancing_policies.subset.v3.Subset"}}}]}
        header_mutation = {"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": {
            "@type": TYPE + "envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
            "http_filters": [{"name": "envoy.filters.http.header_mutation"},
                             {"name": "envoy.filters.http.upstream_codec"}]}}
        for changes, named in (
            (((cluster, {"lb_subset_config": {"fallback_policy": "NO_FALLBACK", "subset_selectors": [
                {"keys": ["tenant"]}]}}),
              (action, {"metadata_match": {"filter_metadata": {"envoy.lb": {"tenant": "a"}}}})), "lb_subset_config"),
            (((cluster, {"load_balancing_policy": subset_policy}),), "load_balancing_policy"),
            (((cluster, {"load_balancing_policy": {"policies": []}}),), "load_balancing_policy"),
            (((cluster, {"transport_socket_matcher": {"matcher_list": {}}}),), "transport_socket_matcher"),
            (((cluster, {"filters": [{"name": "envoy.filters.network.upstream"}]}),), "filters"),
            (((cluster, {"tls_context": {"sni": "c.internal"}}),), "tls_context"),
            (((cluster, {"typed_extension_protocol_options": header_mutation}),), "http_filters"),
        ):
            with self.subTest(named=named):
                result, report, _plan = self.convert(*changes)
                self.assert_not_forwarded(result, report, named)

    def test_upstream_tls_settings_that_limit_the_backend_certificate_refuse(self):
        for changes, named in (
            (((upstream_tls, {"enforce_rsa_key_usage": True}),), "enforce_rsa_key_usage"),
            (((upstream_tls, {"enforce_rsa_key_usage": {"value": True}}),), "enforce_rsa_key_usage"),
            (((upstream_tls, {"enforceRsaKeyUsage": True}),), "enforce_rsa_key_usage"),
            (((upstream_tls, {"auto_sni_san_validation": True, "sni": ""}),), "auto_sni_san_validation"),
            (((upstream_common_tls, {"custom_handshaker": {"name": "handshaker"}}),), "custom_handshaker"),
            (((upstream_common_tls, {"custom_tls_certificate_selector": {"name": "selector"}}),),
             "custom_tls_certificate_selector"),
            (((upstream_common_tls, {"tls_certificate_provider_instance": {"instance_name": "client"}}),),
             "tls_certificate_provider_instance"),
            (((upstream_validation, {"max_verify_depth": 0}),), "max_verify_depth"),
            (((upstream_validation, {"max_verify_depth": 1}),), "max_verify_depth"),
            (((upstream_validation, {"system_root_certs": {}}),), "system_root_certs"),
            (((upstream_validation, {"custom_validator_config": {}}),), "custom_validator_config"),
            (((upstream_validation, {"allow_expired_certificate": True}),), "allow_expired_certificate"),
            (((upstream_validation, {"trust_chain_verification": "ACCEPT_UNTRUSTED"}),), "trust_chain_verification"),
            (((upstream_validation, {"trusted_ca": {}}),), "trusted CA"),
            (((upstream_validation, {"trusted_ca": "/etc/ca.pem"}),), "trusted_ca"),
            (((upstream_common_tls, {"validation_context": "x"}),), "validation_context"),
            (((upstream_common_tls, {"combined_validation_context": {}}),), "combined TLS validation"),
            (((upstream_common_tls, {"tls_params": False}),), "tls_params"),
            (((upstream_common_tls, {"tls_certificates": {}}),), "tls_certificates"),
            (((upstream_certificate, {"password": {"filename": "/etc/p"}}),), "password"),
            (((upstream_common_tls, {"tls_certificates": [CLIENT_CERTIFICATE, CLIENT_CERTIFICATE]}),),
             "tls_certificates"),
            (((upstream_common_tls, {"tls_certificates": [CLIENT_CERTIFICATE,
                                                          {**CLIENT_CERTIFICATE, "future_field": False}]}),),
             "future_field"),
            (((upstream_validation, {"match_typed_subject_alt_names": [
                {"san_type": "DNS", "matcher": {"exact": "c.internal"}, "future_field": False}]}),), "future_field"),
            (((upstream_common_tls, {"tls_params": {"tls_maximum_protocol_version": "TLSv1_2"}}),), "tls_params"),
            (((upstream_common_tls, {"tls_params": {"tls_maximum_protocol_version": 3}}),), "tls_params"),
            (((upstream_common_tls, {"tls_params": {"tls_minimum_protocol_version": "TLSv1_3"}}),), "tls_params"),
            (((upstream_tls, {"common_tls_context": "x"}),), "common_tls_context"),
            (((upstream_tls, {"common_tls_context": False}),), "common_tls_context"),
            (((upstream_tls, {"sni": {"x": 1}}),), "sni"),
            (((upstream_tls, {}), (cluster, {"upstream_http_protocol_options": "x"})),
             "upstream_http_protocol_options"),
        ):
            with self.subTest(changes=changes):
                result, report, _plan = self.convert(*changes)
                self.assert_not_forwarded(result, report, named)

    def test_upstream_tls_settings_ferrum_keeps_migrate(self):
        for level, fields in (
            (upstream_tls, {}),
            (upstream_tls, {"enforce_rsa_key_usage": False, "auto_sni_san_validation": False, "auto_host_sni": False,
                            "allow_renegotiation": False, "max_session_keys": 2}),
            (upstream_tls, {"enforce_rsa_key_usage": {"value": False}}),
            # Ferrum checks the certificate against the server name it sends.
            (upstream_tls, {"auto_sni_san_validation": True}),
            (upstream_common_tls, {"alpn_protocols": ["h2", "http/1.1"]}),
            (upstream_common_tls, {"tls_params": {"tls_maximum_protocol_version": "TLSv1_3"}}),
            (upstream_common_tls, {"tls_params": {"tls_minimum_protocol_version": "TLSv1_2",
                                                  "tls_maximum_protocol_version": "TLS_AUTO"}}),
            (upstream_validation, {"match_typed_subject_alt_names": [
                {"san_type": "DNS", "matcher": {"exact": "c.internal"}}]}),
            (upstream_validation, {"allow_expired_certificate": False, "only_verify_leaf_cert_crl": False,
                                   "require_signed_certificate_timestamp": {"value": False},
                                   "trust_chain_verification": "VERIFY_TRUST_CHAIN"}),
        ):
            with self.subTest(fields=fields):
                result, report, _plan = self.convert((level, fields))
                self.assert_migrated(result, report)
                self.assertNotIn("envoy-fields-omitted", codes(report))
                proxy = one_proxy(self, result.config, "/api")
                upstream = upstream_of(result.config, proxy)
                self.assertEqual(proxy["backend_scheme"], "https")
                self.assertIs(upstream["backend_tls_verify_server_cert"], True)
                self.assertEqual(upstream["backend_tls_sni"], "c.internal")

    def test_automatic_server_names_migrate_only_when_ferrum_checks_the_same_name(self):
        def endpoints(*hosts):
            return (load_assignment, {"endpoints": [{"lb_endpoints": [
                {"endpoint": {"address": {"socket_address": {"address": host, "port_value": 443}}}}
                for host in hosts]}]})

        def with_other_name(locality, **fields):
            """``c.internal``, and ``b.internal`` in a second locality."""
            used, other = ({"endpoint": {"address": {"socket_address": {"address": host, "port_value": 443}}}}
                           for host in ("c.internal", "b.internal"))
            return (load_assignment, {"endpoints": [{"lb_endpoints": [used]},
                                                    {"lb_endpoints": [{**other, **fields}], **locality}]})

        validate = (upstream_tls, {"auto_sni_san_validation": True})
        by_host = (upstream_tls, {"auto_sni_san_validation": True, "auto_host_sni": True})
        no_sni = (upstream_tls, {"sni": ""})
        for label, changes, same in (
            ("fixed sni", (validate,), True),
            ("fixed sni for other addresses", (validate, endpoints("10.0.0.1", "b.internal")), True),
            ("address as sni", (by_host,), True),
            ("no sni", (by_host, no_sni), True),
            ("no sni, two names", (by_host, no_sni, endpoints("a.internal", "b.internal")), True),
            ("the same hostname", (by_host, (endpoint, {"hostname": "C.internal"})), True),
            ("auto_sni off", (validate, (auto_sni_options, {"auto_sni": False, "auto_san_validation": False})), True),
            ("no name at all", (validate, no_sni), False),
            ("standby of another name", (by_host, with_other_name({"priority": 1})), True),
            ("no standby", (by_host, with_other_name({"priority": 0})), False),
            ("draining endpoint of another name", (by_host, with_other_name({}, health_status="DRAINING")), True),
            ("sni of another host", (by_host, endpoints("b.internal")), False),
            ("another hostname", (by_host, (endpoint, {"hostname": "other.internal"})), False),
            ("another hostname, no sni", (by_host, no_sni, (endpoint, {"hostname": "other.internal"})), False),
            ("IP address, no sni", (by_host, no_sni, endpoints("10.0.0.1")), False),
            ("address of a static cluster", (by_host, no_sni, (cluster, {"type": "STATIC"})), False),
            ("name of the request", (validate, (auto_sni_options, {"auto_sni": True})), False),
            ("name of the request, typed options", (validate, (http_protocol_options, {
                "upstream_http_protocol_options": {"auto_sni": True}})), False),
        ):
            with self.subTest(label):
                result, report, _plan = self.convert(*changes)
                if same:
                    self.assert_migrated(result, report)
                else:
                    self.assert_not_forwarded(result, report, "auto_sni_san_validation")

    def test_certificate_checks_against_the_request_host_refuse(self):
        options = {"auto_sni": True, "auto_san_validation": True}
        for changes in (((auto_sni_options, options),),
                        ((http_protocol_options, {"upstream_http_protocol_options": options}),)):
            result, report, _plan = self.convert((upstream_tls, {}), *changes)
            self.assert_not_forwarded(result, report, "auto_san_validation")
            # A cluster without TLS has no certificate to check.
            result, report, _plan = self.convert(*changes)
            self.assert_migrated(result, report)
        result, report, _plan = self.convert((upstream_tls, {}), (auto_sni_options, {"auto_sni": True}))
        self.assert_migrated(result, report)
        self.assertIn("envoy-fields-omitted", codes(report, "warning"))

    def test_unverified_backend_is_reported_with_automatic_validation(self):
        result, report, _plan = self.convert((upstream_tls, {"auto_sni_san_validation": True,
                                                             "common_tls_context": {}}))
        self.assert_migrated(result, report)
        self.assertIn("backend-tls-verify-enabled", codes(report, "warning"))

    def test_upstream_session_and_protocol_limits_are_reported(self):
        for level, fields, severity in (
            (upstream_tls, {"max_session_keys": 0}, "error"),
            (upstream_tls, {"max_session_keys": {"value": 0}}, "error"),
            (upstream_common_tls, {"alpn_protocols": ["http/1.1"]}, "error"),
            (upstream_common_tls, {"alpn_protocols": ["h2"]}, "warning"),
            (upstream_common_tls, {"alpn_protocols": ["h2", "http/1.1", "other"]}, "warning"),
        ):
            with self.subTest(fields=fields):
                result, report, _plan = self.convert((level, fields))
                self.assertEqual([path for path, _hosts in live_routes(result.config)], ["/api"])
                self.assertIn("envoy-upstream-tls", codes(report, severity))
                self.assertEqual(report.has_errors, severity == "error")
        for fields in ({"max_send_fragment": 4096}, {"key_log": {"path": "/tmp/keys"}},
                       {"certificate_compression": [{"name": "brotli"}]}):
            with self.subTest(fields=fields):
                result, report, _plan = self.convert((upstream_common_tls, fields))
                self.assert_migrated(result, report)
                self.assertIn("envoy-fields-omitted", codes(report, "warning"))

    def test_cluster_protocol_options_and_whole_cluster_policies_migrate_with_a_warning(self):
        options = {"@type": TYPE + "envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
                   "explicit_http_config": {"http2_protocol_options": {}},
                   "http_filters": [{"name": "envoy.filters.http.upstream_codec"}]}
        result, report, _plan = self.convert((cluster, {"typed_extension_protocol_options": {
            "envoy.extensions.upstreams.http.v3.HttpProtocolOptions": options}}))
        self.assert_migrated(result, report)
        self.assertIn("envoy-fields-omitted", codes(report, "warning"))
        result, report, _plan = self.convert((cluster, {"load_balancing_policy": {"policies": [
            {"typed_extension_config": {"name": "lr", "typed_config": {
                "@type": TYPE + "envoy.extensions.load_balancing_policies.least_request.v3.LeastRequest"}}}]}}))
        self.assert_migrated(result, report)
        self.assertIn("envoy-lb-policy", codes(report, "warning"))

    def test_static_response_fields(self):
        redirect = {"scheme_redirect": "https", "host_redirect": "www.example.test", "path_redirect": "/new",
                    "strip_query": True}
        for answer in ({"direct_response": {"status": 403, "future_field": True}},
                       {"direct_response": {"status": 403, "body": {"future_field": "X"}}},
                       {"direct_response": {"status": 403, "body_format": {"text_format": "%LOCAL_REPLY_BODY%"}}},
                       {"redirect": {**redirect, "future_field": True}},
                       {"redirect": {"https_redirect": True, "regex_rewrite": {"substitution": "/x"}}}):
            with self.subTest(answer=answer):
                doc = bootstrap_with_routes([{"name": "r", "match": {"path_separated_prefix": "/api"}, **answer}])
                result, _report, _plan = migrate("envoy", yaml.safe_dump(doc))
                proxy = one_proxy(self, result.config, "/api")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        doc = bootstrap_with_routes([{"name": "r", "match": {"path_separated_prefix": "/api"}, "redirect": redirect}])
        result, _report, _plan = migrate("envoy", yaml.safe_dump(doc))
        self.assertEqual(one_proxy(self, result.config, "/api")["labels"]["ferrum-migration/status"], "terminated")

    def test_metadata_match_without_subsets_changes_nothing(self):
        result, report, _plan = self.convert(
            (action, {"metadata_match": {"filter_metadata": {"envoy.lb": {"tenant": "a"}}}}))
        self.assert_migrated(result, report)

    def test_known_settings_without_an_equivalent_warn(self):
        for level, fields in (
            (listener, {"additional_addresses": [{"address": {"socket_address": {"address": "192.0.2.1",
                                                                              "port_value": 8081}}}]}),
            (hcm, {"server_name": "edge", "stream_idle_timeout": "5s", "max_request_headers_kb": 16}),
            (common_http, {"idle_timeout": "60s", "max_headers_count": 50}),
            (vhost, {"hedge_policy": {"hedge_on_per_try_timeout": True}}),
            (action, {"max_stream_duration": {"max_stream_duration": "30s"}}),
            (upstream_tls, {"allow_renegotiation": True, "auto_host_sni": True}),
        ):
            with self.subTest(fields=fields):
                result, report, _plan = self.convert((level, fields))
                self.assert_migrated(result, report)
                message = next(item.message for item in report.caveats if item.code == "envoy-fields-omitted")
                for name in fields:
                    self.assertIn(name, message)

    def test_harmless_settings_are_not_reported(self):
        result, report, _plan = self.convert(
            (hcm, {"stat_prefix": "ingress", "codec_type": "AUTO", "normalize_path": True, "merge_slashes": True,
                   "path_with_escaped_slashes_action": "REJECT_REQUEST", "skip_xff_append": False,
                   "access_log": [{"name": "envoy.access_loggers.stdout"}], "http2_protocol_options": {}}),
            (common_http, {"headers_with_underscores_action": "ALLOW"}),
            (http1, {"accept_http_10": True}),
            (vhost, {"virtual_clusters": [{"name": "all"}]}),
            (route, {"decorator": {"operation": "api"}, "metadata": {"filter_metadata": {"x": {"y": 1}}}}),
            (cluster, {"alt_stat_name": "c", "dns_refresh_rate": "5s"}))
        self.assert_migrated(result, report)
        self.assertNotIn("envoy-fields-omitted", codes(report))

    def test_forwarded_for_detection_extension_is_reported_like_trusted_hops(self):
        result, report, _plan = self.convert((hcm, {"original_ip_detection_extensions": [
            {"name": "envoy.http.original_ip_detection.xff", "typed_config": {
                "@type": TYPE + "envoy.extensions.http.original_ip_detection.xff.v3.XffConfig",
                "xff_num_trusted_hops": 1}}]}))
        self.assert_migrated(result, report)
        self.assertIn("envoy-xff", codes(report, "warning"))

    def test_headers_envoy_overwrites_are_removed(self):
        result, report, _plan = self.convert((hcm, {"append_x_forwarded_port": True}),
                                             (vhost, {"include_request_attempt_count": True}))
        self.assert_migrated(result, report)
        self.assertIn("envoy-fields-omitted", codes(report, "warning"))
        rules = plugin(self, result.config, one_proxy(self, result.config, "/api"), "request_transformer")[
            "config"]["rules"]
        removed = [rule["key"] for rule in rules if rule["operation"] == "remove"]
        self.assertIn("x-forwarded-port", removed)
        self.assertEqual(removed[-1], "x-envoy-attempt-count")
        # Without the settings Envoy passes both headers through.
        result, report, _plan = self.convert((hcm, {"append_x_forwarded_port": False}))
        rules = plugin(self, result.config, one_proxy(self, result.config, "/api"), "request_transformer")[
            "config"]["rules"]
        self.assertFalse({"x-forwarded-port", "x-envoy-attempt-count"} & {rule["key"] for rule in rules})

    def test_numeric_require_tls(self):
        for value, required in (("NONE", False), (0, False), ("ALL", True), (2, True), (1, True)):
            with self.subTest(value=value):
                _result, _report, plan = self.convert((vhost, {"require_tls": value}))
                self.assertEqual([r.requires_tls for r in plan.routes], [required])


if __name__ == "__main__":
    unittest.main()
