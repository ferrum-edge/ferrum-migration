"""Settings that change what clients or backends see are migrated or named in the report, never dropped silently."""

import unittest

import yaml

from helpers import codes, live_routes, migrate, one_proxy, plugin, rendered_profile

from ferrum_migration.errors import InputError
from ferrum_migration.sources.kong import _PLUGIN_HANDLERS
from ferrum_migration.sources.nginx import CLIENT_LIMITS
from ferrum_migration.sources.object_fields import KONG_PLUGIN_CONFIGS
from ferrum_migration.sources.traefik import _OMITTED_FIELDS, _TYPED_FIELDS


def messages(report, code, ref=""):
    return " ".join(c.message for c in report.caveats if c.code == code and ref in c.ref)


class TraefikOmittedSettingsTest(unittest.TestCase):
    def _convert(self, balancer=None, middleware=None, transport=None, router=None, servers=2,
                 url="http://10.0.0.{}:80"):
        balancer = {"servers": [{"url": url.format(number + 1)} for number in range(servers)], **(balancer or {})}
        http = {"routers": {"r": {"rule": "Host(`a.example.com`)", "service": "s", **(router or {})}},
                "services": {"s": {"loadBalancer": balancer}}}
        if middleware is not None:
            http["routers"]["r"]["middlewares"] = ["m"]
            http["middlewares"] = {"m": middleware}
        if transport is not None:
            balancer["serversTransport"] = "t"
            http["serversTransports"] = {"t": transport}
        result, report, _ = migrate("traefik", yaml.safe_dump({"http": http}), traefik_controls_asserted=True)
        proxy = one_proxy(self, result.config, ..., "a.example.com")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return result.config, proxy, report

    def test_strategy_selects_the_nearest_algorithm(self):
        for strategy, algorithm, hash_on in (("p2c", "least_connections", None), ("leasttime", "least_latency", None),
                                             ("hrw", "consistent_hashing", "ip")):
            with self.subTest(strategy=strategy):
                config, _proxy, report = self._convert({"strategy": strategy})
                upstream = config["upstreams"][0]
                self.assertEqual((upstream["algorithm"], upstream.get("hash_on")), (algorithm, hash_on))
                self.assertIn("traefik-lb-strategy", codes(report, "warning"))
        config, _proxy, report = self._convert({"strategy": "wrr"})
        self.assertEqual(config["upstreams"][0]["algorithm"], "round_robin")
        self.assertNotIn("traefik-lb-strategy", codes(report))

    def test_strategy_that_cannot_be_kept_is_reported(self):
        config, _proxy, report = self._convert({"strategy": "made-up"})
        self.assertEqual(config["upstreams"][0]["algorithm"], "round_robin")
        self.assertIn("uses round robin", messages(report, "traefik-lb-strategy"))
        self.assertNotIn("made-up", messages(report, "traefik-lb-strategy"))
        config, _proxy, report = self._convert({"strategy": "p2c", "sticky": {"cookie": {"name": "s"}}})
        self.assertEqual(config["upstreams"][0]["hash_on"], "cookie:s")
        self.assertIn("is not migrated", messages(report, "traefik-lb-strategy"))

    def test_passive_health_check_is_migrated(self):
        config, _proxy, report = self._convert({"passiveHealthCheck": {"failureWindow": "3s", "maxFailedAttempts": 2}})
        self.assertEqual(config["upstreams"][0]["health_checks"], {"passive": {
            "unhealthy_status_codes": list(range(500, 600)), "unhealthy_threshold": 2, "unhealthy_window_seconds": 3,
            "healthy_after_seconds": 3}})
        self.assertIn("mapped approximately", messages(report, "traefik-health"))
        self.assertIn("traefik-health", codes(report, "error"))  # all servers failed: 503 in Traefik only
        self.assertIn("Traefik answers 503, whereas Ferrum", messages(report, "traefik-health"))
        config, _proxy, _report = self._convert({"passiveHealthCheck": {}, "healthCheck": {"path": "/up"}})
        checks = config["upstreams"][0]["health_checks"]
        self.assertEqual(checks["passive"]["unhealthy_threshold"], 1)
        self.assertEqual(checks["passive"]["healthy_after_seconds"], 10)
        self.assertEqual(checks["active"]["http_path"], "/up")

    def test_passive_health_check_that_has_no_effect_is_omitted(self):
        for balancer, servers in (({"passiveHealthCheck": {"failureWindow": "soon"}}, 2),
                                  ({"passiveHealthCheck": {"maxFailedAttempts": "x"}}, 2),
                                  ({"passiveHealthCheck": {"maxFailedAttempts": 2}}, 1)):
            with self.subTest(balancer=balancer, servers=servers):
                config, _proxy, report = self._convert(balancer, servers=servers)
                self.assertFalse([item for item in config["upstreams"] if "health_checks" in item])
                self.assertIn("traefik-health", codes(report, "error"))

    def test_passive_health_check_spelling_and_unknown_fields(self):
        for value in ({"failurewindow": "2s"}, {"MaxFailedAttempts": 5}):
            with self.subTest(value=value), self.assertRaisesRegex(InputError, "passiveHealthCheck"):
                self._convert({"passiveHealthCheck": value})
        _config, _proxy, report = self._convert({"passiveHealthCheck": {"futureField": "secret-value"}})
        self.assertIn("passiveHealthCheck field(s) futureField are", messages(report, "traefik-fields-omitted"))

    def test_http2_to_the_backend_can_be_turned_off(self):
        for servers in (1, 2):
            with self.subTest(servers=servers):
                _config, proxy, report = self._convert(transport={"disableHTTP2": True}, servers=servers,
                                                        url="https://b{}.example.net")
                self.assertIs(proxy["pool_enable_http2"], False)
                self.assertIn("native gRPC", messages(report, "traefik-disable-http2"))
        for transport, url in (({"disableHTTP2": True}, "http://10.0.0.{}:80"),
                               ({"disableHTTP2": False}, "https://b{}.example.net")):
            with self.subTest(transport=transport, url=url):
                _config, proxy, report = self._convert(transport=transport, url=url)
                self.assertNotIn("pool_enable_http2", proxy)
                self.assertNotIn("traefik-disable-http2", codes(report))

    def _split(self, first, second, url="https://{}.example.net"):
        """A weighted service over two services: ``(weight, loadBalancer fields)`` each."""
        services = {name: {"loadBalancer": {"servers": [{"url": url.format(name)}], **fields}}
                    for name, (_weight, fields) in (("a", first), ("b", second))}
        services["s"] = {"weighted": {"services": [{"name": "a", "weight": first[0]},
                                                   {"name": "b", "weight": second[0]}]}}
        doc = {"http": {"routers": {"r": {"rule": "Host(`a.example.com`)", "service": "s"}}, "services": services,
                        "serversTransports": {"h1": {"disableHTTP2": True}}}}
        result, report, _ = migrate("traefik", yaml.safe_dump(doc), traefik_controls_asserted=True)
        return one_proxy(self, result.config, ..., "a.example.com"), report

    def test_split_needs_one_http2_setting_for_its_live_https_servers(self):
        http1 = {"serversTransport": "h1"}
        for first, second, options, status, expected in (
                ((1, http1), (1, {}), {}, "refused", None),
                ((1, http1), (1, http1), {}, "migrated", False),
                ((0, http1), (1, {}), {}, "migrated", None),
                ((1, http1), (0, {}), {}, "migrated", False),
                ((1, http1), (1, {}), {"url": "http://{}.example.net"}, "migrated", None)):
            with self.subTest(first=first, second=second, options=options):
                proxy, report = self._split(first, second, **options)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], status)
                self.assertEqual(proxy.get("pool_enable_http2"), expected)
                self.assertEqual("disableHTTP2" in messages(report, "route-refused"), status == "refused")

    def test_health_checks_lost_in_a_split_are_an_error(self):
        for fields, severities in (({"passiveHealthCheck": {}}, {"error"}), ({"healthCheck": {"path": "/"}}, {"error"}),
                                   ({"strategy": "p2c"}, {"warning"}), ({}, set())):
            with self.subTest(fields=fields):
                _proxy, report = self._split((1, fields), (1, {}))
                self.assertEqual({c.severity for c in report.caveats if c.code == "traefik-weighted-lb-options"},
                                 severities)
        for idle in ({"passiveHealthCheck": {}}, {"sticky": {"cookie": {}}}, {"strategy": "p2c"}):
            with self.subTest(idle=idle):
                _proxy, report = self._split((0, idle), (1, {}))
                self.assertNotIn("traefik-weighted-lb-options", codes(report))

    def test_omitted_fields_of_a_split_are_named_for_the_service_they_belong_to(self):
        for fields, named in (({"healthCheck": {"path": "/", "unhealthyInterval": "2s"}},
                               "healthCheck field(s) unhealthyInterval"),
                              ({"passiveHealthCheck": {"futureField": 1}}, "passiveHealthCheck field(s) futureField"),
                              ({"sticky": {"cookie": {"futureField": 1}}}, "cookie field(s) futureField"),
                              ({"servers": [{"url": "https://a.example.net", "futureField": 1}]},
                               "server field(s) futureField")):
            for weight in (1, 0):
                with self.subTest(named=named, weight=weight):
                    _proxy, report = self._split((weight, fields), (1, {}))
                    self.assertEqual([item.message.split(" are ")[0] for item in report.caveats
                                      if (item.code, item.ref) == ("traefik-fields-omitted", "traefik service 'a'")],
                                     [named] * weight)

    def test_plaintext_http2_servers_of_an_idle_service_are_not_reported(self):
        for weight in (1, 0):
            with self.subTest(weight=weight):
                _proxy, report = self._split((weight, {"servers": [{"url": "h2c://a.example.net"}]}), (1, {}),
                                             url="http://{}.example.net")
                self.assertEqual("traefik-h2c-backend" in codes(report, "error"), weight == 1)

    def test_health_check_errors_need_a_served_route(self):
        servers = {"servers": [{"url": "http://10.0.0.1:80"}, {"url": "http://10.0.0.2:80"}]}
        services = {
            "plain": {"loadBalancer": servers},
            "passive": {"loadBalancer": {**servers, "passiveHealthCheck": {}}},
            "single": {"loadBalancer": {"servers": servers["servers"][:1], "passiveHealthCheck": {}}},
            "split": {"weighted": {"services": [{"name": "passive"}, {"name": "plain"}]}},
            "mirrored": {"mirroring": {"service": "passive"}},
        }
        for service, code in (("passive", "traefik-health"), ("single", "traefik-health"),
                              ("split", "traefik-weighted-lb-options"), ("mirrored", "traefik-health")):
            for served in (True, False):
                with self.subTest(service=service, served=served):
                    routers = {"live": {"rule": "Host(`a.example.com`)", "tls": {}, "service": "plain"},
                               "other": {"rule": "Host(`a.example.com`)", "service": service}}
                    if served:
                        routers["other"].update(rule="Host(`b.example.com`)", tls={})
                    else:
                        routers["other"]["middlewares"] = ["https"]
                    doc = {"http": {"routers": routers, "services": services,
                                    "middlewares": {"https": {"redirectScheme": {"scheme": "https"}}}}}
                    _result, report, _ = migrate("traefik", yaml.safe_dump(doc), traefik_controls_asserted=True)
                    self.assertEqual(codes(report, "error"), {code} if served else set())

    def test_sibling_paths_do_not_reach_a_route_with_another_protocol(self):
        # Traefik's PathPrefix(`/api`) also matches /apix, which Ferrum sends to the route for /.
        for transport, equal in (("h2", True), ("h1", False)):
            with self.subTest(transport=transport):
                server = [{"url": "https://b.example.net"}]
                doc = {"http": {
                    "routers": {"api": {"rule": "Host(`a.example.com`) && PathPrefix(`/api`)", "service": "api"},
                                "all": {"rule": "Host(`a.example.com`)", "service": "all"}},
                    "services": {"api": {"loadBalancer": {"servers": server, "serversTransport": transport}},
                                 "all": {"loadBalancer": {"servers": server}}},
                    "serversTransports": {"h1": {"disableHTTP2": True}, "h2": {"disableHTTP2": False}}}}
                _result, report, _ = migrate("traefik", yaml.safe_dump(doc), traefik_controls_asserted=True)
                diverging = {code for code in codes(report) if code.startswith("prefix-")}
                self.assertEqual(not diverging, equal, diverging)

    def test_other_settings_are_named(self):
        cases = (
            ("rejectStatusCode", {"middleware": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"],
                                                                 "rejectStatusCode": 404}}}),
            ("unhealthyInterval", {"balancer": {"healthCheck": {"path": "/", "unhealthyInterval": "1s"}}}),
            ("responseForwarding", {"balancer": {"responseForwarding": {"flushInterval": "1s"}}}),
            ("maxIdleConnsPerHost", {"transport": {"maxIdleConnsPerHost": 7}}),
            ("idleConnTimeout, pingTimeout", {"transport": {"forwardingTimeouts": {"idleConnTimeout": "5s",
                                                                                   "pingTimeout": "1s"}}}),
            ("isDevelopment", {"middleware": {"headers": {"isDevelopment": True, "frameDeny": True}}}),
            ("futureField", {"balancer": {"futureField": {"secret-value": True}}}),
            ("futureField", {"balancer": {"sticky": {"cookie": {"name": "s", "futureField": "secret-value"}}}}),
            ("futureField", {"router": {"futureField": "secret-value"}}),
            ("futureField", {"router": {"tls": {"futureField": "secret-value"}}}),
            ("futureField", {"balancer": {"sticky": {"cookie": {"name": "s"}, "futureField": "secret-value"}}}),
            ("futureField", {"middleware": {"rateLimit": {"average": 5, "sourceCriterion": {
                "futureField": "secret-value"}}}}),
            ("futureField", {"middleware": {"chain": {"middlewares": [], "futureField": "secret-value"}}}),
            (", ".join(f"future{number}" for number in range(9)),
             {"balancer": {f"future{number}": "secret-value" for number in range(9)}}),
        )
        for name, options in cases:
            with self.subTest(name=name):
                _config, _proxy, report = self._convert(**options)
                self.assertIn(f"field(s) {name} are not migrated", messages(report, "traefik-fields-omitted"))
                self.assertNotIn("secret-value", messages(report, "traefik-fields-omitted"))

    def test_defaults_are_not_reported(self):
        _config, _proxy, report = self._convert(
            {"strategy": "wrr", "responseForwarding": {"flushInterval": "100ms"}, "passiveHealthCheck": None},
            {"ipAllowList": {"sourceRange": ["10.0.0.0/8"], "rejectStatusCode": 403}},
            {"maxIdleConnsPerHost": 0, "forwardingTimeouts": {"idleConnTimeout": "90s", "readIdleTimeout": "0s"}})
        self.assertNotIn("traefik-fields-omitted", codes(report))

    def test_omitted_fields_are_known_fields(self):
        for struct, names in _OMITTED_FIELDS.items():
            self.assertLessEqual(names.keys(), _TYPED_FIELDS[struct].keys(), struct)


class KongOmittedSettingsTest(unittest.TestCase):
    def _convert(self, route=None, service=None, plugins=(), upstream=None):
        doc = {"_format_version": "3.0", "services": [{
            "name": "s", "host": "pool" if upstream is not None else "b.example.net", "port": 80, "protocol": "http",
            **(service or {}), "routes": [{"name": "r", "hosts": ["a.example.com"], **(route or {}),
                                           "plugins": list(plugins)}]}]}
        if upstream is not None:
            doc["upstreams"] = [{"name": "pool", "targets": [{"target": "10.0.0.1:80"}], **upstream}]
        result, report, _ = migrate("kong", yaml.safe_dump(doc))
        return one_proxy(self, result.config, ..., "a.example.com"), result.config, report

    def test_plugin_settings_are_named(self):
        for name, config, omitted in (
                ("key-auth", {"key_names": ["apikey"], "run_on_preflight": False, "realm": "secret-value"},
                 "realm, run_on_preflight"),
                ("rate-limiting", {"minute": 5, "policy": "local", "error_code": 503, "error_message": "secret-value"},
                 "error_code, error_message"),
                ("ip-restriction", {"allow": ["10.0.0.0/8"], "status": 404}, None),
                ("acl", {"allow": ["g"], "always_use_authenticated_groups": True}, "always_use_authenticated_groups"),
                ("cors", {"origins": ["https://a.example.com"], "future_field": "secret-value"}, "future_field"),
                ("cors", {"origins": ["https://a.example.com"], "future_field": False}, "future_field")):
            with self.subTest(plugin=name):
                _proxy, _config, report = self._convert(plugins=[{"name": name, "config": config}])
                text = messages(report, "kong-fields-omitted", name)
                if omitted is None:  # refused without the statement about trusted_ips: nothing is migrated
                    self.assertEqual(text, "")
                else:
                    self.assertIn(f"{name} config field(s) {omitted} are not migrated", text)
                self.assertNotIn("secret-value", text)

    def test_service_route_and_upstream_settings_are_named(self):
        _proxy, _config, report = self._convert(
            route={"future_match": "secret-value"}, service={"tls_sans": {"dnsnames": ["b.example.net"]}},
            upstream={"use_srv_name": True, "healthchecks": {"threshold": 20, "active": {
                "healthy": {"interval": 5}, "headers": {"x-probe": ["1"]}, "https_verify_certificate": True}}})
        text = messages(report, "kong-fields-omitted")
        for expected in ("route field(s) future_match", "service field(s) tls_sans", "upstream field(s) use_srv_name",
                         "upstream healthchecks.active field(s) headers are"):
            self.assertIn(expected, text)
        self.assertNotIn("secret-value", text)
        self.assertIn("answers 503 for the whole upstream", messages(report, "kong-health-threshold"))
        self.assertIn("kong-health-threshold", codes(report, "error"))

    def test_health_threshold_does_not_depend_on_the_migrated_check(self):
        long_path = {"active": {"http_path": "/" + "a" * 9000, "healthy": {"interval": 5}}}
        for checks, route, reported in (({"threshold": 20}, {}, True), ({"threshold": 20, **long_path}, {}, True),
                                        ({"threshold": 0, **long_path}, {}, False),
                                        # The route is refused, so its upstream gets no requests.
                                        ({"threshold": 20}, {"snis": ["a.example.com"]}, False)):
            with self.subTest(checks=list(checks), route=route):
                _proxy, config, report = self._convert(route=route, upstream={"healthchecks": checks})
                self.assertFalse([item for item in config["upstreams"] if "health_checks" in item])
                self.assertEqual("kong-health-threshold" in codes(report, "error"), reported)

    def test_limits_that_ferrum_does_not_have_are_errors(self):
        for protection, reported in (({"strategy": "memory"}, True), ({"strategy": "off", "redis": {"port": 6379}}, False),
                                     (None, False)):
            with self.subTest(protection=protection):
                _proxy, _config, report = self._convert(plugins=[
                    {"name": "basic-auth", "config": {"brute_force_protection": protection}}])
                self.assertEqual("kong-basic-auth-brute-force" in codes(report, "error"), reported)
                self.assertNotIn("kong-fields-omitted", codes(report))

    def test_chain_depth_below_ferrums_limit_refuses_the_route(self):
        tls = {"protocol": "https", "port": 443, "tls_verify": True}
        for service, refused in (({**tls, "tls_verify_depth": 1}, True), ({**tls, "tls_verify_depth": 0}, True),
                                 ({**tls, "tls_verify_depth": 5}, True), ({**tls, "tls_verify_depth": "x"}, True),
                                 ({**tls, "tls_verify_depth": 6}, False), ({**tls, "tls_verify_depth": None}, False),
                                 ({**tls, "tls_verify_depth": 1, "tls_verify": False}, False),
                                 ({"tls_verify": True, "tls_verify_depth": 1}, False)):
            with self.subTest(service=service):
                proxy, _config, report = self._convert(service=service)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused" if refused else "migrated")
                self.assertEqual("tls_verify_depth" in messages(report, "route-refused"), refused)
                self.assertNotIn("kong-fields-omitted", codes(report))

    def test_defaults_and_metadata_are_not_reported(self):
        _proxy, _config, report = self._convert(
            route={"tags": ["t"], "created_at": 1, "https_redirect_status_code": 426, "response_buffering": True},
            service={"tags": ["t"], "enabled": True, "tls_verify_depth": None},
            plugins=[{"name": "acl", "config": {"allow": ["g"], "always_use_authenticated_groups": False}},
                     {"name": "key-auth", "enabled": True, "protocols": ["http", "https"], "config": {
                "key_names": ["apikey"], "run_on_preflight": True, "realm": None}},
                     {"name": "rate-limiting", "config": {"minute": 5, "error_code": 429, "fault_tolerant": True,
                                                          "error_message": "API rate limit exceeded"}}],
            upstream={"slots": 10000, "hash_on": "none", "use_srv_name": False, "healthchecks": {"threshold": 0, "active": {
                "type": "http", "concurrency": 10, "https_verify_certificate": False}}})
        self.assertNotIn("kong-fields-omitted", codes(report))

    def test_every_migrated_plugin_has_a_field_table(self):
        always_refused = {"bot-detection", "grpc-web"}
        self.assertEqual(set(KONG_PLUGIN_CONFIGS), set(_PLUGIN_HANDLERS) - always_refused)

    def test_lost_https_redirect_is_reported(self):
        for route, severities in (({"protocols": ["https"], "https_redirect_status_code": 301}, ["info"]),
                                  ({"protocols": ["https"], "https_redirect_status_code": 308,
                                    "paths": ["/a", "/b"]}, ["info"]),
                                  ({"protocols": ["https"]}, []),
                                  ({"protocols": ["https"], "https_redirect_status_code": 426}, []),
                                  ({"protocols": ["http", "https"], "https_redirect_status_code": 301}, []),
                                  # The route is refused, so its redirect is not what is missing.
                                  ({"protocols": ["https"], "https_redirect_status_code": 301,
                                    "snis": ["a.example.com"]}, [])):
            with self.subTest(route=route):
                doc = {"_format_version": "3.0", "services": [{"name": "s", "url": "http://b.example.net", "routes": [
                    {"name": "r", "hosts": ["a.example.com"], **route}]}]}
                _result, report, _ = migrate("kong", yaml.safe_dump(doc))
                self.assertEqual([c.severity for c in report.caveats if c.code == "kong-https-redirect"], severities)


class NginxOmittedSettingsTest(unittest.TestCase):
    def _convert(self, location="", http="", upstream="", main=""):
        text = f"""{main} http {{ {http}
          limit_req_zone $binary_remote_addr zone=z:1m rate=5r/s;
          upstream pool {{ {upstream} server 10.0.0.1:80; server 10.0.0.2:80; }}
          server {{ listen 80; server_name a.example.com;
            location / {{ proxy_pass http://pool; proxy_set_header Host $host; {location} }} }} }}"""
        result, report, _ = migrate("nginx", text, "nginx")
        return one_proxy(self, result.config, "/"), result.config, report

    def test_status_of_limited_requests_is_reported(self):
        for http, status in (("", "503, the default"), ("limit_req_status 444;", "444"),
                             ("limit_req_status 429;", "429"), ("limit_req_status 4290;", "invalid")):
            for backend in ("proxy_pass http://10.0.0.1:80;", "grpc_pass grpc://10.0.0.1:50051;"):
                with self.subTest(http=http, backend=backend):
                    result, report, _ = migrate("nginx", f"""http {{ {http}
                      limit_req_zone $binary_remote_addr zone=z:1m rate=5r/s;
                      server {{ listen 80; server_name a.example.com;
                        location / {{ {backend} limit_req zone=z; }} }} }}""", "nginx")
                    plugin(self, result.config, one_proxy(self, result.config, "/"), "rate_limiting")
                    self.assertIn("a request above the limit with HTTP 429, and a gRPC request with HTTP 200 and the "
                                  f"gRPC status RESOURCE_EXHAUSTED. The source's limit_req_status is {status}.",
                                  messages(report, "nginx-limit-req"))

    def test_random_parameters_are_reported(self):
        _proxy, config, report = self._convert(upstream="random two least_conn;")
        self.assertEqual(config["upstreams"][0]["algorithm"], "random")
        self.assertIn("nginx-upstream-random", codes(report, "warning"))
        _proxy, _config, report = self._convert(upstream="random;")
        self.assertNotIn("nginx-upstream-random", codes(report))

    def test_skipped_directives_are_named_once(self):
        proxy, _config, report = self._convert(
            "send_timeout 65s; access_log off;", "client_header_timeout 15s; keepalive_timeout 7s; send_timeout 90s;",
            "keepalive 8; keepalive_requests 10;", "worker_processes 2; error_log /dev/null; events { }")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        found = [c for c in report.caveats if c.code == "nginx-directives-skipped"]
        self.assertEqual([c.severity for c in found], ["info"])
        self.assertTrue(found[0].message.endswith(
            ": access_log, client_header_timeout, error_log, events, keepalive, keepalive_requests, "
            "keepalive_timeout, send_timeout, worker_processes."), found[0].message)
        self.assertNotIn("nginx-client-limits", codes(report))
        self.assertNotIn("nginx-directives-skipped", codes(self._convert()[2]))

    def test_client_limits_stricter_than_ferrum_are_an_error(self):
        for http, location, names in (
                ("client_header_timeout 5s;", "", ["client_header_timeout"]),
                ("client_header_timeout 10s;", "", []),
                ("send_timeout 9s;", "", ["send_timeout"]), ("send_timeout 9s;", "send_timeout 60s;", []),
                ("client_body_timeout 59s;", "", ["client_body_timeout"]), ("client_body_timeout 60s;", "", []),
                ("client_body_timeout 30s;", "proxy_read_timeout 20s;", []),
                ("large_client_header_buffers 4 8k;", "", ["large_client_header_buffers"]),
                ("large_client_header_buffers 1 16k;", "", ["large_client_header_buffers"]),
                ("large_client_header_buffers 4 16k;", "", []),
                ("http2_max_concurrent_streams 128;", "", ["http2_max_concurrent_streams"]),
                ("http2_max_concurrent_streams 1000;", "", []),
                ("client_header_timeout 5s; send_timeout 9s;", "", ["client_header_timeout", "send_timeout"])):
            with self.subTest(http=http, location=location):
                _proxy, _config, report = self._convert(location, http)
                self.assertEqual("nginx-client-limits" in codes(report, "error"), bool(names))
                text = messages(report, "nginx-client-limits")
                self.assertEqual([name for name in CLIENT_LIMITS if name in text], names)

    def test_client_limits_of_server_level_answers_are_reported(self):
        for listen in ("listen 80;", "listen 80; listen 443 ssl; ssl_certificate /a.crt; ssl_certificate_key /a.key;"):
            for limit, reported in (("client_header_timeout 5s;", True), ("client_header_timeout 10s;", False)):
                with self.subTest(listen=listen, limit=limit):
                    _result, report, _ = migrate("nginx", f"""http {{ server {{ {listen} server_name a.example.com;
                      {limit} return 200 ok; }} }}""", "nginx")
                    self.assertNotIn("route-refused", codes(report))
                    self.assertEqual("nginx-client-limits" in codes(report, "error"), reported)

    def test_client_limits_of_refused_routes_are_not_reported(self):
        _proxy, _config, report = self._convert("client_body_timeout 5s; limit_conn z 1;")
        self.assertIn("route-refused", codes(report, "error"))
        self.assertNotIn("nginx-client-limits", codes(report))

    def test_backend_address_as_host_loses_redirect_rewriting(self):
        for target, host, lost in (("http://b.internal:8080/", "b.internal:8080", True),
                                   ("http://b.internal:8080/", "B.internal:8080", True),
                                   ("http://b.internal:8080/", "b.internal", False),
                                   ("http://b.internal/", "b.internal", True),
                                   ("https://b.internal/", "b.internal", True),
                                   ("http://[2001:db8::1]:8080/", "[2001:db8::1]:8080", True),
                                   ("http://[2001:db8::1]:8080/", "[2001:db8::1]", False),
                                   ("http://[2001:DB8::1]/", "[2001:db8::1]", True),
                                   ("https://[2001:db8::1]/", "[2001:db8::1]:443", True),
                                   ("http://pool/", "pool", True), ("http://pool/", "other", False)):
            for redirect in ("", "proxy_redirect off;"):
                with self.subTest(target=target, host=host, redirect=redirect):
                    _result, report, _ = migrate("nginx", f"""http {{
                      upstream pool {{ server 10.0.0.1:80; server 10.0.0.2:80; }}
                      server {{ listen 80; server_name a.example.com; location /app/ {{ proxy_pass {target};
                        proxy_ssl_verify on; proxy_ssl_trusted_certificate /etc/ca.pem;
                        proxy_set_header Host {host}; {redirect} }} }} }}""", "nginx")
                    self.assertEqual("nginx-proxy-redirect" in codes(report, "warning"), lost and not redirect)

    def test_lost_redirect_rewriting_is_reported(self):
        default, explicit = "or with / when proxy_pass has no URI", "proxy_redirect rules are not migrated"
        rule = "proxy_redirect http://b.internal:8080/ https://a.example.com/app/;"
        public_host = "proxy_set_header Host $host;"
        for http, location, expected in (
            ("", "", default), ("", "proxy_redirect default;", default),
            ("", "proxy_set_header Host $proxy_host;", default), ("", rule, explicit),
            ("", "proxy_set_header Host ${proxy_host};", default),
            ("", "proxy_set_header Host ${proxy_host}; proxy_redirect off;", None),
            ("", "proxy_set_header Host '${host}';", None),
            ("", rule + public_host, explicit), (rule, "", explicit), (rule, "proxy_redirect default;", default),
            ("", "proxy_redirect off;", None), ("proxy_redirect off;", "", None), (rule, "proxy_redirect off;", None),
            ("", public_host, None), ("", public_host + "proxy_redirect default;", None),
            ("", "proxy_set_header Host shop.internal;", None),
        ):
            for target in ("http://b.internal:8080/", "http://pool/"):
                with self.subTest(http=http, location=location, target=target):
                    result, report, _ = migrate("nginx", f"""http {{ {http}
                      upstream pool {{ server 10.0.0.1:80; server 10.0.0.2:80; }}
                      server {{ listen 80; server_name a.example.com;
                        location /app/ {{ proxy_pass {target}; {location} }} }} }}""", "nginx")
                    self.assertEqual(len(live_routes(result.config)), 1)
                    text = messages(report, "nginx-proxy-redirect")
                    if expected is None:
                        self.assertEqual(text, "")
                    else:
                        self.assertIn(expected, text)
                    self.assertNotIn("b.internal", text)
                    self.assertNotIn("nginx-directive-omitted", codes(report))
                    self.assertEqual("nginx-host-override" in codes(report), "shop.internal" in location)

    def test_grpc_routes_have_no_redirect_report(self):
        result, report, _ = migrate("nginx", """http { server { listen 80; server_name a.example.com;
          location / { grpc_pass grpc://10.0.0.1:50051; } } }""", "nginx")
        self.assertEqual(one_proxy(self, result.config, "/")["labels"]["ferrum-migration/status"], "migrated")
        self.assertNotIn("nginx-proxy-redirect", codes(report))


    def test_unread_certificate_leaves_the_choice_to_the_operator(self):
        for name, unread in (("/etc/b.crt", False), ("/etc/$ssl_server_name.crt", True)):
            with self.subTest(name=name):
                result, _report, plan = migrate("nginx", f"""http {{
                  server {{ listen 443 ssl; server_name a.example.com; ssl_certificate /etc/a.crt;
                    ssl_certificate_key /etc/a.key; location / {{ proxy_pass http://10.0.0.1:80; }} }}
                  server {{ listen 443 ssl; server_name b.example.com; ssl_certificate {name};
                    ssl_certificate_key /etc/b.key; location / {{ proxy_pass http://10.0.0.1:80; }} }} }}""",
                                                "nginx", tls_only=True)
                profile = rendered_profile(plan, result)[0]
                self.assertNotIn("/etc/a.crt", profile)
                self.assertIn("The source used " + ("several" if unread else "2") + " certificates", profile)

    def test_certificates_are_inherited_and_paired_by_position(self):
        def pair(name, key=None):
            return f"ssl_certificate /etc/{name}.crt; ssl_certificate_key {key or f'/etc/{name}.key'};"
        inherited, chosen = pair("$ssl_server_name"), ("/etc/a.crt", "/etc/a.key")
        for http, first, second, expected in (
            (inherited, pair("a"), "", None),          # the second server uses a certificate that is not a file
            (inherited, pair("a"), pair("a"), chosen),  # no server uses the inherited one
            (pair("a"), "", "", chosen), (pair("b"), pair("a"), "", None),
            ("ssl_certificate_key /etc/a.key;", "ssl_certificate /etc/a.crt;", pair("a"), chosen),
            ("", pair("a"), "ssl_certificate /etc/b.crt;", None),
            ("", pair("a"), "ssl_certificate /etc/a.crt; ssl_certificate /etc/b.crt; ssl_certificate_key /etc/a.key;",
             None),
            ("", pair("a"), pair("b", "engine:e:b"), None),
        ):
            with self.subTest(http=http, first=first, second=second):
                result, _report, plan = migrate("nginx", f"""http {{ {http}
                  server {{ listen 443 ssl; server_name a.example.com; {first}
                    location / {{ proxy_pass http://10.0.0.1:80; }} }}
                  server {{ listen 443 ssl; server_name b.example.com; {second}
                    location / {{ proxy_pass http://10.0.0.1:80; }} }} }}""", "nginx", tls_only=True)
                active = rendered_profile(plan, result)[1]
                self.assertEqual((active.get("FERRUM_FRONTEND_TLS_CERT_PATH"),
                                  active.get("FERRUM_FRONTEND_TLS_KEY_PATH")), expected or (None, None))
        # Two certificates of one server are two pairs.
        _result, _report, plan = migrate("nginx", f"""http {{ server {{ listen 443 ssl; server_name a.example.com;
          {pair("a")} {pair("b")} location / {{ proxy_pass http://10.0.0.1:80; }} }}
          server {{ listen 80; server_name p.example.com; location / {{ proxy_pass http://10.0.0.1:80; }} }} }}""",
                                         "nginx")
        self.assertEqual(plan.settings.frontend_cert_pairs, [chosen, ("/etc/b.crt", "/etc/b.key")])


class IstioOmittedSettingsTest(unittest.TestCase):
    def _convert(self, policy=None, retries=None, entry=None, destinations=("b",), route=None):
        """One route to ServiceEntry ``<name>.example.net`` per destination; ``policy`` applies to each of them."""
        def resource(kind, name, spec):
            return {"apiVersion": "networking.istio.io/v1", "kind": kind,
                    "metadata": {"name": name, "namespace": "istio-system"}, "spec": spec}
        route = {"route": [{"destination": {"host": f"{name}.example.net", "port": {"number": 80}},
                            "weight": 100 // len(destinations)} for name in destinations], **(route or {})}
        if retries is not None:
            route["retries"] = retries
        docs = [resource("Gateway", "gw", {"selector": {"istio": "ingressgateway"}, "servers": [
            {"port": {"number": 80, "name": "http", "protocol": "HTTP"}, "hosts": ["a.example.com"]}]}),
                resource("VirtualService", "a", {"hosts": ["a.example.com"], "gateways": ["gw"], "http": [route]})]
        for number, name in enumerate(destinations):
            docs.append(resource("ServiceEntry", name, {
                "hosts": [f"{name}.example.net"], "ports": [{"number": 80, "name": "http", "protocol": "HTTP"}],
                "resolution": "STATIC", "endpoints": [{"address": f"10.0.{number}.{item}"} for item in (1, 2)],
                **(entry or {})}))
            if policy is not None:
                docs.append(resource("DestinationRule", name, {"host": f"{name}.example.net", "trafficPolicy": policy}))
        result, report, _ = migrate("istio", yaml.safe_dump_all(docs))
        return one_proxy(self, result.config, ..., "a.example.com"), result.config, report

    def _refusal(self, **options):
        proxy, _config, report = self._convert(**options)
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        return messages(report, "route-refused")

    def test_proxy_protocol_refuses_the_route(self):
        for value in ({"version": "V2"}, {}):
            with self.subTest(value=value):
                self.assertIn("proxyProtocol", self._refusal(policy={"proxyProtocol": value}))

    def test_service_entry_without_readable_addresses_refuses_the_route(self):
        selector = {"endpoints": None, "workloadSelector": {"labels": {"app": "b"}}}
        self.assertIn("workloadSelector", self._refusal(entry=selector))
        self.assertIn("workloadSelector", self._refusal(entry={**selector, "resolution": "DNS"}))
        refusal = self._refusal(entry={"endpoints": []})
        self.assertIn("has no endpoints", refusal)
        self.assertIn("if its host is a Kubernetes Service, Istio uses the endpoints of that Service", refusal)
        proxy, config, _report = self._convert(entry={"endpoints": None, "resolution": "DNS"})
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual([target["host"] for target in config["upstreams"][0]["targets"]], ["b.example.net"])

    def test_retry_settings_are_reported(self):
        base = {"attempts": 3, "retryOn": "connect-failure"}
        for extra, code, expected in (({"backoff": "5s"}, "istio-retry", "backoff"),
                                      ({"retryRemoteLocalities": True}, "istio-fields-omitted",
                                       "retryRemoteLocalities"),
                                      ({"retryIgnorePreviousHosts": False}, "istio-fields-omitted",
                                       "retryIgnorePreviousHosts"),
                                      ({"futureField": "secret-value"}, "istio-fields-omitted", "futureField"),
                                      ({"futureField": False}, "istio-fields-omitted", "futureField"),
                                      ({"futureField": {}}, "istio-fields-omitted", "futureField")):
            with self.subTest(extra=extra):
                proxy, _config, report = self._convert(retries={**base, **extra})
                self.assertEqual(proxy["retry"]["max_retries"], 3)
                self.assertIn(expected, messages(report, code))
                self.assertNotIn("secret-value", messages(report, code))
        for retries in (base, {**base, "retryIgnorePreviousHosts": True, "retryRemoteLocalities": False},
                        {"attempts": 0, "perTryTimeout": "2s", "backoff": "5s"}):
            with self.subTest(retries=retries):
                _proxy, _config, report = self._convert(retries=retries)
                self.assertNotIn("istio-retry", codes(report))
                self.assertNotIn("istio-fields-omitted", codes(report))

    def test_shorter_limit_for_one_attempt_is_an_error(self):
        for limit, timeout, reported in (("2s", None, True), ("2s", "10s", True), ("soon", None, True),
                                         ("0s", None, False), ("10s", "10s", False), ("20s", "10s", False),
                                         # Istio has no limit without a timeout and with 0s. Ferrum's is 24 hours.
                                         ("86400s", None, True), ("86400s", "0s", True), ("90000s", "0s", True),
                                         ("86400s", "86400s", False), ("86400s", "90000s", True)):
            with self.subTest(limit=limit, timeout=timeout):
                _proxy, _config, report = self._convert(
                    retries={"attempts": 3, "retryOn": "connect-failure", "perTryTimeout": limit},
                    route={"timeout": timeout})
                self.assertEqual("istio-retry" in codes(report, "error"), reported)
                self.assertEqual("retries.perTryTimeout is not migrated" in messages(report, "istio-retry"), reported)

    def test_retry_budget_is_an_error_when_the_route_retries(self):
        policy = {"retryBudget": {}}
        for retries, destinations, reported in (
                ({"attempts": 3, "retryOn": "connect-failure"}, ("b",), True),
                ({"attempts": 3, "retryOn": "connect-failure"}, ("b", "c"), True),
                ({"attempts": 0}, ("b",), False), (None, ("b",), False)):
            with self.subTest(retries=retries, destinations=destinations):
                _proxy, _config, report = self._convert(policy, retries=retries, destinations=destinations)
                self.assertEqual("istio-retry" in codes(report, "error"), reported)
                self.assertEqual("trafficPolicy.retryBudget" in messages(report, "istio-retry"), reported)

    def test_traffic_policy_settings_are_named_once(self):
        policy = {"futureField": "secret-value", "tunnel": {"protocol": "CONNECT"},
                  "loadBalancer": {"warmup": {"duration": "10s"}, "localityLbSetting": {"enabled": True},
                                   "backendUtilization": {}, "consistentHash": {
                                       "useSourceIp": True, "newKey": 1, "minimumRingSize": 1024,
                                       "ringHash": {"minimumRingSize": 4096}}}}
        _proxy, _config, report = self._convert(policy)
        text = messages(report, "istio-fields-omitted")
        for expected in ("trafficPolicy field(s) futureField are",
                         "trafficPolicy.loadBalancer field(s) backendUtilization, localityLbSetting, warmup are",
                         "trafficPolicy.loadBalancer.consistentHash field(s) minimumRingSize, newKey, ringHash are"):
            self.assertEqual(text.count(expected), 1, text)
        self.assertNotIn("secret-value", text)
        _proxy, _config, report = self._convert({"loadBalancer": {"localityLbSetting": {"enabled": False}}})
        self.assertNotIn("istio-fields-omitted", codes(report))

    def test_every_other_field_is_named(self):
        names = [f"future{number}" for number in range(9)]
        cookie = {"name": "s", "ttl": "0s", "path": "/", "futureField": "secret-value",
                  "attributes": [{"name": "Secure", "futureFlag": "secret-value"}]}
        _proxy, _config, report = self._convert({**dict.fromkeys(names, "secret-value"),
                                                 "loadBalancer": {"consistentHash": {"httpCookie": cookie}}})
        text = messages(report, "istio-fields-omitted")
        for expected in (f"trafficPolicy field(s) {', '.join(names)} are", "httpCookie field(s) futureField are",
                         "httpCookie.attributes field(s) futureFlag are"):
            self.assertIn(expected, text)
        self.assertNotIn("secret-value", text)

    def test_default_algorithm_is_least_requests(self):
        for policy in (None, {}, {"loadBalancer": {"warmup": {"duration": "10s"}}},
                       {"loadBalancer": {"simple": "UNSPECIFIED"}}):
            with self.subTest(policy=policy):
                _proxy, config, _report = self._convert(policy)
                self.assertEqual(config["upstreams"][0]["algorithm"], "least_connections")
        for endpoints, algorithm in (
                ([{"address": "10.0.0.1"}], "round_robin"),
                ([{"address": "10.0.0.1", "weight": 3}, {"address": "10.0.0.2", "weight": 1}], "weighted_round_robin")):
            with self.subTest(endpoints=endpoints):
                _proxy, config, report = self._convert(entry={"endpoints": endpoints})
                self.assertEqual(config["upstreams"][0]["algorithm"], algorithm)
                self.assertNotIn("upstream-weights-ignored", codes(report))

    def test_named_algorithm_is_kept(self):
        for simple, algorithm, reported in (("ROUND_ROBIN", "round_robin", False), ("RANDOM", "random", False),
                                            ("PASSTHROUGH", "round_robin", True)):
            with self.subTest(simple=simple):
                _proxy, config, report = self._convert({"loadBalancer": {"simple": simple}})
                self.assertEqual(config["upstreams"][0]["algorithm"], algorithm)
                self.assertEqual("istio-lb-algorithm" in codes(report, "warning"), reported)
        for key, algorithm in (({"useSourceIp": True}, "consistent_hashing"),
                               ({"httpQueryParameterName": "u"}, "round_robin")):
            with self.subTest(key=key):
                _proxy, config, _report = self._convert({"loadBalancer": {"consistentHash": key}})
                self.assertEqual(config["upstreams"][0]["algorithm"], algorithm)

    def test_cookie_attributes_are_kept_or_reported(self):
        for attributes, kept, lost in (
                ([{"name": "Secure"}, {"name": "SameSite", "value": "Strict"}],
                 {"secure": True, "same_site": "Strict"}, False),
                ([{"name": "Partitioned"}, {"name": "Secure"}], {"secure": True}, True)):
            with self.subTest(attributes=attributes):
                _proxy, config, report = self._convert({"loadBalancer": {"consistentHash": {"httpCookie": {
                    "name": "s", "ttl": "0s", "path": "/", "attributes": attributes}}}})
                self.assertEqual(config["upstreams"][0]["hash_on_cookie_config"],
                                 {"path": "/", "http_only": True, "session_cookie": True, **kept})
                self.assertEqual("istio-hash" in codes(report, "error"), lost)
                self.assertEqual("Partitioned" in messages(report, "istio-hash"), lost)

    def test_stickiness_lost_in_a_split_is_reported(self):
        for policy, reported in (({"loadBalancer": {"consistentHash": {"useSourceIp": True}}}, True), (None, False)):
            with self.subTest(policy=policy):
                _proxy, config, report = self._convert(policy, destinations=("b", "c"))
                self.assertEqual(config["upstreams"][0]["algorithm"], "weighted_round_robin")
                self.assertEqual("stickiness is lost" in messages(report, "istio-hash"), reported)


if __name__ == "__main__":
    unittest.main()
