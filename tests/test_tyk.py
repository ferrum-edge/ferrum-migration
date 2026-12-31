"""Tyk Gateway API definitions: every mapping with the case it covers and the cases it refuses."""

import copy
import json
import unittest

import yaml

from helpers import answering_proxy, codes, migrate, one_proxy, plugin, plugins_of, proxies, read_fixture, upstream_of
from test_tyk_endpoints import node_matches

from ferrum_migration.errors import InputError

STRICT = {"enable_strict_routes": True, "enable_path_prefix_matching": True, "enable_path_suffix_matching": True,
          "enable_websockets": True}


def tyk_conf(options=None, **settings):
    return {"listen_port": 8080, "enable_custom_domains": True, "http_server_options": {**STRICT, **(options or {})},
            **settings}


def api(name="orders", *, version=None, paths=None, proxy=None, **settings):
    """A classic definition with one unnamed version. ``paths`` are its endpoint lists."""
    return {"name": name, "api_id": name, "org_id": "org", "active": True, "use_keyless": True,
            "proxy": {"listen_path": f"/{name}", "target_url": f"http://{name}.internal:9000",
                      "strip_listen_path": True, **(proxy or {})},
            "version_data": {"not_versioned": True, "versions": {"Default": {
                "name": "Default", "use_extended_paths": True, "extended_paths": paths or {}, **(version or {})}}},
            **settings}


def oas(name="catalog", *, paths=None, operations=None, server=None, upstream=None, schemes=None, security=None,
        authentication=None, extension=None, **global_settings):
    """A Tyk OAS document. ``schemes`` maps a scheme name to its declaration and Tyk's settings for it."""
    document = {
        "openapi": "3.0.3", "info": {"title": name, "version": "1"},
        "paths": paths or {"/items": {"get": {"operationId": "list"}, "post": {"operationId": "create"}},
                           "/items/{id}": {"get": {"operationId": "get"}}},
        "x-tyk-api-gateway": {
            "info": {"id": name, "orgId": "org", "name": name, "state": {"active": True}},
            "upstream": {"url": f"http://{name}.internal/v2", **(upstream or {})},
            "server": {"listenPath": {"value": f"/{name}/", "strip": True}, **(server or {})},
            "middleware": {"operations": operations or {}, "global": global_settings}, **(extension or {})}}
    if schemes:
        document["components"] = {"securitySchemes": {key: value[0] for key, value in schemes.items()}}
        document["security"] = security or [{key: [] for key in schemes}]
        document["x-tyk-api-gateway"]["server"]["authentication"] = {
            "enabled": True, "securitySchemes": {key: value[1] for key, value in schemes.items()},
            **(authentication or {})}
    return document


def entry(path, method="GET", **settings):
    return {"path": path, "method": method, **settings}


class TykCase(unittest.TestCase):
    maxDiff = None

    def convert(self, *apis, conf=..., policies=None, **flags):
        bundle = {"apis": list(apis), "tyk_conf": tyk_conf() if conf is ... else conf}
        if policies is not None:
            bundle["policies"] = policies
        self.result, self.report, self.plan = migrate("tyk", json.dumps(bundle), "json", **flags)
        return self.result.config

    def route(self, *apis, path=None, **options):
        """The configuration and the proxy of the first definition."""
        config = self.convert(*apis, **options)
        return config, one_proxy(self, config, path or f"/{apis[0].get('name', 'catalog')}")

    def status(self, proxy):
        return proxy["labels"]["ferrum-migration/status"]

    def refusal(self, *apis, **options):
        """The reasons of the first refusal; fails when everything was migrated."""
        self.convert(*apis, **options)
        route = next((route for route in self.plan.routes if route.refusals), None)
        self.assertIsNotNone(route, "no API was refused")
        self.assertIn("route-refused", codes(self.report, "error"))
        return "; ".join(route.refusals)

    def runs(self, config, proxy, method, path, *, phase=None):
        """The plugins that run for a request, by name."""
        found = {}
        for item in plugins_of(config, proxy):
            trigger = item.get("trigger")
            if trigger is None or node_matches(trigger["when"], method, path):
                found.setdefault(item["plugin_name"], []).append(item["config"])
        return found

    def answer(self, config, proxy, method, path):
        """The status the gateway answers itself with, or None when the request goes on."""
        ended = self.runs(config, proxy, method, path).get("request_termination")
        return ended[0]["status_code"] if ended else None


class InputTest(TykCase):
    def names(self, value, fmt="json"):
        text = json.dumps(value) if fmt == "json" else yaml.safe_dump(value)
        _result, self.report, plan = migrate("tyk", text, fmt)
        return [route.name for route in plan.routes]

    def test_every_export_form_is_read(self):
        one, two = api("one"), api("two")
        document = oas("three")
        for value, expected in (
                (one, ["one"]), ([one, two], ["one", "two"]), (document, ["three"]),
                ({"apis": [{"api_definition": one, "hook_references": []}, {"api_definition": two}]}, ["one", "two"]),
                ({"api_definition": one}, ["one"]), ({"api_definition": two, "oas": document}, ["three"]),
                ({"tyk_conf": tyk_conf(), "apis": [one, document]}, ["three", "one"]), ([], []), ({"apis": []}, [])):
            for fmt in ("json", "yaml"):
                self.assertEqual(self.names(value, fmt), expected)

    def test_other_documents_are_an_input_error(self):
        for value in (None, "text", 7, {"foo": 1}, ["text"], [{"foo": 1}], {"tyk_conf": {}}, {"apis": {}},
                      {"apis": [], "tyk_conf": []},
                      {"apiVersion": "tyk.tyk.io/v1alpha1", "kind": "ApiDefinition", "spec": {}}):
            with self.subTest(value=value), self.assertRaises(InputError):
                self.names(value)

    def test_unread_parts_are_named(self):
        self.names({"apis": [api()], "certs": ["x"], "empty": []})
        warning, = [item for item in self.report.caveats if item.code == "tyk-input-ignored"]
        self.assertIn("certs", warning.message)
        self.assertNotIn("empty", warning.message)

    def test_the_document_of_an_oas_api_wins_over_its_classic_copy(self):
        copy_of = api("catalog", is_oas=True, proxy={"listen_path": "/catalog/", "target_url": "http://catalog.internal/v2"})
        config = self.convert(copy_of, oas("catalog", operations={"list": {"block": {"enabled": True}}}))
        proxy = one_proxy(self, config, "/catalog")
        self.assertEqual((self.status(proxy), self.answer(config, proxy, "GET", "/catalog/items")), ("migrated", 403))
        self.assertNotIn("tyk-oas-document-missing", codes(self.report))
        self.assertIn("classic copy", self.refusal(copy_of))
        self.assertIn("tyk-oas-document-missing", codes(self.report, "error"))

    def test_a_classic_copy_that_is_stricter_than_the_document_refuses_the_api(self):
        same = {"listen_path": "/catalog/", "target_url": "http://catalog.internal/v2"}
        for change in ({"use_keyless": False}, {"use_standard_auth": True}, {"use_mutual_tls_auth": True},
                       {"internal": True}, {"active": False}, {"domain": "a.example.com"},
                       {"allowed_ips": ["10.0.0.1"]}, {"proxy": {**same, "listen_path": "/other/"}},
                       {"proxy": {**same, "target_url": "http://other.internal"}}):
            copy_of = api("catalog", is_oas=True, **{"proxy": same, **change})
            self.assertIn("classic copy", self.refusal(copy_of, oas("catalog")), change)
            self.assertIn("classic copy", self.refusal({"api_definition": copy_of, "oas": oas("catalog")}), change)
        for change in ({"domain": "a.example.com", "domain_disabled": True}, {"use_oauth2": False}, {"active": True}):
            self.convert(api("catalog", is_oas=True, **{"proxy": same, **change}), oas("catalog"))
            self.assertFalse(self.plan.routes[0].refusals, change)

    def test_names_that_are_no_text_are_an_input_error(self):
        for key in ("name", "api_id"):
            with self.assertRaises(InputError) as caught:
                self.convert(api(**{key: {"password": "test-only-value"}}, tags=["x"]))
            self.assertNotIn("test-only", str(caught.exception))

    def test_a_shared_api_id_is_refused(self):
        second = api("second", api_id="first")
        self.convert(api("first"), second, api("third"))
        self.assertEqual([bool(route.refusals) for route in self.plan.routes], [True, True, False])

    def test_no_secret_reaches_the_output(self):
        conf = tyk_conf(secret="test-only-admin", storage={"password": "test-only-redis"})
        config = self.convert(api(version={"global_headers": {"X-A": "$secret_env.test-only-name"}}), conf=conf)
        text = json.dumps(config) + str([vars(item) for item in self.report.caveats])
        self.assertNotIn("test-only", text)

    def test_the_fixture(self):
        result, report, _plan = migrate("tyk", read_fixture("tyk", "tyk.json"), "json")
        statuses = {proxy["name"]: self.status(proxy) for proxy in result.config["proxies"]}
        self.assertEqual({name for name, status in statuses.items() if status == "refused"}, {"Graph"})
        self.assertEqual(codes(report, "error"), {"tyk-credentials-not-migrated", "tyk-endpoint-refused",
                                                  "tyk-jwt-audience", "route-refused"})


    def test_malformed_values_are_refused_or_rejected_but_never_crash(self):
        fixture = json.loads(read_fixture("tyk", "tyk.json"))
        fixture["tyk_conf"]["http_server_options"] |= {
            "use_ssl": True, "min_version": 771, "max_version": 772, "ssl_ciphers": ["x"], "ssl_certificates": ["id"],
            "certificates": [{"cert_file": "c", "key_file": "k"}]}
        fixture["tyk_conf"] |= {"proxy_default_timeout": 5, "slave_options": {"use_rpc": False, "bind_to_slugs": False}}
        parameter = {"name": "id", "in": "path", "schema": {"type": "string", "enum": ["a"]}}
        fixture["apis"].append(oas(
            "extra", paths={"/i/{id}": {"parameters": [parameter], "get": {"operationId": "get"}}},
            operations={"get": {"allow": {"enabled": True}, "mockResponse": {
                "enabled": True, "code": 200, "body": "x", "headers": [{"name": "X-A", "value": "1"}]}}},
            transformRequestHeaders={"enabled": True, "add": [{"name": "X-A", "value": "1"}]},
            schemes={"basic": ({"type": "http", "scheme": "basic"}, {"enabled": True, "header": {
                "enabled": True, "name": "Authorization"}})},
            authentication={"securityProcessingMode": "compliant", "security": [["basic"]]}))

        def places(node, path=()):
            for key, value in node.items() if isinstance(node, dict) else enumerate(node):
                yield *path, key
                if isinstance(value, (dict, list)):
                    yield from places(value, (*path, key))

        for *parents, last in list(places(fixture)):
            node = fixture
            for key in parents:
                node = node[key]
            original = node[last]
            for value in (None, True, -1.5, "(", [None], [[1]], {"a": [1]}):
                node[last] = value
                try:
                    migrate("tyk", json.dumps(fixture), "json")
                except InputError:
                    pass
                except Exception as error:
                    self.fail(f"{type(error).__name__} for {value!r} at {(*parents, last)}")
            node[last] = original


class GatewayTest(TykCase):
    def test_a_missing_tyk_conf_is_an_error_and_refuses_endpoint_settings(self):
        plain, limited = api("plain", domain="a.example.com"), api("limited", paths={"ignored": [entry("/x")]})
        config = self.convert(plain, limited, conf=None)
        self.assertIn("tyk-gateway-config-missing", codes(self.report, "error"))
        self.assertEqual(self.status(one_proxy(self, config, "/plain", "a.example.com")), "migrated")
        self.assertEqual(self.status(one_proxy(self, config, "/limited")), "refused")
        self.assertEqual(self.plan.routes[0].protocols, {"https"})
        self.assertFalse(self.plan.routes[0].websocket)

    def test_listener_settings(self):
        self.convert(api(), conf=tyk_conf(listen_port=9090))
        self.assertEqual((self.plan.settings.main_http_port, self.plan.settings.main_https_port), (9090, None))
        self.assertEqual(self.plan.routes[0].protocols, {"http"})
        self.convert(api(), conf=tyk_conf({"use_ssl": True}, listen_port=8443))
        self.assertEqual((self.plan.settings.main_https_port, self.plan.routes[0].protocols), (8443, {"https"}))
        self.assertIn("tyk-gateway-environment", codes(self.report, "warning"))

    def test_the_listener_address_is_kept(self):
        for address, bound in (("", None), ("0.0.0.0", None), ("[::]", None), ("10.0.0.7", "10.0.0.7"),
                               ("[::1]", "::1"), ("localhost", "127.0.0.1")):
            self.convert(api(), conf=tyk_conf(listen_address=address))
            self.assertEqual(self.plan.settings.bind_address, bound, address)
            self.assertFalse(self.plan.routes[0].refusals)
        self.assertIn("host name", self.refusal(api(), conf=tyk_conf(listen_address="gw.internal")))

    def test_listener_tls_settings(self):
        pair = {"domain_name": "a.example.com", "cert_file": "/etc/tyk/a.pem", "key_file": "/etc/tyk/a.key"}
        self.convert(api(), conf=tyk_conf({"use_ssl": True, "certificates": [pair], "ssl_certificates": ["id"]}))
        self.assertEqual(self.plan.settings.frontend_cert_pairs, [("/etc/tyk/a.pem", "/etc/tyk/a.key")])
        self.assertTrue(self.plan.settings.frontend_certs_unread)
        self.assertEqual(self.plan.settings.tls_settings, {})
        self.assertNotIn("listener-tls-max-version", codes(self.report))

        self.convert(api(), conf=tyk_conf({"use_ssl": True, "min_version": 772}))
        self.assertEqual(self.plan.settings.tls_settings, {"FERRUM_TLS_MIN_VERSION": "1.3"})
        suites = ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "tls_ecdhe_ecdsa_with_aes_128_gcm_sha256",
                  "TLS_RSA_WITH_AES_128_CBC_SHA"]
        self.convert(api(), conf=tyk_conf({"use_ssl": True, "min_version": 771, "max_version": 771,
                                           "ssl_ciphers": suites}))
        self.assertEqual(self.plan.settings.tls_settings["FERRUM_TLS_CIPHER_SUITES"].split(",")[3:],
                         ["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256"])
        self.assertIn("listener-tls-max-version", codes(self.report))

        # Plain HTTP: the TLS settings have no effect in Tyk either.
        self.convert(api(), conf=tyk_conf({"min_version": 772, "certificates": [pair]}))
        self.assertEqual((self.plan.settings.tls_settings, self.plan.settings.frontend_cert_pairs), ({}, []))
        for versions in ({"min_version": 769, "max_version": 770}, {"min_version": 9}, {"min_version": True}):
            self.assertIn("TLS versions", self.refusal(api(), conf=tyk_conf({"use_ssl": True, **versions})))

    def test_client_certificates_of_the_control_api(self):
        security, tls = {"control_api_use_mutual_tls": True}, {"use_ssl": True}
        reason = "client certificate on every connection"
        self.assertIn(reason, self.refusal(api(), conf=tyk_conf(tls, security=security)))
        self.assertIn(reason, self.refusal(api(), conf=tyk_conf(tls, security=security, control_api_port=8080)))
        self.assertIn(reason, self.refusal(api(domain="gw.example.com"), conf=tyk_conf(
            tls, security=security, control_api_hostname="gw.example.com")))
        for conf in (tyk_conf(security=security), tyk_conf(tls, security=security, control_api_port=9999),
                     tyk_conf(tls, security=security, control_api_hostname="gw.example.com")):
            self.convert(api(domain="shop.example.com"), conf=conf)
            self.assertFalse(self.plan.routes[0].refusals)

    def test_field_names_of_tyk_conf_are_read_like_go_does(self):
        conf = {"LISTEN_PORT": 8443, "Http_Server_Options": {"USE_SSL": True, "Enable_Strict_Routes": True}}
        self.convert(api(), conf=conf)
        settings = self.plan.settings
        self.assertEqual((settings.main_http_port, settings.main_https_port), (None, 8443))
        self.assertEqual(self.plan.routes[0].protocols, frozenset({"https"}))

    def test_malformed_numbers_do_not_crash(self):
        self.assertIn("TLS versions", self.refusal(api(), conf=tyk_conf({"use_ssl": True, "min_version": [771]})))
        _config, proxy = self.route(api(), conf=tyk_conf(proxy_default_timeout=1e306))
        self.assertEqual(proxy["backend_read_timeout_ms"], 86_400_000)

    def test_certificates_from_tyks_store_are_reported(self):
        self.convert(api(), conf=tyk_conf({"use_ssl": True, "ssl_certificates": ["test-only-id"]}))
        found, = [item for item in self.report.caveats if item.code == "tyk-certificates"]
        self.assertNotIn("test-only", found.message)

    def test_listen_paths_from_slugs_are_refused(self):
        bound = {"use_rpc": True, "bind_to_slugs": True}
        self.assertIn("slug", self.refusal(api(slug="shop"), conf=tyk_conf(slave_options=bound)))
        self.assertEqual(self.status(self.route(api(slug="shop"), conf=tyk_conf(
            slave_options=bound | {"use_rpc": False}))[1]), "migrated")

    def test_organisation_limits_are_reported(self):
        self.convert(api(), conf=tyk_conf(enforce_org_quotas=True))
        self.assertIn("tyk-organisation-limits", codes(self.report, "error"))
        self.convert(api(), conf=tyk_conf())
        self.assertNotIn("tyk-organisation-limits", codes(self.report))

    def test_gateway_settings_that_are_left_out_are_reported(self):
        self.convert(api(), conf=tyk_conf(proxy_ssl_min_version=772, event_handlers={"events": {}}))
        found = [caveat for caveat in self.report.caveats if caveat.code == "tyk-features-omitted"]
        self.assertEqual([(caveat.severity, caveat.ref) for caveat in found], [("warning", "tyk.conf")])
        self.assertIn("lowest upstream TLS version", found[0].message)
        self.assertNotIn("event handlers", found[0].message)  # an empty list of handlers

    def test_websocket_upgrades_follow_tyk_conf(self):
        for enabled in (True, False):
            config, proxy = self.route(api(), conf=tyk_conf({"enable_websockets": enabled}))
            blocked = any("websocket-block" in item["id"] for item in plugins_of(config, proxy))
            self.assertEqual(blocked, not enabled)

    def test_custom_domains(self):
        for conf, hosts in ((tyk_conf(), ["shop.example.com"]), (tyk_conf(enable_custom_domains=False), None),
                            (tyk_conf(enable_custom_domains=False, hostname="gw.example.com"), ["gw.example.com"])):
            _config, proxy = self.route(api(domain="Shop.example.com"), conf=conf)
            self.assertEqual(proxy.get("hosts"), hosts)
            self.assertEqual("tyk-domain-unused" in codes(self.report), hosts != ["shop.example.com"])
        _config, proxy = self.route(api(domain="shop.example.com", domain_disabled=True))
        self.assertNotIn("hosts", proxy)
        for domain in ("{tenant:[a-z]+}.example.com", "shop.example.com:8080"):
            self.convert(api(domain=domain))
            self.assertIn("route-refused", codes(self.report, "error"), domain)

    def test_listen_paths_match_by_text_without_strict_routes(self):
        self.convert(api(), conf=tyk_conf({"enable_strict_routes": False}))
        self.assertEqual(self.plan.routes[0].prefix_semantics, "string")
        self.assertIn("prefix-string-siblings", codes(self.report))
        self.convert(api())
        self.assertEqual(self.plan.routes[0].prefix_semantics, "segment")

    def test_strict_routes_beside_a_shorter_listen_path_are_reported(self):
        root = api("root", proxy={"listen_path": "/"})
        self.convert(api(), root)
        self.assertIn("tyk-strict-routes", codes(self.report, "info"))
        self.convert(api(), api("other"))
        self.assertNotIn("tyk-strict-routes", codes(self.report))
        self.convert(api(domain="a.example.com"), root | {"domain": "b.example.com"})
        self.assertNotIn("tyk-strict-routes", codes(self.report))

    def test_a_malformed_body_limit_is_an_input_error(self):
        with self.assertRaises(InputError):
            self.convert(api(), conf=tyk_conf({"max_request_body_size": "many"}))


class RoutingTest(TykCase):
    def test_a_listen_path_ending_in_a_slash_does_not_serve_the_bare_path(self):
        config = self.convert(api(proxy={"listen_path": "/orders/"}))
        self.assertEqual(self.status(one_proxy(self, config, "/orders")), "migrated")
        bare = one_proxy(self, config, "=/orders")
        self.assertEqual(plugin(self, config, bare, "request_termination")["config"]["status_code"], 404)

    def test_listen_paths_are_cleaned_like_tyk_does(self):
        for raw, path in (("orders", "/orders"), ("//orders//x", "/orders/x"), ("/", "/")):
            _config, proxy = self.route(api(proxy={"listen_path": raw}), path=path)
            self.assertEqual(self.status(proxy), "migrated")

    def test_an_unknown_listen_path_also_refuses_the_apis_it_may_hide(self):
        for raw, expected in (("/orders/{id}", [True, True, False]), ("env://LISTEN_PATH", [True, True, True])):
            self.convert(api("first", proxy={"listen_path": raw}), api("orders"), api("other"))
            self.assertEqual([bool(route.refusals) for route in self.plan.routes], expected, raw)

    def test_the_same_host_and_path_twice_is_refused(self):
        same = {"listen_path": "/same"}
        self.convert(api("a", proxy=same), api("b", proxy=same), api("c", proxy=same, domain="c.example.com"))
        self.assertTrue(all(route.refusals for route in self.plan.routes))
        self.convert(api("a", proxy=same, domain="a.example.com"), api("c", proxy=same, domain="c.example.com"))
        self.assertFalse(any(route.refusals for route in self.plan.routes))

    def test_settings_of_the_wrong_type_do_not_read_as_unset(self):
        wrong = ("a setting that decides who is served or how much has a value of the wrong type or a name in another "
                 "case")
        limited = {"rate": 5, "per": 60}
        for settings in ({"active": "false"}, {"internal": 1}, {"use_keyless": "yes"}, {"use_basic_auth": "true"},
                         {"enable_jwt": 1}, {"enable_signature_checking": []}, {"domain": ["a.example"]},
                         {"graphql": True}, {"graphql": {"enabled": "true"}}, {"global_rate_limit": 5},
                         {"global_rate_limit": {**limited, "rate": "5"}},
                         {"global_rate_limit": {**limited, "rate": True}}, {"version": {"global_size_limit": "1000"}},
                         {"version": {"use_extended_paths": "true"}},
                         {"version": {"use_extended_paths": 1}}, {"version": {"extended_paths": []}},
                         {"paths": {"black_list": {"path": "/x"}}},
                         {"paths": {"rate_limit": [entry("/x", rate="5", per=60)]}},
                         {"paths": {"rate_limit": [entry("/x", rate=5, per=True)]}},
                         {"paths": {"size_limits": [entry("/x", size_limit="10")]}},
                         {"paths": {"black_list": [entry("/x", disabled="false")]}},
                         {"global_rate_limit": {"Rate": 5, "Per": 60}}, {"graphql": {"Enabled": True}}):
            with self.subTest(settings=settings):
                self.assertIn(wrong, self.refusal(api(**settings)))
        for settings in ({}, {"active": None}, {"global_rate_limit": limited}, {"graphql": {"enabled": False}},
                         {"version": {"global_size_limit": 1000}}):
            with self.subTest(settings=settings):
                self.assertEqual(self.status(self.route(api(**settings))[1]), "migrated")

    def test_switch_of_an_oas_api_that_is_no_boolean_is_refused(self):
        for changes, name in (
                ({"upstream": {"rateLimit": {"enabled": "true", "rate": 5, "per": "60s"}}},
                 "upstream.rateLimit.enabled"),
                ({"server": {"customDomain": {"enabled": 1, "name": "a.example"}}}, "server.customDomain.enabled"),
                ({"server": {"customDomain": "a.example"}}, "server.customDomain"),
                ({"server": {"authentication": True}}, "server.authentication"),
                ({"server": {"ipAccessControl": {"Enabled": "yes", "allow": ["192.0.2.1"]}}},
                 "server.ipAccessControl.enabled"),
                ({"operations": {"list": {"block": True}}}, "middleware.operations.block"),
                ({"operations": {"list": True}}, "middleware.operations"),
                ({"operations": {"list": {"block": {"enabled": "true"}}}}, "middleware.operations.block.enabled")):
            with self.subTest(changes=changes):
                self.assertIn(f"settings have a value of the wrong type or are set twice ({name})",
                              self.refusal(oas(**changes)))

    def test_names_the_user_chose_are_no_settings(self):
        # An operation called "enabled", and data for a plugin, hold no switch of Tyk's.
        paths = {"/items": {"get": {"operationId": "enabled"}, "post": {"operationId": "Block"}}}
        config, proxy = self.route(oas(paths=paths, operations={"enabled": {"block": {"enabled": True}}},
                                       pluginConfig={"data": {"enabled": True, "value": {"enabled": "yes"}}}))
        self.assertEqual(self.status(proxy), "migrated")
        self.assertEqual(self.answer(config, proxy, "GET", "/catalog/items"), 403)
        self.assertIsNone(self.answer(config, proxy, "POST", "/catalog/items"))
        document = oas(server={"authentication": {"enabled": True, "securitySchemes": {
            "enabled": {"enabled": True, "header": {"enabled": True, "name": "X-Key"}}}}})
        document["components"] = {"securitySchemes": {"enabled": {"type": "apiKey", "in": "header", "name": "X-Key"}}}
        document["security"] = [{"enabled": []}]
        self.assertEqual(self.status(self.route(document)[1]), "migrated")

    def test_field_names_of_an_oas_api_are_read_without_regard_to_case(self):
        config = self.convert(oas(server={"customDomain": {"Enabled": True, "Name": "a.example.com"}}))
        self.assertEqual({tuple(proxy["hosts"]) for proxy in config["proxies"]}, {("a.example.com",)})
        config, proxy = self.route(oas(operations={"list": {"Block": {"ENABLED": True}}}))
        self.assertEqual(self.answer(config, proxy, "GET", "/catalog/items"), 403)
        for name in ("allow", "Allow"):
            with self.subTest(name=name):
                self.convert(oas(server={"ipAccessControl": {"enabled": True, name: ["192.0.2.1"]}}))
                self.assertTrue(self.plan.routes[0].refusals)  # no --assert-tyk-direct-clients
        self.assertIn("set twice (server.ipAccessControl.allow)", self.refusal(oas(
            server={"ipAccessControl": {"enabled": True, "allow": [], "Allow": ["192.0.2.1"]}})))

    def test_refusal_of_a_section_that_is_set_twice_keeps_the_place_of_the_api(self):
        # Tyk reads the second object into the first. Without the 503, the API at / would answer for this one.
        whole = oas("root", server={"listenPath": {"value": "/", "strip": True}})
        limited = {"ipAccessControl": {"enabled": True, "allow": ["192.0.2.1"]}}
        domain = {"customDomain": {"enabled": True, "name": "a.example.com"}}
        for first, second in (({}, limited), (domain, limited), (limited, {"customDomain": domain["customDomain"]}),
                              ({}, None), ({}, {"listenPath": {"strip": False}}), ({}, {"listenPath": None})):
            for order in (1, -1):
                document = oas(server=first)
                extension = document["x-tyk-api-gateway"]
                extension |= dict([("server", extension.pop("server")), ("Server", second)][::order])
                with self.subTest(first=first, second=second, order=order):
                    self.assertIn("set twice (server", self.refusal(document, whole))
                    proxy = answering_proxy(self.result.config, "a.example.com", "/catalog/items")
                    self.assertEqual(self.status(proxy), "refused")

    def test_place_of_an_api_that_is_set_twice_is_rejected(self):
        domain = {"enabled": True, "name": "a.example.com"}
        for section, first, second in (
                ("server", {"listenPath": {"value": "/a/"}}, {"listenPath": {"value": "/b/"}}),
                ("server", {"customDomain": domain}, {"customDomain": domain | {"name": "b.example.com"}}),
                ("server", {"customDomain": domain}, {"customDomain": domain | {"enabled": False}}),
                ("server", {"customDomain": domain}, {"customDomain": None}),
                ("info", {"state": {"active": True}}, {"state": {"active": False}}),
                ("info", {"state": {"internal": False}}, {"state": {"internal": True}})):
            document = oas()
            document["x-tyk-api-gateway"] |= {section: first, section.title(): second}
            with self.subTest(first=first, second=second), self.assertRaises(InputError) as caught:
                self.convert(document)
            self.assertIn("twice, with different values", str(caught.exception))
            self.assertNotIn("example.com", str(caught.exception))
        # Only one of the two has a state. The API would be left out, and a wider one would answer for it.
        for state in ({"active": False}, {"internal": True}, {"active": True}):
            for order in (1, -1):
                document = oas()
                extension = document["x-tyk-api-gateway"]
                info = {key: value for key, value in extension.pop("info").items() if key != "state"}
                extension |= dict([("Info", {"state": state}), ("info", info)][::order])
                with self.subTest(state=state, order=order):
                    if state == {"active": True}:
                        self.assertIn("set twice (info", self.refusal(document))
                    else:
                        with self.assertRaisesRegex(InputError, "sets info twice"):
                            self.convert(document)

    def test_endpoint_limit_of_an_oas_api_with_a_quoted_rate_is_refused(self):
        limit = {"enabled": True, "rate": "5", "per": "60s"}
        self.assertIn("has a value of the wrong type", self.refusal(oas(operations={"list": {"rateLimit": limit}})))

    def test_apis_tyk_does_not_serve_are_left_out(self):
        nothing = api("nothing", proxy={"listen_path": ""})
        config = self.convert(api("off", active=False), api("inner", internal=True), nothing, api())
        self.assertEqual([proxy["name"] for proxy in config["proxies"]], ["orders"])
        self.assertLessEqual({"tyk-api-inactive", "tyk-listen-path-missing"}, codes(self.report, "warning"))
        self.assertIn("tyk-api-internal", codes(self.report, "info"))
        without = api()
        del without["active"]
        self.assertEqual(self.status(self.route(without)[1]), "migrated")


class BackendTest(TykCase):
    def test_paths_and_stripping(self):
        for target, strip, expected in (("http://b.internal/base/", True, "/base"), ("http://b.internal", True, None),
                                        ("https://b.internal/x", False, "/x")):
            _config, proxy = self.route(api(proxy={"target_url": target, "strip_listen_path": strip}))
            self.assertEqual((proxy.get("backend_path"), proxy["strip_listen_path"]), (expected, strip))
            self.assertEqual(proxy["backend_scheme"], target.split(":")[0])

    def test_timeouts(self):
        for conf, version, expected in (
                (tyk_conf(), {}, 30_000), (tyk_conf(proxy_default_timeout=5), {}, 5_000),
                (tyk_conf(), {"global_enforce_timeout": "90s"}, 90_000),
                (tyk_conf(), {"global_enforce_timeout": "90s", "global_enforce_timeout_disabled": True}, 30_000)):
            _config, proxy = self.route(api(version=version), conf=conf)
            self.assertEqual(proxy["backend_read_timeout_ms"], expected)
        self.assertIn("duration", self.refusal(api(version={"global_enforce_timeout": "soon"})))

    def test_load_balancing_counts_repeated_targets(self):
        balanced = {"enable_load_balancing": True, "target_url": "http://unused.internal"}
        config, proxy = self.route(api(proxy=balanced | {"target_list": ["a.internal:81", "http://a.internal:81",
                                                                         "http://b.internal"]}))
        self.assertEqual([(target["host"], target["port"], target["weight"])
                          for target in upstream_of(config, proxy)["targets"]],
                         [("a.internal", 81, 2), ("b.internal", 80, 1)])
        _config, proxy = self.route(api(proxy=balanced | {"target_list": ["http://a.internal", "http://a.internal"]}))
        self.assertEqual(proxy["backend_host"], "a.internal")
        for targets in ([], ["http://a.internal/x", "http://b.internal/y"], ["http://a.internal", "https://b.internal"]):
            self.assertIn("load", self.refusal(api(proxy=balanced | {"target_list": targets})), targets)

    def test_targets_without_a_scheme_use_the_apis_protocol(self):
        balanced = {"enable_load_balancing": True, "target_url": "https://b.internal", "target_list": ["b.internal:443"]}
        for protocol, conf, expected in (("", tyk_conf(), "http"), ("https", tyk_conf({"use_ssl": True}), "https")):
            _config, proxy = self.route(api(protocol=protocol, proxy=balanced), conf=conf)
            self.assertEqual((proxy["backend_scheme"], proxy["backend_port"]), (expected, 443))

    def test_the_slash_of_the_target_is_reported(self):
        for target, keep, expected in (("/base", False, "with a trailing"), ("/base", True, "with a trailing"),
                                       ("/base/", True, "without a trailing"), ("/base/", False, "with a trailing"),
                                       ("/", True, None)):
            self.convert(api(proxy={"target_url": f"http://b.internal{target}", "disable_strip_slash": keep}))
            found = [item.message for item in self.report.caveats if item.code == "tyk-target-slash"]
            self.assertEqual([expected in message for message in found] if expected else found,
                             [True] if expected else [], (target, keep))

    def test_unusable_targets_are_refused(self):
        for target in ("tyk://self", "h2c://b.internal", "", None, "http://b.internal/?key=1", "env://TARGET",
                       "http://user:test-only@b.internal", "http://b.internal/a/../b"):
            self.assertNotIn("test-only", self.refusal(api(proxy={"target_url": target})), target)

    def test_unverified_tls_is_verified_and_reported(self):
        target = {"target_url": "https://b.internal"}
        for definition, conf in ((api(proxy=target | {"transport": {"ssl_insecure_skip_verify": True}}), tyk_conf()),
                                 (api(proxy=target), tyk_conf(proxy_ssl_insecure_skip_verify=True))):
            _config, proxy = self.route(definition, conf=conf)
            self.assertNotEqual(proxy.get("backend_tls_verify_server_cert"), False)
            self.assertIn("backend-tls-verify-enabled", codes(self.report))

    def test_backend_identity_from_tyk_conf_concerns_https_backends_only(self):
        conf = tyk_conf(security={"certificates": {"upstream": {"*": "id"}}})
        self.assertIn("certificates", self.refusal(api(proxy={"target_url": "https://b.internal"}), conf=conf))
        self.assertEqual(self.status(self.route(api(), conf=conf)[1]), "migrated")


class VersionTest(TykCase):
    def versioned(self, versions=None, definition=None, **settings):
        result = api(**settings)
        result["definition"] = {"location": "url", "strip_versioning_data": True, **(definition or {})}
        result["version_data"] = {"not_versioned": False, "default_version": "", "versions": versions or {
            "v1": {"name": "v1"}, "v2": {"name": "v2", "override_target": "http://two.internal/x"}}}
        return result

    def test_versions_in_the_path_become_routes(self):
        config = self.convert(self.versioned(global_rate_limit={"rate": 5, "per": 1}))
        first, second = one_proxy(self, config, "/orders/v1"), one_proxy(self, config, "/orders/v2")
        self.assertEqual((first["backend_host"], first.get("backend_path")), ("orders.internal", None))
        self.assertEqual((second["backend_host"], second["backend_path"]), ("two.internal", "/x"))
        base = one_proxy(self, config, "/orders")
        self.assertEqual(plugin(self, config, base, "request_termination")["config"]["status_code"], 403)
        limits = {plugin(self, config, proxy, "rate_limiting")["id"] for proxy in (first, second)}
        self.assertEqual(len(limits), 1, "all versions share one budget")

    def test_what_is_not_stripped_reaches_the_backend(self):
        for strip, strip_version, expected in ((True, True, None), (True, False, "/v1"), (False, True, "/orders")):
            definition = self.versioned({"v1": {"name": "v1"}}, {"strip_versioning_data": strip_version},
                                        proxy={"strip_listen_path": strip})
            _config, proxy = self.route(definition, path="/orders/v1")
            self.assertEqual((proxy.get("backend_path"), proxy["strip_listen_path"]), (expected, True))
        definition = self.versioned({"v1": {}}, {"strip_versioning_data": False}, proxy={"strip_listen_path": False})
        _config, proxy = self.route(definition, path="/orders/v1")
        self.assertEqual((proxy.get("backend_path"), proxy["strip_listen_path"]), (None, False))

    def test_other_ways_to_choose_a_version_are_refused(self):
        for definition in ({"location": "header"}, {"location": "url-param"}, {"fallback_to_default": True},
                           {"url_versioning_pattern": "v[0-9]+"}, {"enabled": True}):
            self.refusal(self.versioned(definition=definition))
        self.refusal(self.versioned({"v 1": {}}))
        self.refusal(self.versioned({"v1": {"use_extended_paths": True,
                                            "extended_paths": {"black_list": [entry("/x")]}}}))
        both = api()
        both["version_data"]["versions"]["default"] = {"name": "default"}
        self.assertIn("default version", self.refusal(both))

    def test_versions_tyk_looks_up_in_another_way_are_refused(self):
        self.assertIn("slug", self.refusal(self.versioned(slug="v")))
        self.convert(self.versioned(slug="orders"))
        self.assertFalse(self.plan.routes[0].refusals)
        self.assertIn("tyk-version-path", codes(self.report, "info"))
        self.assertIn("name of a version", self.refusal(self.versioned(proxy={"listen_path": "/v1/orders"})))
        kept = self.versioned(definition={"strip_versioning_data": False}, proxy={"listen_path": "/v1/orders"})
        self.convert(kept)
        self.assertFalse(self.plan.routes[0].refusals)

    def test_stripped_versions_do_not_mix_with_endpoint_settings(self):
        for key in ("strip_path", "strip_versioning_data"):
            definition = api(paths={"black_list": [entry("/x")]}, definition={key: True})
            self.assertIn("removed as a version", self.refusal(definition))
        self.assertEqual(self.status(self.route(api(definition={"strip_path": True}))[1]), "migrated")

    def test_expiry_dates(self):
        for date, refused in (("2030-01-02 15:04", True), ("3000-01-02 15:04", False), ("-1", False), ("", False),
                              ("3000-01-01", True), ("3000-02-31 00:00", True), ("3000-1-01 000:0", True), ([1], True)):
            self.convert(self.versioned({"v1": {"expires": date}}), api("plain", expiration=date))
            by_name = {route.name: bool(route.refusals) for route in self.plan.routes}
            self.assertEqual((by_name["orders-v1"], by_name["plain"]), (refused, refused), date)

    def test_a_default_version_is_reported(self):
        definition = self.versioned()
        definition["version_data"]["default_version"] = "v1"
        self.convert(definition)
        self.assertIn("tyk-default-version", codes(self.report, "warning"))


class AuthenticationTest(TykCase):
    def private(self, name="orders", config=None, **settings):
        return api(name, use_keyless=False, use_standard_auth=True, auth_configs={"authToken": config or {}}, **settings)

    def test_api_keys(self):
        for config, location in (
                ({}, "header:Authorization"), ({"auth_header_name": "X-Key"}, "header:X-Key"),
                ({"auth_header_name": "X-Key", "use_param": True}, ["header:X-Key", "query:X-Key"]),
                ({"disable_header": True, "use_param": True, "param_name": "k"}, "query:k")):
            output, proxy = self.route(self.private(config=config, strip_auth_data=True))
            self.assertEqual(plugin(self, output, proxy, "key_auth")["config"],
                             {"key_location": location, "hide_credentials": True})
            self.assertEqual(plugin(self, output, proxy, "access_control")["config"],
                             {"allowed_groups": ["tyk-api-orders"]})
            self.assertIn("tyk-credentials-not-migrated", codes(self.report, "error"))

    def test_the_older_auth_field_and_the_default_method(self):
        definition = api(use_keyless=False, auth={"auth_header_name": "X-Old"})
        output, proxy = self.route(definition)
        self.assertEqual(plugin(self, output, proxy, "key_auth")["config"]["key_location"], "header:X-Old")

    def test_cookies(self):
        self.route(self.private(config={"use_cookie": True}))
        self.assertIn("tyk-credential-cookie", codes(self.report, "error"))
        self.assertIn("cookie", self.refusal(self.private(config={"use_cookie": True, "disable_header": True})))

    def test_basic_auth(self):
        output, proxy = self.route(api(use_keyless=False, use_basic_auth=True))
        self.assertEqual(plugin(self, output, proxy, "basic_auth")["config"], {"hide_credentials": False})
        plugin(self, output, proxy, "access_control")
        self.refusal(api(use_keyless=False, use_basic_auth=True, basic_auth={"extract_from_body": True}))
        self.refusal(api(use_keyless=False, use_basic_auth=True, auth_configs={"basic": {"auth_header_name": "X-B"}}))

    def test_unsupported_methods_are_refused(self):
        for settings in ({"use_oauth2": True}, {"external_oauth": {"enabled": True}}, {"use_openid": True},
                         {"enable_signature_checking": True}, {"use_mutual_tls_auth": True},
                         {"use_go_plugin_auth": True}, {"enable_coprocess_auth": True},
                         {"custom_plugin_auth_enabled": True}, {"use_standard_auth": True, "use_basic_auth": True},
                         {"use_standard_auth": True, "auth_configs": {"authToken": {"use_certificate": True}}},
                         {"use_standard_auth": True, "auth_configs": {"authToken": {"validate_signature": True}}}):
            with self.subTest(settings=settings):
                self.refusal(api(use_keyless=False, **settings))

    def test_long_api_ids_keep_their_own_group(self):
        first, second = (self.private(name) | {"api_id": "\u00e9" * 200 + name} for name in ("one", "two"))
        config = self.convert(first, second)
        groups = [plugin(self, config, one_proxy(self, config, path), "access_control")["config"]["allowed_groups"][0]
                  for path in ("/one", "/two")]
        self.assertNotEqual(*groups)
        self.assertTrue(all(len(group.encode("utf-8")) <= 255 for group in groups))

    def test_client_certificates_count_without_other_authentication(self):
        self.assertIn("client certificates", self.refusal(api(use_mutual_tls_auth=True, client_certificates=["id"])))
        self.assertIn("client certificates", self.refusal(oas(server={"clientCertificates": {"enabled": True}})))

    def test_ignored_paths_still_lose_their_credentials(self):
        definition = self.private(config={"auth_header_name": "X-Key", "use_param": True, "param_name": "key"},
                                  paths={"ignored": [entry("/status")]}, strip_auth_data=True)
        config, proxy = self.route(definition)
        open_path = self.runs(config, proxy, "GET", "/orders/status")
        self.assertNotIn("key_auth", open_path)
        self.assertEqual([(rule["operation"], rule["target"], rule["key"])
                          for rule in open_path["request_transformer"][0]["rules"]],
                         [("remove", "header", "x-key"), ("remove", "query", "key")])
        self.assertNotIn("request_transformer", self.runs(config, proxy, "GET", "/orders/x"))
        config, proxy = self.route(definition | {"strip_auth_data": False})
        self.assertNotIn("request_transformer", self.runs(config, proxy, "GET", "/orders/status"))

    def test_too_many_ignored_paths_refuse_the_api(self):
        paths = {"ignored": [entry(f"/k{index}") for index in range(8200)]}
        self.assertIn("alternatives", self.refusal(self.private(paths=paths)))

    def test_references_to_secret_stores_are_refused(self):
        for settings in ({"domain": "env://HOST"}, {"CORS": {"enable": True, "allowed_origins": ["kv://a/b"]}},
                         {"auth_configs": {"authToken": {"use_param": True, "param_name": "$kv{vault:a/b}"}}}):
            self.assertIn("secret store", self.refusal(self.private() | settings), settings)

    def test_ignored_paths_skip_authentication_only(self):
        definition = self.private(paths={"ignored": [entry("/status"), entry("/any", "")]},
                                  version={"global_headers": {"X-A": "1"}})
        config, proxy = self.route(definition)
        for method, path, checked in (("GET", "/orders/status", False), ("POST", "/orders/status", True),
                                      ("DELETE", "/orders/any", False), ("GET", "/orders", True),
                                      ("GET", "/orders/status/x", True)):
            ran = self.runs(config, proxy, method, path)
            self.assertEqual({"key_auth", "access_control"} <= ran.keys(), checked, (method, path))
            self.assertIn("request_transformer", ran)


class JwtTest(TykCase):
    POLICY = {"id": "gold", "org_id": "org", "active": True, "rate": 10, "per": 1, "quota_max": -1,
              "access_rights": {"orders": {"api_id": "orders", "versions": ["Default"]}}}

    def jwt(self, **settings):
        return api(**{"use_keyless": False, "enable_jwt": True, "jwt_signing_method": "rsa",
                      "jwt_source": "https://id.example.com/jwks", "jwt_policy_field_name": "pol", **settings})

    def policy(self, **settings):
        return {settings.get("id", "gold"): {**copy.deepcopy(self.POLICY), **settings}}

    def provider(self, definition, policies=None, path=None):
        config, proxy = self.route(definition, policies=self.policy() if policies is None else policies, path=path)
        found, = plugin(self, config, proxy, "jwks_auth")["config"]["providers"]
        return found

    def test_tokens_need_a_policy_that_opens_the_api(self):
        provider = self.provider(self.jwt(jwt_identity_base_field="user", jwt_expires_at_validation_skew=30,
                                          jwt_not_before_validation_skew=40))
        self.assertEqual(provider, {
            "jwks_uri": "https://id.example.com/jwks", "from_headers": [{"name": "Authorization", "prefix": "Bearer "}],
            "required_claims": {"pol": ["gold"]}, "forward_original_token": True, "require_exp": False,
            "consumer_identity_claim": "user", "clock_skew_seconds": 30})
        self.assertIn("tyk-jwt-audience", codes(self.report, "error"))

    def test_the_policies_of_every_export_form(self):
        listed = [{key: value for key, value in self.POLICY.items() if key != "id"} | {"_id": "gold"}]
        for policies in (listed, {"Data": listed}, self.policy()):
            self.assertEqual(self.provider(self.jwt(), policies)["required_claims"], {"pol": ["gold"]})
        self.refusal(self.jwt(), policies=listed * 2)

    def test_policies_that_do_not_open_the_whole_api_do_not_count(self):
        rights = self.POLICY["access_rights"]["orders"]
        for change in ({"access_rights": {"other": rights}}, {"access_rights": {}}, {"is_inactive": True},
                       {"active": False}, {"org_id": "foreign"}, {"org_id": ""}, {"partitions": {"quota": True}},
                       {"partitions": {"acl": True, "per_api": True}}, {"new_control": True},
                       {"access_rights": {"orders": rights | {"allowed_urls": [{"url": "/x", "methods": ["GET"]}]}}},
                       {"access_rights": {"orders": rights | {"endpoints": [{"path": "/x"}]}}},
                       {"access_rights": {"orders": rights | {"new_control": 1}}}):
            with self.subTest(change=change):
                self.assertIn("policy", self.refusal(self.jwt(), policies=self.policy(**change)))
        self.assertIn("policy", self.refusal(self.jwt()))

    def test_default_policies(self):
        definition = self.jwt(jwt_policy_field_name="", jwt_default_policies=["gold"])
        self.assertNotIn("required_claims", self.provider(definition))
        self.refusal(definition, policies=self.policy(id="silver"))
        self.refusal(self.jwt(jwt_policy_field_name=""), policies=self.policy())
        self.provider(self.jwt(jwt_default_policies=["gold"]))
        self.assertIn("tyk-jwt-default-policy", codes(self.report, "error"))

    def test_policy_limits_count_per_user(self):
        config, proxy = self.route(self.jwt(), policies=self.policy(quota_max=100, quota_renewal_rate=3600))
        limits = [item["config"] for item in plugins_of(config, proxy) if item["plugin_name"] == "rate_limiting"]
        self.assertEqual([(item["limit_by"], item["limits"][0]["max_requests"], item["limits"][0]["window_seconds"])
                          for item in limits], [("consumer", 10, 1), ("consumer", 100, 3600)])
        config, proxy = self.route(self.jwt(disable_rate_limit=True, disable_quota=True), policies=self.policy())
        self.assertNotIn("rate_limiting", [item["plugin_name"] for item in plugins_of(config, proxy)])

    def test_malformed_policy_limits_are_refused(self):
        for change in ({"rate": [10]}, {"per": {"a": 1}}, {"rate": "ten"}, {"quota_max": [1], "quota_renewal_rate": 60}):
            self.assertIn("not a whole number", self.refusal(self.jwt(), policies=self.policy(**change)))

    def test_equal_rate_limit_and_quota_share_a_counter(self):
        config, proxy = self.route(self.jwt(), policies=self.policy(rate=5, per=60, quota_max=5, quota_renewal_rate=60))
        self.assertEqual([item["plugin_name"] for item in plugins_of(config, proxy)].count("rate_limiting"), 1)

    def test_an_unlimited_policy_has_no_limiter(self):
        for rate in (0, -1):
            config, proxy = self.route(self.jwt(), policies=self.policy(rate=rate, quota_max=0))
            self.assertNotIn("rate_limiting", [item["plugin_name"] for item in plugins_of(config, proxy)])

    def test_limits_ferrum_cannot_count_are_refused(self):
        for change in ({"rate": 0.5}, {"per": 0}, {"quota_max": 5, "quota_renewal_rate": 0},
                       {"quota_max": 5, "quota_renewal_rate": 10_000_000}):
            self.assertIn("limit", self.refusal(self.jwt(), policies=self.policy(**change)), change)
        self.assertIn("different", self.refusal(self.jwt(), policies=self.policy() | self.policy(id="b", rate=9)))

    def test_limits_of_one_api_count_only_with_that_partition(self):
        rights = {"orders": self.POLICY["access_rights"]["orders"] | {"limit": {"rate": 99, "per": 1}}}
        for partitions, expected in (({}, 10), ({"acl": True}, 10), ({"per_api": True}, 99)):
            config, proxy = self.route(self.jwt(), policies=self.policy(access_rights=rights, partitions=partitions))
            limits = plugin(self, config, proxy, "rate_limiting")["config"]["limits"]
            self.assertEqual(limits[0]["max_requests"], expected, partitions)

    def test_the_apis_of_a_policy_share_its_budget(self):
        right = self.POLICY["access_rights"]["orders"]
        policies = self.policy(access_rights={"orders": right, "second": right})
        second = self.jwt() | {"name": "second", "api_id": "second",
                               "proxy": {"listen_path": "/second", "target_url": "http://b.internal"}}
        config = self.convert(self.jwt(), second, policies=policies)
        shared = {plugin(self, config, proxy, "rate_limiting")["id"] for proxy in config["proxies"]}
        self.assertEqual(len(shared), 1)
        self.assertNotIn("tyk-policy-limit-scope", codes(self.report))
        self.convert(self.jwt(), second, policies=policies | self.policy(id="b"))
        self.assertIn("tyk-policy-limit-scope", codes(self.report, "error"))

    def test_other_token_settings_are_refused(self):
        for change in ({"jwt_signing_method": "hmac"}, {"jwt_signing_method": ""}, {"jwt_source": "test-only-secret"},
                       {"jwt_source": "http://id.example.com/jwks"}, {"jwt_source": ""},
                       {"jwt_policy_field_name": "", "jwt_client_base_field": "azp"},
                       {"scopes": {"jwt": {"scope_to_policy": {"read": "gold"}}}},
                       {"jwt_scope_to_policy_mapping": {"read": "gold"}}, {"jwt_policy_field_name": "realm.pol"},
                       {"jwt_policy_field_name": "p" * 257}, {"jwt_policy_field_name": "env://CLAIM"}):
            with self.subTest(change=change):
                self.assertNotIn("test-only", self.refusal(self.jwt(**change), policies=self.policy()))

    def test_the_key_set_list_counts_for_oas_definitions_only(self):
        provider = self.provider(self.jwt(jwt_jwks_uris=[{"url": "https://other.example.com/jwks"}]))
        self.assertEqual(provider["jwks_uri"], "https://id.example.com/jwks")

    def test_encoded_sources_and_other_locations(self):
        provider = self.provider(self.jwt(
            jwt_source="aHR0cHM6Ly9pZC5leGFtcGxlLmNvbS9qd2tz", strip_auth_data=True,
            auth_configs={"jwt": {"auth_header_name": "X-Token", "use_param": True, "param_name": "token"}}))
        self.assertEqual((provider["jwks_uri"], provider["from_headers"], provider["from_params"],
                          provider["forward_original_token"]),
                         ("https://id.example.com/jwks", [{"name": "X-Token"}], ["token"], False))


class AccessTest(TykCase):
    def test_ip_lists_need_the_operators_statement(self):
        definition = api(allowed_ips=["10.0.0.0/8", "192.0.2.7"], blacklisted_ips=["10.9.0.0/16"])
        self.assertIn("client address", self.refusal(definition))
        self.assertIn("tyk-client-ip-unverified", codes(self.report, "error"))
        config, proxy = self.route(definition, tyk_clients_connect_directly=True)
        self.assertEqual(plugin(self, config, proxy, "ip_restriction")["config"],
                         {"allow": ["10.0.0.0/8", "192.0.2.7"], "deny": ["10.9.0.0/16"]})
        self.assertIn("tyk-client-ip-asserted", codes(self.report, "warning"))

    def test_ip_list_switches(self):
        off = api(allowed_ips=["10.0.0.0/8"], ip_access_control_disabled=True)
        self.assertEqual(self.status(self.route(off)[1]), "migrated")
        self.refusal(off | {"enable_ip_whitelisting": True})
        for text in ("office", "192.0.2.0/255.255.255.0", " 192.0.2.1", "fe80::1%eth0", 7):
            self.assertIn("no address", self.refusal(api(allowed_ips=[text]), tyk_clients_connect_directly=True), text)

    def test_cors(self):
        cors = {"enable": True, "allowed_origins": ["https://a.example.com"], "allow_credentials": True, "max_age": 5}
        config, proxy = self.route(api(CORS=cors))
        self.assertEqual(plugin(self, config, proxy, "cors")["config"], {
            "allowed_origins": ["https://a.example.com"], "allowed_methods": ["GET", "POST", "HEAD"],
            "allowed_headers": ["Accept", "Content-Type", "X-Requested-With"], "allow_credentials": True, "max_age": 5,
            "unmatched_preflights": "ignore"})
        self.assertEqual(self.answer(config, proxy, "OPTIONS", "/orders/x"), 200)
        self.assertIsNone(self.answer(config, proxy, "GET", "/orders/x"))

    def test_cors_that_cannot_be_reproduced(self):
        self.assertIn("OPTIONS", self.refusal(api(CORS={"enable": True, "options_passthrough": True})))
        self.refusal(api(CORS={"enable": True, "allowed_origins": ["https://*.example.com"]}))
        self.route(api(CORS={"enable": True, "allow_credentials": True}))
        self.assertTrue({"tyk-cors-credentials", "cors-credentials-wildcard"} & codes(self.report))
        config, proxy = self.route(api(CORS={"enable": False, "allowed_origins": ["x"]}))
        self.assertNotIn("cors", [item["plugin_name"] for item in plugins_of(config, proxy)])


class EndpointTest(TykCase):
    def decisions(self, paths, requests, **options):
        config, proxy = self.route(api(paths=paths, **options.pop("settings", {})), **options)
        self.assertEqual(self.status(proxy), "migrated", self.plan.routes[0].refusals)
        for method, path, expected in requests:
            self.assertEqual(self.answer(config, proxy, method, path), expected, (method, path))
        return config, proxy

    def test_block_and_internal_lists(self):
        self.decisions({"black_list": [entry("/admin/*", ""), entry("/items/{id}", "DELETE")],
                        "internal": [entry("/hidden")]},
                       [("GET", "/orders/admin/x", 403), ("DELETE", "/orders/items/7", 403),
                        ("GET", "/orders/items/7", None), ("GET", "/orders/hidden", 403),
                        ("POST", "/orders/hidden", None), ("GET", "/orders/other", None)])

    def test_expressions_are_the_only_comparison(self):
        self.decisions({"white_list": [entry("/x+y")]},
                       [("GET", "/orders/xxy", None), ("GET", "/orders/x+y", 403), ("GET", "/x+y", 403)])
        # An empty expression is found everywhere. With both anchors Tyk completes ^ to ^$, which no path fits.
        everything = [("GET", "/orders", 403), ("GET", "/orders/x", 403)]
        self.decisions({"black_list": [entry("")]}, everything)
        self.decisions({"black_list": [entry("^")]}, everything, conf={"listen_port": 8080})
        self.decisions({"black_list": [entry("^")]}, [("GET", "/orders/x", None)])

    def test_extension_methods(self):
        self.decisions({"black_list": [entry("/x", "M-SEARCH")]},
                       [("M-SEARCH", "/orders/x", 403), ("GET", "/orders/x", None)])

    def test_only_the_lists_know_the_listen_path(self):
        self.decisions({"black_list": [entry("/orders/x")]}, [("GET", "/orders/x", 403)])
        config, proxy = self.route(api(paths={"transform_headers": [entry("/orders/x", add_headers={"X-A": "1"})]}))
        self.assertNotIn("request_transformer", self.runs(config, proxy, "GET", "/orders/x"))
        self.assertIn("request_transformer", self.runs(config, proxy, "GET", "/orders/orders/x"))

    def test_paths_from_a_secret_store_refuse_the_api(self):
        for path in ("secrets://blocked", "/a/$kv{vault:a}"):
            self.assertIn("secret store", self.refusal(api(paths={"black_list": [entry(path)]})))

    def test_allow_list_closes_everything_else(self):
        self.decisions({"white_list": [entry("/open"), entry("/items/{id}", "")], "ignored": [entry("/status")],
                        "black_list": [entry("/open", "PUT")]},
                       [("GET", "/orders/open", None), ("POST", "/orders/open", 403), ("PUT", "/orders/items/7", None),
                        ("GET", "/orders/status", None), ("GET", "/orders", 403), ("GET", "/orders/items", 403)])
        # An entry that matches nothing still turns the allow list on.
        self.decisions({"white_list": [entry("/open", "get")]}, [("GET", "/orders/open", 403)])
        self.decisions({"white_list": [entry("/open", disabled=True)]}, [("GET", "/orders/x", None)])

    def test_the_first_list_wins(self):
        self.decisions({"ignored": [entry("/admin/health")], "black_list": [entry("/admin/*", "")],
                        "white_list": [entry("/admin/users", "")]},
                       [("GET", "/orders/admin/health", None), ("GET", "/orders/admin/users", 403),
                        ("GET", "/orders/x", 403)])

    def test_method_actions(self):
        action = {"action": "no_action", "code": 200, "data": "", "headers": {}}
        reply = {"action": "reply", "code": 418, "data": "tea", "headers": {"X-Kind": "pot"}}
        config, proxy = self.decisions(
            {"ignored": [entry("/tea", "", method_actions={"GET": action, "POST": reply, "PUT": {"action": "?"}})]},
            [("GET", "/orders/tea", None), ("POST", "/orders/tea", 418), ("PUT", "/orders/tea", 403),
             ("DELETE", "/orders/tea", None)])
        sent, = self.runs(config, proxy, "POST", "/orders/tea")["request_termination"]
        self.assertEqual((sent["body"], sent["headers"], sent["content_type"]),
                         ("tea", {"x-kind": "pot"}, "text/plain; charset=utf-8"))

    def test_mock_responses(self):
        mock = entry("/m", code=201, body='{"rate":"100%"}', headers={"Content-Type": "application/json"})
        config, proxy = self.decisions({"mock_response": [mock, entry("/m", code=202)]},
                                       [("GET", "/orders/m", 201), ("POST", "/orders/m", None)])
        self.assertEqual(plugin(self, config, proxy, "request_termination")["config"]["body"], '{"rate":"100%"}')
        # A reply Ferrum cannot send becomes a 503 of that endpoint.
        self.decisions({"mock_response": [entry("/m", code=700), entry("/n", body="$tyk_context.path")]},
                       [("GET", "/orders/m", 503), ("GET", "/orders/n", 503), ("GET", "/orders/x", None)])
        self.assertIn("tyk-endpoint-refused", codes(self.report, "error"))

    def test_case_options(self):
        requests = [("GET", "/orders/ADMIN", 403), ("GET", "/orders/admin", 403)]
        self.decisions({"black_list": [entry("/admin", ignore_case=True)]}, requests)
        self.decisions({"black_list": [entry("/admin")]}, requests, conf=tyk_conf(ignore_endpoint_case=True))
        self.decisions({"black_list": [entry("/admin")]}, requests,
                       settings={"version": {"ignore_endpoint_case": True}})
        self.decisions({"black_list": [entry("/admin")]}, [("GET", "/orders/ADMIN", None)])

    def test_the_older_path_lists(self):
        version = {"use_extended_paths": False, "paths": {"black_list": ["/admin"], "ignored": [], "white_list": []},
                   "extended_paths": {"black_list": [entry("/other")]}}
        for folded in (False, True):  # The option for the case of endpoints concerns the newer lists only.
            self.decisions({}, [("PUT", "/orders/admin", 403), ("GET", "/orders/other", None),
                                ("GET", "/orders/ADMIN", None)],
                           settings={"version": version | {"ignore_endpoint_case": folded}})

    def test_request_headers_merge_in_tyks_order(self):
        config, proxy = self.route(api(
            version={"global_headers": {"X-Tier": "basic"}, "global_headers_remove": ["X-Debug"]},
            paths={"transform_headers": [entry("/items/{id}", delete_headers=["X-Tier"], add_headers={"X-Item": "1"})]}))
        special, = self.runs(config, proxy, "GET", "/orders/items/7")["request_transformer"]
        self.assertEqual([(rule["operation"], rule["key"]) for rule in special["rules"]],
                         [("remove", "x-debug"), ("update", "x-tier"), ("remove", "x-tier"), ("update", "x-item")])
        common, = self.runs(config, proxy, "GET", "/orders/items")["request_transformer"]
        self.assertEqual([rule["key"] for rule in common["rules"]], ["x-debug", "x-tier"])

    def test_headers_with_variables_are_refused(self):
        self.assertIn("secret store", self.refusal(api(version={"global_headers": {"X-A": "$tyk_meta.plan"}})))
        self.decisions({"transform_headers": [entry("/x", add_headers={"X-A": "$secret_vault.a"})]},
                       [("GET", "/orders/x", 503), ("GET", "/orders/y", None)])
        for value in ("kv://env/MODE", "$kv{vault:tenant/id}", "vault://a", "env://A"):
            self.assertIn("secret store", self.refusal(api(version={"global_headers": {"X-A": value}})))
        self.convert(api(version={"global_headers": {"X-A": "$tyk_meta.plan"}, "global_headers_disabled": True}))
        self.assertFalse(self.plan.routes[0].refusals)

    def test_the_apis_response_headers_win_over_an_endpoints(self):
        config, proxy = self.route(api(
            version={"global_response_headers": {"X-A": "api"}},
            paths={"transform_response_headers": [entry("/x", add_headers={"X-A": "path", "X-B": "1"})]}))
        rule, = plugin(self, config, proxy, "mesh_route_dispatch")["config"]["rules"]
        self.assertEqual([item["key"] for item in rule["response_transform"]], ["x-b"])
        transformer = plugin(self, config, proxy, "response_transformer")["config"]
        self.assertTrue(transformer["apply_route_overrides"])
        self.assertEqual(transformer["rules"][0]["value"], "api")

    def rules(self, paths, **options):
        config, proxy = self.route(api(paths=paths), **options)
        found = [item for item in plugins_of(config, proxy) if item["plugin_name"] == "mesh_route_dispatch"]
        return config, proxy, found[0]["config"]["rules"] if found else []

    def test_timeouts(self):
        _config, _proxy, rules = self.rules({"hard_timeouts": [entry("/a/*", timeout=9), entry("/a/b", duration="1m"),
                                                               entry("/c", timeout=0)]})
        # Tyk takes the first entry that matches, so /a/b keeps the timeout of /a/*.
        self.assertEqual({rule["timeout_ms"] for rule in rules}, {9000})
        _config, _proxy, rules = self.rules({"hard_timeouts": [entry("/a/b", duration="1m"), entry("/a/*", timeout=9)]})
        self.assertEqual([rule["attempt_timeout_ms"] for rule in rules], [60_000, 9_000])
        self.assertEqual(rules[0]["destination"], {"backend_host": "orders.internal", "backend_port": 9000})

    def test_settings_of_one_endpoint_share_a_rule(self):
        _config, _proxy, rules = self.rules({
            "hard_timeouts": [entry("/a/*", timeout=9)],
            "transform_response_headers": [entry("/a/b", add_headers={"X-B": "1"})]})
        self.assertEqual([sorted(rule) for rule in rules], [
            ["attempt_timeout_ms", "destination", "match", "response_transform", "timeout_ms"],
            ["attempt_timeout_ms", "destination", "match", "timeout_ms"]])

    def test_more_endpoint_rules_than_ferrum_loads_refuse_the_api(self):
        headers = [entry(f"/h{index}", add_headers={"X-B": "b" * 4000}) for index in range(300)]
        self.assertIn("1 MiB", self.refusal(api(paths={"transform_response_headers": headers})))
        self.rules({"transform_response_headers": headers[:200]})
        self.assertFalse(self.plan.routes[0].refusals)

    def test_settings_that_overlap_in_part_are_refused(self):
        paths = {"hard_timeouts": [entry("/{x}/b", timeout=9)],
                 "transform_response_headers": [entry("/a/{y}", add_headers={"X-B": "1"})]}
        config, proxy, _rules = self.rules(paths)
        self.assertEqual(self.answer(config, proxy, "GET", "/orders/a/b"), 503)
        self.assertIn("tyk-endpoint-refused", codes(self.report, "error"))

    def test_rewrites(self):
        for pattern, target, expected in (
                ("/old/(.*)", "/new/$1", {"uri": "/new/", "match_prefix": "/orders/old/"}),
                ("/old/(.*)$", "/$1", {"uri": "/", "match_prefix": "/orders/old/"}),
                ("/old", "/there", {"uri": "/there"}), ("old/", "/there", {"uri": "/there"})):
            _config, _proxy, rules = self.rules({"url_rewrites": [entry("/old/*", match_pattern=pattern,
                                                                        rewrite_to=target)]})
            self.assertEqual([rule["rewrite"] for rule in rules], [expected], pattern)

    def test_other_rewrites_refuse_their_endpoint(self):
        for change in ({"match_pattern": "/old/(.*)/x", "rewrite_to": "/new/$1"}, {"rewrite_to": "/new?a=$1"},
                       {"rewrite_to": "/new?a=1"}, {"rewrite_to": "https://other.internal/"}, {"match_pattern": "/other"},
                       {"triggers": [{"on": "all"}]}, {"rewrite_to": "/$tyk_context.x"}, {"rewrite_to": "//host/x"},
                       {"rewrite_to": "tyk://self/x"}, {"match_pattern": "/old$"}, {"match_pattern": "["}):
            rewrite = {"match_pattern": "/old/(.*)", "rewrite_to": "/new/$1", **change}
            config, proxy, rules = self.rules({"url_rewrites": [entry("/old/*", **rewrite)]})
            self.assertEqual((self.answer(config, proxy, "GET", "/orders/old/x"), rules), (503, []), change)
            self.assertIsNone(self.answer(config, proxy, "GET", "/orders/x"))

    def test_a_rewrite_beside_other_settings_is_refused(self):
        rewrite = entry("/old", match_pattern="/old", rewrite_to="/new")
        for path in ("/old", "/new"):
            config, proxy, _rules = self.rules({"url_rewrites": [rewrite], "hard_timeouts": [entry(path, timeout=5)]})
            self.assertEqual(self.answer(config, proxy, "GET", "/orders/old"), 503)

    def test_rate_limits(self):
        def budgets(definition, path):
            config, proxy = self.route(definition)
            return [item["limits"][0]["max_requests"]
                    for item in self.runs(config, proxy, "GET", path).get("rate_limiting", [])]
        limited = {"rate_limit": [entry("/s", rate=5, per=1), entry("/zero", rate=0, per=1)]}
        for limit, others in (({"rate": 100, "per": 60}, [100]), ({"rate": 100, "per": 60, "disabled": True}, [100]),
                              ({}, [])):
            definition = api(global_rate_limit=limit, paths=limited)
            self.assertEqual(budgets(definition, "/orders/s"), [5])
            self.assertEqual(budgets(definition, "/orders/zero"), others)
        self.assertEqual(budgets(api(global_rate_limit={"rate": 9, "per": 1, "disabled": True}), "/orders/s"), [])
        # Any endpoint limit that is on turns on the API's own limit, also one without a rate.
        for item, expected in ((entry("/zero", rate=0, per=1), [9]), (entry("/zero", disabled=True, rate=5, per=1), [])):
            self.assertEqual(budgets(api(global_rate_limit={"rate": 9, "per": 1, "disabled": True},
                                         paths={"rate_limit": [item]}), "/orders/s"), expected)
        self.assertEqual(budgets(api(global_rate_limit={"rate": 9, "per": 1}, disable_rate_limit=True), "/orders"), [])
        self.assertIn("rate limit", self.refusal(api(global_rate_limit={"rate": 0.5, "per": 1})))
        config, proxy = self.route(api(paths={"rate_limit": [entry("/s", rate=1.5, per=1)]}))
        self.assertEqual(self.answer(config, proxy, "GET", "/orders/s"), 503)

    def test_size_limits(self):
        for version, conf, expected in (({"global_size_limit": 9}, tyk_conf(), 9),
                                        ({"global_size_limit": 9}, tyk_conf({"max_request_body_size": 5}), 5),
                                        ({"global_size_limit": 9, "global_size_limit_disabled": True},
                                         tyk_conf({"max_request_body_size": 50}), 50)):
            config, proxy = self.route(api(version=version), conf=conf)
            self.assertEqual(plugin(self, config, proxy, "request_size_limiting")["config"], {"max_bytes": expected})
        # Any endpoint limit, even a disabled one, turns on the API's own limit.
        off = {"global_size_limit": 9, "global_size_limit_disabled": True}
        config, proxy = self.route(api(version=off, paths={"size_limits": [entry("/x", "POST", disabled=True)]}))
        self.assertEqual(plugin(self, config, proxy, "request_size_limiting")["config"], {"max_bytes": 9})
        self.refusal(api(version={"global_size_limit": "many"}))
        config, proxy = self.route(api(paths={"size_limits": [entry("/up", "POST", size_limit=5), entry("/g")]}))
        self.assertEqual(self.answer(config, proxy, "POST", "/orders/up"), 503)
        self.assertIsNone(self.answer(config, proxy, "GET", "/orders/g"))

    def test_endpoints_with_unsupported_settings_answer_503(self):
        for name in ("transform", "transform_response", "transform_jq", "transform_jq_response", "method_transforms",
                     "validate_json", "validate_request", "go_plugin", "persist_graphql"):
            self.decisions({name: [entry("/x", "POST")]}, [("POST", "/orders/x", 503), ("GET", "/orders/x", None)])
        for enabled, expected in ((True, 503), (False, None)):
            self.decisions({"virtual": [entry("/x")]}, [("GET", "/orders/x", expected)],
                           conf=tyk_conf(enable_jsvm=enabled))

    def test_unknown_endpoint_settings_refuse_the_api(self):
        self.assertIn("does not know", self.refusal(api(paths={"new_list": [entry("/x")]})))
        self.assertIn("does not know", self.refusal(api(paths={"white_list": [entry("/x", new_option=True)]})))
        self.assertIn("compared", self.refusal(api(paths={"black_list": [entry("/a|/b")]})))
        self.assertIn("mapping", self.refusal(api(paths={"black_list": ["/a"]})))


class FeatureTest(TykCase):
    def test_features_without_an_equivalent_refuse_the_api(self):
        for settings in ({"listen_port": 9999}, {"protocol": "tcp"}, {"protocol": "https"}, {"enable_proxy_protocol": True},
                         {"graphql": {"enabled": True}}, {"mcp": {"enabled": True}}, {"json_rpc_version": "2.0"},
                         {"custom_middleware": {"pre": [{"name": "x", "path": "x.js"}]}},
                         {"custom_middleware": {"response": [{"name": "x"}]}}, {"custom_middleware_bundle": "b.zip"},
                         {"request_signing": {"is_enabled": True}}, {"upstream_auth": {"enabled": True}},
                         {"upstream_certificates": {"*": "id"}}, {"pinned_public_keys": {"*": "id"}},
                         {"response_processors": [{"name": "response_body_transform_jq"}]},
                         {"proxy": {"service_discovery": {"use_discovery_service": True}}},
                         {"proxy": {"dns_discovery": {"enabled": True}}},
                         {"proxy": {"transport": {"proxy_url": "http://egress.internal"}}}):
            with self.subTest(settings=settings):
                self.refusal(api(**settings))

    def test_disabled_features_do_not(self):
        for settings in ({"custom_middleware": {"pre": [{"name": "x", "disabled": True}]}},
                         {"custom_middleware_bundle": "b.zip", "custom_middleware_bundle_disabled": True},
                         {"upstream_certificates": {"*": "id"}, "upstream_certificates_disabled": True},
                         {"proxy": {"dns_discovery": {"enabled": False, "refresh_interval": "30s"}}},
                         {"listen_port": 8080, "protocol": "http"}):
            with self.subTest(settings=settings):
                self.assertEqual(self.status(self.route(api(**settings))[1]), "migrated")

    def test_features_left_out_are_named(self):
        self.convert(api(cache_options={"enable_cache": True}, uptime_tests={"check_list": [{"url": "x"}]},
                         event_handlers={"events": {"X": [{}]}}, tags=["edge"],
                         paths={"circuit_breakers": [entry("/x")]}))
        warning, = [item for item in self.report.caveats if item.code == "tyk-features-omitted"]
        for label in ("response caching", "uptime tests", "event handlers", "circuit breakers"):
            self.assertIn(label, warning.message)
        self.assertIn("tyk-gateway-tags", codes(self.report, "warning"))

    def test_unknown_fields_refuse_the_api_without_their_values(self):
        places = (api(new_control={"x": "test-only-value"}), api(proxy={"new_control": "test-only-value"}),
                  api(version={"new_control": "test-only-value"}), api(CORS={"new_control": "test-only-value"}),
                  api(proxy={"transport": {"new_control": "test-only-value"}}),
                  oas(extension={"newControl": "test-only-value"}), oas(newControl={"enabled": True}),
                  oas(server={"newControl": "test-only-value"}), oas(upstream={"newControl": "test-only-value"}),
                  oas(operations={"list": {"newControl": {"enabled": True}}}))
        for definition in places:
            self.refusal(definition)
            error, = [item for item in self.report.caveats if item.code == "tyk-unknown-field"]
            self.assertRegex(error.message, "new_?[cC]ontrol")
            self.assertNotIn("test-only", error.message)
        self.convert(api(new_control=False, other={"a": ""}))
        self.assertFalse(self.plan.routes[0].refusals)


class OasTest(TykCase):
    def catalog(self, *args, **settings):
        options = {key: settings.pop(key) for key in ("conf", "policies") if key in settings}
        return self.route(oas(*args, **settings), path="/catalog", **options)

    def test_routing(self):
        _config, proxy = self.catalog(server={"customDomain": {"enabled": True, "name": "c.example.com"}},
                                      upstream={"enforceTimeout": {"enabled": True, "duration": "4s"},
                                                "preserveHostHeader": {"enabled": True}})
        self.assertEqual((proxy["hosts"], proxy["backend_path"], proxy["backend_read_timeout_ms"],
                          proxy["preserve_host_header"], proxy["strip_listen_path"]),
                         (["c.example.com"], "/v2", 4000, True, True))

    def test_allowed_operations_are_exact(self):
        allow = {"enabled": True}
        config, proxy = self.catalog(operations={"list": {"allow": allow}, "get": {"allow": allow}})
        for method, path, expected in (("GET", "/catalog/items", None), ("POST", "/catalog/items", 403),
                                       ("GET", "/catalog/items/x", None), ("GET", "/catalog/items/x/y", 403)):
            self.assertEqual(self.answer(config, proxy, method, path), expected, (method, path))

    def test_path_parameters_follow_their_schema(self):
        for schema, good, bad in (({"type": "integer"}, "7", "x"), ({"type": "boolean"}, "true", "yes"),
                                  ({"type": "number"}, "1.5", "a"), ({"type": "string", "enum": ["a", "b"]}, "b", "c"),
                                  ({"type": "string", "format": "uuid"}, "0" * 8 + "-0000-0000-0000-" + "0" * 12, "0"),
                                  ({"$ref": "#/components/schemas/Id"}, "7", "x")):
            document = oas(paths={"/i/{id}": {"parameters": [{"name": "id", "in": "path", "schema": schema}],
                                              "get": {"operationId": "get"}}},
                           operations={"get": {"allow": {"enabled": True}}})
            document["components"] = {"schemas": {"Id": {"type": "integer"}}}
            config, proxy = self.route(document, path="/catalog")
            self.assertIsNone(self.answer(config, proxy, "GET", f"/catalog/i/{good}"), schema)
            self.assertEqual(self.answer(config, proxy, "GET", f"/catalog/i/{bad}"), 403, schema)
        for schema in ({"type": "string", "pattern": "^a"}, {"type": "string", "maxLength": 3}, {"$ref": "#/nowhere"},
                       {"type": "string", "format": "email"}, {"type": "string", "maxLength": 0}, {"enum": 7},
                       {"type": ["integer", "null"]}):
            document["paths"]["/i/{id}"]["parameters"][0]["schema"] = schema
            config, proxy = self.route(document, path="/catalog")
            self.assertIsNotNone(self.answer(config, proxy, "GET", "/catalog/i/a"), schema)

    def test_the_case_option_leaves_parameter_values_alone(self):
        schema = {"type": "string", "enum": ["red"]}
        config, proxy = self.catalog(
            paths={"/p/{id}": {"parameters": [{"name": "id", "in": "path", "schema": schema}],
                               "get": {"operationId": "get"}}},
            operations={"get": {"allow": {"enabled": True, "ignoreCase": True}}})
        for path, expected in (("/catalog/p/red", None), ("/catalog/P/red", None), ("/catalog/p/RED", 403)):
            self.assertEqual(self.answer(config, proxy, "GET", path), expected, path)

    def test_a_parameter_missing_from_the_path_opens_nothing(self):
        paths = {"/p": {"get": {"operationId": "get", "parameters": [
            {"name": "id", "in": "path", "schema": {"type": "string"}}]}}}
        config, proxy = self.catalog(paths=paths, operations={"get": {"allow": {"enabled": True}}})
        self.assertIsNotNone(self.answer(config, proxy, "GET", "/catalog/p"))

    def test_dots_in_declared_paths_are_text(self):
        config, proxy = self.catalog(paths={"/v1.0": {"get": {"operationId": "get"}}},
                                     operations={"get": {"allow": {"enabled": True}}})
        for path, expected in (("/catalog/v1.0", None), ("/catalog/v1X0", 403), ("/catalog/v1/0", 403)):
            self.assertEqual(self.answer(config, proxy, "GET", path), expected, path)

    def test_operation_settings(self):
        config, proxy = self.catalog(operations={
            "list": {"transformRequestHeaders": {"enabled": True, "add": [{"name": "X-A", "value": "1"}]},
                     "rateLimit": {"enabled": True, "rate": 5, "per": "10s"},
                     "enforceTimeout": {"enabled": True, "value": 3}},
            "create": {"block": {"enabled": True}}, "get": {"ignoreAuthentication": {"enabled": False}}},
            transformResponseHeaders={"enabled": True, "remove": ["X-Powered-By"]})
        ran = self.runs(config, proxy, "GET", "/catalog/items")
        self.assertEqual(ran["request_transformer"][0]["rules"][0]["key"], "x-a")
        self.assertEqual(ran["rate_limiting"][0]["limits"], [
            {"scope": "default", "window_seconds": 10, "max_requests": 5}])
        self.assertEqual(ran["mesh_route_dispatch"][0]["rules"][0]["timeout_ms"], 3000)
        self.assertEqual(ran["response_transformer"][0]["rules"][0]["key"], "x-powered-by")
        self.assertEqual(self.answer(config, proxy, "POST", "/catalog/items"), 403)

    def test_mock_responses_come_after_authentication(self):
        mock = {"enabled": True, "code": 200, "body": "[]", "headers": [{"name": "X-M", "value": "1"}]}
        config, proxy = self.catalog(operations={"list": {"mockResponse": mock}, "get": {"mockResponse": {
            "enabled": True, "fromOASExamples": {"enabled": True}}}})
        found, = self.runs(config, proxy, "GET", "/catalog/items")["response_mock"]
        self.assertEqual(found["rules"], [{"path": "~.*", "status_code": 200, "body": "[]", "headers": {
            "x-m": "1", "content-type": "text/plain; charset=utf-8"}}])
        self.assertEqual(self.answer(config, proxy, "GET", "/catalog/items/7"), 503)

    def test_a_mock_with_parameters_leaves_declared_paths_alone(self):
        paths = {"/items/{id}": {"get": {"operationId": "get"}}, "/items/list": {"get": {}, "post": {}},
                 "/items/top": {"get": {"operationId": "top"}}}
        mock = {"enabled": True, "code": 200, "body": "one"}
        config, proxy = self.catalog(paths=paths, operations={"get": {"mockResponse": mock},
                                                              "top": {"mockResponse": mock | {"body": "top"}}})
        for path, expected in (("7", "one"), ("list", None), ("top", "top")):
            found = self.runs(config, proxy, "GET", f"/catalog/items/{path}").get("response_mock", [])
            self.assertEqual([item["rules"][0]["body"] for item in found], [expected] if expected else [], path)

    def test_mock_headers_ferrum_would_not_load(self):
        for headers in ([{"name": "Content-Type", "value": "text/plain\r\nX-Injected: 1"}],
                        [{"name": "Content-Type", "value": "a" * 9000}], [{"name": ["x"], "value": "1"}],
                        [{"name": f"X-{index}", "value": "1"} for index in range(65)]):
            mock = {"enabled": True, "code": 200, "body": "x", "headers": headers}
            config, proxy = self.catalog(operations={"list": {"mockResponse": mock}})
            self.assertEqual(self.answer(config, proxy, "GET", "/catalog/items"), 503)

    def test_operations_without_an_equivalent_answer_503(self):
        for name in ("transformRequestMethod", "transformRequestBody", "transformResponseBody", "validateRequest",
                     "virtualEndpoint", "scopeCheck", "exchange"):
            config, proxy = self.catalog(operations={"list": {name: {"enabled": True}}})
            self.assertEqual(self.answer(config, proxy, "GET", "/catalog/items"), 503, name)
            self.assertIsNone(self.answer(config, proxy, "POST", "/catalog/items"))
        config, proxy = self.catalog(operations={"list": {"postPlugins": [{"enabled": True}]}})
        self.assertEqual(self.answer(config, proxy, "GET", "/catalog/items"), 503)

    def test_middleware_must_name_one_declared_operation(self):
        self.assertIn("operationId", self.refusal(oas(operations={"missing": {"block": {"enabled": True}}})))
        twice = {"/a": {"get": {"operationId": "same"}}, "/b": {"get": {"operationId": "same"}}}
        self.assertIn("operationId", self.refusal(oas(paths=twice, operations={"same": {"block": {"enabled": True}}})))

    def test_api_key_scheme(self):
        key = ({"type": "apiKey", "in": "header", "name": "X-Key"}, {"enabled": True})
        config, proxy = self.catalog(schemes={"key": key})
        self.assertEqual(plugin(self, config, proxy, "key_auth")["config"]["key_location"], "header:X-Key")
        bearer = ({"type": "http", "scheme": "bearer"}, {"enabled": True})
        self.refusal(oas(schemes={"other": bearer}))
        self.refusal(oas(schemes={"key": key}, security=[{"key": []}, {}],
                         authentication={"securityProcessingMode": "compliant"}))
        self.refusal(oas(schemes={"key": key}, authentication={"certificateAuth": {"enabled": True}}))

    def test_jwt_scheme(self):
        settings = {"enabled": True, "header": {"enabled": True, "name": "Authorization"}, "signingMethod": "rsa",
                    "jwksURIs": [{"url": "https://id.example.com/jwks"}], "subjectClaims": ["user"],
                    "basePolicyClaims": ["pol"], "allowedAudiences": ["shop"], "allowedSubjects": ["alice"], "skipKid": True,
                    "allowedIssuers": ["https://a.example.com", "https://b.example.com"]}
        declared = {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
        policies = {"gold": {"org_id": "org", "access_rights": {"catalog": {"versions": [""]}}}}
        config, proxy = self.catalog(schemes={"jwt": (declared, settings)}, policies=policies)
        providers = plugin(self, config, proxy, "jwks_auth")["config"]["providers"]
        self.assertEqual([item["issuer"] for item in providers], ["https://a.example.com", "https://b.example.com"])
        self.assertEqual((providers[0]["audiences"], providers[0]["required_claims"]),
                         (["shop"], {"pol": ["gold"], "user": ["alice"]}))
        self.assertNotIn("tyk-jwt-audience", codes(self.report))
        for change in ({"jtiValidation": {"enabled": True}}, {"subjectClaims": ["a", "b"]},
                       {"basePolicyClaims": ["a", "b"]}, {"customClaimValidation": {"x": {"type": "required"}}},
                       {"skipKid": False}, {"basePolicyClaims": ["user"]}, {"allowedSubjects": ["alice", 7]},
                       {"allowedAudiences": [7]}, {"allowedIssuers": [""]}, {"allowedIssuers": ["env://ISSUER"]},
                       {"allowedIssuers": [f"https://i{index}.example.com" for index in range(65)]}):
            with self.subTest(change=change):
                self.refusal(oas(schemes={"jwt": (declared, settings | change)}), policies=policies)
        # One claim names both the user and the policy, so its value must pass both checks.
        config, proxy = self.catalog(policies=policies, schemes={"jwt": (declared, settings | {
            "basePolicyClaims": ["user"], "allowedSubjects": ["alice", "gold"]})})
        providers = plugin(self, config, proxy, "jwks_auth")["config"]["providers"]
        self.assertEqual(providers[0]["required_claims"], {"user": ["gold"]})

    def test_two_schemes_of_one_kind_are_refused(self):
        for declared in ({"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}, {"type": "http", "scheme": "basic"},
                         {"type": "apiKey", "in": "header", "name": "X-Key"}):
            self.assertIn("several", self.refusal(oas(schemes={"a": (declared, {"enabled": True}),
                                                               "b": (declared, {"enabled": True})},
                                                      security=[{"a": [], "b": []}])))

    def test_weighted_load_balancing(self):
        targets = [{"url": "http://a.internal/v2", "weight": 3}, {"url": "http://b.internal/v2", "weight": 1},
                   {"url": "http://c.internal/v2", "weight": 0}]
        config, proxy = self.catalog(upstream={"loadBalancing": {"enabled": True, "targets": targets}})
        self.assertEqual([target["weight"] for target in upstream_of(config, proxy)["targets"]], [3, 1])
        _config, proxy = self.catalog(upstream={"loadBalancing": {"enabled": True, "targets": []}})
        self.assertEqual(proxy["backend_host"], "catalog.internal")

    def test_document_features_that_are_refused(self):
        for settings in ({"extension": {"middleware": {"mcpTools": {"x": {"enabled": True}}}}},
                         {"prePlugins": [{"enabled": True, "functionName": "x"}]},
                         *({name: {"plugins": [{"enabled": True, "functionName": "x"}]}} for name in (
                             "prePlugin", "postAuthenticationPlugin", "postPlugin", "responsePlugin")),
                         {"upstream": {"mutualTLS": {"enabled": True, "domainToCertificateMapping": [{"domain": "*"}]}}},
                         {"upstream": {"authentication": {"enabled": True}}},
                         {"upstream": {"rateLimit": {"enabled": True, "rate": 5, "per": "often"}}},
                         {"server": {"clientCertificates": {"enabled": True}, "authentication": {"enabled": True}}},
                         {"extension": {"info": {"id": "catalog", "name": "catalog", "versioning": {"enabled": True}}}}):
            with self.subTest(settings=settings):
                self.refusal(oas(**settings))
        self.refusal(oas() | {"x-tyk-streaming": {"streams": {"a": {"input": {"label": "x"}}}}})


if __name__ == "__main__":
    unittest.main()
