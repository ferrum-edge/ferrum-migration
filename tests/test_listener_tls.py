"""TLS versions, cipher suites and key exchange groups of the source's HTTPS listeners.

Synthetic configurations only. Ferrum has one TLS policy for the whole gateway; the profile must not accept what a
source listener rejected, and the report must say what changes.
"""

import json
import unittest

from helpers import codes, migrate

from ferrum_migration.envprofile import active_settings, render, render_env
from ferrum_migration.model import DEFAULT_KEY_EXCHANGE_GROUPS, KEY_EXCHANGE_GROUPS, TLS12_SUITES, TLS13_SUITES
from ferrum_migration.sources.listener_tls import exchange_groups, tls12_suites, version_range

ALL = set(TLS12_SUITES)
AES = {suite for suite in ALL if "AES" in suite}
AES256 = {suite for suite in ALL if "AES256" in suite}
ECDSA = {suite for suite in ALL if "ECDSA" in suite}


def suites_setting(suites) -> str:
    return ",".join([*TLS13_SUITES, *(suite for suite in TLS12_SUITES if suite in suites)])


def tls_settings(result, plan, run_mode="file") -> dict:
    """The active FERRUM_TLS_* settings of the rendered profile."""
    profile = render(run_mode, plan.platform, plan.settings, result.tls_only, result.basic_auth_used, "resources.yaml")
    settings = dict(active_settings(profile))
    assert dict(active_settings(render_env(profile, run_mode))) == settings
    return {key: value for key, value in settings.items() if key.startswith("FERRUM_TLS_")}


def statuses(result) -> set:
    return {proxy["labels"].get("ferrum-migration/status") for proxy in result.config["proxies"]} \
        & {"migrated", "refused"}


def nginx(*servers, http=""):
    # A path per server: the first one is the default server, whose routes serve any host, and Ferrum has one route per
    # path for those.
    blocks = " ".join(
        f"server {{ listen 443 ssl; server_name s{index}.example.test; ssl_certificate /etc/synthetic/s.crt; "
        f"ssl_certificate_key /etc/synthetic/s.key; {tls} "
        f"location /s{index}/ {{ proxy_pass http://s{index}.internal:8080; }} }}" for index, tls in enumerate(servers))
    return migrate("nginx", f"http {{ {http} {blocks} }}", fmt="nginx")


def envoy(context=None, params=None, upstream=None):
    tls = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3."
    cluster = {"name": "app", "type": "STRICT_DNS", "load_assignment": {"cluster_name": "app", "endpoints": [
        {"lb_endpoints": [{"endpoint": {"address": {"socket_address": {
            "address": "app.internal", "port_value": 8080}}}}]}]}}
    if upstream is not None:
        cluster["transport_socket"] = {"name": "envoy.transport_sockets.tls", "typed_config": {
            "@type": tls + "UpstreamTlsContext", "sni": "app.internal", "common_tls_context": {
                "tls_params": upstream, "validation_context": {"trusted_ca": {"filename": "/etc/synthetic/ca.pem"}}}}}
    common = {"tls_certificates": [{"certificate_chain": {"filename": "/etc/synthetic/s.crt"},
                                    "private_key": {"filename": "/etc/synthetic/s.key"}}]}
    if params is not None:
        common["tls_params"] = params
    hcm = {"@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3."
                    "HttpConnectionManager",
           "stat_prefix": "in", "route_config": {"virtual_hosts": [{
               "name": "app", "domains": ["app.example.test"],
               "routes": [{"match": {"prefix": "/"}, "route": {"cluster": "app"}}]}]},
           "http_filters": [{"name": "envoy.filters.http.router", "typed_config": {
               "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}]}
    chain = {"transport_socket": {"name": "envoy.transport_sockets.tls", "typed_config": {
                 "@type": tls + "DownstreamTlsContext", "common_tls_context": common, **(context or {})}},
             "filters": [{"name": "envoy.filters.network.http_connection_manager", "typed_config": hcm}]}
    doc = {"static_resources": {"clusters": [cluster], "listeners": [{
        "name": "main", "address": {"socket_address": {"address": "0.0.0.0", "port_value": 443}},
        "filter_chains": [chain]}]}}
    return migrate("envoy", json.dumps(doc), fmt="json")


def istio(*servers):
    docs = [{"apiVersion": "networking.istio.io/v1", "kind": "Gateway", "metadata": {"name": "gw", "namespace": "apps"},
             "spec": {"selector": {"istio": "ingressgateway"}, "servers": [{
                 "port": {"number": 443, "name": f"https-{index}", "protocol": "HTTPS"},
                 "hosts": [f"s{index}.example.test"],
                 "tls": {"mode": "SIMPLE", "serverCertificate": "/etc/synthetic/s.crt",
                         "privateKey": "/etc/synthetic/s.key", **tls}} for index, tls in enumerate(servers)]}},
            {"apiVersion": "networking.istio.io/v1", "kind": "VirtualService",
             "metadata": {"name": "app", "namespace": "apps"},
             "spec": {"hosts": [f"s{index}.example.test" for index in range(len(servers))], "gateways": ["gw"],
                      "http": [{"route": [{"destination": {"host": "app.apps.svc.cluster.local",
                                                           "port": {"number": 8080}}}]}]}}]
    return migrate("istio", "\n---\n".join(json.dumps(doc) for doc in docs))


def traefik(options):
    doc = {"http": {"routers": {"r": {"rule": "Host(`app.example.test`)", "service": "s", "tls": {}}},
                    "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:8080"}]}}}},
           "tls": {"options": {"default": options}}}
    return migrate("traefik", json.dumps(doc), fmt="json", traefik_controls_asserted=True)


class ReadersTest(unittest.TestCase):
    def test_versions(self):
        for minimum, maximum, expected in (
            (None, None, (True, True)), ("TLS_AUTO", "TLS_AUTO", (True, True)), ("TLSv1_0", None, (True, True)),
            ("TLSV1_2", "TLSV1_3", (True, True)), ("TLSV1_3", None, (False, True)),
            ("VersionTLS13", None, (False, True)), (None, "VersionTLS12", (True, False)),
            ("TLSv1_0", "TLSv1_1", (False, False)), ("TLSv1_3", "TLSv1_2", (False, False)),
            ("TLSv1_4", None, None), (None, "1.3", None), (True, None, None),
        ):
            with self.subTest(minimum=minimum, maximum=maximum):
                self.assertEqual(version_range(minimum, maximum), expected)

    def test_cipher_strings(self):
        for text, expected in (
            ("HIGH:!aNULL:!MD5", ALL),
            ("DEFAULT:@SECLEVEL=2", ALL),
            ("ALL:!ADH:!EXPORT56:RC4+RSA:+HIGH:+MEDIUM:+LOW:+SSLv2:+EXP", ALL),
            ("EECDH+AESGCM:EDH+AESGCM", AES),
            ("EECDH+ECDSA+AESGCM EECDH+aRSA+AESGCM EECDH+ECDSA+SHA384 !RC4", AES),
            ("AES256+EECDH:AES256+EDH:!aNULL", AES256),
            ("ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-SHA384",
             {"ECDHE-RSA-AES256-GCM-SHA384"}),
            ("ALL:!CHACHA20:!AES128", AES256),
            ("ALL:!AES128:AES128", ALL - {suite for suite in ALL if "AES128" in suite}),
            ("ALL:-AES128:AES128", ALL),
            ("ECDSA", ECDSA),
            ("AES128-SHA:DES-CBC3-SHA", set()),
            ("RSA+AESGCM:SHA256", set()),
            ("[ECDHE-ECDSA-AES256-GCM-SHA384|ECDHE-RSA-AES256-GCM-SHA384]", AES256),
            ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305:TLS_AES_128_GCM_SHA256",
             {"ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-CHACHA20-POLY1305"}),
            ("PROFILE=SYSTEM", None), ("HIGH:!NEWKEYWORD", None), ("ALL:@SECLEVEL=5", None), ("-", None),
        ):
            with self.subTest(text=text):
                self.assertEqual(tls12_suites(text), expected)

    def test_groups(self):
        for text, expected in (
            ("auto", set(KEY_EXCHANGE_GROUPS)), ("X25519:prime256v1:secp384r1", set(KEY_EXCHANGE_GROUPS)),
            ("secp384r1", {"secp384r1"}), ("P-256:P-384", {"secp256r1", "secp384r1"}),
            ("CurveP256:X25519", set(DEFAULT_KEY_EXCHANGE_GROUPS)), ("X25519MLKEM768:X25519", {"X25519"}),
            ("*X25519MLKEM768 / *X25519:?secp256r1", {"X25519", "secp256r1"}),
            ("secp521r1", set()), ("DEFAULT:-X25519", None),
        ):
            with self.subTest(text=text):
                self.assertEqual(exchange_groups(text), expected)


class ListenerPolicyTest(unittest.TestCase):
    MIN = {"FERRUM_TLS_MIN_VERSION": "1.3"}

    def check(self, converted, settings, severity=None):
        """The live route, the settings and the severity of the policy caveat (None: the source is not stricter)."""
        result, report, plan = converted
        self.assertEqual(statuses(result), {"migrated"})
        self.assertEqual(tls_settings(result, plan), settings)
        self.assertEqual([c.severity for c in report.caveats if c.code == "listener-tls-policy"],
                         [severity] if severity else [])
        return report

    def check_refused(self, converted, code):
        result, report, plan = converted
        self.assertEqual(statuses(result), {"refused"})
        self.assertEqual(tls_settings(result, plan), {})
        self.assertIn(code, codes(report, "error"))

    def test_tls_1_3_minimum_of_every_source(self):
        for label, converted in (
            ("nginx", nginx("ssl_protocols TLSv1.3;")),
            ("nginx http", nginx("", http="ssl_protocols TLSv1.3;")),
            ("nginx both", nginx("ssl_protocols TLSv1.3;", "ssl_protocols TLSv1.3;")),
            ("envoy", envoy(params={"tls_minimum_protocol_version": "TLSv1_3"})),
            ("envoy number", envoy(params={"tlsMinimumProtocolVersion": 4})),
            ("istio", istio({"minProtocolVersion": "TLSV1_3"})),
            ("traefik", traefik({"minVersion": "VersionTLS13"})),
        ):
            with self.subTest(label):
                self.check(converted, self.MIN, "warning")

    def test_settings_that_accept_all_ferrum_offers_change_nothing(self):
        for label, converted in (
            ("nginx default", nginx("")),
            ("nginx", nginx("ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers HIGH:!aNULL:!MD5; ssl_ecdh_curve auto;")),
            ("nginx server over http", nginx("ssl_protocols TLSv1.2 TLSv1.3;", http="ssl_protocols TLSv1.3;")),
            ("envoy", envoy(params={"tls_minimum_protocol_version": "TLSv1_2",
                                    "tls_maximum_protocol_version": "TLSv1_3",
                                    "cipher_suites": [], "ecdh_curves": ["X25519", "P-256"]},
                            context={"require_sni": False, "session_timeout": "600s"})),
            ("istio", istio({"minProtocolVersion": "TLSV1_2", "cipherSuites": sorted(ALL)})),
            ("traefik", traefik({"minVersion": "VersionTLS12", "curvePreferences": ["CurveP256", "X25519"]})),
        ):
            with self.subTest(label):
                self.assertNotIn("listener-tls-max-version", codes(self.check(converted, {})))

    def test_cipher_suites_and_groups(self):
        for label, converted, settings in (
            ("nginx", nginx("ssl_ciphers EECDH+AESGCM; ssl_ecdh_curve secp384r1;"),
             {"FERRUM_TLS_CIPHER_SUITES": suites_setting(AES), "FERRUM_TLS_KEY_EXCHANGE_GROUPS": "secp384r1"}),
            ("envoy", envoy(params={"cipher_suites": ["[ECDHE-ECDSA-AES256-GCM-SHA384|ECDHE-RSA-AES256-GCM-SHA384]"],
                                    "ecdh_curves": ["P-256"]}),
             {"FERRUM_TLS_CIPHER_SUITES": suites_setting(AES256), "FERRUM_TLS_KEY_EXCHANGE_GROUPS": "secp256r1"}),
            ("istio", istio({"cipherSuites": ["ECDHE-RSA-AES256-GCM-SHA384"]}),
             {"FERRUM_TLS_CIPHER_SUITES": suites_setting({"ECDHE-RSA-AES256-GCM-SHA384"})}),
            ("traefik", traefik({"cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"],
                                 "curvePreferences": ["CurveP384"]}),
             {"FERRUM_TLS_CIPHER_SUITES": suites_setting({"ECDHE-RSA-AES256-GCM-SHA384"}),
              "FERRUM_TLS_KEY_EXCHANGE_GROUPS": "secp384r1"}),
            # The suites of these lists are TLS 1.2 suites, so a TLS 1.3 minimum leaves nothing to restrict.
            ("nginx 1.3", nginx("ssl_protocols TLSv1.3; ssl_ciphers PROFILE=SYSTEM;"), self.MIN),
        ):
            with self.subTest(label):
                self.check(converted, settings, "warning")

    def test_listeners_that_differ_get_the_strictest_policy_and_an_error(self):
        for label, converted, settings in (
            ("nginx", nginx("ssl_protocols TLSv1.3;", ""), self.MIN),
            ("nginx suites", nginx("ssl_ciphers AES256+EECDH;", "ssl_ciphers EECDH+AESGCM;"),
             {"FERRUM_TLS_CIPHER_SUITES": suites_setting(AES256)}),
            ("nginx disjoint suites", nginx("ssl_ciphers ALL:!aRSA;", "ssl_ciphers ALL:!ECDSA;"), self.MIN),
            ("nginx groups", nginx("ssl_ecdh_curve secp384r1;", ""), {"FERRUM_TLS_KEY_EXCHANGE_GROUPS": "secp384r1"}),
            ("nginx disjoint groups", nginx("ssl_ecdh_curve secp384r1;", "ssl_ecdh_curve X25519;"), {}),
            ("istio", istio({"minProtocolVersion": "TLSV1_3"}, {}), self.MIN),
            # Ferrum has none of the TLS 1.2 suites this server accepted.
            ("nginx old suites", nginx("ssl_ciphers AES128-SHA;"), self.MIN),
        ):
            with self.subTest(label):
                self.check(converted, settings, "error")

    def test_server_that_rejects_every_handshake_is_not_compared(self):
        result, report, plan = nginx("ssl_protocols TLSv1.3;", "ssl_reject_handshake on;")
        self.assertEqual(tls_settings(result, plan), self.MIN)
        self.assertEqual({c.severity for c in report.caveats if c.code == "listener-tls-policy"}, {"warning"})

    def test_missing_tls_1_3_is_reported(self):
        for label, converted in (
            ("nginx", nginx("ssl_protocols TLSv1 TLSv1.1 TLSv1.2;")),
            ("envoy", envoy(params={"tls_maximum_protocol_version": "TLSv1_2"})),
            ("istio", istio({"maxProtocolVersion": "TLSV1_2"})),
            ("traefik", traefik({"maxVersion": "VersionTLS12"})),
        ):
            with self.subTest(label):
                self.assertIn("listener-tls-max-version", codes(self.check(converted, {}), "warning"))

    def test_limits_ferrum_cannot_keep_refuse_the_routes(self):
        for label, converted, code in (
            ("nginx old versions", nginx("ssl_protocols TLSv1 TLSv1.1;"), "nginx-listener-tls"),
            ("nginx unknown version", nginx("ssl_protocols TLSv1.9;"), "nginx-listener-tls"),
            ("nginx old suites only", nginx("ssl_protocols TLSv1.2; ssl_ciphers AES128-SHA;"), "nginx-listener-tls"),
            ("nginx other group", nginx("ssl_ecdh_curve secp521r1;"), "nginx-listener-tls"),
            ("istio", istio({"minProtocolVersion": "TLSV9"}), "istio-listener-tls"),
            ("traefik", traefik({"minVersion": "1.3"}), "traefik-listener-tls"),
            ("envoy version", envoy(params={"tls_minimum_protocol_version": 9}), "envoy-listener-tls"),
            ("envoy params", envoy(params="synthetic"), "envoy-listener-tls"),
            ("envoy signatures", envoy(params={"signature_algorithms": ["ecdsa_secp384r1_sha384"]}),
             "envoy-listener-tls"),
            ("envoy compliance", envoy(params={"compliance_policies": ["FIPS_202205"]}), "envoy-listener-tls"),
            ("envoy sni", envoy(context={"require_sni": True}), "envoy-listener-tls"),
            ("envoy unknown field", envoy(context={"synthetic_limit": 1}), "envoy-listener-tls"),
        ):
            with self.subTest(label):
                self.check_refused(converted, code)

    def test_lists_that_cannot_be_compared_are_an_error(self):
        for label, converted, code in (
            ("nginx", nginx("ssl_ciphers PROFILE=SYSTEM;"), "nginx-listener-tls"),
            ("envoy", envoy(params={"cipher_suites": [1]}), "envoy-listener-tls"),
        ):
            with self.subTest(label):
                self.assertIn(code, codes(self.check(converted, {}), "error"))

    def test_plaintext_listener_has_no_policy(self):
        result, report, plan = migrate("nginx", """http { ssl_protocols TLSv1.3; server { listen 80;
            server_name a.example.test; location / { proxy_pass http://a.internal:8080; } } }""", fmt="nginx")
        self.assertEqual(tls_settings(result, plan), {})
        self.assertNotIn("listener-tls-policy", codes(report))

    def test_control_plane_profile_names_the_settings_for_its_data_planes(self):
        result, _report, plan = nginx("ssl_protocols TLSv1.3;")
        self.assertEqual(tls_settings(result, plan, "cp"), {})
        self.assertEqual(tls_settings(result, plan, "dp"), self.MIN)
        profile = render("cp", "nginx", plan.settings, result.tls_only, False, "resources.yaml")
        self.assertIn("# FERRUM_TLS_MIN_VERSION=1.3", profile.splitlines())


class EnvoyUpstreamTlsTest(unittest.TestCase):
    def test_cluster_limits_refuse_the_route(self):
        for label, params, status in (
            ("default", {}, "migrated"),
            ("versions", {"tls_minimum_protocol_version": "TLSv1_2", "tls_maximum_protocol_version": "TLSv1_3"},
             "migrated"),
            ("minimum", {"tls_minimum_protocol_version": "TLSv1_3"}, "refused"),
            ("suites", {"cipher_suites": ["ECDHE-RSA-AES256-GCM-SHA384"]}, "refused"),
            ("curves", {"ecdh_curves": ["P-384"]}, "refused"),
            ("signatures", {"signature_algorithms": ["ecdsa_secp384r1_sha384"]}, "refused"),
        ):
            with self.subTest(label):
                result, _report, _plan = envoy(upstream=params)
                self.assertEqual(statuses(result), {status})


if __name__ == "__main__":
    unittest.main()
