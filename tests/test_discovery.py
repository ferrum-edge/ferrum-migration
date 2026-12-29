"""--kubernetes-service-discovery: Istio Service destinations through Ferrum's Kubernetes service discovery.

Ferrum's provider (Edge ``src/service_discovery/kubernetes.rs``) lists the EndpointSlices labelled
``kubernetes.io/service-name`` and uses the slice port named ``port_name`` (the first port when unset); slice
ports carry the Service port names, so the Service object in the input selects the port.
"""

import contextlib
import io
import unittest

from helpers import codes, fixture_path, migrate, read_fixture

from ferrum_migration.cli import main
from ferrum_migration.errors import InputError

GATEWAY = """apiVersion: networking.istio.io/v1
kind: Gateway
metadata: {name: gw, namespace: edge}
spec:
  selector: {istio: ingressgateway}
  servers:
    - port: {number: 80, name: http, protocol: HTTP}
      hosts: ["*/d.example.test"]
"""


def convert(http_routes: str, *documents: str, discovery: bool = True):
    vs = ("---\napiVersion: networking.istio.io/v1\nkind: VirtualService\nmetadata: {name: d, namespace: shop}\n"
          "spec:\n  hosts: [d.example.test]\n  gateways: [edge/gw]\n  http:\n" + http_routes)
    text = GATEWAY + vs + "".join("---\n" + doc for doc in documents)
    return migrate("istio", text, kubernetes_service_discovery=discovery)


def messages(report, code: str) -> str:
    return " ".join(item.message for item in report.caveats if item.code == code)


def service(name: str, ports: str, extra: str = "") -> str:
    return (f"apiVersion: v1\nkind: Service\nmetadata: {{name: {name}, namespace: shop}}\nspec:\n"
            f"  selector: {{app: {name}}}\n  ports: {ports}\n{extra}")


def route(path: str, host: str, port: str = "8080") -> str:
    return (f"    - name: r{path.strip('/').replace('/', '-')}\n      match: [{{uri: {{prefix: {path}}}}}]\n"
            f"      route: [{{destination: {{host: {host}, port: {{number: {port}}}}}}}]\n")


def upstream_of_path(config: dict, listen_path: str) -> dict:
    proxy = [p for p in config["proxies"] if p.get("listen_path") == listen_path and p.get("upstream_id")]
    assert len(proxy) == 1, listen_path
    return next(u for u in config["upstreams"] if u["id"] == proxy[0]["upstream_id"])


class KubernetesDiscoveryTest(unittest.TestCase):
    def setUp(self):
        self.result, self.report, _plan = migrate("istio", read_fixture("discovery", "istio.yaml"),
                                                  kubernetes_service_discovery=True)

    def test_named_port_of_a_multi_port_service(self):
        orders = upstream_of_path(self.result.config, "/orders")
        self.assertEqual(orders["targets"], [])
        self.assertEqual(orders["service_discovery"], {"provider": "kubernetes", "kubernetes": {
            "namespace": "shop", "service_name": "orders", "port_name": "http"}})

    def test_single_unnamed_port_uses_the_first_slice_port(self):
        payments = upstream_of_path(self.result.config, "/payments")
        # An unnamed port is selected by its (empty) name, never as the first slice port (Edge matches a slice
        # port without a name against "").
        self.assertEqual(payments["service_discovery"]["kubernetes"],
                         {"namespace": "shop", "service_name": "payments", "port_name": ""})

    def test_https_keeps_verifying_the_service_name(self):
        secure = upstream_of_path(self.result.config, "/secure")
        self.assertEqual(secure["service_discovery"]["kubernetes"]["port_name"], "https")
        self.assertEqual(secure["backend_tls_sni"], "secure.shop.svc.cluster.local")
        self.assertTrue(secure["backend_tls_verify_server_cert"])

    def test_missing_service_keeps_the_dns_name(self):
        missing = upstream_of_path(self.result.config, "/missing")
        self.assertNotIn("service_discovery", missing)
        self.assertEqual(missing["targets"][0]["host"], "missing.shop.svc.cluster.local")
        self.assertIn("istio-k8s-sd-port", codes(self.report))

    def test_weighted_split_keeps_dns_names(self):
        split = upstream_of_path(self.result.config, "/split")
        self.assertNotIn("service_discovery", split)
        self.assertEqual(sorted(t["host"] for t in split["targets"]),
                         ["orders.shop.svc.cluster.local", "payments.shop.svc.cluster.local"])
        self.assertIn("istio-k8s-sd-weighted", codes(self.report))

    def test_deployment_requirement_is_reported(self):  # F1
        text = " ".join(c.message for c in self.report.caveats if c.code == "kubernetes-service-discovery")
        for needle in ("EndpointSlices", "shop", "KUBERNETES_SERVICE_HOST", "FERRUM_TLS_CA_BUNDLE_PATH",
                       "against the mounted service-account CA (/var/run/secrets/kubernetes.io/serviceaccount/ca.crt)",
                       "FERRUM_BACKEND_ALLOW_IPS"):
            self.assertIn(needle, text)
        self.assertNotIn("system trust store", text)

    def test_tcp_port_that_is_listed_for_udp_too_is_discovered(self):
        tcp, udp = "{name: web, port: 8080, targetPort: 8000}", "{name: quic, port: 8080, protocol: UDP}"
        for ports in (f"[{tcp}, {udp}]", f"[{udp}, {tcp}]"):
            for extra in ("", "  clusterIP: None\n"):
                with self.subTest(ports=ports, extra=extra):
                    result, report, _plan = convert(route("/a", "a"), service("a", ports, extra))
                    self.assertNotIn("istio-k8s-sd-port", codes(report))
                    discovery = upstream_of_path(result.config, "/a")["service_discovery"]
                    self.assertEqual(discovery["kubernetes"]["port_name"], "web")


class ExactOrReportedTest(unittest.TestCase):
    def test_node_local_and_unready_policies_keep_dns(self):  # F2
        for extra in ("  internalTrafficPolicy: Local\n", "  publishNotReadyAddresses: true\n"):
            with self.subTest(extra=extra.strip()):
                result, report, _plan = convert(route("/a", "a"), service("a", "[{name: http, port: 8080}]", extra))
                self.assertNotIn("service_discovery", upstream_of_path(result.config, "/a"))
                self.assertIn("istio-k8s-sd-port", codes(report))

    def test_non_tcp_port_refuses_the_route(self):  # F3
        result, _report, _plan = convert(route("/a", "a"),
                                         service("a", "[{name: dns, port: 8080, protocol: UDP}]"))
        proxy = [p for p in result.config["proxies"] if p.get("listen_path") == "/a"][0]
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")

    def test_non_tcp_port_refuses_whatever_the_dns_fallback_reason(self):  # #42
        def status(result):
            return [p for p in result.config["proxies"] if p.get("listen_path") == "/a"][0]["labels"][
                "ferrum-migration/status"]

        split = ("    - name: a\n      match: [{uri: {prefix: /a}}]\n      route:\n"
                 "        - {destination: {host: a, port: {number: 8080}}, weight: 50}\n"
                 "        - {destination: {host: b, port: {number: 8080}}, weight: 50}\n")
        tcp_b = service("b", "[{name: http, port: 8080}]")
        cases = [  # (reason the destination keeps its DNS name, VirtualService routes, Service extra, other docs)
            ("node-local endpoints", route("/a", "a"), "  internalTrafficPolicy: Local\n", ()),
            ("unready endpoints", route("/a", "a"), "  publishNotReadyAddresses: true\n", ()),
            ("ExternalName alias", route("/a", "a"), "  type: ExternalName\n  externalName: a.example.test\n", ()),
            ("weighted split", split, "", (tcp_b,)),
        ]
        for reason, routes, extra, others in cases:
            for protocol, expected in (("UDP", "refused"), ("SCTP", "refused"), ("TCP", "migrated")):
                with self.subTest(reason=reason, protocol=protocol):
                    ports = f"[{{name: p, port: 8080, protocol: {protocol}}}]"
                    result, _report, _plan = convert(routes, service("a", ports, extra), *others)
                    self.assertEqual(status(result), expected)
        # A zero-weight UDP destination receives no traffic and does not refuse the split.
        idle = split.replace("{destination: {host: b, port: {number: 8080}}, weight: 50}",
                             "{destination: {host: b, port: {number: 8080}}, weight: 50}\n"
                             "        - {destination: {host: c, port: {number: 8080}}, weight: 0}")
        result, _report, _plan = convert(idle, service("a", "[{name: p, port: 8080}]"), tcp_b,
                                         service("c", "[{name: p, port: 8080, protocol: UDP}]"))
        self.assertEqual(status(result), "migrated")
        # A 100/0 split: the idle UDP destination neither refuses the route nor stops the live one's discovery.
        lopsided = ("    - name: a\n      match: [{uri: {prefix: /a}}]\n      route:\n"
                    "        - {destination: {host: a, port: {number: 8080}}, weight: 100}\n"
                    "        - {destination: {host: c, port: {number: 8080}}, weight: 0}\n")
        result, _report, _plan = convert(lopsided, service("a", "[{name: p, port: 8080}]"),
                                         service("c", "[{name: p, port: 8080, protocol: UDP}]"))
        self.assertEqual(status(result), "migrated")
        self.assertIn("service_discovery", upstream_of_path(result.config, "/a"))
        # A sole destination takes all the traffic even with an explicit zero weight.
        sole = route("/a", "a").replace("port: {number: 8080}}}]", "port: {number: 8080}}, weight: 0}]")
        self.assertIn("weight: 0", sole)
        result, _report, _plan = convert(sole, service("a", "[{name: p, port: 8080, protocol: UDP}]",
                                                       "  internalTrafficPolicy: Local\n"))
        self.assertEqual(status(result), "refused")
        # The same port number listed for TCP and UDP is served over TCP.
        both = "[{name: tcp, port: 8080, protocol: TCP}, {name: udp, port: 8080, protocol: UDP}]"
        result, _report, _plan = convert(route("/a", "a"), service("a", both, "  internalTrafficPolicy: Local\n"))
        self.assertEqual(status(result), "migrated")

    def test_invalid_explicit_port_is_refused_not_inferred(self):  # F6
        result, _report, _plan = convert(route("/a", "a", "65536"), service("a", "[{name: http, port: 8080}]"))
        proxy = [p for p in result.config["proxies"] if p.get("listen_path") == "/a"][0]
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")

    def test_invalid_kubernetes_names_keep_dns(self):  # F7
        result, report, _plan = convert(route("/a", "a"), service("a", "[{name: " + "x" * 64 + ", port: 8080}]"))
        self.assertNotIn("service_discovery", upstream_of_path(result.config, "/a"))
        self.assertIn("istio-k8s-sd-port", codes(report))

    def test_duplicate_service_is_rejected(self):  # F8
        doc = service("a", "[{name: http, port: 8080}]")
        with self.assertRaises(InputError):
            convert(route("/a", "a"), doc, doc)

    def test_report_names_only_emitted_discovery(self):  # F9
        dr = ("apiVersion: networking.istio.io/v1\nkind: DestinationRule\nmetadata: {name: a, namespace: shop}\n"
              "spec:\n  host: a.shop.svc.cluster.local\n  trafficPolicy: {tls: {mode: ISTIO_MUTUAL}}\n")
        result, report, _plan = convert(route("/a", "a"), service("a", "[{name: http, port: 8080}]"), dr)
        self.assertFalse([u for u in result.config["upstreams"] if "service_discovery" in u])
        self.assertNotIn("kubernetes-service-discovery", codes(report))

    def test_weighted_use_of_a_destination_shares_its_outlier_detector(self):  # F5
        outlier = ("apiVersion: networking.istio.io/v1\nkind: DestinationRule\nmetadata: {name: a, namespace: shop}\n"
                   "spec:\n  host: a.shop.svc.cluster.local\n"
                   "  trafficPolicy: {outlierDetection: {consecutive5xxErrors: 3, baseEjectionTime: 300s}}\n")
        split = ("    - name: split\n      match: [{uri: {prefix: /split}}]\n      route:\n"
                 "        - {destination: {host: a, port: {number: 8080}}, weight: 50}\n"
                 "        - {destination: {host: b, port: {number: 8080}}, weight: 50}\n")
        docs = (service("a", "[{name: http, port: 8080}]"), service("b", "[{name: http, port: 8080}]"), outlier)
        alone, report, _plan = convert(route("/a", "a"), *docs)
        self.assertIn("passive", upstream_of_path(alone.config, "/a")["health_checks"])  # discovered pods: exact
        shared, report, _plan = convert(route("/a", "a") + split, *docs)
        self.assertNotIn("health_checks", upstream_of_path(shared.config, "/a"))
        self.assertIn("outlier-detection-scope", codes(report))


def destination_rule(policy: str) -> str:
    return ("apiVersion: networking.istio.io/v1\nkind: DestinationRule\nmetadata: {name: d, namespace: shop}\n"
            f"spec: {{host: orders.shop.svc.cluster.local, trafficPolicy: {policy}}}\n")


class ServiceTargetTest(unittest.TestCase):
    HOST = "orders.shop.svc.cluster.local"
    SERVICE = service("orders", "[{name: http, port: 8080, targetPort: 8000}, {name: metrics, port: 9090}]")

    def targets(self, *documents: str, routes: str | None = None, discovery: bool = False):
        """The targets of the route (``None`` when it is refused), its upstream and the report."""
        result, report, _plan = convert(routes or route("/a", self.HOST), *documents, discovery=discovery)
        if "route-refused" in codes(report):
            return None, None, report
        upstream = upstream_of_path(result.config, "/a")
        return [(target["host"], target["port"]) for target in upstream["targets"]], upstream, report

    def assert_refused(self, reason: str, *documents: str, modes=(False, True), **options):
        for discovery in modes:
            with self.subTest(reason=reason, discovery=discovery):
                targets, _upstream, report = self.targets(*documents, discovery=discovery, **options)
                self.assertIsNone(targets)
                self.assertIn(reason, messages(report, "route-refused"))


class DestinationServiceTest(ServiceTargetTest):
    """What a Kubernetes Service in the input decides about its destination, with and without discovery."""

    HIDDEN_ENTRY = ("apiVersion: networking.istio.io/v1\nkind: ServiceEntry\nmetadata: {name: se, namespace: shop}\n"
                    f"spec: {{hosts: [{ServiceTargetTest.HOST}], exportTo: ['~']}}\n")

    def test_service_out_of_reach_refuses_the_route(self):
        for value, reason in (("~", "exported to no namespace"), (".", "restricted networking.istio.io/exportTo"),
                              ("shop,other", "restricted networking.istio.io/exportTo")):
            document = self.SERVICE.replace(
                "namespace: shop", f"namespace: shop, annotations: {{networking.istio.io/exportTo: '{value}'}}")
            for others in ((), (self.HIDDEN_ENTRY,)):
                self.assert_refused(reason, document, *others)
        for value in ("'*'", "''", "null"):
            document = self.SERVICE.replace(
                "namespace: shop", f"namespace: shop, annotations: {{networking.istio.io/exportTo: {value}}}")
            self.assertEqual(self.targets(document)[0], [(self.HOST, 8080)])

    def test_different_objects_of_one_service_refuse_the_route(self):
        headless = self.SERVICE + "  clusterIP: None\n"
        for documents in ((self.SERVICE, headless), (headless, self.SERVICE), (self.SERVICE, headless, self.SERVICE)):
            for others in ((), (self.HIDDEN_ENTRY,)):
                self.assert_refused("different Kubernetes Service objects", *documents, *others, modes=(False,))
        self.assert_refused("headless Kubernetes Service", headless, headless, modes=(False,))
        self.assertEqual(self.targets(self.SERVICE, self.SERVICE)[0], [(self.HOST, 8080)])
        # The order of mapping keys does not make two copies different.
        reordered = ("spec:\n  ports: [{targetPort: 8000, port: 8080, name: http}, {port: 9090, name: metrics}]\n"
                     "  selector: {app: orders}\nmetadata: {namespace: shop, name: orders}\nkind: Service\n"
                     "apiVersion: v1\n")
        for documents in ((self.SERVICE, reordered), (reordered, self.SERVICE)):
            self.assertEqual(self.targets(*documents)[0], [(self.HOST, 8080)])
        # 0 and false are equal in Python, but only 0 means the Service port.
        same_port, unreadable = (headless.replace("targetPort: 8000", f"targetPort: {value}")
                                 for value in ("0", "false"))
        for documents in ((same_port, unreadable), (unreadable, same_port)):
            self.assert_refused("different Kubernetes Service objects", *documents, modes=(False,))

    def test_port_that_is_not_tcp_refuses_the_route(self):
        for protocol in ("UDP", "SCTP"):
            self.assert_refused(f"uses {protocol}, not TCP",
                                service("orders", f"[{{name: a, port: 8080, protocol: {protocol}}}]"))
        both = service("orders", "[{name: a, port: 8080, protocol: UDP}, {name: b, port: 8080}]")
        self.assertEqual(self.targets(both)[0], [(self.HOST, 8080)])

    def test_host_with_a_trailing_dot_or_a_space_refuses_the_route(self):
        for host in (self.HOST + ".", "orders.", "a.example.test.", f"'{self.HOST}. '", f"' {self.HOST}'", "' orders'"):
            for documents in ((), (self.SERVICE,)):
                self.assert_refused("ends with a dot", *documents, routes=route("/a", host))

    def test_port_without_a_valid_number_refuses_the_route(self):
        single = service("orders", "[{name: https, port: 8080}]")
        for port in ("9443", "{name: https}", "{}", "{number: null}", "[8080]"):
            routes = route("/a", self.HOST).replace("port: {number: 8080}", f"port: {port}")
            self.assertIn(f"port: {port}", routes)
            self.assert_refused("not a valid port number", single, routes=routes)
        absent = route("/a", self.HOST).replace("port: {number: 8080}", "port: null")
        self.assertIsNotNone(self.targets(single, routes=absent, discovery=True)[0])

    def test_unreadable_service_entry_hosts_are_an_error(self):
        for hosts, reported in ((f"[{self.HOST}, null]", True), ("{a: b}", True), ("[]", True), ("null", True),
                                (self.HOST, True), ("''", True),
                                (f"[{self.HOST}]", False)):
            with self.subTest(hosts=hosts):
                entry = self.HIDDEN_ENTRY.replace(f"[{self.HOST}], exportTo: ['~']", f"{hosts}, resolution: NONE")
                self.assertIn(hosts, entry)
                report = self.targets(self.SERVICE, entry)[2]
                self.assertEqual("istio-serviceentry-hosts" in codes(report, "error"), reported)


class DecoratedServiceTest(ServiceTargetTest):
    """A ServiceEntry for the host of a Kubernetes Service. Istio keeps the Service (``SidecarScope``)."""

    ENDPOINTS = "resolution: STATIC, endpoints: [{address: 10.0.0.1}]"
    RESOLUTIONS = ("resolution: STATIC", "resolution: STATIC, endpoints: []", "resolution: NONE",
                   "location: MESH_INTERNAL", "resolution: DNS")
    WILDCARD = "*.shop.svc.cluster.local"

    def entry(self, spec: str, ports: str = "[{number: 8080, name: http, protocol: HTTP, targetPort: 7000}]",
              host: str = ServiceTargetTest.HOST, namespace: str = "shop") -> str:
        return ("apiVersion: networking.istio.io/v1\nkind: ServiceEntry\n"
                f"metadata: {{name: se, namespace: {namespace}}}\n"
                f"spec: {{hosts: ['{host}'], ports: {ports}, {spec}}}\n")

    def assert_like_the_service(self, entry: str, *documents: str):
        """The output and the reported codes are those of the same input without ``entry``."""
        for discovery in (False, True):
            plain, plain_report, _plan = convert(route("/a", self.HOST), *documents, discovery=discovery)
            result, report, _plan = convert(route("/a", self.HOST), entry, *documents, discovery=discovery)
            self.assertNotIn("route-refused", codes(report))
            self.assertEqual(result.config, plain.config)
            self.assertEqual(codes(report), codes(plain_report))

    def test_the_service_supplies_the_target(self):
        for spec in self.RESOLUTIONS:
            for namespace in ("shop", "other"):
                with self.subTest(spec=spec, namespace=namespace):
                    entry = self.entry(spec, namespace=namespace)
                    self.assertEqual(self.targets(entry, self.SERVICE)[0], [(self.HOST, 8080)])
                    self.assert_like_the_service(entry, self.SERVICE)

    def test_exact_service_wins_over_a_wildcard_entry(self):
        secure = destination_rule("{tls: {mode: SIMPLE}}")
        for spec in (*self.RESOLUTIONS, self.ENDPOINTS, "resolution: STATIC, workloadSelector: {labels: {app: a}}",
                     "resolution: DNS, exportTo: [other]", "resolution: DNS, subjectAltNames: [a.example.test]"):
            with self.subTest(spec=spec):
                self.assert_like_the_service(self.entry(spec, host=self.WILDCARD), self.SERVICE, secure)
        _targets, upstream, _report = self.targets(
            self.entry("subjectAltNames: [a.example.test]", host=self.WILDCARD), self.SERVICE, secure)
        self.assertNotIn("backend_tls_san_allow_list", upstream)

    def test_without_the_service_the_entry_decides(self):
        hidden = self.SERVICE.replace("namespace: shop",
                                      "namespace: shop, annotations: {networking.istio.io/exportTo: '~'}")
        others = {
            "no Service": (),
            "other namespace": (self.SERVICE.replace("namespace: shop", "namespace: other"),),
            "other name": (service("payments", "[{port: 8080}]"),),
            "other API": (self.SERVICE.replace("apiVersion: v1", "apiVersion: serving.knative.dev/v1"),),
            "hidden from every gateway": (hidden,),
        }
        for name, documents in others.items():
            with self.subTest(service=name):
                self.assert_refused("has no endpoints", self.entry("resolution: STATIC"), *documents)
                self.assert_refused("passthrough", self.entry("resolution: NONE"), *documents)
                for discovery in (False, True):
                    for spec, target in (("resolution: DNS", (self.HOST, 7000)), (self.ENDPOINTS, ("10.0.0.1", 7000))):
                        self.assertEqual(self.targets(self.entry(spec), *documents, discovery=discovery)[0], [target])

    def test_service_without_a_name_is_no_evidence(self):
        for metadata in ("generateName: orders-", "name: ''", "name: 5"):
            unnamed = self.SERVICE.replace("name: orders", metadata, 1)
            for name in ("unnamed", "5"):
                host = f"{name}.shop.svc.cluster.local"
                self.assert_refused("has no endpoints", self.entry("resolution: STATIC", host=host), unnamed,
                                    routes=route("/a", host))

    def test_service_that_cannot_be_translated_refuses_the_route(self):
        def annotated(value):
            return self.SERVICE.replace("namespace: shop",
                                        f"namespace: shop, annotations: {{networking.istio.io/exportTo: '{value}'}}")
        cases = [("does not declare the destination port", service("orders", ports)) for ports in
                 ("[{port: 9090}]", "[]", "[{port: 0}]")]
        cases += [("restricted networking.istio.io/exportTo", annotated(value)) for value in
                  (".", "other", "*,other", "~,other")]
        cases += [("is an ExternalName", self.SERVICE + "  type: ExternalName\n  externalName: x.example.test\n"),
                  ("uses UDP, not TCP", service("orders", "[{port: 8080, protocol: UDP}]"))]
        for spec in (*self.RESOLUTIONS, self.ENDPOINTS):
            for host in (self.HOST, self.WILDCARD):
                if (spec, host) == (self.ENDPOINTS, self.HOST):
                    continue
                for reason, document in cases:
                    self.assert_refused(reason, self.entry(spec, host=host), document)
                # With --kubernetes-service-discovery, several objects reject the whole input.
                self.assert_refused("different Kubernetes Service objects", self.entry(spec, host=host), self.SERVICE,
                                    self.SERVICE + "  clusterIP: None\n", modes=(False,))

    def test_entry_with_addresses_of_its_own_refuses_the_route(self):
        for addresses in ("endpoints: [{address: 10.0.0.1}]", "workloadSelector: {labels: {app: a}}",
                          "workloadSelector: {}", "endpoints: {}", "endpoints: false", "endpoints: ''"):
            for resolution in ("STATIC", "DNS", "NONE"):
                self.assert_refused("has endpoints or a workloadSelector",
                                    self.entry(f"resolution: {resolution}, {addresses}"), self.SERVICE)

    def test_port_of_the_service_counts(self):
        entry = self.entry("resolution: STATIC")
        self.assertEqual(self.targets(entry, self.SERVICE, routes=route("/a", self.HOST, "9090"))[0],
                         [(self.HOST, 9090)])
        without = route("/a", self.HOST).replace(", port: {number: 8080}", "")
        self.assertNotIn("8080", without)
        self.assert_refused("Kubernetes Service of its host has several ports", self.entry("resolution: DNS"),
                            self.SERVICE, routes=without)
        for spec in ("resolution: STATIC", "resolution: DNS"):
            entry = self.entry(spec, ports="[{number: 1, name: a, protocol: HTTP}]")
            targets, _upstream, _report = self.targets(entry, service("orders", "[{port: 8080}]"), routes=without)
            self.assertEqual(targets, [(self.HOST, 8080)])

    def test_destination_rule_of_the_service_namespace_counts(self):
        rules = [(f"apiVersion: networking.istio.io/v1\nkind: DestinationRule\nmetadata: {{name: d, namespace: {name}}}"
                  f"\nspec: {{host: {self.HOST}, trafficPolicy: {{tls: {{mode: {mode}}}}}}}\n")
                 for name, mode in (("other", "DISABLE"), ("istio-system", "ISTIO_MUTUAL"))]
        for spec in self.RESOLUTIONS:
            targets, _upstream, _report = self.targets(self.entry(spec, namespace="other"), self.SERVICE, *rules)
            self.assertIsNone(targets)

    def test_names_to_verify_are_kept(self):
        def rule(extra=""):
            return destination_rule(f"{{tls: {{mode: SIMPLE{extra}}}}}")
        for discovery in (False, True):
            for sans, extra, expected in (("[a.example.test]", "", ["a.example.test"]),
                                          ("[a.example.test]", ", subjectAltNames: [b.example.test]",
                                           ["b.example.test"]),
                                          ("[]", "", None)):
                with self.subTest(discovery=discovery, sans=sans, extra=extra):
                    _targets, upstream, _report = self.targets(
                        self.entry(f"resolution: STATIC, subjectAltNames: {sans}"), self.SERVICE, rule(extra),
                        discovery=discovery)
                    self.assertEqual(upstream.get("backend_tls_san_allow_list"), expected)
                    self.assertTrue(upstream["backend_tls_verify_server_cert"])
        self.assert_refused("subjectAltNames", self.entry("resolution: STATIC, subjectAltNames: 1"), self.SERVICE,
                            rule())

    def test_uncertain_entry_still_refuses(self):
        entry = self.entry("resolution: STATIC")
        for documents in ((self.entry("resolution: STATIC, exportTo: [.]"),),
                          (entry, entry.replace("name: se", "name: se2"))):
            self.assertIsNone(self.targets(*documents, self.SERVICE)[0])


class HeadlessServiceTest(ServiceTargetTest):
    """The DNS name of a headless Service leads to its pods, so the port must be the one they listen on."""

    REASON = "headless Kubernetes Service"
    ENTRY = ("apiVersion: networking.istio.io/v1\nkind: ServiceEntry\nmetadata: {name: se, namespace: shop}\nspec:\n"
             f"  hosts: [{ServiceTargetTest.HOST}]\n  ports: [{{number: 8080, name: http, protocol: HTTP}}]\n"
             "  resolution: DNS\n")
    SPLIT = (f"    - name: a\n      match: [{{uri: {{prefix: /a}}}}]\n      route:\n"
             f"        - {{destination: {{host: {ServiceTargetTest.HOST}, port: {{number: 8080}}}}, weight: 50}}\n"
             "        - {destination: {host: b, port: {number: 8080}}, weight: 50}\n")

    def headless(self, port: str, extra: str = "", cluster_ip: str = "clusterIP: None") -> str:
        return service("orders", f"[{{name: http, port: 8080{port}}}]", f"  {cluster_ip}\n{extra}")

    def test_dns_name_needs_the_port_of_the_pods(self):
        for others in ((), (self.ENTRY,)):
            for cluster_ip in ("clusterIP: None", "clusterIPs: [None]", "clusterIPs: ['None']"):
                for port in ("", ", targetPort: 8080", ", targetPort: 0"):
                    with self.subTest(others=len(others), cluster_ip=cluster_ip, port=port):
                        document = self.headless(port, cluster_ip=cluster_ip)
                        self.assertEqual(self.targets(document, *others)[0], [(self.HOST, 8080)])
                for port in (", targetPort: 8000", ", targetPort: web"):
                    self.assert_refused(self.REASON, self.headless(port, cluster_ip=cluster_ip), *others,
                                        modes=(False,))
            selectorless = self.headless("").replace("  selector: {app: orders}\n", "")
            self.assertNotIn("selector", selectorless)
            self.assert_refused(self.REASON, selectorless, *others, modes=(False,))
        self.assert_refused(self.REASON, self.headless(""), routes=route("/a", self.HOST, "9000"), modes=(False,))

    def test_malformed_evidence_is_none(self):
        twice = service("orders", "[{name: a, port: 8080, targetPort: 8000}, {name: b, port: 8080}]",
                        "  clusterIP: None\n")
        self.assert_refused(self.REASON, twice)
        for port in ("false", "[]", "''", "'8080'", "8080.0", "{}"):
            self.assert_refused(self.REASON, self.headless(f", targetPort: {port}"), modes=(False,))
        for selector in ("true", "{}", "[app]", "orders", "null"):
            document = self.headless("").replace("selector: {app: orders}", f"selector: {selector}")
            self.assertIn(f"selector: {selector}", document)
            self.assert_refused(self.REASON, document, modes=(False,))

    def test_discovery_is_recommended_only_where_it_helps(self):
        advice, other = "convert with --kubernetes-service-discovery", service("b", "[{port: 8080}]")
        port = ", targetPort: 8000"
        self.assert_refused(advice, self.headless(port), modes=(False,))
        for documents, routes in (((self.headless(port), other), self.SPLIT),
                                  ((self.headless(port, "  publishNotReadyAddresses: true\n"),), None),
                                  ((self.headless(port, "  internalTrafficPolicy: Local\n"),), None),
                                  ((self.headless(port),), route("/a", self.HOST, "9000"))):
            with self.subTest(documents=documents, routes=routes):
                report = self.targets(*documents, routes=routes)[2]
                self.assertIn(self.REASON, messages(report, "route-refused"))
                self.assertNotIn(advice, messages(report, "route-refused"))

    def test_retained_name_is_described(self):
        unready = "  publishNotReadyAddresses: true\n"
        for document, text in ((self.headless("", unready), "DNS name (its pods)"),
                               (service("orders", "[{port: 8080}]", unready), "DNS name (the Service's cluster IP)")):
            self.assertIn(text, messages(self.targets(document, discovery=True)[2], "istio-k8s-sd-port"))

    def test_discovery_reads_the_port_of_the_pods(self):
        for others in ((), (self.ENTRY,)):
            for port in ("", ", targetPort: 8000", ", targetPort: web"):
                with self.subTest(others=len(others), port=port):
                    targets, upstream, _report = self.targets(self.headless(port), *others, discovery=True)
                    self.assertEqual(targets, [])
                    self.assertEqual(upstream["service_discovery"]["kubernetes"]["port_name"], "http")

    def test_no_wrong_port_where_discovery_does_not_apply(self):
        other = service("b", "[{name: http, port: 8080}]")
        unready = "  publishNotReadyAddresses: true\n"
        for others in ((), (self.ENTRY,)):
            for routes, extra in ((self.SPLIT, ""), (None, unready)):
                with self.subTest(others=len(others), extra=extra):
                    documents = (other, *others)
                    self.assert_refused(self.REASON, self.headless(", targetPort: 8000", extra), *documents,
                                        routes=routes)
                    _targets, _upstream, report = self.targets(self.headless(", targetPort: 8000", extra), *documents,
                                                               routes=routes, discovery=True)
                    # Nothing says that the refused destination keeps its DNS name.
                    self.assertNotIn(self.HOST, messages(report, "istio-k8s-sd-port"))
                    self.assertNotIn(self.HOST, messages(report, "istio-k8s-sd-weighted"))
                    targets, _upstream, _report = self.targets(self.headless("", extra), *documents, routes=routes,
                                                               discovery=True)
                    self.assertIn((self.HOST, 8080), targets)


class PlaintextNoticeTest(ServiceTargetTest):
    def test_destination_without_tls_settings_is_reported(self):
        port_level = ("{tls: {mode: SIMPLE}, portLevelSettings: "
                      "[{port: {number: 8080}, loadBalancer: {simple: RANDOM}}]}")
        for policy, reported in ((None, True), ("{}", True), ("{loadBalancer: {simple: RANDOM}}", True),
                                 ("{tls: null}", True), (port_level, True), ("{tls: {mode: DISABLE}}", False),
                                 ("{tls: {}}", False), ("{tls: {mode: SIMPLE}}", False)):
            for documents in ((self.SERVICE,), ()):
                with self.subTest(policy=policy, documents=len(documents)):
                    rules = () if policy is None else (destination_rule(policy),)
                    _targets, _upstream, report = self.targets(*documents, *rules)
                    self.assertEqual("istio-no-destination-rule" in codes(report, "warning"), reported)
                    self.assertEqual("get plaintext" in messages(report, "istio-no-destination-rule"), reported)

    def test_destination_without_traffic_is_not_reported(self):
        for weight, reported in ((0, False), (50, True)):
            split = (f"    - name: a\n      match: [{{uri: {{prefix: /a}}}}]\n      route:\n"
                     f"        - {{destination: {{host: b, port: {{number: 8080}}}}, weight: {weight}}}\n"
                     f"        - {{destination: {{host: orders, port: {{number: 8080}}}}, weight: {100 - weight}}}\n")
            _targets, _upstream, report = self.targets(destination_rule("{tls: {mode: SIMPLE}}"), routes=split)
            self.assertEqual("istio-no-destination-rule" in codes(report), reported)


class WithoutFlagTest(unittest.TestCase):
    def test_default_keeps_service_dns_names(self):
        result, report, _plan = migrate("istio", read_fixture("discovery", "istio.yaml"))
        orders = upstream_of_path(result.config, "/orders")
        self.assertNotIn("service_discovery", orders)
        self.assertEqual(orders["targets"][0]["host"], "orders.shop.svc.cluster.local")
        self.assertIn("istio-object-ignored", codes(report))

    def test_flag_is_refused_for_other_sources(self):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = main(["check", fixture_path("kong", "kong.yaml"), "--from", "kong",
                         "--kubernetes-service-discovery"])
        self.assertEqual(code, 2)
        self.assertIn("--from istio", err.getvalue())


if __name__ == "__main__":
    unittest.main()
