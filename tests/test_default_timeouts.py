"""Timeouts a Traefik or Istio input leaves out: the source gateway's defaults are written out, not Ferrum's."""

import textwrap
import unittest

import yaml

from helpers import codes, migrate, one_proxy

DAY_MS = 86_400_000


def timeouts(proxy):
    return proxy.get("backend_connect_timeout_ms"), proxy.get("backend_read_timeout_ms")


def approximate(report):
    return next(c.message for c in report.caveats if c.code == "timeout-approximate")


class TraefikDefaultTimeoutsTest(unittest.TestCase):
    def _convert(self, forwarding=None, second=None, weights=(None, None)):
        """One router; with ``second``, a weighted service whose children use the two sets of forwardingTimeouts."""
        services = {"a": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}}
        transports = {}
        for name, value in (("a", forwarding), ("b", second)):
            if value is not None:
                services.setdefault(name, {"loadBalancer": {"servers": [{"url": "http://10.0.0.2:80"}]}})
                services[name]["loadBalancer"]["serversTransport"] = name
                transports[name] = {"forwardingTimeouts": value}
        if second is not None:
            services["split"] = {"weighted": {"services": [
                {"name": name, "weight": weight} for name, weight in zip("ab", weights)]}}
        doc = {"http": {"routers": {"r": {"rule": "Host(`a.example.com`)", "service": "split" if second else "a"}},
                        "services": services, "serversTransports": transports}}
        result, report, _ = migrate("traefik", yaml.safe_dump(doc), traefik_controls_asserted=True)
        return one_proxy(self, result.config, ..., "a.example.com"), report

    def test_omitted_timeouts_use_traefik_defaults(self):
        proxy, report = self._convert()
        self.assertEqual(timeouts(proxy), (30_000, DAY_MS))
        self.assertIn("no limit when unset or 0, written as 24h", approximate(report))
        self.assertIn("Source connect timeouts were copied", approximate(report))
        # A default is not a value of the input that was changed.
        self.assertNotIn("timeout-clamped", codes(report))

    def test_each_timeout_keeps_its_own_default(self):
        for forwarding, expected in (({"dialTimeout": "2s"}, (2000, DAY_MS)),
                                     ({"responseHeaderTimeout": "7s"}, (30_000, 7000)),
                                     ({"responseHeaderTimeout": "0s"}, (30_000, DAY_MS))):
            with self.subTest(forwarding=forwarding):
                self.assertEqual(timeouts(self._convert(forwarding)[0]), expected)

    def test_zero_dial_timeout_is_no_limit(self):
        proxy, report = self._convert({"dialTimeout": "0s"})
        self.assertEqual(timeouts(proxy), (DAY_MS, DAY_MS))
        self.assertIn("timeout-clamped", codes(report, "warning"))

    def test_weighted_children_are_compared_with_defaults(self):
        proxy, _report = self._convert({"dialTimeout": "30s"}, {"responseHeaderTimeout": "0s"})
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        self.assertEqual(timeouts(proxy), (30_000, DAY_MS))
        proxy, _report = self._convert({"dialTimeout": "31s"}, {"responseHeaderTimeout": "0s"})
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")

    def test_timeouts_of_a_child_without_requests_do_not_count(self):
        live, idle = {"dialTimeout": "2s"}, {"dialTimeout": "0s"}
        for forwarding, second, weights in ((live, idle, (1, 0)), (idle, live, (0, 1))):
            with self.subTest(weights=weights):
                proxy, _report = self._convert(forwarding, second, weights=weights)
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
                self.assertEqual(timeouts(proxy), (2000, DAY_MS))
        for idle in ({"responseHeaderTimeout": "500us"}, {"dialTimeout": "1ns"}, {"readTimeout": "5s"}):
            for weight, status in ((0, "migrated"), (1, "refused")):
                with self.subTest(idle=idle, weight=weight):
                    proxy, _report = self._convert(live, idle, weights=(1, weight))
                    self.assertEqual(proxy["labels"]["ferrum-migration/status"], status)


class IstioDefaultTimeoutsTest(unittest.TestCase):
    DOC = textwrap.dedent("""\
        apiVersion: networking.istio.io/v1
        kind: Gateway
        metadata: {name: gw, namespace: istio-system}
        spec:
          selector: {istio: ingressgateway}
          servers:
          - port: {number: 80, name: http, protocol: HTTP}
            hosts: [a.example.com]
        ---
        apiVersion: networking.istio.io/v1
        kind: DestinationRule
        metadata: {name: slow, namespace: istio-system}
        spec:
          host: slow.example.net
          trafficPolicy: {connectionPool: {tcp: {connectTimeout: 2s}}}
        ---
        apiVersion: networking.istio.io/v1
        kind: VirtualService
        metadata: {name: a, namespace: istio-system}
        spec:
          hosts: [a.example.com]
          gateways: [gw]
          http:
          - ROUTE
        """)

    def _convert(self, *destinations, timeout=None):
        weight = 100 // len(destinations)
        route = {"route": [{"destination": {"host": host, "port": {"number": 80}}, "weight": weight}
                           for host in destinations]}
        if timeout is not None:
            route["timeout"] = timeout
        text = self.DOC.replace("ROUTE", yaml.safe_dump(route, default_flow_style=True, width=1000).strip())
        result, report, _ = migrate("istio", text)
        proxy = one_proxy(self, result.config, ..., "a.example.com")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        return proxy, report

    def test_omitted_timeouts_use_istio_defaults(self):
        proxy, report = self._convert("b.example.net")
        self.assertEqual(timeouts(proxy), (10_000, DAY_MS))
        self.assertIn("no limit when unset or 0, written as 24h", approximate(report))
        self.assertIn("Source connect timeouts were copied", approximate(report))
        self.assertNotIn("timeout-clamped", codes(report))

    def test_configured_timeouts_are_kept(self):
        self.assertEqual(timeouts(self._convert("slow.example.net", timeout="5s")[0]), (2000, 5000))
        self.assertEqual(timeouts(self._convert("slow.example.net", timeout="0s")[0]), (2000, DAY_MS))

    def test_unreadable_timeout_is_reported(self):
        proxy, report = self._convert("b.example.net", timeout="soon")
        self.assertEqual(timeouts(proxy), (10_000, DAY_MS))
        self.assertIn("istio-dropped", codes(report, "warning"))

    def test_split_over_different_connect_timeouts_uses_the_shortest(self):
        proxy, report = self._convert("b.example.net", "slow.example.net")
        self.assertEqual(timeouts(proxy), (2000, DAY_MS))
        self.assertIn("istio-resilience-weighted", codes(report, "warning"))
        proxy, report = self._convert("b.example.net", "c.example.net")
        self.assertEqual(timeouts(proxy), (10_000, DAY_MS))
        self.assertNotIn("istio-resilience-weighted", codes(report))


if __name__ == "__main__":
    unittest.main()
