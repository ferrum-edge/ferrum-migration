"""Weighted splits: every source keeps the ratio, or reports a target whose share changes by more than 1%.

Ferrum Edge admits target weights 1..65535 (``src/config/types.rs``) and serves a weighted round robin in a cycle of at
most 8192 requests with at least one for every target (``src/load_balancer.rs``, ``bound_wrr_weights``).
"""

import json
import random
import tracemalloc
import unittest
from fractions import Fraction

from helpers import codes, migrate, one_proxy, upstream_of

from ferrum_migration import util
from ferrum_migration.ferrum import _fit_upstream_weights
from ferrum_migration.model import Target, UpstreamSpec
from ferrum_migration.report import Report
from ferrum_migration.sources.common import merge_weighted_targets


def traefik_split(stable: int, canary: int):
    return migrate("traefik", json.dumps({"http": {
        "routers": {"r": {"rule": "PathPrefix(`/`)", "service": "split"}},
        "services": {
            "split": {"weighted": {"services": [{"name": "stable", "weight": stable},
                                                {"name": "canary", "weight": canary}]}},
            "stable": {"loadBalancer": {"servers": [{"url": "http://stable.internal:80"}]}},
            "canary": {"loadBalancer": {"servers": [{"url": "http://canary.internal:80"}]}}}}}),
        fmt="json", traefik_controls_asserted=True)


def envoy_split(stable: int, canary: int, canary_fields: dict | None = None):
    def cluster(name):
        return {"name": name, "type": "STRICT_DNS", "load_assignment": {"endpoints": [{"lb_endpoints": [
            {"endpoint": {"address": {"socket_address": {"address": f"{name}.internal", "port_value": 80}}}}]}]}}

    route = {"match": {"prefix": "/"}, "route": {"weighted_clusters": {"clusters": [
        {"name": "stable", "weight": stable}, {"name": "canary", "weight": canary}]}}}
    return migrate("envoy", json.dumps({"static_resources": {
        "listeners": [{
            "address": {"socket_address": {"address": "0.0.0.0", "port_value": 8080}},
            "filter_chains": [{"filters": [{
                "name": "envoy.filters.network.http_connection_manager",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3."
                             "HttpConnectionManager",
                    "stat_prefix": "edge",
                    "route_config": {"virtual_hosts": [{"name": "app", "domains": ["*"], "routes": [route]}]},
                    "http_filters": [{"name": "envoy.filters.http.router", "typed_config": {
                        "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}]}}]}]}],
        "clusters": [cluster("stable"), {**cluster("canary"), **(canary_fields or {})}]}}), fmt="json")


def istio_split(stable: int, canary: int, resources: str = "", canary_host: str = "canary"):
    return migrate("istio", f"""
apiVersion: networking.istio.io/v1
kind: Gateway
metadata: {{name: edge}}
spec:
  servers:
  - port: {{number: 8080, name: http, protocol: HTTP}}
    hosts: [shop.example.org]
---
apiVersion: networking.istio.io/v1
kind: VirtualService
metadata: {{name: shop}}
spec:
  gateways: [edge]
  hosts: [shop.example.org]
  http:
  - route:
    - {{destination: {{host: stable, port: {{number: 8080}}}}, weight: {stable}}}
    - {{destination: {{host: {canary_host}, port: {{number: 8080}}}}, weight: {canary}}}
{resources}""")


SPLITS = {"traefik": traefik_split, "envoy": envoy_split, "istio": istio_split}


class MergedSplitTest(unittest.TestCase):
    def _weights(self, platform, stable, canary):
        result, report, _ = SPLITS[platform](stable, canary)
        proxy = one_proxy(self, result.config, "/")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "migrated")
        upstream = upstream_of(result.config, proxy)
        self.assertEqual(upstream["algorithm"], "weighted_round_robin")
        by_name = {t["host"].split(".")[0]: t["weight"] for t in upstream["targets"]}
        return (by_name["stable"], by_name["canary"]), codes(report, "warning")

    def test_small_canary_keeps_its_share(self):
        for platform in SPLITS:
            for stable in (5000, 8000):
                with self.subTest(platform=platform, stable=stable):
                    weights, warnings = self._weights(platform, stable, 1)
                    self.assertEqual(weights, (stable, 1))
                    self.assertFalse(warnings & {f"{platform}-weights", "upstream-weights-cycle"})

    def test_exact_weights_beyond_the_cycle_are_kept_and_reported(self):
        # Ferrum serves 60000:1 as 8191:1.
        for platform in SPLITS:
            with self.subTest(platform=platform):
                weights, warnings = self._weights(platform, 60000, 1)
                self.assertEqual(weights, (60000, 1))
                self.assertIn("upstream-weights-cycle", warnings)

    def test_unrepresentable_ratio_is_reported(self):
        for platform in SPLITS:
            with self.subTest(platform=platform):
                (stable, canary), warnings = self._weights(platform, 1_000_003, 1)
                self.assertLessEqual(stable, util.MAX_TARGET_WEIGHT)
                self.assertEqual(canary, 1)
                self.assertIn(f"{platform}-weights", warnings)

    def test_close_ratio_above_the_weight_limit_is_not_reported(self):
        for platform in SPLITS:
            with self.subTest(platform=platform):
                (stable, canary), warnings = self._weights(platform, 900_001, 100_000)
                self.assertAlmostEqual(canary / (stable + canary), 100_000 / 1_000_001, places=5)
                self.assertFalse(warnings & {f"{platform}-weights", "upstream-weights-cycle"})

    def test_cycle_within_the_tolerance_of_the_source_is_not_reported(self):
        for platform in SPLITS:
            with self.subTest(platform=platform):
                _, warnings = self._weights(platform, 655350, 7614)
                self.assertFalse(warnings & {f"{platform}-weights", "upstream-weights-cycle"})
        for weights, warned in (([655350, 7614], False), ([655350, 11], True)):
            upstream = UpstreamSpec(key="u", name="u", ref="u", targets=[
                Target("a", 80, weights[0]), Target("b", 80, weights[1])])
            _fit_upstream_weights(upstream, Report("nginx", "x"))
            _fit_upstream_weights(upstream, Report("nginx", "x"))  # once per route; the source's shares still count
            self.assertEqual(upstream.cycle_distorts, warned)

    def test_random_destinations_split_evenly(self):
        # Envoy's RANDOM ignores endpoint weights: 500:1 over one stable and two canary endpoints is 1000:1:1.
        def endpoint(name, weight):
            return {"load_balancing_weight": weight, "endpoint": {"address": {"socket_address": {
                "address": f"{name}.internal", "port_value": 80}}}}

        for policy, expected in (("RANDOM", [1000, 1, 1]), (3, [1000, 1, 1]), ("ROUND_ROBIN", [1500, 2, 1]),
                                 (0, [1500, 2, 1])):
            with self.subTest(policy=policy):
                result, _, _ = envoy_split(500, 1, {"lb_policy": policy, "load_assignment": {"endpoints": [
                    {"lb_endpoints": [endpoint("canary", 2), endpoint("canary2", 1)]}]}})
                upstream = upstream_of(result.config, one_proxy(self, result.config, "/"))
                self.assertEqual([t["weight"] for t in upstream["targets"]], expected)
        for simple, expected in (("RANDOM", [1000, 1, 1]), ("ROUND_ROBIN", [1500, 2, 1])):
            with self.subTest(simple=simple):
                result, _, _ = istio_split(500, 1, f"""
---
apiVersion: networking.istio.io/v1
kind: ServiceEntry
metadata: {{name: canary}}
spec:
  hosts: [canary.example.org]
  resolution: STATIC
  ports: [{{number: 8080, name: http, protocol: HTTP}}]
  endpoints: [{{address: 192.0.2.1, weight: 2}}, {{address: 192.0.2.2, weight: 1}}]
---
apiVersion: networking.istio.io/v1
kind: DestinationRule
metadata: {{name: canary}}
spec:
  host: canary.example.org
  trafficPolicy: {{loadBalancer: {{simple: {simple}}}}}
""", canary_host="canary.example.org")
                upstream = upstream_of(result.config, one_proxy(self, result.config, "/"))
                self.assertEqual([t["weight"] for t in upstream["targets"]], expected)

    def test_too_many_merged_targets_are_refused(self):
        services = {f"s{i}": {"loadBalancer": {"servers": [{"url": f"http://s{i}.internal:80"}]}} for i in range(1001)}
        services["split"] = {"weighted": {"services": [{"name": name, "weight": 1} for name in services]}}
        result, _, _ = migrate("traefik", json.dumps({"http": {
            "routers": {"r": {"rule": "PathPrefix(`/`)", "service": "split"}}, "services": services}}),
            fmt="json", traefik_controls_asserted=True)
        self.assertEqual(one_proxy(self, result.config, "/")["labels"]["ferrum-migration/status"], "refused")

    def test_other_sources_report_the_cycle(self):
        result, report, _ = migrate("kong", json.dumps({
            "_format_version": "3.0",
            "services": [{"name": "s", "host": "pool", "routes": [{"name": "r", "paths": ["/"]}]}],
            "upstreams": [{"name": "pool", "targets": [{"target": "a.internal:80", "weight": 60000},
                                                       {"target": "b.internal:80", "weight": 1}]}]}), fmt="json")
        self.assertEqual([t["weight"] for t in result.config["upstreams"][0]["targets"]], [60000, 1])
        self.assertIn("upstream-weights-cycle", codes(report, "warning"))


class WeightArithmeticTest(unittest.TestCase):
    def test_merged_shares_are_exact(self):
        merged = merge_weighted_targets([(1, [Target("a", 80, 1), Target("b", 80, 2)]),
                                         (1, [Target("c", 80, 1), Target("a", 80, 1)]), (0, [Target("d", 80, 1)])])
        assert merged is not None
        targets, approximate, _ = merged
        # a: 1/6 + 1/4, b: 1/3, c: 1/4
        self.assertEqual([(t.host, t.weight) for t in targets], [("a", 5), ("b", 4), ("c", 3)])
        self.assertFalse(approximate)
        self.assertIsNone(merge_weighted_targets([(0, [Target("a", 80, 1)]), (1, [])]))

    def test_cycle_is_apportioned_like_ferrum(self):
        self.assertEqual(util.weight_cycle([8000, 1]), [8000, 1])
        self.assertEqual(util.weight_cycle([65535, 1]), [8191, 1])
        self.assertEqual(util.weight_cycle([60000, 7]), [8190, 2])  # the largest remainder gets the spare request
        self.assertEqual(util.weight_cycle([20000, 10000]), [2, 1])
        many = [65535] + [1] * 128
        self.assertEqual(util.weight_cycle(many), many)

    def test_best_weights_are_within_limits_and_flagged_by_relative_error(self):
        rng = random.Random(95)
        for _ in range(60):
            shares = [rng.randint(1, 10 ** rng.randint(1, 9)) for _ in range(rng.randint(1, 6))]
            weights, approximate, _ = util.scale_shares(shares)
            with self.subTest(shares=shares):
                self.assertTrue(all(1 <= weight <= util.MAX_TARGET_WEIGHT for weight in weights))
                error = max(abs(Fraction(weight, sum(weights)) / Fraction(share, sum(shares)) - 1)
                            for weight, share in zip(weights, shares))
                self.assertEqual(approximate, error > Fraction(1, 100))

    def test_weights_the_cycle_would_distort_are_replaced(self):
        # As written, Ferrum's cycle gives the third target 22% to 63% more than its share.
        self.assertEqual(util.scale_shares([5000, 5000, 3]), ([3333, 3333, 2], False, False))

    def test_many_targets_reach_shorter_cycles(self):
        # 5010:1 over 20 equal stable servers is 250.5 each to 1; 250 and 251 are equally close (0.2%).
        weights, approximate, distorted = util.scale_shares([501] * 20 + [2])
        self.assertIn(weights, ([250] * 20 + [1], [251] * 20 + [1]))
        self.assertFalse(approximate or distorted)
        # The same with 20 different stable shares, too many to try every length.
        shares = [50_100 + i for i in range(20)] + [200]
        weights, approximate, distorted = util.scale_shares(shares)
        self.assertFalse(approximate or distorted)
        self.assertFalse(util.shares_differ(shares, util.weight_cycle(weights)))

    def test_the_search_is_bounded(self):
        for targets in range(1, util.WEIGHT_CYCLE_TARGETS + 1):
            for smallest, total in ((1, targets), (1, 10 ** 30), (3, 3 * targets + 1), (2, 10_022)):
                lengths = util._cycle_lengths(smallest, max(total, targets * smallest), targets, targets)
                self.assertLessEqual(len(lengths) * targets, 32_768 + 5 * util.MAX_WEIGHT_CYCLE)
                self.assertLessEqual(max(lengths), util.MAX_WEIGHT_CYCLE)

    def test_common_factors_are_divided_out_before_shortening(self):
        # A common factor above 128 bits, as Envoy's locality folding can produce.
        factor = (2 ** 26 + 1) * (2 ** 26 + 3) * (2 ** 26 + 5) * (2 ** 26 + 9) * (2 ** 26 + 13)
        merged = merge_weighted_targets([
            (6, [Target(f"t{i}", 80, weight * factor) for i, weight in enumerate((2, 1, 1, 1, 1))]),
            (1, [Target("other", 80, 1)])])
        self.assertEqual([target.weight for target in merged.targets], [2, 1, 1, 1, 1, 1])
        self.assertFalse(merged.approximate or merged.cycle_distorts)

    def test_shares_beyond_float_range(self):
        weights, approximate, _ = util.scale_shares([10 ** 400, 1])
        self.assertEqual((weights, approximate), ([65535, 1], True))

    def test_tolerance_is_not_truncated(self):
        # 51414:629 is served 8092:100, which gives the second target 1.0000838% more than its share.
        served = util.weight_cycle([51414, 629])
        self.assertEqual(served, [8092, 100])
        self.assertTrue(util.shares_differ([51414, 629], served))
        self.assertFalse(util.shares_differ([100, 100], [101, 99]))  # exactly 1%
        self.assertTrue(util.cycle_distorts([51414, 629], [51414, 629]))

    def test_cycle_is_compared_with_the_source_shares(self):
        # 655350:7614 is written as 65535:761 and served as 8097:95. The cycle is more than 1% from the written
        # weights, but 0.974% from the source.
        weights, approximate, distorted = util.scale_shares([655350, 7614])
        self.assertFalse(approximate or distorted)
        self.assertFalse(util.shares_differ([655350, 7614], util.weight_cycle(weights)))
        self.assertTrue(util.shares_differ([65535, 761], util.weight_cycle([65535, 761])))
        self.assertFalse(util.cycle_distorts([655350, 7614], [65535, 761]))

    def test_hostile_weights_use_bounded_memory(self):
        rng = random.Random(6)
        weights = [rng.randrange(2 ** 30, 2 ** 31) | 1 for _ in range(20_000)]
        many = [(1, [Target(f"h{i}", 80, weight)]) for i, weight in enumerate(weights)]
        pairs = [(weights[i], [Target(f"a{i}", 80, weights[-i - 1]), Target(f"b{i}", 80, 1)]) for i in range(500)]
        big = 10 ** 4000
        huge = [(big, [Target("a", 80, big), Target("b", 80, big)]), (big, [Target("c", 80, 7)])]
        tracemalloc.start()
        merged = [merge_weighted_targets(parts) for parts in (many, pairs, huge)]
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertLess(peak, 20_000_000)
        self.assertEqual([len(result.targets) for result in merged], [20_000, 1_000, 3])
        self.assertTrue(merged[1].approximate)  # a share of 1 in 2^31 of a destination cannot be kept
        self.assertEqual([target.weight for target in merged[2].targets], [1, 1, 2])

    def test_fixed_point_shares_are_close(self):
        # Enough coprime totals to exceed the exact denominator, with shares that Ferrum's weights can hold.
        parts = [(1, [Target(f"a{i}", 80, 2 ** 31 + 2 * i + 1), Target(f"b{i}", 80, 2 ** 31)]) for i in range(60)]
        merged = merge_weighted_targets(parts)
        self.assertEqual({target.weight for target in merged.targets}, {1})
        self.assertFalse(merged.approximate or merged.cycle_distorts)


if __name__ == "__main__":
    unittest.main()
