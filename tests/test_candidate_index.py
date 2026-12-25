"""The precedence checks visit only routes that can interact, with the same result as visiting every pair."""

import copy
import json
import random
import tracemalloc
import unittest
from unittest import mock

from helpers import migrate

from ferrum_migration import ferrum, matching
from ferrum_migration.model import HostScope, Plan, RouteSpec

HOSTS = ["a.x.test", "b.x.test", "a.b.x.test", "x.test", "ax.test", "c.y.test", "*.x.test", "*.b.x.test", "*.test",
         "*.y.test"]
PATHS = ["/", "/api", "/API", "/Api/v1", "/api/v1", "/ap", "/apix", "/123", "/b"]
PATTERNS = ["/api/.*", "/(a|b)", "a|/API", "/API/[0-9]+"]


class EveryHost:
    """Stands in for ``HostOverlapIndex``: every route is a candidate."""

    def __init__(self, host_lists):
        self.count = len(list(host_lists))

    def spans(self, _hosts, start=0):
        return [(list(range(self.count)), start, self.count)]

    def overlapping(self, hosts, start=0):
        return matching.span_positions(self.spans(hosts, start))


class EveryPath(EveryHost):
    """Stands in for ``CaseVariantIndex``."""


def exhaustive():
    return mock.patch.multiple(matching, HostOverlapIndex=EveryHost, CaseVariantIndex=EveryPath)


def random_routes(rng: random.Random) -> list[RouteSpec]:
    routes = []
    for index in range(rng.randint(2, 12)):
        kind = rng.choice(["prefix", "exact", "prefix", "exact", "regex", "hostonly"])
        path = None if kind == "hostonly" else rng.choice(PATTERNS if kind == "regex" else PATHS)
        routes.append(RouteSpec(
            ref=f"r{index}", name=f"r{index}", kind=kind, path=path,
            hosts=rng.choice([None, []] + [rng.sample(HOSTS, rng.randint(1, 3)) for _ in range(10)]),
            prefix_semantics=rng.choice(["string", "segment"]), methods=rng.choice([None, None, ["GET"], ["POST"]]),
            listen_port=rng.choice([None, None, 8080, 9090]), path_ok=rng.random() < 0.95, skip=rng.random() < 0.05,
            case_insensitive=kind in ("prefix", "exact") and rng.random() < 0.5,
            protocols=rng.choice([None, frozenset({"http"}), frozenset({"https"})])))
    return routes


class IndexTest(unittest.TestCase):
    def test_host_index_matches_hosts_overlap(self):
        rng = random.Random(93)
        lists = [None, []] + [rng.sample(HOSTS + ["*.a.b.x.test", "*.x.test"], rng.randint(1, 4)) for _ in range(150)]
        index = matching.HostOverlapIndex(lists)
        for hosts in lists:
            for start in (0, 40, len(lists)):
                self.assertEqual(index.overlapping(hosts, start),
                                 [i for i in range(start, len(lists)) if matching.hosts_overlap(hosts, lists[i])], hosts)

    def test_names_too_long_to_index_stay_candidates(self):
        dotted = "a." * 65_536 + "x.test"
        lists = [["a.x.test"], [dotted], ["y.test"], None, [], ["*." + dotted], ["*.x.test", dotted]]
        tracemalloc.start()
        index = matching.HostOverlapIndex(lists)
        found = [index.overlapping(hosts) for hosts in lists]
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertLess(peak, 8_000_000)
        self.assertEqual(found[0], [0, 1, 4, 5, 6])
        for hosts, positions in zip(lists, found):
            for position, other in enumerate(lists):
                if matching.hosts_overlap(hosts, other):
                    self.assertIn(position, positions)

    def test_path_index_never_drops_a_receiver(self):
        for seed in range(400):
            routes = random_routes(random.Random(seed))
            index = matching.CaseVariantIndex(routes)
            for source in routes:
                candidates = matching.span_positions(index.spans(source))
                for position, other in enumerate(routes):
                    if matching.receives_case_variants(source, other):
                        self.assertIn(position, candidates, (seed, source, other))


class CaseVariantPoisonTest(unittest.TestCase):
    def test_same_refusals_as_every_pair(self):
        refused = 0
        for seed in range(1500):
            rng = random.Random(seed)
            routes = random_routes(rng)
            scopes = [HostScope(f"s{i}", rng.choice(routes).hosts or [], rng.choice([None, None, 8080]))
                      for i in range(rng.randint(0, 4))]
            reference, unindexed = copy.deepcopy(routes), copy.deepcopy(routes)
            mode = rng.choice(["both", "http", "https"])
            ferrum._poison_case_variants(Plan("envoy", routes=routes, host_scopes=scopes), routes, mode)
            with exhaustive():
                ferrum._poison_case_variants(Plan("envoy", routes=reference, host_scopes=scopes), reference, mode)
            self.assertEqual(routes, reference, seed)
            with mock.patch.object(matching, "MAX_INDEXED_HOST_LEN", 7):
                ferrum._poison_case_variants(Plan("envoy", routes=unindexed, host_scopes=scopes), unindexed, mode)
            self.assertEqual(unindexed, reference, seed)
            refused += any(route.refusals for route in routes)
        self.assertGreater(refused, 200)

    def test_unrelated_routes_are_not_visited(self):
        for hosts, path in ((lambda i: [f"app{i}.example.com"], lambda i: "/api"),
                            (lambda i: ["app.example.com"], lambda i: f"/api/{i:03}")):
            routes = [RouteSpec(ref=f"r{i}", name=f"r{i}", hosts=hosts(i), path=path(i), kind="exact",
                                case_insensitive=True) for i in range(300)]
            copied = []

            def positions(spans, start=0):
                copied.append(matching.span_size(spans))
                return span_positions(spans, start)

            span_positions = matching.span_positions
            with mock.patch.object(matching, "span_positions", side_effect=positions):
                ferrum._poison_case_variants(Plan("envoy", routes=routes), routes)
            # Every route finds only itself; the 300 routes that share its host or its path are not even listed.
            self.assertEqual(copied, [1] * 300)


    def test_skipped_routes_are_not_indexed(self):
        names = [f"app{i}.example.com" for i in range(100)]
        routes = [RouteSpec(ref=f"s{i}", name=f"s{i}", hosts=names, path=f"/API/{i}", kind="exact", skip=True)
                  for i in range(50)]
        routes[20:20] = [RouteSpec(ref="source", name="source", hosts=names, path="/api", kind="prefix",
                                   case_insensitive=True)]
        routes.append(RouteSpec(ref="other", name="other", hosts=names[:1], path="/API", kind="prefix"))
        indexed = []

        class Recorded(matching.HostOverlapIndex):
            def __init__(self, host_lists):
                lists = list(host_lists)
                indexed.append(len(lists))
                super().__init__(lists)

        with mock.patch.object(matching, "HostOverlapIndex", Recorded):
            ferrum._poison_case_variants(Plan("envoy", routes=routes), routes)
        self.assertEqual(indexed, [2])
        self.assertEqual([route.ref for route in routes if route.refusals], ["other"])


class TraefikPrecedenceTest(unittest.TestCase):
    def _convert(self, routers):
        result, report, _ = migrate("traefik", json.dumps({"http": {
            "routers": routers,
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}}}),
            fmt="json", traefik_controls_asserted=True)
        return result.config, [caveat.to_dict() for caveat in report.ordered()]

    def _random_routers(self, rng):
        routers = {}
        for index in range(rng.randint(2, 9)):
            hosts = [rng.choice(HOSTS[:6]) for _ in range(rng.randint(0, 2))]
            terms = [" || ".join(f"Host(`{host}`)" for host in hosts)] if hosts else []
            if rng.random() < 0.1:
                terms = ["HostRegexp(`^[a-z]+[.]x[.]test$`)"]
            path = rng.choice(PATHS)
            terms.append(rng.choice([f"Path(`{path}`)", f"PathPrefix(`{path}`)"]))
            router = {"rule": " && ".join(f"({term})" for term in terms), "service": "s"}
            if rng.random() < 0.6:
                router["priority"] = rng.choice([-1, 1, 5, 5, 1000])
            if rng.random() < 0.3:
                router["tls"] = {}
            if rng.random() < 0.5:
                router["entryPoints"] = rng.choice([["web"], ["web", "other"], ["other"], [], [3]])
            routers[f"r{index}"] = router
        return routers

    def test_same_output_as_every_pair(self):
        shadowed = 0
        for seed in range(250):
            routers = self._random_routers(random.Random(seed))
            narrowed = self._convert(routers)
            with exhaustive():
                self.assertEqual(narrowed, self._convert(routers), seed)
            with mock.patch.object(matching, "MAX_INDEXED_HOST_LEN", 7):
                self.assertEqual(narrowed, self._convert(routers), seed)
            shadowed += any(caveat["code"] == "route-shadowed" for caveat in narrowed[1])
        self.assertGreater(shadowed, 5)

    def test_disjoint_hosts_are_not_compared(self):
        routers = {f"r{i}": {"rule": f"Host(`app{i}.example.com`) && Path(`/api`)", "service": "s"} for i in range(300)}
        with mock.patch.object(matching, "ferrum_prefers", wraps=matching.ferrum_prefers) as preferred, \
                mock.patch("ferrum_migration.sources.traefik.matching.route_overlaps",
                           wraps=matching.route_overlaps) as compared:
            config, _ = self._convert(routers)
        self.assertEqual(len(config["proxies"]), 300)
        self.assertEqual((preferred.call_count, compared.call_count), (0, 0))


if __name__ == "__main__":
    unittest.main()
