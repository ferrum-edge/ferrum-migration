import itertools
import unittest

import yaml

from helpers import answer, assert_structurally_valid, codes, plugins_of

from ferrum_migration import matching, util
from ferrum_migration.ferrum import EmitOptions, emit
from ferrum_migration.model import BackendRef, ConsumerSpec, HostScope, Plan, PluginSpec, RouteSpec, TlsSpec
from ferrum_migration.report import Report
from ferrum_migration.sources.common import apply_first_match_order

#: Source frontend metadata (RouteSpec.protocols) as adapters record it. Hand-built routes default to a source that
#: served them on both main listeners (a Kong route with default protocols, an NGINX server listening on 80 and
#: 443 ssl). Unknown metadata (None) refuses the whole plan; see test_frontend_protocols.FrontendAccountingTest.
BOTH = frozenset({"http", "https"})
PLAINTEXT = frozenset({"http"})
HTTPS = frozenset({"https"})


def route(name, path="/", kind="prefix", hosts=None, **kwargs):
    spec = RouteSpec(ref=f"test route {name}", name=name, hosts=list(hosts or []), kind=kind, path=path)
    spec.backend = kwargs.pop("backend", BackendRef(scheme="http", host=f"{name}.internal", port=8080))
    kwargs.setdefault("protocols", BOTH)
    for key, value in kwargs.items():
        setattr(spec, key, value)
    return spec


def run(routes, **options):
    plan = Plan(platform="test", routes=routes)
    report = Report("test", "synthetic")
    result = emit(plan, EmitOptions(**options), report)
    return result, report


class EmitterTest(unittest.TestCase):
    def test_conflicting_routes_become_one_placeholder(self):
        result, report = run([route("a", "/x", hosts=["a.example.com"]),
                              route("b", "/x", hosts=["a.example.com", "b.example.com"])])
        assert_structurally_valid(self, result.config)
        self.assertEqual(len(result.config["proxies"]), 1)
        proxy = result.config["proxies"][0]
        self.assertEqual(proxy["hosts"], ["a.example.com", "b.example.com"])
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(sum(1 for c in report.caveats if c.code == "route-refused"), 2)

    def test_disjoint_hosts_do_not_conflict(self):
        result, _ = run([route("a", "/x", hosts=["a.example.com"]), route("b", "/x", hosts=["b.example.com"])])
        self.assertEqual({p["labels"]["ferrum-migration/status"] for p in result.config["proxies"]}, {"migrated"})

    def test_unrepresentable_host_poisons_catch_all_overlap(self):
        bad = route("bad", "/x", hosts=["www.example.*"])
        catch_all = route("all", "/")
        result, _ = run([bad, catch_all])
        self.assertEqual(len(result.config["proxies"]), 1)
        self.assertEqual(result.config["proxies"][0]["labels"]["ferrum-migration/status"], "refused")

    def test_invalid_path_is_refused_not_emitted(self):
        result, report = run([route("enc", "/a%2Fb"), route("other", "/other")])
        self.assertEqual([p["listen_path"] for p in result.config["proxies"]], ["/other"])
        self.assertIn("route-refused", codes(report, "error"))

    def test_tls_only_decision(self):
        def statuses(result):
            return {p["listen_path"]: p["labels"]["ferrum-migration/status"] for p in result.config["proxies"]}

        # An HTTPS-only route next to a route served on both listeners: by default the plaintext listener stays, the
        # HTTPS-only route is refused and HTTPS stays open (every live route was also served over HTTPS).
        result, report = run([route("s", "/s", requires_tls=True, protocols=HTTPS), route("p", "/p")])
        self.assertEqual(statuses(result), {"/s": "refused", "/p": "migrated"})
        self.assertEqual(result.frontend_protocols, "both")
        self.assertNotIn("frontend-https-disabled", codes(report))
        # --tls-only: both routes were served over HTTPS, so both are live on the HTTPS listener alone.
        result, report = run([route("s", "/s", requires_tls=True, protocols=HTTPS), route("p", "/p")], tls_only=True)
        self.assertEqual(set(statuses(result).values()), {"migrated"})
        self.assertEqual(result.frontend_protocols, "https")
        self.assertNotIn("frontend-protocol-scope", codes(report))

        # A route the source served over plaintext only. Default: it stays live and HTTPS is disabled, so it is never
        # served over HTTPS (and the HTTPS-only catch-all is omitted so it does not turn HTTP /s into 503 instead of
        # 404). --tls-only: the plaintext-only catch-all is refused in the report and omitted from the HTTPS listener.
        def mixed():
            return [route("s", "/s", requires_tls=True, protocols=HTTPS), route("p", "/p", protocols=PLAINTEXT)]

        result, report = run(mixed())
        self.assertEqual(statuses(result), {"/p": "migrated"})
        self.assertEqual(result.frontend_protocols, "http")
        self.assertIn("frontend-https-disabled", codes(report, "error"))
        self.assertIn("route-refused", codes(report, "error"))
        result, report = run(mixed(), tls_only=True)
        self.assertEqual(statuses(result), {"/s": "migrated"})
        self.assertEqual(result.frontend_protocols, "https")
        self.assertIn("frontend-protocol-scope", codes(report, "error"))
        self.assertIn("route-refused", codes(report, "error"))

    def test_backend_tls_verification_policy(self):
        tls = TlsSpec(verify=False)
        result, report = run([route("t", "/t", backend=BackendRef(scheme="https", host="t.internal", port=443, tls=tls))])
        self.assertTrue(result.config["proxies"][0]["backend_tls_verify_server_cert"])
        self.assertIn("backend-tls-verify-enabled", codes(report, "warning"))

    def test_guard_added_only_when_policies_differ(self):
        auth = PluginSpec("key_auth", {"key_location": "header:x-api-key"})
        result, _ = run([route("api", "/api", plugins=[auth]), route("root", "/", plugins=[])])
        root = next(p for p in result.config["proxies"] if p["listen_path"] == "/")
        self.assertEqual([p["config"]["trigger"]["path_prefix"] for p in plugins_of(result.config, root)
                          if p["plugin_name"] == "request_termination"], ["/api"])
        same = BackendRef(scheme="http", host="same.internal", port=80)
        result, _ = run([route("api", "/api", backend=same), route("root", "/", backend=BackendRef(
            scheme="http", host="same.internal", port=80))])
        root = next(p for p in result.config["proxies"] if p["listen_path"] == "/")
        self.assertEqual(plugins_of(result.config, root), [])

    def test_segment_semantics_need_no_guard(self):
        auth = PluginSpec("key_auth", {})
        result, _ = run([route("api", "/api", plugins=[auth], prefix_semantics="segment"), route("root", "/")])
        root = next(p for p in result.config["proxies"] if p["listen_path"] == "/")
        self.assertEqual(plugins_of(result.config, root), [])

    def test_output_is_deterministic(self):
        def build():
            result, _ = run([route("a", "/a", hosts=["x.example.com"]), route("b", "/b/"),
                             route("c", "/c/[0-9]+", kind="regex")])
            return yaml.safe_dump(result.config, sort_keys=False)
        self.assertEqual(build(), build())

    def test_ids_are_valid_and_unique_for_odd_names(self):
        routes = [route("Ünïcode name!!", f"/r{i}") for i in range(3)] + [route("x" * 400, "/long")]
        result, _ = run(routes)
        assert_structurally_valid(self, result.config)

    def test_proxy_names_are_unique_readable_and_stable(self):
        # Ferrum admits neither duplicate proxy ids nor duplicate names. Names repeat after truncation, differ only
        # in case, or exceed the byte limit with multi-byte characters; each must still be unique and readable.
        same = BackendRef(scheme="http", host="names.internal", port=80)
        raw = ["x" * 300 + "a", "x" * 300 + "b", "Api", "api", "é" * 200, "é" * 200]

        def build():
            result, _ = run([route(name, f"/r{index}", backend=BackendRef(scheme="http", host=same.host, port=same.port))
                             for index, name in enumerate(raw)])
            return result

        result = build()
        assert_structurally_valid(self, result.config)
        names = [p["name"] for p in result.config["proxies"]]
        self.assertEqual(len(names), len(raw))
        self.assertEqual(names[2:4], ["Api", "api-2"])
        self.assertTrue(names[1].endswith("-2") and names[5].endswith("-2"))
        self.assertTrue(all(len(name.encode("utf-8")) <= util.MAX_NAME_LENGTH for name in names))
        self.assertEqual(names, [p["name"] for p in build().config["proxies"]])

    def test_extra_listener_routes_are_never_emitted(self):
        # A listen_port route cannot be isolated from port-agnostic main routes in Ferrum's router, so neither a live
        # route nor a placeholder is emitted for an extra listener; the main route is unchanged.
        result, report = run([route("main", "/"), route("ops", "/ops", listen_port=8081),
                              route("ops-refused", "/ops-admin", listen_port=8081, refusals=["synthetic"])])
        assert_structurally_valid(self, result.config)
        self.assertEqual([(p.get("listen_path"), p["labels"]["ferrum-migration/status"])
                          for p in result.config["proxies"]], [("/", "migrated")])
        self.assertEqual(sum(1 for c in report.caveats if c.code == "extra-listener-refused"), 2)
        self.assertEqual(result.stats["skipped_source_routes"], 2)

    def test_timeouts_are_clamped(self):
        result, report = run([route("t", "/t", read_timeout_ms=util.MAX_TIMEOUT_MS * 2)])
        self.assertEqual(result.config["proxies"][0]["backend_read_timeout_ms"], util.MAX_TIMEOUT_MS)
        self.assertIn("timeout-clamped", codes(report, "warning"))

    def test_projected_timeouts_are_labelled_approximate(self):
        _result, report = run([route("t", "/t", read_timeout_ms=60_000)])
        self.assertIn("timeout-approximate", codes(report, "warning"))
        msg = next(c.message for c in report.caveats if c.code == "timeout-approximate")
        self.assertIn("Ferrum Edge v1.7.0", msg)
        self.assertIn("applied separately to three phases", msg)
        self.assertIn("including the time the client takes to send a streamed request body", msg)
        self.assertIn("collecting a buffered client request body before dispatch", msg)
        self.assertIn("backend_write_timeout_ms", msg)
        self.assertNotIn("copied by name", msg)
        _result, report = run([route("n", "/n")])
        self.assertNotIn("timeout-approximate", codes(report))

    def test_only_copied_timeouts_are_named(self):
        connect, write = "Source connect timeouts were copied", "Source write timeouts were copied"
        both = "Source connect and write timeouts were copied by name into backend_connect_timeout_ms and " \
               "backend_write_timeout_ms;"
        for settings, expected in (({"connect_timeout_ms": 1000}, connect), ({"write_timeout_ms": 1000}, write),
                                   ({"connect_timeout_ms": 1000, "write_timeout_ms": 1000}, both)):
            with self.subTest(settings=settings):
                _result, report = run([route("t", "/t", **settings)])
                self.assertIn(expected, next(c.message for c in report.caveats if c.code == "timeout-approximate"))

    def test_many_refusal_reasons_keep_their_order(self):
        class Reason(str):
            compared = 0

            def __eq__(self, other):
                Reason.compared += 1
                return str.__eq__(self, other)

            __hash__ = str.__hash__

        spec = route("a", "/a")
        reasons = [f"reason {number}" for number in range(500)]
        for reason in [*reasons, *reasons]:
            spec.refuse(Reason(reason))
        self.assertEqual(spec.refusals, reasons)
        self.assertLess(Reason.compared, 5000)
        spec.refusals = ["reason 1"]  # the emitter can go back to an earlier list
        for reason in ("reason 2", "reason 1"):
            spec.refuse(reason)
        self.assertEqual(spec.refusals, ["reason 1", "reason 2"])

    def test_rejected_request_paths_are_reported_once(self):
        _result, report = run([route("a", "/a"), route("b", "/b")])
        found = [c for c in report.caveats if c.code == "request-paths-rejected"]
        self.assertEqual([c.severity for c in found], ["warning"])
        for shape in ("%20", "%C3%A9", "%2F", "backslash", "'..'", "//", "';'"):
            self.assertIn(shape, found[0].message)
        self.assertIn("answers 400, or the gRPC status INVALID_ARGUMENT", found[0].message)
        self.assertIn("allow_path_parameters", found[0].action)
        # Nothing is served, so no request path matters.
        _result, report = run([route("a", "/a", refusals=["synthetic"])])
        self.assertNotIn("request-paths-rejected", codes(report))

    def test_refused_string_prefix_siblings_cannot_reach_broader_route(self):
        # The source sent /adminx to the refused string-prefix route /admin; Ferrum's segment prefix would hand it
        # to the broader live "/" route, skipping the refused policy. A guard must close that path.
        def guards(result):
            root = next(p for p in result.config["proxies"] if p["listen_path"] == "/")
            return [p["config"]["trigger"]["path_prefix"] for p in plugins_of(result.config, root)
                    if p["plugin_name"] == "request_termination"]

        result, report = run([route("admin", "/admin", refusals=["synthetic untranslatable policy"]), route("root", "/")])
        self.assertEqual(guards(result), ["/admin"])
        self.assertNotIn("prefix-divergence-refused", codes(report))
        # The refused route covers fewer hosts than the broader route: still guarded (fail closed), reported.
        result, report = run([route("admin", "/admin", hosts=["a.example.test"], refusals=["synthetic"]),
                              route("root", "/", hosts=["a.example.test", "b.example.test"])])
        self.assertEqual(guards(result), ["/admin"])
        self.assertIn("prefix-divergence-refused", codes(report, "error"))

    def test_unrepresentable_host_keeps_the_other_hosts_closed(self):
        result, report = run([route("admin", "/admin", hosts=["app.example.test", "app.*", "a_b.example.test"]),
                              route("main", "/", hosts=["app.example.test"])])
        assert_structurally_valid(self, result.config)
        for path in ("/admin", "/admin/users"):
            self.assertEqual(answer(result.config, "app.example.test", path), "refused")
        self.assertEqual(answer(result.config, "app.example.test", "/admin.php"), "guard")
        self.assertEqual(answer(result.config, "app.example.test", "/shop"), "migrated")
        refusals = [c.message for c in report.caveats if c.code == "route-refused"]
        self.assertEqual(len(refusals), 1)
        self.assertIn("placeholder answering HTTP 503 was emitted for its other hosts", refusals[0])

    def test_routes_that_could_receive_an_unrepresentable_host_are_refused(self):
        # (name, other route's hosts, refused?, refused when the source picks the most specific host first?)
        for name, hosts, refused, hosts_first in (
            ("a_b.example.test", ["*.example.test"], True, True),
            ("a_b.example.test", ["x.example.test"], False, False),
            ("app.*", ["app.example.test"], True, False),
            ("app.*", ["*.example.test"], True, False),
            ("app.*", ["www.example.test"], False, False),
            ("app.*", [], True, True),
            ("*-app.example.test", ["*.example.test"], True, True),
            ("*-app.example.test", ["x-app.example.test"], True, False),
            ("*-app.example.test", ["*.example.org"], False, False),
            ("app.example.test:8443", ["app.example.test"], True, True),
        ):
            for first, expected in ((False, refused), (True, hosts_first)):
                with self.subTest(name=name, hosts=hosts, hosts_first=first):
                    other = route("other", "/", hosts=hosts)
                    shop = route("shop", "/shop", hosts=hosts)
                    plan = Plan(platform="test", hosts_first=first,
                                routes=[route("bad", "/admin", hosts=[name]), other, shop])
                    result = emit(plan, EmitOptions(), Report("test", "synthetic"))
                    assert_structurally_valid(self, result.config)
                    self.assertEqual(bool(other.refusals), expected)
                    self.assertFalse(shop.refusals)  # no path in common

    def test_names_of_a_route_for_any_host_are_not_served_by_a_wildcard_route(self):
        # The route serves any host in Ferrum; the source also preferred it for one name to the wildcard.
        own = route("own", "/", unrepresented_hosts=["admin.example.test"])
        own_api = route("own-api", "/api", unrepresented_hosts=["admin.example.test"])
        wildcard = route("wildcard", None, kind="hostonly", hosts=["*.example.test"])
        named = route("named", None, kind="hostonly", hosts=["www.example.org"])
        result, report = run([own, own_api, wildcard, named])
        self.assertEqual([bool(r.refusals) for r in (own, own_api, wildcard, named)], [False, False, True, False])
        self.assertEqual(answer(result.config, "admin.example.test", "/"), "refused")
        self.assertIn("route-refused", codes(report, "error"))

    def test_merged_placeholder_covers_every_member_in_any_order(self):
        specs = {"dir": "/admin/", "plain": "/admin", "root": "/"}
        for order in itertools.permutations(specs):
            with self.subTest(order=order):
                result, _ = run([route(name, specs[name], hosts=["app.example.test"]) for name in order])
                assert_structurally_valid(self, result.config)
                self.assertEqual([answer(result.config, "app.example.test", path)
                                  for path in ("/admin", "/admin/x", "/admin.php", "/shop")],
                                 ["refused", "refused", "guard", "migrated"])

    def test_named_hosts_merged_with_any_host_stay_closed(self):
        for kind, path, others, probes in (
            ("prefix", "/", {"api": "/api/"}, ["/", "/api/users"]),
            ("prefix", "/api", {"v1": "/api/v1", "sibling": "/apix", "root": "/"}, ["/api", "/api/v1/x", "/apix"]),
            ("prefix", "/api/", {"v1": "/api/v1", "root": "/"}, ["/api/x", "/api/v1/x"]),
        ):
            with self.subTest(path=path):
                live = [route(name, other) for name, other in others.items()]
                result, _ = run([route("named", path, kind=kind, hosts=["admin.example.test"]),
                                 route("any", path, kind=kind), *live])
                assert_structurally_valid(self, result.config)
                self.assertFalse([r.ref for r in live if r.refusals])
                for probe in probes:
                    self.assertEqual(answer(result.config, "admin.example.test", probe), "refused", probe)
                self.assertEqual(answer(result.config, "www.example.test", probes[-1]), "migrated")

    def test_named_hosts_merged_with_any_host_without_a_regex_placeholder(self):
        # A regex path, or a prefix too long for the regex: the routes Ferrum prefers to the placeholder are refused.
        long_path = "/" + "a" * 497
        for kind, path, more_specific in (("regex", "/items/[0-9]+", "/items"),
                                          ("prefix", long_path, long_path + "/b")):
            with self.subTest(kind=kind):
                other, unrelated = route("other", more_specific), route("unrelated", "/shop")
                result, _ = run([route("named", path, kind=kind, hosts=["admin.example.test"]),
                                 route("any", path, kind=kind), other, unrelated])
                assert_structurally_valid(self, result.config)
                self.assertTrue(other.refusals)
                self.assertFalse(unrelated.refusals)

    def test_sibling_paths_of_a_named_route_do_not_reach_a_route_for_any_host(self):
        backend = BackendRef(scheme="http", host="same.internal", port=8080)
        for label, extra in (("refused", {"refusals": ["synthetic"]}), ("live", {}), ("methods", {"methods": ["GET"]})):
            with self.subTest(case=label):
                docs = route("docs", "/api-docs")
                result, _ = run([route("api", "/api", hosts=["app.example.test"], **extra), docs])
                assert_structurally_valid(self, result.config)
                self.assertEqual(answer(result.config, "app.example.test", "/api-docs/x"), "prefix-guard")
                self.assertEqual(answer(result.config, "www.example.test", "/api-docs/x"), "migrated")
        with self.subTest(case="same forwarding and policy"):
            result, _ = run([route("api", "/api", hosts=["app.example.test"], backend=backend),
                             route("docs", "/api-docs", backend=backend)])
            self.assertEqual(result.stats["prefix_guards"], 0)
            self.assertEqual(answer(result.config, "app.example.test", "/api-docs"), "migrated")
        with self.subTest(case="caught by the host's own root"):
            result, _ = run([route("api", "/api", hosts=["app.example.test"]), route("docs", "/api-docs"),
                             route("root", "/", hosts=["app.example.test"])])
            self.assertEqual(answer(result.config, "app.example.test", "/api-docs"), "guard")
            self.assertEqual(answer(result.config, "www.example.test", "/api-docs"), "migrated")
        with self.subTest(case="no guard fits"):
            docs = route("docs", "/api-docs")
            result, report = run([route("api", "/api", hosts=["app.example.test"], refusals=["synthetic"]), docs,
                                  route("rx", "/api[0-9]+", kind="regex")])
            self.assertTrue(docs.refusals)
            self.assertEqual(answer(result.config, "app.example.test", "/api-docs"), "refused")
            self.assertEqual(answer(result.config, "app.example.test", "/api1"), "guard")
            self.assertIn("prefix-divergence-refused", codes(report, "error"))

    def test_covering_wildcard_closure_does_not_close_narrower_wildcard_scope(self):
        # Ferrum tries every matching wildcard pattern's path routes before any wildcard host-only route, so the
        # *.example.test closure does not keep *.a.example.test's unmatched paths away from other scopes' routes.
        plan = Plan(platform="test", routes=[route("w", "/w", hosts=["*.example.test"]),
                                             route("n", "/n", hosts=["*.a.example.test"])])
        plan.host_scopes = [HostScope("scope wide", ["*.example.test"]), HostScope("scope narrow", ["*.a.example.test"])]
        report = Report("test", "synthetic")
        result = emit(plan, EmitOptions(), report)
        assert_structurally_valid(self, result.config)
        by_path = {p.get("listen_path"): p for p in result.config["proxies"]}
        self.assertEqual(sorted(by_path, key=str), ["/n", "/w", None, "~/.*"])

        def status(path):
            return by_path[path]["labels"]["ferrum-migration/status"]

        def termination(path):
            return [p["config"]["status_code"] for p in plugins_of(result.config, by_path[path])
                    if p["plugin_name"] == "request_termination"]

        # The *.example.test closure is the only host-only route; it does not count as closing *.a.example.test.
        self.assertEqual(by_path[None]["hosts"], ["*.example.test"])
        # The narrower scope is closed by its own catch-any regex 404 instead (no scope left unclosed).
        self.assertEqual(by_path["~/.*"]["hosts"], ["*.a.example.test"])
        self.assertEqual((status("~/.*"), termination("~/.*")), ("scope-default", [404]))
        self.assertIn("scope-closure-regex", codes(report, "info"))
        self.assertNotIn("scope-closure-skipped", codes(report))
        # The broader wildcard's route could still answer narrower-scope hosts in Ferrum's wildcard tier, so it is
        # a fail-closed placeholder rather than live.
        self.assertEqual((status("/w"), termination("/w")), ("refused", [503]))
        self.assertIn("nested-wildcard-scope", codes(report, "error"))
        self.assertIn("route-refused", codes(report, "error"))
        # The only forwarding proxy that matches narrower-scope hosts is that scope's own route.
        live = [p for p in result.config["proxies"] if p["labels"]["ferrum-migration/status"] == "migrated"]
        self.assertEqual([(p["listen_path"], p["hosts"]) for p in live], [("/n", ["*.a.example.test"])])

    def test_one_consumer_never_receives_several_jwt_secrets(self):
        consumer = ConsumerSpec(ref="test consumer", key="c", username="c",
                                jwt=["synthetic-jwt-secret-one-0000000000000001",
                                     "synthetic-jwt-secret-two-0000000000000002"])
        plan = Plan(platform="test", routes=[route("r", "/r")], consumers=[consumer])
        report = Report("test", "synthetic")
        result = emit(plan, EmitOptions(include_secrets=True), report)
        self.assertNotIn("credentials", result.config["consumers"][0])
        self.assertEqual(result.secrets_emitted, 0)
        self.assertIn("jwt-multiple-secrets", codes(report, "error"))


class IdAllocatorTest(unittest.TestCase):
    def test_ids_of_the_same_parts_sort_in_call_order(self):
        # Ferrum runs several instances of one plugin in the byte order of their ids.
        ids = util.IdAllocator()
        taken = [ids.take("shop", "request_transformer") for _ in range(1200)]
        self.assertEqual(taken, sorted(taken))
        self.assertEqual(len(set(taken)), len(taken))
        self.assertEqual(taken[:3], [taken[0], f"{taken[0]}-2", f"{taken[0]}-3"])
        self.assertEqual(ids.take("other"), "other")


class MatchingTest(unittest.TestCase):
    def test_host_semantics(self):
        self.assertTrue(matching.host_cover("*.example.com", "a.b.example.com"))
        self.assertFalse(matching.host_cover("*.example.com", "example.com"))
        self.assertTrue(matching.hosts_overlap([], ["a.example.com"]))
        self.assertFalse(matching.hosts_overlap(None, ["a.example.com"]))
        self.assertTrue(matching.hosts_overlap(None, []))

    def test_paths(self):
        self.assertIsNone(util.canonical_path_problem("/api/v1"))
        for bad in ("api", "/a//b", "/a/../b", "/a%20b", "/a;b", "/a b", "/é"):
            self.assertIsNotNone(util.canonical_path_problem(bad), bad)
        self.assertEqual(util.regex_literal_prefix("/users/[0-9]+"), "/users/")
        self.assertEqual(util.regex_literal_prefix("/files?/x"), "/file")
        self.assertIsNotNone(util.regex_problem("/(?=x)y"))
        self.assertIsNotNone(util.regex_problem(r"\057api"))
        self.assertIsNotNone(util.regex_problem(r"^/api(?xx:[ab])$"))
        self.assertIsNotNone(util.regex_problem(r"^/api{foo$"))
        self.assertIsNotNone(util.regex_problem(r"^/api/(?x:[a#])$"))
        self.assertIsNotNone(util.regex_problem(r"^/api/(?x:[a b])$"))
        self.assertIsNotNone(util.regex_problem(r"^/(?:[ab]{0,1000}){0,1000}$"))
        self.assertIsNotNone(util.regex_problem(r"^/items/\w{1000}$"))
        self.assertIsNotNone(util.regex_problem(r"^/[\b]$"))
        self.assertIsNotNone(util.regex_problem("^/" + "(a" * 60 + ")" * 60 + "$"))
        self.assertIsNotNone(util.regex_problem(r"^/item/[^a&&b]$"))
        self.assertIsNotNone(util.regex_problem(r"^/item/[a--b]$"))
        self.assertIsNotNone(util.regex_problem(r"^/item/[a~~b]$"))
        self.assertIsNotNone(util.regex_problem(r"^/item/[[:digit:]$"))
        self.assertIsNotNone(util.regex_problem(r"^/item/[[:digit:]x-a]$"))
        self.assertIsNotNone(util.regex_problem(r"^/item/[a-[:digit:]]$"))
        self.assertIsNotNone(util.regex_problem(r"^/[\w-a]$"))
        self.assertIsNotNone(util.regex_problem(r"^/rx/[\x5a-A]$"))
        self.assertIsNotNone(util.regex_problem("^/(?x:ok|\u00a0*)$"))
        self.assertIsNone(util.regex_problem(r"^/[\w-]$"))
        self.assertIsNone(util.regex_problem(r"^/rx/[A-\x5a-\d]$"))
        self.assertIsNone(util.regex_problem(r"^/item/[[:digit:]]+$"))
        self.assertIsNone(util.regex_problem(r"^/item/[[:digit:](]$"))
        self.assertIsNone(util.regex_problem(r"^/item/[[:digit:]-a]$"))
        self.assertIsNone(util.regex_problem(r"^/item/[a-z-[:digit:]]$"))
        self.assertTrue(util.has_top_level_alternation(r"^/x[[:digit:](]|/y[[:digit:])]$"))
        self.assertIsNone(util.regex_problem(r"^/api/a}b$"))
        self.assertIsNone(util.regex_problem(r"^/api[\\0]$"))
        self.assertIsNone(util.regex_problem(r"(?x)^/api$ # (?xx:[ab])"))
        for comment in (r"\U00110000", r"[\UFFFFFFFF]", r"[a-\U00110000]"):  # no such character, but only a comment
            with self.subTest(comment=comment):
                self.assertIsNone(util.regex_problem(f"(?x)^/api$ # {comment}"))
        self.assertIsNone(util.regex_problem("/users/(?P<id>[0-9]+)"))

    def test_without_trailing_comment(self):
        for pattern, expected in (
                ("(?x)^/api # note", "(?x)^/api "), ("(?x)^/api$ # a|b (c [d", "(?x)^/api$ "),
                (r"(?ix)^/a\#b # \U00110000", r"(?ix)^/a\#b "), ("(?x)^/a(?-x:#)b", "(?x)^/a(?-x:#)b"),
                ("^/a#b", "^/a#b"), ("(?i)^/a#b", "(?i)^/a#b"), ("(?x)^/api", "(?x)^/api")):
            with self.subTest(pattern=pattern):
                self.assertEqual(util.without_trailing_comment(pattern), expected)

    def test_regex_compile_cost(self):
        # Ferrum's per-pattern limit: a Unicode \\w costs 54,304 bytes per copy, so 77 fit and 78 do not.
        self.assertIsNone(util.regex_problem(r"^/items/\w{1,77}$"))
        self.assertIn("compile limit for one pattern", util.regex_problem(r"^/items/\w{1,78}$"))
        self.assertIsNone(util.regex_problem(r"^/items/[a-z]{1,1000}$"))
        # Whitespace that (?x) ignores is no atom, wherever the flag is on.
        for pattern in (r"^/items/(?x:\w {%d})$", r"(?x)^/items/\w {%d}$",
                        r"(?x)^/items/(?-i:\w  {%d})$"):
            with self.subTest(pattern=pattern):
                self.assertIsNone(util.regex_problem(pattern % 77))
                self.assertIn("compile limit for one pattern", util.regex_problem(pattern % 78))
        for pattern in (r"(?x)^/items/(?-x:\w {90})$", r"^/items/(?x:a)\w {90}$", r"(?x)^/items/\w\ {90}$"):
            with self.subTest(pattern=pattern):
                self.assertIsNone(util.regex_problem(pattern))
        cost = util.regex_compile_cost
        self.assertEqual(cost(r"(?x)^/a # \w{77}"), cost(r"(?x)^/a"))
        self.assertGreaterEqual(cost(r"/\w+/\w+"), 2 * (54_272 + 8_192))
        # Named classes in brackets are folded code point by code point in a case-insensitive pattern, wherever the
        # flag stands among others; a plain negated class is not.
        for pattern in (r"(?i)/[\W]", r"(?is)/[\W]", r"/(?i:[\W])", r"(?i)/\p{L}"):
            with self.subTest(pattern=pattern):
                self.assertGreater(cost(pattern), 0x110000 // 4)
        for pattern in (r"/[\W]", r"(?-i)/[\W]", r"(?i)/\W", r"(?i)/[^/]+/[^/]+"):
            with self.subTest(pattern=pattern):
                self.assertLess(cost(pattern), 0x110000 // 4)
        # A repetition multiplies the whole group before it.
        self.assertGreater(cost("(?:ab|cd){50}"), 50 * 4 * 32)
        self.assertLess(cost("(?:ab|cd)[]{}(]{2}"), 2_000)

    def test_backend_addresses_ferrum_refuses(self):
        # Ferrum refuses the whole file when a backend is written as one of these addresses.
        for host in ("169.254.169.254", "100.100.100.200", "168.63.129.16", "0.0.0.0", "224.0.0.1", "255.255.255.255",
                     "2852039166", "169.254.43518", "fe80::1", "ff02::1", "::", "fd00:ec2::254", "fd00:ec2::23",
                     "fd20:ce::254", "fd00:c1::a9fe:a9fe", "fd00:42::42", "fd00:a9fe:a9fe::1", "::ffff:169.254.169.254",
                     "::a9fe:a9fe", "64:ff9b::a9fe:a9fe", "64:ff9b:1:a9fe:a9fe::", "64:ff9b:1:a9fe:a9:fe00::"):
            with self.subTest(host=host):
                self.assertTrue(util.blocked_backend_address(host))
        for host in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "168.63.129.17", "100.100.100.201", "::1", "fd00::1",
                     "fd00:ec2::24", "2001:db8::1", "64:ff9b::a00:1", "64:ff9b:1:a00:1::", "app.internal", "metadata"):
            with self.subTest(host=host):
                self.assertFalse(util.blocked_backend_address(host))
        result, report = run([
            route("meta", "/meta", backend=BackendRef(scheme="http", host="168.63.129.16", port=80)), route("ok", "/ok")])
        statuses = {p.get("listen_path"): p["labels"]["ferrum-migration/status"] for p in result.config["proxies"]}
        self.assertEqual(statuses, {"/meta": "refused", "/ok": "migrated"})
        self.assertTrue(any("FERRUM_BACKEND_ALLOW_CIDRS" in c.message for c in report.caveats if c.severity == "error"))

    def test_pattern_budgets(self):
        free, one, every = util.FREE_PATTERN_COST_PER_RESOURCE, util.MAX_PLUGIN_PATTERN_COST, \
            util.MAX_NAMESPACE_PATTERN_COST
        self.assertIsNone(util.pattern_budget_problem([[free]] * 100_000))
        self.assertIsNone(util.pattern_budget_problem([[one // 2, one // 2]]))
        self.assertIn("one plugin configuration", util.pattern_budget_problem([[one // 2, one // 2, 1]]))
        self.assertIsNone(util.pattern_budget_problem([[every // 8 + free]] * 8))
        self.assertIn("one namespace", util.pattern_budget_problem([[every // 8 + free]] * 8 + [[free + 1]]))

    def test_rules_for_two_spellings_of_a_header_are_reported(self):
        def rule(operation, key, **fields):
            return {"operation": operation, "target": "header", "key": key, **fields}

        def reported(*rules):
            transformer = PluginSpec("request_transformer", {"rules": list(rules)}, "test plugin")
            _result, report = run([route("a", "/a", plugins=[transformer])])
            return [c.message for c in report.caveats if c.code == "request-header-spellings"]

        # Ferrum removes the client's X_Tenant before the rules run, because the first rule names X-Tenant.
        for later in (rule("add", "x_tenant", value="a"), rule("rename", "x_tenant", new_key="x-owner")):
            with self.subTest(later=later):
                [message] = reported(rule("remove", "x-tenant"), later)
                self.assertIn("x_tenant", message)
        # A client's x-tenant is gone, also when there is no x_tenant to rename.
        [message] = reported(rule("rename", "x_tenant", new_key="x-tenant"))
        self.assertIn(": x-tenant.", message)
        self.assertEqual(reported(rule("rename", "x_tenant", new_key="x-owner")), [])
        self.assertEqual(reported(rule("update", "x-tenant", value="a"), rule("remove", "x_tenant")), [])
        self.assertIsNone(util.normalize_host("api.-team.example.test"))
        self.assertIsNone(util.normalize_host("a" * 64 + ".example.test"))
        self.assertEqual(util.normalize_host("Api.Example.Test."), "api.example.test")

    def test_durations_and_sizes(self):
        self.assertEqual(util.parse_go_duration_ms("1m30s"), 90_000)
        self.assertEqual(util.parse_go_duration_ns("9223372036854775807.1ns"), 9_223_372_036_854_775_807)
        self.assertEqual(util.parse_go_duration_ns("-0.1ns"), 0)
        self.assertEqual(util.parse_go_duration_ns(-1e-10), 0)
        self.assertIsNone(util.parse_go_duration_ns("-1ns"))
        self.assertIsNone(util.parse_go_duration_ns(-1e-9))
        self.assertEqual(util.parse_nginx_time_ms("60s"), 60_000)
        self.assertEqual(util.parse_nginx_time_ms("5"), 5_000)
        self.assertEqual(util.parse_nginx_time_ms("1m 500ms"), 60_500)
        self.assertEqual(util.parse_nginx_time_ms("1s2"), 3_000)
        self.assertIsNone(util.parse_nginx_time_ms("1m\t500ms"))
        self.assertIsNone(util.parse_nginx_time_ms("500ms 1m"))
        self.assertIsNone(util.parse_nginx_time_ms("1y", allow_ms=True))
        self.assertEqual(util.parse_nginx_time_ms("1y", allow_ms=False), 31_536_000_000)
        self.assertIsNone(util.parse_nginx_time_ms("500ms", allow_ms=False))
        self.assertIsNone(util.parse_nginx_time_ms("1m" + " " * 20_000 + "x"))
        self.assertEqual(util.parse_nginx_size("10m"), 10 * 1024 * 1024)
        self.assertEqual(util.proto_duration_ms("0.25s"), 250)
        self.assertEqual(util.proto_duration_ms("0.0009s"), 0)
        self.assertEqual(util.proto_duration_ms({"seconds": 0, "nanos": 900_000}), 0)
        self.assertEqual(util.canonical_cidr("10.1.2.3/8"), "10.0.0.0/8")

    def test_segment_prefix_shadows_only_segment_descendants(self):
        # A segment prefix /api (Envoy path_separated_prefix) never matches /apix, so a later /apix route is
        # reachable in the source and must not be dropped as shadowed; /api/v1 really is shadowed.
        seg = RouteSpec(ref="seg", name="seg", kind="prefix", path="/api", prefix_semantics="segment")
        sibling = RouteSpec(ref="sibling", name="sibling", kind="prefix", path="/apix")
        nested = RouteSpec(ref="nested", name="nested", kind="prefix", path="/api/v1")
        exact = RouteSpec(ref="exact", name="exact", kind="exact", path="/api")
        apply_first_match_order([seg, sibling, nested, exact], Report("test", "synthetic"))
        self.assertFalse(sibling.skip)
        self.assertTrue(nested.skip)
        self.assertTrue(exact.skip)
        self.assertFalse(matching.route_covers(seg, sibling))
        string = RouteSpec(ref="string", name="string", kind="prefix", path="/api")
        self.assertTrue(matching.route_covers(string, sibling))

    def test_case_insensitive_matching_is_folded_and_variants_detected(self):
        ci = RouteSpec(ref="ci", name="ci", kind="prefix", path="/admin", case_insensitive=True)

        def other(kind, path, **kwargs):
            return RouteSpec(ref=f"other {path}", name="other", kind=kind, path=path, **kwargs)

        # Routes that would match a case variant (/ADMIN...) of the case-insensitive route's path.
        for kind, path in (("prefix", "/"), ("exact", "/ADMIN"), ("prefix", "/Adm"), ("regex", "(?i)/admin")):
            self.assertTrue(matching.receives_case_variants(ci, other(kind, path)), path)
        # Routes that only match its exact-case paths, or unrelated paths, receive no variants.
        for kind, path in (("prefix", "/admin/v1"), ("exact", "/status"), ("prefix", "/other")):
            self.assertFalse(matching.receives_case_variants(ci, other(kind, path)), path)
        letterless = RouteSpec(ref="n", name="n", kind="prefix", path="/1/2", case_insensitive=True)
        self.assertFalse(matching.receives_case_variants(letterless, other("prefix", "/")))
        # The segment/exact disjointness proof is not applied across case semantics; it still holds without.
        seg_ci = RouteSpec(ref="s", name="s", kind="prefix", path="/api", prefix_semantics="segment",
                           case_insensitive=True)
        self.assertTrue(matching.route_overlaps(seg_ci, other("exact", "/API")))
        seg = RouteSpec(ref="s2", name="s2", kind="prefix", path="/api", prefix_semantics="segment")
        self.assertFalse(matching.route_overlaps(seg, other("exact", "/apix")))
        # A case-sensitive route covers a case-insensitive one only when its own literal has no letters.
        self.assertFalse(matching.route_covers(other("prefix", "/admin"), RouteSpec(
            ref="i", name="i", kind="prefix", path="/admin/x", case_insensitive=True)))
        self.assertTrue(matching.route_covers(other("prefix", "/"), ci))

    def test_top_level_alternation_has_no_literal_prefix_proof(self):
        # The first branch's literal says nothing about the other branches: the proof is unknown ("").
        for pattern in ("/other|/ADMIN/.*", "^/a|^/b", "/a/(x)|/b"):
            self.assertEqual(util.regex_literal_prefix(pattern), "", pattern)
        # Alternation inside a group keeps the literal every match starts with (the narrow grammar proves it).
        self.assertEqual(util.regex_literal_prefix("/api/(v1|v2)/x"), "/api/")
        # A pipe next to a character class is outside that grammar (Rust nests classes and has set operators), so
        # nothing is proven about it: unknown (""), fail closed. Without a pipe, a class still ends the literal only.
        self.assertEqual(util.regex_literal_prefix("/a[|]b"), "")
        self.assertTrue(util.regex_alternation_unproven("/a[|]b"))
        self.assertEqual(util.regex_literal_prefix("/a[0-9]b"), "/a")
        ci = RouteSpec(ref="ci", name="ci", kind="prefix", path="/admin", case_insensitive=True)
        alternation = RouteSpec(ref="alt", name="alt", kind="regex", path="/other|/ADMIN/.*")
        self.assertTrue(matching.receives_case_variants(ci, alternation))
        self.assertTrue(matching.route_overlaps(ci, alternation))
        grouped = RouteSpec(ref="grp", name="grp", kind="regex", path="/other/(a|B)")
        self.assertFalse(matching.receives_case_variants(ci, grouped))

    def test_url_userinfo_refused(self):
        with self.assertRaises(util.UrlProblem):
            util.split_url("http://user:pass@host:80/", {"http": 80})

    def test_mixed_exact_and_wildcard_hosts_per_tier_preference_and_poisoning(self):
        exact = RouteSpec(ref="exact", name="exact", hosts=["example.com"], kind="prefix", path="/api",
                          protocols=frozenset({"http"}), backend=BackendRef("http", "a.internal", 80))
        mixed_longer = RouteSpec(ref="mixed", name="mixed", hosts=["example.com", "*.example.com"], kind="prefix",
                                 path="/api/admin", protocols=frozenset({"http"}),
                                 backend=BackendRef("http", "b.internal", 80))
        # On example.com both sit in tier 0 so /api/admin wins over /api; ferrum_prefers must not claim exact wins.
        self.assertIs(matching.ferrum_prefers(exact, mixed_longer), False)
        self.assertIs(matching.ferrum_prefers(mixed_longer, exact), True)
        # Across example.com (both tier 0 -> a wins on longer path) and sub.example.com (b tier 0 > a tier 1 -> b wins),
        # preference differs by host, so ferrum_prefers must report None (ambiguous).
        mixed_a = RouteSpec(ref="ma", name="ma", hosts=["example.com", "*.example.com"], kind="prefix", path="/api/v1")
        mixed_b = RouteSpec(ref="mb", name="mb", hosts=["example.com", "sub.example.com"], kind="prefix", path="/api")
        self.assertIsNone(matching.ferrum_prefers(mixed_a, mixed_b))
        # Poisoning: unrepresentable exact /api must refuse mixed /api/admin because mixed wins in tier 0 on example.com.
        exact.refuse("header match")
        exact.extra_conditions = True
        plan = Plan(platform="test", routes=[exact, mixed_longer])
        result = emit(plan, EmitOptions(), Report("test", "synthetic"))
        self.assertTrue(mixed_longer.refusals)
        self.assertFalse([p for p in result.config["proxies"] if p["labels"].get("ferrum-migration/status") == "migrated"])

    def test_mixed_hosts_case_variant_poisoning_and_divergence_guards(self):
        from ferrum_migration.model import HostScope
        # Case-insensitive exact /api on closed example.com must still refuse mixed ["example.com", "*.example.com"] "/"
        # because the mixed route sits in exact_hosts["example.com"] (tier 0) before the host-only closure.
        ci = RouteSpec(ref="ci", name="ci", hosts=["example.com"], kind="prefix", path="/api",
                       case_insensitive=True, protocols=frozenset({"http"}),
                       backend=BackendRef("http", "a.internal", 80))
        mixed_root = RouteSpec(ref="mr", name="mr", hosts=["example.com", "*.example.com"], kind="prefix", path="/",
                               protocols=frozenset({"http"}), backend=BackendRef("http", "b.internal", 80))
        plan = Plan(platform="test", routes=[ci, mixed_root], host_scopes=[HostScope("s", ["example.com"])])
        emit(plan, EmitOptions(), Report("test", "synthetic"))
        self.assertTrue(mixed_root.refusals)
        # String-prefix divergence: closed exact /api must still guard/report mixed ["example.com", "*.example.com"] "/".
        api = RouteSpec(ref="api", name="api", hosts=["example.com"], kind="prefix", path="/api",
                        prefix_semantics="string", protocols=frozenset({"http"}),
                        backend=BackendRef("http", "a.internal", 80))
        mixed_broad = RouteSpec(ref="mb", name="mb", hosts=["example.com", "*.example.com"], kind="prefix", path="/",
                                protocols=frozenset({"http"}), backend=BackendRef("http", "b.internal", 80))
        report = Report("test", "synthetic")
        emit(Plan(platform="test", routes=[api, mixed_broad], host_scopes=[HostScope("s", ["example.com"])]),
             EmitOptions(), report)
        self.assertIn("prefix-divergence", {c.code for c in report.caveats})
        # Mixed string-prefix /api must guard exact regex /api.* on example.com (both share tier 0 on example.com).
        mixed_api = RouteSpec(ref="mapi", name="mapi", hosts=["example.com", "*.example.com"], kind="prefix",
                              path="/api", prefix_semantics="string", protocols=frozenset({"http"}),
                              backend=BackendRef("http", "a.internal", 80))
        exact_rx = RouteSpec(ref="rx", name="rx", hosts=["example.com"], kind="regex", path="/api.*",
                             protocols=frozenset({"http"}), backend=BackendRef("http", "b.internal", 80))
        report2 = Report("test", "synthetic")
        result2 = emit(Plan(platform="test", routes=[mixed_api, exact_rx]), EmitOptions(), report2)
        self.assertGreaterEqual(result2.stats["prefix_guards"], 1)

    def test_over_100_hosts_route_chunks_cleanly_and_unchunkable_poisons(self):
        from ferrum_migration.model import HostScope

        # Chunkable 105 exact hosts with a HostScope: refused placeholders and scope closures stay <= 100 hosts each,
        # without poisoning an unrelated catch-all or a more-specific route.
        many = [f"h{i}.example.test" for i in range(105)]
        bad = RouteSpec(ref="many", name="many", hosts=many, kind="prefix", path="/api",
                        protocols=frozenset({"http"}), backend=BackendRef("http", "a.internal", 80))
        sub = RouteSpec(ref="one", name="one", hosts=["h0.example.test"], kind="prefix", path="/api/sub",
                        protocols=frozenset({"http"}), backend=BackendRef("http", "b.internal", 80))
        catch_all = RouteSpec(ref="root", name="root", hosts=[], kind="prefix", path="/",
                              protocols=frozenset({"http"}), backend=BackendRef("http", "c.internal", 80))
        plan = Plan(platform="test", routes=[bad, sub, catch_all], host_scopes=[HostScope("many-scope", many, None)])
        result = emit(plan, EmitOptions(), Report("test", "synthetic"))
        self.assertTrue(bad.refusals)
        self.assertFalse(sub.refusals)
        self.assertFalse(catch_all.refusals)
        for proxy in result.config["proxies"]:
            self.assertLessEqual(len(proxy.get("hosts", [])), util.MAX_HOSTS_PER_PROXY)

        # Unchunkable single ambiguous wildcard component (>100 mutually overlapping wildcards): poisons overlapping route
        # instead of emitting an invalid >100-host proxy.
        nested = ["*.example.test"] + [f"*.s{i}.example.test" for i in range(101)]
        bad_nested = RouteSpec(ref="nested", name="nested", hosts=nested, kind="prefix", path="/api",
                               protocols=frozenset({"http"}), backend=BackendRef("http", "a.internal", 80))
        overlap = RouteSpec(ref="ov", name="ov", hosts=["a.s0.example.test"], kind="prefix", path="/api/sub",
                            protocols=frozenset({"http"}), backend=BackendRef("http", "b.internal", 80))
        result2 = emit(Plan(platform="test", routes=[bad_nested, overlap]), EmitOptions(), Report("test", "synthetic"))
        self.assertTrue(bad_nested.refusals)
        self.assertTrue(overlap.refusals)
        for proxy in result2.config["proxies"]:
            self.assertLessEqual(len(proxy.get("hosts", [])), util.MAX_HOSTS_PER_PROXY)

    def test_identical_mixed_hosts_and_wildcard_suffix_precedence(self):
        # Identical mixed exact + wildcard hosts: witness-based tiers must not produce impossible (0, 1)/(1, 0) pairs.
        mixed = ["api.example.com", "*.example.com"]
        self.assertEqual(matching.overlapping_tier_pairs(mixed, mixed), {(0, 0), (1, 1)})
        exact_api = RouteSpec(ref="a", name="a", hosts=mixed, kind="exact", path="/api")
        root = RouteSpec(ref="b", name="b", hosts=mixed, kind="prefix", path="/")
        self.assertIs(matching.ferrum_prefers(exact_api, root), True)
        # Within wildcard prefix class, longer wildcard suffix wins over longer path prefix (router_cache.rs:2146).
        broad_long = RouteSpec(ref="bl", name="bl", hosts=["*.example.test"], kind="prefix", path="/api/private")
        narrow_short = RouteSpec(ref="ns", name="ns", hosts=["*.sub.example.test"], kind="prefix", path="/api")
        self.assertIs(matching.ferrum_prefers(broad_long, narrow_short), False)
        self.assertIs(matching.ferrum_prefers(narrow_short, broad_long), True)

    def test_wildcard_conflict_chunking_preserves_narrower_wildcard_without_pruning(self):
        # Opus P1-3: merging conflicting wildcards (>100 total hosts) must NOT drop *.a.example.test, because a live
        # route on *.a.example.test / would otherwise beat a *.example.test /api placeholder in Ferrum.
        hosts_1 = ["*.example.test"] + [f"a{i}.other.test" for i in range(60)]
        hosts_2 = ["*.a.example.test"] + [f"b{i}.other.test" for i in range(60)]
        r1 = RouteSpec(ref="r1", name="r1", hosts=hosts_1, kind="prefix", path="/api",
                       protocols=frozenset({"http"}), backend=BackendRef("http", "a.internal", 80))
        r2 = RouteSpec(ref="r2", name="r2", hosts=hosts_2, kind="prefix", path="/api",
                       protocols=frozenset({"http"}), backend=BackendRef("http", "b.internal", 80))
        live = RouteSpec(ref="live", name="live", hosts=hosts_2, kind="prefix", path="/",
                         protocols=frozenset({"http"}), backend=BackendRef("http", "c.internal", 80))
        result = emit(Plan(platform="test", routes=[r1, r2, live]), EmitOptions(), Report("test", "synthetic"))
        refused_api = [p for p in result.config["proxies"]
                       if p.get("listen_path") == "/api" and p["labels"].get("ferrum-migration/status") == "refused"]
        all_refused_hosts = [h for p in refused_api for h in p.get("hosts", [])]
        self.assertIn("*.example.test", all_refused_hosts)
        self.assertIn("*.a.example.test", all_refused_hosts)
        # Both overlapping wildcards must stay in the same chunk so Ferrum does not reject them as ambiguous.
        same_chunk = any("*.example.test" in p.get("hosts", []) and "*.a.example.test" in p.get("hosts", [])
                         for p in refused_api)
        self.assertTrue(same_chunk)
        for proxy in result.config["proxies"]:
            self.assertLessEqual(len(proxy.get("hosts", [])), util.MAX_HOSTS_PER_PROXY)

    def test_host_only_conflict_chunking_preserves_exact_under_wildcard(self):
        hosts_1 = ["*.example.test"] + [f"a{i}.other.test" for i in range(60)]
        hosts_2 = ["api.example.test"] + [f"b{i}.other.test" for i in range(60)]
        r1 = RouteSpec(ref="r1", name="r1", hosts=hosts_1, kind="hostonly", path=None,
                       protocols=frozenset({"http"}), backend=BackendRef("http", "a.internal", 80))
        r2 = RouteSpec(ref="r2", name="r2", hosts=hosts_2, kind="hostonly", path=None,
                       protocols=frozenset({"http"}), backend=BackendRef("http", "b.internal", 80))
        result = emit(Plan(platform="test", routes=[r1, r2]), EmitOptions(), Report("test", "synthetic"))
        host_only_proxies = [p for p in result.config["proxies"] if "listen_path" not in p]
        self.assertTrue(any("*.example.test" in p["hosts"] and "api.example.test" in p["hosts"]
                            for p in host_only_proxies))
        for proxy in result.config["proxies"]:
            self.assertLessEqual(len(proxy.get("hosts", [])), util.MAX_HOSTS_PER_PROXY)

    def test_string_prefix_divergence_scoped_guard_and_global_termination(self):
        # Opus P1 #2 + Sol P1 #2: a live string-prefix route (a.example.test /api with auth) next to a broader
        # catch-all / gets a host-scoped regex 404 guard on a.example.test without breaking other hosts on /.
        from ferrum_migration.model import PluginSpec
        auth_api = RouteSpec(ref="api", name="api", hosts=["a.example.test"], kind="prefix", path="/api",
                             protocols=frozenset({"http"}), backend=BackendRef("http", "api.internal", 80),
                             plugins=[PluginSpec("key_auth", {"key_location": ["header:apikey"]}, "api")],
                             report_prefix_siblings=True)
        pub_root = RouteSpec(ref="root", name="root", hosts=[], kind="prefix", path="/",
                             protocols=frozenset({"http"}), backend=BackendRef("http", "pub.internal", 80))
        report = Report("test", "synthetic")
        result = emit(Plan(platform="test", routes=[auth_api, pub_root]), EmitOptions(), report)
        self.assertGreaterEqual(result.stats["prefix_guards"], 1)
        root_proxy = [p for p in result.config["proxies"] if p.get("listen_path") == "/"][0]
        self.assertEqual(root_proxy["plugins"], [])
        guard_proxies = [p for p in result.config["proxies"]
                         if p["labels"].get("ferrum-migration/status") == "prefix-guard"]
        self.assertEqual(len(guard_proxies), 1)
        self.assertEqual(guard_proxies[0]["hosts"], ["a.example.test"])
        self.assertEqual(guard_proxies[0]["listen_path"], "~/api.*")

        # Sol P1 #2: when an unconditional global request_termination governs the plan, do NOT attach scoped
        # divergence guards (a scoped request_termination would shadow the global termination in Ferrum).
        g_api = RouteSpec(ref="api", name="api", hosts=[], kind="prefix", path="/api",
                          protocols=frozenset({"http"}), backend=BackendRef("http", "api.internal", 80),
                          plugins=[PluginSpec("key_auth", {"key_location": ["header:apikey"]}, "api")])
        g_root = RouteSpec(ref="root", name="root", hosts=[], kind="prefix", path="/",
                           protocols=frozenset({"http"}), backend=BackendRef("http", "pub.internal", 80))
        g_term = PluginSpec("request_termination", {"status_code": 403, "message": "Closed"}, "global-403")
        g_res = emit(Plan(platform="test", routes=[g_api, g_root], global_plugins=[g_term]),
                     EmitOptions(), Report("test", "synthetic"))
        g_root_proxy = [p for p in g_res.config["proxies"] if p.get("listen_path") == "/"][0]
        self.assertEqual(g_root_proxy["plugins"], [])

    def test_oversized_conflict_collapse_also_refuses_outranking_higher_tier_live_route(self):
        # Sol P1 #1 + Opus P1 #1: when two conflicting routes at =/api form a >100-host ambiguous wildcard
        # component and collapse to a catch-all 503 placeholder, overlapping higher-tier live routes for ANY
        # member of the collapsed group (regardless of order or component) must also be failed closed.
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                r_a = RouteSpec(ref="ra", name="ra",
                                hosts=["*.example.test"] + [f"*.s{i}.example.test" for i in range(60)],
                                kind="exact", path="/api", protocols=frozenset({"http"}),
                                backend=BackendRef("http", "a.internal", 80))
                r_b = RouteSpec(ref="rb", name="rb",
                                hosts=[f"*.s{i}.example.test" for i in range(60, 120)],
                                kind="exact", path="/api", protocols=frozenset({"http"}),
                                backend=BackendRef("http", "b.internal", 80))
                r_c = RouteSpec(ref="rc", name="rc", hosts=["q.example.org"],
                                kind="exact", path="/api", protocols=frozenset({"http"}),
                                backend=BackendRef("http", "c.internal", 80))
                live_wild = RouteSpec(ref="live-wild", name="live-wild", hosts=["*.s0.example.test"],
                                      kind="prefix", path="/", protocols=frozenset({"http"}),
                                      backend=BackendRef("http", "pub1.internal", 80))
                live_exact = RouteSpec(ref="live-exact", name="live-exact", hosts=["q.example.org"],
                                       kind="prefix", path="/", protocols=frozenset({"http"}),
                                       backend=BackendRef("http", "pub2.internal", 80))
                routes = [r_b, r_a, r_c, live_wild, live_exact] if reverse else [r_a, r_b, r_c, live_wild, live_exact]
                report = Report("test", "synthetic")
                result = emit(Plan(platform="test", routes=routes), EmitOptions(), report)
                self.assertTrue(live_wild.refusals)
                self.assertTrue(live_exact.refusals)
                self.assertIn("conflict-collapse", {c.code for c in report.caveats})
                for proxy in result.config["proxies"]:
                    self.assertLessEqual(len(proxy.get("hosts", [])), util.MAX_HOSTS_PER_PROXY)

    def test_500_byte_prefix_guard_falls_back_and_cors_rejects_padded_origin(self):
        from ferrum_migration.sources.common import cors_config

        long_prefix = "/" + "a" * 499  # 500 bytes: ~/aaa...* would be 503 bytes > 500
        long_route = RouteSpec(ref="long", name="long", hosts=["a.example.test"], kind="prefix", path=long_prefix,
                               protocols=frozenset({"http"}), backend=BackendRef("http", "a.internal", 80),
                               report_prefix_siblings=True)
        root = RouteSpec(ref="root", name="root", hosts=[], kind="prefix", path="/",
                         protocols=frozenset({"http"}), backend=BackendRef("http", "b.internal", 80))
        res = emit(Plan(platform="test", routes=[long_route, root]), EmitOptions(), Report("test", "synthetic"))
        for proxy in res.config["proxies"]:
            lp = proxy.get("listen_path")
            if lp is not None:
                self.assertLessEqual(len(lp.encode("utf-8")), util.MAX_LISTEN_PATH_LENGTH)
        built, problem = cors_config([" https://example.test "])
        self.assertIsNone(built)
        self.assertIsNotNone(problem)

    def test_cors_switch_that_is_no_boolean_is_refused(self):
        from ferrum_migration.sources.common import cors_config

        for name in ("credentials", "preflight_continue", "private_network"):
            for value in ("false", "true", 0, 1, []):
                with self.subTest(name=name, value=value):
                    self.assertEqual(cors_config(["https://example.test"], **{name: value}),
                                     (None, f"{name} is not true or false"))
            for value in (True, False):
                self.assertIsNotNone(cors_config(["https://example.test"], **{name: value})[0])

    def test_termination_validation_global_and_edge_cases(self):
        from ferrum_migration.model import PluginSpec
        # 205 with non-empty body, reserved header, trailing whitespace, whitespace-only content_type,
        # newline in header name, and >1 MiB body all refused.
        for label, term in (
            ("205-body", {"status_code": 205, "body": "nonempty"}),
            ("reserved-hdr", {"status_code": 200, "headers": {"Set-Cookie": "a=b"}, "body": ""}),
            ("ferrum-hdr", {"status_code": 200, "headers": {"X-Ferrum-Debug": "1"}, "body": ""}),
            ("dup-hdr", {"status_code": 200, "headers": {"X-A": "1", "x-a": "2"}, "body": ""}),
            ("newline-hdr", {"status_code": 200, "headers": {"X-Demo\n": "1"}, "body": ""}),
            ("trailing-ws", {"status_code": 302, "headers": {"location": "https://a.test/ "}, "body": ""}),
            ("blank-ct", {"status_code": 200, "content_type": "   ", "body": "ok"}),
            ("oversized-1mib", {"status_code": 200, "content_type": "text/plain", "body": "a" * (1024 * 1024)}),
        ):
            with self.subTest(case=label):
                r = RouteSpec(ref=label, name=label, hosts=["a.example.test"], kind="prefix", path="/r",
                              protocols=frozenset({"http"}), termination=term)
                emit(Plan(platform="test", routes=[r]), EmitOptions(), Report("test", "synthetic"))
                self.assertTrue(r.refusals)
        # Surrounding spaces on content_type are accepted (Ferrum trims OWS).
        ws_ct = RouteSpec(ref="ws-ct", name="ws-ct", hosts=["a.example.test"], kind="prefix", path="/ok",
                          protocols=frozenset({"http"}),
                          termination={"status_code": 200, "content_type": " text/plain ", "body": "ok"})
        emit(Plan(platform="test", routes=[ws_ct]), EmitOptions(), Report("test", "synthetic"))
        self.assertFalse(ws_ct.refusals)
        # Invalid global request_termination (including >1 MiB body) fails closed on all routes.
        for bad_global in (
            PluginSpec("request_termination", {"status_code": 205, "body": "nope"}, "global-term"),
            PluginSpec("request_termination", {"status_code": 200, "body": "a" * (1024 * 1024)}, "global-big"),
        ):
            route = RouteSpec(ref="ok", name="ok", hosts=["a.example.test"], kind="prefix", path="/ok",
                              protocols=frozenset({"http"}), backend=BackendRef("http", "a.internal", 80))
            report = Report("test", "synthetic")
            result = emit(Plan(platform="test", routes=[route], global_plugins=[bad_global]), EmitOptions(), report)
            self.assertTrue(route.refusals)
            self.assertIn("global-plugin-invalid", {c.code for c in report.caveats})
            self.assertFalse([p for p in result.config["plugin_configs"] if p["scope"] == "global"])

    def test_san_limits_and_dns_syntax_and_lone_surrogate_rejected(self):
        from ferrum_migration.errors import InputError
        from ferrum_migration.model import Target, TlsSpec, UpstreamSpec
        from ferrum_migration.safe_load import Limits, load_structured

        self.assertFalse(util.valid_backend_tls_san("api.example.com."))
        self.assertFalse(util.valid_backend_tls_san("-bad.example.com"))
        self.assertFalse(util.valid_backend_tls_san("a" * 64 + ".example.com"))
        self.assertFalse(util.valid_backend_tls_san("fe80::1%eth0"))
        self.assertFalse(util.valid_backend_tls_san("\u212a.internal"))  # Kelvin sign
        self.assertFalse(util.valid_backend_tls_sni("\u212a.internal"))
        self.assertEqual(util.backend_tls_san_kind("spiffe://trust.domain/ns/default/sa/app"), "URI")
        self.assertEqual(util.backend_tls_san_kind("10.0.0.1"), "IP_ADDRESS")
        self.assertEqual(util.backend_tls_san_kind("api.example.com"), "DNS")
        # 257 distinct SANs refused.
        up = UpstreamSpec(key="u", name="u", ref="u", targets=[Target("b.internal", 443, 1)],
                          tls=TlsSpec(verify=True, san_allow_list=[f"s{i}.example.test" for i in range(257)]))
        r = RouteSpec(ref="s", name="s", hosts=["b.example.test"], kind="prefix", path="/s",
                      protocols=frozenset({"http"}), backend=BackendRef("https", upstream_key="u"))
        emit(Plan(platform="test", routes=[r], upstreams={"u": up}), EmitOptions(), Report("test", "synthetic"))
        self.assertTrue(r.refusals)
        # Lone surrogate in JSON raises InputError instead of UnicodeEncodeError.
        with self.assertRaises(InputError):
            load_structured('{"key": "\\ud800"}', "json", Limits())

    def test_acl_drop_quarantines_consumer_and_cross_field_identity_collision_omitted(self):
        from ferrum_migration.model import ConsumerSpec
        # Dropping a >255-byte ACL group must quarantine the consumer so it cannot bypass a deny-list.
        c_acl = ConsumerSpec(ref="c-acl", key="c-acl", username="alice",
                             acl_groups=["é" * 130, "ok"], keyauth=["secret-key-at-least-16-chars"])
        # Cross-field identity collision: c2's custom_id equals c1's username.
        c1 = ConsumerSpec(ref="c1", key="c1", username="shared-id", keyauth=["key-one-at-least-16-chars"])
        c2 = ConsumerSpec(ref="c2", key="c2", username="bob", custom_id="shared-id",
                          keyauth=["key-two-at-least-16-chars"])
        # Consumer with >2 keys exceeds Ferrum's default per-type limit; keys withheld fail closed.
        c_many = ConsumerSpec(ref="c-many", key="c-many", username="carol",
                              keyauth=[f"synthetic-key-{i:04d}-long" for i in range(17)])
        # Consumer with a 3000-character multibyte key (<=4096 chars even though >4096 UTF-8 bytes) succeeds.
        c_mb = ConsumerSpec(ref="c-mb", key="c-mb", username="dave", keyauth=["é" * 3000])
        report = Report("test", "synthetic")
        result = emit(Plan(platform="test", consumers=[c_acl, c1, c2, c_many, c_mb]),
                      EmitOptions(include_secrets=True), report)
        by_name = {c["username"]: c for c in result.config["consumers"]}
        self.assertEqual(sorted(by_name), ["alice", "carol", "dave"])
        self.assertEqual(result.stats["consumers"], 3)
        self.assertEqual(result.stats["consumers"], result.config["resource_counts"]["consumers"])
        self.assertNotIn("credentials", by_name["alice"])
        self.assertNotIn("credentials", by_name["carol"])
        self.assertIn("credentials", by_name["dave"])
        self.assertIn("consumer-acl-groups", {c.code for c in report.caveats})
        self.assertIn("consumer-quarantined", {c.code for c in report.caveats})
        self.assertIn("consumer-identity-conflict", {c.code for c in report.caveats})
        self.assertIn("keyauth-limit", {c.code for c in report.caveats})

    def test_summary_consumers_matches_emitted_when_consumers_skipped(self):
        from ferrum_migration.model import ConsumerSpec
        valid = ConsumerSpec(ref="c-ok", key="c-ok", username="alice")
        invalid_username = ConsumerSpec(ref="c-bad", key="c-bad", username="bad\nname")
        conflict_a = ConsumerSpec(ref="c-dup-a", key="c-dup-a", username="dup")
        conflict_b = ConsumerSpec(ref="c-dup-b", key="c-dup-b", username="bob", custom_id="dup")
        report = Report("test", "synthetic")
        result = emit(Plan(platform="test", consumers=[valid, invalid_username, conflict_a, conflict_b]),
                      EmitOptions(), report)
        self.assertEqual([c["username"] for c in result.config["consumers"]], ["alice"])
        self.assertEqual(result.stats["consumers"], 1)
        self.assertEqual(result.config["resource_counts"]["consumers"], 1)
        self.assertIn("consumer-invalid", {c.code for c in report.caveats})
        self.assertIn("consumer-identity-conflict", {c.code for c in report.caveats})

    def test_conflict_merging_over_100_hosts_chunks_without_colliding_with_sibling(self):
        hosts_a = ["shared.example.test"] + [f"a{i}.example.test" for i in range(60)]
        hosts_b = ["shared.example.test"] + [f"b{i}.example.test" for i in range(60)]
        r1 = RouteSpec(ref="r1", name="r1", hosts=hosts_a, kind="prefix", path="/api",
                       protocols=frozenset({"http"}), backend=BackendRef("http", "a.internal", 80))
        r2 = RouteSpec(ref="r2", name="r2", hosts=hosts_b, kind="prefix", path="/api",
                       protocols=frozenset({"http"}), backend=BackendRef("http", "b.internal", 80))
        sibling = RouteSpec(ref="sib", name="sib", hosts=["other.example.test"], kind="prefix", path="/api",
                            protocols=frozenset({"http"}), backend=BackendRef("http", "c.internal", 80))
        result = emit(Plan(platform="test", routes=[r1, r2, sibling]), EmitOptions(), Report("test", "synthetic"))
        self.assertFalse(sibling.refusals)
        placeholders = [p for p in result.config["proxies"] if p["labels"].get("ferrum-migration/status") == "refused"]
        self.assertEqual(len(placeholders), 2)
        for proxy in result.config["proxies"]:
            self.assertLessEqual(len(proxy.get("hosts", [])), util.MAX_HOSTS_PER_PROXY)
            self.assertTrue(proxy.get("hosts"))

    def test_termination_header_crlf_and_invalid_backend_san_refused(self):
        from ferrum_migration.model import Target, TlsSpec, UpstreamSpec
        bad_term = RouteSpec(ref="t", name="t", hosts=["a.example.test"], kind="prefix", path="/r",
                             protocols=frozenset({"http"}),
                             termination={"status_code": 302, "headers": {"location": "https://x\r\nBad: 1"}, "body": ""})
        up = UpstreamSpec(key="u", name="u", ref="u", targets=[Target("b.internal", 443, 1)],
                          tls=TlsSpec(verify=True, san_allow_list=["https://not-spiffe.example/id"]))
        bad_san = RouteSpec(ref="s", name="s", hosts=["b.example.test"], kind="prefix", path="/s",
                            protocols=frozenset({"http"}), backend=BackendRef("https", upstream_key="u"))
        emit(Plan(platform="test", routes=[bad_term, bad_san], upstreams={"u": up}), EmitOptions(),
             Report("test", "synthetic"))
        self.assertTrue(bad_term.refusals)
        self.assertTrue(bad_san.refusals)

    def test_consumer_byte_length_and_control_char_validation(self):
        from ferrum_migration.model import ConsumerSpec
        bad_cid = ConsumerSpec(ref="c1", key="c1", username="alice", custom_id="bad\nid")
        bad_utf8 = ConsumerSpec(ref="c2", key="c2", username="é" * 130)  # 260 UTF-8 bytes > 255
        blank_acl = ConsumerSpec(ref="c3", key="c3", username="bob", custom_id="   ", acl_groups=["   ", "ok"])
        report = Report("test", "synthetic")
        result = emit(Plan(platform="test", consumers=[bad_cid, bad_utf8, blank_acl]), EmitOptions(), report)
        self.assertEqual([c["username"] for c in result.config["consumers"]], ["bob"])
        self.assertNotIn("custom_id", result.config["consumers"][0])
        self.assertEqual(result.config["consumers"][0]["acl_groups"], ["ok"])

    def test_trailing_slash_guard_is_computed_per_host_and_fails_closed_on_wildcard_overlap(self):
        prefix_r = RouteSpec(ref="p", name="p", hosts=["a.example.test", "b.example.test"], kind="prefix",
                             path="/api/", protocols=frozenset({"http"}),
                             backend=BackendRef("http", "p.internal", 80))
        exact_a = RouteSpec(ref="ea", name="ea", hosts=["a.example.test"], kind="exact", path="/api",
                            protocols=frozenset({"http"}), backend=BackendRef("http", "ea.internal", 80))
        result, _ = run([prefix_r, exact_a])
        assert_structurally_valid(self, result.config)
        exact_proxies = [p for p in result.config["proxies"] if p.get("listen_path") == "=/api"]
        self.assertEqual(len(exact_proxies), 2)
        guard = next(p for p in exact_proxies if p["labels"].get("ferrum-migration/status") == "exact-guard")
        self.assertEqual(guard["hosts"], ["b.example.test"])
        # Overlapping narrower wildcard exact route blocks a valid bare-path guard -> fail closed with diagnostic.
        w_prefix = RouteSpec(ref="wp", name="wp", hosts=["*.example.test"], kind="prefix", path="/api/",
                             protocols=frozenset({"http"}), backend=BackendRef("http", "wp.internal", 80))
        w_exact = RouteSpec(ref="we", name="we", hosts=["*.sub.example.test"], kind="exact", path="/api",
                            protocols=frozenset({"http"}), backend=BackendRef("http", "we.internal", 80))
        w_res, w_rep = run([w_prefix, w_exact])
        assert_structurally_valid(self, w_res.config)
        self.assertIn("trailing-slash-guard-conflict", codes(w_rep, "error"))
        wp_proxy = next(p for p in w_res.config["proxies"] if p.get("listen_path") == "/api")
        self.assertEqual(wp_proxy["labels"]["ferrum-migration/status"], "refused")

    def test_colliding_nested_wildcard_scope_labels_both_report_diagnostics(self):
        from ferrum_migration.model import HostScope
        plan = Plan(
            platform="envoy",
            routes=[
                route("r1", "/a", hosts=["*.one.example.test"]),
                route("r2", "/b", hosts=["*.two.example.test"]),
                route("r3", "/c", hosts=["*.sub.one.example.test"]),
                route("r4", "/d", hosts=["*.sub.two.example.test"]),
            ],
            host_scopes=[
                HostScope("shared-label", ["*.one.example.test"]),
                HostScope("shared-label", ["*.two.example.test"]),
                HostScope("inner-1", ["*.sub.one.example.test"]),
                HostScope("inner-2", ["*.sub.two.example.test"]),
            ],
        )
        report = Report("envoy", "synthetic")
        result = emit(plan, EmitOptions(), report)
        assert_structurally_valid(self, result.config)
        nested_errs = [c for c in report.caveats if c.code == "nested-wildcard-scope"]
        self.assertEqual(len(nested_errs), 2)

    def test_catchall_named_slot_conflict_fails_close_outranking_named_route(self):
        # Catch-all =/admin conflicts with named app.example.test =/admin (403) and collapses to a catch-all 503.
        # Because Ferrum checks the exact host tier first, app.example.test's '/' route must also fail closed so
        # /admin on app.example.test cannot bypass the 403 to the backend. Disjoint /public stays live.
        ca_admin = RouteSpec(ref="ca-admin", name="ca-admin", hosts=[], kind="exact", path="/admin",
                             protocols=frozenset({"http"}), backend=BackendRef("http", "ca.internal", 80))
        named_deny = RouteSpec(ref="named-deny", name="named-deny", hosts=["app.example.test"], kind="exact",
                               path="/admin", protocols=frozenset({"http"}),
                               termination={"status_code": 403, "body": "denied"})
        named_root = RouteSpec(ref="named-root", name="named-root", hosts=["app.example.test"], kind="prefix",
                               path="/", protocols=frozenset({"http"}),
                               backend=BackendRef("http", "app.internal", 80))
        named_pub = RouteSpec(ref="named-pub", name="named-pub", hosts=["app.example.test"], kind="prefix",
                              path="/public", protocols=frozenset({"http"}),
                              backend=BackendRef("http", "pub.internal", 80))
        result, report = run([ca_admin, named_deny, named_root, named_pub])
        assert_structurally_valid(self, result.config)
        self.assertIn("conflict-collapse", codes(report, "error"))
        root_p = next(p for p in result.config["proxies"] if p.get("listen_path") == "/")
        self.assertEqual(root_p["labels"]["ferrum-migration/status"], "refused")
        pub_p = next(p for p in result.config["proxies"] if p.get("listen_path") == "/public")
        self.assertEqual(pub_p["labels"]["ferrum-migration/status"], "migrated")

    def test_off_protocol_narrower_wildcard_multi_alias_and_refused_slot_isolation(self):
        from ferrum_migration.model import HostScope
        # 1. Plaintext narrower wildcard '/' must not shadow live HTTPS broader wildcard '/api'.
        r_plain = route("plain", "/", hosts=["*.sub.example.test"], protocols=PLAINTEXT)
        r_https = route("https", "/api", hosts=["*.example.test"], requires_tls=True, protocols=HTTPS)
        res1, _ = run([r_plain, r_https], tls_only=True)
        assert_structurally_valid(self, res1.config)
        self.assertEqual([p.get("listen_path") for p in res1.config["proxies"]], ["/api"])

        # 2. Plaintext multi-alias =/extra [a, b] where only 'a' has an HTTPS scope must still be dropped so 'b'
        # reaches the live HTTPS catch-all '/'.
        plan2 = Plan(
            platform="envoy",
            routes=[
                route("p-extra", "/extra", kind="exact", hosts=["a.example.test", "b.example.test"],
                      protocols=PLAINTEXT),
                route("h-a", "/app", hosts=["a.example.test"], requires_tls=True, protocols=HTTPS),
                route("h-ca", "/", hosts=[], requires_tls=True, protocols=HTTPS),
            ],
            host_scopes=[HostScope("a-https", ["a.example.test"], None, protocols=HTTPS)],
        )
        res2 = emit(plan2, EmitOptions(tls_only=True), Report("envoy", "synthetic"))
        assert_structurally_valid(self, res2.config)
        self.assertFalse(any(p.get("listen_path") == "=/extra" for p in res2.config["proxies"]))
        ca2 = next(p for p in res2.config["proxies"] if p.get("listen_path") == "/")
        self.assertEqual(ca2["labels"]["ferrum-migration/status"], "migrated")

        # 2b. Without a closed HostScope (Traefik/Kong), a live HTTPS route on a.example.test /app must NOT keep a
        # plaintext =/private placeholder that would shadow the live HTTPS catch-all '/'.
        res2b, _ = run([
            route("p-priv", "/private", kind="exact", hosts=["a.example.test"], protocols=PLAINTEXT),
            route("h-app", "/app", hosts=["a.example.test"], requires_tls=True, protocols=HTTPS),
            route("h-ca", "/", hosts=[], requires_tls=True, protocols=HTTPS),
        ], tls_only=True)
        assert_structurally_valid(self, res2b.config)
        self.assertFalse(any(p.get("listen_path") == "=/private" for p in res2b.config["proxies"]))
        self.assertEqual(next(p for p in res2b.config["proxies"] if p.get("listen_path") == "/")["labels"][
            "ferrum-migration/status"], "migrated")

        # 2c. Trailing-slash off-protocol interactions: plaintext named /api/ must not shadow HTTPS catch-all =/api,
        # and plaintext catch-all =/api must not block the bare-path guard of live HTTPS named /api/.
        res2c, _ = run([
            route("p-ts", "/api/", hosts=["plain.example.test"], protocols=PLAINTEXT),
            route("h-ex", "/api", kind="exact", hosts=[], requires_tls=True, protocols=HTTPS),
        ], tls_only=True)
        assert_structurally_valid(self, res2c.config)
        self.assertEqual([p.get("listen_path") for p in res2c.config["proxies"]], ["=/api"])

        res2d, _ = run([
            route("p-ex", "/api", kind="exact", hosts=[], protocols=PLAINTEXT),
            route("h-ts", "/api/", hosts=["app.example.test"], requires_tls=True, protocols=HTTPS),
        ], tls_only=True)
        assert_structurally_valid(self, res2d.config)
        api_p = next(p for p in res2d.config["proxies"] if p.get("listen_path") == "/api")
        self.assertEqual(api_p["labels"]["ferrum-migration/status"], "migrated")
        bare_p = next(p for p in res2d.config["proxies"] if p.get("listen_path") == "=/api")
        self.assertEqual(bare_p["hosts"], ["app.example.test"])
        self.assertEqual(bare_p["labels"]["ferrum-migration/status"], "exact-guard")

        # 3. Plaintext catch-all =/admin must not merge with an already-refused HTTPS named =/admin and take down
        # the live HTTPS named '/' route.
        p_ca = route("p-ca", "/admin", kind="exact", hosts=[], protocols=PLAINTEXT)
        h_ref = route("h-ref", "/admin", kind="exact", hosts=["app.example.test"], requires_tls=True,
                      protocols=HTTPS, refusals=["unsupported policy"])
        h_live = route("h-live", "/", hosts=["app.example.test"], requires_tls=True, protocols=HTTPS)
        res3, _ = run([p_ca, h_ref, h_live], tls_only=True)
        assert_structurally_valid(self, res3.config)
        root3 = next(p for p in res3.config["proxies"] if p.get("listen_path") == "/")
        self.assertEqual(root3["labels"]["ferrum-migration/status"], "migrated")
        admin3 = next(p for p in res3.config["proxies"] if p.get("listen_path") == "=/admin")
        self.assertEqual(admin3["hosts"], ["app.example.test"])
        self.assertEqual(admin3["labels"]["ferrum-migration/status"], "refused")


if __name__ == "__main__":
    unittest.main()
