"""Tyk endpoint patterns as Ferrum conditions, compared with a direct model of Tyk's own matching."""

import itertools
import re
import sys
import unittest

from helpers import SRC

if SRC not in sys.path:
    sys.path.insert(0, SRC)

from ferrum_migration.sources.tyk_endpoints import (MAX_LIST, MAX_NODES, MAX_REGEX_BYTES, Matcher, PathReader, PathSet,
                                                    PatternProblem, condition, condition_problem, covers,
                                                    dispatch_matches, may_overlap)


def tyk_matches(pattern, path, listen, *, start, end, ignore_case=False, full_path=True):
    """Whether Tyk Gateway applies an entry to a request path (written from its documented steps, not from ours)."""
    expression = re.sub(r"\{[^}]*\}", "([^/]+)", pattern)
    expression = expression.replace("/*/", "/[^/]+/").replace("/*", "/.*")
    if start and expression.startswith("/"):
        expression = "^" + expression
    if end and not expression.endswith("$"):
        expression += "$"
    stripped = path[len(listen):] if path.startswith(listen) else path
    stripped = stripped if stripped.startswith("/") else "/" + stripped
    return any(re.search(expression, candidate, re.IGNORECASE if ignore_case else 0)
               for candidate in ((stripped, path) if full_path else (stripped,)))


def tyk_grants(template, path, listen, *, values=None, start=False, end=False, ignore_case=False):
    """Whether an allow entry of a Tyk OAS definition (5.17) opens a path: the entry matches, and the path is exactly the
    declared one, whose parameters fit their schema (``values``: the accepted ones)."""
    if not tyk_matches(template, path, listen, start=start, end=end, ignore_case=ignore_case, full_path=False):
        return False
    declared = "".join(f"(?P<{part[1:-1]}>[^/]+)" if part.startswith("{") else re.escape(part)
                       for part in re.split(r"(\{[^}]*\})", template))
    found = re.fullmatch(declared + "/?", path[len(listen):], re.IGNORECASE if ignore_case else 0)
    return found is not None and all(value in (values or {}).get(name, [value])
                                     for name, value in found.groupdict().items())


def node_matches(node, method, path):
    """Ferrum's evaluation of a trigger node (Edge ``src/config/plugin_trigger.rs``)."""
    (kind, value), = node.items()
    if kind == "all":
        return all(node_matches(child, method, path) for child in value)
    if kind == "any":
        return any(node_matches(child, method, path) for child in value)
    if kind == "not":
        return not node_matches(value, method, path)
    (field, wanted), = value.items()
    if field == "method":
        return method in wanted
    if field == "protocol":
        return "http" in wanted  # The requests in these tests are plain ones, never WebSocket upgrades.
    fold = wanted.get("case_insensitive", False)
    if "regex" in wanted:
        return re.fullmatch(wanted["regex"], path, re.IGNORECASE if fold else 0) is not None
    subject = path.casefold() if fold else path
    if "exact" in wanted:
        return subject in [item.casefold() if fold else item for item in wanted["exact"]]
    return any(subject.startswith(item.casefold() if fold else item) for item in wanted["prefix"])


class PathReaderTest(unittest.TestCase):
    PATTERNS = ("/items", "/items/", "/items/{id}", "/items/{id}/parts", "/items/*", "/items/*/parts", "/*", "/",
                "^/items$", "/items$", "/items/[0-9]+", "/v[12]/x", "items", "/{a}/{b}", "/api/items", "/a.b",
                "/a\\.b", "/x+y", "", "^", "$", "^$")
    TAILS = ("", "/", "/items", "/items/", "/items/7", "/items/7/parts", "/items/7/parts/8", "/itemsx", "/x/items",
             "/ITEMS", "/v1/x", "/v3/x", "/api/items", "/a.b", "/axb", "/x/y", "/x+y", "/xxy")

    def test_every_pattern_selects_the_requests_tyk_selects(self):
        checked = 0
        for listen, start, end, fold, full in itertools.product(("/api", "/api/", "/"), *[(False, True)] * 4):
            base = listen.rstrip("/")
            reader = PathReader((base,), start, end, bare_path_served=listen != "/api/")
            for pattern in self.PATTERNS:
                paths = reader.read(pattern, ignore_case=fold, full_path=full)
                for tail in self.TAILS:
                    path = base + tail or "/"
                    if listen == "/api/" and path == "/api":
                        continue  # Tyk does not serve the bare path here.
                    expected = tyk_matches(pattern, path, listen, start=start, end=end, ignore_case=fold, full_path=full)
                    found = any(item.contains(path) for item in paths)
                    self.assertEqual(found, expected, (listen, pattern, path, start, end, fold, full))
                    node = condition([Matcher(paths, frozenset({"GET"}))])
                    if node is not None:
                        self.assertIsNone(condition_problem(node))
                        self.assertEqual(node_matches(node, "GET", path), expected, (listen, pattern, path))
                        self.assertFalse(node_matches(node, "POST", path))
                    checked += 1
        self.assertGreater(checked, 10_000)

    def test_a_granted_operation_is_exact(self):
        reader = PathReader(("/api",), False, False)
        paths = reader.read("/items/{id}", full_path=False, exact=True, parameters={"id": "[0-9]+"})
        for path, expected in (("/api/items/7", True), ("/api/items/7/", True), ("/api/items/x", False),
                               ("/api/items/7/parts", False), ("/api/x/items/7", False), ("/items/7", False)):
            self.assertEqual(any(item.contains(path) for item in paths), expected, path)
        anchored = PathReader(("/api",), True, True).read("/items", full_path=False, exact=True)
        self.assertEqual(anchored, (PathSet("exact", ("/api/items",)),))

    def test_every_grant_opens_the_requests_tyk_opens(self):
        values = {"id": ["red", "blue"]}
        for start, end, fold in itertools.product(*[(False, True)] * 3):
            reader = PathReader(("/api",), start, end)
            for template in ("/v1.0", "/v1.0/{id}", "/p/{id}", "/p/{id}/x.y", "/{other}"):
                paths = reader.read(template, ignore_case=fold, full_path=False, exact=True, parameters={"id": "red|blue"})
                for tail in ("/v1.0", "/v1.0/", "/V1.0", "/v1X0", "/v1/0", "/v1.0/red", "/v1.0/green", "/V1.0/red", "/p/red",
                             "/P/red", "/p/RED", "/p/red/", "/p/redblue", "/p/red/x.y", "/p/red/xzy", "/p/(red|blue)",
                             "/p/red/more", "/x/p/red"):
                    expected = tyk_grants(template, "/api" + tail, "/api", values=values, start=start, end=end,
                                          ignore_case=fold)
                    self.assertEqual(any(item.contains("/api" + tail) for item in paths), expected,
                                     (template, tail, start, end, fold))

    def test_expressions_stay_below_the_compiled_size_ferrum_accepts(self):
        reader = PathReader(("/api",), True, True)
        for pattern in (r"/\w+", r"/\w+/\d+/{id}", "/{id}" * 30):
            self.assertEqual(len(reader.read(pattern, ignore_case=True)), 1)
        for pattern in (r"/\w+/\w+", "/*" * 80, r"/\d" * 13):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(PatternProblem, "compiled"):
                reader.read(pattern)
        # Entries share an expression only while the sum stays below the limit.
        matchers = [Matcher(reader.read(rf"/x{index}/\w+"), frozenset({"GET"})) for index in range(20)]
        node = condition(matchers)
        self.assertIsNone(condition_problem(node))
        self.assertEqual(len(node["all"][1]["any"]), 20)

    def test_grants_that_text_and_expression_read_differently_are_refused(self):
        reader = PathReader(("/api",), False, False)
        for template in ("/a+b", "/a(b)", "/a%20b", "/a$b", "/caf\u00e9"):
            with self.subTest(template=template), self.assertRaises(PatternProblem):
                reader.read(template, exact=True)
        self.assertEqual(reader.read("items", exact=True), ())

    def test_an_empty_pattern_matches_everything(self):
        for anchors in ((False, False), (True, True)):
            self.assertEqual(PathReader(("/api",), *anchors).read(""), (PathSet("prefix", ("/",)),))
        self.assertEqual(PathReader(("/api",), True, True).read("^$"), ())
        everything = Matcher((PathSet("prefix", ("/",)),))
        self.assertTrue(covers(everything, Matcher((PathSet("regex", ("/a/[^/]+",), True),), frozenset({"GET"}))))

    def test_patterns_without_a_safe_reading_are_refused(self):
        reader = PathReader(("/api",), True, True)
        for pattern in (None, 7, ["/a"], "/a|/b", "/a$b", "/a(^b)", "/a(?=b)", "/a[", "/" + "a{2}" * 200):
            with self.subTest(pattern=str(pattern)[:20]), self.assertRaises(PatternProblem) as caught:
                reader.read(pattern)
            self.assertNotIn("a|", str(caught.exception))


class ConditionTest(unittest.TestCase):
    @staticmethod
    def exact(*paths, methods=None):
        return Matcher((PathSet("exact", paths),), None if methods is None else frozenset(methods))

    def test_relations_err_on_the_side_of_overlap(self):
        items = Matcher((PathSet("regex", ("/api/items/([^/]+)",)),), frozenset({"GET"}))
        self.assertTrue(may_overlap(items, self.exact("/api/items/7")))
        self.assertFalse(may_overlap(items, self.exact("/api/items/7", methods=["POST"])))
        self.assertFalse(may_overlap(items, self.exact("/api/other")))
        self.assertTrue(may_overlap(items, Matcher((PathSet("prefix", ("/api/items/7/x",)),))))
        self.assertTrue(covers(items, self.exact("/api/items/7", methods=["GET"])))
        self.assertFalse(covers(items, self.exact("/api/items/7")))
        self.assertFalse(covers(self.exact("/API", methods=["GET"]),
                                Matcher((PathSet("exact", ("/API",), True),), frozenset({"GET"}))))

    def test_entries_are_merged_so_that_large_apis_fit(self):
        many = [self.exact(f"/api/r{index}", methods=[method]) for index in range(600) for method in ("GET", "POST")]
        node = condition(many)
        self.assertIsNone(condition_problem(node))
        self.assertTrue(node_matches(node, "GET", "/api/r599"))
        self.assertFalse(node_matches(node, "PUT", "/api/r599"))
        patterns = [Matcher((PathSet("regex", (f"/api/r{index}/[^/]+",)),)) for index in range(200)]
        node = condition(patterns)
        self.assertIsNone(condition_problem(node))
        self.assertTrue(node_matches(node, "GET", "/api/r150/x"))
        for item in node["any"]:
            self.assertLessEqual(len(item["match"]["path"]["regex"]), MAX_REGEX_BYTES)

    def test_a_condition_beyond_the_limits_is_reported(self):
        leaf = {"match": {"method": ["GET"]}}
        self.assertIsNone(condition_problem({"any": [leaf] * MAX_LIST}))
        self.assertIn("alternatives", condition_problem({"any": [leaf] * (MAX_LIST + 1)}))
        self.assertIn("nodes", condition_problem({"all": [{"any": [leaf] * MAX_LIST}] * (MAX_NODES // MAX_LIST)}))
        deep = {"match": {"method": ["GET"]}}
        for _level in range(9):
            deep = {"not": deep}
        self.assertIn("nested", condition_problem(deep))

    def test_dispatch_matches_keep_the_case_option(self):
        matcher = Matcher((PathSet("exact", ("/a",), True), PathSet("regex", ("/b/.*",), True)), frozenset({"GET"}))
        self.assertEqual(dispatch_matches(matcher), [
            {"methods": ["GET"], "uri": {"exact": "/a"}, "ignore_uri_case": True},
            {"methods": ["GET"], "uri": {"regex": "(?i)/b/.*"}}])


if __name__ == "__main__":
    unittest.main()
