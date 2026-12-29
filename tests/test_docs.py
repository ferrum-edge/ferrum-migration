import contextlib
import glob
import io
import json
import os
import re
import unittest

from helpers import ROOT, fixture_path

from ferrum_migration.cli import main

CELL_BORDER = re.compile(r"(?<!\\)\|")


class MarkdownTableTest(unittest.TestCase):
    def test_every_row_has_the_cells_of_its_header(self):
        # GitHub splits a row at every unescaped `|`, also inside a code span, and drops the cells past the header's.
        paths = glob.glob(os.path.join(ROOT, "*.md")) + glob.glob(os.path.join(ROOT, "docs", "*.md")) \
            + glob.glob(os.path.join(ROOT, "examples", "*.md"))
        self.assertIn(os.path.join(ROOT, "docs", "mappings.md"), paths)
        for path in paths:
            with open(path, encoding="utf-8") as handle:
                lines = handle.read().split("\n")
            fenced, expected = False, None
            for number, line in enumerate(lines, start=1):
                if line.lstrip().startswith("```"):
                    fenced = not fenced
                if fenced or not line.startswith("|"):
                    expected = None
                    continue
                cells = len(CELL_BORDER.findall(line.rstrip()))
                expected = cells if expected is None else expected
                with self.subTest(file=os.path.relpath(path, ROOT), line=number):
                    self.assertEqual(cells, expected)


class ExamplesTest(unittest.TestCase):
    """The outcomes ``examples/README.md`` describes."""

    ASSERTED = "--assert-traefik-input-includes-effective-controls"

    def _check(self, platform, name, *options):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
            code = main(["check", fixture_path(platform, name), "--from", platform, "--json", *options])
        report = json.loads(stdout.getvalue())
        errors = {caveat["code"] for caveat in report["caveats"] if caveat["severity"] == "error"}
        return code, report["summary"], errors

    def test_examples_that_migrate_every_route(self):
        for platform, name, options, expected_code, expected_errors in (
                ("nginx", "nginx.conf", (), 0, set()),
                ("traefik", "dynamic.toml", (self.ASSERTED,), 4, {"prefix-string-siblings"})):
            with self.subTest(example=name):
                code, summary, errors = self._check(platform, name, *options)
                self.assertEqual((code, errors), (expected_code, expected_errors))
                self.assertGreater(summary["source_routes"], 0)
                self.assertEqual(summary["migrated_routes"], summary["source_routes"])
                self.assertEqual((summary["refused_routes"], summary["fail_closed_placeholders"]), (0, 0))

    def test_examples_with_a_refused_route(self):
        for platform, name, options in (
                ("kong", "kong.yaml", ()), ("traefik", "dynamic.yaml", ()),
                ("traefik", "dynamic.yaml", (self.ASSERTED,)), ("traefik", "dynamic.toml", ()),
                ("envoy", "envoy.yaml", ()), ("istio", "istio.yaml", ()), ("tyk", "tyk.json", ())):
            with self.subTest(example=name, options=options):
                code, summary, _errors = self._check(platform, name, *options)
                self.assertEqual(code, 4)
                self.assertGreater(summary["refused_routes"], 0)
                self.assertGreater(summary["fail_closed_placeholders"], 0)


if __name__ == "__main__":
    unittest.main()
