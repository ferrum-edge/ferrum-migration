import glob
import os
import re
import unittest

from helpers import ROOT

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


if __name__ == "__main__":
    unittest.main()
