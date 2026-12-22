"""Runs the agent-launcher tests under .agents/skills with this suite.

Run: python -m unittest discover -s tests -v

Discovery does not reach hidden directories, so each file runs in its own
interpreter. They use stub executables only: no agent CLI is started and no
model request is made.
"""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

SKILLS = Path(__file__).resolve().parents[1] / ".agents" / "skills"


class AgentLauncherTests(unittest.TestCase):
    def test_launcher_suites_pass(self) -> None:
        suites = sorted([*SKILLS.glob("*/test_*.py"), *SKILLS.glob("*/scripts/test_*.py")])
        self.assertIn(SKILLS / "_lib" / "test_worktree_isolation.py", suites)
        for suite in suites:
            with self.subTest(suite=str(suite.relative_to(SKILLS))):
                result = subprocess.run(
                    [sys.executable, "-I", str(suite)],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
