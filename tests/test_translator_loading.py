"""Translators are imported on demand: only the selected one, and none for informational commands."""

import io
import os
import pkgutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest import mock

from helpers import SRC, fixture_path

from ferrum_migration import sources
from ferrum_migration.cli import main

FIXTURES = {"kong": "kong.yaml", "nginx": "nginx.conf", "traefik": "dynamic.yaml", "envoy": "envoy.yaml",
            "istio": "istio.yaml", "tyk": "tyk.json"}
#: Modules of the package that are shared helpers, not translators.
HELPERS = {"common", "envoy_fields", "listener_tls", "object_fields", "tyk_endpoints", "tyk_fields", "tyk_middleware",
           "tyk_oas"}
# Runs the CLI with some modules made unimportable, then prints the package's loaded modules.
PROBE = """
import sys
for name in sys.argv.pop(1).split(","):
    if name:
        sys.modules["ferrum_migration.sources." + name] = None
from ferrum_migration.cli import main
code = main(sys.argv[1:])
loaded = [name for name, module in sys.modules.items() if module is not None and name.startswith("ferrum_migration.")]
print("\\nLOADED", *loaded)
sys.exit(code)
"""


def probe(blocked, *args):
    """``(exit code, stdout, stderr, loaded package modules)`` of the CLI in a fresh interpreter."""
    done = subprocess.run([sys.executable, "-c", PROBE, ",".join(blocked), *args], capture_output=True, text=True,
                          check=False, env={**os.environ, "PYTHONPATH": SRC})
    out, _, loaded = done.stdout.rpartition("\nLOADED")
    return done.returncode, out, done.stderr, {name.removeprefix("ferrum_migration.") for name in loaded.split()}


class TranslatorLoadingTest(unittest.TestCase):
    def test_every_translator_module_is_registered(self):
        modules = {module.name for module in pkgutil.iter_modules(sources.__path__)}
        self.assertEqual(modules - HELPERS, set(sources.DESCRIPTIONS))
        self.assertEqual(set(FIXTURES), set(sources.DESCRIPTIONS))
        for platform in sources.DESCRIPTIONS:
            self.assertTrue(callable(sources.load_translator(platform).translate))
        with self.assertRaises(ValueError):
            sources.load_translator("common")

    def test_sources_is_a_lazy_mapping(self):
        self.assertEqual(list(sources.SOURCES), list(sources.DESCRIPTIONS))
        self.assertEqual(len(sources.SOURCES), len(sources.DESCRIPTIONS))
        self.assertNotIn("common", sources.SOURCES)
        self.assertIsNone(sources.SOURCES.get("common"))
        self.assertEqual(set(sources.__all__), {"SOURCES", "DESCRIPTIONS"})
        script = ("import sys\nfrom ferrum_migration.sources import SOURCES\nassert 'nginx' in SOURCES\n"
                  "kong = SOURCES['kong']\n"
                  "print(kong.PLATFORM, *(n for n in SOURCES if 'ferrum_migration.sources.' + n in sys.modules))")
        done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True,
                              env={**os.environ, "PYTHONPATH": SRC})
        self.assertEqual(done.stdout.split(), ["kong", "kong"])

    def test_the_registry_is_importable_from_the_cli(self):
        script = ("import sys\nfrom ferrum_migration.cli import SOURCES\n"
                  "print(*SOURCES, any('ferrum_migration.sources.' + n in sys.modules for n in SOURCES))")
        done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True,
                              env={**os.environ, "PYTHONPATH": SRC})
        self.assertEqual(done.stdout.split(), [*sources.DESCRIPTIONS, "False"])

    def test_informational_commands_load_no_translator(self):
        for args in (("--version",), ("--help",), ("check", "--help"), ("platforms",)):
            with self.subTest(args=args):
                code, out, err, loaded = probe(sources.DESCRIPTIONS, *args)
                self.assertEqual((code, err), (0, ""))
                self.assertFalse(loaded & ({f"sources.{name}" for name in sources.DESCRIPTIONS} | {"ferrum", "writer"}))
                if args[0] in ("check", "platforms"):
                    for platform in sources.DESCRIPTIONS:
                        self.assertIn(platform, out)
        for flag in (sources.CONTROLS_ASSERTION_FLAG, sources.REAL_IP_ASSERTION_FLAG,
                     sources.BARE_ADDRESSES_ASSERTION_FLAG, sources.TYK_CLIENT_IP_ASSERTION_FLAG):
            self.assertIn(flag, probe((), "check", "--help")[1])

    def test_a_defect_in_another_translator_does_not_surface(self):
        for platform, name in FIXTURES.items():
            with self.subTest(platform=platform):
                others = [other for other in sources.DESCRIPTIONS if other != platform]
                args = ("check", fixture_path(platform, name), "--from", platform)
                code, out, err, loaded = probe(others, *args)
                self.assertIn(code, (0, 4), err)
                self.assertEqual((code, out, err), probe((), *args)[:3])
                self.assertEqual(loaded & {f"sources.{other}" for other in sources.DESCRIPTIONS},
                                 {f"sources.{platform}"})

    def test_a_defect_in_the_selected_translator_is_an_internal_error(self):
        with tempfile.TemporaryDirectory() as directory:
            out, err = os.path.join(directory, "out"), io.StringIO()
            with mock.patch.dict(sys.modules, {"ferrum_migration.sources.kong": None}), redirect_stderr(err):
                code = main(["convert", fixture_path("kong", "kong.yaml"), "--from", "kong", "--out", out])
            self.assertEqual(code, 1)
            self.assertIn("no output was written", err.getvalue())
            self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
