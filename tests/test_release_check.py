"""scripts/release_check.py: the tag, changelog and distribution gates of the release workflow."""

import contextlib
import hashlib
import importlib.util
import io
import os
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from helpers import ROOT

from ferrum_migration import __version__

_SPEC = importlib.util.spec_from_file_location("release_check", os.path.join(ROOT, "scripts", "release_check.py"))
release_check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(release_check)
ReleaseError = release_check.ReleaseError

CHANGELOG = """# Changelog

## [Unreleased]

### Added

- Something not released yet.

## [1.2.3] - 2026-01-02

### Fixed

- A fix.

## [1.2.2] - 2025-12-01

- Older.
"""

METADATA = """Metadata-Version: 2.4
Name: ferrum-migration
Version: {version}
Summary: test
License-Expression: PolyForm-Noncommercial-1.0.0
License-File: LICENSE
License-File: LICENSE-COMMERCIAL.md
Project-URL: Source, https://github.com/ferrum-edge/ferrum-migration
Classifier: {dev_status}
Requires-Python: >=3.11
Requires-Dist: PyYAML<7,>=6.0.1
Description-Content-Type: text/markdown

# readme
"""


def _default_dev_status(version: str) -> str:
    return ("Development Status :: 5 - Production/Stable"
            if int(version.split(".", 1)[0]) >= 1
            else "Development Status :: 4 - Beta")


def build_fake_dists(directory: Path, version: str, metadata: str = METADATA, wheel_modules=None,
                     sdist_modules=None, dev_status: str | None = None) -> None:
    modules = release_check.source_modules()
    wheel_modules = modules if wheel_modules is None else wheel_modules
    sdist_modules = modules if sdist_modules is None else sdist_modules
    status = _default_dev_status(version) if dev_status is None else dev_status
    rendered_metadata = metadata.format(version=version, dev_status=status)
    info = f"ferrum_migration-{version}.dist-info"
    with zipfile.ZipFile(directory / f"ferrum_migration-{version}-py3-none-any.whl", "w") as wheel:
        wheel.writestr(f"{info}/METADATA", rendered_metadata)
        wheel.writestr(f"{info}/entry_points.txt", "[console_scripts]\nferrum-migrate = ferrum_migration.cli:main\n")
        for name in ("LICENSE", "LICENSE-COMMERCIAL.md"):
            wheel.writestr(f"{info}/licenses/{name}", "license\n")
        for module in wheel_modules:
            wheel.writestr(module, "")
    prefix = f"ferrum_migration-{version}"
    with tarfile.open(directory / f"{prefix}.tar.gz", "w:gz") as sdist:
        members = {"PKG-INFO": rendered_metadata}
        for name in ("LICENSE", "LICENSE-COMMERCIAL.md", "README.md", "pyproject.toml"):
            members[name] = "x\n"
        for module in sdist_modules:
            members[f"src/{module}"] = ""
        for name, text in members.items():
            data = text.encode("utf-8")
            entry = tarfile.TarInfo(f"{prefix}/{name}")
            entry.size = len(data)
            sdist.addfile(entry, io.BytesIO(data))


class PackageVersionTest(unittest.TestCase):
    def test_reads_the_package_version_without_importing(self):
        self.assertEqual(release_check.package_version(), __version__)

    def test_rejects_non_strict_or_ambiguous_versions(self):
        for body in ('__version__ = "1.0.0rc1"\n', '__version__ = "01.0.0"\n', '__version__ = "1.0"\n',
                     '__version__ = VERSION\n', '__version__ = "1.0.0"\n__version__ = "1.0.1"\n', "x = 1\n"):
            with self.subTest(body=body), tempfile.TemporaryDirectory() as temp:
                init = Path(temp) / "src" / "ferrum_migration" / "__init__.py"
                init.parent.mkdir(parents=True)
                init.write_text(body, encoding="utf-8")
                with self.assertRaises(ReleaseError):
                    release_check.package_version(Path(temp))


class TagTest(unittest.TestCase):
    def test_accepts_exactly_v_plus_version(self):
        release_check.check_tag("v1.2.3", "1.2.3")
        release_check.check_tag("v0.10.0", "0.10.0")

    def test_rejects_other_tags(self):
        for tag in ("1.2.3", "v1.2.4", "v1.2.3-rc.1", "v1.2.3rc1", "v1.2.3+build", "v1.2", "v01.2.3",
                    "v1.2.3 ", "V1.2.3", "v1.2.3\n", "release-1.2.3"):
            with self.subTest(tag=tag), self.assertRaises(ReleaseError):
                release_check.check_tag(tag, "1.2.3")


class ChangelogTest(unittest.TestCase):
    def test_extracts_the_dated_section(self):
        self.assertEqual(release_check.changelog_section(CHANGELOG, "1.2.3"), "### Fixed\n\n- A fix.\n")
        self.assertEqual(release_check.changelog_section(CHANGELOG, "1.2.2"), "- Older.\n")

    def test_refuses_missing_undated_empty_or_duplicate_sections(self):
        cases = {
            "missing": (CHANGELOG, "9.9.9"),
            "undated": ("## [1.0.0]\n\n- x\n", "1.0.0"),
            "bad date": ("## [1.0.0] - soon\n\n- x\n", "1.0.0"),
            "impossible date": ("## [1.0.0] - 2026-02-30\n\n- x\n", "1.0.0"),
            "month 13": ("## [1.0.0] - 2026-13-01\n\n- x\n", "1.0.0"),
            "empty": ("## [1.0.0] - 2026-01-01\n\n## [0.9.0] - 2025-01-01\n\n- x\n", "1.0.0"),
            "duplicate": ("## [1.0.0] - 2026-01-01\n\n- a\n\n## [1.0.0] - 2026-01-02\n\n- b\n", "1.0.0"),
            "unreleased": (CHANGELOG, "Unreleased"),
            "untagged historical entry": (
                f"## [1.0.0] - 2026-01-01\n\nNever tagged.\n\n{release_check.UNTAGGED_MARKER}\n\n- x\n", "1.0.0"),
        }
        for label, (text, version) in cases.items():
            with self.subTest(label), self.assertRaises(ReleaseError):
                release_check.changelog_section(text, version)

    def test_untagged_marker_only_blocks_its_own_section(self):
        text = (f"## [1.0.1] - 2026-02-01\n\n- y\n\n## [1.0.0] - 2026-01-01\n\n{release_check.UNTAGGED_MARKER}\n"
                "\n- x\n")
        self.assertEqual(release_check.changelog_section(text, "1.0.1"), "- y\n")
        with self.assertRaises(ReleaseError):
            release_check.changelog_section(text, "1.0.0")

    def test_repository_changelog_cannot_release_the_untagged_0_1_0(self):
        # 0.1.0 was set in the source when PR #1 merged but never tagged; its section carries the marker, so a
        # v0.1.0 tag fails the release workflow's validate job. The next version gets its own section.
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("## [Unreleased]", text)
        self.assertIn(release_check.UNTAGGED_MARKER, text)
        with self.assertRaisesRegex(ReleaseError, "untagged historical entry"):
            release_check.changelog_section(text, "0.1.0")


class DistTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)

    def test_accepts_matching_dists(self):
        build_fake_dists(self.dir, "1.2.3")
        self.assertEqual(release_check.check_dists(self.dir, "1.2.3"),
                         ["ferrum_migration-1.2.3.tar.gz", "ferrum_migration-1.2.3-py3-none-any.whl"])

    def test_rejects_wrong_version_or_extra_files(self):
        build_fake_dists(self.dir, "1.2.3")
        with self.assertRaises(ReleaseError):
            release_check.check_dists(self.dir, "1.2.4")
        (self.dir / "SHA256SUMS").write_text("", encoding="utf-8")
        with self.assertRaises(ReleaseError):
            release_check.check_dists(self.dir, "1.2.3")

    def test_modules_must_match_the_source_package(self):
        modules = release_check.source_modules()
        self.assertIn("ferrum_migration/envprofile.py", modules)
        self.assertIn("ferrum_migration/sources/kong.py", modules)
        variants = {
            "wheel misses a module": {"wheel_modules": [m for m in modules if m != "ferrum_migration/envprofile.py"]},
            "wheel has an extra module": {"wheel_modules": modules + ["ferrum_migration/stray.py"]},
            "sdist misses a module": {"sdist_modules": [m for m in modules if m != "ferrum_migration/sources/kong.py"]},
        }
        for label, kwargs in variants.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as temp:
                build_fake_dists(Path(temp), "1.2.3", **kwargs)
                with self.assertRaisesRegex(ReleaseError, "modules differ"):
                    release_check.check_dists(Path(temp), "1.2.3")

    def test_rejects_wrong_metadata(self):
        bad = {
            "license": METADATA.replace("License-Expression: PolyForm-Noncommercial-1.0.0", "License-Expression: MIT"),
            "license file": METADATA.replace("License-File: LICENSE-COMMERCIAL.md\n", ""),
            "license classifier": METADATA.replace("Classifier: {dev_status}",
                                                   "Classifier: {dev_status}\nClassifier: License :: Free for non-commercial use"),
            "content type": METADATA.replace("text/markdown", "text/x-rst"),
            "urls": METADATA.replace("Project-URL: Source, https://github.com/ferrum-edge/ferrum-migration\n", ""),
            "version": METADATA.replace("Version: {version}", "Version: 0.0.1"),
            "dependency": METADATA.replace("Requires-Dist: PyYAML<7,>=6.0.1\n", ""),
        }
        for label, metadata in bad.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as temp:
                build_fake_dists(Path(temp), "1.2.3", metadata)
                with self.assertRaises(ReleaseError):
                    release_check.check_dists(Path(temp), "1.2.3")

    def test_dev_status_classifier_matches_major_version(self):
        with tempfile.TemporaryDirectory() as temp:
            build_fake_dists(Path(temp), "0.1.0", dev_status="Development Status :: 4 - Beta")
            release_check.check_dists(Path(temp), "0.1.0")
        with tempfile.TemporaryDirectory() as temp:
            build_fake_dists(Path(temp), "1.0.0", dev_status="Development Status :: 5 - Production/Stable")
            release_check.check_dists(Path(temp), "1.0.0")
        rejected = [
            ("1.0.0 with Beta", "1.0.0", METADATA, "Development Status :: 4 - Beta"),
            ("1.0.0 with Alpha", "1.0.0", METADATA, "Development Status :: 3 - Alpha"),
            ("1.0.0 missing dev status", "1.0.0", METADATA.replace("Classifier: {dev_status}\n", ""), ""),
            ("1.0.0 with Stable and Beta", "1.0.0",
             METADATA.replace("Classifier: {dev_status}",
                              "Classifier: Development Status :: 5 - Production/Stable\n"
                              "Classifier: Development Status :: 4 - Beta"), ""),
            ("0.1.0 with Stable", "0.1.0", METADATA, "Development Status :: 5 - Production/Stable"),
            ("0.1.0 with Mature", "0.1.0", METADATA, "Development Status :: 6 - Mature"),
            ("0.1.0 with arbitrary status", "0.1.0", METADATA, "Development Status :: 9 - Custom"),
            ("0.1.0 with duplicate preview", "0.1.0",
             METADATA.replace("Classifier: {dev_status}",
                              "Classifier: Development Status :: 3 - Alpha\n"
                              "Classifier: Development Status :: 4 - Beta"), ""),
        ]
        for label, ver, meta, status in rejected:
            with self.subTest(label), tempfile.TemporaryDirectory() as temp:
                build_fake_dists(Path(temp), ver, meta, dev_status=status)
                with self.assertRaises(ReleaseError):
                    release_check.check_dists(Path(temp), ver)


class RepoConsistencyTest(unittest.TestCase):
    def _write_repo(self, root: Path, version: str, classifiers: list[str],
                    pkg_commit: str, harness_commit: str, ci_commit: str,
                    harness_edge_ver: str = "0.9.21", ci_edge_ver: str = "v0.9.21",
                    step_mode: str = "valid", comment_out_ci: bool = False) -> None:
        init = root / "src" / "ferrum_migration" / "__init__.py"
        init.parent.mkdir(parents=True, exist_ok=True)
        init.write_text(f'__version__ = "{version}"\nFERRUM_EDGE_REFERENCE_COMMIT = "{pkg_commit}"\n',
                        encoding="utf-8")
        harness = root / "acceptance" / "harness" / "__init__.py"
        harness.parent.mkdir(parents=True, exist_ok=True)
        harness.write_text(f'FERRUM_EDGE_REFERENCE_COMMIT = "{harness_commit}"\n', encoding="utf-8")
        ferrum_py = root / "acceptance" / "harness" / "ferrum.py"
        ferrum_py.write_text(f'EXPECTED_FERRUM_VERSION = "{harness_edge_ver}"\n', encoding="utf-8")
        ci = root / ".github" / "workflows" / "ci.yml"
        ci.parent.mkdir(parents=True, exist_ok=True)
        prefix = "# " if comment_out_ci else ""
        valid_bin_step = (
            "      - name: Fetch binary\n"
            "        shell: bash\n"
            "        run: |\n"
            "          set -euo pipefail\n"
            '          bin_dir="$RUNNER_TEMP/ferrum-edge"\n'
            '          python scripts/release_check.py fetch-edge-binary --dest "$bin_dir" '
            '--version "$FERRUM_EDGE_VERSION" --asset "$FERRUM_EDGE_ASSET" --sha256 "$FERRUM_EDGE_SHA256"\n'
            '          echo "FERRUM_EDGE_BIN=$bin_dir/$FERRUM_EDGE_ASSET" >> "$GITHUB_ENV"\n'
        )
        valid_schema_step = (
            "      - name: Schema\n"
            "        shell: bash\n"
            "        env:\n"
            '          FERRUM_EDGE_REQUIRE_BIN: "1"\n'
            '          FERRUM_EDGE_REQUIRE_SRC: "1"\n'
            '          FERRUM_EDGE_REQUIRE_SYNTHETIC_CA: "1"\n'
            "        run: python -m unittest tests/test_ferrum_reference.py -v\n"
        )
        valid_fetch_step = (
            "      - name: Fetch\n"
            "        shell: bash\n"
            "        run: |\n"
            "          set -euo pipefail\n"
            '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
            '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
            '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
            '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
        )
        wf_extra = ""
        job_extra = ""
        asset_value = "ferrum-edge-linux-x86_64"
        prepend_bin = True
        append_schema = True
        if step_mode == "valid":
            step_yaml = valid_fetch_step
        elif step_mode == "missing_bin_step":
            prepend_bin = False
            step_yaml = valid_fetch_step
        elif step_mode == "bin_step_no_download":
            prepend_bin = False
            step_yaml = (
                "      - name: Fetch binary\n"
                "        shell: bash\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          bin_dir="$RUNNER_TEMP/ferrum-edge"\n'
                '          echo "$FERRUM_EDGE_SHA256  $FERRUM_EDGE_ASSET" | sha256sum -c -\n'
                '          echo "FERRUM_EDGE_BIN=$bin_dir/$FERRUM_EDGE_ASSET" >> "$GITHUB_ENV"\n'
                + valid_fetch_step
            )
        elif step_mode == "workflow_env_sha256":
            wf_extra = f"env:\n  FERRUM_EDGE_SHA256: {'1' * 64}\n"
            step_yaml = valid_fetch_step
        elif step_mode == "workflow_env_asset":
            wf_extra = "env:\n  FERRUM_EDGE_ASSET: ferrum-edge-linux-x86_64\n"
            step_yaml = valid_fetch_step
        elif step_mode == "bad_asset_name":
            asset_value = "evil/path"
            step_yaml = valid_fetch_step
        elif step_mode == "schema_missing_require_bin":
            append_schema = False
            step_yaml = (
                valid_fetch_step
                + "      - name: Schema\n"
                "        shell: bash\n"
                "        env:\n"
                '          FERRUM_EDGE_REQUIRE_SRC: "1"\n'
                '          FERRUM_EDGE_REQUIRE_SYNTHETIC_CA: "1"\n'
                "        run: python -m unittest tests/test_ferrum_reference.py -v\n"
            )
        elif step_mode == "schema_empty_edge_bin":
            append_schema = False
            step_yaml = (
                valid_fetch_step
                + "      - name: Schema\n"
                "        shell: bash\n"
                "        env:\n"
                '          FERRUM_EDGE_BIN: ""\n'
                '          FERRUM_EDGE_REQUIRE_BIN: "1"\n'
                '          FERRUM_EDGE_REQUIRE_SRC: "1"\n'
                '          FERRUM_EDGE_REQUIRE_SYNTHETIC_CA: "1"\n'
                "        run: python -m unittest tests/test_ferrum_reference.py -v\n"
            )
        elif step_mode == "schema_override_src_commit":
            append_schema = False
            step_yaml = (
                valid_fetch_step
                + "      - name: Schema\n"
                "        shell: bash\n"
                "        env:\n"
                f'          FERRUM_EDGE_SRC_COMMIT: "{"d" * 40}"\n'
                '          FERRUM_EDGE_REQUIRE_BIN: "1"\n'
                '          FERRUM_EDGE_REQUIRE_SRC: "1"\n'
                '          FERRUM_EDGE_REQUIRE_SYNTHETIC_CA: "1"\n'
                "        run: python -m unittest tests/test_ferrum_reference.py -v\n"
            )
        elif step_mode == "schema_missing_synthetic_ca":
            append_schema = False
            step_yaml = (
                valid_fetch_step
                + "      - name: Schema\n"
                "        shell: bash\n"
                "        env:\n"
                '          FERRUM_EDGE_REQUIRE_BIN: "1"\n'
                '          FERRUM_EDGE_REQUIRE_SRC: "1"\n'
                "        run: python -m unittest tests/test_ferrum_reference.py -v\n"
            )
        elif step_mode == "job_if_false":
            job_extra = "    if: false\n"
            step_yaml = valid_fetch_step
        elif step_mode == "job_continue_on_error":
            job_extra = "    continue-on-error: true\n"
            step_yaml = valid_fetch_step
        elif step_mode == "job_needs":
            job_extra = "    needs: [test]\n"
            step_yaml = valid_fetch_step
        elif step_mode == "job_defaults_workdir":
            job_extra = "    defaults:\n      run:\n        working-directory: /tmp\n"
            step_yaml = valid_fetch_step
        elif step_mode == "fetch_workdir":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                "        working-directory: /tmp\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
            )
        elif step_mode == "schema_step_disabled":
            append_schema = False
            step_yaml = (
                valid_fetch_step
                + "      - name: Schema\n"
                "        shell: bash\n"
                "        if: false\n"
                "        env:\n"
                '          FERRUM_EDGE_REQUIRE_SRC: "1"\n'
                "        run: python -m unittest tests/test_ferrum_reference.py -v\n"
            )
        elif step_mode == "schema_step_missing_require":
            append_schema = False
            step_yaml = (
                valid_fetch_step
                + "      - name: Schema\n"
                "        shell: bash\n"
                "        run: python -m unittest tests/test_ferrum_reference.py -v\n"
            )
        elif step_mode == "schema_step_before_fetch":
            append_schema = False
            step_yaml = valid_schema_step + valid_fetch_step
        elif step_mode == "schema_step_non_bash_shell":
            append_schema = False
            step_yaml = (
                valid_fetch_step
                + "      - name: Schema\n"
                "        shell: sh\n"
                "        env:\n"
                '          FERRUM_EDGE_REQUIRE_SRC: "1"\n'
                "        run: python -m unittest tests/test_ferrum_reference.py -v\n"
            )
        elif step_mode == "schema_step_missing_shell":
            append_schema = False
            step_yaml = (
                valid_fetch_step
                + "      - name: Schema\n"
                "        env:\n"
                '          FERRUM_EDGE_REQUIRE_SRC: "1"\n'
                "        run: python -m unittest tests/test_ferrum_reference.py -v\n"
            )
        elif step_mode == "schema_step_workdir":
            append_schema = False
            step_yaml = (
                valid_fetch_step
                + "      - name: Schema\n"
                "        shell: bash\n"
                "        working-directory: /tmp\n"
                "        env:\n"
                '          FERRUM_EDGE_REQUIRE_SRC: "1"\n'
                "        run: python -m unittest tests/test_ferrum_reference.py -v\n"
            )
        elif step_mode == "schema_step_discover":
            append_schema = False
            step_yaml = (
                valid_fetch_step
                + "      - name: Schema\n"
                "        shell: bash\n"
                "        env:\n"
                '          FERRUM_EDGE_REQUIRE_SRC: "1"\n'
                "        run: python -m unittest discover -s tests -p 'test_ferrum_reference.py' -v\n"
            )
        elif step_mode == "missing_shell":
            step_yaml = (
                "      - name: Fetch\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
            )
        elif step_mode == "step_env_override":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                "        env:\n"
                "          FERRUM_EDGE_VERSION: v0.9.99\n"
                f"          FERRUM_EDGE_COMMIT: {'c' * 40}\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
            )
        elif step_mode == "step_env_inline":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                f"        env: {{FERRUM_EDGE_COMMIT: {'c' * 40}}}\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
            )
        elif step_mode == "step_env_other_var":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                "        env:\n"
                "          RUNNER_TEMP: /tmp/custom\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
            )
        elif step_mode == "other_step_env_override":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
                "      - name: Test\n"
                "        env:\n"
                "          FERRUM_EDGE_SRC: /tmp/unverified\n"
                "        run: python -m unittest\n"
            )
        elif step_mode == "quoted_env_fetch":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                '        "env":\n'
                "          FERRUM_EDGE_VERSION: v0.9.99\n"
                f"          FERRUM_EDGE_COMMIT: {'c' * 40}\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
            )
        elif step_mode == "quoted_env_other":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
                "      - name: Test\n"
                "        'env':\n"
                "          FERRUM_EDGE_SRC: /tmp/unverified\n"
                "        run: python -m unittest\n"
            )
        elif step_mode == "spaced_env_colon":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                "        env :\n"
                "          FERRUM_EDGE_VERSION: v0.9.99\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
            )
        elif step_mode == "multiline_flow_env":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
                "      - name: Test\n"
                "        env: {\n"
                "          FERRUM_EDGE_SRC: /tmp/unverified\n"
                "        }\n"
                "        run: python -m unittest\n"
            )
        elif step_mode == "duplicate_key":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                "        shell: sh\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
            )
        elif step_mode == "disabled":
            step_yaml = (
                "      - name: Fetch\n"
                "        if: false\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
            )
        elif step_mode == "continue_on_error":
            step_yaml = (
                "      - name: Fetch\n"
                "        continue-on-error: true\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
            )
        elif step_mode == "unreachable":
            step_yaml = (
                "      - name: Fetch\n"
                "        run: |\n"
                "          exit 0\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
            )
        elif step_mode == "swallowed_error":
            step_yaml = (
                "      - name: Fetch\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT" || true\n'
            )
        elif step_mode == "folded":
            step_yaml = (
                "      - name: Fetch\n"
                "        shell: bash\n"
                "        run: >\n"
                "          set -euo pipefail\n"
                '          src_dir="$RUNNER_TEMP/ferrum-edge-src"\n'
                '          python scripts/release_check.py fetch-edge-source --dest "$src_dir" '
                '--tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
                '          echo "FERRUM_EDGE_SRC=$src_dir" >> "$GITHUB_ENV"\n'
            )
        elif step_mode == "echo":
            step_yaml = (
                "      - name: Fetch\n"
                "        run: |\n"
                '          echo --tag "$FERRUM_EDGE_VERSION" --commit "$FERRUM_EDGE_COMMIT"\n'
            )
        else:
            step_yaml = '      - name: Fetch\n        run: echo "no bind"\n'
        ci.write_text(
            f"{wf_extra}"
            "jobs:\n"
            "  ferrum-runtime:\n"
            f"{job_extra}"
            "    env:\n"
            f"      {prefix}FERRUM_EDGE_VERSION: {ci_edge_ver}\n"
            f"      {prefix}FERRUM_EDGE_COMMIT: {ci_commit}\n"
            f"      FERRUM_EDGE_ASSET: {asset_value}\n"
            f"      FERRUM_EDGE_SHA256: {'0' * 64}\n"
            "    steps:\n"
            f"{valid_bin_step if prepend_bin else ''}"
            f"{step_yaml}"
            f"{valid_schema_step if append_schema else ''}",
            encoding="utf-8",
        )
        cls_lines = ", ".join(f'"{c}"' for c in classifiers)
        (root / "pyproject.toml").write_text(f'[project]\nname = "ferrum-migration"\nclassifiers = [{cls_lines}]\n',
                                             encoding="utf-8")

    def test_real_repository_passes_repo_checks(self):
        release_check.check_pyproject_classifiers(__version__)
        commit = release_check.check_reference_commits()
        self.assertRegex(commit, r"^[0-9a-f]{40}$")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = release_check.main(["repo"])
        self.assertEqual(code, 0)
        self.assertIn(commit[:12], buf.getvalue())

    def test_pyproject_classifiers_for_0_x_and_1_0(self):
        commit = "a" * 40
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._write_repo(root, "0.2.0", ["Development Status :: 4 - Beta"], commit, commit, commit)
            release_check.check_pyproject_classifiers("0.2.0", root)
            self._write_repo(root, "1.0.0", ["Development Status :: 5 - Production/Stable"],
                             commit, commit, commit)
            release_check.check_pyproject_classifiers("1.0.0", root)
            for bad_cls in (["Development Status :: 4 - Beta"], ["Development Status :: 3 - Alpha"], []):
                self._write_repo(root, "1.0.0", bad_cls, commit, commit, commit)
                with self.assertRaises(ReleaseError):
                    release_check.check_pyproject_classifiers("1.0.0", root)
            for bad_0x in (["Development Status :: 5 - Production/Stable"],
                           ["Development Status :: 6 - Mature"],
                           ["Development Status :: 9 - Custom"]):
                self._write_repo(root, "0.2.0", bad_0x, commit, commit, commit)
                with self.assertRaises(ReleaseError):
                    release_check.check_pyproject_classifiers("0.2.0", root)

    def test_reference_commit_sync_catches_drift(self):
        good = "a" * 40
        other = "b" * 40
        cases = {
            "harness commit mismatch": (good, other, good, "0.9.21", "v0.9.21", "valid", False),
            "ci commit mismatch": (good, good, other, "0.9.21", "v0.9.21", "valid", False),
            "edge version mismatch": (good, good, good, "0.9.21", "v0.9.22", "valid", False),
            "missing tag-to-commit helper": (good, good, good, "0.9.21", "v0.9.21", "missing", False),
            "disabled if:false step": (good, good, good, "0.9.21", "v0.9.21", "disabled", False),
            "continue-on-error step": (good, good, good, "0.9.21", "v0.9.21", "continue_on_error", False),
            "unreachable command after exit 0": (good, good, good, "0.9.21", "v0.9.21", "unreachable", False),
            "swallowed verifier error (|| true)": (good, good, good, "0.9.21", "v0.9.21", "swallowed_error", False),
            "folded block scalar (>)": (good, good, good, "0.9.21", "v0.9.21", "folded", False),
            "missing explicit shell: bash": (good, good, good, "0.9.21", "v0.9.21", "missing_shell", False),
            "step-level env override": (good, good, good, "0.9.21", "v0.9.21", "step_env_override", False),
            "inline step-level env override": (good, good, good, "0.9.21", "v0.9.21", "step_env_inline", False),
            "fetch step custom env": (good, good, good, "0.9.21", "v0.9.21", "step_env_other_var", False),
            "other step overrides FERRUM_EDGE_SRC": (good, good, good, "0.9.21", "v0.9.21", "other_step_env_override", False),
            "quoted env key on fetch step": (good, good, good, "0.9.21", "v0.9.21", "quoted_env_fetch", False),
            "single-quoted env key on test step": (good, good, good, "0.9.21", "v0.9.21", "quoted_env_other", False),
            "whitespace before colon on env key": (good, good, good, "0.9.21", "v0.9.21", "spaced_env_colon", False),
            "multiline flow env mapping": (good, good, good, "0.9.21", "v0.9.21", "multiline_flow_env", False),
            "duplicate YAML mapping key": (good, good, good, "0.9.21", "v0.9.21", "duplicate_key", False),
            "job-level if:false on ferrum-runtime": (good, good, good, "0.9.21", "v0.9.21", "job_if_false", False),
            "job-level continue-on-error on ferrum-runtime": (good, good, good, "0.9.21", "v0.9.21", "job_continue_on_error", False),
            "job-level needs on ferrum-runtime": (good, good, good, "0.9.21", "v0.9.21", "job_needs", False),
            "job defaults working-directory": (good, good, good, "0.9.21", "v0.9.21", "job_defaults_workdir", False),
            "fetch step working-directory": (good, good, good, "0.9.21", "v0.9.21", "fetch_workdir", False),
            "schema step disabled (if:false)": (good, good, good, "0.9.21", "v0.9.21", "schema_step_disabled", False),
            "schema step missing FERRUM_EDGE_REQUIRE_SRC": (good, good, good, "0.9.21", "v0.9.21", "schema_step_missing_require", False),
            "schema step before fetch-edge-source": (good, good, good, "0.9.21", "v0.9.21", "schema_step_before_fetch", False),
            "schema step non-bash shell": (good, good, good, "0.9.21", "v0.9.21", "schema_step_non_bash_shell", False),
            "schema step missing explicit shell": (good, good, good, "0.9.21", "v0.9.21", "schema_step_missing_shell", False),
            "schema step working-directory": (good, good, good, "0.9.21", "v0.9.21", "schema_step_workdir", False),
            "schema step discover invocation": (good, good, good, "0.9.21", "v0.9.21", "schema_step_discover", False),
            "missing binary fetch step": (good, good, good, "0.9.21", "v0.9.21", "missing_bin_step", False),
            "binary step without fetch-edge-binary": (good, good, good, "0.9.21", "v0.9.21", "bin_step_no_download", False),
            "workflow-level FERRUM_EDGE_SHA256": (good, good, good, "0.9.21", "v0.9.21", "workflow_env_sha256", False),
            "workflow-level FERRUM_EDGE_ASSET": (good, good, good, "0.9.21", "v0.9.21", "workflow_env_asset", False),
            "unsupported FERRUM_EDGE_ASSET value": (good, good, good, "0.9.21", "v0.9.21", "bad_asset_name", False),
            "schema step omits FERRUM_EDGE_REQUIRE_BIN": (good, good, good, "0.9.21", "v0.9.21", "schema_missing_require_bin", False),
            "schema step empties FERRUM_EDGE_BIN": (good, good, good, "0.9.21", "v0.9.21", "schema_empty_edge_bin", False),
            "schema step overrides FERRUM_EDGE_SRC_COMMIT": (good, good, good, "0.9.21", "v0.9.21", "schema_override_src_commit", False),
            "schema step omits FERRUM_EDGE_REQUIRE_SYNTHETIC_CA": (good, good, good, "0.9.21", "v0.9.21", "schema_missing_synthetic_ca", False),
            "echo-only step": (good, good, good, "0.9.21", "v0.9.21", "echo", False),
            "commented out ci env": (good, good, good, "0.9.21", "v0.9.21", "valid", True),
            "short commit": ("a" * 8, "a" * 8, "a" * 8, "0.9.21", "v0.9.21", "valid", False),
        }
        for label, params in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self._write_repo(root, "1.0.0", ["Development Status :: 5 - Production/Stable"], *params)
                with self.assertRaises(ReleaseError):
                    release_check.check_reference_commits(root)

    def test_fetch_edge_source_verifies_peeled_tag_commit(self):
        import shutil
        import subprocess
        if not shutil.which("git"):
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            upstream = base / "upstream"
            upstream.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.test",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.test",
            }
            subprocess.run(["git", "-C", str(upstream), "init", "-q"], check=True, env=env)
            (upstream / "README.md").write_text("v1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(upstream), "add", "README.md"], check=True, env=env)
            subprocess.run(["git", "-C", str(upstream), "commit", "-q", "-m", "c1"], check=True, env=env)
            c1 = subprocess.run(["git", "-C", str(upstream), "rev-parse", "HEAD"],
                                capture_output=True, text=True, check=True, env=env).stdout.strip()
            subprocess.run(["git", "-C", str(upstream), "tag", "-a", "v0.9.21", "-m", "release"], check=True, env=env)
            (upstream / "README.md").write_text("v2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(upstream), "commit", "-q", "-am", "c2"], check=True, env=env)
            c2 = subprocess.run(["git", "-C", str(upstream), "rev-parse", "HEAD"],
                                capture_output=True, text=True, check=True, env=env).stdout.strip()

            dest_ok = base / "checkout-ok"
            resolved = release_check.fetch_edge_source(dest_ok, "v0.9.21", c1, repo=str(upstream))
            self.assertEqual(resolved, c1)
            self.assertEqual((dest_ok / "README.md").read_text(encoding="utf-8"), "v1\n")

            dest_bad = base / "checkout-bad"
            with self.assertRaisesRegex(ReleaseError, "resolves to"):
                release_check.fetch_edge_source(dest_bad, "v0.9.21", c2, repo=str(upstream))

    def test_fetch_edge_binary_verifies_sidecar_pinned_sha_and_executes(self):
        if os.name != "posix":
            self.skipTest("POSIX executable shell script")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rel_dir = root / "releases" / "v0.9.21"
            rel_dir.mkdir(parents=True)
            asset = release_check.SUPPORTED_LINUX_EDGE_ASSET
            bin_src = rel_dir / asset
            bin_src.write_text('#!/bin/sh\necho \'{"version":"0.9.21"}\'\n', encoding="utf-8")
            digest = release_check.sha256_file(bin_src)
            (rel_dir / f"{asset}.sha256").write_text(f"{digest}  {asset}\n", encoding="utf-8")
            base_url = (root / "releases").as_uri()
            out_path = release_check.fetch_edge_binary(root / "ok", "v0.9.21", asset, digest, base_url=base_url)
            self.assertEqual(out_path, root / "ok" / asset)
            self.assertTrue(os.access(out_path, os.X_OK))
            # Pinned SHA-256 mismatch fails closed.
            with self.assertRaises(ReleaseError):
                release_check.fetch_edge_binary(root / "bad-pin", "v0.9.21", asset, "0" * 64, base_url=base_url)
            # Unsupported asset name fails closed.
            with self.assertRaises(ReleaseError):
                release_check.fetch_edge_binary(root / "bad-asset", "v0.9.21", "other-bin", digest, base_url=base_url)
            # Tampered sidecar fails closed.
            (rel_dir / f"{asset}.sha256").write_text(f"{'f' * 64}  {asset}\n", encoding="utf-8")
            with self.assertRaises(ReleaseError):
                release_check.fetch_edge_binary(root / "bad-sidecar", "v0.9.21", asset, digest, base_url=base_url)
            # Failed re-fetch into an existing verified dest directory must preserve the previously verified binary.
            (rel_dir / f"{asset}.sha256").write_text(f"{digest}  {asset}\n", encoding="utf-8")
            bin_src.write_text('#!/bin/sh\necho "tampered"\n', encoding="utf-8")
            with self.assertRaises(ReleaseError):
                release_check.fetch_edge_binary(root / "ok", "v0.9.21", asset, digest, base_url=base_url)
            self.assertEqual(release_check.sha256_file(out_path), digest)
            self.assertEqual([p.name for p in (root / "ok").iterdir() if p.name.startswith(".fetch-edge-")], [])
            # Sidecar stays private inside staging; only the verified binary is published in one atomic os.replace.
            self.assertFalse((root / "ok" / f"{asset}.sha256").exists())
            # A failed os.replace during publication must leave the existing verified binary untouched and no sidecar.
            bin_src.write_text('#!/bin/sh\necho \'{"version":"0.9.21"}\'\n', encoding="utf-8")
            with mock.patch.object(release_check.os, "replace", side_effect=OSError("simulated replace failure")):
                with self.assertRaises(OSError):
                    release_check.fetch_edge_binary(root / "ok", "v0.9.21", asset, digest, base_url=base_url)
            self.assertEqual(release_check.sha256_file(out_path), digest)
            self.assertFalse((root / "ok" / f"{asset}.sha256").exists())
            self.assertEqual([p.name for p in (root / "ok").iterdir() if p.name.startswith(".fetch-edge-")], [])

    def test_download_file_enforces_https_only_redirects_and_tls12_floor(self):
        import email.message
        import http.server
        import ssl
        import threading
        import urllib.request
        import urllib.response
        from unittest import mock

        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "out.bin"
            # Plaintext HTTP URL is rejected upfront.
            with self.assertRaisesRegex(ReleaseError, "non-HTTPS"):
                release_check._download_file("http://example.test/bin", dest)

            # Real urllib.request.build_opener redirect chain targeting a local plaintext HTTP server:
            # _HttpsOnlyRedirectHandler must reject the downgrade BEFORE any request hits the HTTP server.
            received_http_requests: list[str] = []

            class _RecordingHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    received_http_requests.append(self.path)
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"plaintext-secret")

                def log_message(self, *_args):
                    pass

            httpd = http.server.HTTPServer(("127.0.0.1", 0), _RecordingHandler)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                seen_contexts: list[ssl.SSLContext] = []
                downgrade_buffers: list[io.BytesIO] = []

                def fake_https_downgrade(handler_self, req):
                    seen_contexts.append(handler_self._context)
                    hdrs = email.message.Message()
                    hdrs["Location"] = f"http://127.0.0.1:{port}/downgraded"
                    buf = io.BytesIO(b"")
                    downgrade_buffers.append(buf)
                    resp = urllib.response.addinfourl(buf, hdrs, req.full_url, code=302)
                    resp.msg = "Found"
                    return resp

                with mock.patch.object(urllib.request.HTTPSHandler, "https_open", fake_https_downgrade):
                    try:
                        release_check._download_file(
                            "https://github.com/ferrum-edge/ferrum-edge/releases/download/v0.9.21/bin",
                            dest,
                        )
                        self.fail("expected ReleaseError")
                    except ReleaseError as exc:
                        self.assertIn("non-HTTPS redirect", str(exc))
                        self.assertEqual(len(downgrade_buffers), 1)
                        # Redirect response MUST already be closed while the exception is still live.
                        self.assertTrue(downgrade_buffers[0].closed)
                self.assertEqual(received_http_requests, [])
                self.assertEqual(len(seen_contexts), 1)
                self.assertEqual(seen_contexts[0].minimum_version, ssl.TLSVersion.TLSv1_2)
                self.assertFalse(dest.exists())

                # Real build_opener HTTPS->HTTPS redirect succeeds and keeps TLSv1.2 minimum floor.
                https_hops: list[str] = []

                def fake_https_ok(handler_self, req):
                    https_hops.append(req.full_url)
                    self.assertEqual(handler_self._context.minimum_version, ssl.TLSVersion.TLSv1_2)
                    hdrs = email.message.Message()
                    if req.full_url.startswith("https://github.com/"):
                        hdrs["Location"] = "https://objects.githubusercontent.com/bin"
                        resp = urllib.response.addinfourl(io.BytesIO(b""), hdrs, req.full_url, code=302)
                        resp.msg = "Found"
                        return resp
                    resp = urllib.response.addinfourl(io.BytesIO(b"ok"), hdrs, req.full_url, code=200)
                    resp.msg = "OK"
                    return resp

                with mock.patch.object(urllib.request.HTTPSHandler, "https_open", fake_https_ok):
                    release_check._download_file(
                        "https://github.com/ferrum-edge/ferrum-edge/releases/download/v0.9.21/bin",
                        dest,
                    )
                self.assertEqual(https_hops, [
                    "https://github.com/ferrum-edge/ferrum-edge/releases/download/v0.9.21/bin",
                    "https://objects.githubusercontent.com/bin",
                ])
                self.assertEqual(dest.read_bytes(), b"ok")
            finally:
                httpd.shutdown()
                httpd.server_close()



def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pypi_json(version: str, files: dict) -> dict:
    return {"info": {"version": version},
            "urls": [{"filename": name, "digests": {"sha256": digest}} for name, digest in files.items()]}


class PypiPlanTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name) / "dist"
        self.dir.mkdir()
        build_fake_dists(self.dir, "1.2.3")
        self.sdist = self.dir / "ferrum_migration-1.2.3.tar.gz"
        self.wheel = self.dir / "ferrum_migration-1.2.3-py3-none-any.whl"

    def plan(self, release):
        return release_check.pypi_upload_plan(self.dir, "1.2.3", release)

    def test_nothing_published_uploads_everything(self):
        self.assertEqual(self.plan(None), [self.wheel, self.sdist])
        self.assertEqual(self.plan(pypi_json("1.2.3", {})), [self.wheel, self.sdist])

    def test_partial_upload_retries_only_the_missing_file(self):
        self.assertEqual(self.plan(pypi_json("1.2.3", {self.wheel.name: sha256(self.wheel)})), [self.sdist])

    def test_complete_upload_needs_nothing(self):
        files = {self.wheel.name: sha256(self.wheel), self.sdist.name: sha256(self.sdist)}
        self.assertEqual(self.plan(pypi_json("1.2.3", files)), [])

    def test_refuses_digest_mismatch_unexpected_files_and_bad_answers(self):
        bad = {
            "digest mismatch": pypi_json("1.2.3", {self.wheel.name: "0" * 64}),
            "unexpected file": pypi_json("1.2.3", {"ferrum_migration-1.2.3-py3-none-manylinux.whl": "0" * 64}),
            "other version": pypi_json("1.2.4", {}),
            "malformed digest": pypi_json("1.2.3", {self.wheel.name: "not-a-digest"}),
            "duplicate": {"info": {"version": "1.2.3"}, "urls": [
                {"filename": self.wheel.name, "digests": {"sha256": sha256(self.wheel)}},
                {"filename": self.wheel.name, "digests": {"sha256": sha256(self.wheel)}}]},
        }
        for label, release in bad.items():
            with self.subTest(label), self.assertRaises(ReleaseError):
                self.plan(release)

    def test_command_copies_missing_files_and_reports_the_decision(self):
        dist = Path(self.temp.name) / "current"
        dist.mkdir()
        build_fake_dists(dist, __version__)
        wheel = dist / f"ferrum_migration-{__version__}-py3-none-any.whl"
        upload = Path(self.temp.name) / "upload"
        output = Path(self.temp.name) / "github-output"
        published = pypi_json(__version__, {wheel.name: sha256(wheel)})
        with mock.patch.object(release_check, "fetch_pypi_release", return_value=published) as fetch, \
                contextlib.redirect_stdout(io.StringIO()):
            code = release_check.main(["pypi-plan", "--dir", str(dist), "--upload-dir", str(upload),
                                       "--github-output", str(output)])
        self.assertEqual(code, 0)
        fetch.assert_called_once()
        self.assertEqual(sorted(path.name for path in upload.iterdir()), [f"ferrum_migration-{__version__}.tar.gz"])
        self.assertEqual(output.read_text(encoding="utf-8"), "upload=true\n")

        with mock.patch.object(release_check, "fetch_pypi_release", return_value=pypi_json(__version__, {
                wheel.name: "0" * 64})), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            code = release_check.main(["pypi-plan", "--dir", str(dist), "--upload-dir", str(Path(self.temp.name) / "u2")])
        self.assertEqual(code, 1)


class ReleaseAssetsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.dist = base / "dist"
        self.dist.mkdir()
        build_fake_dists(self.dist, "1.2.3")
        self.sums = base / "SHA256SUMS"
        self.sums.write_text("".join(f"{sha256(p)}  {p.name}\n" for p in sorted(self.dist.iterdir())), encoding="utf-8")
        self.downloaded = base / "downloaded"
        self.downloaded.mkdir()
        for path in list(self.dist.iterdir()) + [self.sums]:
            (self.downloaded / path.name).write_bytes(path.read_bytes())

    def check(self):
        return release_check.check_release_assets(self.dist, self.sums, self.downloaded)

    def test_accepts_identical_assets(self):
        self.assertEqual(self.check(), sorted([p.name for p in self.dist.iterdir()] + ["SHA256SUMS"]))

    def test_refuses_changed_missing_or_extra_assets(self):
        wheel = self.downloaded / "ferrum_migration-1.2.3-py3-none-any.whl"
        original = wheel.read_bytes()
        wheel.write_bytes(original + b"x")
        with self.assertRaisesRegex(ReleaseError, "SHA-256"):
            self.check()
        wheel.unlink()
        with self.assertRaisesRegex(ReleaseError, "not exactly"):
            self.check()
        wheel.write_bytes(original)
        (self.downloaded / "extra.txt").write_text("x", encoding="utf-8")
        with self.assertRaisesRegex(ReleaseError, "not exactly"):
            self.check()


if __name__ == "__main__":
    unittest.main()
