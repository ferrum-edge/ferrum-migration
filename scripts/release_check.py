#!/usr/bin/env python3
"""Release checks for ferrum-migration (standard library only).

Used by CI (``package`` job) and by ``.github/workflows/release.yml``:

* ``version`` prints the package version, read from ``src/ferrum_migration/__init__.py``
  without importing the package.
* ``repo`` checks repository metadata consistency: ``pyproject.toml`` Development Status
  classifiers match the package major version (``5 - Production/Stable`` required for ``>= 1``,
  ``4 - Beta`` allowed on ``0.x``) and ``FERRUM_EDGE_REFERENCE_COMMIT`` agrees across
  ``src/ferrum_migration/__init__.py``, ``acceptance/harness/__init__.py`` and
  ``.github/workflows/ci.yml``.
* ``tag --tag vX.Y.Z`` requires the tag to be exactly ``v`` + the package version, both
  strict ``X.Y.Z`` (no prerelease or build suffix, no leading zeros), and runs the ``repo`` checks.
* ``notes --version X.Y.Z --out FILE`` writes the body of the ``## [X.Y.Z] - YYYY-MM-DD``
  section of ``CHANGELOG.md`` (refuses a missing, undated or empty section, and a section
  carrying the ``UNTAGGED_MARKER`` comment, which marks a historical, never-tagged version).
* ``dist --dir DIR`` requires exactly one sdist and one wheel for the package version, checks
  their core metadata (name, version, license expression and files, dependency, entry point),
  and requires both to contain exactly the package's modules under ``src/ferrum_migration``.
* ``release-assets --dist DIR --sums FILE --downloaded DIR`` accepts an existing GitHub release
  (a re-run of the release job) only if its downloaded assets are exactly this run's
  distributions plus ``SHA256SUMS``, byte for byte (SHA-256).
* ``pypi-plan --dir DIR --upload-dir OUT`` makes re-running the PyPI publish job safe: it reads
  the files PyPI already has for the package version (JSON API), refuses any published file whose
  SHA-256 differs from the local one or that is not a local file, and copies only the missing
  distributions into ``OUT``.
"""

from __future__ import annotations

import argparse
import ast
import datetime
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from email.parser import HeaderParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INIT = Path("src") / "ferrum_migration" / "__init__.py"
HARNESS_INIT = Path("acceptance") / "harness" / "__init__.py"
HARNESS_FERRUM = Path("acceptance") / "harness" / "ferrum.py"
CI_WORKFLOW = Path(".github") / "workflows" / "ci.yml"
PYPROJECT = Path("pyproject.toml")
DIST_NAME = "ferrum-migration"
FILE_STEM = "ferrum_migration"
LICENSE_EXPRESSION = "PolyForm-Noncommercial-1.0.0"
LICENSE_FILES = ("LICENSE", "LICENSE-COMMERCIAL.md")
ENTRY_POINT = "ferrum-migrate = ferrum_migration.cli:main"
REQUIRED_DEPENDENCY = re.compile(r"(?i)^pyyaml\b")
STABLE_DEV_STATUS = "Development Status :: 5 - Production/Stable"
PREVIEW_DEV_STATUSES = frozenset({"Development Status :: 3 - Alpha", "Development Status :: 4 - Beta"})
EDGE_REPO_URL = "https://github.com/ferrum-edge/ferrum-edge.git"
EDGE_RELEASE_BASE_URL = "https://github.com/ferrum-edge/ferrum-edge/releases/download"
SUPPORTED_LINUX_EDGE_ASSET = "ferrum-edge-linux-x86_64"
PYPI_JSON = "https://pypi.org/pypi"
#: A changelog section containing this comment documents a version that was never tagged
#: (a historical entry); the release workflow refuses to release it.
UNTAGGED_MARKER = "<!-- release-check: untagged historical entry; never released -->"

_NUM = r"(?:0|[1-9][0-9]*)"
VERSION_RE = re.compile(rf"{_NUM}\.{_NUM}\.{_NUM}")
TAG_RE = re.compile(rf"v{_NUM}\.{_NUM}\.{_NUM}")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
_SECTION_RE = re.compile(r"^## \[(?P<name>[^\]]+)\](?P<rest>.*)$")
_DATE_RE = re.compile(r" - [0-9]{4}-[0-9]{2}-[0-9]{2}")


class ReleaseError(Exception):
    """A release precondition does not hold."""


def _read_string_literal(path: Path, symbol: str, display: Path) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == symbol for target in node.targets
        ):
            if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
                raise ReleaseError(f"{display}: {symbol} must be a string literal")
            found.append(node.value.value)
    if len(found) != 1:
        raise ReleaseError(f"{display}: expected exactly one {symbol} assignment, found {len(found)}")
    return found[0]


def package_version(root: Path = ROOT) -> str:
    """Return the ``__version__`` literal of the package, without importing it."""
    version = _read_string_literal(root / INIT, "__version__", INIT)
    if not VERSION_RE.fullmatch(version):
        raise ReleaseError(f"{INIT}: __version__ {version!r} is not a strict X.Y.Z version")
    return version


def check_dev_status_classifiers(classifiers: list[str], version: str) -> list[str]:
    """Validate Development Status trove classifiers against ``version``'s major number."""
    if not VERSION_RE.fullmatch(version):
        return [f"version {version!r} is not a strict X.Y.Z version"]
    major = int(version.split(".", 1)[0])
    dev_statuses = [c for c in classifiers if c.startswith("Development Status ::")]
    problems = []
    if major >= 1:
        if STABLE_DEV_STATUS not in dev_statuses:
            problems.append(f"major version {version} requires classifier {STABLE_DEV_STATUS!r}")
        non_stable = [c for c in dev_statuses if c != STABLE_DEV_STATUS]
        if non_stable:
            problems.append(f"major version {version} must not carry non-stable classifier(s): {non_stable}")
    else:
        if not dev_statuses:
            problems.append(f"0.x version {version} is missing a preview Development Status :: classifier")
        else:
            invalid = [c for c in dev_statuses if c not in PREVIEW_DEV_STATUSES]
            if invalid:
                problems.append(f"0.x version {version} carries non-preview classifier(s): {invalid}")
            if len(dev_statuses) > 1:
                problems.append(f"0.x version {version} must carry exactly one Development Status :: classifier")
    return problems


def check_pyproject_classifiers(version: str, root: Path = ROOT) -> None:
    """Require ``pyproject.toml`` classifiers to match ``version``'s maturity."""
    path = root / PYPROJECT
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    classifiers = (data.get("project") or {}).get("classifiers") or []
    if not isinstance(classifiers, list) or not all(isinstance(item, str) for item in classifiers):
        raise ReleaseError(f"{PYPROJECT}: project.classifiers must be a list of strings")
    problems = check_dev_status_classifiers(classifiers, version)
    if problems:
        raise ReleaseError(f"{PYPROJECT}: " + "; ".join(problems))


def _parse_ci_ferrum_runtime(ci_text: str) -> tuple[dict[str, object], list[dict[str, object]]]:
    """Parse ``.github/workflows/ci.yml`` as YAML (rejecting duplicate/merge keys) and return ``ferrum-runtime`` env & steps."""
    try:
        import yaml
        from yaml.nodes import MappingNode
    except ImportError as exc:
        raise ReleaseError("PyYAML is required to validate .github/workflows/ci.yml") from exc

    class _StrictWorkflowLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            if not isinstance(node, MappingNode):
                raise ReleaseError(f"{CI_WORKFLOW}: expected a YAML mapping")
            seen: set[object] = set()
            for key_node, _ in node.value:
                if key_node.tag == "tag:yaml.org,2002:merge" or (
                        key_node.value == "<<" and getattr(key_node, "style", None) is None):
                    raise ReleaseError(f"{CI_WORKFLOW}: YAML merge keys ('<<') are not allowed")
                key = self.construct_object(key_node, deep=True)
                try:
                    if key in seen:
                        raise ReleaseError(f"{CI_WORKFLOW}: duplicate YAML mapping key {key!r}")
                    seen.add(key)
                except TypeError:
                    raise ReleaseError(f"{CI_WORKFLOW}: unhashable YAML mapping key") from None
            return super().construct_mapping(node, deep=deep)

    try:
        doc = yaml.load(ci_text, Loader=_StrictWorkflowLoader)
    except ReleaseError:
        raise
    except yaml.YAMLError as exc:
        raise ReleaseError(f"{CI_WORKFLOW}: invalid YAML: {exc}") from None
    if not isinstance(doc, dict):
        raise ReleaseError(f"{CI_WORKFLOW}: top-level document must be a mapping")
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not isinstance(jobs.get("ferrum-runtime"), dict):
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime job not found")
    job = jobs["ferrum-runtime"]
    if "if" in job:
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime job must be unconditional (no job-level 'if')")
    if "continue-on-error" in job:
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime job must not set 'continue-on-error'")
    if "needs" in job:
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime job must not depend on another job ('needs')")
    for scope_name, container in (("workflow", doc), ("ferrum-runtime job", job)):
        defaults = container.get("defaults")
        if isinstance(defaults, dict):
            run_defaults = defaults.get("run")
            if isinstance(run_defaults, dict) and "working-directory" in run_defaults:
                raise ReleaseError(f"{CI_WORKFLOW}: {scope_name} defaults.run must not set 'working-directory'")
    raw_env = job.get("env")
    if not isinstance(raw_env, dict):
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime env must be a mapping")
    wf_env = doc.get("env")
    workflow_disallowed = (
        "FERRUM_EDGE_VERSION",
        "FERRUM_EDGE_COMMIT",
        "FERRUM_EDGE_SRC",
        "FERRUM_EDGE_SRC_COMMIT",
        "FERRUM_EDGE_BIN",
        "FERRUM_EDGE_SHA256",
        "FERRUM_EDGE_ASSET",
    )
    job_disallowed = ("FERRUM_EDGE_SRC", "FERRUM_EDGE_SRC_COMMIT", "FERRUM_EDGE_BIN")
    if isinstance(wf_env, dict):
        bad = [k for k in workflow_disallowed if k in wf_env]
        if bad:
            raise ReleaseError(f"{CI_WORKFLOW}: workflow env must not declare {', '.join(bad)}")
    bad_job = [k for k in job_disallowed if k in raw_env]
    if bad_job:
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime env must not pre-set {', '.join(bad_job)}")
    raw_steps = job.get("steps")
    if not isinstance(raw_steps, list) or not all(isinstance(step, dict) for step in raw_steps):
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime steps must be a list of mappings")
    return raw_env, raw_steps


def fetch_edge_source(dest: Path, tag: str, commit: str, repo: str = EDGE_REPO_URL) -> str:
    """Fetch ``tag`` from ``repo`` into ``dest`` and require the peeled tag commit to equal ``commit``."""
    if not TAG_RE.fullmatch(tag):
        raise ReleaseError(f"Edge tag {tag!r} is not a strict vX.Y.Z tag")
    if not COMMIT_RE.fullmatch(commit):
        raise ReleaseError(f"Edge commit {commit!r} is not a 40-hex commit id")
    dest.mkdir(parents=True, exist_ok=True)
    for argv in (
        ["git", "-C", str(dest), "init", "-q"],
        ["git", "-C", str(dest), "fetch", "--depth", "1", repo, f"refs/tags/{tag}:refs/tags/{tag}"],
    ):
        proc = subprocess.run(argv, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise ReleaseError(f"{' '.join(argv)} failed: {proc.stderr.strip() or proc.stdout.strip()}")
    peeled = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"],
        capture_output=True, text=True, check=False,
    )
    if peeled.returncode != 0:
        raise ReleaseError(f"could not resolve tag {tag} to a commit: {peeled.stderr.strip()}")
    tag_commit = peeled.stdout.strip()
    if tag_commit != commit:
        raise ReleaseError(f"tag {tag} resolves to {tag_commit}, expected {commit}")
    checkout = subprocess.run(
        ["git", "-C", str(dest), "checkout", "-q", "--detach", tag_commit],
        capture_output=True, text=True, check=False,
    )
    if checkout.returncode != 0:
        raise ReleaseError(f"git checkout failed: {checkout.stderr.strip()}")
    head = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=False,
    )
    if head.returncode != 0 or head.stdout.strip() != commit:
        raise ReleaseError(f"checked-out HEAD {head.stdout.strip()!r} does not equal expected {commit!r}")
    return tag_commit


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject any non-HTTPS redirect hop before issuing a plaintext request."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        if urllib.parse.urlparse(target).scheme.lower() != "https":
            if fp is not None:
                try:
                    fp.close()
                except OSError:
                    pass
            raise ReleaseError(f"refusing non-HTTPS redirect to {target!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download_file(url: str, dest: Path) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "file":
        src = Path(urllib.request.url2pathname(parsed.path))
        shutil.copyfile(src, dest)
        return
    if parsed.scheme != "https":
        raise ReleaseError(f"refusing non-HTTPS download URL {url!r}")
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _HttpsOnlyRedirectHandler(),
    )
    last_err: Exception | None = None
    for _ in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ferrum-migration-release-check"})
            with opener.open(req, timeout=60) as resp:
                if not resp.geturl().startswith("https://"):
                    raise ReleaseError(f"download redirected to non-HTTPS URL {resp.geturl()!r}")
                with dest.open("wb") as out:
                    shutil.copyfileobj(resp, out)
            return
        except ReleaseError:
            raise
        except (urllib.error.URLError, OSError) as exc:
            last_err = exc
    raise ReleaseError(f"download failed for {url}: {last_err}") from None


def fetch_edge_binary(dest: Path, version: str, asset: str, sha256: str,
                      base_url: str = EDGE_RELEASE_BASE_URL) -> Path:
    """Download ``asset`` and its ``.sha256`` sidecar privately, verify & smoke-run, then publish atomically."""
    if not TAG_RE.fullmatch(version):
        raise ReleaseError(f"Edge release version {version!r} is not a strict vX.Y.Z tag")
    if asset != SUPPORTED_LINUX_EDGE_ASSET:
        raise ReleaseError(f"Edge asset {asset!r} is not the supported Linux asset {SUPPORTED_LINUX_EDGE_ASSET!r}")
    if not _SHA256_HEX_RE.fullmatch(sha256):
        raise ReleaseError(f"Edge SHA-256 {sha256!r} is not a 64-hex lowercase digest")
    dest.mkdir(parents=True, exist_ok=True)
    bin_path = dest / asset
    release_base = f"{base_url.rstrip('/')}/{version}"
    with tempfile.TemporaryDirectory(prefix=".fetch-edge-", dir=str(dest)) as stage_tmp:
        stage = Path(stage_tmp)
        stage_bin = stage / asset
        stage_sidecar = stage / f"{asset}.sha256"
        _download_file(f"{release_base}/{asset}", stage_bin)
        _download_file(f"{release_base}/{asset}.sha256", stage_sidecar)
        sidecar_lines = [line.strip() for line in stage_sidecar.read_text(encoding="utf-8").splitlines() if line.strip()]
        sidecar_digest: str | None = None
        for line in sidecar_lines:
            parts = line.split()
            if len(parts) == 2 and parts[1].lstrip("*") == asset:
                sidecar_digest = parts[0].lower()
                break
        if sidecar_digest is None or not _SHA256_HEX_RE.fullmatch(sidecar_digest):
            raise ReleaseError(f"{stage_sidecar.name} does not contain a valid SHA-256 entry for {asset}")
        if sidecar_digest != sha256:
            raise ReleaseError(f"sidecar SHA-256 ({sidecar_digest}) does not match pinned SHA-256 ({sha256})")
        actual_digest = sha256_file(stage_bin)
        if actual_digest != sha256:
            raise ReleaseError(f"downloaded {asset} SHA-256 ({actual_digest}) does not match pinned SHA-256 ({sha256})")
        stage_bin.chmod(0o755)
        proc = subprocess.run([str(stage_bin), "version", "--json"], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise ReleaseError(f"{asset} version --json failed: {proc.stderr.strip() or proc.stdout.strip()}")
        # Keep the sidecar private inside staging and publish ONLY the verified executable in one atomic replace.
        os.replace(stage_bin, bin_path)
    return bin_path


_FETCH_STEP_SET_E = re.compile(r"^set\s+-[A-Za-z]*e[A-Za-z]*(?:\s+(?:-o\s+)?pipefail)?$")
_FETCH_STEP_SRCDIR = re.compile(r'^src_dir="\$RUNNER_TEMP/ferrum-edge-src"$')
_FETCH_STEP_CMD = re.compile(
    r'^python3?(?:\s+-I)?\s+scripts/release_check\.py\s+fetch-edge-source'
    r'\s+--dest\s+"\$src_dir"\s+--tag\s+"\$FERRUM_EDGE_VERSION"\s+--commit\s+"\$FERRUM_EDGE_COMMIT"$'
)
_FETCH_STEP_EXPORT = re.compile(r'^echo\s+"FERRUM_EDGE_SRC=\$src_dir"\s+>>\s+"\$GITHUB_ENV"$')
_BIN_STEP_DIR = re.compile(r'^bin_dir="\$RUNNER_TEMP/ferrum-edge"$')
_BIN_STEP_CMD = re.compile(
    r'^python3?(?:\s+-I)?\s+scripts/release_check\.py\s+fetch-edge-binary'
    r'\s+--dest\s+"\$bin_dir"\s+--version\s+"\$FERRUM_EDGE_VERSION"'
    r'\s+--asset\s+"\$FERRUM_EDGE_ASSET"\s+--sha256\s+"\$FERRUM_EDGE_SHA256"$'
)
_BIN_STEP_EXPORT = re.compile(r'^echo\s+"FERRUM_EDGE_BIN=\$bin_dir/\$FERRUM_EDGE_ASSET"\s+>>\s+"\$GITHUB_ENV"$')
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SCHEMA_STEP_CMD = re.compile(
    r"^python3?(?:\s+-I)?\s+-m\s+unittest\s+(?:tests/test_ferrum_reference\.py|tests\.test_ferrum_reference)(?:\s+-v)?$"
)


def _step_fetches_edge_binary(step: dict[str, object]) -> bool:
    """Require a dedicated, unconditional, fail-fast repo-root Bash step invoking fetch-edge-binary before export."""
    if "if" in step or "continue-on-error" in step or "env" in step or "working-directory" in step:
        return False
    if step.get("shell") != "bash":
        return False
    raw_run = step.get("run")
    if not isinstance(raw_run, str):
        return False
    run_lines = [line.strip() for line in raw_run.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not run_lines:
        return False
    saw_set_e = False
    saw_bin_dir = False
    saw_export = False
    set_e_before_cmd = False
    cmd_index = -1
    for idx, line in enumerate(run_lines):
        if _FETCH_STEP_SET_E.fullmatch(line):
            saw_set_e = True
        elif _BIN_STEP_DIR.fullmatch(line):
            if cmd_index >= 0:
                return False
            saw_bin_dir = True
        elif _BIN_STEP_CMD.fullmatch(line):
            if cmd_index >= 0 or not saw_bin_dir:
                return False
            cmd_index = idx
            set_e_before_cmd = saw_set_e
        elif _BIN_STEP_EXPORT.fullmatch(line):
            if cmd_index < 0:
                return False
            saw_export = True
        else:
            return False
    if cmd_index < 0 or not saw_export:
        return False
    if cmd_index < len(run_lines) - 1 and not set_e_before_cmd:
        return False
    return True


def _step_runs_schema_tests(step: dict[str, object]) -> bool:
    """Require an unconditional, fail-fast repo-root Bash step running source schema + binary + synthetic-CA checks."""
    if "if" in step or "continue-on-error" in step or "working-directory" in step:
        return False
    if step.get("shell") != "bash":
        return False
    step_env = step.get("env")
    if not isinstance(step_env, dict):
        return False
    for required_key in ("FERRUM_EDGE_REQUIRE_BIN", "FERRUM_EDGE_REQUIRE_SRC", "FERRUM_EDGE_REQUIRE_SYNTHETIC_CA"):
        val = step_env.get(required_key)
        if isinstance(val, bool) or str(val) != "1":
            return False
    raw_run = step.get("run")
    if not isinstance(raw_run, str):
        return False
    run_lines = [line.strip() for line in raw_run.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not run_lines:
        return False
    if len(run_lines) == 1:
        return bool(_SCHEMA_STEP_CMD.fullmatch(run_lines[0]))
    return all(_FETCH_STEP_SET_E.fullmatch(line) for line in run_lines[:-1]) and bool(
        _SCHEMA_STEP_CMD.fullmatch(run_lines[-1])
    )


def _step_invokes_fetch_edge_source(step: dict[str, object]) -> bool:
    """Require a dedicated, unconditional, fail-fast repo-root Bash step whose verifier exit code controls success."""
    if "if" in step or "continue-on-error" in step or "env" in step or "working-directory" in step:
        return False
    if step.get("shell") != "bash":
        return False
    raw_run = step.get("run")
    if not isinstance(raw_run, str):
        return False
    run_lines = [line.strip() for line in raw_run.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not run_lines:
        return False
    saw_set_e = False
    saw_src_dir = False
    saw_export = False
    set_e_before_cmd = False
    cmd_index = -1
    for idx, line in enumerate(run_lines):
        if _FETCH_STEP_SET_E.fullmatch(line):
            saw_set_e = True
        elif _FETCH_STEP_SRCDIR.fullmatch(line):
            if cmd_index >= 0:
                return False
            saw_src_dir = True
        elif _FETCH_STEP_CMD.fullmatch(line):
            if cmd_index >= 0 or not saw_src_dir:
                return False
            cmd_index = idx
            set_e_before_cmd = saw_set_e
        elif _FETCH_STEP_EXPORT.fullmatch(line):
            if cmd_index < 0:
                return False
            saw_export = True
        else:
            return False
    if cmd_index < 0 or not saw_export:
        return False
    # If anything runs after fetch-edge-source (e.g. writing GITHUB_ENV), set -e must already be active before it.
    if cmd_index < len(run_lines) - 1 and not set_e_before_cmd:
        return False
    return True


def check_reference_commits(root: Path = ROOT, *, check_ci: bool = True) -> str:
    """Require Ferrum Edge commit and release version pins to agree across package, harness and (optionally) CI."""
    pkg_commit = _read_string_literal(root / INIT, "FERRUM_EDGE_REFERENCE_COMMIT", INIT)
    if not COMMIT_RE.fullmatch(pkg_commit):
        raise ReleaseError(f"{INIT}: FERRUM_EDGE_REFERENCE_COMMIT {pkg_commit!r} is not a 40-hex commit id")
    harness_commit = _read_string_literal(root / HARNESS_INIT, "FERRUM_EDGE_REFERENCE_COMMIT", HARNESS_INIT)
    if not COMMIT_RE.fullmatch(harness_commit):
        raise ReleaseError(f"{HARNESS_INIT}: FERRUM_EDGE_REFERENCE_COMMIT {harness_commit!r} is not a 40-hex commit id")
    if harness_commit != pkg_commit:
        raise ReleaseError(f"{HARNESS_INIT} FERRUM_EDGE_REFERENCE_COMMIT ({harness_commit}) does not match "
                           f"{INIT} ({pkg_commit})")
    expected_version = _read_string_literal(root / HARNESS_FERRUM, "EXPECTED_FERRUM_VERSION", HARNESS_FERRUM)
    if not VERSION_RE.fullmatch(expected_version):
        raise ReleaseError(f"{HARNESS_FERRUM}: EXPECTED_FERRUM_VERSION {expected_version!r} is not X.Y.Z")
    if not check_ci:
        return pkg_commit
    expected_tag = f"v{expected_version}"

    ci_text = (root / CI_WORKFLOW).read_text(encoding="utf-8")
    env, steps = _parse_ci_ferrum_runtime(ci_text)
    ci_version = env.get("FERRUM_EDGE_VERSION")
    if ci_version != expected_tag:
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime FERRUM_EDGE_VERSION ({ci_version!r}) does not match "
                           f"{HARNESS_FERRUM} ({expected_tag!r})")
    ci_commit = env.get("FERRUM_EDGE_COMMIT")
    if ci_commit != pkg_commit:
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime FERRUM_EDGE_COMMIT ({ci_commit!r}) does not match "
                           f"{INIT} ({pkg_commit!r})")
    ci_sha256 = env.get("FERRUM_EDGE_SHA256")
    if not isinstance(ci_sha256, str) or not _SHA256_HEX_RE.fullmatch(ci_sha256):
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime FERRUM_EDGE_SHA256 must be a 64-hex SHA-256 digest")
    ci_asset = env.get("FERRUM_EDGE_ASSET")
    if ci_asset != SUPPORTED_LINUX_EDGE_ASSET:
        raise ReleaseError(
            f"{CI_WORKFLOW}: ferrum-runtime FERRUM_EDGE_ASSET ({ci_asset!r}) must be {SUPPORTED_LINUX_EDGE_ASSET!r}"
        )
    protected = {
        "FERRUM_EDGE_VERSION",
        "FERRUM_EDGE_COMMIT",
        "FERRUM_EDGE_SRC",
        "FERRUM_EDGE_SRC_COMMIT",
        "FERRUM_EDGE_BIN",
        "FERRUM_EDGE_SHA256",
        "FERRUM_EDGE_ASSET",
    }
    for step in steps:
        if "env" in step:
            step_env = step["env"]
            if step_env is not None and not isinstance(step_env, dict):
                raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime step env must be a mapping")
            if isinstance(step_env, dict):
                overridden = sorted(k for k in step_env if k in protected)
                if overridden:
                    raise ReleaseError(
                        f"{CI_WORKFLOW}: ferrum-runtime step must not override {', '.join(overridden)} in step env"
                    )
    bin_idx = next((idx for idx, step in enumerate(steps) if _step_fetches_edge_binary(step)), None)
    if bin_idx is None:
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime must include an unconditional Bash step fetching, "
                           "verifying FERRUM_EDGE_SHA256, and exporting FERRUM_EDGE_BIN")
    fetch_idx = next((idx for idx, step in enumerate(steps) if _step_invokes_fetch_edge_source(step)), None)
    if fetch_idx is None:
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime must include an unconditional step running "
                           'scripts/release_check.py fetch-edge-source with --tag "$FERRUM_EDGE_VERSION" '
                           'and --commit "$FERRUM_EDGE_COMMIT"')
    after_both = max(bin_idx, fetch_idx) + 1
    if not any(_step_runs_schema_tests(step) for step in steps[after_both:]):
        raise ReleaseError(f"{CI_WORKFLOW}: ferrum-runtime must include an unconditional schema & binary admission "
                           "step after binary and source fetches running tests/test_ferrum_reference.py with "
                           'FERRUM_EDGE_REQUIRE_SRC: "1" and FERRUM_EDGE_REQUIRE_SYNTHETIC_CA: "1"')
    return pkg_commit


def check_tag(tag: str, version: str) -> None:
    if not TAG_RE.fullmatch(tag):
        raise ReleaseError(f"tag {tag!r} is not a strict vX.Y.Z release tag")
    if tag != f"v{version}":
        raise ReleaseError(f"tag {tag!r} does not match the package version {version!r} (expected 'v{version}')")


def changelog_section(text: str, version: str) -> str:
    """Return the stripped body of the dated ``## [version]`` section of a changelog."""
    if not VERSION_RE.fullmatch(version):
        raise ReleaseError(f"{version!r} is not a strict X.Y.Z version")
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        match = _SECTION_RE.match(line)
        if match and match.group("name") == version:
            if start is not None:
                raise ReleaseError(f"CHANGELOG.md has more than one [{version}] section")
            rest = match.group("rest").rstrip()
            if not _DATE_RE.fullmatch(rest):
                raise ReleaseError(f"CHANGELOG.md section [{version}] must be headed '## [{version}] - YYYY-MM-DD'")
            try:
                datetime.date.fromisoformat(rest[3:])
            except ValueError:
                raise ReleaseError(f"CHANGELOG.md section [{version}] has an impossible date {rest[3:]!r}") from None
            start = index + 1
    if start is None:
        raise ReleaseError(f"CHANGELOG.md has no [{version}] section")
    end = len(lines)
    for index in range(start, len(lines)):
        if lines[index].startswith("## "):
            end = index
            break
    body = "\n".join(lines[start:end]).strip()
    if not body:
        raise ReleaseError(f"CHANGELOG.md section [{version}] is empty")
    if UNTAGGED_MARKER in body:
        raise ReleaseError(f"CHANGELOG.md section [{version}] is marked as an untagged historical entry; "
                           "release a new version with its own section instead")
    return body + "\n"


def _metadata(raw: bytes):
    return HeaderParser().parsestr(raw.decode("utf-8"))


def _check_metadata(meta, version: str, where: str) -> None:
    problems = []
    if meta.get("Name") != DIST_NAME:
        problems.append(f"Name is {meta.get('Name')!r}, expected {DIST_NAME!r}")
    if meta.get("Version") != version:
        problems.append(f"Version is {meta.get('Version')!r}, expected {version!r}")
    if meta.get("License-Expression") != LICENSE_EXPRESSION:
        problems.append(f"License-Expression is {meta.get('License-Expression')!r}, expected {LICENSE_EXPRESSION!r}")
    license_files = meta.get_all("License-File") or []
    for name in LICENSE_FILES:
        if name not in license_files:
            problems.append(f"License-File {name!r} is missing")
    classifiers = meta.get_all("Classifier") or []
    if any(c.startswith("License ::") for c in classifiers):
        problems.append("a License :: classifier is present next to License-Expression")
    problems.extend(check_dev_status_classifiers(classifiers, version))
    if meta.get("Description-Content-Type", "").split(";")[0].strip() != "text/markdown":
        problems.append("Description-Content-Type is not text/markdown")
    if not meta.get_all("Project-URL"):
        problems.append("no Project-URL entries")
    if not any(REQUIRED_DEPENDENCY.match(req) for req in meta.get_all("Requires-Dist") or []):
        problems.append("Requires-Dist does not name PyYAML")
    if problems:
        raise ReleaseError(f"{where}: " + "; ".join(problems))


def source_modules(root: Path = ROOT) -> list[str]:
    """The package's ``.py`` files, relative to ``src/`` (``ferrum_migration/cli.py``...)."""
    src = root / "src"
    modules = sorted(path.relative_to(src).as_posix() for path in (src / FILE_STEM).rglob("*.py")
                     if "__pycache__" not in path.parts)
    if not modules:
        raise ReleaseError(f"no modules found under {src / FILE_STEM}")
    return modules


def _compare_modules(found: list[str], expected: list[str], where: str) -> None:
    missing = sorted(set(expected) - set(found))
    extra = sorted(set(found) - set(expected))
    if missing or extra:
        raise ReleaseError(f"{where}: modules differ from src/{FILE_STEM}: missing {missing}, unexpected {extra}")


def check_dists(dist_dir: Path, version: str, root: Path = ROOT) -> list[str]:
    expected_modules = source_modules(root)
    sdist = f"{FILE_STEM}-{version}.tar.gz"
    wheel = f"{FILE_STEM}-{version}-py3-none-any.whl"
    present = sorted(path.name for path in dist_dir.iterdir())
    if present != sorted([sdist, wheel]):
        raise ReleaseError(f"{dist_dir}: expected exactly {sdist} and {wheel}, found {present}")

    with zipfile.ZipFile(dist_dir / wheel) as archive:
        info = f"{FILE_STEM}-{version}.dist-info"
        names = set(archive.namelist())
        _check_metadata(_metadata(archive.read(f"{info}/METADATA")), version, wheel)
        entry_points = archive.read(f"{info}/entry_points.txt").decode("utf-8")
        if ENTRY_POINT not in [line.strip() for line in entry_points.splitlines()]:
            raise ReleaseError(f"{wheel}: console script {ENTRY_POINT!r} is missing")
        for name in LICENSE_FILES:
            if f"{info}/licenses/{name}" not in names:
                raise ReleaseError(f"{wheel}: {info}/licenses/{name} is missing")
        _compare_modules([name for name in names if name.startswith(f"{FILE_STEM}/") and name.endswith(".py")],
                         expected_modules, wheel)

    with tarfile.open(dist_dir / sdist, "r:gz") as archive:
        prefix = f"{FILE_STEM}-{version}"
        member = archive.extractfile(f"{prefix}/PKG-INFO")
        if member is None:
            raise ReleaseError(f"{sdist}: PKG-INFO is missing")
        _check_metadata(_metadata(member.read()), version, sdist)
        names = set(archive.getnames())
        for name in LICENSE_FILES + ("README.md", "pyproject.toml"):
            if f"{prefix}/{name}" not in names:
                raise ReleaseError(f"{sdist}: {name} is missing")
        src_prefix = f"{prefix}/src/"
        _compare_modules([name[len(src_prefix):] for name in names
                          if name.startswith(f"{src_prefix}{FILE_STEM}/") and name.endswith(".py")],
                         expected_modules, sdist)
    return [sdist, wheel]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch_pypi_release(version: str, base: str = PYPI_JSON, timeout: float = 30.0) -> dict | None:
    """Return PyPI's JSON for ``DIST_NAME`` ``version``, or None when PyPI has no such release."""
    url = f"{base}/{DIST_NAME}/{version}/json"
    request = urllib.request.Request(url, headers={"Accept": "application/json", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise ReleaseError(f"PyPI answered HTTP {exc.code} for {url}") from None


def pypi_upload_plan(dist_dir: Path, version: str, release: dict | None) -> list[Path]:
    """Return the local distributions PyPI does not have yet.

    A file PyPI already has must be byte-identical to the local one (same SHA-256), and PyPI
    must not have any file for this version that is not a local distribution.
    """
    local = {path.name: path for path in sorted(dist_dir.iterdir()) if path.is_file()}
    if not local:
        raise ReleaseError(f"{dist_dir}: no distributions")
    published: dict[str, str] = {}
    if release is not None:
        info_version = (release.get("info") or {}).get("version")
        if info_version is not None and info_version != version:
            raise ReleaseError(f"PyPI answered for version {info_version!r}, expected {version!r}")
        for entry in release.get("urls") or []:
            name = entry.get("filename")
            digest = (entry.get("digests") or {}).get("sha256")
            if not isinstance(name, str) or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ReleaseError("PyPI listed a file without a filename or a SHA-256 digest")
            if name in published:
                raise ReleaseError(f"PyPI listed {name} twice")
            published[name] = digest
    unexpected = sorted(set(published) - set(local))
    if unexpected:
        raise ReleaseError(f"PyPI has files for {version} that this run did not build: {unexpected}")
    missing = []
    for name, path in local.items():
        if name in published:
            actual = sha256_file(path)
            if published[name] != actual:
                raise ReleaseError(f"{name} on PyPI has SHA-256 {published[name]}, but this run built {actual}")
        else:
            missing.append(path)
    return missing


def check_release_assets(dist_dir: Path, sums: Path, downloaded: Path) -> list[str]:
    """Require the assets of an existing GitHub release to equal this run's files exactly."""
    expected = {path.name: path for path in dist_dir.iterdir() if path.is_file()}
    if sums.name in expected:
        raise ReleaseError(f"{dist_dir} must not contain {sums.name}")
    expected[sums.name] = sums
    actual = {path.name: path for path in downloaded.iterdir() if path.is_file()}
    others = [path.name for path in downloaded.iterdir() if not path.is_file()]
    if others or set(actual) != set(expected):
        raise ReleaseError(f"existing release assets {sorted(actual) + sorted(others)} are not exactly "
                           f"{sorted(expected)}")
    for name in sorted(expected):
        want, got = sha256_file(expected[name]), sha256_file(actual[name])
        if want != got:
            raise ReleaseError(f"existing release asset {name} has SHA-256 {got}, but this run built {want}")
    return sorted(expected)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version", help="print the package version")
    sub.add_parser("repo", help="check pyproject classifiers and cross-file Ferrum Edge reference commit sync")
    fetch = sub.add_parser("fetch-edge-source", help="fetch a tagged Ferrum Edge commit and verify tag == commit")
    fetch.add_argument("--dest", type=Path, required=True)
    fetch.add_argument("--tag", required=True)
    fetch.add_argument("--commit", required=True)
    fetch.add_argument("--repo", default=EDGE_REPO_URL)
    fetch_bin = sub.add_parser("fetch-edge-binary", help="download, SHA-256 verify, and smoke-check ferrum-edge binary")
    fetch_bin.add_argument("--dest", type=Path, required=True)
    fetch_bin.add_argument("--version", required=True)
    fetch_bin.add_argument("--asset", required=True)
    fetch_bin.add_argument("--sha256", required=True)
    fetch_bin.add_argument("--base-url", default=EDGE_RELEASE_BASE_URL)
    tag = sub.add_parser("tag", help="require a tag equal to v + the package version")
    tag.add_argument("--tag", required=True)
    notes = sub.add_parser("notes", help="write a CHANGELOG.md section body")
    notes.add_argument("--version", required=True)
    notes.add_argument("--changelog", type=Path, default=ROOT / "CHANGELOG.md")
    notes.add_argument("--out", type=Path, required=True)
    dist = sub.add_parser("dist", help="check built sdist and wheel")
    dist.add_argument("--dir", type=Path, required=True)
    assets = sub.add_parser("release-assets", help="compare an existing release's assets with this run's files")
    assets.add_argument("--dist", type=Path, required=True)
    assets.add_argument("--sums", type=Path, required=True)
    assets.add_argument("--downloaded", type=Path, required=True)
    plan = sub.add_parser("pypi-plan", help="copy the distributions PyPI does not have yet into --upload-dir")
    plan.add_argument("--dir", type=Path, required=True)
    plan.add_argument("--upload-dir", type=Path, required=True)
    plan.add_argument("--github-output", type=Path, help="append upload=true|false to this file")
    plan.add_argument("--index", default=PYPI_JSON, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    try:
        version = package_version()
        if args.command == "version":
            print(version)
        elif args.command == "repo":
            check_pyproject_classifiers(version)
            commit = check_reference_commits()
            print(f"ok: version {version}, reference commit {commit[:12]}")
        elif args.command == "fetch-edge-source":
            resolved = fetch_edge_source(args.dest, args.tag, args.commit, args.repo)
            print(f"ok: {args.tag} -> {resolved}")
        elif args.command == "fetch-edge-binary":
            binary = fetch_edge_binary(args.dest, args.version, args.asset, args.sha256, args.base_url)
            print(f"ok: {binary}")
        elif args.command == "tag":
            check_tag(args.tag, version)
            check_pyproject_classifiers(version)
            check_reference_commits(check_ci=False)
            print(version)
        elif args.command == "notes":
            if args.version != version:
                raise ReleaseError(f"--version {args.version!r} is not the package version {version!r}")
            args.out.write_text(changelog_section(args.changelog.read_text(encoding="utf-8"), version),
                                encoding="utf-8")
        elif args.command == "dist":
            check_pyproject_classifiers(version)
            check_reference_commits(check_ci=False)
            for name in check_dists(args.dir, version):
                print(f"ok: {name}")
        elif args.command == "release-assets":
            for name in check_release_assets(args.dist, args.sums, args.downloaded):
                print(f"matches: {name}")
        elif args.command == "pypi-plan":
            check_dists(args.dir, version)
            missing = pypi_upload_plan(args.dir, version, fetch_pypi_release(version, args.index))
            args.upload_dir.mkdir(parents=True, exist_ok=False)
            for path in missing:
                shutil.copy2(path, args.upload_dir / path.name)
            for path in sorted(args.dir.iterdir()):
                state = "upload" if path in missing else "already on PyPI (SHA-256 matches)"
                print(f"{path.name}: {state}")
            if args.github_output is not None:
                with args.github_output.open("a", encoding="utf-8") as handle:
                    handle.write(f"upload={'true' if missing else 'false'}\n")
    except (ReleaseError, OSError, KeyError, ValueError, zipfile.BadZipFile, tarfile.TarError) as exc:
        print(f"release check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
