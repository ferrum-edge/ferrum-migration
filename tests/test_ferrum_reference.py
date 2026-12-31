"""Independent checks against Ferrum Edge itself (skipped when it is not available).

* ``FERRUM_EDGE_SRC`` (or a sibling ``../refs/ferrum-edge`` checkout): every key
  the tool emits must be a non-``serde(skip)`` field of the matching Ferrum struct,
  every plugin config key must appear in that plugin's source, and every
  ``ferrum.conf`` key must be in Ferrum's public settings inventory. The source is
  read at the pinned ``FERRUM_EDGE_REFERENCE_COMMIT`` unless ``FERRUM_EDGE_SRC_COMMIT``
  names another full commit (the Edge main drift workflow checks Edge ``main`` this way).
* ``FERRUM_EDGE_REQUIRE_SYNTHETIC_CA`` (set by CI): failing to create the synthetic CA below fails the
  admission test instead of skipping the fixture.
* ``FERRUM_EDGE_BIN``: every fixture's generated resources must pass
  ``ferrum-edge validate -m file -c resources.yaml`` (Ferrum's real admission
  pipeline). The command runs in an empty temp directory with a minimal
  environment; a random throwaway basic-auth HMAC secret is supplied only
  because basic_auth construction requires one.

  Some fixtures intentionally reference operator-supplied backend TLS files
  (the Istio DestinationRule names ``/etc/certs/internal-ca.pem``). Ferrum
  checks such files at load time, so a missing file is a correct rejection,
  not a converter bug. For admission testing, the test generates a throwaway
  synthetic CA with ``openssl`` inside its temp directory and points a *copy*
  of the resources at it. Verification stays enabled, and the converter output
  itself keeps the operator path (asserted by the unit tests). Without
  ``openssl`` those fixtures are skipped explicitly; the rest still run.
"""

import copy
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from helpers import ROOT, fixture_path, migrate, read_fixture

from ferrum_migration import FERRUM_EDGE_REFERENCE_COMMIT, util
from ferrum_migration.envprofile import KNOWN_SETTINGS, render

CASES = [("kong", ("kong", "kong.yaml"), "yaml"), ("nginx", ("nginx", "nginx.conf"), "nginx"),
         ("traefik", ("traefik", "dynamic.yaml"), "yaml"), ("traefik", ("traefik", "dynamic.toml"), "toml"),
         ("envoy", ("envoy", "envoy.yaml"), "yaml"), ("istio", ("istio", "istio.yaml"), "yaml"),
         ("tyk", ("tyk", "tyk.json"), "json"),
         # Consistent hashing on cookies and headers, including values Ferrum would refuse as written (negative
         # or oversized cookie ages, non-token names, invalid paths): every source that emits hash_on_cookie_config.
         ("kong", ("sticky", "kong.yaml"), "yaml"), ("traefik", ("sticky", "traefik.yaml"), "yaml"),
         ("envoy", ("sticky", "envoy.yaml"), "yaml"), ("istio", ("sticky", "istio.yaml"), "yaml"),
         # Outlier detection, circuit breakers and connection pools: passive health and pool overrides.
         ("envoy", ("resilience", "envoy.yaml"), "yaml"), ("istio", ("resilience", "istio.yaml"), "yaml"),
         # --kubernetes-service-discovery: Kubernetes service discovery upstreams.
         ("istio", ("discovery", "istio.yaml"), "yaml", {"kubernetes_service_discovery": True})]


def source_commit() -> str:
    """The Edge commit whose source the schema checks read (the pinned reference by default)."""
    override = os.environ.get("FERRUM_EDGE_SRC_COMMIT", "")
    if override:
        if not re.fullmatch(r"[0-9a-f]{40}", override):
            raise AssertionError("FERRUM_EDGE_SRC_COMMIT must be a full 40-hex commit id")
        return override
    return FERRUM_EDGE_REFERENCE_COMMIT


def ferrum_src():
    if "FERRUM_EDGE_SRC" in os.environ:
        raw = os.environ["FERRUM_EDGE_SRC"]
        return os.path.abspath(raw) if raw else ""
    default = os.path.join(ROOT, "..", "refs", "ferrum-edge")
    if os.path.exists(os.path.join(default, ".git")):
        return os.path.abspath(default)
    return None


def struct_fields(source: str, name: str) -> set[str]:
    match = re.search(r"^pub struct " + re.escape(name) + r" \{\n(.*?)^\}", source, re.S | re.M)
    if not match:
        raise AssertionError(f"struct {name} not found")
    fields, skip = set(), False
    for line in match.group(1).splitlines():
        stripped = line.strip()
        if stripped.startswith("#[serde(") and re.search(r"\bskip\b(?!_)", stripped):
            skip = True
        field = re.match(r"pub (\w+):", stripped)
        if field:
            if not skip:
                fields.add(field.group(1))
            skip = False
    return fields


def outputs():
    # The synthetic Traefik fixtures stand for deployments whose every effective routing, TLS and access control is in
    # the input (no static entryPoint controls, no TLS options outside it, no competing routers), so they are converted
    # with the operator's statement (as with --assert-traefik-input-includes-effective-controls); the default refusal
    # output is admitted separately (test_traefik_default_refusal_passes_ferrum_validate), and so are the TLS options
    # scope and sniStrict refusals (test_traefik_tls_option_refusals_pass_ferrum_validate).
    for platform, parts, fmt, *options in CASES:
        result, _report, plan = migrate(platform, read_fixture(*parts), fmt=fmt, include_secrets=False,
                                        traefik_controls_asserted=platform == "traefik", **(options[0] if options else {}))
        yield platform, parts, result, plan


def require_ferrum_src() -> bool:
    return bool(os.environ.get("FERRUM_EDGE_REQUIRE_SRC"))


@unittest.skipUnless(ferrum_src() is not None or require_ferrum_src(),
                     "Ferrum Edge source not available (set FERRUM_EDGE_SRC)")
class FerrumSourceSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = ferrum_src()
        commit = source_commit()
        git = shutil.which("git")
        if not git or not cls.src or not os.path.isdir(cls.src):
            raise AssertionError(
                f"FERRUM_EDGE_SRC ({cls.src!r}) must be a git repository containing commit {commit}"
            )
        check = subprocess.run(
            [git, "-C", cls.src, "rev-parse", "--verify", f"{commit}^{{commit}}"],
            capture_output=True, text=True, check=False,
        )
        if check.returncode != 0 or check.stdout.strip() != commit:
            raise AssertionError(f"FERRUM_EDGE_SRC ({cls.src}) does not contain commit {commit}")
        blob = subprocess.run(
            [git, "-C", cls.src, "cat-file", "-e", f"{commit}:src/config/types.rs"],
            capture_output=True, text=True, check=False,
        )
        if blob.returncode != 0:
            raise AssertionError(f"FERRUM_EDGE_SRC ({cls.src}) cannot serve {commit}:src/config/types.rs")
        cls.git = git
        cls.pinned_commit = commit
        cls.types = cls.read_source("src/config/types.rs")

    @classmethod
    def read_source(cls, relpath: str) -> str:
        completed = subprocess.run(
            [cls.git, "-C", cls.src, "show", f"{cls.pinned_commit}:{relpath}"],
            capture_output=True, text=True, check=True,
        )
        return completed.stdout

    def fields(self, name):
        return struct_fields(self.types, name)

    def test_reference_commit(self):
        obj_type = subprocess.run(
            [self.git, "-C", self.src, "cat-file", "-t", self.pinned_commit],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(obj_type.returncode, 0, obj_type.stderr)
        self.assertEqual(obj_type.stdout.strip(), "commit")
        self.assertEqual(self.pinned_commit, source_commit())
        if not os.environ.get("FERRUM_EDGE_SRC_COMMIT"):
            self.assertEqual(self.pinned_commit, FERRUM_EDGE_REFERENCE_COMMIT)

    def test_numeric_limits_match_the_source(self):
        balancer = self.read_source("src/load_balancer.rs")
        rate_limit = self.read_source("src/plugins/utils/rate_limit.rs")
        for source, name, value in (
                (self.types, "MAX_TARGET_WEIGHT", util.MAX_TARGET_WEIGHT), (self.types, "MAX_RETRIES", util.MAX_RETRIES),
                (self.types, "MAX_TIMEOUT_MS", util.MAX_TIMEOUT_MS),
                (balancer, "WRR_MAX_SCHEDULE_LEN", util.MAX_WEIGHT_CYCLE),
                (balancer, "MAX_BITSET_TARGETS", util.WEIGHT_CYCLE_TARGETS),
                (rate_limit, "MAX_RATE_LIMIT_MAX_REQUESTS", util.MAX_RATE_LIMIT_REQUESTS)):
            with self.subTest(name=name):
                found = re.search(rf"const {name}: \w+ = ([0-9_]+);", source)
                self.assertIsNotNone(found)
                self.assertEqual(int(found.group(1).replace("_", "")), value)

    def test_emitted_keys_are_accepted_struct_fields(self):
        top = self.fields("GatewayConfig") | {"resource_counts"}
        proxy, consumer = self.fields("Proxy"), self.fields("Consumer")
        upstream, plugin_config = self.fields("Upstream"), self.fields("PluginConfig")
        target, retry = self.fields("UpstreamTarget"), self.fields("RetryConfig")
        active, passive = self.fields("ActiveHealthCheck"), self.fields("PassiveHealthCheck")
        cookie, health = self.fields("HashOnCookieConfig"), self.fields("HealthCheckConfig")
        association = self.fields("PluginAssociation")
        for platform, parts, result, _plan in outputs():
            config = result.config
            with self.subTest(fixture="/".join(parts)):
                self.assertLessEqual(set(config), top)
                for item in config["proxies"]:
                    self.assertLessEqual(set(item), proxy, item["id"])
                    self.assertLessEqual(set(item.get("retry", {})), retry)
                    for link in item.get("plugins", []):
                        self.assertLessEqual(set(link), association)
                for item in config["consumers"]:
                    self.assertLessEqual(set(item), consumer)
                for item in config["plugin_configs"]:
                    self.assertLessEqual(set(item), plugin_config)
                for item in config["upstreams"]:
                    self.assertLessEqual(set(item), upstream, item["id"])
                    for t in item["targets"]:
                        self.assertLessEqual(set(t), target)
                    checks = item.get("health_checks", {})
                    self.assertLessEqual(set(checks), health)
                    self.assertLessEqual(set(checks.get("active", {})), active)
                    self.assertLessEqual(set(checks.get("passive", {})), passive)
                    self.assertLessEqual(set(item.get("hash_on_cookie_config", {})), cookie)
                    discovery = item.get("service_discovery", {})
                    self.assertLessEqual(set(discovery), self.fields("ServiceDiscoveryConfig"))
                    self.assertLessEqual(set(discovery.get("kubernetes", {})), self.fields("KubernetesConfig"))

    def test_plugin_config_keys_appear_in_plugin_source(self):
        cache = {}
        for _platform, parts, result, _plan in outputs():
            for item in result.config["plugin_configs"]:
                name = item["plugin_name"]
                if name not in cache:
                    cache[name] = set(re.findall(r'"([a-z][a-z0-9_]*)"', self.read_source(f"src/plugins/{name}.rs")))
                keys = set(item["config"])
                for rule in item["config"].get("rules", []):
                    if name == "mesh_route_dispatch":  # test_dispatch_rules_and_triggers_are_accepted_struct_fields
                        continue
                    keys |= set(rule) | ({rule["operation"], rule["target"]} if "operation" in rule else set())
                for limit in item["config"].get("limits", []):
                    keys |= set(limit)
                keys |= set(item["config"].get("trigger", {}))
                with self.subTest(fixture="/".join(parts), plugin=name):
                    self.assertLessEqual(keys, cache[name] | {"header"})

    def test_dispatch_rules_and_triggers_are_accepted_struct_fields(self):
        dispatch = self.read_source("src/plugins/mesh_route_dispatch.rs")
        trigger = self.read_source("src/config/plugin_trigger.rs")
        rule_fields, match_fields = struct_fields(dispatch, "RouteRule"), struct_fields(dispatch, "MatchCriteria")
        nested = {"destination": struct_fields(dispatch, "RouteDestination"),
                  "rewrite": struct_fields(dispatch, "RouteRewriteConfig")}
        node_fields = struct_fields(trigger, "PluginTriggerNode")
        test_fields = struct_fields(trigger, "PluginTriggerMatch")
        string_fields = struct_fields(trigger, "PluginTriggerStringMatch")
        field_fields = struct_fields(trigger, "PluginTriggerFieldMatch")
        self.assertIn("match_", rule_fields & node_fields)
        seen = set()

        def check_node(node):
            self.assertLessEqual({key.replace("match", "match_") for key in node}, node_fields)
            for child in node.get("all", []) + node.get("any", []) + ([node["not"]] if "not" in node else []):
                check_node(child)
            tests = node.get("match", {})
            self.assertLessEqual(set(tests), test_fields)
            for key, value in tests.items():
                seen.add(key)
                if isinstance(value, dict):
                    self.assertLessEqual(set(value), field_fields if "name" in value else string_fields)

        for _platform, parts, result, _plan in outputs():
            for item in result.config["plugin_configs"]:
                with self.subTest(fixture="/".join(parts), plugin=item["plugin_name"]):
                    if "trigger" in item:
                        self.assertEqual(set(item["trigger"]), {"when"})
                        check_node(item["trigger"]["when"])
                    if item["plugin_name"] != "mesh_route_dispatch":
                        continue
                    for rule in item["config"]["rules"]:
                        self.assertLessEqual({key.replace("match", "match_") for key in rule}, rule_fields)
                        self.assertLessEqual(set(rule["match"]), match_fields)
                        for key, accepted in nested.items():
                            self.assertLessEqual(set(rule.get(key, {})), accepted)
                        seen |= set(rule)
        self.assertLessEqual({"method", "path", "rewrite", "response_transform", "timeout_ms"}, seen)

    def test_settings_are_in_public_inventory(self):
        inventory = set(re.findall(r'"(FERRUM_[A-Z0-9_]+)"', self.read_source("src/config/public_env_inventory.rs")))
        self.assertLessEqual(KNOWN_SETTINGS, inventory)
        for platform, _parts, result, plan in outputs():
            for mode in ("file", "database", "cp", "dp"):
                text = render(mode, platform, plan.settings, result.tls_only, result.basic_auth_used, "resources.yaml")
                for line in text.splitlines():
                    if line and not line.startswith("#"):
                        self.assertIn(line.split("=", 1)[0], inventory)


TLS_FILE_FIELDS = {
    "backend_tls_server_ca_cert_path": "cert",
    "backend_tls_client_cert_path": "cert",
    "backend_tls_client_key_path": "key",
}


def operator_tls_files(config: dict) -> list[tuple[str, str, str]]:
    """``(kind, id, field)`` for every operator-supplied backend TLS file the output names."""
    found = []
    for kind in ("proxies", "upstreams"):
        for item in config.get(kind, []):
            for field in TLS_FILE_FIELDS:
                if item.get(field):
                    found.append((kind, item["id"], field))
    return found


def make_synthetic_ca(directory: str) -> dict | None:
    """Throwaway self-signed CA (cert + key) inside ``directory``; None without openssl.

    The key never leaves the temp directory, is valid for two days and protects nothing.
    """
    openssl = shutil.which("openssl")
    if not openssl:
        return None
    cert = os.path.join(directory, "synthetic-test-ca.pem")
    key = os.path.join(directory, "synthetic-test-ca.key")
    base = [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
            "-days", "2", "-subj", "/CN=ferrum-migration synthetic test CA"]
    extensions = ["-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"]
    env = {"PATH": os.environ.get("PATH", ""), "HOME": directory, "RANDFILE": os.path.join(directory, ".rnd")}
    for argv in (base + extensions, base):  # older/LibreSSL builds may lack -addext
        completed = subprocess.run(argv, cwd=directory, env=env, capture_output=True, timeout=120, check=False)
        if completed.returncode == 0 and os.path.isfile(cert) and os.path.isfile(key):
            return {"cert": cert, "key": key}
    return None


def missing_synthetic_ca(case: unittest.TestCase, message: str) -> None:
    """A fixture that needs the synthetic CA cannot be admitted: fail under CI, skip it locally."""
    if os.environ.get("FERRUM_EDGE_REQUIRE_SYNTHETIC_CA"):
        # CI and the drift workflows: a fixture that never reaches Edge admission is a failure, not a skip.
        case.fail(message)
    case.skipTest(message)


class SyntheticCaPolicyTest(unittest.TestCase):
    def test_required_in_ci_optional_locally(self):
        probe = unittest.TestCase()
        saved = os.environ.pop("FERRUM_EDGE_REQUIRE_SYNTHETIC_CA", None)
        try:
            with self.assertRaises(unittest.SkipTest):
                missing_synthetic_ca(probe, "no CA")
            os.environ["FERRUM_EDGE_REQUIRE_SYNTHETIC_CA"] = "1"
            with self.assertRaises(AssertionError):
                missing_synthetic_ca(probe, "no CA")
        finally:
            os.environ.pop("FERRUM_EDGE_REQUIRE_SYNTHETIC_CA", None)
            if saved is not None:
                os.environ["FERRUM_EDGE_REQUIRE_SYNTHETIC_CA"] = saved

    def test_require_src_flag_fails_when_source_missing(self):
        saved_req = os.environ.pop("FERRUM_EDGE_REQUIRE_SRC", None)
        saved_src = os.environ.pop("FERRUM_EDGE_SRC", None)
        try:
            os.environ["FERRUM_EDGE_SRC"] = ""
            os.environ["FERRUM_EDGE_REQUIRE_SRC"] = "1"
            self.assertTrue(require_ferrum_src())
            with self.assertRaises(AssertionError):
                FerrumSourceSchemaTest.setUpClass()
        finally:
            os.environ.pop("FERRUM_EDGE_REQUIRE_SRC", None)
            os.environ.pop("FERRUM_EDGE_SRC", None)
            if saved_req is not None:
                os.environ["FERRUM_EDGE_REQUIRE_SRC"] = saved_req
            if saved_src is not None:
                os.environ["FERRUM_EDGE_SRC"] = saved_src

    def test_require_bin_flag_fails_when_binary_missing(self):
        saved_req = os.environ.get("FERRUM_EDGE_REQUIRE_BIN")
        saved_bin = os.environ.get("FERRUM_EDGE_BIN")
        try:
            os.environ["FERRUM_EDGE_REQUIRE_BIN"] = "1"
            os.environ.pop("FERRUM_EDGE_BIN", None)
            with self.assertRaises(AssertionError):
                FerrumBinaryValidateTest.setUpClass()
        finally:
            os.environ.pop("FERRUM_EDGE_REQUIRE_BIN", None)
            os.environ.pop("FERRUM_EDGE_BIN", None)
            if saved_req is not None:
                os.environ["FERRUM_EDGE_REQUIRE_BIN"] = saved_req
            if saved_bin is not None:
                os.environ["FERRUM_EDGE_BIN"] = saved_bin


def with_synthetic_tls_files(config: dict, files: dict) -> dict:
    """Copy of ``config`` whose backend TLS file fields point at the synthetic files."""
    patched = copy.deepcopy(config)
    for kind in ("proxies", "upstreams"):
        for item in patched.get(kind, []):
            for field, role in TLS_FILE_FIELDS.items():
                if item.get(field):
                    item[field] = files[role]
    return patched


class FerrumBinaryValidateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        binary = os.environ.get("FERRUM_EDGE_BIN", "").strip()
        if not binary or not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
            if os.environ.get("FERRUM_EDGE_REQUIRE_BIN") == "1":
                raise AssertionError(
                    "FERRUM_EDGE_REQUIRE_BIN=1 but FERRUM_EDGE_BIN is missing or not executable"
                )
            raise unittest.SkipTest("set FERRUM_EDGE_BIN to a ferrum-edge binary")
    def validate(self, binary: str, directory: str, config: dict, basic_auth: bool, fmt: str = "yaml"):
        if fmt == "json":
            path = os.path.join(directory, "resources.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(config, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
        else:
            path = os.path.join(directory, "resources.yaml")
            with open(path, "w", encoding="utf-8") as handle:
                yaml.safe_dump(config, handle, sort_keys=False)
        env = {"PATH": os.environ.get("PATH", ""), "HOME": directory}
        if basic_auth:
            env["FERRUM_BASIC_AUTH_HMAC_SECRET"] = secrets.token_hex(32)
        return subprocess.run([binary, "validate", "-m", "file", "-c", path], cwd=directory, env=env,
                              capture_output=True, text=True, timeout=300, check=False)

    def test_fixture_outputs_pass_ferrum_validate(self):
        binary = os.environ["FERRUM_EDGE_BIN"]
        for _platform, parts, result, _plan in outputs():
            for fmt in ("yaml", "json"):
                with self.subTest(fixture="/".join(parts), fmt=fmt), tempfile.TemporaryDirectory() as directory:
                    config = result.config
                    if operator_tls_files(config):
                        files = make_synthetic_ca(directory)
                        if files is None:
                            message = ("fixture names operator-supplied backend TLS files; openssl is needed to create "
                                       "a synthetic CA for admission testing")
                            missing_synthetic_ca(self, message)
                        config = with_synthetic_tls_files(config, files)
                    completed = self.validate(binary, directory, config, result.basic_auth_used, fmt=fmt)
                    self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                    self.assertIn("Validation passed", completed.stdout)

    def test_cli_convert_resources_format_json_passes_ferrum_validate(self):
        """End-to-end CLI check: ``convert --resources-format json`` emits resources.json + ferrum.conf Edge admits."""
        import contextlib
        import io
        from ferrum_migration.cli import main as cli_main

        binary = os.environ["FERRUM_EDGE_BIN"]
        with tempfile.TemporaryDirectory() as directory:
            out = os.path.join(directory, "out")
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                code = cli_main(["convert", fixture_path("kong", "kong.yaml"), "--from", "kong",
                                 "--out", out, "--resources-format", "json"])
            self.assertEqual(code, 4, stderr_buf.getvalue() + stdout_buf.getvalue())
            resources_json = os.path.join(out, "resources.json")
            ferrum_conf = os.path.join(out, "ferrum.conf")
            self.assertTrue(os.path.isfile(resources_json))
            self.assertFalse(os.path.exists(os.path.join(out, "resources.yaml")))
            self.assertTrue(os.path.isfile(ferrum_conf))
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": directory,
                "FERRUM_BASIC_AUTH_HMAC_SECRET": secrets.token_hex(32),
            }
            completed = subprocess.run(
                [binary, "validate", "--settings", ferrum_conf, "--spec", resources_json],
                cwd=out, env=env, capture_output=True, text=True, timeout=300, check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertIn("Validation passed", completed.stdout)

    def test_listener_tls_settings_pass_ferrum_validate(self):
        """Edge admits the FERRUM_TLS_* settings the profile takes over from the source's HTTPS listeners."""
        import contextlib
        import io
        from ferrum_migration.cli import main as cli_main

        binary = os.environ["FERRUM_EDGE_BIN"]
        for limits, names in (
            ("ssl_protocols TLSv1.3;", ["FERRUM_TLS_MIN_VERSION=1.3"]),
            ("ssl_ciphers AES256+EECDH; ssl_ecdh_curve secp384r1:prime256v1;",
             ["FERRUM_TLS_CIPHER_SUITES=TLS_AES_128_GCM_SHA256,", "FERRUM_TLS_KEY_EXCHANGE_GROUPS=secp256r1,secp384r1"]),
        ):
            with self.subTest(limits=limits), tempfile.TemporaryDirectory() as directory:
                ca = make_synthetic_ca(directory)
                if ca is None:
                    missing_synthetic_ca(self, "openssl unavailable for synthetic frontend TLS cert")
                source, out = os.path.join(directory, "nginx.conf"), os.path.join(directory, "out")
                with open(source, "w", encoding="utf-8") as handle:
                    handle.write(f"""http {{ server {{ listen 8443 ssl; server_name app.example.test; {limits}
                        ssl_certificate {ca['cert']}; ssl_certificate_key {ca['key']};
                        location / {{ proxy_pass http://127.0.0.1:19090; }} }} }}""")
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    code = cli_main(["convert", source, "--from", "nginx", "--out", out])
                self.assertEqual(code, 0, output.getvalue())
                settings = os.path.join(out, "ferrum.conf")
                with open(settings, encoding="utf-8") as handle:
                    profile = handle.read()
                for name in names:
                    self.assertIn(f"\n{name}", profile)
                completed = subprocess.run(
                    [binary, "validate", "--settings", settings, "--spec", os.path.join(out, "resources.yaml")],
                    cwd=out, env={"PATH": os.environ.get("PATH", ""), "HOME": directory}, capture_output=True, text=True,
                    timeout=300, check=False)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                self.assertIn("Validation passed", completed.stdout)

    def test_repeated_source_names_pass_ferrum_validate(self):
        """Admission regression: one route and one host scope projected twice must not repeat proxy names.

        A normal synthetic Istio VirtualService bound through a plaintext and an HTTPS server with disjoint hosts
        yields two direct-response proxies and two closures from the same source names (Ferrum Edge v1.7.0 admits
        neither duplicate proxy names nor duplicate ids). A plain emitter case with names that collide after
        truncation or case folding is validated too. No traffic is sent.
        """
        binary = os.environ["FERRUM_EDGE_BIN"]
        istio = (
            "apiVersion: networking.istio.io/v1\nkind: Gateway\nmetadata: {name: gw, namespace: default}\nspec:\n"
            "  servers:\n"
            "    - port: {number: 80, name: http, protocol: HTTP}\n      hosts: [a.example.test]\n"
            "    - port: {number: 443, name: https, protocol: HTTPS}\n      hosts: [b.example.test]\n"
            "      tls: {mode: SIMPLE, serverCertificate: /etc/synthetic/server.crt, "
            "privateKey: /etc/synthetic/server.key}\n"
            "---\napiVersion: networking.istio.io/v1\nkind: VirtualService\n"
            "metadata: {name: app, namespace: default}\nspec:\n  hosts: [a.example.test, b.example.test]\n"
            "  gateways: [gw]\n  http:\n    - name: maintenance\n      match: [{uri: {exact: /maintenance}}]\n"
            "      directResponse: {status: 503, body: {string: maintenance}}\n")
        kong = (
            "_format_version: \"3.0\"\nservices:\n  - name: s\n    url: http://s.internal:8080\n    routes:\n"
            + "".join(f"      - {{name: {name}, paths: [/r{index}/]}}\n"
                      for index, name in enumerate(["Api", "api", "x" * 300 + "a", "x" * 300 + "b"])))
        for platform, text, tls_only in (("istio", istio, False), ("istio", istio, True), ("kong", kong, False)):
            result, _report, _plan = migrate(platform, text, tls_only=tls_only)
            names = [proxy["name"] for proxy in result.config["proxies"]]
            with self.subTest(platform=platform, tls_only=tls_only), tempfile.TemporaryDirectory() as directory:
                self.assertEqual(len(names), len(set(names)))
                completed = self.validate(binary, directory, result.config, result.basic_auth_used)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                self.assertIn("Validation passed", completed.stdout)

    def test_frontend_scope_outputs_pass_ferrum_validate(self):
        """Admission regression: mixed main plaintext/HTTPS plans, refused or kept, load in Ferrum.

        Synthetic NGINX and Envoy inputs where a plaintext-only scope overlaps an HTTPS scope (both refused as
        fail-closed placeholders), plus an NGINX plan whose HTTPS scope sits behind a redirect (kept). Only the
        resources are validated; no client CA or certificate file is needed and no traffic is sent.
        """
        from test_envoy import two_listener_bootstrap

        binary = os.environ["FERRUM_EDGE_BIN"]
        default = ("server { listen 80 default_server; listen 443 ssl default_server; "
                   "ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key; "
                   "return 444; }\n")
        secure = ("server { listen 443 ssl; server_name app.example.test; "
                  "ssl_certificate /etc/synthetic/server.crt; ssl_certificate_key /etc/synthetic/server.key; "
                  "ssl_client_certificate /etc/synthetic/client-ca.pem; ssl_verify_client on; ssl_verify_depth 6; "
                  "location /secure/ { proxy_pass http://secure.internal:8080; } }\n")
        plain = ("server { listen 80; server_name app.example.test; "
                 "location /plain/ { proxy_pass http://plain.internal:8080; } }\n")
        redirect = "server { listen 80; server_name app.example.test; return 301 https://$host$request_uri; }\n"
        envoy = yaml.safe_dump(two_listener_bootstrap(("app.example.test",), ("app.example.test",),
                                                      client_ca="/etc/synthetic/client-ca.pem"))
        cases = (("nginx", default + plain + secure, "nginx", False), ("nginx", default + plain + secure, "nginx", True),
                 ("nginx", default + redirect + secure, "nginx", True), ("envoy", envoy, "yaml", False))
        for index, (platform, text, fmt, tls_only) in enumerate(cases):
            result, _report, _plan = migrate(platform, text, fmt=fmt, tls_only=tls_only)
            with self.subTest(case=index, platform=platform, tls_only=tls_only), \
                    tempfile.TemporaryDirectory() as directory:
                completed = self.validate(binary, directory, result.config, result.basic_auth_used)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                self.assertIn("Validation passed", completed.stdout)

    def test_traefik_default_refusal_passes_ferrum_validate(self):
        """Admission regression: without the input-controls statement the Traefik fixtures become placeholders only.

        Benign synthetic fixtures, converted with the default (no operator statement): every forwarding router is a
        fail-closed 503 placeholder. Only the resources are validated; no traffic is sent.
        """
        binary = os.environ["FERRUM_EDGE_BIN"]
        for parts, fmt in ((("traefik", "dynamic.yaml"), "yaml"), (("traefik", "dynamic.toml"), "toml")):
            result, report, _plan = migrate("traefik", read_fixture(*parts), fmt=fmt)
            with self.subTest(fixture="/".join(parts)), tempfile.TemporaryDirectory() as directory:
                self.assertIn("traefik-controls-unverified", {c.code for c in report.caveats})
                self.assertFalse([p for p in result.config["proxies"]
                                  if p["labels"].get("ferrum-migration/status") == "migrated"])
                completed = self.validate(binary, directory, result.config, result.basic_auth_used)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                self.assertIn("Validation passed", completed.stdout)

    def test_traefik_tls_option_refusals_pass_ferrum_validate(self):
        """Admission regression: Traefik handshake-policy refusals under the operator statement load as placeholders.

        Ordinary synthetic HTTPS routers are converted with the statement: under named TLS options (outside the one
        global 'default' policy, traefik-tls-options-scope), under a provider-qualified 'default@file' reference
        (not the unqualified global default, traefik-tls-options-scope) and under 'default' options that enable
        sniStrict (traefik-sni-strict). Each becomes a fail-closed 503 placeholder. Only the resources are validated;
        no traffic is sent.
        """
        binary = os.environ["FERRUM_EDGE_BIN"]
        service = {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}
        router = {"rule": "Host(`t.example.test`) && Path(`/t`)", "service": "s"}
        cases = {"named": ({**router, "tls": {"options": "relaxed"}}, {"relaxed": {"minVersion": "VersionTLS12"}},
                           "traefik-tls-options-scope"),
                 "qualified default": ({**router, "tls": {"options": "default@file"}},
                                       {"default": {"minVersion": "VersionTLS12"}}, "traefik-tls-options-scope"),
                 "default": ({**router, "tls": {}}, {"default": {"sniStrict": True}}, "traefik-sni-strict")}
        for label, (spec, options, code) in cases.items():
            text = yaml.safe_dump({"http": {"routers": {"r": spec}, "services": service}, "tls": {"options": options}})
            result, report, _plan = migrate("traefik", text, traefik_controls_asserted=True)
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                self.assertIn(code, {c.code for c in report.caveats})
                self.assertFalse([p for p in result.config["proxies"]
                                  if p["labels"].get("ferrum-migration/status") == "migrated"])
                completed = self.validate(binary, directory, result.config, result.basic_auth_used)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                self.assertIn("Validation passed", completed.stdout)

    def test_over_100_hosts_and_chunked_conflicts_pass_ferrum_validate(self):
        """Admission regression: source-generated >100-host closures and wildcard/host-only chunks pass ferrum-edge validate."""
        from ferrum_migration.ferrum import EmitOptions, emit
        from ferrum_migration.model import BackendRef, HostScope, Plan, RouteSpec
        from ferrum_migration.report import Report

        binary = os.environ["FERRUM_EDGE_BIN"]
        # Real NGINX source with 105 server_names + default server (exercises >100-host closure + chunked placeholders).
        names = " ".join(f"h{i}.example.test" for i in range(105))
        nginx_conf = (
            f"server {{ listen 80; server_name {names}; location /api/ {{ proxy_pass http://a.internal:80; }} }}\n"
            "server { listen 80 default_server; location / { proxy_pass http://b.internal:80; } }\n"
        )
        nginx_res, _nginx_rep, _ = migrate("nginx", nginx_conf, fmt="nginx")
        with tempfile.TemporaryDirectory() as directory:
            completed = self.validate(binary, directory, nginx_res.config, nginx_res.basic_auth_used)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertIn("Validation passed", completed.stdout)

        # Synthetic wildcard conflict merge + host-only conflict merge (>100 hosts) + HostScope.
        w1 = RouteSpec(ref="w1", name="w1", hosts=["*.example.test"] + [f"a{i}.other.test" for i in range(60)],
                       kind="prefix", path="/api", protocols=frozenset({"http"}),
                       backend=BackendRef("http", "a.internal", 80))
        w2 = RouteSpec(ref="w2", name="w2", hosts=["*.sub.example.test"] + [f"b{i}.other.test" for i in range(60)],
                       kind="prefix", path="/api", protocols=frozenset({"http"}),
                       backend=BackendRef("http", "b.internal", 80))
        ho1 = RouteSpec(ref="ho1", name="ho1", hosts=["*.ho.test"] + [f"c{i}.ho.test" for i in range(60)],
                        kind="hostonly", path=None, protocols=frozenset({"http"}),
                        backend=BackendRef("http", "c.internal", 80))
        ho2 = RouteSpec(ref="ho2", name="ho2", hosts=["exact.ho.test"] + [f"d{i}.ho.test" for i in range(60)],
                        kind="hostonly", path=None, protocols=frozenset({"http"}),
                        backend=BackendRef("http", "d.internal", 80))
        sib = RouteSpec(ref="sib", name="sib", hosts=["other.example.test"], kind="prefix", path="/api",
                        protocols=frozenset({"http"}), backend=BackendRef("http", "e.internal", 80))
        result = emit(Plan(platform="test", routes=[w1, w2, ho1, ho2, sib],
                           host_scopes=[HostScope("w1-scope", w1.hosts, None)]),
                      EmitOptions(), Report("test", "synthetic"))
        with tempfile.TemporaryDirectory() as directory:
            completed = self.validate(binary, directory, result.config, result.basic_auth_used)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertIn("Validation passed", completed.stdout)

    def test_missing_operator_ca_is_rejected_not_ignored(self):
        """Evidence that the operator-CA reference is real: Ferrum refuses it while the file is absent."""
        binary = os.environ["FERRUM_EDGE_BIN"]
        result, _report, _plan = migrate("istio", read_fixture("istio", "istio.yaml"))
        self.assertTrue(operator_tls_files(result.config))
        with tempfile.TemporaryDirectory() as directory:
            for item in result.config["upstreams"]:
                path = item.get("backend_tls_server_ca_cert_path")
                if path and os.path.exists(path):
                    self.skipTest("the operator CA path exists on this machine; the negative check needs it absent")
            completed = self.validate(binary, directory, result.config, result.basic_auth_used)
            self.assertNotEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_extended_plugins_pass_ferrum_validate(self):
        """Admission regression: all newly mapped plugins and consumer labels pass real ferrum-edge validate."""
        binary = os.environ["FERRUM_EDGE_BIN"]
        kong_text = (
            '_format_version: "3.0"\n'
            "consumers:\n"
            "  - username: alice\n"
            "    tags: [tier-gold, team-api]\n"
            "services:\n"
            "  - name: s\n"
            "    url: http://s.internal:8080\n"
            "    routes:\n"
            "      - name: ok\n"
            "        paths: [/ok/]\n"
            "        plugins:\n"
            "          - name: correlation-id\n"
            "            config: {header_name: X-Trace-ID, echo_downstream: true}\n"
        )
        traefik_text = yaml.safe_dump({
            "http": {
                "routers": {
                    "r": {"rule": "Host(`a.example.test`) && PathPrefix(`/api/`)", "service": "mirrored",
                          "middlewares": ["comp"]},
                    "r_buf": {"rule": "Host(`a.example.test`) && PathPrefix(`/buf/`)", "service": "main",
                              "middlewares": ["buf"]},
                    "r_abbr": {"rule": "Host(`a.example.test`) && PathPrefix(`/abbr/`)", "service": "mirrored_abbr"},
                },
                "middlewares": {
                    "comp": {"compress": {"encodings": ["br", "gzip"], "minResponseBodyBytes": 1024,
                                          "includedContentTypes": ["application/json", "text/plain"]}},
                    "buf": {"buffering": {"maxResponseBodyBytes": 2097152}},
                },
                "services": {
                    "mirrored": {"mirroring": {"service": "main", "mirrorBody": False,
                                               "mirrors": [{"name": "shadow", "percent": 20}]}},
                    "mirrored_abbr": {"mirroring": {"service": "main", "mirrorBody": False,
                                                    "mirrors": [{"name": "shadow_abbr", "percent": 20},
                                                                {"name": "shadow_puny", "percent": 20}]}},
                    "main": {"loadBalancer": {"servers": [{"url": "http://main.internal:8080"}]}},
                    "shadow": {"loadBalancer": {"passHostHeader": False,
                                                "servers": [{"url": "http://shadow.internal:9090"}]}},
                    "shadow_abbr": {"loadBalancer": {"passHostHeader": False,
                                                     "servers": [{"url": "http://127.1:9090"}]}},
                    "shadow_puny": {"loadBalancer": {"passHostHeader": False,
                                                     "servers": [{"url": "https://xn--a.pt:9443"}]}},
                },
            }
        })
        nginx_text = (
            "http {\n"
            "  gzip on;\n"
            "  gzip_proxied any;\n"
            "  gzip_http_version 1.0;\n"
            "  gzip_comp_level 6;\n"
            "  gzip_min_length 1024;\n"
            "  gzip_types application/json text/plain;\n"
            "  server {\n"
            "    listen 80;\n"
            "    server_name api.example.test;\n"
            "    location /api/ { proxy_pass http://svc.internal:8080; }\n"
            "  }\n"
            "}\n"
        )
        envoy_text = yaml.safe_dump({
            "static_resources": {
                "listeners": [{
                    "name": "http",
                    "address": {"socket_address": {"address": "0.0.0.0", "port_value": 8080}},
                    "filter_chains": [{"filters": [{
                        "name": "envoy.filters.network.http_connection_manager",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                            "route_config": {
                                "typed_per_filter_config": {
                                    "envoy.filters.http.cors": {
                                        "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                                        "allow_origin_string_match": [{"exact": "https://app.example.test"}],
                                        "allow_credentials": {"value": True},
                                    }
                                },
                                "virtual_hosts": [{
                                    "name": "v", "domains": ["api.example.test"],
                                    "routes": [
                                        {
                                            "name": "r",
                                            "match": {"path_separated_prefix": "/api"},
                                            "route": {"cluster": "app"},
                                        },
                                        {
                                            "name": "r_bad_cors_prefix",
                                            "match": {"path_separated_prefix": "/preview"},
                                            "route": {"cluster": "app"},
                                            "typed_per_filter_config": {
                                                "envoy.filters.http.cors": {
                                                    "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                                                    "allow_origin_string_match": [{"prefix": "https://preview.example.test"}],
                                                }
                                            },
                                        },
                                        {
                                            "name": "r_huge_cors_regex",
                                            "match": {"path_separated_prefix": "/huge-rx"},
                                            "route": {"cluster": "app"},
                                            "typed_per_filter_config": {
                                                "envoy.filters.http.cors": {
                                                    "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                                                    "allow_credentials": {"value": False},
                                                    "allow_origin_string_match": [{
                                                        "safe_regex": {
                                                            "regex": "https://portal(?:" + "[ab]01" * 70 + "){0,64}[.]example[.]test"
                                                        }
                                                    }],
                                                }
                                            },
                                        },
                                        {
                                            "name": "r_capture_cors_regex",
                                            "match": {"path_separated_prefix": "/capture-rx"},
                                            "route": {"cluster": "app"},
                                            "typed_per_filter_config": {
                                                "envoy.filters.http.cors": {
                                                    "@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                                                    "allow_credentials": {"value": False},
                                                    "allow_origin_string_match": [{
                                                        "safe_regex": {
                                                            "regex": "https://(?:a|" + "()" * 200 + r"b){64}\.example\.test"
                                                        }
                                                    }],
                                                }
                                            },
                                        },
                                    ],
                                }],
                            },
                            "http_filters": [
                                {"name": "envoy.filters.http.cors"},
                                {"name": "envoy.filters.http.grpc_web",
                                 "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb"}},
                                {"name": "envoy.filters.http.compressor",
                                 "typed_config": {
                                     "@type": "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor",
                                     "compressor_library": {"name": "gzip", "typed_config": {
                                         "@type": "type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip"}},
                                     "response_direction_config": {
                                         "common_config": {"min_content_length": 512, "content_type": ["application/json"]}},
                                 }},
                                {"name": "envoy.filters.http.fault",
                                 "typed_config": {
                                     "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                                     "delay": {"fixed_delay": "0.25s", "percentage": {"numerator": 10, "denominator": "HUNDRED"}},
                                     "abort": {"http_status": 503, "percentage": {"numerator": 5, "denominator": "HUNDRED"}},
                                 }},
                                {"name": "envoy.filters.http.router"},
                            ],
                        },
                    }]}],
                }],
                "clusters": [
                    {"name": "app", "type": "STRICT_DNS", "load_assignment": {"endpoints": [{"lb_endpoints": [
                        {"endpoint": {"address": {"socket_address": {"address": "app.internal", "port_value": 8080}}}}]}]}},
                ],
            }
        })
        istio_text = (
            "apiVersion: networking.istio.io/v1\nkind: Gateway\nmetadata: {name: gw, namespace: edge}\nspec:\n"
            "  selector: {istio: ingressgateway}\n"
            "  servers: [{port: {number: 80, name: http, protocol: HTTP}, hosts: [api.example.test]}]\n"
            "---\napiVersion: networking.istio.io/v1\nkind: VirtualService\n"
            "metadata: {name: vs, namespace: edge}\nspec:\n"
            "  hosts: [api.example.test]\n  gateways: [gw]\n  http:\n"
            "    - name: api\n      match: [{uri: {exact: /api}}]\n"
            "      route: [{destination: {host: svc.edge.svc.cluster.local, port: {number: 8080}}}]\n"
            "      fault:\n        delay: {fixedDelay: 250ms, percentage: {value: 15}}\n"
            "        abort: {httpStatus: 503, percentage: {value: 5}}\n"
        )
        for label, platform, text, kw, expected_migrated, expected_plugins in (
            ("kong-extended", "kong", kong_text, {}, 1, {"correlation_id"}),
            ("nginx-extended", "nginx", nginx_text, {"fmt": "nginx"}, 1, {"compression"}),
            ("traefik-extended", "traefik", traefik_text, {"traefik_controls_asserted": True}, 3,
             {"compression", "response_size_limiting", "request_mirror"}),
            ("envoy-extended", "envoy", envoy_text, {}, 1, {"cors", "grpc_web", "compression", "fault_injection"}),
            ("istio-extended", "istio", istio_text, {}, 1, {"fault_injection", "correlation_id"}),
        ):
            result, _report, _plan = migrate(platform, text, **kw)
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                migrated = [p for p in result.config["proxies"]
                            if p["labels"].get("ferrum-migration/status") == "migrated"]
                self.assertEqual(len(migrated), expected_migrated,
                                 f"{label} expected {expected_migrated} migrated proxies, got {len(migrated)}")
                by_id = {pc["id"]: pc["plugin_name"] for pc in result.config["plugin_configs"]}
                attached = {by_id[ref["plugin_config_id"]] for p in migrated for ref in p.get("plugins", [])}
                self.assertLessEqual(expected_plugins, attached,
                                     f"{label} missing expected attached plugins: {expected_plugins - attached}")
                completed = self.validate(binary, directory, result.config, result.basic_auth_used)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                self.assertIn("Validation passed", completed.stdout)

    def test_named_http_root_and_catchall_https_root_passes_ferrum_validate(self):
        binary = os.environ["FERRUM_EDGE_BIN"]
        conf = """
        server { listen 80 default_server; }
        server {
            listen 80;
            server_name plain.example.test;
            location / { proxy_pass http://plain.internal:8080; }
            location /extra/ { proxy_pass http://plain.internal:8080; }
        }
        server {
            listen 443 ssl default_server;
            ssl_certificate /etc/synthetic/server.crt;
            ssl_certificate_key /etc/synthetic/server.key;
            location / { proxy_pass http://tls.internal:8080; }
        }
        """
        result, _report, _plan = migrate("nginx", conf, fmt="nginx", tls_only=True)
        self.assertEqual(len(result.config["proxies"]), 1)
        self.assertEqual(result.config["proxies"][0]["labels"]["ferrum-migration/status"], "migrated")
        with tempfile.TemporaryDirectory() as directory:
            completed = self.validate(binary, directory, result.config, result.basic_auth_used)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertIn("Validation passed", completed.stdout)

    def test_split_mixed_default_with_https_redirect_serves_fallback_over_loopback_https(self):
        import http.client
        import http.server
        import secrets
        import socket
        import ssl
        import threading
        import time

        binary = os.environ["FERRUM_EDGE_BIN"]

        def _make_stub(body: bytes):
            class _Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *_args):
                    pass

            srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
            thr = threading.Thread(target=srv.serve_forever, daemon=True)
            thr.start()
            return srv, srv.server_address[1]

        def _free_port() -> int:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                return s.getsockname()[1]

        first_srv, first_port = _make_stub(b"first-backend")
        def_srv, def_port = _make_stub(b"fallback-backend")
        try:
            with tempfile.TemporaryDirectory() as directory:
                ca = make_synthetic_ca(directory)
                if ca is None:
                    missing_synthetic_ca(self, "openssl unavailable for synthetic frontend TLS cert")
                conf = f"""
                http {{
                    server {{
                        listen 80 default_server;
                        server_name _;
                        location /httpdef/ {{ proxy_pass http://127.0.0.1:{first_port}; }}
                    }}
                    server {{
                        listen 443 ssl;
                        server_name dup.example.test;
                        ssl_certificate {ca['cert']};
                        ssl_certificate_key {ca['key']};
                        location /a/ {{ proxy_pass http://127.0.0.1:{first_port}; }}
                    }}
                    server {{
                        listen 80;
                        listen 443 ssl default_server;
                        server_name dup.example.test;
                        ssl_certificate {ca['cert']};
                        ssl_certificate_key {ca['key']};
                        if ($scheme = http) {{ return 301 https://$host$request_uri; }}
                        location /fallback/ {{ proxy_pass http://127.0.0.1:{def_port}; }}
                    }}
                }}
                """
                result, _report, _plan = migrate("nginx", conf, fmt="nginx", tls_only=True)
                completed = self.validate(binary, directory, result.config, result.basic_auth_used)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

                spec_path = os.path.join(directory, "resources.yaml")
                https_port = _free_port()
                admin_port = _free_port()
                env = dict(os.environ)
                env.update({
                    "FERRUM_PROXY_HTTP_PORT": "0",
                    "FERRUM_PROXY_HTTPS_PORT": str(https_port),
                    "FERRUM_ADMIN_HTTP_PORT": str(admin_port),
                    "FERRUM_ADMIN_HTTPS_PORT": "0",
                    "FERRUM_PROXY_BIND_ADDRESS": "127.0.0.1",
                    "FERRUM_ADMIN_BIND_ADDRESS": "127.0.0.1",
                    "FERRUM_FRONTEND_TLS_CERT_PATH": ca["cert"],
                    "FERRUM_FRONTEND_TLS_KEY_PATH": ca["key"],
                    "FERRUM_ACCEPT_THREADS": "1",
                    "FERRUM_POOL_WARMUP_ENABLED": "false",
                    "FERRUM_SHUTDOWN_DRAIN_SECONDS": "0",
                    "FERRUM_TLS_MANAGED_STORE_PATH": os.path.join(directory, "managed-tls"),
                    "FERRUM_METRICS_BEARER_TOKEN": "loopback-" + secrets.token_hex(16),
                    "FERRUM_ADMIN_JWT_SECRET": "loopback-" + secrets.token_hex(16),
                    "FERRUM_ADMIN_JWT_ISSUER": "ferrum-test",
                })
                proc = subprocess.Popen(
                    [binary, "run", "-m", "file", "-c", spec_path],
                    cwd=directory,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    ctx = ssl._create_unverified_context()
                    deadline = time.monotonic() + 15.0
                    ready = False
                    while time.monotonic() < deadline:
                        if proc.poll() is not None:
                            out, err = proc.communicate(timeout=2)
                            self.fail(f"ferrum-edge exited early ({proc.returncode}): {out}\n{err}")
                        try:
                            with socket.create_connection(("127.0.0.1", https_port), timeout=0.5):
                                ready = True
                                break
                        except OSError:
                            time.sleep(0.1)
                    self.assertTrue(ready, "ferrum-edge HTTPS listener did not become ready")

                    def _get(host: str, path: str) -> tuple[int, bytes]:
                        conn = http.client.HTTPSConnection("127.0.0.1", https_port, context=ctx, timeout=5)
                        try:
                            conn.request("GET", path, headers={"Host": host})
                            resp = conn.getresponse()
                            return resp.status, resp.read()
                        finally:
                            conn.close()

                    self.assertEqual(_get("dup.example.test", "/a/"), (200, b"first-backend"))
                    self.assertEqual(_get("unknown.example.test", "/fallback/"), (200, b"fallback-backend"))
                    status_404, _body_404 = _get("dup.example.test", "/fallback/")
                    self.assertEqual(status_404, 404)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
        finally:
            first_srv.shutdown()
            first_srv.server_close()
            def_srv.shutdown()
            def_srv.server_close()


if __name__ == "__main__":
    unittest.main()
