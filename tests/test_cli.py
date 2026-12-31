import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

import yaml

from helpers import fixture_path, one_proxy, plugins_of

from ferrum_migration.cli import main
from ferrum_migration.envprofile import KNOWN_SETTINGS, RUN_MODES, active_settings, conf_value
from ferrum_migration.errors import InputError
from ferrum_migration.safe_load import is_json

OUTPUT_FILES = ("resources.yaml", "ferrum.conf", "ferrum.env", "migration-report.json", "migration-report.md")
FIXTURES = {
    "kong": ("kong", "kong.yaml"),
    "nginx": ("nginx", "nginx.conf"),
    "traefik": ("traefik", "dynamic.yaml"),
    "envoy": ("envoy", "envoy.yaml"),
    "istio": ("istio", "istio.yaml"),
    "tyk": ("tyk", "tyk.json"),
}
EXPECTED_EXIT = {"kong": 4, "nginx": 0, "traefik": 4, "envoy": 4, "istio": 4, "tyk": 4}
# The synthetic Traefik fixture stands for a deployment whose every effective routing, TLS and access control is in
# the input, so its end-to-end run passes the operator statement explicitly (the default refusal is tested below).
TRAEFIK_ASSERTION = "--assert-traefik-input-includes-effective-controls"
EXTRA_ARGS = {"traefik": (TRAEFIK_ASSERTION,)}
FIXTURE_SECRETS = ("test-only-key-alice-0001", "test-only-password-hash-bob", "short-key",
                   "dGVzdC1vbmx5LW5vdC1hLXJlYWwta2V5LWZpeHR1cmU=", "test-only-tyk-admin-secret",
                   "test-only-tyk-node-secret", "test-only-redis-password")


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


def conf_keys(text):
    keys = []
    for line in text.splitlines():
        if line and not line.startswith("#"):
            key, sep, _value = line.partition("=")
            assert sep, line
            keys.append(key)
    return keys


class CliTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def out_dir(self, name="out"):
        return os.path.join(self.temp.name, name)

    def read(self, directory, name):
        with open(os.path.join(directory, name), encoding="utf-8") as handle:
            return handle.read()

    def test_json_on_stdin_keeps_json_numbers(self):
        def convert(service, weight, *args):
            text = """{"_format_version": "3.0", "services": [{"name": "s", "host": "pool", %s,
                "routes": [{"name": "r", "paths": ["/"]}]}], "upstreams": [{"name": "pool", "targets": [
                {"target": "a.internal:80", "weight": %s}, {"target": "b.internal:80", "weight": 1}]}]}"""
            out = tempfile.mkdtemp(dir=self.temp.name)
            stdin = io.TextIOWrapper(io.BytesIO((text % (service, weight)).encode()))
            with mock.patch("sys.stdin", stdin):
                code, _, stderr = run_cli("convert", "-", "--from", "kong", "--out", os.path.join(out, "o"), *args)
            self.assertIn(code, (0, 4), stderr)
            return yaml.safe_load(self.read(os.path.join(out, "o"), "resources.yaml"))

        numbers = '"read_timeout": 3e4, "retries": 2E0, "port": 8.08e3'
        config = convert(numbers, "1e1")
        self.assertEqual(config, convert(numbers, "1e1", "--input-format", "json"))
        proxy, = config["proxies"]
        self.assertEqual((proxy["labels"]["ferrum-migration/status"], proxy["backend_read_timeout_ms"],
                          proxy["retry"]["max_retries"]), ("migrated", 30_000, 2))
        self.assertEqual([t["weight"] for t in config["upstreams"][0]["targets"]], [10, 1])
        for fractional in ('"read_timeout": 1.5e0', '"retries": 25e-1', '"port": 80.5'):
            proxy, = convert(fractional, "1")["proxies"]
            self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused", fractional)

    def test_only_json_is_detected_as_json(self):
        for text, expected in (('{"a": 3e4}', True), (' [1]\n', True), ("{a: 1}", False), ("a: 1", False), ("3", False),
                               ('{"a": NaN}', False), ("", False), ("[" * 100_000, False)):
            self.assertEqual(is_json(text), expected, text[:20])

    def test_platforms(self):
        code, out, _ = run_cli("platforms")
        self.assertEqual(code, 0)
        for name in FIXTURES:
            self.assertIn(name, out)

    def test_every_platform_end_to_end(self):
        for platform, parts in FIXTURES.items():
            with self.subTest(platform=platform):
                out = self.out_dir(platform)
                code, stdout, stderr = run_cli("convert", fixture_path(*parts), "--from", platform, "--out", out,
                                               *EXTRA_ARGS.get(platform, ()))
                self.assertEqual(code, EXPECTED_EXIT[platform], stderr + stdout)
                for name in OUTPUT_FILES:
                    path = os.path.join(out, name)
                    self.assertTrue(os.path.isfile(path), name)
                    if os.name == "posix":
                        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600, name)
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o700)
                resources_text = self.read(out, "resources.yaml")
                self.assertTrue(resources_text.startswith("# Ferrum Edge file-mode resources"))
                resources = yaml.safe_load(resources_text)
                self.assertEqual(list(resources)[:2], ["version", "resource_counts"])
                report = json.loads(self.read(out, "migration-report.json"))
                self.assertEqual(report["platform"], platform)
                self.assertEqual(report["counts"]["error"] > 0, EXPECTED_EXIT[platform] == 4)
                conf = self.read(out, "ferrum.conf")
                self.assertIn("FERRUM_MODE=file", conf)
                self.assertTrue(set(conf_keys(conf)) <= KNOWN_SETTINGS)
                combined = "".join(self.read(out, name) for name in OUTPUT_FILES)
                for secret in FIXTURE_SECRETS:
                    self.assertNotIn(secret, combined)
                self.assertNotIn(".gitignore", os.listdir(out))

    def test_output_is_byte_stable(self):
        first, second = self.out_dir("a"), self.out_dir("b")
        run_cli("convert", fixture_path("traefik", "dynamic.yaml"), "--from", "traefik", "--out", first)
        run_cli("convert", fixture_path("traefik", "dynamic.yaml"), "--from", "traefik", "--out", second)
        for name in OUTPUT_FILES:
            self.assertEqual(self.read(first, name), self.read(second, name), name)

    def test_traefik_default_refuses_forwarding_until_the_operator_asserts_input_controls(self):
        path = fixture_path("traefik", "dynamic.toml")
        code, stdout, _stderr = run_cli("check", path, "--from", "traefik", "--json")
        self.assertEqual(code, 4)
        report = json.loads(stdout)
        found = {c["code"] for c in report["caveats"]}
        self.assertIn("traefik-controls-unverified", found)
        self.assertNotIn("traefik-controls-asserted", found)
        self.assertEqual(report["summary"]["migrated_routes"], 0)
        code, stdout, _stderr = run_cli("check", path, "--from", "traefik", "--json", TRAEFIK_ASSERTION)
        self.assertEqual(code, 4)  # the remaining review item is the string-prefix sibling report
        report = json.loads(stdout)
        found = {c["code"] for c in report["caveats"]}
        self.assertNotIn("traefik-controls-unverified", found)
        self.assertIn("traefik-controls-asserted", found)
        self.assertEqual(report["summary"]["migrated_routes"], 1)

    def test_traefik_noncanonical_field_spelling_writes_nothing(self):
        # Traefik matches typed field names case-insensitively; a router 'TLS' block would be HTTPS there but is not
        # read here, so the whole input is rejected (exit 3) before any route or profile is built, even with the
        # operator statement. The message names the canonical path only, never input values.
        path = os.path.join(self.temp.name, "dynamic.yaml")
        with open(path, "w", encoding="utf-8") as handle:
            yaml.safe_dump({"http": {
                "routers": {"router-zq": {"rule": "Host(`c.example.test`) && Path(`/c`)", "service": "svc-zq",
                                          "TLS": {}}},
                "services": {"svc-zq": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}},
            }}, handle)
        out = self.out_dir()
        for command in (("convert", path, "--from", "traefik", "--out", out), ("check", path, "--from", "traefik")):
            with self.subTest(command=command[0]):
                code, _stdout, stderr = run_cli(*command, TRAEFIK_ASSERTION)
                self.assertEqual(code, 3)
                self.assertIn("input rejected", stderr)
                self.assertIn("http.routers.<name>.tls", stderr)
                for value in ("router-zq", "svc-zq", "c.example.test", "s.internal"):
                    self.assertNotIn(value, stderr)
        self.assertFalse(os.path.exists(out))

    def _traefik_parent_refs_input(self, name, parent_refs=..., fmt="yaml"):
        router = {"rule": "Host(`c.example.test`) && Path(`/c`)", "service": "svc-zq"}
        if parent_refs is not ...:
            router["parentRefs"] = parent_refs
        doc = {"http": {"routers": {"router-zq": router},
                        "services": {"svc-zq": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}}}
        path = os.path.join(self.temp.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            if fmt == "json":
                json.dump(doc, handle)
            else:
                yaml.safe_dump(doc, handle)
        return path

    def test_traefik_parent_refs_child_router_writes_nothing(self):
        # A router with parentRefs runs inside its parents in Traefik v3.6 (after their middlewares, under their
        # entryPoint and TLS constraints); it is never migrated as an independent root route. A nonempty list, an
        # explicit null or another shape rejects the input (exit 3) for convert and check, even with the operator
        # statement, and the message never echoes input values.
        cases = {
            "nonempty yaml": ("child.yaml", ["parent-zq"], "yaml"),
            "nonempty json": ("child.json", ["parent-zq"], "json"),
            "explicit null": ("null.yaml", None, "yaml"),
            "malformed string": ("string.yaml", "parent-zq", "yaml"),
            "malformed mapping": ("mapping.json", {"name": "parent-zq"}, "json"),
        }
        for label, (name, parent_refs, fmt) in cases.items():
            path = self._traefik_parent_refs_input(name, parent_refs, fmt)
            out = self.out_dir(f"out-{fmt}-{label.replace(' ', '-')}")
            for command in (("convert", path, "--from", "traefik", "--out", out),
                            ("check", path, "--from", "traefik", "--json")):
                for extra in ((TRAEFIK_ASSERTION,), ()):
                    with self.subTest(label, command=command[0], asserted=bool(extra)):
                        code, stdout, stderr = run_cli(*command, *extra)
                        self.assertEqual(code, 3)
                        self.assertEqual(stdout, "")
                        self.assertIn("input rejected", stderr)
                        self.assertIn("http.routers.<name>.parentRefs", stderr)
                        for value in ("parent-zq", "router-zq", "svc-zq", "c.example.test", "s.internal"):
                            self.assertNotIn(value, stderr)
            self.assertFalse(os.path.exists(out))

    def test_traefik_empty_parent_refs_stays_an_ordinary_root(self):
        for label, parent_refs in (("absent", ...), ("empty list", [])):
            with self.subTest(label):
                path = self._traefik_parent_refs_input(f"root-{label.replace(' ', '-')}.yaml", parent_refs)
                out = self.out_dir(f"root-{label.replace(' ', '-')}")
                code, _stdout, stderr = run_cli("convert", path, "--from", "traefik", "--out", out, TRAEFIK_ASSERTION)
                self.assertIn(code, (0, 4), stderr)
                for name in OUTPUT_FILES:
                    self.assertTrue(os.path.isfile(os.path.join(out, name)), name)
                report = json.loads(self.read(out, "migration-report.json"))
                self.assertEqual(report["summary"]["migrated_routes"], 1)

    def test_former_traefik_entrypoint_flag_is_not_accepted(self):
        # Renamed before release; the narrower statement is not kept as an alias.
        code, _stdout, _stderr = run_cli("check", fixture_path("traefik", "dynamic.toml"), "--from", "traefik",
                                         "--assert-traefik-entrypoints-add-no-controls")
        self.assertEqual(code, 2)

    def test_source_context_keeps_its_positional_fields(self):
        # New operator statements are appended, so existing positional construction keeps its meaning.
        from ferrum_migration.limits import Limits
        from ferrum_migration.report import Report
        from ferrum_migration.sources.common import SourceContext
        context = SourceContext(Report("istio", "x"), Limits(), False, False, True)
        self.assertTrue(context.kubernetes_service_discovery)
        self.assertFalse(context.kong_trusted_ips_empty)
        self.assertFalse(context.nginx_bare_addresses_asserted)

    def test_traefik_controls_assertion_is_refused_for_other_sources(self):
        for platform, parts in (("nginx", ("nginx", "nginx.conf")), ("kong", ("kong", "kong.yaml"))):
            out = self.out_dir(platform)
            for command in (("convert", fixture_path(*parts), "--from", platform, "--out", out),
                            ("check", fixture_path(*parts), "--from", platform)):
                with self.subTest(platform=platform, command=command[0]):
                    code, _stdout, stderr = run_cli(*command, TRAEFIK_ASSERTION)
                    self.assertEqual(code, 2)
                    self.assertIn("only to --from traefik", stderr)
                    self.assertFalse(os.path.exists(out))

    def test_tyk_client_ip_assertion_is_refused_for_other_sources(self):
        flag = "--assert-tyk-clients-connect-directly"
        for command in ("convert", "check"):
            out = self.out_dir(command)
            args = (command, fixture_path("nginx", "nginx.conf"), "--from", "nginx",
                    *(("--out", out) if command == "convert" else ()))
            code, _stdout, stderr = run_cli(*args, flag)
            self.assertEqual(code, 2)
            self.assertIn("only to --from tyk", stderr)
            self.assertFalse(os.path.exists(out))
        code, _stdout, _stderr = run_cli("check", fixture_path("tyk", "tyk.json"), "--from", "tyk", "--assert-tyk")
        self.assertEqual(code, 2)
        code, _stdout, stderr = run_cli("check", fixture_path("tyk", "tyk.json"), "--from", "tyk", flag)
        self.assertEqual(code, 4, stderr)

    def test_expressions_in_conditions_count_towards_the_pattern_budget(self):
        from ferrum_migration.cli import _pattern_costs
        plugins = [{"plugin_name": "key_auth", "config": {}, "trigger": {"when": {"not": {"any": [
            {"match": {"path": {"regex": "/a/.*"}}}, {"match": {"path": {"exact": ["/b"]}}}]}}}},
                   {"plugin_name": "mesh_route_dispatch", "config": {"rules": [
                       {"match": {"uri": {"regex": "/c/.*"}}}, {"match": {"uri": {"exact": "/d"}}}]}}]
        costs = _pattern_costs({"proxies": [], "plugin_configs": plugins})
        self.assertEqual([len(cost) for cost in costs], [1, 1])

    def test_kong_trusted_ips_assertion_is_refused_for_other_sources(self):
        for platform, parts in (("nginx", ("nginx", "nginx.conf")), ("traefik", ("traefik", "dynamic.toml"))):
            out = self.out_dir(platform)
            for command in (("convert", fixture_path(*parts), "--from", platform, "--out", out),
                            ("check", fixture_path(*parts), "--from", platform)):
                with self.subTest(platform=platform, command=command[0]):
                    code, _stdout, stderr = run_cli(*command, "--assert-kong-trusted-ips-empty")
                    self.assertEqual(code, 2)
                    self.assertIn("only to --from kong", stderr)
                    self.assertFalse(os.path.exists(out))

    def test_statements_are_never_abbreviated(self):
        out = self.out_dir("kong")
        for partial in ("--assert-kong-trusted-ips", "--assert-kong", "--assert-traefik-input-includes"):
            for command in (("convert", fixture_path("kong", "kong.yaml"), "--from", "kong", "--out", out),
                            ("check", fixture_path("kong", "kong.yaml"), "--from", "kong")):
                with self.subTest(partial=partial, command=command[0]):
                    code, _stdout, stderr = run_cli(*command, partial)
                    self.assertEqual(code, 2)
                    self.assertIn("spelled out in full", stderr)
                    self.assertFalse(os.path.exists(out))

    def test_kong_client_ip_controls_need_the_trusted_ips_statement(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kong.yaml")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("_format_version: '3.0'\nservices:\n  - name: admin\n    url: http://admin.internal:8080\n"
                             "    routes: [{name: admin, paths: [/admin/]}]\n"
                             "    plugins: [{name: ip-restriction, config: {allow: [10.0.0.0/8]}}]\n")
            code, stdout, _stderr = run_cli("check", path, "--from", "kong", "--json")
            self.assertEqual(code, 4)
            errors = {c["code"] for c in json.loads(stdout)["caveats"] if c["severity"] == "error"}
            self.assertIn("kong-client-ip-unverified", errors)
            code, stdout, _stderr = run_cli("check", path, "--from", "kong", "--json",
                                            "--assert-kong-trusted-ips-empty")
            self.assertEqual(code, 0, stdout)

    def test_refuses_to_overwrite_without_force(self):
        out = self.out_dir()
        args = ("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", out)
        self.assertEqual(run_cli(*args)[0], 0)
        code, _out, err = run_cli(*args)
        self.assertEqual(code, 5)
        self.assertIn("--force", err)
        self.assertEqual(run_cli(*args, "--force")[0], 0)

    @unittest.skipUnless(os.name == "posix", "symlinks")
    def test_symlinked_output_directory_refused(self):
        real = self.out_dir("real")
        os.mkdir(real)
        link = self.out_dir("link")
        os.symlink(real, link)
        code, _out, _err = run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", link)
        self.assertEqual(code, 5)
        self.assertEqual(os.listdir(real), [])

    def test_include_secrets_is_explicit_and_private(self):
        out = self.out_dir()
        code, _stdout, stderr = run_cli("convert", fixture_path("kong", "kong.yaml"), "--from", "kong", "--out", out,
                                        "--include-secrets")
        self.assertEqual(code, 4)
        self.assertIn("test-only-key-alice-0001", self.read(out, "resources.yaml"))
        for name in ("ferrum.conf", "migration-report.json", "migration-report.md"):
            self.assertNotIn("test-only-key-alice-0001", self.read(out, name))
        self.assertEqual(self.read(out, ".gitignore").splitlines()[-1], "*")
        self.assertIn("plaintext credential", stderr)
        self.assertNotIn("test-only-key-alice-0001", stderr)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_include_secrets_refuses_group_or_world_accessible_output_dir(self):
        for mode in (0o755, 0o750, 0o705):
            with self.subTest(mode=oct(mode)):
                out = self.out_dir(f"shared-{mode:o}")
                os.mkdir(out)
                os.chmod(out, mode)
                code, _stdout, stderr = run_cli("convert", fixture_path("kong", "kong.yaml"), "--from", "kong",
                                                "--out", out, "--include-secrets")
                self.assertEqual(code, 5)
                self.assertIn("group- or world-accessible", stderr)
                self.assertEqual(os.listdir(out), [])
        # Tightening the existing directory to 0700 allows writing secrets.
        priv = self.out_dir("private-existing")
        os.mkdir(priv)
        os.chmod(priv, 0o700)
        code, _stdout, _stderr = run_cli("convert", fixture_path("kong", "kong.yaml"), "--from", "kong",
                                         "--out", priv, "--include-secrets")
        self.assertEqual(code, 4)
        self.assertIn("resources.yaml", os.listdir(priv))
        # Without --include-secrets, an existing 0755 directory remains allowed.
        pub = self.out_dir("public-no-secrets")
        os.mkdir(pub)
        os.chmod(pub, 0o755)
        code, _stdout, _stderr = run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx",
                                         "--out", pub)
        self.assertEqual(code, 0)

    @unittest.skipUnless(os.name == "posix", "POSIX ACLs")
    def test_include_secrets_refuses_extended_acl_on_0700_output_dir(self):
        import subprocess
        import sys
        from unittest import mock

        acl_mock_dir = self.out_dir("acl-mock")
        os.mkdir(acl_mock_dir)
        os.chmod(acl_mock_dir, 0o700)
        with mock.patch("ferrum_migration.writer._has_extended_acl", return_value=True):
            code, _stdout, stderr = run_cli("convert", fixture_path("kong", "kong.yaml"), "--from", "kong",
                                            "--out", acl_mock_dir, "--include-secrets")
        self.assertEqual(code, 5)
        self.assertIn("extended ACL", stderr)
        self.assertEqual(os.listdir(acl_mock_dir), [])

        if sys.platform == "darwin":
            mac_dir = self.out_dir("mac-acl")
            os.mkdir(mac_dir)
            os.chmod(mac_dir, 0o700)
            added = subprocess.run(["chmod", "+a", "everyone allow list", mac_dir], capture_output=True, check=False)
            if added.returncode == 0:
                code, _stdout, stderr = run_cli("convert", fixture_path("kong", "kong.yaml"), "--from", "kong",
                                                "--out", mac_dir, "--include-secrets")
                self.assertEqual(code, 5)
                self.assertIn("extended ACL", stderr)
                self.assertEqual(os.listdir(mac_dir), [])

    def test_linux_acl_xattr_detection_covers_posix_nfsv4_and_smb(self):
        import errno
        from unittest import mock
        from ferrum_migration import writer

        no_data = OSError(getattr(errno, "ENODATA", errno.ENOENT), "no data")
        with mock.patch.object(writer.sys, "platform", "linux"):
            for listed in ("system.posix_acl_access", "system.posix_acl_default", "system.nfs4_acl",
                           "system.nfs4_dacl", "system.smb3_acl", "system.cifs_acl"):
                with self.subTest(listed=listed), \
                        mock.patch.object(writer.os, "listxattr", return_value=[listed], create=True):
                    self.assertTrue(writer._has_extended_acl(0))
            for probed in ("system.posix_acl_default", "system.nfs4_acl", "system.nfs4_dacl", "system.nfs4_sacl",
                           "system.smb3_acl", "system.cifs_acl", "system.cifs_ntsd", "system.smb3_ntsd_full"):
                with self.subTest(probed=probed), \
                        mock.patch.object(writer.os, "listxattr", return_value=[], create=True), \
                        mock.patch.object(writer.os, "getxattr",
                                          side_effect=lambda _fd, attr, target=probed: b"acl" if attr == target else (_ for _ in ()).throw(no_data),
                                          create=True):
                    self.assertTrue(writer._has_extended_acl(0))
            with mock.patch.object(writer.os, "listxattr", return_value=[], create=True), \
                    mock.patch.object(writer.os, "getxattr", side_effect=OSError(errno.EACCES, "denied"), create=True):
                self.assertTrue(writer._has_extended_acl(0))
            with mock.patch.object(writer.os, "listxattr", return_value=["user.comment"], create=True), \
                    mock.patch.object(writer.os, "getxattr", side_effect=no_data, create=True):
                self.assertFalse(writer._has_extended_acl(0))

    @unittest.skipUnless(os.name == "posix", "POSIX dir_fd locking and no-clobber")
    def test_concurrent_conversions_serialize_and_no_clobber_without_force(self):
        import errno
        import threading
        from unittest import mock
        from ferrum_migration import writer
        from ferrum_migration.errors import OutputError
        from ferrum_migration.writer import _write_one_dir_fd, open_output_dir, write_output_files

        # 1. Atomic no-clobber without --force: if target exists when publishing, existing file is never overwritten.
        no_clobber_dir = self.out_dir("no-clobber")
        with open_output_dir(no_clobber_dir) as (_d, dir_fd):
            self.assertIsNotNone(dir_fd)
            _write_one_dir_fd(dir_fd, "resources.yaml", "original\n", force=False)
            with self.assertRaisesRegex(OutputError, "already exists"):
                _write_one_dir_fd(dir_fd, "resources.yaml", "overwritten\n", force=False)
        self.assertEqual(self.read(no_clobber_dir, "resources.yaml"), "original\n")

        # 2. Unsupported flock or unsupported hard-link no-clobber fails closed instead of falling back unsafely.
        fallback_dir = self.out_dir("fallback-fail-closed")
        os.mkdir(fallback_dir, 0o700)
        with mock.patch.object(writer.fcntl, "flock", side_effect=OSError(errno.EOPNOTSUPP, "no flock")):
            with self.assertRaisesRegex(OutputError, "locked safely"):
                write_output_files(fallback_dir, {"resources.yaml": "a\n"}, force=False)
        self.assertEqual(os.listdir(fallback_dir), [])
        with mock.patch.object(writer.os, "link", side_effect=OSError(errno.EOPNOTSUPP, "no hardlink")):
            with self.assertRaisesRegex(OutputError, "no-clobber"):
                write_output_files(fallback_dir, {"resources.yaml": "a\n"}, force=False)
        self.assertEqual(os.listdir(fallback_dir), [])

        # 3. Concurrent yaml + json publications targeting the same directory serialize via flock so exactly one
        # succeeds and resources.yaml + resources.json never coexist.

        shared_dir = self.out_dir("concurrent")
        os.mkdir(shared_dir, 0o700)
        barrier = threading.Barrier(2)
        results = {}

        def worker(fmt):
            res_name = "resources.json" if fmt == "json" else "resources.yaml"
            other_name = "resources.yaml" if fmt == "json" else "resources.json"
            barrier.wait()
            try:
                write_output_files(shared_dir, {res_name: f"fmt={fmt}\n", "ferrum.conf": f"fmt={fmt}\n"},
                                   force=False, forbidden=(other_name,))
                results[fmt] = "ok"
            except OutputError:
                results[fmt] = "refused"

        t1 = threading.Thread(target=worker, args=("yaml",))
        t2 = threading.Thread(target=worker, args=("json",))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)
        self.assertEqual(sorted(results.values()), ["ok", "refused"])
        present = set(os.listdir(shared_dir))
        self.assertFalse({"resources.yaml", "resources.json"} <= present)
        winner = "yaml" if results["yaml"] == "ok" else "json"
        self.assertEqual(self.read(shared_dir, "ferrum.conf"), f"fmt={winner}\n")

    def test_internal_error_distinguishes_pre_write_and_post_write(self):
        from unittest import mock

        out_pre = self.out_dir("err-pre")
        with mock.patch("ferrum_migration.ferrum.emit", side_effect=RuntimeError("boom")):
            code, _out, err = run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", out_pre)
        self.assertEqual(code, 1)
        self.assertIn("no output was written", err)
        self.assertNotIn("boom", err)

        out_post = self.out_dir("err-post")
        with mock.patch("ferrum_migration.cli._print_text", side_effect=RuntimeError("boom")):
            code, _out, err = run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", out_post)
        self.assertEqual(code, 1)
        self.assertIn("output may be incomplete", err)
        self.assertNotIn("boom", err)

    def test_a_failed_publication_can_leave_files_behind(self):
        # The exit-code table: codes 1 and 5 do not promise an empty directory once publication started.
        from unittest import mock

        from ferrum_migration import writer
        from ferrum_migration.errors import OutputError

        write_one = writer._write_one_dir_fd
        for error, expected in ((OutputError("failed"), 5), (RuntimeError("boom"), 1)):
            def fail_on_profile(dir_fd, name, content, force, error=error):
                if name == "ferrum.conf":
                    raise error
                write_one(dir_fd, name, content, force)

            out = self.out_dir(f"partial-{expected}")
            with self.subTest(code=expected), mock.patch.object(writer, "_write_one_dir_fd", fail_on_profile):
                code, _out, _err = run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx",
                                           "--out", out)
                self.assertEqual(code, expected)
                self.assertEqual(os.listdir(out), ["resources.yaml"])

    def test_check_prints_report_without_writing(self):
        code, stdout, _ = run_cli("check", fixture_path("envoy", "envoy.yaml"), "--from", "envoy", "--json")
        self.assertEqual(code, 4)
        report = json.loads(stdout)
        self.assertEqual(report["schema_version"], "1")
        self.assertIn("route-refused", {c["code"] for c in report["caveats"]})
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_rejected_input_exit_3_without_echo(self):
        path = os.path.join(self.temp.name, "dup.yaml")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("_format_version: '3.0'\nservices: []\nservices: [{name: 'test-only-secret-zz9'}]\n")
        code, _out, err = run_cli("convert", path, "--from", "kong", "--out", self.out_dir())
        self.assertEqual(code, 3)
        self.assertIn("input rejected", err)
        self.assertNotIn("test-only-secret-zz9", err)
        self.assertFalse(os.path.exists(self.out_dir()))

    def test_lost_access_control_needs_review_and_leaves_no_live_route_or_key(self):
        # Who may pass the ACL is unknown (its group names a consumer the input lacks), so even with --include-secrets
        # neither a working key nor a forwarding route may reach the files that Ferrum loads.
        path = os.path.join(self.temp.name, "kong.yaml")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("""_format_version: "3.0"
services:
- name: s
  url: http://s.internal:8080
  routes: [{name: guarded, paths: [/guarded], plugins: [{name: key-auth}, {name: acl, config: {deny: [suspended]}}]}]
consumers:
- {username: alice, keyauth_credentials: [{key: test-only-key-alice-0001}]}
acls: [{consumer: nobody, group: suspended}]
""")
        out = self.out_dir()
        code, stdout, stderr = run_cli("convert", "--from", "kong", path, "--out", out, "--include-secrets")
        self.assertEqual(code, 4, stderr)
        resources = yaml.safe_load(self.read(out, "resources.yaml"))
        self.assertEqual([p["labels"]["ferrum-migration/status"] for p in resources["proxies"]], ["refused"])
        guarded = one_proxy(self, resources, "/guarded")
        self.assertEqual([(p["plugin_name"], p["config"]["status_code"], "trigger" in p["config"])
                          for p in plugins_of(resources, guarded)], [("request_termination", 503, False)])
        self.assertNotIn("s.internal", self.read(out, "resources.yaml"))
        report = json.loads(self.read(out, "migration-report.json"))
        self.assertEqual((report["summary"]["migrated_routes"], report["summary"]["credentials_emitted"]), (0, 0))
        for text in (stdout, stderr, *(self.read(out, name) for name in OUTPUT_FILES)):
            self.assertNotIn("test-only-key-alice-0001", text)

    def test_max_input_bytes(self):
        code, _out, _err = run_cli("check", fixture_path("kong", "kong.yaml"), "--from", "kong",
                                   "--max-input-bytes", "64")
        self.assertEqual(code, 3)
        self.assertEqual(run_cli("check", fixture_path("kong", "kong.yaml"), "--from", "kong",
                                 "--max-input-bytes", "0")[0], 2)

    def _input(self, name, text):
        path = os.path.join(self.temp.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_nginx_conf_whose_sites_are_included_needs_review(self):
        path = self._input("nginx.conf", "events { }\nhttp { include sites-enabled/*; }\n")
        for flags in ((), ("--strict",)):
            code, stdout, _err = run_cli("check", path, "--from", "nginx", *flags)
            self.assertEqual(code, 4)
            self.assertIn("nginx-include-not-followed", stdout)
        # The includes of every stock file must not keep --strict from passing.
        path = self._input("nginx.conf", "include /etc/nginx/modules-enabled/*.conf;\nevents { }\n"
                                         "http { include /etc/nginx/mime.types; }\n")
        self.assertEqual(run_cli("check", path, "--from", "nginx", "--strict")[0], 0)

    def test_malformed_number_exit_3(self):
        for name, value in (("kong.yaml", "!!int test-only-secret"), ("kong.yaml", "9" * 5000),
                            ("kong.json", "9" * 5000)):
            code, _out, err = run_cli("check", self._input(name, '{"_format_version": "3.0", "a": %s}' % value),
                                      "--from", "kong")
            self.assertEqual(code, 3, err)
            self.assertNotIn("test-only-secret", err)

    def test_nested_kong_entry_that_is_not_a_mapping_exit_3(self):
        service = '"services": [{"name": "s", "url": "http://a", %s}]'
        for text in (service % '"plugins": ["key-auth"]', service % '"routes": ["r"]',
                     service % '"routes": [{"name": "r", "paths": ["/a"], "plugins": ["key-auth"]}]',
                     '"consumers": [{"username": "u", "plugins": ["ip-restriction"]}]'):
            with self.subTest(text=text):
                path = self._input("kong.json", '{"_format_version": "3.0", %s}' % text)
                code, _out, err = run_cli("check", path, "--from", "kong")
                self.assertEqual(code, 3)
                self.assertIn("must be a mapping", err)

    def test_strict_turns_warnings_into_review(self):
        self.assertEqual(run_cli("check", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--strict")[0], 4)

    def test_strict_turns_body_size_streaming_warning_into_review(self):
        # #33: a body limit migrated as a Ferrum streaming limit exits 0 with a warning, and 4 under --strict.
        # The same input without the limit has no streaming warning. (Since #48 every forwarding Kong route also
        # carries Kong's default timeouts and therefore the timeout-approximate warning, so --strict exits 4 for both.)
        def kong_file(name, plugins):
            path = os.path.join(self.temp.name, name)
            with open(path, "w", encoding="utf-8") as handle:
                yaml.safe_dump({"_format_version": "3.0", "services": [{
                    "name": "s", "url": "http://s.internal:8080",
                    "routes": [{"name": "r", "paths": ["/up/"], "plugins": plugins}]}]}, handle)
            return path

        baseline = kong_file("plain.yaml", [])
        code, out, _err = run_cli("check", baseline, "--from", "kong", "--json")
        self.assertEqual(code, 0, out)
        self.assertNotIn("kong-request-size-streaming", [c["code"] for c in json.loads(out)["caveats"]])
        limited = kong_file("limited.yaml", [{"name": "request-size-limiting",
                                               "config": {"allowed_payload_size": 64, "size_unit": "kilobytes"}}])
        code, out, _err = run_cli("check", limited, "--from", "kong", "--json")
        self.assertEqual(code, 0, out)
        self.assertIn("kong-request-size-streaming",
                      [c["code"] for c in json.loads(out)["caveats"] if c["severity"] == "warning"])
        self.assertEqual(run_cli("check", limited, "--from", "kong", "--strict")[0], 4)

    def test_usage_errors(self):
        self.assertEqual(run_cli("convert", fixture_path("kong", "kong.yaml"))[0], 2)
        self.assertEqual(run_cli("check", fixture_path("nginx", "nginx.conf"), "--from", "nginx",
                                 "--input-format", "yaml")[0], 3)

    def test_run_mode_profiles(self):
        expectations = {
            "database": ("FERRUM_MODE=database", "FERRUM_DB_TYPE=sqlite"),
            "cp": ("FERRUM_MODE=cp", "FERRUM_CP_GRPC_LISTEN_ADDR=127.0.0.1:50051"),
            "dp": ("FERRUM_MODE=dp", "# FERRUM_DP_CP_GRPC_URLS="),
        }
        for mode, needles in expectations.items():
            with self.subTest(mode=mode):
                out = self.out_dir(mode)
                run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", out,
                        "--run-mode", mode)
                conf = self.read(out, "ferrum.conf")
                for needle in needles:
                    self.assertIn(needle, conf)
                self.assertTrue(set(conf_keys(conf)) <= KNOWN_SETTINGS)
                self.assertNotIn("FERRUM_ADMIN_JWT_SECRET=", conf)
                # A data plane needs no admin secret and must not hold the control plane's.
                self.assertEqual("FERRUM_ADMIN_JWT_SECRET_FILE" in conf, mode != "dp")
                self.assertEqual("Leave FERRUM_ADMIN_JWT_SECRET unset" in conf, mode == "dp")

    def test_nginx_profile_values(self):
        out = self.out_dir()
        run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", out)
        conf = self.read(out, "ferrum.conf")
        for needle in ("FERRUM_PROXY_HTTP_PORT=0", "FERRUM_PROXY_HTTPS_PORT=443",
                       "FERRUM_FRONTEND_TLS_CERT_PATH=/etc/nginx/tls/example.crt",
                       "FERRUM_FRONTEND_TLS_KEY_PATH=/etc/nginx/tls/example.key",
                       "FERRUM_MAX_REQUEST_BODY_SIZE_BYTES=104857600"):
            self.assertIn(needle, conf)

    def test_json_resources_format(self):
        out = self.out_dir()
        run_cli("convert", fixture_path("istio", "istio.yaml"), "--from", "istio", "--out", out,
                "--resources-format", "json")
        resources = json.loads(self.read(out, "resources.json"))
        self.assertEqual(resources["resource_counts"]["proxies"], len(resources["proxies"]))
        self.assertIn("--spec resources.json", self.read(out, "migration-report.md"))

    def test_alternating_resource_formats_never_leave_ambiguous_specs(self):
        # Ferrum discovers ./resources.yaml before ./resources.json, so a stale file of the other format must be
        # rejected before anything is written, even with --force.
        out = self.out_dir()
        args = ("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", out)
        self.assertEqual(run_cli(*args)[0], 0)
        before = self.read(out, "ferrum.conf")
        code, _out, err = run_cli(*args, "--force", "--resources-format", "json")
        self.assertEqual(code, 5)
        self.assertIn("resources.yaml", err)
        self.assertNotIn("resources.json", os.listdir(out))
        self.assertEqual(self.read(out, "ferrum.conf"), before)

    def test_conf_values_round_trip_or_fail_closed(self):
        key = "FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH"
        self.assertEqual(conf_value(key, "/etc/synthetic/ca.pem"), "/etc/synthetic/ca.pem")
        self.assertEqual(conf_value(key, "/etc/synthetic/client ca #1.pem"), '"/etc/synthetic/client ca #1.pem"')
        self.assertEqual(conf_value(key, '"quoted-start.pem'), "'\"quoted-start.pem'")
        self.assertEqual(conf_value(key, " padded.pem"), '" padded.pem"')
        for bad in ("", "/etc/synthetic/ca\n.pem", "/etc/synthetic/ca\r.pem", "/etc/synthetic/ca .pem",
                    "/etc/synthetic/both\"'quotes #.pem"):
            with self.subTest(value=repr(bad)), self.assertRaises(InputError):
                conf_value(key, bad)

    def test_unrepresentable_client_ca_path_writes_nothing(self):
        path = os.path.join(self.temp.name, "nginx.conf")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("server {\n listen 443 ssl;\n server_name m.example.test;\n"
                         " ssl_certificate /etc/synthetic/server.crt;\n ssl_certificate_key /etc/synthetic/server.key;\n"
                         ' ssl_client_certificate "/etc/synthetic/client\nca.pem";\n ssl_verify_client on; ssl_verify_depth 6;\n'
                         " location /m/ { proxy_pass http://m.internal:8080; }\n}\n")
        for command in (("convert", path, "--from", "nginx", "--out", self.out_dir()), ("check", path, "--from", "nginx")):
            with self.subTest(command=command[0]):
                code, _out, err = run_cli(*command)
                self.assertEqual(code, 3)
                self.assertIn("FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH", err)
                self.assertNotIn("client\nca.pem", err)
        self.assertFalse(os.path.exists(self.out_dir()))

    def test_env_file_carries_exactly_the_profile_settings(self):
        # Ferrum gives environment variables precedence over ferrum.conf, and the official image sets FERRUM_MODE and
        # FERRUM_LOG_LEVEL in its environment: ferrum.env must reproduce every active setting, unquoted, so applying
        # it as environment keeps the mode and the listener decision.
        for platform, parts in FIXTURES.items():
            for mode in RUN_MODES:
                with self.subTest(platform=platform, mode=mode):
                    out = self.out_dir(f"{platform}-{mode}")
                    run_cli("convert", fixture_path(*parts), "--from", platform, "--out", out, "--run-mode", mode,
                            *EXTRA_ARGS.get(platform, ()))
                    conf, env = self.read(out, "ferrum.conf"), self.read(out, "ferrum.env")
                    self.assertEqual(active_settings(env), active_settings(conf))
                    # Independent of active_settings: read the file as `docker run --env-file` does (split at the
                    # first '=', nothing trimmed or unquoted) and require values every loader reads literally.
                    literal = [line.split("=", 1) for line in env.splitlines() if line and not line.startswith("#")]
                    self.assertEqual([(k, v) for k, v in literal], active_settings(conf))
                    for key, value in literal:
                        self.assertRegex(key, r"^FERRUM_[A-Z0-9_]+$")
                        self.assertRegex(value, r"^[^\s\"'`$\\#]+$")
                    self.assertIn(("FERRUM_MODE", mode), active_settings(env))
                    self.assertTrue(set(conf_keys(env)) <= KNOWN_SETTINGS)
                    self.assertFalse(any(value[:1] in "\"'" for _key, value in active_settings(env)))
                    if os.name == "posix":
                        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(out, "ferrum.env")).st_mode), 0o600)
                    steps = json.loads(self.read(out, "migration-report.json"))["next_steps"]
                    self.assertTrue(any("--env-file ferrum.env" in step and "FERRUM_MODE=database" in step
                                        for step in steps), steps)

    def test_next_steps_say_what_an_error_can_mean(self):
        out = self.out_dir("errors")
        run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", out)
        for report in (json.loads(self.read(out, "migration-report.json"))["next_steps"][0],
                       self.read(out, "migration-report.md")):
            self.assertIn("An error marks an item that was refused, one that is fail-closed until you complete it, or "
                          "one that works but is less strict than in the source. The summary counts the refused routes "
                          "and the fail-closed placeholders.", report)

    def test_next_steps_put_what_validation_needs_before_it(self):
        validate = {"file": "ferrum-edge validate --mode file", "database": "ferrum-edge validate -m file",
                    "cp": "ferrum-edge validate -m file", "dp": "ferrum-edge validate -m file"}
        for platform, name in (("tyk", "tyk.json"), ("nginx", "nginx.conf")):
            for mode, command in validate.items():
                with self.subTest(platform=platform, mode=mode):
                    out = self.out_dir(f"{platform}-{mode}")
                    run_cli("convert", fixture_path(platform, name), "--from", platform, "--out", out,
                            "--run-mode", mode)
                    steps = json.loads(self.read(out, "migration-report.json"))["next_steps"]
                    before = steps[:next(index for index, step in enumerate(steps) if command in step)]
                    after = steps[len(before):]
                    self.assertTrue(any("Put every certificate, key and CA file" in step for step in before))
                    basic_auth = platform == "tyk"
                    self.assertEqual(any(step.startswith("Export FERRUM_BASIC_AUTH_HMAC_SECRET_FILE")
                                         for step in before), basic_auth)
                    self.assertEqual(any(step.startswith("Create Basic-auth credentials") for step in after),
                                     basic_auth)
                    self.assertEqual(any(step.startswith("Provide the frontend certificate and key paths")
                                         for step in before), platform == "nginx" and mode != "cp")
                    # Every step that clears the environment keeps the secret in either form.
                    clears = [step for step in steps
                              if "make sure nothing else sets them" in step or "no FERRUM_* variable is set" in step]
                    self.assertEqual(len(clears), 2 if mode == "file" else 1)
                    for step in clears:
                        self.assertIn("FERRUM_BASIC_AUTH_HMAC_SECRET or ", step)
                    # The Markdown report lists the same steps in the same order.
                    markdown = self.read(out, "migration-report.md")
                    self.assertLess(markdown.index("Put every certificate, key and CA file"),
                                    markdown.index(command))

    def test_disabled_listener_warns_that_environment_overrides_the_profile(self):
        out = self.out_dir()
        code, _stdout, _stderr = run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", out)
        self.assertEqual(code, 0)
        env = dict(active_settings(self.read(out, "ferrum.env")))
        self.assertEqual((env["FERRUM_MODE"], env["FERRUM_PROXY_HTTP_PORT"]), ("file", "0"))
        report = json.loads(self.read(out, "migration-report.json"))
        found = [c for c in report["caveats"] if c["code"] == "settings-env-precedence"]
        self.assertEqual([c["severity"] for c in found], ["warning"])
        self.assertIn("the environment sets FERRUM_PROXY_HTTP_PORT", found[0]["message"])
        self.assertIn("--env-file ferrum.env", found[0]["action"])
        steps = " ".join(report["next_steps"])
        self.assertIn("ferrum-edge run --mode file --settings ferrum.conf --spec resources.yaml", steps)
        self.assertIn("ferrum-edge validate --mode file --settings ferrum.conf --spec resources.yaml", steps)
        # HTTPS disabled (plaintext-only source): reported, at info level. Both listeners open: nothing to report.
        code, stdout, _stderr = run_cli("check", fixture_path("envoy", "envoy.yaml"), "--from", "envoy", "--json")
        found = [c for c in json.loads(stdout)["caveats"] if c["code"] == "settings-env-precedence"]
        self.assertEqual([c["severity"] for c in found], ["info"])
        code, stdout, _stderr = run_cli("check", fixture_path("kong", "kong.yaml"), "--from", "kong", "--json")
        self.assertNotIn("settings-env-precedence", {c["code"] for c in json.loads(stdout)["caveats"]})
        # A control plane opens no proxy listener and its ferrum.env is for the control plane only: the report
        # states what every data plane must set instead (warning for HTTPS-only, info for plaintext-only).
        for platform, parts, severity, needle in (("nginx", ("nginx", "nginx.conf"), "warning", "FERRUM_PROXY_HTTP_PORT=0"),
                                                  ("envoy", ("envoy", "envoy.yaml"), "info", "FERRUM_PROXY_HTTPS_PORT=0")):
            with self.subTest(cp=platform):
                code, stdout, _stderr = run_cli("check", fixture_path(*parts), "--from", platform, "--json",
                                                "--run-mode", "cp")
                data = json.loads(stdout)
                found = [c for c in data["caveats"] if c["code"] == "settings-env-precedence"]
                self.assertEqual([c["severity"] for c in found], [severity])
                self.assertIn(needle, found[0]["message"])
                steps = " ".join(data["next_steps"])
                self.assertIn("control-plane process only", steps)
                self.assertIn(f"Every data plane that loads these resources must open only the", steps)
                self.assertIn(needle, steps)
        # mTLS source as a control plane: the CA lives only in the data-plane profile, so the handoff points there.
        path = os.path.join(self.temp.name, "mtls.conf")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("server {\n listen 443 ssl;\n server_name m.example.test;\n"
                         " ssl_certificate /etc/synthetic/server.crt;\n ssl_certificate_key /etc/synthetic/server.key;\n"
                         " ssl_client_certificate /etc/synthetic/ca.pem;\n ssl_verify_client on; ssl_verify_depth 6;\n"
                         " location /m/ { proxy_pass http://m.internal:8080; }\n}\n")
        cp_out, dp_out = self.out_dir("mtls-cp"), self.out_dir("mtls-dp")
        run_cli("convert", path, "--from", "nginx", "--out", cp_out, "--run-mode", "cp")
        run_cli("convert", path, "--from", "nginx", "--out", dp_out, "--run-mode", "dp")
        cp_steps = " ".join(json.loads(self.read(cp_out, "migration-report.json"))["next_steps"])
        self.assertIn("--run-mode dp", cp_steps)
        self.assertIn("client CA", cp_steps)
        self.assertNotIn("Provide the frontend certificate and key paths in ferrum.conf", cp_steps)
        self.assertNotIn("CLIENT_CA", self.read(cp_out, "ferrum.env"))
        self.assertIn(("FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH", "/etc/synthetic/ca.pem"),
                      active_settings(self.read(dp_out, "ferrum.env")))
        code, stdout, _stderr = run_cli("check", fixture_path("kong", "kong.yaml"), "--from", "kong", "--json",
                                        "--run-mode", "cp")
        data = json.loads(stdout)
        self.assertNotIn("settings-env-precedence", {c["code"] for c in data["caveats"]})
        self.assertNotIn("Every data plane", " ".join(data["next_steps"]))
        self.assertIn("--run-mode dp", " ".join(data["next_steps"]))
        # The data-plane profile depends on the conversion options: --tls-only makes the Kong fixture HTTPS-only, so the
        # handoff tells operators to repeat the conversion with the same options.
        kong = fixture_path("kong", "kong.yaml")
        code, stdout, _stderr = run_cli("check", kong, "--from", "kong", "--json", "--run-mode", "cp", "--tls-only")
        data = json.loads(stdout)
        self.assertIn("same input and the same options", " ".join(data["next_steps"]))
        found = [c for c in data["caveats"] if c["code"] == "settings-env-precedence"]
        self.assertEqual([c["severity"] for c in found], ["warning"])
        self.assertIn("same input and options", found[0]["action"])
        with_flag, without_flag = self.out_dir("kong-dp-tls"), self.out_dir("kong-dp")
        run_cli("convert", kong, "--from", "kong", "--out", with_flag, "--run-mode", "dp", "--tls-only")
        run_cli("convert", kong, "--from", "kong", "--out", without_flag, "--run-mode", "dp")
        self.assertIn(("FERRUM_PROXY_HTTP_PORT", "0"), active_settings(self.read(with_flag, "ferrum.env")))
        self.assertNotIn(("FERRUM_PROXY_HTTP_PORT", "0"), active_settings(self.read(without_flag, "ferrum.env")))
        code, stdout, _stderr = run_cli("check", kong, "--from", "kong", "--json", "--tls-only")
        found = [c for c in json.loads(stdout)["caveats"] if c["code"] == "settings-env-precedence"]
        self.assertIn("--tls-only", found[0]["message"])
        # Host and container instructions keep secret *_FILE variables and run as the output's owner.
        steps = " ".join(report["next_steps"])
        self.assertIn('docker run --user "$(id -u):$(id -g)" --env-file ferrum.env', steps)
        self.assertIn("FERRUM_BASIC_AUTH_HMAC_SECRET_FILE", steps)
        # Other sources of the same variables must be reconciled, later edits go to ferrum.env too, and the container
        # command can be pasted as written.
        self.assertIn("FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_SOURCE", steps)
        self.assertIn("Compose `environment:`", steps)
        self.assertIn("docker.io/ferrumedge/ferrum-edge:v1.6.0 run --mode file", steps)
        self.assertIn("change it in ferrum.env too", self.read(out, "ferrum.conf"))
        self.assertIn("FERRUM_*_SOURCE", self.read(out, "ferrum.env"))

    def test_value_that_needs_quoting_cannot_be_written_to_the_env_file(self):
        # ferrum.conf can quote it, but env files have no portable quoting: reject rather than drop the setting.
        path = os.path.join(self.temp.name, "nginx.conf")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("server {\n listen 443 ssl;\n server_name m.example.test;\n"
                         " ssl_certificate /etc/synthetic/server.crt;\n ssl_certificate_key /etc/synthetic/server.key;\n"
                         ' ssl_client_certificate "/etc/synthetic/client ca #1.pem";\n ssl_verify_client on; ssl_verify_depth 6;\n'
                         " location /m/ { proxy_pass http://m.internal:8080; }\n}\n")
        for command in (("convert", path, "--from", "nginx", "--out", self.out_dir()), ("check", path, "--from", "nginx")):
            with self.subTest(command=command[0]):
                code, _out, err = run_cli(*command)
                self.assertEqual(code, 3)
                self.assertIn("FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH", err)
                self.assertIn("ferrum.env", err)
                self.assertNotIn("client ca #1", err)
        self.assertFalse(os.path.exists(self.out_dir()))

    def test_values_compose_would_change_are_not_written_to_the_env_file(self):
        # Compose's default env_file parser interpolates $, handles backslashes, strips quotes and drops ' #'
        # comments; Docker and Kubernetes read the same bytes literally. Such values reject the input instead.
        from ferrum_migration.envprofile import render_env
        from ferrum_migration.errors import InputError
        for value in ("/etc/ca$1.pem", "/etc/ca${HOME}.pem", "C:\\ca.pem", "/etc/ca#1.pem", "/etc/ca`x`.pem",
                      "/etc/my ca.pem", "'/etc/ca.pem'", '"/etc/ca.pem"'):
            with self.subTest(value=value):
                with self.assertRaises(InputError) as raised:
                    render_env(f"FERRUM_MODE=file\nFERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH={value}\n", "file")
                self.assertNotIn(value, str(raised.exception))
        self.assertIn("FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH=/etc/ca-1.pem",
                      render_env("FERRUM_MODE=file\nFERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH=/etc/ca-1.pem\n", "file"))

    def test_env_file_lines_are_bounded_for_every_loader(self):
        # kubectl create configmap --from-env-file can drop an over-long line (and every line after it) without an
        # error. The converter's own limit is 4096 bytes, newline included.
        from ferrum_migration.envprofile import MAX_ENV_LINE_BYTES, render_env
        from ferrum_migration.errors import InputError
        key = "FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH"
        room = MAX_ENV_LINE_BYTES - len(key) - 2  # '=' and newline
        fits = "/" + "a" * (room - 1)
        self.assertIn(f"{key}={fits}\n", render_env(f"FERRUM_MODE=file\n{key}={fits}\n", "file"))
        with self.assertRaises(InputError):
            render_env(f"FERRUM_MODE=file\n{key}={fits}a\n", "file")
        with self.assertRaises(InputError):  # counted in UTF-8 bytes
            render_env(f"FERRUM_MODE=file\n{key}={fits[:-1]}\u00e9\n", "file")
        path = os.path.join(self.temp.name, "nginx.conf")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("server {\n listen 443 ssl;\n server_name m.example.test;\n"
                         " ssl_certificate /etc/synthetic/server.crt;\n ssl_certificate_key /etc/synthetic/server.key;\n"
                         f" ssl_client_certificate /etc/{'c' * 5000}.pem;\n ssl_verify_client on; ssl_verify_depth 6;\n"
                         " location /m/ { proxy_pass http://m.internal:8080; }\n}\n")
        code, _out, err = run_cli("convert", path, "--from", "nginx", "--out", self.out_dir())
        self.assertEqual(code, 3)
        self.assertIn("too long for ferrum.env", err)
        self.assertFalse(os.path.exists(self.out_dir()))

    def test_resources_file_over_ferrum_limit_writes_nothing(self):
        from unittest import mock
        out = self.out_dir()
        with mock.patch("ferrum_migration.cli.MAX_FERRUM_RESOURCES_BYTES", 64):
            code, _out, err = run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", out)
        self.assertEqual(code, 5)
        self.assertIn("64-byte limit", err)
        self.assertFalse(os.path.exists(out))
        out_ev = self.out_dir("yaml-events")
        with mock.patch("ferrum_migration.cli.MAX_FERRUM_YAML_EVENTS", 10):
            code, _out, err = run_cli("convert", fixture_path("nginx", "nginx.conf"), "--from", "nginx", "--out", out_ev)
        self.assertEqual(code, 5)
        self.assertIn("10-event YAML limit", err)
        self.assertIn("--resources-format json", err)
        self.assertFalse(os.path.exists(out_ev))

    def test_patterns_over_ferrum_compile_budget_write_nothing(self):
        # Every pattern is admissible alone; Ferrum refuses a file whose patterns together cost more than 128 MiB.
        def convert(name, count):
            path = os.path.join(self.temp.name, f"{name}.conf")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("server {\n listen 80;\n server_name app.example.test;\n")
                for index in range(count):
                    handle.write(f' location ~ "^/r{index}/\\w{{70}}$" {{ proxy_pass http://app.internal:8080; }}\n')
                handle.write("}\n")
            out = self.out_dir(name)
            return run_cli("convert", path, "--from", "nginx", "--out", out), out

        (code, _out, err), out = convert("many-patterns", 40)
        self.assertEqual(code, 5, err)
        self.assertIn("compile limit for one namespace", err)
        self.assertFalse(os.path.exists(out))
        (code, _out, err), out = convert("few-patterns", 20)
        self.assertNotEqual(code, 5, err)
        self.assertTrue(os.path.exists(os.path.join(out, "resources.yaml")))

    def test_nonregular_destination_rejected_in_preflight_and_gitignore_published_first(self):
        from unittest import mock
        from ferrum_migration import writer

        # 1. Existing directory at migration-report.json must be rejected in preflight even under --force
        #    so credential-bearing resources.yaml is never written.
        out = self.out_dir("dir-target")
        os.makedirs(out, mode=0o700)
        os.chmod(out, 0o700)
        os.mkdir(os.path.join(out, "migration-report.json"))
        code, _out, err = run_cli("convert", fixture_path("kong", "kong.yaml"), "--from", "kong", "--out", out,
                                  "--force", "--include-secrets")
        self.assertEqual(code, 5)
        self.assertIn("not a regular file", err)
        self.assertFalse(os.path.exists(os.path.join(out, "resources.yaml")))
        self.assertFalse(os.path.exists(os.path.join(out, ".gitignore")))

        # 2. When plaintext credentials are emitted, .gitignore must be scheduled and written BEFORE resources.yaml
        #    so even a mid-write failure on a later file never leaves credentials without the ignore guard.
        out2 = self.out_dir("order-check")
        published_order: list[str] = []
        real_write_one = writer._write_one_dir_fd

        def failing_after_resources(dir_fd, name, content, force):
            published_order.append(name)
            if name == "migration-report.json":
                raise writer.OutputError("simulated mid-write failure")
            return real_write_one(dir_fd, name, content, force)

        if os.name == "posix" and os.open in os.supports_dir_fd:
            with mock.patch.object(writer, "_write_one_dir_fd", side_effect=failing_after_resources):
                code2, _out2, _err2 = run_cli("convert", fixture_path("kong", "kong.yaml"), "--from", "kong",
                                              "--out", out2, "--include-secrets")
            self.assertEqual(code2, 5)
            self.assertEqual(published_order[0], ".gitignore")
            self.assertTrue(os.path.exists(os.path.join(out2, ".gitignore")))

        # 3. KeyboardInterrupt during acquisition (immediately after temp open) or mid-write before publication
        #    must clean up unpublished temp files and close descriptors (no leftover secrets).
        out3 = self.out_dir("interrupt-cleanup")
        os.makedirs(out3, mode=0o700)
        os.chmod(out3, 0o700)
        with mock.patch("ferrum_migration.writer.os.fsync", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                writer.write_output_files(out3, {"resources.yaml": "secret-body\n"}, force=False, require_private=True)
        leftover = [entry for entry in os.listdir(out3) if entry.startswith(".ferrum-migration-")]
        self.assertEqual(leftover, [])
        self.assertFalse(os.path.exists(os.path.join(out3, "resources.yaml")))

        if os.name == "posix" and os.open in os.supports_dir_fd:
            import signal
            out4 = self.out_dir("interrupt-acquire")
            os.makedirs(out4, mode=0o700)
            os.chmod(out4, 0o700)
            opened_temp_fds: list[int] = []
            real_open = os.open

            def open_then_sigint(path, flags, *args, **kwargs):
                res_fd = real_open(path, flags, *args, **kwargs)
                if isinstance(path, str) and path.startswith(".ferrum-migration-"):
                    opened_temp_fds.append(res_fd)
                    # Deliver a real SIGINT right after os.open returns, before fd assignment completes.
                    os.kill(os.getpid(), signal.SIGINT)
                return res_fd

            dir_fd = real_open(out4, os.O_RDONLY)
            try:
                with mock.patch("ferrum_migration.writer.os.open", side_effect=open_then_sigint):
                    with self.assertRaises(KeyboardInterrupt):
                        writer._write_one_dir_fd(dir_fd, "resources.yaml", "secret-body\n", force=False)
            finally:
                os.close(dir_fd)
            self.assertEqual([e for e in os.listdir(out4) if e.startswith(".ferrum-migration-")], [])
            self.assertEqual(len(opened_temp_fds), 1)
            with self.assertRaises(OSError):
                os.fstat(opened_temp_fds[0])  # descriptor must already be closed

            # 4. Real SIGINT at os.fdopen handoff must close the stream/fd BEFORE returning (while exc is live).
            import errno as _errno
            out5 = self.out_dir("interrupt-fdopen")
            os.makedirs(out5, mode=0o700)
            os.chmod(out5, 0o700)
            handed_fds: list[int] = []
            real_fdopen = os.fdopen

            def fdopen_then_sigint(fd_arg, *args, **kwargs):
                stream = real_fdopen(fd_arg, *args, **kwargs)
                handed_fds.append(fd_arg)
                os.kill(os.getpid(), signal.SIGINT)
                return stream

            dir_fd5 = real_open(out5, os.O_RDONLY)
            try:
                with mock.patch("ferrum_migration.writer.os.fdopen", side_effect=fdopen_then_sigint):
                    try:
                        writer._write_one_dir_fd(dir_fd5, "resources.yaml", "secret-body\n", force=False)
                        self.fail("expected KeyboardInterrupt")
                    except KeyboardInterrupt as exc:
                        self.assertIsNotNone(exc)
                        self.assertEqual(len(handed_fds), 1)
                        # Descriptor MUST already be closed while the exception traceback is still live.
                        with self.assertRaises(OSError) as fd_cm:
                            os.fstat(handed_fds[0])
                        self.assertEqual(fd_cm.exception.errno, _errno.EBADF)
            finally:
                os.close(dir_fd5)
            self.assertEqual([e for e in os.listdir(out5) if e.startswith(".ferrum-migration-")], [])

            # 5. Real SIGINT at directory os.open in open_output_dir must close dir_fd while exc is still live.
            out6 = self.out_dir("interrupt-dir-open")
            os.makedirs(out6, mode=0o700)
            os.chmod(out6, 0o700)
            opened_dir_fds: list[int] = []

            def dir_open_then_sigint(path, flags, *args, **kwargs):
                res_fd = real_open(path, flags, *args, **kwargs)
                opened_dir_fds.append(res_fd)
                os.kill(os.getpid(), signal.SIGINT)
                return res_fd

            with mock.patch.object(writer, "_supports_posix_dir_fd", return_value=True), \
                    mock.patch("ferrum_migration.writer.os.open", side_effect=dir_open_then_sigint):
                try:
                    with writer.open_output_dir(out6, require_private=True):
                        self.fail("expected KeyboardInterrupt")
                except KeyboardInterrupt as exc:
                    self.assertIsNotNone(exc)
                    self.assertEqual(len(opened_dir_fds), 1)
                    with self.assertRaises(OSError) as dir_cm:
                        os.fstat(opened_dir_fds[0])
                    self.assertEqual(dir_cm.exception.errno, _errno.EBADF)

            # 6. Real SIGINT during a temp-file EEXIST collision MUST NOT unlink the pre-existing file.
            out7 = self.out_dir("interrupt-eexist-collision")
            os.makedirs(out7, mode=0o700)
            os.chmod(out7, 0o700)
            fixed_hex = "a" * 24
            preexisting = os.path.join(out7, f".ferrum-migration-{fixed_hex}")
            with open(preexisting, "w", encoding="utf-8") as fh:
                fh.write("do-not-delete")

            def eexist_then_sigint(path, flags, *args, **kwargs):
                os.kill(os.getpid(), signal.SIGINT)
                return real_open(path, flags, *args, **kwargs)

            dir_fd7 = real_open(out7, os.O_RDONLY)
            try:
                with mock.patch("ferrum_migration.writer.secrets.token_hex", return_value=fixed_hex), \
                        mock.patch("ferrum_migration.writer.os.open", side_effect=eexist_then_sigint):
                    with self.assertRaises(KeyboardInterrupt):
                        writer._write_one_dir_fd(dir_fd7, "resources.yaml", "secret-body\n", force=False)
            finally:
                os.close(dir_fd7)
            self.assertTrue(os.path.exists(preexisting))
            with open(preexisting, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "do-not-delete")

            # 7. safe_load.read_input must not leak descriptors on live SIGINT at os.open or os.fdopen.
            from ferrum_migration import safe_load
            from ferrum_migration.limits import Limits
            in_file = os.path.join(out7, "sample.yaml")
            with open(in_file, "w", encoding="utf-8") as fh:
                fh.write("key: value\n")

            opened_in_fds: list[int] = []

            def read_open_then_sigint(path, flags, *args, **kwargs):
                res_fd = real_open(path, flags, *args, **kwargs)
                opened_in_fds.append(res_fd)
                os.kill(os.getpid(), signal.SIGINT)
                return res_fd

            with mock.patch("ferrum_migration.safe_load.os.open", side_effect=read_open_then_sigint):
                try:
                    safe_load.read_input(in_file, Limits())
                    self.fail("expected KeyboardInterrupt")
                except KeyboardInterrupt as exc:
                    self.assertIsNotNone(exc)
                    self.assertTrue(opened_in_fds)
                    for fd_item in opened_in_fds:
                        with self.assertRaises(OSError) as in_cm:
                            os.fstat(fd_item)
                        self.assertEqual(in_cm.exception.errno, _errno.EBADF)

            handed_in_fds: list[int] = []

            def read_fdopen_then_sigint(fd_arg, *args, **kwargs):
                stream = real_fdopen(fd_arg, *args, **kwargs)
                handed_in_fds.append(fd_arg)
                os.kill(os.getpid(), signal.SIGINT)
                return stream

            with mock.patch("ferrum_migration.safe_load.os.fdopen", side_effect=read_fdopen_then_sigint):
                try:
                    safe_load.read_input(in_file, Limits())
                    self.fail("expected KeyboardInterrupt")
                except KeyboardInterrupt as exc:
                    self.assertIsNotNone(exc)
                    self.assertEqual(len(handed_in_fds), 1)
                    with self.assertRaises(OSError) as in_fd_cm:
                        os.fstat(handed_in_fds[0])
                    self.assertEqual(in_fd_cm.exception.errno, _errno.EBADF)


if __name__ == "__main__":
    unittest.main()
