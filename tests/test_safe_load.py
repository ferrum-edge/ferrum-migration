import os
import tempfile
import unittest

from helpers import migrate  # noqa: F401  (ensures src/ is importable)

from ferrum_migration.errors import InputError
from ferrum_migration.limits import Limits
from ferrum_migration.redact import is_secret_reference, safe_label, sanitize_parser_message
from ferrum_migration.safe_load import load_structured, read_input


class SafeLoadTest(unittest.TestCase):
    def load(self, text, fmt="yaml", multi=False, limits=None):
        return load_structured(text, fmt, limits or Limits(), allow_multi=multi)

    def test_duplicate_yaml_keys_rejected(self):
        with self.assertRaises(InputError) as caught:
            self.load("a: 1\nb: 2\na: 3\n")
        self.assertIn("duplicate", str(caught.exception))
        self.assertIn("line 3", str(caught.exception))

    def test_nested_duplicate_keys_rejected(self):
        with self.assertRaises(InputError):
            self.load("outer:\n  k: 1\n  k: 2\n")

    def test_merge_keys_rejected(self):
        with self.assertRaises(InputError):
            self.load("base: &b {x: 1}\nother:\n  <<: *b\n  y: 2\n")

    def test_alias_expansion_bomb_rejected(self):
        lines = ['a: &a ["x","x","x","x","x","x","x","x","x","x"]']
        previous = "a"
        for name in "bcdef":
            lines.append(f"{name}: &{name} [" + ",".join([f"*{previous}"] * 10) + "]")
            previous = name
        with self.assertRaises(InputError):
            self.load("\n".join(lines) + "\n", limits=Limits(max_nodes=100_000))

    def test_alias_count_limit(self):
        text = "a: &a 1\nb: [" + ",".join(["*a"] * 100) + "]\n"
        with self.assertRaises(InputError):
            self.load(text)

    def test_depth_limit(self):
        with self.assertRaises(InputError):
            self.load("[" * 100 + "]" * 100)

    def test_nesting_that_exhausts_the_parser_is_rejected(self):
        # A parser that recurses gives up before the depth limit is checked on the finished tree; a deeper stack
        # (Python 3.14's JSON parser) leaves it to that limit. Neither may surface as an internal error.
        for fmt, text in (("yaml", "a: " + "[" * 20_000 + "]" * 20_000), ("json", "[" * 100_000 + "]" * 100_000),
                          ("toml", "a = " + "[" * 20_000 + "]" * 20_000)):
            with self.subTest(fmt=fmt), self.assertRaisesRegex(InputError, "nesting (is too deep|exceeds depth)"):
                self.load(text, fmt)

    def test_strings_and_keys_no_output_file_could_hold_are_rejected(self):
        for fmt, text, reason in (
                ("json", '{"a": "\\ud800"}', "a string value contains lone Unicode surrogates"),
                ("json", '{"\\udfff": 1}', "a mapping key contains lone Unicode surrogates"),
                ("yaml", "? [a, b]\n: 1\n", "unhashable YAML mapping key at line 1")):
            with self.subTest(text=text), self.assertRaisesRegex(InputError, reason):
                self.load(text, fmt)
        limits = Limits(max_string_bytes=4)
        self.assertEqual(self.load("k: abcd", limits=limits), [{"k": "abcd"}])
        for text in ("k: abcde", "abcde: 1", "k: \u00e9\u00e9\u00e9"):  # the limit counts UTF-8 bytes
            with self.subTest(text=text), self.assertRaisesRegex(InputError, "exceeds the string-size limit"):
                self.load(text, limits=limits)

    def test_multi_document_policy(self):
        with self.assertRaises(InputError):
            self.load("a: 1\n---\nb: 2\n")
        self.assertEqual(len(self.load("a: 1\n---\nb: 2\n", multi=True)), 2)

    def test_unsafe_and_unusual_tags_rejected(self):
        for text in ("x: !!binary aGVsbG8=\n", "x: !!python/object:os.system {}\n", "x: !!set {a: null}\n"):
            with self.assertRaises(InputError):
                self.load(text)

    def test_timestamps_stay_strings(self):
        self.assertEqual(self.load("when: 2026-11-23\n")[0], {"when": "2026-11-23"})

    def test_json_duplicates_and_nan(self):
        with self.assertRaises(InputError):
            self.load('{"a": 1, "a": 2}', "json")
        with self.assertRaises(InputError):
            self.load('{"a": NaN}', "json")

    def test_toml_duplicates(self):
        with self.assertRaises(InputError):
            self.load("a = 1\na = 2\n", "toml")

    def test_scalars_that_are_no_value_of_their_type_are_rejected(self):
        for scalar in ("0x_", "0b_", "!!int abc", "!!int ''", "!!float abc", "!!bool maybe", "9" * 5000):
            with self.subTest(scalar=scalar[:12]):
                with self.assertRaises(InputError) as caught:
                    self.load(f"a: 1\nb: [{scalar}]\n")
                self.assertEqual(str(caught.exception), "invalid YAML scalar at line 2, column 5")
        for text, reason in (('a: 1\nb: "\\U00110000"\n', "invalid YAML value at line 2"),
                             ("a: 1\nb: \x7f\n", "not allowed in YAML at line 2"),
                             ("a: 1\r\nb: 2\rc: 3\x85d: 4\u2028e: \x7f", "not allowed in YAML at line 5")):
            with self.subTest(text=text), self.assertRaisesRegex(InputError, reason):
                self.load(text)

    def test_numbers_python_cannot_write_are_rejected(self):
        digits, hexadecimal = "9" * 5000, "0x" + "f" * 5000
        for fmt, text in (("json", '{"a": %s}' % digits), ("toml", f"a = {digits}"), ("toml", f"a = {hexadecimal}"),
                          ("yaml", f"a: {hexadecimal}"), ("yaml", f"? {hexadecimal}\n: 1")):
            with self.subTest(fmt=fmt, text=text[:10]), self.assertRaisesRegex(InputError, "too many digits"):
                self.load(text, fmt)
        self.assertEqual(self.load(f"a: {2 ** 64}"), [{"a": 2 ** 64}])

    def test_syntax_errors_do_not_echo_content(self):
        secret = "test-only-secret-value-9f8e7d"
        with self.assertRaises(InputError) as caught:
            self.load(f'token: "{secret}"\nkey: value: oops\n')
        self.assertNotIn(secret, str(caught.exception))
        with self.assertRaises(InputError) as caught:
            self.load('{"password": "' + secret + '", }', "json")
        self.assertNotIn(secret, str(caught.exception))
        with self.assertRaises(InputError) as caught:
            self.load(f'password = "{secret}"\npassword2 = \n', "toml")
        self.assertNotIn(secret, str(caught.exception))

    def test_read_input_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "big.yaml")
            with open(path, "wb") as handle:
                handle.write(b"a: " + b"x" * 100 + b"\n")
            with self.assertRaises(InputError):
                read_input(path, Limits(max_input_bytes=50))
            with open(path, "wb") as handle:
                handle.write(b"a: 1\x00\n")
            with self.assertRaises(InputError):
                read_input(path, Limits())
            with open(path, "wb") as handle:
                handle.write(b"a: \xff\xfe\n")
            with self.assertRaises(InputError):
                read_input(path, Limits())
            with self.assertRaises(InputError):
                read_input(directory, Limits())
            with open(path, "wb") as handle:
                handle.write("﻿a: 1\n".encode("utf-8"))
            self.assertEqual(read_input(path, Limits()), "a: 1\n")

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "mkfifo"), "POSIX FIFOs")
    def test_read_input_rejects_fifo_nonblocking_and_allows_regular_symlink(self):
        import threading
        from unittest import mock

        def run_bounded(fn, timeout=5.0):
            outcome = {}

            def worker():
                try:
                    outcome["result"] = fn()
                except BaseException as exc:  # noqa: BLE001
                    outcome["exc"] = exc

            thread = threading.Thread(target=worker, daemon=True)
            thread.start()
            thread.join(timeout)
            self.assertFalse(thread.is_alive(), "read_input blocked on FIFO")
            if "exc" in outcome:
                raise outcome["exc"]
            return outcome.get("result")

        with tempfile.TemporaryDirectory() as directory:
            fifo = os.path.join(directory, "pipe.yaml")
            os.mkfifo(fifo)
            with self.assertRaisesRegex(InputError, "regular file"):
                run_bounded(lambda: read_input(fifo, Limits()))
            fifo_link = os.path.join(directory, "pipe-link.yaml")
            os.symlink(fifo, fifo_link)
            with self.assertRaisesRegex(InputError, "regular file"):
                run_bounded(lambda: read_input(fifo_link, Limits()))
            real = os.path.join(directory, "real.yaml")
            with open(real, "wb") as handle:
                handle.write(b"a: 1\n")
            reg_link = os.path.join(directory, "link.yaml")
            os.symlink(real, reg_link)
            self.assertEqual(read_input(reg_link, Limits()), "a: 1\n")
            # Simulate a stat->open TOCTOU swap from regular file to FIFO on non-O_PATH platforms:
            # open(O_NONBLOCK|O_NOCTTY) + fstat must still reject without blocking.
            real_stat = os.stat(real)
            with mock.patch.object(os, "O_PATH", 0, create=True), \
                 mock.patch("ferrum_migration.safe_load.os.stat", return_value=real_stat):
                with self.assertRaisesRegex(InputError, "regular file"):
                    run_bounded(lambda: read_input(fifo, Limits()))

    @unittest.skipUnless(os.name == "posix", "POSIX O_PATH descriptor validation")
    def test_read_input_uses_o_path_before_opening_for_read(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as directory:
            real = os.path.join(directory, "real.yaml")
            with open(real, "wb") as handle:
                handle.write(b"a: 1\n")
            fake_o_path = getattr(os, "O_PATH", 0) or 0x200000
            opened_calls: list[tuple[str, int]] = []
            real_open = os.open

            def fake_open_dir(path, flags, *args, **kwargs):
                opened_calls.append((path, flags))
                if flags & fake_o_path:
                    # Simulate O_PATH opening a directory metadata fd without invoking O_RDONLY on a special file.
                    return real_open(directory, os.O_RDONLY)
                raise AssertionError("O_RDONLY open must not be called for non-regular O_PATH fd")

            with mock.patch.object(os, "O_PATH", fake_o_path, create=True), \
                 mock.patch("ferrum_migration.safe_load.os.open", side_effect=fake_open_dir):
                with self.assertRaisesRegex(InputError, "regular file"):
                    read_input(real, Limits())
            self.assertEqual(len(opened_calls), 1)
            self.assertTrue(opened_calls[0][1] & fake_o_path)

            # Regular file: O_PATH fd -> fstat(S_ISREG) -> reopen /proc/self/fd/<path_fd> -> matching inode succeeds.
            opened_calls.clear()

            def fake_open_reg(path, flags, *args, **kwargs):
                opened_calls.append((path, flags))
                if flags & fake_o_path:
                    return real_open(real, os.O_RDONLY)
                if path.startswith("/proc/self/fd/"):
                    return real_open(real, flags & ~fake_o_path)
                raise AssertionError(f"unexpected open path: {path}")

            with mock.patch.object(os, "O_PATH", fake_o_path, create=True), \
                 mock.patch("ferrum_migration.safe_load.os.open", side_effect=fake_open_reg):
                self.assertEqual(read_input(real, Limits()), "a: 1\n")
            self.assertEqual(len(opened_calls), 2)
            self.assertTrue(opened_calls[1][0].startswith("/proc/self/fd/"))

            # Swapped inode between O_PATH fstat and /proc/self/fd reopen must be rejected.
            other = os.path.join(directory, "other.yaml")
            with open(other, "wb") as handle:
                handle.write(b"b: 2\n")

            def fake_open_swap(path, flags, *args, **kwargs):
                if flags & fake_o_path:
                    return real_open(real, os.O_RDONLY)
                return real_open(other, flags & ~fake_o_path)

            with mock.patch.object(os, "O_PATH", fake_o_path, create=True), \
                 mock.patch("ferrum_migration.safe_load.os.open", side_effect=fake_open_swap):
                with self.assertRaisesRegex(InputError, "regular file"):
                    read_input(real, Limits())

            # Missing /proc/self/fd (e.g. procfs-less chroot) must fail closed with an actionable stdin hint.
            def fake_open_no_proc(path, flags, *args, **kwargs):
                if flags & fake_o_path:
                    return real_open(real, os.O_RDONLY)
                raise FileNotFoundError(2, "No such file or directory", path)

            with mock.patch.object(os, "O_PATH", fake_o_path, create=True), \
                 mock.patch("ferrum_migration.safe_load.os.open", side_effect=fake_open_no_proc):
                with self.assertRaisesRegex(InputError, r"/proc/self/fd.*stdin"):
                    read_input(real, Limits())


class RedactionTest(unittest.TestCase):
    def test_quoted_spans_withheld(self):
        message = sanitize_parser_message("found unexpected 'sekrit-123' near \"token-abc\"")
        self.assertNotIn("sekrit", message)
        self.assertNotIn("token-abc", message)

    def test_safe_label(self):
        self.assertEqual(safe_label("orders-api"), "orders-api")
        self.assertEqual(safe_label("-----BEGIN PRIVATE KEY-----abc"), "<redacted>")
        self.assertEqual(safe_label("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"), "<redacted>")
        self.assertNotIn("\n", safe_label("a\nb"))

    def test_secret_reference(self):
        self.assertTrue(is_secret_reference("prefix:{vault://env/x}"))
        self.assertFalse(is_secret_reference("plain"))


if __name__ == "__main__":
    unittest.main()
