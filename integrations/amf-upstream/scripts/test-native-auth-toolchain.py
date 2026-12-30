#!/usr/bin/env python3
"""Synthetic selection regressions: never exec a compiler or rustup."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

path = Path(__file__).with_name("native-auth-toolchain.py")
spec = importlib.util.spec_from_file_location("native_auth_toolchain", path)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


class NativeAuthToolchainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self.tmp.name) / "installed-bin"
        self.directory.mkdir()
        for name in ("cargo", "rustc", "rustup"):
            binary = self.directory / name
            binary.write_text("synthetic fixture, never executed", encoding="utf-8")
            binary.chmod(0o700)
        self.calls = []

    def tearDown(self):
        self.tmp.cleanup()

    def locate(self, name):
        return str(self.directory / name)

    def probe(self, args):
        self.calls.append(args)
        name = Path(args[0]).name
        if args[1:] == ["--version"]:
            return f"{name} 1.95.0 (synthetic)"
        if args[1:] == ["toolchain", "list"]:
            return "1.89.0-aarch64-unknown-linux-gnu\n1.95.0-aarch64-unknown-linux-gnu"
        if args[1:4] == ["which", "--toolchain", "1.95.0"]:
            return str(self.directory / args[-1])
        self.fail("unexpected toolchain command")

    def test_explicit_exact_stable_not_install(self):
        self.assertEqual(tool.select({tool.DIRECTORY: str(self.directory)}, self.locate, self.probe),
                         str(self.directory))
        self.assertEqual([args[1:] for args in self.calls], [["--version"], ["--version"]])

    def test_existing_rustup_toolchain_selected_without_install(self):
        self.assertEqual(tool.select({}, self.locate, self.probe), str(self.directory))
        self.assertEqual(self.calls[0][1:], ["toolchain", "list"])
        self.assertEqual(self.calls[1][1:], ["which", "--toolchain", "1.95.0", "cargo"])
        self.assertEqual(self.calls[2][1:], ["which", "--toolchain", "1.95.0", "rustc"])
        self.assertFalse(any("install" in args or "default" in args or "update" in args for args in self.calls))

    def test_older_stable_and_nightly_refused(self):
        for version in ("1.89.0", "1.95.0-nightly", "1.96.0"):
            with self.subTest(version=version):
                with self.assertRaisesRegex(tool.ToolchainError, "exact stable"):
                    tool.select({tool.DIRECTORY: str(self.directory)}, self.locate,
                                lambda args: f"{Path(args[0]).name} {version} (synthetic)")

    def test_mixed_compiler_and_cargo_refused(self):
        with self.assertRaisesRegex(tool.ToolchainError, "exact stable"):
            tool.select({tool.DIRECTORY: str(self.directory)}, self.locate,
                        lambda args: "cargo 1.95.0 (synthetic)" if Path(args[0]).name == "cargo"
                        else "rustc 1.89.0 (synthetic)")

    def test_missing_toolchain_never_runs_rustup_proxy(self):
        for name in ("cargo", "rustc"):
            binary = self.directory / name
            binary.unlink()
            os.link(self.directory / "rustup", binary)
        def missing(args):
            self.calls.append(args)
            self.assertEqual(args[1:], ["toolchain", "list"])
            return "1.89.0-aarch64-unknown-linux-gnu"
        with self.assertRaisesRegex(tool.ToolchainError, "not rustup proxies"):
            tool.select({}, self.locate, missing)
        self.assertEqual(len(self.calls), 1)

    def test_conflicting_compiler_override_refused(self):
        override = self.directory / "older-rustc"
        override.write_text("synthetic fixture", encoding="utf-8")
        override.chmod(0o700)
        with self.assertRaisesRegex(tool.ToolchainError, "RUSTC override conflicts"):
            tool.select({tool.DIRECTORY: str(self.directory), "RUSTC": str(override)}, self.locate, self.probe)
        self.assertEqual(self.calls, [])

    def test_relative_or_incomplete_explicit_path_refused(self):
        with self.assertRaisesRegex(tool.ToolchainError, "absolute bin directory"):
            tool.select({tool.DIRECTORY: "relative"}, self.locate, self.probe)
        (self.directory / "rustc").unlink()
        with self.assertRaisesRegex(tool.ToolchainError, "absolute cargo and rustc"):
            tool.select({tool.DIRECTORY: str(self.directory)}, self.locate, self.probe)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
