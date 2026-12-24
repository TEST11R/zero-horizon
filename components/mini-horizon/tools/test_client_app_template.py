# Tests for the Mini Horizon V2 multi-runtime client-app scaffold generator.

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "tools" / "create_client_app.py"


class ClientAppTemplateTests(unittest.TestCase):
    def invoke(
        self,
        output: Path,
        runtime: str = "rust",
        extra: tuple[str, ...] = (),
    ) -> subprocess.CompletedProcess[str]:
        command = [
            sys.executable, str(GENERATOR),
            "--name", "Example App",
            "--slug", "example-app",
            "--publisher", "example.publisher",
            "--output", str(output),
            "--runtime", runtime,
            *extra,
        ]
        if runtime == "rust" and "--v2-rev" not in extra and "--sdk-path" not in extra:
            command.extend(["--sdk-path", str(ROOT)])
        return subprocess.run(command, text=True, capture_output=True, check=False)

    def test_generates_and_builds_rust_scaffold(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-rust-") as temp:
            output = Path(temp) / "example-app"
            result = self.invoke(output)
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = [
                "Cargo.toml", "README.md", "app.manifest.toml",
                "client.config.toml", "src/lib.rs", "src/main.rs", "src/product.rs",
                "actions/action-catalog.toml", "work-modules/module-catalog.toml", "mcp/server.toml",
                "src/actions/mod.rs", "src/actions/example_action.rs",
                "src/work_modules/mod.rs", "src/work_modules/example_module/mod.rs",
                "src/work_modules/example_module/workflow.rs",
                "tests/action_contracts.rs", "tests/work_module_contracts.rs",
            ]
            for relative in expected:
                self.assertTrue((output / relative).is_file(), relative)
                content = (output / relative).read_text(encoding="utf-8")
                self.assertNotRegex(content, r"{{[A-Z0-9_]+}}")
            cargo = (output / "Cargo.toml").read_text(encoding="utf-8")
            manifest = (output / "app.manifest.toml").read_text(encoding="utf-8")
            config = (output / "client.config.toml").read_text(encoding="utf-8")
            self.assertIn(str(ROOT), cargo)
            self.assertIn('id = "app.example-app"', manifest)
            self.assertIn("[mcp]", manifest)
            self.assertIn("enabled = true", manifest)
            self.assertIn('publisher = "example.publisher"', manifest)
            self.assertIn('runtime = "rust"', config)
            self.assertNotIn("client_secret =", config)
            lock = subprocess.run(
                ["cargo", "generate-lockfile", "--offline", "--manifest-path", str(output / "Cargo.toml")],
                cwd=ROOT, text=True, capture_output=True, check=False, timeout=180,
            )
            self.assertEqual(lock.returncode, 0, lock.stdout + lock.stderr)
            for command in (
                ["cargo", "check", "--locked", "--offline", "--manifest-path", str(output / "Cargo.toml")],
                ["cargo", "test", "--locked", "--offline", "--manifest-path", str(output / "Cargo.toml")],
            ):
                built = subprocess.run(
                    command, cwd=ROOT, text=True, capture_output=True,
                    check=False, timeout=300,
                )
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)

    def test_generates_python_client_with_pre_auth_config_and_loader(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-python-") as temp:
            output = Path(temp) / "example-app"
            result = self.invoke(output, runtime="python")
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = [
                "README.md", "app.manifest.toml", "client.config.toml",
                "pyproject.toml",                 "src/example_app/config.py",
                "src/example_app/main.py", "src/example_app/ipc.py",
                "tests/test_config.py",
                "actions/action-catalog.toml", "work-modules/module-catalog.toml", "mcp/server.toml",
            ]
            for relative in expected:
                self.assertTrue((output / relative).is_file(), relative)
                content = (output / relative).read_text(encoding="utf-8")
                self.assertNotRegex(content, r"{{[A-Z0-9_]+}}")
            config = (output / "client.config.toml").read_text(encoding="utf-8")
            self.assertIn('default_realm = "tenant"', config)
            self.assertIn('client_secret_env = "APP_TENANT_OIDC_CLIENT_SECRET"', config)
            self.assertNotIn("client_secret =", config)
            py_compile = subprocess.run(
                [sys.executable, "-m", "compileall", "-q", str(output / "src")],
                text=True, capture_output=True, check=False, timeout=120,
            )
            self.assertEqual(py_compile.returncode, 0, py_compile.stdout + py_compile.stderr)
            tests = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
                cwd=output, text=True, capture_output=True, check=False, timeout=120,
            )
            self.assertEqual(tests.returncode, 0, tests.stdout + tests.stderr)


    def test_preserves_an_existing_stable_application_id(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-appid-") as temp:
            output = Path(temp) / "arcum-terminal"
            result = self.invoke(
                output,
                runtime="python",
                extra=("--app-id", "arcum.terminal"),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = (output / "app.manifest.toml").read_text(encoding="utf-8")
            config = (output / "client.config.toml").read_text(encoding="utf-8")
            self.assertIn('id = "arcum.terminal"', manifest)
            self.assertIn('id = "arcum.terminal"', config)

    def test_pins_the_requested_v2_revision_for_rust_clients(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-pin-") as temp:
            output = Path(temp) / "pinned-app"
            revision = "0123456789abcdef0123456789abcdef01234567"
            result = self.invoke(output, extra=("--v2-rev", revision))
            self.assertEqual(result.returncode, 0, result.stderr)
            cargo = (output / "Cargo.toml").read_text(encoding="utf-8")
            self.assertIn('rev = "' + revision + '"', cargo)
            self.assertNotIn("path =", cargo)

    def test_app_name_is_literal_even_when_it_looks_like_a_template_token(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-literal-") as temp:
            output = Path(temp) / "client"
            name = "Status {{APP_ID}} {{NOT_A_TEMPLATE_KEY}}"
            result = self.invoke(output, extra=("--name", name))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(name, (output / "src" / "main.rs").read_text(encoding="utf-8"))
            self.assertIn(name, (output / "app.manifest.toml").read_text(encoding="utf-8"))

    def test_template_mismatch_does_not_create_partially_generated_app(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-mismatch-") as temp:
            root = Path(temp) / "template-source"
            (root / "tools").mkdir(parents=True)
            generator = root / "tools" / GENERATOR.name
            shutil.copyfile(GENERATOR, generator)
            shutil.copytree(ROOT / "templates", root / "templates")
            last_template = root / "templates" / "client-app" / "rust" / "src" / "product.rs.template"
            with last_template.open("a", encoding="utf-8") as stream:
                stream.write("\n// {{MISSING_TEMPLATE_TOKEN}}\n")
            output = Path(temp) / "client"
            result = subprocess.run(
                [sys.executable, str(generator), "--name", "Example", "--slug", "example",
                 "--publisher", "example.publisher", "--output", str(output),
                 "--sdk-path", str(ROOT)],
                text=True, capture_output=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("MISSING_TEMPLATE_TOKEN", result.stderr)
            self.assertFalse(output.exists())

    def test_nested_checkout_does_not_pin_the_parent_repository_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-origin-") as temp:
            parent = Path(temp) / "outer"
            parent.mkdir()
            subprocess.run(["git", "init", "-q", str(parent)], check=True)
            subprocess.run(
                ["git", "-C", str(parent), "-c", "user.name=Fixture",
                 "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-qm", "outer"],
                check=True,
            )
            component = parent / "component"
            (component / "tools").mkdir(parents=True)
            generator = component / "tools" / GENERATOR.name
            shutil.copyfile(GENERATOR, generator)
            shutil.copytree(ROOT / "templates", component / "templates")
            output = Path(temp) / "client"
            result = subprocess.run(
                [sys.executable, str(generator), "--name", "Example", "--slug", "example",
                 "--publisher", "example.publisher", "--output", str(output)],
                text=True, capture_output=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--v2-rev", result.stderr)
            self.assertFalse(output.exists())

    def test_rejects_a_path_pointing_to_an_unrelated_rust_package(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-wrong-sdk-") as temp:
            other = Path(temp) / "other"
            other.mkdir()
            (other / "Cargo.toml").write_text(
                '[package]\nname = "unrelated"\nversion = "1.0.0"\n',
                encoding="utf-8",
            )
            output = Path(temp) / "client"
            result = self.invoke(output, extra=("--sdk-path", str(other)))
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())

    def test_rejects_python_sdk_path_claim(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-runtime-") as temp:
            output = Path(temp) / "python-app"
            result = self.invoke(output, runtime="python", extra=("--sdk-path", str(ROOT)))
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())

    def test_rejects_output_inside_the_v2_checkout(self) -> None:
        output = ROOT / "tools" / ".must-not-be-created"
        result = self.invoke(output)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(output.exists())

    def test_rejects_invalid_slug_without_creating_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-invalid-") as temp:
            output = Path(temp) / "bad-app"
            result = subprocess.run(
                [
                    sys.executable, str(GENERATOR),
                    "--name", "Bad App", "--slug", "../bad",
                    "--publisher", "example.publisher",
                    "--output", str(output),
                ],
                text=True, capture_output=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())

    def test_refuses_to_overwrite_nonempty_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mhv2-template-existing-") as temp:
            output = Path(temp) / "existing"
            output.mkdir()
            marker = output / "keep.txt"
            marker.write_text("preserve", encoding="utf-8")
            result = self.invoke(output)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(marker.read_text(encoding="utf-8"), "preserve")


if __name__ == "__main__":
    unittest.main()
