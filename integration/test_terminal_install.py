"""Disposable installer checks. AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PROXY = runpy.run_path(str(ROOT / "scripts/zero-horizon-tls-proxy"))


class Installer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def test_binds(self):
        choose = PROXY["choose_binds"]
        state = self.base
        self.assertEqual(choose(state, {}, {18790, 18791}), [18792, 18793])
        for env in ({"ZH_T4_ADMIN_BIND": "127.0.0.1:18792"},
                    {"ZH_T4_USER_BIND": "0.0.0.0:18792"},
                    {"ZH_T4_ADMIN_BIND": "127.0.0.1:39444"}):
            with self.assertRaises(SystemExit):
                choose(state, env, set())
        self.assertEqual(choose(state, {}, {18792}), [18790, 18791])
        self.assertEqual(choose(state, {"ZH_T4_USER_BIND": "127.0.0.1:18792",
                                       "ZH_T4_ADMIN_BIND": "127.0.0.1:18793"}, {}), [18792, 18793])
        with self.assertRaises(SystemExit):
            choose(state, {}, {18790, 18792})
        (state / "ids.json").write_text("{}")
        with self.assertRaises(SystemExit):
            choose(state, {}, set())
        for name, port in (("bridge", 18790), ("admin", 18791)):
            (state / (name + ".json")).write_text(json.dumps({"bind": f"127.0.0.1:{port}"}))
        self.assertEqual(choose(state, {}, set()), [18790, 18791])
        with self.assertRaises(SystemExit):
            choose(state, {"ZH_T4_USER_BIND": "127.0.0.1:18792"}, set())
        with self.assertRaises(SystemExit):
            choose(state, {}, {18791})

    def test_install_twice(self):
        base = self.base
        tools = base / "alternate/.cargo/bin"
        tools.mkdir(parents=True)
        rust = base / "alternate/.rustup"
        (rust / "toolchains").mkdir(parents=True)
        def tool(name, body):
            path = tools / name
            path.write_text("#!/bin/bash\nset -eu\n" + body)
            path.chmod(0o700)
        tool("curl", "exit 1")
        tool("sudo", "exit 99")
        tool("cargo", "exit 98")
        tool("rustup", """
test "$CARGO_HOME" = "$EXPECTED_CARGO"
test "$RUSTUP_HOME" = "$EXPECTED_RUST"
if [ "$1" = toolchain ]; then exit 0; fi
test "$1" = run && test "$3" = cargo
if [ "$4" = --version ]; then exit 0; fi
test "$4" = build && test "$5" = --release && test "$6" = --locked
case "$2:$8" in
  1.85.0:*/mini-horizon/Cargo.toml) bins="mini-horizon-runtime zh-module-worker mini-horizon-host mini-horizon-app-install mini-horizon-mcp" ;;
  1.89.0:*/arcum-terminal-v4/Cargo.toml) bins="arcum-zh-host zh-t4-worker arcum-operations arcum-admin arcum-schema" ;;
  *) exit 77 ;;
esac
mkdir -p "$CARGO_TARGET_DIR/release"
for b in $bins; do cp /bin/true "$CARGO_TARGET_DIR/release/$b"; done
""")
        # Simulate a root-like process with exported Rust homes that do not exist,
        # while the working Rustup installation is discoverable through PATH.
        missing_cargo = base / "missing-root/.cargo"
        missing_rust = base / "missing-root/.rustup"
        env = dict(PATH=f"{tools}:/usr/bin:/bin", HOME=str(base / "home"),
                   CARGO_HOME=str(missing_cargo), RUSTUP_HOME=str(missing_rust),
                   TMPDIR=str(base), EXPECTED_CARGO=str(tools.parent),
                   EXPECTED_RUST=str(rust), CARGO_TARGET_DIR=str(base / "target"),
                   ZERO_HORIZON_CONFIG_DIR=str(base / "etc"))
        prefix = base / "prefix"
        data = base / "data"
        cmd = ["bash", ROOT / "install.sh", "--prefix", prefix, "--data-dir", data,
               "--run-dir", base / "run", "--skip-deps", "--no-systemd", "--no-panel"]
        subprocess.run(cmd, env=env, check=True, capture_output=True)
        seed = (data / "runtime.seed").read_bytes()
        env.update(CARGO_HOME=str(tools.parent), RUSTUP_HOME=str(rust))
        subprocess.run(cmd, env=env, check=True, capture_output=True)
        self.assertTrue(len(seed) == 32 and (data / "runtime.seed").read_bytes() == seed)
        state = data / "terminal-v4"
        state.mkdir()
        (state / "ids.json").write_text("{}")
        # No host or listener may start on inconsistent persisted state.
        result = subprocess.run([prefix / "bin/zero-horizon-terminal-v4"],
                                env=dict(env, ZH_PREFIX=str(prefix), ZH_DATA_DIR=str(data)),
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("incomplete Terminal", result.stderr)


if __name__ == "__main__":
    unittest.main()
