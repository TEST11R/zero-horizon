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

    def installer_fixture(self):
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
  1.85.0:*/mini-horizon/Cargo.toml) bins="mini-horizon-runtime zh-module-worker mini-horizon-host mini-horizon-app-install mini-horizon-mcp mini-horizon-local-pair" ;;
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
               "--run-dir", base / "run", "--skip-deps", "--no-panel"]
        return tool, tools, rust, env, prefix, data, cmd

    def test_install_twice(self):
        tool, tools, rust, env, prefix, data, cmd = self.installer_fixture()
        cmd += ["--no-systemd"]
        staged = subprocess.run(cmd, env=env, check=True, capture_output=True, text=True)
        self.assertIn("Zero Horizon staged (--no-systemd).", staged.stdout)
        self.assertIn("activation: pending", staged.stdout)
        self.assertNotIn("Zero Horizon installed.", staged.stdout)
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


    def test_managed_readiness_gate(self):
        # Stub only system-management and the socket-stat observation. This is
        # a control-flow fixture, not a socket or actual systemd qualification.
        tool, tools, rust, env, prefix, data, cmd = self.installer_fixture()
        base = self.base
        calls = base / "calls"
        run = base / "run"
        services = base / "units"
        tool("id", 'case "${1:-}" in -u) echo 1000;; -un|-gn) echo fixture;; *) exit 99;; esac')
        tool("sudo", 'test "$1" = systemctl; exec "$@"')
        tool("sleep", "exit 0")
        tool("systemctl", """
printf '%s\n' "$*" >> "$CALLS"
case "$1:${2:-}" in
  restart:zero-horizon.service)
    if [ "$FIXTURE_CASE" != missing ]; then cp "$STATUS_FIXTURE" "$FIXTURE_RUN/status.json"; fi
    ;;
  show:*)
    if [ "$FIXTURE_CASE" = post-enroll-loss ] && grep -q '^enroll ' "$CALLS"; then echo 4243
    else echo 4242; fi ;;
  is-active:*) test "$FIXTURE_CASE" != inactive ;;
  *) ;;
esac
""")
        # Simulate an enrolled app CLI (including recording the exact passed
        # ensure-enrolled switch), using the fixture's existing build stub.
        with (tools / "rustup").open("a") as f:
            f.write("""
case "$8" in
  */mini-horizon/Cargo.toml)
    cat > "$CARGO_TARGET_DIR/release/mini-horizon-app-install" <<'SCRIPT'
#!/bin/sh
printf 'enroll %s\n' "$*" >> "$CALLS"
test "$2" = --ensure-enrolled && test "$FIXTURE_CASE" != enrollment-denied
SCRIPT
    chmod +x "$CARGO_TARGET_DIR/release/mini-horizon-app-install"
    ;;
esac
""")
        # Hook is confined to this harness, not a production environment
        # variable or bypass in install.sh.
        bash_env = base / "fixture.bash"
        bash_env.write_text("""
function [ {
  if test "$#" = 3 && test "$1" = -S && test "$2" = "$FIXTURE_RUN/mini-horizon.sock"; then
    test "$FIXTURE_CASE" != missing && test "$FIXTURE_CASE" != status-only
  else
    builtin [ "$@"
  fi
}
""")
        status = base / "status-fixture.json"
        env.update(BASH_ENV=str(bash_env), CALLS=str(calls),
                   FIXTURE_RUN=str(run), STATUS_FIXTURE=str(status),
                   ZERO_HORIZON_SYSTEMD_DIR=str(services))
        def invoke(case, requested="host-os", **override):
            calls.write_text("")
            report = dict(requested_mode=requested, mode="host-os",
                          activation_state="host_managed_not_fully_activated",
                          zero_os_detected=False, fully_zero_activated=False,
                          live_zero_os_kernel_qualified=False,
                          socket=str(run / "mini-horizon.sock"), data_dir=str(data),
                          cp167_socket="/run/zero-core/supervisor.sock", pid=4242)
            report.update(override)
            status.write_text(json.dumps(report, indent=2))
            result = subprocess.run(cmd + ["--mode", requested],
                                    env=dict(env, FIXTURE_CASE=case),
                                    capture_output=True, text=True)
            return result, calls.read_text()
        for case, mode, override in (
            ("missing", "host-os", {}),
            ("status-only", "host-os", {}),
            ("wrong-pid", "host-os", {"pid": 4243}),
            ("wrong-path", "host-os", {"socket": "/wrong.sock"}),
            ("wrong-data", "host-os", {"data_dir": "/wrong"}),
            ("inactive", "host-os", {}),
            ("bad-mode", "auto", {"zero_os_detected": True}),
            ("zero-downgrade", "zero-os", {}),
            ("zero-unavailable", "zero-os", {"mode": "none", "activation_state": "failed_closed_zero_os_unavailable"}),
        ):
            with self.subTest(case=case):
                result, log = invoke(case, mode, **override)
                self.assertEqual(result.returncode, 3 if mode == "zero-os" else 1, result.stdout)
                self.assertIn("failed closed" if mode == "zero-os" else "did not become ready", result.stderr)
                self.assertNotIn("Zero Horizon installed.", result.stdout)
                self.assertNotIn("enroll ", log)
                self.assertNotIn("zero-horizon-terminal-v4.service", log)
                self.assertFalse((services / "zero-horizon-terminal-v4.service").exists())
        for case, diagnostic in (("enrollment-denied", "enrollment or identity verification failed"),
                                 ("post-enroll-loss", "lost readiness before Terminal startup")):
            with self.subTest(case=case):
                result, log = invoke(case)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(diagnostic, result.stderr)
                self.assertIn("enroll ", log)
                self.assertNotIn("zero-horizon-terminal-v4.service", log)
                self.assertNotIn("Zero Horizon installed.", result.stdout)
        zero = {"mode": "zero-os", "activation_state": "zero_native_owner_proxy_verified",
                "zero_os_detected": True}
        for mode, override in (("host-os", {}), ("host-os", {}),
                               ("host-os", {"zero_os_detected": True}),
                               ("auto", {}), ("auto", zero), ("zero-os", zero)):
            with self.subTest(ready=mode, status=override):
                result, log = invoke("ready", mode, **override)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Verified enrollment", result.stdout)
                self.assertIn("enroll ", log)
                self.assertIn("--ensure-enrolled", log)
                self.assertIn("restart zero-horizon-terminal-v4.service", log)
                self.assertLess(log.index("enroll "), log.index("restart zero-horizon-terminal-v4.service"))
                self.assertIn("Zero Horizon installed.", result.stdout)


if __name__ == "__main__":
    unittest.main()
