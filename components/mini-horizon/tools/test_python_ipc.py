#!/usr/bin/env python3
"""Live Unix-domain IPC tests for the Mini Horizon Python SDK."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "sdk" / "python"
sys.path.insert(0, str(SDK))

from mini_horizon_sdk import MiniHorizonClient  # noqa: E402


def worker_bin() -> Path:
    debug = ROOT / "target" / "debug" / "zh-module-worker"
    if debug.is_file():
        return debug
    raise unittest.SkipTest("zh-module-worker is not built")


def runtime_bin() -> Path:
    debug = ROOT / "target" / "debug" / "mini-horizon-runtime"
    if debug.is_file():
        return debug
    raise unittest.SkipTest("mini-horizon-runtime is not built")


class PythonIpcTests(unittest.TestCase):
    def test_python_sdk_handshake_register_invoke_and_cross_app_denial(self) -> None:
        with tempfile.TemporaryDirectory(prefix="zh-py-ipc-") as temp:
            data = Path(temp) / "data"
            sock = Path(temp) / "runtime.sock"
            proc = subprocess.Popen(
                [
                    str(runtime_bin()),
                    "--data-dir", str(data),
                    "--socket", str(sock),
                    "--worker", str(worker_bin()),
                    "--seed-byte", "9",
                    "--fixture-setup",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=os.environ.copy(),
            )
            try:
                deadline = time.time() + 8
                while time.time() < deadline and not sock.exists():
                    if proc.poll() is not None:
                        err = proc.stderr.read().decode() if proc.stderr else ""
                        self.fail(f"runtime exited early: {err}")
                    time.sleep(0.05)
                self.assertTrue(sock.exists(), "runtime socket missing")
                terminal = MiniHorizonClient(
                    sock, bytes([1] * 32), "fixture.tenant", "app.terminal", "fixture.publisher"
                )
                sellxbuy = MiniHorizonClient(
                    sock, bytes([2] * 32), "fixture.tenant", "app.sellxbuy", "fixture.publisher"
                )
                lookup = terminal.lookup_action("sales.lead.qualify")
                self.assertTrue(lookup.get("ok"), lookup)
                grant = terminal.issue_grant(
                    "sales.lead.qualify", "arcum.host.arithmetic", "checked-add", "module.lead.enrich"
                )
                self.assertTrue(grant.get("ok"), grant)
                invoked = terminal.invoke(
                    "sales.lead.qualify",
                    "arcum.host.arithmetic",
                    "checked-add",
                    41,
                    "module.lead.enrich",
                )
                self.assertTrue(invoked.get("ok"), invoked)
                denied = sellxbuy.observe(int(invoked["task_id"]))
                self.assertFalse(denied.get("ok"), denied)
                terminal.close()
                sellxbuy.close()
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_unenrolled_python_client_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="zh-py-deny-") as temp:
            data = Path(temp) / "data"
            sock = Path(temp) / "runtime.sock"
            proc = subprocess.Popen(
                [
                    str(runtime_bin()),
                    "--data-dir", str(data),
                    "--socket", str(sock),
                    "--worker", str(worker_bin()),
                    "--seed-byte", "9",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.time() + 5
                while time.time() < deadline and not sock.exists():
                    time.sleep(0.05)
                self.assertTrue(sock.exists())
                with self.assertRaises(Exception):
                    MiniHorizonClient(
                        sock, bytes([1] * 32), "fixture.tenant", "app.terminal", "fixture.publisher"
                    )
            finally:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
