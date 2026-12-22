#!/usr/bin/env python3
"""Run the generated Python client against the checked-in Rust V2 pilot peer."""

from __future__ import annotations

import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "tools" / "create_client_app.py"
EXAMPLE = "checked_add_python_peer"


def run() -> None:
    subprocess.run(
        ["cargo", "build", "--locked", "--offline", "--example", EXAMPLE],
        cwd=ROOT,
        check=True,
    )
    metadata = subprocess.run(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    target_directory = Path(json.loads(metadata.stdout)["target_directory"])
    peer_binary = target_directory / "debug" / "examples" / EXAMPLE
    if not peer_binary.is_file():
        raise RuntimeError("Cargo did not produce the Rust checked-add peer fixture")

    with tempfile.TemporaryDirectory(prefix="mh-python-rust-interop-") as tmp:
        root = Path(tmp)
        app = root / "generated-app"
        subprocess.run(
            [
                sys.executable,
                str(GENERATOR),
                "--name",
                "Rust Python Interop Fixture",
                "--slug",
                "rust-python-interop",
                "--publisher",
                "test.interop",
                "--runtime",
                "python",
                "--output",
                str(app),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        sys.path.insert(0, str(app / "src"))
        try:
            from rust_python_interop.client import (  # type: ignore[import-not-found]
                ExpectedPeer,
                call_checked_add,
            )
        except ImportError as error:
            raise RuntimeError("generated Python client module was not importable") from error

        socket_path = root / "host.sock"
        server = subprocess.Popen(
            [
                str(peer_binary),
                str(socket_path),
                str(os.getpid()),
                str(os.getuid()),
                str(os.getgid()),
            ],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**os.environ, "RUST_BACKTRACE": "0"},
        )
        try:
            assert server.stdout is not None
            ready, _, _ = select.select([server.stdout], [], [], 5.0)
            if not ready:
                server.kill()
                server.wait(timeout=2.0)
                stderr = server.stderr.read() if server.stderr else ""
                raise RuntimeError(f"Rust peer did not become ready: {stderr}")
            if server.stdout.readline().strip() != "READY":
                stderr = server.stderr.read() if server.stderr else ""
                raise RuntimeError(f"Rust peer failed startup: {stderr}")

            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.connect(str(socket_path))
            expected_server = ExpectedPeer(
                pid=server.pid,
                uid=os.getuid(),
                gid=os.getgid(),
            )
            result = call_checked_add(
                client,
                expected_server,
                request_id=0x0102030405060708,
                left=6,
                right=40,
                deadline=time.monotonic() + 3.0,
            )
            if result.request_id != 0x0102030405060708 or result.value != 46:
                raise RuntimeError(f"unexpected Python/Rust result: {result!r}")
            status = server.wait(timeout=5.0)
            stderr = server.stderr.read() if server.stderr else ""
            if status != 0:
                raise RuntimeError(f"Rust peer exited {status}: {stderr}")
            print(
                "PASS generated Python app connected to Rust Mini Horizon V2 peer; "
                "SO_PEERCRED, exact request decode, correlated reply and EOF verified"
            )
        finally:
            if server.poll() is None:
                server.kill()
                server.wait(timeout=2.0)
            if server.stdout:
                server.stdout.close()
            if server.stderr:
                server.stderr.close()


if __name__ == "__main__":
    run()
