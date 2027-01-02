#!/usr/bin/env python3
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Start an isolated laboratory recorder, Vault broker and native Gateway.
One JSON line on stdin: {"recorder": {...}, "broker": {...}}.
The launcher never creates approvals or credentials.
"""
import argparse, json, os, select, signal, stat, subprocess, sys
from pathlib import Path

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--broker", required=True)
    p.add_argument("--gateway", required=True)
    p.add_argument("--config", required=True)
    a = p.parse_args()
    for v in (a.broker, a.gateway, a.config):
        path = Path(v)
        if not path.is_absolute():
            raise SystemExit("absolute paths required")
        actual = path.resolve()
        for live in ("/var/lib/zero-horizon", "/var/lib/zero-ssdb"):
            if path.is_relative_to(live) or actual.is_relative_to(live):
                raise SystemExit("live data cannot be used by the laboratory launcher")
    st = os.lstat(a.config)
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_uid != os.geteuid():
        raise SystemExit("Gateway configuration must be a private file")
    with open(a.config) as f:
        gateway = json.load(f)
    line = sys.stdin.buffer.readline(2 * 1024 * 1024)
    try:
        startup = json.loads(line)
    except ValueError:
        raise SystemExit("invalid startup input")
    if set(startup) != {"recorder", "broker"}:
        raise SystemExit("startup input requires recorder and broker")
    broker, recorder = startup["broker"], startup["recorder"]
    if broker.get("laboratory") is not True or recorder.get("laboratory") is not True:
        raise SystemExit("laboratory startup only")
    if gateway.get("lab_vault_broker_socket") != broker.get("socket"):
        raise SystemExit("Gateway and broker sockets differ")
    if broker.get("recorder_socket") != recorder.get("socket"):
        raise SystemExit("broker and recorder sockets differ")

    children = []
    stopping = False
    def stop(_sig=None, _frame=None):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def start(mode, config):
        proc = subprocess.Popen(
            [a.broker, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            env={}, cwd="/", bufsize=0,
        )
        children.append(proc)
        data = bytearray(json.dumps(config, separators=(",", ":")).encode() + b"\n")
        try:
            proc.stdin.write(data)
        finally:
            data[:] = b"\0" * len(data)
        ready, _, _ = select.select([proc.stdout], [], [], 10)
        if not ready or proc.stdout.readline() != b"ready\n":
            raise RuntimeError(f"{mode} did not become ready")
        return proc

    rc = 1
    try:
        r = start("recorder", recorder)
        b = start("broker", broker)
        env = {"PATH": "/usr/bin:/bin", "ARCUM_NATIVE_BRIDGE_CONFIG": a.config}
        g = subprocess.Popen([a.gateway], env=env, stdin=subprocess.DEVNULL)
        children.append(g)
        while not stopping:
            if any(c.poll() is not None for c in (r, b, g)):
                rc = g.poll() if g.poll() not in (None, 0) else 1
                break
            select.select([], [], [], 0.2)
        if stopping:
            rc = 0
    except (OSError, RuntimeError) as e:
        print(f"laboratory startup failed: {e}", file=sys.stderr)
    finally:
        for c in reversed(children):
            if c.poll() is None:
                if c.stdin is not None and not c.stdin.closed:
                    c.stdin.close()
                else:
                    c.terminate()
            try:
                c.wait(timeout=3)
            except subprocess.TimeoutExpired:
                c.kill()
                c.wait()
    return rc

if __name__ == "__main__":
    sys.exit(main())
