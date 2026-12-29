#!/usr/bin/env python3
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Seeded historical native backup/restore rehearsal. Only new synthetic private
state and copied exact native binary; never accepts a source state path.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import time

ENGINE_SHA = "a6022f6aa1dec2b64c8fa2ba5ff75d61dceccf89d420fc0408cd5c33aded9ef4"
MARKER = b"zh-historical-restore-fixture-v1\n"


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def private_root(path):
    path = Path(path).resolve(strict=True)
    info = path.stat()
    if (not path.is_dir() or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("owner-private fixture root required")
    return path


def private_binary(path, wanted):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("symlink binary refused")
    info = path.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or not re.fullmatch("[0-9a-f]{64}", wanted)
            or sha(path) != wanted or not os.access(path, os.X_OK)):
        raise ValueError("exact copied private binary required")
    return path.resolve(strict=True)


class Rehearsal:
    def __init__(self, root, engine, probe):
        self.root = root
        self.engine = engine
        self.probe = probe
        self.child = None
        self.life = 0

    def cli(self, *args, accept=True):
        result = subprocess.run([str(self.engine), *args], cwd=self.root,
                                env={}, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=30,
                                check=False)
        if accept and result.returncode != 0:
            raise AssertionError("historical engine refused expected fixture CLI: " + args[0])
        if not accept and result.returncode != 1:
            raise AssertionError("historical engine did not explicitly refuse: " + args[0])
        print("NATIVE_CLI", args[0], "exit=" + str(result.returncode), flush=True)

    def start(self, apps):
        if self.child is not None:
            raise AssertionError("fixture process already running")
        self.life += 1
        log = self.root / ("engine-lifetime-" + str(self.life) + ".log")
        with log.open("xb") as file:
            self.child = subprocess.Popen([str(self.engine), "serve", "db"],
                                          cwd=self.root, env={},
                                          stdout=file, stderr=file)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if self.child.poll() is not None:
                raise AssertionError("fixture native process exited")
            if all((self.root / "db/apps" / name / "nsoe.sock").is_socket()
                   for name in apps):
                # Socket presence is readiness only, never evidence. The
                # next authenticated canary must succeed without retry.
                time.sleep(0.1)
                print("NATIVE_LIFETIME_STARTED", self.life, flush=True)
                return
            time.sleep(0.05)
        raise AssertionError("fixture sockets did not appear")

    def stop(self):
        if self.child is None or self.child.poll() is not None:
            raise AssertionError("fixture native process not running")
        self.cli("stop", "db")
        if self.child.wait(timeout=12) != 0:
            raise AssertionError("native clean stop was not successful")
        self.child = None
        print("NATIVE_CLEAN_STOP", self.life, flush=True)

    def force_stop(self):
        if self.child is None or self.child.poll() is not None:
            raise AssertionError("fixture native process not running")
        # Only our Popen child, never a discovered PID or shared service.
        self.child.kill()
        if self.child.wait(timeout=12) != -9:
            raise AssertionError("native process not killed by SIGKILL")
        self.child = None
        print("NATIVE_SIGKILL_STOP", self.life, flush=True)

    def cleanup_on_failure(self):
        if self.child is not None:
            if self.child.poll() is None:
                self.child.kill()
                self.child.wait(timeout=12)
            self.child = None

    def observe(self, op):
        result = subprocess.run([str(self.probe), op], cwd=self.root, env={},
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=40, check=False)
        if result.returncode != 0:
            # Fixed synthetic canary prints no secrets; stderr is retained
            # privately for diagnosis, not emitted in the evidence transcript.
            (self.root / ("failed-" + op + ".log")).write_bytes(result.stderr)
            raise AssertionError("native authenticated fixture probe failed: " + op)
        output = json.loads(result.stdout)
        print("NATIVE_PROBE", op, json.dumps(output, sort_keys=True), flush=True)
        return output


def same_rows(first, second):
    # Placement and policy epochs may differ across a new authorized route;
    # native authenticated data generation, schema and row versions must not.
    keys = ("table", "generation", "schema_revision", "rows")
    return all(first["observation"][k] == second["observation"][k] for k in keys)


def run(root, engine, probe):
    lab = Rehearsal(root, engine, probe)
    try:
        lab.cli("init", "db")
        lab.cli("enroll", "db", "lab", "private", "records=64", "wake_maximum=256")
        lab.cli("table", "db", "lab", "create", "probe", "!text", "bytes")
        lab.start(["lab"])
        seed = lab.observe("seed")
        assert seed["observation"]["epoch"] == 1
        assert seed["observation"]["records"] == 64
        assert same_rows(seed, lab.observe("source-denials"))
        lab.stop()

        backup = root / "native.backup"
        lab.cli("backup", "db", "lab", str(backup))
        assert 0 < backup.stat().st_size <= 64 * 1024 * 1024
        backup_pin = sha(backup)
        print("NATIVE_BACKUP", "bytes=" + str(backup.stat().st_size),
              "sha256=" + backup_pin, flush=True)

        lab.start(["lab"])
        assert same_rows(seed, lab.observe("source"))
        lab.stop()
        shutil.copyfile(root / "db/apps/lab/connection",
                        root / "source-before-policy.connection")
        lab.cli("policy", "db", "lab", "records=16")
        assert not (root / "db/restores/slot").exists()
        assert not (root / "db/apps/recovered").exists()
        lab.cli("restore", "db", "lab", str(backup), "slot")
        lab.cli("reconnect", "db", "slot", "recovered")
        lab.cli("reconnect", "db", "slot", "recovered", accept=False)

        lab.start(["lab", "recovered"])
        policy = lab.observe("source-policy")
        assert same_rows(seed, policy)
        assert "stale_policy_epoch_refused" in policy["checks"]
        recovered = lab.observe("recovered-denials")
        assert recovered["observation"]["epoch"] == 2
        assert recovered["observation"]["records"] == 16
        assert same_rows(seed, recovered)
        lab.force_stop()

        lab.start(["lab", "recovered"])
        assert same_rows(seed, lab.observe("source"))
        after_kill = lab.observe("recovered-denials")
        assert after_kill["observation"]["epoch"] == 2
        assert after_kill["observation"]["records"] == 16
        assert same_rows(recovered, after_kill)
        advanced = lab.observe("advance-source")
        assert advanced["observation"]["generation"] > seed["observation"]["generation"]
        assert same_rows(recovered, lab.observe("recovered"))
        lab.stop()

        assert not (root / "db/restores/stale").exists()
        lab.cli("restore", "db", "lab", str(backup), "stale", accept=False)
        # A refused restore may create a partial slot; never reconnect it.
        print("STALE_BACKUP_REFUSED", "partial_slot=" + str(
            (root / "db/restores/stale").exists()).lower(), flush=True)
        assert sha(backup) == backup_pin
        print("HISTORICAL_SEEDED_SYNTHETIC_RESTORE_PASS",
              "native_lifetimes=" + str(lab.life),
              "live_candidate_qualified=false", flush=True)
    finally:
        lab.cleanup_on_failure()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-root", required=True)
    parser.add_argument("--probe", required=True)
    parser.add_argument("--probe-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    base = private_root(args.fixture_root)
    engine = private_binary(base / "ssdb", ENGINE_SHA)
    probe = private_binary(Path(args.probe), args.probe_sha256)
    if not probe.is_relative_to(base):
        raise ValueError("probe must be own private build artifact")
    exercise = base / "exercise"
    exercise.mkdir(mode=0o700, exist_ok=False)
    (exercise / "fixture-marker").write_bytes(MARKER)
    run(exercise, engine, probe)


if __name__ == "__main__":
    main()

