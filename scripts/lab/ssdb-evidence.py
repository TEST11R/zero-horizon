#!/usr/bin/python3 -I
"""ERA SSDB offline evidence check. No live snapshot located or recovery authorized.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys

ENGINE = "a6022f6aa1dec2b64c8fa2ba5ff75d61dceccf89d420fc0408cd5c33aded9ef4"
MAX_NATIVE = 64 * 1024 * 1024  # Lab intake bound only, not a native format limit.


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def directory():
    st = os.stat(".")
    require(st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0, "private directory required")


def read(name, bound):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
                and st.st_nlink == 1 and st.st_mode & 0o077 == 0
                and 0 < st.st_size <= bound, "unsafe input")
        data = f.read(bound + 1)
        require(len(data) == st.st_size, "input changed")
        return data


def check(pin, origin, app, generation, epoch):
    directory()
    require(re.fullmatch("[0-9a-f]{64}", pin) and re.fullmatch("[0-9a-f]{64}", origin)
            and re.fullmatch("[a-z]{1,24}", app), "missing independent authority")
    require(0 < generation < 2**64 and 0 < epoch < 2**64, "invalid witness")
    raw = read("provenance.json", 4096)
    require(sha(raw) == pin, "untrusted evidence")
    engine = read("ssdb", MAX_NATIVE)
    require(sha(engine) == ENGINE, "wrong engine")
    backup = read("native.backup", MAX_NATIVE)
    expected = {
        "format": "ssdb-native-backup-v1", "engine_sha256": ENGINE,
        "origin_sha256": origin, "application": app, "generation": generation,
        "source_epoch": epoch, "backup_sha256": sha(backup), "size": len(backup),
    }
    # Canonical equality rejects duplicate keys, boolean/integer confusion,
    # extension fields, wrong app, stale generation and mismatched contents.
    require(raw == json.dumps(expected, sort_keys=True, separators=(",", ":")).encode(),
            "backup or provenance mismatch")
    # A digest cannot prove native readability. Never pass the path on to
    # a mutating operation or infer record contents from opaque bytes.
    return len(backup)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence-sha256", required=True)
    p.add_argument("--origin-sha256", required=True)
    p.add_argument("--application", required=True)
    p.add_argument("--generation", type=int, required=True)
    p.add_argument("--source-epoch", type=int, required=True)
    a = p.parse_args()
    try:
        size = check(a.evidence_sha256, a.origin_sha256, a.application, a.generation, a.source_epoch)
    except (OSError, ValueError, OverflowError):
        sys.exit("REFUSED: missing, unsafe, untrusted or stale SSDB evidence")
    print(f"Evidence matched ({size} bytes). Native restart and records unverified.")
    sys.exit("BLOCKED: live native snapshot not located. No recovery or activation authorized.")


if __name__ == "__main__":
    main()
