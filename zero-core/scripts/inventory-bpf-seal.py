#!/usr/bin/env python3
"""Arcum Zero: read-only inspection of the seal's pinned BPF objects.

This tool deliberately does not detach, unpin or update any BPF object.
It reports exposure and distinguishes inaccessible objects from absent objects.
"""
import argparse
import json
import os
import platform
import stat
import time

OBJECTS = ("sealed", "pids")
def inspect(path):
    try:
        info = os.lstat(path)
    except OSError as exc:
        return {"status": "unavailable", "errno": exc.errno}
    return {
        "status": "present",
        "mode": oct(stat.S_IMODE(info.st_mode)),
        "uid": info.st_uid, "gid": info.st_gid,
        "is_symlink": stat.S_ISLNK(info.st_mode),
    }

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bpffs", default="/sys/fs/bpf")
    p.add_argument("--output", help="new evidence file; never overwritten")
    args = p.parse_args()
    root = os.path.realpath(args.bpffs)
    base = os.path.join(root, "arcum")
    results = {name: inspect(os.path.join(base, name)) for name in OBJECTS}
    report = {
        "schema": "arcum-bpf-pin-inventory-v1",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "kernel": platform.release(),
        "uid": os.geteuid(),
        "bpffs": root,
        "mountinfo": "not inspected",
        "objects": results,
        "verdict": "INVENTORY_ONLY",
        "limitations": [
            "Pin presence does not prove a BPF link is attached.",
            "File mode does not prevent a sufficiently privileged root from using bpf(2).",
            "This does not attempt map update, unpin, detach, or bpffs replacement.",
            "A BPF map may remain live after a pin is removed if other references exist."
        ]
    }
    rendered = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.output:
        with open(args.output, "x", encoding="utf-8") as f:
            f.write(rendered)
    else:
        print(rendered, end="")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
