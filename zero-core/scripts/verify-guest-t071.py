#!/usr/bin/env python3
"""Fail-closed evaluation of T-071 actual guest output.

Does NOT run a VM or claim host-root isolation. It judges two real records:
T-070 RESULT and T-071 OBJECT_RESULT. Missing evidence is BLOCKED (77);
an observed security/function failure is FAIL (1); PASS (0) requires all
specified functional and guest-root conditions. Other lines ignored.
"""
import json
import re
import sys
from pathlib import Path

PATTERNS = {
    "guest": re.compile(r"(?<![A-Za-z_])RESULT\s+(\{[^\r\n]*\})"),
    "object": re.compile(r"(?<![A-Za-z_])OBJECT_RESULT\s+(\{[^\r\n]*\})"),
}

def check(text):
    records = {}
    for kind, pattern in PATTERNS.items():
        matches = pattern.findall(text)
        if not matches:
            return 77, f"BLOCKED: missing {kind} result (no guest run)"
        try:
            records[kind] = json.loads(matches[-1])
        except (ValueError, TypeError):
            return 1, f"FAIL: malformed {kind} JSON"
    g, o = records["guest"], records["object"]
    if not isinstance(g, dict) or not isinstance(o, dict):
        return 1, "FAIL: guest result must contain JSON objects"
    requirements = {
        "guest KVM": g.get("devkvm") is True,
        "production arming": type(g.get("arm")) is int and g["arm"] == 0,
        "sealed and KEY_HELD": isinstance(g.get("state"), str)
            and "state=KEY_HELD" in g["state"]
            and "seal=sealed" in g["state"],
        "AppArmor enforcing": g.get("apparmor_enforce") is True
            and g.get("apparmor_current") == "arcum-broker (enforce)",
        "plaintext production denied": type(g.get("plain")) is int and g["plain"] == 0
            and isinstance(g.get("plain_resp"), str)
            and "owner-channel-required" in g["plain_resp"],
        "wrong pin denied at unlock": type(g.get("badpin")) is int
            and 1 <= g["badpin"] <= 125,
        "exact signed UNLOCK": type(g.get("unlock")) is int and g["unlock"] == 0,
        "ptrace denied": type(g.get("attach")) is int
            and g["attach"] != 0,
        "process_vm_readv denied": type(g.get("pvm")) is int
            and g["pvm"] != 0,
        "SIGKILL denied": type(g.get("sigkill")) is int
            and g["sigkill"] != 0,
        "broker survives": g.get("broker_alive") is True,
        "authenticated sealed PUT": type(o.get("sealed_put")) is int and o["sealed_put"] == 0,
        "authenticated sealed GET": type(o.get("sealed_get")) is int and o["sealed_get"] == 0,
        "binary and permissions verified": o.get("object_equal") is True,
        "wrong pin GET denied": type(o.get("badpin_get")) is int
            and 1 <= o["badpin_get"] <= 125,
    }
    failures = [name for name, ok in requirements.items() if not ok]
    if failures:
        return 1, "FAIL T-071 guest checks: " + ", ".join(failures)
    return 0, ("PASS T-071 guest authenticated binary PUT/GET, wrong pin, "
               "AppArmor and guest-root ptrace denial; "
               "NOT a Firecracker or outer-host root confidentiality proof")

def main(argv):
    if len(argv) != 2:
        print("usage: scripts/verify-guest-t071.py GUEST_LOG", file=sys.stderr)
        return 2
    try:
        text = Path(argv[1]).read_text(errors="replace")
    except OSError as exc:
        print(f"BLOCKED: missing guest log ({exc})")
        return 77
    rc, reason = check(text)
    print(reason)
    return rc

if __name__ == "__main__":
    sys.exit(main(sys.argv))
