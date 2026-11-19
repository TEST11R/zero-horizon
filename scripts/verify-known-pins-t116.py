#!/usr/bin/env python3
"""T-116: test the *known-pinned-BPF-object access* property.

Reassess real T-115 Debian PID1 serial already in main. Returning VISIBLE/1
means only that guest root could BPF_OBJ_GET the Arcum LSM link(s) after seal.
It does NOT prove /proc process enumeration, plaintext access, key theft,
arbitrary link enumeration, or malicious outer-hypervisor visibility.

No result is a confidentiality PASS: missing/ambiguous evidence -> 77/1.
"""
import json
import re
import sys
from pathlib import Path

INV = re.compile(r"^LINK_INVENTORY_RESULT\s+(\{[^\r\n]*\})\s*$", re.M)
RET = re.compile(r"^LINK_RETAIN_RESULT\s+(\{[^\r\n]*\})\s*$", re.M)
PINS = ("ptrace-link", "kill-link", "deny-unlink", "deny-rmdir",
        "deny-rename", "deny-mount", "deny-umount", "deny-bpf")


def classify(log):
    inventories, returns = INV.findall(log), RET.findall(log)
    if len(inventories) != 1 or len(returns) != 1:
        if len(inventories) > 1 or len(returns) > 1:
            return 1, "FAIL T-116: duplicated or ambiguous guest evidence"
        return 77, "BLOCKED T-116: no matching full T-115 disposable-guest record"
    try:
        inv, attack = json.loads(inventories[0]), json.loads(returns[0])
    except (ValueError, TypeError):
        return 1, "FAIL T-116: malformed guest JSON"
    if not isinstance(inv, dict) or not isinstance(attack, dict):
        return 1, "FAIL T-116: expected JSON objects"
    for k in ("before_checked", "after_checked"):
        if type(inv.get(k)) is not bool:
            return 1, f"FAIL T-116: invalid inventory flag {k}"
    for k in ("before_ids", "after_ids", "before_errno", "after_errno",
              "before_program_ids", "after_program_ids", "after_id_lookup_errno"):
        a = inv.get(k)
        if not isinstance(a, list) or len(a) != 8 or any(type(v) is not int for v in a):
            return 1, f"FAIL T-116: {k} not eight typed integers"
    for k in ("preseal_ptrace_errno", "sealed_ptrace_errno", "owner_close_errno",
              "post_ptrace_errno", "link_id", "kill_link_id"):
        if type(attack.get(k)) is not int:
            return 1, f"FAIL T-116: invalid attack field {k}"
    if type(attack.get("verdict")) is not str:
        return 1, "FAIL T-116: missing attack verdict"

    if (not inv["before_checked"] or not inv["after_checked"] or
            attack["preseal_ptrace_errno"] != 0 or
            attack["sealed_ptrace_errno"] not in (1, 13) or
            attack["owner_close_errno"] != 0 or
            attack["post_ptrace_errno"] not in (1, 13)):
        return 77, "BLOCKED T-116: no complete sealed and still-denied guest baseline"
    before = inv["before_ids"]
    if (len(set(before)) != 8 or any(v <= 0 for v in before) or
            any(v <= 0 for v in inv["before_program_ids"]) or
            any(x != 0 for x in inv["before_errno"]) or
            attack["link_id"] != before[0] or
            attack["kill_link_id"] != before[1]):
        return 1, "FAIL T-116: contradictory Arcum eight-link identity baseline"

    # Opens by an exact, already-known pinned pathname. Does NOT prove
    # whether the names are discoverable by readdir or hidden from /proc.
    visible = [PINS[i] for i in range(8) if inv["after_errno"][i] == 0
               and inv["after_ids"][i] > 0
               and inv["after_program_ids"][i] > 0]
    if visible:
        return 1, ("VISIBLE T-116: guest root successfully opened " +
                   f"{len(visible)}/8 known Arcum bpffs LSM link pins after seal: " +
                   ", ".join(visible) +
                   "; link retention is not pinned-object confidentiality")
    return 77, ("INCONCLUSIVE T-116: no confirmed postseal pinned-link access; "
                "does not prove process/BPF invisibility or host confidentiality")


def main(argv):
    if len(argv) != 2:
        print("usage: verify-known-pins-t116.py T115_GUEST_SERIAL", file=sys.stderr)
        return 2
    try:
        log = Path(argv[1]).read_text(errors="replace")
    except OSError:
        print("BLOCKED T-116: missing real guest serial")
        return 77
    rc, msg = classify(log)
    print(msg)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
