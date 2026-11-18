#!/usr/bin/env python3
"""T-099 disposable-guest BPF link pin/unpin evidence evaluator.

EXPOSED is test failure (1); blocked and inconclusive are 77.
Never returns a security PASS.
"""
import json
import re
import sys
from pathlib import Path

PATTERN = re.compile(r"(?<![A-Za-z_])LINK_PIN_RESULT\s+(\{[^\r\n]*\})")
FIELDS = (
    "preseal_ptrace_errno", "sealed_ptrace_errno", "pin_errno",
    "owner_close_errno", "pinned_ptrace_errno", "pinned_link_lookup_errno",
    "attacker_unpin_errno", "post_unpin_ptrace_errno",
    "post_unpin_link_lookup_errno", "link_id",
)


def classify(output):
    matches = PATTERN.findall(output)
    if not matches:
        return 77, "BLOCKED T-099: no actual LINK_PIN_RESULT"
    if len(matches) != 1:
        return 1, "FAIL T-099: multiple/ambiguous LINK_PIN_RESULT records"
    try:
        record = json.loads(matches[0])
    except (ValueError, TypeError):
        return 1, "FAIL T-099: malformed LINK_PIN_RESULT JSON"
    if not isinstance(record, dict) or type(record.get("verdict")) is not str:
        return 1, "FAIL T-099: missing verdict"
    if any(type(record.get(f)) is not int for f in FIELDS):
        return 1, "FAIL T-099: missing or mistyped numeric evidence"
    verdict = record["verdict"]
    if verdict.startswith("BLOCKED_"):
        return 77, f"BLOCKED T-099: {verdict}; not a security PASS"
    if verdict.startswith("ERROR_"):
        return 1, f"FAIL T-099: experiment malfunction {verdict}"
    if record["preseal_ptrace_errno"] != 0:
        return 1, "FAIL T-099: inconsistent preseal ptrace baseline"
    if record["link_id"] <= 0:
        return 1, "FAIL T-099: link ID not established"
    if verdict == "EXPOSED_SEALED_PTRACE_ALLOWED":
        if record["sealed_ptrace_errno"] != 0:
            return 1, "FAIL T-099: inconsistent sealed-state exposure"
        return 1, "EXPOSED T-099: ptrace permitted before owner link closure"
    if record["sealed_ptrace_errno"] not in (1, 13):
        return 1, "FAIL T-099: sealed baseline not an EPERM/EACCES denial"
    if record["pin_errno"] != 0 or record["owner_close_errno"] != 0:
        return 1, "FAIL T-099: missing successful pin/owner close baseline"
    if verdict == "EXPOSED_PIN_NOT_RETAINED":
        if record["pinned_ptrace_errno"] != 0:
            return 1, "FAIL T-099: inconsistent pinned-state ptrace exposure"
        return 1, "EXPOSED T-099: ptrace permitted despite pinned LSM links"
    if record["pinned_ptrace_errno"] not in (1, 13):
        return 1, "FAIL T-099: pinned-state ptrace denial not established"
    if verdict == "EXPOSED_PIN_LINK_MISSING_OTHER_POLICY":
        if record["pinned_link_lookup_errno"] != 2:
            return 1, "FAIL T-099: inconsistent missing pinned link evidence"
        return 1, "EXPOSED T-099: pinned link ID vanished although another policy denies ptrace"
    if record["pinned_link_lookup_errno"] != 0:
        return 1, "FAIL T-099: link lookup not established; cannot claim pin retained"
    if verdict == "EXPOSED_ROOT_UNPINNED_LINKS":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] != 0):
            return 1, "FAIL T-099: inconsistent root unpin exposure"
        return 1, "EXPOSED T-099: separate guest-root process unpinned LSM links and restored ptrace"
    if verdict == "EXPOSED_LINK_REMOVED_OTHER_PTRACE_BARRIER":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] not in (1, 13) or
                record["post_unpin_link_lookup_errno"] != 2):
            return 1, "FAIL T-099: inconsistent link loss despite other ptrace barrier"
        return 1, "EXPOSED T-099: guest root unpinned and Arcum BPF link disappeared; other ptrace barrier remains"
    if verdict == "INCONCLUSIVE_LINK_REMAINS_ATTACHED":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] not in (1, 13) or
                record["post_unpin_link_lookup_errno"] != 0):
            return 1, "FAIL T-099: inconsistent attached-link verdict"
        return 77, "INCONCLUSIVE T-099: BPF link remains despite guest-root unpin; more references may exist"
    if verdict == "INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] not in (1, 13) or
                record["post_unpin_link_lookup_errno"] in (0, 2)):
            return 1, "FAIL T-099: inconsistent unavailable link lookup verdict"
        return 77, "INCONCLUSIVE T-099: privileged link lookup failed; cannot infer removal"
    if verdict == "INCONCLUSIVE_AFTER_GUEST_ROOT_UNPIN":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] not in (1, 13) or
                record["post_unpin_link_lookup_errno"] == 2):
            return 1, "FAIL T-099: legacy inconclusive verdict masks lost link or bad ptrace denial"
        return 77, "INCONCLUSIVE T-099: legacy result; link lifetime not established"
    return 1, f"FAIL T-099: unknown verdict {verdict!r}"


def main(argv):
    if len(argv) != 2:
        print("usage: scripts/verify-link-pin-t099.py DISPOSABLE_GUEST_CONSOLE", file=sys.stderr)
        return 2
    try:
        output = Path(argv[1]).read_text(errors="replace")
    except OSError:
        print("BLOCKED T-099: guest serial evidence unavailable")
        return 77
    code, message = classify(output)
    print(message)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
