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
    "preseal_signal_errno", "sealed_signal_errno", "pinned_signal_errno",
    "post_unpin_signal_errno",
    "kill_link_id", "pinned_kill_link_lookup_errno",
    "post_unpin_kill_link_lookup_errno",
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
    if record["kill_link_id"] <= 0 or record["kill_link_id"] == record["link_id"]:
        return 1, "FAIL T-099: separate kill-hook link identity not established"
    if record["preseal_signal_errno"] != 0:
        return 1, "FAIL T-099: signal positive control not permitted before sealing"
    if verdict == "EXPOSED_SEALED_PTRACE_ALLOWED":
        if record["sealed_ptrace_errno"] != 0:
            return 1, "FAIL T-099: inconsistent sealed-state exposure"
        return 1, "EXPOSED T-099: ptrace permitted before owner link closure"
    if record["sealed_ptrace_errno"] not in (1, 13):
        return 1, "FAIL T-099: sealed baseline not an EPERM/EACCES denial"
    if verdict == "EXPOSED_SEALED_SIGNAL_ALLOWED":
        if record["sealed_signal_errno"] != 0:
            return 1, "FAIL T-099: inconsistent sealed signal exposure"
        return 1, "EXPOSED T-099: Arcum sealed ptrace but did not block SIGUSR1"
    if record["sealed_signal_errno"] not in (1, 13):
        return 1, "FAIL T-099: sealed SIGUSR1 denial not established"
    if record["pin_errno"] != 0 or record["owner_close_errno"] != 0:
        return 1, "FAIL T-099: missing successful pin/owner close baseline"
    if verdict == "EXPOSED_PIN_NOT_RETAINED":
        if record["pinned_ptrace_errno"] != 0:
            return 1, "FAIL T-099: inconsistent pinned-state ptrace exposure"
        return 1, "EXPOSED T-099: ptrace permitted despite pinned LSM links"
    if record["pinned_ptrace_errno"] not in (1, 13):
        return 1, "FAIL T-099: pinned-state ptrace denial not established"
    if verdict == "EXPOSED_PIN_SIGNAL_NOT_RETAINED":
        if record["pinned_signal_errno"] != 0:
            return 1, "FAIL T-099: inconsistent pinned-state signal bypass"
        return 1, "EXPOSED T-099: pinned kill-hook link lost signal protection after owner FD close"
    if record["pinned_signal_errno"] not in (1, 13):
        return 1, "FAIL T-099: pinned SIGUSR1 denial not established"
    if verdict == "EXPOSED_PIN_KILL_LINK_MISSING_OTHER_POLICY":
        if record["pinned_kill_link_lookup_errno"] != 2:
            return 1, "FAIL T-099: inconsistent loss of pinned kill-hook BPF link"
        return 1, "EXPOSED T-099: kill-hook link missing after pin and FD close despite other signal barrier"
    if verdict == "EXPOSED_PIN_LINK_MISSING_OTHER_POLICY":
        if record["pinned_link_lookup_errno"] != 2:
            return 1, "FAIL T-099: inconsistent missing pinned link evidence"
        return 1, "EXPOSED T-099: pinned link ID vanished although another policy denies ptrace"
    if record["pinned_link_lookup_errno"] != 0 or record["pinned_kill_link_lookup_errno"] != 0:
        return 1, "FAIL T-099: BOTH BPF links must survive pinning and owner FD closure"
    if verdict == "EXPOSED_ROOT_UNPINNED_LINKS":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] != 0):
            return 1, "FAIL T-099: inconsistent root unpin exposure"
        return 1, "EXPOSED T-099: separate guest-root process unpinned LSM links and restored ptrace"
    if verdict == "EXPOSED_SIGNAL_AFTER_GUEST_ROOT_UNPIN":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] not in (1, 13) or
                record["post_unpin_signal_errno"] != 0):
            return 1, "FAIL T-099: inconsistent signal bypass after guest-root unpin"
        return 1, "EXPOSED T-099: guest-root unpin restored SIGUSR1 despite remaining ptrace denial"
    if record["post_unpin_signal_errno"] not in (1, 13):
        return 1, "FAIL T-099: missing post-unpin signal denial in claimed non-signal-exposure verdict"
    if verdict == "EXPOSED_KILL_LINK_REMOVED_OTHER_SIGNAL_BARRIER":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] not in (1, 13) or
                record["post_unpin_signal_errno"] not in (1, 13) or
                record["post_unpin_kill_link_lookup_errno"] != 2):
            return 1, "FAIL T-099: inconsistent loss of kill-hook after guest-root unpin"
        return 1, "EXPOSED T-099: guest-root unpin removed Arcum signal hook despite another policy denying signals"
    if verdict == "EXPOSED_LINK_REMOVED_OTHER_PTRACE_BARRIER":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] not in (1, 13) or
                record["post_unpin_link_lookup_errno"] != 2):
            return 1, "FAIL T-099: inconsistent link loss despite other ptrace barrier"
        return 1, "EXPOSED T-099: guest root unpinned and Arcum BPF link disappeared; other ptrace barrier remains"
    if verdict == "INCONCLUSIVE_LINK_REMAINS_ATTACHED":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] not in (1, 13) or
                record["post_unpin_link_lookup_errno"] != 0 or
                record["post_unpin_kill_link_lookup_errno"] != 0):
            return 1, "FAIL T-099: inconsistent attached-link verdict"
        return 77, "INCONCLUSIVE T-099: BPF link remains despite guest-root unpin; more references may exist"
    if verdict == "INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE":
        lookups = (record["post_unpin_link_lookup_errno"],
                   record["post_unpin_kill_link_lookup_errno"])
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] not in (1, 13) or
                2 in lookups or all(code == 0 for code in lookups)):
            return 1, "FAIL T-099: inconsistent unavailable link lookup verdict"
        return 77, "INCONCLUSIVE T-099: privileged link lookup failed; cannot infer removal"
    if verdict == "INCONCLUSIVE_AFTER_GUEST_ROOT_UNPIN":
        if (record["attacker_unpin_errno"] != 0 or
                record["post_unpin_ptrace_errno"] not in (1, 13) or
                2 in (record["post_unpin_link_lookup_errno"],
                      record["post_unpin_kill_link_lookup_errno"])):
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
