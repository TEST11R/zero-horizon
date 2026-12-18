#!/usr/bin/env python3
"""T-098: classify an actual disposable-guest BPF owner-link lifetime experiment.

No output here is a security PASS. An observed bypass is a FAIL/EXPOSURE (1);
blocked and still-denied observations are INCONCLUSIVE (77).
"""
import json
import re
import sys
from pathlib import Path

PATTERN = re.compile(r"(?<![A-Za-z_])LINK_LIFETIME_RESULT\s+(\{[^\r\n]*\})")
REQUIRED = (
    "preseal_ptrace_errno", "sealed_ptrace_errno",
    "owner_close_errno", "post_close_ptrace_errno",
    "preseal_signal_errno", "sealed_signal_errno", "post_close_signal_errno",
    "pre_close_link_lookup_errno", "link_lookup_errno", "link_id",
    "kill_link_id", "pre_close_kill_link_lookup_errno",
    "post_close_kill_link_lookup_errno",
)


def classify(log):
    matches = PATTERN.findall(log)
    if not matches:
        return 77, "BLOCKED T-098: no actual LINK_LIFETIME_RESULT"
    if len(matches) != 1:
        return 1, "FAIL T-098: duplicate/ambiguous experiment results"
    try:
        entry = json.loads(matches[0])
    except (ValueError, TypeError):
        return 1, "FAIL T-098: malformed experiment JSON"
    if not isinstance(entry, dict) or type(entry.get("verdict")) is not str:
        return 1, "FAIL T-098: missing typed verdict"
    if any(type(entry.get(field)) is not int for field in REQUIRED):
        return 1, "FAIL T-098: missing/mistyped numeric evidence"
    verdict = entry["verdict"]
    if verdict.startswith("BLOCKED_"):
        return 77, f"BLOCKED T-098: {verdict}; not a security PASS"
    if verdict.startswith("ERROR_"):
        return 1, f"FAIL T-098: test malfunction {verdict}"
    if entry["preseal_ptrace_errno"] != 0:
        return 1, "FAIL T-098: inconsistent preseal ptrace control"
    if entry["link_id"] <= 0:
        return 1, "FAIL T-098: missing LSM link id"
    if entry["preseal_signal_errno"] != 0:
        return 1, "FAIL T-098: signal positive control was not permitted before sealing"
    if verdict == "EXPOSED_SEALED_PTRACE_ALLOWED":
        if entry["sealed_ptrace_errno"] != 0:
            return 1, "FAIL T-098: inconsistent claimed sealed ptrace exposure"
        return 1, "EXPOSED T-098: ptrace already allowed while claimed sealed"
    if entry["sealed_ptrace_errno"] not in (1, 13):
        return 1, "FAIL T-098: sealed baseline not EPERM/EACCES (possibly missing target)"
    if verdict == "EXPOSED_SEALED_SIGNAL_ALLOWED":
        if entry["sealed_signal_errno"] != 0:
            return 1, "FAIL T-098: inconsistent sealed signal exposure"
        return 1, "EXPOSED T-098: Arcum sealed ptrace but did not block SIGUSR1"
    if entry["sealed_signal_errno"] not in (1, 13):
        return 1, "FAIL T-098: sealed signal denial not proven"
    if (entry["kill_link_id"] <= 0 or
            entry["kill_link_id"] == entry["link_id"]):
        return 1, "FAIL T-098: separate kill-hook link identity not established"
    if (entry["pre_close_link_lookup_errno"] != 0 or
            entry["pre_close_kill_link_lookup_errno"] != 0):
        return 1, "FAIL T-098: BOTH BPF links must be independently openable before holder FD closure"
    if verdict == "EXPOSED_OWNER_LINK_FDS_CLOSED":
        if entry["owner_close_errno"] != 0 or entry["post_close_ptrace_errno"] != 0:
            return 1, "FAIL T-098: inconsistent reported link-loss exposure"
        return 1, "EXPOSED T-098: closing only the owner-held BPF link fds restored root ptrace"
    if verdict == "EXPOSED_SIGNAL_AFTER_OWNER_LINK_LOSS":
        if (entry["owner_close_errno"] != 0 or
                entry["post_close_ptrace_errno"] not in (1, 13) or
                entry["post_close_signal_errno"] != 0):
            return 1, "FAIL T-098: inconsistent post-closure signal bypass"
        return 1, "EXPOSED T-098: SIGUSR1 permitted after closing Arcum kill-hook link"
    if entry["post_close_signal_errno"] not in (1, 13):
        return 1, "FAIL T-098: missing post-close signal denial in claimed non-signal-exposure verdict"
    if verdict == "EXPOSED_KILL_LINK_GONE_OTHER_SIGNAL_BARRIER":
        if (entry["owner_close_errno"] != 0 or
                entry["post_close_kill_link_lookup_errno"] != 2 or
                entry["post_close_ptrace_errno"] not in (1, 13) or
                entry["post_close_signal_errno"] not in (1, 13)):
            return 1, "FAIL T-098: inconsistent missing kill-hook link evidence"
        return 1, "EXPOSED T-098: Arcum kill-hook BPF link vanished despite continued signal denial"
    if verdict == "EXPOSED_LINK_GONE_OTHER_PTRACE_BARRIER":
        if (entry["owner_close_errno"] != 0 or
                entry["link_lookup_errno"] != 2 or
                entry["post_close_ptrace_errno"] not in (1, 13)):
            return 1, "FAIL T-098: inconsistent evidence of link loss under other ptrace denial"
        return 1, "EXPOSED T-098: Arcum BPF link ID vanished despite other ptrace denial"
    if verdict == "INCONCLUSIVE_LINK_STILL_REFERENCED":
        if (entry["owner_close_errno"] != 0 or
                entry["link_lookup_errno"] != 0 or
                entry["post_close_kill_link_lookup_errno"] != 0 or
                entry["post_close_ptrace_errno"] not in (1, 13)):
            return 1, "FAIL T-098: inconsistent still-referenced link verdict"
        return 77, "INCONCLUSIVE T-098: BPF link remains referenced despite owner FD close"
    if verdict == "INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE":
        lookups = (entry["link_lookup_errno"], entry["post_close_kill_link_lookup_errno"])
        if (entry["owner_close_errno"] != 0 or
                2 in lookups or all(code == 0 for code in lookups) or
                entry["post_close_ptrace_errno"] not in (1, 13)):
            return 1, "FAIL T-098: inconsistent unavailable-link-lookup verdict"
        return 77, "INCONCLUSIVE T-098: link lookup denied/failed; ptrace denial alone proves nothing"
    if verdict == "INCONCLUSIVE_AFTER_OWNER_FD_CLOSE":
        if (entry["owner_close_errno"] != 0 or
                2 in (entry["link_lookup_errno"], entry["post_close_kill_link_lookup_errno"]) or
                entry["post_close_ptrace_errno"] not in (1, 13)):
            return 1, "FAIL T-098: legacy inconclusive verdict masks link loss or bad denial"
        return 77, "INCONCLUSIVE T-098: legacy result; BPF link lifetime not established"
    return 1, f"FAIL T-098: unknown verdict {verdict!r}"


def main(args):
    if len(args) != 2:
        print("usage: scripts/verify-link-lifetime-t098.py DISPOSABLE_GUEST_CONSOLE",
              file=sys.stderr)
        return 2
    try:
        log = Path(args[1]).read_text(errors="replace")
    except OSError:
        print("BLOCKED T-098: guest console log unavailable")
        return 77
    rc, message = classify(log)
    print(message)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
