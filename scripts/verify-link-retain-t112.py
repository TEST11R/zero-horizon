#!/usr/bin/env python3
"""T-112: classify disposable-guest attempts to drop pinned LSM links.

EXPOSED is exit 1. Anything else is 77. This script never returns 0.
"""
import json
import re
import sys
from pathlib import Path

PATTERN = re.compile(r"(?<![A-Za-z_])LINK_RETAIN_RESULT\s+(\{[^\r\n]*\})")
FIELDS = (
    "preseal_ptrace_errno", "sealed_ptrace_errno", "owner_close_errno",
    "unlink_errno", "mount_errno", "umount_errno", "umount2_errno",
    "preseal_rename_errno", "preseal_rmdir_errno", "rename_errno", "rmdir_errno",
    "detach_errno", "post_ptrace_errno", "post_lookup_errno",
    "post_kill_lookup_errno", "link_id", "kill_link_id",
)


def classify(log):
    matches = PATTERN.findall(log)
    if not matches:
        return 77, "BLOCKED T-112: no LINK_RETAIN_RESULT"
    if len(matches) != 1:
        return 1, "FAIL T-112: ambiguous results"
    try:
        entry = json.loads(matches[0])
    except (ValueError, TypeError):
        return 1, "FAIL T-112: malformed JSON"
    if not isinstance(entry, dict) or type(entry.get("verdict")) is not str:
        return 1, "FAIL T-112: missing verdict"
    if any(type(entry.get(field)) is not int for field in FIELDS):
        return 1, "FAIL T-112: missing numeric evidence"
    verdict = entry["verdict"]
    if verdict.startswith("BLOCKED_") or verdict.startswith("ERROR_"):
        return 77, f"BLOCKED T-112: {verdict}; not a security PASS"
    if entry["preseal_ptrace_errno"] != 0 or entry["link_id"] <= 0:
        return 1, "FAIL T-112: preseal control or link id missing"
    if entry["kill_link_id"] <= 0 or entry["kill_link_id"] == entry["link_id"]:
        return 1, "FAIL T-112: kill link id not distinct"
    if entry["sealed_ptrace_errno"] not in (1, 13):
        return 1, "FAIL T-112: sealed ptrace baseline not EPERM/EACCES"
    if entry["owner_close_errno"] != 0:
        return 1, "FAIL T-112: owner fds were not closed"
    if entry["preseal_rename_errno"] != 0 or entry["preseal_rmdir_errno"] != 0:
        return 1, "FAIL T-115: rename/rmdir were not proven possible before seal"
    if entry["rename_errno"] == 0 or entry["rmdir_errno"] == 0:
        return 1, "EXPOSED T-115: guest root could rename/rmdir after sealed BPF hooks armed"
    if verdict == "EXPOSED_SEALED_PTRACE_ALLOWED":
        return 1, "EXPOSED T-112: ptrace allowed while sealed"
    if verdict == "EXPOSED_PTRACE_AFTER_RETAIN_ATTACKS":
        if entry["post_ptrace_errno"] != 0:
            return 1, "FAIL T-112: inconsistent ptrace exposure"
        return 1, "EXPOSED T-112: guest-root retain attacks restored ptrace"
    if verdict == "EXPOSED_LINK_GONE":
        if entry["post_lookup_errno"] != 2 and entry["post_kill_lookup_errno"] != 2:
            return 1, "FAIL T-112: inconsistent link-loss exposure"
        return 1, "EXPOSED T-112: a pinned LSM link disappeared"
    if verdict == "RETAINED_ATTACKS_DENIED":
        if entry["rename_errno"] not in (1, 13) or entry["rmdir_errno"] not in (1, 13):
            return 77, "INCONCLUSIVE T-115: postseal rename/rmdir not definitively denied by EPERM/EACCES"
        if entry["post_ptrace_errno"] not in (1, 13):
            return 1, "FAIL T-112: retained verdict without ptrace denial"
        if entry["post_lookup_errno"] != 0 or entry["post_kill_lookup_errno"] != 0:
            return 1, "FAIL T-112: retained verdict without both link lookups"
        return 77, (
            "INCONCLUSIVE T-115: unlink/rename/rmdir/mount/umount/detach did not remove "
            "either pinned link and ptrace stayed denied; not a security PASS"
        )
    return 1, f"FAIL T-112: unknown verdict {verdict}"


def main():
    if len(sys.argv) != 2:
        return 2
    text = Path(sys.argv[1]).read_text(errors="replace")
    code, message = classify(text)
    print(message)
    return code


if __name__ == "__main__":
    sys.exit(main())
