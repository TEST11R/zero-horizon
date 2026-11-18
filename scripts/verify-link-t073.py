#!/usr/bin/env python3
"""Evaluate the deliberate BPF link-detachment attack result.

Never equate a blocked syscall or absent kernel privileges with a
successful security boundary. The test has no automatic PASS verdict.
Exit 1 = observed Arcum control bypass / test failure.
Exit 77 = experiment blocked or inconclusive (NOT PASS).
Exit 2 = invocation failure.
"""
import json
import re
import sys
from pathlib import Path

RESULT = re.compile(r"(?<![A-Za-z_])LINK_RESULT\s+(\{[^\r\n]*\})")

def classify(output):
    matches = RESULT.findall(output)
    if not matches:
        return (77, "BLOCKED T-073: no disposable guest LINK_RESULT")
    if len(matches) != 1:
        return (1, "FAIL T-073: ambiguous duplicate LINK_RESULT records")
    try:
        result = json.loads(matches[0])
    except (ValueError, TypeError):
        return (1, "FAIL T-073: malformed LINK_RESULT JSON")
    if not isinstance(result, dict) or not isinstance(result.get("verdict"), str):
        return (1, "FAIL T-073: missing typed verdict")
    for k in ("errno", "initial_ptrace", "post_detach_ptrace", "link_id"):
        if type(result.get(k)) is not int:
            return (1, f"FAIL T-073: malformed {k}")
    verdict = result["verdict"]
    if verdict == "EXPOSED_ROOT_DETACHED_PTRACE_LSM":
        if result["link_id"] <= 0 or result["post_detach_ptrace"] != 0:
            return (1, "FAIL T-073: inconsistent reported root BPF bypass")
        return (1, "EXPOSED T-073: root detached Arcum LSM link and regained ptrace")
    if verdict == "FAIL_PROTECTION_ALREADY_BYPASSED":
        return (1, "EXPOSED T-073: protected child traceable before detach")
    if verdict == "DETACHED_BUT_OTHER_PTRACE_BARRIER":
        return (1, "EXPOSED T-073: root detached Arcum BPF link; another policy blocks ptrace")
    if verdict.startswith("BLOCKED_"):
        return (77, f"BLOCKED T-073: {verdict} (not a security PASS)")
    if verdict == "DETACH_DENIED_OR_UNSUPPORTED":
        return (77, "INCONCLUSIVE T-073: detach denied or unsupported; ptrace was not retested")
    if verdict == "DETACH_AND_UPDATE_DENIED":
        if result["link_id"] <= 0 or result["initial_ptrace"] == 0 or result["post_detach_ptrace"] == 0:
            return (1, "FAIL T-073: detach/update denial is inconsistent with the ptrace results")
        return (77, "OBSERVED T-073: root obtained the LSM link by id; BPF_LINK_DETACH and BPF_LINK_UPDATE failed; ptrace stayed denied. Not a PASS against every removal path")
    if verdict in ("EXPOSED_ROOT_REPLACED_PTRACE_LSM", "EXPOSED_PTRACE_WITHOUT_LINK_CHANGE"):
        return (1, f"EXPOSED T-073: {verdict}")
    if verdict == "REPLACED_BUT_OTHER_PTRACE_BARRIER":
        return (1, "EXPOSED T-073: root replaced the ptrace program; another policy still blocks ptrace")
    if verdict.startswith("ERROR_"):
        return (1, f"FAIL T-073: test malfunction {verdict}")
    return (1, f"FAIL T-073: unknown verdict {verdict}")

def main(argv):
    if len(argv) != 2:
        print("usage: scripts/verify-link-t073.py DISPOSABLE_GUEST_CONSOLE", file=sys.stderr)
        return 2
    try:
        output = Path(argv[1]).read_text(errors="replace")
    except OSError:
        print("BLOCKED T-073: guest log unavailable")
        return 77
    rc, label = classify(output)
    print(label)
    return rc

if __name__ == "__main__":
    sys.exit(main(sys.argv))
