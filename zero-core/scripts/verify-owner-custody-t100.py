#!/usr/bin/env python3
"""T-100: classify guest-held owner credentials separately from object success.

No untrusted guest self-report can prove independent external owner custody.
Exit 1 = witnessed credential residency / malformed evidence; 77 = no proof.
"""
import json
import re
import sys
from pathlib import Path

PATTERN = re.compile(r"(?<![A-Za-z_])OWNER_CUSTODY_RESULT\s+(\{[^\r\n]*\})")
FIELDS = (
    "guest_ed25519_private_present", "guest_x25519_private_present",
    "local_keygen_succeeded", "independent_remote_owner_evidence",
)


def classify(log):
    matches = PATTERN.findall(log)
    if not matches:
        return 77, "BLOCKED T-100: no actual guest OWNER_CUSTODY_RESULT"
    if len(matches) != 1:
        return 1, "FAIL T-100: duplicate owner custody records"
    try:
        result = json.loads(matches[0])
    except (ValueError, TypeError):
        return 1, "FAIL T-100: malformed owner custody JSON"
    if not isinstance(result, dict) or any(type(result.get(key)) is not bool for key in FIELDS):
        return 1, "FAIL T-100: missing or mistyped owner custody evidence"
    if (result["guest_ed25519_private_present"] or
            result["guest_x25519_private_present"] or
            result["local_keygen_succeeded"]):
        return 1, "EXPOSED T-100: owner signing/decryption private material or keygen on guest; outer host custody not separated"
    if result["independent_remote_owner_evidence"]:
        return 1, "FAIL T-100: guest self-assertion cannot prove independently verified remote owner custody"
    return 77, "INCONCLUSIVE T-100: no owner private files reported, but independent external-owner verification is missing"


def main(argv):
    if len(argv) != 2:
        print("usage: scripts/verify-owner-custody-t100.py GUEST_CONSOLE", file=sys.stderr)
        return 2
    try:
        log = Path(argv[1]).read_text(errors="replace")
    except OSError:
        print("BLOCKED T-100: guest serial evidence unavailable")
        return 77
    code, msg = classify(log)
    print(msg)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
