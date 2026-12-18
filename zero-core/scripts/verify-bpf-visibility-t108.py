#!/usr/bin/env python3
"""T-108: classify read-only BPF object discoverability, not secret leakage.

BPF_LINK_GET_NEXT_ID enumerates kernel-wide BPF links, not necessarily
Arcum's links; BPF_OBJ_GET on Arcum's pinned 'sealed' map is Arcum-specific.
No observed visibility means inconclusive, NEVER a security pass.
"""
import json
import re
import sys
from pathlib import Path

BPF = re.compile(r"(?<![A-Za-z_])BPF_VISIBILITY_RESULT\s+(\{[^\r\n]*\})")
MAIN = re.compile(r"(?<![A-Za-z_])RESULT\s+(\{[^\r\n]*\})")
FIELDS = ("link_list_errno", "link_open_errno", "map_list_errno",
          "map_open_errno", "arcum_pin_open_errno")


def classify(log):
    hits = BPF.findall(log)
    if not hits:
        return 77, "BLOCKED T-108: no sealed-guest BPF inventory result"
    if len(hits) != 1:
        return 1, "FAIL T-108: duplicate BPF inventory results"
    states = MAIN.findall(log)
    if len(states) != 1:
        return 77 if not states else 1, "BLOCKED T-108: no unique broker RESULT"
    try:
        record = json.loads(hits[0])
        state = json.loads(states[0])
    except (ValueError, TypeError):
        return 1, "FAIL T-108: malformed BPF inventory evidence"
    if not isinstance(record, dict) or not isinstance(state, dict):
        return 1, "FAIL T-108: evidence is not an object"
    if type(record.get("sealed_broker_checked")) is not bool or any(
        type(record.get(k)) is not int for k in FIELDS
    ):
        return 1, "FAIL T-108: missing or mistyped BPF evidence fields"
    if (type(state.get("broker_alive")) is not bool or
            not isinstance(state.get("state"), str)):
        return 1, "FAIL T-108: missing typed live-broker state"
    if not (record["sealed_broker_checked"] and state["broker_alive"] and
            re.search(r"(?:^|\s)seal=sealed(?:\s|$)", state["state"])):
        return 77, "BLOCKED T-108: live sealed broker not established"
    link_list, link_open, map_list, map_open, pin = (record[k] for k in FIELDS)
    # The test only attempts GET_FD_BY_ID after a successful GET_NEXT_ID.
    if ((link_list == 0 and link_open == -1) or
            (link_list != 0 and link_open != -1) or
            (map_list == 0 and map_open == -1) or
            (map_list != 0 and map_open != -1)):
        return 1, "FAIL T-108: contradictory BPF enumeration/open sequence"
    if any(record[k] < -1 for k in FIELDS):
        return 1, "FAIL T-108: invalid negative BPF errno"
    visible = [key for key in FIELDS if record[key] == 0]
    if visible:
        return 1, ("VISIBLE T-108: guest root can discover BPF object metadata via " +
                   ", ".join(visible) +
                   "; this is not evidence of secret-memory disclosure")
    return 77, ("INCONCLUSIVE T-108: BPF object discovery unavailable/denied; "
                "not proof that root cannot enumerate other worker resources")


def main(argv):
    if len(argv) != 2:
        print("usage: scripts/verify-bpf-visibility-t108.py GUEST_SERIAL", file=sys.stderr)
        return 2
    try:
        log = Path(argv[1]).read_text(errors="replace")
    except OSError:
        print("BLOCKED T-108: guest serial evidence unavailable")
        return 77
    rc, message = classify(log)
    print(message)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
