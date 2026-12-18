#!/usr/bin/env python3
"""T-107: guest-root non-enumeration gate; visibility != secret disclosure.

The real sealed guest harness must emit both RESULT and ROOT_VISIBILITY_RESULT.
Exit 1: observed metadata/process visibility -> non-enumeration claim fails.
Exit 77: no confirmed visibility but concealment remains unproven.
Never assert a security PASS from a single read-only visibility probe.
"""
import json
import re
import sys
from pathlib import Path

VIS = re.compile(r"(?<![A-Za-z_])ROOT_VISIBILITY_RESULT\s+(\{[^\r\n]*\})")
MAIN = re.compile(r"(?<![A-Za-z_])RESULT\s+(\{[^\r\n]*\})")
PROBES = (
    "pid_list_errno", "status_errno", "cmdline_errno", "maps_errno",
    "environ_errno", "fd_dir_errno", "task_dir_errno", "exe_link_errno",
    "socket_stat_errno", "bpf_dir_errno",
)


def classify(log):
    visible = VIS.findall(log)
    if len(visible) == 0:
        return 77, "BLOCKED T-107: no actual sealed-guest visibility result"
    if len(visible) != 1:
        return 1, "FAIL T-107: ambiguous duplicate visibility results"
    main = MAIN.findall(log)
    if len(main) != 1:
        return 77 if not main else 1, "BLOCKED T-107: no unique live-broker RESULT"
    try:
        record = json.loads(visible[0])
        state = json.loads(main[0])
    except (TypeError, ValueError):
        return 1, "FAIL T-107: malformed typed guest evidence"
    if not isinstance(record, dict) or not isinstance(state, dict):
        return 1, "FAIL T-107: non-object guest evidence"
    if type(record.get("sealed_broker_checked")) is not bool:
        return 1, "FAIL T-107: missing typed sealed-broker flag"
    if any(type(record.get(k)) is not int for k in PROBES):
        return 1, "FAIL T-107: missing or mistyped visibility probe evidence"
    if type(state.get("broker_alive")) is not bool:
        return 1, "FAIL T-107: missing typed broker liveness evidence"
    if not isinstance(state.get("state"), str):
        return 1, "FAIL T-107: missing broker state"
    if not (record["sealed_broker_checked"] and state["broker_alive"] and
            re.search(r"(?:^|\s)seal=sealed(?:\s|$)", state["state"])):
        return 77, "BLOCKED T-107: no independently corroborated live sealed broker"
    # One confirmed visibility exposure remains real even if other probes
    # could not run; missing probes must not conceal a demonstrated failure.
    exposed = [k for k in PROBES if record[k] == 0]
    if exposed:
        return 1, ("VISIBLE T-107: guest root still discovers sealed-broker metadata via " +
                   ", ".join(exposed) +
                   "; non-enumeration claim fails, no secret contents were logged")
    if any(record[k] < 0 for k in PROBES):
        return 77, "BLOCKED T-107: some visibility probes were not executed"
    return 77, ("INCONCLUSIVE T-107: no tested metadata paths readable; "
                "not proof of complete invisibility or host-root secrecy")


def main(argv):
    if len(argv) != 2:
        print("usage: scripts/verify-guest-visibility-t107.py GUEST_SERIAL", file=sys.stderr)
        return 2
    try:
        log = Path(argv[1]).read_text(errors="replace")
    except OSError:
        print("BLOCKED T-107: guest serial evidence unavailable")
        return 77
    code, message = classify(log)
    print(message)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
