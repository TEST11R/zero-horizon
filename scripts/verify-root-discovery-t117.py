#!/usr/bin/env python3
"""T-117: directly test protected-process /proc and BPF pin-name visibility.

Works on the disposable T-112+ guest with T-117 read-only metadata probes.
VISIBLE/1 means a same-kernel guest-root *non-enumeration* property fails.
It does not mean plaintext, credentials, or protected memory were disclosed.
No confirmed exposure -> BLOCKED/INCONCLUSIVE 77, never security PASS.
"""
import json
import re
import sys
from pathlib import Path

ROOT = re.compile(r"^ROOT_DISCOVERY_RESULT\s+(\{[^\r\n]*\})\s*$", re.M)
INV = re.compile(r"^LINK_INVENTORY_RESULT\s+(\{[^\r\n]*\})\s*$", re.M)
RET = re.compile(r"^LINK_RETAIN_RESULT\s+(\{[^\r\n]*\})\s*$", re.M)
FIELDS = ("pid_enum_errno", "status_read_errno", "task_dir_errno",
          "fd_dir_errno", "exe_link_errno", "pin_dir_enum_errno",
          "known_pin_open_errno", "link_list_errno", "link_open_errno")
PRE_FIELDS = ("preseal_pid_enum_errno", "preseal_status_read_errno",
              "preseal_task_dir_errno", "preseal_fd_dir_errno",
              "preseal_exe_link_errno")


def classify(log):
    rows = [p.findall(log) for p in (ROOT, INV, RET)]
    if any(len(a) != 1 for a in rows):
        if any(len(a) > 1 for a in rows):
            return 1, "FAIL T-117: ambiguous duplicate guest records"
        return 77, "BLOCKED T-117: missing real root-discovery or seal evidence"
    try:
        roots, inv, attack = [json.loads(a[0]) for a in rows]
    except (TypeError, ValueError):
        return 1, "FAIL T-117: malformed typed guest JSON"
    if not all(isinstance(a, dict) for a in (roots, inv, attack)):
        return 1, "FAIL T-117: expected JSON objects"
    if any(type(roots.get(k)) is not bool for k in
           ("checked", "protected_child_alive", "separate_root_process",
            "fresh_exec_process", "observer_fd_clean", "preseal_root_checked")):
        return 1, "FAIL T-117: missing typed live protected-child flags"
    if any(type(roots.get(k)) is not int for k in
           FIELDS + PRE_FIELDS + ("arcum_pin_names_found",)):
        return 1, "FAIL T-117: missing typed access evidence"
    if not (0 <= roots["arcum_pin_names_found"] <= 8):
        return 1, "FAIL T-117: impossible pin-name count"
    if any(type(attack.get(k)) is not int for k in
           ("preseal_ptrace_errno", "sealed_ptrace_errno",
            "owner_close_errno", "post_ptrace_errno",
            "post_lookup_errno", "post_kill_lookup_errno")):
        return 1, "FAIL T-117: missing typed seal evidence"
    if type(inv.get("before_checked")) is not bool or type(inv.get("after_checked")) is not bool:
        return 1, "FAIL T-117: missing inventory stage flags"
    for key in ("before_ids", "after_ids", "after_errno", "after_program_ids"):
        a = inv.get(key)
        if not isinstance(a, list) or len(a) != 8 or any(type(v) is not int for v in a):
            return 1, "FAIL T-117: incomplete eight-link corroboration"
    if (roots["link_list_errno"] == 0 and roots["link_open_errno"] == -1) or (
            roots["link_list_errno"] != 0 and roots["link_open_errno"] != -1):
        return 1, "FAIL T-118: contradictory BPF link discovery/open sequence"
    if any(roots[k] < -1 for k in FIELDS):
        return 1, "FAIL T-118: invalid negative errno"
    if not (roots["checked"] and roots["protected_child_alive"] and
            roots["separate_root_process"] and roots["fresh_exec_process"] and
            roots["observer_fd_clean"] and
            roots["preseal_root_checked"] and
            all(roots[key] == 0 for key in PRE_FIELDS) and
            inv["before_checked"] and inv["after_checked"] and
            attack["preseal_ptrace_errno"] == 0 and
            attack["sealed_ptrace_errno"] in (1, 13) and
            attack["owner_close_errno"] == 0 and
            attack["post_ptrace_errno"] in (1, 13) and
            attack["post_lookup_errno"] == 0 and
            attack["post_kill_lookup_errno"] == 0 and
            inv["before_ids"] == inv["after_ids"] and
            all(x > 0 for x in inv["after_program_ids"]) and
            all(x == 0 for x in inv["after_errno"])):
        return 77, "BLOCKED T-119: clean-exec preseal root controls, FD isolation, or retained seal not established"

    visible = [key for key in FIELDS if roots[key] == 0]
    if roots["pin_dir_enum_errno"] == 0 and roots["arcum_pin_names_found"] > 0:
        visible.append("arcum_pin_names_found=" + str(roots["arcum_pin_names_found"]))
    if visible:
        return 1, ("VISIBLE T-118: independently exec'd guest root discovered protected "
                   "worker /proc or Arcum pinned BPF metadata: " +
                   ", ".join(visible) +
                   "; no plaintext/private-memory disclosure was tested")
    # link_open_errno=-1 is the correct not-attempted sentinel when
    # GET_NEXT_ID itself was denied; it does not invalidate other probes.
    if any(roots[k] < 0 for k in FIELDS if k != "link_open_errno"):
        return 77, "BLOCKED T-117: read-only root probes were not all executed"
    return 77, ("INCONCLUSIVE T-118: no observed access in these probes; "
                "not proof of complete non-enumeration or host confidentiality")


def main(argv):
    if len(argv) != 2:
        print("usage: verify-root-discovery-t117.py GUEST_SERIAL", file=sys.stderr)
        return 2
    try:
        text = Path(argv[1]).read_text(errors="replace")
    except OSError:
        print("BLOCKED T-117: missing live guest evidence")
        return 77
    rc, msg = classify(text)
    print(msg)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
