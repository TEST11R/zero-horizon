#!/usr/bin/env python3
"""T-113: independently audit ALL eight Arcum BPF LSM pin identities.

A surviving ptrace/kill link is not proof that the six retention hooks remain.
Return 1 for proved link/pin disappearance or replacement, or inconsistent
evidence; return 77 for blocked/inconclusive. NEVER report a security PASS.
"""
import json
import re
import sys
from pathlib import Path

INV = re.compile(r"(?<![A-Za-z_])LINK_INVENTORY_RESULT\s+(\{[^\r\n]*\})")
RET = re.compile(r"(?<![A-Za-z_])LINK_RETAIN_RESULT\s+(\{[^\r\n]*\})")
PINS = ("ptrace-link", "kill-link", "deny-unlink", "deny-rmdir",
        "deny-rename", "deny-mount", "deny-umount", "deny-bpf")
ARRAYS = ("before_ids", "after_ids", "before_program_ids", "after_program_ids",
          "before_errno", "after_errno",
          "after_id_lookup_errno")
ATTACKS = ("unlink_errno", "rename_errno", "rmdir_errno",
           "mount_errno", "umount_errno", "umount2_errno", "detach_errno")


def classify(log):
    matches = INV.findall(log)
    if not matches:
        return 77, "BLOCKED T-113: no eight-link identity evidence from disposable guest"
    if len(matches) != 1:
        return 1, "FAIL T-113: duplicate eight-link records"
    rows = RET.findall(log)
    if len(rows) != 1:
        return (77 if not rows else 1), "BLOCKED T-113: missing or ambiguous T-112 attack verdict"
    try:
        data, retain = json.loads(matches[0]), json.loads(rows[0])
    except (TypeError, ValueError):
        return 1, "FAIL T-113: malformed guest JSON"
    if not isinstance(data, dict) or not isinstance(retain, dict):
        return 1, "FAIL T-113: non-object evidence"
    if type(data.get("before_checked")) is not bool or type(data.get("after_checked")) is not bool:
        return 1, "FAIL T-113: missing typed inventory stage booleans"
    for name in ARRAYS:
        arr = data.get(name)
        if (not isinstance(arr, list) or len(arr) != len(PINS) or
                any(type(v) is not int for v in arr)):
            return 1, f"FAIL T-113: {name} must contain exactly eight integers"
    if type(retain.get("verdict")) is not str:
        return 1, "FAIL T-113: missing attack verdict"

    # T-113 inventory cannot hide independently observed root attacks:
    # an explicit bypass or successful forbidden syscall is exposure
    # even if the eight-link snapshot is missing or incomplete.
    if any(type(retain.get(k)) is not int for k in ATTACKS +
           ("post_ptrace_errno", "preseal_rename_errno", "preseal_rmdir_errno")):
        return 1, "FAIL T-113: missing typed attack syscall evidence"
    if retain["verdict"].startswith("EXPOSED_"):
        return 1, "EXPOSED T-113: underlying T-112 experiment reported a bypass"
    successful = [k for k in ATTACKS if retain[k] == 0]
    if successful:
        return 1, "EXPOSED T-113: privileged mutation succeeded despite armed denial: " + ", ".join(successful)
    # Blocked/malfunctioned executions never count as link retention proof.
    if retain["verdict"].startswith(("BLOCKED_", "ERROR_")):
        return 77, f"BLOCKED T-113: underlying attack never completed: {retain['verdict']}"
    if retain["preseal_rename_errno"] != 0 or retain["preseal_rmdir_errno"] != 0:
        return 1, "FAIL T-115: preseal rename/rmdir positive controls were not established"
    if not data["before_checked"]:
        return 77, "BLOCKED T-113: preattack link identity snapshot was not taken"
    before, after = data["before_ids"], data["after_ids"]
    before_programs = data["before_program_ids"]
    after_programs = data["after_program_ids"]
    if any(v <= 0 for v in before) or len(set(before)) != 8:
        return 1, "FAIL T-113: nonpositive or duplicate BPF link identities"
    if any(v <= 0 for v in before_programs):
        return 1, "FAIL T-114: unverified preattack BPF program identity"
    if any(e != 0 for e in data["before_errno"]):
        return 1, "FAIL T-113: incomplete eight-link preattack positive control"
    if (type(retain.get("link_id")) is not int or
            type(retain.get("kill_link_id")) is not int or
            retain["link_id"] != before[0] or retain["kill_link_id"] != before[1]):
        return 1, "FAIL T-113: attack link IDs contradict pinned inventory"
    if not data["after_checked"]:
        return 77, "BLOCKED T-113: no eight-link postattack inventory"

    # Missing pins and IDs are real losses even if a different LSM denies
    # ptrace/kill. An unexpected open error cannot prove disappearance.
    substituted = [PINS[i] for i, e in enumerate(data["after_errno"]) if e == 91]
    if substituted:
        return 1, "EXPOSED T-113: pinned LSM links substituted with wrong BPF object types: " + ", ".join(substituted)
    lost = [PINS[i] for i, e in enumerate(data["after_errno"]) if e == 2]
    lost += [PINS[i] for i, e in enumerate(data["after_id_lookup_errno"]) if e == 2]
    if lost:
        return 1, "EXPOSED T-113: Arcum pinned BPF hooks disappeared: " + ", ".join(sorted(set(lost)))
    replaced = [PINS[i] for i in range(8) if after[i] > 0 and after[i] != before[i]]
    if replaced:
        return 1, "EXPOSED T-113: Arcum BPF link pin identity changed: " + ", ".join(replaced)
    replaced_programs = [PINS[i] for i in range(8) if
                         data["after_errno"][i] == 0 and
                         after[i] == before[i] and
                         after_programs[i] != before_programs[i]]
    if replaced_programs:
        return 1, "EXPOSED T-114: BPF enforcement program changed under retained link ID: " + ", ".join(replaced_programs)
    if any(e not in (0, 2) for e in data["after_errno"]) or any(
            e not in (0, 2) for e in data["after_id_lookup_errno"]):
        return 77, "INCONCLUSIVE T-113: some postattack pin or ID lookups failed without proving link loss"
    if any(v != before[i] for i, v in enumerate(after)):
        return 77, "INCONCLUSIVE T-113: postattack identity not established"
    if any(e != 0 for e in data["after_errno"] + data["after_id_lookup_errno"]):
        return 77, "INCONCLUSIVE T-113: not all eight postattack link queries succeeded"

    if retain["verdict"] != "RETAINED_ATTACKS_DENIED":
        return 1, "FAIL T-113: unexpected underlying attack verdict"
    if any(retain[k] not in (1, 13) for k in ATTACKS):
        return 77, "INCONCLUSIVE T-113: not every attack was denied by EPERM/EACCES"
    if retain["post_ptrace_errno"] not in (1, 13):
        return 1, "FAIL T-113: ptrace denial after attacks not established"
    return 77, ("INCONCLUSIVE T-114: eight pinned BPF link IDs AND attached program IDs "
                "remained unchanged after tested attacks; reboot, newer mount APIs, kernel compromise "
                "and non-enumeration are NOT proven")


def main(argv):
    if len(argv) != 2:
        print("usage: scripts/verify-eight-links-t113.py GUEST_SERIAL", file=sys.stderr)
        return 2
    try:
        log = Path(argv[1]).read_text(errors="replace")
    except OSError:
        print("BLOCKED T-113: guest serial unavailable")
        return 77
    code, message = classify(log)
    print(message)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
