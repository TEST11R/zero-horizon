#!/usr/bin/env python3
"""T-113 eight pinned BPF link identity evidence: negative controls only."""
import importlib.util
import json
from pathlib import Path

p = Path(__file__).resolve().parents[1] / "scripts" / "verify-eight-links-t113.py"
spec = importlib.util.spec_from_file_location("arcum_t113", p)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
checks = 0


def evidence(before=None, after=None, before_errno=None, after_errno=None,
             before_program_ids=None, after_program_ids=None,
             after_id_lookup_errno=None, before_checked=True, after_checked=True,
             verdict="RETAINED_ATTACKS_DENIED", attacks=None):
    b = before if before is not None else list(range(101, 109))
    a = after if after is not None else list(b)
    inv = {
        "before_checked": before_checked,
        "after_checked": after_checked,
        "before_ids": b,
        "after_ids": a,
        "before_program_ids": before_program_ids if before_program_ids is not None else list(range(201, 209)),
        "after_program_ids": after_program_ids if after_program_ids is not None else list(range(201, 209)),
        "before_errno": before_errno if before_errno is not None else [0]*8,
        "after_errno": after_errno if after_errno is not None else [0]*8,
        "after_id_lookup_errno": after_id_lookup_errno if after_id_lookup_errno is not None else [0]*8,
    }
    result = {
        "verdict": verdict, "link_id": 101, "kill_link_id": 102,
        "post_ptrace_errno": 1, "unlink_errno": 1, "rename_errno": 1, "rmdir_errno": 1,
        "preseal_rename_errno": 0, "preseal_rmdir_errno": 0, "mount_errno": 1,
        "umount_errno": 1, "umount2_errno": 1, "detach_errno": 1,
    }
    result.update(attacks or {})
    return "LINK_RETAIN_RESULT " + json.dumps(result) + "\n" + \
           "LINK_INVENTORY_RESULT " + json.dumps(inv) + "\n"


def expect(log, rc, phrase):
    global checks
    actual, msg = module.classify(log)
    assert actual == rc and phrase in msg, (actual, msg, rc, phrase)
    checks += 1


expect("", 77, "BLOCKED")
expect(evidence(), 77, "INCONCLUSIVE")
for i, name in enumerate(module.PINS):
    a = [0]*8
    a[i] = 2
    expect(evidence(after_errno=a), 1, name)
for i, name in enumerate(module.PINS):
    a = [0]*8
    a[i] = 2
    expect(evidence(after_id_lookup_errno=a), 1, name)
for i, name in enumerate(module.PINS):
    ids = list(range(101, 109))
    ids[i] += 1000
    expect(evidence(after=ids), 1, name)
for name in module.ATTACKS:
    expect(evidence(attacks={name: 0}), 1, "privileged mutation succeeded")
expect(evidence(attacks={"unlink_errno": 95}), 77, "INCONCLUSIVE")
expect(evidence(after_errno=[0, 0, 13, 0, 0, 0, 0, 0]), 77, "INCONCLUSIVE")
expect(evidence(after_errno=[0, 0, 91, 0, 0, 0, 0, 0]), 1, "substituted")
expect(evidence(after_id_lookup_errno=[0, 0, 13, 0, 0, 0, 0, 0]), 77, "INCONCLUSIVE")
# T-114: BPF_LINK_UPDATE can change program ID without changing link ID.
for i, name in enumerate(module.PINS):
    changed = list(range(201, 209))
    changed[i] += 1000
    expect(evidence(after_program_ids=changed), 1, name)
expect(evidence(before_program_ids=[201, 202, 203, 204, 205, 206, 207, 0]), 1, "preattack BPF program")
expect(evidence(before_program_ids=[201, 202, 203]), 1, "exactly eight")
expect(evidence(after_program_ids=[201, 202, 203]), 1, "exactly eight")
expect(evidence(after_program_ids=[201, 202, 203, True, 205, 206, 207, 208]), 1, "eight integers")
expect(evidence(after_program_ids=[201, 202, 0, 204, 205, 206, 207, 208]), 1, "deny-unlink")
expect(evidence(after_program_ids=[201, 202, 0, 204, 205, 206, 207, 208],
                after_errno=[0, 0, 13, 0, 0, 0, 0, 0]), 77, "INCONCLUSIVE")
expect(evidence(after_program_ids=[201, 202, 0, 204, 205, 206, 207, 208],
                after_id_lookup_errno=[0, 0, 13, 0, 0, 0, 0, 0]), 1, "deny-unlink")
expect(evidence(attacks={"preseal_rename_errno": 13}), 1, "preseal rename/rmdir")
expect(evidence(attacks={"preseal_rmdir_errno": 13}), 1, "preseal rename/rmdir")
expect(evidence(attacks={"rename_errno": 95}), 77, "INCONCLUSIVE")
expect(evidence(attacks={"rmdir_errno": 95}), 77, "INCONCLUSIVE")
expect(evidence(after_checked=False, attacks={"rename_errno": 0}), 1, "privileged mutation succeeded")
expect(evidence(before_checked=False), 77, "BLOCKED")
expect(evidence(before_checked=False, verdict="EXPOSED_LINK_GONE"), 1, "underlying")
expect(evidence(after_checked=False, attacks={"unlink_errno": 0}), 1, "privileged mutation succeeded")
expect(evidence(after_checked=False), 77, "BLOCKED")
expect(evidence(before=[101, 102, 103, 104, 105, 106, 107, 107]), 1, "duplicate")
expect(evidence(before=[101, 102, 103, 104, 105, 106, 107, 0]), 1, "nonpositive")
expect(evidence(before_errno=[0, 0, 0, 0, 0, 0, 0, 13]), 1, "positive control")
expect(evidence(before=[101, 102, 103]), 1, "exactly eight")
expect(evidence(after=[101, 102, 103]), 1, "exactly eight")
expect(evidence(after_errno=[0, 0, 0]), 1, "exactly eight")
expect(evidence(after_id_lookup_errno=[0, 0, 0]), 1, "exactly eight")
expect(evidence(after=[101, 102, 103, 104, True, 106, 107, 108]), 1, "eight integers")
expect(evidence(attacks={"link_id": 999}), 1, "contradict")
expect(evidence(attacks={"kill_link_id": 999}), 1, "contradict")
expect(evidence(attacks={"post_ptrace_errno": 0}), 1, "ptrace denial")
expect(evidence(verdict="EXPOSED_LINK_GONE"), 1, "underlying")
expect(evidence(verdict="BLOCKED_SEAL_ARM"), 77, "BLOCKED")
expect(evidence(verdict="ERROR_PIPE"), 77, "BLOCKED")
expect(evidence(verdict="UNKNOWN"), 1, "unexpected underlying")
expect(evidence().split("LINK_INVENTORY_RESULT")[0], 77, "BLOCKED")
expect(evidence() + evidence(), 1, "duplicate")
expect('LINK_RETAIN_RESULT {"verdict":"RETAINED_ATTACKS_DENIED"}\nLINK_INVENTORY_RESULT {broken}\n', 1, "malformed")
print(f"PASS T-113 eight-link identity verifier: {checks} adversarial classifications")
