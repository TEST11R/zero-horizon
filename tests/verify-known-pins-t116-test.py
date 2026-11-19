#!/usr/bin/env python3
"""T-116: safe provenance-aware regression, no BPF syscalls or guest mutation."""
import importlib.util
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
s = importlib.util.spec_from_file_location("t116", root / "scripts/verify-known-pins-t116.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)
checks = 0


def record(after=None, before=None, changes=None, attack=None,
           have_before=True, have_after=True):
    inv = dict(before_checked=have_before, after_checked=have_after,
               before_ids=before if before is not None else list(range(1, 9)),
               after_ids=list(range(1, 9)),
               before_program_ids=list(range(1, 9)),
               after_program_ids=list(range(1, 9)),
               before_errno=[0]*8,
               after_errno=after if after is not None else [0]*8,
               after_id_lookup_errno=[0]*8)
    inv.update(changes or {})
    x = dict(verdict="RETAINED_ATTACKS_DENIED",
             preseal_ptrace_errno=0, sealed_ptrace_errno=1,
             owner_close_errno=0, post_ptrace_errno=1, link_id=1, kill_link_id=2)
    x.update(attack or {})
    return "LINK_RETAIN_RESULT " + json.dumps(x) + "\n" + \
           "LINK_INVENTORY_RESULT " + json.dumps(inv) + "\n"


def check(log, expected, phrase):
    global checks
    rc, msg = m.classify(log)
    assert rc == expected and phrase in msg, (rc, msg, expected, phrase)
    checks += 1


check("", 77, "BLOCKED")
check(record(), 1, "8/8")
for i, pin in enumerate(m.PINS):
    status = [13]*8
    status[i] = 0
    check(record(after=status), 1, pin)
check(record(after=[13]*8), 77, "INCONCLUSIVE")
check(record(have_before=False), 77, "BLOCKED")
check(record(have_after=False), 77, "BLOCKED")
check(record(attack={"owner_close_errno": 13}), 77, "BLOCKED")
check(record(attack={"sealed_ptrace_errno": 0}), 77, "BLOCKED")
check(record(attack={"post_ptrace_errno": 0}), 77, "BLOCKED")
check(record(changes={"before_errno": [0]*7+[13]}), 1, "contradictory")
check(record(changes={"before_ids": [1,2,3,4,5,6,7,7]}), 1, "contradictory")
check(record(changes={"after_ids": [0]*8}), 77, "INCONCLUSIVE")
check(record(changes={"after_program_ids": [0]*8}), 77, "INCONCLUSIVE")
check(record(changes={"after_errno": [0]*7+["0"]}), 1, "typed")
check(record(attack={"link_id": 99}), 1, "contradictory")
check(record(attack={"sealed_ptrace_errno": True}), 1, "invalid")
check(record() + record(), 1, "duplicated")
check('LINK_RETAIN_RESULT {oops}\n' + record().split("\n",1)[1], 1, "malformed")
check(record(changes={"before_ids": [1,2,3]}), 1, "typed")

# Two exact JSON records extracted from main's real T-115 Debian serial.
fixture = root / "tests/fixtures/guest-t115-known-pins.txt"
check(fixture.read_text(), 1, "8/8 known Arcum")
print(f"PASS T-116 real-evidence known-pin visibility classifier: {checks} cases")
