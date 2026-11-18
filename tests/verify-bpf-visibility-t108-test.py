#!/usr/bin/env python3
"""T-108: BPF enumeration visibility is a separate, non-secret property."""
import importlib.util
import json
from pathlib import Path

p = Path(__file__).resolve().parents[1] / "scripts" / "verify-bpf-visibility-t108.py"
spec = importlib.util.spec_from_file_location("arcum_t108", p)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
checks = 0


def trace(fields=None, alive=True, state="state=KEY_HELD seal=sealed",
          checked=True, duplicate=False, include_main=True):
    rec = dict(link_list_errno=13, link_open_errno=-1, map_list_errno=13,
               map_open_errno=-1, arcum_pin_open_errno=13,
               sealed_broker_checked=checked)
    rec.update(fields or {})
    head = "BPF_VISIBILITY_RESULT " + json.dumps(rec) + "\n"
    out = head + (head if duplicate else "")
    if include_main:
        out += "RESULT " + json.dumps(dict(broker_alive=alive, state=state)) + "\n"
    return out


def check(data, rc, phrase):
    global checks
    actual, msg = mod.classify(data)
    assert actual == rc and phrase in msg, (actual, msg, rc, phrase)
    checks += 1


check("", 77, "BLOCKED")
check(trace(), 77, "INCONCLUSIVE")
check(trace(dict(link_list_errno=0, link_open_errno=0)), 1, "link_list_errno")
check(trace(dict(link_list_errno=0, link_open_errno=1)), 1, "link_list_errno")
check(trace(dict(map_list_errno=0, map_open_errno=0)), 1, "map_list_errno")
check(trace(dict(map_list_errno=0, map_open_errno=1)), 1, "map_list_errno")
check(trace(dict(arcum_pin_open_errno=0)), 1, "arcum_pin_open_errno")
check(trace(dict(arcum_pin_open_errno=0, link_list_errno=1)), 1, "arcum_pin_open_errno")
check(trace(dict(link_list_errno=0, link_open_errno=-1)), 1, "contradictory")
check(trace(dict(map_list_errno=0, map_open_errno=-1)), 1, "contradictory")
check(trace(dict(link_list_errno=13, link_open_errno=0)), 1, "contradictory")
check(trace(dict(map_list_errno=13, map_open_errno=0)), 1, "contradictory")
check(trace(dict(map_list_errno=-2)), 1, "invalid negative")
check(trace(dict(link_list_errno=True)), 1, "mistyped")
check(trace(dict(arcum_pin_open_errno="0")), 1, "mistyped")
check(trace(dict(link_list_errno=0, link_open_errno=0), alive=False), 77, "live sealed")
check(trace(dict(arcum_pin_open_errno=0), state="seal=off"), 77, "live sealed")
check(trace(dict(arcum_pin_open_errno=0), state="seal=sealedness"), 77, "live sealed")
check(trace(dict(arcum_pin_open_errno=0), checked=False), 77, "live sealed")
check(trace(dict(arcum_pin_open_errno=0), include_main=False), 77, "unique broker")
check(trace(duplicate=True), 1, "duplicate")
check(trace() + 'RESULT {"broker_alive":true,"state":"seal=sealed"}\n', 1, "unique broker")
check('BPF_VISIBILITY_RESULT {invalid}\n' +
      'RESULT {"broker_alive":true,"state":"seal=sealed"}\n', 1, "malformed")
check('RESULT {"broker_alive":true,"state":"seal=sealed"}\n', 77, "BLOCKED")
print(f"PASS T-108 BPF inventory and pinned-map visibility verifier: {checks} evidence controls")
