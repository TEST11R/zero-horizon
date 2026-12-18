#!/usr/bin/env python3
"""Portable regression for the T-071 evidence validator; no VM required."""
import importlib.util
import json
from pathlib import Path

script = Path(__file__).resolve().parent.parent / "scripts" / "verify-guest-t071.py"
spec = importlib.util.spec_from_file_location("arcum_guest_verifier", script)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

guest = {
    "devkvm": True, "arm": 0,
    "state": "state=KEY_HELD profile=production seal=sealed",
    "apparmor_enforce": True,
    "apparmor_current": "arcum-broker (enforce)",
    "plain": 0, "plain_resp": "ERR owner-channel-required",
    "badpin": 1, "unlock": 0, "attach": 1, "pvm": 1,
    "sigkill": 13, "broker_alive": True,
}
object_result = {
    "sealed_put": 0, "sealed_get": 0,
    "object_equal": True, "badpin_get": 1,
}

def log(g=None, o=None):
    s = ("noise\nRESULT " + json.dumps(g if g is not None else guest)
         + "\r\n")
    if o is not False:
        s += "OBJECT_RESULT " + json.dumps(o if o is not None else object_result) + "\n"
    return s

def expect(data, wanted):
    rc, reason = module.check(data)
    assert rc == wanted, (wanted, rc, reason)

expect(log(), 0)
expect(log(o=False), 77)
expect("not a guest result", 77)
expect(log(o={"sealed_put": 1}), 1)
expect(log(o={**object_result,"badpin_get": 0}), 1)
expect(log(o={**object_result,"object_equal": False}), 1)
expect(log(g={**guest,"apparmor_enforce": False}), 1)
expect(log(g={**guest,"plain": 1}), 1)
expect(log(g={**guest,"state": None}), 1)
expect(log(g={**guest,"pvm": 0}), 1)
expect(log(g={**guest,"broker_alive": False}), 1)
expect(log(g={**guest,"unlock": 1}), 1)
expect(log(g={**guest,"unlock": False}), 1)
expect(log(o={**object_result,"sealed_get": False}), 1)
expect(log(g={**guest,"badpin": True}), 1)
expect(log(g={**guest,"badpin": 127}), 1)
expect(log(g={**guest,"badpin": 128}), 1)
expect(log(o={**object_result,"badpin_get": 127}), 1)
expect(log(o={**object_result,"badpin_get": 137}), 1)
expect('RESULT []\\nOBJECT_RESULT {}\\n', 77)
expect('RESULT {"bad":xxx}\nOBJECT_RESULT {}\n', 1)
print("PASS guest T-071 verifier: valid evidence, missing logs, malformed and adversarial failures")
