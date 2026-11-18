#!/usr/bin/env python3
"""T-100: functional signed object success cannot mask owner-key custody."""
import importlib.util
import json
from pathlib import Path

p = Path(__file__).resolve().parents[1] / "scripts" / "verify-owner-custody-t100.py"
spec = importlib.util.spec_from_file_location("arcum_custody", p)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
checks = 0


def line(**kwargs):
    data = dict(guest_ed25519_private_present=False,
                guest_x25519_private_present=False,
                local_keygen_succeeded=False,
                independent_remote_owner_evidence=False)
    data.update(kwargs)
    return "OWNER_CUSTODY_RESULT " + json.dumps(data) + "\n"


def check(value, rc, label):
    global checks
    actual, text = m.classify(value)
    assert actual == rc and label in text, (actual, text, rc, label)
    checks += 1


check("", 77, "BLOCKED")
check(line(), 77, "INCONCLUSIVE")
check(line(guest_ed25519_private_present=True), 1, "EXPOSED")
check(line(guest_x25519_private_present=True), 1, "EXPOSED")
check(line(local_keygen_succeeded=True), 1, "EXPOSED")
check(line(guest_ed25519_private_present=True, guest_x25519_private_present=True,
           local_keygen_succeeded=True), 1, "EXPOSED")
check(line(independent_remote_owner_evidence=True), 1, "self-assertion")
check(line(guest_ed25519_private_present=True,
           independent_remote_owner_evidence=True), 1, "EXPOSED")
check(line(guest_ed25519_private_present=1), 1, "mistyped")
check(line(guest_x25519_private_present="false"), 1, "mistyped")
check(line(local_keygen_succeeded=None), 1, "mistyped")
check(line(independent_remote_owner_evidence=0), 1, "mistyped")
check(line().replace('"guest_ed25519_private_present": false, ', ''), 1, "missing")
check(line() + line(), 1, "duplicate")
check("OWNER_CUSTODY_RESULT {bad}\n", 1, "malformed")
check("OBJECT_RESULT {\"sealed_get\":0}\n", 77, "BLOCKED")
print(f"PASS T-100 guest owner custody verifier: {checks} negative-control classifications")
