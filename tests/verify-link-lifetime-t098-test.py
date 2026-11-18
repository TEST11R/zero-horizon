#!/usr/bin/env python3
"""Portable T-098 verifier negative controls. Does not boot a guest."""
import importlib.util
import json
from pathlib import Path

path = Path(__file__).resolve().parent.parent / "scripts" / "verify-link-lifetime-t098.py"
spec = importlib.util.spec_from_file_location("arcum_link_lifetime", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def line(verdict, **values):
    data = {
        "verdict": verdict,
        "preseal_ptrace_errno": 0,
        "sealed_ptrace_errno": 1,
        "owner_close_errno": 0,
        "post_close_ptrace_errno": 0,
        "link_lookup_errno": 2,
        "link_id": 9,
    }
    data.update(values)
    return "LINK_LIFETIME_RESULT " + json.dumps(data) + "\n"


def expect(log, expected_rc, phrase):
    rc, message = module.classify(log)
    assert rc == expected_rc and phrase in message, (rc, message, expected_rc, phrase)


expect("", 77, "BLOCKED")
expect(line("BLOCKED_SEAL_ARM", preseal_ptrace_errno=0), 77, "BLOCKED")
expect(line("BLOCKED_PRESEAL_PTRACE_DENIED", preseal_ptrace_errno=1), 77, "BLOCKED")
expect(line("EXPOSED_SEALED_PTRACE_ALLOWED", sealed_ptrace_errno=0), 1, "EXPOSED")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED"), 1, "EXPOSED")
expect(line("INCONCLUSIVE_AFTER_OWNER_FD_CLOSE", post_close_ptrace_errno=1), 77, "INCONCLUSIVE")
expect(line("INCONCLUSIVE_AFTER_OWNER_FD_CLOSE", post_close_ptrace_errno=0), 1, "inconsistent")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", post_close_ptrace_errno=1), 1, "inconsistent")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", owner_close_errno=5), 1, "inconsistent")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", preseal_ptrace_errno=1), 1, "preseal")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", sealed_ptrace_errno=0), 1, "baseline")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", sealed_ptrace_errno=3), 1, "baseline")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", link_id=0), 1, "missing LSM")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", link_id=True), 1, "numeric")
expect(line("ERROR_FORK"), 1, "malfunction")
expect(line("UNKNOWN"), 1, "unknown")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED") * 2, 1, "duplicate")
expect("LINK_LIFETIME_RESULT {not-json}\n", 1, "malformed")
print("PASS T-098 evidence verifier: 18 exposure/blocked/inconclusive/error controls")
