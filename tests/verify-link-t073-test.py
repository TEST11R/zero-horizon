#!/usr/bin/env python3
"""Portable negative controls for BPF link outcome classification."""
import importlib.util
import json
from pathlib import Path

path = Path(__file__).resolve().parent.parent / "scripts" / "verify-link-t073.py"
spec = importlib.util.spec_from_file_location("arcum_link_verifier", path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def record(verdict, **kwargs):
    fields = {"verdict": verdict, "errno": 0,
              "initial_ptrace": 1, "post_detach_ptrace": -1, "link_id": 42}
    fields.update(kwargs)
    return "LINK_RESULT " + json.dumps(fields) + "\n"

def expect(data, rc, term):
    actual, msg = m.classify(data)
    assert actual == rc and term in msg, (rc, actual, term, msg)

expect("", 77, "BLOCKED")
expect(record("BLOCKED_SEAL_ARM"), 77, "BLOCKED")
expect(record("BLOCKED_PREEXISTING_PTRACE_DENIAL"), 77, "BLOCKED")
expect(record("BLOCKED_MISSING_DISPOSABLE_KERNEL_BOOT_FLAG"), 77, "BLOCKED")
expect(record("DETACH_DENIED_OR_UNSUPPORTED", errno=1), 77, "INCONCLUSIVE")
expect(record("DETACH_AND_UPDATE_DENIED", errno=95, post_detach_ptrace=1), 77, "OBSERVED")
expect(record("DETACH_AND_UPDATE_DENIED", errno=95, post_detach_ptrace=0), 1, "FAIL")
expect(record("EXPOSED_ROOT_REPLACED_PTRACE_LSM", post_detach_ptrace=0), 1, "EXPOSED")
expect(record("EXPOSED_ROOT_DETACHED_PTRACE_LSM", post_detach_ptrace=0), 1, "EXPOSED")
expect(record("DETACHED_BUT_OTHER_PTRACE_BARRIER"), 1, "EXPOSED")
expect(record("FAIL_PROTECTION_ALREADY_BYPASSED"), 1, "EXPOSED")
expect(record("ERROR_FORK"), 1, "FAIL")
expect(record("UNEXPECTED"), 1, "unknown")
expect(record("EXPOSED_ROOT_DETACHED_PTRACE_LSM", link_id=0), 1, "inconsistent")
expect(record("EXPOSED_ROOT_DETACHED_PTRACE_LSM", post_detach_ptrace=1), 1, "inconsistent")
expect(record("BLOCKED_SEAL_ARM", errno=True), 1, "malformed")
expect(record("BLOCKED_SEAL_ARM") + record("BLOCKED_SEAL_ARM"), 1, "duplicate")
expect('LINK_RESULT {"verdict":bad}\n', 1, "malformed")
print("PASS T-073 link evaluator: EXPOSED failures and missing/BLOCKED controls")
