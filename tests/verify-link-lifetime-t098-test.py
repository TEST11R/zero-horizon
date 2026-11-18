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
        "preseal_signal_errno": 0,
        "sealed_signal_errno": 1,
        "post_close_signal_errno": 1,
        "pre_close_link_lookup_errno": 0,
        "link_lookup_errno": 2,
        "link_id": 9,
        "kill_link_id": 10,
        "pre_close_kill_link_lookup_errno": 0,
        "post_close_kill_link_lookup_errno": 0,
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
expect(line("INCONCLUSIVE_AFTER_OWNER_FD_CLOSE", post_close_ptrace_errno=1), 1, "masks")
expect(line("INCONCLUSIVE_AFTER_OWNER_FD_CLOSE", post_close_ptrace_errno=0), 1, "masks")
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
expect(line("EXPOSED_LINK_GONE_OTHER_PTRACE_BARRIER", post_close_ptrace_errno=1), 1, "EXPOSED")
expect(line("EXPOSED_LINK_GONE_OTHER_PTRACE_BARRIER", post_close_ptrace_errno=3), 1, "inconsistent")
expect(line("EXPOSED_LINK_GONE_OTHER_PTRACE_BARRIER", link_lookup_errno=1), 1, "inconsistent")
expect(line("INCONCLUSIVE_LINK_STILL_REFERENCED", link_lookup_errno=0, post_close_ptrace_errno=1), 77, "INCONCLUSIVE")
expect(line("INCONCLUSIVE_LINK_STILL_REFERENCED", link_lookup_errno=2), 1, "inconsistent")
expect(line("INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE", link_lookup_errno=1, post_close_ptrace_errno=1), 77, "INCONCLUSIVE")
expect(line("INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE", link_lookup_errno=2, post_close_ptrace_errno=1), 1, "inconsistent")
expect(line("INCONCLUSIVE_AFTER_OWNER_FD_CLOSE", link_lookup_errno=0, post_close_ptrace_errno=13), 77, "INCONCLUSIVE")
expect(line("INCONCLUSIVE_LINK_STILL_REFERENCED", link_lookup_errno=0, post_close_ptrace_errno=3), 1, "inconsistent")
expect(line("BLOCKED_PRE_CLOSE_LINK_LOOKUP", pre_close_link_lookup_errno=13), 77, "BLOCKED")
expect(line("EXPOSED_LINK_GONE_OTHER_PTRACE_BARRIER", pre_close_link_lookup_errno=13, post_close_ptrace_errno=1), 1, "not proven")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", pre_close_link_lookup_errno=-1), 1, "not proven")
expect(line("INCONCLUSIVE_LINK_STILL_REFERENCED", link_lookup_errno=0, post_close_ptrace_errno=1, pre_close_link_lookup_errno=-1), 1, "not proven")
expect(line("EXPOSED_SEALED_SIGNAL_ALLOWED", sealed_signal_errno=0), 1, "EXPOSED")
expect(line("EXPOSED_SEALED_SIGNAL_ALLOWED", sealed_signal_errno=1), 1, "inconsistent")
expect(line("EXPOSED_SIGNAL_AFTER_OWNER_LINK_LOSS", post_close_signal_errno=0, post_close_ptrace_errno=1), 1, "EXPOSED")
expect(line("EXPOSED_SIGNAL_AFTER_OWNER_LINK_LOSS", post_close_signal_errno=13), 1, "inconsistent")
expect(line("EXPOSED_LINK_GONE_OTHER_PTRACE_BARRIER", post_close_signal_errno=0, post_close_ptrace_errno=1), 1, "missing post-close signal")
expect(line("INCONCLUSIVE_LINK_STILL_REFERENCED", preseal_signal_errno=13), 1, "positive control")
expect(line("INCONCLUSIVE_LINK_STILL_REFERENCED", sealed_signal_errno=0), 1, "sealed signal")
expect(line("INCONCLUSIVE_LINK_STILL_REFERENCED", post_close_signal_errno=3), 1, "post-close signal")
expect(line("EXPOSED_KILL_LINK_GONE_OTHER_SIGNAL_BARRIER", link_lookup_errno=0, post_close_ptrace_errno=1, post_close_kill_link_lookup_errno=2), 1, "EXPOSED")
expect(line("EXPOSED_KILL_LINK_GONE_OTHER_SIGNAL_BARRIER", link_lookup_errno=0, post_close_ptrace_errno=1, post_close_kill_link_lookup_errno=0), 1, "inconsistent")
expect(line("EXPOSED_KILL_LINK_GONE_OTHER_SIGNAL_BARRIER", link_lookup_errno=0, post_close_ptrace_errno=1, post_close_signal_errno=0, post_close_kill_link_lookup_errno=2), 1, "missing post-close")
expect(line("INCONCLUSIVE_LINK_STILL_REFERENCED", link_lookup_errno=0, post_close_ptrace_errno=1, post_close_kill_link_lookup_errno=2), 1, "inconsistent")
expect(line("INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE", link_lookup_errno=0, post_close_ptrace_errno=1, post_close_kill_link_lookup_errno=13), 77, "INCONCLUSIVE")
expect(line("INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE", link_lookup_errno=0, post_close_ptrace_errno=1, post_close_kill_link_lookup_errno=2), 1, "inconsistent")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", kill_link_id=9), 1, "separate kill-hook")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", pre_close_kill_link_lookup_errno=13), 1, "BOTH")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", kill_link_id=0), 1, "separate kill-hook")
expect(line("EXPOSED_OWNER_LINK_FDS_CLOSED", kill_link_id=True), 1, "numeric")
print("PASS T-098 evidence verifier: 49 exposure/blocked/inconclusive/error controls")
