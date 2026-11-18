#!/usr/bin/env python3
"""T-099 classifier regression: expected exposure is NOT a security pass."""
import importlib.util
import json
from pathlib import Path

p = Path(__file__).resolve().parents[1] / "scripts" / "verify-link-pin-t099.py"
spec = importlib.util.spec_from_file_location("arcum_t099", p)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
checks = 0


def record(verdict, **changes):
    values = dict(verdict=verdict, preseal_ptrace_errno=0,
                  sealed_ptrace_errno=1, pin_errno=0, owner_close_errno=0,
                  pinned_ptrace_errno=1, pinned_link_lookup_errno=0,
                  attacker_unpin_errno=0, post_unpin_ptrace_errno=0,
                  preseal_signal_errno=0, sealed_signal_errno=1,
                  pinned_signal_errno=1, post_unpin_signal_errno=1,
                  post_unpin_link_lookup_errno=2, link_id=91,
                  kill_link_id=92, pinned_kill_link_lookup_errno=0,
                  post_unpin_kill_link_lookup_errno=0)
    values.update(changes)
    return "LINK_PIN_RESULT " + json.dumps(values) + "\n"


def check(output, code, text):
    global checks
    result, msg = m.classify(output)
    assert result == code and text in msg, (result, msg, code, text)
    checks += 1


check("", 77, "BLOCKED")
check(record("BLOCKED_MISSING_DISPOSABLE_BOOT_FLAG"), 77, "BLOCKED")
check(record("BLOCKED_BPFFS_MOUNT"), 77, "BLOCKED")
check(record("BLOCKED_LINK_PIN", pin_errno=95), 77, "BLOCKED")
check(record("BLOCKED_GUEST_ROOT_UNPIN", attacker_unpin_errno=1), 77, "BLOCKED")
check(record("ERROR_FORK"), 1, "malfunction")
check(record("EXPOSED_SEALED_PTRACE_ALLOWED", sealed_ptrace_errno=0), 1, "EXPOSED")
check(record("EXPOSED_SEALED_PTRACE_ALLOWED", sealed_ptrace_errno=1), 1, "inconsistent")
check(record("EXPOSED_PIN_NOT_RETAINED", pinned_ptrace_errno=0), 1, "EXPOSED")
check(record("EXPOSED_PIN_NOT_RETAINED", pinned_link_lookup_errno=2), 1, "inconsistent")
check(record("EXPOSED_PIN_NOT_RETAINED"), 1, "inconsistent")
check(record("EXPOSED_ROOT_UNPINNED_LINKS"), 1, "EXPOSED")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", attacker_unpin_errno=1), 1, "inconsistent")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", post_unpin_ptrace_errno=1), 1, "inconsistent")
check(record("INCONCLUSIVE_AFTER_GUEST_ROOT_UNPIN", post_unpin_ptrace_errno=1), 1, "masks")
check(record("INCONCLUSIVE_AFTER_GUEST_ROOT_UNPIN"), 1, "masks")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", link_id=0), 1, "link ID")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", preseal_ptrace_errno=1), 1, "preseal")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", sealed_ptrace_errno=22), 1, "baseline")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", pin_errno=1), 1, "baseline")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", owner_close_errno=1), 1, "baseline")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", pinned_ptrace_errno=0), 1, "pinned-state")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", pinned_link_lookup_errno=2), 1, "lookup not established")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", link_id=True), 1, "numeric")
check(record("UNKNOWN"), 1, "unknown")
check(record("EXPOSED_ROOT_UNPINNED_LINKS") * 2, 1, "multiple")
check("LINK_PIN_RESULT {broken}\n", 1, "malformed")
check(record("EXPOSED_PIN_LINK_MISSING_OTHER_POLICY", pinned_link_lookup_errno=2), 1, "EXPOSED")
check(record("EXPOSED_PIN_LINK_MISSING_OTHER_POLICY", pinned_link_lookup_errno=1), 1, "inconsistent")
check(record("EXPOSED_LINK_REMOVED_OTHER_PTRACE_BARRIER", post_unpin_ptrace_errno=13), 1, "EXPOSED")
check(record("EXPOSED_LINK_REMOVED_OTHER_PTRACE_BARRIER", post_unpin_link_lookup_errno=1), 1, "inconsistent")
check(record("EXPOSED_LINK_REMOVED_OTHER_PTRACE_BARRIER", post_unpin_ptrace_errno=3), 1, "inconsistent")
check(record("INCONCLUSIVE_LINK_REMAINS_ATTACHED", post_unpin_link_lookup_errno=0, post_unpin_ptrace_errno=1), 77, "INCONCLUSIVE")
check(record("INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE", post_unpin_link_lookup_errno=13, post_unpin_ptrace_errno=1), 77, "INCONCLUSIVE")
check(record("INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE", post_unpin_link_lookup_errno=2), 1, "inconsistent")
check(record("INCONCLUSIVE_LINK_REMAINS_ATTACHED", post_unpin_link_lookup_errno=2), 1, "inconsistent")
check(record("INCONCLUSIVE_AFTER_GUEST_ROOT_UNPIN", post_unpin_link_lookup_errno=0, post_unpin_ptrace_errno=1), 77, "INCONCLUSIVE")
check(record("EXPOSED_SEALED_SIGNAL_ALLOWED", sealed_signal_errno=0), 1, "EXPOSED")
check(record("EXPOSED_SEALED_SIGNAL_ALLOWED", sealed_signal_errno=1), 1, "inconsistent")
check(record("EXPOSED_PIN_SIGNAL_NOT_RETAINED", pinned_signal_errno=0), 1, "EXPOSED")
check(record("EXPOSED_PIN_SIGNAL_NOT_RETAINED", pinned_signal_errno=1), 1, "inconsistent")
check(record("EXPOSED_SIGNAL_AFTER_GUEST_ROOT_UNPIN", post_unpin_signal_errno=0, post_unpin_ptrace_errno=1), 1, "EXPOSED")
check(record("EXPOSED_SIGNAL_AFTER_GUEST_ROOT_UNPIN", post_unpin_signal_errno=1), 1, "inconsistent")
check(record("INCONCLUSIVE_LINK_REMAINS_ATTACHED", preseal_signal_errno=1), 1, "positive control")
check(record("INCONCLUSIVE_LINK_REMAINS_ATTACHED", sealed_signal_errno=0), 1, "sealed SIGUSR1")
check(record("INCONCLUSIVE_LINK_REMAINS_ATTACHED", pinned_signal_errno=3), 1, "pinned SIGUSR1")
check(record("INCONCLUSIVE_LINK_REMAINS_ATTACHED", post_unpin_signal_errno=0), 1, "post-unpin signal")
check(record("EXPOSED_PIN_KILL_LINK_MISSING_OTHER_POLICY", pinned_kill_link_lookup_errno=2), 1, "EXPOSED")
check(record("EXPOSED_PIN_KILL_LINK_MISSING_OTHER_POLICY", pinned_kill_link_lookup_errno=0), 1, "inconsistent")
check(record("EXPOSED_KILL_LINK_REMOVED_OTHER_SIGNAL_BARRIER", post_unpin_ptrace_errno=1, post_unpin_link_lookup_errno=0, post_unpin_kill_link_lookup_errno=2), 1, "EXPOSED")
check(record("EXPOSED_KILL_LINK_REMOVED_OTHER_SIGNAL_BARRIER", post_unpin_ptrace_errno=1, post_unpin_link_lookup_errno=0, post_unpin_kill_link_lookup_errno=0), 1, "inconsistent")
check(record("EXPOSED_KILL_LINK_REMOVED_OTHER_SIGNAL_BARRIER", post_unpin_ptrace_errno=1, post_unpin_signal_errno=0, post_unpin_kill_link_lookup_errno=2), 1, "missing post-unpin")
check(record("INCONCLUSIVE_LINK_REMAINS_ATTACHED", post_unpin_ptrace_errno=1, post_unpin_link_lookup_errno=0, post_unpin_kill_link_lookup_errno=2), 1, "inconsistent")
check(record("INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE", post_unpin_ptrace_errno=1, post_unpin_link_lookup_errno=0, post_unpin_kill_link_lookup_errno=13), 77, "INCONCLUSIVE")
check(record("INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE", post_unpin_ptrace_errno=1, post_unpin_link_lookup_errno=0, post_unpin_kill_link_lookup_errno=2), 1, "inconsistent")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", kill_link_id=91), 1, "separate kill-hook")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", kill_link_id=0), 1, "separate kill-hook")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", pinned_kill_link_lookup_errno=2), 1, "BOTH")
check(record("EXPOSED_ROOT_UNPINNED_LINKS", pinned_kill_link_lookup_errno=True), 1, "numeric")
print(f"PASS T-099 pin/unpin evidence evaluator: {checks} adversarial classifications")
