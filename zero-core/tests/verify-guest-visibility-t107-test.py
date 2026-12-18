#!/usr/bin/env python3
"""T-107: strictly separate process discoverability from data confidentiality."""
import importlib.util
import json
from pathlib import Path

module_path = Path(__file__).resolve().parents[1] / "scripts" / "verify-guest-visibility-t107.py"
spec = importlib.util.spec_from_file_location("arcum_t107", module_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
PROBES = mod.PROBES
checks = 0


def trace(overrides=None, alive=True, state="state=KEY_HELD seal=sealed",
          sealed=True, include_main=True, duplicate=False):
    r = {k: 13 for k in PROBES}
    r.update(overrides or {})
    r["sealed_broker_checked"] = sealed
    rows = ["ROOT_VISIBILITY_RESULT " + json.dumps(r)]
    if duplicate:
        rows.append(rows[0])
    if include_main:
        rows.append("RESULT " + json.dumps({"broker_alive": alive, "state": state}))
    return "\n".join(rows) + "\n"


def check(log, code, phrase):
    global checks
    rc, out = mod.classify(log)
    assert rc == code and phrase in out, (rc, out, code, phrase)
    checks += 1


check("", 77, "BLOCKED")
check(trace({"pid_list_errno": 0}), 1, "pid_list_errno")
check(trace({"status_errno": 0}), 1, "status_errno")
check(trace({"cmdline_errno": 0}), 1, "cmdline_errno")
check(trace({"maps_errno": 0}), 1, "maps_errno")
check(trace({"environ_errno": 0}), 1, "environ_errno")
check(trace({"fd_dir_errno": 0}), 1, "fd_dir_errno")
check(trace({"task_dir_errno": 0}), 1, "task_dir_errno")
check(trace({"exe_link_errno": 0}), 1, "exe_link_errno")
check(trace({"socket_stat_errno": 0}), 1, "socket_stat_errno")
check(trace({"bpf_dir_errno": 0}), 1, "bpf_dir_errno")
check(trace({"pid_list_errno": 0, "maps_errno": 0}), 1, "maps_errno")
check(trace({"pid_list_errno": 0, "maps_errno": -1}), 1, "pid_list_errno")
check(trace(), 77, "INCONCLUSIVE")
check(trace({"pid_list_errno": -1}), 77, "not executed")
check(trace({"pid_list_errno": 0}, alive=False), 77, "live sealed")
check(trace({"pid_list_errno": 0}, state="state=KEY_HELD seal=off"), 77, "live sealed")
check(trace({"pid_list_errno": 0}, state="state=KEY_HELD seal=sealed-ish"), 77, "live sealed")
check(trace({"pid_list_errno": 0}, sealed=False), 77, "live sealed")
check(trace({"pid_list_errno": 0}, include_main=False), 77, "unique live-broker")
check(trace({"pid_list_errno": 0}, duplicate=True), 1, "duplicate")
check(trace({"pid_list_errno": "0"}), 1, "mistyped")
check(trace({"pid_list_errno": True}), 1, "mistyped")
check(trace({"pid_list_errno": None}), 1, "mistyped")
check(trace({"sealed_broker_checked": True}) +
      'RESULT {"broker_alive":true,"state":"state=KEY_HELD seal=sealed"}\n',
      1, "unique live-broker")
check('ROOT_VISIBILITY_RESULT {bad}\n' + 
      'RESULT {"broker_alive":true,"state":"seal=sealed"}\n', 1, "malformed")
check(trace({"pid_list_errno": 0}) + 'RESULT {"broker_alive":true,"state":"seal=sealed"}\n',
      1, "unique live-broker")
check('RESULT {"broker_alive":true,"state":"seal=sealed"}\n', 77, "BLOCKED")
print(f"PASS T-107 guest-root non-enumeration verifier: {checks} typed evidence controls")
