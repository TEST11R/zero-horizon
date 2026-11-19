#!/usr/bin/env python3
"""T-117: source-independent negative controls, never execute guest BPF."""
import importlib.util
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("arcum_t117", root / "scripts/verify-root-discovery-t117.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
checks = 0


def log(probes=None, flags=None, inventory=None, attack=None):
    p = dict(checked=True, protected_child_alive=True, separate_root_process=True,
             fresh_exec_process=True, observer_fd_clean=True,
             preseal_root_checked=True,
             preseal_pid_enum_errno=0, preseal_status_read_errno=0,
             preseal_task_dir_errno=0, preseal_fd_dir_errno=0,
             preseal_exe_link_errno=0,
             pid_enum_errno=13, status_read_errno=13, task_dir_errno=13,
             fd_dir_errno=13, exe_link_errno=13, pin_dir_enum_errno=13,
             known_pin_open_errno=13, link_list_errno=13, link_open_errno=-1,
             arcum_pin_names_found=0)
    p.update(probes or {})
    p.update(flags or {})
    inv = dict(before_checked=True, after_checked=True,
               before_ids=list(range(1,9)), after_ids=list(range(1,9)),
               after_errno=[0]*8, after_program_ids=list(range(1,9)))
    inv.update(inventory or {})
    a = dict(preseal_ptrace_errno=0, sealed_ptrace_errno=1,
             owner_close_errno=0, post_ptrace_errno=1,
             post_lookup_errno=0, post_kill_lookup_errno=0,
             verdict="RETAINED_ATTACKS_DENIED")
    a.update(attack or {})
    return ("LINK_RETAIN_RESULT " + json.dumps(a) + "\n" +
            "LINK_INVENTORY_RESULT " + json.dumps(inv) + "\n" +
            "ROOT_DISCOVERY_RESULT " + json.dumps(p) + "\n")


def test(serial, expected, phrase):
    global checks
    rc, msg = mod.classify(serial)
    assert rc == expected and phrase in msg, (rc, msg, expected, phrase)
    checks += 1


test("", 77, "BLOCKED")
test(log(), 77, "INCONCLUSIVE")
for name in mod.FIELDS:
    probes={name:0}
    if name=="link_list_errno": probes["link_open_errno"]=0
    if name=="link_open_errno": probes["link_list_errno"]=0
    test(log(probes=probes), 1, name)
test(log(probes={"pin_dir_enum_errno":0,"arcum_pin_names_found":8}),1,"arcum_pin_names_found=8")
test(log(probes={"status_read_errno":0, "task_dir_errno":-1}),1,"status_read_errno")
test(log(flags={"checked":False},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(flags={"separate_root_process":False},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(flags={"fresh_exec_process":False},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(flags={"observer_fd_clean":False},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(flags={"preseal_root_checked":False},probes={"pid_enum_errno":0}),77,"BLOCKED")
for name in mod.PRE_FIELDS:
    test(log(probes={name:13, "status_read_errno":0}),77,"BLOCKED")
test(log(probes={"preseal_status_read_errno":True}),1,"typed")
test(log(probes={"observer_fd_clean":"true"}),1,"typed")
test(log(probes={"preseal_root_checked":1}),1,"typed")
test(log(probes={"known_pin_open_errno":0}),1,"known_pin_open_errno")
test(log(probes={"link_list_errno":0,"link_open_errno":0}),1,"link_list_errno")
test(log(probes={"link_list_errno":0,"link_open_errno":13}),1,"link_list_errno")
test(log(probes={"link_list_errno":0,"link_open_errno":-1}),1,"contradictory")
test(log(probes={"link_list_errno":13,"link_open_errno":0}),1,"contradictory")
test(log(probes={"known_pin_open_errno":-2}),1,"negative errno")
test(log(probes={"known_pin_open_errno":True}),1,"typed")
test(log(flags={"protected_child_alive":False},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(attack={"owner_close_errno":13},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(attack={"sealed_ptrace_errno":0},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(attack={"post_ptrace_errno":0},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(attack={"post_lookup_errno":2},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(inventory={"after_ids":[1,2,3,4,5,6,7,10]},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(inventory={"after_errno":[13]*8},probes={"pid_enum_errno":0}),77,"BLOCKED")
test(log(probes={"pid_enum_errno":-1}),77,"not all executed")
test(log(probes={"status_read_errno":True}),1,"typed")
test(log(probes={"arcum_pin_names_found":9}),1,"impossible")
test(log(probes={"arcum_pin_names_found":-1}),1,"impossible")
test(log(inventory={"after_ids":[1,2,3]}),1,"corroboration")
test(log(attack={"preseal_ptrace_errno":True}),1,"typed")
test(log().replace("ROOT_DISCOVERY_RESULT", "MISSING_RESULT"),77,"BLOCKED")
test(log()+log(),1,"duplicate")
test(log().replace('ROOT_DISCOVERY_RESULT {','ROOT_DISCOVERY_RESULT {bad'),1,"malformed")
test(log(inventory={"after_program_ids":[0]*8},probes={"status_read_errno":0}),77,"BLOCKED")
print(f"PASS T-117 root process and bpffs enumeration evidence: {checks} controls")
