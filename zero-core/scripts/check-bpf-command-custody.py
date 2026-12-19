#!/usr/bin/env python3
"""Static regression guard for the production BPF command owner gate."""
from pathlib import Path
import re
import sys

source = Path(__file__).resolve().parents[1] / "src" / "seal.c"
text = source.read_text(encoding="utf-8")
start = text.find("static int build_bpf_cmd_deny(")
end = text.find("/* Once sealed, only the owner tgid may walk bpffs.", start)
if start < 0 or end < 0:
    raise SystemExit("FAIL: cannot locate build_bpf_cmd_deny()")
body = text[start:end]

# These eight commands intentionally remain denied even to the broker owner.
expected_deny_all = {34, 29, 28, 9, 5, 2, 3, 8}
# These twelve commands have explicit owner-check branches before the default.
expected_explicit_owner = {1, 4, 7, 11, 12, 13, 14, 15, 19, 23, 30, 31}
instructions = re.findall(r"out\[n\+\+\] = (.*?);", body)
branch_rows = []
for index, insn in enumerate(instructions):
    match = re.fullmatch(r"I_JEQ_IMM\(R6,\s*(\d+),\s*(\d+)\).*", insn)
    if match:
        branch_rows.append((int(match.group(1)), index, int(match.group(2))))
values = [value for value, _, _ in branch_rows]
if len(values) != len(set(values)):
    raise SystemExit("FAIL: duplicate BPF command branch")
if set(values) != expected_deny_all | expected_explicit_owner:
    raise SystemExit(f"FAIL: command branch drift: {sorted(set(values))}")
deny_index = next((i for i, insn in enumerate(instructions)
                   if insn.startswith("I_MOV64_IMM(R0, -1)")), -1)
owner_index = next((i for i, insn in enumerate(instructions)
                    if insn.startswith("I_CALL(BPF_FUNC_get_current_pid_tgid)")), -1)
if deny_index < 0 or owner_index < 0:
    raise SystemExit("FAIL: deny or owner instruction not found")
for value, index, offset in branch_rows:
    target = index + offset + 1
    if value in expected_deny_all and target != deny_index:
        raise SystemExit(f"FAIL: deny-all command {value} targets instruction {target}, expected {deny_index}")
    if value in expected_explicit_owner and target != owner_index:
        raise SystemExit(f"FAIL: owner command {value} targets instruction {target}, expected {owner_index}")
default_index = next((i for i, insn in enumerate(instructions)
                      if insn.startswith("I_JA(2)")), -1)
if default_index < 0 or default_index + 2 + 1 != owner_index:
    raise SystemExit("FAIL: unmatched commands do not jump to owner check")
allow_index = next((i for i, insn in enumerate(instructions)
                    if insn.startswith("I_MOV64_IMM(R0, 0)") and i > default_index), -1)
owner_match = next(((i, int(re.search(r",\s*(-?\d+)\)\s*$", insn).group(1)))
                    for i, insn in enumerate(instructions)
                    if insn.startswith("I_JEQ_REG(R0, R7,")), None)
if allow_index < 0 or owner_match is None or owner_match[0] + owner_match[1] + 1 != allow_index:
    raise SystemExit("FAIL: matching owner pid_tgid does not reach explicit allow return")
if "I_LD_MAP_FD_LO(R1, owner_tid_fd)" not in body:
    raise SystemExit("FAIL: exact pid_tgid owner map lookup missing")
if "I_RSH64_IMM(R0, 32)" in body:
    raise SystemExit("FAIL: BPF command owner comparison was weakened to TGID-only")
if "I_LDX_DW(R0, R0, 0)" not in body:
    raise SystemExit("FAIL: owner pid_tgid value is not loaded as 64-bit")
seal = text
if "g_owner_tid_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 1, BPF_F_RDONLY_PROG)" not in seal:
    raise SystemExit("FAIL: exact owner pid_tgid map must have an 8-byte value")
if "build_bpf_cmd_deny(ins, 64, g_sealed_fd, g_owner_tid_fd)" not in seal:
    raise SystemExit("FAIL: production BPF hook is not wired to exact owner map")
if "g_owner_pid_tgid = owner;" not in seal:
    raise SystemExit("FAIL: exact owner pid_tgid is not pinned at seal initialization")
if "current_owner != g_owner_pid_tgid" not in seal:
    raise SystemExit("FAIL: arm does not enforce same owner thread as initialization")
if "bpf_map_freeze(g_owner_tid_fd)" not in seal:
    raise SystemExit("FAIL: exact owner pid_tgid map is not frozen before sealing")
arm_start = seal.find("int arcum_seal_arm(void)")
if arm_start < 0:
    raise SystemExit("FAIL: arcum_seal_arm() not found")
arm = seal[arm_start:]
owner_guard = arm.find("current_owner != g_owner_pid_tgid")
revocation = arm.find("revoke_foreign_bpf_links()")
owner_freeze = arm.find("bpf_map_freeze(g_owner_tid_fd)")
sealed_publish = arm.find("bpf_map_update(g_sealed_fd, &sealed_key, &one, 0)")
if owner_guard < 0 or revocation < 0 or owner_guard > revocation:
    raise SystemExit("FAIL: arm thread identity is not checked before revocation/arming side effects")
if owner_freeze < 0 or sealed_publish < 0 or owner_freeze > sealed_publish:
    raise SystemExit("FAIL: exact owner map is not frozen before sealed=1 publication")
if "static int current_pid_tgid(uint64_t *out)" not in seal:
    raise SystemExit("FAIL: checked pid_tgid acquisition helper missing")
print("PASS production BPF command policy: 8 explicit deny-all, 28 exact-pid_tgid owner-mediated, 0 default-allow")
