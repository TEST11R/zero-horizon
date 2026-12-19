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

# Guard the exact verifier failure fixed on Oracle 1017: build_getattr_deny's
# early allow branches must land on MOV64 R0,0, not the following EXIT.
getattr_start = seal.find("static int build_getattr_deny(")
getattr_end = seal.find("/* ---- Public API ---- */", getattr_start)
if getattr_start < 0 or getattr_end < 0:
    raise SystemExit("FAIL: build_getattr_deny() not found")
getattr_body = seal[getattr_start:getattr_end]
getattr_insns = re.findall(r"out\[n\+\+\] = (.*?);", getattr_body)
getattr_allow = next((i for i, insn in enumerate(getattr_insns)
                      if insn.startswith("I_MOV64_IMM(R0, 0)")), -1)
getattr_branches = []
for i, insn in enumerate(getattr_insns):
    m = re.fullmatch(r"I_JEQ_IMM\(R0,\s*0,\s*(\d+)\).*", insn)
    if m: getattr_branches.append(i + int(m.group(1)) + 1)
    m = re.fullmatch(r"I_JNE_IMM\(R0,\s*1,\s*(\d+)\).*", insn)
    if m: getattr_branches.append(i + int(m.group(1)) + 1)
early_allow_targets = [target for index, target in enumerate(getattr_branches) if index < 2]
if getattr_allow < 0 or len(getattr_branches) != 3 or early_allow_targets != [getattr_allow, getattr_allow]:
    raise SystemExit("FAIL: getattr early allow branches do not target R0=0")
if "btf_member_offset_in_type" not in seal or "BTF_KIND_UNION" not in seal or "name[0] == '\\0'" not in seal:
    raise SystemExit("FAIL: BTF anonymous struct/union member traversal missing")

kill_start = seal.find("static int build_kill_prog(")
kill_end = seal.find("/* Return -EPERM once the sealed flag is 1", kill_start)
if kill_start < 0 or kill_end < 0:
    raise SystemExit("FAIL: dedicated task_kill policy builder missing")
kill_body = seal[kill_start:kill_end]
for required in ("owner_tid_fd", "I_LDX_W(R9, R1, 16)", "I_JEQ_IMM(R9, 9", "I_JEQ_IMM(R9, 15"):
    if required not in kill_body:
        raise SystemExit(f"FAIL: task_kill policy missing {required}")
if "kill_jumps_valid(ins, nk)" not in seal:
    raise SystemExit("FAIL: task_kill branch-target selfcheck missing")
if seal.count('strstr(target, "bpf_link")') != 2 or seal.count('strstr(target, "bpf-link")') != 2:
    raise SystemExit("FAIL: x86/AArch64 foreign BPF-link FD discovery must accept both kernel spellings")
arm64 = seal[seal.find("#elif defined(__aarch64__)"):seal.find("#else\n/* Unsupported architectures")]
for required in ("0xc00000b7u", "434", "438", "129", "130", "131", "424", "PR_SET_NO_NEW_PRIVS", "PTRACE_GETREGSET"):
    if required not in arm64:
        raise SystemExit(f"FAIL: AArch64 blindfold/revocation path missing {required}")
print("PASS production BPF policy: 8 deny-all, 28 exact-pid_tgid owner-mediated, 0 default-allow; getattr/BTF, task_kill, and AArch64 blindfold checks pass")
