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
    raise SystemExit("FAIL: matching owner TGID does not reach explicit allow return")
if "I_LD_MAP_FD_LO(R1, owner_fd)" not in body:
    raise SystemExit("FAIL: owner map lookup missing")
print("PASS production BPF command policy: 8 explicit deny-all, 28 owner-mediated, 0 default-allow")
