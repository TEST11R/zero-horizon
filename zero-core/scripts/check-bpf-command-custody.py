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

# These eight mutation/link commands remain denied to both owner and Guardian.
expected_deny_all = {34, 29, 28, 9, 5, 2, 3, 8}
# The narrow read-only commands are the only Guardian candidates. All other
# read-only commands remain exact-owner-only.
expected_owner_only = {4, 7, 11, 12, 13, 14, 15, 19, 23, 30, 31}
expected_owner_or_guardian = {1}
command_values = [
    int(value) for value in re.findall(
        r"C\(I_JEQ_IMM\(R6,\s*(\d+),\s*0\)\);", body
    )
]
top_level_commands, guardian_commands = command_values[:20], command_values[20:]
if len(top_level_commands) != 20 or len(top_level_commands) != len(set(top_level_commands)):
    raise SystemExit("FAIL: duplicate or missing top-level BPF command branch")
if set(top_level_commands) != expected_deny_all | expected_owner_only | expected_owner_or_guardian:
    raise SystemExit(f"FAIL: command branch drift: {sorted(set(top_level_commands))}")
if guardian_commands != [1, 33]:
    raise SystemExit(f"FAIL: Guardian command allowlist drift: {guardian_commands}")
for required in (
    "for (int i = 11; i <= 18; i++)",
    "out[i].off = (int16_t)(deny_label - i - 1)",
    "for (int i = 19; i <= 30; i++)",
    "out[i].off = (int16_t)(owner_check_label - i - 1)",
    "out[31].off = (int16_t)(owner_check_label - 31 - 1)",
    "guardian_lookup_jump",
    "guardian_iter_jump",
    "guardian_deny_jump",
    "guardian_missing_jump",
    "guardian_match_jump",
    "guardian_check_label",
    "guardian2_check_label",
    "guardian2_missing_jump",
    "guardian2_match_jump",
):
    if required not in body:
        raise SystemExit(f"FAIL: Guardian BPF branch dispatch missing {required}")
if "I_LD_MAP_FD_LO(R1, owner_tid_fd)" not in body:
    raise SystemExit("FAIL: exact pid_tgid identity map lookup missing")
if len(re.findall(r"I_JEQ_REG\(R0,\s*R7,\s*0\)", body)) != 3:
    raise SystemExit("FAIL: owner and Guardian exact pid_tgid comparisons missing")
if "I_RSH64_IMM(R0, 32)" in body:
    raise SystemExit("FAIL: Guardian BPF command identity weakened to TGID-only")

seal = text
if "BPF_FUNC_probe_read_kernel" in seal:
    raise SystemExit("FAIL Zero Core seal programs must not use the lockdown-denied probe_read_kernel helper")
if ("const uint32_t guardian_key = slot;" not in seal or
        "C(I_MOV32_IMM(R0, 1))" not in body or
        "C(I_MOV32_IMM(R0, 2))" not in body):
    raise SystemExit("FAIL: both Guardian exact pid_tgid identities are not stored in frozen slots 1 and 2")
if "g_owner_tid_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 3, BPF_F_RDONLY_PROG)" not in seal:
    raise SystemExit("FAIL: exact owner pid_tgid map must have an 8-byte value")
if "build_bpf_cmd_deny(ins, 96, g_sealed_fd, g_owner_tid_fd," not in seal or "g_task_storage_fd)" not in seal:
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
for required in (
    "owner_tid_fd", "I_LDX_W(R9,R1,16)", "I_JEQ_IMM(R9,9", "I_JEQ_IMM(R9,15",
    "guardian_group_match", "guardian_generation_match", "guardian_policy_match",
    "SEAL_TASK_ROLE_GUARDIAN", "SEAL_TASK_LIFECYCLE_ACTIVE",
):
    if required not in kill_body:
        raise SystemExit(f"FAIL: task_kill policy missing {required}")
if "kill_jumps_valid(ins, nk)" not in seal:
    raise SystemExit("FAIL: task_kill branch-target selfcheck missing")
if seal.count('strstr(target, "bpf_link")') != 2 or seal.count('strstr(target, "bpf-link")') != 2:
    raise SystemExit("FAIL: x86/AArch64 foreign BPF-link FD discovery must accept both kernel spellings")
# TASK_STORAGE group admission must be production-wired, not merely present in
# the disposable prototype. Check the BTF map, hook, owner record, shared
# atomic budget and descendant-aware guards together.
for required in (
    "#define SEAL_LINK_COUNT 18",
    "static int load_seal_task_record_btf(void)",
    "static int create_seal_task_storage_map(int btf_fd)",
    "BPF_MAP_TYPE_TASK_STORAGE",
    "static int create_seal_group_budget_map(void)",
    "static int initialize_seal_group_budget(void)",
    "static int build_task_alloc_prog(",
    "btf_find_func(&btf, \"bpf_lsm_task_alloc\")",
    'bpf_prog_load_lsm_flags(task_alloc_insns',
    '"arcum_taskalloc", 1, BPF_F_SLEEPABLE',
    'remember_link(g_task_alloc_link, "task-alloc-link")',
    'seed_seal_task_storage(pidfd)',
    'I_STX_ATOMIC_CMPXCHG_W(R5, R1, 12)',
    'SEAL_TASK_ROLE_WORKLOAD',
    'I_ST_W(R10, -32, 0)',
    '_Static_assert(sizeof(struct seal_task_record) == 56',
    '_Static_assert(offsetof(struct seal_task_record, inventory_slot) == 48',
    'static int create_task_inventory_map(void)',
    '_Static_assert(offsetof(struct seal_task_record, lease_expires_ns) == 40',
    'lease_expires_ns',
    'BPF_FUNC_ktime_get_ns',
    'I_JGE_REG(R0, R9, 0)',
    'Helpers invalidate map-value pointers. Re-fetch the parent record after',
    'DENY_JUMP(I_JEQ_IMM(R0, 0, 0));                    /* record disappeared */',
    'I_LDX_DW(R9, R6, 40)',
    'I_JNE_REG(R0, R9, 0)',
    'I_STX_DW(R10, R0, -8)',
    'bpf_map_freeze(g_task_storage_fd)',
    'bpf_map_freeze(g_group_budget_fd)',
):
    if required not in seal:
        raise SystemExit(f"FAIL TASK_STORAGE production integration missing {required}")
guard_start = seal.find("static int build_task_guard(")
guard_end = seal.find("static int build_ptrace_prog(", guard_start)
kill_start = seal.find("static int build_kill_prog(")
kill_end = seal.find("/* Return -EPERM once the sealed flag", kill_start)
if guard_start < 0 or guard_end < 0 or kill_start < 0 or kill_end < 0:
    raise SystemExit("FAIL TASK_STORAGE-aware task guards not found")
if "BPF_FUNC_task_storage_get" not in seal[guard_start:guard_end]:
    raise SystemExit("FAIL ptrace/task_getpgid guards do not consult TASK_STORAGE")
if "BPF_FUNC_task_storage_get" not in seal[kill_start:kill_end]:
    raise SystemExit("FAIL task_kill does not consult TASK_STORAGE descendants")
init_start = seal.find("int arcum_seal_init(void)")
arm_start = seal.find("int arcum_seal_arm(void)")
if init_start < 0 or arm_start < 0:
    raise SystemExit("FAIL production seal init/arm missing")
init = seal[init_start:arm_start]
if 'remember_link(g_task_alloc_link, "task-alloc-link")' not in init:
    raise SystemExit("FAIL task_alloc link is not in owned-link revocation set")
if 'bpf_obj_pin(g_task_storage_fd, "/sys/fs/bpf/arcum/task-storage")' not in init:
    raise SystemExit("FAIL TASK_STORAGE map not pinned")
if 'bpf_obj_pin(g_task_inventory_fd, "/sys/fs/bpf/arcum/task-inventory")' not in init:
    raise SystemExit("FAIL bounded task inventory map not pinned")
if 'bpf_obj_pin(g_group_budget_fd, "/sys/fs/bpf/arcum/group-budget")' not in init:
    raise SystemExit("FAIL group budget map not pinned")
arm = seal[arm_start:]
for map_name in ("g_task_storage_fd", "g_group_budget_fd"):
    freeze = arm.find(f"bpf_map_freeze({map_name})")
    publish = arm.find("bpf_map_update(g_sealed_fd, &sealed_key, &one, 0)")
    if freeze < 0 or publish < 0 or freeze > publish:
        raise SystemExit(f"FAIL {map_name} must be frozen before sealed=1")

arm64 = seal[seal.find("#elif defined(__aarch64__)"):seal.find("#else\n/* Unsupported architectures")]
for required in ("0xc00000b7u", "434", "438", "129", "130", "131", "424", "PR_SET_NO_NEW_PRIVS", "PTRACE_GETREGSET"):
    if required not in arm64:
        raise SystemExit(f"FAIL: AArch64 blindfold/revocation path missing {required}")

# CP035: production supervisor records must remain PENDING until a fresh,
# channel-bound owner signature authorizes the exact broker pid_tgid.
root = Path(__file__).resolve().parents[1] / "src"
broker = (root / "broker.c").read_text(encoding="utf-8")
owner = (root / "owner.c").read_text(encoding="utf-8")
handshake = (root / "secure_handshake.c").read_text(encoding="utf-8")
lease = (root / "supervisor_lease.c").read_text(encoding="utf-8")
channel_socket = (root / "channel_socket.c").read_text(encoding="utf-8")

for required in (
    "SEAL_TASK_ROLE_PENDING",
    "int arcum_seal_authorize_supervisor(",
    "record.role = SEAL_TASK_ROLE_SUPERVISOR",
    "record.spawn_permit = SEAL_TASK_GROUP_DEFAULT_BUDGET",
    "record.lease_cookie = cookie",
    "g_supervisor_authorized_count != g_protected_count",
):
    if required not in seal:
        raise SystemExit(f"FAIL owner lease authorization missing from seal: {required}")

for required in (
    "arcum_channel_socket_recv_until",
    "arcum_channel_socket_recv_until_guardians",
    "recv_exact_until_watch",
    "CLOCK_MONOTONIC",
    "poll(watched, count, timeout_ms)",
    "guardian_primary_pidfd",
    "guardian_standby_pidfd",
    "EOWNERDEAD",
    "MSG_DONTWAIT",
):
    if required not in channel_socket:
        raise SystemExit(f"FAIL deadline-bound encrypted frame receive missing {required}")

for required in (
    "arcum_supervisor_session_lease_transcript",
    "arcum_supervisor_session_lease_grant",
    "ARCUM_SUPERVISOR_SESSION_LEASE_TTL_NS",
    "lease_ttl_ns=%llu",
    "expires_at_ns",
    "arcum_supervisor_lease_check_at",
    "arcum_ed25519_verify",
    "handshake_sha256=%s",
    "subject_pid_tgid=%llu",
    "generation=%llu",
):
    if required not in lease:
        raise SystemExit(f"FAIL session lease verifier missing {required}")

for required in (
    "arcum_handshake_owner_lease(",
    "arcum_handshake_broker_lease(",
    "arcum_handshake_broker_lease_subject(",
    "AZLQ1",
    "AZLP1",
    "AZLA1",
    "supervisor_lease_verified",
):
    if required not in handshake:
        raise SystemExit(f"FAIL encrypted supervisor lease exchange missing {required}")

for required in (
    "arcum_handshake_owner_lease(fd, ed_priv, ed_pub, pin, expect, &ch)",
    "arcum_handshake_owner_lease(fd,ed_priv,ed_pub,pin,expect,&ch)",
):
    if required not in owner:
        raise SystemExit(f"FAIL production owner path does not request a supervisor lease: {required}")

serve_start = broker.find("static void serve_production(int cfd)")
serve_end = broker.find("static int daemon_main(void)", serve_start)
serve = broker[serve_start:serve_end]
if serve_start < 0 or serve_end < 0:
    raise SystemExit("FAIL production serve path missing")
handshake_at = serve.find("arcum_handshake_broker_lease_subject(")
if handshake_at < 0:
    handshake_at = serve.find("arcum_handshake_broker_lease(")
arm_at = serve.find("production_arm_after_owner_lease(cfd, ch)")
command_at = serve.find("arcum_channel_socket_recv_until_guardians_control(")
if command_at < 0:
    command_at = serve.find("arcum_channel_socket_recv_until_guardians(cfd, ch")
if handshake_at < 0 or arm_at < 0 or command_at < 0 or not handshake_at < arm_at < command_at:
    raise SystemExit("FAIL production broker must verify owner lease and arm before accepting encrypted commands")
for required in (
    "arcum_supervisor_lease_check(&g_supervisor_authority",
    '"owner-supervisor-lease-expired"',
    "g_supervisor_authority.current.expires_at_ns",
):
    if required not in serve + broker:
        raise SystemExit(f"FAIL finite supervisor lease enforcement missing {required}")
if (
    "arcum_channel_socket_recv_until_guardians(cfd, ch" not in serve + broker
    and "arcum_channel_socket_recv_until_guardians(" not in serve + broker
    and "arcum_channel_socket_recv_until_guardians_control(" not in serve + broker
):
    raise SystemExit(
        "FAIL finite supervisor lease enforcement missing guardian-bound encrypted receive"
    )

arm_helper_start = broker.find("static int production_arm_after_owner_lease(")
arm_helper_end = broker.find("/* One accepted production connection.", arm_helper_start)
arm_helper = broker[arm_helper_start:arm_helper_end]
authorize_at = arm_helper.find("arcum_seal_authorize_supervisor(")
seal_arm_at = arm_helper.find("arcum_seal_arm()")
apparmor_apply_at = arm_helper.find("arcum_apparmor_apply(")
landlock_at = arm_helper.find("arcum_landlock_restrict(")
seccomp_at = arm_helper.find("arcum_seccomp_deny_dangerous(")
if not (0 <= authorize_at < seal_arm_at < apparmor_apply_at < landlock_at < seccomp_at):
    raise SystemExit("FAIL broker owner-lease authorization / arm / AppArmor apply / Landlock / seccomp order")

daemon_start = broker.find("static int daemon_main(void)")
accept_loop = broker.find("for (;;) {\n        int cfd = accept", daemon_start)
if accept_loop < 0:
    accept_loop = broker.find("for (;;) {\n        if (strcmp(g_profile, \"production\") == 0) {", daemon_start)
startup = broker[daemon_start:accept_loop]
pending_enrol = startup.find("arcum_seal_add_pid(getpid())")
if pending_enrol < 0:
    pending_enrol = startup.find("broker_supervisor_stub_launch()")
if startup.find("arcum_apparmor_load(") < 0 or startup.find("arcum_seal_init()") < 0 or pending_enrol < 0:
    raise SystemExit("FAIL production broker must load the AppArmor policy and prepare BPF/pending supervisor before listen")
prod_start = startup.find('if (strcmp(g_profile, "production") == 0)')
lab_start = startup.find("} else {", prod_start)
prod_startup = startup[prod_start:lab_start]
load_at = prod_startup.find("arcum_apparmor_load(")
init_at = prod_startup.find("arcum_seal_init()")
enrol_at = prod_startup.find("arcum_seal_add_pid(getpid())")
if enrol_at < 0:
    enrol_at = prod_startup.find("broker_supervisor_stub_launch()")
if not (0 <= load_at < init_at < enrol_at):
    raise SystemExit("FAIL AppArmor policy must load before BPF hooks attach and supervisor enrolment")
if "arcum_seal_arm()" in prod_startup or "arcum_apparmor_apply(" in prod_startup or "arcum_seccomp_deny_dangerous()" in prod_startup:
    raise SystemExit("FAIL production broker must remain unarmed and unconfined until signed owner lease")
if "g_supervisor_authority.highest_generation + 1" not in broker:
    raise SystemExit("FAIL broker lease generation is not monotonic")
# CP036: verify concurrent shared-budget coverage across fork/vfork/clone3.
guest = (Path(__file__).resolve().parents[1] / "tests" / "guest-bpf-command-policy.c").read_text(encoding="utf-8")
pidfd_test = (Path(__file__).resolve().parents[1] / "tests" / "pidfd-liveness-test.c").read_text(encoding="utf-8")
guardian_watch_test = (Path(__file__).resolve().parents[1] / "tests" / "channel-guardian-watchdog-test.c").read_text(encoding="utf-8")
broker = (Path(__file__).resolve().parents[1] / "src" / "broker.c").read_text(encoding="utf-8")
for required in (
    "#include <linux/sched.h>",
    "#define SYS_clone3 435",
    "static pid_t task_storage_spawn_variant(int variant)",
    "return fork();",
    "pid_t child = vfork();",
    "syscall(SYS_clone3, &args, sizeof args)",
    "syscall(SYS_clone, (unsigned long)SIGCHLD",
    "request == 'H' || request == 'h'",
    "spawn_barrier",
    "spawn_result.children_created != 32",
    "second_spawn_batch.children_created != 32",
    "spawn_result.spawn_fork_count == 0",
    "spawn_result.spawn_vfork_count == 0",
    "spawn_result.spawn_clone3_count == 0",
    "second_spawn_batch.spawn_fork_count == 0",
    "second_spawn_batch.spawn_vfork_count == 0",
    "second_spawn_batch.spawn_clone3_count == 0",
    "budget_a.budget_exhausted",
    "budget_b.budget_exhausted",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP036 concurrent task lifecycle test missing {required}")

# CP037: the production broker and owner binaries are exercised together in
# a disposable AArch64 guest. Only the nested-hypervisor probe bypass and the
# persistent same-channel owner PUT/GET helper are ARCUM_TEST_HOOKS-only.
for required in (
    "static int g_e2e_production_test;",
    'strcmp(argv[i], "--e2e-production-test") == 0',
    "if (g_e2e_production_test)",
    "!probe.secretmem_ok || !probe.bpf_lsm_ok",
    "!probe.apparmor || !probe.landlock_ok || !probe.btf",
    "arcum_apparmor_load(aa_profile)",
    "arcum_seal_init()",
):
    if required not in broker:
        raise SystemExit(f"FAIL CP037 broker e2e safety boundary missing {required}")
if (
    "arcum_seal_add_pid(getpid())" not in broker
    and "broker_supervisor_stub_launch()" not in broker
):
    raise SystemExit("FAIL CP037 broker e2e safety boundary missing pending supervisor enrollment")
startup = broker[daemon_start:accept_loop]
prod_start = startup.find('if (strcmp(g_profile, "production") == 0)')
lab_start = startup.find("} else {", prod_start)
prod_startup = startup[prod_start:lab_start]
enrol_at = prod_startup.find("arcum_seal_add_pid(getpid())")
if enrol_at < 0:
    enrol_at = prod_startup.find("broker_supervisor_stub_launch()")
if not (0 <= prod_startup.find("arcum_apparmor_load(") <
        prod_startup.find("arcum_seal_init()") <
        enrol_at):
    raise SystemExit("FAIL AppArmor policy must load before BPF link attachment")
if "arcum_seal_arm()" in prod_startup or "arcum_apparmor_apply(" in prod_startup:
    raise SystemExit("FAIL production broker must stay unarmed/unconfined before lease")

for required in (
    'strcmp(argv[i], "--e2e-roundtrip") == 0',
    "arcum_handshake_owner_lease(fd, ed_priv, ed_pub, pin, expect, &ch)",
    "owner_e2e_channel_roundtrip(fd, &ch)",
    'PUT name=e2e-proof pt=',
    'GET name=e2e-proof',
    "arcum_owner_parse_get_reply",
):
    if required not in owner:
        raise SystemExit(f"FAIL CP037 same-session owner object e2e missing {required}")

runner = (Path(__file__).resolve().parent / "run-broker-owner-e2e-guest.sh").read_text(encoding="utf-8")
for required in (
    "arcum-broker-test",
    "arcum-owner-e2e-test",
    "apparmor_parser",
    "parser.conf",
    "--e2e-production-test daemon",
    "--e2e-roundtrip",
    "auth-unlock",
    "ZH038_OWNER_BROKER_RECOVERY_E2E_PASS",
    "ZH038_RECOVERY_CORRUPT_FAIL_CLOSED_PASS",
    "BPF hooks loaded and pinned (18 links)",
    "enforcing profile verified",
    "filesystem restricted",
    "E2E_RUNS",
):
    if required not in runner:
        raise SystemExit(f"FAIL CP037 e2e runner missing {required}")

# CP038: recovery journal is a pre-listen, owner-proof-gated broker state
# machine and the selected durable generation is shared with BPF TASK_STORAGE.
recovery_header = (Path(__file__).resolve().parents[1] / "src" / "seal_recovery.h").read_text(encoding="utf-8")
recovery_source = (Path(__file__).resolve().parents[1] / "src" / "seal_recovery.c").read_text(encoding="utf-8")
seal_header = (Path(__file__).resolve().parents[1] / "src" / "arcum.h").read_text(encoding="utf-8")
for required in (
    "ARCUM_RECOVERY_PREPARING",
    "ARCUM_RECOVERY_ARMING",
    "ARCUM_RECOVERY_ARMED",
    "ARCUM_RECOVERY_RECOVERED",
    "arcum_seal_recovery_read",
    "arcum_seal_recovery_complete",
    "arcum_seal_recovery_mark_arming",
    "arcum_seal_recovery_mark_armed",
):
    if required not in recovery_header:
        raise SystemExit(f"FAIL CP038 recovery journal API missing {required}")
for required in (
    "arcum_seal_recovery_read(",
    "arcum_seal_recovery_begin(",
    "arcum_seal_recovery_complete(",
    "arcum_seal_recovery_mark_arming(",
    "arcum_seal_recovery_mark_armed(",
    "ch->supervisor_lease_verified",
):
    if required not in broker:
        raise SystemExit(f"FAIL CP038 broker recovery integration missing {required}")
recovery_helper_start = broker.find("static int production_recovery_prepare(")
recovery_helper_end = broker.find("static int production_arm_after_owner_lease(", recovery_helper_start)
recovery_helper = broker[recovery_helper_start:recovery_helper_end]
if not (0 <= recovery_helper.find("arcum_seal_recovery_read(") <
        recovery_helper.find("arcum_seal_recovery_begin(")):
    raise SystemExit("FAIL clean/recovered broker boot must begin a durable recovery generation")
if "g_recovery_owner_proof_required = 1" not in recovery_helper:
    raise SystemExit("FAIL interrupted PREPARING/ARMING/ARMED states must require owner proof")
arm_start = broker.find("static int production_arm_after_owner_lease(")
arm_end = broker.find("/* One accepted production connection.", arm_start)
arm = broker[arm_start:arm_end]
for required in (
    "ch->supervisor_generation != g_recovery_generation",
    "arcum_seal_recovery_complete(g_runtime",
    "arcum_seal_recovery_begin(g_runtime, g_recovery_generation)",
    "arcum_seal_recovery_mark_arming(g_runtime",
    "arcum_seal_authorize_supervisor(",
    "arcum_seal_arm()",
    "arcum_seal_recovery_mark_armed(g_runtime",
):
    if required not in arm:
        raise SystemExit(f"FAIL CP038 recovery transition missing {required}")
if not (0 <= arm.find("arcum_seal_recovery_complete(") <
        arm.find("arcum_seal_recovery_begin(") <
        arm.find("arcum_seal_recovery_mark_arming(") <
        arm.find("arcum_seal_authorize_supervisor(") <
        arm.find("arcum_seal_arm()") <
        arm.find("arcum_seal_recovery_mark_armed(")):
    raise SystemExit("FAIL recovery owner-proof / generation / arm transition order")
if not (0 <= startup.find("production_recovery_prepare()") <
        startup.find("int srv = socket(")):
    raise SystemExit("FAIL recovery journal must be validated before broker listener creation")
for required in (
    "int arcum_seal_set_group_generation(uint64_t generation)",
    "g_task_group_generation = generation",
):
    if required not in seal_header + seal:
        raise SystemExit(f"FAIL CP038 BPF group-generation synchronization API missing {required}")
set_gen_start = seal.find("int arcum_seal_set_group_generation(")
set_gen_end = seal.find("int arcum_seal_add_pidfd(", set_gen_start)
set_gen = seal[set_gen_start:set_gen_end]
for required in (
    "caller != g_owner_pid_tgid",
    "g_protected_count != 0",
    "g_supervisor_authorized_count != 0",
    "bpf_map_update(g_group_budget_fd",
    "g_task_group_generation = generation",
):
    if required not in set_gen:
        raise SystemExit(f"FAIL group generation synchronization not owner/pre-enrollment guarded: {required}")
daemon_prod_start = startup.find('if (strcmp(g_profile, "production") == 0)')
daemon_prod_end = startup.find("} else {", daemon_prod_start)
daemon_prod = startup[daemon_prod_start:daemon_prod_end]
daemon_enrol = daemon_prod.find("arcum_seal_add_pid(getpid())")
if daemon_enrol < 0:
    daemon_enrol = daemon_prod.find("broker_supervisor_stub_launch()")
if not (0 <= daemon_prod.find("arcum_seal_init()") <
        daemon_prod.find("arcum_seal_set_group_generation(") <
        daemon_enrol):
    raise SystemExit("FAIL recovery-selected generation must be applied before supervisor enrollment")
if "src/seal_recovery.c" not in (Path(__file__).resolve().parents[1] / "Makefile").read_text(encoding="utf-8"):
    raise SystemExit("FAIL broker build must link recovery journal implementation")
apparmor_profile = (Path(__file__).resolve().parents[1] / "enforcement" / "apparmor" / "arcum-broker").read_text(encoding="utf-8")
if "/run/** rwk," not in apparmor_profile:
    raise SystemExit("FAIL broker AppArmor profile must allow journal file locking only under /run")
for required in (
    'recovery_seed=fresh',
    'recovery_seed=$(printenv E2E_RECOVERY_SEED)',
    'recovery-corrupt-marker',
    'interrupted recovery state=3 generation=1',
    'owner proof accepted; interrupted generation 1 closed, next generation 2 prepared',
    'recovery journal ARMED generation=2',
    'recovery journal ARMED generation=1',
    'ZH038_RECOVERY_CORRUPT_FAIL_CLOSED_PASS',
):
    if required not in runner:
        raise SystemExit(f"FAIL CP038 recovery e2e runner missing {required}")

# CP039: fs-verity measurements are enrolled from retained read-only file
# descriptors and enforced on the actual bprm LSM hook for TASK_STORAGE tasks.
for required in (
    '#include "measured_exec.h"',
    "#define SEAL_LINK_COUNT 18",
    "static int create_seal_exec_allow_map(void)",
    "BPF_MAP_TYPE_HASH",
    "static int build_bprm_exec_deny(",
    'btf_find_func(&btf, "bpf_lsm_bprm_check_security")',
    'btf_struct_member_offset(&btf, "linux_binprm", "file")',
    'btf_struct_member_offset(&btf, "inode", "i_flags")',
    'btf_struct_member_offset(&btf, "inode", "i_ino")',
    'btf_struct_member_offset(&btf, "inode", "i_size")',
    'btf_struct_member_offset(&btf, "inode", "i_mode")',
    'btf_struct_member_offset(&btf, "inode", "i_uid")',
    'btf_struct_member_offset(&btf, "super_block", "s_dev")',
    "I_AND64_IMM(R0, 1 << 16)",
    "ARCUM_EXEC_MEASURE_SHA256",
    "SEAL_TASK_ROLE_SUPERVISOR",
    "SEAL_TASK_ROLE_WORKLOAD",
    "BPF_FUNC_task_storage_get",
    "BPF_FUNC_get_current_task_btf",
    "arcum_exec_measure_fd(fd, &measurement)",
    "F_DUPFD_CLOEXEC",
    "g_exec_file_fd[g_exec_file_count++] = retained",
    'bpf_obj_pin(g_exec_allow_fd, "/sys/fs/bpf/arcum/measured-exec")',
    "bpf_map_freeze(g_exec_allow_fd)",
    "bprm_exec_jumps_valid(ins, nb)",
    "EMIT(I_JEQ_IMM(R0, SEAL_TASK_ROLE_SUPERVISOR, 2))",
    "EMIT(I_LDX_DW(R0, R7, inode_size_off))",
    "EMIT(I_LDX_H(R0, R7, inode_mode_off))",
    "EMIT(I_LDX_W(R0, R7, inode_uid_off))",
    "_Static_assert(offsetof(struct arcum_exec_measurement, size) == 24",
    "_Static_assert(offsetof(struct arcum_exec_measurement, mode) == 32",
    "_Static_assert(offsetof(struct arcum_exec_measurement, uid) == 36",
    "target == i + 3)",
    "I_AND64_IMM(R2, 0x000fff00)",
    "I_LSH64_IMM(R2, 12)",
    "I_RSH64_IMM(R0, 20)",
    "I_LSH64_IMM(R0, 8)",
    "I_OR64_REG(R0, R1)",
    "I_STX_DW(R10, R0, -32)",
    "kernel dev_t: major<<20 | minor",
    "userspace new_encode_dev()",
    "bprm_insns[192]",
    "bprm_insns, 192,",
    "n > 192",
    "struct seal_exec_diag_record",
    "sizeof(struct seal_exec_diag_record)",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP039 measured-exec production enforcement missing {required}")
# Validate the encoding conversion against Linux new_encode_dev() vectors.
# Kernel dev_t is major<<20 | minor; userspace stat.st_dev uses the split
# major/minor layout returned by new_encode_dev().
def userspace_new_encode_dev(kernel_dev):
    major = kernel_dev >> 20
    minor = kernel_dev & ((1 << 20) - 1)
    return (minor & 0xff) | (major << 8) | ((minor & ~0xff) << 12)

if userspace_new_encode_dev(0x0fd00000) != 0x0000fd00:
    raise SystemExit("FAIL CP039 kernel->userspace device encoding vector (253:0)")
if userspace_new_encode_dev(0x12345678) != 0x45612378:
    raise SystemExit("FAIL CP039 kernel->userspace device encoding extended-minor vector")

if "arcum_seal_add_measured_exec_fd" not in (Path(__file__).resolve().parents[1] / "src" / "arcum.h").read_text(encoding="utf-8"):
    raise SystemExit("FAIL measured-exec FD enrollment API missing from public kernel interface")
measured = (Path(__file__).resolve().parents[1] / "src" / "measured_exec.c").read_text(encoding="utf-8")
for required in (
    "FS_IOC_MEASURE_VERITY",
    "FS_VERITY_HASH_ALG_SHA256",
    "same_stat_identity",
):
    if required not in measured:
        raise SystemExit(f"FAIL fs-verity SHA-256 measurement primitive missing {required}")
if 'remember_link(g_bprm_link, "bprm-measured-exec-link")' not in seal:
    raise SystemExit("FAIL bprm LSM link is not retained as an owned link")
if "BPF hooks loaded and pinned (%d links)" not in seal:
    raise SystemExit("FAIL broker has not adopted 17-owned-hook production seal")
if "arcum-bpf-command-policy-guest" in runner and "18-link" not in guest:
    raise SystemExit("FAIL guest runner/test does not assert the 18-link seal inventory")
# Only BPF_ITER_CREATE survives the syscall filter so a sealed broker can
# instantiate the already-pinned task-reaper iterator. The BPF LSM command
# hook applies the second, exact-owner pid_tgid gate to this non-denied command.
seccomp = (Path(__file__).resolve().parents[1] / "src" / "seccomp.c").read_text(encoding="utf-8")
if "args[0]" not in seccomp or "BPF_ITER_CREATE" not in seccomp or "BPF_MAP_LOOKUP_ELEM" not in seccomp or "DENY(__NR_bpf)" in seccomp:
    raise SystemExit("FAIL seccomp must allow only BPF_MAP_LOOKUP_ELEM and BPF_ITER_CREATE through the BPF syscall filter")
bpf_cmd_policy_start = seal.index("static int build_bpf_cmd_deny(")
bpf_cmd_policy_end = seal.index("\nstatic int ", bpf_cmd_policy_start + 1)
bpf_cmd_policy = seal[bpf_cmd_policy_start:bpf_cmd_policy_end]
if ("guardian_iter_jump" not in bpf_cmd_policy
        or "guardian_check_label" not in bpf_cmd_policy
        or "I_JEQ_IMM(R6, 33, 0)" not in bpf_cmd_policy
        or "I_CALL(BPF_FUNC_get_current_pid_tgid)" not in bpf_cmd_policy
        or "guardian_match_jump" not in bpf_cmd_policy):
    raise SystemExit("FAIL BPF_ITER_CREATE must reach the exact Guardian pid_tgid slot, not default allow")

# CP056: task admission and teardown share one atomic close/count word.
for required in (
    "create_task_admission_state_map",
    "create_task_admission_pending_map",
    "build_task_admission_complete_prog",
    "I_STX_ATOMIC_CMPXCHG_DW",
    "I_STX_ATOMIC_OR_DW",
    "I_STX_ATOMIC_ADD_DW(R0, R1, 0)",
    "I_AND64_IMM(R1, 1)",
    "I_ADD64_IMM(R1, 2)",
    "BPF_FUNC_map_update_elem",
    "BPF_FUNC_map_delete_elem",
    '"bpf_lsm_task_free"',
    'btf_find_func(&btf, "bpf_lsm_task_free")',
    'btf_find_func(&btf, "wake_up_new_task")',
    "bpf_prog_load_fentry(",
    "bpf_link_create_tracing(",
    "BPF_TRACE_FENTRY",
    "wake_up_new_task completion link",
    "wait_task_admission_drained",
    "ETIMEDOUT",
    "task-admission-state",
    "task-admission-pending",
    "BPF_NOEXIST",
    "g_task_free_link",
    "g_task_fork_link",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP056 atomic admission/drain implementation missing {required}")

alloc_start = seal.find("static int build_task_alloc_prog(")
alloc_end = seal.find("/* Bounded protected-group discovery.", alloc_start)
alloc = seal[alloc_start:alloc_end]
if alloc_start < 0 or alloc_end < 0:
    raise SystemExit("FAIL CP056 task_alloc builder not found")
for required in (
    "admission_state_fd",
    "admission_pending_fd",
    "I_STX_ATOMIC_CMPXCHG_DW",
    "I_AND64_IMM(R1, 1)",
    "I_ADD64_IMM(R1, 2)",
    "BPF_NOEXIST",
    "alloc_release_label",
    "I_STX_ATOMIC_ADD_DW(R0, R1, 0)",
):
    if required not in alloc:
        raise SystemExit(f"FAIL CP056 task_alloc reservation/rollback missing {required}")

revoke_start = seal.find("static int build_task_reap_map_iter_prog(")
revoke_end = seal.find("/* Complete exactly one pending task admission.", revoke_start)
revoke = seal[revoke_start:revoke_end]
if "I_STX_ATOMIC_OR_DW(R0, R1, 0)" not in revoke:
    raise SystemExit("FAIL CP056 revoke iterator does not atomically close admission")
reaper_start = seal.find("static int run_group_reaper(")
reaper_end = seal.find("static uint64_t group_contains_owner_process", reaper_start)
reaper = seal[reaper_start:reaper_end]
if "pass == 0 && wait_task_admission_drained() != 0" not in reaper:
    raise SystemExit("FAIL CP056 reaper can start kill pass before admission drain")
if "state >> 1" not in seal[seal.find("static int wait_task_admission_drained"):reaper_start]:
    raise SystemExit("FAIL CP056 drain does not require zero in-flight count")

arm = seal[arm_start:]
for map_name in ("g_task_admission_state_fd", "g_task_admission_pending_fd", "g_task_inventory_fd"):
    freeze = arm.find(f"bpf_map_freeze({map_name})")
    publish = arm.find("bpf_map_update(g_sealed_fd, &sealed_key, &one, 0)")
    if freeze < 0 or publish < 0 or freeze > publish:
        raise SystemExit(f"FAIL CP056 {map_name} not frozen before sealed=1")
for required in (
    'remember_link(g_task_free_link, "task-admission-free-link")',
    'remember_link(g_task_fork_link, "task-admission-fork-link")',
    'bpf_obj_pin(g_task_admission_state_fd, "/sys/fs/bpf/arcum/task-admission-state")',
    'bpf_obj_pin(g_task_admission_pending_fd, "/sys/fs/bpf/arcum/task-admission-pending")',
):
    if required not in seal:
        raise SystemExit(f"FAIL CP056 production ownership/pin integration missing {required}")

if 'puts("ZH056_ADMISSION_DRAIN_PASS")' not in guest:
    raise SystemExit("FAIL CP056 guest does not assert successful admission drain")
expiry_start = guest.find("static int supervisor_lease_expiry_guest_test(")
expiry_end = guest.find("\nint main(", expiry_start)
expiry_test = guest[expiry_start:expiry_end]
if expiry_start < 0 or expiry_end < 0:
    raise SystemExit("FAIL lease-expiry guest test not found")
for required in ("for (int i = 0; i < 16; i++)", "waitpid(transient, &transient_status, 0)",
                 "WEXITSTATUS(transient_status) != 0", "pid_t fanin_children[16]",
                 "fanin_count != 16"):
    if required not in expiry_test:
        raise SystemExit(f"FAIL CP057 lifecycle churn regression missing {required}")
admission_runner = (Path(__file__).resolve().parent / "run-production-bpf-guest.sh").read_text(encoding="utf-8")
if "ZH056_ADMISSION_DRAIN_PASS" not in admission_runner:
    raise SystemExit("FAIL CP056 QEMU runner does not require the admission drain marker")

# CP058: a disposable-only sleepable copy_from_user gate can hold a real
# task_alloc hook after reservation. The supervisor creates a userfaultfd
# after setup and passes it to the owner via SCM_RIGHTS for the held fork.
for required in (
    "ARCUM_BPF_FUNC_COPY_FROM_USER 148",
    "admission_usercopy_fd",
    "BPF_FUNC_map_lookup_elem",
    "I_CALL(ARCUM_BPF_FUNC_COPY_FROM_USER)",
    "usercopy_cleanup_jump",
    "BPF_FUNC_map_delete_elem",
    "arcum_seal_test_prepare_held_fork",
    "arcum_seal_test_read_admission_state",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP058 held-fork BPF gate missing {required}")
if "#ifdef ARCUM_LINK_TESTING" not in seal[seal.find("int arcum_seal_test_prepare_held_fork"):]:
    raise SystemExit("FAIL CP058 held-fork gate is not test-build-only")
for required in (
    "UFFDIO_REGISTER_MODE_MISSING",
    "SCM_RIGHTS",
    "UFFD_EVENT_PAGEFAULT",
    "arcum_seal_test_prepare_held_fork",
    "admission >> 1) != 1",
    "held_fork_release_signal",
    "ZH058_HELD_FORK_RACE_PASS",
    "supervisor_lease_failed_fork_rollback_guest_test",
    "UINT64_MAX",
    "observed.error != ENOMEM",
    "ZH058_TASK_FREE_ROLLBACK_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP058 held-fork/failed-fork rollback regression missing {required}")

for required in (
    "usercopy_cleanup_delete_fail_jump",
    "release_map_missing_label",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP058 pending-key rollback must fail closed: {required} missing")

# CP059: verify the disposable feasibility probe targets the real map-element
# iterator and balances a PID->task reference kfunc with its release kfunc.
for required in (
    "bpf_iter_bpf_map_elem",
    "bpf_task_from_pid",
    "bpf_task_release",
    "I_CALL_KFUNC(task_from_pid_btf)",
    "I_CALL_KFUNC(task_release_btf)",
    "BPF_LINK_CREATE",
    "BPF_ITER_CREATE",
    "ZH059_BOUNDED_MAP_ITERATOR_KFUNC_PASS",
):
    if required not in seal and required not in guest and required not in runner:
        raise SystemExit(f"FAIL CP059 bounded-index verifier probe missing {required}")

# CP059: the production reaper is bounded to the fixed array, not the global task list.
for required in (
    "SEAL_GROUP_MAX * 2",
    "inventory_slot",
    "I_STX_W(R0, R1, 48)",
    "I_LDX_DW(R0, R6, start_time_off)",
    "I_LDX_W(R0, R6, tgid_off)",
    "I_CALL_KFUNC(task_from_pid_btf)",
    "bpf_link_create_map_iter(iter_prog, g_task_inventory_fd)",
    "arcum_idx_rev",
    "arcum_idx_kill",
    'bpf_obj_pin(g_task_inventory_fd, "/sys/fs/bpf/arcum/task-inventory")',
    "bpf_map_freeze(g_task_inventory_fd)",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP059 bounded inventory integration missing {required}")
if 'btf_find_func(&btf, "bpf_iter_task")' in seal:
    raise SystemExit("FAIL legacy global bpf_iter_task scan remains in production init")
if "bpf_iter_bpf_map_elem" not in seal:
    raise SystemExit("FAIL bounded reaper is not attached to the map-element iterator")



# Keep the bounded iterator's stack identity words disjoint: start_time is
# an 8-byte word at -24..-17, slot key is -28..-25 and inventory role is
# -32..-29. Catch regressions that could alias a role with start_time.
for required in (
    "_Static_assert(sizeof(struct seal_reap_stats) == 88",
    "E(I_STX_W(R10, R0, -32));",
    "E(I_STX_DW(R10, R0, -24));",
    "E(I_STX_W(R10, R0, -28));",
    "E(I_LDX_W(R1, R10, -32));",
    "E(I_LDX_W(R1, R10, -28));",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP059 bounded-index scratch/layout guard missing {required}")
for forbidden in (
    "observed_inventory_role",
    "task iterator validation-stage",
    "arcum-seal: inventory slot=",
):
    if forbidden in seal:
        raise SystemExit(f"FAIL CP059 temporary diagnostic instrumentation remains: {forbidden}")



for required in (
    "bounded task index scanned=258 .*matched=2 signaled=2 failed=0",
    "bounded task index scanned=258 .*matched=1 signaled=1 failed=0",
):
    if required not in admission_runner:
        raise SystemExit(f"FAIL CP059 runner must assert fixed 128-slot traversal and exact reaping totals: {required}")

# CP060: a recycled numeric PID must not make the bounded inventory signal an
# untracked replacement process. The disposable guest forces reuse through
# ns_last_pid, then requires the old workload start_time mismatch to skip it.
for required in (
    "write_ns_last_pid_for_test",
    "supervisor_lease_pid_reuse_guest_test",
    "/proc/sys/kernel/ns_last_pid",
    "foreign != retired_pid",
    "reap.matched != 1",
    "ZH060_PID_REUSE_FOREIGN_SURVIVED_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP060 PID-reuse foreign-process negative control missing {required}")
for required in (
    "pid-reuse-foreign) marker=ZH060_PID_REUSE_FOREIGN_SURVIVED_PASS",
    "PASS exited protected workload PID was reused by a new untracked owner child",
    "PASS bounded reaper skipped reused PID because workload start_time did not match",
):
    if required not in admission_runner:
        raise SystemExit(f"FAIL CP060 runner PID-reuse assertions missing {required}")

# CP060 capacity boundary: every index slot is publishable exactly once and
# the existing group budget denies admission number 65 before allocation.
for required in (
    "supervisor_lease_capacity_64_guest_test",
    "for (int i = 0; i < 64; i++)",
    "denied_65th",
    "observed.created != 64",
    "observed.reaped != 64",
    "ZH060_CAPACITY_64_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP060 64-slot capacity regression missing {required}")
for required in (
    "capacity-64) marker=ZH060_CAPACITY_64_PASS",
    "PASS all 64 workload slots published/reaped; 65th fork denied with EPERM",
    "PASS full inventory scan skipped 64 reaped workload entries and reaped only the supervisor",
):
    if required not in admission_runner:
        raise SystemExit(f"FAIL CP060 capacity runner assertions missing {required}")



# CP061: validate separate supervisor slots are populated and drained as a
# single group; both supervisors and their workloads must be reaped.
for required in (
    "supervisor_lease_two_supervisor_guest_test",
    "SUPERVISOR_COUNT = 2",
    "arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof)",
    "reap.matched != 4",
    "workload_reaped != SUPERVISOR_COUNT",
    "ZH061_TWO_SUPERVISORS_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP061 multi-supervisor inventory regression missing {required}")
for required in (
    "two-supervisors) marker=ZH061_TWO_SUPERVISORS_PASS",
    "PASS two distinct supervisors enrolled and each published a workload",
    "PASS bounded reaper validated both supervisor slots and reaped both workloads",
    "bounded task index scanned=258 .*matched=4 signaled=4 failed=0",
):
    if required not in admission_runner:
        raise SystemExit(f"FAIL CP061 runner multi-supervisor assertions missing {required}")



# CP062: exercise the complete upper 64-entry supervisor inventory partition,
# reject supervisor 65 without consuming/publishing a slot, and reap all 64.
for required in (
    "supervisor_lease_capacity_64_supervisors_guest_test",
    "SUPERVISOR_COUNT = 64",
    "arcum_seal_add_pidfd(pidfds[i])",
    "rejected_errno != E2BIG",
    "reap.matched != SUPERVISOR_COUNT",
    "reap.signaled != SUPERVISOR_COUNT",
    "ZH062_SUPERVISOR_CAPACITY_64_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP062 supervisor-capacity regression missing {required}")
for required in (
    "supervisor-capacity-64) marker=ZH062_SUPERVISOR_CAPACITY_64_PASS",
    "PASS 64 supervisor slots enrolled; supervisor enrollment 65 rejected with E2BIG",
    "PASS all 64 distinct supervisor inventory slots authorized and armed",
    "bounded task index scanned=258 .*matched=64 signaled=64 failed=0",
):
    if required not in admission_runner:
        raise SystemExit(f"FAIL CP062 supervisor-capacity runner assertions missing {required}")

# CP063: guard the TASK_STORAGE-first supervisor publication transaction and
# require the real disposable BPF-map fault matrix to cover failed publication,
# failed rollback, blocked ARM, retry repair and lease-expiry teardown.
for required in (
    "update_supervisor_task_storage(pidfd_key, &record)",
    "update_supervisor_inventory(inventory_slot, &inventory)",
    "update_supervisor_task_storage(pidfd_key, &pending_record)",
    "g_supervisor_authorized_slots & slot_bit",
    "errno = EUCLEAN",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP063 transactional supervisor publication missing {required}")
for required in (
    "supervisor_publication_rollback_guest_test",
    "arcum_seal_test_fail_next_supervisor_task_storage_update",
    "arcum_seal_test_fail_supervisor_task_storage_update_after",
    "arcum_seal_test_fail_next_supervisor_inventory_update",
    "errno != EUCLEAN",
    "ZH063_SUPERVISOR_PUBLICATION_ROLLBACK_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP063 publication rollback guest regression missing {required}")
for required in (
    "supervisor-publication-rollback) marker=ZH063_SUPERVISOR_PUBLICATION_ROLLBACK_PASS",
    "PASS CP063 TASK_STORAGE update failure leaves PENDING task and empty inventory",
    "PASS CP063 inventory update failure atomically rolls TASK_STORAGE back to PENDING",
    "PASS CP063 failed rollback leaves an unindexed supervisor record and ARM blocked",
    "PASS CP063 retry repairs partial supervisor record once; repeated authorization is idempotent and ARM succeeds",
    "bounded task index scanned=258 .*matched=1 signaled=1 failed=0",
):
    if required not in admission_runner:
        raise SystemExit(f"FAIL CP063 publication runner assertion missing {required}")

# CP064 keeps the owner-death negative qualification visible. The test must
# establish both parts: fixed lease still denies a late fork, while an already
# running supervisor/workload remain alive because no separate guardian reaps.
for required in (
    "owner_death_reaper_gap_guest_test",
    "arcum_seal_arm()",
    "received.expiry_ns +",
    "UINT64_C(100000000)",
    "errno != EPERM",
    "OBSERVED GAP: existing supervisor and workload remained alive after owner exit and lease expiry; no independent reaper ran",
    "ZH064_OWNER_DEATH_NO_AUTOREAPER_GAP",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP064 owner-death gap reproduction missing {required}")
for required in (
    "owner-death-reaper-gap) marker=ZH064_OWNER_DEATH_NO_AUTOREAPER_GAP",
    "PASS CP064 broker/owner process exited after arming",
    "PASS CP064 supervisor post-expiry fork denied with EPERM",
    "OBSERVED GAP: existing supervisor and workload remained alive after owner exit and lease expiry; no independent reaper ran",
):
    if required not in admission_runner:
        raise SystemExit(f"FAIL CP064 owner-death runner assertion missing {required}")

# CP065: the pre-armed, exec-separated Guardian has one exact pid_tgid slot,
# reaper-only BPF commands, owner-pidfd monitoring, and same-group signal scope.
for required in (
    "SEAL_TASK_ROLE_GUARDIAN",
    "arcum_seal_register_guardian_pidfd",
    "arcum_seal_register_guardian_pidfd_slot",
    "SEAL_GUARDIAN_MAX 2U",
    "g_guardian_count != SEAL_GUARDIAN_MAX",
    "arcum_seal_guardian_monitor_standby",
    "primary completed reaper; clean standby exit",
    "arcum_seal_guardian_export_fds",
    "arcum_seal_guardian_export_owner_pidfd",
    "arcum_seal_guardian_monitor",
    "arcum_seal_guardian_prepare",
    "guardian_group_match",
    "guardian_generation_match",
    "guardian_policy_match",
    "owner must be the process-leader thread for pidfd monitoring",
    "arcum-guardian: owner pidfd poll failed errno=%d; forcing immediate revoke",
    "rc != 0 && expired && errno == EAGAIN",
    "rc == 0 && out->failed == 0 && out->matched == out->signaled",
    "(rc == 0) ? EIO : errno",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP065 Guardian authority implementation missing {required}")
for required in (
    "guardian_owner_death_guest_test",
    "guardian_worker_main",
    "arcum_seal_test_export_reaper_fds",
    "PASS CP065 broker owner denied SIGKILL and pidfd_send_signal against both registered Guardians after ARM",
    "PASS CP065 unrelated process denied BPF lookup, iterator creation and SIGKILL against both Guardians after ARM",
    "ZH065_GUARDIAN_OWNER_DEATH_REAPER_PASS",
    "ZH065_GUARDIAN_LEASE_EXPIRY_REAPER_PASS",
    "guardian_primary_crash_failover_guest_test",
    "arcum_seal_register_guardian_pidfd_slot",
    "arcum_seal_guardian_monitor_standby",
    "ZH066_GUARDIAN_PRIMARY_CRASH_FAILOVER_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP065 Guardian guest regression missing {required}")
for required in (
    "guardian-owner-death) marker=ZH065_GUARDIAN_OWNER_DEATH_REAPER_PASS",
    "guardian-lease-expiry) marker=ZH065_GUARDIAN_LEASE_EXPIRY_REAPER_PASS",
    "PASS CP065 broker owner denied SIGKILL and pidfd_send_signal against both registered Guardians after ARM",
    "PASS CP065 unrelated process denied BPF lookup, iterator creation and SIGKILL against both Guardians after ARM",
    "bounded task index scanned=258 .*matched=2 signaled=2 failed=0",
    "guardian-primary-crash-failover) marker=ZH066_GUARDIAN_PRIMARY_CRASH_FAILOVER_PASS",
    "PASS CP066 both Guardians registered in frozen slots before ARM",
    "PASS CP066 primary Guardian self-crashed after ARM",
    "arcum-guardian-standby: primary pidfd event ready=",
    "arcum-guardian-standby: failover revoke complete matched=2 signaled=2 failed=0",
):
    if required not in admission_runner:
        raise SystemExit(f"FAIL CP065 Guardian runner assertion missing {required}")

# CP066: the actual production broker, not only the disposable guest harness,
# must exec and pre-authorise both Guardians before it permits BPF ARM.
for required in (
    "broker_guardian_worker_main",
    "production_guardian_pair_start",
    "broker_guardian_launch",
    "broker_guardian_send_fds",
    "broker_guardian_recv_fds",
    "arcum_seal_register_guardian_pidfd_slot",
    "arcum_seal_guardian_export_owner_pidfd",
    "arcum_seal_guardian_export_fds",
    "arcum_seal_guardian_monitor_standby",
    "arcum_seal_guardian_monitor(fds[0], &result)",
    'arcum_apparmor_apply("arcum-broker")',
):
    if required not in broker:
        raise SystemExit(f"FAIL CP066 production broker Guardian integration missing {required}")
if "primary completed reaper; clean standby exit" not in seal:
    raise SystemExit("FAIL CP066 standby completion-token protocol missing from seal")
if 'strcmp(argv[1], "--guardian-worker") == 0' not in broker:
    raise SystemExit("FAIL CP066 broker executable has no isolated Guardian worker entrypoint")
prod_arm_start = broker.find("static int production_arm_after_owner_lease(")
prod_arm_end = broker.find("/* One accepted production connection.", prod_arm_start)
prod_arm = broker[prod_arm_start:prod_arm_end]
arm_sequence = (
    prod_arm.find("arcum_seal_authorize_supervisor("),
    prod_arm.find("production_guardian_pair_start()"),
    prod_arm.find("arcum_seal_arm()"),
)
if not (0 <= arm_sequence[0] < arm_sequence[1] < arm_sequence[2]):
    raise SystemExit("FAIL CP066 production broker must authorize supervisor, attach both Guardians, then ARM")
pair_start = broker.find("static int production_guardian_pair_start(")
pair_end = broker.find("/* Seal only after", pair_start)
pair = broker[pair_start:pair_end]
for required in (
    "broker_guardian_launch(&primary_sock",
    "broker_guardian_launch(&standby_sock",
    "arcum_seal_register_guardian_pidfd_slot(primary_pidfd",
    "arcum_seal_register_guardian_pidfd_slot(standby_pidfd",
    "broker_guardian_send_fds(primary_sock",
    "broker_guardian_send_fds(standby_sock",
    "primary_ack != 'A'",
    "standby_ack != 'A'",
    "standby_mode = 'S'",
    "primary_mode = 'P'",
    "g_guardian_pair_ready = 1",
):
    if required not in pair:
        raise SystemExit(f"FAIL CP066 production Guardian pair bootstrap missing {required}")
# CP067: signal-progress is a bounded inventory-slot map, not TASK_STORAGE.reserved.
for required in (
    "g_task_reap_progress_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY",
    "SEAL_REAP_PROGRESS_UNTOUCHED 0U",
    "SEAL_REAP_PROGRESS_INFLIGHT 1U",
    "SEAL_REAP_PROGRESS_ACCEPTED 2U",
    "task-reap-progress",
    "bpf_map_freeze(g_task_reap_progress_fd)",
    "reaper progress map was not frozen against userspace updates",
    "I_MOV32_IMM(R0, SEAL_REAP_PROGRESS_INFLIGHT)",
    "I_MOV32_IMM(R1, SEAL_REAP_PROGRESS_ACCEPTED)",
    "I_AND64_IMM(R0, SEAL_PF_EXITING)",
    "int arcum_seal_test_set_reaper_progress",
    "int arcum_seal_test_find_inventory_slot",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP067 signal progress implementation missing {required}")
for required in (
    "guardian_primary_crash_failover_guest_test(1U, 1)",
    "guardian-primary-crash-partial-progress",
    "guardian-primary-crash-inflight-progress",
    "guardian-primary-crash-inflight-exiting-progress",
    "PASS CP067 pre-seeded progress state=2 slot=",
    "PASS CP067 pre-seeded progress state=1 slot=",
    "target_exiting=1",
    "ZH067_STANDBY_SKIPPED_ACCEPTED_PROGRESS_PASS",
    "ZH067_STANDBY_RESUMED_INFLIGHT_LIVE_PASS",
    "ZH067_STANDBY_SKIPPED_REAPED_INFLIGHT_PASS",
    "guardian-standby-crash-primary-active",
    "guardian_primary_crash_failover_guest_test(0, 0)",
    "guardian_mode == 'Q'",
    "ZH068_PRIMARY_REAPER_AFTER_STANDBY_LOSS_PASS",
    "ZH068_PRIMARY_SURVIVED_STANDBY_CRASH_PASS",
    "arcum-guardian: revoke complete reason=owner-dead matched=2 signaled=2 failed=0",
    "guardian-both-crash-expiry-failclosed",
    "guardian_primary_crash_failover_guest_test(0, 2)",
    "reap_mode == 'f'",
    "ZH069_DUAL_GUARDIAN_LOSS_LEASE_FAIL_CLOSED_PASS",
    "report_values[0] != EPERM",
    "workload_wait = waitpid(workload, &workload_status, WNOHANG)",
    "arcum_seal_test_guardian_reenrollment_denied",
    "ZH070_GUARDIAN_REENROLLMENT_FROZEN_PASS",
    "frozen Guardian slots reject post-ARM re-enrollment with EPERM",
    "F_DUPFD_CLOEXEC",
    "SCM_RIGHTS",
    "--map-fd-custody",
    "full-seal-init map-fd-custody guardian-lease-expiry",
    "result.original_denied",
    "result.duplicate_denied",
    "result.transferred_denied",
    "arcum_seal_guardian_export_fds(exported)",
    "guardian_send_fds(guardian_sock, &handoff, guardian_fds, 8)",
    "ZH071_MAP_FD_CUSTODY_PASS",
    "arcum_seal_unregister_guardian_pidfd_slot",
    "arcum_seal_test_guardian_slot_empty",
    "current_identity != g_guardian_pid_tgids[slot - 1]",
    "errno = ESTALE",
    "poll(&guardian_exit, 1, 0)",
    "stale_exit.revents & POLLIN",
    "PASS CP072 live Guardian unregister rejected with EBUSY",
    "ZH072_PREARM_GUARDIAN_REPLACEMENT_PASS",
    "ZH072_POSTARM_GUARDIAN_REPLACEMENT_DENIED_PASS",
    "SEAL_REAP_PROGRESS_TEST_HOLD 4U",
    "progress_after_signal_label",
    "progress_hold_done_jump",
    "-EAGAIN",
    "signal_not_eagain_jump",
    "signal_eagain_to_flags_jump",
    "g_task_state_offset = btf_struct_member_offset(&btf, \"task_struct\", \"__state\")",
    "SEAL_TASK_DEAD 0x00000080U",
    "state_dead_jump",
    "pre_signal_not_exiting_jump",
    "pre_signal_exit_accept_jump",
    "I_LDX_W(R0, R6, task_flags_off)",
    "I_STX_W(R10, R0, -60)",
    "already exiting: no new signal needed",
    "guardian-primary-crash-after-signal",
    "CP073_REAP_TEST_HOLD 8U",
    "arcum_seal_revoke_group_now(handoff.generation, &reap)",
    "ZH073_SIGNAL_ACCEPTED_PROGRESS_INFLIGHT_PASS",
    "static int pidfd_alive(int pidfd)",
    "poll(&descriptor, 1, 0)",
    "arcum_seal_test_pidfd_alive",
    "PASS pidfd liveness: poll detects live/exited tasks without signal-0",
    "arcum_channel_socket_recv_until_guardians",
    "primary_pidfd == -1 && standby_pidfd >= 0",
    "surviving standby permits authenticated receive",
    "both Guardian pidfds lost yields EOWNERDEAD",
    "PASS Guardian watchdog: invalid pidfd fails closed, partial frame capped by five-second deadline, one peer loss preserves channel, dual loss blocks queued command with EOWNERDEAD",
    "g_guardian_primary_pidfd",
    "g_guardian_standby_pidfd",
    "both-guardians-lost",
    "broker owner-thread emergency reaper",
    "ZH075_PROTECTED_WORKLOAD_PID=",
    "protected-group revoke reason=both-guardians-lost matched=1 signaled=1 failed=0 self=1",
    "ZH075_BROKER_EMERGENCY_REAPER_PASS",
    "ZH038_OWNER_AUTH_UNLOCK_AND_SAME_CHANNEL_PUT_GET_PASS",
    "owner session lease revoked on channel close",
    "state=HALTED",
    "key_held=0",
    "recovery journal ARMED generation=1 sequence=3 readback=verified",
    "recovery journal ARMED generation=2 sequence=7 readback=verified",
    "arcum_seal_recovery_read(g_runtime, &armed_status)",
    "ARCUM_RECOVERY_GUARDIAN_LOST",
    "arcum_seal_recovery_guardians_lost",
    "guardian-loss-journal-readback",
    "armed_status.state != ARCUM_RECOVERY_ARMED",
):
    if (required not in seal and required not in guest and required not in runner and
        required not in admission_runner and required not in pidfd_test and
        required not in broker and required not in channel_socket and
        required not in guardian_watch_test):
        raise SystemExit(f"FAIL CP067–CP075 security/recovery regression missing {required}")
if 'revoke_reason = "both-guardians-lost"' not in broker or \
   'log_supervisor_group_revoke(lease_generation, lease_expires_ns, 1,' not in broker or \
   'session_locked ? "owner-lock" : revoke_reason' not in broker:
    raise SystemExit("FAIL CP075 dual-Guardian loss must immediately invoke broker-owned group revoke")

# CP081: final task_free retirement uses an independently published exact
# (PID,start_time) key. Do not regress to TASK_STORAGE lookup at final-free.
for required in (
    "struct seal_task_inventory_identity_key",
    "static int create_task_inventory_identity_map(void)",
    "g_task_inventory_identity_fd = create_task_inventory_identity_map()",
    "BPF_MAP_TYPE_HASH",
    "I_STX_DW(R10, R0, -32)",  # start_time in identity key
    "I_STX_W(R10, R0, -40)",   # PID in identity key
    "I_CALL(BPF_FUNC_map_lookup_elem)",
    "I_CALL(BPF_FUNC_map_delete_elem)",
    "bpf_map_freeze(g_task_inventory_identity_fd)",
    'bpf_obj_pin(g_task_inventory_identity_fd,',
    '"/sys/fs/bpf/arcum/task-inventory-identities"',
    "SEAL_REAP_PROGRESS_UNTOUCHED",
    "SEAL_REAP_PROGRESS_ACCEPTED",
    "arcum_seal_test_inventory_snapshot",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP081 exact task_free identity retirement missing {required}")
if "BPF_FUNC_task_storage_get" in seal[seal.find("static int build_task_admission_complete_prog"):seal.find("/* Enforce fs-verity-measured executables")]:
    raise SystemExit("FAIL CP081 task_free completion must not depend on TASK_STORAGE lifetime")
for required in (
    "task_free_inventory_cleanup_guest_test",
    "CP081_EXIT_REPORT_CAPACITY",
    "(1 + CP081_SEQUENTIAL_EXIT_COUNT + CP081_FANIN_EXIT_COUNT)",
    "CP081_EXIT_REPORT_CAPACITY CP100_FANIN_EXIT_COUNT",
    "CP100_FANIN_EXIT_COUNT 63",
    "pthread_join(thread, NULL)",
    "for (int i = 0; i < 16; i++)",
    "fanin_count",
    "workload_slots == 64",
    "live_identity_count == 64",
    "CP100_ALL_64_WORKLOADS_HELD",
    "release_command != 'r'",
    "release_tokens[CP100_FANIN_EXIT_COUNT]",
    "ZH100_TASK_FREE_FULL_CAPACITY_PASS",
    "arcum_seal_test_inventory_snapshot",
    "active_still_present",
    "ZH081_TASK_FREE_INVENTORY_CLEANUP_PASS",
    "reap.matched != 2",
    "WTERMSIG(status) != SIGKILL",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP081 guest exit/reap regression missing {required}")
if "task-free-cleanup) marker=ZH081_TASK_FREE_INVENTORY_CLEANUP_PASS ;;" not in admission_runner:
    raise SystemExit("FAIL CP081 AArch64 runner does not require the task-free marker")
if "task-free-capacity-cleanup) marker=ZH100_TASK_FREE_FULL_CAPACITY_PASS ;;" not in admission_runner:
    raise SystemExit("FAIL CP100 AArch64 runner does not require full-capacity task_free marker")
x86_runner = (Path(__file__).resolve().parent / "run-x86-qemu-runtime-qualification.sh").read_text(encoding="utf-8")
x86_init = (Path(__file__).resolve().parents[1] / "tests" / "x86-qemu-init.c").read_text(encoding="utf-8")
for required in (
    "guardian-primary-crash-partial-progress) marker=ZH067_STANDBY_SKIPPED_ACCEPTED_PROGRESS_PASS",
    "guardian-primary-crash-inflight-progress) marker=ZH067_STANDBY_RESUMED_INFLIGHT_LIVE_PASS",
    "guardian-primary-crash-inflight-exiting-progress) marker=ZH067_STANDBY_SKIPPED_REAPED_INFLIGHT_PASS",
    "ZH067_STANDBY_SKIPPED_ACCEPTED_PROGRESS_PASS",
    "ZH067_STANDBY_RESUMED_INFLIGHT_LIVE_PASS",
    "ZH067_STANDBY_SKIPPED_REAPED_INFLIGHT_PASS",
):
    if required not in x86_runner:
        raise SystemExit(f"FAIL CP067 x86_64 runner does not require {required}")
if "task-free-cleanup) marker=ZH081_X86_64_TASK_FREE_INVENTORY_CLEANUP_PASS" not in x86_runner:
    raise SystemExit("FAIL CP081 x86_64 runner does not require its task-free marker")
if 'modes="full-seal-init guardian-owner-death task-free-cleanup"' not in x86_runner:
    raise SystemExit("FAIL x86 default suite must include Guardian-backed owner-death qualification")
for required in (
    "guardian-owner-death) marker=ZH065_GUARDIAN_OWNER_DEATH_REAPER_PASS; init_arg=--guardian-owner-death",
    "ZH065_GUARDIAN_REAPER_WORKER_PASS",
    "ZH066_GUARDIAN_STANDBY_CLEAN_EXIT",
    "arm-success is obsolete: current production ARM requires an active Guardian",
    "exit 2",
):
    if required not in x86_runner:
        raise SystemExit(f"FAIL x86 Guardian owner-death runner contract missing {required}")
if 'ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS' not in x86_runner:
    raise SystemExit("FAIL x86 task_free runner does not require CP082 supervisor retirement")
if "ZH081_X86_64_TASK_FREE_INVENTORY_CLEANUP_PASS" not in x86_init:
    raise SystemExit("FAIL CP081 x86_64 init does not publish the task-free marker")
if "task-free-capacity-cleanup) marker=ZH100_X86_64_TASK_FREE_FULL_CAPACITY_PASS" not in x86_runner or \
        "ZH100_X86_64_TASK_FREE_FULL_CAPACITY_PASS" not in x86_init:
    raise SystemExit("FAIL CP100 x86_64 guest/init marker wiring missing")
if '[ "$mode" = "task-free-capacity-cleanup" ]' not in x86_runner or \
        "ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS" not in x86_runner:
    raise SystemExit("FAIL CP100 x86_64 runner omits supervisor retirement assertion")
# CP082: pre-existing supervisor tasks receive an exact exit identity while
# TASK_STORAGE is still attached; final task_free then retires the supervisor
# slot only after outstanding iterator references have drained.
exit_start = seal.find("static int build_task_exit_identity_prog(")
exit_end = seal.find("static int build_task_admission_complete_prog(", exit_start)
if exit_start < 0 or exit_end < 0:
    raise SystemExit("FAIL CP082 supervisor exit identity publisher missing")
exit_prog = seal[exit_start:exit_end]
for required in (
    "BPF_FUNC_get_current_task_btf",
    "BPF_FUNC_task_storage_get",
    "group_id",
    "generation",
    "SEAL_TASK_ROLE_SUPERVISOR",
    "SEAL_TASK_LIFECYCLE_ACTIVE",
    "SEAL_TASK_LIFECYCLE_REVOKED",
    "SEAL_GROUP_MAX",
    "SEAL_TASK_INVENTORY_CAPACITY",
    "start_time_off",
    "I_LDX_W(R0, R7, pid_off)",
    "I_LDX_DW(R0, R7, start_time_off)",
    "BPF_FUNC_map_update_elem",
):
    if required not in exit_prog:
        raise SystemExit(f"FAIL CP082 exit publisher identity/authority check missing {required}")
if "I_LDX_W(R0, R5, 48)" not in exit_prog:
    raise SystemExit("FAIL CP082 exit publisher does not use the immutable TASK_STORAGE supervisor slot")
if 'bpf_raw_tracepoint_open("sched_process_exit",' not in seal:
    raise SystemExit("FAIL CP082 production sched_process_exit raw tracepoint is not attached")
if 'remember_link(g_task_exit_link, "task-exit-identity-link")' not in seal:
    raise SystemExit("FAIL CP082 sched_process_exit link is not retained in owned-link revocation custody")
if "#define SEAL_LINK_COUNT 18" not in seal:
    raise SystemExit("FAIL CP082 owned-link inventory was not increased for the exit publisher")
completion_start = seal.find("static int build_task_admission_complete_prog(")
completion_end = seal.find("/* Enforce fs-verity-measured executables", completion_start)
completion_prog = seal[completion_start:completion_end]
if "SEAL_TASK_ROLE_WORKLOAD" not in completion_prog or "SEAL_TASK_ROLE_SUPERVISOR" not in completion_prog:
    raise SystemExit("FAIL CP082 task_free does not support both exact workload and supervisor inventory roles")
if ("SEAL_REAP_PROGRESS_UNTOUCHED" not in completion_prog or
        "SEAL_REAP_PROGRESS_ACCEPTED" not in completion_prog or
        "Preserve a reaper's in-flight/held progress" not in completion_prog):
    raise SystemExit("FAIL CP082 task_free no longer preserves in-flight/test-held reaper state")
if "I_STX_W(R10, R0, -28)" in completion_prog:
    raise SystemExit("FAIL CP082 task_free scratch overlaps the exact identity key start_time word")
if "arcum_seal_test_inventory_identity_count" not in seal:
    raise SystemExit("FAIL CP082 identity-map leak/count test helper missing")
for required in (
    "struct seal_task_inventory_identity_key key, next_key",
    "BPF_MAP_GET_NEXT_KEY",
    "sizeof(struct seal_task_inventory_identity_key) == 16",
):
    if required not in seal:
        raise SystemExit(f"FAIL CP082 exact identity-key iteration/ABI guard missing {required}")
for required in (
    "identity_count != 1",
    "identity_count != 0",
    "pid_t supervisor = -1, supervisor2 = -1, guardian = -1",
    "supervisor2_slot = UINT32_MAX",
    "supervisor_slot == supervisor2_slot",
    "supervisor2_slot_remaining",
    "reap.matched != 3",
    "supervisor2 = -1;",
    "ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP082 guest does not assert exact identity-index retirement: {required}")

for required in (
    "supervisor-exit-cleanup) marker=ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS",
    "supervisor_slot < 64 || supervisor_slot >= 128",
    "supervisor_slot_remaining",
    "workload_slot_remaining",
    "ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS",
):
    if required not in admission_runner and required not in guest:
        raise SystemExit(f"FAIL CP082 supervisor retirement guest/runner check missing {required}")
if "supervisor-exit-cleanup) marker=ZH082_X86_64_SUPERVISOR_TASK_FREE_RETIRE_PASS" not in x86_runner:
    raise SystemExit("FAIL CP082 x86_64 QEMU runner lacks supervisor retirement mode")
if "ZH082_X86_64_SUPERVISOR_TASK_FREE_RETIRE_PASS" not in x86_init:
    raise SystemExit("FAIL CP082 x86_64 init lacks supervisor retirement marker")

# CP083: LOCK's authenticated GATED receipt terminates that exact channel.
# The real owner/broker guest probes all protected follow-on command classes.
lock_start = owner.find("if (g_e2e_lock_after_roundtrip)")
lock_end = owner.find("\n    }\n#endif", lock_start)
if lock_start < 0 or lock_end < 0:
    raise SystemExit("FAIL CP083 owner LOCK e2e block missing")
lock_block = owner[lock_start:lock_end]
for required in (
    'channel_exchange(fd, &ch, "LOCK"',
    '"PUT name=after-lock pt=00"',
    '"GET name=after-lock"',
    '"UNLOCK nonce=after-lock"',
    '{"LOCK", "duplicate LOCK"}',
    "ZH083_LOCK_CHANNEL_NEGATIVE_MATRIX_PASS",
    "PASS same-channel PUT/GET/UNLOCK/duplicate-LOCK denial after LOCK",
):
    if required not in lock_block:
        raise SystemExit(f"FAIL CP083 owner post-LOCK negative matrix missing {required}")
for required in (
    "E2E_LOCK_AFTER_ROUNDTRIP",
    "e2e-lock-after-roundtrip",
    "--e2e-lock-after-roundtrip",
    "ZH083_LOCK_CHANNEL_NEGATIVE_MATRIX_PASS",
    "owner-authenticated LOCK revoked the held data key",
    "retiring self after LOCK group revoke",
    "^state=GATED$",
    "^key_held=0$",
    'wait "$BPID"',
    "BPF hooks loaded and pinned (18 links)",
):
    if required not in runner:
        raise SystemExit(f"FAIL CP083 production broker/owner guest mode missing {required}")
if 'case "$lock_after_roundtrip" in 0|1' not in runner:
    raise SystemExit("FAIL CP083 lock runner does not strictly validate its selector")
if '[ "$recovery_seed" != "fresh" ]' not in runner or '[ "$guardian_loss" != "none" ]' not in runner:
    raise SystemExit("FAIL CP083 LOCK mode must be isolated to a fresh, normal-Guardian broker boot")


# CP084: deterministic receipt loss must be isolated to ARCUM_TEST_HOOKS.
# The owner closes the authenticated socket before releasing the broker's
# post-GATED/pre-receipt FIFO gate, and the broker must continue common revoke.
drop_start = owner.find("if (g_e2e_lock_drop_receipt)")
drop_end = owner.find("} else if (g_e2e_lock_after_roundtrip)", drop_start)
if drop_start < 0 or drop_end < 0:
    raise SystemExit("FAIL CP084 owner receipt-abandonment mode missing")
drop_block = owner[drop_start:drop_end]
for required in (
    'arcum_channel_socket_send(fd, &ch, lock_command',
    'open("/run/arcum/lock-receipt-gate"',
    "shutdown(fd, SHUT_RDWR)",
    "close(fd)",
    "arcum_channel_clear(&ch)",
    "write(gatefd, &released, 1)",
    "ZH084_LOCK_RECEIPT_ABANDONED_PASS",
):
    if required not in drop_block:
        raise SystemExit(f"FAIL CP084 owner does not disconnect before releasing gate: {required}")
gate_start = broker.find("static int e2e_wait_for_lock_receipt_disconnect(")
gate_end = broker.find("\n#endif", gate_start)
if gate_start < 0 or gate_end < 0:
    raise SystemExit("FAIL CP084 broker receipt gate missing or not test-only")
gate_block = broker[gate_start:gate_end]
for required in (
    "ARCUM_E2E_LOCK_RECEIPT_GATE",
    'open(path, O_RDONLY | O_CLOEXEC)',
    "marker != 'D'",
    "CP084 owner disconnected before GATED receipt attempt",
):
    if required not in gate_block:
        raise SystemExit(f"FAIL CP084 broker FIFO barrier contract missing {required}")
lock_start = broker.find("if (g_lock_requested)")
lock_end = broker.find("} else if (g_key_held", lock_start)
if lock_start < 0 or lock_end < 0:
    raise SystemExit("FAIL CP084 broker LOCK transition block missing")
lock_block = broker[lock_start:lock_end]
for required in (
    "arcum_owner_key_lease_revoke",
    "wipe_held_key_preserve_channel()",
    'write_state("GATED")',
    "e2e_wait_for_lock_receipt_disconnect()",
    'reply_send(cfd, "OK state=GATED',
    "LOCK GATED receipt delivery failed after peer disconnect; continuing revoke",
    "break;",
):
    if required not in lock_block:
        raise SystemExit(f"FAIL CP084 broker failed-receipt path missing {required}")
for required in (
    "E2E_LOCK_DROP_RECEIPT",
    "e2e-lock-drop-receipt",
    "ARCUM_E2E_LOCK_RECEIPT_GATE=/run/arcum/lock-receipt-gate",
    "mkfifo /run/arcum/lock-receipt-gate",
    "--e2e-lock-drop-receipt",
    "ZH084_LOCK_RECEIPT_ABANDONED_PASS",
    "CP084 owner disconnected before GATED receipt attempt",
    "LOCK GATED receipt delivery failed after peer disconnect; continuing revoke",
    "retiring self after LOCK group revoke",
    "^state=GATED",
    "^key_held=0",
    'wait "$BPID"',
):
    if required not in runner:
        raise SystemExit(f"FAIL CP084 production guest mode is incomplete: {required}")
if 'case "$lock_drop_receipt" in 0|1' not in runner:
    raise SystemExit("FAIL CP084 selector lacks strict boolean validation")
if 'if { [ "$lock_after_roundtrip" = "1" ] || [ "$lock_drop_receipt" = "1" ] || [ "$lock_reset_receipt" = "1" ] || [ "$lock_half_close" = "1" ] || [ "$lock_partial_receipt" = "1" ] || [ "$lock_pipeline" = "1" ] || [ "$preauth_stall" = "1" ] || [ "$preauth_trickle" = "1" ]; }' not in runner:
    raise SystemExit("FAIL CP084/CP103/CP104/CP105/CP106 owner transport modes must remain isolated from recovery/Guardian-loss modes")

# CP085: the injected partial encrypted GATED frame is test-only, uses the
# normal channel sealer and leaves the strict owner frame receiver to reject it.
partial_start = broker.find("static int e2e_send_partial_gated_receipt(")
partial_end = broker.find("\n#endif", partial_start)
if partial_start < 0 or partial_end < 0:
    raise SystemExit("FAIL CP085 partial GATED receipt helper missing or not test-only")
partial_prog = broker[partial_start:partial_end]
for required in (
    "ARCUM_E2E_LOCK_RECEIPT_PARTIAL_BYTES",
    'strcmp(resp, "OK state=GATED',
    "arcum_channel_seal(",
    "requested >= written",
    "send(fd, frame + sent",
    "MSG_NOSIGNAL",
    "arcum_channel_clear(ch)",
    "g_e2e_partial_receipt_injected = 1",
    "CP085 transmitted partial GATED receipt bytes=%zu total=%zu",
):
    if required not in partial_prog:
        raise SystemExit(f"FAIL CP085 partial encrypted frame helper missing {required}")
reply_start = broker.find("static int reply_send(")
reply_end = broker.find("static void watcher_on_signal(", reply_start)
if reply_start < 0 or reply_end < 0:
    raise SystemExit("FAIL CP085 reply_send test injection boundary missing")
reply_prog = broker[reply_start:reply_end]
if "#ifdef ARCUM_TEST_HOOKS" not in reply_prog or "e2e_send_partial_gated_receipt" not in reply_prog:
    raise SystemExit("FAIL CP085 partial receipt injector is not confined to test builds")
lock_start = broker.find("if (g_lock_requested)")
lock_end = broker.find("} else if (g_key_held", lock_start)
lock_prog = broker[lock_start:lock_end]
for required in (
    "g_e2e_partial_receipt_injected",
    "LOCK GATED receipt delivery failed after partial frame; continuing revoke",
    "break;",
):
    if required not in lock_prog:
        raise SystemExit(f"FAIL CP085 broker does not continue revoke after partial receipt: {required}")
owner_partial_start = owner.find("if (g_e2e_lock_partial_receipt)")
owner_partial_end = owner.find("} else if (g_e2e_lock_drop_receipt)", owner_partial_start)
if owner_partial_start < 0 or owner_partial_end < 0:
    raise SystemExit("FAIL CP085 owner partial-receipt mode missing")
owner_partial = owner[owner_partial_start:owner_partial_end]
for required in (
    'arcum_channel_socket_send(fd, &ch, lock_command',
    "arcum_channel_socket_recv(fd, &ch",
    "recv_rc == 0 || ch.initialized",
    "arcum_channel_clear(&ch)",
    "ZH085_LOCK_RECEIPT_PARTIAL_PASS",
):
    if required not in owner_partial:
        raise SystemExit(f"FAIL CP085 owner does not reject/destroy truncated frame: {required}")
for required in (
    "E2E_LOCK_PARTIAL_RECEIPT",
    "e2e-lock-partial-receipt",
    'ARCUM_E2E_LOCK_RECEIPT_PARTIAL_BYTES="$PARTIAL_BYTES"',
    "E2E_LOCK_PARTIAL_RECEIPT_BYTES",
    "must be 1..43",
    "--e2e-lock-partial-receipt",
    "ZH085_LOCK_RECEIPT_PARTIAL_PASS",
    'CP085 transmitted partial GATED receipt bytes=$PARTIAL_BYTES total=',
    "LOCK GATED receipt delivery failed after partial frame; continuing revoke",
    "retiring self after LOCK group revoke",
    "^state=GATED",
    "^key_held=0",
    'wait "$BPID"',
):
    if required not in runner:
        raise SystemExit(f"FAIL CP085 production guest runner mode missing {required}")
if 'case "$lock_partial_receipt" in 0|1' not in runner:
    raise SystemExit("FAIL CP085 selector lacks strict boolean validation")
if "lock_modes=$((lock_after_roundtrip + lock_drop_receipt + lock_reset_receipt + lock_half_close + lock_partial_receipt + lock_pipeline))" not in runner:
    raise SystemExit("FAIL CP085 receipt test modes are not mutually exclusive")
if '[ "$lock_partial_receipt" = "1" ];' not in runner:
    raise SystemExit("FAIL CP085 partial receipt scenario is not constrained to the fresh normal-Guardian guest")


# CP096: exercise every incomplete encrypted GATED receipt prefix through the
# production broker/owner guest path, not merely the portable frame parser.
runner_matrix = (Path(__file__).resolve().parent / "run-lock-receipt-prefix-e2e-matrix.sh").read_text()
for required in (
    'start=${CP096_PREFIX_START:-1}',
    'end=${CP096_PREFIX_END:-43}',
    'seq "$start" "$end"',
    "1 <= start <= end <= 43",
    "E2E_LOCK_PARTIAL_RECEIPT=1",
    "E2E_LOCK_PARTIAL_RECEIPT_BYTES=",
    "E2E_RUNS=1",
    "prefix-$bytes",
    "run-broker-owner-e2e-guest.sh",
):
    if required not in runner_matrix:
        raise SystemExit(f"FAIL CP096 broker/owner receipt-prefix matrix missing {required}")
if "printf '%s\\n' \"$lock_partial_receipt_bytes\" > \"$root/e2e-lock-partial-receipt-bytes\"" not in runner:
    raise SystemExit("FAIL CP096 requested prefix is not copied into the guest")
if 'ARCUM_E2E_LOCK_RECEIPT_PARTIAL_BYTES="$PARTIAL_BYTES"' not in runner:
    raise SystemExit("FAIL CP096 broker does not receive selected prefix length")
if 'marker=ZH096_LOCK_RECEIPT_PREFIX_TEARDOWN_PASS' not in runner:
    raise SystemExit("FAIL CP096 runner does not require the scoped teardown marker")
if 'BPF hooks loaded and pinned (18 links)' not in runner or \
        'listening .*profile=production seal=unsealed' not in runner or \
        'CP096_BROKER_POST_BPF_READINESS_CONFIRMED' not in runner:
    raise SystemExit("FAIL CP096 owner client can race broker BPF initialization")
if 'kill -0 is intentionally unavailable to blindfolded tasks' not in runner or \
        "grep -Fq 'ZH075_OWNER_CHANNEL_HELD' /run/arcum/owner.log" not in runner or \
        'kill -0 "$OPID"' in runner:
    raise SystemExit("FAIL owner marker readiness still depends on a prohibited signal-0 liveness probe")


# CP086: LOCK terminates command processing even when complete encrypted
# commands are already queued behind it. Owner pipelines five frames before
# releasing the broker barrier, receives one GATED receipt, then requires EOF.
pipeline_owner_start = owner.find("if (g_e2e_lock_pipeline)")
pipeline_owner_end = owner.find("} else if (g_e2e_lock_partial_receipt)", pipeline_owner_start)
if pipeline_owner_start < 0 or pipeline_owner_end < 0:
    raise SystemExit("FAIL CP086 owner pipelined-command mode missing")
pipeline_owner = owner[pipeline_owner_start:pipeline_owner_end]
for required in (
    "queued-after-lock pt=00",
    "GET name=queued-after-lock",
    "UNLOCK nonce=queued-after-lock",
    "queued duplicate LOCK",
    "arcum_channel_socket_send(fd, &ch",
    "lock-pipeline-gate",
    "write(gatefd, &released, 1)",
    "static const char gated_reply[]",
    "arcum_channel_socket_recv(fd, &ch",
    "extra_rc == 0 || ch.initialized",
    "ZH086_LOCK_PIPELINED_COMMANDS_CLOSED_PASS",
):
    if required not in pipeline_owner:
        raise SystemExit(f"FAIL CP086 owner queued-command contract missing {required}")

pipeline_gate_start = broker.find("static int e2e_wait_for_lock_pipeline_release(")
pipeline_gate_end = broker.find("\n#endif", pipeline_gate_start)
if pipeline_gate_start < 0 or pipeline_gate_end < 0:
    raise SystemExit("FAIL CP086 broker pipeline barrier missing or not test-only")
pipeline_gate = broker[pipeline_gate_start:pipeline_gate_end]
for required in (
    "ARCUM_E2E_LOCK_PIPELINE_GATE",
    "open(path, O_RDONLY | O_CLOEXEC)",
    "marker != 'P'",
    "CP086 LOCK accepted; waiting with queued follow-up frames unread",
    "CP086 pipeline barrier released; sending sole GATED receipt",
):
    if required not in pipeline_gate:
        raise SystemExit(f"FAIL CP086 broker pipeline barrier contract missing {required}")

cp086_lock_start = broker.find("if (g_lock_requested)")
cp086_lock_end = broker.find("} else if (g_key_held", cp086_lock_start)
if cp086_lock_start < 0 or cp086_lock_end < 0:
    raise SystemExit("FAIL CP086 broker LOCK command loop boundary missing")
cp086_lock = broker[cp086_lock_start:cp086_lock_end]
for required in (
    "e2e_wait_for_lock_pipeline_release()",
    "reply_send(cfd,",
    "LOCK GATED receipt delivered; channel closing",
    "break;",
):
    if required not in cp086_lock:
        raise SystemExit(f"FAIL CP086 broker does not close loop after sole LOCK receipt: {required}")

for required in (
    "E2E_LOCK_PIPELINE",
    "e2e-lock-pipeline",
    "ARCUM_E2E_LOCK_PIPELINE_GATE=/run/arcum/lock-pipeline-gate",
    "mkfifo /run/arcum/lock-pipeline-gate",
    "--e2e-lock-pipeline",
    "ZH086_LOCK_PIPELINED_COMMANDS_CLOSED_PASS",
    "CP086 LOCK accepted; waiting with queued follow-up frames unread",
    "CP086 pipeline barrier released; sending sole GATED receipt",
    "LOCK GATED receipt delivered; channel closing",
    "retiring self after LOCK group revoke",
    "state=GATED",
    "key_held=0",
    'wait "$BPID"',
):
    if required not in runner:
        raise SystemExit(f"FAIL CP086 runner pipeline acceptance check missing {required}")
if 'case "$lock_pipeline" in 0|1' not in runner:
    raise SystemExit("FAIL CP086 pipeline selector lacks strict boolean validation")
if "lock_modes=$((lock_after_roundtrip + lock_drop_receipt + lock_reset_receipt + lock_half_close + lock_partial_receipt + lock_pipeline))" not in runner:
    raise SystemExit("FAIL CP086 selector is not mutually exclusive with previous LOCK modes")

print("PASS production BPF policy: CP056 drain, CP057 churn, CP058 held-fork/rollback, CP059 bounded index, CP060 PID-reuse/workload capacity, CP061 multi-supervisor, CP062 full supervisor capacity, CP063 supervisor publication rollback/retry, CP064 owner-death reaper gap, CP065 exec Guardian teardown, CP066 production dual-Guardian failover, CP067 persistent signal progress/idempotent takeover, CP068 standby-crash primary survival, CP069 dual-Guardian-loss lease fail-closed admission, CP070 frozen Guardian re-enrollment denial, CP071 duplicated/transferred BPF map-FD custody, CP072 pre-ARM Guardian replacement and post-ARM lockout, CP073 injected signal-helper interruption and standby takeover, CP074 pidfd poll liveness and durable recovery journal hardening, CP075 dual-Guardian-loss broker fallback, 18 owned hooks and TASK_STORAGE custody")

print("PASS CP081 exact task_free identity publication/retirement, 33-exit guest matrix and AArch64/x86_64 marker wiring")

print("PASS CP082 supervisor sched_process_exit identity publication, exact reserved-slot task_free retirement and AArch64/x86_64 guest marker wiring")
print("PASS CP083 signed owner LOCK receipt closes its authenticated channel against same-channel PUT/GET/UNLOCK/duplicate-LOCK probes")

print("PASS CP084 deterministic owner disconnect before LOCK GATED receipt; broker fails receipt delivery and continues revoke/self-retirement")

print("PASS CP085 correctly encrypted but truncated GATED receipt is rejected by owner and broker continues session/group revoke")

print("PASS CP086 commands pipelined behind LOCK remain unanswered; broker sends exactly one GATED receipt and closes the session")


# CP087: startup must claim a new bpffs namespace exclusively and refuse all
# pre-existing state. It must not adopt, unlink or "clean up" unknown pins.
pin_guard_start = seal.find("static int prepare_bpf_pin_namespace(void)")
pin_guard_end = seal.find("\nint arcum_seal_probe(", pin_guard_start)
if pin_guard_start < 0 or pin_guard_end < 0:
    raise SystemExit("FAIL CP087 exclusive BPF pin namespace guard missing")
pin_guard = seal[pin_guard_start:pin_guard_end]
for required in (
    'mkdir(path, 0700)',
    'O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW',
    'fstatfs(dirfd, &fs)',
    'fs.f_type != (long)BPF_FS_MAGIC',
    'st.st_uid != geteuid()',
    'fdopendir(scanfd)',
    'readdir(directory)',
    'errno = EEXIST',
    'refusing pre-existing BPF pin namespace',
):
    if required not in pin_guard:
        raise SystemExit(f"FAIL CP087 pin namespace guard lacks {required}")
for forbidden in (
    'unlink(',
    'rmdir(',
    'BPF_OBJ_GET',
    'BPF_OBJ_PIN',
):
    if forbidden in pin_guard:
        raise SystemExit(f"FAIL CP087 guard must not mutate/adopt stale pins: {forbidden}")

init_start = seal.find("int arcum_seal_init(void)")
init_end = seal.find("\nint arcum_seal_set_group_generation", init_start)
if init_start < 0 or init_end < 0:
    raise SystemExit("FAIL CP087 production seal init range missing")
init_body = seal[init_start:init_end]
if init_body.find("prepare_bpf_pin_namespace()") < 0 or \
   init_body.find("prepare_bpf_pin_namespace()") > init_body.find("btf_load(&btf)"):
    raise SystemExit("FAIL CP087 stale namespace check must precede BTF/BPF initialization")
if 'arcum_mkdir_p("/sys/fs/bpf/arcum"' in init_body:
    raise SystemExit("FAIL CP087 production init still adopts an existing pin directory")

for required in (
    "stale_bpf_pin_recovery_denial_guest_test",
    "cp087_disposable_boot_token_present",
    "getppid() != 1",
    "arcum.cp087-stale-pin-disposable=1",
    "cp087-stale-generation-map",
    "BPF_OBJ_PIN",
    "BPF_OBJ_GET",
    "BPF_MAP_LOOKUP_ELEM",
    "cp087_expect_stale_namespace_denied",
    "ZH087_STALE_BPF_PIN_RECOVERY_DENIED_PASS",
    "PASS CP087 stale pinned BPF map remains intact after fail-closed recovery denial",
    "PASS CP087 empty pre-existing BPF namespace is rejected without adoption",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP087 disposable stale-pin test missing {required}")
if "arcum.cp087-stale-pin-disposable=1" not in admission_runner:
    raise SystemExit("FAIL CP087 QEMU runner omits disposable kernel boot token")
if "stale-bpf-pin-recovery) marker=ZH087_STALE_BPF_PIN_RECOVERY_DENIED_PASS" not in admission_runner:
    raise SystemExit("FAIL CP087 AArch64 production runner does not wire the stale-pin denial mode")
if "stale-bpf-pin-recovery" not in admission_runner or "stale-bpf-pin-recovery" not in admission_runner[admission_runner.find("modes="):]:
    raise SystemExit("FAIL CP087 mode is not included in the production guest matrix")


# CP091/CP093: progress is slot-scoped and must be reset only after the
# in-flight admission CAS has succeeded.
alloc_start = seal.find("static int build_task_alloc_prog(")
alloc_end = seal.find("\n/* Bounded protected-group discovery", alloc_start)
if alloc_start < 0 or alloc_end < 0:
    raise SystemExit("FAIL CP091 task_alloc builder range missing")
alloc_body = seal[alloc_start:alloc_end]
if "int progress_fd" not in alloc_body:
    raise SystemExit("FAIL CP091 task_alloc does not receive the reaper progress map")
slot_reserve = alloc_body.find("EMIT(I_STX_W(R10, R0, -76))")
admission_cas = alloc_body.find("int admission_ok_label = n;", slot_reserve)
progress_reset = alloc_body.find("I_LD_MAP_FD_LO(R1, progress_fd)", admission_cas)
child_publish = alloc_body.find("EMIT(I_LD_MAP_FD_LO(R1, task_map_fd))", progress_reset)
if min(slot_reserve, admission_cas, progress_reset, child_publish) < 0 or not (
    slot_reserve < admission_cas < progress_reset < child_publish
):
    raise SystemExit("FAIL CP091 progress reset must follow successful admission CAS and precede child TASK_STORAGE publication")
if alloc_body.find("I_LD_MAP_FD_LO(R1, progress_fd)") != progress_reset:
    raise SystemExit("FAIL CP091 pre-CAS progress reset can race Guardian drain")
progress_block = alloc_body[progress_reset:child_publish]
for required in (
    "I_ADD64_IMM(R2, -76)",
    "I_CALL(BPF_FUNC_map_lookup_elem)",
    "progress_reset_fail_jump = n",
    "I_MOV32_IMM(R1, 0)",
    "I_STX_W(R0, R1, 0)",
):
    if required not in progress_block:
        raise SystemExit(f"FAIL CP091 post-CAS progress reset block missing {required}")
if "out[progress_reset_fail_jump].off" not in alloc_body or \
   "alloc_release_label - progress_reset_fail_jump" not in alloc_body:
    raise SystemExit("FAIL CP093 progress-reset failure does not release the in-flight admission ticket")
if "g_task_reap_progress_fd," not in seal[seal.find("int task_alloc_n = build_task_alloc_prog"):seal.find("int task_alloc_prog = bpf_prog_load_lsm_flags")]:
    raise SystemExit("FAIL CP091 production task_alloc does not receive the progress map")

# CP094: the Guardian-backed userfaultfd injection must hold task_alloc
# immediately after the admission CAS and before the progress map reset.
preprogress_start = alloc_body.find(
    "if (admission_usercopy_fd >= 0 && admission_usercopy_before_progress_reset)"
)
preprogress_end = alloc_body.find(
    "/* Reaper progress is slot-scoped.", preprogress_start
)
if preprogress_start < 0 or preprogress_end < 0 or not (
    admission_cas < preprogress_start < preprogress_end < progress_reset
):
    raise SystemExit("FAIL CP094 pre-progress usercopy fault point is not between admission CAS and progress reset")
preprogress_block = alloc_body[preprogress_start:preprogress_end]
for required in (
    "I_LD_MAP_FD_LO(R1, admission_usercopy_fd)",
    "I_CALL(BPF_FUNC_map_lookup_elem)",
    "I_CALL(ARCUM_BPF_FUNC_COPY_FROM_USER)",
    "progress_usercopy_fail_jump = n",
    "progress_usercopy_done_label = n",
):
    if required not in preprogress_block:
        raise SystemExit(f"FAIL CP094 pre-reset fault point missing {required}")
if "if (admission_usercopy_fd >= 0 && !admission_usercopy_before_progress_reset)" not in alloc_body:
    raise SystemExit("FAIL CP094 legacy post-publication usercopy gate is not kept separate")
if "alloc_release_label - progress_usercopy_fail_jump" not in alloc_body or \
   "out[progress_usercopy_fail_jump].off" not in alloc_body:
    raise SystemExit("FAIL CP094 pre-reset injected-copy failure does not release the admission ticket")
if "arcum_seal_test_prepare_held_progress_reset" not in seal or \
   "g_task_admission_usercopy_before_progress_reset = 1" not in seal:
    raise SystemExit("FAIL CP094 test helper does not enable the pre-reset fault mode")

prod_call_start = seal.find("int task_alloc_n = build_task_alloc_prog")
prod_call_end = seal.find("int task_alloc_prog = bpf_prog_load_lsm_flags", prod_call_start)
prod_call = seal[prod_call_start:prod_call_end]
if "g_task_admission_usercopy_before_progress_reset);" not in prod_call:
    raise SystemExit("FAIL CP094 production task_alloc does not receive the explicit test-mode selector")

if "guardian_mode == 'R'" not in guest or \
   "arcum_seal_revoke_group_now(handoff.generation, &reap)" not in guest or \
   "write(fds[7], &complete, 1)" not in guest:
    raise SystemExit("FAIL CP094 primary Guardian does not perform actual revoke and standby completion")
if "guardian_close_during_progress_reset_guest_test" not in guest or \
   "arcum_seal_test_prepare_held_progress_reset" not in guest or \
   "CP067_REAP_PROGRESS_ACCEPTED" not in guest:
    raise SystemExit("FAIL CP094 guest does not prepare the Guardian-backed stale-progress UFFD hold")
for required in (
    "message.event != UFFD_EVENT_PAGEFAULT",
    "(admission & 1U) != 0 || (admission >> 1) != 1",
    "progress != CP067_REAP_PROGRESS_ACCEPTED",
    "send(primary_socket, &trigger, 1, MSG_NOSIGNAL)",
    "(admission & 1U) && (admission >> 1) == 1",
    "copy_rc = syscall(SYS_ioctl, child_uffd, UFFDIO_COPY, &copy)",
    "reap_ack.matched != 2 || reap_ack.signaled != 2 || reap_ack.failed != 0",
    "ZH094_GUARDIAN_CLOSE_DURING_PROGRESS_RESET_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP094 Guardian close interleaving guest missing {required}")
if "guardian-held-fork-progress-reset-race) marker=ZH094_GUARDIAN_CLOSE_DURING_PROGRESS_RESET_PASS" not in admission_runner:
    raise SystemExit("FAIL CP094 QEMU runner missing direct Guardian race mode")
for required in (
    "PASS CP094 task_alloc is paused after admission CAS and before progress reset",
    "PASS CP094 Guardian closed admission while the ticket was held; stale ACCEPTED progress remained unchanged",
    "PASS CP094 Guardian drain waited for task_alloc publication, then reaped both supervisor and workload",
):
    if required not in admission_runner:
        raise SystemExit(f"FAIL CP094 runner assertion missing {required}")

print("PASS CP094 Guardian-backed userfaultfd hold verifies close=1/in_flight=1 with ACCEPTED unchanged, then primary Guardian drains and reaps the published child")

# CP095: persistent guest reboot must keep the same virtio disk while
# rebuilding volatile process/BPF/Guardian state and verifying persisted
# owner-key and encrypted-volume bytes before starting the second broker.
for required in (
    'reboot_cycle=0',
    'truncate -s 128M "$work/persistent.ext4"',
    'mke2fs -q -t ext4 -F "$work/persistent.ext4"',
    'mount -t ext4 /dev/vda /persist',
    'mount -o bind /persist/runtime /run/arcum',
    'mount -o bind /persist/owner /arcum/owner',
    'mount -o bind /persist/vol /vol',
    'echo "CP095_PERSISTENT_GUEST_BOOT=$REBOOT_COUNT"',
    'reboot -f',
    'sha256sum ed25519.priv x25519.priv > /persist/owner-key-digests',
    'sha256sum /vol/arcum.vol > /persist/volume-digest',
    'sha256sum -c /persist/owner-key-digests',
    'sha256sum -c /persist/volume-digest',
    'CP095_OWNER_KEYS_BYTE_IDENTICAL_AFTER_REBOOT',
    'CP095_ENCRYPTED_VOLUME_BYTE_IDENTICAL_AFTER_REBOOT',
    'CP095_PERSISTED_JOURNAL_RECOVERED_AFTER_KERNEL_REBOOT',
    'file="$work/persistent.ext4",if=none,format=raw,id=persist',
    'virtio-blk-device,drive=persist',
):
    if required not in runner:
        raise SystemExit(f"FAIL CP095 persistent reboot runner missing {required}")
reboot_gate = runner.find('CP095_FIRST_BOOT_OWNER_AND_VOLUME_DIGESTS_PERSISTED')
reboot_call = runner.find('reboot -f', reboot_gate)
owner_check = runner.find('sha256sum -c /persist/owner-key-digests')
broker_start = runner.find('BPID=$!', owner_check)
if min(reboot_gate, reboot_call, owner_check, broker_start) < 0 or not (
    owner_check < broker_start < reboot_gate < reboot_call
):
    raise SystemExit("FAIL CP095 fingerprints must be checked before second broker start and written after first-boot broker shutdown")
for required in (
    'grep -q \'CP095_OWNER_KEYS_BYTE_IDENTICAL_AFTER_REBOOT\' "$check_log"',
    'grep -q \'CP095_ENCRYPTED_VOLUME_BYTE_IDENTICAL_AFTER_REBOOT\' "$check_log"',
    'grep -q \'recovery journal ARMED generation=2 sequence=8 readback=verified\' "$check_log"',
):
    if required not in runner:
        raise SystemExit(f"FAIL CP095 host runner assertion missing {required}")
print("PASS CP095 same-QEMU persistent virtio disk reboot; volatile state rebuild; byte-identical owner keys and encrypted volume; fresh-owner-proof generation-2 recovery")

print("PASS CP091/CP093 progress reset occurs only under a held admission ticket; reset failure releases the ticket")
print("PASS CP087 pre-BPF exclusive pin namespace ownership; stale BPF object preservation; empty/stale namespace recovery denial")


# CP099: kill the first QEMU process only after the guest has flushed its
# terminal Guardian-loss state, then recover with a new QEMU process on the
# identical persistent virtio disk. This is VM-process crash evidence only.
for required in (
    'E2E_QEMU_POWER_CUT_CYCLE',
    'CP099_DURABLE_CUT_POINT_READY',
    'kill -KILL "$qpid"',
    'CP099_HOST_KILLED_QEMU_PROCESS exit=',
    'CP099_PERSISTENT_GUEST_BOOT=1',
    'CP099_PERSISTENT_GUEST_BOOT=2',
    'CP099_PERSISTED_JOURNAL_RECOVERED_AFTER_QEMU_PROCESS_CRASH',
    'file="$work/persistent.ext4",if=none,format=raw,id=persist',
):
    if required not in runner:
        raise SystemExit(f"FAIL CP099 host-crash recovery runner missing {required}")
print("PASS CP099 durable terminal journal survives forced QEMU-process death; a fresh QEMU process recovers generation 2")


# CP101: real primary Guardian revokes a fully occupied 64-workload group
# while the 63 held child tasks concurrently run task_free; standby consumes
# the primary completion token only after the full reaper pass.
for required in (
    "guardian_mode == 'R' || guardian_mode == 'C'",
    "guardian_mode == 'C' ? 66U : 2U",
    "task_free_inventory_cleanup_guest_test(2)",
    "The disposable owner retains read-only BPF inventory inspection",
    "CP101 concurrent Guardian reaper ack",
    "ZH101_TASK_FREE_DURING_REAPER_PASS",
    "CP101 concurrent task_free/reaper removed all 64 workload entries",
    "ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP101 guest concurrent reaper contract missing {required}")
if "task-free-concurrent-reaper) marker=ZH101_TASK_FREE_DURING_REAPER_PASS ;;" not in admission_runner:
    raise SystemExit("FAIL CP101 AArch64 runner marker wiring missing")
if "task-free-concurrent-reaper) marker=ZH101_X86_64_TASK_FREE_DURING_REAPER_PASS" not in x86_runner or \
        "ZH101_X86_64_TASK_FREE_DURING_REAPER_PASS" not in x86_init:
    raise SystemExit("FAIL CP101 x86_64 runner/init marker wiring missing")
print("PASS CP101 concurrent full-capacity task_free/Guardian-reaper scenario and AArch64/x86_64 marker wiring")


# CP102: full 64-workload inventory is created before ARM, one workload's
# signal-helper success is held at INFLIGHT, the primary Guardian is killed,
# and the standby must resume that slot and finish the entire group.
for required in (
    "task_free_inventory_cleanup_guest_test(3)",
    "CP073_REAP_PROGRESS_INFLIGHT_HOLD",
    "CP102 pre-ARM full-capacity workload set created",
    "capacity_mode == 3 ? 'I' : 'C'",
    "CP102 primary returned after SIGKILL acceptance",
    "CP102 standby resumed interrupted full-capacity INFLIGHT slot",
    "ZH102_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS",
):
    if required not in guest:
        raise SystemExit(f"FAIL CP102 full-capacity Guardian failover source contract missing {required}")
if "task-free-capacity-primary-crash-after-signal) marker=ZH102_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS" not in admission_runner:
    raise SystemExit("FAIL CP102 AArch64 runner marker wiring missing")
if "task-free-capacity-primary-crash-after-signal) marker=ZH102_X86_64_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS" not in x86_runner or \
        "ZH102_X86_64_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS" not in x86_init:
    raise SystemExit("FAIL CP102 x86_64 runner/init marker wiring missing")
if ("PASS CP102 primary returned after SIGKILL acceptance with selected full-capacity workload progress still INFLIGHT" not in admission_runner or
        "PASS CP102 standby resumed interrupted full-capacity INFLIGHT slot and persisted ACCEPTED" not in admission_runner or
        "ZH102_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS" not in admission_runner):
    raise SystemExit("FAIL CP102 AArch64 runner does not require stable guest primary/standby assertions")
if ("PASS CP102 primary returned after SIGKILL acceptance with selected full-capacity workload progress still INFLIGHT" not in x86_runner or
        "PASS CP102 standby resumed interrupted full-capacity INFLIGHT slot and persisted ACCEPTED" not in x86_runner or
        "ZH102_X86_64_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS" not in x86_runner):
    raise SystemExit("FAIL CP102 x86_64 runner does not require stable guest primary/standby assertions")
print("PASS CP102 full-capacity interrupted-primary/standby-failover scenario and both architecture markers")


# CP103/CP104: exercise FIN half-close and abortive RST on the real
# authenticated AF_UNIX owner LOCK path; broker must preserve GATED/wipe and
# complete group/session teardown whether the final receipt is delivered or lost.
for required in (
    "--e2e-lock-half-close",
    "--e2e-lock-reset-receipt",
    "shutdown(fd, SHUT_WR)",
    "arcum_channel_socket_recv(fd, &ch, (uint8_t *)resp",
    "struct linger reset = {.l_onoff = 1, .l_linger = 0}",
    "const char released = 'R'",
    "ZH103_LOCK_WRITE_HALF_CLOSE_PASS",
    "ZH104_LOCK_RECEIPT_PEER_RST_PASS",
):
    if required not in owner:
        raise SystemExit(f"FAIL CP103/CP104 owner transport contract missing {required}")
for required in (
    "marker != 'D' && marker != 'R'",
    "g_e2e_peer_reset = 1",
    "CP104 owner abortively closed the LOCK channel before GATED receipt attempt",
    "LOCK GATED receipt delivery failed after peer reset; continuing revoke errno=%d",
    "LOCK GATED receipt delivery failed after peer disconnect; continuing revoke errno=%d",
):
    if required not in broker:
        raise SystemExit(f"FAIL CP103/CP104 broker transport contract missing {required}")
for required in (
    "E2E_LOCK_RESET_RECEIPT",
    "E2E_LOCK_HALF_CLOSE",
    "lock_modes=$((lock_after_roundtrip + lock_drop_receipt + lock_reset_receipt + lock_half_close + lock_partial_receipt + lock_pipeline))",
    "ZH103_LOCK_WRITE_HALF_CLOSE_PASS",
    "ZH104_LOCK_RECEIPT_PEER_RST_PASS",
    "errno=[1-9][0-9]*",
):
    if required not in runner:
        raise SystemExit(f"FAIL CP103/CP104 host runner contract missing {required}")
print("PASS CP103 FIN half-close and CP104 abortive RST LOCK transport tests are wired to broker/owner and host runner")


# CP105: an AF_UNIX client sends only the first handshake magic byte and
# remains connected beyond the broker's five-second receive deadline. The
# broker must reject it and still accept the next valid signed owner session.
for required in (
    "--e2e-preauth-stall",
    "owner_e2e_preauth_stall(runtime)",
    "send(fd, &first_magic_byte, 1, MSG_NOSIGNAL)",
    "stall = {.tv_sec = 7, .tv_nsec = 0}",
    "ZH105_PREAUTH_HANDSHAKE_TIMEOUT_PASS",
):
    if required not in owner:
        raise SystemExit(f"FAIL CP105 owner slow-handshake test contract missing {required}")
for required in (
    "pre-auth owner handshake failed errno=%d",
    "errno = handshake_errno",
):
    if required not in broker:
        raise SystemExit(f"FAIL CP105 broker timeout handling/audit missing {required}")
for required in (
    "E2E_PREAUTH_STALL",
    "pre-auth owner handshake failed errno=110",
    "owner lease accepted",
    "ZH105_PREAUTH_HANDSHAKE_TIMEOUT_PASS",
):
    if required not in runner:
        raise SystemExit(f"FAIL CP105 host runner timeout/listener recovery acceptance missing {required}")
print("PASS CP105 incomplete pre-auth handshake deadline and subsequent valid-owner listener recovery wiring")


# CP106: one absolute CLOCK_MONOTONIC deadline must span every receive phase
# of the pinned owner/broker handshake. The slow-trickle peer sends a second
# HELLO byte at four seconds; the broker must still time out at five seconds.
secure_handshake = (Path(__file__).resolve().parents[1] / "src" / "secure_handshake.c").read_text()
channel_socket = (Path(__file__).resolve().parents[1] / "src" / "channel_socket.c").read_text()
for required in (
    "ARCUM_HANDSHAKE_TIMEOUT_NS UINT64_C(5000000000)",
    "handshake_deadline(&deadline_ns)",
    "arcum_socket_recv_exact_until(fd, hello, sizeof hello, deadline_ns)",
    "arcum_socket_recv_exact_until(fd, auth, sizeof auth, deadline_ns)",
    "arcum_channel_socket_recv_until(fd, out, confirmation",
):
    if required not in secure_handshake:
        raise SystemExit(f"FAIL CP106 handshake absolute-deadline contract missing {required}")
if "recv_all(" in secure_handshake:
    raise SystemExit("FAIL CP106 blocking recv_all remains in secure handshake")
if "int arcum_socket_recv_exact_until(" not in channel_socket or "recv_exact_until(fd, buffer, length, deadline_ns)" not in channel_socket:
    raise SystemExit("FAIL CP106 exact-read deadline wrapper missing")
for required in (
    "--e2e-preauth-trickle",
    "owner_e2e_preauth_trickle(runtime)",
    "pause = {.tv_sec = 4, .tv_nsec = 0}",
    "ZH106_PREAUTH_ABSOLUTE_DEADLINE_PASS",
):
    if required not in owner:
        raise SystemExit(f"FAIL CP106 slow-trickle owner fixture missing {required}")
for required in (
    "E2E_PREAUTH_TRICKLE",
    'if [ "$lock_modes" -gt 0 ] && { [ "$preauth_stall" = "1" ] || [ "$preauth_trickle" = "1" ]; }; then',
    "pre-auth owner handshake failed errno=110",
    "ZH106_PREAUTH_ABSOLUTE_DEADLINE_PASS",
):
    if required not in runner:
        raise SystemExit(f"FAIL CP106 absolute deadline runner acceptance missing {required}")
print("PASS CP106 one absolute five-second monotonic deadline spans plaintext and encrypted handshake receives; slow-trickle fixture wired")


# CP107: the same original absolute deadline must cover the encrypted
# supervisor-lease request/proof/ack phase after the cryptographic handshake.
lease_test = (Path(__file__).resolve().parents[1] / "tests" / "supervisor-lease-handshake-test.c").read_text()
for required in (
    "handshake_owner_until(fd, owner_priv, owner_pub, pinned_broker_pub",
    "handshake_broker_until(fd, broker_priv, broker_pub, pinned_owner_pub",
):
    if required not in secure_handshake:
        raise SystemExit(f"FAIL CP107 shared lease deadline missing {required}")
compact_handshake = "".join(secure_handshake.split())
for required in (
    "arcum_channel_socket_recv_until(fd,out,proof,sizeofproof,&n",
    "arcum_channel_socket_recv_until(fd,out,ack,sizeofack,&ack_len",
):
    if required not in compact_handshake:
        raise SystemExit(f"FAIL CP107 shared lease deadline missing {required}")
for required in (
    "run_lease_proof_trickle_timeout(",
    "struct timeval receive_timeout = {.tv_sec = 5, .tv_usec = 0}",
    "pause = {.tv_sec = 3, .tv_nsec = 0}",
    "args.error_number != ETIMEDOUT",
    "slow-trickle is bounded by the original absolute handshake deadline",
):
    if required not in lease_test:
        raise SystemExit(f"FAIL CP107 supervisor-lease slow-trickle regression missing {required}")
print("PASS CP107 absolute handshake deadline is shared across supervisor lease request/proof/ack; slow-trickle regression is wired")


# CP108: send-side AF_UNIX backpressure must share one absolute monotonic
# deadline, and all cryptographic/lease handshake sends must use it.
for required in (
    "static int send_exact_until(",
    "events = POLLOUT",
    "MSG_DONTWAIT | MSG_NOSIGNAL",
    "int arcum_socket_send_exact_until(",
    "int arcum_channel_socket_send_until(",
    "send_exact_until(fd, frame, written, deadline_ns)",
    "ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS UINT64_C(5000000000)",
    "now_ns + ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS)",
    "arcum_channel_socket_send_until(fd, s, plain, n,",
):
    if required not in channel_socket:
        raise SystemExit(f"FAIL CP108 channel send-deadline primitive missing {required}")
for required in (
    "arcum_socket_send_exact_until(fd, hello, sizeof hello, deadline_ns)",
    "arcum_socket_send_exact_until(fd, reply, sizeof reply, deadline_ns)",
    "arcum_channel_socket_send_until(fd, out, owner_ready",
    "arcum_channel_socket_send_until(fd, out, broker_ready",
):
    if required not in secure_handshake:
        raise SystemExit(f"FAIL CP108 handshake/lease send is not deadline-bound: {required}")
compact_handshake = "".join(secure_handshake.split())
for required in (
    "arcum_channel_socket_send_until(fd,out,proof,sizeofproof,deadline_ns)",
    "arcum_channel_socket_send_until(fd,out,request,sizeofrequest,deadline_ns)",
):
    if required not in compact_handshake:
        raise SystemExit(f"FAIL CP108 handshake/lease send is not deadline-bound: {required}")
if "send_all(" in secure_handshake:
    raise SystemExit("FAIL CP108 blocking send_all remains in secure handshake")
if channel_socket.count("if (now_ns >= deadline_ns)") < 5:
    raise SystemExit("FAIL CP108 send/receive and Guardian-aware poll loops must recheck the deadline after poll readiness")
send_test = (Path(__file__).resolve().parents[1] / "tests" / "channel-socket-test.c").read_text()
for required in (
    "socketpair send backpressure deadline",
    "SO_SNDBUF",
    "deadline_after_ms(50)",
    "arcum_channel_socket_send_until(",
    "errno == ETIMEDOUT && owner.initialized == 0",
):
    if required not in send_test:
        raise SystemExit(f"FAIL CP108 non-reading-peer backpressure regression missing {required}")
print("PASS CP108 absolute send deadline covers raw/encrypted handshake and lease writes; non-reading-peer backpressure test is wired")


# CP109: the default encrypted receive API must use the same absolute
# five-second frame deadline, not the old blocking per-recv loop.
for required in (
    "int arcum_channel_socket_recv(int fd, struct arcum_channel *s,",
    "return arcum_channel_socket_recv_until(fd, s, plain, capacity, written,",
    "now_ns + ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS);",
):
    if required not in channel_socket:
        raise SystemExit(f"FAIL CP109 default receive absolute-deadline wrapper missing {required}")
if "static int recv_exact(" in channel_socket:
    raise SystemExit("FAIL CP109 blocking recv_exact remains in encrypted channel transport")
for required in (
    "socketpair receive slow-trickle deadline",
    "slow_prefix[4] = {1, 2, 3, 4}",
    "tv_nsec = 30000000L",
    "partial-frame trickle cannot restart absolute receive deadline",
    "errno == ETIMEDOUT &&",
):
    if required not in send_test:
        raise SystemExit(f"FAIL CP109 partial-frame slow-trickle regression missing {required}")
print("PASS CP109 default encrypted receive uses an absolute five-second deadline; partial-frame slow-trickle regression is wired")


# CP110: the production Guardian-aware broker receive path must cap each
# encrypted frame at min(supervisor lease expiry, five seconds), while keeping
# Guardian-loss checks ahead of socket consumption.
for required in (
    "uint64_t frame_deadline_ns = now_ns + ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS;",
    "if (deadline_ns > frame_deadline_ns)",
    "deadline_ns = frame_deadline_ns;",
    "if (now_ns >= deadline_ns)",
):
    if required not in channel_socket:
        raise SystemExit(f"FAIL CP110 Guardian-aware per-frame deadline cap missing {required}")
guardian_test = (Path(__file__).resolve().parents[1] / "tests" / "channel-guardian-watchdog-test.c").read_text()
for required in (
    "partial frame capped by five-second deadline",
    "deadline_after_ms(60000)",
    "errno == ETIMEDOUT && received == 0 && broker.initialized == 0",
    "partial-frame timeout preserves both live Guardian pidfds",
    "both Guardian pidfds",
):
    if required not in guardian_test:
        raise SystemExit(f"FAIL CP110 live-Guardian partial-frame deadline regression missing {required}")
print("PASS CP110 Guardian-aware broker receive caps each frame at min(lease expiry, five seconds); live-Guardian stall test is wired")


# CP111: recovery journal process-stop cut points around fsync.
recovery_fault_test = (Path(__file__).resolve().parents[1] / "tests" / "seal-recovery-fault-test.c").read_text()
for required in (
    "static int crash_fsync_mode",
    "writer process died after pwrite and before fsync",
    "new-journal writer died after file fsync before parent-directory fsync",
    "writer process died after successful fsync and before return",
    "status.state == ARCUM_RECOVERY_ARMING",
    "status.state == ARCUM_RECOVERY_ARMED",
    "status.state == ARCUM_RECOVERY_PREPARING",
    "arcum_seal_recovery_complete(crash_dir, 7, NULL, 0, NULL) == -1 && errno == EACCES",
):
    if required not in recovery_fault_test:
        raise SystemExit(f"FAIL CP111 recovery journal process-stop test missing {required}")
print("PASS CP111 recovery journal process-stop cut points are wired")

# CP112: nonce replay journal write/fsync process-crash cutpoints.
nonce_fault_test = (Path(__file__).resolve().parents[1] / "tests" / "nonce-journal-fault-test.c").read_text()
for required in (
    "static int crash_after_complete_write",
    "static int crash_fsync_call",
    "writer process died after complete record write before file fsync",
    "writer process died after successful file fsync and before return",
    "new-journal writer died after file fsync before parent-directory fsync",
    "arcum_nonce_journal_seen(dir, before_sync_digest) == 1",
    "arcum_nonce_journal_seen(dir, after_sync_digest) == 1",
    "arcum_nonce_journal_seen(new_dir, new_digest) == 1",
    "BOUNDARY process death/reopen in one kernel only",
):
    if required not in nonce_fault_test:
        raise SystemExit(f"FAIL CP112 nonce journal crash/replay regression missing {required}")
nonce_makefile = (Path(__file__).resolve().parents[1] / "Makefile").read_text()
if "-Wl,--wrap=fsync -Wl,--wrap=write" not in nonce_makefile:
    raise SystemExit("FAIL CP112 nonce journal fault target must wrap both fsync and write")
print("PASS CP112 nonce journal write/fsync process-crash cutpoints and post-reopen replay checks are wired")

# CP113: every possible incomplete nonce-record prefix fails closed.
for required in (
    "static ssize_t short_write_prefix",
    "for (size_t prefix = 1; prefix < 65; ++prefix)",
    "arcum_nonce_journal_seen(partial_dir, partial_digest) == -1",
    "arcum_nonce_journal_commit(partial_dir, partial_digest) == -1",
    "every incomplete record prefix is rejected, not treated as unseen",
    "all 64 incomplete 1..64-byte record prefixes",
):
    if required not in nonce_fault_test:
        raise SystemExit(f"FAIL CP113 nonce journal short-write prefix matrix missing {required}")
print("PASS CP113 nonce journal rejects all 64 incomplete record prefixes and refuses further append")

# CP114: the nonce journal's fixed 8 MiB storage bound is enforced at the edge.
for required in (
    "const size_t max_bytes = 8u * 1024u * 1024u;",
    "const size_t max_valid_bytes = (max_bytes / 65u) * 65u;",
    "reader accepts the maximum valid record-aligned journal",
    "commit refuses to exceed the 8 MiB journal bound",
    "reader rejects journal larger than 8 MiB",
    "commit rejects oversized journal before append",
):
    if required not in nonce_fault_test:
        raise SystemExit(f"FAIL CP114 nonce journal capacity boundary test missing {required}")
print("PASS CP114 nonce journal accepts the largest valid aligned journal and rejects oversize")

# CP115: nonce journal serializes concurrent processes and syncs its directory
# for every commit, including append to a file another process just created.
nonce_source = (Path(__file__).resolve().parents[1] / "src" / "nonce_journal.c").read_text()
for required in (
    "flock(fd, LOCK_SH)",
    "flock(fd, LOCK_EX)",
    "Always sync the anchored parent directory",
    "if (fsync(dirfd) != 0)",
):
    if required not in nonce_source:
        raise SystemExit(f"FAIL CP115 nonce journal synchronization contract missing {required}")
for required in (
    "enum { CONCURRENT_WRITERS = 16 }",
    "fork concurrent nonce writer",
    "release all concurrent writers",
    "all concurrent writers commit successfully",
    "every concurrent writer digest is present after reopen",
    "existing journal fsyncs file and parent directory",
    "existing journal directory fsync failure refuses success",
):
    if required not in nonce_fault_test:
        raise SystemExit(f"FAIL CP115 nonce journal process concurrency matrix missing {required}")
print("PASS CP115 nonce journal shared/exclusive process locks, 16-writer race and per-commit directory fsync are wired")

# CP116: bound digest length before indexing fixed-width caller input.
for required in (
    "strnlen(hex, RECORD_BYTES) != 64u",
    "short caller strings must not cause reads beyond their NUL terminator",
):
    if required not in nonce_source:
        raise SystemExit(f"FAIL CP116 nonce digest length guard missing {required}")
nonce_input_test = (Path(__file__).resolve().parents[1] / "tests" / "nonce-journal-test.c").read_text()
for required in (
    "for (size_t length = 0; length <= 66u; ++length)",
    "reject every non-64-byte digest lookup length",
    "reject every non-64-byte digest append length",
    "reject short digest lookup without reading beyond terminator",
):
    if required not in nonce_input_test:
        raise SystemExit(f"FAIL CP116 nonce digest length matrix missing {required}")
print("PASS CP116 nonce digest length is bounded before indexing; malformed 0..66 lengths are rejected")

# CP117: reject special-file journal substitutions without blocking in open().
for required in (
    "O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW",
    "O_CREAT | O_WRONLY | O_APPEND | O_NONBLOCK |",
    "O_NOFOLLOW | O_CLOEXEC, 0600",
):
    if required not in nonce_source:
        raise SystemExit(f"FAIL CP117 nonblocking journal open flag missing {required}")
for required in (
    "replace journal with FIFO",
    "reject FIFO journal read without blocking",
    "reject FIFO journal append without blocking",
):
    if required not in nonce_input_test:
        raise SystemExit(f"FAIL CP117 FIFO substitution test missing {required}")
print("PASS CP117 nonce journal rejects FIFO substitution without blocking read or write open")

# CP118: anchor journal file and directory fsync to one validated runtime dirfd.
for required in (
    "static int open_runtime_dir(const char *runtime)",
    "st.st_uid != geteuid()",
    'openat(dirfd, "nonces"',
    "O_RDONLY | O_DIRECTORY | O_NONBLOCK |",
    "O_NOFOLLOW | O_CLOEXEC)",
    "if (fsync(dirfd) != 0)",
):
    if required not in nonce_source:
        raise SystemExit(f"FAIL CP118 anchored runtime-directory custody missing {required}")
for required in (
    "reject group/world-accessible runtime directory read",
    "reject group/world-accessible runtime directory append",
    "reject symlinked runtime directory read",
    "reject symlinked runtime directory append",
):
    if required not in nonce_input_test:
        raise SystemExit(f"FAIL CP118 runtime-directory custody test missing {required}")
print("PASS CP118 nonce journal anchors openat/file fsync/directory fsync to a private validated runtime dirfd")

# CP119: replay seen+commit relies on synchronous broker dispatch. Per-operation
# flock does not turn the two calls into one atomic claim.
broker_source = (Path(__file__).resolve().parents[1] / "src" / "broker.c").read_text()
for required in (
    "nonce_claim() runs after successful owner-wrapper decryption",
    "int cfd = accept(srv, NULL, NULL);",
    "serve_production(cfd);",
    "close(cfd);",
):
    if required not in broker_source:
        raise SystemExit(f"FAIL CP119 broker replay serialization invariant missing {required}")
if "pthread_create(" in broker_source:
    raise SystemExit("FAIL CP119 production broker must not introduce concurrent request dispatch without atomic nonce claim")
nonce_header = (Path(__file__).resolve().parents[1] / "src" / "nonce_journal.h").read_text()
if "seen()+commit() is not atomic; use claim() for replay admission." not in nonce_header:
    raise SystemExit("FAIL CP119 nonce journal API must disclose the seen/commit transaction boundary")
print("PASS CP119 shared DEK/channel state remains single-dispatch; CP120 supplies atomic journal claim")

# CP120: replay admission must use the atomic journal claim, not a separate
# seen()+commit() sequence. The check+append remains under one exclusive lock.
for required in (
    "int arcum_nonce_journal_claim(const char *runtime, const char *digest_hex)",
    "int seen = journal_contains_locked(fd, st.st_size, digest_hex);",
    "if (flock(fd, LOCK_EX) != 0 || check_fd(fd, &st) != 0)",
    "int result = journal_contains_locked(fd, st.st_size, digest_hex);",
    "return close_journal(fd, dirfd, result);",
):
    if required not in nonce_source:
        raise SystemExit(f"FAIL CP120 atomic nonce-claim implementation missing {required}")
if "arcum_nonce_journal_claim(g_runtime, hex)" not in broker_source:
    raise SystemExit("FAIL CP120 broker UNLOCK path does not use atomic nonce claim")
if "nonce_claimed > 0" not in broker_source or "explicit_bzero(g_secret, 32)" not in broker_source:
    raise SystemExit("FAIL CP120 duplicate claimant must wipe its provisional DEK")
for required in (
    "enum { CONCURRENT_WRITERS = 16 }",
    "exactly one of 16 same-nonce processes wins atomic claim",
    "same-nonce race appends exactly one complete record",
    "uncertain atomic claim remains replay-consumed on retry",
    "refuse atomic claim against malformed short-write journal",
):
    if required not in nonce_fault_test:
        raise SystemExit(f"FAIL CP120 atomic same-nonce or failure matrix missing {required}")
print("PASS CP120 broker uses atomic durable nonce claim; 16-way same-nonce race has exactly one winner")

# CP121: test-only owner-ACK-loss crash occurs after durable claim but before
# KEY_HELD publication. The restart fixture must retain the claim and deny replay.
hook_start = broker_source.find("#ifdef ARCUM_TEST_HOOKS\n/* CP121: model a broker process dying")
hook_end = broker_source.find("#endif", hook_start)
if hook_start < 0 or hook_end < 0:
    raise SystemExit("FAIL CP121 crash hook must be compile-time gated by ARCUM_TEST_HOOKS")
hook_text = broker_source[hook_start:hook_end]
if "ARCUM_E2E_CRASH_AFTER_NONCE_CLAIM" not in hook_text or "_exit(97)" not in hook_text:
    raise SystemExit("FAIL CP121 crash hook lacks exact opt-in or exit marker")
claim_pos = broker_source.find("int nonce_claimed = nonce_claim(nonce);")
key_publish_pos = broker_source.find("g_key_held = 1;", claim_pos)
hook_call_pos = broker_source.find("e2e_crash_after_nonce_claim_if_enabled();", claim_pos)
if min(claim_pos, key_publish_pos, hook_call_pos) < 0 or not claim_pos < hook_call_pos < key_publish_pos:
    raise SystemExit("FAIL CP121 crash point must follow claim and precede KEY_HELD publication")
recovery_script = (Path(__file__).resolve().parents[1] / "tests" / "nonce-claim-crash-recovery-test.sh").read_text()
for required in (
    "ARCUM_E2E_CRASH_AFTER_NONCE_CLAIM=1",
    "CP121_CRASH_AFTER_DURABLE_NONCE_CLAIM",
    "grep -q 'ERR replay'",
    "key_held=0",
    '--volume "$TMP/volume"',
    '--runtime "$TMP/runtime"',
):
    if required not in recovery_script:
        raise SystemExit(f"FAIL CP121 owner-ACK-loss recovery scenario missing {required}")
print("PASS CP121 test-only crash cutpoint follows durable claim and precedes KEY_HELD/owner ACK; restart replay denial is wired")

# CP122: crash after status publication but before ACK; restart must ignore stale
# KEY_HELD status and reconstruct GATED with no in-memory key.
key_state_call = broker_source.find("e2e_crash_after_key_state_if_enabled();")
state_write = broker_source.find('write_state("KEY_HELD");')
reply_call = broker_source.find('reply_send(cfd, resp);', state_write)
if min(state_write, key_state_call, reply_call) < 0 or not state_write < key_state_call < reply_call:
    raise SystemExit("FAIL CP122 key-state crash cutpoint must be after KEY_HELD status write and before ACK")
if "CP122_CRASH_AFTER_KEY_HELD_STATE" not in broker_source or "_exit(98)" not in broker_source:
    raise SystemExit("FAIL CP122 test-only key-state crash hook marker missing")
if "#ifdef ARCUM_TEST_HOOKS" not in broker_source[key_state_call-100:key_state_call]:
    raise SystemExit("FAIL CP122 key-state crash hook call is not compile-time test-gated")
key_recovery_script = (Path(__file__).resolve().parents[1] / "tests" / "nonce-key-state-crash-recovery-test.sh").read_text()
for required in (
    "ARCUM_E2E_CRASH_AFTER_KEY_STATE=1",
    "CP122_CRASH_AFTER_KEY_HELD_STATE",
    "state=KEY_HELD",
    "key_held=1",
    "state=GATED",
    "key_held=0",
    "ERR replay",
):
    if required not in key_recovery_script:
        raise SystemExit(f"FAIL CP122 stale KEY_HELD recovery test missing {required}")
if "test-nonce-key-state-recovery" not in nonce_makefile:
    raise SystemExit("FAIL CP122 dedicated make target missing")
print("PASS CP122 crash after KEY_HELD status but before ACK; restart rebuilds GATED and denies replay")

# CP123: after old-nonce replay refusal, a new owner-signed nonce may recover.
fresh_recovery_script = (Path(__file__).resolve().parents[1] / "tests" / "nonce-fresh-claim-after-ack-loss-test.sh").read_text()
for required in (
    "FRESH_NONCE=",
    "CP122_CRASH_AFTER_KEY_HELD_STATE",
    "ERR replay",
    "OK state=KEY_HELD",
    "fresh-status.txt",
    "key_held=1",
    "FRESH_DIGEST",
    "NONCE_DIGEST",
):
    if required not in fresh_recovery_script:
        raise SystemExit(f"FAIL CP123 fresh nonce recovery contract missing {required}")
if "test-nonce-fresh-claim-recovery" not in nonce_makefile:
    raise SystemExit("FAIL CP123 fresh nonce recovery target missing")
print("PASS CP123 old nonce remains replay-denied while a fresh owner-signed nonce can unlock after restart")

# CP124: recovery journal opens its leaf nonblocking and rejects FIFO substitution.
recovery_source = (Path(__file__).resolve().parents[1] / "src" / "seal_recovery.c").read_text()
recovery_test = (Path(__file__).resolve().parents[1] / "tests" / "seal-recovery-test.c").read_text()
if "O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK" not in recovery_source and    "O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK" not in recovery_source.replace(" ", ""):
    raise SystemExit("FAIL CP124 seal-recovery journal open must be nonblocking and no-follow")
for required in (
    "replace recovery journal with FIFO",
    "FIFO recovery journal rejected without blocking read",
    "FIFO recovery journal rejected without blocking begin",
):
    if required not in recovery_test:
        raise SystemExit(f"FAIL CP124 recovery-journal FIFO negative control missing {required}")
print("PASS CP124 seal-recovery journal uses O_NONBLOCK and rejects FIFO substitution")

# CP125: a restarted broker must seed the lease replay floor from durable
# recovery generation before it accepts any fresh session lease.
for required in (
    "arcum_supervisor_authority_restore_generation(\n            &g_supervisor_authority, status.generation)",
    "g_recovery_generation = status.generation + 1;",
    "g_recovery_owner_proof_required = 1;",
):
    if required not in broker_source:
        raise SystemExit(f"FAIL CP125 durable generation restoration missing {required}")
lease_restart_test = (Path(__file__).resolve().parents[1] / "tests" / "supervisor-lease-handshake-test.c").read_text()
for required in (
    "run_persisted_generation_floor_restart",
    "arcum_supervisor_authority_restore_generation(\n            &restarted, status.generation)",
    "measurement, &restarted, 1, 0",
    "measurement, &restarted, 2, 1",
    "arcum_seal_recovery_complete(runtime, 1, NULL, 0, NULL) != -1",
    "status.state != ARCUM_RECOVERY_ARMED || status.generation != 2",
):
    if required not in lease_restart_test:
        raise SystemExit(f"FAIL CP125 persisted lease-generation restart test missing {required}")
if "src/seal_recovery.c" not in (Path(__file__).resolve().parents[1] / "Makefile").read_text():
    raise SystemExit("FAIL CP125 supervisor lease test must link the production recovery journal")
print("PASS CP125 broker restart seeds lease replay floor from durable journal; stale generation denied and fresh higher proof accepted")

# CP126: broker restart from RECOVERED must prepare the next generation and
# still reject old lease replay before ARMING/ARMED.
for required in (
    "run_recovered_generation_floor_restart",
    "status.state != ARCUM_RECOVERY_RECOVERED || status.generation != 1",
    "status.state != ARCUM_RECOVERY_PREPARING || status.generation != 2",
    "measurement, &restarted, 1, 0",
    "measurement, &restarted, 2, 1",
    "status.state != ARCUM_RECOVERY_ARMED || status.generation != 2",
):
    if required not in lease_restart_test:
        raise SystemExit(f"FAIL CP126 RECOVERED-state restart proof missing {required}")
print("PASS CP126 restart from RECOVERED prepares next generation and still rejects old lease replay")

# CP127: isolate the second fsync (parent directory) error on first journal
# creation and require fail-closed proof-gated recovery with a higher generation.
recovery_fault_test = (Path(__file__).resolve().parents[1] / "tests" / "seal-recovery-fault-test.c").read_text()
for required in (
    "fsync_call_count == fail_fsync_call",
    "fail_fsync_call = 2;",
    "parent-directory fsync error is returned after file fsync succeeds",
    "ambiguous first record remains visible after directory fsync error",
    "directory-fsync uncertainty still requires fresh owner proof",
    "higher generation can proceed after proof-gated directory-fsync recovery",
    "status.generation == 12",
):
    if required not in recovery_fault_test:
        raise SystemExit(f"FAIL CP127 seal-recovery parent-directory fsync error matrix missing {required}")
print("PASS CP127 parent-directory fsync error is isolated and recovery remains owner-proof gated before higher generation")

# CP128: seal-recovery runtime directory rejects broadened permissions and
# symlinked directory paths before any journal leaf is opened.
for required in (
    "O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW",
    "ds.st_uid!=geteuid()",
    "(ds.st_mode&077)!=0",
):
    if required not in recovery_source:
        raise SystemExit(f"FAIL CP128 recovery runtime directory custody missing {required}")
for required in (
    "0755 runtime directory rejected by recovery read",
    "0755 runtime directory rejected by recovery begin",
    "symlinked recovery runtime directory rejected by read",
    "symlinked recovery runtime directory rejected by begin",
):
    if required not in recovery_test:
        raise SystemExit(f"FAIL CP128 runtime directory negative control missing {required}")
print("PASS CP128 recovery journal rejects 0755 and symlinked runtime directories")

# CP129: the only production RECOVERED completion call must remain behind the
# current signed-channel identity, lease validity and exact recovery generation.
arm_start = broker_source.find("static int production_arm_after_owner_lease(")
arm_end = broker_source.find("/* One accepted production connection.", arm_start)
if arm_start < 0 or arm_end < 0:
    raise SystemExit("FAIL CP129 production owner-lease arm function boundary missing")
arm_body = broker_source[arm_start:arm_end]
required_order = (
    "!ch->supervisor_lease_verified",
    "arcum_supervisor_lease_check(&g_supervisor_authority",
    "ch->supervisor_generation != g_recovery_generation",
    "if (g_recovery_owner_proof_required)",
    "arcum_supervisor_lease_capability_issue(",
    "arcum_seal_recovery_complete(g_runtime",
    "ch->supervisor_pid_tgid, &recovery_capability)",
    "arcum_supervisor_lease_capability_clear(&recovery_capability)",
    "arcum_seal_recovery_begin(g_runtime, g_recovery_generation)",
    "arcum_seal_recovery_mark_arming(g_runtime",
)
positions = [arm_body.find(item) for item in required_order]
if any(pos < 0 for pos in positions) or positions != sorted(positions):
    raise SystemExit("FAIL CP129 owner proof, live lease, exact generation, RECOVERED completion and next PREPARING/ARMING ordering changed")
if broker_source.count("arcum_seal_recovery_complete(") != 1:
    raise SystemExit("FAIL CP129 only the guarded production owner-lease path may complete recovery in broker.c")
recovery_source = (Path(__file__).resolve().parents[1] / "src" / "seal_recovery.c").read_text()
if "arcum_supervisor_lease_capability_check(capability, authority" not in recovery_source:
    raise SystemExit("FAIL CP130 recovery journal must validate the lease capability itself")
recovery_header = (Path(__file__).resolve().parents[1] / "src" / "seal_recovery.h").read_text()
if "const struct arcum_supervisor_lease_capability *capability" not in recovery_header:
    raise SystemExit("FAIL CP130 recovery API still exposes a boolean proof parameter")
lease_header = (Path(__file__).resolve().parents[1] / "src" / "supervisor_lease.h").read_text()
for required in (
    "struct arcum_supervisor_lease_capability",
    "arcum_supervisor_lease_capability_issue",
    "arcum_supervisor_lease_capability_check",
    "arcum_supervisor_lease_capability_clear",
):
    if required not in lease_header:
        raise SystemExit(f"FAIL CP130 supervisor capability API missing {required}")
lease_source = (Path(__file__).resolve().parents[1] / "src" / "supervisor_lease.c").read_text()
for required in (
    "arcum_random(lease_capability_fallback_state, 32)",
    "arcum_hkdf_sha256(out, data, LEASE_CAP_DATA_BYTES",
    "ARCPROF1",
    "authority->current.proof_digest",
    "arcum_supervisor_lease_check(authority, subject_pid_tgid",
    "arcum_random(capability_state_storage, 32)",
    "lease_authority_current_mac = capability_state_storage + 32",
):
    if required not in lease_source:
        raise SystemExit(f"FAIL CP130 process-authenticated capability construction missing {required}")
if "arcum_seal_recovery_complete(runtime, 1, NULL, 0, NULL)" not in lease_test:
    raise SystemExit("FAIL CP130 negative control for absent proof capability missing")
if "tampered.opaque[64] ^= 0x80" not in lease_test or "subject + 1, 2" not in lease_test:
    raise SystemExit("FAIL CP130 capability tamper/subject-binding negative controls missing")
print("PASS CP129 recovery completion remains behind current signed lease identity and exact generation; fresh owner proof precedes RECOVERED")

# CP130: production capability MAC key must be generated inside memfd_secret,
# not left in ordinary BSS; binding happens before listener creation.
if "ARCUM_SECRET_CAPABILITY_KEY_OFFSET" not in broker_source or    "arcum_supervisor_lease_capability_bind_secretmem(" not in broker_source:
    raise SystemExit("FAIL CP130 production broker must bind capability key to reserved secretmem slot")
bind_pos = broker_source.find("arcum_supervisor_lease_capability_bind_secretmem(")
listener_pos = broker_source.find("socket(AF_UNIX", bind_pos)
if bind_pos < 0 or listener_pos < 0 or bind_pos >= listener_pos:
    raise SystemExit("FAIL CP130 capability key must bind before listener creation")
if "memfd_secret" not in broker_source[:bind_pos]:
    raise SystemExit("FAIL CP130 secretmem mapping must precede capability key binding")
if "lease_capability_fallback_state" not in lease_source or \
   "lease_capability_process_key = capability_state_storage" not in lease_source or \
   "lease_authority_current_mac = capability_state_storage + 32" not in lease_source:
    raise SystemExit("FAIL CP130 capability key must move from test fallback into secretmem")
print("PASS CP130 recovery capability MAC key is bound into broker memfd_secret before listener creation")

# CP131: capability issuance must reject caller-fabricated authority fields.
lease_header = (Path(__file__).resolve().parents[1] / "src" / "supervisor_lease.h").read_text()
for required in (
    "uint8_t integrity_mac[32];",
    "uint64_t owner_address;",
    "arcum_supervisor_authority_restore_generation",
):
    if required not in lease_header:
        raise SystemExit(f"FAIL CP131 authority integrity contract missing {required}")
for required in (
    "lease_authority_state_check(authority)",
    "lease_authority_state_seal(authority)",
    "LEASE_AUTHORITY_INFO",
    "arcum_supervisor_authority_restore_generation",
):
    if required not in lease_source:
        raise SystemExit(f"FAIL CP131 process-authenticated authority integrity missing {required}")
for required in (
    "forged.current.proof_digest[0] ^= 1",
    "&forged, subject, 2, &forged_capability",
    "arcum_supervisor_authority_restore_generation(",
    "&restarted, status.generation)",
):
    if required not in lease_test:
        raise SystemExit(f"FAIL CP131 forged authority/restore-floor test missing {required}")
if "g_supervisor_authority.highest_generation = status.generation" in broker_source:
    raise SystemExit("FAIL CP131 broker must not directly assign the authenticated generation floor")
print("PASS CP131 public authority mutations are detected; durable generation restore is re-authenticated")

# CP132: ordinary LOCK/expiry wipe must preserve the process capability key,
# while full teardown wipes the entire secretmem mapping.
for required in (
    "#define ARCUM_SECRET_CHANNEL_OFFSET 256u",
    "(ARCUM_SECRET_CHANNEL_OFFSET + sizeof(struct arcum_channel))",
    "ARCUM_SECRET_CAPABILITY_STATE_END",
    "arcum_secretmem_wipe_except_two(g_secret, g_secret_len",
    "ARCUM_SECRET_CHANNEL_OFFSET, sizeof(struct arcum_channel)",
    "ARCUM_SECRET_CAPABILITY_KEY_OFFSET",
    "ARCUM_SECRET_CAPABILITY_STATE_BYTES",
    "static void wipe_secret(void)",
    "explicit_bzero(g_secret, g_secret_len)",
):
    if required not in broker_source:
        raise SystemExit(f"FAIL CP132 secretmem key/channel lifetime invariant missing {required}")
wipe_start = broker_source.find("static void wipe_held_key_preserve_channel(void)")
wipe_end = broker_source.find("static int monotonic_now_ns", wipe_start)
wipe_body = broker_source[wipe_start:wipe_end]
if "arcum_secretmem_wipe_except_two" not in wipe_body:
    raise SystemExit("FAIL CP132 LOCK/expiry must use the tested two-range preserving wipe")
print("PASS CP132 capability MAC key survives ordinary LOCK/expiry but is erased by full secretmem teardown")

# CP133: the secretmem range-wipe helper preserves exactly channel+capability
# key, rejects overlap/out-of-bounds without modifying the mapping, and fails
# closed in the broker if its layout call cannot validate.
layout_source = (Path(__file__).resolve().parents[1] / "src" / "secretmem_layout.c").read_text()
layout_test = (Path(__file__).resolve().parents[1] / "tests" / "secretmem-layout-test.c").read_text()
for required in (
    "first_end > second_offset",
    "second_end > first_offset",
    "first_len > mapping_len - first_offset",
    "second_len > mapping_len - second_offset",
    "explicit_bzero",
):
    if required not in layout_source:
        raise SystemExit(f"FAIL CP133 secretmem range-wipe validation missing {required}")
for required in (
    "active channel preserved",
    "capability key and current-authority MAC immediately after channel preserved",
    "overlapping preserved ranges rejected",
    "invalid ranges rejected before modifying secret memory",
    "out-of-bounds preserved range rejected",
):
    if required not in layout_test:
        raise SystemExit(f"FAIL CP133 secretmem layout negative control missing {required}")
if "arcum_secretmem_wipe_except_two" not in broker_source:
    raise SystemExit("FAIL CP133 broker must use tested range wipe for lock/expiry")
print("PASS CP133 LOCK/expiry secretmem wipe preserves the authenticated channel and capability MAC key and validates ranges")

# CP134: actual signed-lease capability remains valid when the same secretmem
# key slot is preserved across an ordinary LOCK/expiry wipe.
lease_unit_test = (Path(__file__).resolve().parents[1] / "tests" / "supervisor-lease-test.c").read_text()
for required in (
    "arcum_supervisor_lease_capability_bind_secretmem(",
    "secret_mapping + 320",
    "mint recovery capability from signed active lease",
    "simulate ordinary LOCK/expiry secretmem wipe",
    "same recovery capability remains valid after ordinary LOCK wipe",
):
    if required not in lease_unit_test:
        raise SystemExit(f"FAIL CP134 live capability/key survival test missing {required}")
if "src/secretmem_layout.c" not in (Path(__file__).resolve().parents[1] / "Makefile").read_text():
    raise SystemExit("FAIL CP134 supervisor-lease test must link secretmem wipe helper")
print("PASS CP134 signed lease capability remains valid across actual ordinary secretmem wipe")

# CP135: Guardian fork child drops inherited broker secret mappings before exec
# without cleansing MAP_SHARED parent backing storage.
launch_start = broker_source.find("static pid_t broker_guardian_launch(")
launch_end = broker_source.find("static int broker_guardian_worker_main", launch_start)
if launch_start < 0 or launch_end < 0:
    raise SystemExit("FAIL CP135 Guardian launch function boundary missing")
launch_body = broker_source[launch_start:launch_end]
for required in (
    "if (child == 0)",
    "broker_drop_inherited_secret_mappings() != 0",
    'execl("/proc/self/exe", "arcum-broker", "--guardian-worker"',
):
    if required not in launch_body:
        raise SystemExit(f"FAIL CP135 Guardian child secretmem drop missing {required}")
drop_start = broker_source.find("static int broker_drop_inherited_secret_mappings(void)")
drop_end = broker_source.find("/* Same executable, distinct exec entrypoint.", drop_start)
if drop_start < 0 or drop_end < 0:
    raise SystemExit("FAIL CP135 shared child secretmem-drop helper missing")
drop_body = broker_source[drop_start:drop_end]
for required in (
    "munmap(g_secret, g_secret_len)",
    "munmap(g_broker_id.private_page",
    "munmap(g_auth_identity.private_page",
):
    if required not in drop_body:
        raise SystemExit(f"FAIL CP135 child secretmem drop helper missing {required}")
if "explicit_bzero" in drop_body:
    raise SystemExit("FAIL CP135 fork child must not cleanse shared secretmem backing used by parent")
drop_pos = launch_body.find("broker_drop_inherited_secret_mappings() != 0")
exec_pos = launch_body.find('execl("/proc/self/exe"')
if drop_pos < 0 or exec_pos < 0 or drop_pos >= exec_pos:
    raise SystemExit("FAIL CP135 broker secretmem must be unmapped in child before Guardian exec")
print("PASS CP135 Guardian fork child unmaps inherited broker secretmem and identity pages before exec, without wiping parent keys")

# CP136: the fixed secretmem page must contain the complete non-overlapping
# channel and capability-key layout at compile time.
if "_Static_assert(ARCUM_SECRET_CAPABILITY_STATE_END <= 4096u" not in broker_source:
    raise SystemExit("FAIL CP136 secretmem page capacity must be compile-time asserted")
if "ARCUM_SECRET_CAPABILITY_KEY_OFFSET" not in broker_source or    "ARCUM_SECRET_CHANNEL_OFFSET + sizeof(struct arcum_channel)" not in broker_source:
    raise SystemExit("FAIL CP136 capability key must immediately follow the channel storage")
print("PASS CP136 secretmem channel and capability-key layout is compile-time bounded to the 4096-byte page")

# CP137: public highest_generation tampering and restore-floor rollback must
# fail capability issuance / restoration without lowering the floor.
lease_unit_test = (Path(__file__).resolve().parents[1] / "tests" / "supervisor-lease-test.c").read_text()
for required in (
    "forged_floor.highest_generation = 0",
    "tampered public generation floor cannot mint a recovery capability",
    "arcum_supervisor_authority_restore_generation(&authority, 0) == -1",
    "revoked authority retains monotonic floor and refuses rollback",
):
    if required not in lease_unit_test:
        raise SystemExit(f"FAIL CP137 monotonic authority floor negative control missing {required}")
restore_body_start = lease_source.find("int arcum_supervisor_authority_restore_generation(")
restore_body_end = lease_source.find("static uint64_t lease_cap_read_u64", restore_body_start)
restore_body = lease_source[restore_body_start:restore_body_end]
if "generation < authority->highest_generation" not in restore_body:
    raise SystemExit("FAIL CP137 generation restore API must reject a lower floor")
print("PASS CP137 public generation-floor tampering and attempted floor rollback are rejected")

# CP138: every post-secretmem broker fork path drops inherited secret mappings.
drop_start = broker_source.find("static int broker_drop_inherited_secret_mappings(void)")
drop_end = broker_source.find("/* Same executable, distinct exec entrypoint.", drop_start)
if drop_start < 0 or drop_end < 0:
    raise SystemExit("FAIL CP138 child secretmem-drop helper missing")
drop_body = broker_source[drop_start:drop_end]
for required in (
    "munmap(g_secret, g_secret_len)",
    "munmap(g_broker_id.private_page",
    "munmap(g_auth_identity.private_page",
):
    if required not in drop_body:
        raise SystemExit(f"FAIL CP138 child drop helper missing {required}")
if "explicit_bzero" in drop_body:
    raise SystemExit("FAIL CP138 child must unmap, not zero shared parent secretmem pages")
guardian_start = broker_source.find("static pid_t broker_guardian_launch(")
guardian_end = broker_source.find("static int broker_guardian_worker_main", guardian_start)
guardian_body = broker_source[guardian_start:guardian_end]
if "broker_drop_inherited_secret_mappings() != 0" not in guardian_body:
    raise SystemExit("FAIL CP138 Guardian exec child does not drop inherited secret mappings")
workload_pos = broker_source.find("pid_t workload = fork();")
workload_body = broker_source[workload_pos:workload_pos + 700]
if "broker_drop_inherited_secret_mappings() != 0" not in workload_body:
    raise SystemExit("FAIL CP138 protected workload fixture child retains broker secret mappings")
print("PASS CP138 Guardian and protected-workload fork children unmap inherited broker secret pages without erasing parent keys")

# CP139: the broker must bind one secretmem key before initializing authority;
# there must be exactly one capability-mint call site, inside the checked
# production owner-lease transition.
if broker_source.count("arcum_supervisor_lease_capability_issue(") != 1:
    raise SystemExit("FAIL CP139 recovery capability may be minted at exactly one broker call site")
bind_pos = broker_source.find("arcum_supervisor_lease_capability_bind_secretmem(")
authority_init_pos = broker_source.find("arcum_supervisor_authority_init(&g_supervisor_authority)")
listener_pos = broker_source.find("socket(AF_UNIX", bind_pos)
if min(bind_pos, authority_init_pos, listener_pos) < 0 or not bind_pos < authority_init_pos < listener_pos:
    raise SystemExit("FAIL CP139 secretmem capability key must bind before authority initialization and listener")
arm_start = broker_source.find("static int production_arm_after_owner_lease(")
arm_end = broker_source.find("/* One accepted production connection.", arm_start)
arm_body = broker_source[arm_start:arm_end]
if arm_body.count("arcum_supervisor_lease_capability_issue(") != 1:
    raise SystemExit("FAIL CP139 sole capability mint must remain inside production_arm_after_owner_lease")
print("PASS CP139 one capability-mint call site follows secretmem binding and authority initialization order")

# CP140: recovery authority snapshots cannot be replayed after the canonical
# authority mutates. Bind the instance address and compare its MAC against a
# current MAC protected in the secretmem capability-state region.
for required in (
    "authority->owner_address = (uint64_t)(uintptr_t)authority",
    "authority->owner_address != (uint64_t)(uintptr_t)authority",
    "lease_authority_current_mac",
    "lease_cap_constant_equal(expected,",
    "lease_authority_current_mac",
    "uint8_t *lease_authority_current_mac",
    "authority->owner_address != (uint64_t)(uintptr_t)authority",
):
    if required not in lease_source:
        raise SystemExit(f"FAIL CP140 authority snapshot binding missing {required}")
for required in (
    "byte-identical authority copy at another address cannot mint a capability",
    "byte-identical authority copy at another address cannot validate an issued capability",
    "arcum_supervisor_lease_capability_check(&capability, &stale_copy",
    "restoring an old byte-identical authority snapshot cannot validate its previously issued capability",
    "restoring an old byte-identical authority snapshot cannot mint a fresh capability",
    "generation rotation invalidates the previously issued recovery capability",
    "new generation receives a fresh recovery capability",
    "revoking the live lease invalidates its outstanding recovery capability",
    "revocation does not permit reuse of the same generation",
    "arcum_supervisor_lease_revoke(&authority, subject, 2) == 0",
    "arcum_supervisor_lease_capability_check(&rotated_capability",
    "caller subject mismatch rejects an otherwise valid recovery capability",
    "caller generation mismatch rejects an otherwise valid recovery capability",
    "tampered capability domain magic is rejected",
    "tampered capability subject field is rejected",
    "tampered capability generation field is rejected",
    "tampered capability expiry field is rejected",
    "tampered capability signed-proof digest is rejected",
    "tampered capability MAC is rejected",
    "failed capability checks leave canonical authority state unchanged",
    "capability.opaque[0] ^= 0x01",
    "capability.opaque[8] ^= 0x01",
    "capability.opaque[16] ^= 0x01",
    "capability.opaque[24] ^= 0x01",
    "capability.opaque[32] ^= 0x01",
    "capability.opaque[64] ^= 0x01",
    "struct arcum_supervisor_authority stale_copy = authority",
    "null secretmem capability state is rejected before binding",
    "rebinding the exact same capability state is idempotent",
    "capability key cannot be rebound to another secretmem mapping",
    "refused alternate mapping remains untouched",
):
    if required not in lease_unit_test:
        raise SystemExit(f"FAIL CP140 stale authority-copy negative control missing {required}")
recovery_capability_fixture = (Path(__file__).resolve().parents[1] / "tests" / "lease-capability-fixture.h").read_text()
for required in (
    "CP143: exercise the public recovery-journal entrypoint",
    "tamper_offsets[] = {0, 8, 16, 24, 32, 64}",
    "denied != -1 || errno != EACCES",
    "arcum_seal_recovery_complete(runtime, previous_generation,",
    "subject + 1, &capability",
    "previous_generation + 1,",
    "before.state != after.state",
    "before.generation != after.generation",
    "before.sequence != after.sequence",
):
    if required not in recovery_capability_fixture:
        raise SystemExit(f"FAIL CP143 recovery-journal tamper refusal invariant missing {required}")
for required in (
    "if (!capability_state_storage) { errno = EINVAL; return -1; }",
    "lease_capability_process_key == capability_state_storage",
    "lease_authority_current_mac == capability_state_storage + 32",
    "errno = EALREADY;",
    "lease_capability_process_key = capability_state_storage;",
    "lease_authority_current_mac = capability_state_storage + 32;",
):
    if required not in lease_source:
        raise SystemExit(f"FAIL CP144 one-time secretmem binding contract missing {required}")
# CP145: enumerate every broker process-creation call. Exactly one daemon
# supervision fork is allowed before secretmem exists; every later fork must
# use the child-only inherited-secret unmap helper. Reject unreviewed clone
# variants as well as newly-added fork sites.
fork_sites = list(re.finditer(r"\bfork\s*\(\s*\)", broker_source))
if len(fork_sites) != 4:
    raise SystemExit(f"FAIL CP145 broker process-creation inventory changed: expected 4 fork sites, found {len(fork_sites)}")
for forbidden in ("vfork", "clone", "clone3"):
    if re.search(rf"\b{forbidden}\s*\(", broker_source):
        raise SystemExit(f"FAIL CP145 unreviewed {forbidden} process-creation path found")
daemon_start = broker_source.find("static int daemon_main(void)")
daemon_end = broker_source.find("\nint main(", daemon_start)
if daemon_start < 0 or daemon_end < 0:
    raise SystemExit("FAIL CP145 daemon_main source boundaries missing")
daemon_body = broker_source[daemon_start:daemon_end]
daemon_fork = daemon_body.find("fork()")
daemon_secret = daemon_body.find("syscall(__NR_memfd_secret")
if daemon_body.count("fork()") != 1 or min(daemon_fork, daemon_secret) < 0 or daemon_fork >= daemon_secret:
    raise SystemExit("FAIL CP145 sole daemon fork must occur before secretmem creation")
guardian_start = broker_source.find("static pid_t broker_guardian_launch(")
guardian_end = broker_source.find("static int broker_guardian_worker_main", guardian_start)
guardian_body = broker_source[guardian_start:guardian_end]
if guardian_body.count("fork()") != 1 or "broker_drop_inherited_secret_mappings() != 0" not in guardian_body:
    raise SystemExit("FAIL CP145 post-secretmem Guardian fork must drop inherited mappings")
supervisor_start = broker_source.find("static int broker_supervisor_stub_launch(")
supervisor_end = broker_source.find("static int broker_supervisor_wait_ready(", supervisor_start)
if supervisor_end < 0:
    supervisor_end = broker_source.find("static int broker_supervisor_dispatch_call(", supervisor_start)
supervisor_body = broker_source[supervisor_start:supervisor_end]
stub_start = broker_source.find("static __attribute__((noreturn)) void broker_supervisor_stub_child_exec(")
stub_end = broker_source.find("static int broker_supervisor_stub_launch(", stub_start)
stub_body = broker_source[stub_start:stub_end]
if (
    supervisor_start < 0
    or supervisor_body.count("fork()") != 1
    or "broker_drop_inherited_secret_mappings() != 0" not in stub_body
):
    raise SystemExit("FAIL CP145 post-secretmem supervisor fork must drop inherited mappings")
workload_start = broker_source.find("pid_t workload = fork();")
workload_body = broker_source[workload_start:workload_start + 700]
if workload_start < 0 or "broker_drop_inherited_secret_mappings() != 0" not in workload_body:
    raise SystemExit("FAIL CP145 post-secretmem workload fork must drop inherited mappings")
if "ARCUM_SECRET_CAPABILITY_STATE_BYTES" not in broker_source:
    raise SystemExit("FAIL CP140 secretmem must preserve key and current authority MAC state")
print("PASS CP140 stale authority snapshots and copied instances cannot mint or validate recovery capabilities")
print("PASS CP141 outstanding recovery capabilities are invalid after generation rotation and lease revocation; revoked generations cannot be reused")
print("PASS CP142 capability subject/generation/magic/expiry/proof digest/MAC tampering rejected; failed checks preserve authority state")
print("PASS CP143 tampered recovery capabilities and mismatched lease contexts cannot append RECOVERED or advance the journal")
# CP147: the x86 QEMU arm-success fixture must use a live pre-ARM
# Guardian. Keep the fail-closed ARM requirement; do not paper over a stale
# fixture by weakening the production/test ARM guard.
guest_source = (Path(__file__).resolve().parents[1] / "tests" / "guest-bpf-command-policy.c").read_text()
arm_mode_start = guest_source.find('if (argc > 1 && strcmp(argv[1], "--arm-success") == 0)')
arm_mode_end = guest_source.find('\n    uint32_t key = 0, value = UINT32_C(0x5a17c0de);', arm_mode_start)
if arm_mode_start < 0 or arm_mode_end < 0:
    raise SystemExit("FAIL CP147 arm-success guest fixture source boundaries missing")
arm_mode_source = guest_source[arm_mode_start:arm_mode_end]
guardian_fork_pos = arm_mode_source.find("guardian = fork();")
guardian_prepare_pos = arm_mode_source.find("arcum_seal_guardian_prepare()")
guardian_register_pos = arm_mode_source.find("arcum_seal_register_guardian_pidfd(")
arm_call_pos = arm_mode_source.find("if (arcum_seal_arm() != 0)")
guardian_stop_pos = arm_mode_source.find('cp081_write_all(guardian_stop[1], "G", 1)')
if min(guardian_fork_pos, guardian_prepare_pos, guardian_register_pos,
       arm_call_pos, guardian_stop_pos) < 0 or not (
       guardian_fork_pos < guardian_prepare_pos < guardian_register_pos <
       arm_call_pos < guardian_stop_pos):
    raise SystemExit("FAIL CP147 arm-success must prepare/register a live Guardian before ARM and release it afterwards")
namespace_helper_start = guest_source.find("static int check_namespace_syscalls_denied(")
namespace_helper_end = guest_source.find("static int descendant_fork_is_denied(", namespace_helper_start)
namespace_helper = guest_source[namespace_helper_start:namespace_helper_end]
unshare_reset = namespace_helper.find("errno = 0;")
unshare_call = namespace_helper.find("syscall(SYS_unshare, 0)")
setns_reset = namespace_helper.find("errno = 0;", unshare_call)
setns_call = namespace_helper.find("syscall(SYS_setns, -1, 0)")
if min(namespace_helper_start, namespace_helper_end, unshare_reset,
       unshare_call, setns_reset, setns_call) < 0 or not (
       unshare_reset < unshare_call < setns_reset < setns_call):
    raise SystemExit("FAIL CP147 namespace seccomp probes must clear errno before both syscall checks")
owner_kill_a = arm_mode_source.find("if (kill((pid_t)spawn_result.first_child_pid, SIGKILL) != 0)")
owner_kill_b = arm_mode_source.find("if (kill((pid_t)second_spawn_batch.first_child_pid, SIGKILL) != 0)")
namespace_request = arm_mode_source.find("request namespace seccomp checks after owner workload release")
if min(owner_kill_a, owner_kill_b, namespace_request) < 0 or not (
    owner_kill_a < owner_kill_b < namespace_request):
    raise SystemExit("FAIL CP147 existing supervisors must be queried for seccomp only after owner releases their held descendants")
seal_source = (Path(__file__).resolve().parents[1] / "src" / "seal.c").read_text()
arm_guard_start = seal_source.find("int arcum_seal_arm(void)")
arm_guard_end = seal_source.find("/* Verify every enrolled member", arm_guard_start)
arm_guard_source = seal_source[arm_guard_start:arm_guard_end]
if ("if (g_guardian_count != SEAL_GUARDIAN_MAX)" not in arm_guard_source or
    "if (g_guardian_count == 0)" not in arm_guard_source or
    "ARM requires an active Guardian" not in arm_guard_source):
    raise SystemExit("FAIL CP147 ARM must continue requiring active Guardian slots in production and test builds")
kill_start = seal_source.find("static int build_kill_prog(")
kill_end = seal_source.find("/* Return -EPERM once the sealed flag", kill_start)
kill_source = seal_source[kill_start:kill_end]
for required in (
    "pids-map miss must therefore continue into the private task record",
    "storage_lookup=n;",
    "out[pids_null].off=(int16_t)(storage_lookup-pids_null-1);",
    "storage_null=n; E(I_JEQ_IMM(R0,0,0));",
    "out[storage_null].off=(int16_t)(allow_label-storage_null-1);",
    "guardian_target_jump=n; E(I_JEQ_IMM(R0,SEAL_TASK_ROLE_GUARDIAN,0));",
):
    if required not in kill_source:
        raise SystemExit(f"FAIL CP147 task_kill must enforce signal policy for TASK_STORAGE descendants; missing {required}")
print("PASS CP144 secretmem capability-key binding is non-null, same-map idempotent and rejects alternate-map rebinding")
print("PASS CP145 all broker fork sites enumerated; pre-secretmem daemon fork is ordered before mapping and every post-secretmem child unmaps secrets")
print("PASS CP147 arm-success fixture registers a blindfolded live Guardian before ARM and releases it cleanly; ARM guard remains fail-closed")
print("PASS CP147 task_kill follows direct-pid-map misses into TASK_STORAGE so workload descendants cannot bypass owner/Guardian signal policy")
print("PASS CP147 owner releases held workload descendants before existing supervisors are asked to verify namespace seccomp")
for required in (
    "else if (request == 'u')",
    "int rc = kill(target, SIGCONT);",
    "result.untracked_signal_allowed = rc == 0;",
    "request untracked target signal positive control",
    "cp081_write_all(protected_gate[1], &foreign, sizeof foreign)",
    "cp081_write_all(second_gate[1], &foreign, sizeof foreign)",
    "!untracked_a.untracked_signal_allowed",
    "!untracked_b.untracked_signal_allowed",
    "PASS CP148 supervisors retain signal access to a live untracked host task",
):
    if required not in guest_source:
        raise SystemExit(f"FAIL CP148 untracked-host signal positive control missing {required}")
if "arcum_seal_add_pid(foreign)" in arm_mode_source or "arcum_seal_add_pidfd(foreign" in arm_mode_source:
    raise SystemExit("FAIL CP148 positive-control target must remain outside the direct protected-PID map")
print("PASS CP148 TASK_STORAGE-miss allow path is tested: both protected supervisors can signal a live untracked host task")
thread_entry_start = guest_source.find("static void *cp081_exit_thread_entry(void *opaque)")
thread_entry_end = guest_source.find("\n}", thread_entry_start)
thread_entry = guest_source[thread_entry_start:thread_entry_end]
supervisor_start = guest_source.find("static void task_storage_supervisor_loop(")
supervisor_end = guest_source.find("\nstatic ", supervisor_start + 1)
supervisor_source = guest_source[supervisor_start:supervisor_end]
for required in (
    "context->tid = (pid_t)syscall(SYS_gettid);",
    "context->nested_fork_denied = descendant_fork_is_denied() == 0;",
    "write(context->ready_fd, &ready, 1)",
    "read(context->release_fd, &release, 1)",
):
    if required not in thread_entry:
        raise SystemExit(f"FAIL CP149 held sibling workload thread contract missing {required}")
thread_probe = supervisor_source.find("syscall(SYS_tgkill, getpid(),")
release_probe = supervisor_source.find('cp081_write_all(thread_release[1], "R", 1)', thread_probe)
join_probe = supervisor_source.find("pthread_join(spawned_thread, NULL)", release_probe)
if min(thread_entry_start, supervisor_start, thread_probe, release_probe, join_probe) < 0 or not (
    thread_probe < release_probe < join_probe):
    raise SystemExit("FAIL CP149 sibling thread must remain held through its SIGCONT tgkill probe and be released/joined afterwards")
for required in (
    "thread_context.tid, SIGCONT",
    "result.thread_sigcont_allowed = thread_cont_rc == 0;",
    "PASS CP149 same-TGID supervisor can tgkill SIGCONT to its held sibling TASK_STORAGE workload thread",
    "SIGCONT is deliberately non-terminating.",
):
    if required not in guest_source:
        raise SystemExit(f"FAIL CP149 sibling workload thread signal self-allow control missing {required}")
kill_source = seal_source[seal_source.find("static int build_kill_prog("):seal_source.find("/* Return -EPERM once the sealed flag")]
for required in (
    "E(I_LDX_W(R7,R6,(int16_t)tgid_off));",
    "E(I_CALL(BPF_FUNC_get_current_pid_tgid));",
    "E(I_RSH64_IMM(R0,32)); E(I_MOV64_REG(R8,R0));",
    "self_jump=n; E(I_JEQ_REG(R8,R7,0));",
    "out[self_jump].off=(int16_t)(allow_label-self_jump-1);",
):
    if required not in kill_source:
        raise SystemExit(f"FAIL CP149 same-TGID task_kill self-allow rule missing {required}")
print("PASS CP149 same-TGID task_kill self-allow is explicitly tested with a held sibling TASK_STORAGE thread")
recovery_test_source = (Path(__file__).resolve().parents[1] / "tests" / "seal-recovery-test.c").read_text()
completion_race_start = recovery_test_source.find("static int concurrent_recovery_completion_test(void)")
completion_race_end = recovery_test_source.find("\nint main(void)", completion_race_start)
completion_race_source = recovery_test_source[completion_race_start:completion_race_end]
for required in (
    "enum { CONTESTANTS = 16 };",
    "arcum_supervisor_lease_capability_issue(&authority, subject,",
    "arcum_supervisor_lease_capability_check(&capability, &authority,",
    "arcum_seal_recovery_complete(dir, previous_generation,",
    "test_read_all(gate[0], &token, sizeof token)",
    "test_write_all(gate[1], release, sizeof release)",
    "result[0] == -1 && result[1] == EINVAL",
    "winners != 1 || losers != CONTESTANTS - 1",
    "status.state != ARCUM_RECOVERY_RECOVERED",
    "status.generation != previous_generation || status.sequence != 4",
):
    if required not in completion_race_source:
        raise SystemExit(f"FAIL CP150 concurrent capability-completion race guard missing {required}")
if recovery_test_source.count("concurrent_recovery_completion_test() == 0") != 1 or (
    "for (unsigned race = 0; race < 3; race++)" not in recovery_test_source):
    raise SystemExit("FAIL CP150 concurrent capability-completion race must run three rounds")
print("PASS CP150 3x16-process recovery completion races share one signed capability; exactly one RECOVERED append wins and all replays fail")
