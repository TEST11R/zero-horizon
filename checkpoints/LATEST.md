# Zero-Horizon Checkpoint — ZH-CP-025

**Date:** 2026-12-19
**Repository:** TEST11R/zero-horizon
**Shared integration branch base:** integration/mini-horizon-v2-import at b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21 (verified through GitHub API)
**Isolated worktree:** /var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6
**Isolated branch:** work/zero-lifecycle-b5a2fe6
**CP-024 implementation/evidence commit:** `bac617150178fa7c6fe48ed0d5376551bc372f64` (local only; not pushed)
**CP-025 source-review commit:** `e4dfb19db495e44b6b723115f84d9a23c59b2f3b` (local only; not pushed)
**Scope:** maintain complete candidate BPF command coverage and record the current production command disposition for all 36 distinct UAPI values.
**Stage:** **PARTIAL — CP-024's disposable candidate guard denies all 36 distinct UAPI `bpf_cmd` values to a pre-existing non-owner across three fresh exact Oracle 1017 QEMU boots, with a build-time enum/table drift checker. CP-025 documents production source control flow: 8 explicit deny-all commands, 12 owner-TGID-only commands, and 16 default-allow commands. Production policy is unchanged; authenticated authority, valid owner/non-owner operation coverage and group lifecycle remain open.**

## 1. Repository and isolation state

- Work continues in the isolated worktree created from b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21.
- Shared checkout: /data/zero-horizon, branch integration/mini-horizon-v2-import. It remains untouched and clean.
- Local branch: work/zero-lifecycle-b5a2fe6.
- Previous checkpoint commit: 1c90893e85e5c98be51c7bec9df5d40c0dccbd29 (CP-004, local only; not pushed).
- CP-005 implementation commit: c82c1ce9d692ec245bdd687081426329447165f5 (local only; not pushed).
- CP-005 checkpoint metadata commit: 0f3e46e471ca7f20c955600fe01f9df9a1e3e024 (local only; not pushed).
- CP-006 implementation commit: fb7f75805e1e7c959c32cfbc267a77b230cded96 (local only; not pushed).
- CP-006 build-artifact cleanup commit: 7460f5d182d23fdfd1bebcd3198301edca1f058b (local only; not pushed).
- Direct SSH authentication to origin failed from the isolated host with Permission denied (publickey); GitHub API had independently verified the shared branch base. No remote update was attempted.
- Original TEST11R/arcum-zero and Mini Horizon V2 repositories remain unchanged. Arcum Horizon remains external and was not imported.

## 2. Lifecycle implementation strengthened

Location: integration/zero-process-lifecycle/

The earlier caller-supplied per-process socket release protocol has been replaced by:

- one group-wide shared memfd gate with an atomic state word and process-shared futex;
- manager-owned direct-child launch via openat2() and a pre-opened executable FD;
- symlink/magic-link refusal, ELF64 host-architecture check, regular-file and set-ID checks;
- child bootstrap with PR_SET_PDEATHSIG=SIGKILL, PR_SET_NO_NEW_PRIVS, signal reset, /dev/null stdio, and close_range(CLOSE_RANGE_CLOEXEC);
- child READY handshake before enrollment and a close-on-exec status pipe for exec failure reporting;
- execveat(AT_EMPTY_PATH) to run the already-open executable object after group commit;
- pidfd retention, process start-time/PID-namespace identity and executable inode metadata;
- a one-store shared group release point, followed by per-child exec-status verification;
- post-freeze launch denial and fail-closed abort on partial enrollment, arm failure, exec failure, timeout or process identity loss;
- pidfd-based shutdown plus waitid(P_PIDFD) direct-child reaping and recorded wait status;
- parent-death termination tested after the workload has already crossed exec.

The module now owns the initial child launch protocol instead of trusting a caller to assert that an unrelated child is blocked on a supplied descriptor.

## 3. Final test evidence

Environment:
- Host: era
- Kernel: Linux 7.0.0-1017-oracle, AArch64
- Native compiler: GCC 13.3.0
- Strict flags: -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE

Native strict command:
make clean && make test

Result: exit 0; 12 scenarios passed:
1. shared atomic group commit; all children held until one release;
2. post-freeze spawn denied;
3. partial enrollment failure aborts all members before exec;
4. arm callback failure prevents workload exec;
5. exited process identity blocks group freeze;
6. executable inode remains pinned across path replacement;
7. symlink executable rejected before child creation;
8. execveat failure reported and group aborts fail-closed;
9. child exec verifies no_new_privs, null stdio and no inherited high-numbered FD;
10. 32-member group bound enforced and 33rd launch refused;
11. shutdown before release leaves workload unexecuted;
12. supervisor death signal terminates a post-exec workload.

The manager also waits and reaps each direct child by retained pidfd using waitid(P_PIDFD), storing its terminal status in the member record.

ASan/UBSan command:
make CFLAGS='-std=c11 -O1 -g -Wall -Wextra -Werror -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer' test

Result: exit 0; all 12 scenarios passed.

GCC static analyzer command:
cc -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -fanalyzer -I include -o /tmp/zp-lifecycle-analyzer src/zp_lifecycle.c tests/test_lifecycle.c
/tmp/zp-lifecycle-analyzer

Result: exit 0; no analyzer warnings; all 12 scenarios passed.

x86-64 compile-only:
x86_64-linux-gnu-gcc 13.3.0
make CC=x86_64-linux-gnu-gcc all

Result: compile passed with -Werror. The x86-64 binary was not run on this AArch64 host. Build artifacts were cleaned after each run.

## 4. New kernel admission contract

Added docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md. It defines:
- separate broker, Zero supervisor and workload roles;
- stable pidfd/task identity and measured executable identity;
- group state machine and atomic membership freeze;
- conceptual GROUP_CREATE / GROUP_PREPARE_CHILD / GROUP_TASK_ALLOC / GROUP_VERIFY / GROUP_SEAL / GROUP_COMMIT / GROUP_DRAIN / GROUP_ABORT / GROUP_QUERY operations;
- deny-by-default fork/clone/vfork semantics after group seal;
- exec measurement enforcement, crash/reboot policy and the pre-Mini-Horizon acceptance matrix.

This is a proposed design, not a kernel implementation. ZH-T022 records read-only host BTF/header preflight; ZH-T026 reconstructs the exact matching Oracle 1017 source package and confirms task_alloc ordering, sleepable BPF LSM status, task-storage helper dispatch and allocator preconditions. No BPF map/program was created or loaded, and verifier, actual pidfd map operations, hook attachment, clone denial and atomic group seal remain untested.

## 5. Historical T-119 through T-124 evidence reviewed

- T-119's Makefile comment identifies a safe real-process close_range/clean-exec test. That is descriptor hygiene evidence, not a group-admission proof.
- T-121 pre-open tryouts recorded limited previously acquired handle observations; the later T-124 pre-open verifier is explicitly inconclusive. Do not claim complete descriptor revocation.
- T-122 recorded nine tested BPF link/program identities retained in the tested guest, but explicitly did not prove reboot, hostile-host resistance, missing process-oracle elimination or complete invisibility.
- T-123 recorded a clean guest root opening /proc/1/mem read-only after seal; no memory bytes were read. This is an observed handle/access path, not proof of plaintext extraction.
- T-124's PID-oracle verifier returned ESRCH for both protected and nonexistent PIDs, which does not prove process invisibility. Root-visibility evidence remained inconclusive. T-124 remains PARTIAL.
- Adjacent verification files explicitly use INCONCLUSIVE and exit-77/BLOCKED statuses. These are not security PASS results.

## 6. Production gaps remain open

This is still not a Zero security mechanism:
- enrollment and arm callbacks remain test stubs;
- no call into arcum_seal_add_pid() or arcum_seal_arm() occurred;
- current seal.c retains the single g_last_protected_pid behavior and freezes the PID map;
- the executable FD pins an inode, not immutable bytes; production needs measured/immutable exec enforcement;
- argv/envp are trusted supervisor inputs; no manifest validation, cgroup/namespace/resource sandbox or typed app policy is implemented;
- the supervisor must be a separately started process with no broker-secret inheritance;
- fork/clone descendants after workload exec are not blocked by this prototype;
- the proposed kernel group handle, stable kernel task identity, measured exec and descendant policy are not implemented;
- the full upstream Arcum Zero make test-portable suite is still blocked on this AArch64 host and requires native x86-64 execution;
- no root-adversary, reboot or hostile-host security claim follows from these local tests.

No production arming, broker startup, host policy change, service installation, destructive BPF test, Mini Horizon launch or deployment was performed.

## 7. Next acceptance work

The first task_alloc/TASK_STORAGE runtime proof has passed in a disposable
guest. Continue on that evidence without connecting the experimental probe to
production Zero Core.

1. Continue kernel-path coverage beyond ZH-T031's selected clone3 flags:
   remaining clone flag/namespace combinations, clone failure paths and any
   task-creation path not yet shown to invoke the tested LSM hook.
2. Continue task-storage cleanup qualification beyond the bounded ZH-T030
   concurrent lookup/exit stress: exact task_free/exit interleavings, broader
   PID namespace variants and fork allocation failure remain open. ZH-T029
   proves the tested numeric PID 300 reuse case remains isolated by PIDFD identity.
3. Add concurrency tests and decide whether the supervisor must be enforced
   single-threaded. The first pilot remains single-threaded until concurrent
   permit semantics are proven.
4. Replace the 32-bit demonstration value with a versioned record carrying
   group ID, generation/policy epoch, role, lifecycle state and executable
   policy reference. Bind permit updates to authenticated supervisor identity
   and reviewed map-FD custody.
5. Preserve the scope distinction: tasks with no Zero storage record are
   unprotected and allowed to operate normally. Prove no protected app code,
   secret, capability or provider state can be delivered to such a task.
6. Integrate ptrace/task_kill checks against the protected task record and
   define thread-group leader resolution or per-thread enrollment.
7. Add bprm_check_security enforcement for a kernel-measured immutable
   executable. The existing userspace pre-opened inode is not a measured image.
8. Implement multiple-member group preparation and an atomic PREPARING →
   FROZEN → ACTIVE transition. Prove no member executes before every member
   and policy entry is installed and the shared release gate is authorized.
9. Test supervisor crash, abort, drain, reboot, partial group failure and
   fail-closed recovery. Keep T-119–T-124 historical evidence statuses exact.
10. Only after ZH-015's full exit criteria pass may protected Mini Horizon
    runtime composition begin. Arcum Horizon remains separate.

No ordinary-host BPF map creation, program load or LSM attachment is allowed
by this checkpoint. Keep further runtime tests in a disposable VM/guest.

## 8. ZH-015 task-storage feasibility preflight

- Exact command: integration/zero-process-lifecycle/scripts/check-task-storage-prereqs.sh
- Script syntax: sh -n passed.
- Observed on Linux 7.0.0-1017-oracle AArch64: running vmlinux BTF contains bpf_lsm_task_alloc, task_free, ptrace_access_check, task_kill and bprm_check_security wrappers; installed UAPI contains BPF_MAP_TYPE_TASK_STORAGE plus helper IDs 156/157; matching kernel LSM headers declare the relevant hooks.
- Verdict: PARTIAL — static kernel BTF/header evidence only. The preflight is read-only and does not load BPF, create maps, pass the verifier, attach hooks or demonstrate task-storage pidfd map updates.
- Candidate: BPF task storage is the lead first prototype because task-scoped entries are tied to task lifetime and are removed when the task is destroyed. Prefer a one-shot supervisor spawn permit consumed by task_alloc to tag the child before it is runnable; a post-fork pidfd update alone leaves a race. See the kernel admission contract for the proposed protocol and unresolved verifier/thread-group/clone concerns.
- Imported-loader and exact-host-source review: the matching Canonical linux-oracle-7.0 7.0.0-1017.21~24.04.1 source confirms tsk->usage and bpf_storage are initialized before security_task_alloc(), and PID/TGID/group_leader are assigned later. Exact BPF LSM source marks task_alloc sleepable and its helper-dispatch chain reaches task_storage_get; the helper checks RCU and the task usage refcount. This makes task_alloc + task storage a concrete feasibility candidate, not a tested implementation. The imported Zero loader still lacks BTF-aware TASK_STORAGE creation and helper programs; verifier, map runtime and clone enforcement remain untested. See section 11 of the admission contract.
- Repeatability: the 12-scenario lifecycle suite passed five consecutive strict native runs (60 scenario executions); see ZH-T023.

## 9. Imported Zero loader implementation gap

The exact Canonical Oracle 1017.21 source package was reconstructed and
checked against the running 7.0.0-1017-oracle host headers. It confirms
dup_task_struct() initializes the child task's BPF storage pointer and usage
refcount before security_task_alloc(); task_alloc is a sleepable BPF LSM hook
and the BPF helper-dispatch chain exposes task_storage_get; PID/TGID and
group_leader are assigned later, before wake_up_new_task(). Task storage
requires BTF key/value IDs, key_size=4, max_entries=0 and BPF_F_NO_PREALLOC.
The imported seal.c wrapper does not yet populate BTF IDs or create this map.
This is strong exact-source feasibility evidence, but no BPF verifier/runtime
or clone enforcement has been tested. Full source provenance and constraints
are in docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md.

**Current overall state:** robust userspace launch/group prototype, a proposed kernel admission contract, and positive static evidence for a task-storage feasibility candidate; actual Zero kernel group admission and protected Mini Horizon execution remain open.


## 10. ZH-CP-005 — first disposable-kernel task-storage admission proof

The new experimental probe is at
integration/zero-process-lifecycle/kernel-probe/. It does not link to or modify
the imported production seal loader.

### Runtime environment

- Kernel: Linux 7.0.0-1017-oracle, Canonical package 7.0.0-1017.21~24.04.1,
  AArch64.
- QEMU: 8.2.2 AArch64 TCG, virt/GICv3, 2 vCPUs, 1 GiB RAM.
- Guest LSM: lockdown, capability, landlock, yama, apparmor, bpf, ima, evm.
- Guest vmlinux BTF was present; BPF LSM was active. Guest lockdown was none.
- Kernel Image SHA256:
  1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.
- Probe binary SHA256 (final CLONE_PARENT test build):
  82f5d7371d86a5a610a24840832e55a040f65ae5bf5cb28b200b54f7d34c2d13.
- Initramfs SHA256: c495772b24e9786fd595a57cfec663b6d44d883befd96f8e1d066e59a81598a5.

### Actual runtime outcomes

- Created BPF_MAP_TYPE_TASK_STORAGE with a separately loaded minimal userspace
  BTF int key/value definition, the required NO_PREALLOC flag and zero
  max_entries.
- PIDFD-keyed task-storage update and lookup passed.
- A sleepable BPF_PROG_TYPE_LSM task_alloc program passed the kernel verifier
  and attached through BPF_LINK_CREATE.
- The supervisor's one-shot permit was atomically consumed 1 → 0.
- A child task-storage record was created on the new task pointer before the
  child ran; the marker was visible through PIDFD lookup immediately after
  fork returned.
- A tagged workload's descendant fork was denied. The supervisor's second
  fork without re-arming was also denied.
- Legacy clone with and without CLONE_PARENT, clone3, vfork and CLONE_THREAD were denied without a permit. A separate clone3(CLONE_PARENT) request returned EINVAL before task_alloc and is not claimed as an LSM denial.
- Re-arming through the supervisor PIDFD admitted exactly one further child.
- An untracked task created before hook attachment successfully forked after
  hook attachment. This proves the test hook does not globally block tasks
  that have no Zero storage record.
- Three consecutive fresh QEMU TCG boots passed the complete probe. No
  workqueue thread creation warning occurred in the final scoped policy.
- Raw guest serial logs were retained byte-exact and gzip-compressed with gzip -n -9:
  - run 1 uncompressed SHA256 9a07c8c5ef718b9c1194a6ea9864693bd7213d7ca7dff209e932116c3f4c9c99; gzip SHA256 91c267c3d29660cbae5ca22b3c9932068347a6930881d44f8e194b59676e8b5f
  - run 2 uncompressed SHA256 f38d814125b28d67667e1f1105f27b22f6d8be38d2e2681650056cf97c7c3c29; gzip SHA256 3ff605fd1e414d45ed1255e7e6ebcbd761bde0f8f167f7335b3cb991bc38e44a
  - run 3 uncompressed SHA256 ad66496ae7f319a1fb848522914b95b5fac75e71c5e0d08ace64eea53f6e56fd; gzip SHA256 1ff772146f73ad78c1d853b2bb738d3cb2560e4c196ec91dbf2532f9aa540a84
  Paths: integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-run-{1,2,3}.serial.log.gz

Strict static build, BTF inspect-only mode, GCC -fanalyzer and x86-64
cross-compilation also passed. The x86-64 artifact was compile-only and not
executed.

### Qualification status

ZH-015 remains PARTIAL. This is a first kernel-backed admission proof for the
specific Oracle 1017 build and the tested fork/clone paths. It is not the
production Zero group API, does not authenticate supervisor permit custody,
does not seal a multi-member group, does not measure immutable executable
content, and does not qualify hostile-root or reboot behavior.

The critical policy boundary is now explicit: tasks with no Zero task-storage
record are outside the protected domain and continue normally. Production must
prove protected apps/secrets are never released to an unregistered task. Full
limits and source/test evidence are in
docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md and checkpoints/TRYOUTS.md (ZH-T027).

**Current overall state:** tested userspace group-launch prototype plus a
disposable exact-kernel task_alloc/TASK_STORAGE one-shot spawn-permit proof.
Production Zero process-group admission, measured exec, whole-group seal/commit
and protected Mini Horizon execution remain open.


## 11. ZH-CP-006 — post-reap task-storage PIDFD lookup

The disposable probe now retains the admitted child's PIDFD after verifying
its task-storage marker. It terminates the child, reaps it with waitpid(), and
then queries TASK_STORAGE through the same still-open PIDFD. The kernel returns
ENOENT; the previous marker is no longer reachable through that PIDFD.

This check passed in three consecutive fresh QEMU TCG boots running the exact
Oracle 1017 kernel. The final probe binary SHA256 is
333aae7e5297fe560ed579c18838ba5c203c8b4ac608767fd09a78504f21442b.
The updated initramfs SHA256 is
2c56cd18b2d2c1f4f8bdfa9483e3f7142ff8b2542dc87305bc664f8750c8f715.
Compressed raw serial captures are preserved at
integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-lifetime-run-{1,2,3}.serial.log.gz.
See checkpoints/TRYOUTS.md (ZH-T028) for all uncompressed and compressed
capture hashes.

This proves the observed lookup result after child exit and reaping; it does
not prove exact task-storage backing-memory reclamation timing, PID reuse,
task_free/exit races, failed-fork cleanup or production recovery. ZH-015
remains PARTIAL.


## 12. ZH-CP-007 — numeric PID reuse and retained PIDFD identity

The disposable Oracle 1017 probe now deterministically reuses a numeric PID.
The earlier test attempted to reuse PID 83, which was not the correct target
for a bounded allocator-wrap test. The corrected harness narrows the guest
kernel.pid_max to 301, advances the allocator to PID 300, retains the old
task's PIDFD, lets the child exit and be reaped, then forks a new task and
observes PID 300 reused by that distinct task.

### Runtime result

- Three consecutive fresh QEMU 8.2.2 TCG boots passed the full ZH-T027 and
  ZH-T028 matrix plus the numeric PID reuse test.
- Each run allocated PID 300 on scan allocation 215, reaped it, and observed
  the next task receive PID 300.
- The new PIDFD resolved the new task's 0x5a17 TASK_STORAGE marker.
- Lookup through the retained old PIDFD continued to return ENOENT after the
  numeric PID had been reused.
- pidfd_send_signal(old_pidfd, 0) returned ESRCH; the same liveness check
  through the new PIDFD succeeded.
- The guest pid_max was restored to 32768 before the remainder of the probe
  ran. No workqueue worker-creation warning was observed.
- Probe binary SHA256:
  2a7f3eff7321febb9c1ce4fb839861a73bc1679d1f893fc0580bb4286b42935d.
- Initramfs SHA256:
  815b492ed82457a97abf2e4ef43156f87e541e19548743d4b75896649c7553af.
- Kernel Image SHA256 remains
  1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.
- Compressed serial captures and uncompressed/compressed hashes are recorded
  in checkpoints/TRYOUTS.md under ZH-T029.

### Qualification limits

This proves the observed PIDFD/task-storage identity behavior for the
specific numeric PID 300 reuse sequence on the exact Oracle 1017 kernel and
tested guest setup. It does not prove exact task-storage backing-memory
reclamation timing, every task_free/exit interleaving, PID namespace variants,
failed-fork cleanup, concurrent supervisor issuance, or production recovery.
The BPF probe remains separate from zero-core/src/seal.c.

ZH-015 remains PARTIAL. No production Zero integration, protected Mini
Horizon launch, host BPF attachment, production arming or deployment occurred.


## 13. ZH-CP-008 — concurrent task-storage lookup/exit stress

A pre-existing untracked worker process now performs task-storage map lookups
against a protected child's PIDFD while the parent releases, exits and reaps
that child. The worker is created before BPF LSM attachment, inherits the map
FD, and receives each child PIDFD through SCM_RIGHTS. This keeps the lookup
observer outside the protected task's spawn restriction without giving it a
Zero storage record.

### Runtime result

- Four rounds per fresh guest, 50,000 lookups per round.
- Three consecutive fresh QEMU TCG boots passed: 12 rounds and 600,000
  lookups total.
- Every round observed both the live 0x5a17 marker and an absent result
  (ENOENT/ESRCH) as the child transitioned through exit and reaping.
- Aggregate: 3,338 marker hits, 596,662 absent results, zero wrong values,
  zero unexpected errors.
- Numeric PID 300 reuse and the full prior admission/clone matrix also passed
  in all three boots.
- Probe binary SHA256:
  3678f93c8c6635012a83fe543415e94ee361870c93802b095e1a1e70dd348813.
- Initramfs SHA256:
  72072942486dca75d79ac486e5c0e097a44f90441945e52516bab2b1cf2bf32d.
- Kernel Image SHA256 remains
  1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.
- Serial captures and all hashes are recorded in checkpoints/TRYOUTS.md
  under ZH-T030.

### Qualification limits

This is a bounded concurrent lookup/exit stress test, not a proof of all
task_free/exit interleavings, exact task-storage backing-memory reclamation,
failed-fork cleanup or all PID namespace variants. It does not qualify
production supervisor authority, map-FD custody, whole-group admission,
measured exec or reboot recovery.

ZH-015 remains PARTIAL. The BPF probe remains isolated from
zero-core/src/seal.c; no production Zero arming, host BPF attachment or
protected Mini Horizon launch occurred.


## 14. ZH-CP-009 — selected clone3 flag-combination denial matrix

The disposable task_alloc probe now tests clone3 with these valid flag
combinations while the supervisor's one-shot permit is consumed:

- no flags;
- CLONE_VM;
- CLONE_FS;
- CLONE_FILES;
- CLONE_SIGHAND | CLONE_VM;
- CLONE_SYSVSEM.

All six variants returned EPERM from the attached task_alloc hook in three
consecutive fresh QEMU boots. A separate clone3 CLONE_PARENT call returned
EINVAL during syscall validation before task_alloc; it is recorded as a
pre-hook validation result and is not counted as a hook denial. Legacy clone
with CLONE_PARENT remains a separate EPERM denial.

The same three boots also passed numeric PID 300 reuse and the concurrent
lookup/exit stress matrix (four rounds of 50,000 lookups per guest). Across
these runs the concurrent observer recorded 3,187 marker hits, 596,813
absent results, zero wrong values and zero unexpected errors.

- Probe binary SHA256:
  4feff759c474b7aab7bb08f16f41361df7ff8767467bda29d9e92dba335a22fe.
- Initramfs SHA256:
  f6c536548dc27f1bf4afca5f232b96535856a058f1bf0763962d755efedbba33.
- Kernel Image SHA256 remains
  1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.
- Exact serial captures and hashes are recorded under ZH-T031 in
  checkpoints/TRYOUTS.md.

This is selected clone3 coverage only. It does not exhaust all clone flags,
namespace/credential combinations, task-creation entry points or allocation
failure paths. ZH-015 remains PARTIAL; the probe remains separate from
zero-core/src/seal.c.


## 16. ZH-CP-010 — BTF-typed task-record schema and map round-trip

A separate typed TASK_STORAGE map prototype now uses a 32-byte BTF struct:
`group_id` u64 at byte 0, `generation` u64 at byte 8, `role` u32 at byte 16,
`lifecycle_state` u32 at byte 20, `spawn_permit` u32 at byte 24, and
`policy_id` u32 at byte 28. Compile-time ABI assertions and a userspace BTF
object define the schema. The guest creates the typed TASK_STORAGE map,
updates it through a PIDFD key and reads back all 32 bytes exactly.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed this typed-map
round-trip and the complete prior probe matrix. The three boots also performed
600,000 concurrent lookup/exit observations: 220 marker hits, 599,780 absent
results, zero wrong values and zero unexpected errors.

- Probe binary SHA256: `1fa135d34861aa603c4a76f25a5d69eb99151f96f1386dc82ee51fdacd9db463`.
- Initramfs SHA256: `954f5ba35593ab85f3a507711db49f39b0b6fa94864e5cf2faeff776739f79fd`.
- Serial capture hashes and paths are recorded under ZH-T032 in
  `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan
  BTF-inspection mode passed.

**Critical limit:** this is a separate map schema and userspace PIDFD round-trip
only. The attached task_alloc BPF program still reads and writes the legacy
32-bit demo value; it does not yet inherit or enforce the typed group ID,
generation, role, lifecycle state or policy ID. Supervisor authentication,
map-FD custody, group-wide atomic admission, measured exec and recovery remain
open. ZH-015 remains PARTIAL. All BPF runtime activity remained inside the
disposable QEMU guest. The shared checkout is unchanged; no push or deployment
was attempted.

Next: convert the disposable hook and its harness to the typed record in a
separate checkpoint, preserving the legacy probe as a regression baseline;
then test inherited identity and role/state transitions. Do not wire it into
production `zero-core/src/seal.c` until authority custody and group semantics
are independently designed and reviewed.


## 17. ZH-CP-011 — typed task_alloc hook and child-record inheritance

A second, separate sleepable BPF LSM `task_alloc` program now consumes the
BTF-typed 32-byte TASK_STORAGE record. The legacy-u32 hook is detached before
the typed-hook phase and remains a regression baseline. The typed hook allows
child creation only for a record with supervisor role, active lifecycle state
and an available permit. It atomically consumes `spawn_permit` at byte offset
24, then writes a complete child record before `task_alloc` returns: inherited
`group_id`, `generation` and `policy_id`; workload role; active lifecycle
state; consumed permit.

The guest harness verifies the child record through PIDFD lookup, confirms
that the workload role cannot fork a descendant, observes the supervisor's
permit consumed, denies a second spawn, re-arms the supervisor and admits
exactly one further child. The retained child PIDFD returns ENOENT after exit
and reaping.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed the typed
program verifier/load/attach and all typed and legacy regression checks. The
three runs also performed 600,000 concurrent lookup/exit observations: 242
marker hits, 599,758 absent results, zero wrong values and zero unexpected
errors.

- Probe binary SHA256: `86df22115ab5c40754f149304436a0fc38ccb0a873c645b850aa1c97ce54c3e5`.
- Initramfs SHA256: `e73dc95f54c18961e9992497781fed3768a977e36f64e8fc8de9f304d7f8694e`.
- Compressed serial capture hashes/paths are recorded under ZH-T033 in
  `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan
  BTF-inspection mode passed.

**Limits:** untracked tasks are allowed; any process holding the map FD can
update a task record in this prototype; authenticated supervisor identity and
map-FD custody are not implemented. Concurrent issuance serialization,
whole-group atomic seal/commit, measured immutable exec, production Zero
integration, hostile-root resistance and reboot recovery remain open. The
program is only an isolated guest experiment. ZH-015 remains PARTIAL.

Next: add negative state/role/identity tests and test simultaneous permit
consumption from multiple threads; separately design authenticated supervisor
identity and map-FD custody. Do not connect this program to production
`zero-core/src/seal.c` or claim Mini Horizon is protected.


## 18. ZH-CP-012 — typed admission negative role/state/permit matrix

The typed task_alloc test now explicitly rejects three invalid parent-record
states: workload role with an available permit, supervisor role with an
inactive lifecycle state, and active supervisor role with a consumed permit.
Each attempted fork must return EPERM. The harness then restores the valid
supervisor role, active state and available permit and confirms the successful
admission path still works, including child-record inheritance, workload
descendant denial, post-reap PIDFD ENOENT, one-shot permit consumption and
re-arm.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed the negative
matrix and the complete typed/legacy probe. The runs also performed 600,000
concurrent lookup/exit observations: 229 marker hits, 599,771 absent results,
zero wrong values and zero unexpected errors.

- Probe binary SHA256: `b445b5ec2e04325c0753a5ded370a642b72fdfcbeb4893113f8f285ae528b8bd`.
- Initramfs SHA256: `50aab78475afc01786e4ed5579049cde6ba0afbbdda3f2c62e926e6b725e8ed2`.
- Compressed serial capture hashes/paths are recorded under ZH-T034 in
  `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan
  BTF-inspection mode passed.

This remains a disposable guest policy prototype. Untracked tasks are allowed;
map-FD holders can update records; no authenticated supervisor or map-FD
custody exists. There is no cross-task group permit serialization, atomic
whole-group seal/commit, immutable measured exec, production integration or
reboot recovery. ZH-015 remains PARTIAL.

Next: design and test authority/map-FD custody and multi-task group semantics
before connecting this policy to production Zero. Do not start Mini Horizon
under this prototype or claim protected execution is complete.


## 19. ZH-CP-013 — nonzero typed task identity validation

The typed task_alloc hook now rejects a task record if `group_id` (u64 at
byte offset 0), `generation` (u64 at offset 8) or `policy_id` (u32 at offset
28) is zero. The harness tests each field independently while the remaining
supervisor role/state/permit values are valid, then restores the valid
nonzero identity and confirms the normal child admission path still succeeds.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed the expanded
identity, role, lifecycle-state and permit denial matrix, child identity
inheritance, workload descendant denial, post-reap PIDFD ENOENT, permit
consumption/re-arm and all legacy regression tests. Across these boots,
600,000 concurrent lookup/exit observations yielded 240 marker hits, 599,760
absent results, zero wrong values and zero unexpected errors.

- Probe binary SHA256: `2bdce5c46516d626d780b83601d6a626d7b3e47ffc1b8d8019a363eb0664b1f5`.
- Initramfs SHA256: `a0cab684aaaa62aad360c4ffb56e7adc1bcf1bbcaed9a18b8338997f29e6c998`.
- Compressed capture hashes/paths are recorded under ZH-T035 in
  `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan
  BTF-inspection mode passed.

Nonzero fields are structural checks only. They are not cryptographically
authenticated or bound to a trusted owner; any holder of the map FD can still
rewrite them in this prototype. Group-wide atomic seal/commit, cross-task
permit serialization, measured immutable exec, authenticated supervisor
custody, production integration and reboot recovery remain open. ZH-015
remains PARTIAL.


## 20. ZH-CP-014 — task-storage authority and map-FD custody review

Read-only inspection of production `zero-core/src/seal.c` confirms that
`arcum_seal_add_pid()` writes a PID-to-u8 hash entry before arm,
`g_last_protected_pid` remains a single-target arm precondition, and
`arcum_seal_arm()` freezes PID, owner and sealed-state maps before publishing
sealed state. The production path does not implement post-arm dynamic child
admission or typed task records.

The disposable typed task_alloc probe has a different control model: its
userspace harness updates the TASK_STORAGE map to seed/re-arm permits. Any
process holding that map FD can perform those updates. Nonzero identity fields
are not authenticated. These models cannot be merged directly: production
freeze blocks user-space re-arm, while the probe's update path is not a
production authority boundary.

`docs/TASK-STORAGE-AUTHORITY-CUSTODY-REVIEW.md` records three candidate
models—pre-authorized bounded spawn budget, kernel-mediated authenticated
Zero admission command, and native Zeromium LSM task records—plus required
map flag, FD transfer, BPF syscall, replay and lifecycle experiments. No
option is selected. No production source or runtime state was changed.

ADR-0001 remains PROPOSED. ZH-015 remains PARTIAL. Next: run the disposable
map writer/FD custody experiments and review the authority model before any
production integration.


## 21. ZH-CP-015 — frozen TASK_STORAGE remains BPF-writable

On the exact Oracle 7.0.0-1017.21~24.04.1 guest, creating a TASK_STORAGE
map with `BPF_F_RDONLY` returns EINVAL. The probe therefore creates a normal
BTF-typed TASK_STORAGE map and freezes it with `BPF_MAP_FREEZE`. User-space
`BPF_MAP_UPDATE_ELEM` returns EPERM after freeze.

A sleepable BPF LSM `task_alloc` program attached after freeze successfully
uses `bpf_task_storage_get(..., BPF_LOCAL_STORAGE_GET_F_CREATE)` to create a
typed child record before child execution. PIDFD lookup sees the record; a
subsequent user-space update remains EPERM; after exit/reaping, retained PIDFD
lookup returns ENOENT.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed this test and
the full previous typed/legacy matrix. The runs also performed 600,000
concurrent lookup/exit observations: 237 marker hits, 599,763 absent results,
zero wrong values and zero unexpected errors.

- Probe binary SHA256: `5822b0f1f28fa2937c0744f8b3db8e33a7f8f35c1f4d75f78c9fcade1d88e6a3`.
- Initramfs SHA256: `21a6676cf48bbb88981b18ae9ccb7b4d7eef078c8ec0305d1a60f6fd8a170792`.
- Capture hashes/paths are recorded under ZH-T037 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan
  BTF-inspection mode passed.

This is a promising map-writer boundary for the exact tested kernel, not a
complete authority solution. The writer test deliberately admits an arbitrary
child record. It does not yet prove that the production typed policy can be
seeded before freeze, consume a bounded group budget, prevent unauthorized
BPF program loading, protect link custody or authenticate the supervisor.
No production source was changed; ZH-015 remains PARTIAL.


## 22. ZH-CP-016 — frozen typed supervisor admission

The typed supervisor record is now seeded through user space before
`BPF_MAP_FREEZE`. The actual typed task_alloc program is attached only after
freeze. It successfully reads the pre-seeded record, atomically consumes the
spawn permit at offset 24 and creates the child's inherited typed record
through the BPF task-storage helper while user-space map updates remain
blocked.

The supervisor's PIDFD lookup confirms permit consumption and stable
group/generation/policy identity. The child record carries inherited identity,
workload role, active lifecycle state and no permit. The workload cannot
create a descendant. A user-space re-arm attempt on the frozen supervisor
returns EPERM; a subsequent parent fork is denied. The child PIDFD lookup
returns ENOENT after exit/reaping.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed this frozen
typed-admission path and the complete previous typed/legacy matrix. The runs
also performed 600,000 concurrent lookup/exit observations: 242 marker hits,
599,758 absent results, zero wrong values and zero unexpected errors.

- Probe binary SHA256: `0c0ed286637adc6e245ed1c3c98e332a72f5b72dd8a771a194a68ca0745fdc3b`.
- Initramfs SHA256: `c77b4bd46408b54a172a8803a155809177104bdd6268f2b92af1f1b9f99350ef`.
- Capture hashes/paths are recorded under ZH-T038 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan
  BTF-inspection mode passed.

This demonstrates one pre-seeded child permit, not a complete group budget.
Dynamic trusted re-arm is intentionally denied after freeze. Multiple-child
capacity, cross-task group budget semantics, authenticated supervisor
identity, BPF program-load/link custody, production integration and
hostile-root/reboot qualification remain open. ZH-015 remains PARTIAL.


## 23. ZH-CP-017 — frozen per-supervisor three-token spawn budget

The frozen typed-admission path now treats `spawn_permit` as a bounded count
for the current supervisor task. A supervisor record with budget 3 is seeded
before TASK_STORAGE freeze. The actual typed task_alloc BPF hook reads the
count, rejects zero, and uses up to three statically unrolled compare/exchange
attempts to atomically decrement one token. It admits exactly three children
and the parent record is observed at remaining counts 2, 1 and 0.

Each child inherits group ID, generation and policy ID, receives workload
role/active state/zero budget, and cannot create descendants. A fourth spawn
is denied. A user-space attempt to restore the budget after freeze returns
EPERM. Each retained child PIDFD returns ENOENT after exit/reaping.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed this budget
path and the full prior typed/legacy matrix. The runs also performed 600,000
concurrent lookup/exit observations: 219 marker hits, 599,781 absent results,
zero wrong values and zero unexpected errors.

- Probe binary SHA256: `b3ccaa0a7bcf60ff77bf44cb1cefd61bc6cbe94f99026b92cf7cba9a95e2f57d`.
- Initramfs SHA256: `f362e7eca15bebbb74d96deba61172fe2c7bf71d08ea90c39c07e74dd5ef2302`.
- Capture hashes/paths are recorded under ZH-T039 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan
  BTF-inspection mode passed.

This is a per-task/per-supervisor budget, not a group-wide budget shared by
multiple supervisors. The bounded cmpxchg retries fail closed, but contention
from competing writers has not been stress-tested. Authenticated supervisor
identity, cross-task group-wide budget semantics, BPF program-load/link
custody, production integration and hostile-root/reboot qualification remain
open. ZH-015 remains PARTIAL.


## 24. ZH-CP-018 — frozen shared group budget and concurrency proof

A separate BPF_MAP_TYPE_HASH group-budget map now uses a 64-bit group ID key
and a 16-byte value: generation (u64, offset 0), policy ID (u32, offset 8),
and remaining child count (u32, offset 12). The group-aware task_alloc BPF
program validates the current typed TASK_STORAGE record's group ID,
generation, policy ID, supervisor role and active state; it looks up the
group record and compares generation/policy before spending. Missing group
records or mismatches are denied before the counter changes.

Both maps are populated before BPF_MAP_FREEZE. The group-aware program uses
a bounded three-attempt cmpxchg loop to atomically decrement the shared group
count. Child records inherit the validated group/generation/policy tuple and
receive workload role, active state and zero per-task permit. User-space task
record mutation and group-budget replenish remain EPERM after freeze.

Three fresh exact Oracle 1017 QEMU TCG boots passed the complete previous
legacy/typed matrix and the following group tests:

- Two independent supervisors with matching group/generation/policy share a
  budget of 2: each consumes one, then both are denied when the shared count
  reaches zero.
- Wrong generation, wrong policy ID and a missing group-budget key each deny
  before the group counter is consumed.
- Two supervisors released concurrently from a shared-memory barrier against
  one remaining token produce exactly one admitted child and one denial. No
  duplicate budget spend occurred in any of the three boots.
- Existing concurrent TASK_STORAGE lookup/exit stress in the same boots: 600,000
  lookups total, 212 marker hits, 599,788 absent results, zero wrong values and
  zero unexpected errors.

- Probe binary SHA256: `7cf0c61a5e61203dc65fb1effbab8fa82fc8621379c316719db6cf451e988e00`.
- Initramfs SHA256: `5ea3c61dbde130f2ad75b5e7548836bcbf3ca3ed9504dc3cf96b13b971769282`.
- Compressed capture hashes/paths are recorded under ZH-T040 in
  `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only, ASan/UBSan BTF
  inspection and all 12 lifecycle tests passed.

This is a disposable group-counter prototype, not production authority.
Group ID/generation/policy fields are consistency bindings and are not
cryptographically authenticated. The concurrency qualification is limited
to two supervisors and a single-token race; broader N-way contention, group
record creation/revocation/restart, supervisor authentication, BPF program
load/link custody, production group seal/commit, measured exec, hostile-root
resistance and reboot recovery remain open. ZH-015 remains PARTIAL.


## 25. ZH-CP-019 — BPF command custody candidate guard and production gap audit

A separate candidate BPF LSM program attached to `bpf_lsm_bpf` now reads the
requested BPF command and current TGID, compares it with a frozen owner-TGID
map, allows the owner, and denies every non-owner BPF command with EPERM. It
is deliberately deny-all for non-owner commands and is not the production
`build_bpf_cmd_deny()` implementation.

The harness forks a non-owner after guard attachment. That child inherits the
data map, owner map, candidate guard program and link FDs. Its tested BPF
MAP_LOOKUP/UPDATE/DELETE/CREATE, PROG_LOAD, LINK_CREATE/UPDATE/DETACH,
OBJ_PIN/GET, BTF_LOAD, MAP_GET_NEXT_KEY and MAP_GET_FD_BY_ID calls all return
EPERM. Owner positive controls for MAP_CREATE, PROG_LOAD, MAP_UPDATE and
LINK_CREATE succeed while the guard remains attached.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed the candidate
guard verifier/load/attach, non-owner denial matrix, owner positive controls
and all prior typed/group-budget/legacy tests. The runs also performed
600,000 concurrent lookup/exit observations: 226 marker hits, 599,774 absent
results, zero wrong values and zero unexpected errors.

- Probe binary SHA256: `f214e7530c1cac2ef8ccb316f6457dbda152cf83a4da9b684fb7905aab184c9d`.
- Initramfs SHA256: `3896dc902b8988bd354d552f6c74a9f269255276755e96a48a4ece93948c3165`.
- Serial capture hashes/paths are recorded under ZH-T041 in
  `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only, ASan/UBSan
  BTF-inspection and all 12 native lifecycle tests passed.

**Production gap:** source review of `zero-core/src/seal.c::build_bpf_cmd_deny()`
shows a command denylist plus selected owner-only inventory commands; commands
not matched fall through to allow. The current function does not explicitly
deny or owner-gate at least BPF_MAP_CREATE, BPF_OBJ_PIN, BPF_BTF_LOAD and
BPF_MAP_FREEZE. The tested candidate guard is not production parity. See
`docs/BPF-COMMAND-CUSTODY-REVIEW.md`. No production source or runtime state
was changed.

**Limitations:** non-owner FD inheritance was tested for a process forked
after the guard attached, not a process already holding FDs before arm or
SCM_RIGHTS/pidfd_getfd/procfs transfer. Non-owner BPF_LINK_DETACH returned
EPERM, but owner BPF_LINK_DETACH on the tested LSM link type returned
EOPNOTSUPP; successful detach of a link type that supports it remains
unqualified. Owner TGID is a test identity, not a cryptographic credential.
ZH-015 remains PARTIAL.


## 26. ZH-CP-020 — pre-existing BPF FD holder and SCM_RIGHTS custody

The non-owner test process is now created before the candidate
`bpf_lsm_bpf` guard is loaded or attached. It already holds the owner map and
data map FDs. After the guard is attached, the owner sends the live guard
program FD and guard link FD to that pre-existing process using Unix
`SOCK_SEQPACKET` and `SCM_RIGHTS`. The holder attempts map lookup/update/delete/
create, program load, link create/update/detach, object pin/get, BTF load, map
key enumeration and map-FD-by-ID; all are denied with EPERM. The owner then
confirms the data map still contains its own last update.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed this
pre-existing-FD/SCM_RIGHTS test and the complete earlier typed/group-budget/
legacy matrix. The runs also performed 600,000 concurrent lookup/exit
observations: 225 marker hits, 599,775 absent results, zero wrong values and
zero unexpected errors.

- Probe binary SHA256: `d06ad15f47a4eed303e7ebf705193d2debfd971feb358c83198cdbcc2e9b4454`.
- Initramfs SHA256: `9cc2f7c3dc19174cc0c440c37911a33cc02f7971eb2f92e5696f7c962bc43eac`.
- Capture hashes/paths are recorded under ZH-T042 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only, ASan/UBSan
  BTF-inspection and all 12 native lifecycle tests passed.

This remains a candidate deny-all guard, not production parity. It does not
cover `/proc/<pid>/fd`, `pidfd_getfd`, every FD duplication route, pre-pinned
objects, compromised owner TGID/threads, or successful detach on a link type
that supports it. Production `build_bpf_cmd_deny()` still has the unlisted
command fall-through documented in `docs/BPF-COMMAND-CUSTODY-REVIEW.md`.
No production source changed; ZH-015 remains PARTIAL.


## 27. ZH-CP-021 — eight-supervisor/four-token group contention

The group-aware `task_alloc` BPF program now has eight statically unrolled
compare/exchange attempts for its shared group counter, remaining verifier
bounded and fail-closed when contention exceeds its retry budget. The guest
harness starts eight independent supervisor processes with identical
group/generation/policy records, freezes task and group maps, and releases all
eight through one shared-memory atomic barrier against a group budget of four.

Exactly four children are admitted and four supervisors are denied. The
group counter ends at zero, user-space replenish remains EPERM, and no
overspend occurs. The same runs also retain the two-supervisor/one-token
race, identity mismatch denials, pre-existing map-FD holder/SCM_RIGHTS custody
and the full typed/legacy regression matrix.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed. The runs
also performed 600,000 concurrent lookup/exit observations: 236 marker hits,
599,764 absent results, zero wrong values and zero unexpected errors.

- Probe binary SHA256: `c1f52408c43b2b61a76971b0053e06dda8fb9ff7a160f63af8124de7754cbcb3`.
- Initramfs SHA256: `b8ed55c5a63076e5b204007304a6e772e902ae494e4259b26436d7e1055fcc07`.
- Capture hashes/paths are recorded under ZH-T043 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan
  BTF-inspection passed.

This is bounded contention evidence for eight supervisors and four tokens,
not an N-way soak or production qualification. The eight-attempt cmpxchg
loop may fail closed at higher contention. Larger fan-in, multi-group isolation,
group lifecycle/revoke/restart, authenticated supervisors, production BPF
command custody and whole-group seal/commit remain open. ZH-015 remains
PARTIAL.


## 28. ZH-CP-022 — exact pid_tgid owner binding and FD discovery/duplication

The disposable `bpf_lsm_bpf` candidate guard now stores and compares the full
64-bit pid_tgid (TGID + TID) instead of TGID alone. Owner-thread positive
controls continue to create maps, load programs, update maps and create links.
A pthread sibling sharing the same process TGID is denied `BPF_MAP_CREATE`,
showing it does not inherit authority merely by belonging to that process.
The probe build now links with `-pthread`.

The pre-existing non-owner holder already has map FDs before guard attach.
After attach, it receives guard program/link FDs via SCM_RIGHTS, opens a
pidfd for the owner and successfully duplicates the owner's data map, link
and program FDs using pidfd_getfd. It also reads `/proc/<owner>/fd/<link_fd>`
and sees `anon_inode:bpf_link`; opening that procfs symlink as a file returns
ENXIO. The holder then uses the pidfd-duplicated descriptors for BPF command
attempts, all of which remain denied with EPERM. The owner confirms the map
value remains unchanged.

Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed this identity
and descriptor-discovery matrix plus all prior typed/group-budget/legacy
tests. The runs performed 600,000 concurrent task-storage lookup/exit
observations: 250 marker hits, 599,750 absent results, zero wrong values and
zero unexpected errors.

- Probe binary SHA256: `e54aeb02ea5f9bddaa609400adf250a1f0434e9eed5992ae636eb44fdbd8428b`.
- Initramfs SHA256: `9dc0808670e1f8653f376fd1a0e19238785a4e694930245c79bcc9d8806bf44a`.
- Capture hashes/paths are recorded under ZH-T044 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 static build, GCC analyzer, x86-64 pthread compile-only,
  ASan/UBSan BTF inspection and all 12 lifecycle tests passed.

This remains a candidate single-thread owner identity, not authenticated Zero
authority. Production command custody still compares TGID and was not changed.
Owner thread death/restart, delegation and TID lifecycle need a designed
protocol; procfs/pidfd FD duplication is possible and must remain safe through
command mediation. Other pin, mount, BPF object and descriptor paths remain
open. ZH-015 remains PARTIAL.


## 29. ZH-CP-023 — multi-group budget isolation and non-borrowing

Added a three-worker concurrent group-isolation fixture. Groups A and B each
start with one token and independently admit exactly one child, then deny a
second spawn. Group C starts with zero and is denied immediately even while
Group D retains three tokens. Group D is not used and retains all three tokens;
all four generation/policy tuples are checked after the run. The frozen group
map rejects a user-space replenish attempt with EPERM.

The result pipe now carries each worker's index, and the parent rejects
missing/duplicate indices rather than assuming result arrival order equals
worker creation order. This was found while extending the fixture and is now
part of the test's correctness checks.

Three fresh exact Oracle 7.0.0-1017.21~24.04.1 AArch64 QEMU TCG boots passed.
Each reached `ZH015_TASK_STORAGE_SPAWN_PROBE_PASS`; no workqueue warnings,
panic or BUG matches. Concurrent lookup/exit totals: 216 marker hits,
599,784 absent results, zero wrong values and zero unexpected errors across
600,000 observations.

- Probe SHA256: `e90c946e275950caccd80d68d793af3cf7fefeacf84dda7b7e20841017dd24ee`.
- Initramfs SHA256: `02646bda85fcf8a12467e50860c54070abf69cf28a77bd0fa44484c941fde6ed`.
- Three compressed serial captures and hashes: ZH-T045 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 static build, probe GCC analyzer, x86-64 pthread compile-only,
  ASan/UBSan BTF inspection, all 12 native lifecycle tests, the same 12 under
  ASan/UBSan, lifecycle GCC analyzer and `git diff --check` passed.

This closes only the cross-group isolation/non-borrowing experiment. It does
not authenticate supervisor identity or qualify group lifecycle, revoke or
restart, production BPF command policy, FD/pin custody, complete task/clone
lifecycle, measured exec, whole-group seal/commit, crash/reboot or Mini Horizon
protected launch. No production source changed. ADR-0001 remains PROPOSED and
ZH-015 remains PARTIAL.


## 30. ZH-CP-024 — all 36 distinct UAPI BPF command values denied to non-owner

The disposable pre-existing-holder custody test now submits every distinct
command enumerator from the configured `linux/bpf.h` `enum bpf_cmd` (36 unique
numeric values; the `BPF_PROG_RUN` alias is not double-counted) with a zeroed
attribute and requires `EPERM` from the candidate non-owner guard. It retains
the pre-existing map-FD holder, post-attach SCM_RIGHTS transfer, pidfd_getfd/
procfs discovery, exact pid_tgid identity and owner positive controls.

Added `check_bpf_command_enum.py`; the probe Makefile runs it on `all`. It
compares the candidate command table against every distinct enum value and
fails the build for missing, extra or duplicated commands. Three fresh exact
Oracle 1017 QEMU boots denied 36/36 commands and reached the final probe PASS
marker. The same runs performed 600,000 lookup/exit observations: 243 marker
hits, 599,757 absent results, zero wrong values and zero unexpected errors.

- Probe SHA256: `c3dc7e3357ddf0dc7cbb5903bf4797035687f1714877247645d467e5d1facb34`.
- Initramfs SHA256: `2fc32d4ab0a6c52209d735cbeebeac6df03649a05d69397ec339b69615a3335a`.
- Three compressed serial captures and hashes: ZH-T046 in `checkpoints/TRYOUTS.md`.

This is candidate deny-all evidence, not production policy parity. Production
`build_bpf_cmd_deny()` remains unchanged with unmatched-command default allow,
including MAP_CREATE, OBJ_PIN, BTF_LOAD and MAP_FREEZE gaps. Owner success for
every command, authenticated supervisor authority, complete descriptor/pin
custody and safe group lifecycle are not closed. ZH-015 remains PARTIAL and
ADR-0001 remains PROPOSED.


## 31. ZH-CP-025 — complete production BPF command disposition matrix

Added a full source-level table for the 36 distinct UAPI BPF command values
in `docs/BPF-COMMAND-CUSTODY-REVIEW.md`, based on the actual production
`build_bpf_cmd_deny()` bytecode after its sealed-state check. The current
source has 8 explicit deny-all commands, 12 commands routed through its
owner-TGID lookup, and 16 commands that reach the default-allow return.

This matrix is a source review, not runtime exploit proof or a final policy
recommendation. It makes explicit that the production hook has not adopted
the separate candidate's all-command deny behavior. No production code was
changed. ADR-0001 remains PROPOSED and ZH-015 remains PARTIAL.
