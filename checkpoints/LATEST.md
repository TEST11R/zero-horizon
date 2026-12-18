# Zero-Horizon Checkpoint — ZH-CP-004

**Date:** 2026-12-18
**Repository:** TEST11R/zero-horizon
**Shared integration branch base:** integration/mini-horizon-v2-import at b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21 (verified through GitHub API)
**Isolated worktree:** /var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6
**Isolated branch:** work/zero-lifecycle-b5a2fe6
**Scope:** strengthen Zero protected-process lifecycle and define the kernel admission contract.
**Stage:** **PARTIAL — userspace launch/group lifecycle prototype substantially strengthened and tested; production kernel admission remains unimplemented.**

## 1. Repository and isolation state

- Work continues in the isolated worktree created from b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21.
- Shared checkout: /data/zero-horizon, branch integration/mini-horizon-v2-import. It remains untouched and clean.
- Local branch: work/zero-lifecycle-b5a2fe6.
- CP-004 implementation commit: 1b59ac16d82fbb2f220f1690344843c743e57eb4 (local only; not pushed).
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

1. Keep all kernel experiments in a disposable VM/kernel. The era-host result
   is static BTF/header evidence plus exact Oracle 1017 source review only; do
   not attach BPF to the ordinary host.
2. Create the smallest BTF-aware BPF_MAP_TYPE_TASK_STORAGE map and record exact
   kernel return codes, BTF IDs, map flags and privilege requirements.
3. Verify task_storage_get/delete helper execution from a sleepable BPF LSM
   task_alloc program, passing the not-yet-pid-assigned child task pointer.
   Treat verifier and runtime acceptance as open until actually tested.
4. Prototype a single-threaded supervisor whose one-shot spawn permit is
   consumed in task_alloc and whose child task-storage record is attached
   before the child can run. Post-fork pidfd update is verification only.
5. Test fork, clone, clone3, vfork, CLONE_THREAD, CLONE_PARENT, permit reuse,
   concurrent creation, failure paths and task pointer/lifetime semantics.
6. Verify group-leader lookup for ptrace/task_kill, immutable executable
   measurement, and atomic whole-group PREPARING → FROZEN → ACTIVE commit.
7. Add crash, abort, drain, reboot, PID reuse and partial-group failure tests.
   Keep historical T-119–T-124 evidence statuses unchanged.
8. Run the full Arcum Zero portable C suite on native x86-64; do not substitute
   the successful cross-compilation for runtime test evidence.
9. Only after ZH-015 passes may protected Mini Horizon runtime composition
   begin. Arcum Horizon remains separate.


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
