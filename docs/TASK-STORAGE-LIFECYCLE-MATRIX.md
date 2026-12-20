# Production TASK_STORAGE lifecycle matrix — ZH-CP-043

## Scope

CP-043 strengthens the production task-storage guest test from two
supervisors consuming process-only admission permits to a mixed process and
thread workload. It also corrects a self-check that previously confused the
entry of the generated bprm deny block with its final -EPERM return.

The test is intentionally about the production BPF LSM and task-storage
paths. It does not claim completion of all Linux task, cgroup, PID namespace,
user namespace or concurrent teardown behavior.

## Mixed workload and shared budget

Two independently owner-authorized supervisors start together and each
consumes 32 of the same group-wide 64 task permits:
- one pthread in the supervisor's TGID; its nested fork attempt is denied;
- 31 process descendants cycling through fork, vfork, clone3 and
  clone3(CLONE_PIDFD); every child attempts a nested task creation and is
  denied;
- the clone3 pidfd case requires a valid returned pidfd and closes it after
  verifying successful creation.

The expected per-supervisor process method counts are 8 fork, 8 vfork,
8 clone3 and 7 clone3(CLONE_PIDFD), plus one pthread. The full shared pool
must be exhausted after both supervisors have created their 32 task records.
An extra task allocation from either supervisor remains denied with EPERM.

## Lifecycle and authority checks

Each supervisor holds one direct child. A non-owner supervisor is denied
SIGTERM and SIGKILL against its workload descendant. The exact owner thread
then sends SIGKILL to both held descendants, and each supervisor must reap
its own child with WIFSIGNALED/SIGKILL before proceeding. This closes the
old test gap where only one of two held descendants was terminated.

The test also checks descendant getpgid/ptrace hiding, pre-lease supervisor
spawn denial, shared budget exhaustion, owner shutdown, stale pidfd behavior,
BPF link revocation, and the existing seal / command-policy path.

## BPF self-check correction

The generated bprm deny branch targets the start of a diagnostic block, then
writes the diagnostic record, returns -EPERM and exits. The self-check had
mistaken the terminal -EPERM instruction for the branch target and falsely
rejected the correct program. CP-043 now validates the two labels separately:
the deny-block entry and the final return instruction. It checks the expected
diagnostic prologue, map-update helper and terminal return before validating
all conditional edges.

## Qualification

The existing production guest runner executes:
- three fresh full-seal-init boots, each requiring the full BPF command
  policy marker; and
- three fresh arm-success boots, each requiring the production concurrent
  TASK_STORAGE lifecycle marker.

Runtime evidence is recorded under
zero-core/tests/results/oracle-1017-zh043-task-storage-*.

This is AArch64 QEMU TCG evidence on the Oracle 7.0.0-1017 guest kernel, not
a hardware-host qualification. The separate CP-044 x86-64 QEMU TCG lane is
tracked independently. Native hardware qualification, adversarial namespace
and teardown races, and independent kernel/BPF review remain open.
