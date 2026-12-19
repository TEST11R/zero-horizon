# Production TASK_STORAGE descendant admission — ZH-CP-034

## Production objects

seal.c creates a typed BPF_MAP_TYPE_TASK_STORAGE map whose 32-byte BTF
record contains group_id, generation, role, lifecycle_state, spawn_permit,
and policy_id. It also creates a shared HASH map keyed by the group ID with
matching generation/policy and a 32-bit remaining-spawn budget. A
cryptographically random group ID is created for the current seal generation;
zero is remapped to the reserved nonzero sentinel.

The sleepable bpf_lsm_task_alloc hook is loaded from the vmlinux BTF hook ID
and is linked as the 14th owned BPF LSM link. The hook looks up the current
parent task's typed record. Untracked parents are outside Zero's admission
domain. A tracked parent must be an active supervisor with nonzero group,
generation and policy, and those generation/policy fields must match the
shared group budget.

## Admission state machine

A supervisor's task allocation consumes exactly one shared permit using an
unrolled, bounded compare/exchange loop (eight attempts). A successful child
is assigned a fully initialized typed record before task_alloc returns:
same group and generation, workload role, active lifecycle state, zero
spawn permit, and the inherited policy ID. A task with a workload record is
denied any further task allocation. A zero budget, role mismatch, inactive
record, generation/policy mismatch or storage allocation failure is
fail-closed.

Enrolled supervisors are seeded through arcum_seal_add_pidfd() while the
owner thread is still in the pre-arm phase. The task-storage map and group
budget are pinned with the other Zero maps. During arm, all task/group maps
are frozen against userspace updates before sealed=1; BPF helper writes
remain available for the kernel-side child-record lifecycle.

The ptrace, task_getpgid and task_getscheduler guards now consult task
storage, so a descendant is protected even though it is not in the initial
pre-enrolled PID set. The task_kill hook also checks task storage: only the
exact owner thread may send SIGTERM/SIGKILL to tagged descendants. A non-owner
supervisor cannot terminate its own workload child.

## Qualification

Three fresh production arcum_seal_init() boots and three fresh production
arcum_seal_arm() boots passed on Canonical Oracle kernel
7.0.0-1017.21~24.04.1, AArch64, QEMU TCG. The arm test:

- loaded and pinned 14 production BPF LSM links and revoked all 14 foreign
  link FDs;
- enrolled two supervisor processes with typed task-storage records;
- consumed all 64 shared spawn permits from the first supervisor;
- verified all 64 child tasks received workload policy and could not fork;
- verified a second supervisor observed the same exhausted group budget;
- verified descendant getpgid hidden with ESRCH;
- verified descendant ptrace denied with EPERM;
- verified a supervisor could not SIGTERM/SIGKILL its descendant, while the
  exact owner could SIGKILL it;
- retained stale-pidfd rejection and the existing full arm, map-freeze,
  pidfd/signal blindfold and owner/non-owner BPF command tests.

Evidence is recorded in zero-core/tests/results/oracle-1017-production-task-storage-*.serial.log.gz
and checkpoint ZH-CP-034.

## Limits

This is a first production descendant-admission implementation, not final
ZH-015 completion. The eight-retry CAS is fail-closed but has not yet had a
concurrent high-contention stress test. Full prepare/freeze/commit/revoke/
restart and generation rollover are not implemented. Clone/fork/vfork/
clone3/task_free/exit/namespace paths need explicit coverage. Signed supervisor
leases are not yet wired to broker enrollment and the BPF authority record.
Measured-exec bprm enforcement and broker/key-release crash/reboot recovery
remain open. Native x86-64 runtime and an independent kernel/BPF security
review remain mandatory before protected Mini Horizon integration.
