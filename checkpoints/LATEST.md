# Zero-Horizon Checkpoint — ZH-CP-036 (concurrent TASK_STORAGE lifecycle)

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Branch: work/zh036-concurrent-task-lifecycle
Parent: ZH-CP-035 (5dd176e)

CP-036 stress-tests the existing production TASK_STORAGE group admission
logic with two authorized supervisors released through a common start barrier.
Each supervisor attempts 32 child task allocations using fork, vfork and
clone3. Every run produces 11 fork, 11 vfork and 10 clone3 admissions per
supervisor, for all 64 shared permits. Children are tested for nested spawn
denial; vfork uses a raw clone syscall and immediate exit to avoid unsafe
use of the shared vfork stack. Both supervisors must observe the shared
budget exhausted after their concurrent batches.

The exact Oracle 7.0.0-1017 AArch64 QEMU runner passed three fresh full-init
boots and three fresh full-arm boots. Every arm boot proved both pending
supervisors were denied spawn before test authorization, both supervisor
batches started through the common barrier, all 64 child admissions succeeded
without CAS admission loss, and both supervisors observed zero permits
afterward. Existing descendant getpgid/ptrace hiding, supervisor signal
denial, exact-owner SIGKILL, stale-pidfd rejection, 14-link foreign revocation,
blindfold and BPF command custody checks remained passing.

Regression: native AArch64 make clean all and make test-portable passed.
The x86-64 make clean all CC=x86_64-linux-gnu-gcc cross-build passed
(compile-only); a final native AArch64 rebuild also passed. The CP036-aware
source custody checker, Python compile, runner shell syntax and git diff
--check passed.

Limits: this is a controlled two-supervisor CAS contention pilot, not a proof
of arbitrary high fan-in progress or fairness. Full group restart/revoke/
rollover, all clone flags, pthread/namespace/task_free/exit race coverage,
durable supervisor lease lifecycle, full daemon/remote owner QEMU integration,
measured-exec bprm enforcement, broker/key-release recovery, native x86-64
runtime and independent kernel/BPF review remain open. ZH-015 remains PARTIAL.
ADR-0001 remains PROPOSED; protected Mini Horizon launch remains blocked.
No shared checkout modification, host arming, deployment or push.
