# Zero-Horizon Checkpoint — ZH-CP-034 (production TASK_STORAGE descendant admission)

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Branch: work/zh034-task-storage
Parent: ZH-CP-033 (bulk integration), commit 68e5c69

CP-034 integrates the first production TASK_STORAGE descendant-admission path.

Production group admission uses a BTF-typed TASK_STORAGE map, a shared
generation/policy-bound budget map and the sleepable bpf_lsm_task_alloc hook
as the 14th owned BPF LSM link. Enrolled supervisors receive typed records.
Each admitted child atomically consumes one of 64 shared permits and receives
an active workload record with zero spawn authority. Workload descendants
cannot create further tasks.

Ptrace, getpgid, getscheduler and task_kill guards consult TASK_STORAGE, so
descendants are protected without separate userspace PID enrolment. The exact
owner thread can terminate a tagged descendant; a non-owner supervisor cannot.

The exact Oracle 7.0.0-1017 AArch64 QEMU runner passed three fresh full-init
boots and three fresh full-arm boots. The arm test verified two supervisor
records, all 64 child permits consumed, child re-spawn denied, shared budget
exhaustion visible to the second supervisor, descendant getpgid/ptrace hiding,
supervisor signal denial and exact-owner descendant SIGKILL. It also retained
the previous stale-pidfd, 14-link foreign revocation, BPF command custody,
map freeze, blindfold and owner shutdown checks. Evidence and all hashes are
in the CP-034 history file and the six compressed serial logs under
zero-core/tests/results/oracle-1017-production-task-storage-*.

Regression: native AArch64 make clean all and make test-portable pass. The
x86_64-linux-gnu-gcc full cross-build passes (compile-only). The TASK_STORAGE-
aware BPF custody checker, guest-runner shell syntax and git diff --check pass.
The broader make test was attempted earlier but stops at the host BPF LSM
self-test with EPERM in this unprivileged SentinelX context; it is not claimed
as a pass.

Remaining: high-contention CAS stress and full group
prepare/freeze/commit/revoke/restart; broker/BPF integration of signed
supervisor leases; kernel-enforced measured exec; broker/key-release
integration of recovery; complete clone/fork/vfork/clone3/task_free/exit/
namespace coverage; native x86-64 runtime; independent security review.
ZH-015 remains PARTIAL. ADR-0001 remains PROPOSED and protected Mini Horizon
launch remains blocked. The shared integration checkout was not changed.
No ordinary-host arming, production deployment or push was performed.
