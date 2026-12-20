# Concurrent TASK_STORAGE admission and clone-family pilot — ZH-CP-036

## Test setup

The production task-allocation program and production LSM hooks are unchanged
from CP-035. The guest harness prepares two PENDING supervisor task records,
proves both cannot spawn before authorization, promotes both through the
test-only lease gate, and seals the production BPF policy. A two-reader start
barrier is inherited by the two supervisor processes. The owner writes one
request to each supervisor, then releases both readers together.

Each supervisor attempts 32 task creations. The variant cycles through:

- fork();
- vfork(), where the child immediately invokes the raw clone syscall and
  exits; it does not return through C frames or touch the parent's shared
  vfork stack;
- clone3() with SIGCHLD.

Every resulting child is expected to receive a TASK_STORAGE workload record
before task allocation completes. For fork/clone3 children, the child attempts
a further fork; for the vfork child, the raw nested clone attempt must return
EPERM before it exits. The owner waits for every child and checks successful
exit status. Each supervisor's result record separately reports the counts
for all three creation paths.

The expected distribution per supervisor is 11 fork, 11 vfork and 10 clone3.
Together the supervisors attempt 64 task creations against the same
generation/policy-bound shared budget. After both batches complete, each
supervisor attempts another fork and must receive EPERM, proving that both
observe the same exhausted budget.

## Result

Three fresh exact Oracle 7.0.0-1017.21~24.04.1 AArch64 QEMU TCG arm boots
passed. In each boot:

- both PENDING supervisors were denied spawn before owner test authorization;
- both were released by the common start barrier;
- supervisor A admitted 11/11/10 fork/vfork/clone3 tasks;
- supervisor B admitted 11/11/10 fork/vfork/clone3 tasks;
- all 64 child workload records denied nested task creation;
- the shared CAS counter suffered no admission loss across the concurrent
  supervisors;
- both supervisors subsequently observed the budget at zero;
- descendant getpgid and ptrace remained hidden/denied, supervisor signals
  remained denied, and exact-owner SIGKILL remained allowed;
- 14 production LSM links were revoked from the foreign holder and the
  existing arm/pidfd/blindfold/BPF command tests passed.

The runner also repeated three fresh full seal-init boots. No kernel panic,
BUG or workqueue warning was detected in the six boots.

## Scope and limits

This is a controlled two-supervisor contention test under QEMU, not a general
proof of lock-free progress under arbitrary fan-in or scheduler conditions.
The production CAS still has eight bounded retries and fails closed if it
cannot consume a permit. The guest exercises fork, vfork and clone3 allocation
entry paths; it does not yet prove all flags/clone combinations, pthread
creation, namespace creation, task_free/exit cleanup under every race, PID
reuse during group rollover, or full group prepare/commit/revoke/restart.

The BPF task-storage map relies on kernel task lifecycle cleanup. Explicit
restart/exit/namespace lifecycle qualification and independent kernel/BPF
security review remain open. CP-036 does not close ZH-015.

The actual guest assertion is barrier-synchronized: the two supervisors have
both received their batch request before the owner writes the two start bytes.
This is intended to put the bounded atomic compare/exchange budget path under
simultaneous supervisor contention rather than just running two sequential
batches.
