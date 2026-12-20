# CP-056 — Atomic Task Admission and Drain Barrier

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Branch: work/zh050-lock-witness-authority
Baseline: CP-055 / f224f126

## Purpose

CP-055 closed new supervisor admission during its revoke pass and then discovered/signaled the visible protected group. A fork that had already entered task_alloc could still be between the admission decision and publication in the task list when the reaper started its kill pass.

CP-056 adds a linearizable close/count barrier. The kill pass is forbidden until every task-allocation path that reserved admission has either published its child or failed and released its reservation.

## Shared admission state

The pinned one-entry ARRAY map at /sys/fs/bpf/arcum/task-admission-state stores a single 64-bit word:

- Bit 0: CLOSED.
- Bits 1–63: in-flight admission count, incremented/decremented in units of 2.

task_alloc first validates the parent's supervisor role, active lifecycle, lease, group generation, policy and shared spawn budget. It then uses a bounded 64-bit compare/exchange loop to reserve one admission only while CLOSED is clear. The compare/exchange is the linearization point against closure. If closure wins, the fork is rejected. If reservation wins, the count remains held.

The child TASK_STORAGE record is created only after the reservation. A separate pinned HASH map, /sys/fs/bpf/arcum/task-admission-pending, records the opaque task_struct pointer key. The key is not dereferenced. The map is sized to the existing 64-token group limit.

If TASK_STORAGE creation or pending-key insertion fails, the allocation program releases its reservation before denying the fork. Failure to find the state map does not permit progress: the counter remains outstanding and the owner drain times out closed.

## Completion pairing

There are exactly two completion paths, sharing one idempotent operation:

1. sched_process_fork raw tracepoint: fires after the child is attached to the task list and before it is woken. It removes the pending key for args[1] (the child).
2. bpf_lsm_task_free: handles a failed fork after task allocation. It removes the pending key for the task argument.

The completion program decrements the packed counter only when map_delete_elem successfully removes the pending key. If both paths are ever reached for the same task, only the first deletion succeeds and only one decrement occurs. The task pointer is used only as an opaque map key.

## Close and drain

The first revoke-iterator callback atomically ORs CLOSED into the shared state word. This races safely with each admission CAS:

- A reservation CAS that wins first increments the count and must be drained.
- A close OR that wins first makes the reservation CAS fail; the retry observes CLOSED and rejects the fork.

After the revoke iterator completes, the owner checks that CLOSED is set and waits for the count to become zero. The wait uses a monotonic five-second deadline. On timeout or map error it returns failure and never starts the kill iterator. The second iterator therefore runs only after closure and drain are both proven.

Both maps are frozen against userspace mutation before sealed=1 and pinned with the seal's other owned objects. BPF programs retain the ability to update/delete their map entries after the userspace freeze.

## Validation performed

- Production BPF source-custody checker passes, including assertions for reservation, rollback, paired completion hooks, close OR, drain-before-kill ordering, map freeze/pin and the guest marker.
- make all passes.
- make test-portable passes.
- New tests/task-admission-cas-test.c passes: 32 held reservations are retained across close, duplicate completion callbacks are idempotent, and 32 concurrent close/admission races end at CLOSED with count zero.
- AArch64 QEMU TCG on the exact Oracle 7.0.0-1017-oracle kernel passes: full production seal initialization 3/3, arm-success 3/3, and lease-expiry/group teardown 3/3.
- The lease-expiry guest requires ZH056_ADMISSION_DRAIN_PASS; each run records task-admission-drain closed=1 in_flight=0 between revoke and kill iterator passes, then successfully kills and reaps the supervisor and workload.
- Compressed QEMU serial logs and runner input SHA-256 inventories are retained in zero-core/tests/results/cp056-admission-drain-20261220/final/.

The two-supervisor arm test also retains the existing 64-permit concurrent fork/vfork/clone3/pidfd-clone/pthread admission regression. The new portable CAS test stresses the close/count state machine independently.

## Qualification boundary

This is an implementation checkpoint, not final ZH-015 sign-off. The QEMU expiry lifecycle reaches the drain with no outstanding reservations; we have not yet added a deterministic kernel-level stall that holds a real fork inside task_alloc after its reservation but before sched_process_fork/task_free completion. The portable held-ticket test exercises that state-machine condition, but it is not a substitute for a forced in-kernel interleaving test.

Still open under ZH-015: a deterministic in-flight kernel fork/reaper race test; bounded group inventory rather than system-wide iterator scans; broader generic descendant exit/reap, task_free/exit, PID/TID, namespace and high-fan-in qualification; stale-generation/restart and owner-death recovery; lease renewal; and independent kernel/BPF review. Native x86 hardware/KVM, production outer-runtime, physical power-loss and host/provider anti-rollback qualification also remain open.

CP-056 does not change the canonical SSDB witness, ADR-0001 status, ZH-004 runtime composition, Terminal V4 pilot, or release/operations gates. No deployment or ordinary-host Zero arming was performed.