# CP-059 — bounded protected-group inventory and reaper

Date: 2026-12-20  
Repository: TEST11R/zero-horizon  
Branch: `work/cp059-bounded-group-inventory`  
Parent: CP-058 `0c341e043a9a4301caab6528b017730e82f7594b`

## Objective

Replace the two full-system `bpf_iter_task` scans with a fixed-capacity group index. The previous iterator cost grew with every task on the host, even though the protected group was capped by the 64-token admission budget and the configured supervisor enrollment limit.

CP-059 keeps the CP-056 close/drain barrier and CP-058 successful/failed-fork completion semantics. It does not weaken the reaper's identity checks.

## Inventory design

The new pinned `BPF_MAP_TYPE_ARRAY` has 128 entries:

- Slots 0–63 are assigned to workload admissions. The existing successful budget compare/exchange returns the prior remaining count; subtracting one yields a unique zero-based slot for the lifetime of that group.
- Slots 64–127 are reserved for enrolled supervisors, indexed by the broker's bounded supervisor table.

Each entry contains only `pid`, `role` and `start_time`. No task pointer is retained in the inventory. The transient pending-admission HASH remains keyed by opaque `task_struct *` only between `task_alloc` reservation and the paired `sched_process_fork` or `task_free` completion hook.

The TASK_STORAGE value is extended to 56 bytes and stores its inventory slot at offset 48. On successful fork publication, the completion hook reads the child's kernel PID and `task_struct.start_time`, writes the workload entry into its reserved slot, and only then releases the in-flight admission ticket. A publication or identity-read failure leaves the ticket outstanding so the owner drain fails closed. Failed fork cleanup does not publish an entry; it removes the pending key before releasing its ticket, so the later `task_free` completion is idempotent.

Supervisor enrollment publishes the supervisor's PID and role into its reserved upper-half slot and writes the same slot into TASK_STORAGE. The supervisor's inventory start-time is zero; its stronger identity fence is the referenced PID lookup followed by exact TASK_STORAGE group ID, generation, policy, slot, role and lifecycle checks. Workload entries additionally require start-time equality to reject PID reuse.

The revoke and kill programs are `bpf_iter_bpf_map_elem` programs attached to the inventory array. Each array traversal visits 128 slots plus the iterator's terminal callback. The two passes therefore account for 258 iterator callbacks, independent of unrelated host task count.

For each non-empty slot, the program:

1. Resolves the PID with `bpf_task_from_pid()`, obtaining a referenced task.
2. Compares workload start-time when present.
3. Excludes the owner TGID in the kill pass.
4. Retrieves TASK_STORAGE and verifies exact group ID, generation, policy, inventory slot, role and permitted lifecycle.
5. In the revoke pass, marks only matching supervisors REVOKED. In the kill pass, sends SIGKILL only to validated supervisor/workload tasks.
6. Releases the task reference on every post-acquire success and rejection path.

The inventory map is pinned with the seal maps and frozen against userspace mutation before the seal is armed. BPF-owned hooks retain the ability to publish admissions.

## Validation

Kernel and guest: Oracle `7.0.0-1017-oracle`, AArch64, QEMU TCG, 2 vCPUs, 1 GiB guest memory.

The final source/runner matrix runs three fresh boots for each mode:

| Mode | Result | Required evidence |
|---|---:|---|
| Full seal initialization | 3/3 | all 17 owned BPF links attached and pinned; bounded map-iterator programs verifier-load |
| Arm success | 3/3 | seal arm and lifecycle success |
| Lease expiry / concurrent fan-in | 3/3 | 258 iterator callbacks; 2 validated members; 2 SIGKILL accepted; 0 failures; drain marker |
| Held fork across revoke | 3/3 | precondition `closed=0, in_flight=1`; drain to zero; 258 callbacks; 2/2 protected tasks signaled and reaped |
| Failed-fork rollback | 3/3 | injected `ENOMEM`; pending-key rollback; later `task_free` does not double-decrement; 258 callbacks; supervisor only signaled |

The lease-expiry/held-fork serial evidence reports:

`bounded task index scanned=258 storage=3 group=3 role=3 lifecycle=3 revoked=1 identity=3 matched=2 signaled=2 failed=0`

The failed-fork rollback evidence reports:

`bounded task index scanned=258 storage=2 group=2 role=2 lifecycle=2 revoked=1 identity=2 matched=1 signaled=1 failed=0`

For both cases, the logs also show `ZH056_ADMISSION_DRAIN_PASS` and guest exit 0. The held-fork mode additionally emits `ZH058_HELD_FORK_RACE_PASS`; the rollback mode emits `ZH058_TASK_FREE_ROLLBACK_PASS`.

Validation commands:

- `python3 scripts/check-bpf-command-custody.py`: PASS.
- `make -j2 all`: PASS.
- `make -j2 test-portable`: PASS.
- `sh -n scripts/run-production-bpf-guest.sh`: PASS.
- `BPF_GUEST_MODES="full-seal-init arm-success lease-expiry held-fork-race failed-fork-rollback" BPF_GUEST_RUNS=3 sh scripts/run-production-bpf-guest.sh ...`: 15/15 fresh guest boots passed.
- `git diff --check`: PASS.

Evidence: `zero-core/tests/results/cp059-bounded-group-inventory-20261220/final/` contains compressed serial logs, source/kernel input digests and per-lane SHA-256 manifests.

## Capacity and lifecycle boundary

This is a fixed bounded inventory, not an unbounded dynamic group registry. A group has at most 64 lifetime workload admissions and up to 64 enrolled supervisor slots. Workload slots are intentionally not recycled during the current group generation. Exited workload entries can remain stale until teardown; PID lookup/start-time/TASK_STORAGE identity checks make stale entries non-signaling. A future design that reuses slots must add a generation-bound slot lifecycle and prove reuse races before changing this rule.

CP-059 qualifies this design on the specified Oracle AArch64 QEMU TCG guest. It does not yet qualify:

- Native x86 hardware/KVM or additional distro/kernel versions.
- PID namespace, nested namespace, thread/TID, clone3 flag, broad task exit/reap and additional task-free race families.
- More than 64 lifetime workload admissions or more than 64 supervisors.
- Owner death, broker restart, stale generation, durable recovery and anti-rollback across hostile host/provider snapshots.
- Physical power loss, production KVM/Firecracker/jailer/attestation, or independent kernel/BPF/LSM security review.

## Project gate status

ZH-015 remains **PARTIAL**, not production-accepted. CP-059 closes the full-system iterator scalability gap for the defined 128-slot group capacity in the tested kernel, but broader lifecycle and recovery qualifications remain. ZH-004 remains BLOCKED pending the accepted ADR-0001 and protected Mini Horizon runtime. ZH-008 remains BLOCKED pending canonical SSDB publisher custody and installed-service recovery. ZH-009 Auth/AMF adapters and ZH-010 Terminal V4 pilot remain BLOCKED; ZH-011 release operations remain PLANNED; ZH-012 Arcum Horizon federation remains deferred.

No deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.
