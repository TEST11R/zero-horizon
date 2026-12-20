# Zero-Horizon Checkpoint — ZH-CP-059

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Landing branch: `integration/mini-horizon-v2-import` (unchanged)
Active work branch: `work/cp059-bounded-group-inventory`
CP-057: `63718648f34017c9e45e6c374755e4b38d171341`
CP-058: `0c341e043a9a4301caab6528b017730e82f7594b`
CP-059 engineering commit: pending at checkpoint write.

## CP-059 implementation

CP-059 replaces the two O(system-task-count) `bpf_iter_task` scans with two `bpf_iter_bpf_map_elem` passes over a fixed 128-entry protected-group inventory.

- Slots 0–63 are assigned to workload admissions from the successful shared-budget CAS. Slots 64–127 are reserved for enrolled supervisors.
- Inventory entries contain PID, role and kernel start-time. No raw task pointer is retained in the inventory.
- TASK_STORAGE is extended to 56 bytes and records the exact inventory slot. Successful `sched_process_fork` completion publishes PID/start-time and the reserved slot before decrementing the admission count. The failed-fork `task_free` path remains paired/idempotent.
- The iterator resolves PID through `bpf_task_from_pid()` and balances references using `bpf_task_release()`. Workload start-time, group ID, generation, policy, slot, role and lifecycle must match TASK_STORAGE before revocation or SIGKILL. The kill pass excludes the owner TGID.
- The inventory is pinned and frozen against userspace mutation before arming. The BPF admission/completion hooks retain write access.
- Each pass scans 128 array entries plus the terminal iterator callback; logs report 258 callbacks for both passes combined. Scan work is independent of unrelated host task count for this fixed group capacity.

## Validation

Oracle `7.0.0-1017-oracle` AArch64 QEMU TCG, 2 vCPUs, 1 GiB:

- Full seal initialization: 3/3 fresh boots.
- Arm success: 3/3.
- Lease expiry and 16-way concurrent fan-in: 3/3. Each run reports `scanned=258`, 2 matching tasks, 2 accepted SIGKILLs and 0 failures.
- Held-fork/revoke/drain race: 3/3. Each run observes `closed=0, in_flight=1`, then drains to zero; the bounded scan finds/signals/reaps the supervisor and child.
- Injected failed-fork rollback: 3/3. The task_alloc failure returns ENOMEM, removes its pending key, and the later task_free callback does not double-decrement; the bounded scan finds/signals only the supervisor.
- Consolidated matrix: **15/15 guest boots passed**, all guest exits 0.
- `python3 scripts/check-bpf-command-custody.py`: PASS.
- `make -j2 all`: PASS.
- `make -j2 test-portable`: PASS.
- `sh -n scripts/run-production-bpf-guest.sh`: PASS.
- `git diff --check`: PASS.

Evidence and source/kernel hashes are retained at `zero-core/tests/results/cp059-bounded-group-inventory-20261220/final/`. Per-lane serial logs are compressed and SHA-256 verified.

## Qualification boundary

ZH-015 remains PARTIAL. CP-059 closes the full-system iterator scalability gap for the defined 128-slot capacity on the tested kernel, but does not close every process-lifecycle or production trust gate.

Still open:

- Broader task-exit/reap, TID/thread, nested PID namespace, clone3 flag, PID reuse, and additional failed-fork/task_free race families.
- Workload capacity is 64 lifetime admissions per group; supervisor capacity is 64. Workload slots are not recycled within a group generation.
- Owner death, broker restart, stale-generation/replay recovery and durable host/provider-resistant anti-rollback.
- Fixed signed TTL has no in-place renewal.
- Native x86 hardware/KVM, broad distro/kernel matrix, production KVM/Firecracker/jailer/attestation, physical power-loss and independent kernel/BPF/LSM review.

ZH-004 remains BLOCKED pending accepted ADR-0001 and protected Mini Horizon runtime. ZH-008 remains BLOCKED pending canonical SSDB publisher custody and installed-service recovery. ZH-009 Auth/AMF adapters and ZH-010 Terminal V4 pilot remain BLOCKED. ZH-011 release operations remain PLANNED; ZH-012 Arcum Horizon federation remains deferred.

No main/integration merge, deployment, ordinary-host Zero arming, canonical SSDB mutation or production service installation occurred.

History will be appended at `checkpoints/history/ZH-CP-059-2026-12-20.md`.
