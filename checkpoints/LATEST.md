# Zero-Horizon Checkpoint — ZH-CP-059

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Active engineering branch: `work/cp059-bounded-group-inventory`
Engineering commit: `c7991654855f60eee31ae0b9f2b775959edc06bc`
Checkpoint metadata commit: `eb7e1fdbd3f99b5f9df30393a85e056dfa26b6b5`

## Result

CP-059 replaces the two whole-system task-list scans with two BPF map-element iterator passes over a fixed 128-slot protected-group inventory: 64 workload-admission slots and 64 supervisor slots.

The array stores PID, role and start-time, not raw task pointers. TASK_STORAGE binds each process to its exact inventory slot. Successful fork completion publishes the child PID/start-time and slot before releasing the in-flight admission ticket. The failure/task_free path remains idempotent.

The reaper resolves each PID with `bpf_task_from_pid()`, balances references with `bpf_task_release()`, and requires exact TASK_STORAGE group ID, generation, policy, slot, role and lifecycle checks before revocation or SIGKILL. Workload entries additionally require start-time equality; the owner TGID is excluded from the kill pass. The inventory is pinned and frozen against userspace mutation before sealing.

Each pass scans 128 entries plus its terminal iterator callback; the two-pass total is exactly 258 callbacks and is independent of unrelated host task count for this fixed capacity.

## Validation

Oracle 7.0.0-1017 AArch64 QEMU TCG:

- Full seal initialization: 3/3.
- Arm success: 3/3.
- Lease expiry / concurrent fan-in: 3/3.
- Held-fork/revoke/drain/reap: 3/3.
- Injected failed-fork rollback/task_free idempotence: 3/3.
- Consolidated result: **15/15 fresh guest boots passed**, all exit 0.
- Expiry and held-fork each report 258 callbacks, two matching protected tasks, two accepted SIGKILLs, zero failures and a successful drain.
- Failed-fork rollback reports 258 callbacks, one matching supervisor, one accepted SIGKILL and zero failures.
- `make -j2 all`, `make -j2 test-portable`, the BPF source-custody checker, shell syntax and evidence SHA-256 manifests pass.

Evidence: `components/zero-core/tests/results/cp059-bounded-group-inventory-20261220/final/` (in the component worktree, `zero-core/tests/results/cp059-bounded-group-inventory-20261220/final/`).

## Remaining qualification

ZH-015 remains PARTIAL. The bounded index is fixed at 64 lifetime workload admissions and 64 supervisors per group; workload slots are not recycled within a group generation. Broader task exit/reap, TID/thread, nested PID namespace, clone3 and additional task-free/fork race families remain open. Durable owner-death/restart/stale-generation recovery, host/provider anti-rollback, fixed-TTL/no-renewal acceptance, native x86 hardware/KVM, production outer-runtime/attestation, physical power loss and independent kernel/BPF/LSM review remain open.

ZH-003 ADR-0001 remains PROPOSED. ZH-004 protected Mini Horizon runtime remains BLOCKED. ZH-008 canonical SSDB custody remains BLOCKED. ZH-009 Auth/AMF adapters and ZH-010 Terminal V4 pilot remain BLOCKED. ZH-011 release operations remain PLANNED. ZH-012 Arcum Horizon federation remains deferred.

No deployment, production data mutation, ordinary-host Zero arming or main-branch promotion occurred.

History: `checkpoints/history/ZH-CP-059-2026-12-20.md`.
