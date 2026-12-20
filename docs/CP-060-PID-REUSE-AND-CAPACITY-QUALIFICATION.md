# CP-060 — PID reuse and 64-slot capacity qualification

Date: 2026-12-20  
Repository: TEST11R/zero-horizon  
Branch: `work/cp060-pid-reuse`  
Parent: CP-059 `eb7e1fdbd3f99b5f9df30393a85e056dfa26b6b5`

## Objective

Add two negative controls for the CP-059 fixed 128-slot protected-group inventory:

1. Prove a stale workload inventory entry cannot cause the reaper to signal an unrelated process that later reuses the same numeric PID.
2. Prove all 64 supported lifetime workload admission slots can be published and reaped, while admission number 65 is rejected before task allocation.

These tests exercise the current implementation; they do not change production BPF or reaper logic.

## PID reuse foreign-process negative control

In the disposable Oracle AArch64 guest, the test warms the PID allocator, enrolls and arms one supervisor, then has that supervisor fork a workload which exits and is wait-reaped. The owner rewinds `/proc/sys/kernel/ns_last_pid` and forks an untracked child until the kernel assigns the exact numeric PID of the retired workload.

The foreign child remains alive and responds to a pipe heartbeat. Lease expiry then runs the bounded reaper. The expected result is:

- The inventory contains the old workload PID and its old `task_struct.start_time`.
- `bpf_task_from_pid()` resolves the new task with the reused PID.
- The start-time comparison rejects the stale workload inventory entry before TASK_STORAGE use or signal.
- The reaper matches/signals only the original supervisor: 258 iterator callbacks, one matched, one SIGKILL accepted, zero failures.
- The foreign child answers a second heartbeat after the reaper, proving it is still alive; the owner then exits and reaps it normally.

Oracle `7.0.0-1017-oracle` AArch64 QEMU TCG: **3/3 fresh boots passed**.

## 64-slot capacity boundary

The supervisor attempts 64 sequential workload forks. Each child publishes its reserved inventory slot and exits; the supervisor waits/reaps all 64. The 65th fork must fail with `EPERM` because the shared lifetime admission budget is exhausted. The owner confirms exactly 64 admissions were published and reaped, and the admission counter returned to zero.

After lease expiry the inventory still contains 64 stale workload PID/start-time entries plus the supervisor. The bounded reaper traverses the complete fixed array (258 callbacks across both passes), skips the 64 retired workload entries, and matches/signals only the supervisor (one match, one accepted SIGKILL, zero failures). The owner wait-reaps the supervisor.

Oracle `7.0.0-1017-oracle` AArch64 QEMU TCG: **3/3 fresh boots passed**.

## Validation

- PID reuse mode: 3/3.
- Capacity-64 mode: 3/3.
- Combined CP-060 edge matrix: **6/6 fresh guest boots passed**.
- `make -j2 all`: PASS.
- `make -j2 test-portable`: PASS.
- `python3 scripts/check-bpf-command-custody.py`: PASS.
- `sh -n scripts/run-production-bpf-guest.sh`: PASS.
- `git diff --check`: PASS.

Evidence: `zero-core/tests/results/cp060-pid-and-capacity-edges-20261220/final/` contains compressed serial logs, the kernel/binary/guest input hash manifest and per-lane SHA-256 manifests.

## Qualification boundary

CP-060 proves the workload PID/start-time fence against reuse and verifies the configured 64-workload lifetime admission limit in this disposable AArch64 guest. It does not prove every PID namespace, nested namespace or allocator configuration. The test uses the guest's writable `ns_last_pid` sysctl to force deterministic reuse.

Workload slots are not recycled within a group generation. Extending capacity, slot recycling, multiple nested PID namespaces, TID/thread identities, clone3 variants, broad task-exit/task_free races and host PID allocator differences need separate qualification.

ZH-015 remains PARTIAL. Durable owner/restart/stale-generation recovery, hostile host/provider anti-rollback, native x86 hardware/KVM, production KVM/Firecracker/jailer/attestation, physical power loss and independent kernel/BPF/LSM review remain open. ZH-003 ADR-0001 remains PROPOSED; ZH-004, ZH-008, ZH-009 and ZH-010 remain BLOCKED; ZH-011 remains PLANNED; ZH-012 remains deferred. No deployment, canonical SSDB mutation, ordinary-host Zero arming or integration/main merge occurred.
