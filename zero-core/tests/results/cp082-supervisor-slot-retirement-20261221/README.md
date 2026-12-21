# CP-082 — supervisor inventory retirement on final task release

Date: 2026-12-21
Branch: `work/cp082-supervisor-slot-retirement-20261221`
Base: CP-081 `eb02f0b1e0ffd2a4a11f7fa5ea9bb972775c4313`

## Result

Validated in the recorded QEMU TCG guest scope: **3/3 fresh AArch64 boots and 3/3 fresh x86_64 boots**.

CP-082 adds an owned `sched_process_exit` raw-tracepoint publisher. It obtains a verifier-trusted current `task_struct`, reads its still-attached TASK_STORAGE record, and requires exact group ID, generation, policy, supervisor role, live lifecycle state and supervisor-partition inventory slot. It reads the task PID and `start_time`, checks the reserved inventory record still belongs to that supervisor, changes the inventory record to the exact identity and publishes the independent `(PID,start_time) -> slot` hash entry. The new link is pinned/owned with the other production links; the owned-hook count is now 18.

The CP-081 final `task_free` hook now accepts both workload and supervisor inventory roles. It resolves the exact identity hash entry, revalidates the inventory PID/role/start_time, preserves in-flight/test-held reaper progress, retires eligible progress and the inventory record, and removes the identity entry. A missing/mismatched identity or failed map operation never authorizes freeing a possibly live/reused slot.

The Guardian-backed guest proves two independently enrolled supervisors occupied distinct upper-half inventory slots before exit; workload churn first retires 33 earlier exits; a live sibling remains during the pre-teardown identity count; the identity map contains exactly one entry while that sibling is alive; normal group revocation reports three matches/signals and kills both supervisors plus the sibling; final task_free removes both supervisor records, the workload record and the remaining identity-map entry. This prevents both stale supervisor slots and stale exact-identity hash entries from consuming the bounded 128-slot inventory/map capacity.

## Validation

- AArch64 Oracle Linux 7.0.0-1017 QEMU TCG: 3/3 fresh boots.
- x86_64 Ubuntu 6.17.0-42 QEMU TCG: 3/3 fresh boots.
- Every log requires the CP082 supervisor-retirement marker and 18-owned-link marker; no kernel panic, BUG or workqueue warning signature.
- Native production guest build, full `make -C zero-core -j2 all`, portable Zero suite, `zero-process-lifecycle` suite, production BPF source-custody checker, exact 36-command BPF enum checker, shell/Python syntax and `git diff --check`: see checkpoint tryout entry.

## Evidence

This directory contains six compressed guest serial logs, runner-generated SHA-256 input manifests, this README and `SHA256SUMS`.

## Limits

This validates the tested pre-existing supervisor leader's `sched_process_exit` to `task_free` inventory retirement path and identity-map cleanup. It does not close all task-exit/reaper interleavings, in-place post-ARM Guardian restart/re-enrollment, real reboot map/link reconstruction, host/provider anti-rollback, physical power-loss, measured attestation, native hardware/KVM/Firecracker/jailer, hostile hypervisor/provider-root resistance, broad kernel/distro coverage or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.
