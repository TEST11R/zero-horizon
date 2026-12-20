# CP-064 — owner-death reaper gap qualification

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Branch: work/cp064-owner-death-boundary
Parent: CP-063 checkpoint

## Purpose

Test whether the fixed supervisor lease provides complete teardown when the broker/owner process itself exits after ARM. This is a negative qualification, not a feature-pass claim.

## Test shape

A disposable Oracle 7.0.0-1017 AArch64 guest performs the following sequence:

1. A distinct broker/owner child calls `arcum_seal_init()`, enrolls and authorizes a supervisor, publishes its fixed monotonic lease deadline, and arms the hooks.
2. Before ARM, the supervisor creates one workload descendant under its authorized spawn permit. The broker exits immediately after arming.
3. After the lease deadline, the surviving supervisor attempts another fork. The kernel's task-allocation policy rejects it with `EPERM`.
4. The existing supervisor and pre-existing workload continue executing after the deadline and emit post-expiry liveness events.
5. Both members later exit voluntarily so the disposable guest can finish; no call to `arcum_seal_reap_expired_group()` is made after broker death.

## Result

**The owner-death reaper gap was reproduced in 3/3 fresh Oracle 7.0.0-1017 AArch64 QEMU TCG boots.**

Each run reported:
- broker/owner process exited after arming;
- supervisor's post-expiry fork was denied with `EPERM`;
- supervisor and workload remained alive after owner exit and lease expiry;
- `ZH064_OWNER_DEATH_NO_AUTOREAPER_GAP`;
- guest exit 0.

Evidence: `zero-core/tests/results/cp064-owner-death-reaper-gap-20261220/final/`. The three raw serial logs, compressed logs and guest initramfs images are covered by `SHA256SUMS`, which verified after copying.

## Security interpretation

The fixed lease currently prevents **new descendants** after expiry. It does not autonomously terminate existing supervisor/workload members. The two-pass reaper is an explicit owner-thread operation; there is no independently authorised process that survives broker exit and invokes it. Therefore owner death can leave already-running members alive beyond the deadline.

This leaves ZH-015 **PARTIAL** and blocks any claim that broker-loss, owner-death or restart recovery is complete. Do not treat the CP-064 marker as a pass for automatic teardown; it records successful reproduction of a gap.

## Required architecture before closure

A separate Guardian/recovery authority must be created and authorised before ARM. It must:
- survive broker process exit and retain validated references to the pinned maps and reaper links;
- have a distinct exact process/thread identity accepted by the kernel BPF command policy and only the specific reaper operations it needs;
- be bound to a pidfd/process-start identity, group ID, generation and monotonic lease, not a reusable PID alone;
- immediately close admissions and perform the same bounded two-pass revoke/kill sequence on broker loss, or follow an explicitly approved fail-closed policy;
- handle owner death during partial TASK_STORAGE/inventory publication and during either reaper pass;
- reconstruct or reject state after Guardian restart without trusting stale pins, foreign maps, damaged journals or an older generation;
- keep a durable generation/replay floor and fail closed when identity, policy, deadline or map custody cannot be proven.

The exact authority handoff, owner-loss semantics, Guardian failure semantics and reboot behavior need a reviewed design before production implementation. Simply changing `g_owner_pid_tgid` to a PID, allowing every root process to run the reaper, or relying on the expiring task-allocation check would weaken the current boundary and is not an acceptable fix.

## Remaining gates

Broker owner death before/after inventory publication, owner death during multi-supervisor revocation, Guardian restart, stale-generation recovery, durable anti-rollback, slot reuse/multi-generation rollover, broad task exit/reap/task_free, PID/TID and namespace/thread/clone3/high-fan-in remain open. Host/provider anti-rollback, physical power-loss behavior, native x86/KVM and production Firecracker/jailer/attestation, and independent kernel/BPF/LSM review are also open.

No deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.
