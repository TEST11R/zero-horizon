# Zero-Horizon Checkpoint — ZH-CP-063

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Active engineering branch: `work/cp063-supervisor-publication`
CP-062 parent: `2b832df9e750d5f89cad08fb31a9005598be1609`
CP-063 engineering commit: `31e65012f9c28bcf7b05720096381d9318840ce8`.

## Result

CP-063 changes supervisor authorization to publish the TASK_STORAGE role before the bounded inventory slot. If inventory publication fails, it attempts to restore the exact PENDING record. If rollback also fails, the operation reports EUCLEAN and ARM remains blocked because the supervisor authorization bitmap/count is not advanced. A later same-process retry repairs the missing inventory record. The 64-bit authorized-slot bitmap also makes repeated authorization idempotent and prevents count drift.

## Validation

Oracle 7.0.0-1017-oracle AArch64 QEMU TCG:
- Supervisor TASK_STORAGE publication failure: pending record and empty inventory preserved.
- Inventory publication failure: TASK_STORAGE rolled back to exact PENDING record.
- Rollback failure: partial supervisor record remains unindexed; EUCLEAN returned; ARM refused.
- Retry repaired the partial record; repeated authorization did not double-count; ARM succeeded.
- Lease expiry: 258 iterator callbacks, one supervisor matched/signalled, zero failures, owner wait-reaped.
- Fresh guest boots: 3/3.
- Evidence SHA-256 manifest: verified.

Evidence: `zero-core/tests/results/cp063-supervisor-publication-20261220/final/`.

Full validation on the final revision passed: make -j2 all, make -j2 test-portable, the CP056–CP063 BPF source-custody checker, guest runner shell syntax, Python checker compilation and git diff --check.

## Remaining qualification

ZH-015 remains PARTIAL. CP-063 is not owner-death/restart recovery: it does not cover owner death during enrollment, process death in the middle of a multi-supervisor revoke, broker restart, persistent pidfd/bitmap reconstruction, stale-generation replay after restart, or a durable anti-rollback floor. Broader task exit/reap/task_free, PID/TID, namespace/thread/clone3 and high-fan-in qualification remain open.

Fixed-TTL/no-renewal acceptance, host/provider anti-rollback, physical power loss, native x86 hardware/KVM, production KVM/Firecracker/jailer/attestation and independent kernel/BPF/LSM review remain open. ADR-0001 is still PROPOSED; protected Mini Horizon runtime, canonical SSDB custody, Auth/AMF and Terminal V4 remain blocked; release operations remain planned and Arcum Horizon federation deferred.

No deployment, production data mutation, ordinary-host Zero arming or main/integration merge occurred.

History: `checkpoints/history/ZH-CP-063-2026-12-20.md`.
