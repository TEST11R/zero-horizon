# Zero-Horizon Checkpoint — ZH-CP-074

Date: 2026-12-21
Branch: work/cp074-recovery-journal-qualification
Parent CP-073 final checkpoint: bfb475d96d4114bbda51b6be40e83aeec8e19f01
CP-074 recovery-journal tamper test commit: 0a9cd5a (rebased)
Engineering commit: 505071625cafebd0b9c567cbc098ae4fcfdbdb8a
Evidence commit: 61a2a5577cc26502308c8b5a322cdae11926960a

## Result

CP-074 adds three related qualifications.

1. **Pidfd liveness without signal-0.** The internal pidfd liveness helper now uses zero-timeout poll() on the retained pidfd. A live descriptor is not ready; an exit-ready POLLIN is reported as ESRCH; invalid descriptors are EBADF; unknown readiness fails closed as EIO. This avoids requiring AppArmor signal permission or the Guardian's signal-0 seccomp exception just to observe task exit. A focused portable test covers live, exited and invalid pidfds.

2. **Recovery-journal tamper rejection.** The seal recovery tests now mutate a record while recomputing its valid CRC. A duplicated sequence number and a skipped state transition are both rejected as EBADMSG. This verifies that a valid record checksum cannot bypass monotonic sequence or legal state-transition validation.

3. **Durable broker ARMED readback and owner recovery e2e.** After appending and fsyncing ARMED, the broker reopens the journal and checks state, generation and nonzero sequence before publishing a live armed session. A read error or mismatch fails closed. The authenticated broker/owner e2e covers fresh startup, interrupted ARMED recovery requiring new owner proof, and corrupt-journal refusal. It also checks successful owner authentication, the KEY_HELD receipt, same-channel authenticated PUT/GET and terminal HALTED/key_held=0 after the owner channel closes.

## Validation

**9/9 independent AArch64 QEMU TCG boots passed:**
- Fresh journal startup: 3/3; readback ARMED generation 1, sequence 3.
- Interrupted ARMED generation 1: 3/3; fresh owner proof closes generation 1, then readback ARMED generation 2, sequence 7.
- Corrupt journal: 3/3; startup refused before broker socket creation.

The final source tree also passed make all, make test-portable, the CP056–CP074 BPF source-custody checker, Python compilation, both guest runner syntax checks and git diff --check. The focused pidfd liveness test passed.

Evidence and SHA256SUMS:
zero-core/tests/results/cp074-broker-recovery-20261221/final-release-candidate/

## Remaining boundaries

The recovery journal is local integrity/consistency state. CRC, sequence checks and fsync readback do not provide rollback resistance against malicious provider root that can restore an older filesystem snapshot. If hostile host root is in scope, use an independently verified hardware-backed monotonic/attestation/key-release design; do not claim local journal integrity is anti-rollback protection.

This is AArch64 QEMU TCG guest evidence, not native host, accelerated KVM, Firecracker/jailer or production deployment qualification. The test-only production-e2e runner bypasses nested runtime packaging only while retaining in-guest secretmem, BPF LSM/BTF, AppArmor and Landlock checks.

Still open: automatic teardown when both Guardians are gone (CP-069 remains fail-closed for admission only), durable post-ARM Guardian restart/re-enrollment and reconstruction of map/link custody, native x86/kernel/distro matrix, physical power-cut/reboot tests, hardware attestation if host-root confidentiality is promised, Zero↔Mini Horizon protected runtime composition, canonical SSDB/Auth/AMF integration, Terminal V4 live pilot and independent kernel/BPF/LSM review.

No deployment or main merge occurred.
