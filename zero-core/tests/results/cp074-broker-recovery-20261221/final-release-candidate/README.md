# ZH-CP-074 broker recovery evidence

Date: 2026-12-21
Kernel: AArch64 Image, SHA-256 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a
Execution: AArch64 QEMU TCG guest. The test runner's production-e2e mode bypasses nested KVM/Firecracker/jailer packaging only; it still checks secretmem, BPF LSM, BTF, AppArmor and Landlock.

## Matrix result

9/9 guest boots passed, three independent runs per scenario.

| Scenario | Result | Verified recovery state |
|---|---:|---|
| Fresh journal | 3/3 | ARMED, generation 1, sequence 3 |
| Interrupted ARMED generation 1 | 3/3 | Fresh owner proof closes generation 1; ARMED, generation 2, sequence 7 |
| Corrupt journal | 3/3 | Broker refuses startup before creating the broker socket |

Each valid run completed owner authentication, received the KEY_HELD receipt and completed same-session authenticated PUT/GET. On channel close the broker entered HALTED and reported key_held=0. The recovery journal remained ARMED so the next broker start requires fresh owner proof.

Before reporting the session armed, the broker reopens and validates the fsync'd recovery journal's state, generation and sequence. It does not rely on host-side access to the confined runtime directory.

Corrupt-journal runs logged recovery journal invalid/unsafe and production recovery preparation failure, then emitted ZH038_RECOVERY_CORRUPT_FAIL_CLOSED_PASS.

## CP-074 implementation and tests

- pidfd_alive() polls the retained pidfd instead of sending signal 0. Live tasks return alive; an exit-ready POLLIN returns ESRCH; invalid descriptors return EBADF; unknown readiness fails closed with EIO.
- tests/pidfd-liveness-test.c covers live, exited and invalid pidfds without signal-0 permission.
- seal recovery tests recompute CRC after tampering and reject duplicate sequence numbers and skipped state transitions.
- broker ARMED state is reopened and validated after journal append/fsync and before successful-session publication.
- the static security checker requires the new pidfd path, tests and recovery readback.

## Build/test validation on the final source tree

- make all — passed
- make test-portable — passed
- scripts/check-bpf-command-custody.py — passed (CP056–CP074)
- Python compilation and both guest-runner syntax checks — passed
- git diff --check — passed

SHA256SUMS verifies all raw and compressed serial logs. Each scenario's input-sha256.txt preserves the runner's recorded kernel, broker/owner, AppArmor parser, initramfs and serial-log hashes. Generated guest rootfs copies and initramfs archives are omitted to keep this bundle compact.

## Boundaries

This is AArch64 QEMU TCG guest-mode evidence. It does not qualify native-host/KVM/Firecracker deployment, physical power-cut recovery, malicious provider-root rollback resistance, hardware attestation/key release, post-ARM Guardian restart/re-enrollment, dual-Guardian-loss teardown, or independent security review. No production deployment or main merge occurred.
