# Zero-Horizon Checkpoint — ZH-CP-042

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Branch: work/zh042-broker-manifest-e2e
Source/evidence commit: 9eb931a (Qualify production broker signed-manifest guest flow).

Latest validated development result: CP-042 connects the CP-040
owner-signed fs-verity executable manifest to the full broker/owner QEMU
scenario. Three fresh Oracle 7.0.0-1017 AArch64 QEMU boots passed with a
real ext4 fs-verity block device, real owner CLI manifest creation, owner key
pinned in the encrypted volume header, broker measured-executable
enrollment, actual owner authentication and signed supervisor lease, BPF
seal, AppArmor/Landlock/seccomp and same-channel object PUT/GET.

Evidence:
- docs/PRODUCTION-BROKER-OWNER-MANIFEST-E2E.md
- checkpoints/history/ZH-CP-042-2026-12-19.md
- zero-core/tests/results/oracle-1017-zh042-broker-manifest-e2e-run-{1,2,3}.serial.log.gz
- zero-core/tests/results/oracle-1017-zh042-broker-manifest-e2e-input-sha256.txt

The test-only outer-runtime bypass remains in use; normal production
KVM/Firecracker/jailer qualification and hardware attestation are not
established. Physical power-loss recovery, trusted anti-rollback, complete
task/namespace lifecycle matrix, native x86-64 runtime and independent
kernel/BPF review remain open. ZH-015 remains PARTIAL.

CP-041 (2488216c468dbcabba1c3a9f76060ab37449e064) is a parallel sibling
checkpoint on work/zh041-recovery-lifecycle-qualification; it is not an
ancestor of this CP-042 branch. The shared integration checkout remains
untouched. No push, deployment or ordinary-host arming was performed.
