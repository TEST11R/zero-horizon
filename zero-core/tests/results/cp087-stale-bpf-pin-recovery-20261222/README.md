# CP-087 — stale BPF pin namespace recovery denial

Date: 2026-12-22
Branch: work/cp087-stale-bpf-pin-recovery-denial-20261222
Base: CP-086 66f3f22977b1c217c85c9f4e7492a76a2dd66da2

## Contract

A new seal initialization must not adopt, repair, unlink, replace, or reuse a pre-existing /sys/fs/bpf/arcum namespace. An existing namespace may belong to a previous broker generation, may contain stale or hostile objects, or may belong to a concurrent initializer. Initialization therefore fails closed with EEXIST before reading kernel BTF, creating maps, loading programs, or attaching links.

A successful initializer first claims the namespace using exclusive mkdir(0700), opens it with O_NOFOLLOW, verifies directory ownership, mode and bpffs filesystem type, and confirms it is empty. No stale object is removed or adopted.

## Disposable guest test

The test runs only in the AArch64 QEMU fixture as a root child of PID 1 and requires the mode-specific kernel command-line token arcum.cp087-stale-pin-disposable=1.

Each fresh boot performs two cases:

1. Create and seed a real BPF array map, pin it below a pre-existing /sys/fs/bpf/arcum, and call the production arcum_seal_init(). The call must fail with EEXIST. The test then reopens the exact pin with BPF_OBJ_GET and reads back the original value, proving that rejection did not delete, replace or mutate the stale object.
2. Remove only the test's own pin and namespace inside the disposable guest, recreate an empty /sys/fs/bpf/arcum, and require production initialization to reject that existing empty directory too. This prevents a future implementation from treating an empty directory as sufficient proof of ownership.

The test does not run against the host's bpffs and does not clean up host state.

## Result

- Oracle Linux 7.0.0-1017 AArch64 QEMU TCG: 3/3 fresh boots passed.
- All three runs contain ZH087_STALE_BPF_PIN_RECOVERY_DENIED_PASS.
- Every run verifies stale map preservation, original map-value readback, empty-directory rejection, and guest exit status 0.
- The production source-custody checker passes through CP087.
- make -j2 all test-portable: PASS.
- make -C integration/zero-process-lifecycle clean test: PASS.
- Exact 36-command BPF UAPI enum check: PASS.
- Runner shell syntax and git diff --check: PASS.
- Evidence: three compressed serial logs, three generated initramfs inputs, the runner input/hash manifest and SHA256SUMS.

## Exact qualification command

BPF_GUEST_MODES=stale-bpf-pin-recovery BPF_GUEST_RUNS=3 scripts/run-production-bpf-guest.sh /tmp/zh029-production-bpf-command/Image /data/gpt-zero/zero-horizon-cp073/zero-core/tests/results/cp073-signal-accepted-inflight-20261221/final-qualified/guardian-primary-crash-after-signal-run-1/root tests/results/cp087-stale-bpf-pin-recovery-20261222

Guest kernel SHA-256: 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a
Guest test binary SHA-256 at qualification: e06640c69e782fcc5e6109da081ec78ca6b6a0f17d024b87b3b80811da27763d

## Scope limits

This qualifies the production seal initializer's refusal of a same-boot pre-existing bpffs namespace in the stated AArch64 QEMU TCG guest. It does not prove real host reboot reconstruction, persistence behavior for a nonstandard persisted bpffs mount, Guardian restart/re-enrollment, durable BPF map/link reconstruction, provider-root anti-rollback, physical power-loss behavior, native hardware/KVM/Firecracker/jailer, x86-64 runtime qualification for this CP, broader kernel/distro coverage, or independent kernel/BPF/LSM review.

CP087 does not turn stale-pin recovery into automatic cleanup: the intended recovery policy is explicit refusal, not destructive adoption. ZH-015 and overall Zero Horizon release remain PARTIAL.
