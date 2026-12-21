# Zero-Horizon latest checkpoint — ZH-CP-075

**Status: VALIDATED.** CP-075's broker-level dual-Guardian-loss emergency teardown is qualified in **3/3 fresh AArch64 QEMU TCG boots**. The production receive path watches both Guardian pidfds, rejects queued application data on dual loss, and invokes immediate broker-owned group revocation. Each run confirms the protected child is terminated, the broker reaches `state=HALTED`, and `key_held=0`.

The focused Guardian watchdog test also passed 3/3 fresh QEMU boots. The complete portable suite and CP-075 source-custody checker passed. This closes CP-075's automatic teardown gap, but not the wider Zero Horizon release: post-ARM Guardian recovery/re-enrollment, durable Guardian/map/link reconstruction, hardware/provider anti-rollback, native KVM/Firecracker/jailer and x86 qualification, independent kernel/BPF/LSM review, and Zero/Horizon/SSDB/Auth/AMF/Terminal integration remain open.

See [ZH-CP-075 history](history/ZH-CP-075-2026-12-21.md) and [CP-075 evidence](../zero-core/tests/results/cp075-dual-guardian-broker-fallback-20261221/final/README.md).
