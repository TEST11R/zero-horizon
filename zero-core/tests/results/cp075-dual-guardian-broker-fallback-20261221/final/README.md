# CP-075 dual-Guardian broker emergency-reaper evidence

Date: 2026-12-21
Execution: three independent fresh AArch64 QEMU TCG boots, using the CP-074 kernel image and the production broker/owner e2e test binaries with `ARCUM_TEST_HOOKS` enabled. The normal production build does not contain the voluntary Guardian self-exit hook.

## Scenario

1. The production broker starts and registers both independent Guardian workers.
2. The broker authenticates the owner session, arms BPF/AppArmor/Landlock/seccomp, and creates a real protected child as the authorized supervisor.
3. The owner completes a same-channel authenticated PUT/GET round-trip and holds its channel open.
4. Both Guardian workers autonomously exit after ARM in the test-only fixture. The production broker observes both retained pidfds becoming exit-ready.
5. The broker's exact owner thread invokes immediate group revocation. Each run reports one non-self protected workload matched and signaled, with `self=1` accounting for the broker supervisor itself: `matched=1 signaled=1 failed=0 self=1`.
6. The protected workload is no longer executable (absent or zombie), the broker writes `state=HALTED`, and `key_held=0`.

## Result

**3/3 fresh AArch64 QEMU TCG boots passed.** Every serial log contains `ZH075_BROKER_EMERGENCY_REAPER_PASS`, the dual-loss revoke accounting above, HALTED state and wiped-key state. The retained serial logs are gzip-compressed. `broker-e2e-input-sha256.txt` records the kernel, broker/owner test binaries, AppArmor parser, initramfs images and serial logs used by the three runs.

The focused channel watchdog test also passed 3/3 fresh AArch64 QEMU TCG boots, covering invalid pidfd fail-closed behavior, single-Guardian survival and dual-loss rejection of queued application data. Its logs are retained alongside the broker e2e logs.

A timing-hardened rerun of the broker-level dual-loss case also passed 3/3 fresh boots. The test-only Guardian self-exit delay is now 12 seconds, and the held-channel owner test timeout is 20 seconds; neither changes production timing. Supplemental raw/compressed serial logs and SHA256SUMS are in timing-hardened-rerun/.

## Scope boundary

This is AArch64 QEMU TCG guest evidence under the existing test-only outer-runtime bypass; it is not native KVM/Firecracker/jailer, hardware, x86, distro-matrix or malicious-host-root anti-rollback qualification. The dual-loss fixture uses autonomous test-only Guardian exits after ARM; production code has no such mode. No main merge or production deployment occurred.
