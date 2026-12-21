# CP-076 durable dual-Guardian-loss journal qualification

Date: 2026-12-21
Commit under test: `39e20f6b968289533f6f6fa87d04ac5427e7d7f7`
Kernel: AArch64 Oracle `7.0.0-1017-oracle`, QEMU TCG, exact image hash in `RUN_INPUT_SHA256.txt`.

## Result

**3/3 independent fresh AArch64 QEMU TCG boots passed.** Each run used `E2E_GUARDIAN_LOSS=both` and a fresh recovery journal. The runner returned exit 0 for each individual boot. The three complete serial logs are retained in raw and gzip form.

Each serial log independently contains all of these acceptance markers:

- `durable Guardian-loss journal state=5 generation=1 sequence=4 readback=verified`
- `protected-group revoke reason=both-guardians-lost matched=1 signaled=1 failed=0 self=1`
- `state=HALTED`
- `key_held=0`
- `ZH075_BROKER_EMERGENCY_REAPER_PASS`

The trace also confirms admission drain closed with zero in-flight tasks, bounded 258-callback task-index scan, successful protected-workload signal/reap, broker halt and QEMU power-down.

## Scope and limitations

This validates the CP-076 broker journal/readback path together with CP-075 emergency teardown on the specified AArch64 QEMU TCG guest. It is not native hardware/KVM/Firecracker/jailer qualification, x86 host qualification, physical power-loss testing, provider-root anti-rollback, or proof of safe post-ARM Guardian resurrection. Guardian identity/maps/links remain frozen after ARM; a lost generation is terminal and requires fresh owner proof plus a higher generation. No production deployment or main-branch promotion occurred.
