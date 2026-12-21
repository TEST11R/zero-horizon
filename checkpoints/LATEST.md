# Zero-Horizon Checkpoint — ZH-CP-069

Date: 2026-12-21
Active engineering branch: work/cp069-dual-guardian-loss
Parent CP-068 evidence checkpoint: f1dbfeaf4ca0db1a7055e74a4e90f7e57798a4f9
Engineering commit: 0789b5af5276218b255e19c11011cc5e3b0c557e.

## Result

CP-069 tests simultaneous loss of both Guardians after ARM. The supervisor and workload remain running. Once the fixed 12-second test lease expires, a new fork from the supervisor is denied with EPERM. The supervisor confirms from inside its own process that the pre-existing workload remains alive.

## Validation

Fresh AArch64 QEMU TCG: 3 independent boots, 3/3 passed.

Each run:
- both Guardian identities registered before ARM;
- broker-owner PID and pidfd kill attempts denied;
- both Guardians self-crashed and were wait-reaped;
- post-expiry supervisor fork denied with EPERM;
- existing workload remained alive as observed by its supervisor;
- guest exit status: 0.

The CP-069 runner mode and source-custody checker include required assertions. Full make all and make test-portable passed; BPF custody checker, Python compilation, guest-runner shell syntax and git diff checks passed.

Evidence: zero-core/tests/results/cp069-dual-guardian-loss-20261221/final/

## Remaining boundaries

This is fail-closed admission, not automatic teardown. With both Guardians gone, no reaper remains to terminate already-running members. Recovery after dual-Guardian loss, Guardian restart/re-enrollment, durable Guardian identity/map/link custody and anti-rollback remain open. CP-067's real mid-reaper interruption window remains open. ZH-015 remains PARTIAL; ADR-0001 remains PROPOSED. Protected Mini Horizon runtime, canonical SSDB custody, Auth/AMF and Terminal V4 remain blocked. No deployment or main/integration merge occurred.

History: checkpoints/history/ZH-CP-069-2026-12-21.md
