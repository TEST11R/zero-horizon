# Zero-Horizon Checkpoint — ZH-CP-067

Date: 2026-12-21
Active engineering branch: work/cp067-reaper-progress-idempotency
CP-066 parent: cc919c852be58d00a0001323b6bf2ddfb415f257
Engineering commit: fff50e0d9a4585460e54cde85fc6c2ae77d2c214.

## Result

CP-067 adds a fixed 128-slot signal-progress map keyed by the sealed task-inventory slot. The BPF kill pass persists INFLIGHT before signal delivery and ACCEPTED after a successful signal or verified terminal-state result. A repeated pass skips ACCEPTED slots, retries live INFLIGHT slots and fails closed when signal acceptance cannot be established. The map is pinned and its userspace update path is frozen at ARM; an ARM self-check requires a userspace update to fail with EPERM while the BPF reaper retains program-write access.

## Validation

Fresh Oracle 7.0.0-1017 AArch64 QEMU TCG, three independent boots per case:
- pre-seeded ACCEPTED progress: 3/3 passed;
- pre-seeded live INFLIGHT progress: 3/3 passed;
- pre-seeded INFLIGHT with workload already auto-reaped: 3/3 passed.

All nine runs report 258 bounded iterator callbacks and zero failed signals. ACCEPTED/live cases report two matches and two accepted signals. The already-reaped case reports one remaining supervisor match and one accepted signal; the stale workload slot is skipped.

Final checks passed:
- make all;
- make test-portable;
- CP067 BPF source-custody checker;
- checker Python compilation;
- guest-runner shell syntax;
- git diff --check;
- input-sha256.txt verification and portable SHA256SUMS verification.

Evidence:
- zero-core/tests/results/cp067-guardian-reaper-progress-20261221/final/

## Remaining boundaries

The tests pre-seed the progress states before Guardian launch. They do not force the primary to die between a real send_signal_task helper return and the subsequent ACCEPTED map write. The zombie/EPERM terminal-state classification path is not qualified; the third scenario covers an already-auto-reaped workload and stale inventory slot. Actual primary death during a live partial reaper therefore remains open.

Standby crash while primary is active, simultaneous loss of both Guardians, Guardian restart/re-enrollment, durable reconstruction of Guardian identity/map/link custody, host-reboot anti-rollback and the deployed signed-owner-channel broker e2e with production AppArmor/Landlock remain open. ZH-015 remains PARTIAL.

ADR-0001 remains PROPOSED. Protected Mini Horizon runtime, canonical SSDB custody, Auth/AMF and Terminal V4 remain blocked; release operations remain planned and Arcum Horizon federation deferred.

No deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.

History: checkpoints/history/ZH-CP-067-2026-12-21.md
