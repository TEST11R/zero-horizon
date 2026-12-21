# Zero-Horizon Checkpoint — ZH-CP-068

Date: 2026-12-21
Active engineering branch: work/cp068-guardian-standby-loss
Parent CP-067 evidence checkpoint: 38c3691b207b7bcc8d38eb701b64dbe0fb4a641d
Engineering commit: 7b116fa1a00230a6e3f4ed9bf7aaefa6254a6798.

## Result

CP-068 adds a dual-Guardian standby-loss test. After both Guardians are registered and the group is armed, the standby Guardian self-crashes while the primary remains active. The broker owner then exits. The primary detects owner death, closes admission, performs the bounded group revoke and reaps the protected supervisor and workload.

## Validation

Fresh AArch64 QEMU TCG: 3 independent boots, 3/3 passed.

Every run:
- both Guardian identities registered before ARM;
- broker owner denied kill and pidfd-send-signal against both Guardians;
- standby self-crashed and was wait-reaped;
- primary remained active and detected owner death;
- admission drain closed;
- bounded iterator callbacks: 258;
- exact matches: 2;
- accepted signals: 2;
- failed signals: 0;
- supervisor and workload wait-reaped;
- guest exit status: 0.

Full build, portable tests, BPF custody checker, Python/shell syntax and diff checks passed.

Evidence: zero-core/tests/results/cp068-standby-crash-primary-active-20261221/final/

## Remaining boundaries

Simultaneous loss of both Guardians and recovery after both Guardians disappear remain unqualified. Guardian restart/re-enrollment and durable reconstruction of Guardian identity/map/link custody remain open. CP-067's actual primary death between a real signal helper return and the ACCEPTED progress write remains open. Host/provider anti-rollback and the signed-owner-channel production broker e2e with production AppArmor/Landlock remain open.

ZH-015 remains PARTIAL. ADR-0001 remains PROPOSED. Protected Mini Horizon runtime, canonical SSDB custody, Auth/AMF and Terminal V4 remain blocked. No deployment or main/integration merge occurred.

History: checkpoints/history/ZH-CP-068-2026-12-21.md
