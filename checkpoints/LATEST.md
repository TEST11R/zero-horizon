# Zero-Horizon Checkpoint — ZH-CP-072

Date: 2026-12-21
Active engineering branch: work/cp072-prearm-guardian-replacement
Parent CP-071 evidence checkpoint: 1b615bfa723cdd95cc5fd3c94ee7b8d1a57c7e1e
Engineering commit: 7af5f221c69add7ae5693c7d54becd738608cc9e.

## Result

CP-072 adds controlled pre-ARM Guardian replacement. The owner may unregister only the last registered Guardian slot, and only after its pidfd proves the Guardian has died. A live Guardian is rejected with EBUSY. A dead Guardian's identity slot is zeroed, task-storage and PID inventory cleanup is performed idempotently, and the slot can be reused by a replacement Guardian. After ARM, unregister is rejected with EPERM.

The guest test kills a pre-ARM Guardian, unregisters it, checks the slot is empty, registers a replacement in the same slot, attaches the replacement's descriptor handoff and arms. It then verifies post-ARM replacement lockout.

## Validation

Fresh AArch64 QEMU TCG: 3 independent boots, 3/3 passed. Live Guardian unregister returned EBUSY; pidfd POLLIN was observed before waitpid; dead pre-ARM Guardian cleanup and slot reuse succeeded; post-ARM unregister returned EPERM. CP-071 map-FD custody checks also passed in all three boots.

Full make all and make test-portable passed. The CP056–CP072 source-custody checker, Python compilation, guest-runner shell syntax and git diff checks passed.

Evidence: zero-core/tests/results/cp072-prearm-guardian-replacement-20261221/final/

## Remaining boundaries

CP-072 is pre-ARM replacement only. It does not recover Guardian authority after ARM or reconstruct Guardian identity/map/link custody across broker restart. Simultaneous Guardian loss still leaves existing workloads without a reaper, although new admission is denied after lease expiry. CP-067's actual mid-reaper interruption window remains open. Host/provider anti-rollback and the signed-owner-channel production broker e2e with production AppArmor/Landlock remain incomplete. ZH-015 remains PARTIAL; ADR-0001 remains PROPOSED. Protected Mini Horizon runtime, canonical SSDB custody, Auth/AMF and Terminal V4 remain blocked. No deployment or main/integration merge occurred.

History: checkpoints/history/ZH-CP-072-2026-12-21.md
