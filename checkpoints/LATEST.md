# Zero-Horizon Checkpoint — ZH-CP-070

Date: 2026-12-21
Active engineering branch: work/cp070-guardian-reenrollment-freeze
Parent CP-069 evidence checkpoint: 4ed9ccff7628fa06c28978cf6df48a8aed1213ea
Engineering commit: 163500e75220dbfa84472ae6c931c43541055a73.

## Result

CP-070 adds a disposable-only probe for the Guardian identity map. After ARM, the test attempts to replace the registered pid_tgid values in Guardian slots 1 and 2. Both writes must fail with EPERM. This verifies that the owner-TID map's freeze covers the Guardian slots, not just owner slot zero.

The same scenario also rechecks CP-069: after both Guardians self-crash and the fixed lease expires, a new supervisor fork is denied with EPERM while the pre-existing workload remains alive.

## Validation

Fresh AArch64 QEMU TCG: 3 independent boots, 3/3 passed.

Full make all and make test-portable passed; BPF custody checker, Python compilation, guest-runner shell syntax and git diff checks passed.

Evidence: zero-core/tests/results/cp070-guardian-reenrollment-freeze-20261221/final/

## Remaining boundaries

CP-070 does not implement controlled Guardian restart/re-enrollment or durable reconstruction of Guardian identity/map/link custody. Simultaneous Guardian loss still leaves existing tasks without a reaper, although new admission is denied after lease expiry. CP-067's real mid-reaper interruption window remains open. Host/provider anti-rollback, production broker signed-channel/AppArmor/Landlock e2e and the protected Mini Horizon / SSDB / Auth / AMF / Terminal integration remain incomplete. ZH-015 remains PARTIAL and ADR-0001 remains PROPOSED. No deployment or main/integration merge occurred.

History: checkpoints/history/ZH-CP-070-2026-12-21.md
