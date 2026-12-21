# Zero-Horizon Checkpoint — ZH-CP-071

Date: 2026-12-21
Active engineering branch: work/cp071-map-fd-custody
Parent CP-070 evidence checkpoint: 3f54eeb64caaf7cab86a3191a62110833bb33f47
Engineering commit: 936c78c61231fcb5b45551aed5c2f8b03f85bc96.

## Result

CP-071 adds a dedicated live-Guardian guest test for BPF map-FD custody. A foreign pre-existing process holds an original map FD and a duplicate created before ARM. After ARM, the owner transfers a third descriptor through SCM_RIGHTS. BPF map lookup through all three descriptors is denied with EPERM. Pinned-map BPF_OBJ_GET, BPF_OBJ_PIN and BPF_MAP_CREATE are also denied, while the owner retains legitimate map lookup.

The runner's default smoke matrix now includes full-seal-init, map-fd-custody and guardian-lease-expiry, replacing the legacy arm-success mode that did not enroll a Guardian after the Guardian requirement was introduced.

## Validation

Fresh AArch64 QEMU TCG: 3 independent boots, 3/3 passed.

- Guardian registered and attached before ARM.
- Inherited, duplicated and SCM_RIGHTS-transferred map FDs all denied.
- Pinned map rediscovery, new pin and map creation denied.
- Owner lookup retained.
- All guest exits: 0.

Full make all and make test-portable passed; BPF custody checker, Python compilation, guest-runner shell syntax and git diff checks passed. Updated default smoke matrix passed 9/9 boots: full-seal-init 3/3, map-fd-custody 3/3 and guardian-lease-expiry 3/3.

Evidence: zero-core/tests/results/cp071-map-fd-custody-20261221/final/

## Remaining boundaries

The test covers one representative BPF map and these descriptor routes; it does not exhaustively prove every map/link type or every kernel/provider privileged path. CP-067's actual mid-reaper interruption window remains open. Controlled Guardian restart/re-enrollment and durable identity/map/link reconstruction remain open. Simultaneous Guardian loss still leaves existing workloads without a reaper, although new admission is denied after lease expiry. Host/provider anti-rollback and the signed-owner-channel production broker e2e with production AppArmor/Landlock remain incomplete. ZH-015 remains PARTIAL; ADR-0001 remains PROPOSED. Protected Mini Horizon runtime, canonical SSDB custody, Auth/AMF and Terminal V4 remain blocked. No deployment or main/integration merge occurred.

History: checkpoints/history/ZH-CP-071-2026-12-21.md
