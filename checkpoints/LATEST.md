# Zero-Horizon Checkpoint — ZH-CP-066

Date: 2026-12-20
Active engineering branch: work/cp066-guardian-failover
CP-065 parent: 8e1e999
Engineering commit: pending final git commit.

## Result

CP-066 provisions two independently exec-separated Guardians in frozen exact pid_tgid slots 1 and 2. Production ARM requires both active Guardian records. The primary performs broker-loss/lease-expiry reaping and sends a completion token only after full success; the standby exits cleanly on that token or takes over after primary pidfd death. The BPF command allowlist remains limited to MAP_LOOKUP_ELEM and ITER_CREATE for either Guardian, and task_kill is constrained by exact group/generation/policy.

The production arcum-broker contains a Guardian worker entrypoint and launches/registers both Guardians after the signed owner lease is authorized and before arcum_seal_arm(). It passes only the owner pidfd, five reaper descriptors, peer pidfd and completion-channel endpoint and requires both worker acknowledgements. Startup failure fails closed.

## Validation

Fresh Oracle 7.0.0-1017 AArch64 QEMU TCG:
- broker-owner-death dual Guardian: 3/3 passed;
- fixed-lease-expiry dual Guardian: 3/3 passed;
- primary Guardian crash / standby takeover: 3/3 passed.

The nine runs report 258 bounded iterator callbacks, two matches/signals and zero failures per reaper action; both protected members are wait-reaped and guest exit is 0. In normal cases the primary completion token prevents standby duplicate signalling. In failover cases the standby observes primary pidfd death and reaps.

All production/native checks passed:
- make -j2 all;
- make -j2 test-portable;
- CP056–CP066 BPF source-custody checker;
- guest runner shell syntax;
- checker Python compilation;
- git diff --check.

Evidence + SHA256SUMS:
- zero-core/tests/results/cp066-guardian-pair-failover-20261220/final/owner-death/
- zero-core/tests/results/cp066-guardian-pair-failover-20261220/final/lease-expiry/
- zero-core/tests/results/cp066-guardian-pair-failover-20261220/final/primary-crash-failover/

## Remaining boundaries

ZH-015 remains PARTIAL. This does not prove standby crash, simultaneous dual Guardian loss, primary death mid-reaper after partial signaling, Guardian restart/re-registration, durable recovery/map custody, durable anti-replay across host reboot, production KVM/Firecracker/jailer/attestation or independent kernel/BPF/LSM review.

The production broker worker/registration path is implemented, compiled and statically checked, but has not yet been exercised as a deployed daemon through a live owner-signed channel. Production AppArmor/Landlock behavior and the full installed service handoff need a designated-host e2e test.

ADR-0001 remains PROPOSED; protected Mini Horizon runtime, canonical SSDB custody, Auth/AMF and Terminal V4 remain blocked; release operations remain planned and Arcum Horizon federation deferred.

No deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.

History: checkpoints/history/ZH-CP-066-2026-12-20.md.
