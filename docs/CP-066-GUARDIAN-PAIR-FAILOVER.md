# CP-066 — dual-Guardian failover and production broker bootstrap

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Branch: work/cp066-guardian-failover
Parent: CP-065 dual-trigger Guardian baseline

## Objective

Add a second pre-authorised Guardian so loss of the active Guardian does not immediately remove the independent reaper. Keep each Guardian bound to a distinct exact pid_tgid identity slot and the same frozen group/generation/policy. The active Guardian performs broker-loss or lease-expiry teardown; the standby waits for either an explicit completion token or primary pidfd death. A missing completion token plus primary death triggers takeover.

## Kernel and BPF changes

- The frozen owner-identity array now has three entries: key 0 is the exact broker owner pid_tgid, keys 1 and 2 are two distinct Guardian pid_tgid values.
- The protected-PID map has two additional bounded Guardian entries. SEAL_GUARDIAN_MAX is 2, and registration requires contiguous slots 1 then 2.
- Both Guardian records have a dedicated TASK_STORAGE role, active lifecycle, zero spawn permit, exact group/generation/policy, and UINT32_MAX inventory slot. They are not members of the reaped workload/supervisor inventory.
- Production ARM requires both Guardian slots to be present and live. Each pidfd, protected-PID map entry and TASK_STORAGE record is checked before the map set is frozen and SEALED is published.
- The BPF command policy keeps the broad non-mutating owner path exclusive to slot 0. Slots 1 and 2 each receive only MAP_LOOKUP_ELEM and ITER_CREATE. Mutation/load/attach/detach commands remain denied.
- The task_kill policy prevents both owner and unrelated processes from signalling either Guardian. A Guardian may signal only SIGTERM/SIGKILL to a protected task with the same group ID, generation and policy.
- The standby reaper monitors the primary pidfd and a peer completion socket. A 'D' token is emitted only after a complete successful primary revoke. The standby exits cleanly on that token; if the primary dies first, the standby performs the bounded two-pass reaper and retries incomplete results.

## Production broker integration

src/broker.c now contains an isolated --guardian-worker entrypoint and launches two instances of the broker executable with exec before ARM. The broker:
1. validates the signed supervisor lease and authorizes the supervisor TASK_STORAGE record;
2. launches primary and standby Guardian workers and validates both READY pid_tgid identities;
3. opens and registers both pidfds in frozen Guardian slots 1 and 2;
4. passes the owner pidfd, five reaper descriptors, opposite Guardian pidfd and completion-socket endpoint through SCM_RIGHTS;
5. requires both attachment acknowledgements and selects primary/standby modes;
6. only then calls arcum_seal_arm().

Worker startup failure is fatal and leaves ARM unattempted. The worker installs the pidfd/signal blindfold, dangerous-syscall seccomp policy and broker AppArmor profile. The production broker build and source-custody checker validate this wiring. The QEMU tests exercise the same seal/BPF Guardian APIs and protocol through the disposable guest harness; they do not constitute a live deployed broker/owner-signed-channel production daemon test.

## Qualification matrix

Fresh Oracle 7.0.0-1017 AArch64 QEMU TCG:
- Broker-owner-death with two Guardians: 3/3 passed.
- Fixed lease expiry with two Guardians: 3/3 passed.
- Primary Guardian self-crash and standby takeover: 3/3 passed.

For the two normal primary-trigger paths, each run proves:
- both Guardian slots registered before ARM;
- broker owner denied kill(SIGKILL) and pidfd_send_signal(SIGKILL) against both Guardians;
- unrelated root with inherited reaper FDs denied BPF lookup, iterator creation and SIGKILL against both Guardians;
- primary completed the reaper (258 iterator callbacks, two exact matches, two accepted SIGKILLs, zero failures);
- primary sent the completion token and standby exited cleanly without duplicate signalling;
- supervisor and workload wait-reaped; guest exit 0.

For the failover path, each run proves:
- both Guardians registered before ARM and non-terminable by broker owner;
- primary Guardian actually self-terminated with SIGKILL and did not send the completion token;
- standby observed primary pidfd death and ran its own 258-callback bounded scan;
- standby matched/signalled both protected members with zero failures;
- supervisor and workload wait-reaped; guest exit 0.

Evidence and SHA256SUMS:
- zero-core/tests/results/cp066-guardian-pair-failover-20261220/final/owner-death/
- zero-core/tests/results/cp066-guardian-pair-failover-20261220/final/lease-expiry/
- zero-core/tests/results/cp066-guardian-pair-failover-20261220/final/primary-crash-failover/

## Remaining boundaries

CP-066 proves a single primary crash before the primary reaper completes can be handled by one standby. It does not prove:
- standby crash while primary is active;
- simultaneous loss of both Guardians;
- primary crash mid-reaper after some successful signals but before the completion token, where standby may revisit exiting tasks;
- Guardian restart/re-registration after crash, or durable pidfd/map/link custody reconstruction;
- a third Guardian or quorum-based failover;
- durable anti-replay/anti-rollback across broker or host reboot;
- power-loss, native x86 hardware/KVM, production Firecracker/jailer/attestation or independent kernel/BPF/LSM review.

The production broker path is implemented and compiled, and its ordering is covered by static source checks. It has not yet been exercised as a deployed daemon through the full signed owner channel, production AppArmor/landlock deployment and live owner lease. ZH-015 remains PARTIAL. No deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.
