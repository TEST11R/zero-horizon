# Zero-Horizon Checkpoint — ZH-CP-065

Date: 2026-12-20
Active engineering branch: work/cp065-guardian-authority-prototype
CP-064 parent: 356f8177
CP-065 engineering commit: 17fac71778f65f5df52447a384371d492200b6da.

## Result

CP-065 implements a pre-authorised, exec-separated Guardian that survives broker process exit and independently invokes the existing two-pass reaper. It is registered before ARM with an exact frozen pid_tgid identity, a Guardian TASK_STORAGE role, zero spawn permit and no inventory slot. The Guardian receives only the owner pidfd and five reaper descriptors. Its BPF command privilege is restricted to MAP_LOOKUP_ELEM and ITER_CREATE; its task_kill exception is restricted to SIGTERM/SIGKILL for tasks matching its exact group ID, generation and policy.

The broker owner is constrained to the process-leader thread and cannot SIGKILL or pidfd-SIGKILL the Guardian. An unrelated root process inheriting the reaper FDs is denied BPF lookup, iterator creation and Guardian SIGKILL. Guardian clock/pidfd monitoring errors force immediate revoke; incomplete reaper results are retried while admission remains fail-closed.

## Validation

Final fresh Oracle 7.0.0-1017 AArch64 QEMU TCG matrix: **3/3 owner-death boots and 3/3 lease-expiry boots passed**. Full native make -j2 all and make -j2 test-portable passed; CP056–CP065 source-custody checker, guest runner syntax, checker Python compilation and git diff --check passed. Every boot passed owner SIGKILL and pidfd_send_signal denial, unrelated-root BPF lookup/iterator/Guardian-kill denial, the relevant trigger, 258 bounded iterator callbacks, two matches/signals, zero failures, both members wait-reaped and guest exit 0.

Verified evidence and SHA-256 manifest:
- zero-core/tests/results/cp065-guardian-owner-loss-20261220/final/owner-death/
- zero-core/tests/results/cp065-guardian-owner-loss-20261220/final/lease-expiry/

## Remaining boundary

ZH-015 remains PARTIAL. CP-065 covers broker-owner loss and fixed lease expiry with one Guardian. It does not establish Guardian crash/restart, peer failover, interrupted reaper recovery after Guardian death, durable anti-replay across broker/Guardian restart, host/provider resistance, power-loss recovery or production kernel/attestation acceptance.

ADR-0001 remains PROPOSED; protected Mini Horizon runtime, canonical SSDB custody, Auth/AMF and Terminal V4 remain blocked; release operations remain planned and Arcum Horizon federation deferred.

No deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.

History: checkpoints/history/ZH-CP-065-2026-12-20.md.
