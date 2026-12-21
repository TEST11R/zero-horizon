# Zero-Horizon Checkpoint — ZH-CP-073

Date: 2026-12-21
Active engineering branch: work/cp073-mid-reaper-interruption
Parent CP-072 evidence: 202ff486de4a2f003cd6798fa9e923dfe3f02efa
Engineering commit: 4fbd2f643c1afdc5361226c42f5e4c76b55cc44b
Final cleanup commit: 13e23c78990394ca4e3c2838de207f16d9aa57a5 (unused instruction-label metadata only; no BPF instruction change)

## Result

CP-073 closes the real signal-helper interruption window. The primary may
successfully queue SIGKILL and die before persisting the target member's
ACCEPTED progress state. The standby reuses the same frozen group,
generation and inventory slot and finishes the protected-group revoke.

The reaper now snapshots task flags before the helper. A verified pre-call
PF_EXITING state means that a duplicate SIGKILL is unnecessary; the member
can be marked accepted. Failure to read those flags is fail-closed. Retry
errors are not accepted by errno alone: PF_EXITING, non-zero exit_state,
or TASK_DEAD must prove terminal state. The BPF signal helper's own
EAGAIN path is therefore not conflated with successful signal acceptance.

The fault-injection HOLD state is test-only. It leaves progress INFLIGHT
after the helper returns success, allowing the test to kill the primary in
the exact helper-return/ACCEPTED-write interval.

## Validation

Fresh AArch64 QEMU TCG guest: 3 independent boots, 3/3 passed.
Each standby takeover completed with matched=2 signaled=2 failed=0,
persisted ACCEPTED, and exited the guest with status 0.

Full make all and make test-portable passed. The CP056–CP073 BPF
source-custody checker, Python compilation, guest-runner shell syntax and
git diff --check passed.

Evidence:
zero-core/tests/results/cp073-signal-accepted-inflight-20261221/final-qualified/

## Remaining boundaries

CP-073 does not provide automatic teardown when both Guardians are gone
(CP-069 remains fail-closed for admission only), durable post-ARM Guardian
re-enrollment/restart, hostile-provider-root confidentiality, production
KVM/Firecracker/jailer qualification, physical reboot/power-cut testing, or
independent kernel/BPF/LSM review. ZH-015 and ADR-0001 retain their previously
recorded incomplete status. Protected Mini Horizon composition, canonical
SSDB/Auth/AMF integration and the Terminal V4 live pilot remain separate gates.
No deployment or main merge occurred.
