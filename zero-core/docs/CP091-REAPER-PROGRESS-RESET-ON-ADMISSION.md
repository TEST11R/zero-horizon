# CP091 — reset reused reaper-progress slots during task admission

## Defect

The bounded Guardian reaper keeps progress in a map keyed by inventory slot. ACCEPTED is a terminal per-attempt state. If a later workload reuses a slot whose previous task progress was still ACCEPTED, the reaper can incorrectly skip the newly admitted process.

A disposable AArch64 guest pre-seeded the next workload slot (63) as ACCEPTED before the first supervisor fork. On the pre-fix CP090 source, the new workload occupied slot 63 but the progress value remained ACCEPTED. The failing baseline serial log is retained with the checkpoint evidence.

## Fix

The sleepable BPF LSM task_alloc hook now resets the exact newly reserved slot to UNTOUCHED before admission publication and before the child exists. If the progress map entry cannot be found, the fork is denied. The map lookup invalidates prior map-value pointers, so the parent TASK_STORAGE record is re-fetched before the hook continues. The builder's bounded denial-jump table and instruction array were expanded to cover the additional fail-closed branches.

The first attempted implementation in the sched_process_fork completion path was discarded: it reset progress too late to prevent child creation and left admission incomplete in the guest test. The final implementation performs reset in task_alloc.

## Acceptance

- Baseline reproduction: CP090 build leaves slot 63 as ACCEPTED for the new workload (negative test log retained).
- Three independent fresh Oracle Linux 7.0.0-1017 AArch64 QEMU TCG boots passed.
- Each boot confirms slot 63 becomes UNTOUCHED before the child is admitted.
- Each boot then crashes the primary Guardian after ARM; standby Guardian reaps both protected processes (two exact matches/signals), including the new workload that previously could have been skipped.
- All three runs emit ZH091_NEW_WORKLOAD_PROGRESS_RESET_PASS and the normal CP066 primary-crash failover marker.
- Full Zero Core build/portable suite, native lifecycle suite (14 scenarios), 10 additional native lifecycle repeats, exact 36-command BPF UAPI enum check, production source-custody checker, shell/Python syntax and diff checks pass.
- Mini Horizon full CI passes on the same workspace; one pre-existing recovered-client-process fixture remains ignored.

Evidence: zero-core/tests/results/cp091-reaper-progress-reset-20261222/.

## Additional test-harness hardening

The existing native lifecycle parent-death test had a scheduling race: it opened pidfd only after the manager exited, so the worker could be killed and reaped before pidfd_open. The fixture now holds the manager behind a release-file barrier until the observing process opens the child's pidfd. The test still verifies abrupt manager exit and parent-death signal termination without orderly group cleanup. The full suite and ten repeated runs pass.

## Boundary

This is a stale-state injection and reaper-failover qualification in AArch64 QEMU TCG. It does not qualify real host reboot reconstruction, physical power loss, host/provider anti-rollback, native hardware/KVM/Firecracker/jailer or an independent kernel/BPF/LSM review. The Zero process-lifecycle manager remains a prototype whose callbacks are not yet wired to production Zero admission. ZH-015 and overall Zero Horizon remain PARTIAL.
