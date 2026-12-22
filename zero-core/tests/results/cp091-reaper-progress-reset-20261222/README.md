# CP091 — reset slot-scoped reaper progress during task admission

Date: 2026-12-22
Branch: work/cp091-reset-reaper-progress-on-admission-20261222
Base: CP090

## Defect and negative reproduction

Reaper progress is keyed by inventory slot. A prior task can leave ACCEPTED in a slot, and a later admitted workload reusing that slot must not inherit that terminal progress value. The disposable guest seeded slot 63 as ACCEPTED before any workload admission. On the pre-fix CP090 source, the first new workload was assigned slot 63 with progress still ACCEPTED; the baseline log records the failed assertion. The base source commit/hash is in baseline-source.txt.

## Fix

The sleepable BPF LSM task_alloc program now clears the exact reserved workload slot progress to UNTOUCHED before admission publication and before the child exists. Failure to find the progress map value denies the fork. Because the lookup helper invalidates map-value pointers, the program re-fetches the parent TASK_STORAGE record before continuing. The builder bounded denial-jump table and instruction buffer were increased to fit the additional fail-closed branches. The source-custody checker locks down reset ordering and requires the guest regression marker.

## Guest acceptance

Three fresh Oracle Linux 7.0.0-1017 AArch64 QEMU TCG boots passed. Each run:
- seeded slot 63 as ACCEPTED;
- admitted the first workload into slot 63;
- read back the slot as UNTOUCHED;
- crashed the primary Guardian after ARM;
- confirmed the standby reaper found and reaped both the supervisor and the new workload (2 matched, 2 signalled);
- emitted ZH091_NEW_WORKLOAD_PROGRESS_RESET_PASS.

The before-fix negative serial and all three post-fix serial/initramfs captures are retained here with SHA256SUMS.

## Regression evidence

- Zero Core make -C zero-core -j2 all test-portable: PASS.
- Native lifecycle make -C integration/zero-process-lifecycle clean test: PASS (13 scenarios).
- The native lifecycle executable then passed 10 additional consecutive runs. Its parent-death test now opens a pidfd while the worker is alive and releases the manager through a test barrier before the abrupt exit; this removes a race in the test harness where signal/reap could precede pidfd_open.
- Exact 36-command BPF UAPI enum check: PASS.
- Production source-custody checker, Python syntax, shell runner syntax and git diff --check: PASS.
- Mini Horizon full component CI: PASS on the same CP091 workspace (one pre-existing recovered-client-process test remains ignored by the component CI contract).

## Boundary

This is AArch64 QEMU TCG qualification of slot-progress reset and Guardian standby teardown under a deliberately seeded stale ACCEPTED state. It does not establish real host reboot reconstruction, hostile-host anti-rollback, physical power-loss behavior, native hardware/KVM/Firecracker/jailer or independent kernel/BPF/LSM review. The native lifecycle manager remains a prototype whose callbacks are not yet wired to production Zero admission. ZH-015 and the overall Zero Horizon project remain PARTIAL.
