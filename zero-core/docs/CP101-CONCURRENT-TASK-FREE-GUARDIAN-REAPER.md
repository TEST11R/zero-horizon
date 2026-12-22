# CP101 — concurrent task_free and Guardian bounded reaper

- Date: 2026-12-22
- Branch: `work/cp096-full-lock-receipt-prefix-e2e-20261222`
- Status: VALIDATED for the specified 64-workload concurrent Guardian reaper scenario on AArch64 and x86_64 QEMU TCG.

CP100 filled the exact 64-workload inventory partition, then released 63 blocked children and verified task_free retirement before asking the Guardian reaper to handle the remaining live group. CP101 changes the timing: the owner keeps all 64 workload entries live, attaches a real primary/standby Guardian pair before ARM, and triggers the primary Guardian's production `arcum_seal_revoke_group_now()` while those tasks are still held.

## Scenario per fresh guest

1. The disposable owner creates the protected two-supervisor group and launches two separate Guardian worker processes.
2. Both Guardians are registered in their distinct slots, receive the owner pidfd and BPF custody descriptors, attach, acknowledge readiness, and are present before ARM. Each worker independently installs its production dangerous-syscall blindfold.
3. The workload supervisor forks exactly 63 children that block on an inherited release pipe, plus one live sibling. No earlier workload forks are used in this mode.
4. The owner verifies 64/64 workload inventory slots and 64/64 exact identity-map entries before revocation.
5. The owner triggers the primary Guardian. The primary invokes the production bounded reaper while all 64 workloads and two supervisors remain in the protected group. Reaper output records 258 iterator callbacks, 66 matched members, 66 accepted SIGKILLs, and zero failures.
6. The resulting exits run the exact workload `task_free` and supervisor `sched_process_exit`/`task_free` retirement paths while the Guardian reaper call is completing. The primary sends the completion token; the standby consumes it and exits cleanly.
7. The owner waits for both Guardians, both supervisors, the live sibling and all 63 held children, then checks all 128 inventory slots are empty and the exact identity map count is zero.

The owner process deliberately retains the test-only read-only BPF inventory inspection helpers so it can assert the pre-reaper and post-reaper map state. Both real Guardian workers install their own dangerous-syscall blindfold. This is a disposable guest fixture, not a production owner privilege change.

## Results

| Guest architecture | Kernel | Fresh boots | Reaper result |
|---|---|---:|---|
| AArch64 | Oracle 7.0.0-1017 | 3/3 | 66 matched, 66 signalled, 0 failed |
| x86_64 | Ubuntu 6.17.0-42 | 3/3 | 66 matched, 66 signalled, 0 failed |

All six logs independently confirm:
- primary and standby Guardians attached before ARM;
- all 64 workload slots and identity entries occupied before revoke;
- BPF reaper scanned 258 callbacks and reported `matched=66 signaled=66 failed=0`;
- the final workload and supervisor inventory/identity state drained to zero;
- CP082 supervisor retirement and CP101 concurrent task_free/reaper markers;
- standby clean exit after the primary completion token;
- no kernel panic, BUG or workqueue warning signature.

The final Zero Core full/portable suite, clean 13-scenario native lifecycle suite, exact 36-command BPF UAPI enum check and source-custody checker all passed. Evidence and input/source hashes: `zero-core/tests/results/cp101-task-free-during-guardian-reaper-20261222/`.

## Boundary

This is a bounded concurrent-reaper test under QEMU TCG. It does not prove every possible BPF iterator/delete interleaving, every task_free/PID-reuse/TID/namespace/clone3 race, native x86 hardware/KVM, physical power-loss, provider-root anti-rollback, Firecracker/jailer deployment, independent kernel/BPF/LSM review or production Zero–Mini Horizon composition. ZH-015 and overall Zero Horizon remain PARTIAL.
