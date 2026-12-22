# CP101 — full-capacity Guardian reaper and post-reaper task_free retirement

**Result: PASS, 6/6 fresh QEMU TCG guest boots.** AArch64 3/3 and x86_64 3/3.

CP100 established the full 64-workload inventory boundary, but its owner released the 63 blocked children and waited for `task_free` before invoking the bounded reaper. CP101 adds a distinct Guardian-driven test: it keeps all 64 workload entries live, attaches a real primary/standby Guardian pair before ARM, and asks the primary Guardian to revoke the group while those tasks are still held.

## Scenario per fresh guest

1. A disposable owner starts two supervisors and a real primary/standby Guardian pair. Both Guardian identities are registered in separate slots and both processes attach their BPF/map custody before ARM.
2. The first supervisor forks exactly 63 child workloads blocked on an inherited release pipe and one live sibling. There are no earlier workload forks in this mode.
3. The owner verifies all 64 workload inventory slots and all 64 exact identity entries are present before starting revocation.
4. The owner triggers the primary Guardian. The Guardian invokes the production `arcum_seal_revoke_group_now()` bounded reaper while all 64 workload tasks are still live and 2 supervisor tasks are also enrolled.
5. The Guardian reaper scans 258 callbacks, matches and signals all 66 protected members, and reports zero failures while the group is still live.
6. The primary Guardian sends the completion token. The standby consumes the token and exits cleanly. The owner then wait-reaps the protected PIDs; their `task_free` and supervisor-exit callbacks retire inventory and identity records. The owner polls until all 128 inventory slots are empty and identity-map count is zero.

The owner process retains the test-only read-only BPF inventory inspection helpers for assertions (the same owner-side test contract used by CP081/CP100). Both real Guardian workers independently install the production dangerous-syscall blindfold before announcing READY and are launched/registered before ARM.

## Results

| Guest architecture | Kernel | Fresh boots | Reaper result |
|---|---|---:|---|
| AArch64 | Oracle 7.0.0-1017 | 3/3 | matched 66, signalled 66, failed 0 |
| x86_64 | Ubuntu 6.17.0-42 | 3/3 | matched 66, signalled 66, failed 0 |

Every transcript confirms:
- primary and standby Guardian attached before ARM;
- exact 64/64 workload occupancy before revoke;
- BPF iterator: 258 scanned callbacks, 66 matched and signalled, zero failed;
- after owner wait/reap, task_free removed all 64 workload entries and both supervisor identities;
- CP082 supervisor retirement marker;
- standby reported `primary completed reaper; clean standby exit`;
- CP101 terminal marker and no kernel panic/BUG/workqueue fault signature.

A combined independent acceptance scan passed all six transcripts after the final source revision.

## Evidence files

- `aarch64/` and `x86_64/`: three compressed serial logs per architecture and their runner input hashes.
- `source-sha256.txt`: AArch64/x86_64 kernels, guest binaries, guest source, production seal code, runner scripts, x86 init and source-custody checker hashes.
- `regressions/`: Zero Core full/portable log, clean native lifecycle log, BPF UAPI enum check and source-custody checker output.
- `SHA256SUMS`: integrity manifest.

## Scope boundary

This is a bounded QEMU TCG scenario where the Guardian reaper runs over a live 66-member group, followed by owner wait/reap and exact `task_free` identity retirement. The six runs do not prove the `task_free` map deletion itself races inside the BPF iterator, or every possible iterator/delete interleaving, task_free/PID-reuse/namespace/TID race, native x86 hardware/KVM, physical power loss, provider-root anti-rollback, Firecracker/jailer deployment, independent kernel/BPF/LSM review or production Zero–Mini Horizon composition. ZH-015 and overall Zero Horizon remain PARTIAL.
