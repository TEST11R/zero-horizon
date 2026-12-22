# CP102 — full-capacity primary Guardian interruption and standby takeover

**Result: PASS — 6/6 fresh QEMU TCG guest boots.** AArch64 3/3 and x86_64 3/3.

CP073 exercises the signal-helper-success / `ACCEPTED`-persistence interruption on one workload and verifies standby takeover. CP100 exercises all 64 workload slots. CP102 combines both: it creates all 64 workload entries before ARM, seeds one real workload slot with the test-only `INFLIGHT|HOLD` progress state, arms with a real primary/standby Guardian pair, then interrupts the primary after the signal helper accepts SIGKILL but before the BPF program can persist `ACCEPTED`.

## Scenario per fresh guest

1. The owner creates and authorizes two supervisors, then exec-launches separate primary and standby Guardian workers.
2. Both Guardian workers are registered in their distinct slots, receive the owner pidfd and BPF custody descriptors, attach and acknowledge readiness before ARM. Each installs its own production dangerous-syscall blindfold.
3. Before ARM freezes the progress map, the authorized supervisor creates 63 pipe-held child workloads plus one active sibling. The owner receives the exact PIDs and verifies the full 64-workload report.
4. The owner resolves one child's exact inventory slot and seeds only that slot as `INFLIGHT|TEST_HOLD`. It verifies the prior state was `UNTOUCHED`.
5. ARM freezes userspace map mutation and validates both Guardian identities. Only after the full 64-workload inventory has been checked does the owner start the primary in CP073's signal-interruption mode and the standby in its normal pidfd/completion-token monitor mode.
6. The primary executes the production two-pass group reaper. Its BPF pass reaches all 66 protected members (64 workloads + 2 supervisors), signals 65, then the test-only hold makes the selected successful signal return `-EINTR` before `ACCEPTED` persistence. The primary reports `matched=66 signaled=65 failed=1`; the owner verifies that the selected progress entry is still `INFLIGHT` and kills the primary before it can complete.
7. The standby observes primary pidfd death, reruns the production reaper over the same generation, resumes the interrupted `INFLIGHT` slot, persists `ACCEPTED`, and completes all 66 revocations with `matched=66 signaled=66 failed=0`.
8. The owner waits for both supervisors, the sibling and all 63 child PIDs. It verifies every inventory role is empty, the exact identity map count is zero, both supervisor slots have been retired, and the admission state remains closed with zero in-flight tickets (`closed=1`).

## Results

| Guest architecture | Kernel | Fresh boots | Primary → standby |
|---|---|---:|---|
| AArch64 | Oracle 7.0.0-1017 | 3/3 | 65 signalled / 1 intentional INFLIGHT interruption → 66/66, zero failures |
| x86_64 | Ubuntu 6.17.0-42 | 3/3 | 65 signalled / 1 intentional INFLIGHT interruption → 66/66, zero failures |

All six transcripts independently confirm:
- `CP100_ALL_64_WORKLOADS_HELD live=64 fanin=63 exited_before=0`;
- progress hold seeded before ARM and exact full-capacity owner report;
- primary first pass: 258 callbacks, 66 matched, 65 signalled, 1 intentional failure;
- primary died after reporting `INFLIGHT`, before the slot could be marked `ACCEPTED`;
- standby pass: 258 callbacks, 66 matched, 66 signalled, zero failures;
- standby persisted `ACCEPTED` for the interrupted slot;
- both supervisor slots and all 64 workload identities were retired after wait/reap;
- admission remains closed and no in-flight ticket remains;
- CP082 and CP102 markers are present; no kernel panic/BUG/workqueue warning signature.

The AArch64 and x86_64 runner wrappers independently enforce the exact primary and standby reaper counts, INFLIGHT/ACCEPTED markers, and final terminal marker. The production BPF source-custody checker enforces the test and both architecture marker paths.

## Evidence

- `aarch64/` and `x86_64/`: three compressed serial logs per architecture plus per-run input/kernel/initramfs hashes.
- `source-sha256.txt`: both guest kernels, both guest binaries, test source, production `seal.c`, both runners, x86 init and source-custody checker.
- `regressions/`: final Zero Core full/portable log, native lifecycle clean test, exact BPF UAPI enum and source-custody checker output.
- `SHA256SUMS`: integrity manifest.

## Scope boundary

This is QEMU TCG qualification of one precisely injected primary-Guardian interruption at full 64-workload occupancy and its standby recovery. It does not prove every possible task_free/iterator/delete interleaving, all PID/TID/namespace/clone3 races, native x86 hardware/KVM, physical power loss, provider-root anti-rollback, Firecracker/jailer production launch, independent kernel/BPF/LSM review or Zero–Mini Horizon product integration. ZH-015 and overall Zero Horizon remain PARTIAL.
