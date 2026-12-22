# CP102 — full-capacity interrupted primary Guardian and standby takeover

- Date: 2026-12-22
- Branch: `work/cp096-full-lock-receipt-prefix-e2e-20261222`
- Status: VALIDATED for the defined full-capacity signal-helper interruption and standby recovery scenario on AArch64 and x86_64 QEMU TCG.

CP073 proved the actual signal-helper-success / `ACCEPTED`-persistence interruption with one protected workload. CP100 filled the exact 64-workload partition. CP102 combines those conditions.

## Test sequence

1. The disposable owner creates two authorized supervisors and exec-launches the primary and standby Guardian workers. Both Guardian identities occupy their own frozen slots, both workers attach BPF custody before ARM, and each installs its production dangerous-syscall blindfold.
2. Before ARM freezes userspace progress-map mutation, the authorized supervisor creates 63 pipe-held children and one live sibling. The owner receives all child PIDs and verifies the full 64-workload group.
3. The owner resolves the exact inventory slot for one child, verifies its progress is `UNTOUCHED`, and seeds that slot to `INFLIGHT|TEST_HOLD`. This is a test-only fault injection using the existing CP073 BPF hook branch.
4. ARM freezes the userspace map and validates both Guardian identities. The primary runs the production two-pass bounded group reaper. The first pass revokes the whole group; the second pass scans the full fixed 128-slot iterator and signals members until it reaches the selected test-held child.
5. The send-signal helper has accepted SIGKILL for that child, but the test hold forces the callback to return `-EINTR` before it can persist `ACCEPTED`. The primary's result is deliberately incomplete: 258 callbacks, 66 matched, 65 signalled, one failed. The owner confirms the exact progress slot remains `INFLIGHT`, then authorizes the primary's controlled SIGKILL.
6. The standby sees primary pidfd death and runs the production reaper against the same group generation. It retries the interrupted `INFLIGHT` slot, verifies the terminal task state, persists `ACCEPTED`, and completes the full scan: 258 callbacks, 66 matched, 66 signalled, zero failures.
7. The owner waits for the two supervisors, 63 child workloads and live sibling to exit and be reaped. It checks all inventory roles are empty, the exact identity index is empty, both supervisor reserved slots have retired, and the admission word remains latched closed with zero in-flight reservations (`closed=1`).

## Results

| Guest architecture | Kernel | Fresh boots | Primary interruption | Standby takeover |
|---|---|---:|---|---|
| AArch64 | Oracle 7.0.0-1017 | 3/3 | 66 matched / 65 signalled / 1 deliberate failure | 66/66 / 0 failures |
| x86_64 | Ubuntu 6.17.0-42 | 3/3 | 66 matched / 65 signalled / 1 deliberate failure | 66/66 / 0 failures |

All six logs independently confirm the full 64-workload occupancy marker, pre-ARM progress seeding, selected slot `INFLIGHT` after primary signal-helper acceptance, primary death before `ACCEPTED`, standby pidfd takeover, `ACCEPTED` persistence, exact 66/66 standby completion, CP082 supervisor retirement, CP102 marker, and clean final inventory/admission state.

The AArch64 and x86_64 runner wrappers enforce the primary's exact 66/65/1 counts and standby's exact 66/66/0 counts. The source-custody checker requires the test mode, progress hold, both runner mappings and output assertions.

## Evidence

`zero-core/tests/results/cp102-full-capacity-inflight-primary-failover-20261222/` retains three compressed serial logs per architecture, runner input hashes, source hashes, a matrix description and SHA-256 integrity manifest. Final regression logs are retained in `regressions/`.

## Boundary

This is a bounded QEMU TCG failure-injection qualification. It does not prove all BPF iterator/delete interleavings, every task_free/PID-reuse/TID/namespace/clone3 race, native x86 hardware/KVM, physical power-loss, provider-root anti-rollback, Firecracker/jailer production launch, independent kernel/BPF/LSM review or production Zero–Mini Horizon composition. ZH-015 and overall Zero Horizon remain PARTIAL.
