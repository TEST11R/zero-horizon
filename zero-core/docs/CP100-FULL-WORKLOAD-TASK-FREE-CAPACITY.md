# CP100 — task-free retirement at full workload capacity

- Date: 2026-12-22
- Branch: `work/cp096-full-lock-receipt-prefix-e2e-20261222`
- Status: VALIDATED for exact 64-workload inventory occupancy, 63 held child exits and task-free identity retirement on AArch64 and x86_64 QEMU TCG.

CP081 verifies exact task_free retirement for a pthread TID, sequential children and a 16-child high-fan-in wave while preserving a live sibling. It does not fill the 64-slot workload partition. CP100 adds the distinct `--task-free-capacity-cleanup` guest mode.

The capacity mode begins with no earlier workload forks, creates exactly 63 children held on a pipe, and forks one live sibling. It reports all child PIDs and the sibling to the owner. Before releasing any child, the owner must observe all 64 workload slots occupied, every child and the sibling present in the inventory, and exactly 64 task-inventory identity entries. Only after this condition is met does the owner send the release command. The supervisor releases all 63 children, waits for their successful exits and reports completion. The owner then waits for all 63 exact PID/start-time inventory identities to be retired, verifies the active sibling remains indexed and the admission reservation counter has drained, and invokes the usual bounded Guardian reaper. The reaper must remove the two live supervisors and sibling workload; CP082 verifies both reserved supervisor slots are subsequently retired.

Acceptance:
- AArch64 Oracle 7.0.0-1017 guest under QEMU TCG: CP081 baseline 3/3 and CP100 capacity 3/3.
- x86_64 Ubuntu 6.17.0-42 guest under QEMU TCG: CP081 baseline 3/3 and CP100 capacity 3/3.
- Each CP100 run observed `live=64 fanin=63 exited_before=0`, 64 occupied workload slots, 64 identity-map entries, full release of the held children, retirement of all 63 identities, preservation of the active sibling, and Guardian reaping of the remaining live group.
- Every run also emitted CP082 supervisor task_free retirement marker.
- Combined independent scan passed all 12 boot logs.
- Production BPF source-custody checker, shell syntax and `git diff --check` passed.

Evidence: `zero-core/tests/results/cp100-task-free-at-64-workload-capacity-20261222/`.

Boundary: this is QEMU TCG guest evidence, not native KVM/hardware qualification. It covers the defined CP100 occupancy/exit scenario, not every task_free/reaper race, nested PID namespace, every clone3/TID/exec/exit combination, physical power-loss, host/provider anti-rollback or independent kernel/BPF/LSM review. Zero Horizon ZH-015 remains PARTIAL.
