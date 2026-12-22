# CP097 — current-source x86_64 guest regression

- Date: 2026-12-22
- Branch: `work/cp096-full-lock-receipt-prefix-e2e-20261222`
- Status: VALIDATED for the specified x86_64 Ubuntu 6.17.0-42 QEMU TCG guest scenarios.

The x86 QEMU runner's old default `arm-success` fixture predates mandatory Guardian enrollment and fails the current ARM precondition. CP097 removes that stale fixture from the default matrix and instead runs the current Guardian-backed task-free cleanup scenario. The runner explicitly requires both CP081 workload identity cleanup and CP082 supervisor inventory retirement markers.

Acceptance on the current source:
- Ubuntu 6.17.0-42 x86_64 kernel image under QEMU TCG.
- Full seal/BPF initialization: 3/3 fresh boots.
- Guardian-backed task-free inventory cleanup: 3/3 fresh boots.
- Each cleanup run emits both `ZH081_X86_64_TASK_FREE_INVENTORY_CLEANUP_PASS` and `ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS`.
- x86_64 guest BPF test binary compiled with the installed x86_64 cross compiler.
- Static source-custody checker passed.

Evidence: `zero-core/tests/results/cp097-x86-current-source-20261222/`.

Boundary: This is emulated x86_64 guest evidence under QEMU TCG, not native x86 hardware, KVM acceleration, a broad distro/kernel matrix, provider/hypervisor containment, real power loss or independent kernel/BPF/LSM review. ZH-015 and overall Zero Horizon remain PARTIAL.
