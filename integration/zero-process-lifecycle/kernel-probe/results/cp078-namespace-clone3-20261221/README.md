# CP-078 — namespace clone3 task-allocation denial

Date: 2026-12-21
Branch: `work/cp078-namespace-clone3-coverage`

## Result

**3/3 independent fresh AArch64 Oracle 7.0.0-1017 QEMU TCG guest boots passed.** The production-kernel BPF LSM TASK_STORAGE spawn probe now covers the selected namespace creation flags through `clone3`: `CLONE_NEWNS`, `CLONE_NEWCGROUP`, `CLONE_NEWUTS`, `CLONE_NEWIPC`, `CLONE_NEWUSER`, `CLONE_NEWPID`, `CLONE_NEWNET` and `CLONE_NEWTIME`. Each returns EPERM from the task_alloc hook when the protected supervisor has no admission permit. All prior clone3/fork/vfork/CLONE_THREAD, PIDFD reuse and concurrent TASK_STORAGE lookup/exit cases in the probe also pass.

Each guest emitted `ZH078_NAMESPACE_CLONE3_MATRIX_PASS`; all eight namespace-denial assertions were individually checked in each of the three serial logs. Exact serial captures (raw and gzip), per-run initramfs/probe inputs and input hashes are retained in this directory.

## Scope limitations

This is a disposable AArch64 QEMU TCG guest using the exact Oracle 7.0.0-1017 kernel image and the isolated task-storage prototype. It verifies the selected clone3 namespace flags, not every namespace API, `unshare`, `setns`, every possible clone3 flag combination, kernel configuration, or hostile-provider-root containment. It is not native x86 hardware/KVM/Firecracker/jailer or production release qualification. The candidate probe remains an isolated experiment and does not itself extend the production task_alloc implementation.
