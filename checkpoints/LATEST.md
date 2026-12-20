# Zero-Horizon Checkpoint — ZH-CP-043

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Branch: work/zh043-task-storage-lifecycle-matrix
Source/evidence commit: e3d26ff (Expand TASK_STORAGE mixed lifecycle qualification).

Latest validated result: two production supervisors each create one
pthread and 31 process descendants, consuming the shared 64-task
TASK_STORAGE budget across fork, vfork, clone3 and clone3(CLONE_PIDFD).
Nested task creation is denied for process and thread workloads. Both
supervisor-originated signals are denied, while the exact owner can SIGKILL
both held descendants and each supervisor confirms the SIGKILL by reaping
its own child. Both supervisors observe budget exhaustion. The BPF bprm
generated-program self-check now distinguishes the deny-block entry from
the final -EPERM return.

Qualification evidence:
- docs/TASK-STORAGE-LIFECYCLE-MATRIX.md
- checkpoints/history/ZH-CP-043-2026-12-19.md
- zero-core/tests/results/oracle-1017-zh043-task-storage-*

Final repeated boot qualification is 3/3 full-seal-init and 3/3
arm-success Oracle 7.0.0-1017 AArch64 QEMU TCG boots. Portable tests pass.
CP-043 is based on CP-041 (2488216c468dbcabba1c3a9f76060ab37449e064).

CP-042 (production broker + owner-signed manifest e2e) is a sibling
checkpoint on work/zh042-broker-manifest-e2e, not an ancestor. CP-044
x86-64 QEMU runtime qualification is in progress on a separate worktree.
ZH-015 remains PARTIAL: normal production outer runtime, physical
power-loss and trusted anti-rollback, full task/namespace/teardown
qualification, hardware attestation and independent kernel/BPF review
remain open. Shared integration checkout remains untouched; no push,
deployment or ordinary-host arming occurred.
