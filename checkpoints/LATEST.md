# Zero-Horizon Checkpoint — ZH-CP-044

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Branch: work/zh044-x86_64-guest-runtime
Source/evidence commit: 91927ad (Qualify x86-64 BPF and TASK_STORAGE guest runtime).

Latest validated result: CP-044 executes the exact CP-043 source and
TASK_STORAGE lifecycle matrix in an x86-64 Ubuntu guest under QEMU TCG on
the ARM64 development host. Six fresh boots passed: 3/3 full production
seal-init and 3/3 TASK_STORAGE arm-success. The guest explicitly enables
BPF in the LSM order and validates readable kernel BTF before running.

The full-seal-init boots load/pin all 15 BPF LSM hooks and pass the owner
BPF-command custody matrix. The arm-success boots pass two supervisors
consuming the shared 64-task budget across fork/vfork/clone3/
clone3(CLONE_PIDFD)/pthread, nested task denial, exact-owner SIGKILL/reap
of both descendants and full arm checks.

Evidence:
- docs/X86-64-QEMU-RUNTIME-QUALIFICATION.md
- checkpoints/history/ZH-CP-044-2026-12-19.md
- zero-core/tests/results/ubuntu-6.17.0-42-x86-full-seal-init-run-{1,2,3}.serial.log.gz
- zero-core/tests/results/ubuntu-6.17.0-42-x86-task-storage-arm-run-{1,2,3}.serial.log.gz
- zero-core/tests/results/ubuntu-6.17.0-42-x86-qemu-input-sha256.txt
- zero-core/tests/results/ubuntu-6.17.0-42-x86-kernel-package-sha256.txt

Parent: CP-043 (08c58e5). CP-042 (production broker + signed-manifest
e2e) is an independent sibling branch. CP-043 carries CP-041 recovery
fault qualification through its component ancestry.

This is x86-64 QEMU TCG guest evidence, not native x86 hardware-host
qualification. Physical power-loss recovery, trusted host-root antirollback,
normal production KVM/Firecracker/jailer qualification, lease expiry/
revocation/owner-death handling, the wider task/namespace/teardown matrix,
hardware attestation and independent kernel/BPF review remain open.
ZH-013 and ZH-015 remain PARTIAL. Shared integration remains untouched;
no push, deployment or ordinary-host arming occurred.
