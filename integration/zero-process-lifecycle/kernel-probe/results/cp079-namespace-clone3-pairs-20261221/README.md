# CP-079 — pairwise clone3 namespace task-allocation denial

Date: 2026-12-21
Branch: work/cp079-namespace-clone3-pairs-20261221

## Result

**3/3 independent fresh AArch64 Oracle 7.0.0-1017 QEMU TCG guest boots passed.** The disposable TASK_STORAGE task_alloc probe now includes seven valid pairwise combinations joining CLONE_NEWUSER with CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWPID, CLONE_NEWNET and CLONE_NEWTIME. With the supervisor's spawn permit exhausted, each attempted clone3 returned EPERM from the task_alloc hook in all three guests.

Each guest also passed the eight individual namespace flag denials already added in CP-078, and the prior clone3/fork/vfork/CLONE_THREAD, PIDFD reuse, concurrent TASK_STORAGE lookup/exit, typed-record inheritance, frozen permit, shared-budget and BPF-command-custody checks in the same probe. Each serial log contains ZH079_NAMESPACE_CLONE3_PAIRS_PASS; the seven pair assertions and eight individual flag assertions were individually counted in every run.

Strict static C compilation (-std=c11 -O2 -Wall -Wextra -Werror -pthread -static) and the 36-command BPF UAPI enum representation check passed. The exact probe, guest kernel and per-run initramfs hashes are recorded below; gzip-compressed raw serial captures are retained for all three boots.

## Scope limitations

This is a disposable AArch64 QEMU TCG experiment using the Oracle 7.0.0-1017 kernel image and the isolated TASK_STORAGE prototype. It tests the listed clone3 combinations only. It does not test unshare, setns, all clone flags/combinations, other kernel versions or configurations, native hardware/KVM/Firecracker/jailer, or hostile provider-root containment. The change is not wired into the production loader or policy and is not production security/release qualification.

## Run 1 inputs
probe c4ab95f5e7bcb09d0682b447d33139019367016ef6be50952c207db95bde088b  integration/zero-process-lifecycle/kernel-probe/build/task-storage-spawn-probe
kernel 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a  /tmp/zh015-bpf-command-custody-ownerlink/Image
initramfs 373bd0c247b290d698ea8346af24147ccba2e4a5301dec3c912ed0baeee72c33  /tmp/cp079-namespace-clone3-pairs-20261221/run-1/initramfs.cpio.gz

## Run 2 inputs
probe c4ab95f5e7bcb09d0682b447d33139019367016ef6be50952c207db95bde088b  integration/zero-process-lifecycle/kernel-probe/build/task-storage-spawn-probe
kernel 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a  /tmp/zh015-bpf-command-custody-ownerlink/Image
initramfs c2106d62fd1a5006c1794425f35d6a1c3da82a744b838fd7e86017705c827249  /tmp/cp079-namespace-clone3-pairs-20261221/run-2/initramfs.cpio.gz

## Run 3 inputs
probe c4ab95f5e7bcb09d0682b447d33139019367016ef6be50952c207db95bde088b  integration/zero-process-lifecycle/kernel-probe/build/task-storage-spawn-probe
kernel 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a  /tmp/zh015-bpf-command-custody-ownerlink/Image
initramfs a1c0598c3b05bd524fcc613fc1992420ac48ef6cdd3b16f04892e358cce5c0f9  /tmp/cp079-namespace-clone3-pairs-20261221/run-3/initramfs.cpio.gz
