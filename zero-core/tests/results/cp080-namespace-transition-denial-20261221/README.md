# CP-080 — production namespace-transition denial

Date: 2026-12-21
Branch: work/cp080-seccomp-namespace-denial-20261221

## Result

Validated: three independent fresh AArch64 QEMU TCG boots and three independent fresh x86_64 QEMU TCG boots (6/6 total).

The production Zero seal blocks namespace transitions by three layers:

1. The seccomp blindfold returns EPERM for unshare(2) and setns(2). The test separately exercises the arming owner, Guardian processes (their own filter installation path), and a foreign process that existed before ARM and receives the injected blindfold.
2. The production BPF LSM task_alloc(task, clone_flags) hook rejects every namespace flag in ARCUM_CLONE_NAMESPACE_FLAGS before ordinary supervisor permit/quota checks. This covers namespace-bearing clone(2) and clone3(2) task creation.
3. A positive control proves an ordinary fork() from the same enrolled supervisor is still admitted after the namespace-denial matrix.

Each boot ran the Guardian-backed BPF map-FD custody guest. The enrolled supervisor with spawn budget remaining verified:
- legacy clone(CLONE_NEWNS) returns EPERM;
- all eight individual clone3 flags return EPERM: CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET, and CLONE_NEWTIME;
- all seven pairings of CLONE_NEWUSER with each other namespace flag return EPERM;
- an ordinary non-namespace fork() succeeds and is reaped.

Every guest also verified owner, Guardian and injected-task unshare/setns denial, plus the previous CP071/CP072 Guardian replacement and BPF map-FD custody checks. Every serial log was checked individually for ZH080_NAMESPACE_CLONE_FLAGS_PASS, ZH080_NAMESPACE_SYSCALL_SECCOMP_PASS and ZH071_MAP_FD_CUSTODY_PASS. No kernel panic/BUG/workqueue warning signatures were present.

## Build and regression validation

- Native AArch64 make -C zero-core -j2 all: PASS.
- Native AArch64 make -C zero-core bin/arcum-bpf-command-policy-guest: PASS.
- x86_64 cross-build with x86_64-linux-gnu-gcc for bin-x86/arcum-bpf-command-policy-guest: PASS.
- python3 zero-core/scripts/check-bpf-command-custody.py: PASS.
- make -C zero-core -j2 test-portable: PASS.
- make -C integration/zero-process-lifecycle clean test: PASS.
- git diff --check: PASS.

## Evidence

Three gzip-compressed serial logs per architecture are retained in this directory. aarch64-inputs.txt and x86_64-inputs.txt identify the kernel, guest binary, init and initramfs inputs by SHA-256. SHA256SUMS covers every retained evidence file.

## Scope limitations

This is production seal code exercised in QEMU TCG guests using Oracle Linux 7.0.0-1017 AArch64 and Ubuntu 6.17.0-42 x86_64 kernels. The tested policy rejects the named namespace syscall and clone flag paths on those two guest kernels. It does not constitute native hardware/KVM/Firecracker/jailer qualification, hostile outer-host/provider-root containment, hypervisor or kernel exploit protection, host reboot/power-loss anti-rollback, measured attestation, broad distro/kernel ABI coverage, or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.
