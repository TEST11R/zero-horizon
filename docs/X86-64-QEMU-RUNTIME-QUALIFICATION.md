# x86-64 BPF LSM and TASK_STORAGE QEMU runtime qualification — ZH-CP-044

Date: 2026-12-19
Branch: work/zh044-x86_64-guest-runtime
Parent: CP-043 (08c58e5)

## Result

CP-044 executes the CP-043 x86-64 build in an x86-64 Linux guest under
QEMU TCG from the ARM64 development host. Six fresh VM boots pass:
- 3/3 full-seal-init boots;
- 3/3 arm-success boots.

This closes the previous compile-only gap for x86-64 guest execution. It is
not native x86-64 hardware qualification.

## Platform and reproducibility

- Host: ARM64 Linux 7.0.0-1017-oracle.
- Emulator: QEMU system x86-64 8.2.2, TCG (threaded multi-vCPU).
- Guest kernel: Ubuntu 6.17.0-42-generic x86-64 bzImage.
- Guest: 2 vCPUs, 2 GiB RAM, minimal static initramfs.
- Source tree: CP-043 exact seal.c and guest-bpf-command-policy.c state,
  including bprm self-check correction and successful clone3(CLONE_PIDFD)
  pidfd validation.
- BPF LSM is explicitly enabled in boot order:
  lockdown,capability,landlock,yama,apparmor,bpf,ima,evm.
  The distro kernel's default LSM list did not include bpf; the runner
  verifies /sys/kernel/security/lsm includes it and requires readable
  kernel BTF before executing the test. Without this explicit BPF LSM
  configuration, a boot is rejected as invalid qualification input.

Kernel source package:
linux-image-6.17.0-42-generic_6.17.0-42.42+1_amd64.deb

Package URL:
https://archive.ubuntu.com/ubuntu/pool/main/l/linux-signed-hwe-6.17/linux-image-6.17.0-42-generic_6.17.0-42.42+1_amd64.deb

SHA-256:
- package: f8d0827ec4b65c5ced46a02d13912346779744d29ff2b4d3ff7636bd7cdec717
- extracted kernel: ef9494908532987be2e4089ea53cc3ab754e2f42fd2f079a7f265a7df551e128

The runner records guest binary, initramfs, kernel and serial-log hashes in
zero-core/tests/results/ubuntu-6.17.0-42-x86-qemu-input-sha256.txt.
The kernel package and extracted image digests are in
zero-core/tests/results/ubuntu-6.17.0-42-x86-kernel-package-sha256.txt.

## Assertions exercised

### Full production seal initialization

All three full-seal-init boots passed:
- generated BPF program self-checks (task guard, allocation, kill and bprm);
- kernel BTF and LSM hook resolution;
- all 15 production BPF LSM hooks loaded and pinned;
- exact pid_tgid BPF command custody;
- owner positive controls and explicit deny-all command matrix;
- eight commands denied with EPERM, remaining 28 commands reach
  validation rather than falling through to default allow;
- sibling-thread exact-identity rejection and non-owner denial across
  all 36 BPF command IDs.

### TASK_STORAGE group lifecycle and arm

All three arm-success boots passed:
- two owner-authorized supervisors;
- shared 64-task group budget, 32 task creations per supervisor;
- per supervisor: eight fork, eight vfork, eight clone3,
  seven clone3(CLONE_PIDFD), and one pthread;
- valid pidfd required for the CLONE_PIDFD path;
- nested task creation denied for every process/thread workload;
- supervisor-originated signals denied;
- exact owner SIGKILL of both held descendants, with each supervisor
  confirming SIGKILL via waitpid;
- both supervisors observe shared-budget exhaustion;
- production arm, blindfold, task visibility and stale-pidfd checks.

## Evidence

- zero-core/scripts/run-x86-qemu-runtime-qualification.sh
- zero-core/tests/x86-qemu-init.c
- zero-core/tests/results/ubuntu-6.17.0-42-x86-full-seal-init-run-{1,2,3}.serial.log.gz
- zero-core/tests/results/ubuntu-6.17.0-42-x86-task-storage-arm-run-{1,2,3}.serial.log.gz
- zero-core/tests/results/ubuntu-6.17.0-42-x86-qemu-input-sha256.txt
- zero-core/tests/results/ubuntu-6.17.0-42-x86-kernel-package-sha256.txt

Reproduce with:
zero-core/scripts/run-x86-qemu-runtime-qualification.sh KERNEL_BZIMAGE OUTPUT_DIR

The runner defaults to three fresh boots per mode. E2E_RUNS may lower
or raise the count; the default qualification count is three.

## Limits

This is x86-64 guest runtime evidence in QEMU TCG, not native x86 hardware.
It qualifies one Ubuntu generic 6.17 kernel and one explicitly BPF-enabled
LSM order. It does not establish native-host behavior, performance,
virtualization acceleration, other distributions, other kernel versions,
or hardware-backed isolation. Independent kernel/BPF review and the wider
kernel/filesystem/namespace matrix remain open. ZH-013 and ZH-015 remain
PARTIAL; this checkpoint does not make Arcum Zero production-ready.
