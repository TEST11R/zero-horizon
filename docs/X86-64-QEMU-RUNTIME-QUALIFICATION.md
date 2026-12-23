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


---

## CP146 — current-source x86-64 build and protected lifecycle TCG qualification — 2026-12-23

**Status: VALIDATED for the recorded x86-64 QEMU TCG guest matrix and x86 cross-build. This is not native x86 hardware qualification.**

### Platform and build inputs

- Host: AArch64 Linux 7.0.0-1017-oracle.
- Cross compiler: x86_64-linux-gnu-gcc (exact version recorded in the evidence directory).
- Emulator: qemu-system-x86_64, system TCG with threaded multi-vCPU.
- Guest kernel: Ubuntu 6.17.0-42-generic x86-64 bzImage.
- Guest: q35, 2 vCPUs, 2 GiB RAM, static initramfs.
- BPF LSM boot order: lockdown,capability,landlock,yama,apparmor,bpf,ima,evm.
- Cross-build command:
  `make -C zero-core -j2 CC=x86_64-linux-gnu-gcc BIN=/tmp/arcum-zero-core-x86-bin all`
- The cross-build completed with exit code 0. It compiled the current CP145 source, including the CP130–CP145 supervisor lease, secret-memory layout, recovery journal, tests and source-custody contracts. Dynamic x86 C test binaries were compiled but not executed directly on the AArch64 host because the host has no x86 glibc runtime; the statically linked production BPF/LSM guest was executed inside x86 QEMU TCG.

### Fresh current-source guest matrix

All six scenario lanes passed 3/3 fresh x86-64 TCG boots (18 boots total):

1. **Full seal initialization — 3/3.** Current production BTF and BPF LSM hook resolution, 18 owned links, production seal initialization, map custody/freeze checks and command-policy controls.
2. **Guardian owner death — 3/3.** Two Guardian slots registered; post-ARM owner and unrelated process are denied Guardian signal/BPF access; owner pidfd loss triggers the exec-separated Guardian; it reaps the protected supervisor/workload; standby exits cleanly. Required markers: `ZH065_GUARDIAN_OWNER_DEATH_REAPER_PASS`, `ZH065_GUARDIAN_REAPER_WORKER_PASS`, `ZH066_GUARDIAN_STANDBY_CLEAN_EXIT`.
3. **Task-free cleanup — 3/3.** CP081 workload identity retirement and CP082 supervisor identity retirement pass; all 33 successful-exit entries retire, the live sibling remains indexed, admission reservations return to zero, and the bounded reaper still reaps the supervisor/workload.
4. **Full-capacity cleanup — 3/3.** CP100 exact 64-workload inventory/capacity boundary, subsequent task-free cleanup, and CP082 supervisor slot retirement pass.
5. **Concurrent Guardian reaper — 3/3.** CP101 runs the bounded reaper while the full workload group is live, then confirms task-free identity retirement.
6. **Full-capacity primary interruption/standby takeover — 3/3.** CP102 primary reports 66 matched, 65 signalled and one deliberately interrupted INFLIGHT result; standby resumes the same slot, persists ACCEPTED and completes 66/66 with zero failures.

The checked-in x86 runner now defaults to `full-seal-init guardian-owner-death task-free-cleanup`, requires the Guardian worker and standby-exit markers, and rejects the obsolete `arm-success` fixture. That old fixture calls ARM without registering a Guardian; the current production ARM path correctly refuses it. The runner prints a clear message directing callers to `guardian-owner-death` instead. This is a fixture compatibility correction, not a weakening of the production Guardian precondition.

### Reproduction

Default runner, three fresh guest boots per mode:

`X86_CC=x86_64-linux-gnu-gcc QEMU_SYSTEM_X86_64=qemu-system-x86_64 E2E_RUNS=3 sh zero-core/scripts/run-x86-qemu-runtime-qualification.sh KERNEL_BZIMAGE OUTPUT_DIR`

Additional current-source lifecycle lanes:

`X86_QEMU_MODES="task-free-capacity-cleanup task-free-concurrent-reaper task-free-capacity-primary-crash-after-signal" E2E_RUNS=3 sh zero-core/scripts/run-x86-qemu-runtime-qualification.sh KERNEL_BZIMAGE OUTPUT_DIR`

### Evidence

- Cross-build: `zero-core/tests/results/cp146-x86-cross-20261223/make-all.log`.
- Six-lane TCG captures and hashes: `zero-core/tests/results/cp146-x86-tcg-20261223/`, `cp146-x86-checked-runner-20261223/`, `cp146-x86-lifecycle-matrix-20261223/`, `cp146-x86-runner-20261223/`.
- Updated checked-in runner: `zero-core/scripts/run-x86-qemu-runtime-qualification.sh`.
- Kernel, guest binary, initramfs and serial-log SHA-256 manifests are saved in each evidence directory.

### Boundary

This closes the stated current-source x86-64 *guest-emulation* matrix in QEMU TCG. It does not qualify native x86 hardware, native KVM acceleration, Firecracker/jailer, TPM, hardware-backed anti-rollback, physical power-loss/controller-cache durability, hostile provider snapshot rollback, other kernel versions/distributions, or independent kernel/LSM/BPF security review. The cross-compiled dynamic x86 userland test binaries were not executed directly on the AArch64 host. ZH-013 and ZH-015 and overall Zero Horizon remain PARTIAL.

### Runner custody follow-up

The Zero source-custody checker enforces the default mode list and marker
contract in the x86 runner, including Guardian owner-death/reaper and clean
standby exit, and rejects the obsolete Guardian-less arm-success fixture.
After this runner/checker change, the AArch64 `make -j2 all`,
`make test-portable`, full source-custody checker and `sh -n` runner syntax
check all passed. Logs: `zero-core/tests/results/cp146-x86-runner-20261223/aarch64-*.log`.


---

## CP147 — TASK_STORAGE descendant signal custody and Guardian-backed ARM follow-up — 2026-12-23

CP147 found and fixed a task-kill policy bypass for workload descendants.
The BPF hook previously treated a direct protected-PID map miss as an
unprotected target, although dynamically admitted workloads live in the
private TASK_STORAGE map. A miss now proceeds to TASK_STORAGE and the
existing task-role/lifecycle/owner/Guardian checks. The x86 guest test proves
ordinary supervisors receive EPERM for both SIGTERM and SIGKILL to an
enrolled workload descendant, while the exact owner SIGKILL succeeds.

The x86 `--arm-success` fixture now registers a prepared, live Guardian
before ARM and verifies clean owner-directed shutdown afterwards. Existing
supervisor namespace checks are sent only after the supervisor's held
workload child has been released and reaped; this respects the supervisor
loop's blocking lifecycle. The production ARM Guardian requirement and
seccomp behavior were not weakened.

Verification on era: AArch64 full build, portable suite, source-custody
checker and full x86-64 cross-build pass. On the Ubuntu 6.17.0-42 generic
x86-64 kernel under QEMU TCG, three full-seal-init boots and three
Guardian-backed arm-success boots pass. Each arm guest confirms Guardian
preparation/registration, task-kill EPERM, namespace seccomp EPERM, the
shared 64-task budget, owner shutdown and clean Guardian exit.

Evidence: `zero-core/tests/results/cp147-task-kill-guardian-signal-20261223/`
and `docs/CP147-TASK-KILL-TASK-STORAGE-ENFORCEMENT.md`.

This remains QEMU TCG guest-emulation evidence on an AArch64 host, not native
x86 hardware. Native KVM/Firecracker/jailer and independent security review
remain open; ZH-013 and ZH-015 are still PARTIAL.


---

## CP148 — positive control for untracked-target signal allowance — 2026-12-23

CP148 validates the allow branch complementary to CP147's TASK_STORAGE
signal-denial fix. The x86 arm-success fixture creates a live foreign holder
as a child of the untracked owner before ARM and does not register it through
the protected-PID APIs. Both enrolled supervisors are given that PID and send
SIGCONT; both calls must return success. The holder remains alive until the
existing foreign-holder cleanup. Source custody requires the same target PID
to be sent to both supervisors and rejects any registration of the foreign
target.

This pairs with CP147's negative control: supervisor SIGTERM/SIGKILL to an
enrolled TASK_STORAGE workload descendant must return EPERM, while exact
owner SIGKILL succeeds. It proves both decision branches at the task-kill
boundary without adding production BPF code in CP148.

Verification on era: AArch64 full build and portable suite, complete x86-64
all-target cross-build and source-custody checker pass. Under Ubuntu
6.17.0-42 x86-64 QEMU TCG, full-seal-init passes 3/3 and Guardian-backed
arm-success passes 3/3; each arm run verifies CP148's untracked SIGCONT
positive control as well as CP147's protected workload denial.

Evidence:
zero-core/tests/results/cp148-untracked-signal-positive-control-20261223/
including source-custody/build logs, toolchain and SHA-256 manifests,
persisted-hashes.txt, and raw/compressed serial captures. The full input
manifest includes hashes for the temporary init/initramfs, which the runner
cleans up after boot; persisted-hashes.txt covers every retained input and
serial log.

This remains QEMU TCG guest-emulation on an AArch64 host, not native x86
hardware/KVM. ZH-013, ZH-015 and overall Zero Horizon remain PARTIAL.


---

## CP149 — same-TGID sibling-thread signal self-allow positive control — 2026-12-23

The arm-success fixture now creates a held sibling pthread through the
supervisor's normal TASK_STORAGE workload admission path. The thread reports
its TID, waits on a release pipe and remains alive while the supervisor
executes `tgkill(getpid(), sibling_tid, SIGCONT)`. The call is required to
succeed because the production task_kill program compares target TGID with
caller TGID and takes its same-TGID self-allow branch. The supervisor then
releases and joins the thread. This is safe to test with SIGCONT and does not
send a terminating signal to a sibling thread.

This is distinct from the separate-process workload denial (CP147) and the
untracked host-task positive control (CP148). No production BPF source change
is included in CP149.

Verification on era: AArch64 full build, portable suite, x86-64 cross-build
and source-custody checker pass; current-source x86-64 TCG full-seal-init
passes 3/3 and Guardian-backed arm-success passes 3/3. All arm boots carry
the CP149 same-TGID sibling-thread marker.

Evidence: `zero-core/tests/results/cp149-sibling-thread-signal-20261223/`.
