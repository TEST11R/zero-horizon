# CP147 — TASK_STORAGE descendant signal custody and Guardian-backed ARM x86-64 qualification

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Base: CP146 commit 3d68c8533e0468d47637cd479fa86cd53550bf36

## Scope

CP147 closes a task-kill policy gap for workload descendants tracked in
TASK_STORAGE but intentionally absent from the direct protected-PID map. It
also repairs the x86 QEMU arm-success fixture so it creates a real active
Guardian before ARM, and tests the existing-supervisor seccomp checks in the
correct lifecycle order.

## Production BPF policy correction

Before this change, the task-kill BPF program looked up the target in the
direct protected-PID map and returned allow on a miss. Dynamically admitted
workload descendants are not inserted into that direct map; their identity,
role, lifecycle and group membership are held in the private TASK_STORAGE
record. The early return therefore let an ordinary supervisor signal a
TASK_STORAGE workload descendant.

The corrected task-kill program routes a direct-PID-map miss into the
TASK_STORAGE lookup instead of the allow label. Untracked host processes
without a TASK_STORAGE record retain the existing allow behavior. Enrolled
workload descendants now proceed through the same task-role and
owner/Guardian authorization checks as other protected members. In the x86
guest regression, both SIGTERM and SIGKILL from ordinary supervisors are
denied with EPERM, while exact owner SIGKILL succeeds.

## Guardian-backed ARM fixture and lifecycle ordering

The prior x86 arm-success fixture predated the active-Guardian ARM
precondition. It enrolled two protected supervisors but no Guardian, so the
current fail-closed ARM check correctly refused it. The fixture now forks a
Guardian child, calls `arcum_seal_guardian_prepare()`, waits for readiness,
opens and registers its pidfd with `arcum_seal_register_guardian_pidfd()`,
and keeps it alive through ARM and the protected-group test. The owner then
releases it and verifies a clean exit. The production ARM guard is unchanged:
production requires the configured Guardian slots; the test build still
refuses ARM when no Guardian is active.

The fixture also sends its namespace-seccomp request only after the owner has
killed both held workload descendants. The supervisor loop reports its H/h
result and waits for that held child to be reaped before it reads another
request. Moving the namespace probe after owner release preserves that
blocking lifecycle and verifies the still-running supervisors' injected
seccomp filter. Both `unshare()` and `setns()` must return EPERM.

## Verification on era

- `python3 zero-core/scripts/check-bpf-command-custody.py`: PASS through
  CP147. It requires the direct-PID miss to fall through to TASK_STORAGE,
  the Guardian prepare/register-before-ARM lifecycle, the unchanged
  fail-closed ARM guard, and owner-release-before-namespace-probe ordering.
- `make -j2 all` (AArch64 native host): PASS.
- `make test-portable`: PASS.
- Complete x86-64 Zero Core `all` cross-build with
  `x86_64-linux-gnu-gcc`: PASS.
- Current-source x86-64 guest under QEMU TCG using Ubuntu
  `6.17.0-42-generic`, BPF-enabled LSM order and readable kernel BTF:
  - production full-seal initialization: 3/3 boots;
  - Guardian-backed arm-success / TASK_STORAGE group lifecycle: 3/3 boots.
- Every arm-success boot verifies: active Guardian registration before ARM;
  owner namespace blindfold; both supervisors deny unshare/setns with EPERM;
  64 shared task permits across fork/vfork/clone3/clone3-pidfd/pthread;
  nested workload task creation denied; supervisor SIGTERM/SIGKILL against
  TASK_STORAGE descendants denied; exact owner SIGKILL succeeds; shared
  budget exhaustion is visible to both supervisors; Guardian exits cleanly.

Toolchain and input pins:
- x86 cross compiler: GCC 13.3.0.
- QEMU system x86-64: 8.2.2, TCG multi-threaded.
- Kernel: Ubuntu 6.17.0-42-generic x86-64,
  SHA-256 `ef9494908532987be2e4089ea53cc3ab754e2f42fd2f079a7f265a7df551e128`.
- Static current-source guest binary SHA-256:
  `760ee8d3ff3d79e36dbde522d22dbdcb02d65e9950c9b34b1639231d1a2adb1e`.
- Full kernel/binary/init/initramfs/serial-log hashes are in
  `zero-core/tests/results/cp147-task-kill-guardian-signal-20261223/x86-tcg/input-sha256.txt`.

Evidence:
- `zero-core/tests/results/cp147-task-kill-guardian-signal-20261223/source-custody.log`
- `zero-core/tests/results/cp147-task-kill-guardian-signal-20261223/aarch64-make-all.log`
- `zero-core/tests/results/cp147-task-kill-guardian-signal-20261223/aarch64-portable.log`
- `zero-core/tests/results/cp147-task-kill-guardian-signal-20261223/x86-cross-make-all.log`
- `zero-core/tests/results/cp147-task-kill-guardian-signal-20261223/x86-tcg/`

## Limits

The x86 evidence is QEMU TCG guest execution on an AArch64 host, not native
x86 hardware or KVM qualification. It covers one Ubuntu kernel and one
explicitly BPF-enabled LSM order. It does not establish other distributions,
kernel versions, native KVM/Firecracker/jailer, physical power-loss or
controller-cache durability, provider snapshot anti-rollback, TPM-backed
anti-rollback, or independent kernel/LSM/BPF security review. It also does
not close production SSDB/Auth, AMF/ANP, Zero-managed Mini Horizon, live
Arcum Horizon, Terminal V4 pilot or release/operations gates. ZH-015 and
overall Zero Horizon remain PARTIAL.


## CP148 follow-up — preserve allow behavior for genuinely untracked targets

CP148 adds a positive control for the TASK_STORAGE lookup-miss branch.
The disposable x86 arm-success fixture creates a live foreign holder as a
child of the untracked owner before ARM and does not enroll it through the
protected-PID APIs. Both enrolled supervisors receive its PID and send
SIGCONT; both operations must succeed. This is paired with CP147's negative
control: supervisor SIGTERM/SIGKILL to enrolled workload descendants must
return EPERM, while owner SIGKILL succeeds.

The source-custody checker requires the lookup-miss branch to reach the
allow label and requires the two-supervisor positive control without foreign
PID registration. Verification on era: AArch64 full build/portable suite,
x86-64 all-target cross-build and source custody pass; x86 TCG full-seal-init
and Guardian-backed arm-success pass 3/3 each. Evidence is recorded in
zero-core/tests/results/cp148-untracked-signal-positive-control-20261223/.
