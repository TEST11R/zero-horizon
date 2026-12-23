# CP149 — same-TGID sibling-thread self-signal qualification

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Base: CP148 commit e82b5b45157806aa60fa2d7b6285d288c7682179

## Scope

CP149 records the existing same-TGID self-signal rule in the production
task_kill BPF program. The hook reads the target task's TGID and compares it
to the caller's TGID. When they match, the current program jumps to allow
before the separate-process owner/Guardian checks. That means a supervisor
can signal its own sibling pthread, even though task_alloc gave that thread
a TASK_STORAGE WORKLOAD record.

This is distinct from CP147's separate-process case. A forked workload has
a different TGID and remains subject to TASK_STORAGE role/lifecycle and
owner/Guardian authorization. CP148's untracked-process allow path is a
third, distinct case.

## Held sibling-thread positive control

The arm-success fixture now creates a real pthread through the existing
supervisor TASK_STORAGE workload path. The thread records its TID, verifies
that nested fork is denied, reports readiness and blocks on a release pipe.
While it is still alive and held, the supervisor calls
`tgkill(getpid(), thread_tid, SIGCONT)`. SIGCONT is deliberately
non-terminating and makes the test safe if behavior changes. The call must
succeed for both supervisors. Only after the result is recorded does the
supervisor release the thread and join it.

The source-custody checker pins this lifecycle order: thread readiness,
same-TGID tgkill, release-pipe write, then pthread_join. It also verifies
the production same-TGID comparison and allow jump. The test does not
weaken the Guardian or separate-process workload policy.

## Signal-boundary interpretation

The three tested target classes are:

1. **Forked TASK_STORAGE workload process:** separate TGID; supervisor
   SIGTERM/SIGKILL denied with EPERM; exact owner SIGKILL succeeds (CP147).
2. **Untracked host task:** no protected-PID/TASK_STORAGE enrollment;
   supervisor SIGCONT succeeds (CP148).
3. **Sibling pthread in the same TGID:** has a TASK_STORAGE WORKLOAD record,
   but same-TGID self handling applies; supervisor tgkill(SIGCONT) succeeds
   while the thread is held (CP149).

The CP149 test uses SIGCONT only. It does not attempt a terminating signal
against a supervisor's sibling thread. No production source or BPF program
change is made in CP149.

## Verification on era

- `python3 zero-core/scripts/check-bpf-command-custody.py`: PASS through
  CP149.
- AArch64 `make -j2 all`: PASS.
- AArch64 `make test-portable`: PASS.
- Complete Zero Core x86-64 `all` cross-build using GCC 13.3.0: PASS.
- Current-source Ubuntu 6.17.0-42 x86-64 guest under QEMU 8.2.2 TCG:
  - full-seal initialization: 3/3 PASS;
  - Guardian-backed arm-success: 3/3 PASS;
  - each arm-success boot confirms same-TGID sibling-thread SIGCONT success,
    CP147 protected-child signal denial, CP148 untracked-task signal success,
    namespace seccomp denial, shared 64-task budget and clean Guardian exit.
- Focused x86 TCG arm-success probe also passed before the six-boot matrix.

Evidence:
- `zero-core/tests/results/cp149-sibling-thread-signal-20261223/source-custody.log`
- `zero-core/tests/results/cp149-sibling-thread-signal-20261223/aarch64-make-all.log`
- `zero-core/tests/results/cp149-sibling-thread-signal-20261223/aarch64-portable.log`
- `zero-core/tests/results/cp149-sibling-thread-signal-20261223/x86-cross-make-all.log`
- `zero-core/tests/results/cp149-sibling-thread-signal-20261223/x86-tcg/`

The x86 input manifest records the kernel, guest binary, generated init,
initramfs and serial captures. The runner removes temporary init/initramfs
after completion; their hashes remain in `input-sha256.txt`.
`persisted-hashes.txt` verifies all retained inputs and raw/compressed
serial logs.

## Limits

This is QEMU TCG guest-emulation on an AArch64 host, not native x86
hardware/KVM or Firecracker qualification. The test establishes the
same-TGID SIGCONT case only; it is not a broad authorization review for all
same-process signal combinations. It does not qualify TPM/provider
anti-rollback, physical power/controller-cache durability, independent
kernel/LSM/BPF review or the remaining production integrations. ZH-013,
ZH-015 and overall Zero Horizon remain PARTIAL.
