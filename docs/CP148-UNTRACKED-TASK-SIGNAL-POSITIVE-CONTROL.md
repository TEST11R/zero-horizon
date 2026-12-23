# CP148 — untracked-target signal positive control for TASK_STORAGE miss handling

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Base: CP147 commit f7125b701a1828b8a4f6f0377c5d30927268d728

## Scope

CP148 verifies the allow side of CP147's task-kill lookup change. A direct
protected-PID map miss now falls through to TASK_STORAGE. A TASK_STORAGE hit
must receive protected role/lifecycle and owner/Guardian checks; a miss must
preserve the existing allow behavior for a genuinely untracked host task.

## Positive control

The disposable x86 arm-success fixture creates a foreign holder as a direct
child of the still-untracked owner before ARM. It is not registered through
the protected-PID APIs, and the source-custody checker rejects accidental
registration of this foreign target. The holder stays alive waiting on its
existing pipe while both enrolled supervisors receive a test request carrying
its PID.

Each supervisor invokes kill(foreign_pid, SIGCONT). Both calls must return
success. The target remains alive until the existing foreign-holder cleanup,
so the signal is exercised against a live untracked task and does not alter
the rest of the test's link-custody assertions.

This positive control is paired with CP147's negative control: a supervisor
sending SIGTERM or SIGKILL to a TASK_STORAGE-enrolled workload descendant
must receive EPERM, while the exact owner SIGKILL succeeds. Thus both sides
of the changed decision are qualified:
- protected TASK_STORAGE target: supervisor denied;
- untracked task with no TASK_STORAGE record: supervisor allowed.

No production BPF policy change is made in CP148. It adds a regression and
source-custody requirements for the existing storage-null-to-allow branch.

## Verification on era

- AArch64 make -j2 all: PASS.
- AArch64 make test-portable: PASS.
- Complete Zero Core x86-64 all-target cross-build using GCC 13.3.0: PASS.
- Python BPF/source-custody checker: PASS through CP148. It requires the
  direct-PID miss to fall through to TASK_STORAGE, TASK_STORAGE miss to
  remain allow, both supervisor requests to use the same untracked PID, and
  no registration of the foreign target.
- Current-source Ubuntu 6.17.0-42 x86-64 guest under QEMU 8.2.2 TCG:
  - full-seal initialization: 3/3 PASS;
  - Guardian-backed arm-success: 3/3 PASS;
  - every arm-success boot confirms the new two-supervisor untracked SIGCONT
    positive control, along with CP147's workload SIGTERM/SIGKILL denial,
    namespace seccomp denials, 64-task budget and clean Guardian lifecycle.

Evidence:
- zero-core/tests/results/cp148-untracked-signal-positive-control-20261223/source-custody.log
- zero-core/tests/results/cp148-untracked-signal-positive-control-20261223/aarch64-make-all.log
- zero-core/tests/results/cp148-untracked-signal-positive-control-20261223/aarch64-portable.log
- zero-core/tests/results/cp148-untracked-signal-positive-control-20261223/x86-cross-make-all.log
- zero-core/tests/results/cp148-untracked-signal-positive-control-20261223/x86-tcg/

The full input manifest records the kernel, x86 guest, generated init,
initramfs, raw serial logs and gzip serial logs. The QEMU runner removes its
temporary init/initramfs directory after completion; their hashes remain in
input-sha256.txt. persisted-hashes.txt verifies every retained input and
raw/compressed serial log. Raw serial captures are retained on the connected
runner and compressed captures are the portable evidence.

## Limits

This is x86-64 guest-emulation evidence under QEMU TCG on an AArch64 host,
not native x86 hardware/KVM or Firecracker qualification. It covers the
specified signal behavior on one Ubuntu 6.17 kernel and one explicit
BPF-enabled LSM order. It does not close TPM/provider anti-rollback,
physical power/controller-cache durability, independent kernel/LSM/BPF
review, production SSDB/Auth/AMF/ANP integration, protected Mini Horizon,
live Arcum Horizon, Terminal V4 pilot or release operations. ZH-015 and
overall Zero Horizon remain PARTIAL.
