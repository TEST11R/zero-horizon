# CP152 — no-descendant seccomp policy in the lifecycle prototype

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Scope: integration/zero-process-lifecycle only

## Change

The held-child seccomp filter now denies the standard process/thread creation
syscall entry points before CHILD_READY and before the group gate can be
frozen or released:

- fork
- vfork
- clone
- clone3

The deny action is SECCOMP_RET_ERRNO with EACCES. All available syscall
numbers for the target architecture are added to the filter. The AArch64
worker test calls fork() and vfork() wrappers, plus direct SYS_clone and
SYS_clone3. The cross-compiled x86-64 source includes the dedicated fork and
vfork syscall numbers as well as clone and clone3.

The dedicated regression expects exactly EACCES from each creation attempt.
If a process is unexpectedly created, its child path exits immediately and
the parent reaps it before failing. The worker writes its marker only after
all probes succeed; the parent also checks that the workload remained held
behind the shared gate before group commit.

This is deliberately a conservative no-descendant profile. Ordinary
application threads, thread pools and in-workload worker processes are not
supported under it. All creation must go through the trusted external
launcher. A future design may introduce a separately managed worker service
or kernel-owned dynamic admission, but this prototype does neither.

## Verification on era

- Clean native strict build/test: all 15 scenarios PASS.
- Ten complete normal-policy test repeats: 10/10 PASS; every run includes
  the fork/vfork/clone/clone3 denial regression.
- GCC 13.3.0 -fanalyzer: no diagnostics; analyzer-built normal-policy test
  executable passes all 15 scenarios.
- ASan + UBSan with leak detection: PASS in a sanitizer-compat build. The
  current instrumented worker exits nonzero when the process-creation deny
  filter is applied, reproduced with leak detection enabled and disabled.
  The sanitizer build therefore omits only the process-creation deny entries
  and the dedicated no-descendant scenario; it covers the other 14 scenarios.
  The exact internal sanitizer operation causing that incompatibility was
  not isolated.
- x86-64 cross-build with -Wall -Wextra -Werror: PASS; ELF inspected but not
  executed on native x86 hardware.
- SHA-256 manifest: all retained evidence verifies.

Evidence:
integration/zero-process-lifecycle/results/cp152-no-descendants-seccomp-20261223/

## Security boundary

CP152 changes only the isolated downstream launcher prototype. Enrollment
and arm callbacks remain test stubs. No production BPF LSM link,
arcum_seal_add_pid(), arcum_seal_arm(), production broker, host policy,
service or running process was changed.

The regression covers the standard fork/vfork/clone/clone3 entry points on
the tested AArch64 host and compiles the corresponding x86-64 syscall rules.
It does not make the process group kernel-owned, prove atomic child admission,
or qualify every conceivable process-creation mechanism on every kernel.
The rest of the syscall surface remains allowed; this is not a complete
workload sandbox or role-specific syscall allowlist.

ZH-015 and overall Zero Horizon remain PARTIAL. Production still needs
kernel-owned membership, pre-runnable child admission or a production
deny-unregistered-descendant policy, measured immutable exec, full
role-specific isolation, independent review, hardware qualification and
service integration.
