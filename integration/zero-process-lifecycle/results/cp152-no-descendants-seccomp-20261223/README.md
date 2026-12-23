# CP152 — deny unregistered workload descendants in the lifecycle prototype

Date: 2026-12-23
Host: era
Kernel: Linux 7.0.0-1017-oracle, AArch64
Compiler: GCC 13.3.0

## Change

The held-child seccomp baseline now denies the standard process/thread
creation syscall entry points before CHILD_READY and before the shared group
gate can be frozen or released:

- fork
- vfork
- clone
- clone3

The exact syscall numbers available for the target build are added to the
filter. On AArch64, the libc fork()/vfork() wrappers are exercised in addition
to direct SYS_clone and SYS_clone3 calls; on x86-64, the cross-build includes
the architecture's dedicated fork/vfork syscall numbers as well as clone and
clone3. The deny action is SECCOMP_RET_ERRNO with EACCES.

The workload-side regression calls fork(), vfork(), SYS_clone and SYS_clone3.
Each call must fail with EACCES. If any call unexpectedly creates a child,
the child immediately exits and the parent reaps it before the test fails.
The worker writes its success marker only after all available creation paths
have been rejected. The parent also verifies that the workload remained held
before group commit.

This is the prototype's conservative no-descendant policy. It intentionally
does not support application thread pools or in-workload worker processes.
All creation must return through the trusted external launcher.

## Verification

- Clean native strict build/test: all 15 lifecycle scenarios PASS.
- Ten consecutive complete suite repeats: 10/10 PASS; each log includes the
  descendant-creation denial assertion.
- GCC 13.3.0 -fanalyzer build: no diagnostics; analyzer-built normal-policy
  test binary passes all 15 scenarios.
- x86-64 cross-build with -Wall -Wextra -Werror: PASS; ELF inspected, not run.
- ASan + UBSan with leak detection: PASS in a test-only sanitizer-compat
  build. The current ASan-instrumented worker exits nonzero when the
  process-creation deny filter is applied (also reproduced with leak detection
  disabled), so that build omits only the process-creation deny entries and
  the dedicated no-descendant scenario. The normal strict build and all ten
  repeats exercise the complete filter. The exact internal sanitizer syscall
  or runtime operation responsible for the incompatibility was not isolated.
- Evidence SHA-256 manifest: PASS.

## Evidence files

- targeted-test.log
- repeat-summary.log and repeat-1.log through repeat-10.log
- asan-ubsan.log
- gcc-analyzer.log and gcc-analyzer-run.log
- x86-cross-compile.log
- environment.txt
- syscall-coverage.txt
- source-sha256.txt
- matrix.txt
- SHA256SUMS

## Security boundary

CP152 changes only the isolated downstream userspace lifecycle prototype.
Enrollment and arm callbacks remain test stubs. No production BPF LSM link,
arcum_seal_add_pid(), arcum_seal_arm(), broker, host policy, service or
running process was changed.

The deny policy covers the standard fork/vfork/clone/clone3 entry points
tested here. It does not make the process tree kernel-owned, does not provide
atomic dynamic admission, and does not qualify every conceivable kernel or
userspace process-creation mechanism on every supported kernel. The x86-64
binary was cross-compiled but not executed. The profile still allows the
rest of the syscall surface and is not a complete workload sandbox or
per-role allowlist.

Workloads needing threads or child processes require a separately reviewed
design: either an approved external worker service managed by the trusted
supervisor, or future kernel-owned child admission that attaches membership
and policy before a new task can run. CP152 does not close ZH-015 or make
Zero Horizon production-complete.
