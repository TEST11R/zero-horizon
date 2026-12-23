# CP151 — inherited namespace/mount seccomp baseline for held workload launches

Date: 2026-12-23
Host: era
Kernel: Linux 7.0.0-1017-oracle, AArch64
Compiler: GCC 13.3.0

## Change

The isolated Zero process-lifecycle prototype now installs an architecture-
checked seccomp filter in each child bootstrap after PR_SET_NO_NEW_PRIVS and
before it sends CHILD_READY. Therefore, the manager cannot enroll/arm/release
a child unless the filter installation succeeded. The filter remains
inherited by the workload across execveat(AT_EMPTY_PATH).

The policy returns EACCES for these eleven syscall entry points when present
in the build headers:

- unshare, setns
- mount, umount2, pivot_root
- open_tree, move_mount
- fsopen, fsconfig, fsmount, mount_setattr

The filter verifies AUDIT_ARCH_AARCH64 or AUDIT_ARCH_X86_64 before evaluating
the syscall number. An unexpected architecture returns SECCOMP_RET_KILL_PROCESS.
Unlisted syscalls retain SECCOMP_RET_ALLOW.

## Runtime regression

A new worker mode exercises the syscall list after exec. Every compiled-in
syscall must return exactly -1/EACCES; the workload marker is only written
after all probes pass. The parent verifies the marker and natural exit while
the child had been held behind the shared group gate before the commit.

The complete lifecycle suite now has 14 scenarios. The new namespace/mount
test runs before the existing no_new_privs, stdio and inherited-FD checks.

## Verification

- Clean native make test: all 14 scenarios PASS.
- Ten consecutive complete suite repeats: 10/10 PASS, with the new seccomp
  assertion required in every repeat.
- ASan + UBSan with leak detection and halt-on-error: PASS.
- GCC 13.3.0 -fanalyzer build: PASS with no diagnostics; analyzer-built
  executable: all 14 scenarios PASS.
- x86-64 cross-build with -Wall -Wextra -Werror: PASS. The binary is ELF
  x86-64, but it was not executed on native x86 hardware.
- All eleven listed syscall numbers were present in this AArch64 build's
  headers and were asserted by the worker.

Evidence in this directory:
- targeted-test.log
- repeat-summary.log and repeat-1.log through repeat-10.log
- asan-ubsan.log
- gcc-analyzer.log and gcc-analyzer-run.log
- x86-cross-compile.log
- environment.txt, syscall-coverage.txt
- source-sha256.txt, SHA256SUMS

## Security boundary

This remains an isolated non-production process-lifecycle prototype. The
enrollment and arm callbacks are test stubs; no Arcum Zero BPF LSM link or
production arm operation is invoked. No production broker, host security
policy, service or running process was changed.

The seccomp filter is deliberately a narrow deny baseline, not a complete
sandbox or syscall allowlist. It does not cover every namespace mechanism,
every clone/clone3 flag, network operations, ptrace, arbitrary filesystem
access or workload-specific Landlock policy. Selected clone3 namespace
coverage exists in a separate disposable kernel probe, but it is not wired to
this userspace launcher or production Zero Core. Atomic kernel child
admission, immutable measured-exec verification, role-specific seccomp,
Landlock/cgroup policy, descendant containment and supervisor recovery remain
open. CP151 does not upgrade ZH-015 or overall Zero Horizon to production-
complete.
