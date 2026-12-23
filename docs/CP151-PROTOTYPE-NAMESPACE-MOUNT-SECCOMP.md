# CP151 — inherited namespace and mount seccomp baseline

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Scope: integration/zero-process-lifecycle only

## Change

The disposable Zero process-lifecycle launcher now installs an
architecture-checked seccomp filter in each child bootstrap after
PR_SET_NO_NEW_PRIVS and before CHILD_READY. Therefore, the manager cannot
enroll, arm or release a child unless filter installation succeeds. The
filter remains inherited by the workload across execveat(AT_EMPTY_PATH).

For the supported x86-64 and AArch64 build targets, the filter:
- verifies seccomp_data.arch against the matching AUDIT_ARCH value;
- terminates the child on an unexpected architecture;
- returns EACCES for unshare, setns, mount, umount2 and pivot_root;
- returns EACCES for open_tree, move_mount, fsopen, fsconfig, fsmount and
  mount_setattr;
- allows other syscalls.

All eleven syscall numbers are present in the era AArch64 headers and are
explicitly probed by a real post-exec workload worker. Each must return
-1/EACCES, and the worker writes its success marker only if every probe
passes. The test also verifies that the child is still behind the shared
group gate before the launch commit.

## Verification on era

- Clean native make test: all 14 lifecycle scenarios PASS.
- Ten consecutive complete suite repeats: 10/10 PASS.
- AddressSanitizer + UndefinedBehaviorSanitizer with leak detection:
  PASS across all 14 scenarios.
- GCC 13.3.0 -fanalyzer: no diagnostics; analyzer-built executable passes
  all 14 scenarios.
- x86-64 cross-build with -Wall -Wextra -Werror: PASS; ELF inspected.
  The x86-64 executable was not run on native x86 hardware.
- SHA-256 manifest for all retained evidence: PASS.

Evidence:
integration/zero-process-lifecycle/results/cp151-namespace-seccomp-20261223/

## Security boundary

CP151 changes only the isolated downstream process-lifecycle prototype.
The enroll/arm callbacks remain test stubs. This does not call
arcum_seal_add_pid(), arcum_seal_arm(), or attach a production BPF LSM link.
No production broker, host policy, service or running process was changed.

This is a narrow namespace/mount deny baseline, not a syscall allowlist or
complete workload sandbox. It does not cover every namespace mechanism,
every clone/clone3 flag, network operations, ptrace, arbitrary filesystem
access or role-specific Landlock. The separate disposable kernel admission
probe has selected clone/clone3 coverage but is not wired into this launcher
or production Zero Core. Kernel-atomic child admission, measured immutable
exec, role-specific policy, Landlock/cgroup policy, descendant containment
and supervisor recovery remain open. ZH-015 and overall Zero Horizon remain
PARTIAL.
