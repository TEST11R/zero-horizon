# CP154 — deterministic child launch context and resource limits

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Scope: integration/zero-process-lifecycle only

## Change

The held-child bootstrap now applies a deterministic launch context before
CHILD_READY:

- working directory is changed to /;
- umask is set to 0077;
- RLIMIT_CORE current and hard limits are both set to zero;
- RLIMIT_NOFILE is capped at 64, or the lower inherited hard limit;
- RLIMIT_FSIZE is capped at 64 MiB, or the lower inherited hard limit.

The bootstrap opens and duplicates its /dev/null standard streams and marks
all inherited descriptors above stderr CLOEXEC before applying RLIMIT_NOFILE.
This ordering is required: an early 64-FD limit broke the 32-member test
because the supervisor had a large inherited descriptor table at fork time.
Applying the final limit after descriptor setup preserves the held-child
bootstrap while ensuring the workload sees the bounded limit after exec.

If the inherited hard limit is below 16 for RLIMIT_NOFILE, or below 1 MiB
for RLIMIT_FSIZE, the child bootstrap fails closed rather than silently
claiming the intended launch profile.

## Runtime regression

The child-context test verifies from inside the executed workload:
- current working directory is exactly /;
- umask is exactly 0077;
- RLIMIT_CORE soft and hard limits are zero;
- RLIMIT_NOFILE soft/hard limits are at most 64 and at least 16;
- RLIMIT_FSIZE soft/hard limits are at most 64 MiB and at least 1 MiB;
- no_new_privs, null stdio and closure of the high inherited FD still hold.

The complete 16-scenario suite includes the 32-member group-capacity test,
which exercises the descriptor-limit ordering.

## Verification on era

- Clean strict native build/test: 16/16 lifecycle scenarios PASS.
- Ten consecutive full-suite repeats: 10/10 PASS.
- ASan + UBSan with leak detection: 15 applicable scenarios PASS. As in
  CP152/CP153, the sanitizer compatibility build omits only the process-
  creation deny entries and dedicated no-descendant test because the
  instrumented worker exits nonzero when that filter is applied.
- GCC 13.3.0 -fanalyzer: no diagnostics; analyzer-built normal-policy binary
  passes all 16 scenarios.
- x86-64 cross-build with -Wall -Wextra -Werror: PASS; binary inspected but
  not executed on native x86 hardware.
- Production-style AArch64 object compile without test macros: PASS.
- SHA-256 manifest: all retained evidence verifies.

Evidence:
integration/zero-process-lifecycle/results/cp154-default-launch-context-20261223/

## Security boundary

CP154 changes only the isolated downstream userspace lifecycle prototype.
The enrollment and arm callbacks remain test stubs. No production BPF LSM,
arcum_seal_add_pid(), arcum_seal_arm(), broker, host policy, service or
running process was changed.

This is a deterministic cwd, umask and rlimit profile, not a filesystem
sandbox. It does not chroot/pivot_root, create mount/user/network namespaces,
provide per-role Landlock policy, prevent path-based filesystem access, or
protect immutable executable bytes. The fixed cwd / is not a private root.
The RLIMIT_NOFILE cap is applied after non-stdio descriptors have been marked
CLOEXEC; those descriptors remain open until exec closes them. The x86-64
binary was cross-compiled but not executed.

The preceding fs-verity capability probe on this ext4 mount returned
EOPNOTSUPP for FS_IOC_ENABLE_VERITY, despite kernel config advertising
CONFIG_FS_VERITY. Therefore CP154 makes no executable-immutability claim.
The probe only establishes that the tested mount did not accept the attempted
enable operation; it does not establish that fs-verity is unavailable on
every ext4 mount or kernel configuration.

ZH-015 and overall Zero Horizon remain PARTIAL.
