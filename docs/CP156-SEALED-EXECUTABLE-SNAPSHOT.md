# CP156 — sealed executable snapshots for the lifecycle prototype

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Scope: integration/zero-process-lifecycle only
Host: era, AArch64, Linux 7.0.0-1017-oracle, GCC 13.3.0

## Change

The isolated launcher no longer executes directly from the opened source
inode. After openat2() path resolution and regular/executable/non-set-ID
ELF64 host-architecture validation, it now:

1. rejects source images larger than 128 MiB;
2. records the source stat tuple and verifies it is unchanged before and
   after copying;
3. creates an MFD_EXEC | MFD_ALLOW_SEALING | MFD_CLOEXEC memfd;
4. copies the source bytes with bounded 64 KiB I/O chunks and partial-I/O /
   EINTR handling;
5. verifies the copied descriptor is regular, the expected size, and a
   valid ELF for the host architecture;
6. changes the memfd mode to 0500;
7. applies F_SEAL_WRITE, F_SEAL_GROW, F_SEAL_SHRINK, F_SEAL_EXEC and
   F_SEAL_SEAL;
8. reads the seal set back and verifies a subsequent pwrite fails with
   EPERM; and
9. passes the sealed memfd through the held-child path, where execveat(
   AT_EMPTY_PATH) executes that snapshot only after group release.

No fallback executes from the mutable source when MFD_EXEC or the required
seals are unavailable; the operation fails closed.

The process reference continues to record source inode metadata for
diagnostic identity. Those fields are not a content digest or authorization
proof.

## Regression evidence

The existing path-pinning test was strengthened: after snapshot creation,
the test renames the source inode, overwrites its first four bytes in place,
and installs a different file at the original pathname. After group commit,
the child still creates its success marker and exits normally from the
pre-mutation sealed snapshot.

A second test constructs a sparse executable ELF fixture larger than 128 MiB
and proves it is rejected with EFBIG before any child is created.

## Verification on era

- Strict native lifecycle suite: 17/17 PASS.
- Ten complete repeat runs: 10/10 PASS.
- GCC 13.3.0 -fanalyzer with -Wall -Wextra -Werror: no diagnostics; analyzer
  binary passes all 17 scenarios.
- ASan + UBSan with leak detection: 16 applicable scenarios PASS. As in
  CP152–CP154, the sanitizer compatibility build omits the no-descendant
  seccomp entries and dedicated process-creation test because the
  instrumented worker exits nonzero under that filter.
- Production-style AArch64 object compile without test-only macros: PASS.
- x86-64 cross-build with -Wall -Wextra -Werror: PASS; binary not executed on
  native x86 hardware.
- git diff --check: PASS.
- Evidence checksums: integration/zero-process-lifecycle/results/
  cp156-sealed-exec-memfd-20261223/SHA256SUMS.

## Security boundary

CP156 validates a sealed in-memory execution snapshot in the isolated
userspace prototype. It does not authenticate the source image, bind it to a
signed app manifest, calculate or verify a trusted content digest, or
authorize it through the production BPF LSM. A privileged writer may still
control the source before snapshot creation; stat-tuple checks detect
ordinary concurrent changes but are not a cryptographic integrity proof.

The 128 MiB bound is a prototype policy. The x86-64 binary was cross-compiled
but not run natively. Results are limited to the stated AArch64 host/kernel.

The lifecycle enroll/arm callbacks remain test stubs. No production Zero
Core, BPF LSM, broker, host policy or service was changed. CP156 does not
close kernel-owned task admission, measured immutable exec, provider
isolation, hostile-root resistance, hardware qualification or independent
security review. ZH-015 and overall Zero Horizon remain PARTIAL.
