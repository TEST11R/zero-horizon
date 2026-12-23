# CP158 — remove shared commit-gate mapping before workload exec

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Host: era, Linux 7.0.0-1017-oracle, AArch64
Compiler: GCC 13.3.0

## Finding

The pre-exec child inherited the shared writable memfd mapping used by the
supervisor to publish WAITING, RELEASED and ABORTED. Although the child closed
the gate FD during CP157 descriptor cleanup, the mapping itself survived
execveat(). That meant application code retained a view of the supervisor's
control page after startup.

## Change

The child bootstrap still uses the mapping while it is held at the gate. Once
futex_wait_state() has acquired RELEASED, it now calls munmap(gate, gate_size)
before execveat(AT_EMPTY_PATH). The supervisor's independent mapping remains
intact for group state, abort, shutdown and supervision. If munmap fails, the
child reports CHILD_ERROR and does not execute the workload.

The spawn path passes the exact page size recorded by zp_group_init(), so
the unmap is not based on a guessed constant.

## Regression

A new gate-unmapped workload opens /proc/self/maps after exec, reads the
complete maps listing and fails if zero-process-gate is still present.
The test holds the child before commit, freezes/enrolls/arms the group,
publishes RELEASED, then confirms the workload starts without the gate map
and exits normally.

## Verification on era

- Strict lifecycle suite: 19/19 PASS.
- Ten full repeat runs: 10/10 PASS.
- GCC 13.3.0 -fanalyzer: no diagnostics; analyzer binary passes all 19.
- ASan + UBSan with leak detection: 18 applicable scenarios PASS. The CP152
  compatibility build omits only the no-descendant seccomp entries and
  dedicated process-creation test.
- Production-style AArch64 object compile: PASS.
- x86-64 cross-build with -Wall -Wextra -Werror: PASS; not executed on
  native x86 hardware.
- Landlock ABI on host: 8.
- git diff --check: PASS.
- Evidence and checksums:
  integration/zero-process-lifecycle/results/cp158-gate-mapping-removal-20261223/.

## Security boundary

CP158 removes the shared commit-gate mapping from the application address
space after the trusted bootstrap has acquired RELEASED. It prevents
post-exec workload tampering with that particular shared gate page. It does
not convert userspace coordination into kernel-owned admission, prevent
unrelated shared-memory or inherited-resource flaws, authorize the workload,
or replace the production BPF/LSM/Guardian authority. Enrollment and arm
callbacks remain test stubs. ZH-015 and overall Zero Horizon remain PARTIAL.
