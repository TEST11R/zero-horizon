# Zero-Horizon Checkpoint — ZH-CP-027

**Date:** 2026-12-19
**Repository:** TEST11R/zero-horizon
**Isolated branch:** `work/zero-lifecycle-b5a2fe6`
**Parent:** ZH-CP-026 (`5d7776c`)
**Scope:** full AArch64 build boundary and fail-closed handling of x86-only KVM, ptrace injection and red-team scanner code.

## Result

**PARTIAL — full Zero Core target set now builds on AArch64 and portable/lifecycle tests pass. Production sealing remains unsupported on AArch64 and fails closed.**

## Changes

- `zero-core/src/probe.c`: x86 KVM smoke code is compiled only on x86-64. AArch64 reports `ENOTSUP` for that x86-specific payload and continues independent secret-memory checks.
- `zero-core/src/seal.c`: x86-64 ptrace/syscall injection helpers are compiled only on x86-64. Non-x86 arming prerequisite stubs return `ENOTSUP`; the code cannot proceed while omitting existing-task blindfolding or foreign BPF-link FD revocation.
- `zero-core/src/redteam.c`: x86-64 GPR/XMM scanner is compiled only on x86-64; other architectures return exit 77 with an explicit unsupported message.
- `zero-core/tests/run-tests.sh`: correct stale T-092/T-093 grep label and make the x86 KVM smoke gate architecture-aware. AArch64 skips only the x86 payload; it is not counted as ARM KVM qualification.
- Added `docs/ARCHITECTURE-PORTABILITY.md` with the architecture matrix and release gates.

## Verification

Environment: AArch64, Ubuntu 24.04, Linux 7.0.0-1017-oracle, GCC 13.3.0.

- `make -C zero-core all` — PASS; complete target set builds.
- `make -C zero-core test-portable` — PASS.
- `make -C zero-core CC=x86_64-linux-gnu-gcc all` — PASS as a complete x86-64 cross-build; x86 runtime was not executed.
- Strict `-Werror` compile of `src/probe.c`, `src/seal.c`, `src/redteam.c` — PASS.
- `make -C integration/zero-process-lifecycle test` — PASS, all 12 scenarios.
- Same lifecycle suite under ASan/UBSan — PASS, all 12 scenarios.
- Lifecycle GCC `-fanalyzer` build/run — PASS, all 12 scenarios.
- `make -C zero-core test` — BLOCKED/INCONCLUSIVE, not PASS. Unprivileged execution cannot run BPF self-check (`EPERM`). Root execution passed through the architecture-aware platform gate, but stopped at the core-dump control because this host routes core dumps through Apport and the expected anonymous-memory core control was inconclusive.
- No production BPF attachment, `arcum_seal_arm`, broker startup, deployment, or Mini Horizon launch was performed.

## Remaining security work

- Native AArch64 implementations of existing-task blindfolding, syscall injection and foreign BPF-link FD revocation, or a reviewed architecture-neutral replacement.
- Native AArch64 seccomp policy and KVM guest probe qualification.
- Authenticated supervisor authority and task-storage/map-FD custody.
- Complete task/clone/thread lifecycle, group revoke/restart/drain and crash/reboot recovery.
- Production BPF command policy with valid command-specific owner/non-owner runtime matrix.
- Measured immutable executable enforcement and atomic whole-group seal/commit.
- Full privileged regression with conclusive core-dump controls, then disposable guest adversarial qualification.
- Mini Horizon protected runtime integration remains blocked; Arcum Horizon remains external.

ZH-013 remains PARTIAL. ZH-015 remains PARTIAL. ADR-0001 remains PROPOSED. No production security claim is advanced by this build qualification.
