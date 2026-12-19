# Zero-Horizon Checkpoint — ZH-CP-026

**Date:** 2026-12-19
**Repository:** TEST11R/zero-horizon
**Isolated worktree:** `/var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6`
**Branch:** `work/zero-lifecycle-b5a2fe6`
**Parent checkpoint:** ZH-CP-025 (`2ed51d0` at start of this pass)
**Scope:** native AArch64 portability of Zero Core's AES-GCM implementation and portable RPC framing regression.

## Result

**PARTIAL — AArch64 portable regression now passes.** The x86 CPUID/AES-NI implementation is compiled only on x86; AArch64 uses the existing software AES implementation. The T-092/T-093 test now wraps glibc's fortified `__recv_chk` symbol as well as `recv`, so the mocked receive path is actually exercised on AArch64.

## Changes

- `zero-core/src/aead.c`: guard `<cpuid.h>`, AES-NI detection, key expansion and block encryption behind x86 architecture checks; use existing software AES on non-x86.
- `zero-core/tests/rpc-legacy-framing-test.c`: add a fortified `__recv_chk` wrapper that forwards to the existing deterministic receive mock.
- `zero-core/Makefile`: link the RPC framing test with `--wrap=__recv_chk` in addition to the existing connect/send/recv wrappers.
- No changes to `zero-core/src/seal.c`, BPF policy, production arming, service state, or Mini Horizon integration.

## Verification on `era`

Environment: AArch64, GCC 13.3.0.

- `gcc -Wall -Wextra -Werror -O2 -std=c11 -D_GNU_SOURCE -Isrc -c src/aead.c -o /tmp/arcum-aead-aarch64.o` — PASS.
- `make bin/arcum-rpc-legacy-framing-test bin/arcum-volume-index-integrity-test` — PASS.
- `./bin/arcum-rpc-legacy-framing-test` — PASS, including normal/partial/interrupted send, interrupted receive, zero progress, EOF, malformed/trailing/NUL frames, fragmented frames, EIO and exact 2 MiB boundary.
- `./bin/arcum-volume-index-integrity-test` — PASS; AEAD-backed encrypted volume index and tamper rejection.
- `make test-portable` — PASS, exit 0; all configured portable native AArch64 regression binaries and evidence verifiers completed.
- `git diff --check` — PASS.
- `x86_64-linux-gnu-gcc -Wall -Wextra -Werror -O2 -std=c11 -D_GNU_SOURCE -Isrc -c src/aead.c` — PASS (x86-64 compile-only; no x86 runtime executed).

The first AArch64 T-092 failure was traced to the binary importing `__recv_chk@GLIBC_2.17`, not `recv`; the original wrapper was therefore never called. The added fortified wrapper corrected the test harness. This was a test portability issue, not evidence of a production RPC defect.

## Limits / next gates

- This validates the configured portable suite on this AArch64 host; it does not replace native x86-64 execution or cross-architecture qualification on other libc/compiler combinations.
- AES-NI behavior on x86 was not re-run in this pass; the x86 path is guarded but still requires x86 build/runtime regression.
- ZH-013 advances from PLANNED to PARTIAL, not VALIDATED.
- ZH-015 remains PARTIAL. Authenticated supervisor authority, production BPF command policy, FD/pin custody, group lifecycle/revocation, full task lifecycle, measured immutable exec, whole-group seal/commit and crash/reboot fail-closed recovery remain open.
- ADR-0001 remains PROPOSED. Mini Horizon remains unprotected and is not launched through this prototype. Arcum Horizon remains external.

No push, deployment, host arming, or production BPF action was performed.
