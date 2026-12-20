# Zero-Horizon Checkpoint — ZH-CP-029

**Date:** 2026-12-19
**Repository:** TEST11R/zero-horizon
**Isolated worktree:** `/var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6`
**Branch:** `work/zero-lifecycle-b5a2fe6`
**Parent:** ZH-CP-028 (`9143d58`)
**Scope:** exact owner-thread identity for production BPF command mediation.

## Result

**PARTIAL — production BPF command mediation now binds to an exact `pid_tgid` rather than TGID alone. Source checks and full AArch64/x86-64 builds pass; production bytecode runtime qualification remains open.**

## Changes

- Added a dedicated `BPF_MAP_TYPE_ARRAY` owner map with a 4-byte key and 8-byte value. It stores the complete `((uint64_t)tgid << 32) | tid` identity.
- `build_bpf_cmd_deny()` now compares the full 64-bit value returned by `bpf_get_current_pid_tgid()` against the 64-bit map value. It no longer shifts to TGID or loads a 32-bit owner value. Sibling threads in the same process do not inherit BPF command authority.
- The exact owner map is created and seeded before the command hook is attached, then frozen before `sealed=1` is published.
- Added checked `current_pid_tgid()` acquisition. The owner identity is captured once at `arcum_seal_init()`; `arcum_seal_arm()` verifies it is running on the same thread before revocation or arming side effects. A different thread fails closed before `sealed=1` publication.
- The existing 4-byte TGID map remains for file/bpffs and other LSM hooks; only BPF command mediation uses the new exact-thread map.
- Extended the static checker to require the 8-byte map, full-width load/compare, frozen map, init-to-arm thread continuity and pre-side-effect guard.

## Verification

Environment: `era`, AArch64, GCC 13.3.0.

- Static BPF instruction-flow checker — PASS: 8 explicit deny-all, 28 exact-pid_tgid owner-mediated, 0 unrestricted default-allow; all command branches and jump targets checked.
- Strict AArch64 `seal.c` compile with `-Wall -Wextra -Werror` — PASS.
- Strict x86-64 cross-compile of `seal.c` with `x86_64-linux-gnu-gcc` — PASS.
- Full AArch64 `make all` — PASS.
- Full AArch64 `make test-portable` — PASS.
- Full x86-64 `make CC=x86_64-linux-gnu-gcc all` — PASS, compile-only; no x86 runtime was executed.
- The portable suite still emits pre-existing warnings in legacy test sources (redefined `_GNU_SOURCE`, path truncation diagnostics and ignored test-fixture writes); no test failed.

## Evidence boundary

ZH-T044 previously proved the disposable candidate's exact-pid_tgid guard denies a sibling thread sharing the owner TGID, and denied all tested non-owner BPF operations across three fresh exact Oracle 1017 QEMU boots. CP-029 applies the same exact identity concept to production source, but that prior candidate evidence is not production-bytecode verifier evidence.

The changed production BPF program has not been loaded or attached in a disposable guest after CP-028/CP-029. Valid-attribute owner/non-owner tests for all 28 owner-mediated command IDs, production BPF verifier acceptance, and exact-kernel runtime tests remain open. The owner thread is a local broker thread identity, not an authenticated principal against a hostile root. The existing TGID map remains for other hooks. AArch64 production sealing remains unsupported and fail-closed; no host arming or deployment was performed.

ZH-015 remains PARTIAL. ADR-0001 remains PROPOSED. Mini Horizon protected execution remains blocked. No push or deployment was performed.
