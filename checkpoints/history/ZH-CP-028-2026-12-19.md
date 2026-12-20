# Zero-Horizon Checkpoint — ZH-CP-028

**Date:** 2026-12-19
**Repository:** TEST11R/zero-horizon
**Isolated worktree:** `/var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6`
**Branch:** `work/zero-lifecycle-b5a2fe6`
**Parent:** ZH-CP-027 (`e6fb950`)
**Scope:** production BPF command default-deny mediation and protected-process group revocation/restart prototype coverage.

## Result

**PARTIAL — source-level BPF default-allow gap closed; group revocation/restart prototype gains a new tested scenario. Production BPF bytecode has not yet been loaded or exercised in a disposable guest after this change.**

## Changes

- `zero-core/src/seal.c::build_bpf_cmd_deny()` now routes every unmatched BPF command through the existing owner-TGID lookup instead of unconditional allow. The eight existing explicit deny-all commands remain denied for everyone. Current source disposition: 8 deny-all, 28 owner-TGID-mediated, 0 unrestricted default-allow.
- Correctly expanded the raw BPF instruction layout to retain a reachable allow return for unsealed operations and owner matches. The unmatched branch skips that allow block and targets the owner check; owner-match jumps to the explicit `R0=0` allow return. The final program is 49 instructions.
- Added `zero-core/scripts/check-bpf-command-custody.py`, integrated into `make all` and `make test-portable`. It parses the actual instruction sequence, checks all explicit command branches, computes branch destinations, verifies the unmatched path reaches the owner lookup, verifies owner-match reaches the explicit allow return, and checks the eight deny-all command destinations.
- Extended the non-production lifecycle suite with active two-member group abort, SIGKILL revocation, pidfd reaping, failed-closed state latch, teardown, new-generation startup and stale-reference rejection.
- Updated `docs/BPF-COMMAND-CUSTODY-REVIEW.md`, `MILESTONES.md`, `checkpoints/TRYOUTS.md` and this handoff.

## Verification

Environment: `era`, AArch64, GCC 13.3.0.

- `python3 zero-core/scripts/check-bpf-command-custody.py` — PASS: 8 explicit deny-all, 28 owner-mediated, 0 default-allow; all jump destinations checked.
- `cc -Wall -Wextra -Werror -O2 -std=c11 -D_GNU_SOURCE -Isrc -c zero-core/src/seal.c` — PASS.
- `make -C zero-core all` — PASS, full AArch64 target set built.
- `make -C zero-core test-portable` — PASS; all configured portable regressions and evidence verifiers completed. Existing compiler warnings in legacy test sources remain; they did not fail the suite.
- `make -C zero-core CC=x86_64-linux-gnu-gcc all` — PASS, complete x86-64 cross-build only; no x86 runtime execution.
- `make -C integration/zero-process-lifecycle clean test` — PASS, all 13 scenarios.
- Same 13 lifecycle scenarios under ASan/UBSan — PASS.
- Lifecycle GCC `-fanalyzer` build/run — PASS, all 13 scenarios.
- `git diff --check` — PASS.

## Security interpretation and limits

The production command hook no longer has an unrestricted default-allow path for non-owner tasks. This does not establish authenticated authority: the owner map still stores a TGID derived from the broker process, not a cryptographically authenticated kernel principal. Same-process thread identity, owner-thread death/restart, broker compromise, all FD duplication/pin routes, and command-specific safe owner semantics remain open. Eight commands remain explicitly denied even to the owner; the other 28 are owner-mediated, not yet approved one by one for all valid attributes.

The static checker is a source/instruction-flow regression guard, not the kernel BPF verifier. The separate CP-024/T-046 disposable candidate denied all 36 command IDs to a non-owner in three fresh Oracle 1017 QEMU boots, but that is not the production bytecode. The changed production bytecode still needs exact-kernel verifier/load/attach and valid-attribute owner/non-owner runtime tests in a disposable guest. No BPF program was attached and no production arming was performed in this pass.

The new lifecycle test is userspace prototype evidence only. It proves the manager's SIGKILL/pidfd cleanup and generation invalidation behavior for the tested two-member group; it does not revoke kernel task-storage records, authenticate supervisor authority, or implement production group lifecycle.

ZH-015 remains PARTIAL. ADR-0001 remains PROPOSED. Mini Horizon protected execution remains blocked. AArch64 production sealing remains unsupported and fail-closed. No push, deployment, host arming or Mini Horizon launch was performed.
