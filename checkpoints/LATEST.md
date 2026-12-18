# Zero-Horizon Checkpoint — ZH-CP-002

**Date:** 2026-12-18
**Workspace:** /data/zero-horizon
**Branch:** integration/mini-horizon-v2-import
**Imported Arcum Zero source:** 8a64fd0e32a9c4b662737024da987b9be4aecc66
**Subtree import commit:** 0c5be7ba4ec50637eddc768e6d67a1c67d26ef68
**Stage:** **PARTIAL — real Zero Core source and history imported; full C test execution blocked by host architecture.**

## 1. Verified repository state

- Destination branch was synchronized with origin at f551d327a4328ba13cee79ec50e13f559ac4358d before import.
- Read-only SSH key was accepted by TEST11R/arcum-zero. ls-remote reported the same HEAD on HEAD and refs/heads/main.
- Exact upstream commit 8a64fd0e32a9c4b662737024da987b9be4aecc66 was cloned to /tmp/arcum-zero-upstream.
- Source checkout was main, clean and at the exact pinned SHA; it contained 383 tracked files and 2,080,105 bytes.
- Full source history was imported non-squashed under zero-core/ with git subtree. Source commit is an ancestor of the new destination HEAD.
- Immediately after import, git rev-parse HEAD:zero-core equaled the upstream root tree SHA acee5935e60f11342e35e179e3066399ae9ad483. This verified the initial 383-file import was byte/tree-identical.
- One downstream-only fix was then applied to zero-core/tests/owner-remote-unlock-test.sh to forward the T-103 flag through its test helper. The upstream source repo remains untouched and clean.
- Arcum Horizon was not copied or modified.

## 2. Build and test evidence

### Successful

- Cross-build of all upstream Makefile targets from the imported zero-core tree:
  make -C zero-core -j4 CC=x86_64-linux-gnu-gcc all
  **53 build targets compiled successfully.**
- The 35 portable-test binary targets are included in that build.
- 14 architecture-neutral Python/shell test invocations passed, producing 16 PASS records:
  T-073, T-098, T-099, T-104, T-106, T-100, T-107, T-108, T-116, T-117, T-113, T-103 remote object, T-071 guest evidence verifier and T-103 remote unlock.
- T-103 direct confidential-host gate returned exit 77 before credentials/SSH.
- The upstream remote-unlock shell test initially failed because its helper dropped forwarded arguments. The exact imported test passed after the downstream one-line fix.
- Cross-build outputs were cleaned from zero-core/bin after verification.

### Blocked / not run

- The host architecture is AArch64. The Arcum Zero revision contains x86-specific CPUID/AES-NI implementation in src/aead.c. The native Makefile attempt fails on missing cpuid.h before tests.
- No qemu-x86_64 user-mode emulator is installed. x86-64 cross-compiled test binaries cannot execute on this AArch64 host.
- Therefore make test-portable was **not completed**. It must be run on native x86-64 or a properly configured x86 user-mode environment.
- No destructive BPF link tests, disposable privileged guest experiments, broker startup, production arming, host enrollment, deployment or production service change was performed.
- Cross-compile emitted non-fatal warnings; see the source build output and current host toolchain record.

## 3. Integration architecture findings retained

- Arcum Zero is the security authority; Mini Horizon V2 is the embedded local application/capability runtime.
- The Zero broker's production startup currently registers only its own PID before arming.
- Do not link general Mini Horizon or provider code into the cryptographic broker.
- A regular sidecar must not be called protected until Zero has a tested protected-process-group lifecycle, including fork/exec/restart/race and revocation behavior.
- The broker owner socket remains an owner/broker protocol, not a Mini Horizon app API.
- The proposed authority/transport separation remains in docs/ADR-0001-ZERO-MINI-HORIZON-INTEGRATION.md.
- Arcum Horizon remains an independent standalone project.

## 4. Milestone status

- ZH-000: validated workspace and Mini Horizon import baseline.
- ZH-001: partial — upstream clone and inventory verified; full portable C test execution blocked on x86 execution environment.
- ZH-002: partial — all 383 source files and source history imported; 53-target cross-build passed; runtime tests remain incomplete.
- ZH-003: partial — ADR-0001 proposed, not yet approved or implemented.
- ZH-004 onward: implementation gates remain open.
- ZH-013: architecture target matrix added; decide supported architectures and the AArch64 path before advertising ARM64 support.

## 5. Next checkpoint — ZH-CP-003

**Objective:** complete native Arcum Zero test execution and start a verified Zero-owned Mini Horizon process-boundary implementation plan.

Acceptance criteria:
1. Run make test-portable from zero-core/ on native x86-64 (or an approved x86 user-mode environment), record exact compiler version, output, exit code, test counts and residuals.
2. Re-run the direct T-103 test and the corrected owner-remote-unlock-test.sh on the same environment.
3. Review existing historical tryouts, especially T-119 to T-124, and do not treat verifier exit 77 as a security PASS.
4. Review ADR-0001 and the exact src/seal.c/broker.c process-admission constraints.
5. Specify a Zero-owned protected process group/lifecycle design, including identity, PID reuse, fork/exec, pre-arm/post-arm process admission, descendants, restart, shutdown and fail-closed behavior.
6. Add non-destructive tests for the process manager and admission protocol before changing production arming.
7. Keep Mini Horizon outside the cryptographic broker address space and do not reuse broker.sock as app transport.
8. Do not change Arcum Zero upstream; any later upstream patch requires its own review and explicit push authorization.
9. Update checkpoints and milestone statuses only when their evidence-based exit criteria pass.

**Current overall state:** Zero Core source imported with full history; application/runtime and security integration not yet implemented or qualified.
