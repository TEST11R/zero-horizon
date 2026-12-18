# Zero-Horizon Checkpoint — ZH-CP-001

**Date:** 2026-12-18
**Workspace:** /data/zero-horizon
**Branch:** integration/mini-horizon-v2-import
**ZH-001 inventory/ADR commit:** cc77be6f95fb34ac925d94eec4e30e2573840376
**Pinned Arcum Zero source:** 8a64fd0e32a9c4b662737024da987b9be4aecc66
**Stage:** **PARTIAL — upstream Arcum Zero source inventory and trust-boundary assessment complete; local checkout/build still blocked.**

## Completed in this checkpoint

- Re-verified the shared Zero-Horizon branch at the beginning of work: local and remote HEAD were both a908c4ffb79366e4188cfcd5c6f1b58df6b84454; worktree was clean.
- Inspected the private Arcum Zero repository TEST11R/arcum-zero at exact main commit 8a64fd0e32a9c4b662737024da987b9be4aecc66.
- Verified its complete Git tree metadata: 383 tracked files, 2,080,105 bytes; 36 C source files, 64 test files, 19 scripts, 5 docs, 3 enforcement files and 252 tryout/evidence files.
- Read the pinned Arcum Zero README, architecture, arming, threat model, host-trust gates, Makefile, C header, broker/owner/seal/probe code and test runner sections.
- Confirmed the Arcum Zero project is a C11 broker/owner/guest-security project. Its broker holds the encrypted-volume DEK in secret memory and exposes a production owner/broker authenticated AF_UNIX protocol.
- Confirmed production startup currently calls arcum_seal_add_pid(getpid()) for the broker before arcum_seal_arm(); no Mini Horizon runtime process lifecycle is present in the inspected daemon.
- Confirmed Mini Horizon V2 currently offers an in-process Rust LocalRuntime / LocalClient boundary and no generic HTTP/WebSocket/MCP/browser transport. It is not currently wired to Zero Core.
- Drafted a proposed Zero ↔ Mini Horizon trust-boundary ADR. The key recommendation is to keep Mini Horizon out of the cryptographic broker address space and require a Zero-owned protected runtime boundary and separately reviewed typed app transport.
- Generated a dedicated SSH deploy key on era for read-only access to TEST11R/arcum-zero. Its public key is in the continuation handoff; the private key remains on the host.
- Checked local tool availability: GCC 13.3.0, GNU Make 4.3, OpenSSL/libcrypto 3.0.13, Git 2.43.0. This is environment preflight only; the upstream Arcum Zero source has not yet been built.

## Evidence and non-claims

- Source inventory was read from the exact pinned GitHub tree and selected file contents. This is not a local Arcum Zero checkout.
- No Arcum Zero source files have been copied into zero-core/ yet.
- No make, make test-portable, C build, broker execution, arming, or production service change was performed for Arcum Zero.
- The upstream latest inspected security record is T-124 / 8a64fd0e32a9c4b662737024da987b9be4aecc66: **PARTIAL, not a security PASS**. It records host-RAM visibility and other residual risks; cited guest verifiers exit 77.
- The import is blocked on adding the generated read-only public key to the private upstream repo's Deploy Keys. Do not enable write access for this key.

## Decisions recorded

1. Arcum Zero remains security authority and parent product.
2. Mini Horizon V2 is the embedded local application/capability runtime, subordinate to Zero.
3. Do not load Mini Horizon or third-party provider code into the cryptographic broker process.
4. Do not call an unsealed sidecar protected. Zero must qualify protected-process admission and lifecycle first.
5. Do not reuse the broker owner socket or legacy RPC as the Mini Horizon app API.
6. Arcum Horizon remains a separate standalone project. Its future adapter is optional and out of scope for the current Zero core import.

See:
- [Arcum Zero source inventory](../docs/ARCUM-ZERO-SOURCE-INVENTORY.md)
- [Proposed ADR-0001](../docs/ADR-0001-ZERO-MINI-HORIZON-INTEGRATION.md)

## Outstanding / blockers

- Read-only deploy key must be added to TEST11R/arcum-zero. A live SSH authentication check still returns Permission denied (publickey).
- Clone exact source commit locally; verify origin, branch, ancestry, clean worktree and file hashes.
- Run the upstream non-destructive make test-portable baseline.
- Import source history-preservingly under zero-core/.
- Review multi-process sealing and process-admission behavior in exact source and disposable tests.
- Design and implement the Zero-owned Mini Horizon supervisor/typed adapter only after the protected-process boundary is proven.
- App Template's supported transport and Python capability invocation remain open.
- Provider isolation, production Auth/AMF, SSDB recovery and Terminal V4 pilot remain open/gated.

## Next checkpoint — ZH-CP-002

**Objective:** complete the pinned local Arcum Zero checkout/import and establish a reproducible upstream test baseline.

Acceptance criteria:
1. Add the read-only key to the upstream private repo and clone without modifying upstream.
2. Verify local HEAD equals 8a64fd0e32a9c4b662737024da987b9be4aecc66 (or record any upstream advance and explicitly choose the new SHA).
3. Verify clean worktree, source tree count, Makefile and test scripts.
4. Run make test-portable on the local checkout. Record toolchain/dependencies, exact exit, pass/fail counts and blockers.
5. Keep destructive QEMU guest BPF harnesses unexecuted on this ordinary development host.
6. Create the provenance-preserving zero-core/ source import with the original history; upstream remains untouched.
7. Review ADR-0001 before changing Zero's arming or process lifecycle.

**Next milestone:** ZH-001 completion, then ZH-002.
