# Zero Horizon Current Checkpoint — ZH-T076

**Date:** 2026-12-26 IST
**Repository:** TEST11R/zero-horizon
**Engineering branch:** `work/zh052-three-axis-mode`
**Local proxy source/test commit:** `812b2416438a58a94e4836090eb2412fc6142d67`
**Published GitHub proxy source/test commit:** `74478250c80ee4c1a4cd99724af8d44c15cc45dc`
**Verified proxy source/test tree:** `ee454e0e10f4011c6c5c19bb96eff98b62723d90` (local and remote identical at source-fix publication)
**Checkpoint detail:** [ZH-T076 Terminal TLS proxy reset resilience](ZH-T076-2026-12-26.md)
**Previous checkpoint:** [ZH-T075 (2026-12-24)](history/ZH-T075-2026-12-24.md)

## Current result

The live Terminal V4 User/Admin TLS proxy crash on client TLS reset is fixed and deployed on `era`. Both User 39444 and Admin 39445 return HTTP 200; five abortive TLS-reset cycles across both ports retained both listeners. Only `zero-horizon-terminal-v4.service` was restarted; `NRestarts=0`.

The updated proxy catches connection-local `ssl.SSLError` and `OSError` during TLS negotiation, while preserving fail-closed supervision for an actual listener exit.

The complete pinned Rust 1.85 Zero Workload/Mini Horizon CI passed after this change (exit 0), including **19/19** integrated Terminal installer, Panel and proxy tests. The separate Zero Core full build and portable regression suite also passed on era through the recorded CP150 test set. These results are local source/portable validation, not live Zero OS or physical hardware qualification. See the linked ZH-T076 evidence for exact commands, SHA-256 values, rollback path and limitations.

## Remaining product/security gates

- Authenticated browser E2E (Gateway account owner must first accept the updated Terms of Use and Privacy Policy).
- Terminal V4 application enrollment, canonical Auth/SSDB/provider grants and independently closed harmless read.
- Canonical SSDB GRID, Arcum Auth, AMF and ANP service integration under their own release/qualification gates.
- Zero OS 21C live kernel boot, native KVM/Firecracker/jailer, TPM/provider anti-rollback and power-loss qualification.
- Protected Mini Horizon process composition, Guardian mid-reaper/dual-failure recovery, durable anti-rollback and independent kernel/LSM/BPF security review.
- Signed release packages, upgrade/rollback, off-host recovery and owner release sign-off.

**Overall Zero Horizon remains PARTIAL / NOT RELEASE.** The live TLS transport fix does not imply a Terminal pilot, Zero OS security qualification or production acceptance. Keep external CP167 and local ZH-CP checkpoint streams separate from ZH-T checkpoints.
