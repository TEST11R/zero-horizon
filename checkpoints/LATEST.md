# Zero-Horizon Checkpoint — ZH-CP-045

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Integration branch: integration/mini-horizon-v2-import
Consolidation merge: 26c3e56af07c4b233a64a7a8ac08ae3bf5849ee9
Tree: 991c0e882988961586d7731b8adeaad38013f05a

The integration branch now contains CP-040 through CP-044 evidence and the verified Mini Horizon V2 recovery source (commit 4b695ca13139f2f2f20a6a274f5f171b83a5f2e5; tree e70b86ddc8c365dfcb683c0d305d8237aa8aff76). Consolidation was merged through PR #1. The original `main` branch remains unchanged.

Combined-tree validation:
- Mini Horizon V2 `bash components/mini-horizon/ci/check.sh`: PASS (format, strict Clippy, Rust tests, Python template/restart-verifier tests, optimized offline release build).
- Zero Core `make -C zero-core -j2 test-portable`: PASS.
- x86-64 cross-compile `make -C zero-core -j2 BIN=bin-x86 CC=x86_64-linux-gnu-gcc all`: PASS (compile-only).
- BPF command-custody verifier: PASS.
- `git diff --check`: PASS.

Zero-Horizon ZH-013 and ZH-015 remain PARTIAL. Open security gates include normal KVM/Firecracker/jailer production qualification, physical power-loss/reboot testing, host-root-resistant anti-rollback, lease expiry/revocation/owner-death lifecycle, wider high-fan-in/task/namespace teardown stress, native x86-64 hardware-host qualification, additional platform matrices, hardware attestation and independent kernel/BPF review. ZH-004 runtime composition remains gated.

Mini Horizon V2 recovery code is integrated, but provider isolation/lifecycle, actual enrolled SSDB service restart qualification, Auth/AMF/ANP/Zero adapters, Terminal V4 pilot, multi-host federation and release/operations remain open. See [CP-045](history/ZH-CP-045-2026-12-20.md) for the full calibration and exact boundaries.

No deployment, production data mutation, service installation or Zero arming occurred.
