# Latest Zero Horizon checkpoint

**ZH-T090 — 2026-12-27**

[Open checkpoint](ZH-T090-2026-12-27.md)

Status: PARTIAL / NOT RELEASE. The canonical Zero Core `sudo make -j2 test` target exits 0 on ERA/AArch64: 147 PASS markers, with core-dump inspection and x86-64-only red-team probes explicitly BLOCKED and the root-only mode-0400 test separately passed as the non-root service account. BPF custody verifier, portable C suite and authenticated lab STATUS/handshake passed. Test harness now creates private 0700 runtime directories, never weakens nonce-journal checks, and reports platform-specific blocks honestly. Production owner proxy, measured D4 boot, KVM/Firecracker/jailer, power-loss/provider/off-host recovery, independent security review, canonical services, Terminal browser E2E and release sign-off remain open.

## Previous checkpoint

**ZH-T089 — 2026-12-27**

[Open checkpoint](ZH-T089-2026-12-27.md)
