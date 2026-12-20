# Zero-Horizon Checkpoint — ZH-CP-049

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Landing branch: integration/mini-horizon-v2-import
Baseline HEAD: 9137c0012482972699bd72685fb7754e5249b3e9
Baseline tree: 2a1270bfecb15f38f032769ad732bc45e4593687

CP-049 rebuilds the actual remaining-work inventory from the merged code and evidence. It is a planning/status checkpoint, not a source-security completion.

Current tests:
- Mini Horizon V2 current merged source: 151 Rust tests passed, 1 ignored; 12 template tests and 8 SSDB restart-evidence verifier tests passed; format, strict Clippy and optimized locked offline release passed using Rust/Cargo 1.85.0.
- Zero Core all build and portable suite passed on CP-047 source; no Zero Core source changed by CP-048/049.
- x86-64 cross-compile passed; CP-044 separately records six x86-64 QEMU TCG guest boots.
- CP-047 broker/owner signed-manifest + authenticated PUT/GET/LOCK scenario passed 3/3 fresh AArch64 QEMU TCG boots. Each ended GATED, seal=sealed, key_held=0.
- Prior disposable local Linux Bubblewrap/isolated-peer and pinned SSDB service fixtures have passes, but no production provider activation or canonical managed SSDB/V2 restart acceptance.

The highest-priority remaining work is:
1. CP-047 LOCK/session semantics review and negative same-channel-after-LOCK test.
2. ZH-015 kernel-side supervisor lease expiry/revocation and already-admitted descendant/group teardown.
3. Durable owner/replay lifecycle, host-root/provider-resistant anti-rollback and physical power-loss/reboot qualification.
4. Normal production KVM/Firecracker/jailer qualification and hardware attestation if host-root confidentiality is required.
5. Approve ADR-0001 and implement the Zero-managed separate Mini Horizon runtime/typed IPC.
6. Complete V2 provider activation/isolation, canonical Auth/AMF, canonical SSDB witness/service/restart recovery, Python/general typed SDK transport, actual Terminal V4 pilot and release operations.

See [the CP-049 replan](history/ZH-CP-049-2026-12-20.md) and [the full remaining-work plan](../docs/REMAINING-WORK-PLAN.md) for the workstream matrix, evidence boundaries, dependencies and acceptance criteria. Top-level MILESTONES.md and components/mini-horizon/ROADMAP.md are refreshed at CP-049.

Important: integration completeness and green local CI do not imply production readiness. ZH-013 and ZH-015 remain PARTIAL; ZH-004 is BLOCKED. ADR-0001 remains PROPOSED. main remains intentionally unchanged. No deployment, production data mutation, service installation, ordinary-host Zero arming or main promotion occurred.
