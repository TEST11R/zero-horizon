# Zero-Horizon Checkpoint — ZH-CP-047

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Branch: work/zh047-owner-lease-lifecycle
Integration base: integration/mini-horizon-v2-import (CP-046 consolidated and merged)

CP-047 adds per-channel owner session revocation on socket close and a 300-second monotonic inactivity lease for the held data key. The broker now supports authenticated LOCK, which wipes the held key and returns to GATED without unsealing BPF.

Validation:
- Broker, test-broker, owner, owner-e2e and key-lease test binaries compile; final Zero Core all build and portable suite pass.\n- Final x86-64 cross-compile passes (compile-only).
- Owner key-lease unit tests pass: expiry boundary, refresh, monotonic generation, stale-generation denial, revoke/idempotence, overflow and zero-TTL rejection.
- Supervisor lease handshake integration passes: channel-close revocation, retained replay floor, stale replay denial and higher-generation reconnect.
- BPF command-custody verifier and QEMU runner shell syntax pass.
- Three fresh Oracle 7.0.0-1017 AArch64 QEMU TCG production-broker/owner signed-manifest runs pass. Each includes real authenticated PUT/GET followed by same-channel owner LOCK; each verifies final state GATED, key_held=0, seal=sealed, plus lock and channel-revoke audit events.

See CP-047 (history/ZH-CP-047-2026-12-20.md) and docs/OWNER-KEY-LEASE-LIFECYCLE.md for implementation, evidence and limitations.

Important limitation: the BPF TASK_STORAGE supervisor admission map remains frozen after arm. CP-047 revokes the current userspace owner channel and wipes the held key, but does not dynamically revoke/expire the frozen supervisor record or existing descendants. This, durable restart/owner-death lifecycle, trusted host-root anti-rollback, physical power-loss tests, normal production KVM/Firecracker/jailer qualification, hardware attestation and independent kernel/BPF review remain open. ZH-013 and ZH-015 remain PARTIAL; ZH-004 remains gated.

No deployment, production data mutation, service installation or Zero arming occurred.
