# Zero-Horizon Checkpoint — ZH-CP-051

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Landing branch: integration/mini-horizon-v2-import
CP-049 validated baseline: 9137c0012482972699bd72685fb7754e5249b3e9
Current CP-050/051 work branch: work/zh050-lock-witness-authority

CP-051 implements the CP-047 LOCK/session boundary: the broker now exits the authenticated receive loop after sending the final GATED receipt, then clears the channel and revokes the supervisor session. The owner E2E test attempts a protected PUT on the exact same socket after LOCK and requires transport/channel denial.

Focused validation on the AArch64 era host:
- Affected broker and owner E2E binaries compiled.
- Runner syntax and git diff whitespace checks passed.
- Signed-manifest production broker/owner QEMU TCG guest passed 3/3 fresh boots with the new same-channel denial marker.
- Every boot ended GATED, seal=sealed, key_held=0 and recorded both key-lock and channel-close audit events.
- Compressed serial logs and SHA-256 inventory: zero-core/tests/results/zh050-lock-session-20261220/.

Limitations: the guest path uses the CP-047 test-only outer nested-KVM/Firecracker/jailer bypass and QEMU TCG. This is not native hardware isolation, provider/root confidentiality, hardware attestation or power-loss qualification. Full portable and Mini Horizon suites were not rerun.

SSDB Build 006Z remains open. The pinned SSDB FileWitness is a separate lab audit-file checkpoint, not the Mini Horizon row-level witness custody mechanism and not a production insert-only guarantee. No canonical SSDB code changed.

Remaining priorities:
1. Finish LOCK disconnect/receipt/duplicate/replay/concurrency tests.
2. Implement and independently qualify dynamic kernel supervisor lease expiry/revocation and descendant teardown.
3. Design a canonical SSDB witness publisher/service capability that ordinary grants cannot rewrite or weaken, with rollback and managed restart evidence.
4. Continue durable owner/replay lifecycle, outer-host trust, real Zero-managed Mini Horizon composition and Terminal V4 pilot.

ZH-015 remains PARTIAL; ZH-008 remains BLOCKED; ZH-004 remains BLOCKED. ADR-0001 remains PROPOSED. main remains unchanged. No deployment, service installation, production data mutation or ordinary-host arming occurred.

See history/ZH-CP-051-2026-12-20.md and docs/CP-050-LOCK-AND-SSDB-WITNESS-ACCEPTANCE.md.
