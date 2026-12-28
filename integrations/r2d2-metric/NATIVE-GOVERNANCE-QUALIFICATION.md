# Native durable metric governance — 2026-12-28

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Canonical R2D2 ace36445dd685824a13064638680428374123f7d; Zero Horizon baseline 2063d335587e8a979ae89a57b9cb9893bef77719. Native store uses the existing AMF SSDB table binding with an explicitly enrolled dedicated table; opening never creates the table or issues grants. Owner provisioning is insert-only. Exact versioned compare-put and current readback use the existing native atomic mutation, with an 8192-byte record bound and no ambiguous-write retry.

Actual ARM64 Rust 1.89 local release tests and strict all-target Clippy passed. The pinned native SSDB executable ran three independent phases, including two clean SSDB service restarts, disposable owner grant and synthetic samples:
- prepare: real deterministic mean 5, Cargo 0001, version 3, stale CAS refused, 1876-byte record.
- resume after restart: replay refused without mutation, real mean 3, Cargo 0017, version 6 after explicit revocation, 3162-byte record before revocation.
- revoke after second restart: existing grant and missing grant denied, exact stored version and bytes unchanged.
All three actual tests passed (1.25s, 1.81s, 0.35s), native restart script exit 0.

No live services, production signing, or hardware anti-rollback claimed. Startup integration still must consume the current independently provisioned authority, exact signed descriptor, live user/destination grants and existing runtime.

The existing signed native single-node metric regression also passed (13.94s), and the combined AMF external-auth/R2D2 release suite and strict all-target Clippy passed (8 tests, 4 opt-in ignored).
