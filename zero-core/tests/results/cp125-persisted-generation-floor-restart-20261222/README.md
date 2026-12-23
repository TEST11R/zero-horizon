# CP125 evidence — persisted generation-floor restoration before lease verification

- **Date:** 2026-12-22
- **Status:** VALIDATED — 3/3 native supervisor-lease handshake runs; ASan+UBSan pass.
- **Journal:** actual production seal-recovery journal reaches ARMED generation 1.
- **Restart simulation:** fresh supervisor authority restores highest_generation from persisted journal generation, as production_recovery_prepare does.
- **Stale proof:** a valid owner-signed lease for generation 1 is rejected without mutating authority.
- **Fresh proof:** a new owner-signed generation-2 lease succeeds and establishes the new authority.
- **Ordering:** only after fresh proof is accepted does the test append RECOVERED generation 1 and PREPARING/ARMING/ARMED generation 2.
- **Retained checks:** exact pid_tgid principal, signed TTL, replay denial, channel-close revocation, absolute handshake deadline and failed-proof authority immutability.
- **Boundary:** same-host software journal restart simulation, not resistance to host-root/provider snapshot rollback or hardware anti-rollback.

See repeated-test.log, sanitizer.log, source-sha256.txt and SHA256SUMS.
