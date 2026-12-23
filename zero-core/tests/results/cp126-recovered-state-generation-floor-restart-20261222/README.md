# CP126 evidence — restart from RECOVERED before next supervisor lease

- **Date:** 2026-12-22
- **Status:** VALIDATED — 3/3 combined handshake/journal runs; ASan+UBSan pass.
- **Prior state:** generation 1 is durably RECOVERED.
- **Restart:** fresh lease authority restores highest_generation=1; recovery startup appends PREPARING generation 2.
- **Replay:** valid owner-signed generation-1 lease is rejected without mutating authority.
- **Fresh proof:** new owner-signed generation-2 lease is accepted.
- **Ordering:** generation 2 only advances to ARMING/ARMED after the fresh lease succeeds.
- **Companion coverage:** CP125 covers restart from interrupted ARMED generation 1, requiring fresh owner proof to close it.
- **Boundary:** local journal restart simulation, not host/provider snapshot rollback, power-loss/controller-cache durability or hardware anti-rollback.

See repeated-test.log, sanitizer.log, source-sha256.txt and SHA256SUMS.
