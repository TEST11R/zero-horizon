# CP117 evidence — nonce-journal FIFO nonblocking guard

- **Date:** 2026-12-22
- **Status:** VALIDATED — three consecutive runs under a 10-second guard.
- **Change:** reader and writer journal opens include O_NONBLOCK; regular-file validation still rejects the FIFO.
- **Test:** replace the journal pathname with a FIFO, invoke seen() and commit() without a peer.
- **Assertions:** both APIs return failure immediately; no peer is needed and the test completes under timeout.
- **Verdict:** PASS for the FIFO substitution case.
- **Boundary:** no claim for arbitrary device drivers, host-root denial of service or runtime-directory anti-rollback.

See matrix.txt, repeated-test.log, sanitizer.log, source-sha256.txt and SHA256SUMS.
