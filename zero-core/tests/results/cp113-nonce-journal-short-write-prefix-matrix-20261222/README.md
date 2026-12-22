# CP113 evidence — nonce journal short-write prefix matrix

- **Date:** 2026-12-22
- **Status:** VALIDATED — all 64 prefixes in three consecutive native Linux runs.
- **Record format:** fixed 65 bytes (64 lowercase hex bytes plus newline).
- **Method:** GNU ld write wrapper writes exactly 1, 2, …, 64 bytes into separate fresh runtime journals, then returns the resulting short count to the production commit path.
- **Assertions:** each commit returns failure; production reopen rejects each incomplete journal instead of treating the nonce as unseen; subsequent commit refuses to append.
- **Verdict:** PASS for fail-closed handling of every non-empty incomplete record prefix.
- **Boundary:** no automatic journal repair, physical power-loss, controller-cache-loss, host/provider rollback resistance or hardware anti-rollback claim.

See matrix.txt, repeated-test.log, source-sha256.txt, SHA256SUMS and full-regression logs under regressions/.
