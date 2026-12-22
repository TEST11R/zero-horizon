# CP114 evidence — nonce journal capacity boundary

- **Date:** 2026-12-22
- **Status:** VALIDATED — both capacity edges in three consecutive native Linux runs.
- **Maximum:** 8 MiB (8,388,608 bytes); fixed record: 65 bytes.
- **Lower edge:** 8,388,575-byte record-aligned valid file is accepted by the production reader; the next commit fails without changing file size.
- **Upper edge:** one more valid record creates an aligned file above 8 MiB; production reader and writer both reject it.
- **Verdict:** PASS for the configured journal-size bound.
- **Boundary:** no compaction/rotation/full-journal recovery, physical power-loss, controller-cache-loss or provider/hardware anti-rollback claim.

See matrix.txt, repeated-test.log, source-sha256.txt, SHA256SUMS and full-regression logs under regressions/.
