# CP115 evidence — nonce journal concurrent writer serialization

- **Date:** 2026-12-22
- **Status:** VALIDATED — 16 process writers, three consecutive native Linux runs.
- **Locking:** readers use shared flock; writers use exclusive flock.
- **Durability path:** every successful commit fsyncs the journal and the parent runtime directory.
- **Concurrency:** 16 forked children wait behind one pipe start gate and then commit unique digests to one initially absent journal.
- **Assertions:** every child succeeds; the final file contains exactly 16 × 65 bytes; the production reader detects all 16 digests after reopen.
- **Faults retained:** file-fsync and directory-fsync failures refuse success; CP112 process-crash cutpoints, CP113 every incomplete record prefix and CP114 maximum-size boundary remain green.
- **Verdict:** PASS for the named same-host process concurrency and local-filesystem fsync cases.
- **Boundary:** no multi-host/network-filesystem lock claim, physical power-loss, controller-cache-loss or provider/hardware anti-rollback claim.

See matrix.txt, repeated-test.log, source-sha256.txt, SHA256SUMS and full-regression logs under regressions/.
