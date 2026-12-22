# CP112 evidence — nonce journal process-crash cutpoints

- **Date:** 2026-12-22
- **Status:** VALIDATED — three consecutive native Linux runs.
- **Test:** zero-core/bin/arcum-nonce-journal-fault-test
- **Cutpoints:** complete append before file fsync; existing-file fsync completes before caller return; new-file fsync completes before parent-directory fsync.
- **Recovery assertion:** after child exit, the parent reopens each journal through arcum_nonce_journal_seen() and detects the exact digest. The test also retains normal new/existing journal sync-count assertions and injected file/directory fsync failure rejection.
- **Verdict:** PASS for the named process-crash/reopen cases in the same running kernel.
- **Boundary:** no physical power-loss, controller-cache-loss, parent-directory durability after power removal, provider rollback resistance or hardware anti-rollback claim.

See matrix.txt, repeated-test.log, source-sha256.txt, SHA256SUMS and the full-regression logs under regressions/.
