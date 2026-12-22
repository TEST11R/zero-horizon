# CP120 evidence — atomic durable nonce claim

- **Date:** 2026-12-22
- **Status:** VALIDATED — three normal native runs; ASan+UBSan on both focused binaries.
- **API:** arcum_nonce_journal_claim() returns 0 for newly claimed, 1 for replay, -1 for uncertainty.
- **Atomicity:** full journal scan, duplicate decision, append and both fsyncs occur under one exclusive flock.
- **Broker:** an early seen() check remains a fast reject; post-decryption claim() is authoritative. Duplicate claimant wipes provisional DEK and returns replay.
- **Same-nonce race:** 16 processes, exactly one winner, 15 duplicates, exactly one 65-byte record.
- **Unique-nonce race:** 16 processes, 16 successful durable claims.
- **Failure cases:** file-fsync and directory-fsync errors; process crash before file fsync, after file fsync and before directory fsync; malformed record prefixes; capacity edge; invalid caller lengths; symlink/FIFO/private-dir custody.
- **Verdict:** PASS for atomic local-filesystem nonce claim under same-host process contention.
- **Boundary:** broker shared global key/channel state is still not parallel-safe; no physical power-loss/controller-cache or provider/hardware anti-rollback qualification.

The actual owner-signed broker UNLOCK path was also exercised in a disposable lab: it returned OK state=KEY_HELD, a captured request replay returned ERR replay, and the broker remained alive. Zero Core portable tests and the lab broker/owner auth target passed. The lifecycle prototype suite, 36-command BPF UAPI check, Mini Horizon CI and separate recovered-client process test passed. The monolithic zero-core make test stopped at the host owner self-test (socket=BAD, LSM self-check); it is recorded as a host blocker, not passed. See matrix.txt, repeated-test.log, sanitizer logs, source-sha256.txt, SHA256SUMS and full regression logs.
