# CP124 evidence — seal-recovery journal nonblocking FIFO refusal

- **Date:** 2026-12-22
- **Status:** VALIDATED — 3/3 native test runs; ASan+UBSan pass.
- **Change:** seal-recovery journal openat includes O_NONBLOCK while retaining O_NOFOLLOW and subsequent regular-file validation.
- **Special-file test:** FIFO substituted at the recovery journal path; read and begin both reject without a peer or blocking.
- **Retained tests:** five 16-process start races; one durable generation-2 winner per race; 75 expected conflicts; owner-proof requirement; generation rollover; Guardian-loss terminal transition; CRC/sequence/transition tampering; truncated record; hardlink; mode denial.
- **Verdict:** PASS for FIFO substitution and named local recovery-journal invariants.
- **Boundary:** no general special-device guarantee, hostile host-root protection, physical power-loss/controller-cache durability or hardware anti-rollback.

See repeated-test.log, sanitizer.log, source-sha256.txt and SHA256SUMS.
