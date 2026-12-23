# CP127 evidence — seal-recovery parent-directory fsync failure

- **Date:** 2026-12-22
- **Status:** VALIDATED — 3/3 native fault-test runs; ASan+UBSan pass.
- **Injection:** fsync call 1 (journal file) succeeds; fsync call 2 (parent runtime directory) returns EIO.
- **Observed:** recovery begin returns failure, but the complete PREPARING generation-11 record is visible after reopen.
- **Fail-closed:** recovery completion without verified owner proof returns EACCES.
- **Recovery:** with verified proof, generation 11 becomes RECOVERED and generation 12 advances to ARMED.
- **Retained faults:** short pwrite, file-fsync error, process death before file fsync, death after file fsync before parent fsync, malformed state/CRC and invalid transitions.
- **Boundary:** injected fsync and same-kernel reopen only; not physical power loss, cache loss or provider/hardware anti-rollback.

See repeated-test.log, sanitizer.log, source-sha256.txt and SHA256SUMS.
