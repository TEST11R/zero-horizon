# CP127 — seal-recovery parent-directory fsync failure qualification

## Durability boundary

The first seal-recovery journal record has two synchronization steps: fsync
of the record file and fsync of the parent runtime directory. A successful
file fsync followed by a failed directory fsync is an ambiguous first-record
outcome: the record bytes may be visible even though the directory entry's
crash durability has not been established. The caller must return failure
and restart must read the state conservatively rather than assume no record
was written.

## Injection and expected recovery

The test wrapper counts fsync calls. For a new journal's first PREPARING
record it allows call 1 (journal file) to succeed, then injects EIO on call 2
(parent directory). The API returns failure, but the complete PREPARING
record is visible after reopen. Completion with verified=0 returns EACCES.
Only after the test supplies the fresh-owner-proof result does the journal
advance generation 11 to RECOVERED, begin generation 12, then reach ARMING
and ARMED.

Three native runs pass, and the ASan+UBSan fault-test binary passes. Existing
short-write, file-fsync error, process-exit-before-file-fsync,
process-exit-after-file-fsync-before-directory-fsync, owner-proof gate,
transition and CRC cases remain active.

## Boundary

This proves the code's response to a returned directory-fsync error and
same-kernel reopen. It does not simulate physical power removal, controller
cache loss, provider snapshots or hardware monotonic anti-rollback.
