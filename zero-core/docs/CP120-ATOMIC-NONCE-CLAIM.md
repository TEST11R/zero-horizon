# CP120 — atomic durable nonce claim

## Problem

A separate seen() followed later by commit() is not an atomic replay
transaction. Two independent callers could both observe a digest as fresh
before either appends it. The process-local synchronous broker path reduced
that race but did not make the journal API itself safe for independent
callers.

## Implementation

arcum_nonce_journal_claim() opens the journal relative to the already
validated runtime directory descriptor, obtains an exclusive flock, checks
the entire record-aligned journal (including records after a match), rejects
a digest already present, and only then appends the new digest. It fsyncs
both the file and the same anchored parent-directory descriptor before
returning success.

Return values:

- 0: this call durably claimed a previously unseen digest.
- 1: the digest was already present; this call did not append.
- -1: malformed/corrupt journal, capacity violation, I/O error or uncertain
  file/directory synchronization.

The older seen() and commit() APIs remain available for inspection and
fault-fixture construction. Callers performing replay admission must use
claim(), not a seen()+commit() pair.

## Broker integration

The broker retains nonce_seen() as an early replay reject before decrypting
a wrapper. After successful owner-wrapper decryption and provisional DEK
creation, it calls nonce_claim() as the authoritative admission. A losing
claimant wipes the provisional 32-byte DEK and returns ERR replay; it does
not set the global key-held state. Storage uncertainty remains fatal/closed.

## Qualification

Sixteen child processes wait behind one pipe start gate and claim the same
digest simultaneously: exactly one returns 0, fifteen return 1, and the
journal contains one complete record. A second 16-process race uses unique
digests and all sixteen succeed. Claim-specific file-fsync and directory-fsync
failures return -1, and retry observes the digest as consumed. Process exits
at the write-before-fsync, file-fsync-before-return and file-fsync-before-
directory-fsync cutpoints all leave the reopened journal conservatively
detecting the digest. Corrupt journal prefixes and capacity violations are
rejected. Normal tests pass 3/3 and both focused binaries pass ASan+UBSan.

## Remaining broker boundary

The atomic journal claim does not make the current shared protected DEK,
channel object, or request buffers safe for simultaneous broker handlers.
The production broker remains synchronous until those objects become
per-connection and end-to-end simultaneous authenticated-client tests qualify
the new design.

## Durability boundary

This is same-host local-filesystem locking/fsync and process-death/reopen
evidence. It does not demonstrate physical power removal, controller-cache
loss, provider snapshot rollback resistance, or a hardware monotonic
anti-rollback floor.
