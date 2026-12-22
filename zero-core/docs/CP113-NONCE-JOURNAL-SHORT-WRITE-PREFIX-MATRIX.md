# CP113 — nonce journal short-write prefix matrix

## Scope

Nonce records are fixed at 65 bytes: 64 lowercase hexadecimal characters and
one newline. A short write must never be reported as a successful nonce commit,
and a truncated record must never be interpreted as an absent/unseen nonce.

## Qualified cases

For every proper non-empty prefix length 1 through 64, the focused native test
intercepts the production append and writes exactly that many bytes to a fresh
private runtime journal. It then requires:

1. arcum_nonce_journal_commit() returns failure;
2. arcum_nonce_journal_seen() rejects the journal as malformed (not unseen);
3. a subsequent commit also fails closed against the malformed journal.

All 64 prefix cases pass in each of three consecutive test executions. Existing
nonce-journal fsync-error and CP112 process-crash cutpoints remain in the same
test binary and pass.

## Boundary

This is a fail-closed availability result: a partial append leaves the journal
malformed and blocks later commits until an owner-controlled recovery procedure
is performed. CP113 does not implement automatic repair, establish physical
power-loss durability, protect against host-root deletion/rollback, or supply a
hardware monotonic anti-rollback floor. ZH-015 and overall Zero Horizon remain
PARTIAL.
