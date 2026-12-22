# CP117 — nonce-journal FIFO nonblocking rejection

## Change

Both journal opens now use O_NONBLOCK before fstat checks the resulting
descriptor. Regular files ignore this flag; a FIFO cannot make the reader
wait indefinitely for a writer, and a write-only FIFO without a reader is
rejected immediately. The existing regular-file, ownership, link-count,
permissions and size checks remain in force.

## Qualification

The production nonce-journal integrity test removes the regular journal,
creates a FIFO at the same path, and calls both seen() and commit() without
starting a reader/writer peer. Both return failure. Three consecutive
executions under a 10-second timeout pass.

## Boundary

This tests FIFO path substitution only. It does not claim all special-device
drivers are harmless to open, nor does it protect against host-root denial of
service or rollback of the runtime directory.
