# CP115 — nonce-journal concurrent writer serialization

## Source change

- arcum_nonce_journal_seen() takes flock(LOCK_SH) before validating and
  scanning the journal, so it does not observe another process's in-progress
  append.
- arcum_nonce_journal_commit() takes flock(LOCK_EX) before validating
  size and appending, so independent processes cannot interleave records.
- Every successful append fsyncs both the journal fd and the parent
  runtime directory, including appends to an already-existing journal file.
  This ensures that a later successful writer also completes the directory
  sync if an earlier creator returned failure after the file fsync.

## Qualification

Sixteen independent child processes wait on a shared pipe start gate and then
commit distinct valid digests to the same initially absent journal. The parent
requires every child to exit successfully, the journal size to equal exactly
16 × 65 bytes, and every distinct digest to be found through the production
reader after reopen. The suite also retains new/existing file fsync failure
injection, parent-directory fsync failure injection, and CP112–CP114 crash,
short-write and size-bound cases.

Three consecutive native runs passed.

## Boundary

This proves only same-host local-filesystem process coordination. It does not
claim cross-host locking on NFS/network filesystems, physical power-loss or
controller-cache persistence, provider snapshot rollback protection or a
hardware monotonic anti-rollback floor. A directory-fsync error returns failure
even if the appended bytes remain visible; callers must treat that result as
uncertain and must not assume that the nonce was unused.
