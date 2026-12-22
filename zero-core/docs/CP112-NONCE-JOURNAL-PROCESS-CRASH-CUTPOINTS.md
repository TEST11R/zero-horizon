# CP112 — nonce journal process-crash cutpoints

## Scope

The nonce journal must not silently lose replay history when its writer process
dies at the append/fsync boundaries. The focused fault test uses linker wrappers
around write(2) and fsync(2) and a forked child that exits at deterministic
cutpoints. The parent then reopens the journal using the production
arcum_nonce_journal_seen() reader and requires the exact digest to be detected.

## Qualified cutpoints

1. Existing journal: child exits immediately after a complete 65-byte record
   write and before file fsync. A new process reopens the journal and sees
   both the seed and appended digest.
2. Existing journal: child exits after successful file fsync and before the
   commit function returns. A new process sees the digest.
3. New journal file: child exits after successful file fsync and before the
   parent-directory fsync. In the same running kernel, a new process sees
   the directory entry and digest.

The previous data-fsync and parent-directory-fsync error-injection checks are
retained. Three consecutive executions passed, and the regression is included
in the source-custody checker and standard test-portable target.

## Boundary

These are process-death/reopen tests while the same kernel and filesystem remain
running. They do not prove persistence through host power removal, controller
write-cache loss, filesystem/device reorderings under power failure, provider
snapshot rollback, or malicious host-root deletion/rollback. A successful
seen() result after process death is not a hardware-backed anti-rollback
floor. CP112 is a validated software regression slice; ZH-015 and overall Zero
Horizon remain PARTIAL.
