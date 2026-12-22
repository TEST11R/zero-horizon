# CP111 — recovery journal process-crash cutpoints around fsync

**PASS: three consecutive native Linux fault-injection test runs.**

The recovery journal fault test now kills a child process at three exact persistence boundaries, then reopens the journal in the parent process:

1. **After complete `pwrite`, before `fsync`:** the child exits from the wrapped `fsync` call. The next process reads the complete `ARMING` record at generation 7, sequence 2.
2. **After successful file `fsync`, before the caller returns:** the child performs the real `fsync` and exits from the wrapper. The next process reads the complete `ARMED` record at generation 7, sequence 3.
3. **After new journal file `fsync`, before parent-directory `fsync`:** the child creates the first `PREPARING` record, performs the file `fsync`, then exits before the directory `fsync`. The next process reads `PREPARING`, generation 9, sequence 1 in the same running kernel.

The test also confirms that `arcum_seal_recovery_complete(..., owner_proof_verified=0)` rejects with `EACCES`, and retains existing short-pwrite and fsync-error ambiguity checks. All three complete runs pass.

## Scope boundary

These are process-crash/reopen tests on one running Linux kernel. They prove what the next process sees in the page cache/filesystem after process death, not what survives host power loss, controller write-cache loss, filesystem remount after power removal, provider snapshots or hostile rollback. In particular, the file-fsync-before-directory-fsync case is not proof that the new directory entry survives power loss. ZH-015 remains PARTIAL.

## Evidence

- `repeated-test.log`: three complete seal-recovery fault-test runs.
- `source-sha256.txt`: tested binary and exact recovery source/test/checker hashes.
- `SHA256SUMS`: evidence integrity manifest.

Final regression outputs are retained under `regressions/`: Zero Core full/portable, native lifecycle clean test, exact BPF UAPI enum and source-custody checker.
