# CP111 — recovery journal process-crash cutpoints around fsync

- Date: 2026-12-22
- Status: VALIDATED, three consecutive native Linux fault-injection runs.

The seal-recovery fault test kills a child process at three journal persistence cutpoints and reopens the journal from the parent:

1. After a complete `pwrite` but before `fsync`: the next process reads the complete `ARMING` record, generation 7, sequence 2.
2. After successful file `fsync` but before the caller returns: the next process reads the complete `ARMED` record, generation 7, sequence 3.
3. For a newly created journal, after file `fsync` but before parent-directory `fsync`: the next process reads `PREPARING`, generation 9, sequence 1 in the same running kernel.

The test also verifies `arcum_seal_recovery_complete(..., 0)` rejects with `EACCES`, and preserves the existing short-pwrite and fsync-error ambiguity tests. All three consecutive runs pass.

Evidence: `zero-core/tests/results/cp111-recovery-journal-process-crash-cutpoints-20261222/`.

Boundary: process death/reopen within one running kernel is not host power-loss or controller-cache-loss evidence. The new-file case explicitly stops before parent-directory `fsync`, so it does not prove the directory entry survives power removal. Other nonce-journal and recovery cutpoints, physical power-loss, provider snapshot rollback and independent kernel/BPF/LSM review remain open. ZH-015 remains PARTIAL.
