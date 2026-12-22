# CP089 — recovery generation concurrency

## Contract

Two or more independent broker starts must not both create the same next
recovery generation. Journal state validation and transition append must be
serialized as one exclusive operation. A loser must observe the already
committed transition and fail as a state conflict, rather than silently
appending another PREPARING record.

## Implementation

The portable recovery test creates a valid generation-1 RECOVERED journal,
then starts 16 independent processes behind a shared pipe barrier. Every
process calls arcum_seal_recovery_begin(..., 2) concurrently. Each result
includes the returned status and errno. The parent requires exactly one
success and 15 EINVAL conflicts, verifies PREPARING/generation 2/sequence 5,
then proves the winning generation can progress to ARMING and ARMED.

Five independent rounds run in the test suite (80 contenders total).

## Acceptance

- 5/5 races passed.
- 5/5 races had exactly one winner.
- 75/75 losing attempts returned the expected EINVAL transition conflict.
- Full Zero Core build/portable suite passed.
- Native Zero process-lifecycle suite passed.
- Exact 36-command BPF UAPI enum check passed.

Evidence: zero-core/tests/results/cp089-recovery-generation-concurrency-20261222/.

## Boundary

CP089 proves local process-level transition serialization. It does not provide
host-root-resistant anti-rollback. The journal remains local storage: an
attacker able to restore an older valid copy can still roll it back. A reviewed
hardware-backed monotonic anchor or independent remote trust service, plus
physical power-loss and real reboot qualification, is still required before
claiming anti-rollback.
