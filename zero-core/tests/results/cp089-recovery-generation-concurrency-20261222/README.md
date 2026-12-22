# CP089 — concurrent recovery generation serialization

Date: 2026-12-22
Branch: work/cp089-recovery-generation-concurrency-20261222

## Scope

The recovery journal uses an exclusive flock while validating and appending a
state transition. CP089 adds a process-level race test for independent broker
startup contenders.

For each of five rounds, 16 child processes are released from a shared pipe
barrier and concurrently attempt to transition the same recovered generation-1
journal into generation 2 PREPARING. The test records each result and errno.
Exactly one process must append generation 2; the other 15 must fail with
EINVAL because the journal has already advanced to PREPARING. The parent
then verifies the complete durable chain, advances generation 2 through
ARMING and ARMED, and confirms a duplicate generation-2 start is rejected.

## Validation

- Five independent rounds × 16 concurrent process starts = 80 attempts.
- Five winners, one per round.
- 75 losing attempts rejected specifically with EINVAL.
- Final journal readback after each race: PREPARING, generation 2, sequence 5.
- Generation 2 advances normally through ARMING and ARMED after the race.
- make -C zero-core -j2 all test-portable: PASS.
- make -C integration/zero-process-lifecycle clean test: PASS (14 native lifecycle scenarios).
- Exact 36-command BPF UAPI enum source check: PASS.
- Python source-custody checker compile and production guest runner shell syntax: PASS.
- git diff --check: PASS.

## Boundary

This is a local multi-process serialization and journal-transition test. It
does not create an independent monotonic trust anchor and cannot prevent a
host-root/provider adversary from restoring an older, internally valid journal
snapshot. It does not qualify physical power loss, device flush semantics,
real reboot, hardware-backed monotonic counters, native KVM/Firecracker/jailer,
or an independent kernel/BPF/LSM review. The external anti-rollback trust
anchor remains unimplemented and ZH-015 remains PARTIAL.
