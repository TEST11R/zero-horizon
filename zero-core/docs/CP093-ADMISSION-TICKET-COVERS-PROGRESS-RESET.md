# CP093 — admission ticket covers reaper-progress reset

## Why this follow-up was necessary

CP091 corrected stale slot-scoped progress inheritance by resetting a reused
workload slot to UNTOUCHED in task_alloc. Review found the reset was initially
before the admission CLOSED/in-flight CAS. If Guardian close raced between
that reset and the CAS, close could observe no in-flight ticket while the
fork path was still changing the progress map.

## Corrected ordering

The task_alloc BPF program now:
1. validates the parent and reserves the exact bounded inventory slot;
2. atomically increments the admission in-flight count unless CLOSED;
3. looks up the exact slot in the reaper-progress map;
4. writes UNTOUCHED;
5. publishes the child TASK_STORAGE and pending identity while retaining the
   same in-flight ticket until sched_process_fork or task_free completes.

If the progress map lookup fails, the program branches to the existing
allocation-release label, atomically subtracts the in-flight ticket, and
returns failure. This prevents a stranded in-flight count. The source-custody
checker requires this exact source order and release edge.

## Qualification

Three fresh AArch64 Oracle Linux 7.0.0-1017 QEMU TCG Guardian-backed guest runs
pass with slot 63 pre-seeded to ACCEPTED. Each resets the slot after admission,
kills the primary Guardian, then verifies the standby Guardian reaps both
protected members (258 callbacks; two matched/signalled; zero failures).

The complete Zero Core portable suite, 13-scenario native lifecycle suite,
10 additional lifecycle repeats, exact 36-command BPF UAPI enum check, source
custody checker, shell syntax checks and Mini Horizon full CI pass.

Evidence: zero-core/tests/results/cp093-admission-ticket-progress-reset-20261222/.

## Qualification boundary

A direct Guardian-backed userfaultfd test holding task_alloc specifically
between the admission CAS and the progress reset while Guardian close runs
was not completed. The older held-fork fixture does not enroll the current
production Guardian pair and is not accepted by today's ARM preconditions. No
Guardian enforcement bypass was added. Consequently, CP093 validates source
ordering, the fail-closed ticket-release path and stale-slot behavior in the
existing Guardian-backed guest, but the exact close-during-reset interleaving
still needs a dedicated Guardian-backed fault-injection guest test.

This is not real reboot reconstruction, provider anti-rollback, physical
power-loss, native hardware/KVM/Firecracker/jailer, or independent security
review. ZH-015 and the overall Zero Horizon release remain PARTIAL.
