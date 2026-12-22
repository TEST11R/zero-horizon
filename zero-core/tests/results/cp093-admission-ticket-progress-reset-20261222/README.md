# CP093 — admission-ticket ordering for reaper-progress reset

Date: 2026-12-22
Branch: work/cp093-admission-ticket-covers-progress-reset-20261222
Base: CP092

## Defect addressed

CP091 originally reset a reused inventory slot's reaper-progress value before
the in-flight admission CAS. A concurrent Guardian close could therefore
observe zero in-flight work while a fork path was still able to reset that
slot's progress state. CP093 moves the reset to immediately after the
successful admission CAS. The in-flight ticket now covers the progress-map
lookup/reset and the subsequent TASK_STORAGE/pending publication steps.

If the progress map lookup returns NULL, the BPF program branches through the
existing allocation-release path, atomically subtracts the in-flight ticket,
and returns failure. It cannot strand a positive in-flight count.

## Implementation ordering

The source-custody checker asserts the order:
1. reserve the exact inventory slot;
2. successfully acquire the in-flight admission ticket through the atomic CAS;
3. look up the exact progress slot and write UNTOUCHED;
4. publish child TASK_STORAGE and pending identity.

It also asserts the reset-failure branch is patched to alloc_release_label.
The production task_alloc builder receives the reaper-progress map FD.

## Guest qualification

Three fresh Oracle Linux 7.0.0-1017 AArch64 QEMU TCG boots passed in the
Guardian-backed guardian-primary-crash-progress-reset mode. Each run seeds
slot 63 as ACCEPTED, admits the new workload into that slot, verifies the
state has become UNTOUCHED, kills the primary Guardian, and confirms the
standby reaper signals/reaps exactly two protected members (supervisor and
new workload): 258 callbacks, two matches, two signals and zero failures.
Each run emits ZH091_NEW_WORKLOAD_PROGRESS_RESET_PASS and
ZH066_GUARDIAN_PRIMARY_CRASH_FAILOVER_PASS.

## Regression

- Full Zero Core build and portable suite: PASS.
- Native lifecycle suite: PASS, 13 scenarios.
- Ten additional consecutive native lifecycle suite runs: PASS.
- Exact 36-command BPF UAPI enum check: PASS.
- Source-custody checker and Python compilation: PASS.
- Production shell runner syntax checks: PASS.
- Full Mini Horizon CI: PASS, including CP092 Python/Rust cross-process pilot
  interoperability. One existing recovered-client-process fixture remains
  ignored by the component's explicit CI contract.

Logs, three compressed serial captures, three initramfs inputs and SHA256SUMS
are retained in this directory.

## Explicit residual test limitation

A new direct guest test that holds task_alloc exactly between the admission CAS
and progress reset while a Guardian closes admission was not completed. The
older held-fork guest fixture no longer meets the current ARM requirement
because it does not enroll the production Guardian pair; the test was not
allowed to weaken or bypass Guardian enforcement merely to retain that
fixture. Therefore, CP093's concurrent-close guarantee is supported by the
audited instruction ordering, the verified ticket-release branch and the
Guardian-backed stale-slot 3/3 guest regression, but the precise close-during-
reset interleaving still needs a Guardian-backed fault-injection test.

This checkpoint does not qualify actual reboot recovery, host/provider
anti-rollback, power-loss behavior, native KVM/Firecracker/jailer, or
independent kernel/BPF/LSM review. ZH-015 and overall Zero Horizon remain
PARTIAL.
