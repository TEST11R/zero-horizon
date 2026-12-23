# CP150 — concurrent recovery capability completion race

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Base: CP149 commit dbee90a44d137cb7c9e68d0f45a2a8f60bb39a72

## Scope

CP150 adds the missing cross-process race test at the boundary between a
signed supervisor-lease recovery capability and the durable recovery journal.
Sixteen forked processes inherit the same valid capability and concurrently
call arcum_seal_recovery_complete() for one ARMED generation.

The expected linearized result is exact: one process appends RECOVERED, the
other fifteen lose with EINVAL after observing the terminal transition, and
the journal finishes at RECOVERED / generation 1 / sequence 4. A parent-side
replay after all children exit must also fail with EINVAL.

## Fixture and race protocol

The fixture builds a real Ed25519 owner signature, initializes the
authenticated supervisor authority, restores the durable previous-generation
floor, grants the strictly higher generation-2 lease and issues the genuine
MACed recovery capability. It then forks sixteen contenders. All wait on a
shared pipe gate; the parent releases the gate only after every process has
been created. Each child attempts the same capability-authorized journal
completion and reports its exact return code and errno.

The test runs three independent 16-process rounds (48 contenders total).
It checks the final durable record state and sequence, waits for all children,
and retries the completed transition from the parent to verify the capability
cannot append a duplicate RECOVERED record.

No production source or policy was changed in CP150. The existing journal's
exclusive file lock and transition validation are what serialize the
competing calls; the regression locks in that cross-path behavior.

## Verification on era

- Existing generation-start contention remains green: five rounds × 16
  processes, one generation-2 PREPARING winner per round.
- CP150 capability-completion contention: three rounds × 16 processes;
  each round produces exactly one RECOVERED append and fifteen EINVAL losers.
- Final journal verification: RECOVERED, generation 1, sequence 4.
- Post-completion replay using the same still-valid capability: EINVAL.
- make test-seal-recovery: PASS.
- AArch64 full make -j2 all: PASS.
- Full make test-portable: PASS.
- Recovery test compiled and run with AddressSanitizer + UndefinedBehaviorSanitizer,
  leak detection and halt-on-error: PASS.
- x86-64 cross-compile of arcum-seal-recovery-test: PASS. The x86 ELF was
  inspected but not executed on native x86 hardware.
- Source-custody checker through CP150: PASS; it requires the 3×16 race,
  capability use, one-winner/fifteen-loser result and exact final journal
  state.

Evidence:
zero-core/tests/results/cp150-recovery-capability-completion-race-20261223/

## Limits

This is same-host multi-process serialization and sanitizer evidence. It does
not qualify physical power loss, controller-cache loss, TPM-backed
anti-rollback, hostile provider snapshots, native KVM/Firecracker/jailer,
independent security review or production SSDB/Auth/AMF/ANP/Mini Horizon
integration. ZH-013, ZH-015 and overall Zero Horizon remain PARTIAL.
