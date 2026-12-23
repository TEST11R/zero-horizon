# CP150 — concurrent capability-authorized recovery completion

Date: 2026-12-23
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Base: CP149 commit dbee90a44d137cb7c9e68d0f45a2a8f60bb39a72

## Scope

CP150 adds a cross-process race regression for the existing
`arcum_seal_recovery_complete()` path. Sixteen forked processes inherit the
same valid, signed generation-2 lease capability and concurrently attempt
to close the same generation-1 ARMED recovery journal.

Each run must produce exactly one successful append of RECOVERED, exactly
fifteen `EINVAL` transition-conflict results, and a final journal state of
RECOVERED / generation 1 / sequence 4. A later replay by the parent using
the same capability must also fail with EINVAL. The test repeats this race
three times (48 competing processes total).

The test sets up a real Ed25519 owner signature, an authenticated authority,
the durable generation floor and a MACed recovery capability. The children
are released through a shared pipe gate so they contend on the real journal
file lock rather than running sequentially.

## Verification

- Existing concurrent generation-start race: five rounds × 16 processes,
  exactly one winner per round.
- CP150 recovery completion race: three rounds × 16 processes,
  exactly one RECOVERED append per round and fifteen losing replays.
- `make test-seal-recovery`: PASS.
- Full AArch64 `make -j2 all`: PASS.
- Full `make test-portable`: PASS.
- ASan + UBSan build/run of the recovery test with leak detection and
  halt-on-error: PASS.
- x86-64 cross-compile of `arcum-seal-recovery-test`: PASS. The resulting
  ELF was inspected, but was not executed on native x86 hardware.

This is a test-only checkpoint; no production source or policy was changed.
The recovery journal already serializes appends with an exclusive file lock.
CP150 verifies that this same boundary correctly linearizes concurrent
owner-capability completion attempts and prevents duplicate RECOVERED records.

## Evidence

- `targeted-test.log`
- `aarch64-make-all.log`
- `portable-suite.log`
- `asan-ubsan.log`
- `source-custody.log`
- `x86-cross-compile.log`
- `matrix.txt`
- `source-sha256.txt`
- `SHA256SUMS`

## Limits

This validates same-host multi-process journal serialization and the
capability-to-recovery API path. It does not test physical power loss,
controller-cache loss, TPM-backed rollback, hostile provider snapshots,
native KVM/Firecracker/jailer, independent security review or production
SSDB/Auth/AMF/ANP/Mini Horizon integrations. ZH-013, ZH-015 and overall Zero
Horizon remain PARTIAL.
