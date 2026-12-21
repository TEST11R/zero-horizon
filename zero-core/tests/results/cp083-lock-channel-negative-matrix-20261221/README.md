# CP-083 — authenticated LOCK final-channel negative matrix

Date: 2026-12-21
Branch: `work/cp083-lock-channel-negative-matrix-20261221`
Base: CP-082 `d8d4616253436ca6715adde31126d26ee1bc7c2e`

## Result

Validated with the production broker and signed owner client inside the disposable AArch64 QEMU TCG guest: **3/3 fresh boots**.

The owner performs the real signed owner lease handshake, SESSION, UNLOCK, and authenticated same-session PUT/GET round-trip. It then sends LOCK and validates the exact authenticated `OK state=GATED` receipt. On the same socket and channel object, the owner separately attempts:

- PUT `name=after-lock`
- GET `name=after-lock`
- a second UNLOCK request
- a duplicate LOCK request

Each attempt must fail at channel transport; any response, including `ERR locked`, fails the test. All four attempts are recorded as individual PASS assertions and the guest emits `ZH083_LOCK_CHANNEL_NEGATIVE_MATRIX_PASS`.

The guest also proves the production broker logged that LOCK revoked the held key, revoked the owner session on channel close, completed the group-revoke path, self-retired after LOCK, retained `state=GATED`, and reported `key_held=0`. It requires the 18-owned-link production seal marker.

## Normal-mode regression

A separate fresh default-mode broker/owner QEMU boot passed after the runner was refactored. It retained the pre-existing authenticated UNLOCK and same-channel PUT/GET behavior, then closed the session on normal owner-channel close, reached HALTED and wiped the key. This ensures CP083's new LOCK selector does not replace or bypass the ordinary path.

## Validation

- Production owner/broker guest build: PASS.
- AArch64 Oracle Linux 7.0.0-1017 QEMU TCG LOCK matrix: 3/3 fresh boots.
- AArch64 QEMU TCG default normal UNLOCK/close regression: 1/1 PASS.
- Production source-custody checker including CP081/CP082/CP083 assertions: PASS.
- Runner shell syntax, Python checker syntax and `git diff --check`: PASS.
- Full Zero build, Zero portable suite, `zero-process-lifecycle` suite and 36-command BPF enum check: recorded in CP083 tryout entry.

## Evidence

This directory contains three compressed LOCK serial logs, a normal-mode regression log, runner-generated input SHA-256 manifests, this README and `SHA256SUMS`.

## Scope limits

This validates post-LOCK same-channel denial for the four tested operations and the tested broker self-retirement behavior. It does not close all remaining before/after-receipt races, disconnect timing, transport flush ambiguity, replay and repeated reconnect races, queued-command ordering, native hardware/KVM/Firecracker/jailer, real reboot reconstruction, provider anti-rollback or independent kernel/BPF/LSM review. ZH-015 and the overall Zero Horizon release remain PARTIAL.
