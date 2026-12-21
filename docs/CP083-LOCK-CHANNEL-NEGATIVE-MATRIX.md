# CP083 — authenticated LOCK final-channel negative matrix

## Contract under test

The production broker treats an owner-authenticated LOCK as a session boundary. After revoking and wiping the held data key, it writes GATED and sends one authenticated OK state=GATED receipt. That receipt is the final frame on the channel. The broker then closes the channel, revokes the session lease and completes group teardown/self-retirement.

A live channel that returns ERR locked to a later request is not accepted: the caller must establish a new authenticated session and owner proof before any command can be received.

## Real owner/broker test

The disposable production e2e guest uses the signed owner handshake and actual broker test binary. After a same-session authenticated PUT/GET round-trip and exact LOCK-receipt validation, the owner tries four follow-on commands over the exact same socket and channel object: PUT, GET, UNLOCK and duplicate LOCK.

Every channel_exchange must fail without receiving a reply. A successful response of any kind is a test failure. The owner emits ZH083_LOCK_CHANNEL_NEGATIVE_MATRIX_PASS only after all four probes fail as expected.

The guest verifies that the broker revoked the held data-key lease, wiped the key, persisted state=GATED, revoked the owner session, self-retired after group revoke and exited successfully. This is exercised in a dedicated E2E_LOCK_AFTER_ROUNDTRIP=1 runner mode, constrained to a fresh recovery journal and no injected Guardian loss. Default-mode e2e behavior is not changed.

## Validation

- Oracle Linux 7.0.0-1017 AArch64 QEMU TCG LOCK mode: 3/3 fresh boots.
- Normal signed UNLOCK/PUT/GET/channel-close regression: 1/1 fresh boot.
- Full Zero build, Zero portable suite, native lifecycle suite, CP081–CP083 source-custody assertions, 36-command BPF enum check, shell/Python syntax and evidence hashes: PASS.
- Evidence directory: zero-core/tests/results/cp083-lock-channel-negative-matrix-20261221/.

## Remaining races

This checkpoint does not cover a LOCK arriving before the receipt, lost or partial GATED receipt delivery, socket flush ambiguity, disconnect timing at each protocol phase, in-flight/queued command ordering, replay, repeated reconnect or owner/broker process-crash interleavings. It is a focused post-receipt session-boundary qualification, not full release acceptance.
