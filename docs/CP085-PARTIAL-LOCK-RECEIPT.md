# CP085 — partial encrypted LOCK receipt rejection

## Contract under test

The broker must not treat a partially transmitted authenticated GATED receipt as successful delivery. The client must reject the truncated frame, and the broker must still finish owner-session and protected-group teardown after the send fails.

## Deterministic test fault

Only the disposable ARCUM_TEST_HOOKS build exposes the partial-receipt injection. For the final GATED response, it calls the ordinary arcum_channel_seal function and produces the normal encrypted wire frame. It transmits exactly 24 bytes from a 44-byte frame (the complete length header and only part of ciphertext/tag), clears its local channel state and returns an error. The frame is cryptographically valid up to its truncation; it is not a forged plaintext response.

The real signed owner sends LOCK and then uses the normal arcum_channel_socket_recv implementation. It must get a truncated-frame failure and observe that its channel state was destroyed. It must not accept a response.

## Required broker behavior

The broker must already have revoked the owner-key lease, wiped the held data key and persisted GATED before the receipt is attempted. After the partial send fails, it records a distinct partial-frame audit, revokes the owner session and protected group, completes reaper/self-retirement and exits successfully with GATED and key_held=0.

## Validation

- Oracle Linux 7.0.0-1017 AArch64 QEMU TCG: 3/3 fresh 24/44-byte partial-frame boots.
- Expanded runner compatibility regressions: 1/1 each for normal UNLOCK/close, CP083 delivered receipt and CP084 abandoned receipt.
- Full Zero build, Zero portable suite, native lifecycle suite, CP081–CP085 source-custody checks, 36-command BPF enum, shell/Python syntax and evidence hashes: PASS.
- Evidence: zero-core/tests/results/cp085-partial-lock-receipt-20261222/.

## Remaining transport questions

One deterministic cut point does not cover other byte cut positions, repeated short writes, a full kernel send buffer, data accepted by the local kernel but not acknowledged by the peer, FIN versus RST or directional half-close, connection loss during frame construction, LOCK-before-acceptance, queued/in-flight command ordering or broker crash points. CP085 is a focused frame-truncation test, not full transport/release qualification.
