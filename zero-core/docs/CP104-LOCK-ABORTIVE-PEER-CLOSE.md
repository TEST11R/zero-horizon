# CP104 — LOCK receipt send after abortive AF_UNIX peer close

- Date: 2026-12-22
- Status: VALIDATED for the tested AF_UNIX authenticated owner/broker stream path under AArch64 QEMU TCG.

The owner completes the signed broker handshake and same-channel I/O, sends the encrypted `LOCK` command, then rendezvouses with a test-only FIFO that is opened by the broker after LOCK has been accepted, the owner-key lease has been revoked, the held data key has been wiped and the GATED state has been persisted, immediately before the final receipt send. The owner sets `SO_LINGER={l_onoff=1,l_linger=0}` and closes the AF_UNIX stream before releasing the FIFO gate. The broker's final GATED receipt send must fail; the observed Linux AF_UNIX send error is `EPIPE` (`errno=32`). The send failure must not bypass the shared teardown path: owner-session revocation, protected-group reaper/self-retirement, durable GATED state, `key_held=0` and successful broker process exit are all required.

## Evidence

Three independent fresh Oracle 7.0.0-1017 AArch64 QEMU TCG boots passed (3/3). Each log records the abortive close barrier, nonzero EPIPE receipt-send failure, owner-session revocation, broker self-retirement and final GATED/key-wiped state. The corrected final-source matrix uses the CP104 audit label. Evidence is in `zero-core/tests/results/cp103-104-lock-fin-abortive-close-20261222/abortive-close/`.

## Boundary

This is an abortive local AF_UNIX close with `SO_LINGER=0`, not a TCP RST test. It closes only the tested peer-close-before-final-receipt cut point. It does not qualify arbitrary send-buffer pressure, partial kernel writes, TCP reset/FIN behavior, flush acknowledgements, concurrent authenticated connections, reconnect/replay, journal crash-at-every-boundary, native hardware, power loss, provider anti-rollback or independent security review. ZH-015 remains PARTIAL.
