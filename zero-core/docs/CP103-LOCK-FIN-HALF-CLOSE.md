# CP103 — LOCK receipt after owner write-side FIN half-close

- Date: 2026-12-22
- Status: VALIDATED for the tested AF_UNIX authenticated owner/broker stream path under AArch64 QEMU TCG.

The owner completes the signed broker handshake and same-channel I/O, sends the encrypted `LOCK` command, then calls `shutdown(fd, SHUT_WR)` while leaving the read side open. The owner must receive and exactly validate the final encrypted `OK state=GATED\n` receipt after its FIN. A raw one-byte receive after the decrypted frame must return EOF; no second response is accepted. The broker logs `LOCK GATED receipt delivered; channel closing`, revokes the owner session, completes protected-group teardown and self-retirement, persists `state=GATED`, wipes the held key (`key_held=0`) and exits successfully.

## Evidence

Three independent fresh Oracle 7.0.0-1017 AArch64 QEMU TCG boots passed (3/3). All three logs contain the owner FIN marker, exact GATED receipt validation, EOF-after-receipt, broker delivery/close audit, session revocation and self-retirement. Evidence is in `zero-core/tests/results/cp103-104-lock-fin-abortive-close-20261222/fin/`.

## Boundary

This closes the tested AF_UNIX write-side FIN half-close behavior. It does not test TCP FIN semantics, a peer that half-closes its read side, send-buffer backpressure, arbitrary partial sends/flush acknowledgement, multiple concurrent authenticated clients, reconnect/replay, process crash at all journal cut points, native hardware, power loss or independent security review. ZH-015 remains PARTIAL.
