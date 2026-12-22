# CP105 — idle incomplete pre-auth handshake timeout and listener recovery

**Result: PASS, 3/3 fresh AArch64 QEMU TCG broker/owner guest boots.**

The disposable owner first opens a real AF_UNIX connection to the production broker listener, sends exactly the first owner-handshake magic byte (`'A'`), and sends no remainder of the fixed 40-byte HELLO. It keeps that socket open beyond the broker's configured five-second accepted-socket receive timeout, then closes it. The broker rejects the incomplete pre-auth handshake and returns to its accept loop. The same owner process then opens a new connection and performs the full pinned broker/owner handshake, signed supervisor lease grant, SESSION/UNLOCK and same-channel PUT/GET test round-trip.

All three logs record:
- one-byte pre-auth magic prefix sent and held open for seven seconds;
- broker audit `pre-auth owner handshake failed errno=11` (`EAGAIN`/`EWOULDBLOCK` on this Linux guest);
- the subsequent valid owner lease accepted on the same listener;
- authenticated same-channel object round-trip completed;
- owner session lease revoked on channel close;
- broker entered `HALTED`, `key_held=0`, and completed clean shutdown.

## Scope

This proves the per-socket idle receive timeout rejects a peer that sends a prefix byte and then stops, without permanently poisoning the single-threaded accept loop. It does **not** prove an absolute total-handshake deadline: a peer that trickles bytes more frequently than the five-second idle timeout may still extend the handshake. Multiple simultaneously stalled peers/backlog fairness, concurrent authenticated clients, TCP transport, reconnect/replay, native KVM/Firecracker, physical power-loss or independent kernel/BPF/LSM review remain open. ZH-015 and overall Zero Horizon remain PARTIAL.

## Evidence

Three compressed guest serial logs, per-run input/initramfs hashes and source hashes are retained here. `regressions/` retains the final Zero Core full/portable log, native lifecycle clean test, exact BPF UAPI enum and source-custody checker output. `SHA256SUMS` covers the evidence directory.
