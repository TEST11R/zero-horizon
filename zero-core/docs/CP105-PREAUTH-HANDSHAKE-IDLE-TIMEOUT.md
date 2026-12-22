# CP105 — idle incomplete pre-auth handshake timeout and listener recovery

- Date: 2026-12-22
- Status: VALIDATED for the specified idle-prefix rejection and subsequent valid-owner recovery scenario on AArch64 QEMU TCG.

The disposable owner opens an AF_UNIX connection to the production broker, sends exactly one byte (`'A'`), the initial owner-handshake magic byte, and sends no remainder of the fixed-size 40-byte HELLO. It keeps the connection open for seven seconds, beyond the broker's configured five-second accepted-socket receive timeout, then closes it. The broker rejects the incomplete handshake (`errno=11`, EAGAIN/EWOULDBLOCK) and returns to its listener. The same owner process then opens a new connection, completes the pinned broker/owner handshake and signed supervisor lease, performs SESSION/UNLOCK plus the same-channel PUT/GET round-trip, and closes normally. The broker revokes the owner session, persists its HALTED state, confirms `key_held=0` and exits.

Fresh matrix: AArch64 Oracle 7.0.0-1017 QEMU TCG 3/3. All logs contain the one-byte prefix/stall marker, broker `pre-auth owner handshake failed errno=11`, later `owner lease accepted`, successful same-channel I/O, owner-session revocation and final `state=HALTED`/`key_held=0`.

Evidence: `zero-core/tests/results/cp105-preauth-handshake-idle-timeout-20261222/`.

Boundary: this verifies the per-socket **idle** receive timeout against a peer that stops sending. It does not establish an absolute total-handshake deadline against a slow-trickle peer that sends bytes just before each idle timeout; that is a separate open issue. Multiple simultaneous clients/backlog fairness, reconnect/replay, TCP behavior, native KVM/Firecracker, physical power-loss and independent kernel/BPF/LSM review also remain open. ZH-015 remains PARTIAL.
