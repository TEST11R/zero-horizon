# CP107 — supervisor-lease proof slow-trickle bounded by original handshake deadline

**PASS: three consecutive native Linux AF_UNIX socketpair regression runs.**

The test starts the real broker/owner cryptographic handshake and supervisor lease exchange. After the owner completes the cryptographic handshake and receives the broker's encrypted `AZLQ1` lease request, it seals a lease-proof frame but transmits only its first byte. It sends a second byte three seconds later and then stalls. The broker socket also has the production-style five-second `SO_RCVTIMEO`; without a shared absolute deadline, the second byte could restart that idle timeout. With the new shared deadline, the broker returns `ETIMEDOUT` at five seconds from the beginning of the complete handshake/lease exchange. The attempted generation is not advanced and the previous active authority generation remains unchanged.

The same absolute deadline is created once by `arcum_handshake_owner_lease` / `arcum_handshake_broker_lease`, passed through the cryptographic handshake internals, and used by `arcum_channel_socket_recv_until` for lease request/proof/ack receives. The test repeats the proof-phase slow-trickle case 3/3.

This is a native local AF_UNIX socketpair regression, not a QEMU guest or TCP test. It does not qualify send-side stalls, multiple simultaneous clients, replay across daemon restart, provider-root anti-rollback, physical power-loss or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.

Evidence: `supervisor-lease-handshake-test.c`, source hashes and repeated test output in this directory.

Final regression outputs are retained under `regressions/`: Zero Core full/portable, native lifecycle clean test, exact BPF UAPI enum and source-custody checker.
