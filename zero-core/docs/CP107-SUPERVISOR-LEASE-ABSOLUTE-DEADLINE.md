# CP107 — supervisor lease proof shares the original handshake deadline

- Date: 2026-12-22
- Status: VALIDATED, three consecutive native Linux AF_UNIX socketpair regressions.

The broker and owner complete the cryptographic handshake and begin the signed supervisor lease exchange. After the owner receives the encrypted `AZLQ1` request, the test seals an `AZLP1` proof but transmits only the first byte, waits three seconds, transmits a second byte, then stalls. The broker socket also has the production-style five-second `SO_RCVTIMEO`; a per-read timeout would restart after the second byte. Instead, the broker's original absolute five-second deadline expires with `ETIMEDOUT`. The attempted generation is not committed and the previously active authority generation remains unchanged.

`arcum_handshake_owner_lease` and `arcum_handshake_broker_lease` now create one deadline and pass it through the internal cryptographic handshake plus all encrypted lease request/proof/ack receives. The lease receive paths use `arcum_channel_socket_recv_until` rather than unbounded `arcum_channel_socket_recv`.

Evidence: `zero-core/tests/results/cp107-supervisor-lease-absolute-deadline-20261222/`.

Boundary: native local AF_UNIX socketpair test, not a QEMU guest or TCP test. Send-side stalls, simultaneous clients, reconnect across daemon restart, host-root anti-rollback, physical power-loss and independent kernel/BPF/LSM review remain open. ZH-015 remains PARTIAL.
