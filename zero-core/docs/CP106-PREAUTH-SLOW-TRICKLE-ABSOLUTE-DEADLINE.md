# CP106 — slow-trickle pre-auth handshake absolute deadline

- Date: 2026-12-22
- Status: VALIDATED, 3/3 fresh AArch64 QEMU TCG guest boots.

The test peer sends the first byte of the fixed 40-byte HELLO at connection start and a second byte at four seconds, inside the former five-second per-recv idle timeout. It sends no further bytes. The broker must not restart the receive timer on that second byte: one absolute five-second `CLOCK_MONOTONIC` deadline expires with `ETIMEDOUT` (`errno=110`). The same owner process then reconnects, completes a valid signed owner/lease handshake and same-channel PUT/GET, and closes normally. All three runs verify the broker accepted the new owner lease and reached `HALTED` with `key_held=0`.

The deadline is shared across plaintext HELLO/AUTH and encrypted READY/ACCEPT, and retained through the supervisor lease exchange. CP107 separately exercises slow trickle during the encrypted lease-proof phase.

Evidence: `zero-core/tests/results/cp106-preauth-slow-trickle-absolute-deadline-20261222/`.

Boundary: AF_UNIX/QEMU TCG only. This does not qualify send-side stalls, concurrent-client fairness, TCP, native KVM/Firecracker, physical power-loss or independent security review. ZH-015 remains PARTIAL.
