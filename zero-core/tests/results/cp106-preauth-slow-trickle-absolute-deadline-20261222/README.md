# CP106 — slow-trickle pre-auth handshake absolute-deadline enforcement

**PASS: 3/3 fresh AArch64 Oracle 7.0.0-1017 QEMU TCG guest boots.**

The disposable peer opens the production AF_UNIX listener, sends the first byte of the fixed 40-byte HELLO immediately, then sends a second byte at four seconds—inside the old five-second per-recv idle timeout. It sends no further bytes. The broker must not restart its timeout after receiving the second byte: one absolute five-second `CLOCK_MONOTONIC` deadline expires with `ETIMEDOUT` (`errno=110`). The owner then closes the stalled socket and performs a fresh full signed owner/lease handshake on the same listener, followed by SESSION/UNLOCK and same-channel PUT/GET.

All three logs show both trickled bytes, broker `ETIMEDOUT`, later valid owner lease acceptance, successful same-channel I/O, owner-session revocation, `state=HALTED` and `key_held=0`.

The absolute deadline is shared across the plaintext HELLO/AUTH and encrypted READY/ACCEPT phases, and is retained into the supervisor lease request/proof/ack phase (CP107 has a focused proof-phase regression). This is AF_UNIX under QEMU TCG, not TCP or native hardware. Send-side backpressure, simultaneous-client fairness, reconnect/replay, physical power-loss and independent kernel/BPF/LSM review remain open. ZH-015 remains PARTIAL.

Evidence: three compressed serial logs, per-run initramfs/input hashes and source hashes in this directory.

Final regression outputs are retained under `regressions/`: Zero Core full/portable, native lifecycle clean test, exact BPF UAPI enum and source-custody checker.
