# CP108 — absolute AF_UNIX encrypted-frame send deadline under backpressure

**PASS: three consecutive native Linux AF_UNIX socketpair regressions.**

The test creates a real AF_UNIX stream socketpair, reduces the sender's `SO_SNDBUF` to 1024 bytes, and deliberately never reads from the peer. It attempts to send a maximum-size 256 KiB authenticated encrypted frame with a 50 ms absolute `CLOCK_MONOTONIC` deadline. The sender must return `ETIMEDOUT` instead of allowing partial `send()` progress to restart an idle timeout, and must clear the channel state/keys because the frame may have been partially written and the stream is no longer reusable. This passed 3/3.

The transport now exposes `arcum_socket_send_exact_until` and `arcum_channel_socket_send_until`. The default `arcum_channel_socket_send` also uses a five-second absolute deadline, so ordinary encrypted application-frame sends are bounded. The owner/broker cryptographic handshake and supervisor-lease request/proof/ack writes use the original shared five-second handshake deadline for raw and encrypted sends as well as receives. The existing send path no longer loops on blocking `send()` calls.

## Scope boundary

This is a native AF_UNIX socketpair test, not TCP or QEMU guest/hardware qualification. It proves local kernel send-buffer backpressure is bounded and partial-frame failure clears channel state. It does not prove remote application receipt/processing acknowledgement, TCP behavior, every broker legacy plaintext write, reconnect/replay across daemon restart, physical power-loss, provider-root anti-rollback or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.

## Evidence

- `repeated-test.log`: three consecutive complete channel-socket test runs.
- `source-sha256.txt`: tested binaries and exact source/test/checker hashes.
- `SHA256SUMS`: evidence integrity manifest.
