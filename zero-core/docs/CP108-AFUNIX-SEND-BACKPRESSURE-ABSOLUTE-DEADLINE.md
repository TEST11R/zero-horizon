# CP108 — absolute AF_UNIX encrypted-frame send deadline under backpressure

- Date: 2026-12-22
- Status: VALIDATED, three consecutive native Linux AF_UNIX socketpair regressions.

A socketpair test sets the sender's `SO_SNDBUF` to 1024 bytes, leaves the peer unread, and attempts to send a maximum-size 256 KiB encrypted frame with a 50 ms absolute monotonic deadline. The write must return `ETIMEDOUT`; because a partial encrypted frame may already be in the stream, the sender channel is cleared and cannot be reused. Three consecutive runs pass.

The transport now has `arcum_socket_send_exact_until` and `arcum_channel_socket_send_until`, implemented with `poll(POLLOUT)` plus `MSG_DONTWAIT|MSG_NOSIGNAL`. The default `arcum_channel_socket_send` uses a five-second absolute deadline too, so normal encrypted application frames are bounded. Raw HELLO/AUTH and encrypted READY/ACCEPT plus supervisor lease request/proof/ack sends reuse the original shared five-second handshake deadline.

Evidence: `zero-core/tests/results/cp108-afunix-send-backpressure-absolute-deadline-20261222/`.

Boundary: native AF_UNIX socketpair only, not TCP or QEMU/native hardware. This proves local kernel send-buffer backpressure is bounded and partial-write failure clears channel state; it does not prove remote application processing acknowledgement, legacy plaintext write behavior, daemon-restart replay floor, physical power-loss or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.
