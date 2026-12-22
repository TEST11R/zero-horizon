# CP109 — absolute deadline for default encrypted receive and partial-frame trickle

**PASS: three consecutive native Linux AF_UNIX socketpair regressions.**

The default `arcum_channel_socket_recv` now establishes a five-second absolute `CLOCK_MONOTONIC` deadline for each encrypted frame and delegates to `arcum_channel_socket_recv_until`; it no longer loops on blocking per-read `recv()` calls. The explicit deadline API is also tested with a 50 ms deadline: the peer sends the first two bytes of a partial encrypted frame, waits 30 ms, sends two more bytes (inside the old idle timeout), then stalls. The receiver must still return `ETIMEDOUT` at the original deadline and clear channel state. Three consecutive runs pass.

The sender and receiver deadline loops recheck monotonic time after poll readiness as well as before waiting, so a readiness event at/after the deadline cannot authorize a late partial I/O operation. The Guardian-aware receive loop retains Guardian-loss precedence and performs the same post-poll deadline check before consuming socket bytes.

## Scope boundary

This is native AF_UNIX socketpair evidence, not TCP or QEMU guest/hardware qualification. It bounds encrypted frame receive and verifies partial-frame timeout/key clearing; it does not prove remote application processing acknowledgement, legacy plaintext receive/write behavior, daemon-restart replay floor, physical power-loss or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.

## Evidence

- `repeated-test.log`: three consecutive complete channel-socket test runs.
- `source-sha256.txt`: tested binaries and exact source/test/checker hashes.
- `SHA256SUMS`: evidence integrity manifest.
