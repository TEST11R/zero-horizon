# CP109 — absolute deadline for default encrypted receive and partial-frame trickle

- Date: 2026-12-22
- Status: VALIDATED, three consecutive native Linux AF_UNIX socketpair regressions.

The default `arcum_channel_socket_recv` now creates a five-second absolute `CLOCK_MONOTONIC` deadline for each encrypted frame and delegates to `arcum_channel_socket_recv_until`. It no longer uses the old blocking per-read loop. The explicit deadline API is exercised with a 50 ms deadline: the peer sends two bytes of a partial encrypted frame, waits 30 ms, sends two more bytes inside the old idle timeout, and stalls. The receiver still expires at the original deadline with `ETIMEDOUT`, `written=0`, and channel state cleared. Three consecutive runs pass.

The send and receive loops recheck monotonic time after poll readiness as well as before waiting, preventing a readiness event at/after the deadline from authorizing a late partial I/O operation. The Guardian-aware receive loop keeps Guardian-loss precedence and performs the same deadline recheck before consuming socket data.

Evidence: `zero-core/tests/results/cp109-afunix-receive-slow-trickle-deadline-20261222/`.

Boundary: native AF_UNIX socketpair only, not TCP or QEMU/native hardware. Legacy plaintext receive/write behavior, remote application processing acknowledgement, reconnect/replay, physical power-loss and independent kernel/BPF/LSM review remain open. ZH-015 remains PARTIAL.
