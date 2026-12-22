# CP110 — Guardian-aware broker receive per-frame absolute deadline

- Date: 2026-12-22
- Status: VALIDATED, three consecutive native Linux AF_UNIX socketpair/pidfd regressions.

The broker's Guardian-aware receive now computes `min(supervisor_lease_expiry, now + 5 seconds)` for each encrypted frame. Previously it used only the lease expiry, allowing a partial frame to keep the owner thread waiting much longer than the normal frame timeout. The test creates two live Guardian child processes and pidfds, passes a lease deadline 60 seconds in the future, sends one byte of an encrypted frame, and stalls. The receive returns `ETIMEDOUT` at the five-second frame cap, reports zero plaintext and clears the channel while both Guardian pidfds remain live. Three consecutive runs pass.

The Guardian-aware poll loop rechecks the deadline after readiness and before consuming socket data. It preserves Guardian-loss precedence: invalid pidfd remains `EBADF`, one Guardian loss preserves the surviving peer, and dual loss blocks queued commands with `EOWNERDEAD`.

Evidence: `zero-core/tests/results/cp110-guardian-aware-frame-deadline-20261222/`.

Boundary: native AF_UNIX/pidfd test, not TCP or QEMU/native-hardware. Concurrent authenticated clients, legacy plaintext paths, remote application processing acknowledgement, daemon-restart replay, physical power-loss and independent kernel/BPF/LSM review remain open. ZH-015 remains PARTIAL.
