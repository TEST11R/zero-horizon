# CP110 — Guardian-aware broker receive per-frame absolute deadline

**PASS: three consecutive native Linux AF_UNIX socketpair regressions with two live Guardian pidfds.**

The broker's Guardian-aware receive previously accepted the supervisor lease expiry as its only deadline. A valid owner could therefore send a partial encrypted frame and keep the broker in the receive loop until the much later lease expiry. The receive now computes `min(lease_expires_ns, now + 5 seconds)` for each frame. The test creates two live Guardian child processes and pidfds, passes a 60-second lease deadline, sends one byte of an encrypted frame, and stalls. The broker must return `ETIMEDOUT` after the five-second frame cap, return zero plaintext and clear channel state while both Guardian pidfds remain live. Three consecutive runs pass.

The existing watchdog checks still verify invalid pidfd fails closed, one Guardian loss preserves the surviving channel, and dual Guardian loss blocks a queued command with `EOWNERDEAD`. The new frame deadline is checked after poll readiness before socket consumption, while Guardian-loss precedence is preserved.

## Scope boundary

This is native AF_UNIX socketpair/pidfd evidence, not TCP or QEMU/native-hardware qualification. It proves the Guardian-aware broker receive does not let a partial frame hold the owner thread until lease expiry. It does not qualify concurrent authenticated clients, legacy plaintext paths, remote application acknowledgement, daemon-restart replay, physical power-loss or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.

## Evidence

- `repeated-test.log`: three complete Guardian-aware receive watchdog runs.
- `source-sha256.txt`: tested binary and exact source/test/checker hashes.
- `SHA256SUMS`: evidence integrity manifest.
