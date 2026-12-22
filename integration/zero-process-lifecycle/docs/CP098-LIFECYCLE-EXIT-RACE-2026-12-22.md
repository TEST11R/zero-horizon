# CP098 — process-lifecycle test exit synchronization

- Date: 2026-12-22
- Branch: `work/cp096-full-lock-receipt-prefix-e2e-20261222`
- Status: VALIDATED for the native process-lifecycle test fixture and recorded local regressions.

The two-phase group-commit test observed each one-shot worker's marker and immediately called `zp_group_shutdown()`. The worker writes its marker immediately before returning, so marker appearance did not guarantee process exit. The manager could send SIGTERM during that return window, contradicting the assertion that the worker should have exited naturally with status 0.

The test now waits on both retained pidfds until the kernel reports that each one-shot worker has exited before calling orderly shutdown. This preserves the test's natural-exit assertion. No production `zp_lifecycle.c` behavior was changed.

Acceptance:
- Clean native lifecycle build/test: all 13 prototype scenarios passed.
- 25 consecutive repeat runs passed.
- Zero Core full build and portable suite passed.
- Exact 36-command BPF UAPI enum check passed.
- Production BPF source-custody checker passed.
- Mini Horizon full CI passed: 151 Rust tests, 12 Python template tests and 8 SSDB verifier tests; formatting, strict Clippy and optimized locked offline release build passed.
- The dedicated `ci/check-recovered-client-processes.sh` also ran the separate-process recovered-host fixture and passed 1/1.
- Python-to-Rust AF_UNIX pilot peer interoperability passed with SO_PEERCRED checks on both ends.

Evidence: `integration/zero-process-lifecycle/results/cp098-exit-status-race-regression-20261222/`.

Boundary: This closes a race in the test fixture, not a new production supervisor guarantee. Lifecycle integration callbacks remain test stubs; the Mini Horizon tests do not qualify production Zero composition, installed SSDB service restart/restore, canonical Auth/AMF, production provider isolation or Terminal V4. ZH-014, ZH-015 and overall Zero Horizon remain PARTIAL.
