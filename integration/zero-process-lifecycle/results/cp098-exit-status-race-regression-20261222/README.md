# CP098 — lifecycle test exit-race synchronization and regression

**Result: PASS.** The native process-lifecycle prototype suite passed once from a clean rebuild and then passed 25 consecutive repeat runs after the test was corrected.

## Defect isolated

The two-phase group-commit test waited for each one-shot worker to write a marker and immediately called `zp_group_shutdown()`. The worker writes its marker just before returning from `worker_mode()`, so the marker's appearance did not prove the process had exited. Shutdown could send SIGTERM in this narrow return window. That made the test's expectation of a natural exit status 0 race with the manager's own shutdown signal.

## Correction

The test now waits on both retained pidfds until the kernel reports that each worker has exited before calling orderly shutdown. This preserves the intended assertion (both one-shot workers naturally exit with status 0) and removes the false race. No production `zp_lifecycle.c` behavior was changed.

## Regression coverage

- Clean native build/test: all 13 process-lifecycle prototype scenarios passed.
- Repeat matrix: 25 consecutive executions passed; all per-run logs are retained.
- Zero Core: `make -C zero-core -j2 all test-portable` passed.
- Native lifecycle: clean build/test passed.
- BPF UAPI: all 36 distinct `bpf_cmd` enum values represented exactly once in the disposable kernel probe.
- Production BPF source-custody checker passed.
- Mini Horizon full CI passed: 151 Rust tests passed, with one recovered-client-process test skipped by the standard-suite ignore annotation; Python client-template tests (12) passed; SSDB restart-evidence verifier tests (8) passed; formatting, strict Clippy and optimized locked offline release build passed. The checked-in dedicated `ci/check-recovered-client-processes.sh` was also run and the separate-process recovered-host test passed 1/1. The separate Python-to-Rust AF_UNIX peer test passed with SO_PEERCRED on both ends.

## Scope limits

This closes a test-fixture synchronization race and records current local build/CI evidence. It does not change or qualify the production Zero process supervisor; the lifecycle integration callbacks remain test-only. Mini Horizon CI does not qualify the managed SSDB service restart/restore, production Auth/AMF adapters, the full provider isolation preflight, or the Terminal V4 live pilot. The standard full CI retains the recovered-client-process case as ignored by annotation; the dedicated checked-in runner executes that exact case and its 1/1 PASS is retained in `recovered-client-process-fixture.log`.
