# CP-057 — Lifecycle Churn Qualification

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Branch: work/zh050-lock-witness-authority
Base: CP-056 / 3fddca03

## Change

The lease-expiry guest now creates and synchronously reaps 16 short-lived descendants before it creates the long-lived protected workload. This exercises repeated successful fork publication followed by normal exit and wait/reap while the same protected supervisor lease remains active. The existing expiry path then rejects new task creation, closes admission, drains, and runs the two-pass group reaper.

The source-custody checker asserts that the 16-child churn and waitpid regression remain present.

## Results

On Oracle 7.0.0-1017-oracle AArch64 under QEMU TCG:
- Lease-expiry lifecycle churn: 3/3.
- Each run shows admission drain closed=1, in_flight=0.
- Each run completes the reaper with matched=2, SIGKILL=2, failed=0 (the supervisor and long-lived workload; the 16 transient descendants were already reaped).
- Each run includes ZH056_ADMISSION_DRAIN_PASS and the existing owner subreaper wait/reap assertions.
- Compressed serial logs and input hashes are retained under zero-core/tests/results/cp057-lifecycle-churn-20261220/final/ with SHA256SUMS.

## Limits

This adds real-kernel rapid fork/exit/reap churn, but does not deterministically pause a fork after the admission CAS and before the success/failure completion callback. It therefore does not close the held-fork race qualification.

The reaper still scans the system task iterator (the evidence reports approximately 130 visited tasks), not a bounded per-group index. A safe bounded index needs kernel task references with correct kptr lifetime and deletion semantics; raw task_struct pointer keys alone are not a safe replacement.

ZH-015 remains PARTIAL. CP-057 is a regression-strengthening checkpoint, not final lifecycle/security sign-off.