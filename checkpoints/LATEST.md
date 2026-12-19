# Zero-Horizon Checkpoint — ZH-CP-033 (bulk integration)

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Integration branch: work/zh032-bulk-integration
Parent: ZH-CP-031
Feature commits: 237de68, eadfaaa, db56e70, 5d01b7f

This bulk checkpoint advances four independent workstreams:

1. Protected group membership: production seal.c now supports a bounded
   64-member pre-enrolled set with retained pidfds, exact-owner registration,
   stale/reused-PID handling and whole-set preflight. Three fresh Oracle
   7.0.0-1017 AArch64 QEMU boots pass full arm with two protected workers;
   three more pass full production seal initialization.
2. Supervisor authority: adds a signed lease transcript bound to exact
   pid_tgid and monotonic generation, with replay rejection, rotation and
   revocation tests. This primitive is not yet wired into broker or BPF owner
   enforcement.
3. Measured execution: adds fs-verity SHA-256 measurement bound to an open
   executable fd. Fail-closed tests pass, but no bprm LSM authorization exists
   and a positive verity-enabled fixture remains untested.
4. Recovery: adds a durable, checksummed, monotonic state journal and
   unsafe-path/corruption tests. It is not yet wired into broker boot, verified
   owner unlock or actual reboot recovery.

Regression: AArch64 make clean all and make test-portable pass, including all
three new tests. The BPF command custody checker, guest-runner syntax and
git diff --check pass. QEMU final qualification: 3 full-init and 3 two-member
full-arm boots passed.

Remaining: production TASK_STORAGE descendant admission and one-shot spawn
budgets; broker/BPF integration of supervisor leases; kernel-enforced measured
exec; broker/key-release integration of recovery; remaining task, clone,
namespace and concurrency coverage; x86-64 runtime; independent security
review. ZH-015 remains PARTIAL. ADR-0001 remains PROPOSED and protected Mini
Horizon launch remains blocked. No shared-checkout changes, ordinary-host
arming, deployment or push.
