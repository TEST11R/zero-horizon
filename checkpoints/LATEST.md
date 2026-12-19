# Zero-Horizon Checkpoint — ZH-CP-032

**Date:** 2026-12-19
**Repository:** TEST11R/zero-horizon
**Worktree:** /var/lib/sentinelx/zero-horizon-group-task-storage
**Branch:** work/zh032-group-task-storage
**Parent checkpoint:** ZH-CP-031
**Scope:** bounded pre-enrolled production group set with retained pidfd identity, owner-thread-only registration, stale PID rejection and two-member full-arm AArch64 guest qualification.

The production single-protected-PID bookkeeping is now a bounded 64-member set. The API accepts either a PID or a caller-provided pidfd, retains a duplicate pidfd, checks target identity/liveness, rejects post-seal or non-owner-thread registrations, and treats a reused numeric PID as a new unprotected task rather than silently inheriting an old member's exclusion. Arm preflights every PID-map entry and retained pidfd. Foreign BPF-link revocation and existing-task blindfolding account for all live registered members.

The exact Oracle 7.0.0-1017 AArch64 QEMU TCG runner passed three full production initialization boots and three full-arm boots with two registered workers. Each arm boot rejected a stale pidfd, loaded/pinned the 13 production LSM links, revoked foreign link FDs, froze state, published sealed=1, and passed owner/non-owner policy checks. Compressed serial evidence is in zero-core/tests/results/oracle-1017-aarch64-two-member-group-arm-run-{1,2,3}.serial.log.gz; all hashes are recorded in the CP-032 history file and ZH-T053.

Build/regression: AArch64 make clean all, make test-portable, BPF custody checker, and git diff --check passed.

Limits: This is a pre-enrolled bounded set, not production TASK_STORAGE descendant admission. Production bpf_lsm_task_alloc, one-shot descendant spawn permits, complete atomic group prepare/freeze/commit/revoke/restart, authenticated supervisor lifecycle, kernel-enforced measured exec, broker-wired crash/reboot recovery, remaining clone/task_free/exit/namespace/concurrency coverage and independent security review remain open. ZH-015 remains PARTIAL; protected Mini Horizon launch remains blocked. This work was not deployed or pushed.
