# Zero-Horizon Checkpoint — ZH-CP-057

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Landing branch: integration/mini-horizon-v2-import
Active work branch: work/zh050-lock-witness-authority
CP-055 baseline: f224f126fa2ab025ae9f65c9fad0a8a0fa435063
CP-056: 3fddca03f795019c6f038011e860cd708f2a9419

CP-056 adds an atomic task-admission close/count barrier on top of CP-055's two-pass protected-group teardown.

Implementation:
- A pinned 64-bit admission-state ARRAY map combines CLOSED (bit 0) and the in-flight count (increments of 2). The task_alloc BPF program reserves by bounded compare/exchange only while CLOSED is clear.
- A pinned task_struct-pointer pending HASH records each reserved task until completion. Child TASK_STORAGE and pending-map failures after reservation release the counter; missing accounting state fails closed and causes the owner drain to time out.
- Successful fork completion is paired through sched_process_fork after task-list publication and before wakeup. Failed fork completion is paired through bpf_lsm_task_free. Both delete the same pending key first, so the counter is decremented at most once.
- The first revoke-iterator callback atomically ORs CLOSED. The owner waits for CLOSED plus zero in-flight admissions with a monotonic five-second timeout. The SIGKILL iterator cannot start if closure or drain is not proven.
- The two maps are pinned and frozen against userspace mutation before sealed=1. The two completion links are retained in the owned-link inventory; expected inventory is now 17.
- A portable CAS regression covers 32 held admissions, idempotent duplicate completion, and 32 concurrent close/admission races.
- The QEMU lease-expiry runner requires the explicit ZH056_ADMISSION_DRAIN_PASS marker.
- CP-057 adds 16 real-kernel short-lived fork/exit/waitpid cycles before the long-lived workload; the production source checker requires this regression.

Validation:
- Production BPF source-custody checker: PASS.
- make all: PASS.
- make test-portable, including the new CAS regression: PASS.
- AArch64 QEMU TCG on Oracle 7.0.0-1017-oracle: full-seal-init 3/3; arm-success 3/3; lease-expiry/group teardown 3/3.
- The post-marker lease-expiry matrix: 3/3. Each log shows `task-admission-drain closed=1 in_flight=0` between revoke pass 0 and kill pass 1, then `ZH056_ADMISSION_DRAIN_PASS`.
- CP-057 lifecycle-churn matrix on the same kernel: 3/3. Each run completed 16 transient fork/exit/reap cycles, then drained and reaped the supervisor plus workload; logs and SHA-256 manifests are retained.
- `sh -n scripts/run-production-bpf-guest.sh` and `git diff --check` passed.

Qualification boundary:
- The guest expiry lifecycle naturally reaches the drain with zero in-flight reservations. A deterministic kernel-level test that deliberately stalls a real fork after its task_alloc reservation and before sched_process_fork/task_free completion has not yet been added. The portable held-ticket model tests this state-machine case but is not a substitute for forced in-kernel interleaving evidence.
- The reaper still scans the full system task list twice; a bounded group index remains open.
- Generic descendant exit/reap and broader task_free/exit, PID/TID, namespace and high-fan-in races; stale-generation/restart and owner-death recovery; lease renewal; independent kernel/BPF review; native x86 hardware/KVM; production outer-runtime; physical power-loss; host/provider anti-rollback and attestation remain open.
- ZH-015 remains PARTIAL. ZH-004 remains BLOCKED. ZH-008 remains BLOCKED. ADR-0001 remains PROPOSED. ZH-010 remains BLOCKED. ZH-011 remains PLANNED and ZH-012 remains deferred.
- No main merge, deployment, canonical SSDB mutation or ordinary-host Zero arming occurred.

See docs/CP-056-ATOMIC-TASK-ADMISSION-DRAIN.md, docs/CP-057-LIFECYCLE-CHURN-QUALIFICATION.md, and zero-core/tests/results/cp057-lifecycle-churn-20261220/final/.