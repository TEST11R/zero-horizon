# CP-058 — deterministic held-fork drain and concurrent admission fan-in

Date: 2026-12-20
Repository: TEST11R/zero-horizon
Work branch: `work/cp058-held-fork`
Parent checkpoint: CP-057 (`63718648`)

## Objective

CP-056 introduced a packed admission CLOSED/in-flight state and a fail-closed drain before the SIGKILL iterator. CP-057 exercised transient real-kernel fork/exit/reap cycles, but its expiry test naturally reached the drain with no in-flight reservations.

CP-058 adds the missing deterministic in-kernel interleaving: hold a real fork inside the sleepable BPF `task_alloc` hook after it reserves its admission ticket and records the pending task, close admission from the owner concurrently, and prove that the drain cannot complete until the fork reaches its completion hook.

## Test-only fault gate

The normal production build keeps `g_task_admission_usercopy_fd == -1`. The optional user-copy fault gate is created only through `ARCUM_LINK_TESTING` test support and is not created by the production broker.

For the disposable guest test:

1. The test prepares a one-entry BPF array containing the address of a missing user page.
2. The supervisor child creates and registers its own userfaultfd after the setup fork, then passes the descriptor to the owner over `SCM_RIGHTS`.
3. The owner authorizes and arms that supervisor.
4. The supervisor performs a real `fork()`. The BPF `task_alloc` hook performs its normal group-budget decrement, atomically reserves the admission ticket, creates TASK_STORAGE, and inserts the pending task key. Its optional sleepable `bpf_copy_from_user` call faults on the registered page before `sched_process_fork` can publish completion.
5. The owner observes the page-fault event and reads the admission state. The required precondition is `closed=0, in_flight=1`.
6. At lease expiry the owner runs the regular revoke/reaper path. A periodic signal handler resolves the userfault only after it observes the CLOSED bit and a still-nonzero in-flight count.
7. The successful fork then reaches `sched_process_fork`, removes its pending key and decrements the count. The owner drain observes CLOSED plus zero before the SIGKILL iterator runs.
8. The second iterator pass finds both the supervisor and the newly published child, sends SIGKILL to both referenced tasks, and the subreaper waitpid loop confirms both are reaped.

The injected copy-failure path also deletes its pending key before releasing the ticket, so the subsequent real `bpf_lsm_task_free` completion finds no pending key and cannot decrement the same ticket twice. A failed deletion is fail-closed: the ticket remains outstanding and the owner drain times out rather than running the kill pass.

## Results

### Deterministic held-fork race

Oracle 7.0.0-1017 AArch64 QEMU TCG: **3/3 fresh boots passed**.

Each serial capture contains all of these independent assertions:

- `PASS real task_alloc held after reservation: closed=0 in_flight=1`
- `task-admission-drain closed=1 in_flight=0`
- `PASS revoke closed admission while fork was held; drain waited for publication; kill pass found and reaped child`
- `ZH056_ADMISSION_DRAIN_PASS`
- `ZH058_HELD_FORK_RACE_PASS`
- guest exit 0

The reaper reports two matched tasks, two accepted SIGKILLs and zero failures. The guest verifies waitpid for the supervisor and the adopted child.

Evidence: `zero-core/tests/results/cp058-task-admission-races-20261220/final/held-fork-race/` (three compressed serial logs, input hashes and SHA-256 manifest).

### Sequential churn plus concurrent fan-in

The lease-expiry regression retains the CP-057 wave of 16 sequential short-lived fork/exit/waitpid cycles and adds a separate wave of 16 children forked before the supervisor starts waiting for them. All 16 children must be admitted, publish, exit and be reaped before the long-lived workload starts.

Oracle 7.0.0-1017 AArch64 QEMU TCG: **3/3 lease-expiry/fan-in boots passed**. The expiry run still closes/drains admission and reaps the supervisor/workload. Evidence is stored under `zero-core/tests/results/cp058-task-admission-races-20261220/final/concurrent-fanin-expiry/`.

### Failed-fork pending-key rollback

The disposable guest also forces the optional post-reservation user copy to fail with an invalid userspace address. The actual fork returns `ENOMEM`; the test then verifies the pending key was deleted and the admission word returned to open/count-zero. Lease expiry subsequently closes admission, drains to zero and reaps the supervisor only (one matched task, one accepted SIGKILL, zero failures). The `task_free` completion hook runs after the rollback and cannot decrement the ticket a second time because its pending key is already absent.

Oracle 7.0.0-1017 AArch64 QEMU TCG: **3/3 fresh boots passed**. Every run contains `ZH058_TASK_FREE_ROLLBACK_PASS` and guest exit 0.

Evidence: `zero-core/tests/results/cp058-task-admission-races-20261220/final/failed-fork-rollback/`.

## Build and regression validation

- Production BPF source-custody checker: PASS.
- `make -j2 all`: PASS.
- `make -j2 test-portable`: PASS.
- `sh -n scripts/run-production-bpf-guest.sh`: PASS.
- `git diff --check`: PASS.

## Qualification boundary

CP-058 closes the deterministic held-fork interleaving gap for the tested Oracle AArch64 QEMU TCG kernel and adds a 16-way concurrent admission wave. It does **not** close ZH-015.

Still open:

- The reaper still performs two full-system task-iterator scans; a trustworthy bounded O(group-size) inventory is not implemented. It must use kernel-supported referenced-task lifetime/custody, not stale raw task pointers.
- The injected post-reservation copy-failure case and its subsequent task_free no-op are now qualified 3/3. Other failed-fork/task_free states, task exit/reap, PID/TID reuse, namespace, clone3-flag, thread and larger high-fan-in race matrices remain open.
- Owner-death, broker restart, durable generation/revocation floor, replay and recovery across hostile snapshot rollback.
- Lease renewal is not implemented; the current policy is a fixed signed TTL. In-place renewal must not be introduced without an owner-authenticated, generation-bound transition.
- Native x86 hardware/KVM, supported distro/kernel matrix, production KVM/Firecracker/jailer path, host attestation and physical power-loss testing.
- Independent kernel/BPF/LSM security review and threat-model sign-off.
- Canonical SSDB witness custody and installed-service integration, accepted ADR-0001, protected Mini Horizon runtime, Auth/AMF adapters and Terminal V4 pilot remain separate gates.

No ordinary-host Zero arming, deployment, canonical SSDB mutation or integration/main merge occurred. ZH-015 remains PARTIAL; ZH-004 remains BLOCKED; ZH-008 remains BLOCKED; ADR-0001 remains PROPOSED.
