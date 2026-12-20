# CP-062 — full supervisor inventory capacity qualification

Date: 2026-12-20  
Repository: TEST11R/zero-horizon  
Branch: work/cp062-supervisor-capacity  
Parent: CP-061 e046d777d9cfe279ad0bbb6e8a93afc6b7d45f92

## Objective

Exercise the complete 64-entry supervisor half of the CP-059 128-slot protected-group inventory. Enroll 64 distinct supervisor processes into one group, verify each uses a distinct slot, reject supervisor 65 before it can consume a slot, authorize all 64 under the same group generation and lease deadline, then revoke and reap the full set.

No production BPF/reaper logic was changed in this checkpoint.

## Test sequence

The disposable guest:

1. Initializes the production seal and forks 64 long-lived supervisor candidates.
2. Opens a pidfd for each and calls the owner-only arcum_seal_add_pidfd() enrollment path.
3. Forks a 65th candidate and attempts enrollment. It must fail with E2BIG, before the protected PID table or inventory is changed; the owner kills and reaps the rejected process.
4. Authorizes all 64 enrolled supervisors with one generation and one absolute expiry, each using a distinct proof digest.
5. Arms only after all 64 supervisor TASK_STORAGE records and inventory slots are authorized.
6. Waits for the common lease deadline and calls the normal two-pass bounded reaper.
7. Requires all 64 supervisor entries to be marked revoked and all 64 referenced tasks to accept SIGKILL, with no failures.
8. Wait-reaps all 64 supervisors and verifies the admission state is CLOSED with zero in-flight tickets.

The expected upper-half inventory slots are 64 through 127. There are no workload entries in this test, so the 128-entry map still yields 258 iterator callbacks across the two passes.

## Results

Oracle 7.0.0-1017-oracle AArch64 QEMU TCG: **3/3 fresh boots passed**.

Every serial capture contains:

- PASS 64 supervisor slots enrolled; supervisor enrollment 65 rejected with E2BIG
- PASS all 64 distinct supervisor inventory slots authorized and armed
- bounded task index scanned=258 storage=128 group=128 role=128 lifecycle=128 revoked=64 identity=128 matched=64 signaled=64 failed=0
- arcum-seal: revoked group scan matched=64 sent-SIGKILL=64 failed=0
- PASS bounded reaper scanned all 64 supervisor slots and reaped all 64 supervisors
- ZH056_ADMISSION_DRAIN_PASS
- ZH062_SUPERVISOR_CAPACITY_64_PASS
- guest exit 0

Evidence: zero-core/tests/results/cp062-supervisor-capacity-20261220/final/supervisor-capacity-64/ contains the three compressed serial logs and SHA-256 manifest. The test/kernel/binary input hash manifest is at final/input-sha256.txt.

## Validation

The focused guest binary compiled, BPF source-custody checker passed, runner shell syntax passed, and the 3-boot QEMU capacity matrix passed. Full make -j2 all and make -j2 test-portable are part of the CP-062 closeout batch and must be green before the checkpoint is committed.

## Boundary

CP-062 verifies all 64 supervisor slots and the 65th enrollment rejection for the current owner and group lifecycle. It does not qualify partial supervisor TASK_STORAGE/inventory publication failure, owner death between inventory publication and TASK_STORAGE update, owner death during reaping, broker restart, stale-generation recovery, slot reuse or multi-generation supervisor rollover. CP-061 separately qualifies two supervisors with workloads, but this CP-062 test has no workload children.

ZH-015 remains PARTIAL. Durable owner-death/restart/replay recovery, host/provider anti-rollback, fixed-TTL/no-renewal acceptance, native x86 hardware/KVM, production KVM/Firecracker/jailer/attestation, physical power-loss, broad task-exit/task_free/namespace/thread/clone3 lifecycle and independent kernel/BPF/LSM review remain open. No deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.
