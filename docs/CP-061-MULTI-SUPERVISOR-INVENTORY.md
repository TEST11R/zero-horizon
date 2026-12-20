# CP-061 — multiple supervisor inventory qualification

Date: 2026-12-20  
Repository: TEST11R/zero-horizon  
Branch: `work/cp061-multi-supervisor`  
Parent: CP-060 `90b470ca103985bf9ca686a0b466044330d6e3b3`

## Objective

Verify that two distinct supervisors can be enrolled in one protected group, receive separate upper-half inventory slots, each publish a workload into the lower-half inventory, and both be revoked by the first iterator pass and terminated by the second iterator pass.

This is an integration test of the CP-059 inventory layout and CP-055/056 revocation/drain path. No production BPF/reaper logic was changed.

## Test sequence

The disposable guest:

1. Initializes the production seal and creates two supervisor processes.
2. Opens a pidfd for each and enrolls both with the owner.
3. Authorizes both supervisors for the same group generation and lease deadline, with distinct proof digests.
4. Arms the seal only after both supervisor records have been written to their respective upper-half slots.
5. Triggers each supervisor to fork one long-lived workload. The successful completion hook publishes one workload entry for each.
6. Waits for the common lease deadline and invokes the regular group reaper.
7. Requires the two-pass iterator to report four matching protected members, four accepted SIGKILLs and zero failures.
8. Wait-reaps both supervisors and both adopted workloads, proving terminal teardown of the full four-process test group.

The expected inventory composition is two supervisor slots (64 and 65) plus two workload slots (0 and 1). The owner remains excluded from the kill pass.

## Results

Oracle `7.0.0-1017-oracle` AArch64 QEMU TCG: **3/3 fresh boots passed**.

Every run reports:

`bounded task index scanned=258 storage=6 group=6 role=6 lifecycle=6 revoked=2 identity=6 matched=4 signaled=4 failed=0`

It also reports two supervisor enrollments, two supervisors revoked, four accepted SIGKILLs, zero failures, `ZH061_TWO_SUPERVISORS_PASS`, and guest exit 0. The owner confirms both supervisors and both adopted workloads are wait-reaped.

Evidence: `zero-core/tests/results/cp061-multi-supervisor-20261220/final/two-supervisors/` contains three compressed serial logs and a SHA-256 manifest; input hashes are retained at `final/input-sha256.txt`.

## Validation

- Two-supervisor guest mode: 3/3.
- `python3 scripts/check-bpf-command-custody.py`: PASS.
- `sh -n scripts/run-production-bpf-guest.sh`: PASS.
- `git diff --check`: PASS.
- Full `make -j2 all` and `make -j2 test-portable` are run as part of the CP-061 closeout batch.

## Boundary

This validates two supervisor slots in one group, not all 64 supervisor slots or concurrent supervisor slot exhaustion. Supervisor slot reuse, partial enrollment/publication failure, owner death during multi-supervisor revocation, broker restart, cross-generation recovery, PID namespace/thread/TID and clone3 cases remain open.

ZH-015 remains PARTIAL. No production deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.
