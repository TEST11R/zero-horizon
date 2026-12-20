# CP-063 — supervisor publication rollback qualification

Date: 2026-12-20  
Repository: TEST11R/zero-horizon  
Branch: work/cp063-supervisor-publication  
Parent: CP-062 2b832df9e750d5f89cad08fb31a9005598be1609

## Objective

Close the partial supervisor publication gap found after CP-062. The previous authorization path wrote the fixed inventory slot before changing the task's TASK_STORAGE record. A failed TASK_STORAGE update could leave a stale inventory slot. The reverse ordering also requires a transaction: if TASK_STORAGE promotion succeeds but inventory publication fails, the exact original pending record must be restored or ARM must stay blocked.

## Implementation

- Reorder supervisor publication: first promote the exact pidfd-keyed TASK_STORAGE record, then publish its fixed inventory entry.
- If inventory publication fails, restore the complete original PENDING TASK_STORAGE record and preserve the original error. If that rollback also fails, surface `EUCLEAN` and leave the group unarmable.
- Track supervisor authorization by a 64-bit slot bitmap as well as the count, so a repeated authorization or recovery of a partially published record cannot double-count a slot.
- Make the already-promoted supervisor path repair a missing inventory entry and increment the count only once after publication is complete.
- Add deterministic fault injection and map readback helpers only under ARCUM_LINK_TESTING. These hooks are not compiled into the production broker.

## Qualification sequence

The disposable Oracle 7.0.0-1017 AArch64 guest executes the real BPF map update paths and tests three failure boundaries:

1. Fail the TASK_STORAGE promotion. The record remains PENDING, the inventory slot remains empty, and ARM is refused.
2. Allow TASK_STORAGE promotion but fail inventory publication. The code restores the original PENDING record; the inventory remains empty and ARM is refused.
3. Allow TASK_STORAGE promotion, fail inventory publication and then fail the rollback update. The record remains supervisor-role but unindexed; the API returns `EUCLEAN` and ARM is refused. A later retry repairs the inventory, then duplicate authorization remains idempotent and ARM succeeds.

After repair, the test waits for the fixed lease expiry, runs the normal two-pass reaper, requires one match and one accepted SIGKILL with zero failures, and wait-reaps the supervisor.

## Results

Oracle 7.0.0-1017-oracle AArch64 QEMU TCG: **3/3 fresh boots passed**.

Every run reports all of the following:

- TASK_STORAGE update failure left a PENDING record and empty inventory.
- Inventory update failure rolled TASK_STORAGE back to PENDING.
- Failed rollback left an unindexed supervisor record and ARM blocked.
- Retry repaired the partial record exactly once; duplicate authorization was idempotent.
- Reaper scan: 258 callbacks, one match, one accepted SIGKILL, zero failures.
- Supervisor wait-reaped; guest exit 0.
- ZH063_SUPERVISOR_PUBLICATION_ROLLBACK_PASS.

Evidence: `zero-core/tests/results/cp063-supervisor-publication-20261220/final/`. The SHA-256 manifest was checked after copying the three raw serial logs, compressed serial logs and initramfs images into the repository.

## Validation

The focused disposable guest binary compiled without warnings and the three fresh QEMU TCG boots passed. Full `make -j2 all`, `make -j2 test-portable`, BPF source-custody checking, runner syntax and `git diff --check` are part of the closeout and are recorded in the final checkpoint after completion.

## Boundary

CP-063 closes the in-process partial-publication and rollback/retry behavior for one supervisor slot. It does **not** simulate owner-process death, kill the broker during a multi-supervisor revoke, restart a broker against surviving kernel state, prove stale-generation anti-replay across restart, or prove that a failed rollback is durably recoverable after loss of the owner process. The current per-process authorization bitmap and retained pidfds are not persistent recovery state.

ZH-015 remains PARTIAL. Owner death during enrollment/reaping, broker restart/stale-generation recovery, broader task exit/reap/task_free, PID/TID reuse, threads, nested namespaces, clone3/high-fan-in, host/provider anti-rollback, physical power loss, production KVM/Firecracker/jailer/attestation, native x86 hardware and independent kernel/BPF/LSM review remain open. No deployment, ordinary-host Zero arming, canonical SSDB mutation or main/integration merge occurred.
