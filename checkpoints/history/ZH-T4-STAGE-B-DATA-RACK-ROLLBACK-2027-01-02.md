# Stage B data-rack rollback protection and isolated rehearsal — 2027-01-02

lab rehearsal, synthetic witnesses, NOT a real migration.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

- ssdb-grid work/grok-t4-rollback-20270102: 49eeda6d5db60f32b241da6681eedbe7fb88b185, based on 4415529fbfe93a3e628a506ffef3051b43932b70.
- Zero Horizon preflight pins the new native binary. See scripts/lab/ssdb-data-rack-rollback-pin.json.

## Behavior

The Registry stores one entry per migrated data rack: lane, scope, adoption binding, monotonic revision, latest committed generation and SHA-256 of the committed encrypted frames.
The first verified start enrolls only an unchanged adopted baseline. A missing Registry entry on a later changed rack is refused.
Each write records a pending commit in the Registry, durably writes the data rack, then finalizes the Registry entry before returning an acknowledgment.
After a crash, recovery finalizes the new state if the data was written, or clears the pending commit if the previous state remains. Any other state is refused.
Server startup, each connection and native rack opens/reads refuse older or different data.
The immutable quarantined Vault fence stores its revision and digest atomically with its witnessed Registry receipt; Vault checks and signed readbacks compare it.
Data-revision writes do not change the Registry policy audit trail, because the serving process does not hold the recorder signing key. The existing Registry witness continues to verify policy checkpoints; it does not independently witness each data revision.
Offline administrative backup and restore commands were not changed.
This protects against rollback of the data rack while the current Registry remains.

## Verification

- ssdb-storage --lib: 44 passed, 0 failed, 5 ignored. Includes 4 new tests; one kills a child process with SIGKILL at each of three commit boundaries (after pending Registry record, after data write, after finalization).
- ssdb-authority critical fence: 1 passed, 0 failed.
- ssdb-reception legacy_adoption_cli 2, legacy_route_registration 1, witnessed_migration 1: 4 passed, 0 failed.
- Zero Horizon preflight tests against the new binary: 9 passed, 0 failed.

## Rehearsal

Evidence: /data/zeromium-build/grok-hourly/sr3.
Fresh capture: /data/zeromium-build/candidates/stageB-origin-grok-hourly-20270102T054048Z.
Manifest SHA-256 4e0ffe3bed9ecf7d283d221e8158f3fb35f0fb308e89b16a7e45f52526691f33.
Three identical hash rounds, 40 seconds apart, 11:10:48–11:12:08 IST; generation 1; no writers.
Pinned lab owner key signed the origin; separate lab-only recorder and Vault approver keys were used. Owner key access time was unchanged.
Full preflight passed. Rehearsal completed at 11:12:55 IST, within the signature window ending 11:27:09 IST.

- 12/12 harness invocations completed.
- 107 individual checks passed, 0 failed (previous rehearsal: 96 passed, 5 failed).
- Before and after restart, source and destination matched exactly: ship 80, admin 14, commercial 2, radio 1, Vault fence 1; accounts 11 original rows. All six categories matched, and 68 unclassified ordinary records were preserved.
- 5/5 served native lanes (ship, admin, commercial, radio, accounts) recovered all original rows and the acknowledged extra write after SIGKILL.
- Each of those five refused the older data rack at startup with the Registry mismatch error, and refused reads when the older rack was restored while the server was running.
- The quarantined Vault refused its pre-adoption source rack for both check and signed readback, and refused a differing Registry digest.
- Corruption, Registry rollback, wrong pins and crossed-lane/stale connections remained refused.

Live services were not restarted or replaced. Real migration on live data remains a separate step.
