# Stage B isolated native migration rehearsal — 2027-01-02

lab rehearsal, synthetic witnesses, NOT a real migration.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

- Base: zero-horizon work/grok-t4-finish-20270102 089f4b3dcaf69d1fef85e0d7ae9fc1ea4762c728.
- ssdb-grid: 4415529fbfe93a3e628a506ffef3051b43932b70.
- Fresh signed origin: /data/zeromium-build/candidates/stageB-origin-grok-hourly-20270102T042214Z, manifest SHA-256 d2a3a95808db9f5862e580baeb9f5d201da2026dd498df83c50fb4cc2bb8101e.
- Quiescence: three identical hash rounds 40 seconds apart, generation 1, no writers; 20 private root-owned members copied.
- Evidence and harness: /data/zeromium-build/grok-hourly/sr2; corrected comparison: /data/zeromium-build/grok-hourly/sr2/r/comparison-corrected.json.
- Owner signatures: pinned lab owner key. Recorder and two Vault approvers: separate random lab-only keys inside the rehearsal directory. Registry and recorder witnesses were synthetic.

Full preflight passed. Vault, ship, admin, commercial and radio were adopted into isolated native storage; the account projection was also adopted into an additional native lane.

| Lane | Source rows | Destination rows | After SIGKILL and restart |
|---|---:|---:|---|
| ship | 80 | 80 | exact, plus acknowledged write |
| admin | 14 | 14 | exact, plus acknowledged write |
| commercial | 2 | 2 | exact, plus acknowledged write |
| radio | 1 | 1 | exact, plus acknowledged write |
| vault critical fence | 1 | 1 | encrypted and quarantined; no separate SIGKILL test |
| accounts | 11 projected rows | 11 | exact, plus acknowledged write |

Every ordinary source records table was empty and remained empty before the test write.
Categories (counts and digests matched before and after restart): ships 3, pilots 2, servers 1, enrollment_state 16, audit_history 7, vault_bindings 0. Unclassified ordinary records: 68 preserved.
Account projection: 1 account, 1 ship, 1 member.

12 of 12 harness invocations completed successfully. Individual checks: 96 passed, 5 failed.
The five failures are the same security defect: replacing only the native data rack with its older authentic copy left it readable in ship, admin, commercial, radio and accounts.
Corruption, Registry rollback, wrong pins and crossed-lane connections were refused.

The initial comparison.json reported eight additional mismatches because the reporting code omitted table names from destination dumps. The supplemental comparison takes table names from the destination's published routing metadata; every field then matches. Both reports are retained.

The isolated readback route used larger resource limits (64-row pages, 65536-byte output, 64 records, 1000 wakes). Product defaults were not changed.
Live services were not restarted and live data was only read.

Open: fix data-rack rollback detection before migrating real data. The real migration remains a separate step.
