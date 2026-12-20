# CP-050 Engineering Acceptance Pack — LOCK and SSDB Witness Custody

**Date:** 2026-12-20  
**Base:** `integration/mini-horizon-v2-import` at CP-049 (`9137c0012482972699bd72685fb7754e5249b3e9`)  
**Work branch:** `work/zh050-lock-witness-authority`  
**Scope:** CP-051 implements and verifies the LOCK/session boundary in this branch. SSDB recovery-witness custody remains an open production blocker; this document does not claim that fix is implemented.

## Guardrails

- Keep the CP-049 landing branch unchanged.
- Do not merge older consolidated branches over CP-049.
- Do not broaden the broker's trusted computing base to Mini Horizon, SSDB, or provider code.
- Do not treat fixture policy, SQL convention, signed files, or a local journal as an independent trust anchor.
- Keep Arcum Horizon/ANP out of the native-host first pilot.
- Preserve the existing green suites as baseline evidence; use focused tests for each patch and the relevant integration suites at a checkpoint.

## Workstream A — CP-047 LOCK/session boundary

### Decision to implement

LOCK is an owner-authorized transition that both:
1. locks/wipes the current data-key state and moves the broker to GATED; and
2. revokes the current authenticated owner channel, so any subsequent protected operation requires a fresh signed owner exchange.

This makes the API semantics explicit. Sending a successful LOCK receipt is the last application-level response on that channel.

### Required broker behavior

- Authenticate and authorize LOCK using the current owner/session generation.
- Perform the key lock/wipe and persist/record the gated transition according to the existing broker ordering.
- Send exactly one authenticated success receipt only after the lock transition is durably represented to the degree promised by the current journal contract.
- Immediately mark that channel generation unusable; do not dispatch another request from it.
- Implemented: leave the receive loop immediately after the final GATED receipt; common teardown clears the channel and revokes the supervisor session. A receipt-send failure also falls through the same teardown path while the key is already wiped and broker GATED.
- Never let a duplicate LOCK or subsequent UNLOCK/PUT/GET/other protected request on that channel revive the state.
- A new channel must perform the complete signed owner exchange and satisfy the current generation/replay policy.

### CP-051 implementation and observed result

Implemented in zero-core/src/broker.c: after key-lease revocation, key wipe, GATED state write and authenticated OK state=GATED receipt, the production receive loop now breaks. Normal teardown clears the channel and revokes the supervisor session generation. No second encrypted command is dispatched on that channel.

Implemented in zero-core/src/owner.c under ARCUM_TEST_HOOKS: the E2E owner sends PUT name=after-lock pt=00 on the exact same authenticated socket after accepting the LOCK receipt. Any response is treated as a failure; a closed/revoked channel is required.

The guest runner now requires ZH050_SAME_CHANNEL_AFTER_LOCK_DENIED_PASS in every QEMU serial log. Exact focused result: broker and owner E2E binaries compiled; 3/3 fresh AArch64 QEMU TCG boots passed. Each log records the LOCK receipt, same-channel denial, state=GATED, seal=sealed, key_held=0, and both key-lock and channel-close audit events. See zero-core/tests/results/zh050-lock-session-20261220/evidence.md.

This closes only the tested same-channel PUT case. The remaining negative/race cases below are still required before declaring the full LOCK lifecycle qualified.

### Required negative and race tests

1. LOCK succeeds; same channel attempts UNLOCK — denied/no dispatch.
2. LOCK succeeds; same-channel PUT — PASS CP-051, 3/3 QEMU boots. Same-channel GET has not been separately exercised.
3. LOCK succeeds; duplicate LOCK — denied/no second success receipt.
4. Disconnect before LOCK authentication — no false success; existing state remains governed by the pre-existing owner/session rules.
5. Disconnect after lock transition but before receipt — broker remains GATED and channel revoked.
6. Receipt write/flush fails — broker remains GATED and channel revoked.
7. Reconnect with the same stale generation/proof — denied.
8. Reconnect with a fresh valid owner exchange — allowed only under the current owner/replay policy.
9. Concurrent LOCK and a queued protected request — queued request is not processed after the lock linearization point.
10. Repeated LOCK/reconnect/disconnect cycles — no channel generation or owner state resurrection.

### Required audit distinction

Record separate, unambiguous events for:
- data-key lock completed;
- owner-channel generation revoked;
- receipt delivered (or delivery failed);
- fresh owner exchange accepted/denied.

Do not report channel revocation merely because the client normally closes its socket after receiving the receipt.

### Focused verification

- Broker unit/integration test for each case above.
- A small guest test proving the same channel cannot send a second protected request after LOCK.
- Re-run the CP-047 three-boot AArch64 QEMU TCG case after the source change.
- Run Zero Core build + portable tests for the touched broker code.
- Preserve previous evidence as baseline; do not rerun unrelated Mini Horizon template/provider suites unless shared interfaces changed.

## Workstream B — SSDB recovery witness custody

### Existing SSDB witness implementation reviewed

The pinned SSDB source (8cf908cdb58191fc8eaae2d98c18da84b4f1ba90) contains ssdb_authority::FileWitness (crates/ssdb-authority/src/witness.rs) and ADR-016. This is a useful signed, monotonic laboratory file witness for SSDB authority-audit checkpoints, but it is not the same object as Mini Horizon's row-9 queued-dispatch witness in ssdb_service_smoke.rs.

Important limits in the pinned source:
- FileWitness is an out-of-ledger filesystem object. Its directory must be outside the authority-storage rollback domain.
- Its separate-UID reader test is ignored by default and explicitly a Linux lab test. ADR-016 says lab tests use separate directories and keys on one host under one UID, the file provider does not implement an intake/publisher service for untrusted peers, and rolling back both stores can defeat freshness.
- It does not enforce insert-only on the Mini Horizon SSDB table row or make the queued task update and external file publication one atomic SSDB transaction.
- ADR-015 leaves independent witness custody, monotonic updates and provider authentication to the production adapter/deployment.

Therefore, do not treat FileWitness, Unix mode bits, SQL convention, or a fixture-only separate grant as the production fix. Production needs an engine/service-enforced publication capability with a distinct custodian principal, ordinary-client denial for UPDATE/DELETE and policy/catalog mutation, and a reviewed crash/uncertain-commit protocol at the atomic task-write boundary. If anti-rollback against provider/root is in scope, the custody epoch must be anchored outside that host/storage rollback domain.

### Security finding

Build 006Z established that an ordinary fixture grant can rewrite the recovery witness. Therefore, ordinary role/grant policy inside the same authority domain is not an adequate witness-custody boundary.

The witness is security-critical recovery evidence. Its immutability must be enforced independently of the ordinary writer grant and ordinary application transaction path.

### Required custody model

Choose and document one concrete implementation after inspecting the pinned SSDB-GRID engine/storage contract. The selected mechanism must meet all of these properties:

- A normal app/client principal cannot UPDATE, DELETE, replace, or overwrite an already-published witness.
- A normal app/client principal cannot change the policy, trigger, catalog metadata, filesystem object, or administrative API that enforces that restriction.
- The operation that publishes the initial witness is a distinct, narrowly scoped capability owned by a trusted custody component, not an ordinary data grant.
- The custody component authenticates the deployment, epoch, witness identity, expected prior state, and publisher authority.
- Re-publication is conditional and idempotent: same witness identity + same content may be accepted as a no-op; conflicting content or stale epoch is rejected.
- The witness is bound to the canonical SSDB service instance and deployment identity, not a caller-selected path or disposable fixture.
- Backup/restore cannot silently roll the witness or its policy back. Restore must validate a trusted external epoch/revocation floor before the service is admitted.
- Policy, witness, and service identity are independently verified after a real managed process restart and from a fresh authenticated V2 connection.

Do not assume SQL triggers alone are sufficient. If the same ordinary principal can alter the trigger, table owner, catalog, file, or server process, the boundary is not independent. Candidate mechanisms to assess include an engine-enforced append-only/immutable record primitive, a separate service-owned custody store/authority, or a separately protected storage object with an independently enforced publisher API. Select only a mechanism actually supported by the pinned SSDB implementation and threat model.

### CP-052 SSDB Batch 402 integration result

A separate SSDB-GRID review branch now implements the append-only row primitive and engine-held publisher provisioning. The row policy is scoped by building + flat + table and uses a distinct publisher principal; the ordinary application connection never receives the publisher seed/grant. The separate Mini Horizon runner pins 190 source files from the review branch without replacing the canonical 8cf908c fixture pin.

The updated Mini Horizon service/recovery test passed against that review branch. It verifies ordinary app insert/update/remove denial, a publisher atomic task-update + witness-insert, publisher rewrite/removal denial, old publisher grant rejection after restore, unchanged witness receipt after service restart, and isolation from the same-numbered row in another app flat. See docs/CP-052-SSDB-BATCH-402-INTEGRATION.md.

This is experimental local integration only. SSDB PR #1 remains draft/unmerged, the canonical pin remains unchanged, ZH-008 remains BLOCKED, and production publisher custody/UID isolation/anti-rollback/fresh V2 reconnect are still open.

### Required adversarial tests

1. Ordinary grant attempts UPDATE — denied.
2. Ordinary grant attempts DELETE — denied.
3. Ordinary grant attempts replace/upsert/conflicting insert — denied.
4. Ordinary grant attempts schema/catalog/trigger/policy alteration — denied.
5. Ordinary grant attempts to invoke administrative or filesystem mutation route — denied.
6. Ordinary grant attempts to replay an old epoch — denied.
7. Ordinary grant attempts to publish a conflicting witness — denied.
8. Trusted publisher publishes first valid witness — accepted exactly once.
9. Trusted publisher repeats identical publication — idempotent; no mutation.
10. Trusted publisher attempts different bytes under same identity/epoch — denied.
11. Backup restore with older witness or policy epoch — service remains unavailable pending trusted recovery.
12. Managed service restart: old process is observed exited, new process identity/epoch is observed, policy and witness are read back, then a fresh authenticated V2 client verifies exact witness bytes.
13. Kill/fault between witness publication, journal update and acknowledgement — recovery is fail-closed and does not redispatch an uncertain effect.

### Required evidence

Each test must record:
- exact SSDB-GRID source revision and storage backend;
- service process identity before/after restart;
- deployment ID, service epoch and witness ID (redacted as needed);
- principal and capability used;
- attempted operation and observed result;
- exact witness bytes/hash before and after;
- policy/catalog digest before and after;
- whether a fresh authenticated V2 reconnect was used.

The current eight SSDB restart-evidence verifier tests verify evidence parsing/consistency only. They do not establish witness immutability or canonical service qualification.

## Workstream C — single-core integration rule

Zero and Mini Horizon remain one integrated Zero-Horizon platform with a narrow authority boundary:
- shared lifecycle, identity references, task model, policy vocabulary and versioned local contracts;
- Mini Horizon schedules and coordinates work inside the protected Zero-managed runtime;
- Zero remains the final authority for admission, revocation, cryptographic custody and protected-group enforcement;
- broker secrets and authority are not exposed to Horizon/provider code;
- no network hop or product split is introduced for the local native-host pilot without a demonstrated need.

This workstream does not authorize production runtime composition ahead of the accepted ADR-0001 and ZH-015 kernel authority gates.

## Exit criteria for CP-050

CP-050 is implementation-complete only when:
- the LOCK behavior is implemented and its same-channel negative guest test passes;
- the SSDB mechanism is selected from the pinned implementation, implemented in the canonical engine/service boundary, and all ordinary-grant adversarial tests pass;
- focused Zero and SSDB suites pass;
- source revisions, exact commands, logs, limitations and reviewer decisions are recorded in a new immutable checkpoint.

A handoff document, fixture-only test, policy proposal or passing parser test does not close CP-050.
