# Terminal V4 legacy Account projection (offline source contract)

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This is Item 2 preparation. It does not read, modify, restart or replace the
installed Terminal/SSDB services. Do not run against the existing installed
state or the expired 2026-12-30 capture. Item 3 must independently obtain a
fresh, quiescent signed origin and a qualified canonical isolated placement.

## Authority and exact bounds

The existing frozen-origin verifier authenticates all original 20 members.
The Account plan preparation derives the exact Pilot UUIDs, member IDs,
current Master, rank, active/revoked status, revisions, one legacy Ship, source
category commitments and full commercial entitlement record. Its separate
destination witness must be independently supplied and pinned, not derived
from an untrusted caller or fabricated from an empty-looking destination:

- format: zh-t4-account-placement-witness-v1
- destination_root and destination_connection: disjoint absolute private
  copied destination; descriptor, backend socket and key custody within it
- connection_sha256: independently pinned exact descriptor bytes
- destination: exact protected/private ZeroAppAccounts RackRoute for the
  original platform UUID, revision 1 and exact independent Rack identity
- seed_version 1, seed_next 7, seed_created_at: independent exact seed values;
  exclusive_seeded_placement true; source_manifest_sha256 exact-origin bind

Prepare an unsigned deterministic proposal from a currently valid lab-signed
frozen origin and separately pinned placement witness:

```sh
python3 -IB scripts/lab/prepare-phase8-account-copy.py \
  --replica PRIVATE_FROZEN_REPLICA --manifest ORIGIN_MANIFEST \
  --manifest-sha256 INDEPENDENT_ORIGIN_PIN --signature ORIGIN_LAB_SIGNATURE \
  --witness INDEPENDENT_PLACEMENT_WITNESS --witness-sha256 INDEPENDENT_WITNESS_PIN \
  --output NEW_PRIVATE_PLAN
```

The existing lab owner must independently verify and sign the full exact plan.
The source signature alone does not confer destination placement or adoption.
The plan pins immutable source/category commitments, expiry, destination
descriptor, exact seed and copy fields. No signing key is created or read by
application code.

The Rust offline entry point verifies the complete independently pinned
plan bytes, strict Ed25519 signature against the existing owner lab key digest,
current time, exact descriptor and isolated backend paths. Ordered singleton
projection verifies every seeded/committed row and empty generic records
table, including foreign rows outside the allocator. One atomic transaction
contains at most 14 payload rows, one immutable receipt and one fence update
(canonical maximum 16 changes); the bounded byte check is also unchanged.
Larger plans, multiple distinct memberships for the same Ship/Pilot, absent
historical observations or unsupported source metadata refuse without truncation.
Do not split or raise the canonical commit/page limits. A future larger source
needs independently qualified resumable per-batch exact custody.

## Execute only after independent signatures and placement qualification

Use the explicit wrapper, never an HTTP import route. It re-verifies both
current signatures and the deterministic source plan, protects current ERA
service paths, copies the independently pinned exact built binary into a
new private run folder, invokes only its offline subcommand, and re-verifies
the entire frozen source and category evidence after completion:

```sh
python3 -IB scripts/lab/run-phase8-account-copy.py \
  --replica PRIVATE_FROZEN_REPLICA --manifest ORIGIN_MANIFEST \
  --manifest-sha256 INDEPENDENT_ORIGIN_PIN --signature ORIGIN_LAB_SIGNATURE \
  --witness INDEPENDENT_PLACEMENT_WITNESS --witness-sha256 INDEPENDENT_WITNESS_PIN \
  --plan SIGNED_PLAN --plan-sha256 INDEPENDENT_PLAN_PIN --plan-signature PLAN_LAB_SIGNATURE \
  --binary QUALIFIED_OFFLINE_HOST_BUILD --binary-sha256 INDEPENDENT_BUILD_PIN \
  --run-root NEW_PRIVATE_RUN_FOLDER --mode apply
```

Repeat with the SAME exact signed plan and another private run folder only
while it is current. Once committed, exact readback returns Exact with no
write or fence change. For lost/unknown outcomes the actual code compares
the full expected destination; only exact commits succeed. Never automatically
retry a mutation after an uncertain return. Explicit reconcile is read-only,
uses the same pins, and refuses a changed or crossed destination. Once the
signed plan is expired, stop; a separate approved recovery contract is required.
No result authorizes serving or activation.

## Account and entitlement semantics

The old source has no password or independently established account handle,
display name, registration date, or account ban status columns. New copied
Account projections retain each actual existing Pilot UUID and observed
native revision; handles/display names are explicitly labelled deterministic
legacy aliases, observation/bootstrap timestamps are provenance timestamps,
not invented evidence of registration. Nonowners are projected at Lvl1 with
no new Ship-creation authority; the one active Master has the mapped legacy
tier. Revoked memberships remain revoked with exact same member IDs;
account projection is not new native authorization. Commerce flags without
source proof are not granted. The original five source lanes and all original
grant, server, enrollment, audit and membership rows remain unchanged.

Credentials use a distinct legacy_operator_only_v1 encoding, no password
placeholder, password hash, token hash or raw token copy. Existing password
encoding remains byte-compatible for actual password accounts. The original
operator session file stays in its existing authority realm; the runtime
resolves an already independently verified operator UUID to the exact current
native member and corresponding active legacy Account. A separately staged
configuration must explicitly require the imported mapping receipt. Missing
or mismatched receipt/account/current membership refuses; no fallback to
new named-account workload authority. Named-account enrollment is separate.

BaseLocal -> Lvl2, Standard10G -> Lvl2, Level3Pro50G -> Lvl3.
A separate immutable legacy entitlement annotation preserves every stored
quota, usage count and executor/request/token field. The original commercial
row, its identity and revisions are never overwritten. The receipt flags each
would-shrink nominal mapping using hashed Ship identity and original versus
nominal limits. Do not use account-level defaults to replace these original
stored limits. Future named-account workload admission must reconcile the
override before granting native permissions.

The qualified scope is synthetic isolated local-development source tests.
Actual canonical SSDB adoption/placement, real user token mapping on a
properly signed current copy, and integrated native execution/serving are
still gated by Item 3 and subsequent qualification.
