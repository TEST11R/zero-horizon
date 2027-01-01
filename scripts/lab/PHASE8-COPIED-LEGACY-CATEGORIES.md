# Phase 8 copied-origin legacy extraction and category commitments

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This source-only helper selects the genuine captured layout
`CAPTURE/zero-horizon/terminal-v4`; it does not inspect the original installed
`/var/lib/zero-horizon/terminal-v4`. The existing strict legacy verifier
checks all 20 required members (five root files and three per exact lane),
private no-follow custody, exact lane identity/paths/table shape and current
independently signed `zh-terminal-legacy-replica-v1` manifest. The manifest
must be prepared from a genuinely externally confirmed quiescent source,
independently reviewed and signed using the existing owner trust, with its
exact byte hash separately retained. A stable online file copy, an unsigned
proposal, a timestamp, or matching hashes alone does not prove quiescence.
No signature or authority is generated here.

The known Stage A backup layout has the required Terminal directory, but
its observed stable before/after file copy is not independent quiescence.
Do not select the older sibling pre-sync capture. Obtain the actual current
quiescent legacy source witness from existing authorized custody first.
Never overwrite, reset permissions, modify the original live state or
manufacture source evidence to satisfy the check.

Use only on the independently witnessed, owner-private frozen capture:
```sh
python3 -IB scripts/lab/copy-phase8-legacy-replica.py \
  --capture PRIVATE_CAPTURE_ROOT \
  --manifest INDEPENDENT_SIGNED_MANIFEST --manifest-sha256 INDEPENDENT_PIN \
  --signature INDEPENDENT_OWNER_SIGNATURE \
  --destination NEW_PRIVATE_REPLICA --receipt NEW_PRIVATE_RECEIPT
```

The output is a new private exact replica; the source and destination are
independently reread and verified, and the separately created private source
receipt contains counts and canonical hashes only. No raw keys, values,
customer identifiers or credentials are printed. The required historical
Vault key member is copied only as opaque custody bytes under the existing
20-member contract; it is never used as an active Vault credential or
exported in the receipt. A failed/partial destination remains quarantined.
Never reuse it or infer successful migration from its presence.

The source category commitments use exact existing typed fields:
- Ships: admin `SHIP_DIRECTORY` and Ship authority/policy control records.
- Pilots: actual UUID membership role/state records and admin
  `PILOT_SHIP_MEMBERSHIP`.
- Servers: Ship `RESOURCE_V1` rows whose typed resource is `server`, and
  server details/transfer records.
- Enrollment state: tickets, claims, generations, install/phase8 identity
  state, revocations, grants/delegations and related authority records.
- Vault bindings: Ship connector records with a nonzero secret reference;
  this is binding metadata, not a recovered credential. The existing
  Vault-fence-only gate is separate and refuses any credential row.
- Audit history: known Ship/agent/connector audit events and floors,
  administration grant events and audit records/sources.

Counts are **records**, not deduplicated logical entities. Each commitment
contains full original lane, table ID/schema, row ID/storage version and
typed values under domain `ZH-legacy-category-content-v1`, sorted by
lane/table/row. Membership rank/state/tenant and grant/revocation fields are
therefore included without plaintext reporting. Other valid product rows
remain copied exactly and are counted as unclassified, never silently
discarded. No inference of extra category names or logical identity from an
unknown kind. Ordinary native table-wide exact content comparison at the
preceding Stage B checkpoint can later establish equality of the complete
typed rows; this source receipt is not independent destination measurement
and does not prove a real last-acknowledged write or active Vault mount.

Source-only: six synthetic fixture tests added (exact signed extraction,
independent signature/origin refusal, changed member refusal, category
rank/tenant/revocation/binding digests, Vault extra credential refusal,
extra table/symlink refusal). Tests not run while the Stage A guard remains
blocked. After guard qualification, run
`python3 -IB scripts/lab/test-copy-phase8-legacy-replica.py` in isolation
before any real source extraction. No actual backup path was read, live
service changed, or native migration executed for this source checkpoint.
