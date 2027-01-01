# Stage B source-only receiver and pre-mutation gate

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This is preparation on private copies, not actual adoption. No command in
the new receiver/preflight signs authority, calls native adopt, publishes a
route, writes Account data, starts a listener or activates a candidate.
Canonical per-operation authority must be independently revalidated at
the later actual adoption; the preflight receipt is not permission.

## 1. Current origin

Wait for Grok's new independently signed frozen capture, exact manifest SHA
and detached signature. Do not use the expired December 30 capture. The
original receiver at historical SHA256
`99843fffbd41924e6d584de9f9c6f97544bb835a55b895a17e964c5d267acbe6`
copied then exported the old signed source. Its canonical source at
`5e78740251f6192658990b5ea5c7ce1c38ec7503` is unchanged in the current tree.

`receive-phase8-stage-b.sh CAPTURE_ROOT MANIFEST SIGNATURE FULL_MANIFEST_SHA256 PRIVATE_RECEIVER_ROOT`
uses the existing receiver primitives. It requires a new empty private
ERA root, refuses noncanonical input/capture paths, invokes the existing
guard and **first** validates all five source lane commitments and the
Account mapping. It then makes only an exact private source copy, verifies
the copied source twice and retains the original signed bytes and receipts.

The accepted source shape remains the independently defined 20-member
v1 manifest. Additional source members, directories or symlinks refuse,
including any unlisted account files. If the freshly independently enumerated
account-first source is a different format, qualify that exact format
rather than inventing members or ignoring them. A seven-pilot profile
exceeds the fixed 14-payload-row Account contract and refuses before copy;
do not split or raise existing native limits. Native Account actual row
serialization/body-size and seed/fence readback still need reconcile.

## 2. Signed destination preflight

The non-mutating source preview command takes an authenticated private copy
and prints aggregate lane/table counts, content commitments, source version
floors, exact category commitments and Account projection digest. It
prints no raw rows or key material. It distinguishes the one Vault fence
from zero normal credential rows. The complete source and all member hashes
are checked again before returning.

Independent current custody must supply an overall signed
`zh-t4-stage-b-preflight-bundle-v1` JSON with the exact `source_summary`
from that preview, fresh `issued_ms` and `expires_ms` bounded by source
expiry, `lanes` (exact keys ship/admin/commercial/radio/vault), and
`account`. File references are objects with exact relative `name` and
`sha256` inside the private bundle root's matching lane directory.

Each ordinary lane requires exact stage epoch, canonical encoded source
wire ref, exact native adoption config ref, source signature ref,
owner signature ref and recorder signature ref. Fields:
`stage_epoch`, `wire`, `config`, `source_signature`,
`owner_signature`, `recorder_signature`.
The config must use canonical native format and pin the private staged
source, current Registry and its SWITCH/release lock and RECORDER witness,
fresh target and ledger paths, caller/issuer and exact scoped destination.
No paths may escape the isolated lane tree. The native CLI read-only
message derivation must pass against actual current Registry custody,
and both independently supplied signatures must verify over the exact
new adoption message. The historical origin signature alone cannot
provide any of these native witnesses.

Vault is a separate critical-fence-only contract, using the canonical
critical source wire (never ordinary Vault importer), independently
configured Guardian wrapped target, current Registry role roster and
two distinct approver signatures. Add fields `approver_one_signature`,
`approver_two_signature`, `roster_witness`, `roster_owner_signature`,
`roster_recorder_signature` to the Vault lane object.

The separately current roster witness format is
`zh-t4-critical-roster-preflight-v1` with source manifest SHA,
config SHA, actual canonical adoption `binding`, policy/destination
epochs, exact ordered two approver public-key SHA pins, issued/expires time
(within 30s and config expiry). The native owner and RECORDER each sign
the 32-byte SHA256 of the domain bytes `ZH-stage-b-critical-roster-v1`
followed by NUL and the exact roster witness bytes. The canonical message
API authenticates the current roster binding but does not disclose its
keys; never manufacture this external roster custody or infer its keys
from config. Native actual adopt must still check the live-to-that-copy
roster and two approvals.

Account requires separately signed exact witness/plan file refs:
`witness`, `witness_signature`, `plan`, `plan_signature`,
`public_raw`. These live in bundle root/account; the actual private
destination is disjoint from both replica and bundle root. The witness is
the existing `zh-t4-account-placement-witness-v1`; the plan is exactly
reconstructed by Item2's deterministic `prepare` and the lab signature
checked. No inferred owner or placeholder password. The actual selected
host executable's offline **reconcile** entry point must return `ready`
for the exact seeded Account Rack before any Account application mutation.
A read-only native request may record ordinary authority audit; no
application rows may be changed. An existing exact or uncertain prior
application is not a new preflight and must be separately reconciled.

Use only the exact qualified executables and independent current custody.
Inputs to `preflight-phase8-stage-b.py preflight` are replica, manifest,
manifest-sha256, signature, bundle-root, bundle, bundle-sha256,
bundle-signature, native (the preserved selected migration CLI), and
account-host (the preserved Item2 host). The binary hashes are hard pinned
in the source. Native commands are restricted to three read-only message
variants. The binary is executed by its checked open inode to defend path
replacement. Before returning, source, bundle, all native messages and
actual Account receipt are checked; validity is the shortest covered
expiry. Every output is non-authorizing.

## 3. Still gated

The only passing tests here are isolated synthetic source/copy/bundle
validation and actual read-only native CLI parsing/refusals. A positive
complete native preflight is NOT yet demonstrated. Fresh real source and
independent current native destination/Registry SWITCH/RECORDER inputs,
separate critical roster and approvers and exact private Account seed
placement must arrive from the authorized custody holders. No synthetic
witness is acceptable for real migration. The existing canonical
`prepare-phase8-legacy-native-plan.py` and
`stage-phase8-legacy-native-config.py` are post-adoption mount/metadata
qualification, not this pre-mutation gate. Exact native adopted content
readback and signed mount plan remain separate.

Final lab signature, no locking, no live changes, no main, production ANP
closed, R2D2 and Arcum Horizon production edge excluded.
