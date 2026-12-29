# Phase 8 Critical fence-only custody proof verification

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This verifies **separate non-serving custody evidence** from the canonical
SSDB Critical fence quarantine proof-only readback. It is not an active
Vault connection descriptor, credential grant, key handoff, ordinary
provider or activation gate. The original signed source replica and
all current native authority evidence still remain independent inputs.

## Inputs

- Exact externally confirmed quiescent legacy replica and its existing
  independently signed `zh-terminal-legacy-replica-v1` manifest. Existing
  signature verifier, independent owner public-key pin and bounded validity
  are unchanged. The source origin is never opened.
- Actual canonical native proof-only readback JSON, emitted by the native
  critical quarantine proof CLI *only after* current Registry/RECORDER,
  owner and both independent human operation approvals, scope/custody
  checks, and immutable encrypted quarantine verification. The result has
  format `ssdb-critical-fence-readback-v1` and is separately custody-pinned.
  An arbitrary operator JSON or source-only table digest is not native
  proof. Obtain the exact readback byte pin independently.
- Separate independently current native witness selection, format
  `zh-critical-fence-current-pins-v1`, from authority/custody outside the
  quarantined data and **not copied from the proof under review**. Supply
  its independent exact byte SHA-256 separately. Fields are:
  `issued_ms`, `expires_ms`, `source_digest`, `scope`,
  `snapshot_generation`, `quarantine_commitment`, `registry_scope`,
  `policy_epoch`, `receipt_checkpoint`, `current_registry_checkpoint`,
  `request_id`, `readback_owner_id`, `readback_expires_ms`.
  The caller's independent request uses the exact owner, nonce and expiry.
  In the actual canonical readback, the corresponding field names are
  `registry_policy_epoch` and `quarantine_receipt_checkpoint`.

All hex identities/digests are exact lowercase nonzero hex. A scope has
`building`, `flat` (16-byte identities) and positive `epoch`.
Each checkpoint contains `scope:{ledger:{building,flat},target:{building,flat}}`,
positive `sequence` and 32-byte `hash`. Both checkpoint scopes are
exact canonical Registry identity; independently current sequence never
precedes the quarantine receipt sequence. Equal sequences require equal
hashes. Native proof authorization establishes the witnessed chain;
this Zero-side verifier does not infer a chain from counters or hashes.

The native readback lease is at most **30 seconds**, matching canonical
policy. Both independent witness and native request must be current;
neither may outlive the signed source. Do not extend or reuse an expired
proof to make a production check pass.

## Exact comparisons and output

The verifier uses the actual independent source signature verifier and
existing exact signed legacy source metadata. Both source row ID and
storage row version must be 1. Original building/flat and source epoch,
strictly newer target epoch, original two table IDs/names/widths/revisions,
empty records table and one fence-only row, canonical next-row counter,
positive fence generation and SHA-256 of the exact source ship identity
must match the actual typed native readback. The native baseline and
snapshot generation must equal the independently signed source floor
(maximum original table revision/row version). The canonical proof-only
API independently verifies the exact typed column schemas and complete
quarantine contents; Zero does not parse or open a Rack.

The verifier compares all independent current pins and recomputes the
exact canonical domain-separated proof-only request transcript digest from
its Registry scope, target scope, owner, quarantine commitment, policy
epoch, independently current checkpoint, request ID and expiry. The digest
match is **not itself a signature or authority**: actual native verified
readback provenance and the external current pins remain required.
No signature, Rack key, Vault credentials, descriptor or release
authority is generated or accessed.

Package these exact sibling scripts with the verifier:
`verify-phase8-legacy-replica.py`, `stage-phase8-legacy-native-config.py`.
The latter is reused only for exact signed source table metadata and
deterministic encoding, never for native activation in this workflow.

```sh
python3 -IB scripts/lab/verify-phase8-critical-fence.py \
  --replica /private/signed-legacy-replica \
  --manifest /private/legacy-manifest.json --signature /private/legacy-manifest.sig \
  --readback /private/actual-canonical-proof.json --readback-sha256 INDEPENDENT_READBACK_PIN \
  --current-pins /private/independent-current-pins.json --current-pins-sha256 INDEPENDENT_CURRENT_PIN \
  --output /private/critical-quarantine-custody.json
```

The output is an exclusive private non-serving receipt, including the
exact typed native readback and independent source/readback/current hashes.
It explicitly states:
`native_quarantine_metadata_verified: true` (within supplied native proof
and external custody pins), `active_vault_descriptor_present: false`,
`credential_access_authorized: false`, `serving_authorized: false`,
`activation_authorized: false`. It cannot be substituted for the
`{connection,pin}` active critical mount required by the existing
signed native destination plan. Missing independently authorized active
Vault provider/key-release role, current credential authority and safe
activation remain separate gates.

## Tests

All 21 typed fixture cases passed on ERA in 1.562s. Exact positive
non-serving receipt; wrong source digest/scope even with matching
expected pins, stale target epoch, wrong table ID/schema, fence
row version/next-row/generation/ship digest, stale checkpoint,
substituted commitment, wrong byte pin, altered canonical transcript,
credential row/active-descriptor rejection, serving flag, expired
native request/independent witness, excessive native lease and wrong
independent request all fail closed. These fixtures alone are not
actual native proof qualification. The separate synthetic cross-repository
helper generates only transient test signers and an exact signed aligned
legacy source, then verifies actual canonical native CLI proof against
separately prepared authority pins before expiry. It never accepts a
live replica or real owner key.

Actual real-case Critical Vault credentials and active mount remain
unqualified. No live service changes.

## Actual combined canonical-to-Zero synthetic qualification

The independent Python fixture produced and verified a signed legacy
replica manifest whose exact SHA256 was
`ce2184ecc4c294e4a41ff68fa6d3fb32a1d71c4f480b4f7159e507e4a499ed6a`,
with synthetic source scope building 03...03 / flat 05...05, epoch1,
records table2/revision2, Vault table9/revision3, row1/version1,
next-row2/fence-generation1 and baseline generation3. The synthetic
canonical CLI test used that exact source digest/validity, not a
hardcoded unrelated source. Its test-only environment is confined to the
synthetic fixture. Canonical native quarantine and proof-only readback
used distinct synthetic owner, RECORDER and human role fixtures and the
separate pre-proof current pins constructed from actual authority/request
inputs (not cloned from output). The native optimized test passed
(1/1, 0.35s). In the very same ERA command, the actual Zero verifier
validated the independently signed source, actual canonical proof bytes
and separately supplied current pins **before the native 30-second
request expiry**. Combined command exit0, 0.902s.

Exact historical synthetic evidence:
- Actual canonical readback SHA256:
  `5d7a76618005195a41bc33ff6e1634b38c88bfc582a26266df05786459e9622c`.
- Separate expected current pins SHA256:
  `c178d83dde948ad407e2ec7422cc1f8b937c944191bb48ed6be012bf64f55b62`.
- Verified Zero non-serving receipt SHA256:
  `8c06a617a32aab5d2147861fe97c22fc7df6819933f74d37fd34558d15e15a64`.
- Exact native test transcript SHA256:
  `8f6d12cb51c6bd7076a0e4cc50fe16bad341e9ad8ad81aa9251b23a326c61dcb`.
- Exact Zero test transcript SHA256:
  `d0fe326f27370ad88ff802b2283f7a850724168287f7319e4b427f0aa3c99562`.
- Typed fixture test transcript SHA256:
  `abcd3a4b0bf9e0e0b0ccfc9dac1ca2d463708ec30c38e318402d287e359c0251`.

Exact verifier SHA256
`85bc906c673c3faba0001ab5fa036889e311243ed2b1a698515ff49d6b8d2cd5`;
typed test SHA256
`3400504285e137b80aa8d94660ca05cadd1796579870377d8622cd30c35be967`;
actual synthetic helper SHA256
`a3c116605832bae7f98c238023e44f3dc6cdedb753eaa7a230e341df649a2bee`.

Only the non-secret synthetic digest/test summary is committed; actual
synthetic proof/source files are retained in owner-private ERA evidence
custody. Historical fixture evidence is expired later and must never
substitute for current native proof. Actual active Vault provider,
credential/key-release authority, real independent human/owner/RECORDER
custody, live native source/target proof and safe activation remain
unqualified. No production services or owner keys changed.
