# Phase 8 independent ordinary readback and unsigned-plan preparation

AI work, NOT RELEASE, not independently reviewed by a human specialist.

**No activation or authority issuance.** This operator-only workflow exists
to avoid hand-composing a plan or obtaining the current witness from the
directory being recovered. Do not point it at installed/live services.

The actual native probe accepts exact independently pinned `OrdinaryMounts`
and `OrdinaryRecoveryWitness` inputs. The former is the existing four ordinary
lane map from the final plan (`ship`, `admin`, `commercial`, `radio`), with
per-lane `{connection,pin}` and existing `StorePin` structure; the latter
is the exact existing witness struct of independently current enrollment
generation and expected per-table names/generations/schema revisions.
Obtain these inputs from trusted canonical native route/adoption/Registry
custody outside the directory being restored, not by hashing a file found
on that directory. Only the approved isolated native engine is served.

The Rust CLI validates exact private descriptor bytes, each route identity,
epoch, policy epoch and Private profile, distinct lane paths and building/
flat scopes, and complete table names/schema revisions before opening any
session. Native `Session::open` authenticates each complete Endpoint; each
table's actual authenticated `projection_snapshot` reports generation and
schema revision twice, using fresh random nonces. Any mismatch, failure,
duplicate scope, incomplete witness, changed pinned input or unexpected
Vault input refuses. It never opens a Vault signer or native Vault session.
No rows, caller keys or credential values are serialized.

Build from the exact locked native client:
```sh
cargo build --locked --offline --release \
  --manifest-path integrations/terminal-native/Cargo.toml \
  --bin probe_ordinary_recovery --bin validate_staged_configuration
```

Run the probe only against the independently qualified disposable native
destination:
```sh
umask 077
probe_ordinary_recovery /private/ordinary-mounts.json MOUNTS_SHA256 \
  /private/ordinary-current-witness.json WITNESS_SHA256
```

Capture the successful output in independent private custody outside the
restored data and supply its hash after external review/verification. The
output is **actual native readback, not independently signed by itself**:
it contains the exact observed four-lane `mounts`, `ordinary` readback,
`tables` (existing TableContract name/id/columns/revision, sorted by ID),
and explicit `serving_authorized: false`, `vault_session_opened: false`.
Enrollment generation is retained from the independent application witness;
native table generations/schema revisions come from the authenticated
responses. A route CLI path, audit counter, route digest or legacy-stage
generation alone is not this evidence. Do not derive trusted pins from
the restored target to make a stale witness pass.

The unsigned proposal consumes **separately pinned** ordinary mounts,
the independently current witness, and native readback binding both. It
also requires the separately approved Vault critical descriptor pin and
non-secret exact source fence hash; do not pass ordinary access as Vault
authority. It uses the earlier signed source replica verifier to preserve
all existing IDs and table contracts. The proposal is refused unless
readback, expected witness, exact source table IDs/widths/schema revisions
and all independent descriptor pins agree; no source or destination
credentials are produced. Example:
```sh
python3 -IB scripts/lab/prepare-phase8-legacy-native-plan.py \
  --replica /private/source-replica \
  --manifest /private/legacy-manifest.json --signature /private/legacy-manifest.sig \
  --destination /private/fresh-native-config \
  --ordinary-mounts /private/ordinary-mounts.json --ordinary-mounts-sha256 MOUNTS_SHA256 \
  --ordinary-witness /private/ordinary-current-witness.json --ordinary-witness-sha256 WITNESS_SHA256 \
  --native-readback /private/actual-readback.json --native-readback-sha256 READBACK_SHA256 \
  --vault-mount /private/critical-vault-mount.json --vault-mount-sha256 VAULT_MOUNT_SHA256 \
  --vault-fence-sha256 EXACT_FENCE_CUSTODY_SHA256 \
  --validator /private/validate_staged_configuration --validator-sha256 VALIDATOR_SHA256 \
  --issued-ms ISSUED --expires-ms EXPIRES --output /private/unsigned-native-plan.json
```

The four inputs must be owner-private separate pinned files; native
readback binds the mount pins to witness, not an arbitrary operator note.
The unsigned output is deterministic for identical exact inputs and timestamps.
It is **not** an owner approval, never a serving token, and creates no
destination stage. Independent owner reviews the exact resulting plan with
canonical current custody and separately signs it before the existing
`stage-phase8-legacy-native-config.py` may be invoked. Missing exact Vault
descriptor and fence custody, stale or missing independently current
witness, unqualified native engine, or missing owner approval remain
hard open gates.

The final signed stage must still run actual native descriptor validation
and the later independently witnessed host qualification/activation checks.
No production ANP, release signing or service changes are performed.

## ERA qualification

Actual ARM64 Rust 1.89 locked offline unit/signature-isolation test suite:
13 passed, five engine cases normally ignored. Strict Clippy and formatting
passed. Both optimized binary builds passed. The existing actual native
SIGKILL/restart regression now additionally exercises the real probe CLI
against the final ordinary canonical SSDB engine from
`726fc3574f07c7b256f01f90c49b3c397281012f`, engine SHA256
`2ebffc785cae8ed440236faf74904cc4ca1e0faf06f2c97f86dc784c74473b1e`.
It independently retains the fixture's pre-restart expected witness,
performs actual native readback in all four ordinary enrolled fixture lanes,
checks exact descriptor/scope/generation and table contract evidence,
and refuses crossed lanes, wrong principal, wrong schema, unexpected Vault
input and stale actual generation. Debug test passed (3.07 s), and
optimized release test passed (3.06 s). This is a disposable canonical
engine with ordinary enrolled fixture routes, not the real five-lane
legacy destination or proof of production activation.

Python: 10 signed staging fixture tests (including new insecure source
directory refusal) and 11 unsigned proposal tests passed. Both suites
ran under standard process umask022 after deterministic fixture setup
sets/restores umask077. Runtime checks unchanged. Optimized validator
used for final fixtures; proposal output was confirmed byte-for-byte
identical to the unsigned expected plan, deterministic and separate
from the subsequent fixture signature; no destination before signature.
Final tests 1.117s and 0.985s.

Exact optimized ARM64 executable digests:
- probe_ordinary_recovery: `5bba0dee19e5f1792db33e65667abe13bbf8e592c32d0551a72342de15e80225`
- validate_staged_configuration: `4c73e36b0a00832dd7659419f6e95e8238a006b5151a11d11a87404b301ae8ed`

Manifest SHA256: `23a43977e6baa2ba72daf0683bb832061a5497a8fd3db7b981847184a3d392f4`.
Lock SHA256: `1dc883f29cee564ce0b782421a14341ec1c827d59e3d9b61a8a9cc51816d7377`.
Native dependency remains exact pinned canonical client a1bad442.

Complete retained transcript digests:
- debug build/test + strict Clippy: `d5118bd35237025fa1431c89ecbbd8222253b64e9eaa4f8dfb3963bb21dce990`
- optimized binaries build: `a8511b79656b16520423dc60254243faa792bec82dd999014127a8296352c931`
- optimized validator Python fixtures: `2a787d3900db7d1c40d4e344ea6ff54a6a427e89516f0ef4f4d3fe8b354177b7`
- optimized native probe real engine regression: `d5793fdfcf4313317851dfbb9b4b6d415b6c0451693b33a48d3710be7544da62`

No new release or owner signature was created. Real independently approved
target native descriptors, exact current ordinary generations and dedicated
Vault critical mount/fence approval remain required. Neither successful
test output nor unsigned proposal replaces independent owner review.
