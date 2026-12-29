# Phase 8 legacy Terminal native configuration staging

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This prepares only a **private, fresh, offline** Terminal configuration. It
does not register routes, activate a service, restore a Vault key, authorize
serving, or open a live session. Original source remains byte-for-byte intact.
The five legacy lane building/flat identities and table IDs are not
interchangeable. Use a separate canonical native engine for each distinct
legacy building, as required by the independent native route registration.

## Required inputs

* An externally quiescent private replica, its exact signed legacy
  manifest and signature, accepted by `verify-phase8-legacy-replica.py`.
* A separate independent current owner-approved native stage plan and
  detached Ed25519 signature. Use the existing independently pinned lab
  owner public key; never derive authority from the restored directory.
  Obtain the destination route and generation witness from the actual
  native route publication, independently witnessed target adoption and
  authenticated current readback. A route CLI success or unsigned stage
  proposal is not a table-generation witness.
* Five canonical owner-private native `SSDBCONN1` files; each path must
  be disjoint from origin, replica and new stage. All four ordinary
  profiles are Private and the critical lane is Vault. Vault session
  credentials are neither requested nor opened.
* A separate, owner-pinned single-link executable native validator built
  from the exact committed source and lock (see below). Do not use an
  arbitrary executable, or a Cargo hardlink, as the signed validator
  input. The operator supplies its exact digest.
* A newly selected absolute stage path under an owner-private 0700
  directory. An existing destination is refused, even after a failed
  partial stage.

## Exact plan structure

The outer JSON object is strict. It contains:

| Field | Meaning |
|---|---|
| `format` | `zh-terminal-native-stage-v1` |
| `source_manifest_sha256` | SHA-256 of source signed manifest bytes |
| `destination_root` | exact new absolute stage root |
| `issued_ms`, `expires_ms` | current bounded validity, expires within source validity and 15 minutes |
| `mounts` | map ship/admin/commercial/radio/vault to `{connection,pin}`, each pin is exact native `StorePin` |
| `current` | exact `Current` struct from native policy, including hash arrays for stage ids.json/bridge.json/admin.json, source vault.key, enrollment generation and all five StorePin objects |
| `ordinary` | exact `OrdinaryRecoveryWitness`, externally authenticated generation and table schema revision pins for four ordinary lanes |
| `tables` | map for all five lanes, exact source table objects sorted by ID with name/id/columns/revision, no generic Vault row read |
| `vault_fence_sha256` | SHA-256 of the canonical non-secret fence record and critical descriptor custody JSON |
| `validator` | exact absolute single-link binary path and SHA-256 hex |

The `StorePin` descriptor and all `Current` digests are arrays of 32 bytes,
not hex text. Route identity includes building, flat, principal (each 16
byte arrays), epoch and policy_epoch. Building and flat remain exactly
the source lane, native route epoch is strictly newer, and policy epoch
does not regress. Fresh native principal/reception are from independent
canonical route authority, not invented during staging. Descriptor digest,
profile, table IDs, names, column counts and revisions must all match.

The pure `proposal()` code creates deterministic metadata bytes from a
verified source and independently chosen target mount descriptors. The
operator may use that computation to prepare the exact stage hash proposal
for independent review and signing. **Do not derive current table generation
from the restored directory or sign a self-generated witness.** The
`ordinary` witness must use externally authenticated target observation,
with generation at least the source version floor and exact schema revision.
Native session readback against those independently current witness pins is
still necessary before future activation; the stage does not perform it.
The old Vault nonsecret fence and critical descriptor are retained as a
separate private custody file; actual Vault authority remains gated.

## Build and run

```sh
cd integrations/terminal-native
cargo test --locked --offline
cargo clippy --locked --offline --all-targets -- -D warnings
cargo build --locked --offline --release --bin validate_staged_configuration
# Copy the resulting binary into a separate owner-private single-link
# executable file and include that exact digest in the signed plan.
```

Use the built exact binary in the isolated signed staging workflow:

```sh
python3 -IB scripts/lab/stage-phase8-legacy-native-config.py \
  --replica /private/source-replica \
  --manifest /private/legacy-manifest.json \
  --signature /private/legacy-manifest.sig \
  --destination-plan /private/native-plan.json \
  --destination-signature /private/native-plan.sig \
  --destination /private/new-native-host
```

Only the positive `offline-stage-receipt.json` records completion, not
presence of intermediate files. Its fields explicitly state
`serving_authorized: false`, `native_session_qualification: false`, and
`vault_session_opened: false`. Do not install or serve from a partial
stage or interpret offline validator success as activation authority.

## Test evidence

ERA ARM64 Ubuntu, Rust 1.89, exact native client
a1bad442dc705457b856f17a1f7124bac0dcef78, canonical client source blob
a5337b8522ef8cb10c32bcd5990de76360a8d9fc. Native unit/signature-isolation
tests: 13 passed; five integration cases normally ignored. The actual
isolated native engine ordinary_generation_recovery_after_sigkill passed
against qualified engine SHA256
bcd44602ba17585b8d8965798c130304b325c24643c60215cbe56c8a7260df85
(2.72 seconds). Strict Clippy, formatting, optimized locked offline build
passed. Nine separately signed synthetic migration fixtures used the actual
optimized native descriptor validator and source signature verifier. All
passed in 1.195 seconds. No source mutations; no session credential files
created. Validator SHA256:
7a547f6d1e736434a03eb66956c3daa7641cb2e770d827945458b82f9be3230e.
Cargo.lock SHA256:
1dc883f29cee564ce0b782421a14341ec1c827d59e3d9b61a8a9cc51816d7377.
Exact ERA log SHA256:
416330c6c2875f1794c7ccaad58774a87086a05bc133a1d6b7067be1f364b0e3
(see companion transcript).

The nine staging tests do not constitute an actual five-lane native
destination or owner-approved recovery witness. Native ordinary engine
recovery is a separate regression, not a claim that live legacy replica
has been migrated. Vault critical descriptor/authority, actual witness,
new owner-approved plan, real product host readback and safe activation
remain open. No live configuration or services changed.
