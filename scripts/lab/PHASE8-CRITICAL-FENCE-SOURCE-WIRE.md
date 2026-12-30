# Phase 8 critical fence-only unsigned source wire

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This dedicated source-only helper fills the missing real signed-source
preparation step for **non-serving critical fence quarantine**. The ordinary
legacy wire encoder still explicitly refuses the Vault lane. There is no
ordinary Vault fallback or active credential approval.

Use the separately captured, current independently signed exact legacy
replica only after its origin witness has been confirmed under existing
custody:

```sh
python3 -IB scripts/lab/prepare-phase8-critical-fence-wire.py \
  --replica PRIVATE_REPLICA --manifest SIGNED_SOURCE_MANIFEST \
  --manifest-sha256 INDEPENDENT_SOURCE_PIN --signature OWNER_MANIFEST_SIG \
  --stage-epoch INDEPENDENT_NEW_STAGE_EPOCH --wire-output NEW_PRIVATE_WIRE
```

The output is a bounded, exact typed `SSDBLX` source-stage proposal using the
existing canonical format and current source-manifest digest/expiry. It
re-verifies the existing pinned owner and signed source, exact original
scope, source generation floor, the two exact table IDs/revisions/schemas,
empty ordinary records, and the sole nonsecret row1/version1 fence. No
normal credential row is accepted. Only manifest/wire digests, epochs,
counts and explicitly false serving/activation flags are printed. No
raw records are printed and no original origin path is accessed.

This wire is unsigned and does not grant any authority. Canonical
`ssdb-legacy-stage message WIRE` produces the distinct independently
owner-signed source-stage transcript; using the existing authorized
custody, `stage|verify WIRE STAGE KEY OWNER_RAW_PUBLIC
OWNER_RAW_PUBLIC_SHA256 SIGNATURE` creates/verifies a non-serving source
stage. The subsequent canonical `critical-fence-*` quarantine/readback
workflow retains all independent owner, RECORDER, two operation-specific
human roles, current policy and SWITCH/GUARDIAN custody requirements.
Its result is not an active Vault descriptor, provider execution,
credential release, ordinary connection or migration completion. Never
use the ordinary adoption/route registration path for this wire.

Three focused synthetic fixture tests added for exact typed wire parsing,
ordinary Vault refusal, stale/wrong epoch/signature and changed source
refusal. Source-only pending qualification (no build or tests executed
for this change). Actual live legacy capture and owner inputs are not
included. Production ANP remains closed and R2D2 out of scope.
