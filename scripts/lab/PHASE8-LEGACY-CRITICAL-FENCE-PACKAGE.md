# Phase 8 critical-fence recovery package (build-only)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

This explicit `platform-owned-native-witnessed-critical-fence-grid`
profile selects the exact canonical ordinary native route and separately
authorized critical fence quarantine/readback/role-revocation CLI:

- Canonical SSDB revision `4529e4f618468b5bec02406d74128338e5d9983f`, tree `aca96cec7d863b06c87d2f77202ec6410ac58ca8`.
- Engine SHA-256 `22916efce528cf509b45944eb475ff00b6e39b8878465a4de3517f33f484208e`.
- Adoption/readback CLI SHA-256 `32477263ea6abccd09e1cc5331946ef75b9170b7aa8fa57d11d94874ebb70935`.
- Exact build evidence SHA-256 `7a8e7e898c66a1b563b01cbd6639ca054ee1d96fdc62085ee6eb5609200260c8`; evidence index `31be80b86e9e9dd67c917a19d3c9623690af9719fd42bfc2bd70f543d5ddbb76`.

Actual ERA ARM64 optimized workspace: 398 Rust tests passed, zero failed,
30 ignored, 92 suites; strict Clippy, formatting and optimized binaries
passed. The final full suite includes the actual independently witnessed
ordinary native Unix route and actual adoption CLI. The critical CLI fixture
uses independent synthetic owner, Recorder, and separately enrolled
approval roles, actual wrapped key custody, exact nonsecret fenced data,
fresh current readback and witnessed role revocation, refusing incorrect
role/scope/commitment/epoch/expiry/tampering. It never issues ordinary
serving or credential authority.

The separately implemented Zero verifier passed 21 fixtures and the real
canonical CLI-to-Zero combined synthetic proof within the native 30-second
lease, using independently signed source and separately prepared current
pins. The exact final adoption CLI passed all 10 cross-language source
export tests. Logs and exact binaries are independently preserved.

The new package-profile test and both prior ordinary/startup profile tests
passed in an isolated fixture with the exact selected engine and CLI,
real native validator/probe binaries, exact evidence pins and a synthetic
Ed25519 key. Cross-profile/altered custody failures were verified. Python
and shell syntax checks passed. Earlier ordinary and startup evidence pins,
artifact sets and signature checks are unchanged.

## Selected members

In addition to the existing native platform binaries, ordinary source and
destination helpers, verifier, and native Terminal probe/validator, this
profile selects the checked rollback capture launcher
`capture-phase8-rollback.py`, the existing native intake checker
`ssdb-evidence.py` and `verify-phase8-critical-fence.py`.

These tools support exact approved private file custody, native intake and
non-serving critical proof. A supplied historical executable, a disposable
synthetic backup or an online application tar is not a complete live-origin
native snapshot. Current authorization must be retained separately from
backup contents; an older snapshot cannot be assumed safe after new writes
are admitted. The separate actual historical seeded restore proof at
`6a57754dd308471e0ef46fcb2ec73b3203208678` uses the exact preserved historical
engine in a disposable lab: four native process lifetimes including
SIGKILL, two synthetic rows with exact versions 3/5 and generation 5,
restored epoch 1→2, independently tightened current record budget 64→16
retained across restore, stale policy/row/generation/backup/reconnect
refused, later source generation 6 not overwritten. It is not a live
native backup or active Vault proof.

## Explicit non-qualification

The build receipt records
`critical_fence_quarantine_verified: true`,
`critical_fence_readback_verified: true`,
`critical_fence_cli_verified: true`,
`critical_vault_qualified: false`,
`actual_live_legacy_replica_adopted: false`,
`activation_authorized: false` and
`anp_production_ready: false`. These are isolated mechanism proofs, not
an active Vault mount, credential release, real owner-approved current
live source, or production qualification. No new route or privilege is
granted by selecting or verifying this package. No automatic activation or
private signing key access.

## Build-only

Use a clean exact source checkout and existing authorized offline Cargo
cache, and an exclusive outside-source stage:

```sh
bash install.sh --repo-dir CLEAN_SOURCE \
  --terminal-host-variant platform-owned-native-witnessed-critical-fence-grid \
  --stage-terminal-host NEW_STAGE --terminal-build-target TARGET_DIR \
  --native-ssdb ENGINE --native-ssdb-sha256 22916efce528cf509b45944eb475ff00b6e39b8878465a4de3517f33f484208e \
  --native-ssdb-evidence EVIDENCE --native-ssdb-evidence-sha256 7a8e7e898c66a1b563b01cbd6639ca054ee1d96fdc62085ee6eb5609200260c8 \
  --native-legacy-stage ADOPTION_CLI --native-legacy-stage-sha256 32477263ea6abccd09e1cc5331946ef75b9170b7aa8fa57d11d94874ebb70935
```

Assemble the inert unsigned profile using
`scripts/lab/prepare-native-lab-package.py --profile native-witnessed-critical-fence-grid`
with the exact source/stage status, receipt and log pins. The independently
approved lab signature check is
`verify-phase8-lab.py --era-witnessed-critical-fence-lab-pinned`.
Do not seek real owner signature or switch services until all actual
go-live blockers and complete consistent native rollback authority are
resolved.
