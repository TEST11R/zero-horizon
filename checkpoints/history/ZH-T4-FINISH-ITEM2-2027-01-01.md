# T4 finish Item 2 — bounded, offline account projection

AI work, NOT RELEASE, not independently reviewed by a human specialist.

ERA only; branch `work/t4-account-legacy-migration-20270101`. Source
commit `347e051764a11cea1760c80b6ac9b5123edeb08d`, tree
`9b25a24605b888b4cbd35d17b62ad4d7a89554ff`.
Parent is the qualified Item 1 merge chain `31126f0a47839c40b38805a3802c15275ce01077`.
No remote publication (prior publication failure kept intact).

## Scope qualified

Exact original Codex patch (sha256
fd7ca3aca6412efb21ed202eac976d56ac06360e576f2be552e308aa62933933)
preserved; continued and implemented private, signed offline projection.
Explicit operator-token-only legacy credential, no password placeholder or
token copied into Account RACK. Prior password credential JSON unchanged.
Migrated corresponding Pilot/Ship UUIDs and current memberships match the
current native principal, Master and revision, with native source rows left
untouched. New account-only state does not authorize native work. Existing
token login and cookie preserved only when current copied mapping agrees
with native membership; missing required receipt, wrong token and banned
principal are refused. Aliases and observation timestamps are migration
observations rather than fabricated registrations.

The frozen-source verifier and independently signed destination and copy
plan pin exact origin/descriptor/placement/fence. A separate immutable
entitlement annotation preserves all native numeric quotas, usage, request,
executor and token limits and records nominal shrink. No live source or
real credentials used. Signed synthetic plan exact apply/replay/readback,
expired/crossed placement and bounded refusal, direct exact-row/fence
conflict and uncertain-ack recovery covered. Whole native account RACK
source seed/allocator and empty generic rows must be exact before import.
Bounded 14 payload + receipt + fence, maximum 16 changes and 8192 body
bytes. Larger projections, missing Crew observation, multiple historical
memberships for a single pair refuse; no silent batching or new authority.

The offline host command requires independent lab signature, approved
private file paths and exact destination route/RACK; public HTTP import
not added. Actual CLI invalid signature refusal tested. The wrapper
re-verifies deterministic plan and fresh source before/after, binary pin and
path guard; successful wrapper execution against actual current signed
source and independent canonical destination is NOT yet qualified.

## Local verification, Rust 1.89, locked offline

- Workspace all-target `cargo check` pass.
- Earlier complete library suite 240 passed, 0 failed, 7 ignored.
- Final focused legacy suite 10 passed (one newly added credential encoding
  regression), signed-plan focused suite 1 passed; 241 unique library
  tests across full suite and final focused rerun (not a single full
  241-test run).
- Final host RACK provisioning test 1 passed, including required missing
  receipt refusal.
- Actual host + worker development binary build passed.
- Python synthetic projection/wrapper suite 6 passed. Actual built CLI
  rejects synthetic invalid signed plan, exit 1.
- Strict Clippy exit 101, same inherited 11 errors as Item 1. Nonfatal
  Clippy exit 0, 140 warnings, no primary diagnostic intersects changed
  Rust lines including new file. Strict clean not claimed.
- No GitHub Actions, no real browser, live service, migration, activation,
  new TCP listener, named account workload authority or production ANP.

Private ERA evidence:
`/data/zeromium-build/t4-account-migration-20270101/.item2-evidence/`
34 members, manifest sha256
`1d7b6451369e2768504a1a8d6416c00a4f07a65b54a779984d23ac0002dc550f`.
Preserved host binary sha256
`a03ef2caf4b5e278899ade3e92d223ed9f0b308e3f377c4bffcd9e66ee06d76d`,
worker
`8966d4e5b997caa4983445aacb692c8427db26221be9131404484a232764935b`.
Original test logs, exit codes, Clippy JSON and original draft retained.

## Remaining gates

This qualifies an isolated bounded source contract, not actual owner
migration. Fresh independently signed Stage B origin and independent
private destination placement/copy-plan signatures remain required;
expired origin is never reused. Native canonical SSDB account RACK
serving composition and larger-than-14-row migration require separate
qualification. Named account native Bridge remains gated pending
independent authenticated mapping. Source publication remains blocked.
No next staged work or activation executed here.
