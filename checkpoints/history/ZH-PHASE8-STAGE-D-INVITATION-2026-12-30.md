# Stage D — Human Pilot invitation native checkpoint (2026-12-30)

AI work, NOT RELEASE, not independently reviewed by a human specialist.

**Status: partial Stage D / native invitation lane qualified.** This is not a
release, complete Stage D, signed-in browser result, or live activation.

## Source and provenance

- Repository: `TEST11R/zero-horizon`
- Branch: `work/phase8-stage-d-invitation-domain`
- Starting source: `f1b0a8a0a0244ea96723fa9b946241708b8df2b9`
- Domain + atomic native persistence checkpoint:
  `044ceb15440697134d021d924f5c5b0f92a6e556`
- Exact final tested source:
  `385f20c9d466a37d209ec6a4702c3ad545e2bef9`
- Tested Git tree: `f1e3f54aea133f6f6829a106fb6b7a4113a73910`

The source uses the existing six-column Ship authority table, shared
allocator, native CAS fence and existing bounded Ship Activity sequence. It
does not introduce a parallel database, router, login authority or new port.
Human Master-issued invitation records persist a scoped hash, not a bearer.
Redemption atomically consumes the invitation, inserts the exact Human Crew
membership, records immutable intent, appends existing Activity event and
advances the policy revision. The exact committed new-scope receipt and
membership can be independently confirmed against native state; no receipt
itself grants authentication or creates a session.

## Actual guarded ERA validation

Toolchain: Rust 1.89.0; qualified canonical SSDB client
`a1bad442dc705457b856f17a1f7124bac0dcef78`; engine source
`4529e4f618468b5bec02406d74128338e5d9983f`; actual engine binary SHA-256
`22916efce528cf509b45944eb475ff00b6e39b8878465a4de3517f33f484208e`.

| Validation | Exact revision | Result |
| --- | --- | --- |
| Six focused invitation domain tests | `044ceb15440697134d021d924f5c5b0f92a6e556` | PASS: 6 passed, 0 failed, 56 filtered |
| Optimized locked native two-RACK `native_human_invitation_cas_and_restart` | `385f20c9d466a37d209ec6a4702c3ad545e2bef9` | PASS: 1 passed, 0 failed, 8 filtered; 13.44 seconds |
| Strict aggregate Clippy | final tested source | NOT PASS: stops on existing domain 11+2 lint warnings |
| Full nonfatal native-grid,live Clippy scan | final tested source | exit 101 on unchanged `phase8_live.rs` bundled-only `provision_local` import. Actual diff scan found no primary warning/error locations overlapping newly added lines relative to `f1b0a8a`; pre-existing mapper_live clone warnings at lines 1725/1752 remain |

The first native build attempt failed `--locked` due to omission of the host
native manifest. The corrected build selected the three tracked native profile
files according to `apps/arcum-terminal-v4/scripts/build-native-grid.sh`.
No lockfile update was made. The unchanged selected lockfile SHA-256 was
`104eb48b0d944e3e7d33869253f9b961367a2266c02154f61a1a95d3d4168427`.

The actual two-RACK native test exercises denial for Crew and cross-Ship
operations, expired/revoked invitation, wrong recipient and wrong secret;
duplicate immutable intent rollback, single-winner concurrent redemption,
old policy-scope denial, actual engine SIGKILL/restart, receipt and current
membership readback, forged handover denial, and canonical Activity event
visibility for Master and newly admitted Crew.

Durable guarded ERA evidence (including strict Clippy log copies):
`/data/zeromium-build/stage-a-guard.LlMGmoUs/verified-stage-b-d-20261230`
manifest SHA-256
`3185df39fbb0ba10142af214e4e68a9eac5927a90fac6f50d28b165eba21dd90`.

## Remaining acceptance gates

- Trusted host route, policy-revision and grant/mount handover for the runtime.
- Independently authenticated recipient acceptance and session issuance;
  existing operator-token login must remain valid.
- Product Ship creation, AI enrollment with distinct identity/scoped grants,
  rank lifecycle, Bridge Pilot management UI and browser acceptance.
- Review and repair baseline strict-Clippy and native/bundled test-profile
  incompatibilities before claiming full strict verification.
- No Stage D completion claim until the prescribed real-browser end-to-end
  checks and canonical persistence integration pass.

Codex independently continues on descendant work branch
`work/stage-d-native-handover-readback`. Do not overwrite concurrent
development. No live service or production setting was changed in this lane;
no new endpoint, listener, session cookie or deployment was introduced.
