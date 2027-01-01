# Terminal V4 continuation — Item 1 integrated local account profile

AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Exact source and history

Isolated ERA work branch `work/t4-finish-integration-20270101`. Source commit
`d76eb370c35434bef844dacf6815e0c1d443ea6a`, tree
`6fe6b18934fe099fd29605471f2f85b5cc9f17f5`, parent
`7c9f2af0cd23085239f2b04668c7a1d8fc418e1c` (merge tree
`aa8501212ac4b4d8ad122c82949dc10f94572c7e`).
Every requested exact source is an ancestor:

- Stage A ac2c5d2fc037e83fb162158cde8fdc829c823fa1
- Grok account-first 419944b77dc24cc009ee710a4c0b290156eef775
- Stage D e9ba6475ef6872d14b520ab0af40caa17b0362a6
- Gateway 16787dd677a6a6a9a277073283183d34ed890243
- Stage B source 5e78740251f6192658990b5ea5c7ce1c38ec7503
- Build provenance fe61f5fad53878dbb5f89ab9154fc85c4264ab47
- E5 budget b109033958052120134f759c9084ac63a85cfab5
- Readiness c583e3fb4fce27e8c51b1e9cfe4d124ab1f3c8c9

The initial source checkout was shallow; a bounded deepen recovered common
ancestor f1b0a8a0. All actual merges were conflict-free, but two legacy
membership-initializer sites required compile-time registrar field resolution.
Legacy native cell schemas retain their existing semantics and immutable
invitation/audit registrar evidence.

## Actual local integration

Local-development provisioning mounts one dedicated protected accounts-v1 RACK
for both user and independent admin configs. A missing or conflicting
existing RACK descriptor is refused rather than silently replaced. Accounts
have an explicit route validation profile, not a Radio alias. Actual Bridge
composition mounts account endpoints with bounded requests, separated account
cookie and existing independent native operator authentication. Account-first
mode suppresses duplicate legacy invitation issue/revoke/redeem/handover
routes and UI controls while retaining read-only native directory evidence.
Admin account operations require a fresh verified signed AccountManager grant,
exact action and subject/object target; a generic session or ShipManager Read
cannot authorize a mutation. No real accounts, credentials or sessions issued.

## Actual ERA local qualification (Rust/Cargo 1.89.0, locked/offline)

- `cargo check --workspace --locked --offline -j2`: exit 0.
- Full workspace library tests: 235 passed, 0 failed, 7 ignored
  (10 connector, 88 control, 73 domain, 3 fleet, 3 infra, 44 store,
  7 updater, 7 libssdb). A first run failed two fixtures due to the data
  directory's nonroot ancestors and excessive Unix socket path length; keep
  the evidence. A short private root-owned fixture directory passed the
  unchanged security checks. No check was weakened.
- Final control rerun: same 88 passed, 0 failed, 4 ignored; includes
  account-first in-process register/login/cookie-only read, anonymous and
  legacy route denials, exact signed admin read and ban, crossed target
  refusal, persisted account status/operator attribution, and inherited
  full account/Ship/Crew/Hanger flow.
- Actual launcher provisioning test: 1 passed, 0 failed, 22 filtered;
  shared descriptor, repeat provisioning and no initial account creation.
- Actual host and worker development binaries built, exit 0. They were
  not started, installed, signed, or used for any live request.
- Workspace strict Clippy exit 101, eleven inherited arcum-domain errors.
  Nonfatal all-target scan exit 0 with 140 warning messages; exact source
  diff scan found zero primary warnings/error spans on locally changed Rust
  lines. Do not claim the full strict gate passed.
- JavaScript fixture updated to cover account-first refusal; Node absent
  in the standard ERA toolchain. No JS execution or real-browser pass claimed.

Host artifact SHA-256:
`709afc36726b3fafb5f8686ec640b732ce9229a1fcf55eb5e0953ddaff998f02`.
Worker artifact SHA-256:
`8966d4e5b997caa4983445aacb692c8427db26221be9131404484a232764935b`.
Actual binaries and logs preserved with manifest outside Git source in this
worktree's .item1-evidence directory. Mount readings remained root 82%, data
84%; builds were serial with explicit headroom checks.

## Remaining gates

This is a tested *local-development* account RACK and router integration,
not a qualified native canonical account migration. Anonymous account
register/login endpoints work in isolated composition, but the account cookie
does not authorize existing native workload operations or legacy operator
sessions; the Bridge HTML still requires the independently verified original
operator identity. Item 2 must reconcile actual existing Pilot/account UUID,
credentials and native membership/grant fences without inventing passwords or
creating duplicate memberships, preserving every legacy entitlement limit
and usage. Native canonical provisioning remains closed, and no production
Auth, browser, Stage B migration, final candidate or activation is claimed.

Direct Git push failed at HTTPS noninteractive authentication (no username);
original remote source branches were read and fetched by exact commit.
No main or live service changed. No new TCP port, ANP opening, R2D2,
Arcum Horizon production edge, release signing or deployment.

Private evidence manifest SHA-256: `6fa72ca852b5c6c13325205d6e58508e0fdf444ab0f434c582c9f26aa3b975a1`.
