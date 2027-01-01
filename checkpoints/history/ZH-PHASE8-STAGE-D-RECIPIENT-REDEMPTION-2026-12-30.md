# Phase 8 Stage D — isolated recipient redemption source qualification

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Owner explicitly approved the isolated recipient redemption source contract.
Exact tested source:
`5c3fda4b4274f8aedc2775a74a82dd7a16a0de70`, tree
`7bbfcb2b9c8fa70592b318d4744714b684c5037f`. The test-only successor
strengthens the original adapter `3e8597e1f9419bcea4f37e20fca201ef299fb8c2`
(parent `c7cab118801ee55ea0dba6a925403e92f05923b4`).

## Implemented boundary

The existing Bridge router's isolated redemption adapter requires the
independently pre-provisioned opaque operator account token (not the invite),
current active Ship/session pin, exact request, invitation, Ship/policy and
one-use secret. A separate trusted verifier contract must establish a fresh
canonical Auth Human class, issuer, tenant, subject-to-Terminal UUID mapping,
current binding revision and expiry, bound to that operator identity. No
client-supplied recipient/class/pin is accepted. The production runtime has
**no verifier configured** and fails closed; the fixture's independent
binding is test-only and is not an installed Auth implementation.

Two current matching independent proofs and session checks precede the
single native CAS on the exact expected scope. The native store consumes
the invitation, adds Human Crew, records intent and Activity, and advances
the authority revision atomically. Post-commit changed identity withholds
the response; ambiguous commitment is reconciled through the existing
immutable Master intent, not by automatically retrying. No cross-authority
atomic revocation claim is made. The nonsecret 202 response requires owner
route reconciliation and explicitly issues no session. The old scope cannot
serve the new membership.

## Actual ERA ARM64 evidence

Rust/Cargo 1.89.0 optimized, locked and offline. Native profile lock
SHA-256 `104eb48b0d944e3e7d33869253f9b961367a2266c02154f61a1a95d3d4168427`;
exact existing canonical client `a1bad442dc705457b856f17a1f7124bac0dcef78`
with all nine vendor checksum files rechecked. Fresh exact canonical SSDB
589cc2 engine isolated copy SHA-256
`749e9b5b7249538627bfd85440e046a31f5e5b133bf4083c03ba93d376565b03`.
Original engine evidence untouched; no new selected-candidate pin.

| Actual native test | Result |
| --- | --- |
| recipient redemption two focused cases | 2 passed, 0 failed, 87 filtered (15.74s) |
| existing Master invitation issue/revoke | 1 passed, 0 failed, 88 filtered (10.30s) |
| existing native directory router | 1 passed, 0 failed, 88 filtered (4.98s) |

Build 2m17s, test binary SHA-256
`fcf1dbf58413d8d6b4cdc88b66f8ba08f5bcd992d7cf50bf24a65f2521207d4e`.

The real isolated native-router tests refused missing independent binding,
invalid or missing Human class, mismatched account, session pin, canonical
subject, expired/crossed binding, incorrect secret, stale policy, crossed
Ship/origin/recipient, expired/revoked invites and replay. A successful
synthetic pre-provisioned Human admission produced only a nonsecret receipt,
then old-scope login with the original token and exact receipt was refused.
The fixture SIGKILLed and restarted only its own native engine. Separately
selected new native scope contained exact consumed invitation, Crew
membership, immutable redemption intent and matching Activity; original
Master remained current, current-scope replay was denied, operating policy
did not become READY, and the existing three-pin recipient confirmation
accepted only the exact independently authenticated recipient identity.

This fixture has one ordinary Ship authority Rack; full independently
authorized Commercial/Vault/Radio mount/grant reconciliation is not
implemented or simulated. No successful post-reconciliation browser cookie
or real recipient account activation is claimed. The fixture uses only
native Unix sockets and in-process HTTP routing, no real Auth calls.

Strict release library Clippy exited 101 on existing eleven unchanged
arcum-domain errors. Nonfatal release scan exited 0; no primary warning
locations overlapped added source lines, checked against exact source diff.
Git whitespace check passed. No broad strict Clippy pass claimed.

Twelve evidence files were independently checksum-verified and preserved
under guarded ERA `verified-stage-d-recipient-redemption-20261230`,
manifest SHA-256
`4b0ce68fd59197246c58ee016b3d37b3554d135f03799483931d1176108c1492`.
Own private scratch 639 MiB, target 327 MiB and empty secure fixture root
removed after rechecking evidence, exact source retained. Root82%, data84%.

## Open

A genuine independent canonical Auth identity/mapping verifier and stable
cross-authority admission proof, full owner-controlled route/grant/mount
reconciliation, real named-account enrollment and browser acceptance remain
unqualified. No account/token issuer, real credentials, production/live
traffic, new TCP listener, browser policy bypass, deployment, signing,
R2D2 or production ANP was introduced.
