# Terminal native store boundary

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This library accepts existing connections only. The host supplies a current
`Current` value from independent owner custody. Never derive these pins from
the restored directory. Require a quiescent, private, immutable mount while
opening. Pin the exact bytes of ids.json, bridge.json, admin.json, vault.key
and each of the five distinct connection files. Bind the enrollment generation,
each route identity, descriptor epoch and policy epoch to that same checkpoint.
The caller must separately authenticate endpoint keys and engines, validate
route scope and check current engine record generations against an independent
rollback witness before use. An open session alone proves none of those things.

The existing host keeps legacy behavior when ZH_T4_STORE_MODE is unset.
Only local-development explicitly selects the bundled file implementation.
Setting native or any unknown value refuses startup before provisioning.
Do not enable service startup with the native sessions until the canonical
client supports the store's match_page and submit_paginated operations with
their original scope and continuation semantics.

For qualification supply five synthetic provisioned engine connections for
Ship, admin, commercial, Vault and Radio, the existing owner-controlled
identity/configuration files and independently current pins. Include known
Ship, Pilot, inventory, enrollment, Vault binding and audit record versions
and deletion/revocation floors. Verify them after independent engine and host
restart. Refuse stale snapshots even if the descriptor itself still matches.
No real recovery is asserted by the malformed-input tests.

## Native pagination qualification

Run `bash check-pagination.sh` in a trusted offline build with the pinned
dependency available. This compile-only probe checks both Session method
shapes. Success alone cannot establish correct engine semantics.

At 438372e5575727fbe212f33ef7aef908ac63fab4, filtered select takes a
limit without a continuation. Projection pages omit the predicate, and
integer range pages cannot perform the required text equality match.
An independent count and a later select do not establish a common snapshot.

The engine must apply the original filter and projection within the bound
table and delegation. Return ordered row IDs, versions and projected values,
with an exclusive, strictly advancing scan position and unambiguous exhaustion.
Bind continuation to the same query, authority, state generation and replay
policy. Reject stale or crossed continuations. Enforce row, byte and work
limits server-side. A full bounded result must either fit or fail explicitly.
Never convert a truncated response into a complete result or retry uncertain
commits. Exercise those invariants on the canonical engine before integration.
