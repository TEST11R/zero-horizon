# Item 5: independent SellXBuy synthetic client qualification, 2027-01-01

AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Scope and provenance

- Isolated ERA branch `work/t4-sellxbuy-client-fixture-20270101`, exact
  qualified Item 2 parent `a8788aff04ff1fd02462805483362d3966226cb6`,
  tree `b94704b16558124ba17f04892e0881ad25b99767`.
- Tested source commit `bd3aad0a83e5904a9d5429ecd88de677085aad5c`,
  tree `a1c0ae4e26849da5290cac38a46e68b4288432bb`.
- Codex draft preserved verbatim (11,601 bytes), SHA-256
  `319caeac8b087bc57a41c0c1c530b013d1c75a17c40cf81c6e9742b11d3de932`.
  Reconciled to actual Item 2 AccountCredential / public_view, and
  added stale resource generation and inactive-account cases.
- Canonical Mini Horizon V2 `74595c696b7f85d6a5d31eb18ebefcb93e0baa21`,
  exact tree `9e9520e5d6ab9c3198699abf7972a76192d3b4d0`. All 356
  tracked blob bytes and executable modes verified after test.
- Rust/Cargo 1.89.0. Offline locked graph resolves 52 active packages
  including three local crates; 49 active registry archive SHA-256
  checks match the lock. Fixture lock SHA-256
  `022c7560eabff49e6ace7e9795148b5d499ec99f82c7fa28781ef0d8ecdb56fe`.

## Actual qualification

SentinelX job `job_c10cbb0c66a5`, finished 2027-01-01 01:35:32 UTC,
outer and inner exit 0. Offline locked test build took 42.53 seconds.

- `inactive_shared_account_cannot_use_enrolled_client`: PASS.
- `same_master_and_ship_do_not_share_app_authority`: PASS.
- `ship_permission_is_current_and_independent_of_app_enrollment`: PASS.
- Total: 3 passed, 0 failed, 0 ignored.
- Fixture-only strict Clippy, `--all-targets --no-deps -- -D warnings`:
  exit 0, no diagnostic, 22.37 seconds. Rustfmt check and diff check pass.
- Tested executable SHA-256:
  `3c37087da80fb0c4a0fdde80cc81e566225f377081de81cda4badd190634d75b`.
- Guarded serial build never stopped; minimum headroom before displayed
  85% was data 478,787,174 bytes and root 1,100,039,454 bytes.
  Final build display root 82%, data 84%.

Original patch, source/lock hashes, exact V2 and registry verification,
actual logs and exit codes, guard script/result and executable are preserved
under the isolated ERA fixture `.item5-evidence` directory. Test and Clippy
log SHA-256 respectively:

- `4ca31ae0d4c6eac0695497a9f40f3078e50f0261593191b5ab612afd924486f9`
- `4d1382db17d5a39d8051306c527a9a2d81beb86f83257e1a72c8030b03cac6b7`

## Limits

Actual reusable scope APIs pass with two distinct synthetic app identities
and manifests, shared validated Account/Ship models, current Master and
resource scopes. Cross-app and wrong resource, stale generation/Ship
authority, Crew and inactive-account cases refuse. Optional unregistered
`fixture.ssdb` and `fixture.vault` capability names fail planning/binding;
this does not prove an installed authenticated SellXBuy client, native
SSDB/Vault custody, provisioning, or supervised provider effect. No
actual provider, external transport, credentials, listening ports or live
data used. No production changes or GitHub publication. Stage B fresh
origin, independent destination authority, Stage C provider boundary and
actual browser/identity acceptance still remain independent gates.
