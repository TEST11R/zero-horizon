# Independent second-app synthetic fixture

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This standalone, offline test crate has no product listener, route, transport,
provider process, enrollment secret, password, or persisted account. The
verified in-memory embedding uses synthetic manifests and evidence labels for
two distinct clients in one tenant. It uses Mini Horizon V2's real local
catalogue, enrollment, provider registration and scoped binding APIs and the
shared Zero App Client Account / Ship model. The synthetic operator-only
credential marker is not a token and does not authenticate anyone.

The fixture verifies allowed per-app resource scope, crossed application
evidence, crossed app/resource binding, missing resource scope and stale
generation refusal, Crew versus Master admission, current Ship/policy revision
and inactive-account refusal. The optional `fixture.ssdb` and `fixture.vault`
requirements are deliberately unregistered names; their missing-capability
result demonstrates conservative planning/binding, **not** native SSDB/Vault
provisioning or an authenticated cross-app operation. No actual provider
execution is performed.

## Reproduce

Use a Zero Horizon checkout including this crate and a sibling exact
`mini-horizon-v2` source tree:

- Zero Horizon base: `a8788aff04ff1fd02462805483362d3966226cb6`
  (qualified Item 2 tree `b94704b16558124ba17f04892e0881ad25b99767`).
- Mini Horizon V2: `74595c696b7f85d6a5d31eb18ebefcb93e0baa21`,
  tree `9e9520e5d6ab9c3198699abf7972a76192d3b4d0`.
- Rust/Cargo 1.89.0, offline locked dependency graph. On ERA, the tree
  verification covered every V2 tracked blob and executable mode.

From Zero Horizon:

```sh
cargo test --offline --locked --manifest-path tests/sellxbuy-client/Cargo.toml
cargo clippy --offline --locked --all-targets --no-deps \
  --manifest-path tests/sellxbuy-client/Cargo.toml -- -D warnings
```

An actual installed, authenticated SellXBuy client with shared scoped storage,
credential custody and supervised provider effect remains outside this
synthetic fixture and requires independently witnessed authority.
