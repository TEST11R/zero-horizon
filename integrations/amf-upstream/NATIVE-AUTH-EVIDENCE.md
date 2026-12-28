# Existing Gateway with canonical native Auth — 2026-12-28

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The optional native-auth fixture pins Mini Horizon V2 1c20029e2c71a73fc5de56df513807229d720bd9 and canonical Arcum Auth 53c4c02fe4728c4f08ee721618b5a9ddc42cd5bb. Lock: 293 packages, all 280 registry archive digests verified against the pinned V2 graph. Explicit Rust 1.95 feature; default Rust 1.89 remains unchanged.

Actual ERA ARM64 normal startup, one existing ZHIP Unix listener, disposable native SSDB with same bounded enrollment policy (512 wakes, 64 records), owner-signed publisher and canonical Guard. A genuine Auth tenant/member, resource-bound PKCE access token, exact membership and current binding were supplied by the isolated fixture. Wrong pin denied before effect. One platform-family signed operation executed in 6754 ms, replay denied in 4711 ms, current membership policy removal denied, renewed exact policy restored discovery, credential revocation denied, effect count held at one. Test passed in 25.19 s. No new transport, no browser, no live service and no Zero-native security claim.

Ordinary suite 7 passed, 4 explicit native cases ignored (the selected one above was run separately), in both original Rust 1.89 and native-feature Rust 1.95. Default strict adapter Clippy passed; 1.95 adapter strict Clippy passed with one documented test-module style allowance for unchanged imported Terminal nonce parity syntax. No Terminal source change. Optimized native feature build passed in 56.08 s. This is integration of actual native Auth core with a disposable in-memory Auth rack, not installed persistent Auth, real production named-account login or release. Native SSDB Auth rack and serving recovery remain open.
