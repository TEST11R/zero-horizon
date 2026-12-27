# Node AMF upstream development checkpoint

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Terminal bridge b595c4fd6c91c3894be3b9fb8c17b23d94e83c25 and Zero Horizon consumer 099d90a013b4f023c6cb07565c3a48ff6e55fe12 use Mini Horizon V2 3874c91da70006b5d0b74a404f74b95457330626. The adapter wraps the canonical AMF port pinned to a71d5aa57d01c752aba6074050e9cb1c13415643. Each node owns its AMF. Peer transport is closed and Arcum Horizon remains the separate master AMF.

## Host setup and lifecycle

Default Terminal has no upstream. The optional [canonical host build](host/README.md) now implements an explicit discovery-only composition of the existing host, pinned to V2 e1fb3b8fb0ec48342abbadc169d40684e11c8732; destination invocation stays closed. A trusted composition root must open SsdbCanonicalAmfPort using the enrolled connection, construct gateway::Node with the authoritative tenant and router, and supply a live Identity resolver and Destination. Install with NativeBridge::with_amf_upstream(zero_horizon_amf_upstream::upstream(node)). No tenant, session pin, Ship or pilot is accepted from request parameters. Do not log session pins. Identity must resolve the current authenticated account and active Ship membership, including revocation and expiry. Destination must enforce local policy at the point of effect. No production implementation of those authorities is provided here.

The host can drop the bridge to close its binding. Node::stop disables both authorities for directly managed instances. A fresh catalogue read is required per observation and before and after Guard authorization. The generation follows the canonical policy revision. The same revision cannot change the catalogue digest. Missing evidence, expired sessions, storage errors, inconsistent service revisions and stale pins deny the operation. A consumed nonce cannot be retried.

## Terminal JSON-RPC

Use the authenticated /v4/mcp route with the existing connector store and active Ship context. The two methods have no local connector fallback.

- amf/status takes empty params. It returns a scoped catalogue revision, digest, expiry, services and operation names. Discovery grants no rights. Guard is required per call and ANP remains closed.
- amf/call accepts service, operation, payload as an array of exact bytes, revision, digest, nonce as 16 bytes and expires as Unix seconds. The issuer must use Principal::caller() and bind the exact operation and payload digest. The request does not issue a grant. Successful results contain payload bytes.

## Verification

Run cargo test --locked and cargo clippy --locked --all-targets -- -D warnings in canonical-runtime and this crate with authenticated access to the pinned repositories. The isolated run used Rust 1.88 and local path mappings to GitHub connector sources at the exact revisions because shell Git could not authenticate. Lockfile registry versions were preserved.

Eight canonical tests and two consumer tests passed. Both crates passed strict Clippy. An extracted Terminal JSON-RPC helper test passed, and a separate focused harness exercised the helper through the consumer and real in-memory Guard. The full Terminal HTTP binary and live SSDB were not tested. The panel is not connected to the authenticated observation path. Provider launch, Arcum Auth and destination integration, remote transport and deployment remain open.
