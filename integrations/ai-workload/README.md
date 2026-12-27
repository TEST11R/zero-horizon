# AI provider lifecycle through Zero Workload

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Implementation b0258b63f5f19c9204f5763a7e74f74129db9dca links the existing Zero Workload component to Mini Horizon V2 and canonical-runtime fc233b1694bd8093802473a895d412a05be5fe9b. The canonical AMF dependency remains a71d5aa57d01c752aba6074050e9cb1c13415643.

## Trusted composition

1. Stage the tenant's ai.local-llm / ai.local-inference or ai.r2d2 / ai.distributed-intelligence slot through Catalogues::stage_intelligence_provider. This supplies no approval or inference readiness.
2. Build Deployment from the independently verified installation. Pin its catalogue metadata digest and provider ID. Use an empty environment, a bounded deadline, NonIdempotent, ZeroNative and ZeroProtected. Never pass a user-selected executable or arguments from a request. The host and destination must independently validate the actual artifact, app identity, installation, approved resource policy and deployment generation.
3. Supply Supervisor::protected with the SSDB canonical port, trusted live Identity, independent AmfEffectBoundary and enrolled Zero Workload runtime. The deployment's service and provider IDs must coincide. Publish provider/start as a write in the canonical service manifest. The Guard issuer binds the exact Deployment::grant_payload bytes, verified caller, revision, expiry and one-use nonce. Changing arguments invalidates the grant. A grant for ai.infer cannot start a provider.
4. Start with a verified session, nonce and expiry. Only the private destination receives a successful dispatch. It can attempt one spawn. The supervisor retains the admission receipt for host-only status and stop. Stop closes the AMF node before cleanup. Keep the supervisor until cleanup is confirmed. Do not retry an ambiguous launch. No PID, filesystem or shell control is exposed to the caller.

The supervisor does not supply Arcum Auth, Arcum Shield, package verification, protected broker enrollment, task recovery or model inference. Those remain deployment responsibilities. No production daemon or command-line activation was installed. The AI workload and Terminal canonical consumers now share the exact V2 c296b5dc87684bd14bf000923942dccf0661e3c6 pin. The optional Terminal host composition is discovery-only; production AI launch still requires a qualified deployment and independent destination authority. No remote model or ANP path was added.

## Verification

Run from this directory as a non-root Linux user with /usr/bin/sleep available and read access to the pinned repositories.

```sh
cargo build --locked
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

Rust 1.89 passed three tests and strict Clippy with local Cargo source replacement for pinned private GitHub sources. Tests use the canonical in-memory Guard, durable registry and catalogue fixtures. Only a private test path uses Host OS mode. Both provider slots ran a harmless sleep process through the actual Zero Workload backend and verified matching receipt fingerprints and completed cleanup. Tests rejected substituted arguments, stale metadata, a wrong pilot, missing and replayed grants, destination denial before and after Guard, Host OS fallback and missing Zero authority. No live SSDB, CP167 owner channel, local LLM model or R2D2 process was qualified.
