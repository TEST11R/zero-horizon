# Canonical Arcum Auth / ANP / AMF source review

Date: 2026-12-26 IST
Status: source/API review only — NOT an adapter enablement or release approval.

## Exact upstream revisions inspected

| Component | Canonical repository | Revision inspected | Finding |
|---|---|---|---|
| Arcum Auth | TEST11R/arcum-auth | 53c4c02fe4728c4f08ee721618b5a9ddc42cd5bb | OAuth introspection route exists; service caller credential and verified claim mapping still need a qualified client. |
| ANP | TEST11R/arcum-protocol-build | d1d754c1c2b9490b78da8b6db2d8d20629683f0c | Release gate explicitly remains closed; identity binding is not approved for production. |
| AMF | TEST11R/arcum-amf | a71d5aa57d01c752aba6074050e9cb1c13415643 | Canonical adapter traits exist, but production Arcum Auth verifier/policy client and Zero Horizon integration are not wired. |
| Original Mini Horizon adapters | TEST11R/mini-horizon | main tree 9fdbc999709691d15a666399bd7a547f1b278b25 | mh-anp and mh-amf are wrappers over canonical dependencies, not replacement protocol implementations. |

The connected GitHub repository API was used for source inspection. This does not give host Cargo authenticated access to the pinned private Git dependencies. No dependency was vendored, no Cargo source was substituted, and no lockfile or canonical pin was changed.

## Arcum Auth: actual HTTP introspection contract

The inspected source file crates/arcum-http/src/main.rs registers:

- POST /v1/oauth/introspect

The handler expects:
- an Authorization Bearer credential on the HTTP request (the caller credential);
- a JSON body containing {"token":"..."} (the token being introspected);
- the handler opens the Arcum Auth authority with the request context and calls authority.introspect(&caller_token, &body.token).

This is not an anonymous introspection endpoint. Zero Horizon currently has no qualified service-client enrollment, service credential, deployment endpoint, certificate pin, or approved audience/scope mapping for that call. Do not invent a URL, token claim schema, service principal, or trust rule. Before implementation, define how the caller credential is issued/rotated/revoked and inspect the exact canonical introspection response type. Arcum Auth remains the sole global authority; do not mint a competing local Arcum authority inside each Zero Box.

## AMF: canonical integration interfaces

The inspected crates/amf-core/src/arcum_auth_mcp.rs exposes these boundaries:

- ArcumAuthTokenVerifier::verify_and_introspect(bearer_token, now_unix) -> VerifiedArcumAuthClaims
- ArcumAuthPolicyClient::authorize_backend(principal, scope, payload)
- ArcumAuthPolicyClient::approve_exact_action(principal, scope, ...)
- ArcumAuthDispatchCredentialMinter for short-lived internal credentials bound to the complete invocation scope and principal/delegation.

The AMF dispatch module also defines distinct principal authentication, backend authorization, write approval, destination guard, local adapter and replay-store roles. These are separate trust decisions; a successful token parse must not be treated as backend permission or write approval. mcp_http_server.rs expects an McpHttpAuthenticator and a separate McpHttpToolExecutor.

These are the canonical ports to adapt. There is no verified production implementation in Zero Horizon yet. Preserve the distinctions; do not create a second global policy engine or bypass AMF's canonical guard/replay contracts.

## ANP: release gate is intentionally closed

The inspected pinned ANP release_gate.rs declares ANP_READY=false, IDENTITY_BINDING_FROZEN=false, optional-adapter, SBOM, reproducible-build attestation, independent review, formal model and fuzz gates false, and G1-G6 open. The local authorization path reports IdentityBindingPending while identity binding remains unreviewed.

Therefore the pinned revision may be compiled and tested in an isolated adapter workspace for compatibility, but must not be used to activate production identity, routing, federation or remote execution. Do not weaken the upstream gate or substitute a locally invented identity assertion.

## Toolchain and host boundary

- Zero Horizon Mini Horizon V2 component declares Rust 1.85.
- Canonical ANP/AMF workspaces use newer toolchain requirements (the original Mini Horizon/AMF workspace uses Rust 1.88).
- Host Cargo still cannot authenticate to the private pinned Git URLs, although read-only GitHub source inspection succeeds.
- The current Zero Horizon tree does not contain the original pinned canonical dependencies as fetched Cargo sources.

Next safe step is an isolated, credential-enabled adapter build against the exact pins, followed by API compatibility and security review. Until then the 051.11/051.12 and 053.01/053.02 gates remain open. The standalone Mini Horizon runtime must continue to work without Arcum; Arcum Horizon remains optional and owns global authority/control-plane decisions.
