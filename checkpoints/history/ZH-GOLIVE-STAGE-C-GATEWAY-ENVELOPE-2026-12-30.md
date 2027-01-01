# Stage C Gateway non-authorizing envelope qualification — ERA, 2026-12-30

AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Exact source and native build profile

Zero Horizon `413d049fffe1499d03878395c71f3197701d6f8c` (tree `92c3bb0887e50b977c594f92e34961840ec5e5b9`), exact parent checkpoint-only `02cb822edeab53a4300161333fb2042ca168be84`, work branch `work/stage-c-gateway-vault-envelope-20261230`. Only `apps/arcum-terminal-v4/crates/arcum-control/src/native_bridge_gateway.rs` changed from that parent (blob `7b5e7bfc0bd43c65c4094d9f668b9f5b4cdf5484`).

ERA reconstructed and independently verified the **full Git source tree, all 1,967 tracked entries**, by archiving committed base `42604bce2d534536a02b4ad06c117472ff38a972` (tree `88b2618514125d11b83a5202e6d2c260db073012`), applying the exact remote Gateway blob and intervening checkpoint-only document, checking Git blob hashes and file modes, and calculating the full tree hash above. The prior worktree's three local native-profile modifications were not incorporated into the exact source tree. Full source manifest SHA256 `01a6161537361d7048675d7c857a6c115d52e385f3fdfbc6df6e89b734ac7960`.

A separate isolated native build copy used the previously verified native Cargo profile, pinned libssdb revision `a1bad442dc705457b856f17a1f7124bac0dcef78` (all 9 vendored checksum entries verified) and exact prior local host workspace manifest adjustment. No change to the exact source archive, shared workspace, dependency authority or dependency pin. Native build profile manifest SHA256 `d11a9d1954f32bfb2484af103852b726a5ae14851cbf10905928713700af546c`.

Native overlay SHA256s:
- Cargo.toml selected from Cargo.native.toml: `91c1a236eb2ec5a8aa7177d06f0bc026a3fc9fbc037afff76bdfa6a78b3a9994`.
- Cargo.lock selected from Cargo.native.lock: `104eb48b0d944e3e7d33869253f9b961367a2266c02154f61a1a95d3d4168427`.
- Existing isolated host workspace manifest adjustment: `38bfbb83209f8161da83e69b44937e6102d64f88b0191e894ec05c7ec9973680`.

## Actual ERA ARM64 qualification

Rust 1.89.0, locked offline optimized build, one Cargo job, serial module tests, disk guard below 85%.

`cargo test --locked --offline --release -p arcum-control --features native-grid --lib native_bridge::gateway::tests:: -- --test-threads=1`

**6 passed, 0 failed, 0 ignored, 80 filtered out.** Fresh optimized compile 3m26s; actual tests 0.01s.

- catalogue_match_cannot_authorize_generic_vault_dispatch
- current_catalogue_and_exact_provider_service_scope
- probe_never_dispatches_or_discloses_on_lost_current_custody
- probe_requires_exact_unchanged_binding_and_connector_record
- vault_envelope_refuses_repeats_and_crossed_scope_without_dispatch
- vault_intent_never_promotes_matching_or_crossed_pending_use

New fixture uses synthetic in-process request/response verification: crossed Ship/Pilot/service scope, malformed or stale catalogue pins, malformed nonce/payload, mismatched input intent, repeated unsupported request, bounded refusal response and non-disclosure. Existing route source now validates the bounded private envelope before refusing unsupported credential-backed dispatch; no approval spending, provider execution, credential release, new transport, or permit is demonstrated. It is not live HTTP route E2E, real credential use or a provider admission claim. Exact tested executable SHA256 `96ebc0be818f466f39859d0fad08350243fbf06d5ac978b7079d471aec9a6074`; test log SHA256 `6e54a3dd4fc97c574c039aa97d55e9f89d6a927f6ce6539e2d5f69a64a067aa3`.

## Formatting and lint results — not a clean workspace claim

- Full native workspace Rustfmt check exit 1 (233 formatting hunks; mixed inherited and changed content). The scoped Gateway file check exit 1, base file also exit 1 (six prior hunks, seven current). No formatting or unrelated source changes undertaken in this qualification.
- Scoped native arcum-control strict Clippy `--lib --tests --no-deps -- -D warnings` exit 101: 17 diagnostics in unchanged billing, user_jobs, work, native_bridge_automation, native_delivery and native_observation source files. Each reported file's exact Git blob was independently compared with committed base, all unchanged. Strict log SHA256 `08d2a17947d26f8664079c314771d81ff036ae860681ed3a4d3f2d104a7ad85c`.
- Same scoped command with `-W warnings` exit 0, 19.07s, 17 lib warnings and 17 duplicate lib-test warnings; **zero warnings in the changed Gateway file**. Warning log SHA256 `c5679345724ce045071e883b9521c0fa50f13ebdcc3d57efabf23f8b698495ff`. Unchanged-blob diagnostic evidence SHA256 `cfe91dd0563eb765ce65be8965e92362d716ab368b12bcea1cb79ef48e3e274e`.

## Evidence and remaining gates

ERA private directory `/data/zeromium-build/stage-a-guard.LlMGmoUs/verified-stage-c-gateway-envelope-413d049-20261230`; 19-file final manifest SHA256 `e84774160949553b26aaf3f2f0a41399578517cff294eada1a4df0793e046d00`, all entries verified. Includes complete source manifest, native build profile, actual optimized binary, focused tests and format/lint evidence.

No external provider, actual credential, owner private key, live service, new TCP port, production ANP, R2D2, main branch or activation action was touched. Existing namespace denial was not retried or bypassed. Actual independently witnessed provider use/closure and real Stage B adoption remain separate qualification gates. Stage C remains partial at the live boundary.
