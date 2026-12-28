# ERA host custody and real client qualification

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This consolidation retains Zero parent 287ef61c72551ca18d32417761143adf2bb680ef and Codex owner-activation parent 981e7258a0844399f180d0b962f86748f7c96e39 (which retains aec2a1d). All three integrations use V2 0b0654c1af2db528f29f07c96bacfa0bb1ce3e70. The ANP owner profile is private, bounded, independently enrolled, revocable and topology-bound. Its durable checkpoint uses an independently authenticated current witness; a lab witness is not production hardware anti-rollback.

## Actual isolated ERA evidence, 2026-12-28 UTC

- job_8a688627e8a4: prior checkpoint adapter and topology tests, exact Rust 1.89/Serde 1.0.230, optimized and strict Clippy passed.
- job_8c45b0c72e06: consolidated owner activation, exact Rust 1.89/Serde 1.0.230, all-feature optimized tests (3 passed) and strict Clippy passed. Owner removal, expiry, forged discovery, replay, topology change, and persisted master revocation are checked in the integration tests.
- job_d4874a737c71: consolidated AMF/R2D2 pins, optimized test suites (AMF 10 passed, 4 ignored; R2D2 1 passed, 2 ignored), strict Clippy passed. Native opt-in tests are described separately.
- job_846f826ef590: native platform harness with both explicit providers enabled, real signed-in normal Zero Horizon runtime, real native SSDB, synthetic hybrid TLS issuer and exact test resource grants. Both tests invoke the actual optimized Terminal V4 host factory through the real Zero IPC. Native R2D2 mean 4, replay refused; pinned local CPU model 8 tokens/27 bytes and verified HostManaged workload receipt, replay refused. Individual host tests 25.22 and 23.99 seconds; combined runtime test passed in 102.75 seconds. Owner login/logout passed. Neither provider is a production authorization issuer.
- job_0125a081feaa: consolidated AMF external-auth with and without R2D2 and host-only strict Clippy all-target checks passed. The host-only check explicitly uses --no-deps to avoid unrelated pre-existing private dependency lint failures, not blanket workspace qualification.

No live panel or service was changed. No remote effects, production witness, independent hardware anti-rollback, production Auth, browser or Zero OS qualification are asserted. ANP_READY remains false pending canonical production gates. The real client IPC proof is not a browser acceptance test.

## Canonical owner-controlled peer exchange (additional integration)

ERA job_1d116ab0daa3: exact Codex 9fb01e82b4a78619a102869ed6e2cd087bb5692d merged on 211dc9c8a5eadf47850a930ce12a4a43c2e0340e. Rust 1.89, locked Serde 1.0.230, V2 0b0654c. Four optimized integration tests passed, including the actual loopback paired-node and distinct master control exchanges, durable owner profile/witness custody, duplicate rejection, live revocation, witness outage and fresh-process replay refusal; strict all-target Clippy passed. Owner paired receivers require explicit paired-control enable and cannot become a master. This is lab-only canonical QUIC control, not permission to dispatch application effects or a production independent witness. ANP_READY remains false.

## Disposable owner-panel browser acceptance

Codex branch work/codex-owner-panel-chromium-211dc9c at 2b34f675da8ffe0b833773ded87a5475085eed72, tree ede2eced3ec5e266357b52a557dc5c3bbbc1edcc adds only tests/panel_owner_browser.py. Codex ran real Chromium 156 against the existing HTTPS panel and a synthetic owner CLI fixture; reported PASS included preference restart persistence, provider toggles, CSRF rejection, stale revisions, expired sessions, catalogue expiry, CPU/R2D2 diagnostics and ANP remaining closed. The exact merged source was independently parsed on ERA and four existing offline panel tests passed (job_c385547f8e51). Playwright and Chromium were unavailable on ERA's tested PATH; browser results are from Codex's disposable sandbox, not a live ERA panel or real provider activation. A real runtime-backed owner-panel browser test remains a separate acceptance gate.
