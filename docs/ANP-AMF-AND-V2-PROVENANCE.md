# Mini Horizon V2 / ANP / AMF Integration Provenance

**Date:** 2026-12-26 IST  
**Status:** AI work, NOT RELEASE, not independently reviewed by a human specialist.  
**Target repository:** `TEST11R/zero-horizon`  
**Working branch:** `work/zh051-phase1-reconciliation`  
**Working HEAD at audit:** `f017788999a1836824d5d3629d36301421815e8d`

## 1. Zero Horizon working base

The builder plan names `work/project-status-sync` as the authoritative base and records `fd1b25705e2cf00718ff1df1c4132dc36e587cf2`. The live remote branch had advanced 27 commits beyond that base when this audit began. Its current head was fetched over HTTPS and is:

- Branch: `work/project-status-sync`
- Commit: `f017788999a1836824d5d3629d36301421815e8d`
- Tree: `9b103616d858cb5226de149fe0a1ff9f523a5487`

Development was started on a separate branch from that exact head; the existing integration branch was not modified.

## 2. Mini Horizon V2 import comparison

Source:
- Repository: `TEST11R/mini-horizon-v2`
- Branch: `implementation/continuous-build`
- Commit: `8df788899e5a81c894a35b4418312a3dabb5cf78`
- Source tree: `3266cd42841238cde5cb222ed13a26d9208adaad`
- Tracked source files: 291

Destination:
- Repository: `TEST11R/zero-horizon`
- Path: `components/mini-horizon/`
- Destination tree at audit head: `6e9643c457e94feb8a941e54c87c74a9a54e16c6`
- Tracked destination files: 375

Comparison result (byte-for-byte SHA-256 content comparison):
- Missing source paths: **0**
- Identical source/destination files: **246**
- Customized destination files: **45**
- Additional Zero Horizon files: **84**

The 45 customized files were preserved. No source tree was copied over the destination. The 84 Zero Horizon additions include the integrated action registry, work-module registry, MCP server, application templates and supporting tests/SDK material. Mini Horizon V2's existing MCP functionality remains the runtime MCP implementation; do not add a second competing MCP runtime by blindly porting legacy `mh-mcp`.

## 3. Original Mini Horizon ANP / AMF source

Source:
- Repository: `TEST11R/mini-horizon`
- Branch: `main`
- Commit: `8c6eac00625513edde083085932838b2d23b0104`
- Repository tree: `9fdbc999709691d15a666399bd7a547f1b278b25`
- `crates/mh-anp` tree: `54c8cb1a07d1d7def20ad28830d1029fe2fbc2c0`
- `crates/mh-amf` tree: `bd90d6f226be5063ed2ad9e7342d323a84a17175`
- `crates/mh-mcp` tree: `1381b086c549eb9ba642d6a0ddb20a2ce53b0b10`

### ANP adapter boundary

The original `mh-anp` crate is a thin adapter over canonical `anp-core`; it is not an independently implemented ANP transport.

- Canonical repository: `TEST11R/arcum-protocol-build`
- Pinned commit: `d1d754c1c2b9490b78da8b6db2d8d20629683f0c`
- Canonical tree: `a412973696efa90cc22d96eea10edc36bf936b47`
- The pinned commit explicitly records `ANP_READY stays false` and G0-G6 open.
- The wrapper reports `AnpBinding::NotWired`; its data-plane opening call returns `TransportClosed`.
- The upstream QUIC transport crate exists but is not linked by this wrapper. The wrapper's draft control exchange is in-process only and rejects unreviewed identity proof.

Therefore, importing this wrapper must not be described as enabling ANP connectivity or federation.

### AMF adapter boundary

The original `mh-amf` crate wraps canonical AMF contracts, service catalogue, durable guard and storage.

- Canonical repository: `TEST11R/arcum-amf`
- Pinned commit: `a71d5aa57d01c752aba6074050e9cb1c13415643`
- Canonical tree: `0dcc8d46d618d55f9a23405fb4ce9a4e04a34117`
- The wrapper's `LaboratoryGuard::memory` uses `MemoryKvStore`, a test double, not the production SSDB engine.
- `open_ssdb` is the production constructor and fails closed without a valid connection file.
- Workflow planning delegates to canonical `WorkflowPlanner`; `execute_plan` explicitly returns `ExecutionRefusal::Closed`.

Therefore, importing this wrapper must not be described as enabling AMF dispatch, workflow execution, or a production durable guard.

## 4. Compatibility and build constraints

- Mini Horizon V2 component currently declares Rust `1.85`.
- Original Mini Horizon workspace declares Rust `1.88`.
- The canonical ANP/AMF Git dependencies are pinned to the exact commits above.
- A local `cargo test --locked -p mh-anp -p mh-amf` attempt against the original source checkout could not fetch the pinned canonical Git dependency because the host Cargo Git client could not authenticate to the upstream repository.
- No credentials were changed, no dependency was replaced, and no canonical protocol code was vendored.

The safe integration shape is a separately qualified, optional Arcum infrastructure adapter boundary. It must not force the standalone Mini Horizon V2 runtime to depend on Arcum Horizon, duplicate local authority, open an ANP transport while the canonical release gate is closed, or claim AMF execution while its adapter remains closed. Resolve the Rust toolchain and canonical Git access constraints before compiling or enabling these adapters.

## 5. Verification performed on the Zero Horizon branch

At the audit head, the following checks passed:

- `bash -n install.sh scripts/zero-horizon-terminal-v4 scripts/zero-horizon-tls-proxy`.
- `python3 -m unittest apps/arcum-terminal-v4/tests/test_installer.py`: 9 tests passed.
- `python3 -m unittest integration.test_terminal_install`: 3 tests passed, covering collision-safe loopback bind selection, Rustup/Cargo home discovery and idempotent Terminal enrollment behavior.
- Pinned Rust 1.89 `arcum-store` suite: 26 unit tests and 1 schema test passed.
- Pinned Rust 1.89 `arcum-zh-host host_facts_requires_current_scoped_policy`: 1 test passed.
- Full Arcum Terminal V4 workspace `cargo test --all-targets --offline --locked`: passed.
- Full Arcum Terminal V4 workspace `cargo build --release --offline --locked`: passed.
- `sh components/mini-horizon/ci/check.sh`: passed, including Zero Workload checks, Mini Horizon formatting/Clippy/tests, client-template and SSDB evidence checks, Python IPC tests, binaries and optimized release builds.

The Mini Horizon CI run exposed three Clippy issues, a timing-sensitive owned-exit test, and a runtime-activation restart fixture that left a stale socket after SIGKILL. These were corrected on the working branch:
- Elided an unnecessary IPC peer-role lifetime and moved its test module after implementation items.
- Replaced the eight-argument Terminal helper route with a typed `HelperOperationContext`.
- Made the owned-exit test use an explicit child-release barrier rather than a short timing assumption.
- Removed the fixture's stale runtime socket after deliberately killing the first runtime process, preserving the production fail-closed occupied-path behavior.

Non-fatal existing Rust warnings remain in `libssdb` and `arcum-store`; Python IPC tests also emit ResourceWarnings. They did not fail the checks.

## 6. Not yet qualified

- Signed-in browser E2E on era (Panel, Terminal User/Admin, PTY, File Manager CRUD/traversal denial and signed Zero Workload receipts) has not been performed in this batch.
- Scratch-file audit/cleanup under `/home/ubuntu/zh-live/` has not been performed.
- Original ANP/AMF adapter source has not yet been ported into Zero Horizon. Local Cargo could not authenticate to the pinned canonical Git dependencies, and the source toolchain mismatch needs a deliberate adapter-workspace decision.
- No live Arcum Horizon, Arcum Auth, AMF, ANP, SSDB GRID service integration, Zero OS hardware boot, release, or main-branch merge is claimed.

This document records provenance and observed evidence only; it is not an enablement or release authorization.

## 7. Additional era live preflight and unprivileged connector qualification

Read-only preflight on host `era` (2026-12-26 IST):
- `zero-horizon-panel.service`, `zero-horizon-terminal-v4.service`, `zero-horizon.service`, and `zero-ssdb.service` were active/running with exit status 0.
- HTTPS root requests to loopback ports 39443 (Panel), 39444 (Terminal User), and 39445 (Terminal Admin) returned HTTP 200.
- Terminal User `/health` returned `native-bridge process alive`.
- No service was restarted, no firewall/port changed, and no application data was mutated.
- `/home/ubuntu/zh-live` was absent; no scratch cleanup was needed.

Additional real Linux connector tests were run as the unprivileged `arcum-executor` account (UID 995), using the already-built test binary:
- `native_pty::tests::actual_pty_io_resize_and_revocation`: passed. Exercises real PTY I/O, resize, output and authority revocation.
- `read_worker::signed_file_fixture::lists_actual_private_directory_with_exact_signed_dispatch`: passed. Exercises a private disposable directory and exact signed read dispatch.
- `terminal_stream::tests::claimed_terminal_open_runs_real_pty_once_and_refuses_wrong_peer`: passed. Exercises signed TerminalOpen, exact operation pin, peer PID binding, durable replay refusal, PTY and lock revocation.
- Arcum Terminal V4 `crates/arcum-zh-host/tests/files.rs` was included in the full workspace test run and passed both `bounded_workspace` and `workspace_crud`: traversal/symlink/hard-link denial, bounded operations, create/read/replace/move/delete and directory listing.

These tests strengthen the connector/runtime evidence but do not replace signed-in browser E2E, repeated real UI PTY open/close, live DB-growth measurements, or live UI mutation tests. Those remain open. The Panel/Admin HTTPS 200 checks are unauthenticated availability checks only.


## 8. Upstream source re-audit and browser fixture verification (2026-12-25 IST)

This section refreshes upstream observations without changing any dependency pin or claiming a runtime integration.

### Canonical upstream heads

- **ANP:** `TEST11R/arcum-protocol-build`, default branch `main`, latest inspected commit `55ee28ca5fd86043597c435e3f8d1b4ceb2bfdf7` (2026-12-09). This adds an opt-in `DraftPinnedEndpoint` / `DraftIdentity` control-session implementation over the existing hybrid QUIC transport. Its source explicitly says that it returns no application stream, execution or release permit, and that the exporter construction remains unreviewed. The upstream README still says `ReleaseGate::ANP_READY` is false and G0–G6 remain open. This is newer than the Zero Horizon ANP pin above, but is **not** the dependency revision compiled into this checkout and is not an application data plane.
- **AMF:** `TEST11R/arcum-amf`, branch `amf-local-dev-20261202`, latest inspected commit `a71d5aa57d01c752aba6074050e9cb1c13415643` (2026-12-07). Its README describes a standalone library with local dispatch and workflow capabilities, but no live canonical ANP session/data-stream adapter, relay or distributed data plane, Zero runtime integration, or production Arcum Auth service-client/credential-issuer wiring. SSDB adapter constructors exist; live engine qualification and legacy import remain open.
- **Arcum Auth:** `TEST11R/arcum-auth`, branch `main`, latest inspected commit `53c4c02fe4728c4f08ee721618b5a9ddc42cd5bb` (2026-12-24). The latest slice hardens isolated and recovery posture: isolated decisions remain local while new credentials are refused; recovery stops serving and is not treated as failover. The upstream still reports `qualified`, `cmvp_validated`, and measured recovery time as false. This does not provide Zero Horizon with a qualified central Auth client or prove Arcum Horizon integration.
- **SSDB-GRID:** `TEST11R/ssdb-grid`, branch `build/canonical-grid`, latest inspected commit `64f88a68bbcb7e0bab2aea554db7c74f8fea8e82` (2026-12-24). Recent work continues hardening partial/challenged merge behavior; the commit notes I-024 and D4 remain open. This does not qualify multi-host federation or replace the exact engine pin recorded by the Terminal V4 app.
- **Arcum Horizon:** `TEST11R/arcum-horizon`, branch `main`, latest inspected commit `a52d325211641b9d985e1da2a1a40f6f4b5d1d94` (2026-12-21). Its current README still describes a source-native integration line without production activation or qualification. Arcum Horizon remains the optional global control plane; it must not be copied as a competing authority into each Zero Box.

The latest ANP control-session work is a useful future adapter input, not permission to change the existing pin or enable transport. The host Cargo Git client still lacks authenticated access to the pinned private dependency in this workspace. No credentials were added, no source was vendored, no lockfile/pin was changed, and no adapter was compiled or enabled. Reconcile a reviewed source revision, compatible Rust toolchain and explicit release status before adapter work proceeds.

### Reproducible Terminal V4 local browser verification

The imported Terminal V4 developer test harness now supports `ZH_CHROMIUM_EXECUTABLE` for a host-managed headless browser, while retaining the pinned bundled Chromium default. This is necessary on the current ARM64 lab host because the bundled serverless Chromium fails during ANGLE/Vulkan initialization. With the host-managed Chromium and Puppeteer's pipe transport, all three disposable loopback browser fixtures passed:

- Inventory Bridge DOM, exact type/version filtering, missing-module denial, and no execution requests.
- File Manager navigation, preview, create/read/replace/move/delete behavior, traversal/symlink/hard-link boundaries and real xterm render/input/resize/disconnect.
- Cross-resource copy/move with exact grants, destination denial, uncertain outcomes, malformed receipts, deadline handling and no automatic replay.

The exact `npm test` and `npm run test:browser` package scripts passed. Terminal V4's documentation guard, 61 Python tests, three installer integration tests, offline locked Rust workspace tests and offline locked optimized release build also passed. Existing compiler warnings remain; three connector tests were ignored by the workspace suite because they require an unprivileged Linux connector account and disposable private runtime state. Separate prior evidence for selected unprivileged PTY/dispatch tests is recorded above.

These are local fixture and build results. They do **not** constitute signed-in browser testing against the live Panel/User/Admin services, repeated production UI PTY sessions, signed Zero Workload receipt verification, live SSDB/Auth/ANP/AMF integration, hardware Zero OS boot, or independent security review.


### Strict Clippy / formatting status

A strict Terminal V4 workspace run using `cargo clippy --offline --locked --all-targets --all-features -- -D warnings` is **not green**. The source-custody guard requires the integrated `libssdb` files to remain byte-for-byte pinned, so two findings in that source remain: an unread private `Session.connection` field and an `OpenOptions::create(true)` call without an explicit truncate policy. Once those were temporarily addressed for diagnosis, Clippy reported 13 additional existing `arcum-domain` lint errors: a needless lifetime, nine `too_many_arguments` findings, a large enum variant, and two cloned-reference-to-slice findings. The temporary `libssdb` edits were reverted to preserve the verified integrated-source hash; no public domain API was reshaped and no lint was suppressed.

A full Terminal V4 `cargo fmt --all -- --check` is also **not green**: it reports pre-existing formatting drift across multiple crates. The workspace was not wholesale reformatted because that would create unrelated changes. The application documentation guard passes. These format and strict-Clippy limitations are separate from the passing all-target test suite and optimized release build.
