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
