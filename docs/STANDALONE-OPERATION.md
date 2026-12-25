# Standalone Zero Horizon Qualification (ZH-052.02)

**Status:** IN PROGRESS — local execution and integration independence verified; general backup/restore UX remains open.  
**Branch:** `work/zh052-three-axis-mode`  
**Date:** 2026-12-26 IST

## Arcum independence

The Mini Horizon V2 component manifest contains only the local Zero Workload crate and its Rust/system dependencies. An offline locked dependency-tree audit found no Arcum Horizon, Arcum Auth, AMF or ANP crate dependency. The runtime's default operating state is `local_role=standalone`, `arcum=not_installed`, global authorization false, and Arcum menu visibility hidden.

No Arcum service, credential, account, connection or remote authority is needed to start the local runtime or exercise its local app/action/module/provider/MCP paths.

## Verified local functions

- `tests/host_runtime_durable.rs`: 4/4 tests passed. The main restart test enrolls a local app, registers a local capability/provider, action and signed work module, then verifies durable registries, receipts and quarantine state across restart with Arcum absent.
- `tests/action_module_pipeline.rs`: 7/7 tests passed. Covers local action lifecycle, work-module readiness, invocation, isolation between apps, upgrades/rollback, cancellation and revocation.
- `tests/workload_orchestration.rs`: 4/4 tests passed. Covers provider registration/health versus authorization, denial without grant, per-app isolation and exact Zero Workload receipts.
- `tests/mcp_and_app_install.rs`: 4/4 tests passed. The template app installs, persists across runtime restart and serves MCP over stdio and HTTP while the runtime status explicitly reports Arcum not installed and its menu hidden. Negative grant, unknown tool, unreachable socket, per-app/global MCP disable and HTTP bearer-token enforcement also pass.
- The full Mini Horizon CI `sh ci/check.sh` passed after these standalone assertions were added.

## Remaining standalone gap

- The runtime has durable snapshots and restore/recovery checks, but the `zero-horizon` CLI currently exposes no general standalone backup/restore command or UI for user-managed local backups.
- Backup/restore policy, retention, encryption, restore verification and UI/CLI entrypoints need a separate implementation and test set.

No Arcum-managed functionality is required for the local tests above. This qualification does not claim a production backup workflow or a full live Terminal V4 browser pilot.


The historical Build 6 backup/restore notes in `docs/build-log/` describe disposable encrypted-file and native SSDB fixture experiments. They explicitly do not qualify production SSDB custody, enrolled-client restore, current Terminal authority or a general user-managed backup workflow; they are not treated as completion evidence for this checkpoint.
