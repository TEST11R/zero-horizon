# Standalone Zero Horizon Qualification (ZH-052.02)

**Status:** IN PROGRESS — local execution and integration independence verified; full-runtime encrypted backup/restore remains open.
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

## Remaining standalone backup gap

- The Layer 2 panel already exposes local backups: full single-box archives include the apps directory, Zero Horizon config and the local-pairing directory (per-group pinned master keys and invitation records), plus per-app config/identity-seed/source slices. Archives are created mode 0600 in a mode 0700 backup directory, SHA-256 is recorded, restore rejects path traversal and unsupported tar members, re-applies mode 0700 to local-pairing directories and 0600 to files, and excludes in-flight apply/trust-store temporary files. Panel credentials/certificates are excluded.
- The backup UI is therefore present; the remaining gap is full-runtime scope and protection. These archives still do **not** include the Mini Horizon durable snapshot/append log (including pairing revision floors), runtime seed/host identity, Zero OS boot/kernel state or external SSDB GRID state. Archives are local mode-0600 tar.gz files, not encrypted backups.
- The `zero-horizon` CLI has no standalone backup/restore subcommand. A production-complete backup path still needs encrypted export/key management, runtime durable-state consistency, restore fencing and verification, retention/rotation and a tested operator restore workflow.

No Arcum-managed functionality is required for the local tests above. This qualification does not claim complete Zero Horizon/runtime backup or a full live Terminal V4 browser pilot.

The historical Build 6 backup/restore notes in `docs/build-log/` describe disposable encrypted-file and native SSDB fixture experiments. They do not qualify production SSDB custody, enrolled-client restore or a complete runtime backup workflow; they are not treated as completion evidence for this checkpoint.
