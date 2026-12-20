# CP-052 — Batch-402 SSDB witness integration

Date: 2026-12-20
Zero-Horizon branch: work/zh050-lock-witness-authority
SSDB-GRID review branch: work/ssdb-append-only-typed-grants
SSDB-GRID PR: https://github.com/TEST11R/ssdb-grid/pull/1
SSDB-GRID source snapshot: 30c3bb3e33c452ed3a71bf6b90df9a492a6ca10b
Status: experimental cross-repository integration passes; canonical SSDB pin is intentionally unchanged.

## What changed

The SSDB-GRID Batch 402 branch adds a trusted Registry append-only-row policy keyed by exact building + flat + table identity and bound to a separate enrolled publisher principal. It is enforced by both local Desk and remote RegistryCustody admission before the request nonce is spent. Ordinary WRITE principals cannot INSERT, UPDATE, REMOVE or RELATE the protected row. Only the distinct publisher may INSERT once; no principal may later rewrite or remove it. Normal task-row updates and the task-update + witness-insert atomic COMMIT remain available.

The SSDB deployment module now provisions a separate publisher identity and per-epoch grant. Its principal/seed are stored under the engine-owned engine/publishers tree, with tested private directory/file modes (0700/0600). The application connection does not receive publisher credentials. Backup/restore keeps the publisher principal stable for the same flat/table and provisions a fresh grant for the new epoch; the old grant is stale.

The Mini Horizon disposable SSDB fixture now uses that publisher for its atomic queued-task update + witness insertion. It expects ordinary app and publisher update/remove attempts to be denied, checks that a restored old publisher grant is rejected, checks that the exact witness receipt survives a service restart, and verifies that a same-numbered row in a different app flat remains writable.

## Separate experimental source pin

Added:
- components/mini-horizon/ci/fixtures/ssdb-service-batch402.blobs — 190 selected SSDB source-file hashes from the Batch 402 review branch.
- components/mini-horizon/ci/check-ssdb-service-batch402.sh — separate runner consuming this manifest.

The original ssdb-service-8cf908c.blobs and canonical check-ssdb-service.sh are untouched. The experimental runner copies the 190 pinned sources into a disposable tree and does not change the canonical dependency pin.

## Validation

Commands on the AArch64 era build host:

    sh components/mini-horizon/ci/check-ssdb-service-batch402.sh /data/gpt-zero/ssdb-grid-appendonly --restart-only
    sh components/mini-horizon/ci/check-ssdb-service-batch402.sh /data/gpt-zero/ssdb-grid-appendonly --live

Both exited 0 and independently verified/copied all 190 pinned files. Restart-only passed the enrolled-client, launch-intent/outcome and restore/replay cases. The full V2 service smoke registered 8 tests: 6 passed and 2 explicitly ignored. The updated enrolled-client test exercised the engine-held publisher, atomic task UPDATE + witness INSERT, ordinary/publisher rewrite and removal denial, stale old publisher grant after restore, exact witness receipt after managed-service restart, and cross-flat row isolation.

The focused SSDB-GRID branch also passed Rust 1.89 formatting, package check, strict Clippy, focused append-only intake and deployment tests, and the complete enabled ssdb-authority + ssdb-reception package test suites.

## What this does not close

- SSDB PR #1 is still a draft and has not been merged into build/canonical-grid.
- The canonical Mini Horizon SSDB pin remains 8cf908c; the Batch 402 manifest is a separate review/test pin.
- This is disposable local-service evidence. The production Mini Horizon host must provision policy before releasing normal app grants and must call the publisher API only from a trusted V2 custodian.
- File modes do not prove isolation from a hostile process running as the same UID, provider/root tampering, or rollback of host Registry storage. External anti-rollback anchoring and independent service identity remain open.
- Managed production restart/restore and fresh authenticated V2 reconnect remain acceptance gates.
- ZH-008 remains BLOCKED; no production pilot or release is authorized by this checkpoint.

## Next

Review/merge the SSDB authority change before replacing the canonical pin. Then wire publisher provisioning into the real Zero-managed Mini Horizon host startup, qualify the production service and off-host restore/anti-rollback, and proceed to Terminal V4 only after those gates pass.
