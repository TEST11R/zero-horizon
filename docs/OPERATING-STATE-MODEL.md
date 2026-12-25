# Zero Horizon Operating-State Model (ZH-052)

**Status:** AI work, NOT RELEASE, not independently reviewed by a human specialist.  
**Branch:** `work/zh052-three-axis-mode`  
**Scope:** local Mini Horizon V2 / Zero Horizon runtime state only.

## Three independent axes

1. **Substrate**
   - `host_os` maps to `host_managed_not_fully_activated`.
   - `zero_os` maps to `zero_native_broker_reachable`; this is not a live kernel qualification claim.
   - The value is re-derived from the actual runtime activation decision on every boot. A persisted snapshot cannot make a Host OS process claim Zero OS mode.

2. **Local topology role**
   - `standalone`, `local_master`, or `non_master`.
   - Master/non-master role records include a bounded local group binding (group ID, local node ID, master node ID, pairing revision and digest).
   - A non-standalone role can only be set with an internal `VerifiedLocalGroupPairing` produced after the local pairing adapter verifies the signed binding.
   - The role configuration and per-group monotonic pairing revision floors are persisted, but the verification bit is boot-ephemeral. After restart, a persisted local role is visible as configuration but is not active until pairing is reverified. Old/revoked invitations remain blocked by the persisted revision floor. Invalid persisted role bindings are downgraded to standalone.
   - Role configuration is not a workload grant. Local operations continue to require the existing exact Zero Workload authority/receipt path.

3. **Optional global Arcum integration**
   - `not_installed` -> `installed_unconfigured` -> `configured_disconnected` -> `connected_unauthorized` -> `connected_authorized`.
   - Installation and configuration status never grant global authority.
   - A connected state requires an internally created verified peer-identity/connection proof.
   - Authorized state requires a verified canonical Arcum Auth receipt bound to that same connection generation, a nonzero authority revision and receipt digest, and an unexpired lease. The receipt also supplies the Arcum global role (`managed_master` or `managed_member`).
   - Authorization is checked against the current time. Expiry reduces the effective state to `connected_unauthorized` and locks global controls.
   - Connection, authorization, expiry proof and the Arcum global role are never serialized. On restart, any persisted connected state is reduced to `configured_disconnected`; the service must reconnect and reauthorize.
   - The Arcum state enum alone can never expose managed controls. A connected authorized member remains a member and receives no managed-master controls. Menu visibility is hidden when not installed, setup/status while unconfigured/disconnected/unauthorized or a managed member, and managed status only when OperatingState confirms a current, connection-bound, unexpired Auth proof with the `managed_master` role.
- The panel mirrors this visibility rule: the Arcum Horizon navigation group is hidden by default and appears only when `arcum_menu_visibility` is not `hidden`; the Managed Master controls panel appears only when `arcum_managed_master_controls_enabled` is true. It contains no global action buttons until the canonical Arcum Horizon/Arcum Auth adapter is qualified.

## Persistence and status

- `OperatingState` is part of the existing Mini Horizon durable runtime snapshot. The new snapshot field uses a serde default so older snapshots without it remain readable.
- The runtime's startup `status.json` includes a read-only operating-state projection, including the effective Arcum role and managed-master-control flag. The Zero Horizon panel displays the three layers separately.
- `HostRuntime` exposes persisted state-transition methods for local role configuration and Arcum integration events. Verified pairing/connection/authorization constructors remain crate-internal; no public API can forge their proof types.
- The panel display is informational. It does not create a pairing, establish an Arcum connection, issue Auth authority, or enable remote operations.

## Verification on this branch

- Operating-state tests cover substrate re-derivation; verified local master/non-master pairing; invalid/cross-group and stale-revision rejection; Arcum install/config/connection/Auth transitions; authorization expiry; restart invalidation of connection/Auth proofs and local pairing verification; durable local-role configuration with boot-ephemeral pairing proof; forged authorization-label and invalid-persisted-role rejection; and authorized-member versus managed-master controls.
- HostRuntime durable integration tests cover master/member invitation issue/apply, wrong-master rejection, restart revalidation, unpair revision-floor persistence and higher-revision rejoin, alongside registry/receipt durability and tamper/rollback rejection.
- IPC/CLI tests cover runtime-owner access without app handshake, Terminal-peer denial, private 0600 invitation files, no-overwrite, unpair and stale-invitation rejection. Panel backend tests cover status/identity, validation, private file handling and cleanup; static view tests cover Local Pairing and Arcum navigation/routes.
- All-target/all-feature Clippy with `-D warnings` and full Mini Horizon CI `sh ci/check.sh` passed after the local pairing panel, installer inclusion and dynamic Arcum menu changes; the CI run includes 10 integration tests.
- Panel Python source compiles successfully. No live panel deployment or browser E2E was performed.

## Still open for ZH-052

- Live two-node invitation transfer/acceptance; current implementation supports manual signed invitation exchange but no LAN transport.
- Arcum Horizon installation/configuration detection adapter. The separate [Arcum Horizon repository](https://github.com/TEST11R/arcum-horizon) currently describes a source-only integration line with no production activation or host installation, so Zero Horizon does not guess an install path.
- Authenticated Arcum connection adapter and canonical Arcum Auth receipt verification.
- Layer 1 Zero OS settings UX, browser E2E, and direct API denial tests across every Arcum state. Layer 2 app/action/module/provider/MCP/backup/system/local-pairing views are present; Layer 3 visibility is state-gated but has no global action adapter.
- Disconnect/uninstall fallback with live local workloads and app state preservation.

This model is deliberately not a replacement authority. Arcum Horizon remains optional and global; Zero Horizon retains local enforcement. No federation, sharding, remote workforce, live Zero OS boot, or release is claimed.
