# Zero Horizon Authority Separation — Implementation Evidence

**Status:** IN PROGRESS — local authority and optional global-management boundaries are implemented and tested; canonical Arcum Auth/AMF/ANP adapters and production review remain open.  
**Branch:** `work/zh052-three-axis-mode`

## Ownership

- Zero Horizon / Mini Horizon owns local app identity enrollment, app-scoped grants, capability/provider registration, action and work-module registries, task execution orchestration, local persistence and the local management surface.
- Zero Workload / Zero Security Core remains the local execution and protected-admission authority. A local topology role is configuration plus a verified pairing receipt; it does not mint an app grant and cannot bypass the exact Zero Workload receipt path.
- Arcum Horizon remains a separate optional global control plane. It can supply global discovery/routing/remote-workforce authority only through a future canonical adapter. No duplicate Arcum authority store is created inside each Zero Box.
- Arcum Auth is the canonical source for a future global authorization receipt. The local Mini Horizon state machine only accepts an internal verification proof bound to the current authenticated connection generation and expiry. The current source does not contain a production Arcum Auth client or receipt verifier.

## Implemented enforcement boundaries

- Local pairing requests are handled only by the runtime-owner side of the Unix IPC server before app handshake. A Terminal app peer is explicitly denied all `local_*` operations.
- The pairing CLI is a separate binary and is installed by `install.sh`. The `zero-horizon local-pair` wrapper executes it as the Unix socket owner instead of weakening socket permissions.
- The invitation signer uses the runtime's local Ed25519 identity. The master public key is supplied separately by the member operator; the embedded key is not a trust anchor.
- Only Standalone can self-pair; only a verified local master can issue member invitations for its group and current revision; non-master cannot issue. An unpair advances a durable per-group revision floor, invalidating stale invitations.
- Arcum global authorization requires a verified current connection, a same-generation Auth proof, a non-expired lease and the explicit `managed_master` role before managed-master controls are visible. Authorized members do not get those controls.
- Arcum disconnect/uninstall clears the global authorization path but does not change the local topology pairing or local workload authority state.
- A HostRuntime durable integration test enrolls a local app, registers a provider/action/module, issues a local grant and executes a workload receipt. It then exercises Arcum install/configure/uninstall and executes a second local action. Both receipts remain successful while Arcum is not installed and global authorization remains false.

## Negative and regression evidence

- Terminal peers cannot call local pairing operations.
- A forged serialized `connected_authorized` label does not unlock managed controls.
- Same-revision digest changes, lower revisions and direct group changes without unpair are rejected.
- Expired authorization downgrades to unauthorized; restart invalidates connection, authorization and local pairing proofs.
- A disconnected/uninstalled Arcum integration preserves local topology, and local operation is separately tested in HostRuntime after Arcum uninstall.

## Still required

- Canonical Arcum Auth signed receipt verification and real authenticated Arcum transport.
- Canonical AMF/ANP adapter reconciliation against pinned upstream source and APIs.
- Live disconnect/uninstall with real active Terminal V4/SSDB workloads, state comparison and no-service-interruption evidence.
- Independent threat-model review of the Unix peer-UID boundary, Host OS mode, privileged host adversary and Zero OS protected-process group.
- Hardware/kernel boot and rollback qualification. These are not inferred from unit or QEMU reachability tests.


## Local trust-anchor custody update

The local master public-key trust store now lives at `ZERO_HORIZON_DATA_DIR/local-pairing/trusted-masters.json` when invoked through the supported `zero-horizon local-pair` wrapper. The store directory is mode 0700; the JSON store is mode 0600. The wrapper runs the pairing CLI as the runtime socket owner and passes the configured data directory, so the panel, CLI and runtime-owner principal use the same persistent per-box trust anchors.

Pin, explicit replace, list, forget and `apply-pinned` are separate CLI operations. The panel API refuses to apply an invitation when no pin exists or when a supplied key differs from the stored key. It never silently learns a trust anchor from the invitation. Direct CLI invocation without the data-dir environment falls back to the runtime user's private HOME config directory.
