# Local Master / Non-Master Pairing (ZH-052.03)

**Status:** IN PROGRESS — signed invitation verification, HostRuntime persistence, runtime-owner IPC, local pairing CLI, persistent master-key pinning and Layer 2 panel controls are implemented; browser E2E and two-node transport remain open.
**Branch:** `work/zh052-three-axis-mode`

## Pairing protocol

- Each local node ID is derived from the first 128 bits of SHA-256 over its local Ed25519 public key, formatted as `node-<32 lowercase hex chars>`.
- A master issues a versioned `LocalGroupInvitation` signed by its local Ed25519 identity. The canonical transcript binds group ID, master node ID, member node ID, pairing revision, expiry, nonce and master public key under a domain-separated signature.
- The receiver must supply the master public key as a separate operator-pinned trust anchor. The public key embedded in the invitation is only a consistency field; it is never trusted by itself.
- Verification checks the pinned master key, this node's own identity, group/member fields, revision, expiry, nonce and Ed25519 signature. Any mismatch is denied.
- A standalone node can issue only a self-invitation; that produces `local_master`. Only an active local master may issue invitations to other node IDs, and only for its own group at its current pairing revision. A non-master cannot issue invitations. To change group membership, the master first self-pairs at a higher revision, then issues member invitations at that revision.
- The resulting `VerifiedLocalGroupPairing` is the only route into the topology setter. It activates the local role for the current process; it does not grant arbitrary execution rights. Local app actions still require exact scoped Zero Workload receipts.
- The local pairing path is independent of Arcum Horizon and does not create global authority.
- Runtime-owner IPC exposes identity/status, issue/apply and unpair operations before app handshake. The OS peer UID is the gate; the Terminal peer allowlist explicitly excludes these operations.
- `mini-horizon-local-pair` provides `identity`, `status`, `master-init`, `issue-member`, `pin-master`, `replace-master-pin`, `list-pins`, `unpin-master`, `apply-pinned`, `apply` and `unpair` commands. It runs as the same OS user as the runtime, writes invitation files with mode 0600, and refuses to overwrite an existing file. `apply-pinned` never creates or replaces a trust anchor; pinning is a separate explicit step.
- The master trust store is `<ZERO_HORIZON_DATA_DIR>/local-pairing/trusted-masters.json` for the runtime-owner OS user. The directory is mode 0700 and the file is mode 0600. The main CLI wrapper passes the runtime's configured data directory explicitly, so service and panel invocations use the same trust store. Direct standalone CLI use without `ZERO_HORIZON_DATA_DIR` falls back to `~/.config/zero-horizon/trusted-masters.json`. Group IDs map to separately operator-pinned 32-byte public keys. Ordinary pinning is idempotent for the same key and refuses a different key; rotation requires explicit `replace-master-pin`; `unpin-master` removes a trust anchor. `apply-pinned` fails when the invitation's group has no pin.

## Operator commands

The installer now builds and installs `mini-horizon-local-pair`; the main CLI routes through the runtime socket owner:

```sh
zero-horizon local-pair identity
zero-horizon local-pair status
zero-horizon local-pair master-init lab-east 1 /secure/path/master.invitation.json
zero-horizon local-pair issue-member lab-east <member-node-id> 1 /secure/path/member.invitation.json
zero-horizon local-pair pin-master lab-east <master-public-key-hex>
zero-horizon local-pair replace-master-pin lab-east <rotated-master-public-key-hex>
zero-horizon local-pair list-pins
zero-horizon local-pair apply-pinned /secure/path/member.invitation.json
zero-horizon local-pair unpin-master lab-east
zero-horizon local-pair unpair
```

`master-init` creates and applies the local master's self-invitation and pins its own public key for that group. Copy the member invitation to the target node over a trusted channel; separately obtain the master's public key using `identity`, then use `pin-master` on the target node before `apply-pinned`. The panel offers Pin, Replace and Forget controls; replacement is a separate explicit operation. The CLI refuses to overwrite invitation files and creates them with mode 0600. The main `zero-horizon` wrapper runs the pairing CLI as the Unix socket owner and sets the runtime owner's HOME so the trust store belongs to the same principal as the runtime. When systemd runs the service as `zero-horizon`, write invitation files inside the configured data directory; use an administrator copy operation to transfer the 0600 file to the operator's trusted handoff location.

## Restart and trust behavior

- The role configuration, pairing digest and per-group monotonic revision floor are persisted in the HostRuntime snapshot.
- A re-import at the same revision is accepted only when the pairing digest is identical. Lower revisions, same-revision digest changes and direct cross-group switches are rejected. The operator must unpair first, which advances that group's floor; old invitations remain rejected even after restart.
- The verification proof is boot-ephemeral. After restart, the role remains visible as configuration but is inactive until the signed invitation is imported and verified again against the pinned master key.
- No automatic LAN discovery, trust-on-first-use, or embedded-key trust is implemented. Lower/equal conflicting revisions and cross-group switching without an explicit unpair are rejected.
- The HostRuntime invitation issuer generates its nonce from `/dev/urandom` and enforces a maximum one-hour expiry. The CLI saves invitations with mode 0600 and uses a separately pinned master key. The per-box trust store is located under the configured data directory and therefore sits alongside local backup data; it remains OS-user permission protected.

## Verification

- Three unit tests pass: self-paired master activation; member invitation accepted only for its own identity and separately pinned master; expiry, signature mutation and group-scope tampering denied.
- A HostRuntime integration test passes: standalone cannot issue a member invitation; master self-pairs then issues a member invitation; member applies it; non-master cannot issue invitations; wrong master key is rejected; restart retains the non-master configuration but clears active pairing; reapplying the same still-valid signed invitation reactivates it; unpair persists a revision floor across restart; the old invitation is rejected; master advances its own revision and issues a new invitation; the member rejoins at the higher revision.
- IPC integration tests pass for runtime-owner access without app handshake, Terminal-peer denial, and the CLI workflow including private invitation-file permissions, trust-store mode checks, symlink rejection, no-silent-rotation, explicit replacement, unpin denial and stale-invitation rejection. A panel API regression also verifies that apply fails when no pin exists or when the supplied key differs from the persisted pin; the `apply-pinned` path only runs after the group already has a trust anchor.
- Panel backend tests pass for status/identity aggregation, input validation, private invitation creation, private apply-file cleanup, explicit pin/replace/unpin operations, fail-closed apply and unpair dispatch; the local-pairing view is wired into the always-available Layer 2 navigation.
- All-target/all-feature Clippy with `-D warnings` passed after the runtime-owner IPC, data-directory trust-store, and explicit pin/replace/unpin changes. Focused CLI tests pass the complete pin/list/replace/unpin/apply-pinned cycle, reject permissive/symlinked trust-store paths and stale invitations. Panel/installer integration suite passes 15 tests, including backup/restore of local-pairing trust and invitation files and traversal rejection before mutation. Full Mini Horizon CI `sh ci/check.sh` passed after the backup extension, including installer, CLI, syntax and 15 Python integration tests.

## Still open

- Browser-level visual/E2E qualification and UI polish for Standalone / Local Master / Non-Master settings. The UI and CLI support persistent per-group pinning, explicit replacement and unpinning; the key must still be transferred and independently verified by the operator.
- Two-node LAN transport and scoped master/member operations; this document qualifies only the signed pairing record and local state transition.
- Cross-node revocation propagation and coordinated group revision management beyond the local persisted floor.


## Panel settings

The always-available Layer 2 **Local Pairing** panel view displays node identity and all three operating axes, and provides master initialization/renewal, member invitation issuance, invitation file upload, explicit pin/replace/forget actions, apply against an existing pin, copy/download and unpair controls. Apply does not silently create or rotate a trust anchor. Its API is protected by the panel admin session and invokes the owner-only CLI through the `zero-horizon local-pair` wrapper, so the panel process does not bypass Unix peer-UID admission.

Invitation files are stored below the configured data directory in a mode-0700 `local-pairing` folder and created with mode 0600. Applying an invitation uses a mode-0600 temporary file that is deleted after the CLI call. The browser receives only the signed invitation JSON and public identity data; no private key leaves the runtime.

The panel backend has test coverage for status/identity aggregation, input validation, private invitation creation, private apply-file cleanup, explicit pin/replace/forget and fail-closed apply. Full backup/restore preserves local-pairing trust and invitation files with restrictive modes and rejects traversal before mutating existing state. Browser-level visual/E2E qualification is still open.


The full single-box panel backup now includes the local-pairing directory (pinned master keys and issued invitation records). Restore rejects traversal and unsupported members before changing existing state, excludes in-flight temporary files, and re-applies mode 0700 to directories and 0600 to files. This does not include the Mini Horizon durable snapshot/append log or its revision floors; those remain part of the separate full-runtime backup gap.
