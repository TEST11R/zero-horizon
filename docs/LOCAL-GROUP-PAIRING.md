# Local Master / Non-Master Pairing (ZH-052.03)

**Status:** IN PROGRESS — signed invitation verification, HostRuntime persistence, runtime-owner IPC, local pairing CLI and Layer 2 panel controls are implemented; browser E2E and two-node transport remain open.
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
- `mini-horizon-local-pair` provides `identity`, `status`, `master-init`, `issue-member`, `apply` and `unpair` commands. It runs as the same OS user as the runtime, writes invitation files with mode 0600, and refuses to overwrite an existing file.

## Operator commands

The installer now builds and installs `mini-horizon-local-pair`; the main CLI routes through the runtime socket owner:

```sh
zero-horizon local-pair identity
zero-horizon local-pair status
zero-horizon local-pair master-init lab-east 1 /secure/path/master.invitation.json
zero-horizon local-pair issue-member lab-east <member-node-id> 1 /secure/path/member.invitation.json
zero-horizon local-pair apply /secure/path/member.invitation.json <trusted-master-public-key-hex>
zero-horizon local-pair unpair
```

`master-init` creates and applies the local master's self-invitation. Copy the member invitation to the target node over a trusted channel; obtain the master's public key separately using `identity` and pin it when running `apply`. The CLI refuses to overwrite invitation files and creates them with mode 0600. The main `zero-horizon` wrapper runs the pairing CLI as the Unix socket owner, preserving the runtime-owner authorization boundary. When systemd runs the service as `zero-horizon`, write invitation files inside the configured data directory; use an administrator copy operation to transfer the 0600 file to the operator's trusted handoff location.

## Restart and trust behavior

- The role configuration, pairing digest and per-group monotonic revision floor are persisted in the HostRuntime snapshot.
- A re-import at the same revision is accepted only when the pairing digest is identical. Lower revisions, same-revision digest changes and direct cross-group switches are rejected. The operator must unpair first, which advances that group's floor; old invitations remain rejected even after restart.
- The verification proof is boot-ephemeral. After restart, the role remains visible as configuration but is inactive until the signed invitation is imported and verified again against the pinned master key.
- No automatic LAN discovery, trust-on-first-use, or embedded-key trust is implemented. Lower/equal conflicting revisions and cross-group switching without an explicit unpair are rejected.
- The HostRuntime invitation issuer generates its nonce from `/dev/urandom` and enforces a maximum one-hour expiry. The CLI saves invitations with mode 0600 and requires the separately pinned master public key for member apply.

## Verification

- Three unit tests pass: self-paired master activation; member invitation accepted only for its own identity and separately pinned master; expiry, signature mutation and group-scope tampering denied.
- A HostRuntime integration test passes: standalone cannot issue a member invitation; master self-pairs then issues a member invitation; member applies it; non-master cannot issue invitations; wrong master key is rejected; restart retains the non-master configuration but clears active pairing; reapplying the same still-valid signed invitation reactivates it; unpair persists a revision floor across restart; the old invitation is rejected; master advances its own revision and issues a new invitation; the member rejoins at the higher revision.
- IPC integration tests pass for runtime-owner access without app handshake, Terminal-peer denial, and the CLI workflow including private invitation-file permissions and stale-invitation rejection.
- Panel backend tests pass for status/identity aggregation, input validation, private invitation creation, private apply-file cleanup and unpair dispatch; the local-pairing view is wired into the always-available Layer 2 navigation.
- All-target/all-feature Clippy with `-D warnings` passed after the runtime-owner IPC and CLI changes. Full Mini Horizon CI `sh ci/check.sh` passed including IPC/CLI tests, installer binary inclusion, Bash syntax checks, Python script compilation and 10 integration tests (Terminal install plus local-pair/Arcum panel backend and view gating).

## Still open

- Browser-level visual/E2E qualification and UI polish for Standalone / Local Master / Non-Master settings.
- Persisted trust-key pinning/rotation UI; the current panel and CLI require the master public key to be copied separately and never trust the invitation's embedded key.
- Two-node LAN transport and scoped master/member operations; this document qualifies only the signed pairing record and local state transition.
- Cross-node revocation propagation and coordinated group revision management beyond the local persisted floor.


## Panel settings

The always-available Layer 2 **Local Pairing** panel view displays node identity and all three operating axes, and provides master initialization/renewal, member invitation issuance, invitation file upload, pinned-key apply, copy/download and unpair controls. Its API is protected by the panel admin session and invokes the owner-only CLI through the `zero-horizon local-pair` wrapper, so the panel process does not bypass Unix peer-UID admission.

Invitation files are stored below the configured data directory in a mode-0700 `local-pairing` folder and created with mode 0600. Applying an invitation uses a mode-0600 temporary file that is deleted after the CLI call. The browser receives only the signed invitation JSON and public identity data; no private key leaves the runtime.

The panel backend has unit coverage for status/identity aggregation, input validation, private invitation creation, private apply-file cleanup and unpair dispatch. Browser-level visual/E2E qualification is still open.
