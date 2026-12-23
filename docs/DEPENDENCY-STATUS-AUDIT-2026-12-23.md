# External dependency status audit — 2026-12-23

This audit refreshes the Zero Horizon integration gates against the currently
visible GitHub repositories and their latest fetched checkpoints. It does not
merge external code, install services, start listeners or qualify deployments.

## SSDB GRID

Repository: [TEST11R/ssdb-grid](https://github.com/TEST11R/ssdb-grid)
Canonical development branch: `build/canonical-grid`
Latest visible branch commit: `fad0792243c35f819212d2055a629fde8d62d964`
Latest checkpoint: `checkpoints/LATEST.md` — enrolled partial merge.

The current slice verifies enrolled replies and returns an incomplete local
merge only when the caller authorizes the exact missing participant set; a
bad signature fails first. Ordinary merge still fails closed. The local
participant reservation blocks a new single-record insert/update/delete,
but the checkpoint explicitly says this is not multi-host fencing. There is
no listener and `ssdb grid enable` remains refused. Open items named by the
checkpoint are I-024, D3, D4, D5 and D6; the repo still labels the branch a
laboratory implementation, versions 0.1.0, not a production release or v1.0.

**Zero Horizon consequence:** treat the canonical source/client as a
development dependency only until the open authority, replication/fencing,
deployment and release conditions are independently closed and the installed
service can be verified after restart/restore. A review branch or fixture
does not qualify the canonical installed service.

## Arcum Auth

Repository: [TEST11R/arcum-auth](https://github.com/TEST11R/arcum-auth)
Branch: `main`
Latest visible commit: `e44794ede8e0ce866bf42f74186b4640c86ada92`
(commit message: record tool-call delegators and refuse legacy grants).

The README describes a runnable Rust authority with identity, authentication,
authorization, short-lived tokens, OAuth 2.1 authorization-code/PKCE, DPoP,
TOTP, tenant fences, a tool gateway, signed policy snapshots and operator
console. It uses SSDB through a separate `libssdb` client and separate engine
process.

The current README and stage checklist explicitly do not claim: a live TPM
quote enrollment flow, a SPIRE server or node agent, external IdP
certification, CMVP validation, a hardware token as the authority signer,
a qualified PQC authority or a payment network. A quote submission endpoint
does not itself enroll a device. The default authority signing key remains
in-process unless the stricter custody setting is enabled; PKCS#11's module
signing path is not itself the authority-token signer.

**Zero Horizon consequence:** Auth is a substantive implementation and a
candidate integration dependency, but the current docs do not establish
independently qualified identity bootstrap, production key custody, TPM
enrollment, or an installed service integrated with Zero/Mini Horizon.
Those require exact deployment evidence, key rotation/revocation drills and
independent authorization review.

## Arcum Horizon

Repository: [TEST11R/arcum-horizon](https://github.com/TEST11R/arcum-horizon)
Branch: `main`
Latest visible commit: `a52d325211641b9d985e1da2a1a40f6f4b5d1d94`
Current checkpoint: HZ-333.

HZ-333 ran the official offline Central gate against the actual optimized
SSDB and Auth executables with exact recorded package hashes. The disposable
native storage fixture performed a catalogue backup/restore into a fresh
app; the signed-pair check used a **test-only signer** and rejected bad pins.
It passed 160 Central unit tests, two explicitly-run native fixture tests,
native-scope/package CLI checks and strict Clippy.

This is valuable offline pair qualification, but the checkpoint explicitly
says it is not native service startup, grants no release authority and did
not start either Auth or SSDB listener or deploy either service. The next
acceptance gate is an independently signed release manifest and supported
installed V2 readback.

**Zero Horizon consequence:** Arcum Horizon has an offline native pair
qualification slice; it is not an installed production integration or proof
of live H01–H11 service acceptance. The integration remains external and
separately gated.

## AMF / ANP discovery

Repository searches for "Arcum MCP Fabric", "Arcum Network Protocol",
"TEST11R AMF" and "TEST11R ANP" did not return a matching repository in this
GitHub connection. This is not proof that no repository exists. The canonical
repository names, source pins and current contracts were not established by
this audit; therefore AMF/ANP production integration remains unverified and
must not be marked complete.

## Zero Horizon / Mini Horizon relationship

The Zero Horizon workspace still has ADR-0001 marked PROPOSED. Mini Horizon V2
is a Rust local runtime/library; its tests now pass, including the Python/Rust
local pilot, but it is not a stable production cross-process ABI or a
Zero-managed protected runtime. The separate Zero process-lifecycle project
is explicitly a non-production prototype whose enrollment and arm callbacks
are test stubs; it is not wired to production BPF LSM or Zero arming. Do not
claim a Mini Horizon process is protected because the prototype can launch it.

## Acceptance still required

1. Freeze/review the Zero↔Mini Horizon architecture and typed app transport
   before production process composition.
2. Qualify the canonical installed SSDB service, authority/fencing model,
   backup/restore, restart, and freshness under real process/service identity.
3. Integrate Arcum Auth with real enrollment, policy, key custody/rotation and
   revocation on the designated host.
4. Require an independently signed release manifest, package provenance and
   supported installed V2 readback for SSDB/Auth pair promotion.
5. Identify and pin canonical AMF/ANP sources before marking those adapters
   present; validate tenant isolation, routing, replay and remote-worker
   failure behavior.
6. Keep Terminal V4 as the first end-to-end application pilot after these
   integrations pass.

No services were installed or started and no external repository was changed
by this audit.
