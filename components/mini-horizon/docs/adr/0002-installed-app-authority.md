# 0002 — Installed application authority for the standalone V2 host

**Proposed integration; production provider not connected.** Current
evidence: the core and file-backed SSDB checks pass at `2be80a1`. The
three service restart cases are compiled, not run. This decision does not
permit service activation, shipment, or new production credentials.

## Decision

Use the V2 installation lifecycle controller as the writer of installation
approval, independent of the app, native host process, and provider. An
authority may operate that controller only through the existing deployment
authorization path. It must be possible to withdraw one installation while
leaving another installed, even if both use one OAuth registration service.
Do not add a second login service or second operation-grant service.

The host reads the protected approval through
[`ProtectedInstalledPins`](../../src/bootstrap.rs), and independently reads
the ACTIVE per-app row and its fence through `NativeInstalledReader` from
SSDB. Use `NativeInstalledRegistrationSource` for the join. The approval
floor is protected separately from the native app row and from a restored
SSDB snapshot. A row must not be advanced by echoing its own publication
as the approved floor.

| Producer | Exact evidence | What it cannot establish |
|---|---|---|
| Existing authenticated app binding | Tenant, stable app identity, publisher; ingress verifies the expected audience when using tokens | Active installation revision or operation grant |
| Installation lifecycle controller | Current app registration, manifest fingerprint and version, deployment revision, protected publication floor, expiry or explicit denial | Operation-specific permission or execution |
| SSDB native reader | Exact same-snapshot ACTIVE app row and a fresh native fence | Permission to change or restore the approved floor |
| Existing operation authority | Exact app, operation, provider generation and resource scope, independently current | Installed identity or successful result closure |

`/v1/install` is a global rollback floor, not this per-app approval. An
active token or correct audience, a release signature, an entry in the
catalogue, and a health report are all insufficient. Never generate a
production approval from an example key, fixture marker, or inferred
administrator status.

## Provision, read, and withdraw

1. Provision the host with a dedicated read-only binding to the chosen
   controller and an independently pinned SSDB reader. Keep credentials
   behind existing secret references. Neither an app nor a provider can
   select the authority target, supply the expected registration, or read
   credentials. The host processes the approved scope only.
2. The controller advances the logical deployment revision for the stable
   identity using the prior approved revision as a compare condition. The
   durable row and the protected approval can be temporarily out of sync:
   during that interval the host denies. Treat recreation/restore into a
   new physical epoch as a new review, not a reason to trust an old row.
3. Before passing a bounded request to the local runtime, use
   `FreshInstalledAppVerifier`, recover the exact deployment's journal
   history, and open the scoped runtime client. Read the protected approval
   before and after the native row/fence read; deny changed or unavailable
   approval and use the earliest expiry. These reads are not atomic across
   services. The effect and result boundaries must still recheck authority,
   and uncertain outcomes remain in custody rather than being replayed.
4. Withdraw approval first when revoking access. Retain or retire the row
   and reconcile running attempts separately. On binary rollback, never
   restore the old approval, reset the app's revision, or revert a task
   journal. Re-run compatibility checks against present deployment state.

## Handoff to implementation

- Identify the real controller endpoint and scoped caller identity first.
  If the producer does not exist, implement it in the install lifecycle
  owner, not in the V2 request handler, and publish the peer and trust
  contract before connecting a listener.
- Implement the two read adapters against the real providers and integrate
  with [host startup](../../src/host_startup.rs). Test adapter failures
  and timeouts as denials. Do not relax the host's diagnostic-only startup
  commands while any production producer or live recovery prerequisite is
  missing.
- First accepted live case: one harmless checked-add using the current
  protected install revision and a separate exact grant. Keep the app ID
  and OAuth client unchanged, advance its deployment revision, and prove
  the old revision refuses bind, invoke and result even with a still-active
  token for the right audience. Verify that another independently
  authorized app continues; compile-only and in-process evidence do not
  satisfy this test.
- Separately run the three named SSDB restart cases on an eligible
  disposable runner; record exact revision, binary digest, native epoch and
  each result. Do not substitute a file-only check or a second host
  instance for the required service restart or shared-host case.

## Reuse decision for the standalone host connection

- Arcum Auth at `92272950898602ae463ea1f7c25468e409ca6694`
  provides the resource-audience check documented in its checkpoint 019.
  It is useful for authenticating a correctly scoped app session. It is not
  a per-app installation authority and does not supply recovery floors.
- The [Terminal Bridge embedding](https://github.com/TEST11R/arcum-terminal-v4/blob/b45995463ec17f567d68cd4d84aff2538804fd4d/crates/arcum-control/src/native_v2_installed.rs)
  and its [operator-installed application link](https://github.com/TEST11R/arcum-terminal-v4/blob/b45995463ec17f567d68cd4d84aff2538804fd4d/crates/arcum-store/src/ship_authority/v2_application_link.rs)
  are useful references for exact installation readback. They are scoped
  to Terminal's Ship authority and an in-process Bridge embedding, not a
  standalone, app-neutral controller endpoint. Do not make Terminal or an
  internal Bridge proof a required V2 dependency.
- Keep [the shared local peer check](../../src/native_host/connected_peer.rs)
  supplementary. If the controller is local, use it only on the fresh
  connection handed to the host by the trusted supervisor, paired with the
  controller service identity provisioned by the install owner. No app-supplied
  path, provider health frame, or inherited group membership can select
  or authenticate that controller.
- Reuse the host's [readback contracts](../../src/install_approval.rs):
  `InstallationApprovalReadback` for the current controller record and
  `ControllerRecoveryFloorSource` for the independently protected recovery
  floor. Produce fresh monotonic observations locally after authenticating
  each response; never accept timestamps from request bytes or restamp a
  cached record. The host limits record size, scope and time even after peer
  verification. An expired or malformed response closes the failed attempt
  rather than triggering a fallback service or alternate protocol.
- Before wiring automatic startup: agree the install owner's controller
  endpoint and credential custody, show that the host has read-only access
  to only its approved scopes, prove restored controller state cannot
  supply its own recovery floor, and run the positive and denial pilot cases.
  No app-neutral controller service meeting those conditions was verified
  in the pinned sources above; do not build a second authority simply to
  make a health check pass.

## Standalone app connection handoff

The local pilot now sends a typed reply on the stream that submitted the
request, and the file-backed qualification joins this path to durable
start/completion records. Neither proves that an independently installed
process owns the stream. The fixture relays child output; the kernel sees
the relay as the peer. Do not use the fixture to decide that a deployed
app is authorized.

| Boundary | Expected source and verification | When absent or stale |
| --- | --- | --- |
| Installed deployment | The install owner publishes the current app identity, publisher and manifest, active deployment revision, revocation and expiry. Join fresh readback to the exact native row and independently protected recovery floor. | No app admission. A global rollback floor, local config or valid login is not the deployment record. |
| Connection ownership | An authorized supervisor hands the host an exclusive connected stream and the expected non-root peer, bound to the same live app deployment and supervised launch instance. Verify the kernel peer before receiving any frame. The deployment association and lifecycle must come from the supervisor, not PID alone or from request bytes. | Close the connection before consuming bytes. Do not reuse a disconnected or retired connection. |
| Operation and result | The host selects the resource and deadline, then checks the independently current exact operation grant. Deliver only a checked result on the request's stream. Never accept a caller's provider selection or an alternate reply destination. | Refuse the request or withhold the result; a lost reply does not release the request ID for re-execution. |
| Restart and deployment | A managed host starts only after the installed app set, native journal and current recovery floor are confirmed. A real service manager must observe readiness from that process, not from the config check. | Remain inactive. No upgrade or rollback activation based on staging or file-only proof. |

The separately guarded **provider** launch scope is a pre-spawn callback,
not an app process-ownership receipt. It may not stand in for the second
row. The host's CLI remains diagnostic-only until that supervisor
handoff and the real install-owner readback are wired.

For the first disposable managed-host run, record the exact application,
host and SSDB revisions, the fact that the real supervisor and install
owner produced the expected bindings, and these scenario outcomes. Do not
record secrets or executable/session handles:

1. Start the host under its supported service manager. An unavailable
   journal or withdrawn app leaves it unable to accept app traffic.
2. Launch two independently installed apps. Both use the same request
   number with different operands; each receives only its own result and
   the native journal records separate starts and completions.
3. Retire one supervised launch and advance its deployment revision.
   Refuse the old connection and old result; the other app still completes.
4. Restart the actual host and SSDB service with a completed and a pending
   request. No duplicate execution; unresolved work stays unresolved;
   fresh authorized work succeeds. Keep this evidence separate from
   the [file-only harness](../../ci/check-ssdb-installed-readback.sh).

Record the connection mode in that live evidence. In direct mode, show
that the actual supervised app established the connection; the OS peer
snapshot does not change when someone else is later handed the socket.
In relay mode, record the relay as the OS peer and independently identify
the exact app deployment from the trusted install/supervisor context
before reading the request. The peer, request ID, and request bytes do
not select the app. If two apps share a relay, withdraw one and verify
the other still succeeds through that same relay. The local relay
fixture already covers that behavior with fixture authority, not a
deployed install owner.
