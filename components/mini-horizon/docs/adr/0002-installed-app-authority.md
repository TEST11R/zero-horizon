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
