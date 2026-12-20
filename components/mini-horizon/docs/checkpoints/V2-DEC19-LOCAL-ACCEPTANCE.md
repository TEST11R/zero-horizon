# Mini Horizon V2 local acceptance — 2026-12-19

Scope: embedded Mini Horizon V2 only. No changes to Zero Core, Arcum Horizon
or Terminal V4. No live install, host startup, or service-restart approval.

## Exact evidence

| Pin | Observed result | What is not covered |
| --- | --- | --- |
| `5d629d16f18c0f8ce7c5a7941030068e02fd3004` | Rust 1.85: formatting, strict Clippy, 143 tests, 12 template tests, eight archive verifier tests and optimized build | No standalone service |
| `5d629d16f18c0f8ce7c5a7941030068e02fd3004` | Rust 1.89, stock pinned SSDB file-storage suite: 23/23 (2 backup, 8 generation-write, 3 receipt, 2 restore, 8 V2 recovery) | Disposable files only; no crash-injection flags, service startup or actual data restore |
| `078920bb0f69fd6051fb197ff6bbdb626af38baf` | Three pinned SSDB installed-readback tests; reopened file state preserves uncertain work and rejects stale publications and withdrawn approvals | Fixture installation and authority, not production |
| `16551d47c6168a56ed0fdc2958bc7b11c7ca6e04` | Two relocated optimized builds produce identical host, library and example; two generated apps exercise isolated authority against a disposable installed SDK, with ten installer denials; paired config rollback preserves test state | Test signatures, inert host staging and in-process clients |
| `2be80a19f643c8fceb01d03f5ea1c970506093d2` | Frozen SSDB restart archive; exact three tests compiled. Archive and executable pins verified read-only by the verifier at `5d629d1` | All three engine/socket fixture cases remain unrun; no case restarts a managed process |

The SSDB fixture source is pinned to
`8cf908cdb58191fc8eaae2d98c18da84b4f1ba90`. For file-storage evidence use
`sh ci/check-ssdb-storage.sh /path/to/exact/disposable-ssdb-source` with
pinned Rust 1.89.0 and the locked offline cache, without optional flags.

The consumer SDK source pin above supersedes the old generic-loader assumption
at public V2 `8df7888` for evaluation. It does not replace Terminal's actual
identity, configuration compatibility, separate identity-realm tests, distinct
DESK dependency, or its Rust 1.89 consumer acceptance.

## Next acceptance

1. **SSDB engine/socket fixture and managed restart are separate gates.**
   Use a designated disposable native Linux runner with eligible local
   socket support. Match the frozen binary's architecture, loader, library
   versions and independent archive digest. A named pass for each of the
   three tests, with clean shutdown, would establish only the fixture gate.
   An actual managed restart still requires observing an independent SSDB
   process stop and start with the intended epoch and successful V2
   reconnect. Check old request refusal, pending custody and a fresh
   authorized request. File reopen, compilation and a fixture thread
   restart do not establish that verdict.
2. **Real installed app authority.** Follow the
   [installed authority decision](../adr/0002-installed-app-authority.md).
   Provide authenticated current per-app publication and independent recovery
   floor from actual owners, then exercise two apps through one real runtime.
   Prove withdrawal and stale-deployment refusal with the second app unaffected.
3. **Standalone install/start/restore.** Keep the diagnostic CLI separate from
   service activation until the real authority and journal are composed. Verify
   a signed release in an isolated install, start it and rehearse restore using
   disposable persistent data. Preserve credentials, current approval floors
   and durable task history across binary rollback.

### Frozen SSDB runner handoff

The verified archive and executable are unchanged. At `2be80a1`,
`ci/fixtures/ssdb_service_smoke.rs` calls `deploy::serve` on a scoped
thread and stops and joins it. The package's three exact cases start
neither an independently installed SSDB process nor a V2 service.
The earlier `f17d76b` restore drill used real engine/socket traffic
with the same in-process boundary, not an OS-managed restart.

On an independently eligible Linux runner, check the actual generated
`TempDir` pathname in bytes rather than the archive location. The
named cases' longest socket suffixes are
`/db/apps/auditneighbor/nsoe.sock` and
`/db/apps/restoremapped/nsoe.sock` (32 bytes each), leaving at most
75 bytes for the generated root under the normal 107-byte pathname
limit. The non-selected `fixturecustody` case would leave 74 bytes.
Path fit does not establish socket access or change a runner denial.

Record two independent verdicts: **engine/socket fixture** (named
results and what survived reopen) and **managed restart** (observed
stop/start, epoch and reconnect). Both are unrun for this candidate.

For the managed verdict, the pinned SSDB CLI's `stop` only posts a
stop marker; its return is not proof that the foreground `serve`
process exited. The pinned engine's next `serve` clears the marker
and replaces its pathname socket. The authorized disposable manager
must serialize the two lifetimes: observe the old instance exit before
allowing a new one, record their distinct launch identities, and require
a fresh authenticated V2 readback against the intended unchanged
deployment before declaring recovery. A pathname existing or a stop
command returning successfully is not readiness. Test new-epoch restore
separately from a same-deployment process restart. This is source review,
not evidence that the service manager or recovery path ran.

### Lost replies and result recovery

A completed native request has two distinct lifetimes: the in-process result
behind its ticket, and the durable request record that prevents a second
execution. A disconnected caller can retrieve the first only from the same
runtime with fresh authority. After reconstruction, the old ticket must be
missing and the same request must still conflict, even when a new request in
that app succeeds. The file-backed SSDB fixture checks both sides; it does not
start the SSDB service.

If result retrieval across restarts is required, add it as a separate,
read-only contract. The current `NativeTaskJournal` stores an outcome class,
not a payload, and must not turn a completion marker into a result or dispatch
permission. For the bounded native arithmetic pilot, a future result record
would have to publish the typed result and terminal state atomically, bound to
the exact deployment, request, resource, operation, and attempt. A reader
would need a current app and operation grant, a fresh publication and protected
recovery floor, and a recheck before releasing bytes. A missing or uncertain
record returns no result, never a recomputation. Do not extend this to file
contents or provider effects without their own custody and retention contract.

### Current local runtime candidate

Use `28253da36a9da8c81ec3a1d76db233c77c3bb333` for the next
local runtime handoff. It checks all configured apps' recovery histories
before querying any installation authority. The clean build inputs below
also match the intervening documentation-only revisions.

- Rust 1.85 locked offline: 151 Rust tests, 12 generator tests, eight
  archive-verifier tests, strict Clippy, formatting, and optimized build passed.
- The separately selected SDK subprocess test passed (two clients, one
  recovered host), and all three pinned native **file-backed** SSDB tests
  passed with Rust 1.89. No production authority or SSDB service ran.
- Two independent clean x86-64 Linux GNU optimized builds matched.
  Build-input SHA-256: `f831f279cb16edefb6f6bb05158bc8e5cc84f7a1e6014ea81edc1f1d39af4842`.

| Artifact | SHA-256 |
| --- | --- |
| Host executable | `910d73f31dda70cdb5872bb873919ad071609698838eea47c2b0ab62a4ea07c7` |
| Runtime library | `4e419747d23c0f28be58623a5c949d2ee4a10f7b4e558a7cf3f5bbebcf5d9222` |
| Provider example | `e4fad3858b8bdaa86ed0a2ae29ef4e1df0891ef144669ca55317a1e5b4b58bb5` |

These hashes are local build evidence, not a signed release manifest.
The managed-start, real-authority and running SSDB gates are still open.
The earlier installed SDK archive below retains its **own** source pin;
do not relabel it as built from this runtime revision.

### Qualification of the current offline package and rollback

On checkout `70e0be4cfdb61a31b1ab912f71a7a56741522d51`:

- `ci/check-sdk-install.sh` generated two byte-identical SDK 0.1.0
  archives and verified digest `5456519bfa4dd396cf513a35a34f104fbf9e05e2eeda661272d4b2414a6dce0d`. Both generated Rust apps
  passed against the installed disposable SDK; all ten invalid install
  cases were refused. The test key and staging prefix were discarded.
  This digest is not a publish or production signature.
- The inactive upgrade rehearsal exercised the current host
  `910d73f31dda70cdb5872bb873919ad071609698838eea47c2b0ab62a4ea07c7` with the prior artifact
  `fede9e7bc7958d20054637821e8f37880e32be4fd7cf0b8d8743030baa554c31`. A mismatched config, a repeated rollback stage,
  and an unconfirmed rollback publication did not change the active
  selection in the fixture. A verified rollback preserved test state.
  No candidate was executed, no service started, and no product
  signature or persistent-data restore was verified.

### Earlier SDK and managed-host groundwork

Candidate: `169c292d139c6ea8c1364ca4208edef8ef1774bc`. The following
observations are from its local ancestry; the SDK and release build inputs
were unchanged between `3a608d1` and this candidate.

| Gate | Recorded disposition |
| --- | --- |
| Generated app and SDK installation | `3a608d1`: two consumer tests and ten installer rejection checks passed with a disposable signing key. SDK archive SHA-256 `c7762f2300c4d0c443d6805526ee1bf75a7952bface16980672d12be75c4562d`. |
| Same-connection journal integration | `3e22e4e`: three file-backed tests passed with native SSDB `8cf908cdb58191fc8eaae2d98c18da84b4f1ba90`. Fresh SDK result 47, independently reopened completion marker, restored old request refused. No service process. |
| Reproducible optimized host | `169c292`: `sh ci/check-reproducible.sh`, Rust 1.85, x86-64 Linux. Two fresh relocated builds matched host, library and provider example. Host SHA-256 `466f7af02257bca5dc6d9d8d6936094828396e738a296696f23eb62bd40ff7f7`. Neither build activated a host. |
| Managed host, live app authority and restart | Not yet qualified. Do not use test relay identity, test signing, or a file reopen to close this gate. |

Keep the tested SDK and journal record together when transitioning to the
[managed app connection handoff](../adr/0002-installed-app-authority.md).
Publish no readiness before verifying both the active install-owner decision
and the supervisor-to-app binding. Run the existing separately frozen engine/socket
fixture cases only on an eligible disposable runner; a live test of this
candidate also needs the actual serving host and app supervisor. Preserve
the current deployment’s state during any separately authorized rollback.
