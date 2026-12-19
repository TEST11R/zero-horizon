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
| `2be80a19f643c8fceb01d03f5ea1c970506093d2` | Frozen SSDB restart archive; exact three tests compiled. Archive and executable pins verified read-only by the verifier at `5d629d1` | All three service-restart cases remain unrun |

The SSDB fixture source is pinned to
`8cf908cdb58191fc8eaae2d98c18da84b4f1ba90`. For file-storage evidence use
`sh ci/check-ssdb-storage.sh /path/to/exact/disposable-ssdb-source` with
pinned Rust 1.89.0 and the locked offline cache, without optional flags.

The consumer SDK source pin above supersedes the old generic-loader assumption
at public V2 `8df7888` for evaluation. It does not replace Terminal's actual
identity, configuration compatibility, separate identity-realm tests, distinct
DESK dependency, or its Rust 1.89 consumer acceptance.

## Next acceptance

1. **Live SSDB restart.** Use a designated disposable native Linux runner with
   eligible local socket support. Match the archived binary's architecture,
   loader and required library versions before execution, and use independent
   archive custody per [archive verification](../SDK-OFFLINE-INSTALL.md).
   Require a named pass for each of the three exact tests and verify cleanup.
   A skipped test, passing file reopen or compile check does not close this.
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
