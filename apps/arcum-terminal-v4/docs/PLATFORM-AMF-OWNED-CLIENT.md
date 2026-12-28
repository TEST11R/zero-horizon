# Terminal V4 client of the platform-owned AI runtime

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Baseline Zero Horizon 414425c8b485e540f5faaacb9cb7b9bb909ab8d4. The existing
Terminal V4 Gateway upstream factory now routes both exact local inference
(ai.local-inference / ai.infer) and deterministic R2D2 (ai.distributed-intelligence
/ metric.calc) through the same Zero Horizon owned async submission and
readback path. A crossed AI service/operation pair is invalid before any
platform connection. Once a submission is ambiguous the client only polls
the same exact request; it never submits again, invokes synchronously, or
falls back to a local connector. The existing local session and independent
platform authority checks remain intact.

The existing Gateway panel has a separate, manually refreshed read-only
Mini Horizon V2 catalogue view using JSON-RPC amf/status on the existing
/v4/mcp route. No second endpoint, router or transport. It shows current
catalogue revision/digest/expiry and listed services, explicitly states
that discovery is not an invocation grant, and displays honest ANP status.
Unavailable, refused, malformed or expired upstream results clear the view
without fallback. No live deployment or browser acceptance is asserted.

Actual ARM64 Rust 1.89 local evidence: three focused host-factory wire tests
passed (both exact AI pairs submit once, poll after lost submission reply,
crossed AI pair rejected with zero connection, ordinary outcome contract).
Full release arcum-zh-host tests 19 passed, targeted arcum-control upstream
tests 2 passed after the UI change. Strict host-only no-dependencies Clippy
and actual optimized host binaries passed; arcum-zh-host SHA256
b693a03eb2acfebb835d94f0cb5579ba283466ca7339488efc7372f522b72140.
Whole dependency strict Clippy remains blocked by existing arcum-domain
11 lint errors and one existing libssdb loop lint; no dependency warning
was changed or concealed. Offline actual catalogue-view JavaScript handler
test five cases passed under local V8 evaluation (valid upstream, refused,
HTTP unavailable, expired, malformed; no local fallback). Node-compatible
test saved in ui/server-components/amf-catalogue-test.mjs; no actual browser.
No GitHub Actions, live service change, or production authority test.
