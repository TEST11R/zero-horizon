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

## Gateway catalogue display lifetime

The earlier valid response could remain on the Gateway after its signed
expiry until manually refreshed. The actual shipped bridge assets reproduced
this in isolated ERA Chromium 158 (job_bb6a74ad5906). The catalogue is now
invalidated by a bounded expiry timer using both wall and monotonic time;
visibility, pageshow and focus recheck a resumed page without fetching.
Ship refresh clears the observation, cancels its timer and fences an old
in-flight response. The same-origin manual POST /v4/mcp remains the sole
source. Expiry/denial clear visible rows; no automatic refresh, fallback,
new operation authority or execution behavior was added.

Actual ERA Chromium 158 job_eae16433ae75 passed the full product Gateway
HTML/CSS/JS browser fixture, including current row display, automatic expiry,
visibility/pageshow recheck, refused manual refresh, and exact request counts
proving no background fetch. Browser responses use an intercepted private
synthetic origin and controlled observation; no live Terminal panel or real
credential is involved. The extended Node-compatible handler regression
also passed under V8 evaluation of the exact handler, including wall-clock
rollback and stale in-flight response rejection (Node itself unavailable).
The separate native runtime owner-panel and Terminal host-factory proofs at
331d900 and e1a5048 remain distinct from this UI acceptance.

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Final integrated ERA job_05fece644d61: real Chromium Gateway test passed again;
optimized arcum-control tests 75 passed, two ignored. Strict package-only
Clippy found 15 pre-existing Rust lints in unchanged billing.rs, user_jobs.rs,
work.rs, native_bridge_automation.rs and native_delivery.rs; it did not pass.
Verified those exact files unchanged relative to e1a5048. Actual optimized
arcum-zh-host build and host-only --no-deps strict Clippy passed
(job_06cec8b30f3e); binary SHA-256
852306c64e270fc83ef82d380ccebcec4a73ff7e43b0f33986433f17c17dab1e.
No GitHub Actions or live service change.
