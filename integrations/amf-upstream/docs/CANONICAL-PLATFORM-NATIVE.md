# Canonical platform Gateway native checkpoint

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The optional platform-gateway feature composes the already existing canonical
signed AMF Node into the existing Mini Horizon authenticated ZHIP listener,
for the exact Terminal V4 app/tenant/publisher. Connector custody is read
from the same opened canonical SSDB store; trusted current identity,
publisher trust and effect destination are independently supplied.
The existing Node's checked dispatch uses the exact initial canonical
snapshot for typed preflight (V2 2ab5e7efe6fe78ba16a547c60dad1075aa0d593a),
retains Guard and final identity/effect checks, and retains the post-effect
AI result check. No new listener or Terminal router was created.

Terminal uses the existing client protocol, distinguishes terminal Denied
from transport failure, never retries either, and bounds response time
by the current request/session deadline at at most 15 seconds (existing
handshake/write timeout remains 5 seconds). The optional old embedded
host and HTTP lab compile on these pins; no old HTTPS execution occurred.

ERA ARM64 Rust 1.89.0, verified native SSDB CLI ce5cd4d2... and pinned
platform fixture worker d2dbea68...; exact Terminal ZHIP source:
- Ordinary integration 7 tests passed, 3 opt-in ignored, strict all-target
  Clippy and optimized build passed job_03df50b6c9e9. Default Terminal
  focused two tests/optimized build and both historical lab compile-only
  checks passed job_bef707f3d8a1.
- Actual checked native mixed run job_ad87dd34d2ce: Infrastructure effect
  2865 ms, explicit replay refusal 2205 ms; AI-provider synthetic effect
  5618 ms, explicit replay refusal 2562 ms. The AI typed result matches
  exact current signed metadata and request binding, NOT a real model.
- Fresh native platform-only family test job_6ee54c4ebf93 with all three
  signed manifests coexisting: Platform effect 2657 ms, explicit replay
  refusal 2207 ms. Wrong session pin refused.
- Mixed sequential three-family run remains FAILED. Destination counter
  stayed at exactly two; third call returned explicit denial before its
  synthetic effect. No claim about a real Workload receipt or reusable
  failed nonce. Canonical trace Catalogue(StorageUnavailable), raw native
  scan conflict/rejected. Native endpoint limits records=64,
  output_bytes=4096, request_bytes=4096. On the same disposable table,
  direct signed projection requests for one and eight rows succeeded,
  and a 64-row projection was rejected. Earlier budgets 100, 512 and
  2048 showed rejections; the tracked fixture retains 512, no production
  policy changes. Exact next fix is bounded canonical storage projection
  while preserving row/generation fences; not additional budget increases.

No production publisher custody, real identity issuer, real neural
destination, browser Gateway-to-effect, remote ANP application data, or
live activation is qualified. The platform backend is explicit and the
default runtime remains closed. The second enrolled SellXBuy fixture is
not the SellXBuy product. Both live services remain unaffected.
