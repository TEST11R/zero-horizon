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

## Frozen native projection follow-up

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Exact dependencies: Arcum AMF `438372e5575727fbe212f33ef7aef908ac63fab4`
and Mini Horizon V2 `c90beb51ec5a1c26e0981772c75d811e64971b49`.

On ERA, with the same disposable native SSDB fixture (512 wakes, 64 records,
4096-byte output), all three connector families completed sequentially in
one runtime and each exact replay was denied. The test observed exactly three
synthetic destination effects, plus the existing wrong-session refusal.

| Family | Effect | Replay denied |
|---|---:|---:|
| Infrastructure | 4949 ms | 3223 ms |
| AI provider (synthetic destination) | 10194 ms | 4465 ms |
| Platform connector | 8522 ms | 5574 ms |

The native mixed test finished in 48.10 s (one passed, two filtered). The
full-response storage rejection is closed in this fixture. It does not
qualify a real neural destination, production identity provisioning,
subsecond latency or normal runtime startup.

The separate V2 immediate restart fixture is **still open** at its existing
100-wake policy: seed passed, restart reached the signed manifest read but
failed closed. A separate test after a natural 61-second idle window reached
the signed dispatch replay check, but its expected unexpired Guard denial
was not observed; it is not a pass. No test policy was increased and no live
service or storage was changed.

## Normal runtime startup with independently supplied backend

The stock runtime uses the shared `run_with_platform_amf` startup entry.
`--platform-amf enabled` requires a trusted process-supplied backend and
fails before filesystem/socket creation if absent. Disabled is the default.
The status reports `bound` only after the existing single listener binds;
it is not an Auth, ANP, Zero OS or production readiness claim.

Actual ordinary startup test on ERA reopened the existing durable
enrollment and grant in forced Host OS mode, then executed all three native
connector families against the disposable canonical backend. Effect/replay
times were 5109/3205 ms, 10045/4274 ms and 8435/5844 ms; exactly three
synthetic effects and all three Guard replay denials, total 43.43 s.
The first run during concurrent compilation failed closed before any
effect with a categorical storage denial; the fresh uncontended fixture
passed without changing timeout, scope, wake or byte limits.

Platform component tests: 233 passed, two ignored; strict Clippy and
optimized runtime/worker builds passed. Actual stock startup refuses
unprovisioned enablement before creating any path. Real Arcum Auth,
publisher provisioning, actual destinations and deployment remain open.

## Terminal product Gateway outcome contract

The product factory now uses the checked platform client exactly once.
Refused responses (-32003) mean the platform released no result, not a
guarantee that no side effect occurred. An unavailable connection or
discovery (-32005) is distinct from an unknown operation outcome (-32004).
Transport/malformed response after submission or loss of the current
session after receiving a result is outcome-unknown. Neither the product
path nor the explicitly selected legacy lab adapter retries or falls back.
All refusal, unavailable and unknown response bodies advertise retryable
false; no raw credential or backend error is returned.

Actual disposable Unix socket regression used the ordinary host factory:
explicit refusal with zero synthetic effects, a single counted effect
followed by a bounded no-response timeout, and a single effect followed by
local session loss. No second request or retry connection was observed.
The JSON-RPC mapping tests passed (2), the host binary unit suite passed
(14), and the optimized host build passed. Whole Terminal strict Clippy
remains blocked by pre-existing warnings in unchanged libssdb/domain code;
target-only strict Clippy also reported pre-existing provision, invoke
signature and relay-test warnings. This does not qualify a live browser
or HTTPS test, real effect closure, or deployment.

## Independently owner-signed publisher records

The platform now has an explicit composition entry using V2
`16fbf269a80965caf4cef64d04fc8eb014b250c4`. It binds the existing canonical
SSDB store to an independently provisioned owner verification key and reads
current exact connector publisher records on each trust check. The application
cannot issue these records. V2 isolated native publisher seed/restart passed
at 100 wakes (0.30/0.98 s), including wrong signer, tamper, removal.

Actual normal startup with these independent disposable owner-signed records
passed all three families and replay checks at the unchanged 512/64/4096
fixture limits. Effects 6479, 12896 and 11830 ms; replay denials 4245,
6338 and 8013 ms. Explicit deletion of the exact trusted record refused
subsequent discovery with UntrustedPublisher, and destination count stayed
at three. Total 64.37 s. Seven ordinary integration tests, three opt-in
ignored, strict Clippy, formatting and optimized release passed.

Exact clean Terminal outcome checkpoint retest: both bridge mapping tests,
ordinary product factory test, and optimized build passed; binary SHA-256
cbdcc1c22de2763faac3103ad509166f540167a7e758ac867e7719cbb4fe3e90.
The earlier full host test suite used uncommitted rustfmt traversal changes
that were not included in source publication; the exact clean focused
retest did not include those changes. The historical optional CPU host and
HTTP lab compile-only checks passed; no live test was attempted.

Owner pin issuance, production identity and external anti-rollback remain
unproven. No real owner signature, deployment or production security claim.

## Actual local CPU model through owner-trusted signed platform AMF

The same normal platform listener now composes the existing LocalCpu Zero
Workload destination with independently supplied current session identity,
owner-signed publisher custody and exact signed inference connector metadata.
The connector manifest digest and the actual pinned model/worker metadata
digest are distinct checks. No Terminal-side dispatcher is introduced.

Actual ERA disposable native test `actual_platform_local_cpu_with_signed_manifest`
used the already-qualified llama-completion b13735 and tiny stories260K
GGUF, both verified against the existing compiled hashes. The same native
512/64/4096 limits apply. One locally generated inference returned 27 bytes
and eight measured sampled tokens, with Host-managed execution fingerprint
`c429618ebb887bf21af74d14fad49b68b81ee7070e53d333bc271b37223fca0f`.
The fixture rejected a wrong session before the call, verified the exact
connector/prompt digest, nonce and actual Zero Workload admission/execution
fingerprints, and rejected exact replay. Test elapsed 7.85 s; no prompt,
model output or diagnostic text was logged. Seven ordinary tests and
strict Clippy, formatting and optimized release passed.

This is real local CPU inference with synthetic enrolled account/policy
and owner trust record in an isolated Host OS fixture, not a production
Auth integration, native Zero OS protection, signed hardware attestation,
GPU qualification, or live Terminal browser result. The Workload receipt
is an actual host-managed observation fingerprint, not an owner signature.
