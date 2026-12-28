# R2D2 metric as an optional Zero Horizon provider

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Baseline: Zero Horizon 027f9a63b227ca5a887a94091571a54b812ce8a1; Mini Horizon canonical runtime deb342f5531a269711529ed3594038c4044bc3e1; Auth 3e6a50db93b90d0cf4be65fd185073a313152e52; R2D2 b4630aa6b6ddad1c3085d6dd483e37d244ba8f8e. Optional r2d2-provider feature defaults off. The existing platform-owned Node and ZHIP listener use a signed metric destination with independent governance, exact current signed publisher/catalogue, session, request fingerprint and receipt checks. No extra listener or router.

ERA isolated lab evidence (2026-12-28, no production data or services):
- Synthetic current identity, actual native SSDB canonical registry and R2D2 HBridge: job_bf9f9429afcf passed, 3602ms effect; replay, governance revocation and publisher withdrawal denied; one effect.
- Independent actual native persistent Arcum Auth rack, owner trust, normal Host OS platform startup, same ZHIP listener: job_b47e3310cd35 passed, login 3124ms, effect 12998ms, 1 actual effect, 27.78s test. This effect-only case does not assert additional replay or membership lifecycle in the same logical wake budget.
- Offline locked default feature 5 tests; r2d2-provider 7 tests; native-auth-rack+r2d2-provider 7 tests; Clippy all targets and optimized builds passed in job_077a418fef46. Default Rust 1.89, native Auth Rust 1.95, inherited unknown-lint compatibility permitted for native features. Native tests above actually executed separately; ordinary suite retains opt-in live cases.
- No GitHub Actions. No live panel or OS changes. No Zero-protected execution, external connector, neural inference, multi-host ANP or production credential qualification claimed.

Remaining: support local CPU and R2D2 simultaneously on the one canonical node, full app UI and administrator controls; the existing synchronous local inference path sometimes exceeds the established read deadline even after a single effect. Use owned workload admission/result lifecycle for slow workloads, not a retry or an expanded authority window.

## Both local AI providers on one canonical Node

Successor to b43d3b853d835b2bcd470cc090d691668ab76a2e. Explicit shared current identity, current owner-signed catalogue and exact service/operation provider selection. Local preflight now applies only to actual inference. No fallback, no new router or grant.

Actual native SSDB disposable ERA run job_8b8cdb82f2ff: one metric effect (mean 5), crossed operation and newly revoked independent R2D2 grant denied, actual pinned ARM64 llama model then generated 8 tokens/27 bytes with HostManaged execution receipt and replay denial. One existing normal ZHIP listener; 32.87s full fixture. Identity fixture is synthetic (persistent Auth metric separately verified in predecessor). Offline locked default 5, R2D2 7, combined native Auth + R2D2 7 ordinary tests, strict all-target Clippy and optimized releases passed job_c59b5f9d86f4. No GitHub Actions/deployment. Slow real persistent Auth/local AI response still needs owned asynchronous result lifecycle; panel settings/remote ANP and independent security qualification remain open.
