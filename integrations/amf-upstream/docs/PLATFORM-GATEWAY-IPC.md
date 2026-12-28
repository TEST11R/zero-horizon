# Platform-owned AMF Gateway ingress (lab)

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Terminal V4 is an application client. The opt-in host client forwards only
the established Gateway amf/status and amf/call methods to the existing
Mini Horizon authenticated ZHIP Unix socket. No new HTTP, MCP or ANP
listener, router, Guard or workload engine is introduced. The existing
optional embedded Terminal host is a separate historical lab fixture,
never selected together with the platform client. Default startup remains
closed; the explicit client setting is ZH_T4_AMF_PLATFORM_CLIENT=true.

The platform listener has an explicit trusted backend attachment, absent
or disabled by default. The gateway checks the enrolled application
handshake key, current app scope, enabled app MCP, Host OS mode,
app-specific reserved action and exact gateway capability/provider/access
binding, owner-provisioned grant and revision, action/provider/client
generation before and after the bounded request. The fixed provider is
arcum.amf.native. Distinct apps have distinct deterministic gateway action
IDs; neither app can issue or qualify this reserved gateway scope via
legacy IPC or route it to generic work execution. No client-selected
destination, provider or placement is supplied. The platform backend must
independently resolve current Ship/pilot session and exact canonical
connector metadata, Guard and effect authority; the gateway access grant is
not an operation grant. The Terminal also rechecks its verified session,
never self-issues a grant, and never retries/locally falls back on refusal.

ERA ARM64, locked offline builds:
- Initial actual ZHIP runtime + Rust SDK scenarios passed job_e7119fac4fe2.
- Actual exact Terminal ZHIP client source and second independently enrolled
  SellXBuy app use the same existing platform socket, distinct action
  owners and grants, deny the other's pin/action, and refuse missing grant,
  disabled app/platform, wrong scope and forged method; 4 tests passed
  job_653076a25d7f. The backend is synthetic.
- Full integrated Mini Horizon regression (231 passed, one ignored),
  strict all-target Clippy and optimized release passed job_8a326a75abd3.
- On the final exact-provider/generation hardening, the expanded IPC
  scenarios (including the wrong provider), all 4 tests, strict all-target
  Clippy and optimized release passed job_28d004eecdbe.
- Default Terminal host actual release tests 13/13 and optimized build
  passed job_f2b3e0d55aa3; two focused ZHIP tests after the test-only lint
  correction passed job_42f95addaaa2.

Open: compose the real canonical signed node/SSDB custody from V2
207a9f8271520bfe8238f5f2e32de47b49d38394 as the platform-owned backend,
with externally provisioned real current identity, grants and Zero
Workload destination. Do not claim readiness from the synthetic backend.
Exact dependency mismatch found: existing Mini Horizon serde 1.0.217 /
serde_json 1.0.138 versus canonical AMF serde 1.0.229 / json 1.0.154.
The former attempted alignment was refused by Cargo because 1.0.229 is
yanked. A non-yanked exact compatibility candidate 1.0.230 / 1.0.154
resolved in a separate disposable checkout, not adopted here. Upstream
and platform runtime qualification/old durable snapshot compatibility
are required first. No GitHub Actions, live modification, owner signing,
or previously refused HTTPS test was attempted.
