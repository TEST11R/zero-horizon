# Zero-Horizon Tryouts and Test Evidence

This is an evidence ledger, not a list of proposed tests. A successful test execution and a successful security result are different claims. Use PASS, FAIL, PARTIAL, BLOCKED or NOT RUN accurately.

## ZH-T001 — Mini Horizon component map integrity (2026-12-18)

- **Target:** `era` host; local checkout `/data/zero-horizon`; branch `integration/mini-horizon-v2-import`.
- **Method:** `python3 components/mini-horizon/ci/check-component-integration.py`.
- **Expected:** documented relative links and named Rust test references resolve.
- **Observed:** exit 0; 47 relative links and 18 Rust test references verified.
- **Verdict:** PASS for documentation/test-reference integrity only.
- **Does not prove:** runtime integration, service reachability, security qualification or production readiness.

## ZH-T002 — Mini Horizon full local check script (2026-12-18)

- **Target:** `era` host; `components/mini-horizon`; pinned project toolchain and offline dependency cache.
- **Method:** `sh ci/check.sh`.
- **Expected:** formatting, strict Clippy, locked/offline Rust tests, client-template Python tests and optimized release build all succeed.
- **Observed:** script exit 0; duration 78.16 seconds. Rust test functions: 106 passed, 0 failed. Python template/generator tests: 8 passed. Formatting passed; strict Clippy passed with warnings denied; optimized release build passed.
- **Verdict:** PASS for this local Mini Horizon source/build/test slice.
- **Does not prove:** Zero Core composition, canonical Auth/AMF activation, qualified SSDB durability, isolated provider invocation, Python network transport, live Terminal pilot, remote workforce execution or production security.
- **Evidence source:** SentinelX local script-run result on 2026-12-18; detailed stdout retained in the execution/job history, not committed as a large build artifact.

## ZH-T003 — New unified workspace Git state (2026-12-18)

- **Target:** `/data/zero-horizon`, branch `integration/mini-horizon-v2-import`.
- **Method:** inspect `git status`, `git rev-parse HEAD`, upstream tracking and `git ls-remote`.
- **Expected:** known clean baseline and remote revision before adding project checkpoint tracking.
- **Observed:** at checkpoint start, local and remote both matched `ac00faa485d6d1ef54125911aa6a13c53e60bd5f`; worktree clean.
- **Verdict:** PASS for source-control baseline observation.
- **Does not prove:** Dots' local workspace is identical; Dots must independently fetch and verify.

## Known blocked or unqualified areas — NOT PASS

- Zero Core checkout/import in the unified workspace: **NOT RUN**.
- Zero ↔ Mini Horizon runtime composition: **NOT RUN**.
- Auth/AMF production authority adapter: **NOT RUN**.
- Qualified SSDB service recovery: **NOT RUN / BLOCKED on qualification**.
- General isolated provider activation: **NOT QUALIFIED**.
- Python V2 network client transport and arbitrary typed capability invocation: **NOT IMPLEMENTED / NOT RUN**.
- Live Terminal V4 end-to-end pilot: **NOT RUN**.
- Arcum Horizon remote workforce adapter: **DEFERRED / NOT RUN**.
- Production deployment or host enrollment: **NOT RUN**.

## Entry template for next tryout

```text
## ZH-TNNN — short test name (YYYY-MM-DD)
- Target:
- Source commit / artifact:
- Threat or behavior tested:
- Exact method/command:
- Expected:
- Observed result and exit code:
- Verdict: PASS / FAIL / PARTIAL / BLOCKED / NOT RUN
- Proves:
- Does not prove:
- Residual risk / next action:
- Evidence reference:
```
