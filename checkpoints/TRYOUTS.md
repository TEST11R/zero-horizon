# Zero-Horizon Tryouts and Test Evidence

A test execution and a security result are different claims. A missing prerequisite is BLOCKED or NOT RUN, never PASS.

## ZH-T001 — Mini Horizon component map integrity (2026-12-18)

- **Target:** era; /data/zero-horizon; branch integration/mini-horizon-v2-import.
- **Method:** python3 components/mini-horizon/ci/check-component-integration.py.
- **Observed:** exit 0; 47 relative links and 18 named Rust test references verified.
- **Verdict:** PASS for documentation/test-reference integrity only.

## ZH-T002 — Mini Horizon full local check script (2026-12-18)

- **Target:** era; components/mini-horizon; pinned project toolchain and offline dependency cache.
- **Method:** sh ci/check.sh.
- **Observed:** exit 0; 78.16 seconds; 106 Rust tests passed, 8 Python template/generator tests passed, formatting passed, strict Clippy passed, optimized release build passed.
- **Verdict:** PASS for this local Mini Horizon source/build/test slice.
- **Does not prove:** Zero Core composition, canonical Auth/AMF, qualified SSDB durability, isolated provider invocation, Python network transport, live Terminal pilot, remote workforce or production security.

## ZH-T003 — New unified workspace Git baseline (2026-12-18)

- **Target:** /data/zero-horizon, integration/mini-horizon-v2-import.
- **Method:** git status, git rev-parse HEAD, git ls-remote origin.
- **Observed:** local and remote matched a908c4ffb79366e4188cfcd5c6f1b58df6b84454; worktree clean at the beginning of ZH-CP-001.
- **Verdict:** PASS for source-control baseline observation.

## ZH-T004 — Arcum Zero upstream tree and interface inventory (2026-12-18)

- **Target:** private GitHub repository TEST11R/arcum-zero; exact commit 8a64fd0e32a9c4b662737024da987b9be4aecc66.
- **Method:** read-only Git tree API, README.md, docs/ARCHITECTURE.md, docs/ARMING.md, docs/THREAT-MODEL.md, docs/HOST-TRUST-GATES.md, Makefile, src/arcum.h, src/broker.c, src/owner.c, src/seal.c, src/probe.c, and tests/run-tests.sh.
- **Observed:** exact commit/tree SHA matched; tree not truncated; 383 blobs and 36 directories, 2,080,105 bytes. Production broker path was observed to create its AF_UNIX socket, call arcum_seal_init(), register only getpid(), call arcum_seal_arm(), then apply AppArmor/Landlock. The broker socket's production path is owner/broker authenticated framing, not a generic app SDK.
- **Verdict:** PASS for read-only source inventory and interface discovery.
- **Does not prove:** local source checkout, build, runtime integration or security qualification.
- **Evidence:** https://github.com/TEST11R/arcum-zero/commit/8a64fd0e32a9c4b662737024da987b9be4aecc66.

## ZH-T005 — Arcum Zero local checkout and test baseline

- **Target:** /data/zero-horizon/zero-core.
- **Method:** not run; read-only SSH key generated but not yet enrolled in the upstream private repo.
- **Observed:** no local Arcum Zero checkout exists under /data; the GitHub connector could read exact source files, but the existing deploy key on era is not authorized for arcum-zero.
- **Verdict:** BLOCKED pending read-only deploy-key enrollment.
- **Does not prove:** any build or test pass. No Arcum Zero code was built or executed.

## Known not-run or unqualified areas

- Zero Core source import into the unified workspace: NOT RUN.
- Zero ↔ Mini Horizon runtime composition: NOT RUN.
- Multi-process seal admission for a Mini Horizon subordinate runtime: NOT QUALIFIED.
- Auth/AMF production authority adapter: NOT RUN.
- Qualified SSDB service recovery: NOT RUN / BLOCKED.
- General isolated provider activation: NOT QUALIFIED.
- Python V2 network client transport and generic typed capability invocation: NOT IMPLEMENTED / NOT RUN.
- Live Terminal V4 end-to-end pilot: NOT RUN.
- Arcum Horizon remote-workforce adapter: DEFERRED / NOT RUN.
- Production deployment, host enrollment and Zero arming: NOT RUN.

## Entry template

~~~text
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
~~~

## ZH-T006 — Arcum Zero upstream read-only SSH enrollment preflight (2026-12-18)

- **Target:** era host; private repository TEST11R/arcum-zero.
- **Method:** GIT_SSH_COMMAND using the dedicated key /opt/sentinelx-cloud-core/.ssh/arcum-zero-source-readonly to run git ls-remote git@github.com:TEST11R/arcum-zero.git HEAD.
- **Expected:** public-key authentication succeeds after a read-only deploy key is registered with the upstream repository.
- **Observed:** Permission denied (publickey); no clone or source mutation occurred.
- **Verdict:** BLOCKED pending deploy-key enrollment.
- **Does not prove:** source repository is unavailable; GitHub API read-only file/tree access was already verified at the pinned SHA.
- **Next action:** add the public key from the continuation handoff with write access disabled, then repeat the exact read-only SSH check.
