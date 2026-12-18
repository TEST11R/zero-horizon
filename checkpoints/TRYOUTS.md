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

## ZH-T007 — Arcum Zero read-only source checkout and pinned tree verification (2026-12-18)

- **Target:** era host; private repository TEST11R/arcum-zero.
- **Method:** read-only SSH git ls-remote; git clone --no-tags; verify branch, HEAD, source origin, worktree, tracked count and bytes.
- **Observed:** SSH authentication succeeded with read-only deploy key. HEAD and main both resolved to 8a64fd0e32a9c4b662737024da987b9be4aecc66. Clean main checkout; 383 tracked files, 2,080,105 bytes.
- **Verdict:** PASS for read-only source checkout and provenance baseline.
- **Does not prove:** compile/test/security readiness.

## ZH-T008 — Full Arcum Zero x86-64 cross-build from pinned source (2026-12-18)

- **Target:** /tmp/arcum-zero-upstream and later imported /data/zero-horizon/zero-core; host kernel architecture AArch64.
- **Method:** make -j4 CC=x86_64-linux-gnu-gcc all, GCC cross-toolchain 13.3.0, GNU Make 4.3, OpenSSL/libcrypto 3.0.13.
- **Observed:** all 53 Makefile build targets compiled successfully, including broker, broker-test, owner, gate, redteam, guest harnesses and test executables. The 35 test-portable binary dependencies are included. Build outputs were cleaned after verification.
- **Verdict:** PASS for x86-64 cross-compilation only.
- **Does not prove:** binary execution, runtime behavior, production arming or host security. Non-fatal warnings occurred: _GNU_SOURCE redefinitions, test-only snprintf truncation diagnostics and ignored write() return values in disposable guest harnesses.

## ZH-T009 — Architecture-neutral Arcum Zero Python/shell fixture tests (2026-12-18)

- **Target:** pinned Arcum Zero source, later rerun from imported zero-core/.
- **Method:** 14 invocations across T-073, T-098, T-099, T-104, T-106, T-100, T-107, T-108, T-116, T-117, T-113, T-103 owner object, T-071 guest evidence verifier and T-103 remote unlock.
- **Observed:** all 14 invocations passed, producing 16 PASS output records. Disposable QEMU runner/batch tests used their safe mocked-QEMU fixtures only.
- **Verdict:** PASS for these architecture-neutral parser, evidence-classifier and launcher-stub tests.
- **Does not prove:** the C portable test binaries, real QEMU/BPF link attacks, real SSH or production owner/broker execution.

## ZH-T010 — Full portable C test execution attempt (2026-12-18)

- **Target:** AArch64 era development host; Arcum Zero pinned source.
- **Method:** make test-portable.
- **Observed:** native cc build stops at src/aead.c because x86 cpuid.h is unavailable to the AArch64 compiler. The source includes x86 CPUID/AES-NI inline assembly. An x86-64 cross-compiler is installed and builds all 53 targets, but no qemu-x86_64 user-mode emulator or x86 binfmt handler is installed, so those x86 binaries cannot be executed on this host.
- **Verdict:** BLOCKED; full make test-portable has not passed.
- **Does not prove:** a source-code regression. It identifies a host architecture/test execution mismatch. Run on native x86-64 or a configured x86 user-mode environment.

## ZH-T011 — Full-history Zero Core subtree import (2026-12-18)

- **Target:** /data/zero-horizon, branch integration/mini-horizon-v2-import.
- **Method:** non-squashed git subtree add --prefix=zero-core /tmp/arcum-zero-upstream main.
- **Observed:** merge commit 0c5be7ba4ec50637eddc768e6d67a1c67d26ef68; upstream commit 8a64fd0e32a9c4b662737024da987b9be4aecc66 is an ancestor of destination HEAD. Imported subtree initially had exact upstream root tree SHA acee5935e60f11342e35e179e3066399ae9ad483; 383 tracked files. The original source checkout is clean and upstream unchanged.
- **Verdict:** PASS for actual full-history source import and provenance.
- **Does not prove:** Zero/Mini Horizon runtime integration or security acceptance.

## ZH-T012 — Downstream T-103 remote-unlock test-harness fix (2026-12-18)

- **Target:** zero-core/tests/owner-remote-unlock-test.sh.
- **Finding:** helper function call() omitted "$@", so its confidential-host test never forwarded --require-host-confidential; the test incorrectly failed with exit 0 even though the production launcher directly returned exit 77.
- **Change:** one-line downstream correction appends "$@" to the test helper command.
- **Verification:** direct launcher call returned exit 77 with the expected BLOCKED message before credentials/SSH; exact imported test script then passed both the T-103 fail-closed and normal stub-forward tests.
- **Verdict:** PASS for downstream test-harness correction.
- **Upstream:** TEST11R/arcum-zero remains unchanged; patch exists only in zero-horizon.


## ZH-T013 — Zero protected-process lifecycle prototype native tests (2026-12-18)

- **Target:** era; isolated worktree branch work/zero-lifecycle-b5a2fe6; integration/zero-process-lifecycle.
- **Source base:** zero-horizon b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21.
- **Environment:** Linux 7.0.0-1017-oracle aarch64; GCC 13.3.0.
- **Exact command:** make clean && make test, with -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE.
- **Observed:** exit 0. Seven scenarios passed: group enrollment with stale-generation rejection and gated release; post-freeze admission denial; partial-enrollment abort; pidfd shutdown; arm-callback failure abort; exited-process rejection before freeze; partial-release failure kills already-released and still-held members.
- **Verdict:** PASS for the non-production lifecycle state machine and pidfd test behavior on this AArch64 host.
- **Does not prove:** integration with Zero's BPF LSM, protected execution, trusted gate creation, descendant control, production security or x86-64 runtime behavior.

## ZH-T014 — Zero lifecycle prototype ASan/UBSan run (2026-12-18)

- **Target:** same isolated lifecycle prototype on era.
- **Exact command:** make clean && make CFLAGS='-std=c11 -O1 -g -Wall -Wextra -Werror -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer' test.
- **Observed:** exit 0; all seven lifecycle scenarios passed with AddressSanitizer and UndefinedBehaviorSanitizer enabled.
- **Verdict:** PASS for this instrumented prototype test run.
- **Does not prove:** absence of all memory/concurrency defects or production security qualification.

## ZH-T015 — Zero lifecycle prototype x86-64 cross-compilation (2026-12-18)

- **Target:** isolated lifecycle prototype on AArch64 host; x86-64 target.
- **Toolchain:** x86_64-linux-gnu-gcc 13.3.0.
- **Exact command:** make clean && make CC=x86_64-linux-gnu-gcc all && make clean.
- **Observed:** compile completed successfully with -Wall -Wextra -Werror; binary was not run.
- **Verdict:** PASS for x86-64 cross-compilation only.
- **Does not prove:** x86-64 runtime behavior or the full Arcum Zero make test-portable suite.


## ZH-T016 — GCC static analyzer on lifecycle prototype (2026-12-18)

- **Target:** integration/zero-process-lifecycle/src/zp_lifecycle.c and tests/test_lifecycle.c.
- **Compiler:** GCC 13.3.0 on AArch64.
- **Exact command:** cc -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -fanalyzer -I include -o /tmp/zp-lifecycle-analyzer src/zp_lifecycle.c tests/test_lifecycle.c; execute /tmp/zp-lifecycle-analyzer.
- **Observed:** compilation completed with -Werror and all seven scenarios passed. A first analyzer pass found an error-path file-descriptor leak in the new test fixture; the fixture was corrected, and the final analyzer pass completed without warnings.
- **Verdict:** PASS for this static-analyzer run on the current prototype source.
- **Does not prove:** complete absence of defects or production security qualification.
