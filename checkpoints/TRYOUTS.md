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

## ZH-T017 — shared-gate manager-owned lifecycle native tests (2026-12-18)

- **Target:** integration/zero-process-lifecycle on isolated branch work/zero-lifecycle-b5a2fe6.
- **Environment:** era; Linux 7.0.0-1017-oracle AArch64; GCC 13.3.0.
- **Exact command:** make clean && make test with -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE.
- **Observed:** exit 0; 12 scenarios passed: single shared futex release; post-freeze admission denial; partial enrollment abort; arm failure denial; exited-process rejection; executable inode pinning across path replacement; symlink rejection; execveat failure abort; no_new_privs/null-stdio/inherited-FD hygiene; bounded 32-member group; shutdown-before-release; supervisor death after exec.
- **Additional lifecycle behavior:** direct children are reaped through retained pidfds using waitid(P_PIDFD); exit status is recorded.
- **Verdict:** PASS for the non-production userspace group launcher/state machine in this environment.
- **Does not prove:** BPF LSM integration, measured immutable executable content, descendant/fork protection, production security or hostile-root resistance.

## ZH-T018 — shared-gate lifecycle ASan/UBSan run (2026-12-18)

- **Target:** same 12-scenario lifecycle suite.
- **Exact command:** make clean && make CFLAGS='-std=c11 -O1 -g -Wall -Wextra -Werror -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer' test.
- **Observed:** exit 0; all 12 scenarios passed with AddressSanitizer and UndefinedBehaviorSanitizer.
- **Verdict:** PASS for this instrumented prototype test run.
- **Does not prove:** complete absence of defects or production security qualification.

## ZH-T019 — GCC static analyzer on shared-gate lifecycle (2026-12-18)

- **Target:** lifecycle source and tests.
- **Exact command:** cc -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -fanalyzer -I include -o /tmp/zp-lifecycle-analyzer src/zp_lifecycle.c tests/test_lifecycle.c; execute the binary.
- **Observed:** exit 0; no analyzer warnings; all 12 scenarios passed.
- **Verdict:** PASS for this GCC analyzer run only.

## ZH-T020 — shared-gate lifecycle x86-64 cross-compilation (2026-12-18)

- **Target:** lifecycle source and tests; x86-64 compile target on AArch64 host.
- **Toolchain:** x86_64-linux-gnu-gcc 13.3.0.
- **Exact command:** make clean && make CC=x86_64-linux-gnu-gcc all && make clean.
- **Observed:** compile succeeded with -Wall -Wextra -Werror. The generated x86-64 binary was not executed.
- **Verdict:** PASS for cross-compilation only; no x86 runtime result.

## ZH-T021 — Arcum Zero historical T-119–T-124 evidence review (2026-12-18)

- **Target:** imported zero-core/tryouts and source Makefile comments.
- **Evidence read:** T-121 pre-open and root-visibility verifier outputs; T-122 ninth-link output; T-123 owner-PID memory-handle output; T-124 PID-oracle and pre-open outputs; T-119 Makefile clean-exec/close_range comment.
- **Observed:** T-121 contains a limited previously acquired BPF link FD fstat observation, while later T-124 pre-open verification is inconclusive; T-122 says reboot/hostile-host/missing PID-oracle/complete invisibility are not proven; T-123 reports /proc/1/mem opened O_RDONLY with no bytes read; T-124 PID-oracle calls returned ESRCH for both protected and nonexistent PIDs and root visibility remained inconclusive.
- **Verdict:** evidence reviewed; no historical security PASS upgraded. T-124 remains PARTIAL.

## ZH-T022 — running-kernel BPF task-storage feasibility preflight (2026-12-18)

- **Target:** era; running kernel Linux 7.0.0-1017-oracle, AArch64.
- **Exact command:** integration/zero-process-lifecycle/scripts/check-task-storage-prereqs.sh.
- **Observed:** running vmlinux BTF contains bpf_lsm_task_alloc, bpf_lsm_task_free, bpf_lsm_ptrace_access_check, bpf_lsm_task_kill, and bpf_lsm_bprm_check_security; installed kernel LSM hook header declares corresponding hooks; installed BPF UAPI exposes BPF_MAP_TYPE_TASK_STORAGE and helper IDs 156/157. Script completed its static preflight.
- **Verdict:** PARTIAL — static host capability evidence only. This did not create a BPF map, load/attach an LSM program, run the verifier or exercise task-storage pidfd updates.
- **Next action:** prototype BTF-aware task-storage map creation and helper verifier behavior only in a disposable kernel/test VM; verify pidfd-key semantics and task_alloc denial before any production source changes.


## ZH-T023 — lifecycle repeatability stress and preflight script validation (2026-12-18)

- **Target:** integration/zero-process-lifecycle on era.
- **Commands:** sh -n scripts/check-task-storage-prereqs.sh; run the read-only preflight; then make clean && make && execute build/test-lifecycle five consecutive times; make clean.
- **Observed:** shell syntax check passed; static task-storage preflight passed its BTF/UAPI/LSM header checks with explicit PARTIAL-only caveat; all 12 lifecycle tests passed in each of five consecutive runs (60 scenario executions); generated build artifacts were removed.
- **Verdict:** PASS for lifecycle test repeatability and preflight-script syntax/output. The kernel preflight remains static only.
- **Does not prove:** BPF map creation, verifier acceptance, program attachment, task-storage pidfd updates, actual fork/clone enforcement or production security.


## ZH-T024 — task-allocation spawn-permit protocol refinement (2026-12-18)

- **Type:** design refinement; not a test or implementation.
- **Inputs:** ZH-T021 historical T-119–T-124 review; ZH-T022 static BTF/UAPI/LSM-header preflight; current PROTECTED-PROCESS-ADMISSION-CONTRACT.md.
- **Decision:** the first kernel prototype should investigate a one-shot spawn permit on a dedicated single-threaded supervisor, consumed by a task-allocation LSM hook that attaches task storage to the new child before it becomes runnable. A post-fork pidfd-keyed update is verification/recovery only because it occurs after the child exists.
- **Unproven requirements:** task_alloc timing and coverage; task-storage helper verifier acceptance in that hook; new-task pointer validity; atomic permit consumption; all fork/clone variants; task/group-leader semantics; immutable executable measurement; and atomic group seal/commit.
- **Verdict:** DESIGN ONLY / NOT IMPLEMENTED / NOT TESTED. ZH-015 remains PARTIAL and must not be treated as passed.
- **Safety boundary:** no BPF map/program was created or loaded and no hook was attached on the era host. The next experiment requires a disposable kernel/VM.


## ZH-T025 — imported Zero BPF loader and task_alloc timing source review (2026-12-18)

- **Type:** read-only source/API review; not a kernel test.
- **Target:** imported zero-core/src/seal.c, zero-core/enforcement/bpf/seal_lsm.bpf.c, installed era kernel BTF/headers, and public upstream Linux source references.
- **Observed in imported source:** raw bpf(2) map/program loader exists; current map-create wrapper does not set BTF key/value type IDs; current maps are ARRAY/HASH; current production LSM links include ptrace_access_check/task_kill; no TASK_STORAGE map or task_storage_get/delete integration exists.
- **API review:** TASK_STORAGE requires BTF key/value types, key_size=4, max_entries=0 and BPF_F_NO_PREALLOC. task_storage_get/delete are documented for BPF_PROG_TYPE_LSM; userspace PIDFD map access only operates on existing tasks.
- **Hook timing review:** public upstream copy_process() shows security_task_alloc() after the child BPF-storage pointer is initialized and before pid/tgid/group_leader are assigned later in the function. Treat this as a candidate ordering observation only; the exact Oracle 7.0 kernel source must be matched before implementation.
- **Verdict:** SOURCE REVIEW ONLY / NOT A TEST. No map creation, program load, verifier run, LSM attachment or process creation probe occurred.
- **Superseded by:** ZH-T026 completed the exact Oracle 1017 source-package inspection. ZH-T025 remains a historical public-upstream review only; its source-order uncertainty is resolved by T026, while all verifier/runtime and clone-coverage tests remain open.


## ZH-T026 — exact Oracle 1017 kernel source and task-storage helper review (2026-12-18)

- **Type:** exact-release source/API review; not a kernel test.
- **Host identity:** uname -r = 7.0.0-1017-oracle; installed header package linux-headers-7.0.0-1017-oracle = 7.0.0-1017.21~24.04.1.
- **Source:** Canonical Launchpad linux-oracle-7.0 7.0.0-1017.21~24.04.1 .dsc, orig tarball and release diff. SHA256 values of the orig tarball and diff match the .dsc declarations. Reconstructed patched kernel/fork.c SHA256: 138826f43b9c0361c76f26bf70ddc0f4df09ef1ec3ab2090ed29a202117eb9de.
- **Observed:** dup_task_struct() sets task usage refcount to 1 and initializes bpf_storage before security_task_alloc(); that function dispatches task_alloc and propagates nonzero denial; task_alloc receives task_struct* plus clone_flags; PID/TGID/group_leader are assigned later; wake_up_new_task() comes later. task_alloc is listed among sleepable BPF LSM hooks. Its helper dispatch falls through tracing_prog_func_proto() to base helper prototypes, where task_storage_get is registered. The task-storage helper requires RCU and a refcounted task; the verified ordering satisfies those source-level preconditions. free_task() calls bpf_task_storage_free().
- **Map constraints:** BPF_MAP_TYPE_TASK_STORAGE map allocation requires BPF_F_NO_PREALLOC, max_entries=0, key_size=sizeof(int), nonzero value_size and BTF key/value IDs; BTF key type must be i32.
- **Loader gap:** imported zero-core/src/seal.c does not populate BTF key/value IDs or create TASK_STORAGE maps and has no task_storage_get/delete BPF path.
- **Verdict:** SOURCE REVIEW ONLY / NOT A TEST. No map creation, verifier run, program load, LSM attachment, spawn attempt or fork/clone runtime test occurred. Exact source findings do not qualify ZH-015.
- **Superseded by:** ZH-T027 completed the first disposable Oracle 1017 task_alloc/TASK_STORAGE verifier and runtime probe. See the runtime results below; group-wide admission, measured exec, supervisor authority and recovery remain open.


## ZH-T027 — Oracle 1017 disposable QEMU task-storage spawn-permit proof (2026-12-18)

- **Type:** disposable-kernel BPF verifier and runtime experiment; not production integration.
- **Guest:** exact Linux 7.0.0-1017-oracle AArch64 kernel, package 7.0.0-1017.21~24.04.1, QEMU 8.2.2 TCG, virt + GICv3, 2 vCPUs, 1 GiB. BPF LSM was active, vmlinux BTF present, guest lockdown [none], and unprivileged BPF disabled.
- **Kernel image SHA256:** 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.
- **Final probe binary SHA256:** 82f5d7371d86a5a610a24840832e55a040f65ae5bf5cb28b200b54f7d34c2d13. **Initramfs SHA256:** c495772b24e9786fd595a57cfec663b6d44d883befd96f8e1d066e59a81598a5.
- **Build:** make clean && make with -std=c11 -O2 -Wall -Wextra -Werror -static passed on the AArch64 host. The inspect-only BTF mode found int type ID 138128 and bpf_lsm_task_alloc function ID 109719 in host vmlinux BTF; inspect mode did not create/load/attach BPF.
- **Static analysis / cross compile:** GCC -fanalyzer -Wall -Wextra -Werror -static passed; the analyzer binary ran BTF inspect-only successfully. x86-64 cross-compilation with x86_64-linux-gnu-gcc -std=c11 -O2 -Wall -Wextra -Werror -static passed compile-only; binary not run.
- **Guest map/BTF:** a minimal userspace BTF object containing signed 32-bit int loaded successfully; BPF_MAP_TYPE_TASK_STORAGE creation passed with BTF key/value IDs, key_size=4, max_entries=0 and BPF_F_NO_PREALLOC. PIDFD-keyed userspace update and lookup passed. The vmlinux BTF FD was used for hook ID resolution, not as the map's key/value BTF object.
- **Verifier/attachment:** sleepable BPF_PROG_TYPE_LSM program for bpf_lsm_task_alloc passed the kernel verifier; BPF_LINK_CREATE attachment succeeded in the disposable guest.
- **Admission behavior:** one-shot permit was atomically consumed; task-storage marker 0x5a17 was attached to the new child task_struct before security_task_alloc returned; PIDFD lookup read it immediately after fork returned. A tagged child's nested fork was denied.
- **Negative coverage:** after permit consumption, supervisor fork, legacy clone with and without CLONE_PARENT, clone3, vfork and CLONE_THREAD all returned EPERM. A separate clone3(CLONE_PARENT) call returned EINVAL during syscall validation before task_alloc and is not counted as hook coverage. Re-arming via PIDFD-keyed task-storage update admitted one further child and consumed the permit again.
- **Policy-scope control:** a child created before hook attachment, without a Zero storage record, successfully forked after attachment. This confirms the final hook does not globally deny untracked tasks. The earlier unscoped-deny iteration caused a guest workqueue worker creation warning; the final scoped rule removed that warning.
- **Repeatability:** three final consecutive fresh QEMU TCG boots (including CLONE_PARENT) all emitted ZH015_QEMU_GUEST_PROBE_PASS; each checked verifier, attachment, storage map, untracked-task allow, protected descendant denial, fork/legacy clone with CLONE_PARENT/clone3/vfork/CLONE_THREAD denial and permit re-arm. No final workqueue worker creation warning occurred.
- **Raw evidence:** integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-run-1.serial.log.gz, oracle-1017-qemu-tcg-run-2.serial.log.gz, oracle-1017-qemu-tcg-run-3.serial.log.gz.
- **Verdict:** PASS for this task_alloc + TASK_STORAGE spawn-permit prototype on this exact kernel build and tested creation paths. ZH-015 remains PARTIAL.
- **Does not prove:** remaining clone flags and creation paths (clone3 with CLONE_PARENT returned EINVAL before task_alloc and was not counted); multi-threaded/concurrent supervisor; PID reuse and task-storage exit cleanup; group ID/generation/roles; whole-group seal/commit; measured immutable exec; ptrace/task_kill; crash/reboot recovery; hostile-root/hypervisor resistance; production authority or integration.
- **Safety boundary:** no BPF map/program was created on the ordinary era host, no host LSM hook was attached, no production broker/arming/service/policy/deployment action occurred. All BPF map creation, verifier and attachment work ran inside the disposable QEMU guest.


## ZH-T028 — task-storage PIDFD lookup after child exit and reaping (2026-12-18)

- **Type:** follow-on disposable-kernel runtime test.
- **Kernel/guest:** exact Linux 7.0.0-1017-oracle AArch64 guest, Canonical package 7.0.0-1017.21~24.04.1, QEMU 8.2.2 TCG, virt/GICv3, 2 vCPUs, 1 GiB.
- **Probe change:** retain the admitted child's PIDFD after verifying the 0x5a17 task-storage marker, terminate the child, reap it with waitpid(), and perform another TASK_STORAGE lookup through the still-open PIDFD.
- **Observed:** lookup returned ENOENT after exit and reaping. The old marker was not reachable through the retained PIDFD.
- **Repeatability:** three consecutive fresh QEMU TCG boots passed the entire ZH-T027 matrix plus this post-reap PIDFD lookup check. No workqueue worker creation warning occurred.
- **Final probe binary SHA256:** 333aae7e5297fe560ed579c18838ba5c203c8b4ac608767fd09a78504f21442b.
- **Kernel Image SHA256:** 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.
- **Initramfs SHA256:** 2c56cd18b2d2c1f4f8bdfa9483e3f7142ff8b2542dc87305bc664f8750c8f715.
- **Raw serial evidence:** exact uncompressed SHA256 values: run 1 bbfae64ec3c0345a625845cc1d9291e4ccaaf7f4809812ad32b1bd6c43006043; run 2 6ef9e080cc82d5dee96b6732bebcbbde3c3ce3bfb28dd8de9884fa1c57fba436; run 3 de7aed5590ba084884e5c9de7db56ee27477fb36665c1662b4ae68599c0d36c7. Compressed with gzip -n -9: run 1 288235fa7cce5dfacf0fe6983b9e97f8f28094a503e2a253dbf415d0e00e7729; run 2 45f92ba6b16328a3c19ded7b5f58bed7dcd6cbbec98bc20b80538a8cc89c2f08; run 3 bf8a89858f747db35d31feeac4783da063816ce88cf8893e9c03c4d61ee60427.
- **Paths:** integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-lifetime-run-{1,2,3}.serial.log.gz.
- **Verdict:** PASS for the observed post-reap PIDFD lookup behavior on this exact kernel and probe path.
- **Does not prove:** PID reuse resistance, exact storage-object reclamation timing, all task_free/exit races, failed-fork cleanup, concurrent supervisor semantics or production lifecycle qualification. ZH-015 remains PARTIAL.
- **Safety boundary:** all BPF map creation, verifier and LSM attachment occurred in the disposable QEMU guest. No ordinary-host BPF hook or production Zero arming was used.


## ZH-T029 — numeric PID reuse with retained old PIDFD (2026-12-19)

- **Type:** disposable-kernel PID identity and TASK_STORAGE runtime test; not production integration.
- **Kernel/guest:** exact Linux 7.0.0-1017-oracle AArch64 kernel, Canonical package 7.0.0-1017.21~24.04.1; QEMU 8.2.2 TCG, virt/GICv3, 2 vCPUs, 1 GiB.
- **Test correction:** lowering kernel.pid_max caps the allocatable PID range but does not reset the allocator cursor. The harness now sets pid_max=301, advances through the range until PID 300 is allocated, retains that task's PIDFD, verifies its task-storage lookup becomes ENOENT after exit/reaping, then forks again and observes PID 300 reused by a distinct live task.
- **Observed:** new PID 300's PIDFD resolves the new 0x5a17 task-storage marker. The retained old PIDFD still returns ENOENT; pidfd_send_signal(old_pidfd, 0) returns ESRCH while pidfd_send_signal(new_pidfd, 0) succeeds. Guest pid_max is restored to 32768 before the rest of the probe continues.
- **Repeatability:** three consecutive fresh QEMU TCG boots passed the complete ZH-T027 and ZH-T028 test matrix plus numeric PID 300 reuse. Each boot allocated PID 300 on scan allocation 215, reaped it, then immediately observed a distinct child reusing PID 300. No workqueue worker-creation warning was observed.
- **Final probe binary SHA256:** 2a7f3eff7321febb9c1ce4fb839861a73bc1679d1f893fc0580bb4286b42935d.
- **Kernel Image SHA256:** 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.
- **Initramfs SHA256:** 815b492ed82457a97abf2e4ef43156f87e541e19548743d4b75896649c7553af.
- **Raw serial evidence:** exact uncompressed SHA256 values: run 1 2b405202a6c33240f2c4b38c4690cc8c8989182ac0103ac84af255ec83d78f6f; run 2 85be1eb805d871cab018d675381ea7284b55885d85e4e440365d9487ee3182cb; run 3 f6164369811f765bc13f3d67bacb229cd7c289550bebe8bd1eb38224d49e6f24. Compressed with gzip -n -9: run 1 3777b8befaaa421ef08d4c8fac94961910adf3210204780c58c7a7635fe46dcb; run 2 e1adfd9a366b82d3e97ab103bc355eae6ed3211981ac68fff522929029291118; run 3 d86bb780a57cf7c5793bddb537daf2f40429c6968420425130a6ee42a1f6612d.
- **Paths:** integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-pid-reuse-run-{1,2,3}.serial.log.gz.
- **Static checks:** strict static AArch64 build, GCC -fanalyzer -fsyntax-only, x86-64 -Werror compile-only, inspect-only BTF mode and git diff --check passed.
- **Verdict:** PASS for numeric PID reuse identity isolation through retained PIDFD lookup and pidfd_send_signal(0) on this exact kernel and test path. This is not a proof of exact task-storage backing-memory reclamation or all task_free/exit races. ZH-015 remains PARTIAL.
- **Safety boundary:** all BPF map creation, verifier execution, LSM attachment, PID range manipulation and process tests occurred inside disposable QEMU guests. No ordinary-host BPF hook, production Zero arming, service or host policy change occurred.


## ZH-T030 — concurrent TASK_STORAGE lookup during child exit and reaping (2026-12-19)

- **Type:** disposable-kernel concurrency/lifetime stress; not production integration.
- **Kernel/guest:** exact Linux 7.0.0-1017-oracle AArch64 kernel, Canonical package 7.0.0-1017.21~24.04.1; QEMU 8.2.2 TCG, virt/GICv3, 2 vCPUs, 1 GiB.
- **Harness:** a separate untracked worker process is forked before BPF LSM attachment and inherits the task-storage map FD. The parent passes each protected child's PIDFD to it over a Unix SOCK_SEQPACKET socket using SCM_RIGHTS. The worker begins lookup while the child is held, acknowledges the first marker result, then continues 50,000 map lookups while the parent releases, exits and reaps the child.
- **Rounds:** four rounds per fresh guest, 50,000 lookups per round. Each round required at least one live 0x5a17 marker and at least one absent result (ENOENT/ESRCH), with zero wrong values and zero unexpected errors.
- **Repeatability:** three consecutive fresh QEMU TCG boots passed all four rounds (12 rounds, 600,000 lookups total). Aggregate outcomes: 3,338 expected marker hits, 596,662 expected absent results, zero wrong values, zero unexpected errors. The numeric PID 300 reuse test and full ZH-T027/ZH-T028 matrix also passed in each boot. No workqueue worker-creation warning was observed.
- **Probe binary SHA256:** 3678f93c8c6635012a83fe543415e94ee361870c93802b095e1a1e70dd348813.
- **Kernel Image SHA256:** 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.
- **Initramfs SHA256:** 72072942486dca75d79ac486e5c0e097a44f90441945e52516bab2b1cf2bf32d.
- **Raw serial evidence:** exact uncompressed SHA256 values: run 1 ec01072469abae9e2f50d17db42caf0b4921d36df1c980906a9a8ebdbc5fa25f; run 2 588f7bd244796c39cc75e09f9149cf11dc2c1de757bc15ff8dab0a537f6774a6; run 3 1b632455acbfa2f5ed536737166c24f0c3d8ab073497494f47c11052c0838c8f. Compressed with gzip -n -9: run 1 c80d672f4214ffe9c599a33a3083f4a3700c7cc0e84109e43317aa61c19042a6; run 2 2ecb980a8c02afe917dbfce85a6dc8cf60f14af2c50d62f43b13049d863d0be7; run 3 a38ab691f9068fe3b403252e101cd4ce581254c856fae49ade19e52207697db7.
- **Paths:** integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-exit-race-run-{1,2,3}.serial.log.gz.
- **Static checks:** strict static AArch64 build, GCC -fanalyzer, x86-64 -Werror compile-only, ASan/UBSan BTF inspect-only, inspect-only BTF mode and git diff --check passed.
- **Verdict:** PASS for the bounded concurrent PIDFD/TASK_STORAGE lookup pattern during child exit/reaping on this exact kernel and guest setup. This does not establish exact task-storage memory reclamation timing or all task_free/exit interleavings. ZH-015 remains PARTIAL.
- **Safety boundary:** all BPF map creation, verifier execution, LSM attachment and process tests occurred in disposable QEMU guests. No ordinary-host BPF hook, production Zero arming, service or host policy change occurred.


## ZH-T031 — clone3 flag-combination denial coverage (2026-12-19)

- **Type:** disposable-kernel task_alloc hook coverage; not production integration.
- **Kernel/guest:** exact Linux 7.0.0-1017-oracle AArch64 kernel, Canonical package 7.0.0-1017.21~24.04.1; QEMU 8.2.2 TCG, virt/GICv3, 2 vCPUs, 1 GiB.
- **Added valid clone3 variants:** no flags; CLONE_VM; CLONE_FS; CLONE_FILES; CLONE_SIGHAND|CLONE_VM; CLONE_SYSVSEM. Every variant was rejected with EPERM by the task_alloc hook when the supervisor had no available permit.
- **Pre-hook validation case:** clone3 CLONE_PARENT returned EINVAL during syscall validation before task_alloc. It is explicitly recorded as a validation result, not a hook denial. Legacy clone CLONE_PARENT remains separately denied with EPERM.
- **Repeatability:** three consecutive fresh QEMU TCG boots passed all six hook-relevant clone3 variants, the CLONE_PARENT prevalidation check, numeric PID 300 reuse, four concurrent lookup/exit stress rounds (50,000 lookups each), and the prior task_alloc/TASK_STORAGE matrix. No workqueue worker-creation warning was observed.
- **Concurrent lookup totals across these three boots:** 3,187 marker hits, 596,813 absent results, zero wrong values and zero unexpected errors (600,000 lookups total).
- **Probe binary SHA256:** 4feff759c474b7aab7bb08f16f41361df7ff8767467bda29d9e92dba335a22fe.
- **Kernel Image SHA256:** 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.
- **Initramfs SHA256:** f6c536548dc27f1bf4afca5f232b96535856a058f1bf0763962d755efedbba33.
- **Raw serial evidence:** exact uncompressed SHA256 values: run 1 c34b1586f0a9ac9e195e46eca984f9b51f09753ef77351fa4e2badb38bac6e8f; run 2 7e8bd31f19e62dd203a51487ee85e8d352f4c71c040ad108939b3200c8d84cd9; run 3 f285f49635f77238c0992b6b3e1ea3838fc005252f56de39fbe8fb1568c42563. Compressed with gzip -n -9: run 1 3148d506bd14875089edbcfe2f714d641e2bd19aaab9825e80fb10dde1ecca7f; run 2 7121fe32ce30543b78db0eec88e83be37afff16d1265ee3ba65e67b9dd7e482d; run 3 0bf52f1dcc740b78c6e8c83e4792d7e96f589528ce4dc489fb8de15a39e7fdd5.
- **Paths:** integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-clone3-flags-run-{1,2,3}.serial.log.gz.
- **Static checks:** strict static AArch64 build, GCC -fanalyzer, x86-64 -Werror compile-only, ASan/UBSan BTF inspect-only, inspect-only BTF mode and git diff --check passed.
- **Verdict:** PASS for the selected clone3 flag combinations on this exact kernel and test path. This does not exhaust every clone3 flag, namespace/credential combination or kernel task-creation path. ZH-015 remains PARTIAL.
- **Safety boundary:** all BPF map creation, verifier execution, LSM attachment and process tests occurred in disposable QEMU guests. No ordinary-host BPF hook, production Zero arming, service or host policy change occurred.


## ZH-T032 — BTF-typed task-record map schema and PIDFD round-trip

- Added a 32-byte `struct zh_task_record`: `group_id` (u64, offset 0), `generation` (u64, offset 8), `role` (u32, offset 16), `lifecycle_state` (u32, offset 20), `spawn_permit` (u32, offset 24), and `policy_id` (u32, offset 28). Compile-time size/offset assertions pin this initial ABI.
- Built a userspace BTF object containing u32, u64 and the six-member struct; created a second `BPF_MAP_TYPE_TASK_STORAGE` map with key type u32 and value type `zh_task_record`; performed PIDFD-keyed update and lookup and compared all 32 bytes.
- Three consecutive fresh QEMU TCG boots of the exact Canonical Oracle 7.0.0-1017.21~24.04.1 AArch64 kernel passed the typed map round-trip and the complete prior task_alloc admission, selected clone3, PID300 reuse and concurrent lookup/exit matrix.
- Per-guest concurrent lookup/exit counts: run 1 — 80 marker / 199,920 absent; run 2 — 66 marker / 199,934 absent; run 3 — 74 marker / 199,926 absent. Aggregate: 220 marker, 599,780 absent, zero wrong values, zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `1fa135d34861aa603c4a76f25a5d69eb99151f96f1386dc82ee51fdacd9db463`.
- Initramfs SHA256: `954f5ba35593ab85f3a507711db49f39b0b6fa94864e5cf2faeff776739f79fd`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-typed-record-run-1.serial.log.gz` — SHA256 `ec461f8943298f328baae8cddb61f618811e8414657a595d57f712e389020b63`.
  - run 2 `oracle-1017-qemu-tcg-typed-record-run-2.serial.log.gz` — SHA256 `495ffd57b77ed9b62f5e648f18ccffa9d9443118234c903cb1d796b29da279d2`.
  - run 3 `oracle-1017-qemu-tcg-typed-record-run-3.serial.log.gz` — SHA256 `84f067bce7783c1974e936a57addcc8e70334929fbbd1dc66697b7c90fa06c7e`.
- Static checks: strict AArch64 build, GCC `-fanalyzer`, x86-64 compile-only and ASan/UBSan BTF-inspection mode passed. No BPF map/program/hook was created on the ordinary host.
- Limit: the typed map is a separate schema/round-trip proof. The attached task_alloc hook still uses the legacy u32 value and does not yet read/inherit group ID, generation, role, lifecycle state or policy ID. No authenticated supervisor authority, map-FD custody, whole-group seal/commit or production integration is established. ZH-015 remains PARTIAL.


## ZH-T033 — typed task_alloc admission, child-record inheritance and role enforcement

- Added a separate sleepable BPF LSM `task_alloc` program attached to a BTF-typed 32-byte TASK_STORAGE map. The legacy-u32 hook is detached before this phase and remains a regression baseline.
- Typed policy: only a record with `role=SUPERVISOR`, `lifecycle_state=ACTIVE` and `spawn_permit=1` can create a child. The hook atomically cmpxchg-consumes the permit at byte offset 24. It initializes all 32 bytes of the child record before returning from `task_alloc`: inherited `group_id`, `generation`, `policy_id`; `role=WORKLOAD`; `lifecycle_state=ACTIVE`; `spawn_permit=0`.
- The typed child attempted to fork and received EPERM. Parent PIDFD lookup confirmed the child's exact group ID, generation, role, state, permit and policy ID. After the child exited/reaped, lookup through its retained PIDFD returned ENOENT. The supervisor's permit was observed consumed; a second spawn was denied; re-arm admitted exactly one additional child.
- Three consecutive fresh QEMU TCG boots of exact Canonical Oracle 7.0.0-1017.21~24.04.1 AArch64 passed typed BPF verifier/load/attach, inheritance, descendant denial, post-reap lookup and all prior legacy admission/clone/PID reuse/lookup-exit checks. No workqueue warnings.
- Across the three boots, concurrent lookup/exit stress recorded 242 marker hits and 599,758 absent results across 600,000 lookups; zero wrong values and zero unexpected errors.
- Probe binary SHA256: `86df22115ab5c40754f149304436a0fc38ccb0a873c645b850aa1c97ce54c3e5`.
- Initramfs SHA256: `e73dc95f54c18961e9992497781fed3768a977e36f64e8fc8de9f304d7f8694e`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-typed-hook-run-1.serial.log.gz` — SHA256 `a0c631a7973f06ad119430034c50b8b12f60158d73f61e3d96d881bde0aba3cd`.
  - run 2 `oracle-1017-qemu-tcg-typed-hook-run-2.serial.log.gz` — SHA256 `376b6f9883a91e27866e9367cdae7b68d2da94f369064a2462d46761697d2708`.
  - run 3 `oracle-1017-qemu-tcg-typed-hook-run-3.serial.log.gz` — SHA256 `7add8fae255d19add7081d41b6bf02985cdb527bf5fca2b06bddaaf86acdda21`.
- Static checks: strict AArch64 build, GCC `-fanalyzer`, x86-64 compile-only and ASan/UBSan BTF-inspection mode passed.
- Limits: this remains an isolated task_alloc prototype. Untracked tasks are allowed; map-FD holders can update records without an authenticated supervisor model; there is no concurrent supervisor issuance serialization, whole-group atomic seal/commit, immutable measured exec, production integration, hostile-root proof or reboot recovery. ZH-015 remains PARTIAL. No host BPF runtime or production arming occurred.


## ZH-T034 — typed admission negative role/state/permit matrix

- Extended the typed task_alloc guest harness with three explicit denial cases while the typed hook is attached: (1) workload role with permit=1; (2) supervisor role with inactive lifecycle state; (3) active supervisor role with consumed permit. Each fork attempt must fail with EPERM.
- After the negative cases, the harness restores supervisor role + active state + available permit and confirms valid admission still works. The existing child-record inheritance, workload descendant denial, parent one-shot consumption, second-spawn denial, re-arm and post-reap PIDFD ENOENT checks remain enabled.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed all negative cases and the complete typed/legacy probe. No workqueue warnings.
- Concurrent lookup/exit totals across the three boots: 229 marker hits, 599,771 absent results, zero wrong values, zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `b445b5ec2e04325c0753a5ded370a642b72fdfcbeb4893113f8f285ae528b8bd`.
- Initramfs SHA256: `50aab78475afc01786e4ed5579049cde6ba0afbbdda3f2c62e926e6b725e8ed2`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-typed-negative-run-1.serial.log.gz` — SHA256 `30296e3909bfe986d03584f8f89c9aec912d2ff5bd00c2572b0ec1eaa31b638a`.
  - run 2 `oracle-1017-qemu-tcg-typed-negative-run-2.serial.log.gz` — SHA256 `e7a33c0ceb5e6dc1dbcff43d601c8ead702d1604c3e7187ed5b1b0ba049bb724`.
  - run 3 `oracle-1017-qemu-tcg-typed-negative-run-3.serial.log.gz` — SHA256 `838386604424f40115308ed0a290d38a1358da6ef8a6ff54b68adf0338e24cc3`.
- Static strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: this does not authenticate the supervisor or restrict who may update the map FD. It does not serialize a group-wide permit across multiple task records, seal a group atomically, measure exec bytes or prove hostile-root/reboot resistance. ZH-015 remains PARTIAL.


## ZH-T035 — reject zero-valued typed task identity fields

- Extended the typed task_alloc hook to reject records with zero `group_id` (u64 offset 0), zero `generation` (u64 offset 8), or zero `policy_id` (u32 offset 28), before role/state/permit evaluation. Each invalid record must fail fork with EPERM.
- The harness separately tests each zero field while all other supervisor fields remain valid, then restores the nonzero group/generation/policy identity and confirms child admission, identity inheritance, workload descendant denial, one-shot permit consumption/re-arm and post-reap PIDFD ENOENT.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed the expanded identity/role/state/permit matrix and full legacy regression. No workqueue warnings.
- Concurrent lookup/exit across the three boots: 240 marker hits, 599,760 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `2bdce5c46516d626d780b83601d6a626d7b3e47ffc1b8d8019a363eb0664b1f5`.
- Initramfs SHA256: `a0cab684aaaa62aad360c4ffb56e7adc1bcf1bbcaed9a18b8338997f29e6c998`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-typed-identity-run-1.serial.log.gz` — SHA256 `71cc794d7064c93328b35da8f5faac0edc328e7fc1946bb71559a83c225d5d8b`.
  - run 2 `oracle-1017-qemu-tcg-typed-identity-run-2.serial.log.gz` — SHA256 `def3aff42adc10b8e4fccb5d86c6bdf7784bd548d70bd20fe541b56b745cb7bc`.
  - run 3 `oracle-1017-qemu-tcg-typed-identity-run-3.serial.log.gz` — SHA256 `0a7b0b59a91d39d0b3d809fe3cebd62d3d9abaa68a7fc2793bb9fb318b5f6b84`.
- Static strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: nonzero identity fields are now required by this prototype but are not cryptographically authenticated or bound to a trusted owner. Map-FD holders can still rewrite them. No group-wide atomic seal/commit, cross-task issuance serialization, measured exec or production authority. ZH-015 remains PARTIAL.


## ZH-T036 — production task-storage authority / map-FD custody source audit

- Read-only inspection of `zero-core/src/seal.c` confirms production `g_pids_fd` is a PID-to-u8 HASH map, `g_owner_fd` stores owner TGID, `arcum_seal_add_pid()` updates before arm, and `arcum_seal_arm()` freezes PID/owner/sealed maps before publishing sealed state. `g_last_protected_pid` remains a single-target arm precondition.
- The disposable typed probe uses a separate TASK_STORAGE map and userspace `BPF_MAP_UPDATE_ELEM` for seed/re-arm. Any process holding that FD can update the record; identity fields are not authenticated.
- Finding: production freeze semantics and probe re-arm semantics are incompatible. Do not copy the probe into production `seal.c` without an authority redesign.
- Added `docs/TASK-STORAGE-AUTHORITY-CUSTODY-REVIEW.md` with candidate designs and required experiments. No production source or runtime state changed.
- This is a source/design audit, not a runtime security test. ADR-0001 remains PROPOSED; ZH-015 remains PARTIAL.


## ZH-T037 — frozen TASK_STORAGE remains BPF-writable while user updates are denied

- Tested `BPF_F_RDONLY` (the UAPI user-read-only flag) on `BPF_MAP_TYPE_TASK_STORAGE`; this exact Oracle 7.0.0-1017.21~24.04.1 kernel rejects map creation with `EINVAL`. Do not advertise `BPF_F_RDONLY` support for TASK_STORAGE on this kernel.
- Fallback: create a normal BTF-typed TASK_STORAGE map, apply `BPF_MAP_FREEZE`, and verify a user-space `BPF_MAP_UPDATE_ELEM` returns `EPERM`.
- Attached a sleepable BPF LSM `task_alloc` writer program after freeze. Its `bpf_task_storage_get(..., BPF_LOCAL_STORAGE_GET_F_CREATE)` successfully created a typed child record before child execution. PIDFD lookup read the record; a subsequent user-space update of that child record still returned `EPERM`; after child exit/reaping, the retained PIDFD lookup returned `ENOENT`.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed this map-freeze/BPF-writer check and the full prior typed/legacy admission matrix. No workqueue warnings.
- Concurrent lookup/exit across the three boots: 237 marker hits, 599,763 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `5822b0f1f28fa2937c0744f8b3db8e33a7f8f35c1f4d75f78c9fcade1d88e6a3`.
- Initramfs SHA256: `21a6676cf48bbb88981b18ae9ccb7b4d7eef078c8ec0305d1a60f6fd8a170792`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-freeze-writable-task-storage-run-1.serial.log.gz` — SHA256 `523b6647966994f4ba68d09bc01893ae4227b29ed9cc39982d4ff45982e9b9db`.
  - run 2 `oracle-1017-qemu-tcg-freeze-writable-task-storage-run-2.serial.log.gz` — SHA256 `96d296a024b0c635459356ff28f86ec9758294d3b4bf7a14a88f1118f6ad1eb3`.
  - run 3 `oracle-1017-qemu-tcg-freeze-writable-task-storage-run-3.serial.log.gz` — SHA256 `080765db681fda2c650285d4d1d25f8ab754ed3b249c43970d46cb3278cfe99a`.
- Static strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: this proves BPF helper writes survive `BPF_MAP_FREEZE` for this TASK_STORAGE map on this exact kernel. The writer test is deliberately permissive and does not prove the production typed policy, authenticated supervisor, group budget, BPF program-load restrictions, link custody or hostile-root resistance. ZH-015 remains PARTIAL.


## ZH-T038 — frozen typed supervisor admission with pre-seeded permit

- Created a BTF-typed TASK_STORAGE map without `BPF_F_RDONLY_PROG`, seeded the current supervisor's complete typed record before arm/freeze, then applied `BPF_MAP_FREEZE`.
- Attached the actual typed `task_alloc` admission program after freeze. The hook read the pre-seeded supervisor record, atomically consumed its permit at offset 24, and used `task_storage_get(..., CREATE)` to attach the inherited child record while the map remained frozen.
- Parent PIDFD lookup confirmed the supervisor permit had been consumed and its group ID/generation/policy ID were unchanged. Child PIDFD lookup confirmed inherited identity, workload role, active state and no permit; workload descendant creation was denied.
- A user-space attempt to re-arm the frozen supervisor record returned EPERM. A subsequent parent fork was denied. Post-reap child PIDFD lookup returned ENOENT.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed frozen typed admission plus all prior legacy/typed/negative/map-freeze tests. No workqueue warnings.
- Concurrent lookup/exit across the three boots: 242 marker hits, 599,758 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `0c0ed286637adc6e245ed1c3c98e332a72f5b72dd8a771a194a68ca0745fdc3b`.
- Initramfs SHA256: `c77b4bd46408b54a172a8803a155809177104bdd6268f2b92af1f1b9f99350ef`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-frozen-typed-admission-run-1.serial.log.gz` — SHA256 `752d6361fccee8cb61fde443d40c1afd11d889ef1b7454389200f20a20704f13`.
  - run 2 `oracle-1017-qemu-tcg-frozen-typed-admission-run-2.serial.log.gz` — SHA256 `2a7d6e18014837992870d9d0186a2508457d3ccda791b78e074f14fe198d58d7`.
  - run 3 `oracle-1017-qemu-tcg-frozen-typed-admission-run-3.serial.log.gz` — SHA256 `24b588c0504f1d5c719e149f083c7ae5ab05b2d43ffaf56cd07b3622638d4fa1`.
- Static strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: this proves a pre-seeded one-child permit only. It does not establish a group-wide multi-child budget, dynamic trusted re-arm, authenticated supervisor identity, BPF program-load/link custody, production integration or hostile-root resistance. ZH-015 remains PARTIAL.


## ZH-T039 — frozen per-supervisor three-token spawn budget

- Changed the typed `spawn_permit` field to operate as a bounded per-supervisor count in the frozen-admission phase. The sleepable task_alloc BPF program reads the count, rejects zero, and uses up to three statically unrolled BPF compare/exchange attempts to atomically decrement one token. If all bounded attempts fail, it denies creation.
- Seeded one supervisor record with budget 3 before `BPF_MAP_FREEZE`; attached the actual typed hook after freeze. The hook admitted exactly three children, with the parent record observed at remaining budgets 2, 1 and 0 after each child. Every child inherited group ID/generation/policy ID, received workload role/active state/zero budget, and was denied descendant creation.
- A fourth child attempt was denied. A user-space attempt to restore the supervisor's budget after freeze returned EPERM. Each child PIDFD lookup returned ENOENT after exit/reaping.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed the bounded-budget path and all prior typed/legacy/negative/map-freeze checks. No workqueue warnings.
- Concurrent lookup/exit across the three boots: 219 marker hits, 599,781 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `b3ccaa0a7bcf60ff77bf44cb1cefd61bc6cbe94f99026b92cf7cba9a95e2f57d`.
- Initramfs SHA256: `f362e7eca15bebbb74d96deba61172fe2c7bf71d08ea90c39c07e74dd5ef2302`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-frozen-three-token-budget-run-1.serial.log.gz` — SHA256 `7626802ca7dadfa163e7f539c901d4749cb9a72cc572994c33d1f76de05ddd8d`.
  - run 2 `oracle-1017-qemu-tcg-frozen-three-token-budget-run-2.serial.log.gz` — SHA256 `c1555eb23a420b4fee250fa7160d0c83df2d1341e26651bf27ec5d7756b69f24`.
  - run 3 `oracle-1017-qemu-tcg-frozen-three-token-budget-run-3.serial.log.gz` — SHA256 `dfea53f9228f7ebf71a5f328d90d2709d1c8595a3ae9fbf9fdff96aeb2b7494d`.
- Static strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: this is a per-task/per-supervisor budget, not a shared group-wide budget across multiple supervisors. The three-attempt cmpxchg loop fails closed under repeated contention but has not been stress-tested with competing writers. Authenticated supervisor identity, BPF program-load/link custody, group-wide budget semantics and production integration remain open. ZH-015 remains PARTIAL.


## ZH-T040 — frozen shared group budget, identity binding and concurrent spend race

- Added a separate 16-byte group-budget value keyed by 64-bit `group_id`: `generation` u64 at offset 0, `policy_id` u32 at offset 8, and `remaining` u32 at offset 12. The TASK_STORAGE task record remains 32 bytes and carries the same group/generation/policy tuple plus role/lifecycle state.
- The group-aware sleepable BPF LSM `task_alloc` hook validates a nonzero group ID, generation and policy ID, requires supervisor role + active lifecycle state, looks up the group record by group ID, and compares task generation/policy against the authoritative group record before spending. Missing group entries and metadata mismatches deny before decrement.
- A bounded three-attempt cmpxchg loop atomically decrements `remaining` at group-value offset 12. Child task records inherit the validated group ID, generation and policy ID and receive workload role/active state/zero per-task permit.
- The harness seeds two independent supervisor task records and one group record with budget 2, freezes both maps, then verifies supervisor A and supervisor B each consume one token. Both supervisors are denied further creation after the shared count reaches zero. User-space task-record rewrite and group-budget replenish remain EPERM after freeze.
- Separate identity-negative cases verify EPERM and no budget consumption for (1) wrong generation with same group ID, (2) wrong policy ID with same group ID, and (3) a nonzero group ID absent from the group-budget map.
- A synchronized shared-memory barrier releases two independent supervisors concurrently against a group count of 1. In each run exactly one is admitted and one is denied; the group counter reaches zero, with no duplicate spend.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed the full previous legacy/typed matrix, shared sequential budget, identity-binding denials and concurrent single-token race. No workqueue warnings.
- Existing lookup/exit stress in these same boots: 200,000 calls per guest; aggregate 212 marker hits, 599,788 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `7cf0c61a5e61203dc65fb1effbab8fa82fc8621379c316719db6cf451e988e00`.
- Initramfs SHA256: `5ea3c61dbde130f2ad75b5e7548836bcbf3ca3ed9504dc3cf96b13b971769282`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-shared-group-budget-race-run-1.serial.log.gz` — SHA256 `74922a4902f4a2ba339e71b8688b4f04cd1950e4833f117cd575ae403ffbd4d8`.
  - run 2 `oracle-1017-qemu-tcg-shared-group-budget-race-run-2.serial.log.gz` — SHA256 `33064c4f845e3b3a7cfa579d3eaab909169dacd92d1f777bd7074e9ba4f105d3`.
  - run 3 `oracle-1017-qemu-tcg-shared-group-budget-race-run-3.serial.log.gz` — SHA256 `fd1ea24bcf38fedf5e0364b58cc283d10e189829aafddfe18fda80faed9ef918`.
- Strict AArch64 build, GCC `-fanalyzer`, x86-64 compile-only, ASan/UBSan BTF inspection, and all 12 zero-process lifecycle tests passed.
- Limits: this remains a disposable guest hook. Group ID/generation/policy are consistency checks, not authenticated identity. Only two concurrent supervisors and a one-token race were exercised; broader N-way contention/soak, supervisor revocation/restart, group record lifecycle/cleanup, BPF program-load/link custody, production group seal/commit, measured exec, hostile-root resistance and reboot recovery remain open. ZH-015 remains PARTIAL.


## ZH-T041 — non-owner BPF command guard and production command-table audit

- Added a separate candidate sleepable-independent BPF LSM program attached to `bpf_lsm_bpf`. It reads the requested BPF command, compares current TGID with a frozen owner-TGID map, permits the owner, and denies every BPF command from a non-owner with EPERM. This candidate is deny-all for non-owner BPF commands; it is not the current production `build_bpf_cmd_deny()` implementation.
- The harness forks a non-owner after the candidate guard is attached. The child inherits map, guard program and guard link FDs and attempts BPF_MAP_LOOKUP_ELEM, MAP_UPDATE_ELEM, MAP_DELETE_ELEM, MAP_CREATE, PROG_LOAD, LINK_CREATE, LINK_UPDATE, LINK_DETACH, OBJ_PIN, OBJ_GET, BTF_LOAD, MAP_GET_NEXT_KEY and MAP_GET_FD_BY_ID. Every tested call returns EPERM.
- Owner positive controls while the guard is attached: BPF_MAP_CREATE, BPF_PROG_LOAD (socket-filter program), BPF_MAP_UPDATE_ELEM and BPF_LINK_CREATE all succeed.
- The candidate owner map is seeded with the owner's TGID and frozen before attaching the command guard. The BPF command guard itself passes the exact guest kernel verifier.
- Three consecutive fresh exact Oracle 7.0.0-1017.21~24.04.1 QEMU TCG boots passed the guard verifier/load/attach, full non-owner command denial matrix, owner positive controls and the complete preceding typed/group-budget/legacy regression matrix. No workqueue warnings.
- Existing concurrent TASK_STORAGE lookup/exit stress in these runs: 200,000 calls per guest; aggregate 226 marker hits, 599,774 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `f214e7530c1cac2ef8ccb316f6457dbda152cf83a4da9b684fb7905aab184c9d`.
- Initramfs SHA256: `3896dc902b8988bd354d552f6c74a9f269255276755e96a48a4ece93948c3165`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-bpf-command-guard-denyall-run-1.serial.log.gz` — SHA256 `e2f2c0729e6aab5a7011f7a99a46b6e338183d9856154e3e16d2d978c6939ce3`.
  - run 2 `oracle-1017-qemu-tcg-bpf-command-guard-denyall-run-2.serial.log.gz` — SHA256 `067ae472aa35d913e5c524cf871915104fe271a67f9a1c4e53ee40c0bd1c52e8`.
  - run 3 `oracle-1017-qemu-tcg-bpf-command-guard-denyall-run-3.serial.log.gz` — SHA256 `faee56ffbd92fa3e96a27afa3342429db591edceaa2214f4a8d9a464d40e435b`.
- Static strict AArch64 build, GCC `-fanalyzer`, x86-64 compile-only, ASan/UBSan BTF-inspection and all 12 zero-process lifecycle tests passed.
- Production source audit: `zero-core/src/seal.c::build_bpf_cmd_deny()` denies a specific set (LINK_DETACH/UPDATE/CREATE, PROG_DETACH/LOAD/ATTACH, MAP_UPDATE/DELETE) and sends selected inventory commands through an owner check, but unmatched commands fall through to allow. At minimum MAP_CREATE (0), OBJ_PIN (6), BTF_LOAD (18) and MAP_FREEZE (22) are not explicitly denied or owner-gated in that function. This is a source audit finding; no production runtime test or production code change was made. See `docs/BPF-COMMAND-CUSTODY-REVIEW.md`.
- Link limitation: non-owner BPF_LINK_DETACH was denied by the hook, but a separate owner attempt on this LSM link type returned EOPNOTSUPP. This guest did not prove successful detach on a link type that supports detachment; a supported detachable link type remains to be qualified.
- Scope limit: the non-owner child was forked after the candidate guard was attached and inherited FDs at that point. Pre-existing processes holding descriptors before arm, SCM_RIGHTS transfer, `/proc/<pid>/fd`, `pidfd_getfd`, bpffs pin paths, all BPF command IDs, owner TGID thread trust and production program/link custody are not yet qualified. The candidate guard is not production parity. ZH-015 remains PARTIAL.


## ZH-T042 — pre-existing BPF FD holder and post-attach SCM_RIGHTS transfer

- Extended the BPF custody harness to fork a non-owner holder before loading/attaching the `bpf_lsm_bpf` candidate guard. The child already holds the owner-TGID map FD and data-map FD when guard attachment occurs.
- After guard attach, the owner passes the live guard link FD and guard program FD to that already-running process using Unix `SOCK_SEQPACKET` + `SCM_RIGHTS`. The child then attempts BPF map lookup/update/delete/create, program load, link create/update/detach, object pin/get, BTF load, map key enumeration and map-FD-by-ID; all return EPERM.
- Owner positive controls still create a map, load a socket-filter program, update the data map and create a second LSM link while guard is attached. After the non-owner exits, the owner looks up the data key and confirms the owner-written value is unchanged.
- Three consecutive fresh exact Oracle 7.0.0-1017.21~24.04.1 QEMU TCG boots passed the pre-existing-FD/SCM_RIGHTS custody matrix and the complete typed/group-budget/legacy regression. No workqueue warnings.
- Concurrent task-storage lookup/exit totals across these boots: 225 marker hits, 599,775 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `d06ad15f47a4eed303e7ebf705193d2debfd971feb358c83198cdbcc2e9b4454`.
- Initramfs SHA256: `9cc2f7c3dc19174cc0c440c37911a33cc02f7971eb2f92e5696f7c962bc43eac`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-preexisting-bpf-fd-custody-run-1.serial.log.gz` — SHA256 `a982035ab2305830aaf6e98e5ce33e4645b118845669c50cfc4657d67d7a9639`.
  - run 2 `oracle-1017-qemu-tcg-preexisting-bpf-fd-custody-run-2.serial.log.gz` — SHA256 `da5e9dc834296fa1dd036e0553c2d9639efdcfcb2159ef5d6fb14ee69714b2ca`.
  - run 3 `oracle-1017-qemu-tcg-preexisting-bpf-fd-custody-run-3.serial.log.gz` — SHA256 `db8757100732099dae1c3107cacc1973e3abafe656be3e4a27073e8dedae3061`.
- Strict AArch64 build, GCC `-fanalyzer`, x86-64 compile-only, ASan/UBSan BTF-inspection and all 12 native lifecycle tests passed.
- Limit: `/proc/<pid>/fd`, `pidfd_getfd`, pinned-object discovery, all FD duplication/transfer routes, owner TGID/thread compromise, successful supported-link detach and production command-table gaps remain open. This remains a candidate guard, not production parity. ZH-015 remains PARTIAL.


## ZH-T043 — eight-supervisor shared-budget contention with four available tokens

- Expanded the group-aware `task_alloc` BPF hook's bounded cmpxchg loop from 3 to 8 statically unrolled attempts. It remains verifier-bounded and fails closed if contention exceeds the retry budget.
- Added an eight-supervisor test. Eight independent processes are forked before hook attach, each receives the same pre-seeded task record (same group ID, generation and policy ID), and all wait on one shared-memory atomic start barrier. The frozen group HASH record begins with `remaining=4`.
- After simultaneous release, each supervisor attempts one child creation. Exactly four children are admitted and four supervisors are denied. The final group counter is zero; user-space budget replenish remains EPERM. No overspend occurred.
- The same guest run still executes the two-supervisor/one-token race, identity mismatch denials, pre-existing BPF FD holder + post-attach SCM_RIGHTS custody test, and full legacy/typed admission matrix. Three consecutive fresh exact Oracle 7.0.0-1017.21~24.04.1 AArch64 QEMU TCG boots passed; no workqueue warnings.
- Concurrent task-storage lookup/exit totals across the three boots: 236 marker hits, 599,764 absent results, zero wrong values and zero unexpected errors across 600,000 observations.
- Probe binary SHA256: `c1f52408c43b2b61a76971b0053e06dda8fb9ff7a160f63af8124de7754cbcb3`.
- Initramfs SHA256: `b8ed55c5a63076e5b204007304a6e772e902ae494e4259b26436d7e1055fcc07`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-eight-supervisor-four-token-run-1.serial.log.gz` — SHA256 `6752ad671e578f232ecf4eac7117bb34fb1f58aa9f2be9fd6d946372437b1fa2`.
  - run 2 `oracle-1017-qemu-tcg-eight-supervisor-four-token-run-2.serial.log.gz` — SHA256 `3907ad81246235aab6a328d74d5400d266350e2af54389c9b50a9eac8d37fb36`.
  - run 3 `oracle-1017-qemu-tcg-eight-supervisor-four-token-run-3.serial.log.gz` — SHA256 `119e84a769fa1335b72c8bda7089b3b5e1782ed15ee2c48748e969feb73a4285`.
- Strict AArch64 build, GCC `-fanalyzer`, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: this is a bounded eight-supervisor/four-token contention test, not an unbounded N-way soak or production qualification. The eight-attempt loop can fail closed under heavier contention; larger fan-in, mixed budgets, many groups, group lifecycle/revoke/restart, supervisor authentication and production authority remain open. ZH-015 remains PARTIAL.


## ZH-T044 — exact pid_tgid owner binding, pidfd_getfd and procfs FD discovery

- Tightened the disposable candidate `bpf_lsm_bpf` owner map from a 32-bit TGID value to the full 64-bit `pid_tgid` value returned by `bpf_get_current_pid_tgid()` (TGID in the high 32 bits, TID in the low 32 bits). The hook compares the complete identity, so a sibling thread sharing the process TGID does not inherit BPF command authority.
- Owner positive controls from the attaching thread still create a map, load a program, update map state and create an LSM link. A `pthread_create()` sibling thread in the same process attempts `BPF_MAP_CREATE`; the candidate denies it with EPERM. The probe Makefile now includes `-pthread`.
- The pre-existing non-owner process is forked before guard attach and already holds map FDs. After attach, the owner sends guard link/program FDs with SCM_RIGHTS. The holder then opens a pidfd for the owner and successfully duplicates the owner's map, link and program FDs using `pidfd_getfd` (all three succeeded). It also resolves `/proc/<owner>/fd/<link_fd>` with `readlink`, which exposes `anon_inode:bpf_link`; opening that procfs symlink as an ordinary file returns `ENXIO`.
- The holder uses the pidfd-duplicated map/link/program FDs for subsequent BPF commands. The candidate still denies all tested non-owner BPF commands with EPERM, and the owner verifies its map value remains unchanged. Thus FD secrecy is not assumed: even duplicated FDs remain subject to command mediation.
- Three consecutive fresh exact Oracle 7.0.0-1017.21~24.04.1 AArch64 QEMU TCG boots passed the exact-identity guard, sibling-thread denial, pidfd_getfd duplication, procfs discovery, post-attach SCM_RIGHTS custody and full prior admission/group-budget matrix. No workqueue warnings.
- Concurrent TASK_STORAGE lookup/exit totals: run1 81 marker/199,919 absent; run2 92/199,908; run3 77/199,923. Aggregate 250 marker hits, 599,750 absent results, zero wrong values and zero unexpected errors across 600,000 observations.
- Probe binary SHA256: `e54aeb02ea5f9bddaa609400adf250a1f0434e9eed5992ae636eb44fdbd8428b`.
- Initramfs SHA256: `9dc0808670e1f8653f376fd1a0e19238785a4e694930245c79bcc9d8806bf44a`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-pidfd-proc-thread-custody-run-1.serial.log.gz` — SHA256 `3c0a7dcb7550f869648d479dcd75924c57967b0c9acb09ea7850a125a75f706f`.
  - run 2 `oracle-1017-qemu-tcg-pidfd-proc-thread-custody-run-2.serial.log.gz` — SHA256 `78a176da08a6057a2dcc3af8afa45a12b22245a8f86309666cdc473f4e05ca44`.
  - run 3 `oracle-1017-qemu-tcg-pidfd-proc-thread-custody-run-3.serial.log.gz` — SHA256 `a4bbc4e5160af04061c9dfa1f0c91dd9a9f1edd589b47b0a6ff98de0b64f63c5`.
- Strict AArch64 static build, GCC `-fanalyzer`, x86-64 pthread compile-only, ASan/UBSan BTF-inspection and all 12 native lifecycle tests passed.
- Limits: this is a candidate single-thread owner identity, not an authenticated Zero principal. Production still uses TGID-level ownership in the audited command hook; it has not been changed. TID lifecycle, owner-thread death/restart, thread delegation, `/proc` metadata paths other than the tested link FD, pinned object access, and other descriptor interfaces remain open. ZH-015 remains PARTIAL.


## ZH-T045 — multi-group budget isolation and zero-budget non-borrowing

- **Environment:** exact Canonical Oracle `7.0.0-1017.21~24.04.1` AArch64 kernel, disposable QEMU TCG guest, three fresh boots.
- **Fixture:** three supervisors in separate groups released from a shared barrier; group A budget=1, group B budget=1, group C budget=0; fourth group D seeded with budget=3 and left unused. Both funded supervisors each admitted one child and were then denied a second spawn. The zero-budget supervisor was denied with EPERM while group D still retained its three tokens. All group generation/policy metadata remained correct, and D's budget remained 3. User-space replenish against the frozen map returned EPERM.
- **Result:** three runs reached `ZH015_TASK_STORAGE_SPAWN_PROBE_PASS`; no workqueue warnings, kernel panic or BUG matches. Worker result records include an explicit worker index and the parent validates no missing/duplicate index (completion order is not assumed).
- **Concurrent lookup/exit stress:** run1 86 marker / 199,914 absent; run2 71 / 199,929; run3 59 / 199,941. Aggregate 216 marker, 599,784 absent, zero wrong values/errors across 600,000 observations.
- **Probe binary:** SHA256 `e90c946e275950caccd80d68d793af3cf7fefeacf84dda7b7e20841017dd24ee`.
- **Initramfs:** SHA256 `02646bda85fcf8a12467e50860c54070abf69cf28a77bd0fa44484c941fde6ed`.
- **Serial captures** (`gzip -n -9`):
  - `integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-multi-group-budget-isolation-run-1.serial.log.gz` — SHA256 `2dda0622ad699ce951e7031d6e4f331324c9adf6e241bf34512518968048d9ed`.
  - `integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-multi-group-budget-isolation-run-2.serial.log.gz` — SHA256 `38e38eaf5378315bff7d43707e741178d68f4407fa386993adb0c778cbd4e45c`.
  - `integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-multi-group-budget-isolation-run-3.serial.log.gz` — SHA256 `845ead41f3f8cd20e97e6304c04e8bd2244b518916d10c10d0321f8b82e6d8f1`.
- **Static/regression checks:** strict AArch64 static probe build, GCC `-fanalyzer -fsyntax-only`, x86-64 pthread compile-only, ASan/UBSan BTF inspection, 12 native lifecycle tests, 12 ASan/UBSan lifecycle tests, lifecycle GCC analyzer and `git diff --check` passed.
- **Limit:** this is a disposable group-budget experiment, not authenticated authority or production security qualification. ZH-015 remains PARTIAL; ADR-0001 remains PROPOSED.


## ZH-T046 — all distinct UAPI BPF command values in candidate custody guard

- **Environment:** exact Canonical Oracle `7.0.0-1017.21~24.04.1` AArch64 kernel in disposable QEMU TCG; three fresh boots.
- **Coverage:** a pre-existing non-owner process attempts every distinct `enum bpf_cmd` value from the configured `/usr/include/linux/bpf.h` using zeroed `bpf_attr`; the candidate BPF LSM guard must return EPERM for each. All 36 distinct numeric command values passed. `BPF_PROG_RUN` is an alias of `BPF_PROG_TEST_RUN` and is not double-counted. The holder also retains the map FDs opened before attach, receives guard program/link FDs with SCM_RIGHTS, attempts pidfd_getfd duplication and procfs link discovery, and uses recovered FDs for the existing manual command attempts. Owner positive controls remain map create, program load, map update and link create.
- **Drift prevention:** added `check_bpf_command_enum.py` to compare every distinct command in the configured header enum with `zh_bpf_command_cases`, rejecting missing/extra/duplicate entries. `make all` now runs it before compiling the probe.
- **Result:** all three fresh runs denied all 36 commands and reached `ZH015_TASK_STORAGE_SPAWN_PROBE_PASS`; no workqueue warning, kernel panic or BUG match.
- **Concurrent lookup/exit stress:** run1 80 marker / 199,920 absent; run2 77 / 199,923; run3 86 / 199,914. Aggregate 243 marker, 599,757 absent, zero wrong values/errors across 600,000 observations.
- **Probe binary:** SHA256 `c3dc7e3357ddf0dc7cbb5903bf4797035687f1714877247645d467e5d1facb34`.
- **Initramfs:** SHA256 `2fc32d4ab0a6c52209d735cbeebeac6df03649a05d69397ec339b69615a3335a`.
- **Serial captures** (`gzip -n -9`):
  - `integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-all-bpf-commands-run-1.serial.log.gz` — SHA256 `aa591c9fe0cd7dfc8a4df02624141ef55b4e2ffbb733f098d03754482901aae6`.
  - `integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-all-bpf-commands-run-2.serial.log.gz` — SHA256 `33346c93c5ed15735769d6405eefefa87a150374422982af01fe2f6c4191f231`.
  - `integration/zero-process-lifecycle/kernel-probe/results/oracle-1017-qemu-tcg-all-bpf-commands-run-3.serial.log.gz` — SHA256 `4865e23cbccc210b00b0e96069f68e29a8ca91ef7bb96f710cc2d3ab81f4c4d7`.
- **Limit:** all-command test is for disposable deny-all non-owner behavior only. Production `build_bpf_cmd_deny()` remains unchanged and has source-level default-allow gaps; ADR-0001 remains PROPOSED and ZH-015 remains PARTIAL.


## ZH-T047 — complete production BPF command disposition source matrix

- **Source:** read-only inspection of `zero-core/src/seal.c::build_bpf_cmd_deny()` after the sealed-state gate, cross-referenced with the selected `/usr/include/linux/bpf.h` UAPI enum.
- **Inventory:** 36 distinct numeric command values; 8 explicit deny-all branches, 12 selected owner-TGID-only branches, and 16 unmatched commands that reach the default-allow return. `BPF_PROG_RUN` aliases `BPF_PROG_TEST_RUN` and is counted once.
- **Artifact:** complete command/value/disposition table and interpretation are in section 10 of `docs/BPF-COMMAND-CUSTODY-REVIEW.md`.
- **Limit:** source-level control-flow audit, not runtime exploit proof and not a final policy decision. Every default-allow command still needs a threat/semantics review and valid-attribute owner/non-owner tests. Production source was not changed; no host BPF runtime action occurred.


## ZH-T048 — native AArch64 portable-suite regression and fortified recv wrapper

- **Environment:** `era`, native AArch64, GCC 13.3.0.
- **Finding:** the T-092/T-093 test binary imported `__recv_chk@GLIBC_2.17`; the previous `--wrap=recv` mock did not intercept that fortified entrypoint, so the test failed before its receive mock ran.
- **Fix:** added `__wrap___recv_chk()` forwarding to the deterministic `__wrap_recv()` fixture and linked the test with `-Wl,--wrap=__recv_chk`.
- **AArch64 source portability:** guarded CPUID/AES-NI code in `zero-core/src/aead.c` to x86; AArch64 uses the existing software AES key expansion and block implementation.
- **Results:** strict `-Werror` AArch64 compile of `aead.c` passed; T-092/T-093/T-094 framing test passed; AEAD-backed volume-index integrity/tamper test passed; complete `make test-portable` passed with exit 0; `git diff --check` passed.
- **x86-64 compile-only:** `x86_64-linux-gnu-gcc -Wall -Wextra -Werror -O2 -std=c11 -D_GNU_SOURCE -Isrc -c src/aead.c` passed; no x86 runtime was executed.
- **Scope:** portable native AArch64 regression only. No x86 runtime was available in this pass; no production seal/BPF/arming code changed. ZH-013 is PARTIAL and ZH-015 remains PARTIAL.


## ZH-T049 — AArch64 full-build boundary and fail-closed x86-only security helpers

- **Environment:** `era`, AArch64, Ubuntu 24.04, Linux 7.0.0-1017-oracle, GCC 13.3.0.
- **Build:** full `make all` passed after isolating x86 KVM payload code, x86-64 ptrace syscall-injection code and x86 GPR/XMM red-team scanner.
- **Security behavior:** non-x86 `arcum_seal_arm()` prerequisites return ENOTSUP; no AArch64 seal is allowed to proceed while skipping existing-task blindfolding or foreign BPF-link FD revocation. The x86 KVM payload is skipped on AArch64; this is not ARM KVM qualification. The x86-only redteam scanner returns exit 77 on other architectures.
- **Regression:** `make test-portable` passed; strict `-Werror` compilation of `probe.c`, `seal.c`, `redteam.c` passed; lifecycle strict, ASan/UBSan and GCC analyzer suites each passed all 12 scenarios.
- **x86-64 cross-build:** complete `make CC=x86_64-linux-gnu-gcc all` passed; no x86 runtime was executed.
- **Full test status:** `make test` is not claimed PASS. Unprivileged execution stops at BPF self-check permission; root execution passes through the platform gate but stops at the core-dump positive control, inconclusive because core dumps are routed to Apport on this host.
- **Limits:** AArch64 protected execution remains unsupported. Native ARM64 syscall/ptrace injection, seccomp policy, BPF-link FD revocation and KVM guest qualification are open. ZH-013 and ZH-015 remain PARTIAL.


## ZH-T050 — production BPF command default-deny mediation (2026-12-19)

- **Change:** the unmatched branch in `zero-core/src/seal.c::build_bpf_cmd_deny()` now jumps to the existing owner-TGID lookup. The eight explicit deny-all commands still return EPERM to all callers. The other 28 distinct UAPI command IDs are owner-mediated; no command reaches an unrestricted default-allow return after sealing.
- **Control flow:** expanded the bytecode to 49 instructions. Unsealed operations branch to a reachable `R0=0` allow block. Explicit owner branches and the unmatched path converge on the owner check. A matching owner TGID branches to the explicit allow return; missing/mismatched owner returns EPERM.
- **Drift guard:** added `zero-core/scripts/check-bpf-command-custody.py` to `make all` and `make test-portable`. It computes instruction indexes and jump destinations, verifies all 20 explicit command branches, the eight deny-all targets, the default owner path and the owner-match allow target.
- **Results:** checker PASS; strict AArch64 `seal.c` compile PASS; full AArch64 `make all` PASS; `make test-portable` PASS; full x86-64 cross-build PASS (compile-only).
- **Limit:** this is source/instruction-flow qualification only. The production bytecode was not loaded/attached after the change; valid-attribute owner/non-owner tests and exact-kernel verifier evidence remain required. Owner is still TGID-based, not authenticated principal authority.

## ZH-T051 — active-group revocation and generation restart (2026-12-19)

- Added a 13th lifecycle prototype scenario: two long-lived members are launched, enrolled, armed and committed; `zp_group_abort()` then revokes both with SIGKILL, waits/reaps through retained PIDFDs and latches FAILED_CLOSED. Graceful shutdown cannot restart the failed generation in place.
- After teardown, a new generation starts successfully. References from both prior-generation members are rejected with ESTALE while the new member reference validates and its workload executes after a fresh group commit.
- Native strict lifecycle suite: all 13 scenarios PASS. ASan/UBSan: all 13 PASS. GCC `-fanalyzer`: all 13 PASS.
- **Limit:** userspace lifecycle prototype only; no kernel TASK_STORAGE record revocation, authenticated supervisor, production group API or hostile-root qualification.


## ZH-T052 — exact owner pid_tgid for production BPF command mediation (2026-12-19)

- Added a dedicated 8-byte BPF array value for the full `bpf_get_current_pid_tgid()` identity. Production `build_bpf_cmd_deny()` compares the full 64-bit value and does not shift to TGID; sibling threads in the same process do not inherit BPF command authority.
- The map is created/seeded before hook attachment and frozen before `sealed=1`. The owner identity is captured during `arcum_seal_init()`; `arcum_seal_arm()` rejects a different calling thread before revocation/arming side effects. The existing TGID map remains for other hooks.
- Static source checker verifies map size, full-width load/compare, command branch destinations, default owner route, owner match allow route, map freeze ordering and init-to-arm thread continuity.
- Strict AArch64 and x86-64 cross-compile of `seal.c` passed; full AArch64 `make all` and `make test-portable` passed; full x86-64 cross-build passed (compile-only).
- **Limit:** production bytecode has not yet been loaded/attached in a disposable guest after this change. ZH-T044's exact-pid_tgid candidate test (including sibling-thread denial) is analogous evidence, not production verifier/runtime evidence. Authenticated principal authority and valid-attribute per-command matrix remain open.


## ZH-T049 — full production BPF init and 36-command custody matrix (2026-12-19)

- **Kernel:** exact Canonical Oracle `7.0.0-1017.21~24.04.1`, AArch64; QEMU 8.2.2 TCG, `virt`/GICv3, 2 vCPUs, 1 GiB RAM.
- **Production path:** guest binary links the actual `zero-core/src/seal.c`; calls `arcum_seal_selfcheck()` and full `arcum_seal_init()`. All 13 production BPF LSM hooks load and pin.
- **Command policy:** all 36 distinct UAPI `bpf_cmd` values return EPERM to non-owner. Eight explicit deny-all commands also deny owner. The other 28 require the frozen exact 64-bit pid_tgid owner. Valid-attribute owner/non-owner controls cover map create, lookup, next-key, freeze, object pin and object get. Same-TGID sibling thread map creation is denied.
- **Result:** three fresh QEMU TCG boots passed `ZH029_PRODUCTION_BPF_COMMAND_POLICY_PASS`; no kernel panic, BUG or workqueue warning.
- **Kernel Image SHA256:** `1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a`.
- **Guest test binary SHA256:** `59f4f8815ae9c19b9faf4784a579a7a1bef0b7f6b1e26c41ae986423eb0fc044`.
- **Initramfs SHA256:** run 1 `aada679ece07457c08e668f610020741ce4f96931c83b96c13761242f7384ef2`; run 2 `22fc220274505de3c24d145ae6e660eb3c89f1ceb5cdee4c058c67ca39bd48e7`; run 3 `dfb0189a90e33cc6cd4ceda7d8d7a2a766501e150513dba358335cc1e93eb42d`.
- **Compressed raw serial SHA256:** run 1 `e56a03db7b4a27755bfee34ba67e43ef6efb7e24b6f2c307a98d155c53071670`; run 2 `7bee0b5c932920a59247e479dbab290c09a11b2ce09b0eee6f972f344f24b159`; run 3 `8f8dd4a559b64f67694c94fdc5db7908c4356bce72d4de2b851a8c3bcde00da3`.
- **Evidence files:** `zero-core/tests/results/oracle-1017-full-production-seal-command-policy-run-{1,2,3}.serial.log.gz`.

## ZH-T050 — AArch64 full arm, foreign BPF-link revocation and post-arm custody (2026-12-19)

- **Kernel/guest:** same exact Oracle 1017 AArch64 kernel and QEMU TCG configuration as ZH-T049.
- **AArch64 arm path:** implemented `PTRACE_GETREGSET`/`PTRACE_SETREGSET` (`NT_PRSTATUS`), `svc #0; brk #0` remote syscall trampoline, remote `PR_SET_NO_NEW_PRIVS`/`PR_SET_SECCOMP`, and AArch64 seccomp syscall numbers. BPF-link FD discovery recognizes both `anon_inode:bpf_link` and `anon_inode:bpf-link`.
- **Pre-arm holder:** a foreign unprotected process inherited all 13 production BPF link FDs and a data-map FD before arm. `arcum_seal_arm()` remotely closed all 13 foreign link FDs. Three existing tasks were blindfolded; map state was frozen and sealed state became 1.
- **Post-arm checks:** pidfd_open and pidfd_getfd (using a pidfd opened before arm), plus `kill(pid,0)`, returned ESRCH. The foreign holder's valid map create/lookup and object pin/get returned EPERM despite its pre-existing map FD. Owner map lookup/object get/map create remained allowed. Non-owner SIGTERM and owner SIGUSR1 were denied; exact owner-thread SIGTERM and SIGKILL were allowed.
- **Result:** three fresh QEMU TCG boots passed `ZH031_AARCH64_FULL_ARM_PASS`; no kernel panic, BUG or workqueue warning.
- **Guest test binary SHA256:** `59f4f8815ae9c19b9faf4784a579a7a1bef0b7f6b1e26c41ae986423eb0fc044`.
- **Initramfs SHA256:** run 1 `ce35a5bab2bb018024b66bb1373bb44399b1b5b60ab702c163df15ede382f9ec`; run 2 `09078cc07b666dff1715905ec9490345423504cbd9b8cd0464bd97b50c0178e2`; run 3 `9c277504e7cad0450b5d5b1caaf5c1eb1b681397cc1708973c8c90efeb4dfb7a`.
- **Compressed raw serial SHA256:** run 1 `9164e43b7bc5049f132bdb3637b4a563d78bd25b89838278215a6efddff58c13`; run 2 `4fd8106fdad0b4a09e3794d82728cd42c54efab0517db895e01794342580248d`; run 3 `c659b65baa1e24c2f81e315c1aff4aef11ffa2781d2bbc2f6c00a75fbc31eff7`.
- **Evidence files:** `zero-core/tests/results/oracle-1017-aarch64-full-arm-run-{1,2,3}.serial.log.gz`.
- **Reproducibility:** `zero-core/scripts/run-production-bpf-guest.sh` runs both three-boot suites from a supplied kernel image and unpacked initramfs template.
- **Limit:** this is a disposable guest pilot, not proof against provider hypervisor/root, kernel exploits or every in-guest root attack. Authenticated supervisor authority, full group lifecycle, measured immutable exec, remaining task/clone paths, crash/reboot recovery and independent review remain open.

## ZH-T053 — bounded production protected group with pidfd identity — 2026-12-19

- Replaced the singleton last-protected-PID variable with a bounded 64-member protected set. The production BPF PID map is populated only by the captured exact owner pid_tgid; arcum_seal_add_pidfd() additionally validates the pidfd target via /proc/self/fdinfo, verifies liveness with pidfd_send_signal(0), and retains a duplicate pidfd for the full sealed lifetime.
- The compatibility arcum_seal_add_pid() now opens a pidfd and delegates to the new API. Registration rejects calls from any thread other than the captured owner and rejects registration after the sealed flag is set.
- Foreign-link revocation and existing-task blindfolding exclude every still-live enrolled group member rather than only the last registered PID. A retained pidfd is checked before treating a numeric PID as protected, so a newly reused PID is not mistakenly exempted. Arm preflight validates all map entries and pidfd identities, then rechecks member liveness after remote revocation/blindfold and before installing the local pidfd seccomp filter.
- The AArch64 guest arm test now enrolls two workers using both API entry points and attempts to enroll a pidfd after its child has exited/reaped; stale pidfd admission is rejected. All three fresh exact Oracle 7.0.0-1017 AArch64 QEMU TCG boots passed the two-member full-arm marker. The runner also repeated all three production full-seal-init boots.
- Evidence: zero-core/tests/results/oracle-1017-aarch64-two-member-group-arm-run-{1,2,3}.serial.log.gz. Exact kernel image, guest binary, each arm initramfs and compressed serial SHA-256 values are recorded in the CP-032 handoff.
- Build/regression: native AArch64 make clean all, make test-portable, source custody checker and git diff --check passed.
- Limit: this is a bounded pre-enrolled multi-process set, not automatic descendant admission. Production bpf_lsm_task_alloc / typed TASK_STORAGE group inheritance, atomic spawn permit consumption, complete clone/fork/task_free/exit/namespace lifecycle, authenticated remote supervisor enrollment, group restart/recovery and independent hostile-root review remain open. ZH-015 stays PARTIAL.

## ZH-T054 — signed supervisor lease primitive (2026-12-19)

- Added a domain-separated owner-signed lease transcript that binds the existing owner/broker public keys, measurement, challenge and ephemeral keys to a precise 64-bit pid_tgid and monotonically increasing generation.
- Added exact-thread/generation validation, monotonic rotation, replay rejection and subject self-revocation. Ed25519 signatures are verified and proof transcript/digest buffers are cleared.
- Targeted test passed: exact principal accepted; different thread, wrong generation, replayed generation, tampered signature and foreign revoke denied; revoke invalidates the old lease; higher signed generation rotates.
- Full native AArch64 make clean all and make test-portable passed.
- Limit: primitive only; not wired to broker handshake/session, production BPF owner map, TASK_STORAGE, pidfd/owner death, persistence, remote revoke, or delegation. The live production BPF owner remains the exact thread captured at seal init.

## ZH-T055 — fs-verity executable measurement substrate (2026-12-19)

- Added an fd-bound executable measurement record requiring a regular non-empty non-setid executable and FS_IOC_MEASURE_VERITY SHA-256 digest. The API compares the same open fd's identity/metadata and digest, and fails closed on a different digest. Documentation requires execution from that same descriptor using execveat(AT_EMPTY_PATH).
- Targeted test passed on host: an ordinary executable without fs-verity was rejected; invalid FDs and directories were rejected. The positive fs-verity-enabled file path was not available on this fixture.
- Full native AArch64 make clean all and make test-portable passed.
- Limit: not wired to bpf_lsm_bprm_check_security or an authorization map; does not yet enforce immutable executable policy. Filesystem trust and positive-path kernel qualification remain open.

## ZH-T056 — durable fail-closed seal recovery journal primitive (2026-12-19)

- Added fixed-size checksummed append-only records for PREPARING, ARMING, ARMED and RECOVERED states with monotonic generation and sequence validation.
- Runtime directory/journal ownership and modes, symlink/hardlink rejection, bounded file size, alignment, transition order and CRC are checked. Writes are flock-serialized and fsynced; initial append fsyncs the containing directory.
- Owner-proof completion gate rejects an unverified caller flag. Tests cover initial IDLE, normal transitions, generation replay, skipped transitions, partial record, hardlink, unsafe mode and symlink rejection.
- Targeted recovery test and full native AArch64 make clean all / make test-portable passed.
- Limit: local journal is not an anti-rollback root; it is not connected to broker startup, key-release control, sealed-state restoration or real restart/reboot recovery. The owner-proof boolean must be wired to actual cryptographic verification before production use.

## ZH-T057 — consolidated CP033 integration regression (2026-12-19)

- Integrated CP032 group work plus supervisor lease, fs-verity measurement and recovery journal into work/zh032-bulk-integration, based on CP031. Separate feature branches remain available for review.
- Native AArch64 make clean all: PASS; native AArch64 make test-portable: PASS, including all three new dedicated tests and the existing portable regression set.
- Production guest runner after the conservative pidfd error-handling hardening: three full production arcum_seal_init() boots and three two-member full-arm boots passed on exact Oracle 7.0.0-1017 AArch64 under QEMU TCG.
- Shell syntax, BPF command custody checker and git diff --check: PASS.
- No ordinary host arm, deployment or push was performed.

## ZH-T058 — x86-64 cross-build and full-test host privilege boundary (2026-12-19)

- Full x86-64 cross-build after CP033 source integration: make clean all CC=x86_64-linux-gnu-gcc PASS. This is compile-only; no x86-64 runtime was available.
- Full make test was attempted after a native AArch64 clean build. The preceding host-side tests passed through the owner-key, RPC, authenticated transport and adversarial BPF evidence-classifier groups. The target then stopped at the host seal self-test: seal-selfcheck reported control-flow/BTF checks okay but socket=BAD, run=-1/-1/-1, frozen=-1, freeze_ok=0 and lsm_errno=1 (EPERM).
- The host tool execution had no sudo privilege; no host BPF LSM program was loaded or armed. This is an environment permission boundary, not a passing result. The full make test target is therefore NOT PASS.
- The complete make test-portable suite, including all three new ZH-032 primitive tests, passed. The exact Oracle 1017 AArch64 guest runner separately passed three production initialization and three two-member full-arm boots.

## ZH-T059 — production TASK_STORAGE descendant admission — 2026-12-19

- Production arcum_seal_init() creates a BTF-typed 32-byte BPF_MAP_TYPE_TASK_STORAGE map and a shared generation/policy-bound group budget map. The sleepable bpf_lsm_task_alloc hook is attached as the 14th owned LSM link.
- arcum_seal_add_pidfd() seeds enrolled supervisors. The hook validates the parent record's active supervisor role, group ID, generation and policy, then atomically consumes one of 64 shared permits using bounded compare/exchange and writes an active workload record to the child before task allocation completes. Workload records have zero spawn authority.
- Production ptrace, task_getpgid, task_getscheduler and task_kill programs consult TASK_STORAGE, so descendants receive protection without separate userspace PID enrolment. Only exact owner pid_tgid may signal a protected descendant with SIGTERM/SIGKILL.
- Guest assertions passed: two supervisors enrolled; 64 children created, each child fork denied; a 65th fork denied; second supervisor observed the exhausted shared budget; descendant getpgid and ptrace denied; supervisor SIGTERM/SIGKILL denied; exact owner SIGKILL permitted.
- Final exact Oracle 7.0.0-1017 AArch64 QEMU runner: three fresh full production seal-init boots and three fresh full production arm boots passed. Each arm guest loaded/pinned and revoked all 14 BPF LSM links, froze maps, and passed TASK_STORAGE and the existing BPF custody/arm tests.
- Native AArch64 make clean all: PASS. Native AArch64 make test-portable: PASS. x86-64 cross-build make clean all CC=x86_64-linux-gnu-gcc: PASS (compile-only). BPF custody checker, runner shell syntax and git diff --check: PASS.
- Limit: bounded CAS retries are not yet stress-tested under simultaneous high fan-in; complete group transactions/restart, signed supervisor broker/BPF integration, measured-exec LSM enforcement, broker-wired recovery, full clone/task_free/exit/namespace matrix, native x86-64 runtime and independent security review remain open. ZH-015 remains PARTIAL.

## ZH-T060 — owner-signed broker session lease gates TASK_STORAGE supervisor promotion — 2026-12-19

- Added an encrypted second-phase lease exchange after the existing pinned mutual owner/broker handshake. Broker sends AZLQ1 with its exact local pid_tgid and a monotonically increasing session generation; owner signs a domain-separated transcript bound to owner/broker identities, measured image, and the SHA-256 of the original handshake transcript; the broker verifies Ed25519 and replies AZLA1 or AZLD1.
- Both production owner connection paths now use the lease-aware handshake. Production broker startup creates BPF links and pre-enrols itself as TASK_STORAGE PENDING with zero spawn permits/cookie; it does not arm or enter AppArmor/Landlock/seccomp before the signed lease. After verification, it promotes the pending supervisor record, then runs BPF arm, AppArmor, Landlock and seccomp in that order. The arm API refuses unless all pre-enrolled records are owner-authorized.
- Expanded the TASK_STORAGE record ABI from 32 to 40 bytes with a lease cookie. Production task_alloc refuses tracked supervisors whose cookie is zero and propagates the verified nonzero cookie to workload descendants, which retain no spawn permits.
- The AF_UNIX socketpair integration test invokes the real owner and broker lease handshake functions on separate threads. It passes a valid lease, checks exact broker pid_tgid and handshake-hash binding, verifies tampered-signature denial without authority mutation, rejects generation replay and accepts a higher generation.
- Exact Oracle 7.0.0-1017 AArch64 QEMU runner passed three full production seal-init boots and three full arm boots. Each arm boot proves both pending supervisors are denied spawn before the test-only authorization call, then rechecks the 64 shared child permits, child re-spawn denial, shared budget exhaustion, descendant getpgid/ptrace hiding, supervisor signal denial, exact-owner SIGKILL, stale-pidfd rejection and all 14 foreign-link revocations.
- Native AArch64 make clean all: PASS. Native AArch64 make test-portable: PASS (including signed lease handshake integration and tampered-signature case). x86-64 make clean all CC=x86_64-linux-gnu-gcc: PASS, compile-only. CP-035-aware source custody checker, runner syntax and git diff --check: PASS.
- Limits: QEMU runs the direct production seal guest harness, not the complete production broker daemon with the remote owner. The socketpair test separately exercises the actual encrypted lease exchange. The kernel carries a nonzero 64-bit lease cookie (not the full digest); broker generation is process-local. Durable generation, expiry/revocation, owner death/restart, full daemon e2e, recovery/key release, measured-exec enforcement, high-contention CAS and independent review remain open.

## ZH-T061 — barrier-synchronized two-supervisor clone-family stress — 2026-12-19

- Added a shared two-reader start barrier to the production TASK_STORAGE guest harness. Both authorized supervisors receive their batch request before the owner releases them together.
- Each supervisor executes 32 task allocations, rotating through fork, vfork and clone3. Expected distribution per supervisor: 11/11/10. The vfork child uses a raw clone syscall for its nested-spawn check and exits immediately to avoid touching the vfork-shared user-space stack.
- All child task allocations must acquire a workload TASK_STORAGE record and fail a nested task allocation with EPERM. Both supervisors subsequently attempt another fork and must observe the shared budget exhausted after exactly 64 concurrent admissions.
- Final native AArch64 make clean all: PASS; native AArch64 make test-portable: PASS; x86-64 make clean all CC=x86_64-linux-gnu-gcc: PASS (compile-only); final native AArch64 rebuild: PASS; CP036-aware source custody checker, runner syntax, Python checker compilation and git diff --check: PASS. The runner passed three fresh full-init and three fresh concurrent-arm QEMU boots on exact Oracle 7.0.0-1017 AArch64.
- Scope remains a controlled two-supervisor concurrency test. Arbitrary fan-in, all clone flags, pthread/namespace paths, task_free/exit races and full group restart/revoke semantics remain open.

## ZH-T062 — actual production broker + owner QEMU e2e — 2026-12-19

- Added run-broker-owner-e2e-guest.sh, which creates a fresh owner identity and encrypted Arcum volume, starts the real broker daemon in production profile, and invokes the actual owner auth-unlock flow inside an AArch64 QEMU guest.
- The test-only broker flag bypasses only nested KVM/Firecracker/jailer capability; it still requires and checks secretmem, BPF LSM, BTF, AppArmor and Landlock. The owner test binary adds only same-session post-unlock PUT/GET; key generation, signed mutual handshake, signed supervisor lease, encrypted channel, UNLOCK and object request/reply code use production implementation.
- Three fresh Oracle 7.0.0-1017 AArch64 QEMU boots passed. Each loaded/pinned 14 BPF LSM links, promoted the pending TASK_STORAGE supervisor after owner signature, published SEALED, loaded and applied arcum-broker (enforce), applied Landlock, installed seccomp, reached KEY_HELD, and completed an authenticated same-channel PUT/GET round-trip.
- AppArmor policy load now precedes BPF hook attachment because the parser's dynamic loader needs getattr on trusted libraries; the profile transition remains after owner lease and BPF arm. This ordering is required and statically checked.
- Native AArch64 make clean all: PASS. Native AArch64 make test-portable: PASS, including signed lease handshake, measured-exec fail-closed, recovery journal and existing owner/channel tests. x86-64 make clean all CC=x86_64-linux-gnu-gcc: PASS (compile-only). Final AArch64 rebuild, test-only broker/owner builds, CP-037-aware checker, shell syntax and git diff --check: PASS.
- Limits: the QEMU test bypasses only the outer KVM/Firecracker/jailer probe and is not a production-capable or hardware-attested runtime. The normal production broker is built but the actual daemon e2e uses the ARCUM_TEST_HOOKS binary. The owner test code keeps one process/channel for post-arm PUT/GET due the intentional in-kernel getattr guard on launching a new same-guest process. Full outer-host attestation, normal KVM/Firecracker/jailer environment, recovery wiring, measured-exec bprm enforcement, durable lease lifecycle and independent review remain open.

## ZH-T063 — broker recovery journal + BPF generation gate — 2026-12-19

- Production broker reads seal-recovery.log after acquiring its singleton lock and before creating/listening on the broker socket. Clean/RECOVERED state begins a new PREPARING generation. Interrupted PREPARING/ARMING/ARMED state remains pending until a fresh signed owner lease closes the old generation. Corrupt/unsafe/truncated journal and overflow fail before listener creation.
- Added owner-thread-only arcum_seal_set_group_generation(), which updates the BPF group-budget record and in-memory task generation together before supervisor enrolment. Broker lease authority starts from the journal's prior generation; new owner lease generation is the next durable seal generation.
- After owner proof, broker records prior generation RECOVERED, begins new PREPARING, persists ARMING, promotes TASK_STORAGE, arms BPF, applies AppArmor/Landlock/seccomp, then persists ARMED before owner commands/key release.
- AppArmor grants file-lock (k) permission only beneath /run/** so the broker can flock/fsync its recovery journal.
- QEMU evidence: three clean generation-1 boots passed; three seeded interrupted ARMED generation-1 boots required owner-signed generation 2 and passed recovery to ARMED generation 2; one corrupt-journal boot failed before broker socket creation. All successful owner sessions reached KEY_HELD and same-channel authenticated PUT/GET. No kernel panic/BUG/workqueue warnings.
- The interrupted test seeds a valid ARMED journal fixture; it does not yet physically power-cut/reboot a live VM. The local file is not a host-root-proof anti-rollback anchor. Durable lease reconnect generation, expiry/revocation, owner-death cleanup and a real power-loss matrix remain open.

## ZH-T064 — consolidated integration validation — 2026-12-20

- Merged CP-040/041/042/043/044 feature ancestry and Mini Horizon V2 recovery commit 4b695ca into a dedicated consolidation branch, then merged PR #1 into `integration/mini-horizon-v2-import`. GitHub reports merge commit 26c3e56af07c4b233a64a7a8ac08ae3bf5849ee9 and tree 991c0e882988961586d7731b8adeaad38013f05a. `main` remained unchanged.
- Combined Mini Horizon V2 CI: `bash components/mini-horizon/ci/check.sh` PASS (Rust fmt, strict Clippy, all Rust tests, client-template tests, SSDB restart-check verifier tests and offline release build).
- Combined Zero Core portable suite: `make -C zero-core -j2 test-portable` PASS.
- Combined x86-64 compile-only build: `make -C zero-core -j2 BIN=bin-x86 CC=x86_64-linux-gnu-gcc all` PASS.
- `python3 zero-core/scripts/check-bpf-command-custody.py`: PASS. `git diff --check`: PASS.
- This validates the combined source tree only. It does not close physical power-loss, trusted anti-rollback, production KVM/Firecracker/jailer, lease lifecycle, native x86 hardware, wider namespace/task teardown, hardware attestation or independent kernel/BPF review.

## ZH-T065 — owner channel revocation and held-key inactivity lease — 2026-12-20

- Added a monotonic 300-second inactivity lease for the held DEK, generation-checked refresh/revoke and strict expiry arithmetic; explicit owner-authenticated LOCK clears the DEK and leaves BPF sealed.
- Production broker revokes the authenticated per-socket supervisor session on channel close while retaining the highest generation as replay floor. The handshake test proves the revoked generation cannot replay and a fresh higher generation is accepted.
- Broker/owner binaries and key-lease test compile. Owner key-lease unit tests pass; supervisor lease handshake integration passes. BPF command-custody checker and runner shell syntax pass.
- Three fresh Oracle 7.0.0-1017 AArch64 QEMU TCG guest runs pass signed-manifest enrollment, actual broker/owner authentication, same-channel PUT/GET and same-channel LOCK. The guest checks final broker state GATED, key_held=0, seal=sealed, and both explicit LOCK and channel-close audit events.
- Evidence: docs/OWNER-KEY-LEASE-LIFECYCLE.md; zero-core/tests/results/oracle-1017-zh047-owner-key-lease-run-{1,2,3}.serial.log.gz; zero-core/tests/results/oracle-1017-zh047-owner-key-lease-input-sha256.txt.
- Limits: the five-minute real-time expiry uses deterministic monotonic unit tests rather than a five-minute guest wait. The frozen kernel TASK_STORAGE supervisor admission record is not dynamically revoked/expired by this change; already admitted descendants remain outside this CP's dynamic lease guarantee. No host-root antirollback, power-loss, production KVM/Firecracker/jailer or hardware-attestation claim is made.
- Final post-review validation: make -C zero-core -j2 all PASS; make -C zero-core -j2 test-portable PASS; make -C zero-core -j2 BIN=bin-x86 CC=x86_64-linux-gnu-gcc all PASS (compile-only); final broker/owner LOCK QEMU matrix 3/3 fresh boots PASS.

## ZH-T066 — final integration ancestry audit — 2026-12-20

- Fetched all remote refs and checked every local and remote development branch tip with \`git merge-base --is-ancestor <branch> origin/integration/mini-horizon-v2-import\`; local unmerged count 0, remote unmerged count 0. The landing branch and intentionally separate \`main\` were excluded from development-branch counting.
- GitHub open pull request list: empty. PR #1–#4 are all merged.
- Shared checkout \`/data/zero-horizon\` fast-forwarded to integration HEAD 2f2578b7e1651e9da378d7a10519dd7579742716, tree 3a64e5c7fba3bc9d802f8d54999cd9362d2a9b2f; worktree clean.
- \`main\` remains at d8f43d5f00157c16cd6628e6dc52bdfe824e0c47, tree 377d168314969a819d2d204f969b22785f1a7229.
- Integration completeness does not close the remaining production security gates, especially dynamic BPF TASK_STORAGE lease revocation, trusted anti-rollback, physical power-loss and production outer-runtime qualification.

## ZH-T067 — current merged-workspace replan and validation — 2026-12-20

- Re-read the merged MILESTONES register, current Zero Core security contracts, ADR-0001, Mini Horizon V2 roadmap, V2 pilot/release acceptance and current component source.
- Re-ran components/mini-horizon/ci/check.sh on the merged workspace with Rust/Cargo 1.85.0: 151 Rust tests passed, 1 ignored; 12 template tests and 8 SSDB restart-evidence verifier tests passed; format, strict Clippy and optimized locked offline release passed.
- Confirmed Zero Core CP-047 implementation/evidence remains the latest security source slice: all build/portable tests and x86 compile passed; 3/3 fresh AArch64 QEMU TCG LOCK boots pass. CP-048/049 changes are documentation/status only.
- Reconciled prior provider and SSDB evidence: Bubblewrap/isolated-peer and disposable live SSDB fixture passes exist on eligible local Linux; this does not close production provider activation, designated-host confinement, canonical witness custody or managed V2/SSDB restart.
- Updated top-level remaining-work plan and milestone states. ZH-015 remains PARTIAL; ZH-004 is BLOCKED; ADR-0001 remains PROPOSED. No source-security milestone was closed.


## ZH-T068 — signed supervisor expiry and absolute receive deadline — 2026-12-20

- Owner-signed supervisor session transcript v2 binds a fixed 24-hour TTL. Broker derives an overflow-checked CLOCK_MONOTONIC deadline after signature verification and passes it to TASK_STORAGE supervisor admission.
- TASK_STORAGE is 48-byte BTF described. BPF task_alloc checks bpf_ktime_get_ns() against the parent expiry, refreshes TASK_STORAGE after the helper invalidates map-value pointers, verifies the exact deadline and inherits it into child workload records.
- Broker checks lease validity around command handling and uses an absolute-deadline AF_UNIX encrypted-frame reader for both idle and partial frames. Idle expired reads fail immediately; partial input cannot extend the frame deadline.
- Portable suite, supervisor lease unit/handshake boundary tests, channel-socket deadline tests, broker/owner builds, guest builds and production BPF custody checker: PASS.
- Final AArch64 QEMU TCG guest matrix: full-seal-init 3/3; arm-success 3/3; lease-expiry 3/3; signed-manifest broker/owner 3/3. Every broker/owner run also passed same-channel post-LOCK PUT denial and ended GATED/sealed/key_held=0.
- Evidence: zero-core/tests/results/zh053-supervisor-lease-expiry-20261220/.
- Limits: only new child/task creation is denied after fixed expiry. Existing descendants are not proactively killed/reaped; no lease renewal or dynamic frozen TASK_STORAGE revocation. Host anti-rollback, physical power-loss, normal outer runtime, native x86 and independent review remain open.


## ZH-T069 — known-descendant teardown after supervisor expiry — 2026-12-20

- Extended the CP-053 task_alloc expiry guest with an already-running workload kept alive across the 2-second test TTL.
- After expiry the workload remains responsive, nested spawn is denied and the expired supervisor cannot create another child.
- Exact enrolled owner SIGKILLs the known workload PID; the existing task_kill owner gate permits it and the supervisor successfully reaps the child. Owner then SIGKILLs the still-live expired supervisor and verifies WIFSIGNALED/SIGKILL.
- Runner now requires the distinct ZH054_OWNER_DESCENDANT_TEARDOWN_PASS marker.
- Three fresh AArch64 QEMU TCG boots: PASS 3/3. Evidence: zero-core/tests/results/zh054-owner-descendant-teardown-20261220/final/.
- Limit: known-PID manual teardown only. No automatic descendant discovery/reaping, no group-wide drain, and no task-exit/PID-reuse concurrency qualification. ZH-015 remains PARTIAL.


## ZH-T070 — automatic protected-group revocation — 2026-12-20

- Added two pinned BPF task iterators using the target kernel's bpf_iter_task BTF function. The admission-revoke pass matches exact group ID/generation/policy and marks active supervisor TASK_STORAGE lifecycle REVOKED. The kill pass discovers matching supervisor/workload task records and SIGKILLs through bpf_task_acquire + bpf_send_signal_task + bpf_task_release, avoiding numeric PID reuse.
- Wired the owner-only reaper into the fixed supervisor expiry path and authenticated LOCK/channel-close session teardown. BPF seccomp syscall policy allows only BPF_MAP_LOOKUP_ELEM and BPF_ITER_CREATE; the BPF LSM command hook independently applies exact owner pid_tgid authorization. Broker reaper failure uses halt_now for explicit secret-page cleansing; broker-as-supervisor retires only after the LOCK key wipe, final GATED receipt and group audit.
- The guest sets PR_SET_CHILD_SUBREAPER and waits for both its known supervisor and workload to exit after the reaper signals them. It verifies pre-deadline refusal, automatic two-pass revoke and the ZH055_AUTO_GROUP_TEARDOWN_PASS marker. The signed broker/owner runner requires group-revoke audit and broker self-retirement markers; same-channel post-LOCK denial remains required.
- Final AArch64 Oracle 7.0.0-1017 QEMU TCG matrix: full-seal-init 3/3, two-supervisor arm-success 3/3, lease-expiry/group teardown 3/3, signed-manifest broker/owner LOCK E2E 3/3. Native AArch64 build, portable suite, x86-64 compile-only build, BPF custody checker, runner shell syntax and git diff --check passed before final secret-wipe ordering hardening; final revalidation is run before publication.
- Evidence: zero-core/tests/results/zh055-automatic-group-teardown-20261220/final/ (12 compressed serial logs, two input SHA-256 manifests and SHA256SUMS).
- Limits: two whole-task-list scans, O(system task count); not a bounded group-size reaper. No atomic in-flight task_alloc drain barrier, so concurrent task admission can race revoke/kill. Generic production wait/reap, task_free/exit, PID/TID/namespace, high-fan-in and simultaneous revoke/admission races remain open. Fixed 24-hour lease has no renewal. QEMU TCG is not native x86/ARM hardware or outer-runtime/attestation/power-loss qualification. ZH-015 remains PARTIAL; ZH-004 blocked; ZH-008 blocked; ADR-0001 PROPOSED.


## ZH-CP-064 — broker owner-death reaper-gap negative qualification — 2026-12-20

- Fresh Oracle 7.0.0-1017 AArch64 QEMU TCG owner-death matrix: **3/3 passed as a gap reproduction**. Each boot started a separate broker/owner process, enrolled and authorized one supervisor, armed Zero, then exited the owner.
- At the fixed lease deadline, the surviving supervisor's attempt to fork a new child was denied with EPERM. An already-running workload and its supervisor both remained alive after expiry; the two-pass reaper did not run because its exact owner process had exited.
- The two surviving group members later exited voluntarily so the disposable guest could finish. The guest exit status was 0; this is not evidence of automatic teardown.
- Marker: ZH064_OWNER_DEATH_NO_AUTOREAPER_GAP. Evidence: zero-core/tests/results/cp064-owner-death-reaper-gap-20261220/final/; raw logs, compressed logs and initramfs files all verify against SHA256SUMS.
- Full native make -j2 all: PASS. make -j2 test-portable: PASS. CP056–CP064 BPF source-custody checker: PASS. Guest runner shell syntax, checker Python compilation and git diff --check: PASS.
- Interpretation: fixed expiry closes admission but does not autonomously kill existing members after owner death. An independently authorised Guardian and its failure/restart model are required before ZH-015 can be accepted. This is a release blocker; ZH-015 remains PARTIAL.


## ZH-CP-065 — pre-authorised Guardian owner-loss and lease-expiry teardown — 2026-12-20

- Fresh Oracle 7.0.0-1017 AArch64 QEMU TCG matrix: **3/3 broker-owner-death runs and 3/3 fixed-lease-expiry runs passed**.
- Each test launches the Guardian through exec, registers exact pid_tgid identity before ARM, transfers only the owner pidfd plus five reaper descriptors, and waits for Guardian attachment before sealing.
- Each run denies broker-owner kill(SIGKILL) and pidfd_send_signal(SIGKILL) against Guardian. An unrelated root process inheriting reaper FDs is denied BPF_MAP_LOOKUP_ELEM, BPF_ITER_CREATE and Guardian SIGKILL.
- Owner-death runs observe owner pidfd readability. Lease-expiry runs observe the fixed monotonic deadline while the broker remains alive.
- Every run records 258 bounded iterator callbacks, two exact matches, two accepted SIGKILLs and zero failures; supervisor and workload are wait-reaped; guest exit is 0.
- Evidence and SHA256SUMS: zero-core/tests/results/cp065-guardian-owner-loss-20261220/final/. All copied raw logs, compressed logs, initramfs images and input hash files verify.
- CP056–CP065 BPF source-custody checker: PASS. Full make all and make test-portable: PASS. Guest runner syntax, checker Python compilation and diff check are recorded in CP-065 closeout.
- Boundary: one Guardian only. Guardian crash/restart, redundant peer failover, interrupted reaper recovery after Guardian death and durable anti-rollback remain open. ZH-015 remains PARTIAL.


## ZH-CP-066 — dual-Guardian failover and production broker bootstrap — 2026-12-20

- Fresh Oracle 7.0.0-1017 AArch64 QEMU TCG: **3/3 broker-owner-death, 3/3 fixed-lease-expiry and 3/3 primary-Guardian-crash/standby-takeover boots passed**.
- Both Guardian slots were registered before ARM in every run. The broker owner and an unrelated root process with inherited reaper FDs were denied kill/pidfd_send_signal or BPF lookup/iterator authority against either Guardian.
- Normal primary-trigger paths each report 258 iterator callbacks, two exact matches, two accepted SIGKILLs and zero failures. The primary writes the completion token only after successful revoke; the standby exits without duplicate signalling.
- In primary-crash runs the primary self-terminates before sending the completion token. The standby observes primary pidfd death, runs the 258-callback reaper, signals both protected members with zero failures, and wait-reaps both.
- All nine guests exit 0. Evidence and SHA256SUMS: zero-core/tests/results/cp066-guardian-pair-failover-20261220/final/.
- Production broker Guardian worker/pair bootstrap is integrated after signed owner lease authorization and before ARM. The production broker build, full make all, full make test-portable, CP056–CP066 source-custody checker, runner syntax, checker Python compile and git diff check passed.
- Boundary: production broker live owner-signed-channel daemon/AppArmor/Landlock e2e remains untested. Primary death mid-reaper after partial signal delivery, standby crash, simultaneous dual-Guardian loss, restart/re-enrollment, durable anti-rollback and host reboot remain open. ZH-015 remains PARTIAL.

## ZH-CP-076 — durable terminal dual-Guardian-loss journal (2026-12-21)

- **Implementation:** recovery journal adds `GUARDIAN_LOST=5`, legal only from the exact ARMED generation after both Guardian pidfds are confirmed exited. Broker appends/fsyncs and reopens the record, verifies state/generation/sequence, then invokes the CP-075 emergency reaper. A lost generation cannot resume; recovery requires fresh owner proof and a strictly higher generation.
- **Focused validation:** `arcum-seal-recovery-test`, `arcum-seal-recovery-fault-test`, broker build, CP-056–CP-076 source-custody checker and `make test-portable` passed. The initial missing-prototype warnings were fixed and affected targets rebuilt.
- **Guest validation:** three independent fresh AArch64 Oracle 7.0.0-1017 QEMU TCG boots with `E2E_GUARDIAN_LOSS=both` passed. Each serial log contains durable state=5/generation=1/sequence=4 readback, `matched=1 signaled=1 failed=0 self=1`, `state=HALTED`, `key_held=0` and `ZH075_BROKER_EMERGENCY_REAPER_PASS`. Evidence and hashes: `zero-core/tests/results/cp076-guardian-loss-journal-20261221/final/`.
- **Limits:** test-only outer-runtime bypass; not native hardware/KVM/Firecracker/jailer, x86 host, physical power-loss, provider-root anti-rollback, hardware attestation or post-ARM Guardian restart/re-enrollment. ADR-0001 remains PROPOSED and ZH-015 remains PARTIAL.
- **Verdict:** VALIDATED for this checkpoint's stated AArch64 QEMU TCG acceptance scope only; not production release acceptance.


## ZH-CP-077 — broker startup from terminal Guardian-loss journal (2026-12-21)

- Added `E2E_RECOVERY_SEED=guardian_lost` to the broker-owner guest runner. It seeds a valid journal ending at `GUARDIAN_LOST=5`, generation 1, sequence 4.
- **3/3 fresh AArch64 Oracle 7.0.0-1017 QEMU TCG boots passed.** Each broker detects terminal loss, requires fresh owner proof, closes generation 1, arms generation 2, and verifies `ARMED generation=2 sequence=8` by journal readback. Each run completes owner auth/unlock and same-channel PUT/GET, then reaches HALTED/key_held=0 on channel close.
- Evidence and SHA256SUMS: `zero-core/tests/results/cp077-terminal-loss-recovery-20261221/final/`.
- **Limits:** seeded persisted terminal record, not in-place Guardian restart; old BPF identity maps/links remain frozen. QEMU TCG/test-only outer-runtime bypass only; provider-root anti-rollback, physical power loss, native KVM/Firecracker/jailer, x86 and independent security review remain open.
- **Verdict:** VALIDATED for broker startup recovery from a terminal Guardian-loss journal in the recorded guest environment.


## ZH-CP-078 — namespace clone3 task_alloc denial matrix (2026-12-21)

- Extended the disposable `task_storage_spawn_probe.c` clone3 negative matrix with `CLONE_NEWNS`, `CLONE_NEWCGROUP`, `CLONE_NEWUTS`, `CLONE_NEWIPC`, `CLONE_NEWUSER`, `CLONE_NEWPID`, `CLONE_NEWNET` and `CLONE_NEWTIME`. All are expected to be denied by `bpf_lsm_task_alloc` with EPERM when no spawn permit exists.
- Strict static AArch64 build (`-Wall -Wextra -Werror -static -pthread`) passed; exact 36-command BPF enum source check passed.
- Three independent fresh AArch64 Oracle 7.0.0-1017 QEMU TCG boots passed. Every serial log was individually checked for the guest PASS marker and all eight distinct namespace-denial markers. Previous clone3/fork/vfork/CLONE_THREAD, PID-reuse and concurrent TASK_STORAGE exit/lookup checks ran in the same probe and passed.
- Evidence, exact serial logs and hashes: `integration/zero-process-lifecycle/kernel-probe/results/cp078-namespace-clone3-20261221/`.
- Limits: selected `clone3` namespace flags only; not `unshare`, `setns`, all task creation interfaces or production loader/authority. QEMU TCG only, not native x86/production hardware or hostile-host-root review.
- Verdict: PASS for the selected namespace clone3-denial matrix on the recorded guest.


## ZH-CP-079 — pairwise clone3 namespace denial matrix — 2026-12-21

- Strict static AArch64 probe build: make -C integration/zero-process-lifecycle/kernel-probe clean all and explicit cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -static: PASS.
- BPF UAPI enum custody check: 36 distinct enum bpf_cmd values represented exactly once: PASS.
- Three independent fresh AArch64 Oracle 7.0.0-1017 QEMU TCG guest boots: PASS 3/3. Every boot individually asserts seven CLONE_NEWUSER namespace pairs (NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWPID, NEWNET, NEWTIME) return EPERM from task_alloc, all eight CP-078 individual namespace flags return EPERM, and the probe emits ZH079_NAMESPACE_CLONE3_PAIRS_PASS.
- Existing probe regression matrix also passes in each boot: clone3/fork/vfork/thread behavior, PIDFD reuse/identity, concurrent TASK_STORAGE lookup/exit stress, typed record inheritance, frozen supervisor/group budgets, multi-supervisor overspend prevention and BPF command custody.
- Evidence: integration/zero-process-lifecycle/kernel-probe/results/cp079-namespace-clone3-pairs-20261221/. Raw and gzip logs, per-run probe/kernel/initramfs hashes and SHA256SUMS are retained.
- Limits: disposable AArch64 QEMU TCG prototype only. Does not qualify unshare, setns, all clone flag combinations, production loader/policy, native hardware/KVM/Firecracker/jailer, provider-root anti-rollback or independent review.


## ZH-CP-080 — production namespace-transition denial — 2026-12-21

- Production implementation: seccomp self-filters and injected filters deny unshare(2)/setns(2) with EPERM on x86_64 and AArch64; BPF LSM task_alloc rejects all eight namespace-bearing clone flags from clone_flags before spawn quota checks.
- Enrolled-supervisor positive/negative matrix: legacy clone(CLONE_NEWNS) denied; eight individual clone3 namespace flags and seven CLONE_NEWUSER namespace pairs denied with EPERM; ordinary fork succeeds and is reaped while ordinary spawn quota remains.
- Protected contexts: arming owner, Guardian self-installed filter, and pre-existing foreign process receiving the ptrace-injected filter each deny unshare/setns with EPERM.
- Production guest matrix: Oracle 7.0.0-1017 AArch64 QEMU TCG PASS 3/3; Ubuntu 6.17.0-42 x86_64 QEMU TCG PASS 3/3. All six runs individually checked the CP080 clone flags, CP080 seccomp and CP071 BPF-FD custody markers; no kernel panic/BUG/workqueue warning signatures.
- Build/validation: make -C zero-core -j2 all PASS; native AArch64 guest build PASS; x86_64 cross-build with x86_64-linux-gnu-gcc PASS; python3 zero-core/scripts/check-bpf-command-custody.py PASS; make -C zero-core -j2 test-portable PASS; make -C integration/zero-process-lifecycle clean test PASS; git diff --check PASS.
- Evidence: zero-core/tests/results/cp080-namespace-transition-denial-20261221/ contains six gzip-compressed serial captures, per-architecture kernel/guest/init/initramfs SHA-256 manifests, README and SHA256SUMS. SHA256SUMS verified.
- Limits: QEMU TCG guest qualification only; not native hardware/KVM/Firecracker/jailer, hostile provider-root containment, hypervisor/kernel exploit protection, host reboot/power-loss anti-rollback, attestation, broad distro/kernel matrix or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.


## ZH-T018 — CP-081 exact task-free inventory retirement (2026-12-21)

- **Target:** /data/gpt-zero/zero-horizon-cp081, branch work/cp081-task-free-exit-lifecycle-20261221, based on CP-080 5c7b52c0eaa119f2a00e8e381d45d5c5ce29509d.
- **Behavior:** exact identity publication and retirement for successful workload tasks at task_free; preserves reaper-inflight/test-held progress and retains failed-fork pending-ticket rollback.
- **Implementation:** bounded BPF hash index keyed by (task_struct.pid, task_struct.start_time) and valued with the stable inventory slot. The successful-fork hook publishes the inventory record and identity index before decrementing the admission count. The final-free hook verifies the exact inventory identity before clearing progress, inventory and identity entry.
- **Guest stress:** one CLONE_THREAD TID, 16 sequential process exits, 16 high-fan-in process exits, one concurrently live sibling, then the normal bounded reaper. All 33 exited identities disappear; the live sibling remains; in-flight admission count returns to zero; the reaper signals and wait-reaps the two remaining live records.
- **Exact commands:** make -C zero-core -j2 bin/arcum-bpf-command-policy-guest; BPF_GUEST_MODES=task-free-cleanup BPF_GUEST_RUNS=3 bash zero-core/scripts/run-production-bpf-guest.sh /tmp/zh029-production-bpf-command/Image /tmp/zh029-production-bpf-command/root /tmp/cp081-task-free-cleanup-aarch64-final; X86_QEMU_MODES=task-free-cleanup E2E_RUNS=3 bash zero-core/scripts/run-x86-qemu-runtime-qualification.sh /tmp/zh044-kernel-deb/extracted/boot/vmlinuz-6.17.0-42-generic /tmp/cp081-x86-task-free-final; make -C zero-core -j2 test-portable; make -C integration/zero-process-lifecycle clean test; python3 zero-core/scripts/check-bpf-command-custody.py; python3 integration/zero-process-lifecycle/kernel-probe/check_bpf_command_enum.py --source integration/zero-process-lifecycle/kernel-probe/task_storage_spawn_probe.c.
- **Observed:** native guest build PASS; fresh AArch64 QEMU TCG 3/3 PASS; fresh x86_64 QEMU TCG 3/3 PASS; Zero portable suite PASS; process-lifecycle prototype suite PASS; production BPF source-custody checker PASS including CP-081 assertions; exact BPF UAPI enum check PASS (36 distinct commands); runner shell/Python syntax and git diff --check PASS.
- **Evidence:** zero-core/tests/results/cp081-task-free-exit-lifecycle-20261221/ contains six compressed serial logs, runner-generated input SHA-256 records, README and SHA256SUMS.
- **Verdict:** PASS for the stated successful-workload task-free inventory-retirement guest scope only.
- **Does not prove:** full process-lifecycle closure, supervisor-slot retirement by this hook, reaper race closure for INFLIGHT/test-held states, native hardware/KVM/Firecracker/jailer, real host reboot/power-loss, provider anti-rollback, measured attestation, hostile hypervisor/provider-root resistance, broad ABI coverage or independent kernel/BPF/LSM review.


## ZH-T019 — CP-082 exact supervisor inventory retirement (2026-12-21)

- **Target:** /data/gpt-zero/zero-horizon-cp082; branch work/cp082-supervisor-slot-retirement-20261221; based on CP-081 eb02f0b1e0ffd2a4a11f7fa5ea9bb972775c4313.
- **Behavior:** two independently enrolled supervisor leaders exit; sched_process_exit publishes exact (PID,start_time) identities while TASK_STORAGE is still attached; final task_free retires both distinct reserved supervisor inventory slots and identity-map entries.
- **Implementation:** trusted current-task BPF helper; strict TASK_STORAGE group/generation/policy/role/lifecycle/slot validation; existing independent identity hash; exact inventory revalidation; 18 owned hooks; task_free accepts supervisor and workload roles and preserves in-flight/test-held reaper progress. Test-only identity-map enumeration checks for stale hash entries.
- **Guest stress:** CP-081's one pthread TID, 16 sequential and 16 high-fan-in workload exits are retained; two supervisors occupy distinct upper-half slots; one live sibling stays indexed; owner verifies exactly one identity entry while it lives; bounded group reaper reports three matches/signals and kills both supervisors plus sibling; after waitpid and final task_free, all three inventory entries are absent and identity-map count is zero.
- **Exact AArch64 command:** BPF_GUEST_MODES=supervisor-exit-cleanup BPF_GUEST_RUNS=3 bash zero-core/scripts/run-production-bpf-guest.sh /tmp/zh029-production-bpf-command/Image /tmp/zh029-production-bpf-command/root /tmp/cp082-supervisor-exit-aarch64-dual-final.
- **Exact x86_64 command:** X86_QEMU_MODES=supervisor-exit-cleanup E2E_RUNS=3 bash zero-core/scripts/run-x86-qemu-runtime-qualification.sh /tmp/zh044-kernel-deb/extracted/boot/vmlinuz-6.17.0-42-generic /tmp/cp082-supervisor-exit-x86-dual-final.
- **Observed:** fresh AArch64 Oracle Linux 7.0.0-1017 QEMU TCG 3/3 PASS; fresh x86_64 Ubuntu 6.17.0-42 QEMU TCG 3/3 PASS. Every run verified its CP082 marker and 18-link marker; no kernel panic, BUG or workqueue warning signature.
- **Regression:** full Zero build, portable suite, zero-process-lifecycle suite, source-custody checker including CP081/CP082 assertions, exact 36-command BPF UAPI enum, shell/Python syntax and git diff --check recorded in the final closeout.
- **Evidence:** zero-core/tests/results/cp082-supervisor-slot-retirement-20261221/ contains six compressed serial logs, runner-generated input SHA-256 records, README and SHA256SUMS.
- **Verdict:** PASS for the tested two-supervisor leader exit/final-free inventory retirement scope only.
- **Does not prove:** all task-exit/reaper interleavings, post-ARM Guardian restart/re-enrollment, real host reboot/power-loss, provider anti-rollback, measured attestation, native hardware/KVM/Firecracker/jailer, hostile hypervisor/provider-root resistance or independent kernel/BPF/LSM review.


## CP-083 — authenticated LOCK final-channel negative matrix (2026-12-21)

- **Target:** /data/gpt-zero/zero-horizon-cp083, branch work/cp083-lock-channel-negative-matrix-20261221, based on CP082 d8d4616253436ca6715adde31126d26ee1bc7c2e.
- **Production path:** real signed owner handshake and owner lease; actual production broker test binary with BPF LSM, TASK_STORAGE, AppArmor, Landlock and seccomp setup in the disposable AArch64 QEMU guest.
- **Behavior:** owner receives and exactly validates the authenticated OK state=GATED LOCK receipt, then makes four independent attempts on the same socket/channel: PUT name=after-lock, GET name=after-lock, UNLOCK, and duplicate LOCK. Each channel exchange must fail at transport without returning an authenticated or plaintext response. Even ERR locked is a failure because LOCK is a channel/session boundary, not only a data-key gate.
- **Guest/runner:** E2E_LOCK_AFTER_ROUNDTRIP=1 E2E_RUNS=3 bash zero-core/scripts/run-broker-owner-e2e-guest.sh /tmp/zh029-production-bpf-command/Image /tmp/zh029-production-bpf-command/root /tmp/cp083-lock-aarch64-final.
- **Observed:** fresh Oracle Linux 7.0.0-1017 AArch64 QEMU TCG 3/3 PASS; each run has four per-probe PASS records and ZH083_LOCK_CHANNEL_NEGATIVE_MATRIX_PASS, owner-authenticated key-revoke audit, owner-session-revocation audit, broker self-retirement audit, state=GATED, key_held=0, successful broker wait/exit, the 18-link seal marker and no kernel fault signature.
- **Normal-path regression:** E2E_RUNS=1 bash zero-core/scripts/run-broker-owner-e2e-guest.sh /tmp/zh029-production-bpf-command/Image /tmp/zh029-production-bpf-command/root /tmp/cp083-normal-regression-v2 passed 1/1. Existing signed UNLOCK, same-channel PUT/GET, normal channel-close revocation, HALTED and key wipe remain intact.
- **Build/regression:** full make -C zero-core -j2 all, make -C zero-core -j2 test-portable, make -C integration/zero-process-lifecycle clean test, production source-custody checker with CP081/CP082/CP083 assertions, exact 36-command BPF UAPI enum check, broker/owner guest build, shell/Python syntax, git diff --check and evidence SHA256SUMS: PASS.
- **Evidence:** zero-core/tests/results/cp083-lock-channel-negative-matrix-20261221/ includes three compressed LOCK guest logs, one compressed normal-mode regression log, runner-generated input manifests, README and SHA256SUMS.
- **Verdict:** PASS for the four tested post-receipt same-channel command classes and broker LOCK self-retirement on the stated QEMU TCG guest scope.
- **Does not prove:** LOCK-before-receipt races, receipt loss/partial frame flush, disconnect interleavings, queued/in-flight command ordering, replay/reconnect races, process-crash edges, native hardware/KVM/Firecracker/jailer, provider anti-rollback or independent kernel/BPF/LSM review.


## CP-084 — LOCK receipt-abandonment teardown (2026-12-22)

- **Target:** /data/gpt-zero/zero-horizon-cp084, branch work/cp084-lock-receipt-disconnect-20261221, based on CP083 689895ab00dd493b1060e24e275f3c216e9184f4.
- **Production path:** actual signed owner client and production broker test binary in the disposable Oracle Linux 7.0.0-1017 AArch64 QEMU TCG guest; BPF LSM/TASK_STORAGE, AppArmor, Landlock and seccomp remain active.
- **Behavior:** after authentication, owner lease, UNLOCK and same-channel PUT/GET, owner sends LOCK then abandons the channel before receipt. Test-only FIFO rendezvous is opened by broker only after key-lease revoke, key wipe and GATED persistence and immediately before the GATED reply attempt. The owner opens FIFO, shuts down and closes both socket directions, then writes the release byte. That deterministic ordering forces the broker's receipt-send path to see the disconnected peer.
- **Broker requirement:** final GATED receipt send must fail and log the explicit receipt-delivery failure; failure must not bypass the shared channel-close path. Broker must revoke the owner session and protected group, complete self-retirement and exit zero, preserving state=GATED and key_held=0.
- **Exact guest command:** E2E_LOCK_DROP_RECEIPT=1 E2E_RUNS=3 bash zero-core/scripts/run-broker-owner-e2e-guest.sh /tmp/zh029-production-bpf-command/Image /tmp/zh029-production-bpf-command/root /tmp/cp084-lock-disconnect-aarch64-final-v2.
- **Observed:** three fresh AArch64 QEMU TCG boots PASS 3/3; each log contains ZH084_LOCK_RECEIPT_ABANDONED_PASS, post-GATED disconnect barrier audit, receipt-send failure audit, owner-session-revocation audit, LOCK group self-retirement audit, state=GATED, key_held=0, 18-link marker and no kernel panic/BUG/workqueue warning.
- **Normal-path regression:** E2E_RUNS=1 bash zero-core/scripts/run-broker-owner-e2e-guest.sh /tmp/zh029-production-bpf-command/Image /tmp/zh029-production-bpf-command/root /tmp/cp084-normal-regression-final passed 1/1. Signed UNLOCK, same-channel PUT/GET and normal channel-close/HALTED/key-wipe behavior remain intact.
- **Test containment:** FIFO barrier helper, broker env lookup and owner disconnect mode exist only under ARCUM_TEST_HOOKS; runner requires fresh recovery and no injected Guardian loss; default mode leaves the FIFO unopened and does not change production behavior.
- **Build/regression:** full make -C zero-core -j2 all, make -C zero-core -j2 test-portable, make -C integration/zero-process-lifecycle clean test, source-custody checker including CP081–CP084 assertions, exact 36-command BPF enum, runner shell syntax, Python checker syntax and git diff --check: PASS.
- **Evidence:** zero-core/tests/results/cp084-lock-receipt-disconnect-20261222/ contains three compressed disconnect logs, one compressed normal-mode regression, runner-generated input hashes, README and SHA256SUMS.
- **Verdict:** PASS for the tested authenticated LOCK send followed by peer disconnect before receipt delivery.
- **Does not prove:** partial GATED frame writes, FIN/RST/half-close variants, send/flush ambiguity beyond the forced disconnected-peer failure, peer loss during frame construction, LOCK-before-acceptance, queued/in-flight command ordering, replay/reconnect, process crashes at journal boundaries, real power loss, provider anti-rollback, native hardware/KVM/Firecracker/jailer or independent review.


## CP-085 — partial encrypted LOCK receipt rejection (2026-12-22)

- **Target:** /data/gpt-zero/zero-horizon-cp085, branch work/cp085-partial-lock-receipt-20261222, based on CP084 3bae67f3b884015c8ff8c9551651ab27616e5cd7.
- **Production path:** real signed owner client and production broker test binary in the disposable Oracle Linux 7.0.0-1017 AArch64 QEMU TCG guest; BPF LSM/TASK_STORAGE, AppArmor, Landlock and seccomp remain active.
- **Broker injection:** in ARCUM_TEST_HOOKS only, the GATED reply path uses arcum_channel_seal to create the actual encrypted frame, validates the requested prefix is nonzero and shorter than the complete frame, sends exactly 24 bytes with MSG_NOSIGNAL, destroys the broker channel state and returns failure. This writes 24/44 bytes (13-byte header plus 11 bytes of the encrypted body/tag).
- **Owner acceptance:** after normal authentication/lease and same-session UNLOCK/PUT/GET, owner sends LOCK and invokes arcum_channel_socket_recv. The frame receiver must fail on EOF with an incomplete authenticated frame and destroy owner channel state. A complete frame or retained channel state fails the test.
- **Broker requirement:** after partial send failure, broker records the distinct partial-frame failure, revokes the owner session and protected group, completes reaper/self-retirement, exits zero, preserves state=GATED and key_held=0.
- **Exact guest command:** E2E_LOCK_PARTIAL_RECEIPT=1 E2E_RUNS=3 bash zero-core/scripts/run-broker-owner-e2e-guest.sh /tmp/zh029-production-bpf-command/Image /tmp/zh029-production-bpf-command/root /tmp/cp085-partial-receipt-aarch64-final.
- **Observed:** three fresh AArch64 QEMU TCG boots PASS 3/3; each records 24/44 bytes transmitted, ZH085_LOCK_RECEIPT_PARTIAL_PASS, owner frame rejection/channel destruction, broker partial-receipt failure audit, owner-session revocation, LOCK group self-retirement, state=GATED, key_held=0, 18-link marker and no kernel panic/BUG/workqueue warning.
- **Compatibility regressions:** expanded runner passes 1/1 for default normal UNLOCK/PUT/GET/channel close, CP083 delivered-receipt post-LOCK negative matrix, and CP084 owner disconnect before GATED receipt.
- **Build/regression:** full make -C zero-core -j2 all, make -C zero-core -j2 test-portable, make -C integration/zero-process-lifecycle clean test, source-custody checker through CP085, exact 36-command BPF enum, runner shell/Python syntax and git diff --check: PASS.
- **Evidence:** zero-core/tests/results/cp085-partial-lock-receipt-20261222/ contains three partial-frame logs, three compatibility logs, four input manifests, README and SHA256SUMS.
- **Verdict:** PASS for one deterministic 24/44-byte encrypted GATED receipt cut point on the stated QEMU TCG guest scope.
- **Does not prove:** all other cut points, send-buffer pressure, kernel delivery acknowledgment/flush ambiguity, FIN/RST/half-close variants, LOCK-before-acceptance, queued/in-flight ordering, replay/reconnect, process crashes, power loss, provider anti-rollback, native hardware/runtime or independent review.


## CP-086 — pipelined post-LOCK command closure (2026-12-22)

- **Target:** /data/gpt-zero/zero-horizon-cp086, branch work/cp086-lock-pipelined-command-close-20261222, based on CP085 84f23a599a707d20644aaa36fb2b02c04815b48e.
- **Production path:** real signed owner client and production broker test binary in the disposable Oracle Linux 7.0.0-1017 AArch64 QEMU TCG guest; BPF LSM/TASK_STORAGE, AppArmor, Landlock and seccomp remain active.
- **Owner pipeline:** after signed handshake, owner lease, UNLOCK and same-session PUT/GET, owner sends five complete encrypted frames without receiving any response: LOCK, PUT name=queued-after-lock, GET name=queued-after-lock, UNLOCK and duplicate LOCK.
- **Deterministic barrier:** broker accepts and handles LOCK, revokes key lease, wipes held key and persists GATED, then opens the CP086 test FIFO reader and waits immediately before the final GATED receipt. The owner opens the FIFO writer only after all five encrypted sends complete, then releases the barrier. This makes the four follow-up requests already queued while LOCK is at the broker's post-acceptance/pre-receipt boundary.
- **Acceptance:** owner receives exactly one authenticated OK state=GATED response; a second strict receive must fail/EOF and destroy channel state. Any response to a queued request is a failure. Broker must close the command channel, revoke session/group, self-retire, retain state=GATED and key_held=0.
- **Exact guest command:** E2E_LOCK_PIPELINE=1 E2E_RUNS=3 bash zero-core/scripts/run-broker-owner-e2e-guest.sh /tmp/zh029-production-bpf-command/Image /tmp/zh029-production-bpf-command/root /tmp/cp086-lock-pipeline-aarch64-final.
- **Observed:** three fresh AArch64 QEMU TCG boots PASS 3/3; each has the CP086 broker barrier and release audits, owner one-GATED/then-EOF marker, no queued command response, owner-session revocation, group self-retirement, state=GATED, key_held=0, 18-link seal marker and no kernel panic/BUG/workqueue warning.
- **Compatibility regressions:** expanded runner passes 1/1 each for default signed UNLOCK/PUT/GET/channel-close, CP083 delivered receipt, CP084 receipt abandonment and CP085 24/44-byte partial receipt.
- **Build/regression:** full make -C zero-core -j2 all, make -C zero-core -j2 test-portable, make -C integration/zero-process-lifecycle clean test, source-custody checker through CP086, exact 36-command BPF enum, runner shell/Python syntax and git diff --check: PASS.
- **Evidence:** zero-core/tests/results/cp086-lock-pipelined-command-close-20261222/ has three pipeline logs, four compatibility logs, five input manifests, README and SHA256SUMS.
- **Verdict:** PASS for one authenticated connection with four complete command frames queued after LOCK.
- **Does not prove:** concurrent owner connections, cross-connection order, arbitrary socket queue pressure, other partial-frame cuts, flush/ack ambiguity, FIN/RST/half-close, LOCK-before-acceptance, replay/reconnect, crashes/power loss, anti-rollback, native hardware/runtime or independent review.


## CP-087 — stale BPF pin namespace recovery denial (2026-12-22)

- Target: /data/gpt-zero/zero-horizon-cp087, branch work/cp087-stale-bpf-pin-recovery-denial-20261222, based on CP086 66f3f22977b1c217c85c9f4e7492a76a2dd66da2.
- Production change: arcum_seal_init() now claims /sys/fs/bpf/arcum with exclusive mkdir(0700) before BTF loading or BPF object creation. It verifies directory ownership/mode, bpffs type and emptiness. It refuses every pre-existing path with EEXIST; it does not adopt or delete stale pins.
- Disposable test: root child of PID 1 plus a mode-specific kernel command-line token; create/seed/pin a real BPF map, prove seal init refusal, reopen the exact pin and verify the seeded value survives, then prove an empty pre-existing namespace is rejected.
- Exact guest command: BPF_GUEST_MODES=stale-bpf-pin-recovery BPF_GUEST_RUNS=3 scripts/run-production-bpf-guest.sh /tmp/zh029-production-bpf-command/Image /data/gpt-zero/zero-horizon-cp073/zero-core/tests/results/cp073-signal-accepted-inflight-20261221/final-qualified/guardian-primary-crash-after-signal-run-1/root tests/results/cp087-stale-bpf-pin-recovery-20261222.
- Observed: Oracle Linux 7.0.0-1017 AArch64 QEMU TCG PASS 3/3. Every run reports stale map/value preservation, empty pre-existing namespace rejection, ZH087_STALE_BPF_PIN_RECOVERY_DENIED_PASS and guest exit 0.
- Regression: make -j2 all test-portable PASS; make -C integration/zero-process-lifecycle clean test PASS; exact 36-command bpf_cmd UAPI enum check PASS; CP056–CP087 production source-custody checker PASS; runner shell syntax, Python checker compilation and git diff --check PASS.
- Evidence: zero-core/tests/results/cp087-stale-bpf-pin-recovery-20261222/ contains three compressed serial logs, three generated initramfs inputs, the runner hash manifest, README and SHA256SUMS.
- Verdict: PASS for same-boot refusal of a pre-existing bpffs namespace in the stated AArch64 QEMU TCG scope.
- Does not prove: persisted/custom bpffs behavior across reboot, BPF map/link reconstruction, Guardian restart/re-enrollment, provider anti-rollback, physical power loss, native hardware/KVM/Firecracker/jailer, x86-64 runtime qualification for CP087, wider OS/kernel coverage or independent kernel/BPF/LSM review. Automatic stale-object cleanup is intentionally not implemented. ZH-015 and overall Zero Horizon remain PARTIAL.


## ZH-T071 — CP088 complete authenticated LOCK receipt truncation-prefix matrix (2026-12-22)

- **Target:** era host; zero-horizon feature branch; implementation commit 4a4e87635b41c83030459b941e7efb619f6f4f98.
- **Method:** make -C zero-core -j2 all test-portable; make -C integration/zero-process-lifecycle clean test; exact 36-command BPF UAPI enum check.
- **Observed:** the 44-byte authenticated GATED frame was truncated at every prefix from 0 through 43 bytes on a fresh AF_UNIX channel pair. All 44 receive attempts failed, cleared receiver channel state and returned zero plaintext bytes. Full Zero Core and lifecycle suites exited 0.
- **Verdict:** PASS for portable transport-level incomplete-frame rejection.
- **Does not prove:** full production broker/owner teardown at every non-empty cut point, socket backpressure/flush ambiguity, hardware, reboot or release readiness.
- **Evidence:** zero-core/tests/results/cp088-lock-receipt-prefix-matrix-20261222/.

## ZH-T072 — Mini Horizon full CI on CP088 workspace (2026-12-22)

- **Target:** era host; components/mini-horizon in the CP088 workspace.
- **Method:** sh ci/check.sh.
- **Observed:** exit 0 in 91.69 seconds. Rust unit/integration and doctest suites passed (one existing test remains ignored); Python helper suites reported 12 and 8 tests passed; optimized release build completed.
- **Verdict:** PASS for the Mini Horizon component local CI/build/test contract.
- **Does not prove:** protected Zero-managed process composition, canonical SSDB/Auth/AMF integration, production provider isolation, Terminal V4 pilot or production release.


## ZH-T073 — CP089 concurrent recovery generation serialization (2026-12-22)

- **Target:** era host; zero-horizon CP089 feature branch.
- **Method:** make -C zero-core -j2 all test-portable; make -C integration/zero-process-lifecycle clean test; exact 36-command BPF UAPI enum check.
- **Observed:** five rounds of 16 independent processes each competed to begin the same next journal generation. Exactly one append succeeded per round; 75 losing attempts returned the expected EINVAL transition conflict. The resulting journal read back PREPARING/generation 2/sequence 5 and advanced through ARMING and ARMED.
- **Verdict:** PASS for local process-level journal transition serialization.
- **Does not prove:** an independent anti-rollback trust anchor, host-root-resistant rollback protection, power-loss or reboot durability, production host qualification or independent security review.
- **Evidence:** zero-core/tests/results/cp089-recovery-generation-concurrency-20261222/.

## ZH-T074 — CP090 generated Python checked-add transport (2026-12-22)

- **Target:** era host; components/mini-horizon in the CP090 workspace.
- **Method:** generate a Python client app with tools/create_client_app.py; run compileall; run python3 -W error::ResourceWarning -m unittest discover -s tests -v; run sh ci/check.sh.
- **Observed:** generator produced 10 files; generated app compiled; 19 Python tests passed, 0 failed. Tests include exact request/reply bytes, every incomplete 24-byte reply prefix, peer credential mismatch, wrong tag/request ID, trailing data, numeric bounds, expiry and slow-drip absolute deadline. Full Mini Horizon CI exited 0; Rust suites, Python helpers, formatting/lint and optimized release build passed. One existing recovered-client-process test remains ignored.
- **Verdict:** PASS for the narrow generated Python checked-add pilot transport and recorded Mini Horizon component CI.
- **Does not prove:** general Python V2 typed capabilities, app identity, tenant authority, grants, provider execution, authenticated app IPC, Zero-managed process composition or production readiness.
- **Evidence:** components/mini-horizon/docs/build-log/cp090-python-checked-add-transport-20261222/.


## ZH-T075 — CP091 stale reaper-progress slot reset on task admission (2026-12-22)

- **Target:** era host; work/cp091-reset-reaper-progress-on-admission-20261222.
- **Method:** seed workload inventory slot 63 as ACCEPTED before the first supervisor fork; run the CP091 production BPF guest in fresh AArch64 QEMU TCG boots; run full Zero Core portable and native lifecycle suites, 10 extra lifecycle repeats, exact BPF UAPI enum, source-custody checks and Mini Horizon full CI.
- **Observed:** CP090 baseline leaves the newly allocated slot 63 at ACCEPTED (negative capture). With CP091, the sleepable task_alloc hook resets it to UNTOUCHED before child creation. Three fresh guest boots each crash the primary Guardian after ARM; the standby reaper reports two exact matches/signals and reaps the supervisor and new workload. All 3/3 boots emit ZH091_NEW_WORKLOAD_PROGRESS_RESET_PASS. The full regression suites pass; native lifecycle suite passes plus 10 repeats.
- **Verdict:** PASS for stale slot-progress reset and standby Guardian teardown in the stated AArch64 QEMU TCG scenario.
- **Does not prove:** true slot reuse across host reboot, BPF map/link reconstruction, provider anti-rollback, power-loss durability, native hardware/KVM/Firecracker/jailer or independent review.
- **Evidence:** zero-core/tests/results/cp091-reaper-progress-reset-20261222/.


## ZH-T076 — CP092 generated Python / Rust peer interoperability (2026-12-22)

- **Target:** era host; components/mini-horizon in work/cp092-python-rust-pilot-interoperability-20261222.
- **Method:** python3 ci/check-python-rust-pilot-interop.py; sh ci/check.sh.
- **Observed:** the generated Python app connected to a separate Rust peer process over AF_UNIX. The Rust side verified the Python process with SO_PEERCRED and used linux_peer::receive_pilot_request plus CheckedAddReply::encode; the Python side verified the Rust process PID/UID/GID and received the correlated result 46 for 6+40, then EOF. Full Mini Horizon CI exited 0, including format, strict Clippy, Rust tests, Python tests, interop, SSDB verifier and optimized release build.
- **Verdict:** PASS for cross-process pilot protocol interoperability.
- **Does not prove:** production host service, installed app authentication, tenant/member/device authority, grants, provider execution, Zero protected process composition, Terminal pilot or production release.
- **Evidence:** components/mini-horizon/docs/build-log/cp092-python-rust-pilot-interop-20261222/.


## ZH-T077 — CP093 admission-ticket ordering for progress reset (2026-12-22)

- **Target:** era host; work/cp093-admission-ticket-covers-progress-reset-20261222.
- **Method:** static production source-custody ordering check; three fresh Guardian-backed AArch64 QEMU TCG runs with slot 63 pre-seeded as ACCEPTED; full Zero Core portable suite; native lifecycle suite plus 10 repeats; exact BPF UAPI enum; Mini Horizon full CI.
- **Observed:** source and checker place progress lookup/reset after successful in-flight CAS and before child TASK_STORAGE publication; lookup failure branches through the admission ticket-release path. Three fresh guest runs reset slot 63, then primary-Guardian loss triggered standby reaping of both protected members. Full suites passed.
- **Verdict:** PASS for post-CAS reset ordering, ticket-release source contract and Guardian-backed stale-slot guest behavior.
- **Does not prove:** a dedicated Guardian-close-during-reset userfaultfd interleaving. The legacy held-fork fixture lacks the current Guardian pair and was not bypassed. Real reboot, anti-rollback, power loss, native hardware or independent review are also not proven.
- **Evidence:** zero-core/tests/results/cp093-admission-ticket-progress-reset-20261222/.


## ZH-T078 — CP094 direct Guardian close during progress reset (2026-12-22)

- **Target:** era host; work/cp094-guardian-close-during-reset-20261222.
- **Method:** three fresh AArch64 QEMU TCG boots using the guardian-held-fork-progress-reset-race mode; seed slot 63 ACCEPTED; stall the real supervisor fork in task_alloc after its admission CAS; register/attach both Guardians and ARM before triggering primary Guardian revoke; inspect admission/progress before UFFD release; run full Zero Core/portable, native lifecycle plus 10 repeats, BPF UAPI/source custody and Mini Horizon CI.
- **Observed:** all 3/3 runs show the primary Guardian closing admission while one ticket remains in flight and slot 63 stays ACCEPTED. After UFFD release, task_alloc publishes and releases the ticket; drain reaches CLOSED/in_flight=0; Guardian reaper scans 258 callbacks and reports 2 matches, 2 signalled, 0 failed; supervisor and workload are both reaped.
- **Verdict:** PASS for the exact close-during-progress-reset race in the stated AArch64 QEMU TCG scope.
- **Does not prove:** native KVM (host has no /dev/kvm), TPM/hardware anti-rollback (no TPM device), actual reboot/power-loss, provider snapshot rollback resistance or independent review.
- **Evidence:** zero-core/tests/results/cp094-guardian-close-during-reset-20261222/.


## ZH-T079 — CP095 persistent guest reboot and broker recovery (2026-12-22)

- **Target:** era host; work/cp095-persistent-guest-reboot-recovery-20261222.
- **Method:** E2E_REBOOT_CYCLE=1 E2E_RUNS=3 with the actual broker/owner test fixture, a persistent ext4 virtio disk, QEMU TCG, fresh initramfs on each guest kernel boot; then full Zero Core/native lifecycle and Mini Horizon CI.
- **Observed:** 3/3 independent disks each survived a guest kernel reboot in the same QEMU process. Boot 1 durably recorded state 5 / generation 1 / sequence 4 after dual-Guardian loss. Boot 2 reused the owner keys and encrypted volume, loaded 18 fresh BPF hooks, registered both Guardians, accepted fresh owner proof, closed generation 1 and durably armed generation 2 / sequence 8. Each ext4 disk was clean after shutdown. Full Zero Core, native lifecycle 13 scenarios plus 10 repeats, BPF UAPI/custody and Mini Horizon CI passed.
- **Verdict:** PASS for persistent guest-kernel reboot recovery in the stated QEMU TCG and broker-test scope.
- **Does not prove:** physical power removal, host reboot, controller write-cache loss, provider snapshot anti-rollback, hardware TPM/KVM, nested Firecracker/jailer production flow or independent security review.
- **Evidence:** zero-core/tests/results/cp095-persistent-guest-reboot-recovery-20261222/.


## ZH-T080 — CP096 full broker/owner LOCK receipt-prefix matrix (2026-12-22)

- **Target:** era host; `work/cp096-full-lock-receipt-prefix-e2e-20261222`; AArch64 Oracle 7.0.0-1017 kernel under QEMU TCG.
- **Method:** 43 independent fresh broker/owner guest runs. For each N=1..43, normally seal the 44-byte authenticated GATED receipt, transmit exactly N bytes, require owner strict receive rejection and channel clearing, then verify broker session/group revoke, durable GATED, key wipe and self-retirement.
- **Observed:** combined acceptance scan passed 43/43 logs. Every run confirms the exact selected prefix and 44-byte complete frame; post-BPF readiness (18 links + listening marker); owner rejection; receipt failure followed by revoke; owner lease revocation; broker self-retirement; `state=GATED`; `key_held=0`.
- **Verdict:** PASS for all 43 non-empty incomplete-prefix cuts in this broker/owner guest scope.
- **Does not prove:** socket backpressure/flush acknowledgment, all FIN/RST/half-close, multiple simultaneous connections/reconnect/replay, real host reboot/power-loss, anti-rollback, native KVM/Firecracker/jailer or independent review.
- **Evidence:** `zero-core/tests/results/cp096-lock-receipt-prefix-e2e-20261222/`.

## ZH-T081 — CP097 current-source x86_64 QEMU TCG regression (2026-12-22)

- **Target:** era host; Ubuntu 6.17.0-42 x86_64 guest kernel under QEMU TCG.
- **Method:** `E2E_RUNS=3 zero-core/scripts/run-x86-qemu-runtime-qualification.sh`; default modes are full-seal-init and Guardian-backed task-free-cleanup; cleanup acceptance requires both CP081 and CP082 markers.
- **Observed:** full seal/BPF initialization 3/3; CP081/082 task-free workload+supervisor retirement 3/3. Each cleanup log contains `ZH081_X86_64_TASK_FREE_INVENTORY_CLEANUP_PASS` and `ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS`.
- **Verdict:** PASS for the recorded x86_64 guest scenarios.
- **Does not prove:** native x86 hardware/KVM, broad kernel/distro matrix, provider containment, physical power-loss, anti-rollback or independent kernel/BPF review.
- **Evidence:** `zero-core/tests/results/cp097-x86-current-source-20261222/`.

## ZH-T082 — CP098 native lifecycle test-race fix and regression (2026-12-22)

- **Target:** era host; native `integration/zero-process-lifecycle` suite.
- **Method:** update the two-phase group-commit test to wait for both pidfds to report natural process exit after marker publication before orderly shutdown; clean rebuild/test; 25 repeat runs; Zero Core full/portable, exact 36-command BPF enum, source custody, Mini Horizon full CI and dedicated recovered-client-process runner.
- **Observed:** clean lifecycle suite passed all 13 scenarios; 25/25 repeats passed. Zero Core and BPF checks passed. Mini Horizon CI passed 151 Rust tests (one standard-suite ignored test), 12 Python client-template tests, 8 SSDB verifier tests, format, strict Clippy and optimized release. Dedicated `ci/check-recovered-client-processes.sh` ran the ignored-by-default separate-process test and passed 1/1. Python/Rust AF_UNIX peer interop passed.
- **Verdict:** PASS for test-fixture exit synchronization and the recorded local regression suites; production lifecycle source unchanged.
- **Does not prove:** production process supervisor integration, Zero-managed Mini Horizon composition, canonical external services, provider isolation or product release.
- **Evidence:** `integration/zero-process-lifecycle/results/cp098-exit-status-race-regression-20261222/`.


## ZH-T083 — CP099 abrupt QEMU-process crash and persistent journal recovery (2026-12-22)

- **Target:** era host; AArch64 Oracle 7.0.0-1017 guest kernel under QEMU TCG; three independent 128 MiB ext4 virtio disks.
- **Method:** run the actual broker/owner dual-Guardian-loss path; wait for fsync/readback of terminal `GUARDIAN_LOST` state 5 / generation 1 / sequence 4 and persisted owner-key/volume fingerprints; host sends SIGKILL to the entire first QEMU process; launch a fresh QEMU process with the same disk; verify ext4 recovery, exact fingerprints, fresh BPF/Guardian state, fresh owner proof and generation-2 ARMED journal.
- **Observed:** 3/3 cycles passed. Every first QEMU process was killed with exit 137 after the durable cut-point. Each second boot reported ext4 journal recovery, byte-identical owner keys and encrypted volume, terminal journal recovery, fresh owner proof, 18 newly loaded BPF links, two new Guardian registrations and `ARMED generation=2 sequence=8 readback=verified`. No guest `Restarting system` marker occurred. CP095 guest-kernel reboot compatibility passed 1/1 after the shared runner change.
- **Verdict:** PASS for abrupt QEMU-process crash/restart recovery from the same persistent guest disk in the recorded TCG scenario.
- **Does not prove:** physical power removal, host reboot, controller write-cache loss, malicious provider snapshot rollback, hardware monotonic anti-rollback, native KVM/Firecracker/jailer, or independent kernel/BPF/LSM review.
- **Evidence:** `zero-core/tests/results/cp099-qemu-process-crash-recovery-20261222/`.


## ZH-T084 — CP100 task-free identity retirement at full workload capacity (2026-12-22)

- **Target:** era host; AArch64 Oracle 7.0.0-1017 and x86_64 Ubuntu 6.17.0-42 guest kernels under QEMU TCG.
- **Method:** run CP081 baseline `task-free-cleanup` and new `task-free-capacity-cleanup` modes three times on each architecture. In CP100, create 63 pipe-held children plus one live sibling from a fresh scenario with no earlier workload forks; owner must inspect the full inventory and identity map before authorizing the children to exit; verify task_free cleanup, active sibling preservation, Guardian reaping and CP082 supervisor-slot retirement.
- **Observed:** 12/12 boots passed. AArch64 baseline 3/3 and capacity 3/3; x86_64 baseline 3/3 and capacity 3/3. All six capacity boots emitted exact 64-slot/64-identity pre-release evidence, retired all 63 child identities, preserved one live sibling and completed CP082 supervisor retirement. A combined independent log scan rechecked all 12 logs.
- **Verdict:** PASS for the bounded full-capacity task_free scenario on both QEMU TCG guest architectures.
- **Does not prove:** native x86 hardware/KVM, every task_free/reaper/TID/namespace race, physical power-loss, anti-rollback or independent kernel/BPF/LSM review.
- **Evidence:** `zero-core/tests/results/cp100-task-free-at-64-workload-capacity-20261222/`.


## ZH-T085 — CP101 full-capacity Guardian reaper followed by task_free retirement (2026-12-22)

- **Target:** era host; AArch64 Oracle 7.0.0-1017 and x86_64 Ubuntu 6.17.0-42 guest kernels under QEMU TCG.
- **Method:** three fresh guest boots per architecture. At full 64-workload occupancy, a real primary/standby Guardian pair attaches before ARM. The owner triggers the primary Guardian's production `arcum_seal_revoke_group_now()` while 63 held child workloads, one live sibling and two supervisors remain in the protected group. Verify reaper statistics and standby completion-token exit; after Guardian completion, the owner wait-reaps the protected PIDs and confirms task_free/supervisor retirement and empty final maps.
- **Observed:** 6/6 boots passed. Each reaper scan reports 258 iterator callbacks, 66 matches, 66 signalled, zero failures while the group is live. Both Guardians exit cleanly after the standby receives the completion token. The owner then wait-reaps all protected PIDs; all 64 workload entries and both supervisor identities are retired, and CP082/CP101 markers appear in every log. Zero Core full/portable, native lifecycle clean test, exact 36-command BPF UAPI enum and source-custody checks passed.
- **Verdict:** PASS for the bounded full-capacity Guardian reaper scenario followed by exact task_free retirement on both QEMU TCG guest architectures. It is not an in-iterator task_free deletion race test.
- **Does not prove:** every possible BPF iterator/delete interleaving, complete task lifecycle race space, native hardware/KVM, physical power-loss, provider-root anti-rollback or independent kernel/BPF/LSM review.
- **Evidence:** `zero-core/tests/results/cp101-task-free-during-guardian-reaper-20261222/`.


## ZH-T086 — CP102 full-capacity primary interruption and standby takeover (2026-12-22)

- **Target:** era host; AArch64 Oracle 7.0.0-1017 and x86_64 Ubuntu 6.17.0-42 guest kernels under QEMU TCG.
- **Method:** three fresh guest boots per architecture. Before ARM, create 63 held child workloads plus one live sibling, verify all 64 workload identities, and seed one exact task slot `INFLIGHT|TEST_HOLD`. After ARM, allow the primary Guardian to run the production bounded reaper, stop only after the signal helper accepts SIGKILL but before `ACCEPTED` persistence, kill the primary, and require the standby to resume the same slot and complete the full group.
- **Observed:** 6/6 boots passed. Each primary reports 66 matched, 65 signalled and one deliberate `INFLIGHT` interruption; each standby detects primary pidfd death, persists `ACCEPTED` for the interrupted slot and completes 66/66 with zero failures. All 64 workloads and both supervisors are wait-reaped; inventory/identity state is empty and admission remains closed with no in-flight tickets.
- **Verdict:** PASS for this bounded full-capacity primary-crash/standby-takeover scenario on both QEMU TCG guest architectures.
- **Does not prove:** every possible BPF iterator/delete interleaving, complete task lifecycle race space, native hardware/KVM, physical power-loss, provider-root anti-rollback or independent kernel/BPF/LSM review.
- **Evidence:** `zero-core/tests/results/cp102-full-capacity-inflight-primary-failover-20261222/`.


## ZH-T087 — CP103/CP104 LOCK receipt FIN half-close and abortive AF_UNIX close (2026-12-22)

- **Target:** era host; AArch64 Oracle 7.0.0-1017 kernel under QEMU TCG; actual test broker and signed owner over AF_UNIX streams.
- **CP103 method:** complete owner authentication and same-channel I/O; send encrypted LOCK; call `shutdown(fd, SHUT_WR)` while retaining the read side; receive and validate exact encrypted `OK state=GATED\n`; require raw receive to return EOF after the single receipt.
- **CP103 observed:** 3/3 fresh guest boots pass. Every log records FIN, exact GATED receipt, EOF, owner-session revocation, group revoke/self-retirement, `state=GATED` and `key_held=0`.
- **CP104 method:** send encrypted LOCK; synchronize at the broker FIFO barrier after key wipe/GATED persistence but before final receipt send; set `SO_LINGER={1,0}` and close the AF_UNIX stream; release broker barrier; require send failure and full common teardown.
- **CP104 observed:** 3/3 fresh guest boots pass. With the final audit label, each broker records the CP104 peer-abort marker, receipt send failure with `EPIPE` (`errno=32`), owner-session revocation, protected-group teardown/self-retirement, `state=GATED`, and `key_held=0`; broker exits successfully.
- **Verdict:** PASS for these two specific AF_UNIX transport cases. This is not TCP FIN or TCP RST qualification.
- **Does not prove:** arbitrary send-buffer backpressure/flush acknowledgment, TCP reset semantics, multiple concurrent authenticated connections, reconnect/replay, all journal crash boundaries, hardware power-loss, anti-rollback or independent security review.
- **Evidence:** `zero-core/tests/results/cp103-104-lock-fin-abortive-close-20261222/`.


## ZH-T088 — CP105 incomplete pre-auth handshake idle timeout and listener recovery (2026-12-22)

- **Target:** era host; AArch64 Oracle 7.0.0-1017 kernel under QEMU TCG; actual broker/owner AF_UNIX listener.
- **Method:** the owner opens a real broker connection, sends only the initial one-byte `A` handshake magic, remains open for seven seconds, then performs a new valid signed owner connection on the same listener.
- **Observed:** 3/3 fresh guest boots passed. Each broker logs `pre-auth owner handshake failed errno=110` (`ETIMEDOUT`) at the absolute five-second handshake deadline, then accepts the subsequent valid owner lease. SESSION/UNLOCK and same-channel PUT/GET succeed; owner-session revocation, `state=HALTED` and `key_held=0` are verified.
- **Verdict:** PASS for idle-prefix absolute deadline and subsequent listener recovery.
- **Does not prove:** TCP transport, send-side backpressure, multiple simultaneous clients/backlog fairness, reconnect/replay, native hardware/KVM, power-loss or independent security review.
- **Evidence:** `zero-core/tests/results/cp105-preauth-handshake-idle-timeout-20261222/`.


## ZH-T089 — CP106 slow-trickle HELLO absolute deadline (2026-12-22)

- **Target:** era host; AArch64 Oracle 7.0.0-1017 guest kernel under QEMU TCG; actual production broker/owner AF_UNIX listener.
- **Method:** a disposable peer sends HELLO byte 1 immediately and byte 2 at four seconds, within the old five-second per-read timeout, then sends no more bytes. The broker must expire at the original five-second monotonic deadline. The owner then reconnects and performs a valid signed lease and same-channel I/O.
- **Observed:** 3/3 fresh guest boots passed. Every log records both prefix bytes, `pre-auth owner handshake failed errno=110`, later valid owner lease acceptance, successful same-channel PUT/GET, owner-session revocation and `state=HALTED`/`key_held=0`.
- **Verdict:** PASS for the full-handshake receive deadline against a slow-trickle HELLO.
- **Does not prove:** send-side stalls, multiple simultaneous clients/backlog fairness, TCP, native KVM, physical power-loss, provider anti-rollback or independent security review.
- **Evidence:** `zero-core/tests/results/cp106-preauth-slow-trickle-absolute-deadline-20261222/`.


## ZH-T090 — CP107 supervisor-lease proof shares the original absolute deadline (2026-12-22)

- **Target:** native Linux AF_UNIX socketpair; focused supervisor-lease handshake regression.
- **Method:** complete cryptographic handshake, receive encrypted `AZLQ1`, seal an `AZLP1` proof, send its first byte, wait three seconds, send a second byte, then stall. Broker socket has a five-second SO_RCVTIMEO. Require ETIMEDOUT at the original deadline and no generation advance.
- **Observed:** three consecutive runs passed. The broker returns ETIMEDOUT; the previously active generation remains unchanged and active.
- **Verdict:** PASS for shared deadline through supervisor-lease request/proof/ack receive phases.
- **Does not prove:** TCP, send-side stalls, multiple simultaneous clients, daemon-restart replay floor, hardware anti-rollback or independent kernel/BPF/LSM review.
- **Evidence:** `zero-core/tests/results/cp107-supervisor-lease-absolute-deadline-20261222/`.


## ZH-T091 — CP108 absolute send deadline under AF_UNIX backpressure (2026-12-22)

- **Target:** native Linux AF_UNIX SOCK_STREAM socketpair; Zero Core encrypted channel transport.
- **Method:** set sender `SO_SNDBUF=1024`, leave receiver unread, attempt a maximum-size 256 KiB encrypted frame with a 50 ms absolute CLOCK_MONOTONIC deadline. Require ETIMEDOUT and channel state/key clearing after possible partial write.
- **Observed:** three consecutive test runs passed. Every run verifies all 44 incomplete GATED receipt prefixes, receive deadline cases, and the maximum-frame non-reading-peer send backpressure case.
- **Implementation:** `arcum_channel_socket_send_until` and `arcum_socket_send_exact_until` use poll/POLLOUT plus MSG_DONTWAIT. Default `arcum_channel_socket_send` uses an absolute five-second deadline. Raw/encrypted owner/broker handshake and supervisor-lease writes reuse the original shared five-second deadline.
- **Verdict:** PASS for the tested AF_UNIX send-buffer backpressure case.
- **Does not prove:** remote application processing acknowledgement, legacy plaintext writes, TCP, native hardware/KVM, physical power-loss, provider anti-rollback or independent kernel/BPF/LSM review.
- **Evidence:** `zero-core/tests/results/cp108-afunix-send-backpressure-absolute-deadline-20261222/`.


## ZH-T092 — CP109 default encrypted receive absolute deadline (2026-12-22)

- **Target:** native Linux AF_UNIX SOCK_STREAM socketpair; Zero Core encrypted channel transport.
- **Method:** establish a 50 ms absolute receive deadline; send two bytes of a partial frame at t=0, wait 30 ms, send two more bytes, then stall. Require ETIMEDOUT at the original deadline, zero plaintext output and channel-state clearing.
- **Observed:** three consecutive channel-socket test runs passed. Default `arcum_channel_socket_recv` now establishes a five-second absolute deadline for each encrypted frame and delegates to `recv_until` rather than a blocking per-read loop.
- **Additional guard:** send/receive poll loops recheck monotonic time after readiness; Guardian-aware receive does the same before socket consumption while preserving Guardian-loss precedence.
- **Verdict:** PASS for the tested AF_UNIX partial-frame slow-trickle receive case.
- **Does not prove:** legacy plaintext transport, remote application processing acknowledgement, TCP, native hardware/KVM, physical power-loss or independent security review.
- **Evidence:** `zero-core/tests/results/cp109-afunix-receive-slow-trickle-deadline-20261222/`.


## ZH-T093 — CP110 Guardian-aware broker receive frame deadline (2026-12-22)

- **Target:** native Linux AF_UNIX socketpair with two live Guardian child processes and pidfds.
- **Method:** pass a 60-second supervisor lease deadline, send one byte of an encrypted frame and stall. Require the Guardian-aware receive to cap the frame at five seconds, return ETIMEDOUT, clear the channel and report zero plaintext while both Guardians remain live.
- **Observed:** three consecutive runs passed. Existing invalid-pidfd EBADF, single-Guardian failover and dual-Guardian-loss EOWNERDEAD checks also pass.
- **Verdict:** PASS for per-frame deadline capping in the production Guardian-aware receive primitive.
- **Does not prove:** TCP, multiple simultaneous authenticated clients, legacy plaintext transport, remote application processing acknowledgement, hardware power-loss or independent kernel/BPF/LSM review.
- **Evidence:** `zero-core/tests/results/cp110-guardian-aware-frame-deadline-20261222/`.


## ZH-T094 — CP111 recovery journal process-crash cutpoints around fsync (2026-12-22)

- **Target:** native Linux fault-injection test using GNU ld wrappers around `pwrite` and `fsync`.
- **Method:** fork child writers and terminate them at three points: after a complete pwrite but before fsync; after successful file fsync but before caller return; and after a new journal file fsync but before parent-directory fsync. Parent reopens journal and checks exact state/generation/sequence.
- **Observed:** 3/3 consecutive runs passed. The next process reads ARMING generation 7 sequence 2, ARMED generation 7 sequence 3, and PREPARING generation 9 sequence 1 for the three cuts. Completion without verified owner proof is rejected with EACCES. Existing short-pwrite and fsync-error cases also pass.
- **Verdict:** PASS for these process-crash/reopen cutpoints on one running kernel.
- **Does not prove:** host power-loss/controller-cache-loss, parent-directory durability after power removal, provider snapshot rollback, native KVM/TPM or independent kernel/BPF/LSM review.
- **Evidence:** `zero-core/tests/results/cp111-recovery-journal-process-crash-cutpoints-20261222/`.


## ZH-T095 — CP112 nonce replay-journal process-crash cutpoints (2026-12-22)

- **Target:** native Linux nonce-journal fault-injection test; GNU ld wrappers on write(2) and fsync(2).
- **Method:** three child-process exits: after a complete appended 65-byte digest record but before file fsync; after existing-journal file fsync succeeds but before commit returns; and after a new-journal file fsync succeeds but before parent-directory fsync.
- **Observed:** 3/3 consecutive runs passed. The parent reopens the journal after each child death and arcum_nonce_journal_seen() detects the exact digest. The original file-fsync and parent-directory-fsync error injections still refuse success.
- **Verdict:** PASS for the named process-death/reopen cases in the same running kernel.
- **Does not prove:** physical power-loss, controller-cache-loss, directory-entry durability after power removal, provider snapshot rollback resistance or hardware-backed anti-rollback.
- **Evidence:** zero-core/tests/results/cp112-nonce-journal-process-crash-cutpoints-20261222/.


## ZH-T096 — CP113 nonce-journal short-write prefix matrix (2026-12-22)

- **Target:** native Linux nonce-journal fault-injection test; GNU ld write wrapper.
- **Method:** create an isolated runtime for each prefix length 1..64. Intercept the 65-byte record write and persist exactly the selected prefix, returning a short write to the production commit function.
- **Observed:** 3/3 consecutive runs passed all 64 prefixes. Every commit refuses success, the next production-reader open rejects the non-record-aligned journal, and a subsequent commit also refuses to append to it.
- **Verdict:** PASS for fail-closed handling of every incomplete record prefix.
- **Does not prove:** recovery of a malformed journal without owner intervention, physical power-loss, provider rollback resistance or hardware-backed anti-rollback.
- **Evidence:** zero-core/tests/results/cp113-nonce-journal-short-write-prefix-matrix-20261222/.


## ZH-T097 — CP114 nonce-journal 8 MiB capacity boundary (2026-12-22)

- **Target:** native Linux nonce-journal test using the production reader and writer.
- **Method:** construct the largest record-aligned journal below the fixed 8 MiB bound, verify it is readable, and require the next append to fail without changing its size. Then append one valid record to create an aligned file above 8 MiB and require both reader and writer to reject it.
- **Observed:** 3/3 consecutive runs passed both lower and upper boundary assertions.
- **Verdict:** PASS for the configured maximum journal-size boundary.
- **Does not prove:** compaction/rotation, recovery of a full journal, physical power-loss or provider rollback resistance.
- **Evidence:** zero-core/tests/results/cp114-nonce-journal-capacity-boundary-20261222/.


## ZH-T098 — CP115 nonce-journal concurrent process serialization (2026-12-22)

- **Target:** native Linux production nonce-journal API.
- **Method:** fork 16 independent writer processes, hold them behind a pipe start gate, then release them together against one previously absent journal. Readers acquire shared flock; each append acquires exclusive flock.
- **Observed:** 3/3 consecutive runs passed. All writers returned success; file size is exactly 16 × 65 bytes; every unique digest is detected after reopen. File-fsync and parent-directory-fsync injected failures still return failure. Existing-file appends now sync both file and runtime directory.
- **Verdict:** PASS for the tested same-host process concurrency and fsync-failure cases.
- **Does not prove:** multi-host writers on network filesystems, physical power-loss, controller-cache persistence or host/provider anti-rollback.
- **Evidence:** zero-core/tests/results/cp115-nonce-journal-concurrent-writer-locking-20261222/.


## ZH-T099 — CP116 nonce digest bounded-length validation (2026-12-22)

- **Target:** production nonce_journal valid_hex() caller-input grammar.
- **Method:** use bounded strnlen(…, 65) to prove exact 64-character length before fixed-offset character checks. Exercise both lookup and commit with every NUL-terminated length 0 through 66 except the valid 64-byte case.
- **Observed:** all malformed lengths refused; valid 64-byte lowercase hex remains accepted. The focused test passed in the normal build and under AddressSanitizer + UndefinedBehaviorSanitizer.
- **Verdict:** PASS; no out-of-bounds read on short caller strings.
- **Evidence:** zero-core/tests/results/cp116-nonce-journal-digest-length-guard-20261222/.


## ZH-T100 — CP117 nonce-journal FIFO nonblocking rejection (2026-12-22)

- **Target:** production nonce-journal reader and writer file-open flags.
- **Method:** replace the expected regular journal path with a FIFO and call seen() and commit() without starting a peer process. Both opens use O_NONBLOCK and then regular-file validation rejects the object.
- **Observed:** 3/3 runs completed within the 10-second process guard; both APIs return failure without blocking.
- **Verdict:** PASS for the named FIFO substitution case.
- **Does not prove:** resistance to arbitrary kernel device behavior or denial-of-service by host root; the runtime directory remains outside the local journal's anti-rollback trust boundary.
- **Evidence:** zero-core/tests/results/cp117-nonce-journal-fifo-nonblocking-guard-20261222/.


## ZH-T101 — CP118 nonce journal anchored runtime directory (2026-12-22)

- **Target:** production nonce-journal reader/writer path resolution and directory sync.
- **Method:** open and validate the runtime directory once (real directory, expected effective UID, mode 0700/private); open the journal through openat on that descriptor; fsync the same descriptor after file fsync. Add negative tests for 0755 runtime permissions and symlinked runtime path.
- **Observed:** integrity and fault suites passed 3/3. ASan+UBSan passed both binaries. CP112 crash cuts, CP113 all 64 short writes, CP114 size cap, CP115 16 concurrent writers, CP116 all digest lengths and CP117 FIFO rejection remain green.
- **Verdict:** PASS for the named local path-custody and same-directory-fsync cases.
- **Does not prove:** hostile host-root resistance, directory rename denial by a privileged adversary, physical power-loss or provider snapshot anti-rollback.
- **Evidence:** zero-core/tests/results/cp118-nonce-journal-anchored-directory-20261222/.


## ZH-T102 — CP119 broker replay transaction serialization invariant (2026-12-22)

- **Target:** production UNLOCK nonce seen/decrypt/commit call sequence.
- **Method:** document that per-operation journal flock is not a transaction across seen()+commit(); source-custody check verifies production daemon accepts a connection, serves it synchronously, closes it and continues before accepting another. It also rejects pthread_create() in broker.c.
- **Observed:** source-custody checker passes through CP119. Production broker has no pthread_create() call and the accepted-cfd serve path is synchronous.
- **Verdict:** PASS for the current single-process/single-thread production broker dispatch invariant.
- **Does not prove:** atomic replay claims for a future concurrent broker, multiple brokers sharing a runtime, or arbitrary external users of the journal API. Any such design needs an atomic claim and per-request key isolation.
- **Evidence:** zero-core/tests/results/cp119-broker-replay-serialization-invariant-20261222/.


## ZH-T103 — CP120 atomic durable nonce claim (2026-12-22)

- **Target:** owner UNLOCK replay admission across independent processes.
- **Implementation:** arcum_nonce_journal_claim() performs full journal validation, duplicate check, append, file fsync and anchored directory fsync while holding one exclusive flock. Broker uses it after successful wrapper decryption; early seen() remains a reject-only optimization.
- **Race A:** 16 independent processes claim one identical digest behind a pipe start gate. Exactly one receives 0/new claim; 15 receive 1/duplicate. Exactly one 65-byte record remains.
- **Race B:** 16 independent processes claim distinct digests; all 16 succeed and each digest is visible after reopen.
- **Failure matrix:** file fsync, directory fsync, process exits before file fsync/after file fsync/before directory fsync, malformed prefix, 8 MiB capacity and invalid input; uncertain claims are not admitted on retry.
- **Observed:** normal integrity/fault suites 3/3; ASan+UBSan both binaries pass; source-custody checker CP112–CP120 passes.
- **Verdict:** PASS for the atomic journal claim and same-host local-filesystem process races.
- **Does not prove:** broker thread safety with shared global DEK/channel state, physical power-loss, provider snapshot rollback or hardware monotonic anti-rollback.
- **Evidence:** zero-core/tests/results/cp120-atomic-nonce-claim-20261222/.


## ZH-T104 — CP121 owner-ACK-loss crash/restart replay recovery (2026-12-22)

- **Target:** ambiguous UNLOCK outcome after durable replay claim but before owner acknowledgement.
- **Method:** test-only broker hook exits with code 97 immediately after the atomic claim is fsynced and before KEY_HELD publication or ACK. Owner preserves the exact signed request. Restart broker on the same runtime directory and encrypted volume, verify GATED/key_held=0, then replay exact request.
- **Observed:** 3/3 real owner/broker runs passed. First broker exits at the exact marker; digest is present in the fsynced journal; restarted broker remains GATED with key_held=0; captured request returns ERR replay and broker remains alive.
- **Production boundary:** hook is guarded by ARCUM_TEST_HOOKS. The unique crash-marker string is present in arcum-broker-test and absent from production arcum-broker.
- **Verdict:** PASS for same-host process death/restart after claim and before ACK.
- **Does not prove:** physical power-loss/controller-cache persistence, provider snapshot rollback resistance or hardware anti-rollback.
- **Evidence:** zero-core/tests/results/cp121-unlock-ack-loss-crash-recovery-20261222/.


## ZH-T105 — CP122 stale KEY_HELD status after ACK-loss crash (2026-12-22)

- **Target:** restart after in-memory DEK acceptance and KEY_HELD status-file write, but before owner acknowledgement.
- **Method:** test-only hook exits with code 98 after g_key_held=1, secret marker publication and write_state(KEY_HELD), before reply_send. The first process leaves an observable state file with state=KEY_HELD/key_held=1 and the atomic nonce claim in the journal. Restart on the same runtime and volume must overwrite the stale status and remain gated.
- **Observed:** 3/3 real owner/broker runs passed. Restart status is GATED/key_held=0; exact captured signed request returns ERR replay; daemon remains alive.
- **Production boundary:** unique CP121 and CP122 crash-marker strings are present only in arcum-broker-test and absent from production arcum-broker.
- **Verdict:** PASS for the post-status/pre-ACK process-restart case.
- **Does not prove:** physical power-loss/controller-cache persistence, provider snapshot rollback resistance or hardware anti-rollback.
- **Evidence:** zero-core/tests/results/cp122-key-held-state-crash-recovery-20261222/.


## ZH-T106 — CP123 fresh-nonce recovery after ambiguous UNLOCK ACK (2026-12-22)

- **Target:** safe owner recovery after the old signed UNLOCK is consumed but the broker crashed before ACK.
- **Method:** reuse CP122's post-KEY_HELD/pre-ACK broker crash point. Restart on the same runtime/volume, require the exact old request to return ERR replay, then submit a fresh owner-signed UNLOCK with a different nonce.
- **Observed:** 3/3 real owner/broker runs passed. Old nonce remains in the journal and is denied; new request returns OK state=KEY_HELD, state reports KEY_HELD/key_held=1, and the fresh nonce digest is appended while the old digest remains.
- **Production boundary:** CP121/CP122 crash hooks remain test-only; both unique marker strings are absent from production arcum-broker.
- **Verdict:** PASS for same-host process-restart recovery with nonce rotation.
- **Does not prove:** hardware anti-rollback, physical power-loss, provider snapshot rollback, or production host isolation.
- **Evidence:** zero-core/tests/results/cp123-fresh-nonce-after-ack-loss-20261222/.


## ZH-T107 — CP124 seal-recovery journal FIFO nonblocking rejection (2026-12-22)

- **Target:** recovery journal file-open behavior when its expected leaf is replaced by a special file.
- **Method:** add O_NONBLOCK to the openat of seal-recovery.log while retaining O_NOFOLLOW and fstat validation; substitute a FIFO and require both arcum_seal_recovery_read() and arcum_seal_recovery_begin() to fail without a peer.
- **Observed:** complete seal-recovery test passes 3/3 under a 10-second guard. This includes five rounds of 16-process start races (80 competing starts; one winner per race), ordered recovery transitions, terminal Guardian-loss, owner-proof generation rollover, CRC tampering, sequence validation, truncated journal, hardlink and unsafe-mode denial. ASan+UBSan passes the same test.
- **Verdict:** PASS for the named FIFO substitution and local recovery journal regression.
- **Does not prove:** physical power-loss, controller-cache durability, provider snapshot rollback or TPM-backed anti-rollback.
- **Evidence:** zero-core/tests/results/cp124-seal-recovery-nonblocking-fifo-20261222/.


## ZH-T108 — CP125 durable generation-floor restoration before lease verification (2026-12-22)

- **Target:** prevent a previously valid owner-signed supervisor lease generation from being replayed after broker process restart.
- **Method:** create an actual seal-recovery journal through PREPARING/ARMING/ARMED generation 1; simulate fresh broker authority state; load highest_generation from the durable journal status exactly as production_recovery_prepare does; perform the actual signed supervisor-lease handshake with generation 1 (must fail without mutating authority); perform a fresh owner-signed generation-2 handshake (must pass); only after the new proof, close the old generation and prepare/arm generation 2 in the same durable journal.
- **Observed:** 3/3 supervisor-lease handshake tests passed; ASan+UBSan passed. The normal signed TTL, exact pid_tgid principal, replay denial, channel-close revocation and absolute proof deadline cases remain green.
- **Verdict:** PASS for the restart generation-floor and fresh-owner-proof sequence in the combined journal/handshake unit integration.
- **Does not prove:** provider-root anti-rollback, hardware-backed monotonic generation storage, or normal production KVM/Firecracker boot.
- **Evidence:** zero-core/tests/results/cp125-persisted-generation-floor-restart-20261222/.


## ZH-T109 — CP126 restart after RECOVERED before next lease (2026-12-22)

- **Target:** crash after generation 1 is durably RECOVERED but before generation 2 obtains its supervisor lease.
- **Method:** persist generation 1 through PREPARING/ARMING/ARMED/RECOVERED; simulate fresh broker authority with highest_generation seeded from journal; append PREPARING generation 2 as production startup does; reject generation-1 lease; accept fresh generation-2 lease; then append ARMING/ARMED generation 2.
- **Observed:** 3/3 combined supervisor-lease/journal runs pass; ASan+UBSan passes. CP125 interrupted-ARMED restart remains green.
- **Verdict:** PASS for RECOVERED-state restart and monotonic lease floor.
- **Does not prove:** provider snapshot rollback, physical power-loss/controller-cache durability or hardware monotonic anti-rollback.
- **Evidence:** zero-core/tests/results/cp126-recovered-state-generation-floor-restart-20261222/.


## ZH-T110 — CP127 seal-recovery parent-directory fsync failure (2026-12-22)

- **Target:** distinguish journal-file fsync from the parent-directory fsync on first journal creation.
- **Method:** wrap fsync with an exact call counter; allow fsync #1 (journal file) to succeed and fail fsync #2 (runtime directory) with EIO. Verify the API returns failure, the PREPARING record is visible as an uncertain local outcome, completion without fresh owner proof is denied, and the verified proof path can close generation 11 and prepare/arm generation 12.
- **Observed:** 3/3 native fault-test runs pass. ASan+UBSan passes the fault binary. Existing process-crash cuts before file fsync, after file fsync/before directory fsync, short pwrite, corruption and monotonic transition tests remain green.
- **Verdict:** PASS for the named directory-fsync uncertainty handling.
- **Does not prove:** real power removal, controller-cache loss, provider rollback or hardware monotonic anti-rollback.
- **Evidence:** zero-core/tests/results/cp127-seal-recovery-directory-fsync-failure-20261222/.


## ZH-T111 — CP128 seal-recovery runtime directory custody (2026-12-22)

- **Target:** prevent the recovery journal from being accessed through a broadened-permission or symlinked runtime directory.
- **Method:** the existing recovery opener uses O_DIRECTORY|O_NOFOLLOW and fstat owner/mode validation. New tests chmod the runtime directory to 0755 and require both read and begin to fail with EPERM, restore 0700, then create a symlinked path to the same directory and require both APIs to reject it.
- **Observed:** 3/3 full seal-recovery tests pass; each includes five rounds of 16-process generation-start contention plus owner-proof, CRC, transition, hardlink, FIFO and mode-denial tests. ASan+UBSan passes.
- **Verdict:** PASS for runtime-directory owner/mode and final-component symlink enforcement.
- **Does not prove:** resistance to privileged host-root directory replacement, provider snapshot rollback, physical power-loss or hardware anti-rollback.
- **Evidence:** zero-core/tests/results/cp128-seal-recovery-runtime-directory-custody-20261222/.


## ZH-T112 — CP129 proof-gated recovery-completion source custody (2026-12-22)

- **Target:** keep durable RECOVERED completion behind the current authenticated supervisor lease and exact next-generation check.
- **Method:** name the seal-recovery completion argument owner_proof_verified and document that the journal does not perform cryptographic proof verification. Extend the source-custody checker to require that the only production broker call remains in production_arm_after_owner_lease(), after the channel proof marker, current supervisor_lease_check(), and exact g_recovery_generation comparison; after the fresh-owner-proof-required branch; and before the next recovery PREPARING/ARMING calls.
- **Observed:** source-custody checker through CP129 passes; Zero Core portable tests pass. CP125/126 combine the real seal-recovery journal and signed supervisor-lease handshake to reject stale generations and accept fresh higher proof.
- **Verdict:** PASS for the named call-order invariant and explicit API trust boundary.
- **Does not prove:** formal verification of all native C call paths, protection from malicious in-process code, host/provider anti-rollback or hardware trust.
- **Evidence:** zero-core/tests/results/cp129-recovery-owner-proof-completion-call-order-20261222/.


## ZH-T113 — CP130–CP137 signed-lease recovery capability and secret-memory custody (2026-12-23)

- **Target:** eliminate caller-asserted integer recovery proof and bind RECOVERED journal completion to a current signed supervisor lease.
- **Method:** issue a 96-byte process-MAC capability bound to subject PID/TGID, generation, lease expiry and signed proof digest; validate it in the recovery journal; store the process MAC key in broker memfd_secret before the listener; protect mutable lease-authority state with a process MAC; preserve only authenticated channel/key slots across ordinary LOCK wipe; fully erase on teardown; unmap inherited broker secret/identity memory in Guardian fork children; statically bound the secret-memory page layout.
- **Observed:** make -j2 all, make test-portable, and python3 scripts/check-bpf-command-custody.py all pass through CP137 on AArch64 era. Focused ASan+UBSan logs pass for lease handshake, supervisor lease, seal recovery, recovery fault handling and secret-memory layout. The wider recorded regression bundle also includes broker/owner auth, nonce crash recovery, native lifecycle, Mini Horizon CI and recovered-client-process tests.
- **Verdict:** PASS for CP130–CP137 software implementation and the recorded native test/source-custody scope.
- **Does not prove:** native KVM/Firecracker/jailer, TPM-backed anti-rollback, physical power/controller-cache durability, provider snapshot rollback, compromised-kernel or arbitrary malicious in-process resistance, external independent kernel/LSM/BPF review, production SSDB/Auth/AMF/ANP integration, Terminal V4 pilot or release operations.
- **Evidence:** zero-core/tests/results/cp130-lease-proof-capability-20261222/; contract zero-core/docs/CP130-LEASE-PROOF-CAPABILITY.md.


## ZH-T114 — CP138–CP140 broker child secret custody and authority snapshot anti-replay (2026-12-23)

- **Target:** prevent broker fork descendants from inheriting secret pages, constrain recovery-capability minting to one startup-ordered path, and reject copied/restored authority snapshots.
- **Method:** shared child-only secret/identity munmap helper; exact-one mint-site and startup-order source guard; authority MAC includes canonical object address and is checked against the current MAC in secretmem; explicit stale-copy and same-address old-snapshot capability issue/check negative controls.
- **Observed:** make -j2 all, make test-portable and source-custody checker pass through CP140 on AArch64 era. Focused ASan+UBSan supervisor-lease, seal-recovery and lease-handshake runs pass. The expanded lease test proves both issue and check reject copied/restored authority state.
- **Verdict:** PASS for CP138–CP140 software implementation and the recorded native test/source-custody scope.
- **Does not prove:** malicious arbitrary broker in-process code resistance, compromised kernel or provider-root resistance, native KVM/Firecracker/jailer, TPM-backed anti-rollback, physical power/controller-cache durability, independent kernel/LSM/BPF review, or production service/Terminal integration.
- **Evidence:** zero-core/tests/results/cp130-lease-proof-capability-20261222/{regressions-cp139-final,regressions-cp140-final,sanitizers-cp140,sanitizers-cp140-final}.


## ZH-T115 — CP141 recovery capability invalidation after lease rotation/revocation (2026-12-23)

- **Target:** prove an issued recovery capability cannot outlive the signed supervisor lease generation from which it was minted.
- **Method:** retain a gen-1 capability; rotate to gen 2 and require gen-1 check denial; mint/check a fresh gen-2 capability; revoke gen 2 and require its capability to fail; reject regrant of the revoked gen 2 with EALREADY; require source-custody checks for all negative controls.
- **Observed:** full build and Zero Core portable suite passed; BPF/source-custody checker explicitly passes CP141; focused supervisor-lease ASan+UBSan test passed.
- **Verdict:** PASS for software capability lifecycle after generation rotation and explicit revocation.
- **Does not prove:** hardware monotonic counter, provider snapshot rollback resistance, physical power/controller-cache durability, compromised-kernel/host-root resistance or independent security review.
- **Evidence:** zero-core/tests/results/cp130-lease-proof-capability-20261222/{regressions-cp141-final,sanitizers-cp141-final}.


## ZH-T116 — CP142 capability-field tampering and adjacent component verification (2026-12-23)

- **Target:** require every caller-supplied capability field and caller context to be authenticated, and ensure rejection is read-only.
- **Method:** test wrong subject/generation, independently mutate domain magic, subject, generation, expiry, signed proof digest and MAC, then compare canonical authority bytes before/after; enforce the named controls in the source-custody checker.
- **Observed:** full Zero build/portable suite and source custody pass through CP142; focused supervisor-lease ASan+UBSan pass. Mini Horizon V2 offline CI passes including formatting, clippy, Rust tests, template generator, Python/Rust pilot transport, SSDB restart checks and release build. Zero process-lifecycle prototype passes all 13 cases normally and under ASan+UBSan.
- **Verdict:** PASS for CP142 software negative controls and adjacent local CI suites.
- **Does not prove:** production Zero-managed process-group admission, because the lifecycle prototype callbacks remain stubs; canonical installed SSDB/Auth integration; AMF/ANP deployment; native KVM/TPM/provider anti-rollback; independent kernel/LSM/BPF review; Terminal V4 pilot or release readiness.
- **Evidence:** zero-core/tests/results/cp130-lease-proof-capability-20261222/{regressions-cp142-final,sanitizers-cp142-final,adjacent-cp142}; dependency pins in docs/DEPENDENCY-STATUS-AUDIT-2026-12-23.md.


## ZH-T117 — CP143 recovery-journal capability tamper refusal (2026-12-23)

- **Target:** prove tampered or mismatched recovery capabilities cannot write a RECOVERED transition.
- **Method:** use the shared signed-lease fixture to mutate domain, subject, generation, expiry, signed proof digest and MAC independently; call the public recovery-journal completion API; require EACCES and unchanged journal state/generation/sequence after each; also test wrong caller subject/generation; then complete with the restored genuine capability.
- **Observed:** full Zero build/portable suite and source-custody checker pass through CP143. Focused ASan+UBSan seal-recovery, recovery-fault and supervisor-lease binaries pass.
- **Verdict:** PASS for the specified recovery API entrypoint tamper and no-write matrix.
- **Does not prove:** physical durability, provider snapshot rollback, native KVM/TPM, compromised kernel/provider resistance, arbitrary malicious in-process resistance or independent kernel/LSM/BPF review.
- **Evidence:** zero-core/tests/results/cp130-lease-proof-capability-20261222/{regressions-cp143-final,sanitizers-cp143-final}.


## ZH-T118 — CP144 secret-memory capability-key binding lifecycle (2026-12-23)

- **Target:** prove process capability-key binding is non-null, single-mapping and idempotent only for the same memory region.
- **Method:** reject NULL/EINVAL; bind the broker-layout test region; accept same-region repeat bind; reject a different mapping/EALREADY without modifying its bytes; validate the earlier capability against original authority after LOCK wipe; enforce source and test assertions in source custody.
- **Observed:** full Zero build, portable suite and source-custody checker pass through CP144; focused supervisor-lease ASan+UBSan passes.
- **Verdict:** PASS for one-time secretmem binding and rebinding denial software behavior.
- **Does not prove:** arbitrary malicious broker-code resistance, compromised kernel, hardware/provider anti-rollback, physical power/controller-cache durability or independent kernel/LSM/BPF review.
- **Evidence:** zero-core/tests/results/cp130-lease-proof-capability-20261222/{regressions-cp144-final,sanitizers-cp144-final}.


## ZH-T119 — CP145 complete broker fork inventory and secret inheritance custody (2026-12-23)

- **Target:** ensure every broker process-creation path is reviewed for inherited secretmem and identity-page exposure.
- **Method:** require exactly three fork sites; require the daemon supervision fork precede memfd_secret creation; require both post-secretmem fork children to unmap inherited secret/identity mappings; reject vfork/clone/clone3 additions.
- **Observed:** full Zero build, portable suite and source-custody checker pass through CP145 on era.
- **Verdict:** PASS for static fork-site inventory and existing child-secret unmap enforcement.
- **Does not prove:** kernel compromise resistance, arbitrary malicious in-process code resistance, native KVM/TPM/provider anti-rollback, physical power/controller-cache durability or independent security review.
- **Evidence:** zero-core/tests/results/cp130-lease-proof-capability-20261222/regressions-cp145-final.


## ZH-T120 — CP146 current-source x86-64 cross-build and QEMU TCG lifecycle matrix (2026-12-23)

- **Target:** qualify current Zero Core source on the x86-64 architecture beyond the historical CP097 guest runs.
- **Method:** full x86_64-linux-gnu-gcc Zero Core all-target cross-build; then execute a statically linked production BPF/LSM guest on Ubuntu 6.17.0-42 x86-64 under QEMU TCG with explicit BPF LSM boot ordering.
- **Observed:** x86 cross-build exited 0. Eighteen fresh guest boots pass across six lanes: full seal init 3/3; Guardian owner-death/reaper/standby 3/3; CP081/082 task-free cleanup 3/3; CP100 full-capacity cleanup 3/3; CP101 concurrent Guardian reaper 3/3; CP102 full-capacity primary interruption/standby takeover 3/3.
- **Additional runner fix:** reusable runner now defaults to Guardian-backed owner-death between full-seal and task-free lanes, asserts the reaper/standby markers, and refuses the legacy Guardian-less arm-success fixture.
- **Verdict:** PASS for the recorded current-source x86 cross-build and QEMU TCG guest matrix.
- **Does not prove:** native x86 hardware/KVM, Firecracker/jailer, TPM, hardware/provider anti-rollback, physical power/controller-cache durability, other distro/kernel support or independent kernel/LSM/BPF review. Dynamic x86 C test binaries were not run directly on the AArch64 host.
- **Evidence:** zero-core/tests/results/cp146-x86-cross-20261223/, cp146-x86-tcg-20261223/, cp146-x86-checked-runner-20261223/, cp146-x86-lifecycle-matrix-20261223/, cp146-x86-runner-20261223/; spec docs/X86-64-QEMU-RUNTIME-QUALIFICATION.md.


## ZH-T120 — CP147 TASK_STORAGE descendant signal custody and Guardian-backed ARM x86 TCG (2026-12-23)

- **Target:** ensure workload descendants outside the direct protected-PID map cannot bypass task-kill policy; qualify the current x86 ARM fixture under the active-Guardian precondition.
- **Method:** make task-kill direct-PID map misses fall through to TASK_STORAGE role/authority checks; run a Guardian child through prepare, pidfd registration, ARM, workload exercise and owner shutdown; order supervisor namespace checks after owner release of held descendants.
- **Observed:** AArch64 full build and portable suite pass; source-custody checker through CP147 passes; complete x86-64 cross-build passes; x86 QEMU TCG full-seal-init 3/3 and Guardian-backed arm-success 3/3 pass. Each arm guest confirms task-kill EPERM for supervisor signals and owner SIGKILL success, namespace EPERM, shared budget, and clean Guardian shutdown.
- **Verdict:** PASS for the specified TASK_STORAGE task-kill and Guardian-backed x86 TCG regression scope.
- **Does not prove:** native x86 hardware/KVM, other kernels/distributions, Firecracker/jailer, TPM/provider anti-rollback, physical power durability, independent security review or overall production readiness.
- **Evidence:** zero-core/tests/results/cp147-task-kill-guardian-signal-20261223.


## ZH-T121 — CP148 untracked-target signal allow positive control (2026-12-23)

- **Target:** prove CP147's TASK_STORAGE fallback protects enrolled descendants without accidentally blocking supervisors from signalling genuinely untracked host tasks.
- **Method:** create a live pre-ARM foreign holder under the untracked owner; do not register it in protected-PID APIs; pass its PID to each enrolled supervisor; require both SIGCONT calls to return success; source custody enforces TASK_STORAGE-miss allow and absence of foreign-target registration.
- **Observed:** AArch64 full build/portable suite, complete x86-64 cross-build and source-custody checker pass. Current-source x86 TCG full-seal 3/3 and Guardian-backed arm-success 3/3 pass; both supervisors signal the untracked holder successfully in every arm boot while protected workload signalling remains denied.
- **Verdict:** PASS for the TASK_STORAGE-miss allow positive control paired with CP147's protected-descendant deny control.
- **Does not prove:** native x86/KVM, TPM/provider rollback, physical durability, independent kernel/LSM/BPF review or overall production readiness.
- **Evidence:** zero-core/tests/results/cp148-untracked-signal-positive-control-20261223.


## ZH-T122 — CP149 same-TGID sibling-thread self-signal (2026-12-23)

- **Target:** make explicit the distinction between a same-TGID sibling pthread and a separate forked TASK_STORAGE workload process in task_kill authorization.
- **Method:** create a held pthread through the supervisor TASK_STORAGE workload path; capture its TID; invoke tgkill(getpid(), tid, SIGCONT) while it remains blocked on a release pipe; require success; release and join; source custody pins the sequence and the production same-TGID allow branch.
- **Observed:** AArch64 full build/portable suite, full x86-64 cross-build and source-custody checker pass through CP149. Current-source x86 TCG full-seal-init 3/3 and Guardian-backed arm-success 3/3 pass; the sibling-thread positive control passes in every arm boot.
- **Verdict:** PASS for the same-TGID sibling-thread SIGCONT allow case. No production BPF change.
- **Does not prove:** all same-process signal combinations, native x86/KVM, TPM/provider rollback, physical durability, independent kernel/LSM/BPF review or overall production readiness.
- **Evidence:** zero-core/tests/results/cp149-sibling-thread-signal-20261223.


## ZH-T123 — CP150 concurrent recovery capability completion (2026-12-23)

- **Target:** prove multiple processes holding the same signed recovery capability cannot append duplicate RECOVERED transitions.
- **Method:** create a genuine higher-generation signed lease and recovery capability, fork 16 contenders, release them together, and have each call the public recovery-completion API against the same ARMED journal.
- **Observed:** three rounds each produced exactly one successful RECOVERED transition and 15 EINVAL losers; final journal state is RECOVERED/generation 1/sequence 4; post-race replay is denied. AArch64 full build, portable suite, ASan+UBSan, source-custody checker and x86-64 cross-compile passed.
- **Verdict:** PASS for same-host cross-process recovery-completion serialization.
- **Does not prove:** physical power loss, TPM/provider rollback, native KVM/Firecracker, independent security review or production service integration.
- **Evidence:** zero-core/tests/results/cp150-recovery-capability-completion-race-20261223.


## ZH-T124 — CP151 inherited namespace/mount seccomp baseline (2026-12-23)

- **Target:** isolated integration/zero-process-lifecycle launcher.
- **Method:** install an architecture-checked seccomp filter after PR_SET_NO_NEW_PRIVS and before CHILD_READY; deny eleven namespace/mount mutation syscall entry points with EACCES; execute real post-exec probes behind the held group gate.
- **Observed:** all 14 lifecycle scenarios pass; ten consecutive full-suite repeats pass; ASan/UBSan pass; GCC -fanalyzer emits no diagnostics and its binary passes; x86-64 cross-build passes (not executed).
- **Verdict:** PASS for the narrow inherited namespace/mount seccomp baseline in the userspace prototype.
- **Does not prove:** full syscall sandbox, clone3-flag coverage, kernel-owned group admission, production BPF/Zero integration, native x86 runtime, provider isolation or overall production readiness.
- **Evidence:** integration/zero-process-lifecycle/results/cp151-namespace-seccomp-20261223.


## ZH-T124 — CP151 inherited namespace/mount seccomp baseline (2026-12-23)

- **Target:** isolated integration/zero-process-lifecycle launcher.
- **Method:** install an architecture-checked seccomp filter after PR_SET_NO_NEW_PRIVS and before CHILD_READY; deny eleven namespace/mount mutation syscall entry points with EACCES; execute real post-exec probes behind the held group gate.
- **Observed:** all 14 lifecycle scenarios pass; ten consecutive full-suite repeats pass; ASan/UBSan pass; GCC -fanalyzer emits no diagnostics and its binary passes; x86-64 cross-build passes (not executed).
- **Verdict:** PASS for the narrow inherited namespace/mount seccomp baseline in the userspace prototype.
- **Does not prove:** full syscall sandbox, clone3-flag coverage, kernel-owned group admission, production BPF/Zero integration, native x86 runtime, provider isolation or overall production readiness.
- **Evidence:** integration/zero-process-lifecycle/results/cp151-namespace-seccomp-20261223.


## ZH-T125 — CP152 no-descendant workload seccomp policy (2026-12-23)

- **Target:** isolated integration/zero-process-lifecycle launcher on era (AArch64, Linux 7.0.0-1017-oracle).
- **Method:** add EACCES seccomp rules for fork, vfork, clone and clone3 before CHILD_READY; execute all available creation probes from a held workload after group commit.
- **Observed:** strict native test suite 15/15 PASS; ten full repeat runs PASS; GCC -fanalyzer has no diagnostics and its binary passes 15/15; x86-64 cross-build PASS (not executed). ASan/UBSan passes the other 14 scenarios in a compatibility build that omits only descendant-denial filter entries and that one test because the instrumented worker exits nonzero under the filter.
- **Verdict:** PASS for blocking the standard fork/vfork/clone/clone3 creation paths in the isolated userspace prototype.
- **Does not prove:** kernel-owned atomic group admission, every process-creation mechanism on all kernels, production Zero LSM wiring, complete sandboxing, native x86 runtime or production release readiness.
- **Evidence:** integration/zero-process-lifecycle/results/cp152-no-descendants-seccomp-20261223.


## ZH-T126 — CP153 explicit bounded child environment (2026-12-23)

- **Target:** isolated integration/zero-process-lifecycle launcher on era (AArch64, Linux 7.0.0-1017-oracle).
- **Method:** require explicit argv/envp; remove ambient environ fallback; cap vector counts, entry sizes and aggregate bytes; accept only unique valid PATH/LANG/LC_ALL/TZ/APP_* keys; reject loader/runtime injection names; verify the child receives only the supplied environment.
- **Observed:** strict lifecycle suite 16/16 PASS; ten repeat runs PASS; ASan/UBSan 15 applicable scenarios pass with the known CP152 no-descendant compatibility exception; GCC analyzer emits no diagnostics and its binary passes 16/16; x86-64 cross-build PASS (not executed); production-style AArch64 object compile without test macros PASS; evidence SHA256SUMS validates.
- **Verdict:** PASS for explicit bounded environment handling in the isolated userspace prototype.
- **Does not prove:** semantic app manifest authorization, full process containment, immutable measured exec, production Zero integration, native x86 runtime or overall production readiness.
- **Evidence:** integration/zero-process-lifecycle/results/cp153-explicit-child-environment-20261223.


## ZH-T127 — CP154 deterministic child launch context and rlimits (2026-12-23)

- **Target:** isolated integration/zero-process-lifecycle launcher on era (AArch64, Linux 7.0.0-1017-oracle).
- **Method:** set cwd=/, umask=0077, disable core dumps, cap RLIMIT_NOFILE at 64 and RLIMIT_FSIZE at 64 MiB (or lower inherited hard limits) after stdio and CLOEXEC setup; assert values from the executed workload.
- **Observed:** strict lifecycle suite 16/16 PASS; ten repeat runs PASS; ASan/UBSan 15 applicable scenarios PASS with the known CP152 no-descendant compatibility exception; GCC analyzer emits no diagnostics and its binary passes 16/16; x86-64 cross-build PASS (not executed); production-style AArch64 object compile PASS; evidence SHA256SUMS validates.
- **Verdict:** PASS for deterministic cwd, umask, core/file-size/open-FD rlimits in the isolated userspace prototype.
- **Does not prove:** filesystem sandboxing, mount namespace isolation, immutable measured exec, kernel-owned group membership, production Zero integration, native x86 runtime or overall production readiness.
- **Additional probe:** FS_IOC_ENABLE_VERITY returned EOPNOTSUPP on the tested /data ext4 mount; no immutable-executable claim is made.
- **Evidence:** integration/zero-process-lifecycle/results/cp154-default-launch-context-20261223.


## ZH-T128 — CP156 sealed executable snapshot (2026-12-23)

- **Target:** isolated integration/zero-process-lifecycle launcher on era (AArch64, Linux 7.0.0-1017-oracle).
- **Method:** validate ELF source, cap image size at 128 MiB, snapshot to MFD_EXEC memfd, verify source stat tuple before/after copy, apply and read back WRITE/GROW/SHRINK/EXEC/SEAL seals, and verify pwrite denial. Execute the sealed snapshot only after group commit.
- **Observed:** in-place mutation of the original source inode and replacement of its pathname after snapshot creation do not change the child image. Oversized sparse ELF is rejected with EFBIG before fork. Strict lifecycle suite 17/17 PASS; ten repeats PASS; GCC analyzer clean and 17/17 PASS; ASan/UBSan 16 applicable scenarios PASS under CP152 compatibility mode; production-style AArch64 object compile PASS; x86-64 cross-build PASS (not executed natively); git diff --check PASS.
- **Verdict:** PASS for immutable post-copy executable bytes within the isolated userspace prototype on the tested AArch64 kernel.
- **Does not prove:** source authenticity, signed-manifest authorization, cryptographic measurement, production BPF LSM enforcement, native x86 runtime, kernel-owned task admission, hostile-root resistance or production release readiness.
- **Evidence:** integration/zero-process-lifecycle/results/cp156-sealed-exec-memfd-20261223.


## ZH-T129 — CP157 Landlock filesystem and TCP policy (2026-12-23)

- **Target:** isolated integration/zero-process-lifecycle launcher on era (AArch64, Linux 7.0.0-1017-oracle, Landlock ABI 8).
- **Method:** close inherited descriptors except sealed image and status channel; install fail-closed Landlock ABI-4+ ruleset before CHILD_READY; grant read/execute to runtime paths, read-only /etc, read/execute /proc/self for sealed memfd exec, narrow read/write/regular-file creation under /tmp; deny TCP bind/connect by granting neither right.
- **Observed:** child can read /etc/os-release and write its /tmp marker; a DAC-readable /dev/shm file is denied for read and write; TCP bind and connect both return EACCES. Strict suite 18/18 PASS; ten full repeats PASS; GCC analyzer clean and binary 18/18 PASS; ASan/UBSan 17 applicable scenarios PASS under CP152 compatibility mode; AArch64 production-style object compile PASS; x86-64 cross-build PASS (not executed natively); diff check PASS.
- **Verdict:** PASS for this bounded Landlock policy on the stated AArch64 host.
- **Does not prove:** per-app private roots, UDP/raw/AF_UNIX policy, complete filesystem/device isolation, signed executable identity, production BPF authority, kernel-owned group admission, hostile-root resistance, native x86 runtime or production readiness.
- **Compatibility note:** a direct Landlock path rule on this kernel's anonymous MFD_EXEC memfd fails EBADFD; execveat works when /proc/self is granted EXECUTE. /tmp is shared prototype scratch; no production authority changed.
- **Evidence:** integration/zero-process-lifecycle/results/cp157-landlock-filesystem-policy-20261223.


## ZH-T130 — CP158 removal of shared gate mapping before exec (2026-12-23)

- **Target:** isolated integration/zero-process-lifecycle launcher on era (AArch64, Linux 7.0.0-1017-oracle, Landlock ABI 8).
- **Method:** after the pre-exec child acquires RELEASED from the shared futex gate, unmap the exact gate_size page before execveat. The parent retains its own mapping. Fail closed if munmap fails.
- **Observed:** a post-exec gate-unmapped worker scans /proc/self/maps and confirms that zero-process-gate is absent; workload marker is written and exit is successful. Strict suite 19/19 PASS; ten full repeats PASS; GCC analyzer clean and binary 19/19 PASS; ASan/UBSan 18 applicable scenarios PASS under CP152 compatibility mode; AArch64 production-style object compile PASS; x86-64 cross-build PASS (not executed natively); diff check PASS.
- **Verdict:** PASS for removal of the shared gate mapping from the workload address space after release.
- **Does not prove:** kernel-owned admission, signed image authorization, production BPF/Guardian integration, complete sandboxing, hostile-root resistance, native x86 runtime or production readiness.
- **Evidence:** integration/zero-process-lifecycle/results/cp158-gate-mapping-removal-20261223.


## ZH-T131 — CP159 read-only pidfd verification of kernel workload records (2026-12-23)

- **Target:** Zero Core BPF LSM task lifecycle on an isolated AArch64 QEMU guest booted with the copied Ubuntu 7.0.0-1017-oracle kernel.
- **Method:** add owner-thread-only `arcum_seal_verify_workload_pidfd()`; use pidfd directly as TASK_STORAGE key; validate WORKLOAD/ACTIVE, group/generation/policy, lease/budget, bounded inventory slot and exact (PID, kernel task_struct.start_time) identity map. Re-read identity-bearing maps before receipt return. No BPF map writes or reseeding.
- **Observed:** valid workload pidfd accepted; missing TASK_STORAGE, dead pidfd, stale generation, wrong policy and supervisor-role pidfd rejected. Workload inventory/identity cardinality unchanged. All CP159 markers pass in guardian-primary-crash-failover, guardian-primary-crash-partial-progress and guardian-primary-crash-inflight-progress (one QEMU run per mode). GCC -fanalyzer clean; strict `-Werror` seal object compile passes.
- **Verdict:** PASS for this read-only verifier and tested kernel task-record/identity paths on the stated disposable AArch64 guest.
- **Does not prove:** production held-child launcher sequencing, FS-verity launch on a provisioned verified filesystem, native x86 runtime, KVM/Firecracker/TPM hardware qualification, independent review or overall production readiness.
- **Evidence:** zero-core/tests/results/cp159-workload-record-verifier-20261223.


## ZH-T132 — CP160 FS-verity measured-source exec (2026-12-23)

- **Target:** isolated integration/zero-process-lifecycle launcher on era (AArch64, Linux 7.0.0-1017-oracle, Landlock ABI 8).
- **Method:** open the original source read-only with openat2 no-symlink/no-magiclink resolution; measure FS-verity SHA-256; compare the expected digest; execute the same FD via execveat(AT_EMPTY_PATH); do not copy to memfd or fall back to unmeasured execution. In measured mode, Landlock withholds broad /proc/self EXECUTE and grants READ_FILE|EXECUTE only to the exact source inode after device/inode equality verification.
- **Observed:** on a disposable 128 MiB ext4 image formatted with -O verity, FS_IOC_ENABLE_VERITY succeeded with SHA-256 and 4096-byte Merkle block size. Unmeasured source and wrong manifest digest were rejected before fork; correct source launched and executed after group release; ref digest tampering caused ESTALE. Strict suite 21/21 PASS; ten full positive-suite repeats 10/10; default no-fixture suite PASS; GCC analyzer clean; ASan/UBSan applicable cases PASS under CP152 compatibility mode; AArch64 production-style object compile PASS; x86-64 cross-build PASS (not executed natively).
- **Verdict:** PASS for the separate FS-verity direct-source launch path in the isolated userspace prototype on this host.
- **Does not prove:** owner-signed manifest verification in the fixture, Zero Core BPF allow-map enrollment, kernel-first launch sequencing, production broker/Guardian integration, native x86 execution, hardware qualification, independent review or production readiness.
- **Evidence:** integration/zero-process-lifecycle/results/cp160-fsverity-source-launch-20261223.
