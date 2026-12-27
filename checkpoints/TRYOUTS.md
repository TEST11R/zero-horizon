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
- Final post-review validation: make -C zero-core -j2 all PASS; make -C zero-core -j2 test-portable PASS; make -C zero-core -j2 BIN=bin-x86 CC=x86_64-linux-gnu-gcc all PASS (compile-only); final broker/owner LOCK QEMU matrix 3/3 fresh boots PASS.\n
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

## ZH-T071 — CP167 source availability check (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- **Target:** cloud workspace `/workspace`; branch `work/project-status-sync` at `4d8341a94f4107afa41041f35003d537b5821a6b`; remote `origin` `TEST11R/zero-horizon`.
- **Method:** `git fetch origin --prune`; `git cat-file -t 0fba671`; `git rev-parse origin/work/cp096-full-lock-receipt-prefix-e2e-20261222`; GitHub commit lookup for `0fba671`; search for `zero-core/tests/results/cp167-owner-mediated-workload-dispatch-20261223/`; search `zero-core` for `APP_SPAWN`.
- **Observed:** `0fba671` is not a valid object in this checkout. GitHub returned no commit for that SHA. The named remote branch exists and tips at `0a7cf3660fe535688f121b5d6e2a5d1b522c7d5d` (`CP160: add FS-verity measured-source launch path`). The CP167 evidence folder is absent. Current `zero-core/` has no `APP_SPAWN` symbols.
- **Verdict:** BLOCKED for CP167 reconciliation. The commit remains unavailable in this environment.
- **Does not prove:** that the owner never created `0fba671` on another machine. It proves only that this repository and its remotes do not currently contain it.

## ZH-T072 — Zero Workload contract, Host OS backend, fail-closed Zero-native interface, Mini Horizon orchestration (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- **Target:** Linux 6.12.120+ x86_64; uid 1000; Rust/Cargo 1.85.0; Python 3.12.3; GCC 13.3.0.
- **Method:**
  - `cd components/mini-horizon && cargo fetch --locked && cargo fetch --locked --manifest-path ../zero-workload/Cargo.toml && sh ci/check.sh`
  - `make -C zero-core -j2 all`
  - `make -C zero-core -j2 test-portable` (first attempt BLOCKED: missing `cpio`; after installing `cpio`, rerun)
- **Observed:**
  - Zero Workload: 27 Rust tests passed, 0 failed. Includes Zero-only rejection in Host OS mode, degraded/root denial, crash, timeout, cancellation, stale/invalid receipt, generation revoke, cleanup, Zero-not-ready, missing/invalid receipt, expired lease, revoked generation, and no Host OS fallback.
  - Mini Horizon V2: 155 Rust tests passed, 1 ignored; 12 client-template tests; 8 SSDB restart-evidence verifier tests; fmt, clippy `-D warnings`, and release build passed.
  - `make -C zero-core -j2 all`: PASS.
  - `make -C zero-core -j2 test-portable`: PASS after `cpio` was installed. The first run failed with `BLOCKED T-104: missing cpio`.
- **Verdict:** PASS for the implemented Host OS / fail-closed Zero-native / Mini Horizon orchestration slice on this host.
- **Does not prove:** CP167 integration, Zero OS measured admission, production Auth/SSDB, namespace/cgroup/seccomp enforcement on every host, hardware isolation, or release readiness.

## ZH-T073 — Action Registry, Work Module Registry, template scaffolding and Host OS invocation path (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- **Target:** Linux 6.12.120+ x86_64; uid 1000; Rust/Cargo 1.85.0; Python 3.12.3; GCC 13.3.0. Branch `cursor/zh-022-025-action-work-module-00b7`, built on merge of PR #16 (`5810dbfcb98843cc05b78a832f7314987d682fec`) into `work/project-status-sync` (`d836a344cd16`).
- **Method:**
  - `cd components/mini-horizon && cargo fetch --locked && cargo fetch --locked --manifest-path ../zero-workload/Cargo.toml && sh ci/check.sh`
  - `cargo test --locked --offline --all-targets --all-features` for `zero-workload` and `mini-horizon`
  - Fresh sample app: `python3 tools/create_client_app.py --name "Sample App" --slug sample-app --publisher example.publisher --runtime rust --sdk-path "$(pwd)" --output /tmp/zh-sample-app-final` then `cargo test --locked --offline`
  - `make -C zero-core -j2 all`
  - `make -C zero-core -j2 test-portable`
- **Observed:**
  - `sh ci/check.sh`: PASS
  - Zero Workload: 27 Rust tests passed, 0 failed
  - Mini Horizon V2: 171 Rust tests passed, 1 ignored; 12 client-template tests; 8 SSDB restart-evidence verifier tests; fmt, clippy `-D warnings`, and release build passed
  - Fresh generated sample app: compile PASS; 1 lib test + action_contracts + work_module_contracts passed
  - `make -C zero-core -j2 all`: PASS
  - `make -C zero-core -j2 test-portable`: PASS
- **Verdict:** PASS for the in-memory ZH-022–ZH-025 / V2-018–V2-021 slice on this host, including Host OS invocation, two-app isolation, grant revocation, cancellation, module upgrade/rollback, and fail-closed Zero-native denial without Host OS fallback.
- **Does not prove:** CP167 integration, live Zero-native measured execution, canonical Auth/SSDB durability, isolated third-party module execution, or release readiness.

## ZH-T074 — Durable Host OS runtime, authenticated UDS IPC, isolated Work Modules, signed Auth, dual-mode conformance (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- **Target:** Linux 6.12.120+ x86_64; uid 1000; Rust/Cargo 1.85.0; Python 3.12.3; GCC 13.3.0. Branch `cursor/zh-finish-runtime-durability-ipc-d46f`, built on PR #17 HEAD `12c0318372f143719d4f80053f4b78d527a7e695`. Engineering commit `b2caceb595481f16615fd34539eac2f8d5024598`.
- **Method:**
  - `cd components/mini-horizon && cargo fetch --locked && cargo fetch --locked --manifest-path ../zero-workload/Cargo.toml && sh ci/check.sh`
  - `cargo test --locked --offline --all-targets --all-features` for `zero-workload` and `mini-horizon`
  - Fresh Rust sample: `python3 tools/create_client_app.py --name "Sample App" --slug sample-app --publisher example.publisher --runtime rust --sdk-path "$(pwd)" --output /tmp/zh-sample-rust` then `cargo test --locked --offline` and `cargo clippy --locked --offline --all-targets -- -D warnings`
  - Fresh Python sample: `python3 tools/create_client_app.py --name "Sample App" --slug sample-app --publisher example.publisher --runtime python --output /tmp/zh-sample-python` then compileall + unittest
  - Live UDS: start `mini-horizon-runtime --fixture-setup` and run both generated apps with `MINI_HORIZON_SOCKET`, `MINI_HORIZON_APP_SEED` and `MINI_HORIZON_TENANT`
  - `make -C zero-core -j2 all`
  - `make -C zero-core -j2 test-portable` (first attempt BLOCKED: missing `cpio`; after installing `cpio`, rerun)
- **Observed:**
  - `sh ci/check.sh`: PASS
  - Zero Workload: 27 Rust tests passed, 0 failed
  - Mini Horizon V2: 185 Rust tests passed, 1 ignored; 12 client-template tests; 8 SSDB restart-evidence verifier tests; 2 Python IPC tests; fmt, clippy `-D warnings`, and release build passed
  - Fresh generated Rust sample app: compile PASS; 1 lib test + action_contracts + work_module_contracts passed; clippy `-D warnings` PASS; live UDS handshake PASS
  - Fresh generated Python sample app: compileall PASS; 8 config tests PASS; live UDS handshake PASS
  - `make -C zero-core -j2 all`: PASS
  - `make -C zero-core -j2 test-portable`: PASS after `cpio` was installed. The first run failed with `BLOCKED T-104: missing cpio`.
- **Verdict:** PASS for the local Host OS durable runtime, authenticated UDS IPC, isolated Work Module subprocess execution, local Ed25519 Auth embedding, restart/tamper/rollback denial, two-app isolation, live module upgrade/rollback, grant revocation, and fail-closed Zero-native denial without Host OS fallback.
- **Does not prove:** CP167 integration (`0fba671` remains unavailable), live Zero-native kernel `APP_SPAWN` execution, canonical SSDB GRID service custody, production host qualification, Terminal V4 pilot, or release readiness.

## ZH-T075 — CP167 source reconciliation and local Zero-native APP_SPAWN/APP_QUERY/APP_STOP wiring (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- **Target:** Linux 6.12.120+ x86_64; uid 1000; Rust/Cargo 1.85.0; Python 3.12.3; GCC 13.3.0. Branch `cursor/zh-cp167-zero-native-dispatch-2e8b`, built on PR #18 HEAD `cf5131687a33544b5b07bb35440c398f64a1646b`. CP167 import `c579f0b8a1842f7c38dbdefb58b0436822920194`. Engineering commit `18f7ee7d4ce3bfa990d3de055164a27dfa1d90a4`.
- **Method:**
  - `make -C zero-core -j2 all`
  - `make -C zero-core -j2 test-portable`
  - `make -C zero-core test-supervisor-dispatch-protocol test-supervisor-lease-handshake`
  - `make -C integration/zero-process-lifecycle test CC=gcc`
  - `cd components/mini-horizon && cargo fetch --locked && cargo fetch --locked --manifest-path ../zero-workload/Cargo.toml && sh ci/check.sh`
  - `cargo test --locked --offline --all-targets --all-features` for `zero-workload` and `mini-horizon`
- **Observed:**
  - `make -C zero-core -j2 all`: PASS
  - `make -C zero-core -j2 test-portable`: PASS
  - supervisor dispatch protocol: PASS
  - supervisor lease handshake: PASS
  - lifecycle suite: PASS, with positive FS-verity fixture SKIPPED because none was supplied
  - kernel-admission RPC suite: PASS, including owner-thread SIGTERM
  - `sh ci/check.sh`: PASS
  - Zero Workload: 32 Rust tests passed, 0 failed
  - Mini Horizon V2: 188 Rust tests passed, 1 ignored; 12 client-template tests; 8 SSDB restart-evidence verifier tests; 2 Python IPC tests
- **Verdict:** PASS for local CP167 source reconciliation, C protocol/lifecycle tests, CP167 Unix-socket `APP_SPAWN` → `APP_QUERY` → `APP_STOP` plus retryable cleanup, and Mini Horizon Zero-native fail-closed/success harness paths.
- **Does not prove:** live Zero OS QEMU/hardware boot on the 21C OS image, recovery of the 16 omitted `.gz` serial logs, canonical SSDB GRID custody, Terminal V4 pilot, or release readiness. The omitted logs remain intact on `era`.

## Integrated Host OS signed owned-process exit observation (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base: `2b9ce2f062247dd50dc40013409c6b6707a881e2`, `work/project-status-sync`; Linux disposable local workspace, Rust/Cargo 1.89.0. No live service changes.
- `cargo test --release --locked --offline --test owned_exit -- --nocapture`: PASS, real worker 20 cycles; readiness denied before exit, exact input/task/owner/signature checks, changed input and outcome, wrong signer/process, false descendant scope, foreign identity, key replacement and restart-pending negatives, stable signed readback on restart. Final run snapshot apparent/allocated bytes: (7,399, 8,192) to (140,947, 143,360).
- `cargo test --release --locked --offline --lib`: 11 passed, zero failed. `cargo build --release --locked --offline`: PASS. Git whitespace check PASS.
- New authenticated ZHIP `observe_owned_exit` and pinned-key SDK verification compile. The real worker test exercises the runtime observation/verification directly; no live socket or browser test was run. This observation is explicitly Host OS owned process only, descendants unconfirmed; it cannot release Terminal's lease. Independent containment and exact descendant proof, trusted key provisioning to Terminal, live IPC/browser and canonical GRID remain open.

## Terminal helper operation fence (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base `d803d15a291818237ebbb70869975f617d9f19a0`, `work/project-status-sync`; local Linux sandbox, Rust/Cargo 1.89.0. No live service changes.
- Bound the existing installed Terminal helper to the verified app/publisher and exact action/capability/operation/module. Explicit payload-operation matching precedes workdir/launch/reservation; worker requires runtime-selected op and independently rechecks payload consistency. Generic apps no longer auto-select installed Terminal helper.
- `cargo test --release --locked --offline --test owned_exit`: 2 passed (real generic/helper route test and 20 real PTY-module worker cycles, denied wrong/duplicate selectors before reservation). `cargo test --release --locked --offline --lib`: 12 passed. `cargo test --release --locked --offline --test action_module_pipeline --test workload_orchestration`: 11 passed. `cargo build --release --locked --offline`: PASS. Git whitespace check PASS.
- This is a local exact helper-routing fence, not independent filesystem resource authority, descendant containment, live IPC/browser, or canonical Auth/GRID qualification. No production grant or existing service changed.

## Host OS Terminal wrapper descendant lifecycle (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base `1215515123f552b3dd37ad25d461356d0fed1af1`. Linux disposable local workspace, Rust/Cargo 1.89.0. Host-only subreaper, bounded adopted-child reaping; no Zero-native downgrade.
- `cargo test --release --locked --offline --test owned_exit -- --nocapture --test-threads=1`: 3 passed, including a gated real orphaned child that remains alive after helper parent has been reaped; wrapper did not exit until child release and observed exit. Real 20-cycle fixture and generic/helper routing passed. Earlier parallel run of a separate fixture hit ETXTBSY (two tests passed); final full serial run passed.
- `cargo test --release --locked --offline --test action_module_pipeline --test workload_orchestration`: 11 passed. `cargo build --release --locked --offline`: PASS. Git whitespace check PASS.
- No live services or kernel policy changed. Normal Host OS wait behavior is not a qualified independent containment receipt, terminal lease release, or live browser test; cgroup not writable in this disposable lab. Signed owned-exit scope remains unchanged.

## Framed ZHIP historical exit read (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base `4ea828e450522a5766e94f47d24686161b944c5b`; local isolated Linux, Rust/Cargo 1.89.0. Preserved concurrent progress record.
- `cargo test --release --locked --offline --test owned_exit -- --nocapture --test-threads=1`: 3 passed. After the real 20-cycle fixture and durable restart, a connected Unix socket pair exercised the actual `IpcServer::serve_once`, Ed25519 client handshake, framed `observe_owned_exit`, exact persisted signature verification against the independently expected fixture authority key, anonymous/cross-app/unknown task refusal. No TCP or Unix listener was opened by this fixture. Final apparent/allocated snapshot (7,330, 8,192) to (142,020, 143,360).
- This is local framed IPC evidence, not a normal live service listener, independent installed signer custody, descendant containment, Terminal lease release or browser E2E. No live or production changes.

## Terminal helper workspace root admission (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base `0bef06aa3e3750b68854130b0c51ffd8670a4eb0`; local Linux sandbox with Rust/Cargo 1.89.0. No live changes. Runtime now checks the exact configured workspace independently of the request; no new caller path authority. Default matches the installer; trusted custom root is an explicit runtime startup option.
- First focused run denied fixture's noncanonical `../` temporary path as intended; corrected the fixture to use its canonical allocated directory, not the runtime rule. Final focused test passed including exact path positive, unrelated workspace, duplicate/mismatched op, and zero reservations on refusal; real worker 20 cycles, local signed framed observation and gated descendant tests. This is not a native browser or independently isolated filesystem/PTY authorization claim.

- Final `cargo test --release --locked --offline --test owned_exit -- --nocapture --test-threads=1`: 3 passed; `--lib`: 12 passed; `cargo build --release --locked --offline`: PASS. Git whitespace check PASS. Custom startup option compiled, live listener not started.
## Integrated Terminal release rerun and exact graceful browser detach (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base `e4810b0db07a2371bd116813bbf21c42fe2068dc`, local Linux / Rust 1.89.0. Combined `cargo build --release --locked --offline -p arcum-zh-host` passed; `--bin arcum-zh-host` 5/5 (114.47 s including persistence/HostFacts) passed. First `--test files` both denied the noncanonical `../` temp path; rerun in the canonical same local temp directory 2/2 passed, docs guard passed. No policy relaxation.
- Changed explicit browser close to detach the exact authenticated session and attempt one bounded existing authority-checked worker Close in a blocking task while keeping the local permit. If a concurrent exchange owns the transport, cancel locally. HTTP still reports local disconnection only, no native lease release or fabricated completion.
- `cargo test --release --locked --offline -p arcum-control --lib graceful_detachment_is_exact_and_preserves_inflight_ownership`: PASS. `cargo build --release --locked --offline -p arcum-zh-host`: PASS. `cargo test --release --locked --offline -p arcum-zh-host --bin arcum-zh-host runtime::relay_tests -- --test-threads=1`: 2/2 passed. No live HTTP/browser or independent supervisor qualification.
## Per-enrollment local Host OS binding identity (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base `b196cdc0c97e769de72d5d9841fc540c92858f1c`, local Linux Rust/Cargo 1.89.0. Fresh enrollment records exact local host-binding hash of Ship/resource/connector/generation/device public key instead of universal constant; state and identity file must match. Legacy state retained without rewriting or migration.
- `cargo test --release --locked --offline -p arcum-zh-host --bin arcum-zh-host -- --test-threads=1`: 6 passed on the production code change (including fresh/reopened HostFacts, signed pending claim reopen and per-enrollment identity). Final additional focused `local_identity` filter: 2 passed, including legacy absent identity and new-format missing/mismatch refusal without rewriting state. `cargo build --release --locked --offline -p arcum-zh-host` and integrated docs guard passed. No live state or credential file changed.
- This is a local binding identifier, not independent host attestation or signer custody. No signed-in browser or independent lease closure qualification.

## Integrated Terminal historical owned-process readback (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base `c6011e985bac6052d7919adcd709ea5aabffc95e`; local Linux / Rust 1.89.0. The actual Terminal relay now retains exact dispatch-bound invocation/admission and, only with an operator-pinned public key, attempts one historical signed exit read after relay teardown. This never releases an independent native lease or asserts descendant proof. No new authority credentials, deployments or live services changed.
- `cargo test --release --locked --offline -p arcum-zh-host --bin arcum-zh-host zhip::tests`: 1 passed; actual producer wire serialization test including distinct wrong pin/task/input/overclaim and duplicate admission refusal. Test-only reuse of producer contract, no runtime dependency in Terminal product. `cargo build --release --locked --offline -p arcum-zh-host`: PASS. Relay tests 2/2 passed; docs guard and Git whitespace check passed. No actual live listener readback or independently provisioned signer custody was available for this test.

## Optional exact distinct-UID Host OS Terminal IPC access (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base `db3b573aef3d89f7484d878fe90db6a6ec3b7084`; operator opt-in distinct non-root Terminal UID and tenant, no existing service accounts or ownership changed. Exact kernel peer UID is only transport admission; Ed25519 enrollment and action grant checks remain required. Separate peer cannot enroll or register apps/modules and must use exact Terminal identity and scoped request classes. Existing default same-UID behavior unchanged; Zero-native rejects this Host OS option.
- `cargo test --release --locked --offline --lib peer_tests`: 1 passed (exact UID/tenant/app/publisher and request-class refusal, no owner equivalence). `cargo test --release --locked --offline --test owned_exit -- --nocapture --test-threads=1`: 3 passed, 20 real worker cycles and existing authenticated framed socketpair regression. `cargo build --release --locked --offline`: PASS. Git whitespace check PASS.
- Cross-UID deployed connection, separately provisioned runtime-key custody, installer service identity migration and independent descendant containment remain unqualified. No new account, listener on live host, credential, root privilege or lease release occurred.

## Non-destructive IPC startup socket collision refusal (2026-12-24)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base `56be6597a3a5a73a4deb750be369e4a4902f6d4a`; local Linux / Rust 1.89.0. Never unlink an existing configured socket pathname. Preflight rejects occupied entries before activation/seed/state/status writes; bind remains the final collision check and readiness status follows successful bind. Manual stale paths require verified owner cleanup; normal systemd runtime-directory lifecycle unchanged.
- `cargo build --release --locked --offline`: PASS. `cargo test --release --locked --offline --test ipc_socket_collision --test owned_exit -- --test-threads=1`: 4 passed. Actual optimized runtime rejected a regular file, dangling symlink and directory without modifying the occupied entries, previous status, seed or state; authenticated framed socketpair and real worker fixture regressions passed. `cargo test --release --locked --offline --lib`: 13 passed. Changed Rust files passed rustfmt; workspace-wide formatting check reported existing unrelated formatting differences (not changed). Git whitespace check PASS.
- No newly bound socket, active listener collision, separate-service UID custody, persistent descendant closure, or live browser session was qualified. No live changes.

## Managed installer readiness and exact enrollment gate (2026-12-25)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Base `23eb3503e138db34a7c5ce9f15902aa675453562`. Failure-first installer fixture reproduced five false-success conditions after correcting harness argument handling. Managed startup now checks actual socket presence, current active systemd MainPID and exact post-bind status/mode/paths; no downstream startup before readiness. Enrollment is compulsory and readiness rechecked before Terminal start and success; forced Zero OS timeout exits 3 without Host OS fallback. Explicit no-systemd staging remains pending.
- `bash -n install.sh`: PASS; final `python -m unittest -v integration.test_terminal_install`: 3 passed (15.564 s), including 9 negative readiness cases, denied enrollment/lost readiness, six correctly scoped ready rerun/mode cases, staging twice and bind regression. The managed fixture substitutes service-manager, build and socket-stat observations; it exercises actual installer control flow but is not real systemd/socket/enrollment qualification.
- Runtime `cargo build --release --locked --offline`, real executable `--test ipc_socket_collision` (1 passed), integrated Terminal `cargo build --release --locked --offline -p arcum-zh-host` and docs guard passed on Rust 1.89.0. Existing unrelated Rust warnings preserved. Git whitespace check PASS. No live service, key or production changes; actual managed restart/reconnect, browser and independent closure still unqualified.

## ZH-T076 — Terminal V4 TLS proxy reset resilience (2026-12-26 IST)

**AI implementation and live deployment; NOT RELEASE, not independently reviewed by a human specialist.**

- Diagnosed the live Terminal User listener failure from the retained zero-horizon-terminal-v4.service journal. A client reset during TLS wrap_socket raised OSError (ENOTCONN) and ConnectionResetError (ECONNRESET) outside the prior ssl.SSLError-only handler, terminating the User accept thread while Admin remained available.
- Updated scripts/zero-horizon-tls-proxy with wrap_tls_client(): TLS negotiation socket errors are connection-local; the client is closed and the listener returns to accept(). Existing fail-closed supervisor still terminates the proxy if a listener itself exits.
- Added integration.test_terminal_tls_proxy_supervision.test_tls_client_disconnects_do_not_kill_listener, which simulates ENOTCONN and ECONNRESET on separate clients and proves a later healthy client is accepted by the same listener. The listener-startup failure test is retained. Focused proxy suite: 2 passed.
- Disposable source-proxy E2E under unprivileged zero-horizon UID/GID on temporary loopback ports 39446/39447: both listeners started, invalid TLS client dropped, and both subsequent HTTPS requests returned HTTP 200.
- Before live replacement, verified persisted Terminal V4 bridge.json, admin.json, ids.json, exact binds 127.0.0.1:18792/18793, selected pair and host PID socket ownership. Deployed atomically to /usr/local/bin/zero-horizon-tls-proxy after dated backup /usr/local/bin/zero-horizon-tls-proxy.bak.20261226-014336; only zero-horizon-terminal-v4.service restarted.
- Deployed proxy SHA-256 f51d23c719e873c9be7e3519081c421e0cc2224913eb964d2a069061ae8e9001; previous installed SHA-256 6ee02330605e6e03dd956abec09a93a3c746ccc7f1f9f8c61197f4c19b203567. Service active, MainPID 1849882, NRestarts 0. User 39444 and Admin 39445 both returned HTTP 200 after restart.
- Five live stress cycles sent abortive TLS resets to both User and Admin (10 resets total); both endpoints returned HTTP 200 after every cycle.
- Complete pinned Rust 1.85 Mini Horizon / Zero Workload CI job job_3679c5760866: exit 0; format, strict Clippy, all-target/all-feature tests, client-template and SSDB restart guards, Python IPC and release builds passed; combined Terminal installer/Panel/proxy suite 19/19 passed. One existing recovered-client cross-process test remained intentionally ignored by its pinned SDK fixture contract; Python IPC emitted non-fatal ResourceWarnings.
- HTTP 200 and TLS continuity prove endpoint availability only. They do not prove authenticated live browser E2E, Terminal app enrollment, canonical grants, Zero OS mode, or the first real Terminal pilot. These gates remain open.
- No Zero Horizon runtime, Panel or SSDB service was restarted; no public port/firewall or canonical database changed; no main merge or release occurred.


### Additional Zero Core portable verification (2026-12-26 IST)

- Built the full Zero Core target set with build output isolated at /tmp/zero-core-zh-t076/bin: `make -C zero-core BIN=/tmp/zero-core-zh-t076/bin -j2 all` passed, including the production BPF custody source verifier.
- `make -C zero-core BIN=/tmp/zero-core-zh-t076/bin -j2 test-portable` passed with exit 0. This exercised the recorded CP056–CP150 policy/custody and Guardian/nonce-journal cases, portable crypto/channel/owner/seal/lease/recovery/manifest tests, Unix transport and evidence verifiers. The legacy exec-manifest shell test expects the owner binary at zero-core/bin/arcum-owner even when BIN is overridden; the first redirected run stopped at that path lookup. The unchanged binary was staged only at that expected path for the rerun, and removed after the successful suite.
- These are local portable/native tests and source-verifier results, not live Zero OS boot, KVM/Firecracker/jailer or physical power-loss qualification. The later CP150 tests do not close the remaining CP151+ / host-root / physical hardware / independent-review gates.


## Proxy source-fix commit publication

- Local proxy source/test commit: 812b2416438a58a94e4836090eb2412fc6142d67.
- Published GitHub proxy source/test commit: 74478250c80ee4c1a4cd99724af8d44c15cc45dc.
- Local tree and GitHub branch tree are identical: ee454e0e10f4011c6c5c19bb96eff98b62723d90. The remote commit advances the pre-existing remote feature branch using its expected-head lease; publication remains on work/zh052-three-axis-mode only.
- Host working tree is clean. No merge into main or PR/production release was performed.


## ZH-T077 — CP161–CP167 evidence recovery and fresh kernel-first dispatch matrix (2026-12-26 IST)

**AI work, NOT RELEASE, not independently reviewed by a human specialist.**

- Recovered 16 compressed historical serial logs (12 CP161–CP166 and 4 CP167) from the preserved `/data/gpt-zero/zero-horizon-cp087/` evidence checkout into the active Zero Horizon workspace. The source mirror was read-only; 137,478 bytes were copied. CP161–CP166 `SHA256SUMS`: all 23 entries pass. CP167 source/evidence ledger: 44/44 entries pass.
- Inspected the retained serial markers: CP162 includes CP159/CP162 pidfd-verifier checks and Guardian failover; CP164/165 measured-exec/Guardian; CP166 production broker and LOCK-channel markers; CP167 standard manifest order 3/3 and supervisor-first order 1/1 all include APP_SPAWN, APP_QUERY, owner-mediated pidfd APP_STOP and supervisor non-dispatchability.
- Fresh AArch64 QEMU TCG production broker + measured-dispatch matrix on the current unified checkout: **3/3 passed** using the Oracle 7.0.0-1017 kernel (SHA256 in `zero-core/tests/results/zh-t077-cp166-cp167-fresh-qemu-20261226/input-sha256.txt`). Each run passed the signed-manifest production broker/supervisor E2E, LOCK channel negative matrix, same-channel post-LOCK denial, measured APP_SPAWN, live APP_QUERY, owner-mediated pidfd APP_STOP, stopped APP_QUERY and supervisor non-dispatchability. No kernel panic/BUG/workqueue warning signature was found. Compressed serial logs are retained in that result directory.
- Zero Core full build and portable suite rerun passed. The portable suite needed the unchanged owner binary staged temporarily at its legacy hard-coded path; the temporary path was removed after the successful run. Zero process-lifecycle and kernel-admission-RPC suites were rebuilt with `-Wall -Wextra -Werror` and passed. The optional positive FS-verity fixture and kernel-first lifecycle fixture were skipped in that local test invocation because no fixture was supplied; the fresh QEMU production manifest path above independently exercised measured launch/dispatch.
- QEMU TCG is emulated guest evidence, not native KVM, Firecracker/jailer, physical hardware or Zero OS 21C image qualification. Live Mini Horizon provider composition, canonical SSDB GRID/Auth/AMF/ANP, Terminal V4 pilot, host-root/TPM anti-rollback, physical power-loss and independent kernel/LSM/BPF/Guardian review remain open.
- No live service was restarted, no public port/firewall changed, no main merge or release occurred. `/data` remained at approximately 1.3 GB available; heavy build output stayed under `/tmp` except the normal ignored Zero Core `bin/` build outputs.


### ZH-T077 follow-up — Guardian matrix and 21C lab image boot (2026-12-26 IST)

- Guardian QEMU TCG matrix: 5 modes x 3 boots = 15/15. Markers: ZH073 primary signal-helper interruption; ZH067 live in-flight progress takeover; ZH067 already auto-reaped target skip; ZH068 primary survives standby crash; ZH069 dual-Guardian loss fails closed at lease expiry. All logs retained under `zero-core/tests/results/zh-t077-guardian-recovery-qemu-20261226/` and SHA256SUMS passes.
- The exiting-target test initially failed because the harness looked up an inventory slot after task_free had removed the target identity. The harness now captures the slot while the workload is live and seeds the fixed progress array using that captured slot after exit. Recompiled and reran the corrected scenario 3/3. No production enforcement source was changed.
- Fresh direct UEFI boot of the separate x86_64 21C Milestone-2 lab image on QEMU TCG passed 1/1; OVMF boot, signed policy acceptance, persistent store, boot-confirm, query/lockdown and Tier-1 smoke markers passed. Evidence: `checkpoints/evidence/ZH-T077-21C-LAB-UEFI-BOOT-20261226/`.
- The same boot reports overall=degraded; SSDB/Mini Horizon/zero-ai are absent and `zero-app ai evaluate` returns 422 unknown field actor. Image is four-disk, networking disabled, lab-key only. Actual raw image SHA256 matches `SHA256SUMS` but the separate `IMG.sha256` is stale/mismatched. Do not call this a one-disk or release image.


### ZH-T077 follow-up — full Zero Core portable suite and restart-floor audit (2026-12-26 IST)

- Full Zero Core build passed with outputs under `/tmp/zh077-zero-core-bin`.
- Full `make -C zero-core BIN=/tmp/zh077-zero-core-bin -j2 test-portable` passed after fixing a test-runner path assumption: `tests/exec-manifest-cli-test.sh` now accepts `ARCUM_OWNER_BIN`, and the Makefile passes the selected `$(BIN)/arcum-owner`. This removes the prior hard-coded `zero-core/bin/arcum-owner` path and permits isolated/out-of-tree build directories.
- Fixed the CP081 guest test's partial struct initializer by explicitly setting unused `ready_fd` and `release_fd` to -1. The guest binary rebuilds without the previous missing-field initializer warning. This is test-harness hygiene, not a production policy change.
- Independently reran `test-supervisor-lease-handshake`, `test-seal-recovery` and `test-seal-recovery-faults`: all passed. The handshake tests prove ARMED and RECOVERED broker-restart cases restore the durable lease generation floor, reject stale generation 1 and accept fresh owner-signed generation 2. Recovery concurrency, partial append, fsync failure and crash-cut tests also pass.
- Source audit confirmed production startup validates/prepares the recovery journal before opening the broker listener; interrupted recovery requires fresh owner proof; generation equality is checked before Guardian pair startup; the pair registers both Guardian pidfd identities before BPF ARM.
- Corrected `docs/REMAINING-WORK-PLAN.md`: local owner-generation persistence/restart replay protection is implemented and tested. Still open is a full production broker restart with surviving old Guardian processes/map/link FDs, fresh owner proof and fresh Guardian-pair registration, plus host-root/provider snapshot anti-rollback and physical power-loss.
- Full portable test output also verifies CP056–CP150 production BPF custody invariants, CP125/126 restart floors, CP137 rollback denial and CP150 concurrent recovery completion. No live service was restarted.


### ZH-T078 — 21C x86_64 network candidate (2026-12-26 IST)

- Built a separate x86_64 21C kernel candidate with `CONFIG_INET=y`, `CONFIG_NETDEVICES=y`, `CONFIG_VIRTIO_NET=y`, `CONFIG_VIRTIO_PCI=y`. Source commit `4c7fe8a6e42d1f4d25ef3f551c3cbc76c70131fb`, clean source tree. Candidate bzImage SHA-256 `f93d285dedb731fb7b1b1dc420815c403318e18dd0ccc1eec881ba0f34bea810`.
- Fresh disposable QEMU TCG q35 boots with virtio-net-pci passed 3/3: DHCP lease `10.0.2.15`, gateway ping `10.0.2.2`, DNS via `10.0.2.3`, and clean guest power-down. Evidence: `checkpoints/evidence/ZH-T078-X86-NETWORK-20261226/`.
- Corrected the original four-disk image's `IMG.sha256` manifest; it now verifies against raw image SHA-256 `c41061d5bd55c3c9611d049ab427732e390ae49a5225122b98a9ca7075bc9d64`. The original image and original kernel were not replaced.
- Original 21C config lacks BPF LSM and BTF; separate BPF-LSM+BTF build is in progress. The static x86_64 CP167 broker build is not runtime-usable because it dlopens OpenSSL 3 from a static binary; no broker was staged. Network smoke used `lsm=capability` and is not measured UEFI/D4, Zeromium policy or app-stack qualification.
- See `checkpoints/ZH-T078-2026-12-26.md` and the updated immediate next engineering batch in `docs/REMAINING-WORK-PLAN.md`.


ZH-T078 — Combined Zeromium + BPF LSM CP167 x86_64 qualification (2026-12-26 IST)
- Removed BPF probe-read helper use from Zero Core seal programs; replaced with BTF-typed direct field loads, a `wake_up_new_task` fentry publication hook, and a procfs `/proc/cmdline` inode-identity exception.
- x86_64 runner now defaults to the combined Zeromium+BPF LSM stack. QEMU TCG matrix passed 21/21: seven modes × three fresh runs (full seal init, Guardian owner death, task-free cleanup, capacity cleanup, concurrent reaper, full-capacity primary crash-after-signal failover, supervisor-exit cleanup).
- Separate procfs policy E2E passed: owner can read cmdline/status; non-owner gets EPERM for status but can still read cmdline.
- Evidence: `checkpoints/evidence/ZH-T078-X86-COMBINED-LSM-20261226/` (21 compressed serial logs, runner input hashes, separate proc-policy log, source runner and SHA256SUMS).
- Limitation: disposable initramfs has no readable zcored measurement; policy binding remains disabled/no protected identity. This is not measured production boot. DEBUG_FS/KPROBE_EVENTS/UPROBE_EVENTS and tracefs/debugfs mediation remain independent security gates. AArch64 parity is now complete: the same seven-mode combined LSM matrix passed 21/21 on AArch64; see the following AArch64 evidence section.


ZH-T078 — AArch64 combined Zeromium + BPF LSM CP167/Guardian qualification (2026-12-26 IST)
- Built AArch64 kernel from clean 21C source with BPF_LSM, BTF, FUNCTION_TRACER and DYNAMIC_FTRACE_WITH_ARGS. Image SHA-256: `61aaa2d5e031d656e287a4c2b0e9357566a487ac5901badfb9aeeb961f840588`; task_struct BTF parsed successfully.
- QEMU virt/Cortex-A72 TCG with `lsm=capability,bpf,zeromium` passed 21/21 (seven modes × three runs): full seal init, Guardian owner death, task-free cleanup, capacity cleanup, concurrent reaper, CP102 full-capacity primary-crash-after-signal failover, supervisor-exit cleanup.
- Full-seal-init/procfs policy passed 3/3; all 21 logs show 18 BPF links loaded/pinned; CP102 primary/standby failover passed 3/3.
- Evidence: `checkpoints/evidence/ZH-T078-ARM64-COMBINED-LSM-20261226/` (21 compressed serial logs, input digests, BTF task_struct output, runner versions and SHA256SUMS).
- Limitation: test rootfs has no readable zcored measurement; Zeromium policy binding disabled/no protected identity. Not a measured production boot or authenticated D4 image. DEBUG_FS/KPROBE_EVENTS/UPROBE_EVENTS and tracefs/debugfs mediation remain security review gates.


ZH-T078 final software validation (2026-12-26 IST)
- Zero Core full build and portable suite passed; production BPF custody verifier passed CP056–CP150, including updated CP081/082 and CP101/102 invariants. No production binary installed.
- Mini Horizon V2 / Zero Workload pinned Rust 1.85.0 full CI passed: formatting, strict Clippy, all-target/all-feature tests, client templates, SSDB restart guard, Python IPC, debug/release builds, and 19/19 Terminal installer/Panel/TLS-proxy integration tests. One recovered-client cross-process test remains intentionally ignored pending pinned SDK fixture.
- Existing static broker/OpenSSL dlopen warning remains; no broker was staged in the 21C image. No claim of production broker qualification.


## ZH-T081 — Durable receipt headroom and live Host OS Terminal V4 verification (2026-12-26 IST)

**AI implementation and targeted live Host OS deployments; NOT RELEASE; not independently reviewed by a human security specialist.**

- Diagnosed live Host OS Terminal action denials after registration, module readiness, grants and provider binding had passed: Mini Horizon launched the workload but failed persisting its pending receipt. The live durable snapshot was 8,387,442 bytes, just under the old 8 MiB durable frame limit; JSON number-array serialization of the byte vector expanded the outer frame beyond that limit.
- Raised the still-bounded durable frame ceiling to 64 MiB as `MAX_PAYLOAD_BYTES` consistently across memory/file stores, frame encode and decode. Added a 9 MiB checkpoint/reopen regression and a new 64 MiB+1 hard-bound rejection test. Focused durable suite 5/5. Full Mini Horizon offline release all-target/all-feature suite 229 passed, 0 failed, 1 existing ignored over 41 harnesses. Formatting and strict all-target/all-feature Clippy with `-D warnings` pass.
- Diagnosed Panel Terminal action operation mismatch: generic action descriptor permission `invoke` was forwarded as grant operation, while the helper contract carries exact `read`, `list`, `write`, `mkdir`, `delete` and `exec` operations. Added a strict frozen `zh_op` mapping for publisher/action/capability/module/operation. Unknown or mismatched routes fail closed; other apps unchanged. Targeted Panel integration suite 20/20.
- Deployed runtime build to `/usr/local/bin/mini-horizon-runtime` after dated backup `/usr/local/bin/mini-horizon-runtime.pre-durable-limit-20261226-232929`; old SHA-256 `67e20be2d09a23f60536c494c438d453ee8fdc6382bbdb7810cd1551173617c7`, new SHA-256 `60376a313814826f16db0234d42920ab2c01bdeb4442d44ea3972c0154715f83`. Only `zero-horizon.service` restarted.
- Deployed Panel mapping source to `/usr/local/bin/zero-horizon-panel` after backup `/usr/local/bin/zero-horizon-panel.pre-terminal-operation-map-20261226-232950`; prior SHA-256 `9710454d252853528a08647cfb50ae58e53db5bab74868a62a8e40daebfe9f3e`, new SHA-256 `49c15a6bb11ab89faaca3d05e17343a35260bd464d629a42e2e01ea11bdc27a6`. Only `zero-horizon-panel.service` restarted for this deployment. Terminal V4 service was not restarted.
- After both fixes, live authenticated Panel actions returned task 1495 `terminal.system.status` and task 1496 `terminal.file.list` with `invoked`, `zw-admission-v1`, `zw-result`, `zw-exit-v1`. Durable snapshot grew to 8,969,262 bytes. File read task 1501 returned 174 bytes exactly matching workspace README SHA-256. Path traversal list task 1502 rejected `../` with `path escapes workspace`.
- PTY backend task 1506 round-tripped a unique marker and detached with ACK; task 1507 round-tripped a second marker and exited. Both child PTY sockets were removed. This validates backend PTY transport, not the signed-in xterm browser UI.
- Current grants for File Manager write/mkdir/delete expired on 2026-12-24. No privileges were broadened; create/write/delete roundtrip remains blocked until proper owner/canonical authority renewal.
- Local Pairing API reports standalone, no group/pairing revision, no local group authority, Arcum not installed, global authority false and zero trusted masters. No pairing/master/pin/invitation mutation occurred.
- Runtime remains Host OS (`host_managed_not_fully_activated`); the receipts above are not signed Zero-native CP167 receipts. Browser UI E2E and User/Admin session are not verified. T080 current-tuple LAB signature/positive D4 boot is still absent. Canonical Auth, SSDB GRID, AMF/ANP, owner-side production CP167 proxy, hardware, anti-rollback and independent security review remain open.
- No main merge, release, firewall change, Terminal V4 service restart, canonical database mutation, or private-key use.


## ZH-T082 — crash-recoverable full-runtime restore (2026-12-27 IST)

- Panel syntax + focused integration: `python3 -m py_compile scripts/zero-horizon-panel integration/test_local_pair_panel.py` PASS; `python3 -m unittest integration.test_local_pair_panel` **21/21 PASS**. Durable test receipt: `/data/zeromium-build/live-apps-grok/ZH-051-053-EXECUTION-EVIDENCE-20261226/T082-PANEL-RESTORE-CRASH-TESTS.RECEIPT.txt`.
- Runtime regression: `runtime_startup_fails_closed_while_a_restore_transaction_is_marked_active`; Mini Horizon full Rust 1.85 offline release all-target/all-feature test suite passed under non-root `sentinelx`. `cargo fmt --all -- --check` PASS. Strict Clippy + `ci/check.sh` result is recorded in ZH-T082 after this run.
- Crash tests kill a child after prior data-directory rename, after replacement directory install, and after config replacement; restart recovery restores exact prior state. No live data, panel/runtime service, or production bundle was changed.
- Limitations: process-kill only; no physical power-loss, storage/controller, provider snapshot, off-host restore or independent crypto audit.


## ZH-T083 — recovery-phase crash resumption and commit finalization (2026-12-27 IST)

- `python3 -m py_compile scripts/zero-horizon-panel integration/test_local_pair_panel.py`: PASS.
- `python3 -m unittest integration.test_local_pair_panel`: **24/24 PASS**. New tests cover SIGKILL during rollback and a second successful recovery pass, committed-journal crash/finalization without rollback, and fail-closed rejection of a mismatched journal binding without mutation.
- Broader `python3 -m unittest discover -s integration -v` and `sh components/mini-horizon/ci/check.sh` are rerun in the same verification job; append exact totals and status after completion.
- No live services, installed binaries, live data or production backup/restore were changed. Process-kill only; physical power-loss/provider snapshot/off-host and cryptographic review remain open.


## ZH-T084 — Terminal V4 Admin same-origin login hardening (2026-12-27 IST)

- `rustfmt --edition 2021 --check crates/arcum-control/src/native_admin.rs`: PASS (Rust 1.89).
- `cargo test --locked --offline -p arcum-control admin_origin_tests`: **3/3 PASS**.
- `cargo test --locked --offline -p arcum-control`: **68 passed / 0 failed / 2 ignored**.
- `cargo test --locked --offline --workspace`: **180 passed / 0 failed / 5 ignored across 27 harnesses**.
- Non-strict `cargo clippy --locked --offline -p arcum-control --all-targets --all-features`: exit 0; no warning in changed `native_admin.rs`; existing warnings remain in domain/store/other control code. Strict `-D warnings` remains red on 11 pre-existing `arcum-domain` warnings.
- T084 does not deploy/restart the live Admin service or close browser E2E. Owner must use their own short-lived Admin token inside the browser. Evidence receipt: `/data/zeromium-build/live-apps-grok/ZH-051-053-EXECUTION-EVIDENCE-20261226/T084-ADMIN-ORIGIN-VERIFICATION.RECEIPT.txt`.


## ZH-T085 — published CP167 activation boundary requalification (2026-12-27 IST)

- Full `sh components/mini-horizon/ci/check.sh` on published feature-branch source: PASS, exit 0 under Rust/Cargo 1.85.0, non-root `sentinelx`. Format and strict Clippy pass; 269 Rust passed / 0 failed / 1 ignored across 47 harnesses; debug/release builds pass; Python groups 12/12, 8/8, 2/2 and 29/29 all OK.
- Specific fail-closed tests pass: raw live CP167 listener does not activate Zero-native; runtime stays Host OS without connecting; forced Zero OS fails closed; plaintext test transport rejects non-harness paths. Contract test success via `Cp167Harness` is not signed production evidence.
- Evidence receipt: `/data/zeromium-build/live-apps-grok/ZH-051-053-EXECUTION-EVIDENCE-20261226/T085-CP167-FAIL-CLOSED-REQUALIFICATION.RECEIPT.txt`.
- No live service, runtime, image, data, key, grant or firewall was changed. ZH-053.03 and ZH-051.09 remain NOT VERIFIED.


## ZH-T086 — restore pre-start ordering and truthful activation token (2026-12-27 IST)

- `bash -n install.sh scripts/zero-horizon`, `py_compile` for Panel + integration scripts: PASS.
- `python3 -m unittest integration.test_local_pair_panel`: **28/28 PASS**. `python3 -m unittest discover -s integration -v`: **33/33 PASS**.
- Full `sh components/mini-horizon/ci/check.sh`: **PASS, exit 0** using Rust 1.85 / non-root `sentinelx`; formatting, strict Clippy (`-D warnings`), 269 passed / 0 failed / 1 ignored across 47 Rust harnesses, debug/release builds, Python groups 12/12, 8/8, 2/2, 33/33 all pass. Four non-fatal ResourceWarning cleanup messages printed.
- New tests verify `--recover-only` repairs a prepared restore using config-derived data paths and without TLS/listener setup, fails closed on an invalid journal, and is ordered before Mini Horizon's runtime `ExecStart`; helper installation is unconditional even when Panel UI is disabled. Legacy `zero_native_broker_reachable` is not rendered as native.
- No live unit or service was modified/restarted; install/update and controlled interrupted-restore reboot rehearsal remain open.

- Source file modes verified: `install.sh`, `scripts/zero-horizon` and `scripts/zero-horizon-panel` are 0755; both `./install.sh --help` and `./scripts/zero-horizon-panel --help` execute without mutation.


## ZH-T087 — live pre-start recovery deployment (2026-12-27 IST)

- Installed T086 release runtime binary, Panel `--recover-only` helper, correctly rendered CLI and updated `/etc/systemd/system/zero-horizon.service`; timestamped rollback backups retained.
- `systemctl daemon-reload`: PASS; `systemd-analyze verify`: exit 0 (warnings were for unrelated monitoring-agent unit executable bits).
- Manual `--recover-only` run as `zero-horizon` with production config: exit 0, `local runtime restore recovery complete`, no TLS/listener.
- Effective `ExecStartPre` verified; `zero-horizon.service` MainPID 2170279 unchanged; Panel MainPID 2277248 and Terminal MainPID 2277249 unchanged; all services active.
- HTTPS 39443/39444/39445 each returned 200. Rendered `zero-horizon status` reports Host OS mode, detected=false and correct paths/PID. No restore guard present.
- No service restart/reboot was performed. The runtime/Panel processes still use their old in-memory code; the new binaries/scripts and pre-start unit are active on disk for the next start. Live ExecStartPre on a real restart, restore reboot rehearsal, power-loss/provider rollback and off-host/full-platform recovery remain open.


## ZH-T088 — actual runtime recovery pre-start and Admin binary staging (2026-12-27 IST)

- `zero-horizon.service` controlled restart: old PID 2170279 -> new PID 2291863. `ExecStartPre` PID 2291860 exited status 0, and journal logged `local runtime restore recovery complete` before Mini Horizon started. Runtime reports Host OS, `zero_os_detected=false`, and no CP167 socket.
- `zero-horizon-panel.service` restarted to load T086 code, old PID 2277248 -> 2291984. Terminal service PID 2277249 unchanged. HTTPS 39443/39444/39445 all HTTP 200.
- T084 Terminal release `cargo build --locked --offline --release -p arcum-zh-host --bin arcum-zh-host` under Rust 1.89 exited 0; binary SHA `c4e3f86bf5d14207bee2ae7b05166bc4ef15d430efc3521a696d159b3bbe6d15` installed with rollback copy. Terminal process not restarted; live Admin browser E2E remains open.
- Seven exact project-created `/tmp/zh-*` target folders removed after verifying no compiler referenced them; freed root space from ~1 MB to ~19 GB. No project/runtime/data/evidence/credential files removed.
- Actual restart used no pending restore marker; real interrupted-restore reboot rehearsal and power-loss/provider/off-host qualification remain open.


## ZH-T089 — recovery/Terminal requalification

The adopted-child process-reaping test could race by observing its marker file after creation but before the PID write completed. The fixture now uses temporary marker files plus atomic rename; focused regression passes 1/1. Fresh Mini Horizon CI on Rust 1.85 passes: 269/0/1 ignored across 47 Rust harnesses, formatting, strict Clippy, debug/release builds and Python groups 12/8/2/33 all pass. Panel recovery suite passes 28/28. Terminal V4 default workspace tests on Rust 1.89 pass 180/0/5 ignored across 27 harnesses; changed-file rustfmt and targeted non-strict arcum-control Clippy pass (existing workspace warnings remain). See `checkpoints/ZH-T089-2026-12-27.md`.

T089 is PARTIAL / NOT RELEASE. The current working tree was tested but remains locally dirty, the dedicated regression fix is local commit `8acbc7187caf50306bd19bb5cd42a9039477651f`, and publication is blocked by the ERA SSH key's GitHub `Permission denied (publickey)`. Actual power-loss/provider/off-host/full-platform recovery, independent crypto/kernel review, production CP167 owner proxy, signed measured boot, canonical services, hardware and Terminal browser E2E remain open.


## ZH-T090 — Zero Core host-suite and owner-channel test hardening (2026-12-27 IST)

The canonical `sudo make -j2 test` target on ERA / Ubuntu 24.04 / AArch64 / kernel 7.0.0-1017-oracle exits 0. The BPF command-custody verifier passes its recorded CP056–CP150 custody/lifecycle checks plus CP081–CP102 task-free, Guardian, recovery and transport source/marker checks. The host runner reports 147 PASS markers, 3 explicit BLOCKED probes and 1 root-context SKIP. The skipped mode-0400 DAC regression was separately run as non-root user `zero-horizon` and passed. `make -j2 test-portable` and `make test-auth-lab` also passed.

Runner corrections: disposable runtime directories are mode 0700 (the nonce journal correctly refuses 0755); stale text assertions were aligned to current nonce/channel test output; auth-only listener readiness no longer sends plaintext STATUS; Apport's piped `core_pattern` blocks local core-artifact inspection; x86-64-only red-team and watcher/ptrace probes are explicitly BLOCKED on AArch64; optional evidence export copies only artifacts that exist. The runner ends with an explicit runnable-tests-only verdict.

Boundaries: this does not qualify physical core-dump handling through Apport, x86-64 red-team probes, native KVM/Firecracker/jailer, the combined measured-boot LSM guest, production owner proxy, hardware/TPM, provider rollback or production data confidentiality. The owner proxy and signed D4 boot remain not implemented/qualified. See `checkpoints/ZH-T090-2026-12-27.md`.


## ZH-T091 — Terminal V4 Radio Phase 5 (2026-12-26)

- `CARGO_TARGET_DIR=/tmp/zh-t091-radio-root cargo test -p arcum-domain -p arcum-store -p arcum-control -p arcum-zh-host --locked`: **172 passed / 0 failed / 2 ignored** on ERA (Ubuntu 24.04 AArch64, Rust/Cargo 1.89). The suite covers Radio domain validation, store CRUD/dedup/quota, blob read-back/integrity/symlink denial, and idempotent Radio provisioning, alongside the affected Bridge/host crates.
- `cargo clippy -p arcum-domain -p arcum-store -p arcum-control -p arcum-zh-host --all-targets --locked`: exit 0; non-strict run reports pre-existing warnings in older workspace modules. No remaining `too_many_arguments` warning for the new Radio update helper after grouping its parameters.
- `git diff --check`: PASS. Rustfmt stdin checks pass for the new `arcum-domain/src/radio.rs` and `arcum-store/src/radio.rs` modules.
- JavaScript parser and browser E2E were not run: Node, Deno and QuickJS are absent on ERA. UI source was inspected but is not browser-qualified.
- Source/fixture qualification only. No live Radio Bridge config was enabled, no live Radio store was provisioned, no services restarted, no production data/keys changed, no deployment or branch promotion performed. Canonical SSDB GRID, live browser behavior, cross-Ship federation, realtime push, blob deletion/GC/quota release and production release remain open.
