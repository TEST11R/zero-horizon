# Zero-Horizon Tryouts and Test Evidence

A test execution and a security result are different claims. A missing prerequisite is BLOCKED or NOT RUN, never PASS.

## ZH-T001 â€” Mini Horizon component map integrity (2026-12-18)

- **Target:** era; /data/zero-horizon; branch integration/mini-horizon-v2-import.
- **Method:** python3 components/mini-horizon/ci/check-component-integration.py.
- **Observed:** exit 0; 47 relative links and 18 named Rust test references verified.
- **Verdict:** PASS for documentation/test-reference integrity only.

## ZH-T002 â€” Mini Horizon full local check script (2026-12-18)

- **Target:** era; components/mini-horizon; pinned project toolchain and offline dependency cache.
- **Method:** sh ci/check.sh.
- **Observed:** exit 0; 78.16 seconds; 106 Rust tests passed, 8 Python template/generator tests passed, formatting passed, strict Clippy passed, optimized release build passed.
- **Verdict:** PASS for this local Mini Horizon source/build/test slice.
- **Does not prove:** Zero Core composition, canonical Auth/AMF, qualified SSDB durability, isolated provider invocation, Python network transport, live Terminal pilot, remote workforce or production security.

## ZH-T003 â€” New unified workspace Git baseline (2026-12-18)

- **Target:** /data/zero-horizon, integration/mini-horizon-v2-import.
- **Method:** git status, git rev-parse HEAD, git ls-remote origin.
- **Observed:** local and remote matched a908c4ffb79366e4188cfcd5c6f1b58df6b84454; worktree clean at the beginning of ZH-CP-001.
- **Verdict:** PASS for source-control baseline observation.

## ZH-T004 â€” Arcum Zero upstream tree and interface inventory (2026-12-18)

- **Target:** private GitHub repository TEST11R/arcum-zero; exact commit 8a64fd0e32a9c4b662737024da987b9be4aecc66.
- **Method:** read-only Git tree API, README.md, docs/ARCHITECTURE.md, docs/ARMING.md, docs/THREAT-MODEL.md, docs/HOST-TRUST-GATES.md, Makefile, src/arcum.h, src/broker.c, src/owner.c, src/seal.c, src/probe.c, and tests/run-tests.sh.
- **Observed:** exact commit/tree SHA matched; tree not truncated; 383 blobs and 36 directories, 2,080,105 bytes. Production broker path was observed to create its AF_UNIX socket, call arcum_seal_init(), register only getpid(), call arcum_seal_arm(), then apply AppArmor/Landlock. The broker socket's production path is owner/broker authenticated framing, not a generic app SDK.
- **Verdict:** PASS for read-only source inventory and interface discovery.
- **Does not prove:** local source checkout, build, runtime integration or security qualification.
- **Evidence:** https://github.com/TEST11R/arcum-zero/commit/8a64fd0e32a9c4b662737024da987b9be4aecc66.

## ZH-T005 â€” Arcum Zero local checkout and test baseline

- **Target:** /data/zero-horizon/zero-core.
- **Method:** not run; read-only SSH key generated but not yet enrolled in the upstream private repo.
- **Observed:** no local Arcum Zero checkout exists under /data; the GitHub connector could read exact source files, but the existing deploy key on era is not authorized for arcum-zero.
- **Verdict:** BLOCKED pending read-only deploy-key enrollment.
- **Does not prove:** any build or test pass. No Arcum Zero code was built or executed.

## Known not-run or unqualified areas

- Zero Core source import into the unified workspace: NOT RUN.
- Zero â†” Mini Horizon runtime composition: NOT RUN.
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
## ZH-TNNN â€” short test name (YYYY-MM-DD)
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

## ZH-T006 â€” Arcum Zero upstream read-only SSH enrollment preflight (2026-12-18)

- **Target:** era host; private repository TEST11R/arcum-zero.
- **Method:** GIT_SSH_COMMAND using the dedicated key /opt/sentinelx-cloud-core/.ssh/arcum-zero-source-readonly to run git ls-remote git@github.com:TEST11R/arcum-zero.git HEAD.
- **Expected:** public-key authentication succeeds after a read-only deploy key is registered with the upstream repository.
- **Observed:** Permission denied (publickey); no clone or source mutation occurred.
- **Verdict:** BLOCKED pending deploy-key enrollment.
- **Does not prove:** source repository is unavailable; GitHub API read-only file/tree access was already verified at the pinned SHA.
- **Next action:** add the public key from the continuation handoff with write access disabled, then repeat the exact read-only SSH check.

## ZH-T007 â€” Arcum Zero read-only source checkout and pinned tree verification (2026-12-18)

- **Target:** era host; private repository TEST11R/arcum-zero.
- **Method:** read-only SSH git ls-remote; git clone --no-tags; verify branch, HEAD, source origin, worktree, tracked count and bytes.
- **Observed:** SSH authentication succeeded with read-only deploy key. HEAD and main both resolved to 8a64fd0e32a9c4b662737024da987b9be4aecc66. Clean main checkout; 383 tracked files, 2,080,105 bytes.
- **Verdict:** PASS for read-only source checkout and provenance baseline.
- **Does not prove:** compile/test/security readiness.

## ZH-T008 â€” Full Arcum Zero x86-64 cross-build from pinned source (2026-12-18)

- **Target:** /tmp/arcum-zero-upstream and later imported /data/zero-horizon/zero-core; host kernel architecture AArch64.
- **Method:** make -j4 CC=x86_64-linux-gnu-gcc all, GCC cross-toolchain 13.3.0, GNU Make 4.3, OpenSSL/libcrypto 3.0.13.
- **Observed:** all 53 Makefile build targets compiled successfully, including broker, broker-test, owner, gate, redteam, guest harnesses and test executables. The 35 test-portable binary dependencies are included. Build outputs were cleaned after verification.
- **Verdict:** PASS for x86-64 cross-compilation only.
- **Does not prove:** binary execution, runtime behavior, production arming or host security. Non-fatal warnings occurred: _GNU_SOURCE redefinitions, test-only snprintf truncation diagnostics and ignored write() return values in disposable guest harnesses.

## ZH-T009 â€” Architecture-neutral Arcum Zero Python/shell fixture tests (2026-12-18)

- **Target:** pinned Arcum Zero source, later rerun from imported zero-core/.
- **Method:** 14 invocations across T-073, T-098, T-099, T-104, T-106, T-100, T-107, T-108, T-116, T-117, T-113, T-103 owner object, T-071 guest evidence verifier and T-103 remote unlock.
- **Observed:** all 14 invocations passed, producing 16 PASS output records. Disposable QEMU runner/batch tests used their safe mocked-QEMU fixtures only.
- **Verdict:** PASS for these architecture-neutral parser, evidence-classifier and launcher-stub tests.
- **Does not prove:** the C portable test binaries, real QEMU/BPF link attacks, real SSH or production owner/broker execution.

## ZH-T010 â€” Full portable C test execution attempt (2026-12-18)

- **Target:** AArch64 era development host; Arcum Zero pinned source.
- **Method:** make test-portable.
- **Observed:** native cc build stops at src/aead.c because x86 cpuid.h is unavailable to the AArch64 compiler. The source includes x86 CPUID/AES-NI inline assembly. An x86-64 cross-compiler is installed and builds all 53 targets, but no qemu-x86_64 user-mode emulator or x86 binfmt handler is installed, so those x86 binaries cannot be executed on this host.
- **Verdict:** BLOCKED; full make test-portable has not passed.
- **Does not prove:** a source-code regression. It identifies a host architecture/test execution mismatch. Run on native x86-64 or a configured x86 user-mode environment.

## ZH-T011 â€” Full-history Zero Core subtree import (2026-12-18)

- **Target:** /data/zero-horizon, branch integration/mini-horizon-v2-import.
- **Method:** non-squashed git subtree add --prefix=zero-core /tmp/arcum-zero-upstream main.
- **Observed:** merge commit 0c5be7ba4ec50637eddc768e6d67a1c67d26ef68; upstream commit 8a64fd0e32a9c4b662737024da987b9be4aecc66 is an ancestor of destination HEAD. Imported subtree initially had exact upstream root tree SHA acee5935e60f11342e35e179e3066399ae9ad483; 383 tracked files. The original source checkout is clean and upstream unchanged.
- **Verdict:** PASS for actual full-history source import and provenance.
- **Does not prove:** Zero/Mini Horizon runtime integration or security acceptance.

## ZH-T012 â€” Downstream T-103 remote-unlock test-harness fix (2026-12-18)

- **Target:** zero-core/tests/owner-remote-unlock-test.sh.
- **Finding:** helper function call() omitted "$@", so its confidential-host test never forwarded --require-host-confidential; the test incorrectly failed with exit 0 even though the production launcher directly returned exit 77.
- **Change:** one-line downstream correction appends "$@" to the test helper command.
- **Verification:** direct launcher call returned exit 77 with the expected BLOCKED message before credentials/SSH; exact imported test script then passed both the T-103 fail-closed and normal stub-forward tests.
- **Verdict:** PASS for downstream test-harness correction.
- **Upstream:** TEST11R/arcum-zero remains unchanged; patch exists only in zero-horizon.


## ZH-T013 â€” Zero protected-process lifecycle prototype native tests (2026-12-18)

- **Target:** era; isolated worktree branch work/zero-lifecycle-b5a2fe6; integration/zero-process-lifecycle.
- **Source base:** zero-horizon b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21.
- **Environment:** Linux 7.0.0-1017-oracle aarch64; GCC 13.3.0.
- **Exact command:** make clean && make test, with -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE.
- **Observed:** exit 0. Seven scenarios passed: group enrollment with stale-generation rejection and gated release; post-freeze admission denial; partial-enrollment abort; pidfd shutdown; arm-callback failure abort; exited-process rejection before freeze; partial-release failure kills already-released and still-held members.
- **Verdict:** PASS for the non-production lifecycle state machine and pidfd test behavior on this AArch64 host.
- **Does not prove:** integration with Zero's BPF LSM, protected execution, trusted gate creation, descendant control, production security or x86-64 runtime behavior.

## ZH-T014 â€” Zero lifecycle prototype ASan/UBSan run (2026-12-18)

- **Target:** same isolated lifecycle prototype on era.
- **Exact command:** make clean && make CFLAGS='-std=c11 -O1 -g -Wall -Wextra -Werror -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer' test.
- **Observed:** exit 0; all seven lifecycle scenarios passed with AddressSanitizer and UndefinedBehaviorSanitizer enabled.
- **Verdict:** PASS for this instrumented prototype test run.
- **Does not prove:** absence of all memory/concurrency defects or production security qualification.

## ZH-T015 â€” Zero lifecycle prototype x86-64 cross-compilation (2026-12-18)

- **Target:** isolated lifecycle prototype on AArch64 host; x86-64 target.
- **Toolchain:** x86_64-linux-gnu-gcc 13.3.0.
- **Exact command:** make clean && make CC=x86_64-linux-gnu-gcc all && make clean.
- **Observed:** compile completed successfully with -Wall -Wextra -Werror; binary was not run.
- **Verdict:** PASS for x86-64 cross-compilation only.
- **Does not prove:** x86-64 runtime behavior or the full Arcum Zero make test-portable suite.


## ZH-T016 â€” GCC static analyzer on lifecycle prototype (2026-12-18)

- **Target:** integration/zero-process-lifecycle/src/zp_lifecycle.c and tests/test_lifecycle.c.
- **Compiler:** GCC 13.3.0 on AArch64.
- **Exact command:** cc -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -fanalyzer -I include -o /tmp/zp-lifecycle-analyzer src/zp_lifecycle.c tests/test_lifecycle.c; execute /tmp/zp-lifecycle-analyzer.
- **Observed:** compilation completed with -Werror and all seven scenarios passed. A first analyzer pass found an error-path file-descriptor leak in the new test fixture; the fixture was corrected, and the final analyzer pass completed without warnings.
- **Verdict:** PASS for this static-analyzer run on the current prototype source.
- **Does not prove:** complete absence of defects or production security qualification.

## ZH-T017 â€” shared-gate manager-owned lifecycle native tests (2026-12-18)

- **Target:** integration/zero-process-lifecycle on isolated branch work/zero-lifecycle-b5a2fe6.
- **Environment:** era; Linux 7.0.0-1017-oracle AArch64; GCC 13.3.0.
- **Exact command:** make clean && make test with -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE.
- **Observed:** exit 0; 12 scenarios passed: single shared futex release; post-freeze admission denial; partial enrollment abort; arm failure denial; exited-process rejection; executable inode pinning across path replacement; symlink rejection; execveat failure abort; no_new_privs/null-stdio/inherited-FD hygiene; bounded 32-member group; shutdown-before-release; supervisor death after exec.
- **Additional lifecycle behavior:** direct children are reaped through retained pidfds using waitid(P_PIDFD); exit status is recorded.
- **Verdict:** PASS for the non-production userspace group launcher/state machine in this environment.
- **Does not prove:** BPF LSM integration, measured immutable executable content, descendant/fork protection, production security or hostile-root resistance.

## ZH-T018 â€” shared-gate lifecycle ASan/UBSan run (2026-12-18)

- **Target:** same 12-scenario lifecycle suite.
- **Exact command:** make clean && make CFLAGS='-std=c11 -O1 -g -Wall -Wextra -Werror -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer' test.
- **Observed:** exit 0; all 12 scenarios passed with AddressSanitizer and UndefinedBehaviorSanitizer.
- **Verdict:** PASS for this instrumented prototype test run.
- **Does not prove:** complete absence of defects or production security qualification.

## ZH-T019 â€” GCC static analyzer on shared-gate lifecycle (2026-12-18)

- **Target:** lifecycle source and tests.
- **Exact command:** cc -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -fanalyzer -I include -o /tmp/zp-lifecycle-analyzer src/zp_lifecycle.c tests/test_lifecycle.c; execute the binary.
- **Observed:** exit 0; no analyzer warnings; all 12 scenarios passed.
- **Verdict:** PASS for this GCC analyzer run only.

## ZH-T020 â€” shared-gate lifecycle x86-64 cross-compilation (2026-12-18)

- **Target:** lifecycle source and tests; x86-64 compile target on AArch64 host.
- **Toolchain:** x86_64-linux-gnu-gcc 13.3.0.
- **Exact command:** make clean && make CC=x86_64-linux-gnu-gcc all && make clean.
- **Observed:** compile succeeded with -Wall -Wextra -Werror. The generated x86-64 binary was not executed.
- **Verdict:** PASS for cross-compilation only; no x86 runtime result.

## ZH-T021 â€” Arcum Zero historical T-119â€“T-124 evidence review (2026-12-18)

- **Target:** imported zero-core/tryouts and source Makefile comments.
- **Evidence read:** T-121 pre-open and root-visibility verifier outputs; T-122 ninth-link output; T-123 owner-PID memory-handle output; T-124 PID-oracle and pre-open outputs; T-119 Makefile clean-exec/close_range comment.
- **Observed:** T-121 contains a limited previously acquired BPF link FD fstat observation, while later T-124 pre-open verification is inconclusive; T-122 says reboot/hostile-host/missing PID-oracle/complete invisibility are not proven; T-123 reports /proc/1/mem opened O_RDONLY with no bytes read; T-124 PID-oracle calls returned ESRCH for both protected and nonexistent PIDs and root visibility remained inconclusive.
- **Verdict:** evidence reviewed; no historical security PASS upgraded. T-124 remains PARTIAL.

## ZH-T022 â€” running-kernel BPF task-storage feasibility preflight (2026-12-18)

- **Target:** era; running kernel Linux 7.0.0-1017-oracle, AArch64.
- **Exact command:** integration/zero-process-lifecycle/scripts/check-task-storage-prereqs.sh.
- **Observed:** running vmlinux BTF contains bpf_lsm_task_alloc, bpf_lsm_task_free, bpf_lsm_ptrace_access_check, bpf_lsm_task_kill, and bpf_lsm_bprm_check_security; installed kernel LSM hook header declares corresponding hooks; installed BPF UAPI exposes BPF_MAP_TYPE_TASK_STORAGE and helper IDs 156/157. Script completed its static preflight.
- **Verdict:** PARTIAL â€” static host capability evidence only. This did not create a BPF map, load/attach an LSM program, run the verifier or exercise task-storage pidfd updates.
- **Next action:** prototype BTF-aware task-storage map creation and helper verifier behavior only in a disposable kernel/test VM; verify pidfd-key semantics and task_alloc denial before any production source changes.


## ZH-T023 â€” lifecycle repeatability stress and preflight script validation (2026-12-18)

- **Target:** integration/zero-process-lifecycle on era.
- **Commands:** sh -n scripts/check-task-storage-prereqs.sh; run the read-only preflight; then make clean && make && execute build/test-lifecycle five consecutive times; make clean.
- **Observed:** shell syntax check passed; static task-storage preflight passed its BTF/UAPI/LSM header checks with explicit PARTIAL-only caveat; all 12 lifecycle tests passed in each of five consecutive runs (60 scenario executions); generated build artifacts were removed.
- **Verdict:** PASS for lifecycle test repeatability and preflight-script syntax/output. The kernel preflight remains static only.
- **Does not prove:** BPF map creation, verifier acceptance, program attachment, task-storage pidfd updates, actual fork/clone enforcement or production security.


## ZH-T024 â€” task-allocation spawn-permit protocol refinement (2026-12-18)

- **Type:** design refinement; not a test or implementation.
- **Inputs:** ZH-T021 historical T-119â€“T-124 review; ZH-T022 static BTF/UAPI/LSM-header preflight; current PROTECTED-PROCESS-ADMISSION-CONTRACT.md.
- **Decision:** the first kernel prototype should investigate a one-shot spawn permit on a dedicated single-threaded supervisor, consumed by a task-allocation LSM hook that attaches task storage to the new child before it becomes runnable. A post-fork pidfd-keyed update is verification/recovery only because it occurs after the child exists.
- **Unproven requirements:** task_alloc timing and coverage; task-storage helper verifier acceptance in that hook; new-task pointer validity; atomic permit consumption; all fork/clone variants; task/group-leader semantics; immutable executable measurement; and atomic group seal/commit.
- **Verdict:** DESIGN ONLY / NOT IMPLEMENTED / NOT TESTED. ZH-015 remains PARTIAL and must not be treated as passed.
- **Safety boundary:** no BPF map/program was created or loaded and no hook was attached on the era host. The next experiment requires a disposable kernel/VM.


## ZH-T025 â€” imported Zero BPF loader and task_alloc timing source review (2026-12-18)

- **Type:** read-only source/API review; not a kernel test.
- **Target:** imported zero-core/src/seal.c, zero-core/enforcement/bpf/seal_lsm.bpf.c, installed era kernel BTF/headers, and public upstream Linux source references.
- **Observed in imported source:** raw bpf(2) map/program loader exists; current map-create wrapper does not set BTF key/value type IDs; current maps are ARRAY/HASH; current production LSM links include ptrace_access_check/task_kill; no TASK_STORAGE map or task_storage_get/delete integration exists.
- **API review:** TASK_STORAGE requires BTF key/value types, key_size=4, max_entries=0 and BPF_F_NO_PREALLOC. task_storage_get/delete are documented for BPF_PROG_TYPE_LSM; userspace PIDFD map access only operates on existing tasks.
- **Hook timing review:** public upstream copy_process() shows security_task_alloc() after the child BPF-storage pointer is initialized and before pid/tgid/group_leader are assigned later in the function. Treat this as a candidate ordering observation only; the exact Oracle 7.0 kernel source must be matched before implementation.
- **Verdict:** SOURCE REVIEW ONLY / NOT A TEST. No map creation, program load, verifier run, LSM attachment or process creation probe occurred.
- **Superseded by:** ZH-T026 completed the exact Oracle 1017 source-package inspection. ZH-T025 remains a historical public-upstream review only; its source-order uncertainty is resolved by T026, while all verifier/runtime and clone-coverage tests remain open.


## ZH-T026 â€” exact Oracle 1017 kernel source and task-storage helper review (2026-12-18)

- **Type:** exact-release source/API review; not a kernel test.
- **Host identity:** uname -r = 7.0.0-1017-oracle; installed header package linux-headers-7.0.0-1017-oracle = 7.0.0-1017.21~24.04.1.
- **Source:** Canonical Launchpad linux-oracle-7.0 7.0.0-1017.21~24.04.1 .dsc, orig tarball and release diff. SHA256 values of the orig tarball and diff match the .dsc declarations. Reconstructed patched kernel/fork.c SHA256: 138826f43b9c0361c76f26bf70ddc0f4df09ef1ec3ab2090ed29a202117eb9de.
- **Observed:** dup_task_struct() sets task usage refcount to 1 and initializes bpf_storage before security_task_alloc(); that function dispatches task_alloc and propagates nonzero denial; task_alloc receives task_struct* plus clone_flags; PID/TGID/group_leader are assigned later; wake_up_new_task() comes later. task_alloc is listed among sleepable BPF LSM hooks. Its helper dispatch falls through tracing_prog_func_proto() to base helper prototypes, where task_storage_get is registered. The task-storage helper requires RCU and a refcounted task; the verified ordering satisfies those source-level preconditions. free_task() calls bpf_task_storage_free().
- **Map constraints:** BPF_MAP_TYPE_TASK_STORAGE map allocation requires BPF_F_NO_PREALLOC, max_entries=0, key_size=sizeof(int), nonzero value_size and BTF key/value IDs; BTF key type must be i32.
- **Loader gap:** imported zero-core/src/seal.c does not populate BTF key/value IDs or create TASK_STORAGE maps and has no task_storage_get/delete BPF path.
- **Verdict:** SOURCE REVIEW ONLY / NOT A TEST. No map creation, verifier run, program load, LSM attachment, spawn attempt or fork/clone runtime test occurred. Exact source findings do not qualify ZH-015.
- **Superseded by:** ZH-T027 completed the first disposable Oracle 1017 task_alloc/TASK_STORAGE verifier and runtime probe. See the runtime results below; group-wide admission, measured exec, supervisor authority and recovery remain open.


## ZH-T027 â€” Oracle 1017 disposable QEMU task-storage spawn-permit proof (2026-12-18)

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


## ZH-T028 â€” task-storage PIDFD lookup after child exit and reaping (2026-12-18)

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


## ZH-T029 â€” numeric PID reuse with retained old PIDFD (2026-12-19)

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


## ZH-T030 â€” concurrent TASK_STORAGE lookup during child exit and reaping (2026-12-19)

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


## ZH-T031 â€” clone3 flag-combination denial coverage (2026-12-19)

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


## ZH-T032 â€” BTF-typed task-record map schema and PIDFD round-trip

- Added a 32-byte `struct zh_task_record`: `group_id` (u64, offset 0), `generation` (u64, offset 8), `role` (u32, offset 16), `lifecycle_state` (u32, offset 20), `spawn_permit` (u32, offset 24), and `policy_id` (u32, offset 28). Compile-time size/offset assertions pin this initial ABI.
- Built a userspace BTF object containing u32, u64 and the six-member struct; created a second `BPF_MAP_TYPE_TASK_STORAGE` map with key type u32 and value type `zh_task_record`; performed PIDFD-keyed update and lookup and compared all 32 bytes.
- Three consecutive fresh QEMU TCG boots of the exact Canonical Oracle 7.0.0-1017.21~24.04.1 AArch64 kernel passed the typed map round-trip and the complete prior task_alloc admission, selected clone3, PID300 reuse and concurrent lookup/exit matrix.
- Per-guest concurrent lookup/exit counts: run 1 â€” 80 marker / 199,920 absent; run 2 â€” 66 marker / 199,934 absent; run 3 â€” 74 marker / 199,926 absent. Aggregate: 220 marker, 599,780 absent, zero wrong values, zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `1fa135d34861aa603c4a76f25a5d69eb99151f96f1386dc82ee51fdacd9db463`.
- Initramfs SHA256: `954f5ba35593ab85f3a507711db49f39b0b6fa94864e5cf2faeff776739f79fd`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-typed-record-run-1.serial.log.gz` â€” SHA256 `ec461f8943298f328baae8cddb61f618811e8414657a595d57f712e389020b63`.
  - run 2 `oracle-1017-qemu-tcg-typed-record-run-2.serial.log.gz` â€” SHA256 `495ffd57b77ed9b62f5e648f18ccffa9d9443118234c903cb1d796b29da279d2`.
  - run 3 `oracle-1017-qemu-tcg-typed-record-run-3.serial.log.gz` â€” SHA256 `84f067bce7783c1974e936a57addcc8e70334929fbbd1dc66697b7c90fa06c7e`.
- Static checks: strict AArch64 build, GCC `-fanalyzer`, x86-64 compile-only and ASan/UBSan BTF-inspection mode passed. No BPF map/program/hook was created on the ordinary host.
- Limit: the typed map is a separate schema/round-trip proof. The attached task_alloc hook still uses the legacy u32 value and does not yet read/inherit group ID, generation, role, lifecycle state or policy ID. No authenticated supervisor authority, map-FD custody, whole-group seal/commit or production integration is established. ZH-015 remains PARTIAL.


## ZH-T033 â€” typed task_alloc admission, child-record inheritance and role enforcement

- Added a separate sleepable BPF LSM `task_alloc` program attached to a BTF-typed 32-byte TASK_STORAGE map. The legacy-u32 hook is detached before this phase and remains a regression baseline.
- Typed policy: only a record with `role=SUPERVISOR`, `lifecycle_state=ACTIVE` and `spawn_permit=1` can create a child. The hook atomically cmpxchg-consumes the permit at byte offset 24. It initializes all 32 bytes of the child record before returning from `task_alloc`: inherited `group_id`, `generation`, `policy_id`; `role=WORKLOAD`; `lifecycle_state=ACTIVE`; `spawn_permit=0`.
- The typed child attempted to fork and received EPERM. Parent PIDFD lookup confirmed the child's exact group ID, generation, role, state, permit and policy ID. After the child exited/reaped, lookup through its retained PIDFD returned ENOENT. The supervisor's permit was observed consumed; a second spawn was denied; re-arm admitted exactly one additional child.
- Three consecutive fresh QEMU TCG boots of exact Canonical Oracle 7.0.0-1017.21~24.04.1 AArch64 passed typed BPF verifier/load/attach, inheritance, descendant denial, post-reap lookup and all prior legacy admission/clone/PID reuse/lookup-exit checks. No workqueue warnings.
- Across the three boots, concurrent lookup/exit stress recorded 242 marker hits and 599,758 absent results across 600,000 lookups; zero wrong values and zero unexpected errors.
- Probe binary SHA256: `86df22115ab5c40754f149304436a0fc38ccb0a873c645b850aa1c97ce54c3e5`.
- Initramfs SHA256: `e73dc95f54c18961e9992497781fed3768a977e36f64e8fc8de9f304d7f8694e`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-typed-hook-run-1.serial.log.gz` â€” SHA256 `a0c631a7973f06ad119430034c50b8b12f60158d73f61e3d96d881bde0aba3cd`.
  - run 2 `oracle-1017-qemu-tcg-typed-hook-run-2.serial.log.gz` â€” SHA256 `376b6f9883a91e27866e9367cdae7b68d2da94f369064a2462d46761697d2708`.
  - run 3 `oracle-1017-qemu-tcg-typed-hook-run-3.serial.log.gz` â€” SHA256 `7add8fae255d19add7081d41b6bf02985cdb527bf5fca2b06bddaaf86acdda21`.
- Static checks: strict AArch64 build, GCC `-fanalyzer`, x86-64 compile-only and ASan/UBSan BTF-inspection mode passed.
- Limits: this remains an isolated task_alloc prototype. Untracked tasks are allowed; map-FD holders can update records without an authenticated supervisor model; there is no concurrent supervisor issuance serialization, whole-group atomic seal/commit, immutable measured exec, production integration, hostile-root proof or reboot recovery. ZH-015 remains PARTIAL. No host BPF runtime or production arming occurred.


## ZH-T034 â€” typed admission negative role/state/permit matrix

- Extended the typed task_alloc guest harness with three explicit denial cases while the typed hook is attached: (1) workload role with permit=1; (2) supervisor role with inactive lifecycle state; (3) active supervisor role with consumed permit. Each fork attempt must fail with EPERM.
- After the negative cases, the harness restores supervisor role + active state + available permit and confirms valid admission still works. The existing child-record inheritance, workload descendant denial, parent one-shot consumption, second-spawn denial, re-arm and post-reap PIDFD ENOENT checks remain enabled.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed all negative cases and the complete typed/legacy probe. No workqueue warnings.
- Concurrent lookup/exit totals across the three boots: 229 marker hits, 599,771 absent results, zero wrong values, zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `b445b5ec2e04325c0753a5ded370a642b72fdfcbeb4893113f8f285ae528b8bd`.
- Initramfs SHA256: `50aab78475afc01786e4ed5579049cde6ba0afbbdda3f2c62e926e6b725e8ed2`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-typed-negative-run-1.serial.log.gz` â€” SHA256 `30296e3909bfe986d03584f8f89c9aec912d2ff5bd00c2572b0ec1eaa31b638a`.
  - run 2 `oracle-1017-qemu-tcg-typed-negative-run-2.serial.log.gz` â€” SHA256 `e7a33c0ceb5e6dc1dbcff43d601c8ead702d1604c3e7187ed5b1b0ba049bb724`.
  - run 3 `oracle-1017-qemu-tcg-typed-negative-run-3.serial.log.gz` â€” SHA256 `838386604424f40115308ed0a290d38a1358da6ef8a6ff54b68adf0338e24cc3`.
- Static strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: this does not authenticate the supervisor or restrict who may update the map FD. It does not serialize a group-wide permit across multiple task records, seal a group atomically, measure exec bytes or prove hostile-root/reboot resistance. ZH-015 remains PARTIAL.


## ZH-T035 â€” reject zero-valued typed task identity fields

- Extended the typed task_alloc hook to reject records with zero `group_id` (u64 offset 0), zero `generation` (u64 offset 8), or zero `policy_id` (u32 offset 28), before role/state/permit evaluation. Each invalid record must fail fork with EPERM.
- The harness separately tests each zero field while all other supervisor fields remain valid, then restores the nonzero group/generation/policy identity and confirms child admission, identity inheritance, workload descendant denial, one-shot permit consumption/re-arm and post-reap PIDFD ENOENT.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed the expanded identity/role/state/permit matrix and full legacy regression. No workqueue warnings.
- Concurrent lookup/exit across the three boots: 240 marker hits, 599,760 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `2bdce5c46516d626d780b83601d6a626d7b3e47ffc1b8d8019a363eb0664b1f5`.
- Initramfs SHA256: `a0cab684aaaa62aad360c4ffb56e7adc1bcf1bbcaed9a18b8338997f29e6c998`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-typed-identity-run-1.serial.log.gz` â€” SHA256 `71cc794d7064c93328b35da8f5faac0edc328e7fc1946bb71559a83c225d5d8b`.
  - run 2 `oracle-1017-qemu-tcg-typed-identity-run-2.serial.log.gz` â€” SHA256 `def3aff42adc10b8e4fccb5d86c6bdf7784bd548d70bd20fe541b56b745cb7bc`.
  - run 3 `oracle-1017-qemu-tcg-typed-identity-run-3.serial.log.gz` â€” SHA256 `0a7b0b59a91d39d0b3d809fe3cebd62d3d9abaa68a7fc2793bb9fb318b5f6b84`.
- Static strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: nonzero identity fields are now required by this prototype but are not cryptographically authenticated or bound to a trusted owner. Map-FD holders can still rewrite them. No group-wide atomic seal/commit, cross-task issuance serialization, measured exec or production authority. ZH-015 remains PARTIAL.


## ZH-T036 â€” production task-storage authority / map-FD custody source audit

- Read-only inspection of `zero-core/src/seal.c` confirms production `g_pids_fd` is a PID-to-u8 HASH map, `g_owner_fd` stores owner TGID, `arcum_seal_add_pid()` updates before arm, and `arcum_seal_arm()` freezes PID/owner/sealed maps before publishing sealed state. `g_last_protected_pid` remains a single-target arm precondition.
- The disposable typed probe uses a separate TASK_STORAGE map and userspace `BPF_MAP_UPDATE_ELEM` for seed/re-arm. Any process holding that FD can update the record; identity fields are not authenticated.
- Finding: production freeze semantics and probe re-arm semantics are incompatible. Do not copy the probe into production `seal.c` without an authority redesign.
- Added `docs/TASK-STORAGE-AUTHORITY-CUSTODY-REVIEW.md` with candidate designs and required experiments. No production source or runtime state changed.
- This is a source/design audit, not a runtime security test. ADR-0001 remains PROPOSED; ZH-015 remains PARTIAL.


## ZH-T037 â€” frozen TASK_STORAGE remains BPF-writable while user updates are denied

- Tested `BPF_F_RDONLY` (the UAPI user-read-only flag) on `BPF_MAP_TYPE_TASK_STORAGE`; this exact Oracle 7.0.0-1017.21~24.04.1 kernel rejects map creation with `EINVAL`. Do not advertise `BPF_F_RDONLY` support for TASK_STORAGE on this kernel.
- Fallback: create a normal BTF-typed TASK_STORAGE map, apply `BPF_MAP_FREEZE`, and verify a user-space `BPF_MAP_UPDATE_ELEM` returns `EPERM`.
- Attached a sleepable BPF LSM `task_alloc` writer program after freeze. Its `bpf_task_storage_get(..., BPF_LOCAL_STORAGE_GET_F_CREATE)` successfully created a typed child record before child execution. PIDFD lookup read the record; a subsequent user-space update of that child record still returned `EPERM`; after child exit/reaping, the retained PIDFD lookup returned `ENOENT`.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed this map-freeze/BPF-writer check and the full prior typed/legacy admission matrix. No workqueue warnings.
- Concurrent lookup/exit across the three boots: 237 marker hits, 599,763 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `5822b0f1f28fa2937c0744f8b3db8e33a7f8f35c1f4d75f78c9fcade1d88e6a3`.
- Initramfs SHA256: `21a6676cf48bbb88981b18ae9ccb7b4d7eef078c8ec0305d1a60f6fd8a170792`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-freeze-writable-task-storage-run-1.serial.log.gz` â€” SHA256 `523b6647966994f4ba68d09bc01893ae4227b29ed9cc39982d4ff45982e9b9db`.
  - run 2 `oracle-1017-qemu-tcg-freeze-writable-task-storage-run-2.serial.log.gz` â€” SHA256 `96d296a024b0c635459356ff28f86ec9758294d3b4bf7a14a88f1118f6ad1eb3`.
  - run 3 `oracle-1017-qemu-tcg-freeze-writable-task-storage-run-3.serial.log.gz` â€” SHA256 `080765db681fda2c650285d4d1d25f8ab754ed3b249c43970d46cb3278cfe99a`.
- Static strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: this proves BPF helper writes survive `BPF_MAP_FREEZE` for this TASK_STORAGE map on this exact kernel. The writer test is deliberately permissive and does not prove the production typed policy, authenticated supervisor, group budget, BPF program-load restrictions, link custody or hostile-root resistance. ZH-015 remains PARTIAL.


## ZH-T038 â€” frozen typed supervisor admission with pre-seeded permit

- Created a BTF-typed TASK_STORAGE map without `BPF_F_RDONLY_PROG`, seeded the current supervisor's complete typed record before arm/freeze, then applied `BPF_MAP_FREEZE`.
- Attached the actual typed `task_alloc` admission program after freeze. The hook read the pre-seeded supervisor record, atomically consumed its permit at offset 24, and used `task_storage_get(..., CREATE)` to attach the inherited child record while the map remained frozen.
- Parent PIDFD lookup confirmed the supervisor permit had been consumed and its group ID/generation/policy ID were unchanged. Child PIDFD lookup confirmed inherited identity, workload role, active state and no permit; workload descendant creation was denied.
- A user-space attempt to re-arm the frozen supervisor record returned EPERM. A subsequent parent fork was denied. Post-reap child PIDFD lookup returned ENOENT.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed frozen typed admission plus all prior legacy/typed/negative/map-freeze tests. No workqueue warnings.
- Concurrent lookup/exit across the three boots: 242 marker hits, 599,758 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `0c0ed286637adc6e245ed1c3c98e332a72f5b72dd8a771a194a68ca0745fdc3b`.
- Initramfs SHA256: `c77b4bd46408b54a172a8803a155809177104bdd6268f2b92af1f1b9f99350ef`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-frozen-typed-admission-run-1.serial.log.gz` â€” SHA256 `752d6361fccee8cb61fde443d40c1afd11d889ef1b7454389200f20a20704f13`.
  - run 2 `oracle-1017-qemu-tcg-frozen-typed-admission-run-2.serial.log.gz` â€” SHA256 `2a7d6e18014837992870d9d0186a2508457d3ccda791b78e074f14fe198d58d7`.
  - run 3 `oracle-1017-qemu-tcg-frozen-typed-admission-run-3.serial.log.gz` â€” SHA256 `24b588c0504f1d5c719e149f083c7ae5ab05b2d43ffaf56cd07b3622638d4fa1`.
- Static strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: this proves a pre-seeded one-child permit only. It does not establish a group-wide multi-child budget, dynamic trusted re-arm, authenticated supervisor identity, BPF program-load/link custody, production integration or hostile-root resistance. ZH-015 remains PARTIAL.


## ZH-T039 â€” frozen per-supervisor three-token spawn budget

- Changed the typed `spawn_permit` field to operate as a bounded per-supervisor count in the frozen-admission phase. The sleepable task_alloc BPF program reads the count, rejects zero, and uses up to three statically unrolled BPF compare/exchange attempts to atomically decrement one token. If all bounded attempts fail, it denies creation.
- Seeded one supervisor record with budget 3 before `BPF_MAP_FREEZE`; attached the actual typed hook after freeze. The hook admitted exactly three children, with the parent record observed at remaining budgets 2, 1 and 0 after each child. Every child inherited group ID/generation/policy ID, received workload role/active state/zero budget, and was denied descendant creation.
- A fourth child attempt was denied. A user-space attempt to restore the supervisor's budget after freeze returned EPERM. Each child PIDFD lookup returned ENOENT after exit/reaping.
- Three consecutive fresh exact Oracle 1017 QEMU TCG boots passed the bounded-budget path and all prior typed/legacy/negative/map-freeze checks. No workqueue warnings.
- Concurrent lookup/exit across the three boots: 219 marker hits, 599,781 absent results, zero wrong values and zero unexpected errors across 600,000 lookups.
- Probe binary SHA256: `b3ccaa0a7bcf60ff77bf44cb1cefd61bc6cbe94f99026b92cf7cba9a95e2f57d`.
- Initramfs SHA256: `f362e7eca15bebbb74d96deba61172fe2c7bf71d08ea90c39c07e74dd5ef2302`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-frozen-three-token-budget-run-1.serial.log.gz` â€” SHA256 `7626802ca7dadfa163e7f539c901d4749cb9a72cc572994c33d1f76de05ddd8d`.
  - run 2 `oracle-1017-qemu-tcg-frozen-three-token-budget-run-2.serial.log.gz` â€” SHA256 `c1555eb23a420b4fee250fa7160d0c83df2d1341e26651bf27ec5d7756b69f24`.
  - run 3 `oracle-1017-qemu-tcg-frozen-three-token-budget-run-3.serial.log.gz` â€” SHA256 `dfea53f9228f7ebf71a5f328d90d2709d1c8595a3ae9fbf9fdff96aeb2b7494d`.
- Static strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: this is a per-task/per-supervisor budget, not a shared group-wide budget across multiple supervisors. The three-attempt cmpxchg loop fails closed under repeated contention but has not been stress-tested with competing writers. Authenticated supervisor identity, BPF program-load/link custody, group-wide budget semantics and production integration remain open. ZH-015 remains PARTIAL.


## ZH-T040 â€” frozen shared group budget, identity binding and concurrent spend race

- Added a separate 16-byte group-budget value keyed by 64-bit `group_id`: `generation` u64 at offset 0, `policy_id` u32 at offset 8, and `remaining` u32 at offset 12. The TASK_STORAGE task record remains 32 bytes and carries the same group/generation/policy tuple plus role/lifecycle state.
- The group-aware sleepable BPF LSM `task_alloc` hook validates a nonzero group ID, generation and policy ID, requires supervisor role + active lifecycle state, looks up the group re±éíŠw¥ÆÚîÆ­yİt×ovo+^±…½˜Õ¹¥Ù•ÉÍ…°½¹ÍÑ…¹ĞìÍÑ…Ñ”…¹¥‘•¹Ñ¥Ñä™¥±”µÕÍĞµ…Ñ ¸1•…äÍÑ…Ñ”É•Ñ…¥¹•İ¥Ñ¡½ÕĞÉ•İÉ¥Ñ¥¹œ½Èµ¥É…Ñ¥½¸¸(´…É¼Ñ•ÍĞ€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹”€µÀ…ÉÕ´µé µ¡½ÍĞ€´µ‰¥¸…ÉÕ´µé µ¡½ÍĞ€´´€´µÑ•ÍĞµÑ¡É•…‘ÌôÅ€è€ØÁ…ÍÍ•½¸Ñ¡”ÁÉ½‘ÕÑ¥½¸½‘”¡…¹”€¡¥¹±Õ‘¥¹œ™É•Í ½É•½Á•¹•!½ÍÑ…ÑÌ°Í¥¹•Á•¹‘¥¹œ±…¥´É•½Á•¸…¹Á•Èµ•¹É½±±µ•¹Ğ¥‘•¹Ñ¥Ñä¤¸¥¹…°…‘‘¥Ñ¥½¹…°™½ÕÍ•±½…±}¥‘•¹Ñ¥Ñå€™¥±Ñ•Èè€ÈÁ…ÍÍ•°¥¹±Õ‘¥¹œ±•…ä…‰Í•¹Ğ¥‘•¹Ñ¥Ñä…¹¹•Üµ™½Éµ…Ğµ¥ÍÍ¥¹œ½µ¥Íµ…Ñ É•™ÕÍ…°İ¥Ñ¡½ÕĞÉ•İÉ¥Ñ¥¹œÍÑ…Ñ”¸…É¼‰Õ¥±€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹”€µÀ…ÉÕ´µé µ¡½ÍÑ€…¹¥¹Ñ•É…Ñ•‘½ÌÕ…ÉÁ…ÍÍ•¸9¼±¥Ù”ÍÑ…Ñ”½ÈÉ•‘•¹Ñ¥…°™¥±”¡…¹•¸(´Q¡¥Ì¥Ì„±½…°‰¥¹‘¥¹œ¥‘•¹Ñ¥™¥•È°¹½Ğ¥¹‘•Á•¹‘•¹Ğ¡½ÍĞ…ÑÑ•ÍÑ…Ñ¥½¸½ÈÍ¥¹•ÈÕÍÑ½‘ä¸9¼Í¥¹•µ¥¸‰É½İÍ•È½È¥¹‘•Á•¹‘•¹Ğ±•…Í”±½ÍÕÉ”ÅÕ…±¥™¥…Ñ¥½¸¸((ŒŒ%¹Ñ•É…Ñ•Q•Éµ¥¹…°¡¥ÍÑ½É¥…°½İ¹•µÁÉ½•ÍÌÉ•…‘‰…¬€ ÈÀÈØ´ÄÈ´ÈĞ¤((¨©$İ½É¬°9=PI1M°¹½Ğ¥¹‘•Á•¹‘•¹Ñ±äÉ•Ù¥•İ•‰ä„¡Õµ…¸ÍÁ•¥…±¥ÍĞ¸¨¨((´	…Í”ŒØÀÄÅ”äàÕ‰…ŒØÀÔÉÜäÄå…‘ÜÀå•„Õ……‰™™ŒäÕ•€ì±½…°1¥¹Õà€¼IÕÍĞ€Ä¸àä¸À¸Q¡”…ÑÕ…°Q•Éµ¥¹…°É•±…ä¹½ÜÉ•Ñ…¥¹Ì•á…Ğ‘¥ÍÁ…Ñ µ‰½Õ¹¥¹Ù½…Ñ¥½¸½…‘µ¥ÍÍ¥½¸…¹°½¹±äİ¥Ñ …¸½Á•É…Ñ½ÈµÁ¥¹¹•ÁÕ‰±¥Œ­•ä°…ÑÑ•µÁÑÌ½¹”¡¥ÍÑ½É¥…°Í¥¹••á¥ĞÉ•……™Ñ•ÈÉ•±…äÑ•…É‘½İ¸¸Q¡¥Ì¹•Ù•ÈÉ•±•…Í•Ì…¸¥¹‘•Á•¹‘•¹Ğ¹…Ñ¥Ù”±•…Í”½È…ÍÍ•ÉÑÌ‘•Í•¹‘…¹ĞÁÉ½½˜¸9¼¹•Ü…ÕÑ¡½É¥ÑäÉ•‘•¹Ñ¥…±Ì°‘•Á±½åµ•¹ÑÌ½È±¥Ù”Í•ÉÙ¥•Ì¡…¹•¸(´…É¼Ñ•ÍĞ€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹”€µÀ…ÉÕ´µé µ¡½ÍĞ€´µ‰¥¸…ÉÕ´µé µ¡½ÍĞé¡¥ÀèéÑ•ÍÑÍ€è€ÄÁ…ÍÍ•ì…ÑÕ…°ÁÉ½‘Õ•Èİ¥É”Í•É¥…±¥é…Ñ¥½¸Ñ•ÍĞ¥¹±Õ‘¥¹œ‘¥ÍÑ¥¹ĞİÉ½¹œÁ¥¸½Ñ…Í¬½¥¹ÁÕĞ½½Ù•É±…¥´…¹‘ÕÁ±¥…Ñ”…‘µ¥ÍÍ¥½¸É•™ÕÍ…°¸Q•ÍĞµ½¹±äÉ•ÕÍ”½˜ÁÉ½‘Õ•È½¹ÑÉ…Ğ°¹¼ÉÕ¹Ñ¥µ”‘•Á•¹‘•¹ä¥¸Q•Éµ¥¹…°ÁÉ½‘ÕĞ¸…É¼‰Õ¥±€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹”€µÀ…ÉÕ´µé µ¡½ÍÑ€èAML¸I•±…äÑ•ÍÑÌ€È¼ÈÁ…ÍÍ•ì‘½ÌÕ…É…¹¥Ğİ¡¥Ñ•ÍÁ…”¡•¬Á…ÍÍ•¸9¼…ÑÕ…°±¥Ù”±¥ÍÑ•¹•ÈÉ•…‘‰…¬½È¥¹‘•Á•¹‘•¹Ñ±äÁÉ½Ù¥Í¥½¹•Í¥¹•ÈÕÍÑ½‘äİ…Ì…Ù…¥±…‰±”™½ÈÑ¡¥ÌÑ•ÍĞ¸((ŒŒ=ÁÑ¥½¹…°•á…Ğ‘¥ÍÑ¥¹ĞµU%!½ÍĞ=LQ•Éµ¥¹…°%A…•ÍÌ€ ÈÀÈØ´ÄÈ´ÈĞ¤((¨©$İ½É¬°9=PI1M°¹½Ğ¥¹‘•Á•¹‘•¹Ñ±äÉ•Ù¥•İ•‰ä„¡Õµ…¸ÍÁ•¥…±¥ÍĞ¸¨¨((´	…Í”‘ˆÍˆÔÜÍ…•˜Íàå˜ÜĞàÑàÜá™”äÁ‘ˆÙ„Ù•ŒÍˆÜÀàÑ€ì½Á•É…Ñ½È½ÁĞµ¥¸‘¥ÍÑ¥¹Ğ¹½¸µÉ½½ĞQ•Éµ¥¹…°U%…¹Ñ•¹…¹Ğ°¹¼•á¥ÍÑ¥¹œÍ•ÉÙ¥”…½Õ¹ÑÌ½È½İ¹•ÉÍ¡¥À¡…¹•¸á…Ğ­•É¹•°Á••ÈU%¥Ì½¹±äÑÉ…¹ÍÁ½ÉĞ…‘µ¥ÍÍ¥½¸ìÈÔÔÄä•¹É½±±µ•¹Ğ…¹…Ñ¥½¸É…¹Ğ¡•­ÌÉ•µ…¥¸É•ÅÕ¥É•¸M•Á…É…Ñ”Á••È…¹¹½Ğ•¹É½±°½ÈÉ•¥ÍÑ•È…ÁÁÌ½µ½‘Õ±•Ì…¹µÕÍĞÕÍ”•á…ĞQ•Éµ¥¹…°¥‘•¹Ñ¥Ñä…¹Í½Á•É•ÅÕ•ÍĞ±…ÍÍ•Ì¸á¥ÍÑ¥¹œ‘•™…Õ±ĞÍ…µ”µU%‰•¡…Ù¥½ÈÕ¹¡…¹•ìi•É¼µ¹…Ñ¥Ù”É•©•ÑÌÑ¡¥Ì!½ÍĞ=L½ÁÑ¥½¸¸(´…É¼Ñ•ÍĞ€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹”€´µ±¥ˆÁ••É}Ñ•ÍÑÍ€è€ÄÁ…ÍÍ•€¡•á…ĞU%½Ñ•¹…¹Ğ½…ÁÀ½ÁÕ‰±¥Í¡•È…¹É•ÅÕ•ÍĞµ±…ÍÌÉ•™ÕÍ…°°¹¼½İ¹•È•ÅÕ¥Ù…±•¹”¤¸…É¼Ñ•ÍĞ€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹”€´µÑ•ÍĞ½İ¹•‘}•á¥Ğ€´´€´µ¹½…ÁÑÕÉ”€´µÑ•ÍĞµÑ¡É•…‘ÌôÅ€è€ÌÁ…ÍÍ•°€ÈÀÉ•…°İ½É­•Èå±•Ì…¹•á¥ÍÑ¥¹œ…ÕÑ¡•¹Ñ¥…Ñ•™É…µ•Í½­•ÑÁ…¥ÈÉ•É•ÍÍ¥½¸¸…É¼‰Õ¥±€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹•€èAML¸¥Ğİ¡¥Ñ•ÍÁ…”¡•¬AML¸(´É½ÍÌµU%‘•Á±½å•½¹¹•Ñ¥½¸°Í•Á…É…Ñ•±äÁÉ½Ù¥Í¥½¹•ÉÕ¹Ñ¥µ”µ­•äÕÍÑ½‘ä°¥¹ÍÑ…±±•ÈÍ•ÉÙ¥”¥‘•¹Ñ¥Ñäµ¥É…Ñ¥½¸…¹¥¹‘•Á•¹‘•¹Ğ‘•Í•¹‘…¹Ğ½¹Ñ…¥¹µ•¹ĞÉ•µ…¥¸Õ¹ÅÕ…±¥™¥•¸9¼¹•Ü…½Õ¹Ğ°±¥ÍÑ•¹•È½¸±¥Ù”¡½ÍĞ°É•‘•¹Ñ¥…°°É½½ĞÁÉ¥Ù¥±•”½È±•…Í”É•±•…Í”½ÕÉÉ•¸((ŒŒ9½¸µ‘•ÍÑÉÕÑ¥Ù”%AÍÑ…ÉÑÕÀÍ½­•Ğ½±±¥Í¥½¸É•™ÕÍ…°€ ÈÀÈØ´ÄÈ´ÈĞ¤((¨©$İ½É¬°9=PI1M°¹½Ğ¥¹‘•Á•¹‘•¹Ñ±äÉ•Ù¥•İ•‰ä„¡Õµ…¸ÍÁ•¥…±¥ÍĞ¸¨¨((´	…Í”€ÔÙ‰”ØÔäİ„Í„Õ„ÜÍ„Ñ‘•ˆÜÔÁ‰”ÌØå”Ñ„ĞäÀÉ˜ÙÑ…€ì±½…°1¥¹Õà€¼IÕÍĞ€Ä¸àä¸À¸9•Ù•ÈÕ¹±¥¹¬…¸•á¥ÍÑ¥¹œ½¹™¥ÕÉ•Í½­•ĞÁ…Ñ¡¹…µ”¸AÉ•™±¥¡ĞÉ•©•ÑÌ½ÕÁ¥••¹ÑÉ¥•Ì‰•™½É”…Ñ¥Ù…Ñ¥½¸½Í••½ÍÑ…Ñ”½ÍÑ…ÑÕÌİÉ¥Ñ•Ìì‰¥¹É•µ…¥¹ÌÑ¡”™¥¹…°½±±¥Í¥½¸¡•¬…¹É•…‘¥¹•ÍÌÍÑ…ÑÕÌ™½±±½İÌÍÕ•ÍÍ™Õ°‰¥¹¸5…¹Õ…°ÍÑ…±”Á…Ñ¡ÌÉ•ÅÕ¥É”Ù•É¥™¥•½İ¹•È±•…¹ÕÀì¹½Éµ…°ÍåÍÑ•µÉÕ¹Ñ¥µ”µ‘¥É•Ñ½Éä±¥™•å±”Õ¹¡…¹•¸(´…É¼‰Õ¥±€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹•€èAML¸…É¼Ñ•ÍĞ€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹”€´µÑ•ÍĞ¥Á}Í½­•Ñ}½±±¥Í¥½¸€´µÑ•ÍĞ½İ¹•‘}•á¥Ğ€´´€´µÑ•ÍĞµÑ¡É•…‘ÌôÅ€è€ĞÁ…ÍÍ•¸ÑÕ…°½ÁÑ¥µ¥é•ÉÕ¹Ñ¥µ”É•©•Ñ•„É•Õ±…È™¥±”°‘…¹±¥¹œÍåµ±¥¹¬…¹‘¥É•Ñ½Éäİ¥Ñ¡½ÕĞµ½‘¥™å¥¹œÑ¡”½ÕÁ¥••¹ÑÉ¥•Ì°ÁÉ•Ù¥½ÕÌÍÑ…ÑÕÌ°Í••½ÈÍÑ…Ñ”ì…ÕÑ¡•¹Ñ¥…Ñ•™É…µ•Í½­•ÑÁ…¥È…¹É•…°İ½É­•È™¥áÑÕÉ”É•É•ÍÍ¥½¹ÌÁ…ÍÍ•¸…É¼Ñ•ÍĞ€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹”€´µ±¥‰€è€ÄÌÁ…ÍÍ•¸¡…¹•IÕÍĞ™¥±•ÌÁ…ÍÍ•ÉÕÍÑ™µĞìİ½É­ÍÁ…”µİ¥‘”™½Éµ…ÑÑ¥¹œ¡•¬É•Á½ÉÑ••á¥ÍÑ¥¹œÕ¹É•±…Ñ•™½Éµ…ÑÑ¥¹œ‘¥™™•É•¹•Ì€¡¹½Ğ¡…¹•¤¸¥Ğİ¡¥Ñ•ÍÁ…”¡•¬AML¸(´9¼¹•İ±ä‰½Õ¹Í½­•Ğ°…Ñ¥Ù”±¥ÍÑ•¹•È½±±¥Í¥½¸°Í•Á…É…Ñ”µÍ•ÉÙ¥”U%ÕÍÑ½‘ä°Á•ÉÍ¥ÍÑ•¹Ğ‘•Í•¹‘…¹Ğ±½ÍÕÉ”°½È±¥Ù”‰É½İÍ•ÈÍ•ÍÍ¥½¸İ…ÌÅÕ…±¥™¥•¸9¼±¥Ù”¡…¹•Ì¸((ŒŒ5…¹…•¥¹ÍÑ…±±•ÈÉ•…‘¥¹•ÍÌ…¹•á…Ğ•¹É½±±µ•¹Ğ…Ñ”€ ÈÀÈØ´ÄÈ´ÈÔ¤((¨©$İ½É¬°9=PI1M°¹½Ğ¥¹‘•Á•¹‘•¹Ñ±äÉ•Ù¥•İ•‰ä„¡Õµ…¸ÍÁ•¥…±¥ÍĞ¸¨¨((´	…Í”€ÈÍ•ˆÌÔÀÍ”ÄÌá‘ˆÌÑ„İŒÕ”å˜ÄÔäÀÉ…„ØÜÔĞÔÌÔØÉ€¸…¥±ÕÉ”µ™¥ÉÍĞ¥¹ÍÑ…±±•È™¥áÑÕÉ”É•ÁÉ½‘Õ•™¥Ù”™…±Í”µÍÕ•ÍÌ½¹‘¥Ñ¥½¹Ì…™Ñ•È½ÉÉ•Ñ¥¹œ¡…É¹•ÍÌ…ÉÕµ•¹Ğ¡…¹‘±¥¹œ¸5…¹…•ÍÑ…ÉÑÕÀ¹½Ü¡•­Ì…ÑÕ…°Í½­•ĞÁÉ•Í•¹”°ÕÉÉ•¹Ğ…Ñ¥Ù”ÍåÍÑ•µ5…¥¹A%…¹•á…ĞÁ½ÍĞµ‰¥¹ÍÑ…ÑÕÌ½µ½‘”½Á…Ñ¡Ìì¹¼‘½İ¹ÍÑÉ•…´ÍÑ…ÉÑÕÀ‰•™½É”É•…‘¥¹•ÍÌ¸¹É½±±µ•¹Ğ¥Ì½µÁÕ±Í½Éä…¹É•…‘¥¹•ÍÌÉ•¡•­•‰•™½É”Q•Éµ¥¹…°ÍÑ…ÉĞ…¹ÍÕ•ÍÌì™½É•i•É¼=LÑ¥µ•½ÕĞ•á¥ÑÌ€Ìİ¥Ñ¡½ÕĞ!½ÍĞ=L™…±±‰…¬¸áÁ±¥¥Ğ¹¼µÍåÍÑ•µÍÑ…¥¹œÉ•µ…¥¹ÌÁ•¹‘¥¹œ¸(´‰…Í €µ¸¥¹ÍÑ…±°¹Í¡€èAMLì™¥¹…°ÁåÑ¡½¸€µ´Õ¹¥ÑÑ•ÍĞ€µØ¥¹Ñ•É…Ñ¥½¸¹Ñ•ÍÑ}Ñ•Éµ¥¹…±}¥¹ÍÑ…±±€è€ÌÁ…ÍÍ•€ ÄÔ¸ÔØĞÌ¤°¥¹±Õ‘¥¹œ€ä¹•…Ñ¥Ù”É•…‘¥¹•ÍÌ…Í•Ì°‘•¹¥••¹É½±±µ•¹Ğ½±½ÍĞÉ•…‘¥¹•ÍÌ°Í¥à½ÉÉ•Ñ±äÍ½Á•É•…‘äÉ•ÉÕ¸½µ½‘”…Í•Ì°ÍÑ…¥¹œÑİ¥”…¹‰¥¹É•É•ÍÍ¥½¸¸Q¡”µ…¹…•™¥áÑÕÉ”ÍÕ‰ÍÑ¥ÑÕÑ•ÌÍ•ÉÙ¥”µµ…¹…•È°‰Õ¥±…¹Í½­•ĞµÍÑ…Ğ½‰Í•ÉÙ…Ñ¥½¹Ìì¥Ğ•á•É¥Í•Ì…ÑÕ…°¥¹ÍÑ…±±•È½¹ÑÉ½°™±½Ü‰ÕĞ¥Ì¹½ĞÉ•…°ÍåÍÑ•µ½Í½­•Ğ½•¹É½±±µ•¹ĞÅÕ…±¥™¥…Ñ¥½¸¸(´IÕ¹Ñ¥µ”…É¼‰Õ¥±€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹•€°É•…°•á•ÕÑ…‰±”€´µÑ•ÍĞ¥Á}Í½­•Ñ}½±±¥Í¥½¹€€ ÄÁ…ÍÍ•¤°¥¹Ñ•É…Ñ•Q•Éµ¥¹…°…É¼‰Õ¥±€´µÉ•±•…Í”€´µ±½­•€´µ½™™±¥¹”€µÀ…ÉÕ´µé µ¡½ÍÑ€…¹‘½ÌÕ…ÉÁ…ÍÍ•½¸IÕÍĞ€Ä¸àä¸À¸á¥ÍÑ¥¹œÕ¹É•±…Ñ•IÕÍĞİ…É¹¥¹ÌÁÉ•Í•ÉÙ•¸¥Ğİ¡¥Ñ•ÍÁ…”¡•¬AML¸9¼±¥Ù”Í•ÉÙ¥”°­•ä½ÈÁÉ½‘ÕÑ¥½¸¡…¹•Ìì…ÑÕ…°µ…¹…•É•ÍÑ…ÉĞ½É•½¹¹•Ğ°‰É½İÍ•È…¹¥¹‘•Á•¹‘•¹Ğ±½ÍÕÉ”ÍÑ¥±°Õ¹ÅÕ…±¥™¥•¸((ŒŒi µPÀÜØƒŠPQ•Éµ¥¹…°XĞQ1LÁÉ½áäÉ•Í•ĞÉ•Í¥±¥•¹”€ ÈÀÈØ´ÄÈ´ÈØ%MP¤((¨©$¥µÁ±•µ•¹Ñ…Ñ¥½¸…¹±¥Ù”‘•Á±½åµ•¹Ğì9=PI1M°¹½Ğ¥¹‘•Á•¹‘•¹Ñ±äÉ•Ù¥•İ•‰ä„¡Õµ…¸ÍÁ•¥…±¥ÍĞ¸¨¨((´¥…¹½Í•Ñ¡”±¥Ù”Q•Éµ¥¹…°UÍ•È±¥ÍÑ•¹•È™…¥±ÕÉ”™É½´Ñ¡”É•Ñ…¥¹•é•É¼µ¡½É¥é½¸µÑ•Éµ¥¹…°µØĞ¹Í•ÉÙ¥”©½ÕÉ¹…°¸±¥•¹ĞÉ•Í•Ğ‘ÕÉ¥¹œQ1LİÉ…Á}Í½­•ĞÉ…¥Í•=MÉÉ½È€¡9=Q=98¤…¹½¹¹•Ñ¥½¹I•Í•ÑÉÉ½È€¡=99IMP¤½ÕÑÍ¥‘”Ñ¡”ÁÉ¥½ÈÍÍ°¹MM1ÉÉ½Èµ½¹±ä¡…¹‘±•È°Ñ•Éµ¥¹…Ñ¥¹œÑ¡”UÍ•È…•ÁĞÑ¡É•…İ¡¥±”‘µ¥¸É•µ…¥¹•…Ù…¥±…‰±”¸(´UÁ‘…Ñ•ÍÉ¥ÁÑÌ½é•É¼µ¡½É¥é½¸µÑ±ÌµÁÉ½áäİ¥Ñ İÉ…Á}Ñ±Í}±¥•¹Ğ ¤èQ1L¹•½Ñ¥…Ñ¥½¸Í½­•Ğ•ÉÉ½ÉÌ…É”½¹¹•Ñ¥½¸µ±½…°ìÑ¡”±¥•¹Ğ¥Ì±½Í•…¹Ñ¡”±¥ÍÑ•¹•ÈÉ•ÑÕÉ¹ÌÑ¼…•ÁĞ ¤¸á¥ÍÑ¥¹œ™…¥°µ±½Í•ÍÕÁ•ÉÙ¥Í½ÈÍÑ¥±°Ñ•Éµ¥¹…Ñ•ÌÑ¡”ÁÉ½áä¥˜„±¥ÍÑ•¹•È¥ÑÍ•±˜•á¥ÑÌ¸(´‘‘•¥¹Ñ•É…Ñ¥½¸¹Ñ•ÍÑ}Ñ•Éµ¥¹…±}Ñ±Í}ÁÉ½áå}ÍÕÁ•ÉÙ¥Í¥½¸¹Ñ•ÍÑ}Ñ±Í}±¥•¹Ñ}‘¥Í½¹¹•ÑÍ}‘½}¹½Ñ}­¥±±}±¥ÍÑ•¹•È°İ¡¥ Í¥µÕ±…Ñ•Ì9=Q=98…¹=99IMP½¸Í•Á…É…Ñ”±¥•¹ÑÌ…¹ÁÉ½Ù•Ì„±…Ñ•È¡•…±Ñ¡ä±¥•¹Ğ¥Ì…•ÁÑ•‰äÑ¡”Í…µ”±¥ÍÑ•¹•È¸Q¡”±¥ÍÑ•¹•ÈµÍÑ…ÉÑÕÀ™…¥±ÕÉ”Ñ•ÍĞ¥ÌÉ•Ñ…¥¹•¸½ÕÍ•ÁÉ½áäÍÕ¥Ñ”è€ÈÁ…ÍÍ•¸(´¥ÍÁ½Í…‰±”Í½ÕÉ”µÁÉ½áäÉÕ¹‘•ÈÕ¹ÁÉ¥Ù¥±••é•É¼µ¡½É¥é½¸U%½%½¸Ñ•µÁ½É…Éä±½½Á‰…¬Á½ÉÑÌ€ÌäĞĞØ¼ÌäĞĞÜè‰½Ñ ±¥ÍÑ•¹•ÉÌÍÑ…ÉÑ•°¥¹Ù…±¥Q1L±¥•¹Ğ‘É½ÁÁ•°…¹‰½Ñ ÍÕ‰Í•ÅÕ•¹Ğ!QQALÉ•ÅÕ•ÍÑÌÉ•ÑÕÉ¹•!QQ@€ÈÀÀ¸(´	•™½É”±¥Ù”É•Á±…•µ•¹Ğ°Ù•É¥™¥•Á•ÉÍ¥ÍÑ•Q•Éµ¥¹…°XĞ‰É¥‘”¹©Í½¸°…‘µ¥¸¹©Í½¸°¥‘Ì¹©Í½¸°•á…Ğ‰¥¹‘Ì€ÄÈÜ¸À¸À¸ÄèÄàÜäÈ¼ÄàÜäÌ°Í•±•Ñ•Á…¥È…¹¡½ÍĞA%Í½­•Ğ½İ¹•ÉÍ¡¥À¸•Á±½å•…Ñ½µ¥…±±äÑ¼€½ÕÍÈ½±½…°½‰¥¸½é•É¼µ¡½É¥é½¸µÑ±ÌµÁÉ½áä…™Ñ•È‘…Ñ•‰…­ÕÀ€½ÕÍÈ½±½…°½‰¥¸½é•É¼µ¡½É¥é½¸µÑ±ÌµÁÉ½áä¹‰…¬¸ÈÀÈØÄÈÈØ´ÀÄĞÌÌØì½¹±äé•É¼µ¡½É¥é½¸µÑ•Éµ¥¹…°µØĞ¹Í•ÉÙ¥”É•ÍÑ…ÉÑ•¸(´•Á±½å•ÁÉ½áäM!´ÈÔØ˜ÔÅÈÍŒÜÄå”àÜÍŒå‰”İ”ÌÔÄäÀàÅŒĞÈÅ”ÁŒÈÈÈĞäÄÍ•ˆäØÑÉ„ÀØäÀØÅ…”á”äÀÀÄìÁÉ•Ù¥½ÕÌ¥¹ÍÑ…±±•M!´ÈÔØ€Ù•”ÀÈÌÌÀØÀÕ”Ù”ÀÍ‘äÔÙ…‰•ŒÀå„äÍ„ÍŒÜĞÙŒİ˜Å˜å˜áŒØÄÄäİ˜ÑŒÄåˆÈÀÌÔØÜ¸M•ÉÙ¥”…Ñ¥Ù”°5…¥¹A%€ÄàĞäààÈ°9I•ÍÑ…ÉÑÌ€À¸UÍ•È€ÌäĞĞĞ…¹‘µ¥¸€ÌäĞĞÔ‰½Ñ É•ÑÕÉ¹•!QQ@€ÈÀÀ…™Ñ•ÈÉ•ÍÑ…ÉĞ¸(´¥Ù”±¥Ù”ÍÑÉ•ÍÌå±•ÌÍ•¹Ğ…‰½ÉÑ¥Ù”Q1LÉ•Í•ÑÌÑ¼‰½Ñ UÍ•È…¹‘µ¥¸€ ÄÀÉ•Í•ÑÌÑ½Ñ…°¤ì‰½Ñ •¹‘Á½¥¹ÑÌÉ•ÑÕÉ¹•!QQ@€ÈÀÀ…™Ñ•È•Ù•Éäå±”¸(´½µÁ±•Ñ”Á¥¹¹•IÕÍĞ€Ä¸àÔ5¥¹¤!½É¥é½¸€¼i•É¼]½É­±½…$©½ˆ©½‰|ÌØÜåŒÔÜØÀàØØè•á¥Ğ€Àì™½Éµ…Ğ°ÍÑÉ¥Ğ±¥ÁÁä°…±°µÑ…É•Ğ½…±°µ™•…ÑÕÉ”Ñ•ÍÑÌ°±¥•¹ĞµÑ•µÁ±…Ñ”…¹MMÉ•ÍÑ…ÉĞÕ…É‘Ì°AåÑ¡½¸%A…¹É•±•…Í”‰Õ¥±‘ÌÁ…ÍÍ•ì½µ‰¥¹•Q•Éµ¥¹…°¥¹ÍÑ…±±•È½A…¹•°½ÁÉ½áäÍÕ¥Ñ”€Ää¼ÄäÁ…ÍÍ•¸=¹”•á¥ÍÑ¥¹œÉ•½Ù•É•µ±¥•¹ĞÉ½ÍÌµÁÉ½•ÍÌÑ•ÍĞÉ•µ…¥¹•¥¹Ñ•¹Ñ¥½¹…±±ä¥¹½É•‰ä¥ÑÌÁ¥¹¹•M,™¥áÑÕÉ”½¹ÑÉ…ĞìAåÑ¡½¸%A•µ¥ÑÑ•¹½¸µ™…Ñ…°I•Í½ÕÉ•]…É¹¥¹Ì¸(´!QQ@€ÈÀÀ…¹Q1L½¹Ñ¥¹Õ¥ÑäÁÉ½Ù”•¹‘Á½¥¹Ğ…Ù…¥±…‰¥±¥Ñä½¹±ä¸Q¡•ä‘¼¹½ĞÁÉ½Ù”…ÕÑ¡•¹Ñ¥…Ñ•±¥Ù”‰É½İÍ•ÈÉ°Q•Éµ¥¹…°…ÁÀ•¹É½±±µ•¹Ğ°…¹½¹¥…°É…¹ÑÌ°i•É¼=Lµ½‘”°½ÈÑ¡”™¥ÉÍĞÉ•…°Q•Éµ¥¹…°Á¥±½Ğ¸Q¡•Í”…Ñ•ÌÉ•µ…¥¸½Á•¸¸(´9¼i•É¼!½É¥é½¸ÉÕ¹Ñ¥µ”°A…¹•°½ÈMMÍ•ÉÙ¥”İ…ÌÉ•ÍÑ…ÉÑ•ì¹¼ÁÕ‰±¥ŒÁ½ÉĞ½™¥É•İ…±°½È…¹½¹¥…°‘…Ñ…‰…Í”¡…¹•ì¹¼µ…¥¸µ•É”½ÈÉ•±•…Í”½ÕÉÉ•¸(((ŒŒŒ‘‘¥Ñ¥½¹…°i•É¼½É”Á½ÉÑ…‰±”Ù•É¥™¥…Ñ¥½¸€ ÈÀÈØ´ÄÈ´ÈØ%MP¤((´	Õ¥±ĞÑ¡”™Õ±°i•É¼½É”Ñ…É•ĞÍ•Ğİ¥Ñ ‰Õ¥±½ÕÑÁÕĞ¥Í½±…Ñ•…Ğ€½ÑµÀ½é•É¼µ½É”µé µĞÀÜØ½‰¥¸èµ…­”€µé•É¼µ½É”	%8ô½ÑµÀ½é•É¼µ½É”µé µĞÀÜØ½‰¥¸€µ¨È…±±€Á…ÍÍ•°¥¹±Õ‘¥¹œÑ¡”ÁÉ½‘ÕÑ¥½¸	AÕÍÑ½‘äÍ½ÕÉ”Ù•É¥™¥•È¸(´µ…­”€µé•É¼µ½É”	%8ô½ÑµÀ½é•É¼µ½É”µé µĞÀÜØ½‰¥¸€µ¨ÈÑ•ÍĞµÁ½ÉÑ…‰±•€Á…ÍÍ•İ¥Ñ •á¥Ğ€À¸Q¡¥Ì•á•É¥Í•Ñ¡”É•½É‘•@ÀÔÛŠM@ÄÔÀÁ½±¥ä½ÕÍÑ½‘ä…¹Õ…É‘¥…¸½¹½¹”µ©½ÕÉ¹…°…Í•Ì°Á½ÉÑ…‰±”ÉåÁÑ¼½¡…¹¹•°½½İ¹•È½Í•…°½±•…Í”½É•½Ù•Éä½µ…¹¥™•ÍĞÑ•ÍÑÌ°U¹¥àÑÉ…¹ÍÁ½ÉĞ…¹•Ù¥‘•¹”Ù•É¥™¥•ÉÌ¸Q¡”±•…ä•á•Œµµ…¹¥™•ÍĞÍ¡•±°Ñ•ÍĞ•áÁ•ÑÌÑ¡”½İ¹•È‰¥¹…Éä…Ğé•É¼µ½É”½‰¥¸½…ÉÕ´µ½İ¹•È•Ù•¸İ¡•¸	%8¥Ì½Ù•ÉÉ¥‘‘•¸ìÑ¡”™¥ÉÍĞÉ•‘¥É•Ñ•ÉÕ¸ÍÑ½ÁÁ•…ĞÑ¡…ĞÁ…Ñ ±½½­ÕÀ¸Q¡”Õ¹¡…¹•‰¥¹…Éäİ…ÌÍÑ…•½¹±ä…ĞÑ¡…Ğ•áÁ•Ñ•Á…Ñ ™½ÈÑ¡”É•ÉÕ¸°…¹É•µ½Ù•…™Ñ•ÈÑ¡”ÍÕ•ÍÍ™Õ°ÍÕ¥Ñ”¸(´Q¡•Í”…É”±½…°Á½ÉÑ…‰±”½¹…Ñ¥Ù”Ñ•ÍÑÌ…¹Í½ÕÉ”µÙ•É¥™¥•ÈÉ•ÍÕ±ÑÌ°¹½Ğ±¥Ù”i•É¼=L‰½½Ğ°-Y4½¥É•É…­•È½©…¥±•È½ÈÁ¡åÍ¥…°Á½İ•Èµ±½ÍÌÅÕ…±¥™¥…Ñ¥½¸¸Q¡”±…Ñ•È@ÄÔÀÑ•ÍÑÌ‘¼¹½Ğ±½Í”Ñ¡”É•µ…¥¹¥¹œ@ÄÔÄ¬€¼¡½ÍĞµÉ½½Ğ€¼Á¡åÍ¥…°¡…É‘İ…É”€¼¥¹‘•Á•¹‘•¹ĞµÉ•Ù¥•Ü…Ñ•Ì¸(((ŒŒAÉ½áäÍ½ÕÉ”µ™¥à½µµ¥ĞÁÕ‰±¥…Ñ¥½¸((´1½…°ÁÉ½áäÍ½ÕÉ”½Ñ•ÍĞ½µµ¥Ğè€àÄÉˆÈĞÄØĞÌá„Ôá„äÑ”ĞàÌØÀäÁ•ˆÈĞÄÉ™ŒØÄĞÉØÜ¸(´AÕ‰±¥Í¡•¥Ñ!ÕˆÁÉ½áäÍ½ÕÉ”½Ñ•ÍĞ½µµ¥Ğè€ÜĞĞÜàÈÔÁŒàÁ•”ÑŒÅ„ÑääÜÈÑ…˜áĞÑŒÄÕŒĞÕ‘Œ¸(´1½…°ÑÉ•”…¹¥Ñ!Õˆ‰É…¹ ÑÉ•”…É”¥‘•¹Ñ¥…°è•”ĞÔÑ”Á”ÄÁ˜ĞÀÄÅŒÙŒÕŒÄå‰ˆäÙ•™˜äáˆØÈÜÈÍäÀ¸Q¡”É•µ½Ñ”½µµ¥Ğ…‘Ù…¹•ÌÑ¡”ÁÉ”µ•á¥ÍÑ¥¹œÉ•µ½Ñ”™•…ÑÕÉ”‰É…¹ ÕÍ¥¹œ¥ÑÌ•áÁ•Ñ•µ¡•…±•…Í”ìÁÕ‰±¥…Ñ¥½¸É•µ…¥¹Ì½¸İ½É¬½é ÀÔÈµÑ¡É•”µ…á¥Ìµµ½‘”½¹±ä¸(´!½ÍĞİ½É­¥¹œÑÉ•”¥Ì±•…¸¸9¼µ•É”¥¹Ñ¼µ…¥¸½ÈAH½ÁÉ½‘ÕÑ¥½¸É•±•…Í”İ…ÌÁ•É™½Éµ•¸(((ŒŒi µPÀÜÜƒŠP@ÄØÇŠM@ÄØÜ•Ù¥‘•¹”É•½Ù•Éä…¹™É•Í ­•É¹•°µ™¥ÉÍĞ‘¥ÍÁ…Ñ µ…ÑÉ¥à€ ÈÀÈØ´ÄÈ´ÈØ%MP¤((¨©$İ½É¬°9=PI1M°¹½Ğ¥¹‘•Á•¹‘•¹Ñ±äÉ•Ù¥•İ•‰ä„¡Õµ…¸ÍÁ•¥…±¥ÍĞ¸¨¨((´I•½Ù•É•€ÄØ½µÁÉ•ÍÍ•¡¥ÍÑ½É¥…°Í•É¥…°±½Ì€ ÄÈ@ÄØÇŠM@ÄØØ…¹€Ğ@ÄØÜ¤™É½´Ñ¡”ÁÉ•Í•ÉÙ•€½‘…Ñ„½ÁĞµé•É¼½é•É¼µ¡½É¥é½¸µÀÀàÜ½€•Ù¥‘•¹”¡•­½ÕĞ¥¹Ñ¼Ñ¡”…Ñ¥Ù”i•É¼!½É¥é½¸İ½É­ÍÁ…”¸Q¡”Í½ÕÉ”µ¥ÉÉ½Èİ…ÌÉ•…µ½¹±äì€ÄÌÜ°ĞÜà‰åÑ•Ìİ•É”½Á¥•¸@ÄØÇŠM@ÄØØM!ÈÔÙMU5M€è…±°€ÈÌ•¹ÑÉ¥•ÌÁ…ÍÌ¸@ÄØÜÍ½ÕÉ”½•Ù¥‘•¹”±•‘•Èè€ĞĞ¼ĞĞ•¹ÑÉ¥•ÌÁ…ÍÌ¸(´%¹ÍÁ•Ñ•Ñ¡”É•Ñ…¥¹•Í•É¥…°µ…É­•ÉÌè@ÄØÈ¥¹±Õ‘•Ì@ÄÔä½@ÄØÈÁ¥‘™µÙ•É¥™¥•È¡•­Ì…¹Õ…É‘¥…¸™…¥±½Ù•Èì@ÄØĞ¼ÄØÔµ•…ÍÕÉ•µ•á•Œ½Õ…É‘¥…¸ì@ÄØØÁÉ½‘ÕÑ¥½¸‰É½­•È…¹1=,µ¡…¹¹•°µ…É­•ÉÌì@ÄØÜÍÑ…¹‘…Éµ…¹¥™•ÍĞ½É‘•È€Ì¼Ì…¹ÍÕÁ•ÉÙ¥Í½Èµ™¥ÉÍĞ½É‘•È€Ä¼Ä…±°¥¹±Õ‘”AA}MA]8°AA}EUId°½İ¹•Èµµ•‘¥…Ñ•Á¥‘™AA}MQ=@…¹ÍÕÁ•ÉÙ¥Í½È¹½¸µ‘¥ÍÁ…Ñ¡…‰¥±¥Ñä¸(´É•Í É ØĞE5TQÁÉ½‘ÕÑ¥½¸‰É½­•È€¬µ•…ÍÕÉ•µ‘¥ÍÁ…Ñ µ…ÑÉ¥à½¸Ñ¡”ÕÉÉ•¹ĞÕ¹¥™¥•¡•­½ÕĞè€¨¨Ì¼ÌÁ…ÍÍ•¨¨ÕÍ¥¹œÑ¡”=É…±”€Ü¸À¸À´ÄÀÄÜ­•É¹•°€¡M!ÈÔØ¥¸é•É¼µ½É”½Ñ•ÍÑÌ½É•ÍÕ±ÑÌ½é µĞÀÜÜµÀÄØØµÀÄØÜµ™É•Í µÅ•µÔ´ÈÀÈØÄÈÈØ½¥¹ÁÕĞµÍ¡„ÈÔØ¹ÑáÑ€¤¸… ÉÕ¸Á…ÍÍ•Ñ¡”Í¥¹•µµ…¹¥™•ÍĞÁÉ½‘ÕÑ¥½¸‰É½­•È½ÍÕÁ•ÉÙ¥Í½ÈÉ°1=,¡…¹¹•°¹•…Ñ¥Ù”µ…ÑÉ¥à°Í…µ”µ¡…¹¹•°Á½ÍĞµ1=,‘•¹¥…°°µ•…ÍÕÉ•AA}MA]8°±¥Ù”AA}EUId°½İ¹•Èµµ•‘¥…Ñ•Á¥‘™AA}MQ=@°ÍÑ½ÁÁ•AA}EUId…¹ÍÕÁ•ÉÙ¥Í½È¹½¸µ‘¥ÍÁ…Ñ¡…‰¥±¥Ñä¸9¼­•É¹•°Á…¹¥Œ½	U½İ½É­ÅÕ•Õ”İ…É¹¥¹œÍ¥¹…ÑÕÉ”İ…Ì™½Õ¹¸½µÁÉ•ÍÍ•Í•É¥…°±½Ì…É”É•Ñ…¥¹•¥¸Ñ¡…ĞÉ•ÍÕ±Ğ‘¥É•Ñ½Éä¸(´i•É¼½É”™Õ±°‰Õ¥±…¹Á½ÉÑ…‰±”ÍÕ¥Ñ”É•ÉÕ¸Á…ÍÍ•¸Q¡”Á½ÉÑ…‰±”ÍÕ¥Ñ”¹••‘•Ñ¡”Õ¹¡…¹•½İ¹•È‰¥¹…ÉäÍÑ…•Ñ•µÁ½É…É¥±ä…Ğ¥ÑÌ±•…ä¡…Éµ½‘•Á…Ñ ìÑ¡”Ñ•µÁ½É…ÉäÁ…Ñ İ…ÌÉ•µ½Ù•…™Ñ•ÈÑ¡”ÍÕ•ÍÍ™Õ°ÉÕ¸¸i•É¼ÁÉ½•ÍÌµ±¥™•å±”…¹­•É¹•°µ…‘µ¥ÍÍ¥½¸µIAÍÕ¥Ñ•Ìİ•É”É•‰Õ¥±Ğİ¥Ñ €µ]…±°€µ]•áÑÉ„€µ]•ÉÉ½É€…¹Á…ÍÍ•¸Q¡”½ÁÑ¥½¹…°Á½Í¥Ñ¥Ù”LµÙ•É¥Ñä™¥áÑÕÉ”…¹­•É¹•°µ™¥ÉÍĞ±¥™•å±”™¥áÑÕÉ”İ•É”Í­¥ÁÁ•¥¸Ñ¡…Ğ±½…°Ñ•ÍĞ¥¹Ù½…Ñ¥½¸‰•…ÕÍ”¹¼™¥áÑÕÉ”İ…ÌÍÕÁÁ±¥•ìÑ¡”™É•Í E5TÁÉ½‘ÕÑ¥½¸µ…¹¥™•ÍĞÁ…Ñ …‰½Ù”¥¹‘•Á•¹‘•¹Ñ±ä•á•É¥Í•µ•…ÍÕÉ•±…Õ¹ ½‘¥ÍÁ…Ñ ¸(´E5TQ¥Ì•µÕ±…Ñ•Õ•ÍĞ•Ù¥‘•¹”°¹½Ğ¹…Ñ¥Ù”-Y4°¥É•É…­•È½©…¥±•È°Á¡åÍ¥…°¡…É‘İ…É”½Èi•É¼=L€ÈÅ¥µ…”ÅÕ…±¥™¥…Ñ¥½¸¸1¥Ù”5¥¹¤!½É¥é½¸ÁÉ½Ù¥‘•È½µÁ½Í¥Ñ¥½¸°…¹½¹¥…°MMI%½ÕÑ ½5½9@°Q•Éµ¥¹…°XĞÁ¥±½Ğ°¡½ÍĞµÉ½½Ğ½QA4…¹Ñ¤µÉ½±±‰…¬°Á¡åÍ¥…°Á½İ•Èµ±½ÍÌ…¹¥¹‘•Á•¹‘•¹Ğ­•É¹•°½1M4½	A½Õ…É‘¥…¸É•Ù¥•ÜÉ•µ…¥¸½Á•¸¸(´9¼±¥Ù”Í•ÉÙ¥”İ…ÌÉ•ÍÑ…ÉÑ•°¹¼ÁÕ‰±¥ŒÁ½ÉĞ½™¥É•İ…±°¡…¹•°¹¼µ…¥¸µ•É”½ÈÉ•±•…Í”½ÕÉÉ•¸€½‘…Ñ…€É•µ…¥¹•…Ğ…ÁÁÉ½á¥µ…Ñ•±ä€Ä¸Ì…Ù…¥±…‰±”ì¡•…Ùä‰Õ¥±½ÕÑÁÕĞÍÑ…å•Õ¹‘•È€½ÑµÁ€•á•ÁĞÑ¡”¹½Éµ…°¥¹½É•i•É¼½É”‰¥¸½€‰Õ¥±½ÕÑÁÕÑÌ¸(((ŒŒŒi µPÀÜÜ™½±±½ÜµÕÀƒŠPÕ…É‘¥…¸µ…ÑÉ¥à…¹€ÈÅ±…ˆ¥µ…”‰½½Ğ€ ÈÀÈØ´ÄÈ´ÈØ%MP¤((´Õ…É‘¥…¸E5TQµ…ÑÉ¥àè€Ôµ½‘•Ìà€Ì‰½½ÑÌ€ô€ÄÔ¼ÄÔ¸5…É­•ÉÌèi ÀÜÌÁÉ¥µ…ÉäÍ¥¹…°µ¡•±Á•È¥¹Ñ•ÉÉÕÁÑ¥½¸ìi ÀØÜ±¥Ù”¥¸µ™±¥¡ĞÁÉ½É•ÍÌÑ…­•½Ù•Èìi ÀØÜ…±É•…‘ä…ÕÑ¼µÉ•…Á•Ñ…É•ĞÍ­¥Àìi ÀØàÁÉ¥µ…ÉäÍÕÉÙ¥Ù•ÌÍÑ…¹‘‰äÉ…Í ìi ÀØä‘Õ…°µÕ…É‘¥…¸±½ÍÌ™…¥±Ì±½Í•…Ğ±•…Í”•áÁ¥Éä¸±°±½ÌÉ•Ñ…¥¹•Õ¹‘•Èé•É¼µ½É”½Ñ•ÍÑÌ½É•ÍÕ±ÑÌ½é µĞÀÜÜµÕ…É‘¥…¸µÉ•½Ù•ÉäµÅ•µÔ´ÈÀÈØÄÈÈØ½€…¹M!ÈÔÙMU5LÁ…ÍÍ•Ì¸(´Q¡”•á¥Ñ¥¹œµÑ…É•ĞÑ•ÍĞ¥¹¥Ñ¥…±±ä™…¥±•‰•…ÕÍ”Ñ¡”¡…É¹•ÍÌ±½½­•ÕÀ…¸¥¹Ù•¹Ñ½ÉäÍ±½Ğ…™Ñ•ÈÑ…Í­}™É•”¡…É•µ½Ù•Ñ¡”Ñ…É•Ğ¥‘•¹Ñ¥Ñä¸Q¡”¡…É¹•ÍÌ¹½Ü…ÁÑÕÉ•ÌÑ¡”Í±½Ğİ¡¥±”Ñ¡”İ½É­±½…¥Ì±¥Ù”…¹Í••‘ÌÑ¡”™¥á•ÁÉ½É•ÍÌ…ÉÉ…äÕÍ¥¹œÑ¡…Ğ…ÁÑÕÉ•Í±½Ğ…™Ñ•È•á¥Ğ¸I•½µÁ¥±•…¹É•É…¸Ñ¡”½ÉÉ•Ñ•Í•¹…É¥¼€Ì¼Ì¸9¼ÁÉ½‘ÕÑ¥½¸•¹™½É•µ•¹ĞÍ½ÕÉ”İ…Ì¡…¹•¸(´É•Í ‘¥É•ĞU$‰½½Ğ½˜Ñ¡”Í•Á…É…Ñ”ààÙ|ØĞ€ÈÅ5¥±•ÍÑ½¹”´È±…ˆ¥µ…”½¸E5TQÁ…ÍÍ•€Ä¼Äì=Y5‰½½Ğ°Í¥¹•Á½±¥ä…•ÁÑ…¹”°Á•ÉÍ¥ÍÑ•¹ĞÍÑ½É”°‰½½Ğµ½¹™¥É´°ÅÕ•Éä½±½­‘½İ¸…¹Q¥•È´ÄÍµ½­”µ…É­•ÉÌÁ…ÍÍ•¸Ù¥‘•¹”è¡•­Á½¥¹ÑÌ½•Ù¥‘•¹”½i µPÀÜÜ´ÈÅµ1µU$µ	==P´ÈÀÈØÄÈÈØ½€¸(´Q¡”Í…µ”‰½½ĞÉ•Á½ÉÑÌ½Ù•É…±°õ‘•É…‘•ìMM½5¥¹¤!½É¥é½¸½é•É¼µ…¤…É”…‰Í•¹Ğ…¹é•É¼µ…ÁÀ…¤•Ù…±Õ…Ñ•€É•ÑÕÉ¹Ì€ĞÈÈÕ¹­¹½İ¸™¥•±…Ñ½È¸%µ…”¥Ì™½ÕÈµ‘¥Í¬°¹•Ñİ½É­¥¹œ‘¥Í…‰±•°±…ˆµ­•ä½¹±ä¸ÑÕ…°É…Ü¥µ…”M!ÈÔØµ…Ñ¡•ÌM!ÈÔÙMU5M€‰ÕĞÑ¡”Í•Á…É…Ñ”%5¹Í¡„ÈÔÙ€¥ÌÍÑ…±”½µ¥Íµ…Ñ¡•¸¼¹½Ğ…±°Ñ¡¥Ì„½¹”µ‘¥Í¬½ÈÉ•±•…Í”¥µ…”¸(((ŒŒŒi µPÀÜÜ™½±±½ÜµÕÀƒŠP™Õ±°i•É¼½É”Á½ÉÑ…‰±”ÍÕ¥Ñ”…¹É•ÍÑ…ÉĞµ™±½½È…Õ‘¥Ğ€ ÈÀÈØ´ÄÈ´ÈØ%MP¤((´Õ±°i•É¼½É”‰Õ¥±Á…ÍÍ•İ¥Ñ ½ÕÑÁÕÑÌÕ¹‘•È€½ÑµÀ½é ÀÜÜµé•É¼µ½É”µ‰¥¹€¸(´Õ±°µ…­”€µé•É¼µ½É”	%8ô½ÑµÀ½é ÀÜÜµé•É¼µ½É”µ‰¥¸€µ¨ÈÑ•ÍĞµÁ½ÉÑ…‰±•€Á…ÍÍ•…™Ñ•È™¥á¥¹œ„Ñ•ÍĞµÉÕ¹¹•ÈÁ…Ñ …ÍÍÕµÁÑ¥½¸èÑ•ÍÑÌ½•á•Œµµ…¹¥™•ÍĞµ±¤µÑ•ÍĞ¹Í¡€¹½Ü…•ÁÑÌIU5}=]9I}	%9€°…¹Ñ¡”5…­•™¥±”Á…ÍÍ•ÌÑ¡”Í•±•Ñ•€¡	%8¤½…ÉÕ´µ½İ¹•É€¸Q¡¥ÌÉ•µ½Ù•ÌÑ¡”ÁÉ¥½È¡…Éµ½‘•é•É¼µ½É”½‰¥¸½…ÉÕ´µ½İ¹•É€Á…Ñ …¹Á•Éµ¥ÑÌ¥Í½±…Ñ•½½ÕĞµ½˜µÑÉ•”‰Õ¥±‘¥É•Ñ½É¥•Ì¸(´¥á•Ñ¡”@ÀàÄÕ•ÍĞÑ•ÍĞÌÁ…ÉÑ¥…°ÍÑÉÕĞ¥¹¥Ñ¥…±¥é•È‰ä•áÁ±¥¥Ñ±äÍ•ÑÑ¥¹œÕ¹ÕÍ•É•…‘å}™‘€…¹É•±•…Í•}™‘€Ñ¼€´Ä¸Q¡”Õ•ÍĞ‰¥¹…ÉäÉ•‰Õ¥±‘Ìİ¥Ñ¡½ÕĞÑ¡”ÁÉ•Ù¥½ÕÌµ¥ÍÍ¥¹œµ™¥•±¥¹¥Ñ¥…±¥é•Èİ…É¹¥¹œ¸Q¡¥Ì¥ÌÑ•ÍĞµ¡…É¹•ÍÌ¡å¥•¹”°¹½Ğ„ÁÉ½‘ÕÑ¥½¸Á½±¥ä¡…¹”¸(´%¹‘•Á•¹‘•¹Ñ±äÉ•É…¸Ñ•ÍĞµÍÕÁ•ÉÙ¥Í½Èµ±•…Í”µ¡…¹‘Í¡…­•€°Ñ•ÍĞµÍ•…°µÉ•½Ù•Éå€…¹Ñ•ÍĞµÍ•…°µÉ•½Ù•Éäµ™…Õ±ÑÍ€è…±°Á…ÍÍ•¸Q¡”¡…¹‘Í¡…­”Ñ•ÍÑÌÁÉ½Ù”I5…¹I=YI‰É½­•ÈµÉ•ÍÑ…ÉĞ…Í•ÌÉ•ÍÑ½É”Ñ¡”‘ÕÉ…‰±”±•…Í”•¹•É…Ñ¥½¸™±½½È°É•©•ĞÍÑ…±”•¹•É…Ñ¥½¸€Ä…¹…•ÁĞ™É•Í ½İ¹•ÈµÍ¥¹••¹•É…Ñ¥½¸€È¸I•½Ù•Éä½¹ÕÉÉ•¹ä°Á…ÉÑ¥…°…ÁÁ•¹°™Íå¹Œ™…¥±ÕÉ”…¹É…Í µÕĞÑ•ÍÑÌ…±Í¼Á…ÍÌ¸(´M½ÕÉ”…Õ‘¥Ğ½¹™¥Éµ•ÁÉ½‘ÕÑ¥½¸ÍÑ…ÉÑÕÀÙ…±¥‘…Ñ•Ì½ÁÉ•Á…É•ÌÑ¡”É•½Ù•Éä©½ÕÉ¹…°‰•™½É”½Á•¹¥¹œÑ¡”‰É½­•È±¥ÍÑ•¹•Èì¥¹Ñ•ÉÉÕÁÑ•É•½Ù•ÉäÉ•ÅÕ¥É•Ì™É•Í ½İ¹•ÈÁÉ½½˜ì•¹•É…Ñ¥½¸•ÅÕ…±¥Ñä¥Ì¡•­•‰•™½É”Õ…É‘¥…¸Á…¥ÈÍÑ…ÉÑÕÀìÑ¡”Á…¥ÈÉ•¥ÍÑ•ÉÌ‰½Ñ Õ…É‘¥…¸Á¥‘™¥‘•¹Ñ¥Ñ¥•Ì‰•™½É”	AI4¸(´½ÉÉ•Ñ•‘½Ì½I5%9%9µ]=I,µA18¹µ‘€è±½…°½İ¹•Èµ•¹•É…Ñ¥½¸Á•ÉÍ¥ÍÑ•¹”½É•ÍÑ…ÉĞÉ•Á±…äÁÉ½Ñ•Ñ¥½¸¥Ì¥µÁ±•µ•¹Ñ•…¹Ñ•ÍÑ•¸MÑ¥±°½Á•¸¥Ì„™Õ±°ÁÉ½‘ÕÑ¥½¸‰É½­•ÈÉ•ÍÑ…ÉĞİ¥Ñ ÍÕÉÙ¥Ù¥¹œ½±Õ…É‘¥…¸ÁÉ½•ÍÍ•Ì½µ…À½±¥¹¬Ì°™É•Í ½İ¹•ÈÁÉ½½˜…¹™É•Í Õ…É‘¥…¸µÁ…¥ÈÉ•¥ÍÑÉ…Ñ¥½¸°Á±ÕÌ¡½ÍĞµÉ½½Ğ½ÁÉ½Ù¥‘•ÈÍ¹…ÁÍ¡½Ğ…¹Ñ¤µÉ½±±‰…¬…¹Á¡åÍ¥…°Á½İ•Èµ±½ÍÌ¸(´Õ±°Á½ÉÑ…‰±”Ñ•ÍĞ½ÕÑÁÕĞ…±Í¼Ù•É¥™¥•Ì@ÀÔÛŠM@ÄÔÀÁÉ½‘ÕÑ¥½¸	AÕÍÑ½‘ä¥¹Ù…É¥…¹ÑÌ°@ÄÈÔ¼ÄÈØÉ•ÍÑ…ÉĞ™±½½ÉÌ°@ÄÌÜÉ½±±‰…¬‘•¹¥…°…¹@ÄÔÀ½¹ÕÉÉ•¹ĞÉ•½Ù•Éä½µÁ±•Ñ¥½¸¸9¼±¥Ù”Í•ÉÙ¥”İ…ÌÉ•ÍÑ…ÉÑ•¸(((ŒŒŒi µPÀÜàƒŠP€ÈÅààÙ|ØĞ¹•Ñİ½É¬…¹‘¥‘…Ñ”€ ÈÀÈØ´ÄÈ´ÈØ%MP¤((´	Õ¥±Ğ„Í•Á…É…Ñ”ààÙ|ØĞ€ÈÅ­•É¹•°…¹‘¥‘…Ñ”İ¥Ñ =9%}%9Põå€°=9%}9QY%Lõå€°=9%}Y%IQ%=}9Põå€°=9%}Y%IQ%=}A$õå€¸M½ÕÉ”½µµ¥Ğ€ÑŒİ™”á„Ù”ĞÉÅ˜ÑÈÕ•˜Í˜ÔÔÅŒÍ‰ŒÜÙŒÜÀÄÌÅ™‰€°±•…¸Í½ÕÉ”ÑÉ•”¸…¹‘¥‘…Ñ”‰é%µ…”M!´ÈÔØ˜äÍÈàÕ‘•‘ˆÜÌÅ™ˆİˆÅˆÅ‘ŒĞÈÀàÄÕŒĞÀÌÌÄá”Äá‘ÁŒÅ••ŒààÅ‰„Á˜ÌÑ‰•„àÄÁ€¸(´É•Í ‘¥ÍÁ½Í…‰±”E5TQÄÌÔ‰½½ÑÌİ¥Ñ Ù¥ÉÑ¥¼µ¹•ĞµÁ¤Á…ÍÍ•€Ì¼Ìè!@±•…Í”€ÄÀ¸À¸È¸ÄÕ€°…Ñ•İ…äÁ¥¹œ€ÄÀ¸À¸È¸É€°9LÙ¥„€ÄÀ¸À¸È¸Í€°…¹±•…¸Õ•ÍĞÁ½İ•Èµ‘½İ¸¸Ù¥‘•¹”è¡•­Á½¥¹ÑÌ½•Ù¥‘•¹”½i µPÀÜàµ`àØµ9Q]=I,´ÈÀÈØÄÈÈØ½€¸(´½ÉÉ•Ñ•Ñ¡”½É¥¥¹…°™½ÕÈµ‘¥Í¬¥µ…”Ì%5¹Í¡„ÈÔÙ€µ…¹¥™•ÍĞì¥Ğ¹½ÜÙ•É¥™¥•Ì……¥¹ÍĞÉ…Ü¥µ…”M!´ÈÔØŒĞÄÀØÅÕ‰ÔÕŒÍŒäØÄÅÀĞå…ˆĞÈÜÜÌÉ”ÌäÁ…”Ğå„ÔÈÈÔÄÈÉˆäá„å„ÜÀÜÕ‰ŒåØÑ€¸Q¡”½É¥¥¹…°¥µ…”…¹½É¥¥¹…°­•É¹•°İ•É”¹½ĞÉ•Á±…•¸(´=É¥¥¹…°€ÈÅ½¹™¥œ±…­Ì	A1M4…¹	QìÍ•Á…É…Ñ”	Aµ1M4­	Q‰Õ¥±¥Ì¥¸ÁÉ½É•ÍÌ¸Q¡”ÍÑ…Ñ¥ŒààÙ|ØĞ@ÄØÜ‰É½­•È‰Õ¥±¥Ì¹½ĞÉÕ¹Ñ¥µ”µÕÍ…‰±”‰•…ÕÍ”¥Ğ‘±½Á•¹Ì=Á•¹MM0€Ì™É½´„ÍÑ…Ñ¥Œ‰¥¹…Éäì¹¼‰É½­•Èİ…ÌÍÑ…•¸9•Ñİ½É¬Íµ½­”ÕÍ•±Í´õ…Á…‰¥±¥Ñå€…¹¥Ì¹½Ğµ•…ÍÕÉ•U$½Ğ°i•É½µ¥Õ´Á½±¥ä½È…ÁÀµÍÑ…¬ÅÕ…±¥™¥…Ñ¥½¸¸(´M•”¡•­Á½¥¹ÑÌ½i µPÀÜà´ÈÀÈØ´ÄÈ´ÈØ¹µ‘€…¹Ñ¡”ÕÁ‘…Ñ•¥µµ•‘¥…Ñ”¹•áĞ•¹¥¹••É¥¹œ‰…Ñ ¥¸‘½Ì½I5%9%9µ]=I,µA18¹µ‘€¸(()i µPÀÜàƒŠP½µ‰¥¹•i•É½µ¥Õ´€¬	A1M4@ÄØÜààÙ|ØĞÅÕ…±¥™¥…Ñ¥½¸€ ÈÀÈØ´ÄÈ´ÈØ%MP¤(´I•µ½Ù•	AÁÉ½‰”µÉ•…¡•±Á•ÈÕÍ”™É½´i•É¼½É”Í•…°ÁÉ½É…µÌìÉ•Á±…•İ¥Ñ 	QµÑåÁ•‘¥É•Ğ™¥•±±½…‘Ì°„İ…­•}ÕÁ}¹•İ}Ñ…Í­€™•¹ÑÉäÁÕ‰±¥…Ñ¥½¸¡½½¬°…¹„ÁÉ½™Ì€½ÁÉ½Œ½µ‘±¥¹•€¥¹½‘”µ¥‘•¹Ñ¥Ñä•á•ÁÑ¥½¸¸(´ààÙ|ØĞÉÕ¹¹•È¹½Ü‘•™…Õ±ÑÌÑ¼Ñ¡”½µ‰¥¹•i•É½µ¥Õ´­	A1M4ÍÑ…¬¸E5TQµ…ÑÉ¥àÁ…ÍÍ•€ÈÄ¼ÈÄèÍ•Ù•¸µ½‘•Ìƒ\Ñ¡É•”™É•Í ÉÕ¹Ì€¡™Õ±°Í•…°¥¹¥Ğ°Õ…É‘¥…¸½İ¹•È‘•…Ñ °Ñ…Í¬µ™É•”±•…¹ÕÀ°…Á…¥Ñä±•…¹ÕÀ°½¹ÕÉÉ•¹ĞÉ•…Á•È°™Õ±°µ…Á…¥ÑäÁÉ¥µ…ÉäÉ…Í µ…™Ñ•ÈµÍ¥¹…°™…¥±½Ù•È°ÍÕÁ•ÉÙ¥Í½Èµ•á¥Ğ±•…¹ÕÀ¤¸(´M•Á…É…Ñ”ÁÉ½™ÌÁ½±¥äÉÁ…ÍÍ•è½İ¹•È…¸É•…µ‘±¥¹”½ÍÑ…ÑÕÌì¹½¸µ½İ¹•È•ÑÌAI4™½ÈÍÑ…ÑÕÌ‰ÕĞ…¸ÍÑ¥±°É•…µ‘±¥¹”¸(´Ù¥‘•¹”è¡•­Á½¥¹ÑÌ½•Ù¥‘•¹”½i µPÀÜàµ`àØµ=5	%9µ1M4´ÈÀÈØÄÈÈØ½€€ ÈÄ½µÁÉ•ÍÍ•Í•É¥…°±½Ì°ÉÕ¹¹•È¥¹ÁÕĞ¡…Í¡•Ì°Í•Á…É…Ñ”ÁÉ½ŒµÁ½±¥ä±½œ°Í½ÕÉ”ÉÕ¹¹•È…¹M!ÈÔÙMU5L¤¸(´1¥µ¥Ñ…Ñ¥½¸è‘¥ÍÁ½Í…‰±”¥¹¥ÑÉ…µ™Ì¡…Ì¹¼É•…‘…‰±”é½É•µ•…ÍÕÉ•µ•¹ĞìÁ½±¥ä‰¥¹‘¥¹œÉ•µ…¥¹Ì‘¥Í…‰±•½¹¼ÁÉ½Ñ•Ñ•¥‘•¹Ñ¥Ñä¸Q¡¥Ì¥Ì¹½Ğµ•…ÍÕÉ•ÁÉ½‘ÕÑ¥½¸‰½½Ğ¸	U}L½-AI=	}Y9QL½UAI=	}Y9QL…¹ÑÉ…•™Ì½‘•‰Õ™Ìµ•‘¥…Ñ¥½¸É•µ…¥¸¥¹‘•Á•¹‘•¹ĞÍ•ÕÉ¥Ñä…Ñ•Ì¸É ØĞÁ…É¥Ñä¥Ì¹½Ü½µÁ±•Ñ”èÑ¡”Í…µ”Í•Ù•¸µµ½‘”½µ‰¥¹•1M4µ…ÑÉ¥àÁ…ÍÍ•€ÈÄ¼ÈÄ½¸É ØĞìÍ•”Ñ¡”™½±±½İ¥¹œÉ ØĞ•Ù¥‘•¹”Í•Ñ¥½¸¸(()i µPÀÜàƒŠPÉ ØĞ½µ‰¥¹•i•É½µ¥Õ´€¬	A1M4@ÄØÜ½Õ…É‘¥…¸ÅÕ…±¥™¥…Ñ¥½¸€ ÈÀÈØ´ÄÈ´ÈØ%MP¤(´	Õ¥±ĞÉ ØĞ­•É¹•°™É½´±•…¸€ÈÅÍ½ÕÉ”İ¥Ñ 	A}1M4°	Q°U9Q%=9}QIH…¹e95%}QI}]%Q!}IL¸%µ…”M!´ÈÔØè€ØÅ……„ÉÕ”ÀÌÅØÔÙ”Èàİ„ÑŒÉˆÁ”äÌÔÜÔØÙ„Ğàİ…ŒÔäÀÅ‰…‘™ˆå…••ˆäØÅ˜àĞÀÔàá€ìÑ…Í­}ÍÑÉÕĞ	QÁ…ÉÍ•ÍÕ•ÍÍ™Õ±±ä¸(´E5TÙ¥ÉĞ½½ÉÑ•àµÜÈQİ¥Ñ ±Í´õ…Á…‰¥±¥Ñä±‰Á˜±é•É½µ¥Õµ€Á…ÍÍ•€ÈÄ¼ÈÄ€¡Í•Ù•¸µ½‘•Ìƒ\Ñ¡É•”ÉÕ¹Ì¤è™Õ±°Í•…°¥¹¥Ğ°Õ…É‘¥…¸½İ¹•È‘•…Ñ °Ñ…Í¬µ™É•”±•…¹ÕÀ°…Á…¥Ñä±•…¹ÕÀ°½¹ÕÉÉ•¹ĞÉ•…Á•È°@ÄÀÈ™Õ±°µ…Á…¥ÑäÁÉ¥µ…ÉäµÉ…Í µ…™Ñ•ÈµÍ¥¹…°™…¥±½Ù•È°ÍÕÁ•ÉÙ¥Í½Èµ•á¥Ğ±•…¹ÕÀ¸(´Õ±°µÍ•…°µ¥¹¥Ğ½ÁÉ½™ÌÁ½±¥äÁ…ÍÍ•€Ì¼Ìì…±°€ÈÄ±½ÌÍ¡½Ü€Äà	A±¥¹­Ì±½…‘•½Á¥¹¹•ì@ÄÀÈÁÉ¥µ…Éä½ÍÑ…¹‘‰ä™…¥±½Ù•ÈÁ…ÍÍ•€Ì¼Ì¸(´Ù¥‘•¹”è¡•­Á½¥¹ÑÌ½•Ù¥‘•¹”½i µPÀÜàµI4ØĞµ=5	%9µ1M4´ÈÀÈØÄÈÈØ½€€ ÈÄ½µÁÉ•ÍÍ•Í•É¥…°±½Ì°¥¹ÁÕĞ‘¥•ÍÑÌ°	QÑ…Í­}ÍÑÉÕĞ½ÕÑÁÕĞ°ÉÕ¹¹•ÈÙ•ÉÍ¥½¹Ì…¹M!ÈÔÙMU5L¤¸(´1¥µ¥Ñ…Ñ¥½¸èÑ•ÍĞÉ½½Ñ™Ì¡…Ì¹¼É•…‘…‰±”é½É•µ•…ÍÕÉ•µ•¹Ğìi•É½µ¥Õ´Á½±¥ä‰¥¹‘¥¹œ‘¥Í…‰±•½¹¼ÁÉ½Ñ•Ñ•¥‘•¹Ñ¥Ñä¸9½Ğ„µ•…ÍÕÉ•ÁÉ½‘ÕÑ¥½¸‰½½Ğ½È…ÕÑ¡•¹Ñ¥…Ñ•Ğ¥µ…”¸	U}L½-AI=	}Y9QL½UAI=	}Y9QL…¹ÑÉ…•™Ì½‘•‰Õ™Ìµ•‘¥…Ñ¥½¸É•µ…¥¸Í•ÕÉ¥ÑäÉ•Ù¥•Ü…Ñ•Ì¸(()i µPÀÜà™¥¹…°Í½™Ñİ…É”Ù…±¥‘…Ñ¥½¸€ ÈÀÈØ´ÄÈ´ÈØ%MP¤(´i•É¼½É”™Õ±°‰Õ¥±…¹Á½ÉÑ…‰±”ÍÕ¥Ñ”Á…ÍÍ•ìÁÉ½‘ÕÑ¥½¸	AÕÍÑ½‘äÙ•É¥™¥•ÈÁ…ÍÍ•@ÀÔÛŠM@ÄÔÀ°¥¹±Õ‘¥¹œÕÁ‘…Ñ•@ÀàÄ¼ÀàÈ…¹@ÄÀÄ¼ÄÀÈ¥¹Ù…É¥…¹ÑÌ¸9¼ÁÉ½‘ÕÑ¥½¸‰¥¹…Éä¥¹ÍÑ…±±•¸(´5¥¹¤!½É¥é½¸XÈ€¼i•É¼]½É­±½…Á¥¹¹•IÕÍĞ€Ä¸àÔ¸À™Õ±°$Á…ÍÍ•è™½Éµ…ÑÑ¥¹œ°ÍÑÉ¥Ğ±¥ÁÁä°…±°µÑ…É•Ğ½…±°µ™•…ÑÕÉ”Ñ•ÍÑÌ°±¥•¹ĞÑ•µÁ±…Ñ•Ì°MMÉ•ÍÑ…ÉĞÕ…É°AåÑ¡½¸%A°‘•‰Õœ½É•±•…Í”‰Õ¥±‘Ì°…¹€Ää¼ÄäQ•Éµ¥¹…°¥¹ÍÑ…±±•È½A…¹•°½Q1LµÁÉ½áä¥¹Ñ•É…Ñ¥½¸Ñ•ÍÑÌ¸=¹”É•½Ù•É•µ±¥•¹ĞÉ½ÍÌµÁÉ½•ÍÌÑ•ÍĞÉ•µ…¥¹Ì¥¹Ñ•¹Ñ¥½¹…±±ä¥¹½É•Á•¹‘¥¹œÁ¥¹¹•M,™¥áÑÕÉ”¸(´á¥ÍÑ¥¹œÍÑ…Ñ¥Œ‰É½­•È½=Á•¹MM0‘±½Á•¸İ…É¹¥¹œÉ•µ…¥¹Ìì¹¼‰É½­•Èİ…ÌÍÑ…•¥¸Ñ¡”€ÈÅ¥µ…”¸9¼±…¥´½˜ÁÉ½‘ÕÑ¥½¸‰É½­•ÈÅÕ…±¥™¥…Ñ¥½¸¸(((ŒŒi µPÀàÄƒŠPÕÉ…‰±”É••¥ÁĞ¡•…‘É½½´…¹±¥Ù”!½ÍĞ=LQ•Éµ¥¹…°XĞÙ•É¥™¥…Ñ¥½¸€ ÈÀÈØ´ÄÈ´ÈØ%MP¤((¨©$¥µÁ±•µ•¹Ñ…Ñ¥½¸…¹Ñ…É•Ñ•±¥Ù”!½ÍĞ=L‘•Á±½åµ•¹ÑÌì9=PI1Mì¹½Ğ¥¹‘•Á•¹‘•¹Ñ±äÉ•Ù¥•İ•‰ä„¡Õµ…¸Í•ÕÉ¥ÑäÍÁ•¥…±¥ÍĞ¸¨¨((´¥…¹½Í•±¥Ù”!½ÍĞ=LQ•Éµ¥¹…°…Ñ¥½¸‘•¹¥…±Ì…™Ñ•ÈÉ•¥ÍÑÉ…Ñ¥½¸°µ½‘Õ±”É•…‘¥¹•ÍÌ°É…¹ÑÌ…¹ÁÉ½Ù¥‘•È‰¥¹‘¥¹œ¡…Á…ÍÍ•è5¥¹¤!½É¥é½¸±…Õ¹¡•Ñ¡”İ½É­±½…‰ÕĞ™…¥±•Á•ÉÍ¥ÍÑ¥¹œ¥ÑÌÁ•¹‘¥¹œÉ••¥ÁĞ¸Q¡”±¥Ù”‘ÕÉ…‰±”Í¹…ÁÍ¡½Ğİ…Ì€à°ÌàÜ°ĞĞÈ‰åÑ•Ì°©ÕÍĞÕ¹‘•ÈÑ¡”½±€à5¥‘ÕÉ…‰±”™É…µ”±¥µ¥Ğì)M=8¹Õµ‰•Èµ…ÉÉ…äÍ•É¥…±¥é…Ñ¥½¸½˜Ñ¡”‰åÑ”Ù•Ñ½È•áÁ…¹‘•Ñ¡”½ÕÑ•È™É…µ”‰•å½¹Ñ¡…Ğ±¥µ¥Ğ¸(´I…¥Í•Ñ¡”ÍÑ¥±°µ‰½Õ¹‘•‘ÕÉ…‰±”™É…µ”•¥±¥¹œÑ¼€ØĞ5¥…Ì5a}Ae1=}	eQM€½¹Í¥ÍÑ•¹Ñ±ä…É½ÍÌµ•µ½Éä½™¥±”ÍÑ½É•Ì°™É…µ”•¹½‘”…¹‘•½‘”¸‘‘•„€ä5¥¡•­Á½¥¹Ğ½É•½Á•¸É•É•ÍÍ¥½¸…¹„¹•Ü€ØĞ5¥¬Ä¡…Éµ‰½Õ¹É•©•Ñ¥½¸Ñ•ÍĞ¸½ÕÍ•‘ÕÉ…‰±”ÍÕ¥Ñ”€Ô¼Ô¸Õ±°5¥¹¤!½É¥é½¸½™™±¥¹”É•±•…Í”…±°µÑ…É•Ğ½…±°µ™•…ÑÕÉ”ÍÕ¥Ñ”€ÈÈäÁ…ÍÍ•°€À™…¥±•°€Ä•á¥ÍÑ¥¹œ¥¹½É•½Ù•È€ĞÄ¡…É¹•ÍÍ•Ì¸½Éµ…ÑÑ¥¹œ…¹ÍÑÉ¥Ğ…±°µÑ…É•Ğ½…±°µ™•…ÑÕÉ”±¥ÁÁäİ¥Ñ €µİ…É¹¥¹Í€Á…ÍÌ¸(´¥…¹½Í•A…¹•°Q•Éµ¥¹…°…Ñ¥½¸½Á•É…Ñ¥½¸µ¥Íµ…Ñ è•¹•É¥Œ…Ñ¥½¸‘•ÍÉ¥ÁÑ½ÈÁ•Éµ¥ÍÍ¥½¸¥¹Ù½­•€İ…Ì™½Éİ…É‘•…ÌÉ…¹Ğ½Á•É…Ñ¥½¸°İ¡¥±”Ñ¡”¡•±Á•È½¹ÑÉ…Ğ…ÉÉ¥•Ì•á…ĞÉ•…‘€°±¥ÍÑ€°İÉ¥Ñ•€°µ­‘¥É€°‘•±•Ñ•€…¹•á•€½Á•É…Ñ¥½¹Ì¸‘‘•„ÍÑÉ¥Ğ™É½é•¸é¡}½Á€µ…ÁÁ¥¹œ™½ÈÁÕ‰±¥Í¡•È½…Ñ¥½¸½…Á…‰¥±¥Ñä½µ½‘Õ±”½½Á•É…Ñ¥½¸¸U¹­¹½İ¸½Èµ¥Íµ…Ñ¡•É½ÕÑ•Ì™…¥°±½Í•ì½Ñ¡•È…ÁÁÌÕ¹¡…¹•¸Q…É•Ñ•A…¹•°¥¹Ñ•É…Ñ¥½¸ÍÕ¥Ñ”€ÈÀ¼ÈÀ¸(´•Á±½å•ÉÕ¹Ñ¥µ”‰Õ¥±Ñ¼€½ÕÍÈ½±½…°½‰¥¸½µ¥¹¤µ¡½É¥é½¸µÉÕ¹Ñ¥µ•€…™Ñ•È‘…Ñ•‰…­ÕÀ€½ÕÍÈ½±½…°½‰¥¸½µ¥¹¤µ¡½É¥é½¸µÉÕ¹Ñ¥µ”¹ÁÉ”µ‘ÕÉ…‰±”µ±¥µ¥Ğ´ÈÀÈØÄÈÈØ´ÈÌÈäÈå€ì½±M!´ÈÔØ€Øİ”ÈÁ‰”ÉÀå„ÈÍ˜ØÀÔÌÙŒĞäÑŒĞÌáĞÔÍ•”á™‘ŒØÌàÉ‰‰‘ˆÜàÄÁÄÔÔÄÄÜÌØÄİŒİ€°¹•ÜM!´ÈÔØ€ØÀÌÜÙ„ÌÄÌàÄĞàÈÙ˜ÄÙ‘ˆÀÈÌÑĞÈäÈÁ…ˆÉŒÀÅ‰‘•ˆĞĞĞÉĞÑ•„ÌäÜÉŒÀÄÔĞÜÄÕ˜àÍ€¸=¹±äé•É¼µ¡½É¥é½¸¹Í•ÉÙ¥•€É•ÍÑ…ÉÑ•¸(´•Á±½å•A…¹•°µ…ÁÁ¥¹œÍ½ÕÉ”Ñ¼€½ÕÍÈ½±½…°½‰¥¸½é•É¼µ¡½É¥é½¸µÁ…¹•±€…™Ñ•È‰…­ÕÀ€½ÕÍÈ½±½…°½‰¥¸½é•É¼µ¡½É¥é½¸µÁ…¹•°¹ÁÉ”µÑ•Éµ¥¹…°µ½Á•É…Ñ¥½¸µµ…À´ÈÀÈØÄÈÈØ´ÈÌÈäÔÁ€ìÁÉ¥½ÈM!´ÈÔØ€äÜÄÀĞÔÑÈÔÈàÔÌÔÈá„ÀàØĞİ™ˆÔÁ…”Ôá”ÔÍ‘ˆÕ‰…ˆÜĞàØá„ØÉ„á”ĞÁ‘…•‰™”å˜Í•€°¹•ÜM!´ÈÔØ€ĞåŒÄÕ„Ù‰ˆÄÅ…ˆàå™……„ÍÀÕ”ÄÜÌĞÍ„ÌÔÈØÁ‰ĞØÑØÈå„ĞÉ”É”ÀÅ•„ÄÅ‰‘ŒÈİ„Ù€¸=¹±äé•É¼µ¡½É¥é½¸µÁ…¹•°¹Í•ÉÙ¥•€É•ÍÑ…ÉÑ•™½ÈÑ¡¥Ì‘•Á±½åµ•¹Ğ¸Q•Éµ¥¹…°XĞÍ•ÉÙ¥”İ…Ì¹½ĞÉ•ÍÑ…ÉÑ•¸(´™Ñ•È‰½Ñ ™¥á•Ì°±¥Ù”…ÕÑ¡•¹Ñ¥…Ñ•A…¹•°…Ñ¥½¹ÌÉ•ÑÕÉ¹•Ñ…Í¬€ÄĞäÔÑ•Éµ¥¹…°¹ÍåÍÑ•´¹ÍÑ…ÑÕÍ€…¹Ñ…Í¬€ÄĞäØÑ•Éµ¥¹…°¹™¥±”¹±¥ÍÑ€İ¥Ñ ¥¹Ù½­•‘€°éÜµ…‘µ¥ÍÍ¥½¸µØÅ€°éÜµÉ•ÍÕ±Ñ€°éÜµ•á¥ĞµØÅ€¸ÕÉ…‰±”Í¹…ÁÍ¡½ĞÉ•ÜÑ¼€à°äØä°ÈØÈ‰åÑ•Ì¸¥±”É•…Ñ…Í¬€ÄÔÀÄÉ•ÑÕÉ¹•€ÄÜĞ‰åÑ•Ì•á…Ñ±äµ…Ñ¡¥¹œİ½É­ÍÁ…”I5M!´ÈÔØ¸A…Ñ ÑÉ…Ù•ÉÍ…°±¥ÍĞÑ…Í¬€ÄÔÀÈÉ•©•Ñ•€¸¸½€İ¥Ñ Á…Ñ •Í…Á•Ìİ½É­ÍÁ…•€¸(´AQd‰…­•¹Ñ…Í¬€ÄÔÀØÉ½Õ¹µÑÉ¥ÁÁ•„Õ¹¥ÅÕ”µ…É­•È…¹‘•Ñ…¡•İ¥Ñ ,ìÑ…Í¬€ÄÔÀÜÉ½Õ¹µÑÉ¥ÁÁ•„Í•½¹µ…É­•È…¹•á¥Ñ•¸	½Ñ ¡¥±AQdÍ½­•ÑÌİ•É”É•µ½Ù•¸Q¡¥ÌÙ…±¥‘…Ñ•Ì‰…­•¹AQdÑÉ…¹ÍÁ½ÉĞ°¹½ĞÑ¡”Í¥¹•µ¥¸áÑ•É´‰É½İÍ•ÈU$¸(´ÕÉÉ•¹ĞÉ…¹ÑÌ™½È¥±”5…¹…•ÈİÉ¥Ñ”½µ­‘¥È½‘•±•Ñ”•áÁ¥É•½¸€ÈÀÈØ´ÄÈ´ÈĞ¸9¼ÁÉ¥Ù¥±••Ìİ•É”‰É½…‘•¹•ìÉ•…Ñ”½İÉ¥Ñ”½‘•±•Ñ”É½Õ¹‘ÑÉ¥ÀÉ•µ…¥¹Ì‰±½­•Õ¹Ñ¥°ÁÉ½Á•È½İ¹•È½…¹½¹¥…°…ÕÑ¡½É¥ÑäÉ•¹•İ…°¸(´1½…°A…¥É¥¹œA$É•Á½ÉÑÌÍÑ…¹‘…±½¹”°¹¼É½ÕÀ½Á…¥É¥¹œÉ•Ù¥Í¥½¸°¹¼±½…°É½ÕÀ…ÕÑ¡½É¥Ñä°ÉÕ´¹½Ğ¥¹ÍÑ…±±•°±½‰…°…ÕÑ¡½É¥Ñä™…±Í”…¹é•É¼ÑÉÕÍÑ•µ…ÍÑ•ÉÌ¸9¼Á…¥É¥¹œ½µ…ÍÑ•È½Á¥¸½¥¹Ù¥Ñ…Ñ¥½¸µÕÑ…Ñ¥½¸½ÕÉÉ•¸(´IÕ¹Ñ¥µ”É•µ…¥¹Ì!½ÍĞ=L€¡¡½ÍÑ}µ…¹…•‘}¹½Ñ}™Õ±±å}…Ñ¥Ù…Ñ•‘€¤ìÑ¡”É••¥ÁÑÌ…‰½Ù”…É”¹½ĞÍ¥¹•i•É¼µ¹…Ñ¥Ù”@ÄØÜÉ••¥ÁÑÌ¸	É½İÍ•ÈU$É…¹UÍ•È½‘µ¥¸Í•ÍÍ¥½¸…É”¹½ĞÙ•É¥™¥•¸PÀàÀÕÉÉ•¹ĞµÑÕÁ±”1Í¥¹…ÑÕÉ”½Á½Í¥Ñ¥Ù”Ğ‰½½Ğ¥ÌÍÑ¥±°…‰Í•¹Ğ¸…¹½¹¥…°ÕÑ °MMI%°5½9@°½İ¹•ÈµÍ¥‘”ÁÉ½‘ÕÑ¥½¸@ÄØÜÁÉ½áä°¡…É‘İ…É”°…¹Ñ¤µÉ½±±‰…¬…¹¥¹‘•Á•¹‘•¹ĞÍ•ÕÉ¥ÑäÉ•Ù¥•ÜÉ•µ…¥¸½Á•¸¸(´9¼µ…¥¸µ•É”°É•±•…Í”°™¥É•İ…±°¡…¹”°Q•Éµ¥¹…°XĞÍ•ÉÙ¥”É•ÍÑ…ÉĞ°…¹½¹¥…°‘…Ñ…‰…Í”µÕÑ…Ñ¥½¸°½ÈÁÉ¥Ù…Ñ”µ­•äÕÍ”¸(((ŒŒi µPÀàÈƒŠPÉ…Í µÉ•½Ù•É…‰±”™Õ±°µÉÕ¹Ñ¥µ”É•ÍÑ½É”€ ÈÀÈØ´ÄÈ´ÈÜ%MP¤((´A…¹•°Íå¹Ñ…à€¬™½ÕÍ•¥¹Ñ•É…Ñ¥½¸èÁåÑ¡½¸Ì€µ´Áå}½µÁ¥±”ÍÉ¥ÁÑÌ½é•É¼µ¡½É¥é½¸µÁ…¹•°¥¹Ñ•É…Ñ¥½¸½Ñ•ÍÑ}±½…±}Á…¥É}Á…¹•°¹Áå€AMLìÁåÑ¡½¸Ì€µ´Õ¹¥ÑÑ•ÍĞ¥¹Ñ•É…Ñ¥½¸¹Ñ•ÍÑ}±½…±}Á…¥É}Á…¹•±€€¨¨ÈÄ¼ÈÄAML¨¨¸ÕÉ…‰±”Ñ•ÍĞÉ••¥ÁĞè€½‘…Ñ„½é•É½µ¥Õ´µ‰Õ¥±½±¥Ù”µ…ÁÁÌµÉ½¬½i ´ÀÔÄ´ÀÔÌµaUQ%=8µY%9´ÈÀÈØÄÈÈØ½PÀàÈµA90µIMQ=IµIM µQMQL¹I%AP¹ÑáÑ€¸(´IÕ¹Ñ¥µ”É•É•ÍÍ¥½¸èÉÕ¹Ñ¥µ•}ÍÑ…ÉÑÕÁ}™…¥±Í}±½Í•‘}İ¡¥±•}…}É•ÍÑ½É•}ÑÉ…¹Í…Ñ¥½¹}¥Í}µ…É­•‘}…Ñ¥Ù•€ì5¥¹¤!½É¥é½¸™Õ±°IÕÍĞ€Ä¸àÔ½™™±¥¹”É•±•…Í”…±°µÑ…É•Ğ½…±°µ™•…ÑÕÉ”Ñ•ÍĞÍÕ¥Ñ”Á…ÍÍ•Õ¹‘•È¹½¸µÉ½½ĞÍ•¹Ñ¥¹•±á€¸…É¼™µĞ€´µ…±°€´´€´µ¡•­€AML¸MÑÉ¥Ğ±¥ÁÁä€¬¤½¡•¬¹Í¡€É•ÍÕ±Ğ¥ÌÉ•½É‘•¥¸i µPÀàÈ…™Ñ•ÈÑ¡¥ÌÉÕ¸¸(´É…Í Ñ•ÍÑÌ­¥±°„¡¥±…™Ñ•ÈÁÉ¥½È‘…Ñ„µ‘¥É•Ñ½ÉäÉ•¹…µ”°…™Ñ•ÈÉ•Á±…•µ•¹Ğ‘¥É•Ñ½Éä¥¹ÍÑ…±°°…¹…™Ñ•È½¹™¥œÉ•Á±…•µ•¹ĞìÉ•ÍÑ…ÉĞÉ•½Ù•ÉäÉ•ÍÑ½É•Ì•á…ĞÁÉ¥½ÈÍÑ…Ñ”¸9¼±¥Ù”‘…Ñ„°Á…¹•°½ÉÕ¹Ñ¥µ”Í•ÉÙ¥”°½ÈÁÉ½‘ÕÑ¥½¸‰Õ¹‘±”İ…Ì¡…¹•¸(´1¥µ¥Ñ…Ñ¥½¹ÌèÁÉ½•ÍÌµ­¥±°½¹±äì¹¼Á¡åÍ¥…°Á½İ•Èµ±½ÍÌ°ÍÑ½É…”½½¹ÑÉ½±±•È°ÁÉ½Ù¥‘•ÈÍ¹…ÁÍ¡½Ğ°½™˜µ¡½ÍĞÉ•ÍÑ½É”½È¥¹‘•Á•¹‘•¹ĞÉåÁÑ¼…Õ‘¥Ğ¸(((ŒŒi µPÀàÌƒŠPÉ•½Ù•ÉäµÁ¡…Í”É…Í É•ÍÕµÁÑ¥½¸…¹½µµ¥Ğ™¥¹…±¥é…Ñ¥½¸€ ÈÀÈØ´ÄÈ´ÈÜ%MP¤((´ÁåÑ¡½¸Ì€µ´Áå}½µÁ¥±”ÍÉ¥ÁÑÌ½é•É¼µ¡½É¥é½¸µÁ…¹•°¥¹Ñ•É…Ñ¥½¸½Ñ•ÍÑ}±½…±}Á…¥É}Á…¹•°¹Áå€èAML¸(´ÁåÑ¡½¸Ì€µ´Õ¹¥ÑÑ•ÍĞ¥¹Ñ•É…Ñ¥½¸¹Ñ•ÍÑ}±½…±}Á…¥É}Á…¹•±€è€¨¨ÈĞ¼ÈĞAML¨¨¸9•ÜÑ•ÍÑÌ½Ù•ÈM%-%10‘ÕÉ¥¹œÉ½±±‰…¬…¹„Í•½¹ÍÕ•ÍÍ™Õ°É•½Ù•ÉäÁ…ÍÌ°½µµ¥ÑÑ•µ©½ÕÉ¹…°É…Í ½™¥¹…±¥é…Ñ¥½¸İ¥Ñ¡½ÕĞÉ½±±‰…¬°…¹™…¥°µ±½Í•É•©•Ñ¥½¸½˜„µ¥Íµ…Ñ¡•©½ÕÉ¹…°‰¥¹‘¥¹œİ¥Ñ¡½ÕĞµÕÑ…Ñ¥½¸¸(´	É½…‘•ÈÁåÑ¡½¸Ì€µ´Õ¹¥ÑÑ•ÍĞ‘¥Í½Ù•È€µÌ¥¹Ñ•É…Ñ¥½¸€µÙ€…¹Í ½µÁ½¹•¹ÑÌ½µ¥¹¤µ¡½É¥é½¸½¤½¡•¬¹Í¡€…É”É•ÉÕ¸¥¸Ñ¡”Í…µ”Ù•É¥™¥…Ñ¥½¸©½ˆì…ÁÁ•¹•á…ĞÑ½Ñ…±Ì…¹ÍÑ…ÑÕÌ…™Ñ•È½µÁ±•Ñ¥½¸¸(´9¼±¥Ù”Í•ÉÙ¥•Ì°¥¹ÍÑ…±±•‰¥¹…É¥•Ì°±¥Ù”‘…Ñ„½ÈÁÉ½‘ÕÑ¥½¸‰…­ÕÀ½É•ÍÑ½É”İ•É”¡…¹•¸AÉ½•ÍÌµ­¥±°½¹±äìÁ¡åÍ¥…°Á½İ•Èµ±½ÍÌ½ÁÉ½Ù¥‘•ÈÍ¹…ÁÍ¡½Ğ½½™˜µ¡½ÍĞ…¹ÉåÁÑ½É…Á¡¥ŒÉ•Ù¥•ÜÉ•µ…¥¸½Á•¸¸(((ŒŒi µPÀàĞƒŠPQ•Éµ¥¹…°XĞ‘µ¥¸Í…µ”µ½É¥¥¸±½¥¸¡…É‘•¹¥¹œ€ ÈÀÈØ´ÄÈ´ÈÜ%MP¤((´ÉÕÍÑ™µĞ€´µ•‘¥Ñ¥½¸€ÈÀÈÄ€´µ¡•¬É…Ñ•Ì½…ÉÕ´µ½¹ÑÉ½°½ÍÉŒ½¹…Ñ¥Ù•}…‘µ¥¸¹ÉÍ€èAML€¡IÕÍĞ€Ä¸àä¤¸(´…É¼Ñ•ÍĞ€´µ±½­•€´µ½™™±¥¹”€µÀ…ÉÕ´µ½¹ÑÉ½°…‘µ¥¹}½É¥¥¹}Ñ•ÍÑÍ€è€¨¨Ì¼ÌAML¨¨¸(´…É¼Ñ•ÍĞ€´µ±½­•€´µ½™™±¥¹”€µÀ…ÉÕ´µ½¹ÑÉ½±€è€¨¨ØàÁ…ÍÍ•€¼€À™…¥±•€¼€È¥¹½É•¨¨¸(´…É¼Ñ•ÍĞ€´µ±½­•€´µ½™™±¥¹”€´µİ½É­ÍÁ…•€è€¨¨ÄàÀÁ…ÍÍ•€¼€À™…¥±•€¼€Ô¥¹½É•…É½ÍÌ€ÈÜ¡…É¹•ÍÍ•Ì¨¨¸(´9½¸µÍÑÉ¥Ğ…É¼±¥ÁÁä€´µ±½­•€´µ½™™±¥¹”€µÀ…ÉÕ´µ½¹ÑÉ½°€´µ…±°µÑ…É•ÑÌ€´µ…±°µ™•…ÑÕÉ•Í€è•á¥Ğ€Àì¹¼İ…É¹¥¹œ¥¸¡…¹•¹…Ñ¥Ù•}…‘µ¥¸¹ÉÍ€ì•á¥ÍÑ¥¹œİ…É¹¥¹ÌÉ•µ…¥¸¥¸‘½µ…¥¸½ÍÑ½É”½½Ñ¡•È½¹ÑÉ½°½‘”¸MÑÉ¥Ğ€µİ…É¹¥¹Í€É•µ…¥¹ÌÉ•½¸€ÄÄÁÉ”µ•á¥ÍÑ¥¹œ…ÉÕ´µ‘½µ…¥¹€İ…É¹¥¹Ì¸(´PÀàĞ‘½•Ì¹½Ğ‘•Á±½ä½É•ÍÑ…ÉĞÑ¡”±¥Ù”‘µ¥¸Í•ÉÙ¥”½È±½Í”‰É½İÍ•ÈÉ¸=İ¹•ÈµÕÍĞÕÍ”Ñ¡•¥È½İ¸Í¡½ÉĞµ±¥Ù•‘µ¥¸Ñ½­•¸¥¹Í¥‘”Ñ¡”‰É½İÍ•È¸Ù¥‘•¹”É••¥ÁĞè€½‘…Ñ„½é•É½µ¥Õ´µ‰Õ¥±½±¥Ù”µ…ÁÁÌµÉ½¬½i ´ÀÔÄ´ÀÔÌµaUQ%=8µY%9´ÈÀÈØÄÈÈØ½PÀàĞµ5%8µ=I%%8µYI%%Q%=8¹I%AP¹ÑáÑ€¸(((ŒŒi µPÀàÔƒŠPÁÕ‰±¥Í¡•@ÄØÜ…Ñ¥Ù…Ñ¥½¸‰½Õ¹‘…ÉäÉ•ÅÕ…±¥™¥…Ñ¥½¸€ ÈÀÈØ´ÄÈ´ÈÜ%MP¤((´Õ±°Í ½µÁ½¹•¹ÑÌ½µ¥¹¤µ¡½É¥é½¸½¤½¡•¬¹Í¡€½¸ÁÕ‰±¥Í¡•™•…ÑÕÉ”µ‰É…¹ Í½ÕÉ”èAML°•á¥Ğ€ÀÕ¹‘•ÈIÕÍĞ½…É¼€Ä¸àÔ¸À°¹½¸µÉ½½ĞÍ•¹Ñ¥¹•±á€¸½Éµ…Ğ…¹ÍÑÉ¥Ğ±¥ÁÁäÁ…ÍÌì€ÈØäIÕÍĞÁ…ÍÍ•€¼€À™…¥±•€¼€Ä¥¹½É•…É½ÍÌ€ĞÜ¡…É¹•ÍÍ•Ìì‘•‰Õœ½É•±•…Í”‰Õ¥±‘ÌÁ…ÍÌìAåÑ¡½¸É½ÕÁÌ€ÄÈ¼ÄÈ°€à¼à°€È¼È…¹€Èä¼Èä…±°=,¸(´MÁ•¥™¥Œ™…¥°µ±½Í•Ñ•ÍÑÌÁ…ÍÌèÉ…Ü±¥Ù”@ÄØÜ±¥ÍÑ•¹•È‘½•Ì¹½Ğ…Ñ¥Ù…Ñ”i•É¼µ¹…Ñ¥Ù”ìÉÕ¹Ñ¥µ”ÍÑ…åÌ!½ÍĞ=Lİ¥Ñ¡½ÕĞ½¹¹•Ñ¥¹œì™½É•i•É¼=L™…¥±Ì±½Í•ìÁ±…¥¹Ñ•áĞÑ•ÍĞÑÉ…¹ÍÁ½ÉĞÉ•©•ÑÌ¹½¸µ¡…É¹•ÍÌÁ…Ñ¡Ì¸½¹ÑÉ…ĞÑ•ÍĞÍÕ•ÍÌÙ¥„ÀÄØİ!…É¹•ÍÍ€¥Ì¹½ĞÍ¥¹•ÁÉ½‘ÕÑ¥½¸•Ù¥‘•¹”¸(´Ù¥‘•¹”É••¥ÁĞè€½‘…Ñ„½é•É½µ¥Õ´µ‰Õ¥±½±¥Ù”µ…ÁÁÌµÉ½¬½i ´ÀÔÄ´ÀÔÌµaUQ%=8µY%9´ÈÀÈØÄÈÈØ½PÀàÔµ@ÄØÜµ%0µ1=MµIEU1%%Q%=8¹I%AP¹ÑáÑ€¸(´9¼±¥Ù”Í•ÉÙ¥”°ÉÕ¹Ñ¥µ”°¥µ…”°‘…Ñ„°­•ä°É…¹Ğ½È™¥É•İ…±°İ…Ì¡…¹•¸i ´ÀÔÌ¸ÀÌ…¹i ´ÀÔÄ¸ÀäÉ•µ…¥¸9=PYI%%¸(((ŒŒi µPÀàØƒŠPÉ•ÍÑ½É”ÁÉ”µÍÑ…ÉĞ½É‘•É¥¹œ…¹ÑÉÕÑ¡™Õ°…Ñ¥Ù…Ñ¥½¸Ñ½­•¸€ ÈÀÈØ´ÄÈ´ÈÜ%MP¤((´‰…Í €µ¸¥¹ÍÑ…±°¹Í ÍÉ¥ÁÑÌ½é•É¼µ¡½É¥é½¹€°Áå}½µÁ¥±•€™½ÈA…¹•°€¬¥¹Ñ•É…Ñ¥½¸ÍÉ¥ÁÑÌèAML¸(´ÁåÑ¡½¸Ì€µ´Õ¹¥ÑÑ•ÍĞ¥¹Ñ•É…Ñ¥½¸¹Ñ•ÍÑ}±½…±}Á…¥É}Á…¹•±€è€¨¨Èà¼ÈàAML¨¨¸ÁåÑ¡½¸Ì€µ´Õ¹¥ÑÑ•ÍĞ‘¥Í½Ù•È€µÌ¥¹Ñ•É…Ñ¥½¸€µÙ€è€¨¨ÌÌ¼ÌÌAML¨¨¸(´Õ±°Í ½µÁ½¹•¹ÑÌ½µ¥¹¤µ¡½É¥é½¸½¤½¡•¬¹Í¡€è€¨©AML°•á¥Ğ€À¨¨ÕÍ¥¹œIÕÍĞ€Ä¸àÔ€¼¹½¸µÉ½½ĞÍ•¹Ñ¥¹•±á€ì™½Éµ…ÑÑ¥¹œ°ÍÑÉ¥Ğ±¥ÁÁä€¡€µİ…É¹¥¹Í€¤°€ÈØäÁ…ÍÍ•€¼€À™…¥±•€¼€Ä¥¹½É•…É½ÍÌ€ĞÜIÕÍĞ¡…É¹•ÍÍ•Ì°‘•‰Õœ½É•±•…Í”‰Õ¥±‘Ì°AåÑ¡½¸É½ÕÁÌ€ÄÈ¼ÄÈ°€à¼à°€È¼È°€ÌÌ¼ÌÌ…±°Á…ÍÌ¸½ÕÈ¹½¸µ™…Ñ…°I•Í½ÕÉ•]…É¹¥¹œ±•…¹ÕÀµ•ÍÍ…•ÌÁÉ¥¹Ñ•¸(´9•ÜÑ•ÍÑÌÙ•É¥™ä€´µÉ•½Ù•Èµ½¹±å€É•Á…¥ÉÌ„ÁÉ•Á…É•É•ÍÑ½É”ÕÍ¥¹œ½¹™¥œµ‘•É¥Ù•‘…Ñ„Á…Ñ¡Ì…¹İ¥Ñ¡½ÕĞQ1L½±¥ÍÑ•¹•ÈÍ•ÑÕÀ°™…¥±Ì±½Í•½¸…¸¥¹Ù…±¥©½ÕÉ¹…°°…¹¥Ì½É‘•É•‰•™½É”5¥¹¤!½É¥é½¸ÌÉÕ¹Ñ¥µ”á•MÑ…ÉÑ€ì¡•±Á•È¥¹ÍÑ…±±…Ñ¥½¸¥ÌÕ¹½¹‘¥Ñ¥½¹…°•Ù•¸İ¡•¸A…¹•°U$¥Ì‘¥Í…‰±•¸1•…äé•É½}¹…Ñ¥Ù•}‰É½­•É}É•…¡…‰±•€¥Ì¹½ĞÉ•¹‘•É•…Ì¹…Ñ¥Ù”¸(´9¼±¥Ù”Õ¹¥Ğ½ÈÍ•ÉÙ¥”İ…Ìµ½‘¥™¥•½É•ÍÑ…ÉÑ•ì¥¹ÍÑ…±°½ÕÁ‘…Ñ”…¹½¹ÑÉ½±±•¥¹Ñ•ÉÉÕÁÑ•µÉ•ÍÑ½É”É•‰½½ĞÉ•¡•…ÉÍ…°É•µ…¥¸½Á•¸¸((´M½ÕÉ”™¥±”µ½‘•ÌÙ•É¥™¥•è¥¹ÍÑ…±°¹Í¡€°ÍÉ¥ÁÑÌ½é•É¼µ¡½É¥é½¹€…¹ÍÉ¥ÁÑÌ½é•É¼µ¡½É¥é½¸µÁ…¹•±€…É”€ÀÜÔÔì‰½Ñ €¸½¥¹ÍÑ…±°¹Í €´µ¡•±Á€…¹€¸½ÍÉ¥ÁÑÌ½é•É¼µ¡½É¥é½¸µÁ…¹•°€´µ¡•±Á€•á•ÕÑ”İ¥Ñ¡½ÕĞµÕÑ…Ñ¥½¸¸(((ŒŒi µPÀàÜƒŠP±¥Ù”ÁÉ”µÍÑ…ÉĞÉ•½Ù•Éä‘•Á±½åµ•¹Ğ€ ÈÀÈØ´ÄÈ´ÈÜ%MP¤((´%¹ÍÑ…±±•PÀàØÉ•±•…Í”ÉÕ¹Ñ¥µ”‰¥¹…Éä°A…¹•°€´µÉ•½Ù•Èµ½¹±å€¡•±Á•È°½ÉÉ•Ñ±äÉ•¹‘•É•1$…¹ÕÁ‘…Ñ•€½•ÑŒ½ÍåÍÑ•µ½ÍåÍÑ•´½é•É¼µ¡½É¥é½¸¹Í•ÉÙ¥•€ìÑ¥µ•ÍÑ…µÁ•É½±±‰…¬‰…­ÕÁÌÉ•Ñ…¥¹•¸(´ÍåÍÑ•µÑ°‘…•µ½¸µÉ•±½…‘€èAMLìÍåÍÑ•µµ…¹…±åé”Ù•É¥™å€è•á¥Ğ€À€¡İ…É¹¥¹Ìİ•É”™½ÈÕ¹É•±…Ñ•µ½¹¥Ñ½É¥¹œµ…•¹ĞÕ¹¥Ğ•á•ÕÑ…‰±”‰¥ÑÌ¤¸(´5…¹Õ…°€´µÉ•½Ù•Èµ½¹±å€ÉÕ¸…Ìé•É¼µ¡½É¥é½¹€İ¥Ñ ÁÉ½‘ÕÑ¥½¸½¹™¥œè•á¥Ğ€À°±½…°ÉÕ¹Ñ¥µ”É•ÍÑ½É”É•½Ù•Éä½µÁ±•Ñ•€°¹¼Q1L½±¥ÍÑ•¹•È¸(´™™•Ñ¥Ù”á•MÑ…ÉÑAÉ•€Ù•É¥™¥•ìé•É¼µ¡½É¥é½¸¹Í•ÉÙ¥•€5…¥¹A%€ÈÄÜÀÈÜäÕ¹¡…¹•ìA…¹•°5…¥¹A%€ÈÈÜÜÈĞà…¹Q•Éµ¥¹…°5…¥¹A%€ÈÈÜÜÈĞäÕ¹¡…¹•ì…±°Í•ÉÙ¥•Ì…Ñ¥Ù”¸(´!QQAL€ÌäĞĞÌ¼ÌäĞĞĞ¼ÌäĞĞÔ•… É•ÑÕÉ¹•€ÈÀÀ¸I•¹‘•É•é•É¼µ¡½É¥é½¸ÍÑ…ÑÕÍ€É•Á½ÉÑÌ!½ÍĞ=Lµ½‘”°‘•Ñ•Ñ•õ™…±Í”…¹½ÉÉ•ĞÁ…Ñ¡Ì½A%¸9¼É•ÍÑ½É”Õ…ÉÁÉ•Í•¹Ğ¸(´9¼Í•ÉÙ¥”É•ÍÑ…ÉĞ½É•‰½½Ğİ…ÌÁ•É™½Éµ•¸Q¡”ÉÕ¹Ñ¥µ”½A…¹•°ÁÉ½•ÍÍ•ÌÍÑ¥±°ÕÍ”Ñ¡•¥È½±¥¸µµ•µ½Éä½‘”ìÑ¡”¹•Ü‰¥¹…É¥•Ì½ÍÉ¥ÁÑÌ…¹ÁÉ”µÍÑ…ÉĞÕ¹¥Ğ…É”…Ñ¥Ù”½¸‘¥Í¬™½ÈÑ¡”¹•áĞÍÑ…ÉĞ¸1¥Ù”á•MÑ…ÉÑAÉ”½¸„É•…°É•ÍÑ…ÉĞ°É•ÍÑ½É”É•‰½½ĞÉ•¡•…ÉÍ…°°Á½İ•Èµ±½ÍÌ½ÁÉ½Ù¥‘•ÈÉ½±±‰…¬…¹½™˜µ¡½ÍĞ½™Õ±°µÁ±…Ñ™½É´É•½Ù•ÉäÉ•µ…¥¸½Á•¸¸(((ŒŒi µPÀààƒŠP…ÑÕ…°ÉÕ¹Ñ¥µ”É•½Ù•ÉäÁÉ”µÍÑ…ÉĞ…¹‘µ¥¸‰¥¹…ÉäÍÑ…¥¹œ€ ÈÀÈØ´ÄÈ´ÈÜ%MP¤((´é•É¼µ¡½É¥é½¸¹Í•ÉÙ¥•€½¹ÑÉ½±±•É•ÍÑ…ÉĞè½±A%€ÈÄÜÀÈÜä€´ø¹•ÜA%€ÈÈäÄàØÌ¸á•MÑ…ÉÑAÉ•€A%€ÈÈäÄàØÀ•á¥Ñ•ÍÑ…ÑÕÌ€À°…¹©½ÕÉ¹…°±½•±½…°ÉÕ¹Ñ¥µ”É•ÍÑ½É”É•½Ù•Éä½µÁ±•Ñ•€‰•™½É”5¥¹¤!½É¥é½¸ÍÑ…ÉÑ•¸IÕ¹Ñ¥µ”É•Á½ÉÑÌ!½ÍĞ=L°é•É½}½Í}‘•Ñ•Ñ•õ™…±Í•€°…¹¹¼@ÄØÜÍ½­•Ğ¸(´é•É¼µ¡½É¥é½¸µÁ…¹•°¹Í•ÉÙ¥•€É•ÍÑ…ÉÑ•Ñ¼±½…PÀàØ½‘”°½±A%€ÈÈÜÜÈĞà€´ø€ÈÈäÄäàĞ¸Q•Éµ¥¹…°Í•ÉÙ¥”A%€ÈÈÜÜÈĞäÕ¹¡…¹•¸!QQAL€ÌäĞĞÌ¼ÌäĞĞĞ¼ÌäĞĞÔ…±°!QQ@€ÈÀÀ¸(´PÀàĞQ•Éµ¥¹…°É•±•…Í”…É¼‰Õ¥±€´µ±½­•€´µ½™™±¥¹”€´µÉ•±•…Í”€µÀ…ÉÕ´µé µ¡½ÍĞ€´µ‰¥¸…ÉÕ´µé µ¡½ÍÑ€Õ¹‘•ÈIÕÍĞ€Ä¸àä•á¥Ñ•€Àì‰¥¹…ÉäM!ŒÑ”Í˜àÙ‰˜ÕÄĞÈÀİ‰•”É…”İˆÀÔÄØÙ‰ŒÑ•˜ÄÕĞÌÁ•™ŒÌÔÈÅ„ØäÙÄÔåˆÍ‰‰”ÙÄÕ€¥¹ÍÑ…±±•İ¥Ñ É½±±‰…¬½Áä¸Q•Éµ¥¹…°ÁÉ½•ÍÌ¹½ĞÉ•ÍÑ…ÉÑ•ì±¥Ù”‘µ¥¸‰É½İÍ•ÈÉÉ•µ…¥¹Ì½Á•¸¸(´M•Ù•¸•á…ĞÁÉ½©•ĞµÉ•…Ñ•€½ÑµÀ½é ´©€Ñ…É•Ğ™½±‘•ÉÌÉ•µ½Ù•…™Ñ•ÈÙ•É¥™å¥¹œ¹¼½µÁ¥±•ÈÉ•™•É•¹•Ñ¡•´ì™É••É½½ĞÍÁ…”™É½´øÄ5Ñ¼øÄä¸9¼ÁÉ½©•Ğ½ÉÕ¹Ñ¥µ”½‘…Ñ„½•Ù¥‘•¹”½É•‘•¹Ñ¥…°™¥±•ÌÉ•µ½Ù•¸(´ÑÕ…°É•ÍÑ…ÉĞÕÍ•¹¼Á•¹‘¥¹œÉ•ÍÑ½É”µ…É­•ÈìÉ•…°¥¹Ñ•ÉÉÕÁÑ•µÉ•ÍÑ½É”É•‰½½ĞÉ•¡•…ÉÍ…°…¹Á½İ•Èµ±½ÍÌ½ÁÉ½Ù¥‘•È½½™˜µ¡½ÍĞÅÕ…±¥™¥…Ñ¥½¸É•µ…¥¸½Á•¸¸(((ŒŒi µPÀàäƒŠPÉ•½Ù•Éä½Q•Éµ¥¹…°É•ÅÕ…±¥™¥…Ñ¥½¸()Q¡”…‘½ÁÑ•µ¡¥±ÁÉ½•ÍÌµÉ•…Á¥¹œÑ•ÍĞ½Õ±É…”‰ä½‰Í•ÉÙ¥¹œ¥ÑÌµ…É­•È™¥±”…™Ñ•ÈÉ•…Ñ¥½¸‰ÕĞ‰•™½É”Ñ¡”A%İÉ¥Ñ”½µÁ±•Ñ•¸Q¡”™¥áÑÕÉ”¹½ÜÕÍ•ÌÑ•µÁ½É…Éäµ…É­•È™¥±•ÌÁ±ÕÌ…Ñ½µ¥ŒÉ•¹…µ”ì™½ÕÍ•É•É•ÍÍ¥½¸Á…ÍÍ•Ì€Ä¼Ä¸É•Í 5¥¹¤!½É¥é½¸$½¸IÕÍĞ€Ä¸àÔÁ…ÍÍ•Ìè€ÈØä¼À¼Ä¥¹½É•…É½ÍÌ€ĞÜIÕÍĞ¡…É¹•ÍÍ•Ì°™½Éµ…ÑÑ¥¹œ°ÍÑÉ¥Ğ±¥ÁÁä°‘•‰Õœ½É•±•…Í”‰Õ¥±‘Ì…¹AåÑ¡½¸É½ÕÁÌ€ÄÈ¼à¼È¼ÌÌ…±°Á…ÍÌ¸A…¹•°É•½Ù•ÉäÍÕ¥Ñ”Á…ÍÍ•Ì€Èà¼Èà¸Q•Éµ¥¹…°XĞ‘•™…Õ±Ğİ½É­ÍÁ…”Ñ•ÍÑÌ½¸IÕÍĞ€Ä¸àäÁ…ÍÌ€ÄàÀ¼À¼Ô¥¹½É•…É½ÍÌ€ÈÜ¡…É¹•ÍÍ•Ìì¡…¹•µ™¥±”ÉÕÍÑ™µĞ…¹Ñ…É•Ñ•¹½¸µÍÑÉ¥Ğ…ÉÕ´µ½¹ÑÉ½°±¥ÁÁäÁ…ÍÌ€¡•á¥ÍÑ¥¹œİ½É­ÍÁ…”İ…É¹¥¹ÌÉ•µ…¥¸¤¸M•”¡•­Á½¥¹ÑÌ½i µPÀàä´ÈÀÈØ´ÄÈ´ÈÜ¹µ‘€¸()PÀàä¥ÌAIQ%0€¼9=PI1M¸Q¡”ÕÉÉ•¹Ğİ½É­¥¹œÑÉ•”İ…ÌÑ•ÍÑ•‰ÕĞÉ•µ…¥¹Ì±½…±±ä‘¥ÉÑä°Ñ¡”‘•‘¥…Ñ•É•É•ÍÍ¥½¸™¥à¥Ì±½…°½µµ¥Ğ€á…‰ŒÜÄàİ…˜ÔÀÌÀÙ‰Äå‰ˆÕĞÉ„äÀÌäĞÜÜØÔÅ™€°…¹ÁÕ‰±¥…Ñ¥½¸¥Ì‰±½­•‰äÑ¡”IMM ­•äÌ¥Ñ!ÕˆA•Éµ¥ÍÍ¥½¸‘•¹¥•€¡ÁÕ‰±¥­•ä¥€¸ÑÕ…°Á½İ•Èµ±½ÍÌ½ÁÉ½Ù¥‘•È½½™˜µ¡½ÍĞ½™Õ±°µÁ±…Ñ™½É´É•½Ù•Éä°¥¹‘•Á•¹‘•¹ĞÉåÁÑ¼½­•É¹•°É•Ù¥•Ü°ÁÉ½‘ÕÑ¥½¸@ÄØÜ½İ¹•ÈÁÉ½áä°Í¥¹•µ•…ÍÕÉ•‰½½Ğ°…¹½¹¥…°Í•ÉÙ¥•Ì°¡…É‘İ…É”…¹Q•Éµ¥¹…°‰É½İÍ•ÈÉÉ•µ…¥¸½Á•¸¸(((ŒŒi µPÀäÀƒŠPi•É¼½É”¡½ÍĞµÍÕ¥Ñ”…¹½İ¹•Èµ¡…¹¹•°Ñ•ÍĞ¡…É‘•¹¥¹œ€ ÈÀÈØ´ÄÈ´ÈÜ%MP¤()Q¡”…¹½¹¥…°ÍÕ‘¼µ…­”€µ¨ÈÑ•ÍÑ€Ñ…É•Ğ½¸I€¼U‰Õ¹ÑÔ€ÈĞ¸ÀĞ€¼É ØĞ€¼­•É¹•°€Ü¸À¸À´ÄÀÄÜµ½É…±”•á¥ÑÌ€À¸Q¡”	A½µµ…¹µÕÍÑ½‘äÙ•É¥™¥•ÈÁ…ÍÍ•Ì¥ÑÌÉ•½É‘•@ÀÔÛŠM@ÄÔÀÕÍÑ½‘ä½±¥™•å±”¡•­ÌÁ±ÕÌ@ÀàÇŠM@ÄÀÈÑ…Í¬µ™É•”°Õ…É‘¥…¸°É•½Ù•Éä…¹ÑÉ…¹ÍÁ½ÉĞÍ½ÕÉ”½µ…É­•È¡•­Ì¸Q¡”¡½ÍĞÉÕ¹¹•ÈÉ•Á½ÉÑÌ€ÄĞÜAMLµ…É­•ÉÌ°€Ì•áÁ±¥¥Ğ	1=-ÁÉ½‰•Ì…¹€ÄÉ½½Ğµ½¹Ñ•áĞM-%@¸Q¡”Í­¥ÁÁ•µ½‘”´ÀĞÀÀÉ•É•ÍÍ¥½¸İ…ÌÍ•Á…É…Ñ•±äÉÕ¸…Ì¹½¸µÉ½½ĞÕÍ•Èé•É¼µ¡½É¥é½¹€…¹Á…ÍÍ•¸µ…­”€µ¨ÈÑ•ÍĞµÁ½ÉÑ…‰±•€…¹µ…­”Ñ•ÍĞµ…ÕÑ µ±…‰€…±Í¼Á…ÍÍ•¸()IÕ¹¹•È½ÉÉ•Ñ¥½¹Ìè‘¥ÍÁ½Í…‰±”ÉÕ¹Ñ¥µ”‘¥É•Ñ½É¥•Ì…É”µ½‘”€ÀÜÀÀ€¡Ñ¡”¹½¹”©½ÕÉ¹…°½ÉÉ•Ñ±äÉ•™ÕÍ•Ì€ÀÜÔÔ¤ìÍÑ…±”Ñ•áĞ…ÍÍ•ÉÑ¥½¹Ìİ•É”…±¥¹•Ñ¼ÕÉÉ•¹Ğ¹½¹”½¡…¹¹•°Ñ•ÍĞ½ÕÑÁÕĞì…ÕÑ µ½¹±ä±¥ÍÑ•¹•ÈÉ•…‘¥¹•ÍÌ¹¼±½¹•ÈÍ•¹‘ÌÁ±…¥¹Ñ•áĞMQQULìÁÁ½ÉĞÌÁ¥Á•½É•}Á…ÑÑ•É¹€‰±½­Ì±½…°½É”µ…ÉÑ¥™…Ğ¥¹ÍÁ•Ñ¥½¸ìààØ´ØĞµ½¹±äÉ•µÑ•…´…¹İ…Ñ¡•È½ÁÑÉ…”ÁÉ½‰•Ì…É”•áÁ±¥¥Ñ±ä	1=-½¸É ØĞì½ÁÑ¥½¹…°•Ù¥‘•¹”•áÁ½ÉĞ½Á¥•Ì½¹±ä…ÉÑ¥™…ÑÌÑ¡…Ğ•á¥ÍĞ¸Q¡”ÉÕ¹¹•È•¹‘Ìİ¥Ñ …¸•áÁ±¥¥ĞÉÕ¹¹…‰±”µÑ•ÍÑÌµ½¹±äÙ•É‘¥Ğ¸()	½Õ¹‘…É¥•ÌèÑ¡¥Ì‘½•Ì¹½ĞÅÕ…±¥™äÁ¡åÍ¥…°½É”µ‘ÕµÀ¡…¹‘±¥¹œÑ¡É½Õ ÁÁ½ÉĞ°ààØ´ØĞÉ•µÑ•…´ÁÉ½‰•Ì°¹…Ñ¥Ù”-Y4½¥É•É…­•È½©…¥±•È°Ñ¡”½µ‰¥¹•µ•…ÍÕÉ•µ‰½½Ğ1M4Õ•ÍĞ°ÁÉ½‘ÕÑ¥½¸½İ¹•ÈÁÉ½áä°¡…É‘İ…É”½QA4°ÁÉ½Ù¥‘•ÈÉ½±±‰…¬½ÈÁÉ½‘ÕÑ¥½¸‘…Ñ„½¹™¥‘•¹Ñ¥…±¥Ñä¸Q¡”½İ¹•ÈÁÉ½áä…¹Í¥¹•Ğ‰½½ĞÉ•µ…¥¸¹½Ğ¥µÁ±•µ•¹Ñ•½ÅÕ…±¥™¥•¸M•”¡•­Á½¥¹ÑÌ½i µPÀäÀ´ÈÀÈØ´ÄÈ´ÈÜ¹µ‘€¸(((ŒŒi µPÀäÄƒŠPQ•Éµ¥¹…°XĞI…‘¥¼A¡…Í”€Ô€ ÈÀÈØ´ÄÈ´ÈØ¤((´I=}QIQ}%Hô½ÑµÀ½é µĞÀäÄµÉ…‘¥¼µÉ½½Ğ…É¼Ñ•ÍĞ€µÀ…ÉÕ´µ‘½µ…¥¸€µÀ…ÉÕ´µÍÑ½É”€µÀ…ÉÕ´µ½¹ÑÉ½°€µÀ…ÉÕ´µé µ¡½ÍĞ€´µ±½­•‘€è€¨¨ÄÜÈÁ…ÍÍ•€¼€À™…¥±•€¼€È¥¹½É•¨¨½¸I€¡U‰Õ¹ÑÔ€ÈĞ¸ÀĞÉ ØĞ°IÕÍĞ½…É¼€Ä¸àä¤¸Q¡”ÍÕ¥Ñ”½Ù•ÉÌI…‘¥¼‘½µ…¥¸Ù…±¥‘…Ñ¥½¸°ÍÑ½É”IU½‘•‘ÕÀ½ÅÕ½Ñ„°‰±½ˆÉ•…µ‰…¬½¥¹Ñ•É¥Ñä½Íåµ±¥¹¬‘•¹¥…°°…¹¥‘•µÁ½Ñ•¹ĞI…‘¥¼ÁÉ½Ù¥Í¥½¹¥¹œ°…±½¹Í¥‘”Ñ¡”…™™•Ñ•	É¥‘”½¡½ÍĞÉ…Ñ•Ì¸(´…É¼±¥ÁÁä€µÀ…ÉÕ´µ‘½µ…¥¸€µÀ…ÉÕ´µÍÑ½É”€µÀ…ÉÕ´µ½¹ÑÉ½°€µÀ…ÉÕ´µé µ¡½ÍĞ€´µ…±°µÑ…É•ÑÌ€´µ±½­•‘€è•á¥Ğ€Àì¹½¸µÍÑÉ¥ĞÉÕ¸É•Á½ÉÑÌÁÉ”µ•á¥ÍÑ¥¹œİ…É¹¥¹Ì¥¸½±‘•Èİ½É­ÍÁ…”µ½‘Õ±•Ì¸9¼É•µ…¥¹¥¹œÑ½½}µ…¹å}…ÉÕµ•¹ÑÍ€İ…É¹¥¹œ™½ÈÑ¡”¹•ÜI…‘¥¼ÕÁ‘…Ñ”¡•±Á•È…™Ñ•ÈÉ½ÕÁ¥¹œ¥ÑÌÁ…É…µ•Ñ•ÉÌ¸(´¥Ğ‘¥™˜€´µ¡•­€èAML¸IÕÍÑ™µĞÍÑ‘¥¸¡•­ÌÁ…ÍÌ™½ÈÑ¡”¹•Ü…ÉÕ´µ‘½µ…¥¸½ÍÉŒ½É…‘¥¼¹ÉÍ€…¹…ÉÕ´µÍÑ½É”½ÍÉŒ½É…‘¥¼¹ÉÍ€µ½‘Õ±•Ì¸(´)…Ù…MÉ¥ÁĞÁ…ÉÍ•È…¹‰É½İÍ•ÈÉİ•É”¹½ĞÉÕ¸è9½‘”°•¹¼…¹EÕ¥­)L…É”…‰Í•¹Ğ½¸I¸U$Í½ÕÉ”İ…Ì¥¹ÍÁ•Ñ•‰ÕĞ¥Ì¹½Ğ‰É½İÍ•ÈµÅÕ…±¥™¥•¸(´M½ÕÉ”½™¥áÑÕÉ”ÅÕ…±¥™¥…Ñ¥½¸½¹±ä¸9¼±¥Ù”I…‘¥¼	É¥‘”½¹™¥œİ…Ì•¹…‰±•°¹¼±¥Ù”I…‘¥¼ÍÑ½É”İ…ÌÁÉ½Ù¥Í¥½¹•°¹¼Í•ÉÙ¥•ÌÉ•ÍÑ…ÉÑ•°¹¼ÁÉ½‘ÕÑ¥½¸‘…Ñ„½­•åÌ¡…¹•°¹¼‘•Á±½åµ•¹Ğ½È‰É…¹ ÁÉ½µ½Ñ¥½¸Á•É™½Éµ•¸…¹½¹¥…°MMI%°±¥Ù”‰É½İÍ•È‰•¡…Ù¥½È°É½ÍÌµM¡¥À™•‘•É…Ñ¥½¸°É•…±Ñ¥µ”ÁÕÍ °‰±½ˆ‘•±•Ñ¥½¸½½ÅÕ½Ñ„É•±•…Í”…¹ÁÉ½‘ÕÑ¥½¸É•±•…Í”É•µ…¥¸½Á•¸¸(