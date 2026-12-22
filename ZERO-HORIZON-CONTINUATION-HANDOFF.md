# ZERO-HORIZON — CONTINUATION HANDOFF

## Current continuation addendum — 2026-12-22

The historical handoff below records the original CP-025-era integration setup and is not the current source of truth for checkpoint status. Current Zero-Horizon work is in /data/gpt-zero/zero-horizon-cp087, branch work/cp087-stale-bpf-pin-recovery-denial-20261222, based on CP086 66f3f22. CP081–CP086 are separately committed. CP087 is validated 3/3 on fresh AArch64 Oracle Linux 7.0.0-1017 QEMU TCG boots: a stale pinned BPF map and its contents survive the production initializer's fail-closed refusal, and even an empty pre-existing pin namespace is rejected. Full Zero build/portable suite and native process-lifecycle tests pass. See checkpoints/LATEST.md, checkpoints/history/ZH-CP-087-2026-12-22.md and zero-core/tests/results/cp087-stale-bpf-pin-recovery-20261222/.

This does not mean Zero Horizon is release-complete. ZH-015 remains PARTIAL, and canonical Auth/AMF/SSDB integration, protected Mini Horizon production composition, Terminal V4 pilot, reboot reconstruction/anti-rollback, native runtime qualification and independent kernel/BPF/LSM review remain open.


**Prepared:** 2026-12-19
**Shared workspace:** `/data/zero-horizon` (read-only during this lifecycle slice)
**Isolated lifecycle worktree:** `/var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6`
**Repository:** `TEST11R/zero-horizon`
**Shared branch:** `integration/mini-horizon-v2-import` at `b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21`
**Lifecycle branch:** `work/zero-lifecycle-b5a2fe6`
**Latest local lifecycle checkpoint:** ZH-CP-025; CP-024 implementation/evidence commit `bac617150178fa7c6fe48ed0d5376551bc372f64`; CP-025 source-review commit `e4dfb19db495e44b6b723115f84d9a23c59b2f3b`; local only, not pushed
**ZH-CP-002 source import commit:** `bf267593eb4e1981089db4d71082cbfa296fd362`
**Current lifecycle work:** ZH-CP-024 implementation/evidence commit `bac617150178fa7c6fe48ed0d5376551bc372f64` tests all 36 distinct UAPI `bpf_cmd` values against the disposable non-owner candidate guard; three fresh Oracle 1017 QEMU boots and final static/regression checks passed; production policy unchanged; local only, not pushed

**Latest checkpoint:** ZH-CP-025 in `checkpoints/LATEST.md`
**Zero Core source:** imported under zero-core/ (383 upstream files; original commit ancestry preserved)
**Known validation limit:** development host is AArch64; x86-64 cross-build passed for 53 targets, but x86 C test binaries could not be executed here.

This is the shared continuation point for Dots and the ChatGPT engineering assistant. Read this first, then verify the live repository state before editing. This file records what is actually present and what remains unproven. It is not permission to deploy, change a live service, install a privileged component, or access secrets.

---

## 1. Product boundaries — do not blur these

### Arcum Zero — protected execution platform
Source repository: `TEST11R/arcum-zero` (private), default branch `main`.
Latest GitHub revision observed: `8a64fd0e32a9c4b662737024da987b9be4aecc66`, T-124.

Arcum Zero owns its security and protected-execution authority: arming/sealing, protected workload lifecycle, trust boundaries and the security decisions that gate execution. Mini Horizon must not become the security authority.

**Security qualification warning:** the latest Arcum Zero README/checkpoint describes T-124 as PARTIAL, not a security PASS. It still records residual same-kernel visibility limitations, a possible fork/scan race, outer-host access to guest RAM, and no production-armed broker or nested-KVM qualification. Never describe Arcum Zero as host-confidential or production-secure based on T-124.

### Mini Horizon V2 — embedded local runtime component
Source repository: `TEST11R/mini-horizon-v2`. Imported into this repository at source branch `implementation/continuous-build`, source commit `8df788899e5a81c894a35b4418312a3dabb5cf78`.

Mini Horizon V2 belongs inside the Arcum Zero product architecture as the local capability/application runtime. It owns local application registration, capability/provider discovery and compatibility, app-scoped bindings, local task orchestration, the common Client App Template and local native execution.

It does **not** replace Zero's security authority. A catalogue entry, registration receipt, healthy provider, connected socket or discovered capability is not an authorization grant.

### Arcum Horizon — separate standalone application
Source repository: `TEST11R/arcum-horizon`, default branch `main`. Latest checkpoint observed: HZ-001, commit `b8680bae0482a17fc9d16d4ea4e9ef78be888328`.

Arcum Horizon remains an independent application for remote workforce coordination, regional/zone assignment and remote worker availability. It must NOT be moved into, merged with, or treated as a Mini Horizon subcomponent of Arcum Zero.

Mini Horizon handles local orchestration. Arcum Horizon owns the remote workforce assignment authority. Any future integration must use reviewed, narrow interfaces and remain gated until its own contracts and security checks qualify.

### Other platform dependencies
- **SSDB GRID:** intended canonical persistence. It is storage, not security authority. Do not substitute SQLite/PostgreSQL/Redis or another permanent source of truth by convenience.
- **Auth / AMF:** canonical identity and operation-authorization authorities. Do not invent production adapters or silently use test fakes in production.
- **ANP:** remote inter-instance communication boundary. No remote execution until the real contract and host qualification pass.
- **Terminal V4:** first real application pilot, not the owner of Mini Horizon or the Client App Template. Preserve Terminal's app-specific data, identity, routes and UX.

---

## 2. What is physically present in the unified workspace

The shared checkout and isolated lifecycle worktree must be distinguished:

- Shared checkout: /data/zero-horizon, branch integration/mini-horizon-v2-import, base/remote HEAD b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21 at the latest verified GitHub API read.
- Isolated lifecycle worktree on host era: /var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6.
- Isolated branch: work/zero-lifecycle-b5a2fe6, created from exact commit b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21.
- The shared checkout remained clean and unchanged during the lifecycle prototype work.
- components/mini-horizon/ contains the imported Mini Horizon V2 source and its original ancestry.
- zero-core/ contains the Arcum Zero Core source imported with full Git history from upstream commit 8a64fd0e32a9c4b662737024da987b9be4aecc66; the original upstream repository has not been changed.
- Arcum Horizon source was not imported.

The local isolated worktree is the only place where lifecycle prototype files are being changed. Do not edit the shared checkout in place. Remote SSH access to origin failed from the host with Permission denied (publickey); the GitHub connector independently verified the integration branch head at b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21. No feature branch push has been made by this work session.

## 3. Current Mini Horizon implementation and verification

### Confirmed implemented in source
- Rust V2 runtime and in-process `LocalRuntime` / `LocalClient` composition.
- Application Client Catalogue and typed manifest/bootstrap foundations.
- Capability/provider catalogue, compatibility planning, scoped binding/grant interfaces and native task handling.
- Tenant/app scoping and multiple lab denial/stale-generation tests.
- Provider package verification/quarantine, bounded health protocol and peer-identity checks.
- Native host as the default local execution target; it is not a workforce worker.
- Client App Template in `components/mini-horizon/templates/client-app/`.
- Generator in `components/mini-horizon/tools/create_client_app.py`.
- Rust and Python 3.12 client scaffolds driven by a shared app manifest and non-secret `client.config.toml` pre-auth configuration.
- `--app-id` support to preserve an existing stable application ID.
- Regression checks for tenant/app scope, stale handles, grant denial, native reservation fencing, provider generation changes and template generation.

### Exact local verification performed in the new workspace on 2026-12-18
From `/data/zero-horizon`:

1. `python3 components/mini-horizon/ci/check-component-integration.py` — PASS. Verified 47 relative links and 18 named Rust test references.
2. `cd components/mini-horizon && sh ci/check.sh` — exit 0, 78.16 seconds.
3. The check completed formatting, strict Clippy, locked/offline Rust tests, the template/generator Python tests and optimized release build.
4. Rust test functions: **106 passed, 0 failed** across the reported targets.
5. Python template/generator tests: **8 passed**.
6. Release build: passed.

This is current local evidence for the imported Mini Horizon code. It is NOT evidence of Zero Core integration, production Auth, SSDB service recovery, isolated provider activation, a live Terminal deployment, remote workforce execution or production security qualification.

### Explicit current limitations — do not claim these are complete
- No generic HTTP, WebSocket, MCP or browser transport is shipped by this V2 core. The current Rust API is in-process; its structs are not a stable cross-process ABI.
- The generated Python starter has a configuration loader and injected-client boundary, but no qualified Python V2 SDK/network transport or general typed capability invocation.
- App template generation is implemented; a complete externally hosted app runtime and end-to-end app install/launch lifecycle are not thereby proven.
- Capability-gap acquisition is specified but its authenticated proposal/review/deduplication/provider build/qualification/activation/notification lifecycle is not end-to-end implemented.
- Provider package verification/staging and health do not equal a qualified isolated provider launcher. The provider isolation probe previously stopped at a restricted Bubblewrap/loopback setup in the lab.
- Native local tasks and in-memory reservations are implemented/tested; they do not prove external process shutdown, cross-host closure or durable recovery.
- No canonical production Auth/AMF adapter is activated.
- SSDB recovery evidence uses pinned/disposable fixtures; a generally qualified enrolled SSDB service and full V2 restart/recovery are not established.
- No remote Arcum Horizon placement or remote worker installer is implemented/qualified here.
- Terminal V4 is not yet a verified live end-to-end pilot.

---

## 4. Mini Horizon V2 roadmap — current recorded states

Source of truth at this checkpoint: `components/mini-horizon/ROADMAP.md`.

| Milestone | Recorded state | Meaning for the next builder |
|---|---|---|
| V2-001 Architecture/component map | Documentation baseline created | Baseline exists; do not overstate review/qualification. |
| V2-002 Contracts and naming ADRs | Open | Freeze descriptor, provider, binding and task contracts. |
| V2-002E Extensibility contract | Specification committed; review/freeze open | Complete signed package, isolation, lifecycle and no-core-rebuild review. |
| V2-002W Workforce/lease contract | Specification committed; review/freeze open | Keep native host separate from remote workforce; freeze distinct Horizon workforce and task leases. |
| V2-003 Capability registry | Open | Implement signed descriptors, revisions, tenancy, CRUD and stale-write tests. |
| V2-004 Provider lifecycle | Open | Complete start/health/drain/stop/upgrade/revoke state machine and tests. |
| V2-005 Binding/grant model | Open | Complete app/tenant-scoped bindings, canonical AMF authorization and revocation. |
| V2-006 Dependency resolver | Open | Deterministic DAG, semver, cycle and conflict behavior. |
| V2-007 Async execution core | Open | Submit/observe/result/cancel, idempotency, deadlines, quotas and fencing. |
| V2-008 Application manifest | Open | Signed manifest validation and policy request handling. |
| V2-009 Application bootstrapper | Open | Idempotent resolve/provision/bind/readiness/rollback. |
| V2-010 Persistence/recovery | Blocked on SSDB qualification | Do not claim durable production recovery or substitute a permanent database. |
| V2-011 Isolated provider host | Open | Real least-privilege process isolation, IPC and crash/resource-limit tests. |
| V2-012 Core adapters | Individually gated | Auth, AMF, SSDB, ANP and ZERO must qualify independently. |
| V2-013 Terminal V4 pilot | Open | No real end-to-end pilot claim yet. |
| V2-014 Multi-host federation | Blocked on ANP and host qualification | Keep remote execution unavailable until prerequisites pass. |
| V2-015 Release/operations | Open | Signed install/update/rollback, observability and runbooks. |
| V2-016 Multi-runtime Client App Template | Partial implementation | Rust/Python template and pre-auth loader exist; Python transport and generic invocation remain open. |
| V2-017 Capability-gap acquisition | Lifecycle specified; end-to-end open | Implement authenticated proposal through provider qualification and app-scoped grant/notification. |

### Build evidence to consult
- `components/mini-horizon/docs/build-log/BUILD-009-CLIENT-APP-TEMPLATE.md`
- `components/mini-horizon/docs/build-log/BUILD-010-MULTI-RUNTIME-PREAUTH.md`
- `components/mini-horizon/docs/COMPONENT-INTEGRATION.md`
- `components/mini-horizon/docs/WORKFORCE-INTEGRATION.md`
- `components/mini-horizon/docs/UNIVERSAL-CAPABILITY-FIRST-PLATFORM-DIRECTIVE.md`
- `components/mini-horizon/docs/checkpoints/V2-PILOT-AND-RELEASE-ACCEPTANCE.md`
- `components/mini-horizon/docs/checkpoints/V2-CONTINUOUS-BUILD-BUILDER-PROMPT.md`

**Checkpoint freshness warning:** the imported `V2-NEXT-BUILDER-HANDOFF.md` opens with older BUILD-003-era qualification entries and older test counts. It is useful historical context, but it is not the most current summary of the template work. BUILD-009, BUILD-010 and the roadmap above are newer for the template and multi-runtime work. This Zero-Horizon handoff supersedes it for the cross-repository integration task; do not rewrite the imported upstream handoff merely to hide its history.

---

## 5. Related project checkpoint snapshots (read-only GitHub observations)

### Arcum Zero
- Repository: `TEST11R/arcum-zero`, private, `main`.
- Latest observed commit: `8a64fd0e32a9c4b662737024da987b9be4aecc66`.
- Latest project record: T-124, 2026-11-19.
- T-124 verdict: PARTIAL; all referenced verifiers exited 77. It improved several pid/fd visibility probes but explicitly does not prove general invisibility or host confidentiality.
- Residuals include signal behavior returning EPERM, a possible fork racing the arm scan, outer-host guest-RAM visibility, no production-armed broker and no nested-KVM qualification.
- Read the current `README.md`, `docs/ARCHITECTURE.md`, `docs/THREAT-MODEL.md`, `docs/HOST-TRUST-GATES.md`, `docs/ARMING.md` and current tryout evidence before integrating. Verify main again; do not assume this snapshot is still HEAD when work begins.

### Arcum Horizon
- Repository: `TEST11R/arcum-horizon`, public, `main`.
- Latest observed checkpoint: HZ-001, 2026-12-15, commit `b8680bae0482a17fc9d16d4ea4e9ef78be888328`.
- HZ-001 adds dependency-free Rust catalogue contracts and advisory policy-trace scaffolding. It records 11 Rust tests authored and 0 run, no runtime service and no durable SSDB integration, and **0/11 acceptance gates closed**.
- Its workforce allocation/lease milestone H07 remains open. This is not a qualified remote workforce service.
- Before any future adapter work, synchronize Arcum Horizon and read its `AGENTS.md`, `START-HERE.md`, `checkpoints/LATEST.md`, architecture, milestone file and H07 dependencies.

These snapshots are context only. Refresh both repositories' HEAD and checkpoints before making code decisions.

---

## 6. Required continuation sequence for Zero-Horizon

### Phase A — synchronize and recover the real Zero baseline — completed for this snapshot

1. The shared repository branch was verified at b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21 through the GitHub API. The isolated local worktree was created from that exact commit.
2. Arcum Zero Core source was imported under zero-core/ with non-squashed Git subtree history, pinned to upstream commit 8a64fd0e32a9c4b662737024da987b9be4aecc66. Its original repository remains untouched.
3. The source tree, trust boundaries and existing C APIs were recorded in docs/ARCUM-ZERO-SOURCE-INVENTORY.md.
4. The Zero/Mini Horizon boundary and process admission gap were documented in docs/ADR-0001-ZERO-MINI-HORIZON-INTEGRATION.md.
5. The current lifecycle slice is the next prerequisite. Continue on the isolated branch and verify its local status before editing. Direct SSH fetch from era was unavailable during this session (Permission denied (publickey)); do not assume the remote has changed based on the host checkout alone. The GitHub API was used to verify the shared integration branch base.

### Phase B — define and implement the Zero ↔ Mini Horizon boundary
1. Zero remains the root security authority. It owns trusted identity, arming state, protected execution admission, security policy, lifecycle and the final allow/deny decision.
2. Mini Horizon owns capability/app/provider planning and local orchestration only within the authority granted by Zero.
3. Use an explicit trusted embedding interface. Do not expose privileged authority constructors or native driver handles to app code.
4. Do not invent Auth, AMF, SSDB, ANP, HTTP, MCP, WebSocket or browser APIs. Derive contracts from checked-in source and reviewed specifications.
5. Preserve fail-closed behavior when Zero is unarmed, authority is unavailable, grants are stale/revoked, provider qualification is missing, or audit evidence cannot be recorded.
6. Implement the smallest real runtime composition slice with positive and negative tests. A README, mock adapter or copied source tree is not runtime integration.
7. Document the trust boundary and decisions in a new ADR/checkpoint. Add cross-component tests proving Zero can deny a capability operation and stale identity/authority cannot publish task results.

### Phase C — complete the app template workflow
1. Preserve V2 ownership of `templates/client-app/` and `tools/create_client_app.py`.
2. Keep Rust and Python 3.12 templates sharing the same manifest and non-secret pre-auth configuration.
3. Existing apps must preserve their verified stable app ID; do not rotate identity on regeneration.
4. Keep tenant/platform realms, identities, cookies and secrets separate. Public configuration must never contain secret values.
5. Implement and verify the actual trusted app adapter/transport and typed invocation before claiming a generated app can call capabilities. Do not fake Python transport.
6. Add a generated sample app integration test: generate → validate manifest/config → register through trusted Zero embedding → resolve compatible provider → receive only scoped bindings → execute an authorized operation → deny after revocation → clean shutdown.
7. Test two independent fixture apps sharing one eligible provider without sharing data, credentials, tasks, events, results, quotas or grants.

### Phase D — qualify providers and persistence in dependency order
1. Finish the frozen extension/provider package contract before a dynamic loader.
2. Qualify a real isolated provider process with bounded authenticated IPC, least privilege, OS limits, deadline handling, crash behavior and revocation. Staging/health is not invocation.
3. Integrate SSDB GRID only through its actual pinned/reviewed client and canonical interface. Prove restart, torn-write, restore, replay, orphan reservation and stale-generation rejection. Keep non-production fixtures explicitly labelled.
4. Wire canonical Auth/AMF decisions only after reviewing actual service contracts and credential/signing custody.
5. Keep ANP and multi-host execution gated until both ends, identity, destination authorization, lease expiry/revocation and host qualification pass.

### Phase E — keep Arcum Horizon separate and gated
1. Do not merge its source tree into Arcum Zero or Mini Horizon.
2. Do not make Mini Horizon's native host a remote workforce record or require a Horizon lease for local execution.
3. Only design the narrow remote-workforce adapter after Arcum Horizon H07, Auth, AMF and ANP interfaces are real, reviewed and qualified.
4. Distinguish Horizon's time-bounded zone workforce lease from Mini Horizon's per-task execution lease. Remote dispatch must fail closed on stale, expired, revoked, wrong-tenant or wrong-zone assignments.
5. Keep remote placement optional. Never make local app startup depend on Arcum Horizon being online.

### Phase F — Terminal V4 pilot and release gates
1. Terminal V4 is the first real app client used to validate the reusable V2 template, not a special case inside Mini Horizon.
2. Preserve Terminal's product logic, data, stable identity, Ship/device and app lifecycle. Migrate in tested slices only.
3. Follow `V2-PILOT-AND-RELEASE-ACCEPTANCE.md`: real app/resource authority, qualified actual provider and SSDB recovery environment, one authorized end-to-end operation with independent closure.
4. Do not call a unit test, local fixture, signed offline package, local compile or successful SSH install a production pilot.
5. Release requires independently installable signed artifacts, tested backup/restore, operational evidence and explicit approval.

---

## 7. Shared-work rules for Dots and the ChatGPT builder

- Both builders work against `TEST11R/zero-horizon`; GitHub is the coordination boundary. Do not assume Dots shares the `/data/zero-horizon` filesystem.
- Before each work session, fetch the branch and inspect status/log. If the remote moved, reconcile it; never overwrite concurrent work.
- Use small focused commits. Prefer one builder per file/feature slice at a time. Coordinate ownership in the commit/PR description.
- Do not force-push, reset, rewrite history, delete branches, or merge to `main` without explicit authorization.
- Do not edit the imported upstream Mini Horizon implementation merely to make it look integrated. Put Zero-specific adapters in the Zero integration layer and update upstream component code only when the platform contract genuinely requires it.
- Keep the original `arcum-zero`, `mini-horizon-v2` and `arcum-horizon` repositories untouched unless a separate explicit task requires upstream changes.
- Do not install services, enroll servers, change SSH access, arm a protected environment, deploy binaries or alter production data without explicit approval.
- Never put tokens, private keys, passwords, bearer values, secret config or user data into commits, reports, logs or checkpoints.
- Every increment must include acceptance criteria, actual files changed, exact commands, test outcomes, commit SHA, limitations and next step.
- Distinguish **designed**, **implemented**, **locally tested**, **independently qualified**, **integrated**, **deployed** and **production accepted**. Never promote a status without its evidence.

---

## 8. Immediate next assignment — complete the kernel-backed group contract

The first disposable-kernel task-storage spawn-permit proof has passed. Read
ZH-CP-005, ZH-T027 and docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md section 12
before changing the prototype. This is still an experimental proof, not
production Zero admission or group sealing.

1. Preserve integration/zero-process-lifecycle/kernel-probe/ as a standalone
   disposable-guest harness. Reproduce against the exact Oracle 1017 guest
   before changing the BPF instruction sequence. Never attach its hook on the
   ordinary era host.
2. Extend the tested creation matrix with remaining relevant clone flags,
   allocation failure, stale PIDFD and PID reuse. The basic retained-PIDFD
   lookup after exit/reaping now returns ENOENT; prove exact task_free cleanup,
   storage reclamation timing and all task_free/exit interleavings.
3. Test permit concurrency and decide/enforce the first supervisor model.
   Keep the initial production supervisor single-threaded until concurrent
   issuance and serialization have explicit verifier/runtime evidence.
4. Replace the demonstration integer with a typed record for group ID,
   generation/policy epoch, member role, lifecycle state and executable
   policy. Review identity binding and map-FD/permit custody; an arbitrary
   privileged process must not be able to self-register as the Zero supervisor.
5. Keep untracked tasks outside the protected domain and allowed to operate
   normally. Prove the Zero runtime cannot deliver protected app code, secrets,
   provider data or capability grants to an unregistered task.
6. Extend ptrace/task_kill policy to the admitted task record and handle
   thread-group leaders consistently. Qualify every existing thread or deny
   task/thread creation after ACTIVE.
7. Implement bprm_check_security for immutable measured executable content.
   The userspace prototype's opened inode and metadata are not an image digest.
8. Implement multi-member PREPARING, FROZEN, ACTIVE, DRAINING and ABORTED state
   transitions with a kernel-owned group identity. The group gate must not
   release any member until the whole group policy is installed and verified.
9. Test supervisor crash, abort, drain, partial group failure, reboot and
   recovery. Keep T-119–T-124 PARTIAL/BLOCKED/INCONCLUSIVE/exit-77 statuses
   unchanged; none is a security PASS.
10. Only after ZH-015's full exit matrix passes may protected Mini Horizon
    runtime composition begin. Arcum Horizon remains a separate standalone
    project.

No production arcum_seal_add_pid()/arcum_seal_arm() calls, broker startup,
ordinary-host BPF attachment, host policy/service change, destructive guest
test or deployment is authorized by this handoff.

## 9. Local checkpoint and milestone discipline

The top-level Zero-Horizon tracking files are now the current coordination source:

- `MILESTONES.md` — cross-project Zero-Horizon milestone register (ZH-000 onward).
- `checkpoints/LATEST.md` — current top-level project checkpoint and measurable next checkpoint.
- `checkpoints/TRYOUTS.md` — actual local test/tryout evidence, with explicit limits.
- `components/mini-horizon/ROADMAP.md` — detailed Mini Horizon component milestones only.

At the start of every builder session, read all applicable tracking files and synchronize the branch. At the end of every meaningful implementation slice, append evidence to the tryout ledger, update the latest checkpoint, and change milestone status only when its exit criteria have passed. Do not rewrite historic evidence.

Arcum Horizon remains an external standalone repository. This workspace may record its future interface dependency, but must not copy its source tree into Zero-Horizon.


---

## 10. ZH-CP-002 — source import and current continuation

### Verified source import

- Private upstream: TEST11R/arcum-zero
- Upstream branch: main
- Exact source commit: 8a64fd0e32a9c4b662737024da987b9be4aecc66
- Imported location: zero-core/
- Source tree: 383 files / 2,080,105 bytes
- Subtree merge commit: 0c5be7ba4ec50637eddc768e6d67a1c67d26ef68
- Original upstream Git history is preserved as a non-squashed subtree ancestry; the original source repository remains untouched.
- Downstream-only test harness fix: zero-core/tests/owner-remote-unlock-test.sh now forwards "$@" to the launcher so T-103 is actually tested.

### Build/test result and limitation

All 53 Arcum Zero Makefile targets cross-compiled successfully with x86_64-linux-gnu-gcc 13.3.0. The 35 portable-test binaries are included. Fourteen architecture-neutral Python/shell test invocations passed (16 PASS output records).

The development host is AArch64, while the inspected Arcum Zero source uses x86 CPUID/AES-NI implementation. Native make test-portable fails at cpuid.h; no qemu-x86_64 user-mode emulator is installed. The x86 binaries built successfully but cannot execute on this ARM64 host. Do not report the full C portable test suite as passed. No broker was started, no production arming ran, and no destructive BPF guest test was run.

### Current shared branch

- Repo: TEST11R/zero-horizon
- Branch: integration/mini-horizon-v2-import
- Read checkpoints/LATEST.md, MILESTONES.md and checkpoints/TRYOUTS.md before editing.
- The local source checkout used for import is /tmp/arcum-zero-upstream (read-only upstream remote); no upstream files were changed.
- Build outputs were removed after cross-compilation.

### Historical CP-002 continuation assignment (superseded by ZH-CP-003)

1. Fetch and verify this branch and current HEAD before editing.
2. Read docs/ARCUM-ZERO-SOURCE-INVENTORY.md, docs/ADR-0001-ZERO-MINI-HORIZON-INTEGRATION.md and the latest checkpoint.
3. Run make test-portable on a native x86-64 host or approved x86 user-mode environment. Record full evidence. Never run destructive BPF guest harnesses on the ordinary development server.
4. Review T-119 to T-124 and design a Zero-owned protected-process lifecycle before launching Mini Horizon as a protected subordinate runtime.
5. Keep Mini Horizon out of the cryptographic broker address space. Define a separate authenticated, typed app transport; do not reuse broker.sock.
6. Keep Arcum Horizon in its separate standalone repository. No source or project files from Arcum Horizon belong in zero-horizon.


---

## 11. ZH-CP-003 — isolated Zero process-lifecycle prototype

### Implementation path

- Isolated worktree: /var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6
- Branch: work/zero-lifecycle-b5a2fe6
- Local implementation commit: dfa6fc16e617394fa33a78c3b818e21a83ff3d1c (historical CP-003 commit; not pushed)
- Base commit: b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21
- New code: integration/zero-process-lifecycle/
- The shared /data/zero-horizon checkout remained untouched.
- Current local source/documentation work is not yet committed or pushed; verify git status and record the final commit SHA after commit.
- The command path used in this work session successfully performed file writes, native builds and tests inside the isolated worktree. No Fleet-specific denial result was observed in this session.

### Evidence

- Native AArch64 GCC 13.3 strict build with -Werror: seven lifecycle test scenarios passed.
- AddressSanitizer + UndefinedBehaviorSanitizer: all seven scenarios passed.
- x86-64 cross-compilation with x86_64-linux-gnu-gcc 13.3.0: passed compile-only; the resulting binary was not executed.
- Build output was cleaned.
- GCC 13.3 -fanalyzer completed without warnings and its seven-scenario binary passed.
- See checkpoints/LATEST.md, checkpoints/TRYOUTS.md (ZH-T013 through ZH-T016), and MILESTONES.md (ZH-014).

### Exact security boundary

The prototype uses pidfds and process identity snapshots, and coordinates held-child release after callbacks. The callback tests are stubs. This code is not connected to BPF LSM, production arcum_seal_add_pid() or arcum_seal_arm(). The current Zero seal path still has a single g_last_protected_pid behavior, freezes the PID map, and does not provide qualified post-arm group admission. Descendant/fork containment, trusted held-gate verification, a supervisor outside the secret-bearing broker, and root-adversary qualification remain open.

No broker start, Zero production arming, host policy change, service installation, destructive BPF test, Mini Horizon process launch or deployment was performed.

This section supersedes the earlier Immediate first assignment and Phase A source-import instructions where they conflict. The next builder should continue from the isolated lifecycle branch, verify its local Git state, and preserve the shared integration branch.


---

## 12. ZH-CP-004 — shared-gate launcher and kernel contract

### Implementation

- Worktree: /var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6
- Branch: work/zero-lifecycle-b5a2fe6
- Base: b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21
- Files: integration/zero-process-lifecycle/{include/zp_lifecycle.h,src/zp_lifecycle.c,tests/test_lifecycle.c,Makefile,README.md}
- CP-004 commits: 1b59ac16d82fbb2f220f1690344843c743e57eb4 and 1c90893e85e5c98be51c7bec9df5d40c0dccbd29 (local only; not pushed).
- New design: docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md
- Shared /data/zero-horizon checkout remains untouched.

### Verification

- 12 native AArch64 strict tests passed.
- 12 ASan/UBSan tests passed.
- GCC -fanalyzer completed with no warnings; 12 scenarios passed.
- Each direct child is waited/reaped by its retained pidfd using waitid(P_PIDFD); exit status is stored in the member record.
- x86_64-linux-gnu-gcc 13.3.0 cross-compilation passed with -Werror; binary not executed.
- Includes shared futex commit, exec inode path-replacement test, symlink rejection, exec failure, 32-member bound, inherited FD/no_new_privs/stdio checks, parent-death after exec and pidfd-based child reaping.
- Build outputs cleaned after each verification.

### Exact boundary

Callbacks are stubs. The prototype is not connected to BPF LSM or production Zero arming. It does not enforce immutable executable bytes, workload sandboxing or fork/clone descendant policy. It must run from a separate supervisor with no broker secrets. Historical T-121 through T-124 results retain their INCONCLUSIVE/VISIBLE/PARTIAL labels; see the kernel contract for the evidence summary.

No production broker startup, arming, host security-policy change, service installation, BPF guest attack test, Mini Horizon launch or deployment was performed.

This CP-004 next-gate note is historical and is superseded by ZH-CP-005.
The one-shot task_alloc/TASK_STORAGE probe has now passed in a disposable
Oracle 1017 QEMU guest (ZH-T027). Continue with the remaining ZH-015 work in
section 8 above: typed group identity, authenticated permit custody, full
task-creation coverage, task-storage lifetime, ptrace/task_kill, measured
immutable exec, atomic multi-member seal/commit and crash/reboot recovery.
Protected Mini Horizon composition remains gated until those criteria pass.


---

## 13. ZH-CP-007 — numeric PID reuse identity proof (2026-12-19)

- Worktree: /var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6
- Branch: work/zero-lifecycle-b5a2fe6
- Base: b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21
- New test: integration/zero-process-lifecycle/kernel-probe/task_storage_spawn_probe.c
- Evidence: checkpoints/TRYOUTS.md (ZH-T029), checkpoints/LATEST.md (ZH-CP-007), docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md section 13, and kernel-probe/README.md.
- Result: three fresh exact Oracle 1017 QEMU TCG boots passed numeric PID 300 retirement/reuse. Old PIDFD TASK_STORAGE lookup remained ENOENT and old pidfd signal-0 returned ESRCH; fresh PIDFD resolved the new task's marker and signal-0 succeeded. The guest pid_max was restored after the test.
- Probe binary SHA256: 2a7f3eff7321febb9c1ce4fb839861a73bc1679d1f893fc0580bb4286b42935d.
- Initramfs SHA256: 815b492ed82457a97abf2e4ef43156f87e541e19548743d4b75896649c7553af.
- Limit: this does not establish exact task-storage memory reclamation timing or every task_free/exit race. ZH-015 remains PARTIAL.
- Safety: only the disposable QEMU guest created BPF maps/programs or attached the BPF LSM hook. No production Zero arming, broker startup, host policy change, service install, Mini Horizon launch or deployment.
- Git: implementation and evidence are local only until the focused commit is made; no push has been attempted. The shared /data/zero-horizon checkout remains untouched.
- Next gate: inspect the complete diff, run the full local lifecycle test suite and final strict/static checks, commit the focused CP-007 change, then continue with task_free/exit races and typed authenticated group records. Do not close ZH-015 or begin protected Mini Horizon composition.


---

## 14. ZH-CP-008 — concurrent task-storage lookup/exit stress (2026-12-19)

- Worktree: /var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6
- Branch: work/zero-lifecycle-b5a2fe6
- Base checkpoint commit: 1280130ef0c9781280be008498c05aaf4b70a4df (ZH-CP-007, local).
- New test: kernel-probe worker created before hook attachment; receives protected child PIDFDs via SCM_RIGHTS and runs 50,000 TASK_STORAGE lookups while each child exits/reaps.
- Result: three fresh exact Oracle 1017 QEMU TCG boots, four rounds per boot, 600,000 lookups total; 3,338 marker hits, 596,662 absent results, zero wrong values, zero unexpected errors. Numeric PID 300 reuse and the prior matrix also passed in every boot.
- Probe binary SHA256: 3678f93c8c6635012a83fe543415e94ee361870c93802b095e1a1e70dd348813.
- Initramfs SHA256: 72072942486dca75d79ac486e5c0e097a44f90441945e52516bab2b1cf2bf32d.
- Evidence: checkpoints/TRYOUTS.md (ZH-T030), checkpoints/LATEST.md (ZH-CP-008), docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md section 14, kernel-probe/README.md.
- Limit: bounded stress only; exact task_free/exit interleavings, memory reclamation timing, failed-fork cleanup, authenticated authority and production integration remain open. ZH-015 remains PARTIAL.
- Safety: all BPF runtime work remained inside disposable QEMU guests. No production Zero arming, host policy changes, service install, Mini Horizon launch or deployment.
- Git: CP-008 is uncommitted; CP-007 commit remains 1280130ef0c9781280be008498c05aaf4b70a4df. No push attempted. Shared checkout remains untouched.
- Next gate: review the complete CP-008 diff, rerun strict/static checks and three fresh guest boots if any source changes, then commit. Afterward proceed to a versioned BTF task record with group ID, generation, role, lifecycle state and permit field; keep supervisor authentication and map-FD custody as separate unclosed requirements.


---

## 15. ZH-CP-009 — selected clone3 flag-combination denial matrix (2026-12-19)

- Worktree: /var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6
- Branch: work/zero-lifecycle-b5a2fe6
- Base checkpoint commit: b58e11bd5b1a519ca511f203014d022a8dcee41a (ZH-CP-008, local).
- Test change: clone3 no-flags, CLONE_VM, CLONE_FS, CLONE_FILES, CLONE_SIGHAND|CLONE_VM and CLONE_SYSVSEM variants must each be denied with EPERM by task_alloc. clone3 CLONE_PARENT must return EINVAL before the hook and is not counted as a denial.
- Result: all six hook-relevant variants and the separate CLONE_PARENT prevalidation result passed in three fresh exact Oracle 1017 QEMU TCG boots. PID 300 reuse and 600,000 concurrent lookup/exit stress calls also passed in those boots.
- Probe binary SHA256: 4feff759c474b7aab7bb08f16f41361df7ff8767467bda29d9e92dba335a22fe.
- Initramfs SHA256: f6c536548dc27f1bf4afca5f232b96535856a058f1bf0763962d755efedbba33.
- Evidence: checkpoints/TRYOUTS.md (ZH-T031), checkpoints/LATEST.md (ZH-CP-009), docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md section 15, kernel-probe/README.md.
- Limit: selected flags only; remaining clone flags, namespace/credential combinations, other task-creation entry points and allocation failure paths remain open. ZH-015 remains PARTIAL.
- Safety: all BPF runtime work remained inside disposable QEMU guests. No production Zero arming, host policy changes, service install, Mini Horizon launch or deployment.
- Git: CP-009 is uncommitted; CP-008 commit remains b58e11bd5b1a519ca511f203014d022a8dcee41a. No push attempted. Shared checkout remains untouched.
- Next gate: review and commit CP-009 after final checks. Then move to a versioned BTF task record (group ID, generation, role, lifecycle state and permit) without claiming authenticated supervisor custody or production integration.


---

## 16. ZH-CP-010 — BTF-typed task record schema (2026-12-19)

- Worktree: `/var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6`
- Branch: `work/zero-lifecycle-b5a2fe6`
- Base checkpoint commit: CP-009 `3425a72a79cbdb3edc7024ead9089eaeed3ff000`.
- Added a BTF-described 32-byte record with group ID, generation, role, lifecycle state, spawn permit and policy ID; verified TASK_STORAGE map creation and PIDFD update/lookup round-trip.
- Three fresh exact Oracle 1017 QEMU TCG boots passed typed-map test and full prior matrix; 600,000 concurrent lookup/exit calls yielded 220 marker hits, 599,780 absent results, zero wrong values/errors.
- Probe binary SHA256 `1fa135d34861aa603c4a76f25a5d69eb99151f96f1386dc82ee51fdacd9db463`; initramfs SHA256 `954f5ba35593ab85f3a507711db49f39b0b6fa94864e5cf2faeff776739f79fd`. Captures: ZH-T032 in `checkpoints/TRYOUTS.md`.
- Strict build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: typed map is separate from the active hook; active hook still uses the u32 demo value. No inherited group identity, authority custody, group seal/commit, production integration or Mini Horizon protection claim. ZH-015 remains PARTIAL.
- Next: convert the disposable hook/harness to typed records and verify inheritance/state transitions, while preserving the u32 test baseline. Then separately design authenticated supervisor and map-FD custody.
- Safety: all BPF runtime activity stayed in disposable QEMU; ordinary host untouched by BPF. Shared checkout untouched; no push, deployment or production arming.


---

## 17. ZH-CP-011 — typed task_alloc hook and record inheritance (2026-12-19)

- Worktree: `/var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6`; branch `work/zero-lifecycle-b5a2fe6`.
- Base checkpoint commit: CP-010 `4c3b8224d544909e331182cc6d43a4ff694bf5bd`.
- Added a separate typed-record sleepable BPF LSM task_alloc program. It checks supervisor role, active lifecycle state and permit=1; atomically consumes the permit at offset 24; creates a child record with inherited group ID/generation/policy ID and workload role/active state/permit=0.
- Three fresh exact Oracle 1017 QEMU TCG boots passed verifier/load/attach, child record lookup, descendant denial, post-reap ENOENT, permit consumption, denial of second spawn, re-arm and one further child. Prior legacy-u32 matrix also passed.
- 600,000 concurrent lookup/exit calls across the three boots: 242 marker, 599,758 absent, zero wrong values/errors. Probe SHA256 `86df22115ab5c40754f149304436a0fc38ccb0a873c645b850aa1c97ce54c3e5`; initramfs SHA256 `e73dc95f54c18961e9992497781fed3768a977e36f64e8fc8de9f304d7f8694e`. Captures: ZH-T033 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limits: untracked tasks allowed; map-FD holder can modify records; no authenticated supervisor, map-FD custody, concurrent permit serialization, whole-group seal/commit, measured exec, production integration or reboot recovery. ZH-015 remains PARTIAL.
- Next: test negative role/state/identity cases and concurrent permit races; design authority custody separately. No host BPF, production arming, Mini Horizon launch, push or deployment.


---

## 18. ZH-CP-012 — typed admission negative role/state/permit matrix (2026-12-19)

- Worktree: `/var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6`; branch `work/zero-lifecycle-b5a2fe6`.
- Base checkpoint commit: CP-011 `39b42f5f4f0b30ede9d4dd080569e60710e946c7`.
- Added explicit EPERM checks for workload role despite permit=1, inactive supervisor state, and active supervisor with consumed permit. Then restored valid supervisor role/state/permit and confirmed child admission still succeeds.
- Three fresh exact Oracle 1017 QEMU TCG boots passed the negative matrix and complete typed/legacy regression. 600,000 concurrent lookup/exit calls: 229 marker, 599,771 absent, zero wrong values/errors.
- Probe SHA256 `b445b5ec2e04325c0753a5ded370a642b72fdfcbeb4893113f8f285ae528b8bd`; initramfs SHA256 `50aab78475afc01786e4ed5579049cde6ba0afbbdda3f2c62e926e6b725e8ed2`. Captures: ZH-T034 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limits remain: unauthenticated map-FD updates, no trusted supervisor custody, no cross-task group permit serialization, no group seal/commit, measured exec, production integration or reboot recovery. ZH-015 remains PARTIAL.
- Next: design authority/map-FD custody and multi-task group semantics before production integration.


---

## 19. ZH-CP-013 — nonzero typed identity validation (2026-12-19)

- Worktree: `/var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6`; branch `work/zero-lifecycle-b5a2fe6`.
- Base checkpoint commit: CP-012 `299d6b06568afee41406e0be82318177ed60ced8`.
- Typed task_alloc now rejects zero group ID, generation and policy ID before role/state/permit evaluation. Each field was tested independently; restoring valid identity preserved child inheritance and permit behavior.
- Three fresh exact Oracle 1017 QEMU TCG boots passed expanded identity/role/state/permit denials and full typed/legacy matrix. 600,000 concurrent lookup/exit calls: 240 marker, 599,760 absent, zero wrong values/errors.
- Probe SHA256 `2bdce5c46516d626d780b83601d6a626d7b3e47ffc1b8d8019a363eb0664b1f5`; initramfs SHA256 `a0cab684aaaa62aad360c4ffb56e7adc1bcf1bbcaed9a18b8338997f29e6c998`. Captures: ZH-T035 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 build, GCC analyzer, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- Limit: nonzero identity is not authenticated; map-FD holders can rewrite records. No supervisor custody, group-wide seal/commit, cross-task issuance serialization, measured exec, production integration or reboot recovery. ZH-015 remains PARTIAL.


---

## 20. ZH-CP-014 — production authority and map-FD custody review (2026-12-19)

- Read-only audit of `zero-core/src/seal.c`: production uses PID-to-u8 hash plus owner-TGID map; `arcum_seal_add_pid()` is pre-arm; `g_last_protected_pid` is single-target; `arcum_seal_arm()` freezes PID, owner and sealed maps before publishing sealed state.
- Disposable typed probe uses userspace TASK_STORAGE map updates for seed/re-arm; any map-FD holder can update. These lifecycle models cannot be copied together as-is.
- Added `docs/TASK-STORAGE-AUTHORITY-CUSTODY-REVIEW.md` with candidate authority models, map flag/FD transfer/BPF syscall experiments and production hard gates.
- No production code, BPF runtime, arming or deployment changed. ADR-0001 remains PROPOSED; ZH-015 remains PARTIAL.
- Next: disposable `BPF_F_RDONLY_USER`/map-freeze/FD-custody experiments, then human review of authority model.


---

## 21. ZH-CP-015 — frozen TASK_STORAGE BPF writer experiment (2026-12-19)

- `BPF_F_RDONLY` is rejected for TASK_STORAGE on the tested Oracle 1017 kernel (EINVAL).
- A normal typed TASK_STORAGE map frozen with `BPF_MAP_FREEZE` denies user-space updates (EPERM), while a sleepable BPF LSM `task_alloc` helper still creates a child record. PIDFD lookup succeeds; post-reap lookup returns ENOENT.
- Three fresh exact Oracle 1017 QEMU TCG boots passed; 600,000 concurrent lookup/exit calls: 237 marker, 599,763 absent, zero wrong values/errors.
- Probe SHA256 `5822b0f1f28fa2937c0744f8b3db8e33a7f8f35c1f4d75f78c9fcade1d88e6a3`; initramfs SHA256 `21a6676cf48bbb88981b18ae9ccb7b4d7eef078c8ec0305d1a60f6fd8a170792`. Captures: ZH-T037 in `checkpoints/TRYOUTS.md`.
- Limit: the writer is deliberately permissive; no authenticated supervisor, group budget, BPF program-load restriction or link custody is proved. No production source changed. ZH-015 remains PARTIAL.


---

## 22. ZH-CP-016 — frozen typed supervisor admission (2026-12-19)

- Seeded the typed supervisor record before `BPF_MAP_FREEZE`; attached the actual typed task_alloc program after freeze.
- BPF hook atomically consumed the pre-seeded permit and created the inherited child record after freeze. User-space re-arm returned EPERM; subsequent parent fork denied. Child workload role denied descendants; post-reap PIDFD lookup ENOENT.
- Three fresh exact Oracle 1017 QEMU TCG boots passed. 600,000 concurrent lookup/exit calls: 242 marker, 599,758 absent, zero wrong values/errors.
- Probe SHA256 `0c0ed286637adc6e245ed1c3c98e332a72f5b72dd8a771a194a68ca0745fdc3b`; initramfs SHA256 `c77b4bd46408b54a172a8803a155809177104bdd6268f2b92af1f1b9f99350ef`. Captures: ZH-T038 in `checkpoints/TRYOUTS.md`.
- Limit: one pre-seeded permit only; no multi-child group budget, trusted re-arm, authenticated supervisor or program/link custody. ZH-015 remains PARTIAL.


---

## 23. ZH-CP-017 — frozen per-supervisor three-token budget (2026-12-19)

- Seeded a supervisor record with `spawn_permit=3` before TASK_STORAGE freeze. The typed BPF task_alloc hook uses three statically unrolled cmpxchg attempts to decrement one token.
- Three children admitted; parent budget verified 2, 1, 0. Fourth child denied. User-space re-arm after freeze EPERM. Each child inherited identity, workload role, denied descendants and returned PIDFD lookup ENOENT after reaping.
- Three fresh exact Oracle 1017 QEMU boots passed. 600,000 concurrent lookup/exit calls: 219 marker, 599,781 absent, zero wrong values/errors.
- Probe SHA256 `b3ccaa0a7bcf60ff77bf44cb1cefd61bc6cbe94f99026b92cf7cba9a95e2f57d`; initramfs SHA256 `f362e7eca15bebbb74d96deba61172fe2c7bf71d08ea90c39c07e74dd5ef2302`. Captures: ZH-T039 in `checkpoints/TRYOUTS.md`.
- Limit: per-supervisor count, not group-wide shared budget; cmpxchg contention stress and BPF program/link custody remain open. ZH-015 remains PARTIAL.


---

## 24. ZH-CP-018 — frozen shared group budget and concurrency proof (2026-12-19)

- Added a group HASH map keyed by group ID with a 16-byte value: generation u64, policy ID u32, remaining u32.
- Group-aware task_alloc validates the supervisor's group/generation/policy tuple against the frozen group record before spending; missing group, wrong generation and wrong policy deny before decrement.
- Both TASK_STORAGE and group maps are seeded then frozen. BPF uses three bounded cmpxchg attempts to decrement the shared group count and creates inherited child task records. User-space changes/replenish remain EPERM.
- Three fresh exact Oracle 1017 QEMU boots: two independent supervisors shared budget=2; a synchronized two-supervisor race against one token admitted exactly one and denied one in each run; all identity denials passed.
- 600,000 lookup/exit observations: 212 marker, 599,788 absent, zero wrong values/errors.
- Probe SHA256 `7cf0c61a5e61203dc65fb1effbab8fa82fc8621379c316719db6cf451e988e00`; initramfs SHA256 `5ea3c61dbde130f2ad75b5e7548836bcbf3ca3ed9504dc3cf96b13b971769282`. Captures: ZH-T040 in `checkpoints/TRYOUTS.md`.
- Strict build, GCC analyzer, x86-64 compile-only, ASan/UBSan BTF inspection and all 12 lifecycle tests passed.
- Limits: group identity fields are not cryptographic credentials; no N-way contention, group lifecycle/revocation, authenticated supervisor, program-load/link custody, production seal/commit, measured exec or reboot qualification. ZH-015 remains PARTIAL.


---

## 25. ZH-CP-019 — BPF command custody candidate and production source gap (2026-12-19)

- Added separate candidate `bpf_lsm_bpf` guard: owner TGID may issue BPF commands; non-owner commands are denied EPERM. Child forked after guard attach inherited map/program/link FDs and could not issue tested map lookup/update/delete/create, program load, link create/update/detach, object pin/get, BTF load, map key enumeration or map-FD-by-ID.
- Owner positive controls: BPF map create, socket-filter program load, map update and candidate LSM link create succeeded while guard attached.
- Three fresh exact Oracle 1017 QEMU TCG boots passed; 600,000 lookup/exit observations: 226 marker, 599,774 absent, zero wrong values/errors.
- Probe SHA256 `f214e7530c1cac2ef8ccb316f6457dbda152cf83a4da9b684fb7905aab184c9d`; initramfs SHA256 `3896dc902b8988bd354d552f6c74a9f269255276755e96a48a4ece93948c3165`. Captures: ZH-T041 in `checkpoints/TRYOUTS.md`.
- Strict build, GCC analyzer, x86-64 compile-only, ASan/UBSan BTF inspection and all 12 lifecycle tests passed.
- Production `build_bpf_cmd_deny()` source audit found unmatched BPF commands default to allow; at least MAP_CREATE, OBJ_PIN, BTF_LOAD and MAP_FREEZE are not explicitly denied/owner-gated. No production change made. `docs/BPF-COMMAND-CUSTODY-REVIEW.md` records exact scope and follow-up.
- Limit: candidate guard is not production parity; owner identity is TGID only; pre-existing FDs before arm/SCM_RIGHTS/procfs/pidfd_getfd remain open; owner BPF_LINK_DETACH on tested LSM link returned EOPNOTSUPP. ZH-015 remains PARTIAL.


---

## 26. ZH-CP-020 — pre-existing BPF FD holder and SCM_RIGHTS (2026-12-19)

- The non-owner holder process is forked before `bpf_lsm_bpf` candidate guard load/attach, so it already holds owner-map and data-map FDs when the guard is installed.
- After attach, parent passes the live guard link and program FDs to that pre-existing process with Unix `SOCK_SEQPACKET` + `SCM_RIGHTS`. The child is denied the tested BPF map/program/link/object/BTF/enumeration commands with EPERM. The owner confirms its last map value is unchanged.
- Three fresh exact Oracle 1017 QEMU TCG boots passed, along with all typed/group-budget/legacy tests. 600,000 concurrent lookup/exit calls: 225 marker, 599,775 absent, zero wrong values/errors.
- Probe SHA256 `d06ad15f47a4eed303e7ebf705193d2debfd971feb358c83198cdbcc2e9b4454`; initramfs SHA256 `9cc2f7c3dc19174cc0c440c37911a33cc02f7971eb2f92e5696f7c962bc43eac`. Captures: ZH-T042 in `checkpoints/TRYOUTS.md`.
- Strict build, GCC analyzer, x86-64 compile-only, ASan/UBSan BTF inspection and all 12 lifecycle tests passed.
- Limits: `/proc/<pid>/fd`, `pidfd_getfd`, pre-pinned objects, all FD duplication paths, owner TGID/thread compromise and supported-link detach remain open; production `build_bpf_cmd_deny()` command gaps remain. No production source changed. ZH-015 remains PARTIAL.


---

## 27. ZH-CP-021 — eight-supervisor/four-token group contention (2026-12-19)

- Increased group-budget cmpxchg attempts to eight statically unrolled retries (bounded, verifier-approved, fail-closed on retry exhaustion).
- Added eight independent supervisors, all seeded with same group/generation/policy and released from one shared atomic barrier against budget four. Exactly four admitted, four denied, counter zero, no overspend.
- Three fresh exact Oracle 1017 QEMU boots passed, including two-supervisor race, identity denials, pre-existing FD/SCM_RIGHTS custody and full prior matrix. 600,000 lookup/exit calls: 236 marker, 599,764 absent, zero wrong values/errors.
- Probe SHA256 `c1f52408c43b2b61a76971b0053e06dda8fb9ff7a160f63af8124de7754cbcb3`; initramfs SHA256 `b8ed55c5a63076e5b204007304a6e772e902ae494e4259b26436d7e1055fcc07`. Captures: ZH-T043 in `checkpoints/TRYOUTS.md`.
- Strict build, GCC analyzer, x86 compile-only and ASan/UBSan BTF inspection passed.
- Limit: bounded 8-supervisor/4-token test only, not an N-way soak. Higher contention may fail closed after retry exhaustion; lifecycle/revocation, multiple groups, authenticated authority and production integration remain open. ZH-015 remains PARTIAL.


---

## 28. ZH-CP-022 — exact pid_tgid binding and FD discovery/duplication (2026-12-19)

- Candidate owner map now stores complete 64-bit pid_tgid rather than TGID. Owner thread map/program/link positive controls pass; sibling pthread with same TGID is denied BPF_MAP_CREATE. Probe Makefile adds `-pthread`.
- Pre-existing non-owner successfully duplicates owner data-map, guard-link and guard-program FDs via pidfd_getfd (FDs 15/16/17 in the guest). `/proc/<owner>/fd/<link>` readlink reveals `anon_inode:bpf_link`; opening the proc path returns ENXIO. Commands through recovered FDs remain EPERM; owner map value unchanged.
- Three fresh exact Oracle 1017 QEMU boots passed plus full prior group-budget/FD-custody/lifecycle tests. 600,000 lookup/exit calls: 250 marker, 599,750 absent, zero wrong values/errors.
- Probe SHA256 `e54aeb02ea5f9bddaa609400adf250a1f0434e9eed5992ae636eb44fdbd8428b`; initramfs SHA256 `9dc0808670e1f8653f376fd1a0e19238785a4e694930245c79bcc9d8806bf44a`. Captures: ZH-T044 in `checkpoints/TRYOUTS.md`.
- Strict AArch64 static build, GCC analyzer, x86 pthread compile-only, ASan/UBSan BTF inspection and all 12 lifecycle tests passed.
- Limit: pid_tgid is not an authenticated principal. Single-thread owner death/restart/delegation, full descriptor paths, production TGID guard and command-table gaps remain open. ZH-015 remains PARTIAL.


---

## 29. ZH-CP-023 — multi-group budget isolation (2026-12-19)

The isolated lifecycle branch now includes a stronger cross-group test:
two independently funded groups each spend one token; a third zero-budget
group is denied even while an unused fourth group retains three tokens. The
probe validates each group's remaining count and generation/policy metadata,
and verifies the frozen map still rejects user-space replenish. Worker results
carry explicit identities so the parent does not infer worker identity from
nondeterministic completion order.

Three fresh exact Oracle 1017 QEMU boots passed; all reached the final probe
PASS marker. Concurrent lookup/exit observations total 600,000, with zero
wrong values and zero unexpected errors. Captures/hashes are in ZH-T045 and
`checkpoints/history/ZH-CP-023-2026-12-19.md`.

**Next engineering gates:** (1) exhaustive BPF command allow/deny coverage
against every `enum bpf_cmd` value and resolve production default-allow gaps;
(2) select and implement authenticated supervisor authority and map-FD
custody; (3) group create/membership/revoke/restart and stale-record cleanup;
(4) task_free/exit/clone/namespace lifecycle qualification; (5) measured
immutable exec and whole-group seal/commit; (6) crash/reboot fail-closed
recovery. Only after those gates may real Zero/Mini Horizon composition be
considered. No production source was modified, no upstream push occurred,
and Mini Horizon is not yet launched or protected by this prototype.


---

## 30. ZH-CP-024 — exhaustive BPF command-ID coverage (2026-12-19)

The candidate BPF custody test now iterates all 36 distinct numeric commands
in the configured UAPI `enum bpf_cmd` and requires EPERM for every command
from the pre-existing non-owner. Added a Python table/header checker to the
kernel-probe Makefile; the build now fails if the command table omits or
duplicates a distinct UAPI enum value. Three fresh exact Oracle 1017 QEMU TCG
boots passed all 36 denials and the complete prior group, descriptor and task
lifecycle probe. Evidence is in ZH-T046, with compressed guest logs and hashes
under `integration/zero-process-lifecycle/kernel-probe/results/`.

**Important limit:** this verifies the disposable deny-all candidate. The
production command hook is still unchanged and still has a default-allow path
for unmatched commands. It needs an authenticated authority design and an
explicit production command policy before it can inherit these claims.

**Next engineering gates:** design/approve authenticated supervisor and map-FD
custody; create a production owner/non-owner command policy and valid-operation
matrix for all UAPI commands; implement group creation/membership/revoke/restart
and stale-record cleanup; finish task_free/exit/clone/namespace qualification;
then measured immutable exec and whole-group seal/commit; finally crash/reboot
fail-closed recovery. Only after these gates may Zero/Mini Horizon composition
be reconsidered. No production source was changed, no upstream push occurred,
and Mini Horizon is not protected by this prototype.


---

## 31. ZH-CP-025 — production BPF command source matrix (2026-12-19)

The complete 36-command source disposition matrix is now documented in
section 10 of `docs/BPF-COMMAND-CUSTODY-REVIEW.md`: production currently has
8 explicit deny-all commands, 12 owner-TGID-only commands, and 16 unmatched
commands that reach default allow after sealing. This is a source audit only;
it does not prove each default-allow command is exploitable and is not a final
policy recommendation. `zero-core/src/seal.c` remains unchanged.

The next gate is an accepted authenticated authority model plus a reviewed
per-command production policy. The implementation must use valid command-
specific attributes and separately test legitimate owner operations,
non-owner denials, unsupported operations, link custody and FD/pin paths.
ZH-015 remains PARTIAL; Mini Horizon is not yet protected by the prototype.


---

## 32. ZH-CP-026 — native AArch64 portable regression (2026-12-19)

The isolated branch now compiles Zero Core's existing software AES path on
non-x86 architectures without including `cpuid.h` or parsing x86 AES-NI inline
assembly. CPUID detection and AES-NI key expansion/block encryption remain
compiled only on x86. On AArch64, the existing software AES implementation is
used for key expansion and block encryption.

The T-092/T-093 portable RPC test was also corrected for AArch64 glibc: the
compiled binary imported `__recv_chk`, so `--wrap=recv` did not intercept the
receive call. A fortified wrapper now forwards to the existing deterministic
mock. The focused RPC framing test, AEAD-backed volume-index integrity test,
strict `-Werror` AArch64 compile of `aead.c`, and complete `make test-portable`
suite passed on `era` (AArch64, GCC 13.3.0). `git diff --check` passed. The guarded
x86-64 AES-NI path also passed a strict cross-compile with
`x86_64-linux-gnu-gcc`; this was compile-only, not an x86 runtime test.

This is a native AArch64 portability result, not full multi-architecture
qualification: x86 runtime regression was not repeated, and other libc/compiler
combinations remain untested. No production `seal.c`, BPF policy, arming,
deployment or Mini Horizon integration changed. ZH-013 is PARTIAL; ZH-015
remains PARTIAL. See `checkpoints/history/ZH-CP-026-2026-12-19.md` and
ZH-T048 in `checkpoints/TRYOUTS.md`.


---

## 33. ZH-CP-027 — AArch64 full-build boundary (2026-12-19)

The full Zero Core target set now compiles on AArch64. The x86 KVM smoke
payload is architecture-gated and reports ENOTSUP on AArch64 rather than
executing x86 opcodes. The x86-64 ptrace/syscall-injection arming helpers are
compiled only on x86-64; non-x86 arming prerequisite stubs return ENOTSUP,
so the seal cannot proceed without existing-task blindfold and foreign BPF
link FD revocation. The x86 GPR/XMM red-team scanner builds only on x86-64
and returns exit 77 on other architectures. The run-tests platform gate now
separates x86 KVM payload qualification from AArch64.

AArch64 full `make all`, `make test-portable`, and a complete x86-64
cross-build (`make CC=x86_64-linux-gnu-gcc all`) passed. Strict `-Werror`
compilation of probe/seal/redteam, and the 12-scenario lifecycle suite under normal,
ASan/UBSan and GCC analyzer builds passed. Full `make test` is not PASS: the
unprivileged run cannot access BPF self-check; root execution passed through
the platform gate but the core-dump control was inconclusive because core
dumps route through Apport. Exact details and release restrictions are in
`docs/ARCHITECTURE-PORTABILITY.md`, CP-027 and ZH-T049.

Historical status at this checkpoint: AArch64 protected execution was still
unsupported. This was superseded by ZH-CP-031, which adds and guest-qualifies
the AArch64 arm path. ZH-013 and ZH-015 remain PARTIAL; ADR-0001 remains
PROPOSED. No ordinary-host workload was armed or deployed.


---

## 33. ZH-CP-028 — BPF command default-deny mediation and active-group revocation (2026-12-19)

Production `build_bpf_cmd_deny()` no longer lets unmatched commands fall
through to unconditional allow. Eight commands remain explicitly deny-all;
the other 28 distinct command IDs route through the existing owner-TGID map
lookup. The 49-instruction bytecode retains a reachable allow return for
unsealed operations and owner matches. A static instruction-flow checker now
computes branch targets and is run by both `make all` and `make test-portable`.

The non-production lifecycle prototype now has 13 scenarios. The new case
activates a two-member group, aborts it, verifies SIGKILL revocation and PIDFD
reaping, confirms FAILED_CLOSED, destroys it, starts a new generation, and
rejects stale references from the old generation. Native, ASan/UBSan and GCC
`-fanalyzer` runs all passed.

Full AArch64 `make all`, AArch64 `make test-portable`, strict `seal.c` compile,
and full x86-64 cross-build passed. The x86 build was compile-only.

Important: the static checker is not the kernel verifier. Production BPF
bytecode has not yet been loaded/attached in a disposable guest after CP-028;
valid-attribute owner/non-owner command tests remain required. The owner is
still identified by broker TGID, not authenticated kernel authority. The new
revocation scenario is userspace prototype evidence only. ZH-015 remains
PARTIAL; Mini Horizon protected execution remains blocked; AArch64 production
sealing remains unsupported and fail-closed. See CP-028 and ZH-T050/T051.


---

## 34. ZH-CP-029 — exact owner-thread BPF command custody (2026-12-19)

The production BPF command guard now uses a dedicated frozen 8-byte owner
`pid_tgid` map. It compares the complete value from
`bpf_get_current_pid_tgid()` rather than the TGID high word, so a sibling
thread in the same process does not inherit BPF command authority. The owner
identity is captured at `arcum_seal_init()`; `arcum_seal_arm()` checks the
calling thread still matches before revocation or arming side effects. The
separate 4-byte TGID map remains for file/bpffs and other LSM hooks.

The static command-policy checker now verifies the 8-byte map, full-width
load/compare, branch targets, default owner path, owner-match allow path,
map-freeze-before-sealed ordering and init-to-arm thread continuity. Strict
AArch64 and x86-64 `seal.c` compiles passed; full AArch64 `make all` and
`make test-portable` passed; full x86-64 cross-build passed compile-only.

The production bytecode has not been loaded/attached in a disposable guest
after this change. ZH-T044's exact-pid_tgid candidate runtime result is
analogous, not production verifier evidence. Valid-attribute owner/non-owner
tests and authenticated supervisor authority remain open. ZH-015 remains
PARTIAL at CP-029; AArch64 production sealing was still unsupported at that
checkpoint. This was superseded by CP-031's three-boot AArch64 full-arm guest
qualification.


---

## 35. ZH-CP-030 — production BPF verifier and command matrix (2026-12-19)

The production BTF reader now traverses anonymous struct/union members,
allowing it to resolve the `struct file` and `struct dentry` path/name offsets
on the exact Oracle 1017 BTF. `build_getattr_deny()` had two early branches
that jumped to `EXIT` while R0 still held an untrusted map value; both now
land on the explicit `R0=0` allow return. The production `arcum_seal_selfcheck()`
checks BTF offsets and the ptrace/kill branch targets.

A static guest test now links the real production `seal.c` builders. Three
fresh exact Oracle 1017 AArch64 QEMU TCG boots passed full production
`arcum_seal_init()` with all 13 LSM links loaded and pinned. The 36 distinct
BPF command values were tested: all 36 return EPERM to a non-owner; the 8
explicit deny-all commands also deny the owner; the remaining 28 reach the
owner-mediated command path. Valid-attribute owner/non-owner checks cover map
create, lookup, next-key, freeze, object pin and object get. Same-TGID sibling
thread BPF map creation is denied.

The reproducible guest runner is
`zero-core/scripts/run-production-bpf-guest.sh`; compressed serial evidence is
under `zero-core/tests/results/`. This is production-bytecode verifier/runtime
evidence inside a disposable guest, not ordinary-host arming or hostile
hypervisor/root proof.

## 36. ZH-CP-031 — AArch64 full arm, foreign FD revocation and shutdown policy
(2026-12-19)

Implemented the AArch64 ptrace/syscall-injection counterpart using
`PTRACE_GETREGSET`/`PTRACE_SETREGSET`, `NT_PRSTATUS`, `svc #0; brk #0`, and
remote `prctl(PR_SET_NO_NEW_PRIVS)` followed by `PR_SET_SECCOMP`. The AArch64
seccomp filter hides `pidfd_open`/`pidfd_getfd` and signal-0 probes for
`kill`, `tkill`, `tgkill` and `pidfd_send_signal`. Foreign BPF link discovery
accepts both `anon_inode:bpf_link` and `anon_inode:bpf-link`.

The production task-kill BPF program now authorizes only the exact owner
thread to send SIGTERM or SIGKILL to protected workers; non-owner signals and
other owner signals are denied. The guest arm test creates a protected child
and a separate foreign holder before arm. The foreign holder inherits all 13
production BPF link FDs and a data-map FD. The arm path remotely closes all
13 link FDs, blindfolds three existing tasks, freezes map state and publishes
`sealed=1`. After arm, pidfd_open, pidfd_getfd using a pre-arm pidfd and
`kill(pid,0)` return ESRCH. The foreign holder's valid map create/lookup and
object pin/get calls return EPERM; owner map lookup/object get/map create
remain allowed. Non-owner SIGTERM and owner SIGUSR1 are denied; owner SIGTERM
and SIGKILL succeed.

The full arm test passed three fresh exact Oracle 1017 AArch64 QEMU TCG boots,
with no kernel panic, BUG or workqueue warning. `make all` and `make
test-portable` passed natively on AArch64; `make
CC=x86_64-linux-gnu-gcc all` passed compile-only. Native x86-64 runtime is
still required. ZH-015 remains PARTIAL: authenticated supervisor authority,
full group admission/commit/revocation, measured immutable exec, remaining
task/clone lifetime cases, crash/reboot recovery and independent security
review remain open. Mini Horizon protected launch remains blocked.
