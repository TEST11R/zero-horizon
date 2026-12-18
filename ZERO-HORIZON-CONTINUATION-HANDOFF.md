# ZERO-HORIZON — CONTINUATION HANDOFF

**Prepared:** 2026-12-18
**Workspace:** `/data/zero-horizon`
**Repository:** `TEST11R/zero-horizon`
**Current branch:** `integration/mini-horizon-v2-import`
**ZH-CP-002 publication commit:** `bf267593eb4e1981089db4d71082cbfa296fd362`

**Latest checkpoint:** ZH-CP-002 in checkpoints/LATEST.md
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

## 2. What is physically present in the new workspace

The checkout at `/data/zero-horizon` was verified as follows:

- Branch: `integration/mini-horizon-v2-import`
- HEAD: `85ec738695400e6f104665637fc0cbc2803076f0`
- Upstream tracking branch: `origin/integration/mini-horizon-v2-import`
- Mini Horizon files under `components/mini-horizon/`: 291 tracked files
- Total tracked files at that checkpoint: 292
- Git worktree was clean before this handoff file was created.
- The Mini Horizon import is a Git subtree-style merge. Its original source commit is an ancestor in this repository's history.
- The original `mini-horizon-v2` repository has not been modified by this import.

**Critical reality check:** this new repository currently contains the root `README.md` and `components/mini-horizon/`. It does NOT yet contain the Arcum Zero Core source tree. The root README describes the intended architecture; that description is not evidence that Mini Horizon is already running inside Zero Core.

The Arcum Zero source repo is accessible through the connected GitHub account, but it has not been checked out into `/data/zero-horizon`. The previous local checkout `/data/gpt-zero/zero-horizon` is the older copy; use `/data/zero-horizon` as the new workspace.

The attempted Fleet Gateway enrollment command was inspected but not executed. Do not assume that enrollment or remote Gateway access was established.

---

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

### Phase A — synchronize and recover the real Zero baseline
1. Inspect `git status`, branch, remotes and current HEAD in `/data/zero-horizon`. Fetch before editing. Preserve all work from Dots or another builder.
2. Read this handoff and the Mini Horizon documents listed above.
3. Synchronize `TEST11R/arcum-zero` `main` and inspect the actual source, architecture, threat model, arming sequence, host-trust gates, tests, checkpoints and tryouts.
4. Establish a provenance-preserving import/integration plan for Arcum Zero Core into this unified repository. Choose the path only after inspecting the actual tree; preserve source history and keep the original source repository untouched. Do not replace existing Zero code with the Mini Horizon README or a placeholder.
5. Compare the current Zero security interfaces with Mini Horizon's actual Rust embedding interfaces. Record mismatches and unresolved assumptions before writing adapters.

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

## 8. Immediate first assignment

**Do not start by adding another architecture-only document or rewriting the Mini Horizon roadmap.**

First synchronize and inspect the current Arcum Zero source. Then:

1. Produce a concise source-tree and interface inventory of Arcum Zero Core.
2. Map each relevant Zero authority/lifecycle/security interface to the Mini Horizon V2 embedding boundary.
3. Identify the exact files and smallest real integration slice.
4. Implement that slice with fail-closed positive/negative tests.
5. Run the current Mini Horizon check suite plus the new Zero integration tests.
6. Record a new Zero-Horizon checkpoint with actual evidence and commit it.

If a dependency is blocked, continue independent safe work and state the exact blocker. Do not claim the full integration is complete because the import, template or local test suite passes.

**North-star outcome:** Arcum Zero remains the protected execution/security platform; Mini Horizon V2 becomes its embedded local capability and application runtime; the V2-owned app template lets independent applications begin from a common starter; Arcum Horizon remains a separate standalone remote-workforce application connected only through future qualified interfaces.


---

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

### Next assignment for Dots and the ChatGPT builder

1. Fetch and verify this branch and current HEAD before editing.
2. Read docs/ARCUM-ZERO-SOURCE-INVENTORY.md, docs/ADR-0001-ZERO-MINI-HORIZON-INTEGRATION.md and the latest checkpoint.
3. Run make test-portable on a native x86-64 host or approved x86 user-mode environment. Record full evidence. Never run destructive BPF guest harnesses on the ordinary development server.
4. Review T-119 to T-124 and design a Zero-owned protected-process lifecycle before launching Mini Horizon as a protected subordinate runtime.
5. Keep Mini Horizon out of the cryptographic broker address space. Define a separate authenticated, typed app transport; do not reuse broker.sock.
6. Keep Arcum Horizon in its separate standalone repository. No source or project files from Arcum Horizon belong in zero-horizon.
