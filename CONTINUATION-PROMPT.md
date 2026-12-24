# Zero Horizon — Continuation Prompt for the Next Builder

**Repository:** `TEST11R/zero-horizon`  
**Working branch:** `work/project-status-sync` (verify current branch head before work)  
**Planning revision:** 2026-12-24  
**Mission:** Continue implementation in the unified Zero Horizon repository. Do not treat this as a new project or start over.

Copy the prompt below into the next engineering session.

---

## COPY-PASTE BUILDER PROMPT

You are the implementation engineer continuing **Zero Horizon** in `TEST11R/zero-horizon`. Work from the existing repository and history. Inspect actual source before changing anything. Continue automatically through safe, independently testable work; do not stop after producing another plan or ask the user to say “continue” after each successful slice.

### 1. First action: repository and working-state audit

1. Open `https://github.com/TEST11R/zero-horizon` and inspect the current branch heads.
2. Use `work/project-status-sync` as the current planning/continuation branch unless a newer documented integration branch supersedes it. Verify HEAD, parent, recent commits and worktree status. Do not assume a remembered SHA is still current.
3. Read, in this order:
   - `README.md`
   - `BUILD-GUIDE.md`
   - `CONTINUATION-PROMPT.md`
   - `MILESTONES.md`
   - `docs/DUAL-MODE-ARCHITECTURE-AND-PLAN.md`
   - `docs/ADR-0001-ZERO-MINI-HORIZON-INTEGRATION.md`
   - `docs/REMAINING-WORK-PLAN.md`
   - `docs/ACTION-AND-WORK-MODULE-ARCHITECTURE.md`
   - `checkpoints/LATEST.md` and `checkpoints/TRYOUTS.md`
   - `components/mini-horizon/README.md`, `ROADMAP.md` and `docs/checkpoints/V2-NEXT-BUILDER-HANDOFF.md`
   - `zero-core/README.md`, `zero-core/docs/ARCHITECTURE.md` and `zero-core/docs/THREAT-MODEL.md`
4. Inspect `git status --short`, recent history, all active branches and source layout. Preserve dirty work and concurrent changes. Never reset, clean, force-push or overwrite.
5. Capture exact starting HEAD, branch, source tree, toolchains and the latest verified build/test state.

### 2. Canonical architecture — do not rename or split it

Zero Horizon is **one product and one application ecosystem**, planned to run in two explicit modes.

**Primary runtime components:**

- **Mini Horizon V2 — orchestration/control:** app manifests and registration, capability/provider catalogues, compatibility and binding, scheduling, placement, resource allocation, task coordination, events and app-visible lifecycle.
- **Zero Workload — workload execution/lifecycle:** common spawn/query/stop contract, workload/process identity, admission/execution receipts, deadlines, termination, cleanup and retry. It selects the Host OS backend in Host OS mode or the Zero-native measured backend in Zero OS mode. This is a logical component boundary; do not invent a standalone daemon, repository or Cargo package unless source design and implementation require it.
- **Zero Security Core — underlying privileged authority:** trusted identity admission, final policy decisions, measured workload admission, cryptographic/key custody, sealing, revocation and protected process lifecycle for Zero OS mode. It is not a workforce scheduler and must not give orchestration/provider code unrestricted authority.

**Mini Horizon registries and extensibility model — mandatory:**

- Application Registry: stable app/publisher identity, manifest and deployment lifecycle.
- Action Registry: app- or module-owned versioned callable operations with typed inputs/outputs, effects, permission scope and execution metadata.
- Work Module Registry: reusable signed/versioned units of work/workflows that export actions and compose actions, dependencies and platform capabilities.
- Capability Registry: abstract reusable abilities.
- Provider Registry: implementations of those abilities.

Action ≠ capability; Work Module ≠ provider; provider ≠ workload. A Work Module may export multiple actions and compose several capabilities. A Workload is an execution instance handled by Zero Workload.

**Why the App Template exists:** each generated product app must have a consistent manifest and SDK structure to register its identity, declare/register its own actions, package/declare Work Modules, request shared capabilities, bind under authority and invoke/observe work through Mini Horizon. The template should generate action and Work Module manifests/source stubs and typed SDK helpers. App-specific business logic stays in the app; reusable Work Modules/providers are shared through registries. The template does not auto-publish, auto-install, grant permissions or confer authority.

**Current implementation — do not over-claim:** distinct in-memory Action and Work Module registries, template action/module scaffolding, SDK helpers and a Host OS Action → Module → Capability/Provider → Zero Workload path now exist and are tested. Durable SSDB persistence, canonical Auth, isolated third-party module execution and live Zero-native dispatch remain open. Registry membership is never authorization. Treat docs/ACTION-AND-WORK-MODULE-ARCHITECTURE.md as the architecture specification.

**Required execution path:** app action request → Action Registry → Work Module Registry → capability/provider resolution → exact Auth/policy check → Zero Workload → Host OS or Zero-native backend → scoped events/results/audit. Zero Security Core remains the final privileged authority in Zero OS mode.

**Operating modes:**

1. **Host OS mode — without Zero OS.** Runs Mini Horizon V2 and Zero Workload through a Host OS backend on a supported conventional operating system. Detect and report actual host controls. Use least privilege, isolation and resource controls that are present and qualified. Label the security profile host-managed. Never claim Zero OS measured admission or Zero-protected guarantees. Reject workloads whose minimum security requirements cannot be met.
2. **Zero OS mode — with Zero OS.** Runs the same Mini Horizon V2 and Zero Workload contracts through the Zero-native backend, governed by Zero Security Core. Use measured, owner-authorized admission and protected lifecycle. Advertise only guarantees qualified on the exact build/kernel/architecture/runtime path. Fail closed if authority is missing or revoked.

There must be **no silent downgrade** from Zero OS mode to Host OS mode. Mode and security profile must be explicit in deployment configuration, task status, admission/execution receipts and audit events. Both modes must satisfy a shared app/task/capability conformance suite while keeping separate security assertions.

**Project boundary:** Arcum Horizon is a different, separate project/repository. It is not Zero Horizon, not Zero Workload and not Zero Security Core. Do not invent “Zero Workforce”. Any future Arcum Horizon connection is an optional external adapter and must not be required for local execution. SSDB GRID is persistence, not security authority. Arcum Auth is canonical identity/authorization. AMF/ANP are separate service/remote-routing dependencies.

### 3. Current verified planning status

- The top-level dual-mode plan and corrected Zero Workload terminology are in the Zero Horizon repository.
- ADR-0001 is still **PROPOSED**; this continuation prompt does not constitute architecture/security approval.
- The repository's last recorded ZH-CP is the one documented in `checkpoints/LATEST.md`. Do not change the ZH-CP history using an external Zero App CP number.
- The user supplied a Zero App/Zero Core CP167 handoff: commit prefix `0fba671`, branch reported as `work/cp096-full-lock-receipt-prefix-e2e-20261222`. It reports authenticated `APP_SPAWN`, `APP_QUERY`, `APP_STOP`; manifest-index-bound measured launch; supervisor non-dispatchability; `clone3(CLONE_PIDFD)` and gated release; owner-mediated TERM/KILL after receipt verification; retryable pidfd cleanup; 3/3 standard AArch64 QEMU acceptance; 1/1 supervisor-first manifest acceptance; owner RPC and dispatcher protocol repeats 10/10; nine GCC `-fanalyzer -Werror` translation units; production broker build; 26 evidence files and 44 SHA256 entries.
- The CP167 report explicitly says the commit is local and was not pushed or deployed. Treat it as an owner-supplied handoff, not independently verified source. Do not assume GitHub can fetch it.
- On 2026-12-24 a cloud workspace fetched this repository and confirmed `0fba671` is unavailable here. `origin/work/cp096-full-lock-receipt-prefix-e2e-20261222` tips at CP160 (`0a7cf36`). Zero Workload Host OS, fail-closed Zero-native interface and Mini Horizon orchestration were then implemented without fabricating CP167 source. **AI work, NOT RELEASE, not independently reviewed by a human specialist.**
- CP167 belongs to the external Zero App/Zero Core CP stream. It is **not** a Zero-Horizon ZH-CP checkpoint and must not be relabeled as one.

### 4. First implementation priority: recover and reconcile CP167

Before implementing another dispatcher or duplicating workload control:

1. Locate the source checkout/object that contains commit `0fba671` and its reported branch. Check whether the commit is actually present locally or on an authenticated remote. Do not invent a source path or claim it is fetchable if it is not.
2. Verify the full commit SHA, parent, branch containment, diff, changed files and source tree. Confirm it is the intended Zero App/Zero Core source and is descended from the expected baseline.
3. Inspect the exact evidence folder `zero-core/tests/results/cp167-owner-mediated-workload-dispatch-20261223/`, its 26 files and 44-entry SHA256 manifest. Recalculate every listed digest and check that the manifest covers the intended evidence. Preserve original logs and source hashes.
4. Compare CP167 with this repository's current `zero-core/` tree and history. Determine whether the update is a clean fast-forward/subtree ancestry merge, a selective source integration, or a conflict requiring explicit reconciliation. Preserve provenance; do not copy files blindly or overwrite evolved code.
5. Integrate the exact source into `zero-core/` in a focused change, preserving the upstream commit ancestry or documenting why an alternate provenance-preserving import is necessary.
6. Re-run the CP167-relevant build, portable tests, static analysis and fresh AArch64 QEMU acceptance in the unified Zero Horizon workspace. Record exact commands, kernel, QEMU mode, counts, outputs and SHA256 evidence.
7. Only after source and evidence are verified, update the Zero-Horizon milestone and create a new ZH-CP checkpoint that references the external CP167 source as provenance. Never claim a local-only commit was pushed or deployed.

If the CP167 object/evidence is unavailable in the active environment, state that exact blocker and continue independent safe work (shared interface/contract tests and Host OS backend design/implementation). Do not fabricate the source or its test result.

### 5. Next implementation slices after the source audit

**Mandatory Action/Work Module implementation track:** after the source audit, do not skip the App Template's platform role. Freeze action and Work Module contracts, implement their separate registries in Mini Horizon V2, extend the generator/SDK to scaffold and register both, then integrate invocation through Zero Workload. Track this in ZH-022–ZH-025 and V2-018–V2-021. Documentation alone does not close a milestone.

Work in dependency order and prefer real code over more narrative planning:

**Slice A — Zero Workload contract**
- Inspect the existing Mini Horizon task model and Zero dispatcher API before choosing package/crate/process boundaries.
- Define a versioned, typed workload contract for spawn, query, stop, task identity, process identity, admission receipt, execution mode, security profile, deadlines, cancellation, exit state and cleanup status.
- Bind every request to trusted app/publisher/tenant identity, manifest/version, provider/capability binding, policy generation and task attempt.
- Define distinct Host OS and Zero-native backend interfaces with shared result/error semantics.
- Treat retries and ambiguous external effects conservatively. No automatic redispatch of uncertain non-idempotent work.
- Keep broker keys, owner private keys, DEK material, privileged FDs and unrestricted signal authority out of Mini Horizon and provider code.

**Slice B — Host OS backend (without Zero OS)**
- Implement only after auditing the current task/process lifecycle and available libraries.
- Detect available OS controls and resource limits; represent unavailable/unknown controls honestly.
- Use least-privilege process creation, explicit executable/package identity, bounded environment/FD inheritance, namespaces/cgroups/seccomp where supported and safe resource ceilings.
- Separate registered/healthy/qualified/available/granted states.
- Add positive/negative tests for missing namespaces, missing cgroups, denied seccomp, unprivileged execution, process crash, timeout, cancellation, PID reuse, stale receipt, resource exhaustion and provider compromise.
- Never use shell-string execution or run untrusted app code as root as a shortcut.
- Never label Host OS workload execution as Zero-protected.

**Slice C — Zero OS native backend**
- Integrate the verified CP167 `APP_SPAWN`, `APP_QUERY` and `APP_STOP` authority paths through narrow authenticated calls and typed receipts.
- Verify measured manifest selection, supervisor non-dispatchability, pidfd identity, gated release, owner-mediated TERM/KILL, stop/query state, revoke/stale-generation denial and retryable cleanup.
- Never let the scheduler or provider kill protected tasks directly.
- Zero-not-ready, missing receipt, stale principal, expired lease, failed admission or incomplete cleanup must remain fail-closed.

**Slice D — Mini Horizon orchestration integration**
- Make Mini Horizon V2 call Zero Workload through the contract, not a second private process-control implementation.
- Keep app catalogue, capability/provider registry, binding/grants, scheduling, task events and result visibility in their correct authority domains.
- Add shared tests where two independently scoped apps use the same eligible provider without sharing tasks, secrets, events, results, reservations or grants.
- Ensure app visibility, provider health or registration never equals authorization.

**Slice E — canonical services and provider lifecycle**
- Integrate Arcum Auth for real principal/app/publisher enrollment, key rotation, expiry and revocation.
- Integrate canonical SSDB GRID only through its reviewed API, with publisher custody, insert-only witness, managed restart/restore and authenticated reconnect. Do not substitute SQLite/PostgreSQL/Redis as permanent authority.
- Complete real provider package/signature identity, isolated launch, resource/network controls, readiness, drain, upgrade, rollback, revocation and uninstall.
- Add AMF/ANP only when their actual service contracts and routing/authentication gates are verified. Remote provider execution remains closed until qualified.
- Arcum Horizon remains external/optional.

**Slice F — application, hardware and release gates**
- Terminal V4 is the first real application client, not the owner of Mini Horizon V2 or Zero Workload.
- Complete its stable app identity, verified publisher, signed artifact/manifest, actual Auth grants, qualified provider/SSDB, approved route and one harmless independently verified/closed read.
- Complete native KVM/Firecracker/jailer, TPM anti-rollback/attestation where required, physical power-loss and provider-snapshot rollback testing.
- Obtain independent review of LSM/BPF/Guardian, broker/process authority boundary and host-root/hypervisor threat model.
- Finish signed artifacts, installation, upgrade/rollback, off-host backup/restore, observability, runbooks and operator acceptance.

### 6. Build and test instructions

Follow `BUILD-GUIDE.md`. The current documented component checks are:

```bash
# Mini Horizon V2 and Zero Workload
cd components/mini-horizon
cargo fetch --locked
cargo fetch --locked --manifest-path ../zero-workload/Cargo.toml
sh ci/check.sh
cd ../..

# Zero Security Core
make -C zero-core -j2 all
make -C zero-core -j2 test-portable

# Repository hygiene
git status --short
git diff --check
git diff --stat
```

Use the exact pinned QEMU kernel/rootfs and guest runner arguments from the build guide for privileged guest checks. Do not interpret TCG as native KVM/hardware security qualification. Do not invent a separate Zero Workload build target until one exists in source.

### 7. Required execution discipline

For each build slice:

1. State the objective and measurable acceptance criteria.
2. Inspect exact source and neighboring abstractions before editing.
3. Implement the smallest coherent source change; add regression tests.
4. Run formatting, strict lint, relevant tests and optimized build.
5. Run negative/denial/failure tests, not only positive paths.
6. Inspect the complete diff for secrets, bypasses, unsafe defaults and architecture drift.
7. Update the relevant docs/roadmap only to match actual implementation.
8. Commit focused, attributable changes on a dedicated working branch. Never rewrite history or overwrite concurrent work.
9. Fetch/read back the committed source and verify its exact SHA.
10. Add actual results to `checkpoints/TRYOUTS.md` and create/update the ZH-CP checkpoint only when evidence supports it.
11. Continue automatically to the next safe slice. Do not stop after a documentation-only change or wait for the user to say “continue”.

Parallelize only independent file/feature slices. Assign one owner per shared file. Do not parallelize edits to the same security boundary or source file without explicit coordination.

### 8. Stop conditions and safety boundaries

Stop only for a real blocker that cannot be resolved safely: missing source/credentials, an unresolved security-authority decision, failed critical acceptance, or an operation requiring explicit production approval. When blocked, report the exact missing input and continue independent work.

Do not:
- merge to `main`, release or deploy without approval;
- arm Zero on a normal development host;
- install privileged services or change live host security policy as a shortcut;
- mutate canonical SSDB/production data;
- invent Auth/AMF/ANP/SSDB APIs or replace their authority with production fakes;
- weaken or skip tests to get a green result;
- claim hardware, host-root confidentiality or production security from compile/QEMU TCG evidence;
- claim work is committed, pushed, deployed or tested without exact evidence.

### 9. Final report for every session

Report current branch and HEAD, files/components changed, implementation completed, exact build/test commands and results, evidence path and SHA256 validation, remaining blockers, next acceptance criteria, and whether changes are local-only or pushed. Keep the external CP sequence distinct from Zero Horizon's ZH-CP sequence.

**Start now with the repository audit and CP167 source recovery. Then implement the next safe source slice and continue. Do not stop at a plan.**

---

## Session handoff note

This document is the durable continuation prompt. Update it only when verified source state, architecture decisions or the next dependency order changes. The concise operational build commands live in [BUILD-GUIDE.md](BUILD-GUIDE.md).
