# Zero Horizon — Action / Work Module Completion Audit

**Date:** 2026-12-25  
**Audited base:** `work/project-status-sync` at `1e4541cea6851cf15f0f4e9b5482d100dd8732d6`  
**Audit branch:** `work/action-module-platform-completion`  
**Scope:** Mini Horizon V2 action registry, Work Module registry, generated app template, invocation path and Zero Workload boundary.

> This is a source-tree audit, not a test run, production qualification or claim that the implementation is complete. The branch was inspected through GitHub source reads. No live host, VPS, QEMU guest, SSDB service or production runtime was modified.

## 1. Corrected baseline

The audited source already contains the architecture that an earlier status-only summary failed to mention. Do not recreate these components:

- `components/mini-horizon/src/action_registry.rs`: distinct bounded in-memory Action Registry with versioned descriptors, owner/publisher metadata, typed schema references, permission/effect declarations, visibility, lifecycle transitions, revision fencing and audit events.
- `components/mini-horizon/src/work_module_registry.rs`: distinct in-memory Work Module Registry with package metadata, publisher signature-verifier boundary, exported actions, dependencies, workflow steps, tenant/resource scope, modes/platforms, isolation declaration, lifecycle, generation and quarantine states.
- `components/mini-horizon/src/invocation.rs`: action invocation and grant-authority boundary.
- `components/mini-horizon/tests/action_registry.rs` and `tests/action_module_pipeline.rs`: registry and integrated fixture coverage.
- `components/mini-horizon/src/app_install.rs`: manifest-driven install path that reads app, action and module catalogues and registers them over local IPC.
- `components/mini-horizon/templates/client-app/`: Rust/Python client scaffolds, action/module catalogues, example action/module source and contract-test templates.
- `components/mini-horizon/tools/create_client_app.py`: template generator.
- `components/zero-workload/`: shared workload contract and Host OS / Zero-native backend boundary.

The architecture is therefore not “just an installer.” It already has the core registry concepts and an Action → Work Module → capability/provider → grant re-check → Zero Workload composition path in source.

## 2. What the source proves — and what it does not

| Area | Source evidence | Audit conclusion |
|---|---|---|
| Action Registry | `action_registry.rs`, `tests/action_registry.rs` | In-memory implementation exists. Source presence is not proof of durable, canonical registry service. |
| Work Module Registry | `work_module_registry.rs` | In-memory descriptor/package lifecycle exists. The verifier is an embedding boundary; it does not by itself establish trusted production publisher custody. |
| Invocation | `invocation.rs`, `tests/action_module_pipeline.rs` | Integrated fixture path exists. Fixture authority is not production Auth/AMF. |
| App templates | `templates/client-app/`, generator and tests | Rust/Python scaffolding and action/module catalogues exist. Generated scaffold is not a fully qualified app runtime. |
| App installation | `app_install.rs`, CLI | Local IPC-driven catalogue registration exists. It must not be conflated with signed release governance, isolated launch, managed service provisioning or rollback. |
| Workload | `components/zero-workload/` | Common backend boundary exists. Host OS execution does not inherit Zero OS guarantees. Zero-native must remain fail-closed when authority is absent or unqualified. |
| Persistence | roadmap and remaining-work plan | Durable canonical SSDB GRID registry/task/audit custody and recovery remain open. |
| Security governance | architecture and roadmap | Canonical Auth/AMF grants, publisher enrollment, independently reviewed wire contracts and revocation propagation remain open. |
| Module execution | module isolation metadata and provider/package components | Descriptor registration and package verification are not equivalent to a qualified isolated third-party module process, supervision, resource enforcement and upgrade/rollback. |
| Deployment | installer and runtime source | Bare-VPS installation is not proof of the full app install → readiness → invocation → revoke → rollback acceptance flow. |

## 3. Required completion work (do not duplicate existing code)

### A. Freeze contracts and provenance
1. Freeze canonical serialization and version negotiation for app, action, module, grant, workload, event and result envelopes.
2. Bind every action/module record to authenticated tenant, app, publisher, immutable artifact digest, manifest revision and deployment generation.
3. Ensure every state-changing registry operation receives a trusted actor/authority context; caller-supplied publisher strings are not authentication.
4. Define compatibility, deprecation, revocation, migration, idempotency and partial workflow semantics.
5. Add golden wire vectors, malformed-input tests and cross-version compatibility tests.

### B. Replace in-memory-only production authority with canonical durable state
1. Define the reviewed SSDB GRID schema and adapter against the actual pinned SSDB client/API; do not invent a parallel database abstraction or silently substitute SQLite.
2. Persist app/action/module records, revisions, generations, package references, approval decisions, grants, audit sequence and lifecycle transitions.
3. Make writes atomic or explicitly recoverable; use compare-and-swap revision/generation fencing and idempotency keys.
4. Prove restart, torn-write, duplicate replay, crash between state and audit writes, stale writer, restore, rollback and anti-rollback behavior.
5. Keep fixtures and local file-backed adapters explicitly non-production.

### C. Complete authenticated governance
1. Integrate real Arcum Auth publisher/app enrollment and identity proof; do not use fixture authorities in production.
2. Integrate canonical AMF authorization for exact tenant/app/action/module/operation/resource/effect/version scope.
3. Separate registration, publication, review, signature verification, qualification, enablement and invocation authorization.
4. Require independent approval for publication/enablement where policy requires it; no self-approval or self-grant.
5. Propagate revocation and prove stale grants/generations cannot publish results or continue new work.

### D. Complete module package execution lifecycle
1. Define immutable package format, digest/signature envelope, signer rotation/revocation and reproducible build evidence.
2. Stage and verify package bytes without executing them.
3. Launch untrusted modules only through a qualified isolated-process execution class; do not load arbitrary publisher code in Mini Horizon core or Zero's broker.
4. Implement authenticated bounded IPC, readiness, health, deadlines, quotas, crash containment, drain, stop, revoke, upgrade and rollback.
5. Prove module replacement/upgrade without rebuilding Mini Horizon core, including recovery from interrupted transitions.

### E. Complete generated-app acceptance
A clean generated app must:
1. retain stable app identity on regeneration;
2. validate manifest, action/module descriptors and package digests;
3. enroll through the real authority;
4. register an app-owned action and a reusable Work Module;
5. resolve an eligible provider and exact capability binding;
6. invoke through the SDK and Zero Workload with an idempotency key;
7. observe scoped events/results and cancellation;
8. deny after grant revocation or generation change;
9. shut down cleanly and recover without cross-app leakage.

Repeat with two independently enrolled apps sharing one eligible module/provider. Prove no sharing of credentials, grants, task state, events, outputs, quotas or audit ownership.

### F. Qualify both execution modes independently
- Host OS mode must report its actual host security profile and controls. It must not claim Zero-protected semantics.
- Zero OS mode must use Zero-native measured admission and must fail closed without fallback to Host OS.
- Run live QEMU/hardware/kernel qualification on the selected Zero OS image; source-level harness tests are not a guest boot.
- Keep provider/module isolation qualification separate from Zero Core admission qualification.

## 4. Implementation order and checkpoint gates

| Gate | Deliverable | Exit evidence |
|---|---|---|
| ZH-ACT-01 | Contract freeze | Reviewed schemas, canonical encodings, golden vectors, compatibility tests |
| ZH-ACT-02 | Durable registry adapter | SSDB GRID persistence, CAS/revision fences, crash/replay/restart evidence |
| ZH-ACT-03 | Auth/AMF governance | Real enrollment, exact grants, approval and revocation integration tests |
| ZH-ACT-04 | Isolated module runtime | Signed package staging, authenticated IPC, process supervision and rollback tests |
| ZH-ACT-05 | Generated app end-to-end | Fresh generated app completes register → resolve → invoke → observe → revoke → deny |
| ZH-ACT-06 | Two-app isolation | Shared module/provider with strict tenant/app/task/result isolation |
| ZH-ACT-07 | Dual-mode qualification | Host OS profile evidence and separate Zero OS live measured-admission evidence |
| ZH-ACT-08 | VPS/release qualification | Clean bare-VPS install, upgrade, backup, restore, rollback and signed release evidence |

No gate is PASS merely because its documentation exists or a fixture test passes. Record exact commit, command, environment, result and evidence path for each gate.

## 5. Boundaries

- This work belongs in `TEST11R/zero-horizon`; Zero Horizon remains distinct from Arcum Horizon.
- Keep external CP and repository-local ZH-CP namespaces separate.
- Do not merge to `main` or alter `work/project-status-sync` as part of this audit.
- Do not deploy, install privileged components, arm Zero Core, mutate canonical SSDB data or restart live services without a separately approved deployment plan.
- Do not describe the platform as production-ready or protected until the corresponding external security, hardware, service and release gates pass.

## 6. Immediate next engineering slice

Start with **ZH-ACT-01 contract freeze**, but first reconcile the actual current `components/mini-horizon/ROADMAP.md`, `docs/REMAINING-WORK-PLAN.md`, current ZH checkpoint and the source branch ancestry. The 2026-12-24 status-sync branch has a newer head than the older branch names embedded in some handoff documents; update status only after verifying the exact commits and evidence. Then implement the first failing acceptance test before changing production code.

**Audit verdict:** the requested Action Registry, Work Module Registry and template foundations are already present. The remaining work is to turn these in-memory/fixture-backed foundations into a durable, authenticated, isolated, dual-mode application platform with independently qualified execution and release evidence.
