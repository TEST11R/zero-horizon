# Mini Horizon V2 Roadmap

All entries begin as **design work**. A milestone becomes implemented only after code exists and tests pass; it becomes qualified only after its stated evidence is reviewed. Documentation does not qualify a component.

| ID | Milestone | Exit evidence | State |
|---|---|---|---|
| V2-001 | Architecture and component map | Reviewed architecture, migration map, trust boundaries | Architecture map and migration map exist; workspace baseline is present. |
| V2-002 | Contract and naming ADRs | Frozen descriptor, provider, binding and task contracts | PARTIAL — contracts/docs exist; formal naming, wire-contract review and freeze remain open. |
| V2-002E | Extensibility contract freeze | Signed package model, isolated provider boundary, lifecycle, compatibility and no-core-rebuild acceptance plan | PARTIAL — extensibility design and acceptance requirements exist; review/freeze and a real no-core-rebuild provider lifecycle remain open. |
| V2-002W | Workforce catalogue and Horizon lease contract | Native host reservations and a remote-only Horizon workforce projection; assignment reconciliation; separate workforce and task leases; source-aware scheduling and denial tests | DESIGN ONLY / EXTERNAL — workforce boundary is documented; Horizon H07/Auth/AMF/ANP adapter is not implemented and is optional for native-host pilot. |
| V2-003 | Capability registry | CRUD, signatures, revisions, tenancy and stale-update tests | PARTIAL — in-memory scoped registry, index, revisions and stale-update tests exist; canonical persistent/signed registry and authority integration remain open. |
| V2-004 | Provider lifecycle | Start/health/drain/stop/upgrade/revoke state-machine tests | PARTIAL — package verification/quarantine, health channels and qualification-generation fences exist; production provider activation, supervised child custody and full external lifecycle remain open. |
| V2-005 | Binding and grant model | App/tenant scoped bindings; AMF authorization; revocation tests | PARTIAL — app-scoped bindings/proof checks exist in-process; canonical Auth/AMF grants, revocation and destination recheck remain open. |
| V2-006 | Dependency resolver | Deterministic DAG, semver constraints, cycle/conflict tests | PARTIAL — deterministic capability planning/dependency logic exists; complete qualified provider resolution and lifecycle integration remain open. |
| V2-007 | Async execution core | Submit/observe/result/cancel, idempotency, deadlines and quotas | PARTIAL — native in-memory async tasks, quotas, deadlines, progress, cancellation and stale completion fencing exist; process/remote provider execution and durable result recovery remain open. |
| V2-008 | Application manifest | Signed manifest validation and policy request handling | PARTIAL — app/provider manifest and package verification foundations exist; production publisher enrollment and complete signed release/authority chain remain open. |
| V2-009 | Application bootstrapper | Idempotent resolve/provision/bind/readiness/rollback tests | PARTIAL — bootstrap planning and host-startup/recovery checks exist; managed service provisioning, activation and rollback against qualified services remain open. |
| V2-010 | Persistence and recovery | SSDB-backed restart, crash, torn-write and replay evidence | BLOCKED — file-backed adapter and disposable SSDB tests exist; canonical installed service, insert-only recovery witness custody, managed restart/restore and authenticated V2 reconnect remain unqualified. |
| V2-011 | Isolated provider host | IPC, OS limits, process crash and tenant isolation tests | PARTIAL — Bubblewrap/isolated-peer fixtures passed on disposable local Linux; production supervised provider activation, crash/restart custody and designated-host isolation remain open. |
| V2-012 | Core adapter integration | Auth, AMF, SSDB, ANP and ZERO contract/integration evidence | BLOCKED / INDIVIDUAL GATES — canonical Auth, AMF and SSDB integrations are not accepted; ANP and Zero interfaces wait on their own gates. |
| V2-013 | Terminal V4 pilot | Real app attaches and consumes approved capabilities | BLOCKED — no live Terminal V4 pilot; installed identity, publisher/release, Ship/device FileRead grant, qualified provider/SSDB and independently closed cross-host read required. |
| V2-014 | Multi-host federation | Independent two-host qualification and adversarial tests | BLOCKED — ANP, remote-workforce authority and independent multi-host/host qualification required; not a native-host first-pilot gate. |
| V2-015 | Release and operations | Signed install/update/rollback, observability and runbooks | PLANNED — signed install/update/rollback, off-host backup/restore, observability, runbooks and production rollout not accepted. |
| V2-016 | Multi-runtime Client App Template and generator | Shared app manifest and pre-auth config; Rust and Python generation; preserve stable app IDs; validate auth realms, tenant binding, secret references, cookies and generated projects | PARTIAL — V2-owned Rust/Python generator and pre-auth config exist; Python transport and general typed capability invocation remain open. |
| V2-017 | Capability-gap acquisition | Authenticated proposal, deduplication, reviewed contract, provider build/qualification, signed registration, controlled enablement, app-scoped grants and consumer notification | DESIGN ONLY — capability-gap proposal/review/acquisition/qualification lifecycle is specified; end-to-end implementation remains open. |
| V2-018 | Action Registry | Stable action IDs/versions, owner app/module, typed I/O/errors, effects, permission requests, dependencies, mode/resource constraints, revisions, lifecycle and audit; separate from capability/provider registries | PARTIAL — in-memory Action Registry, publication, CAS revision, audit and denial tests exist; durable/signed governance remains open. |
| V2-019 | Work Module Registry and package lifecycle | Signed/versioned module packages, exported actions, dependencies, bounded workflow graph, compatibility, qualification, staging, enable/disable, upgrade/rollback and revocation | PARTIAL — in-memory Work Module Registry, quarantine, upgrade/rollback and no-execution resolution tests exist; isolated production activation remains open. |
| V2-020 | App Template action/module scaffolding and SDK | Generator creates action and Work Module manifests, source folders/stubs, typed registration/publish/invoke/observe APIs and generated contract tests | PARTIAL — generator emits action/module catalogs, stubs, SDK helpers and contract tests; generated apps do not self-authorize. |
| V2-021 | Action and Work Module execution pipeline | App action/module request resolves registry descriptors, grants, capability/provider bindings and executes through Zero Workload with scoped events/results and cancellation | PARTIAL — Host OS pipeline, two-app isolation, cancellation, grant revocation and fail-closed Zero-native tests exist; live Zero-native execution remains closed. |

## Recommended implementation order

1. Close V2-002 and V2-002E foundations. Freeze Action Registry and Work Module Registry descriptors (V2-018/V2-019) before adding template APIs. Keep Arcum Horizon's remote-workforce boundary separate.
2. Build a deterministic in-memory registry and fake provider.
3. Implement lifecycle, resolver and binding model with no external effects.
4. Implement async execution and per-tenant isolation.
5. Implement bootstrapper and a sample application manifest. Extend the V2-owned Client App Template (V2-020) so every generated app can declare/register actions and Work Modules, request shared capabilities and invoke/observe work through typed APIs.
6. Add AMF/Auth integration for real authority decisions.
7. Add SSDB durability only after canonical engine qualification.
8. Integrate the Arcum Horizon workforce adapter only against reviewed Auth/AMF/ANP contracts; keep native host execution independently usable and remote execution fail-closed until Horizon's H07 gate qualifies.
9. Add isolated provider host before third-party extensions.
10. Add ANP remote providers and ZERO-protected execution only after their independent gates pass.
11. Complete Action/Work Module invocation through Zero Workload (V2-021), including app isolation and dual-mode conformance.
12. Implement durable capability-gap proposal/review/acquisition (V2-017) after registry and qualification gates.
13. Integrate Terminal V4 as first pilot and validate the V2-owned template; then validate R2D2 and Sellxbuy as independent clients.

## Rules

- Do not port all 24 original crates wholesale.
- A compatible new component must be addable without editing or recompiling core source.
- Do not introduce a generic dynamic plugin loader before provider trust boundaries are designed; third-party providers are isolated by default.
- Do not let app-specific features leak into the runtime core.
- Do not claim production readiness from unit tests alone.
- Preserve original repo history and continue its qualification independently.
- Every milestone requires acceptance criteria, test evidence, known limitations and a checkpoint.
