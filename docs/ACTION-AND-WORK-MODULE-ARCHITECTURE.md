# Zero Horizon — Action Registry and Work Module Architecture

**Planning revision:** 2026-12-24
**Status:** Required architecture. In-memory Action Registry, Work Module Registry, template scaffolding and Host OS invocation path are implemented and tested; durable signed governance, canonical Auth and live Zero-native execution remain open.
**Owner:** Mini Horizon V2 within Zero Horizon.

## 1. Why application templates exist

The Client App Template is the standard entry point for every product application built on Zero Horizon. It is not merely a UI starter or a convenient folder generator. It gives each app a consistent way to establish its identity, declare and register actions, package and register Work Modules, request shared capabilities, bind authorized providers, submit work through Zero Workload, and observe progress/results.

Every generated app should join the same platform registries and runtime contracts. A new app should not need its own registry, scheduler, provider manager, permission system or process supervisor.

## 2. Keep the platform concepts separate

| Concept | Meaning |
|---|---|
| **Application** | A product/client with stable app and publisher identity, manifest, tenant scope and release lifecycle. |
| **Action** | A named, versioned operation an app or Work Module exposes for invocation, with typed inputs/outputs, effects and permission requirements. |
| **Work Module** | A reusable, versioned unit of work or workflow. It may export multiple actions and compose actions, capabilities and bounded workflow steps. |
| **Capability** | An abstract platform ability contract such as persistence, messaging, identity lookup, eventing or compute. |
| **Provider** | A concrete implementation of one or more capability contracts. |
| **Workload** | A concrete pending/running execution instance for an action or module task. |
| **Security authority** | The trusted identity, policy, grant, measurement and revocation decision that permits or denies an operation. |

An action is not a capability. A Work Module is not a provider. A provider is not a workload. Registry membership is never authorization.

Example: an app may expose a product-specific action such as sales.lead.qualify. A reusable lead-enrichment Work Module may export that action and compose generic identity.lookup, storage.records.write and messaging.send capabilities. Providers implement those capabilities. Zero Workload executes each admitted attempt.

## 3. Registries owned by Mini Horizon V2

Mini Horizon V2 should expose distinct, versioned registries under one control plane.

### Application Registry

Tracks stable app identity, publisher, manifest revision/digest, deployment generation, declared actions, owned/consumed Work Modules, requested capabilities and lifecycle. The current source has a foundational client catalogue in components/mini-horizon/src/registry.rs.

### Action Registry — in-memory implementation present

Indexes action descriptors exported by applications and Work Modules. It needs stable action ID and version; owning app/module and publisher; typed input/output/error schemas; effect class; requested permission/resource scope; capability and module dependencies; supported modes/platforms; resource/deadline/cancellation/idempotency semantics; handler/module reference and immutable artifact digest; revision, compatibility, qualification and lifecycle state.

App-owned actions are private to that app by default. Sharing an action with other apps must be an explicit publisher-authenticated publication decision. The registry stores descriptors and trusted references; it is not a code loader and does not grant invocation rights.

### Work Module Registry — in-memory implementation present

Indexes reusable Work Module descriptors and verified package references. A module may export one or more actions and compose other actions/capabilities. It needs stable module ID, publisher/version, package digest/signature, exported action IDs, dependencies, bounded workflow/step graph, input/output mapping, triggers, required capabilities, effect and permission declarations, tenant/resource scope, resource limits, supported runtime/platform/modes, isolation class, health/readiness protocol, upgrade/rollback/migration semantics, qualification evidence and generation-fenced lifecycle.

A Work Module package must be independently versioned and installable/replacable without editing or rebuilding Mini Horizon core. Publisher-supplied executable code is untrusted and must use an approved isolated execution class. No arbitrary module code is loaded into Zero's cryptographic broker.

### Capability Registry and Provider Registry

These have foundational in-memory catalogue code today. Capabilities define reusable platform interfaces; providers implement them. Actions and Work Modules depend on capability contracts and app-scoped bindings; they must not bypass grants or call provider internals directly.

### Authority and isolation

Records are scoped by authenticated publisher/app/tenant context and carry revisions/generations. Discovery, registration, package installation, health, qualification, enablement and authorization are separate states. The canonical policy authority grants exact action/module/operation/resource scope and can revoke it. Zero Security Core enforces the protected part in Zero OS mode.

## 4. Lifecycle

Action lifecycle: DRAFT → VALIDATED → REGISTERED → QUALIFIED/APPROVED → ENABLED → INVOCABLE, with DISABLED, DEPRECATED and REVOKED states.

Work Module lifecycle: PROPOSED → REVIEWED → PACKAGED → SIGNATURE_VERIFIED → COMPATIBILITY_CHECKED → STAGED → REGISTERED → QUALIFIED → ENABLED → READY. Runtime states include DRAINING, STOPPED, FAILED, ROLLED_BACK, REVOKED and REMOVED.

Registration and qualification do not grant permission. Failed verification leaves the module disabled or quarantined. No automatic self-approval, self-grant, silent install or silent enable.

Capability acquisition applies to reusable missing abilities: authenticate the requester, classify/reuse/deduplicate the need, define the contract, build/verify/qualify a provider, register it, then separately authorize and bind consumers. An authorization denial is not a capability gap.

## 5. Invocation and execution path

~~~text
Generated App (Client App Template)
        | authenticated app identity + action/module request
        v
Application Registry
        |
        v
Action Registry <------> Work Module Registry
        |                         |
        +------------+------------+
                     v
          Capability / Provider resolution
                     v
            Exact grant/policy re-check
                     v
                Zero Workload
                /          \
          Host OS       Zero-native
          backend        backend
                            |
                    Zero Security Core
~~~

1. The app submits a typed action or Work Module request using its authenticated client identity and an idempotency key.
2. Mini Horizon validates app deployment generation and resolves the exact action/module version.
3. The resolver checks module dependencies, action references, compatibility and required capability/provider bindings.
4. The policy authority rechecks caller, tenant, action, module, operation, resource scope, effect, version and grant revision. A registry entry or manifest request never substitutes for this check.
5. Mini Horizon creates an auditable task/attempt and asks Zero Workload to execute through the explicitly selected mode/backend.
6. Zero Workload owns process identity, deadlines, cancellation, termination, cleanup and retryable cleanup receipts. In Zero OS mode it delegates measured admission and protected control to Zero Security Core.
7. Events, outputs and results return only to the authorized app scope. Stale generations, revoked grants and late completions are fenced.

A Work Module may execute as one bounded workflow task or a graph of action tasks. The first implementation must specify atomicity, fan-out, compensation, retry and partial-result semantics. Do not promise exactly-once external side effects.

## 6. What the App Template should generate

The template should give every generated app a consistent structure. Proposed layout; exact filenames and schemas require V2 contract review:

~~~text
my-app/
  app.manifest.toml
  client.config.toml
  actions/action-catalog.toml
  work-modules/module-catalog.toml
  src/main.rs
  src/product.rs
  src/actions/mod.rs
  src/actions/example_action.rs
  src/work_modules/mod.rs
  src/work_modules/example_module/mod.rs
  src/work_modules/example_module/workflow.rs
  tests/action_contracts.rs
  tests/work_module_contracts.rs
~~~

Template responsibilities: preserve stable app/publisher identity; declare app-owned actions and owned/consumed Work Modules; generate typed action input/output/error definitions and handler stubs; generate module descriptors, dependency/step-graph stubs and capability requirements; provide SDK helpers to register/publish descriptors, inspect registry results, invoke actions/modules, observe task events/results and request cancellation; keep product-specific business logic in the app while reusable modules/providers are shared.

The generated app does not automatically publish, install, enable or authorize its code. Signature verification, qualification, approval and exact grants remain separate gates. A template is a contract-conforming client scaffold, not a universal privileged app.

## 7. Current implementation reality — 2026-12-24

**Present as in-memory Mini Horizon V2 components:** `src/registry.rs` still holds client, capability and provider catalogues. Distinct `src/action_registry.rs` and `src/work_module_registry.rs` catalogues now store versioned action and Work Module descriptors, revisions, publication/lifecycle, audit and tenant fences. `src/invocation.rs` resolves Action → Work Module → capability/provider binding → grant re-check → Zero Workload. The Client App Template generates action/module catalogs, source stubs, contract tests and SDK helpers. A generated sample app builds and its contract tests pass.

**Still not production-complete:** durable canonical SSDB-backed registries, canonical Auth enrollment, independently reviewed wire schemas, isolated third-party module execution, and live Zero-native measured dispatch through the Mini Horizon provider path. CP167 source is now reconciled into `zero-core/` and its owner-mediated dispatcher tests pass locally, but the live 21C Zero OS boot and provider composition remain open. Zero-native invocation stays fail-closed and never falls back to Host OS mode. Registry membership is never authorization.

The capability-acquisition and extensibility documents describe parts of the intended lifecycle, but their full durable governance, signed-package pipeline, isolated execution, approval and activation flows are not end-to-end implemented.

## 8. Implementation milestones and acceptance

1. Freeze action and module descriptors, ownership/visibility, canonical serialization, version negotiation, state transitions and authorization semantics.
2. Implement the Action Registry: bounded app/module-scoped registration, lookup, update/revision, publish/unpublish, deprecate/revoke and audit; reject stale versions and cross-tenant discovery.
3. Implement the Work Module Registry: signed package metadata, dependency graph, exported-action index, compatibility, qualification and safe staging; never execute code during registry resolution.
4. Extend the App Template and SDK to generate action/module structures/manifests and typed registration/invocation APIs; preserve stable app IDs; generated projects build and validate.
5. Prove the invocation path: app action → Work Module → capability/provider binding → grant check → Zero Workload task, with scoped events/results and cancellation.
6. Prove reuse/isolation: two apps use the same qualified module/provider without sharing data, credentials, grants, tasks, events or results; add/replace/upgrade/rollback a module without a core rebuild.
7. Prove dual-mode conformance through Host OS and Zero OS backends with separate security assertions and no silent downgrade.

Definition of done: generate a fresh sample app from the template, enroll it, register an app action and a Work Module, resolve a shared provider, invoke an action through the module, observe the task/result, revoke its grant and prove the next invocation is denied. Repeat with a second app sharing the same qualified module while retaining full isolation.

## 9. Guardrails

- App templates do not create privileged authority.
- Action Registry is metadata/routing, not a permission engine.
- Work Module Registry is descriptor/package governance, not an arbitrary code loader.
- Capability Registry remains distinct from Action Registry.
- Provider Registry remains distinct from Work Module Registry.
- A Work Module is not a remote worker or workforce record.
- A workload is an execution instance, not a reusable module.
- No self-grant, self-approval, silent install, silent enable or automatic permission widening.
- No arbitrary shell command or untrusted native code in Mini Horizon core or Zero's cryptographic broker.
- Preserve Host OS versus Zero OS security-profile boundaries.