# Zero Horizon — Remote Worker, Lease and Arcum Auth Architecture

**Planning revision:** 2026-12-25  
**Repository:** `TEST11R/zero-horizon`  
**Status:** PROPOSED ARCHITECTURE — implementation and security review required  
**Scope:** Remote execution by enrolled workers in Zero Horizon. This does not merge Arcum Horizon into Zero Horizon.

> **AI work, NOT RELEASE, not independently reviewed by a human specialist.**

## 1. Purpose and governing rule

Zero Horizon must be able to assign work to remote execution workers without turning a scheduler decision, provider registration, network connection or worker heartbeat into authorization.

**A remote worker executes only when it has:**
1. an authenticated worker identity and current enrollment;
2. a valid, exact Arcum Auth authorization grant for the requesting tenant/app/action/module/capability/operation/resource;
3. a Horizon assignment lease binding that grant to this exact worker and execution attempt;
4. a compatible execution mode and security profile;
5. a successful local Zero Workload admission decision (and Zero Security Core admission in Zero OS mode).

A lease is a bounded execution assignment, not a general-purpose access token, SSH credential or reusable worker login.

## 2. Keep the platform objects distinct

| Object | Meaning and owner |
|---|---|
| Application | Stable app and publisher identity, tenant and deployment generation. |
| Action | Versioned callable operation declared by an app or Work Module. |
| Work Module | Signed/versioned reusable workflow package that exports actions and declares dependencies. |
| Capability | Abstract ability contract required by an action/module. |
| Provider | Qualified implementation of a capability contract. |
| Worker | Enrolled execution node/agent with a cryptographic identity, supported modes, measured/host profile, resource capacity and health. |
| Assignment | Horizon's scheduling decision to place one attempt on one worker. |
| Authorization grant | Arcum Auth's signed permission decision. |
| Lease | Horizon's signed, expiring, worker-bound execution assignment that references the authorization grant. |
| Workload | The concrete execution instance managed by Zero Workload. |
| Receipt | Evidence emitted by the execution authority/worker and independently checked before final task completion. |

A provider is not a worker. A provider can be backed by a pool of workers; a worker can host several approved providers/modules. Provider registration and worker enrollment are separate processes. Registry membership never grants execution permission.

## 3. Responsibilities and trust boundaries

### Mini Horizon V2 — orchestration and scheduling

- Owns Application, Action, Work Module, Capability, Provider and proposed Worker registries.
- Resolves exact action/module versions and capability/provider bindings.
- Evaluates placement requirements and chooses an eligible worker.
- Reserves capacity, creates task/attempt state and coordinates lease issuance/renewal/revocation.
- Signs the assignment envelope using a dedicated Horizon assignment key.
- Correlates dispatch, lease, worker, workload and receipt identities.
- Does not mint Arcum Auth permissions, invent tenant identity, forge Zero receipts or bypass Zero Security Core.

### Arcum Auth — canonical identity and authorization

Arcum Auth is the source of truth for:
- user, tenant, application, publisher, provider and worker principal identities;
- worker enrollment identity and credential lifecycle;
- roles, memberships, service identities and delegated authority;
- policy evaluation, scoped grants, expiry, revocation and policy revision;
- signing/verifying authorization grants and identity credentials.

Arcum Auth must issue a narrowly scoped authorization grant (or equivalent signed authorization decision) for the execution. Mini Horizon may request it, but cannot manufacture or widen it. A request for a grant is not itself permission.

### Zero Workload — execution and lifecycle

- Verifies the authorization grant and assignment lease against trusted keys, exact task/attempt and local worker identity.
- Applies resource, deadline, concurrency, filesystem, network and isolation limits.
- Owns spawn/query/stop, process identity, cancellation, cleanup and retryable cleanup evidence.
- Produces an execution/admission receipt tied to the exact dispatch and workload.
- Rejects expired, replayed, mismatched, revoked or mode-incompatible assignments.

### Zero Security Core — Zero OS authority

In Zero OS mode, Zero Security Core remains the final authority for measured admission, protected process lifecycle, revocation and protected receipts. Horizon and Arcum Auth cannot replace or bypass this authority. The remote worker must independently satisfy the Zero OS admission policy for the specific target.

In Host OS mode, the same contracts can be used only with the explicitly reduced `host_managed_not_fully_activated` profile. A signed lease does not turn a conventional host into Zero OS or protect against host root, kernel or hypervisor compromise.

### AMF / ANP — remote service connection and routing

AMF/ANP provide the separately qualified remote connection/routing layer between Horizon instances and enrolled worker endpoints. They transport authenticated protocol messages; transport reachability is not authorization. The receiving worker still verifies grant, lease, identity, freshness and execution policy locally.

Arcum Horizon remains a separate optional fleet/federation product. It is not required for a local Zero Horizon deployment and is not the Zero Workload execution engine.

### SSDB GRID — durable state, not authority

SSDB GRID is the intended persistence layer for worker enrollment projections, provider bindings, task/attempt state, lease lifecycle, capacity reservations, receipt references, audit correlation and recovery. It is not an identity provider, policy authority, signature issuer or substitute for Zero Security Core. Durable writes must use conditional revision/generation checks so two schedulers cannot both own the same attempt.

## 4. Worker enrollment and registration

A worker must be enrolled before it is eligible for scheduling.

1. The worker creates or receives a hardware-/OS-protected worker key according to the deployment security profile. Private keys are never sent to Mini Horizon or stored in ordinary registry rows.
2. Arcum Auth authenticates the enrollment request, binds the public key to a stable worker principal, tenant/owner and enrollment generation, and issues a verifiable worker credential.
3. The worker establishes its AMF/ANP identity and proves possession of the enrolled key. Network address alone is never worker identity.
4. The worker reports a signed capability and capacity inventory: supported runtime/mode, architecture, resource ceilings, installed approved module digests, isolation features, health and generation.
5. Mini Horizon records a registry projection and marks the worker eligible only after credential, policy, compatibility and security-profile checks.
6. Changes to key, owner, image, module set or security posture advance a generation and can invalidate existing leases.

Enrollment is not an authorization to execute every task. The worker must still obtain and verify a fresh task-specific grant and lease for every attempt.

## 5. Scheduling and lease issuance

For each request:

1. Authenticate the calling app and resolve its tenant, publisher and deployment generation from trusted identity context.
2. Resolve the exact Action and Work Module version, immutable package digest, typed inputs, dependencies and required capabilities.
3. Resolve eligible Provider bindings and candidate workers.
4. Filter workers by architecture, runtime, capacity, location/data-residency constraints, required isolation, execution mode and security profile. A Zero-only requirement cannot be scheduled to a Host OS worker.
5. Reserve capacity using an atomic compare-and-set against worker generation and available slots.
6. Ask Arcum Auth for an exact execution grant covering the caller, tenant, app, publisher, action, module digest, capability/provider, operation, resource scope, effect class, worker or permitted worker pool, policy revision and expiry.
7. If the grant is approved, create a Horizon-signed assignment lease bound to the chosen worker and one task attempt.
8. Dispatch the grant and lease over the authenticated AMF/ANP channel.
9. The worker verifies both documents and local admission policy before asking Zero Workload to execute.
10. Zero Workload returns a signed admission receipt; only then is the attempt marked admitted/running.

If authorization, reservation, dispatch or admission fails, the attempt is denied or moved to an explicit retryable state. A timeout is uncertain, not proof that no work started. Do not automatically replay a non-idempotent operation.

## 6. Two-part authorization: grant plus assignment lease

Do not collapse Arcum Auth's authority into a scheduler-minted token.

### Arcum Auth authorization grant

The grant is signed by Arcum Auth and states what operation is permitted, for whom, under which tenant and policy revision, and until when. It is the authority decision.

### Mini Horizon assignment lease

The lease is signed by a dedicated Horizon assignment key and states where and for which attempt the already-authorized operation is assigned. It cannot expand the Auth grant.

The lease should bind at least:
- schema/version and unique lease ID;
- task ID, attempt ID and idempotency key;
- worker principal ID, worker key ID and enrollment generation;
- tenant, app, publisher and app deployment generation;
- action ID/version and Work Module ID/version/package digest;
- capability/provider binding and provider generation;
- authorization grant ID, digest, policy revision and expiry;
- execution mode and explicit security profile;
- allowed operation and resource/input scope digest;
- resource ceilings, concurrency slot, start deadline and maximum runtime;
- issue time, not-before, expiry, nonce and lease generation;
- cancellation/revocation reference and audit correlation ID.

The worker verifies the Auth signature, Horizon signature, audience/worker binding, all generations, digests, expiry, nonce and local mode. The worker rejects unknown critical fields and unsupported schema versions. The lease must not contain general credentials or unrestricted secrets.

## 7. Lease lifecycle, heartbeat and fencing

Suggested lifecycle:

`PROPOSED → RESERVED → ISSUED → ACCEPTED → ADMITTED → RUNNING → COMPLETING → COMPLETED`

Alternative terminal states: `DENIED`, `EXPIRED`, `REVOKED`, `CANCEL_REQUESTED`, `CANCELLED`, `FAILED`, `UNKNOWN`, `RECOVERY_REQUIRED`.

- Leases are short-lived and attempt-specific. Exact TTLs are policy/configuration decisions to be measured; do not hard-code an unreviewed universal duration.
- A worker heartbeat reports lease ID, task/attempt, worker generation, state, resource usage and a monotonic sequence. A heartbeat is liveness evidence only; it does not renew authorization by itself.
- Renewal requires fresh Arcum Auth validity/revocation checks and a new or extended signed lease with an incremented lease generation. The worker rejects stale generations.
- Revocation or cancellation prevents new side effects immediately where the local enforcement path can guarantee it; in-flight work is stopped through Zero Workload's controlled lifecycle.
- When a lease expires, the worker stops accepting new operations. It reports whether the process is confirmed stopped, still running, or uncertain. A scheduler must not release/reassign capacity merely because a heartbeat disappeared.
- Reassignment creates a new attempt/lease generation. Old workers and late receipts are fenced out from committing results.
- If the old worker's process/descendants cannot be independently proven stopped, the reservation remains held as uncertain until reconciliation.

No exactly-once external side-effect guarantee is implied. Use idempotency keys, conditional writes, operation receipts and explicit uncertain outcomes.

## 8. Completion and receipt verification

A worker's self-reported `done` message is not sufficient.

The completion chain should correlate:
- original app request and idempotency key;
- task and attempt;
- Arcum Auth grant and policy revision;
- Horizon assignment lease and worker identity;
- exact action/module/provider digests;
- Zero Workload admission and process identity;
- independently observed process exit and descendant cleanup;
- output/result digest and side-effect receipts;
- final signed execution receipt and durable state transition.

Mini Horizon verifies the receipt against the expected dispatch and current generations before marking the task complete and releasing capacity. A lost connection, worker restart or incomplete cleanup yields `UNKNOWN` / `RECOVERY_REQUIRED`, not false success.

## 9. Remote topology and failure behavior

- Prefer worker-initiated authenticated connections through AMF/ANP. Do not expose a generic remote shell or unrestricted control port.
- A worker may serve multiple tenants only if isolation, key scope, quotas and data separation are independently enforced. Otherwise partition workers by tenant/trust domain.
- Inputs and outputs should be scoped references, not copied into broad shared queues. Encrypt transport and protect data at rest according to the tenant policy.
- Region routing must respect residency and trust requirements. A route cannot override the task's worker eligibility constraints.
- On network partition, the worker follows the locally verifiable lease expiry and enforcement rules. It cannot continue indefinitely on a cached heartbeat or stale grant.
- On scheduler restart, recover durable reservations and lease generations from SSDB GRID, reconcile with worker-signed status and Zero Workload receipts, and preserve uncertain reservations.
- On Arcum Auth outage, no new grant or renewal is issued. Existing work follows the explicit bounded offline policy, if any; privileged or revocation-sensitive work should fail closed.
- On AMF/ANP outage, no new remote dispatch is accepted. Do not assume a transport retry is safe for an operation with uncertain execution.
- A remote Zero OS worker must independently prove its own Zero-native admission. A Zero OS controller cannot confer its kernel protection to a remote Host OS worker.

## 10. Arcum Auth integration contract

The integration should be a narrow, versioned Rust client/interface, not a second identity system embedded in Mini Horizon.

Required logical operations (names here are descriptive, not frozen API names):
- authenticate app/user/service/worker principal;
- enroll, rotate, suspend and revoke worker identity;
- resolve trusted tenant/app/publisher context;
- request an exact execution grant;
- verify grant signature, audience, scope, revision and expiry;
- check current revocation/policy generation;
- record audit correlation and authorization decision;
- support key rotation and trust-root rollover without accepting stale credentials.

Arcum Auth owns credentials, memberships, roles and policy decisions. Mini Horizon owns local scheduling projections and task state. SSDB GRID stores durable references/projections and audit state, not a competing credential database. Zero Security Core retains final protected admission authority in Zero OS mode.

Do not invent endpoint paths, RPC method names, token formats or key algorithms until the actual Arcum Auth repository/API and threat model are inspected and agreed. The contract above is a responsibility boundary, not an assertion that these methods already exist.

## 11. Implementation sequence and acceptance gates

### Phase A — contracts and local model
- Define versioned Worker, WorkerCredentialRef, ProviderBinding, AuthorizationGrantRef, AssignmentLease, LeaseState, Heartbeat and ExecutionReceipt types.
- Add Worker Registry and lease state machine with deterministic tests.
- Add atomic reservation, generation fencing, expiry and restart recovery tests.
- Keep all local-only execution working without Arcum Horizon.

### Phase B — Arcum Auth adapter
- Inspect the actual Arcum Auth repository and freeze principal, enrollment, grant, revocation and signature-verification contracts.
- Implement a mock authority only for unit tests; production paths must not silently fall back to mock or self-issued grants.
- Test tenant isolation, wrong worker key, wrong audience, altered digest, stale policy revision, expiry, revocation and key rotation.

### Phase C — one remote Host OS worker
- Enroll one disposable worker and establish authenticated worker-initiated AMF/ANP connectivity.
- Dispatch one harmless, bounded test module with a short lease and strict resource limits.
- Verify admission, heartbeat, renewal, cancellation, process exit, receipt correlation, restart and uncertain-outcome handling.
- Label it `host_managed_not_fully_activated`; do not claim Zero OS guarantees.

### Phase D — remote Zero OS worker
- Only after the target Zero OS build, Zero Security Core admission, supervisor receipt and rollback/hardware gates qualify.
- Verify the remote worker's own measured identity and admission; controller-side status is not enough.
- Test revocation, network loss, worker reboot, stale lease, descendant cleanup and cross-region failure.

### Phase E — pool/federation scale
- Add multiple workers, fair scheduling, quotas, capacity backpressure, placement constraints and regional routing.
- Add rolling key rotation, worker draining, upgrade/rollback, durable audit and backup/restore.
- Treat Arcum Horizon fleet/federation integration as a separate optional adapter and review.

## 12. Non-goals and prohibited shortcuts

- No generic SSH key distribution as a workload lease.
- No scheduler-generated permission grant.
- No provider registry entry treated as authorization.
- No worker identity inferred from IP address, DNS name or AMF route.
- No reusable tenant-wide or app-wide bearer lease.
- No indefinite execution on stale cached grants.
- No silent Host OS fallback for Zero OS-required work.
- No worker self-report accepted as independent process-exit proof.
- No exactly-once claim for external side effects.
- No Arcum Horizon merge into Zero Horizon.
- No SSDB GRID use as the security authority.
- No production deployment or privilege expansion based on this planning document.

## 13. Current implementation status

This document records a proposed architecture and work sequence. It does **not** claim that remote worker enrollment, Worker Registry, Arcum Auth production adapter, signed assignment leases, AMF/ANP remote dispatch, remote receipts or cross-host execution are implemented or qualified.

The current repository documents foundational in-memory registries and local Host OS invocation, with canonical Auth and live Zero-native execution still open. All remote-worker phases above remain implementation and qualification work until source, tests and evidence are committed and reviewed.
