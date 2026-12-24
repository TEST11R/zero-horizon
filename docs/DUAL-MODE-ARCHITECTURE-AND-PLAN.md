# Zero Horizon — Unified Core and Dual-Mode Architecture Plan

**Planning revision:** 2026-12-24  
**Repository:** `TEST11R/zero-horizon`  
**Decision status:** Proposed direction; ADR-0001 remains PROPOSED  
**Scope:** Zero Horizon only. Arcum Horizon remains a separate project.

## 1. Product direction

Zero Horizon is one unified architecture and application ecosystem with two tightly integrated responsibilities:

1. **Zero Security Core** — the protected authority plane: identity admission, policy enforcement, workload admission, sealing, cryptographic custody, revocation and protected lifecycle.
2. **Horizon Execution Core** — the execution/orchestration plane: applications, providers, capability discovery and binding, scheduling, task lifecycle, recovery and resource allocation. The Mini Horizon V2 Rust source is the current execution-core foundation under `components/mini-horizon/`; it is not a separate product boundary.

These are not two disconnected products. They share a common application model, identity references, task model, capability model, lifecycle vocabulary and operational control plane.

The security authority boundary remains deliberately narrow. The scheduler, provider catalogue, app templates and arbitrary provider code must not receive unrestricted access to the cryptographic broker, owner keys, workload-signing material or kernel enforcement authority. Horizon requests security decisions through typed, authenticated interfaces; Zero remains the final authority in Zero OS mode.

**Design principle:** unify the core and product experience; compartmentalize privileged authority.

## 2. Two operating modes

Zero Horizon must be designed to operate in both modes. They are deployment modes of the same core, not separate products.

### Mode A — Host OS mode (without Zero OS)

Zero Horizon runs on a supported existing host operating system, such as a conventional Linux server or VPS, without requiring Zero OS.

- The Horizon Execution Core uses a Host OS execution adapter.
- Application, capability, provider, task and scheduling contracts remain the same as the unified core.
- Isolation and process controls come from the host OS and the controls actually available on that deployment (for example, namespaces, cgroups, seccomp, service-manager controls and filesystem permissions).
- The runtime must detect and report which host controls are present. Missing controls reduce the declared security profile; they must not be silently assumed.
- This mode is portable and useful for ordinary VPS/cloud deployment, development, and workloads whose declared requirements fit the host security profile.

**Security boundary:** Host OS mode does not provide Zero OS kernel-enforced admission, Zero protected-process guarantees, Zero sealing semantics or a claim of resistance to a privileged host administrator, host root, kernel compromise, hypervisor or provider. It must display and record a distinct `host-managed` security profile. It must not label a host-managed workload as Zero-protected.

### Mode B — Zero OS mode (with Zero OS)

Zero Horizon runs with the Zero OS native execution adapter and the Zero Security Core.

- Workload launch goes through Zero's measured, owner-authorized admission path.
- Protected lifecycle, pidfd-backed identity, manifest binding, owner-mediated control, sealing and revocation are delegated to the Zero authority boundary.
- Kernel-enforced controls are advertised only when the exact OS build, kernel, architecture and runtime path have passed their qualification gates.
- The Horizon scheduler may request launch, query and stop operations, but cannot forge receipts, bypass admission or signal protected workloads with its own unrestricted authority.
- Loss of required Zero authority, stale identity, failed admission, revoked generation or incomplete recovery fails closed.

**Security boundary:** Zero OS mode can expose the stronger Zero-specific security profile only for controls actually implemented and qualified on the selected target. It is not automatically a claim of hypervisor or physical-host confidentiality.

### Mode selection and downgrade rules

- Mode is explicit in deployment configuration and is visible in health/status, task receipts and audit records.
- Zero OS mode must never silently fall back to Host OS mode when Zero is unavailable or a Zero-specific capability fails.
- A workload requiring a Zero-protected capability is rejected in Host OS mode; it is not run with weaker semantics.
- A portable workload may run in either mode only after its declared requirements are checked against that mode's capabilities and policy.
- Cross-mode migration preserves the app identity and data contracts but creates a new mode-specific admission, authorization and execution receipt. Old receipts are not portable proof of new-mode authority.

## 3. Unified internal architecture

```text
                         ZERO HORIZON
                  one application/runtime ecosystem
                               |
                 +-------------+-------------+
                 |                           |
        ZERO SECURITY CORE          HORIZON EXECUTION CORE
        protected authority         scheduling and orchestration
        - identity admission        - app catalogue/manifests
        - security policy           - capability/provider registry
        - measured admission        - provider placement/readiness
        - sealing and keys           - task scheduling/lifecycle
        - revocation/recovery        - quotas/resources/events
                 |                           |
                 +------ typed trusted ------+
                        interfaces
                               |
                 +-------------+-------------+
                 |                           |
          HOST OS ADAPTER              ZERO OS ADAPTER
          without Zero OS              with Zero OS
          host-managed controls        Zero-native admission
          reduced security profile     qualified protected profile
```

The drawing is a logical architecture, not a claim that all components or adapters are already implemented.

### Shared contracts

The common model should define stable, versioned concepts for:

- principal, tenant, application and publisher identity;
- capability, provider, binding, grant and policy generation;
- task, attempt, lifecycle state, deadline, cancellation and result reference;
- launch/admission receipt, execution mode and security profile;
- provider readiness, health, placement and resource reservations;
- recovery generation, audit event and revocation state.

Identity and task references are shared across modes, but the authority that authenticates and authorizes them is mode-specific. Caller-supplied tenant, app, publisher or privilege claims are never trusted merely because they appear in a request or manifest.

### Privilege boundary

- The Zero Security Core owns cryptographic custody and final protected-workload decisions in Zero OS mode.
- Horizon owns orchestration decisions such as which eligible provider to request, placement preference, scheduling and app-visible task state.
- The Zero adapter exposes narrow operations and typed receipts, not raw key material, privileged file descriptors, broker memory or general-purpose signal authority.
- Providers and apps are untrusted workload participants. They do not become security authorities by registering, becoming healthy or appearing in a catalogue.
- Do not load arbitrary provider code into the cryptographic broker address space.

## 4. Relationship to the current implementation

### CP167 handoff — external source input, not yet integrated here

The project owner supplied the following Zero App / Zero Core report:

- CP167: `0fba671`, “CP167 add owner-mediated measured workload dispatcher”.
- Reported branch: `work/cp096-full-lock-receipt-prefix-e2e-20261222`.
- Reported implementation: authenticated `APP_SPAWN`, `APP_QUERY` and `APP_STOP`; manifest-index-bound workload selection; supervisor non-dispatchability; measured `clone3(CLONE_PIDFD)` launch and gated release; original seal-owner-mediated TERM/KILL after receipt verification; retryable cleanup retaining pidfd authority after failed group destruction.
- Reported validation: 3/3 standard-order AArch64 QEMU acceptance; 1/1 supervisor-first manifest acceptance; owner RPC and dispatcher protocol repeats 10/10 each; GCC `-fanalyzer -Werror` on nine translation units; lifecycle/RPC/manifest/protocol tests; production broker build.
- Reported evidence location: `zero-core/tests/results/cp167-owner-mediated-workload-dispatch-20261223/`, with 44 SHA256 entries and 26 evidence files.
- The report says the commit is local and was not pushed or deployed.

This is a planning input supplied to this session. The commit, branch, evidence folder and test outputs have **not** been independently fetched or reproduced in this Zero Horizon repository branch. Therefore CP167 is recorded as an external Zero App/Zero Core handoff, not as a Zero-Horizon checkpoint, not as a merged commit here, and not as proof that the native Zero Horizon adapter is complete. Keep the `CP` series from the Zero App work distinct from the repository's `ZH-CP` checkpoint history.

The CP167 dispatcher is the intended native execution/admission foundation to reconcile into this architecture. The next source step is to pin and inspect its exact source ancestry, import or merge it with provenance into `zero-core/`, then rerun the relevant builds, portable checks, QEMU acceptance and evidence verification in the unified workspace. Do not copy a commit label or test summary into a new checkpoint without verifying the actual source and evidence.

## 5. Remaining implementation plan and dependency order

### Phase 0 — establish one source of truth

1. Keep all Zero Horizon architecture, integration decisions, milestones and acceptance plans in this repository.
2. Preserve the upstream Mini Horizon V2 and Zero source histories; do not overwrite their source repositories.
3. Reconcile the CP167 source branch/commit and evidence into the Zero Horizon workspace with an explicit provenance record.
4. Update the source inventory and checkpoint ledger only after exact source and test verification.
5. Keep Arcum Horizon work in `TEST11R/arcum-horizon`; record only the narrow integration contract here.

### Phase 1 — approve the unified dual-mode contract

1. Review and revise ADR-0001 to cover the unified Zero-Horizon Core and its two modes.
2. Define mode negotiation, capability declarations, security profiles, receipts and strict no-downgrade behavior.
3. Define the trust/authority boundary between Zero Security Core and Horizon Execution Core.
4. Specify common identity, task and lifecycle schemas, including generation and revocation semantics.
5. Make the Host OS and Zero OS adapters explicit interfaces with separate security claims.

ADR-0001 stays PROPOSED until architecture/security review accepts the process topology, identity source, authorization semantics, transport, lifecycle and failure model.

### Phase 2 — build both execution adapters against the same contracts

**Host OS adapter (without Zero OS):**
- Implement host capability discovery and a declared security profile.
- Implement least-privilege process launch, isolation and resource controls for supported host configurations.
- Make feature availability and unsupported controls observable.
- Enforce application/provider requirements and reject workloads that need Zero-only protections.
- Test unprivileged user, compromised provider, denied namespaces/cgroups, missing seccomp, process crash, restart and resource exhaustion.

**Zero OS adapter (with Zero OS):**
- Reconcile the CP167 owner-mediated measured workload dispatcher.
- Integrate Horizon scheduling with authenticated `APP_SPAWN`, `APP_QUERY` and `APP_STOP` requests and validated receipts.
- Bind requests to trusted app/publisher/tenant identity, manifest generation, policy generation and task lifecycle.
- Verify launch, query, stop, revoked/stale request denial, supervisor non-dispatchability, pidfd identity and retryable cleanup in the unified workspace.
- Preserve the restricted owner/key authority boundary; do not hand orchestration or provider code unrestricted signal/key authority.

Both adapters must pass the same app/task/capability conformance suite while their mode-specific security assertions remain separate.

### Phase 3 — integrate identity, storage and provider services

1. **Arcum Auth:** real application/publisher enrollment, principal binding, key rotation, expiry, revocation and recovery. No test fake as a production default.
2. **SSDB GRID:** canonical installed service, scoped publisher custody, append-only authoritative records, managed restart/restore, authenticated reconnect, backup and anti-rollback evidence. It is persistence, never security authority.
3. **Provider registry/readiness:** live provider registration, signed package/version identity, isolation status, health, qualification generation, resource availability and fenced assignment.
4. **AMF/ANP:** authenticated service routing and remote inter-instance transport only after destination, peer and authorization contracts are independently qualified. Local Host OS and Zero OS modes must work without a remote workforce dependency.
5. **Arcum Horizon:** optional remote-workforce adapter only. It remains a separate product/repository; its assignment authority is not merged into Zero Horizon.

### Phase 4 — application and release qualification

1. Enroll Terminal V4 with a stable app identity, verified publisher, signed/version-pinned artifact and real Auth grant.
2. Prove provider readiness, app-scoped capability binding, task lifecycle, revocation and a harmless independently verified read in the designated environment.
3. Run separate Host OS and Zero OS conformance suites and record which security guarantees apply to each.
4. Complete native KVM/Firecracker/jailer qualification, TPM-backed anti-rollback/attestation where required, physical power-loss and provider-snapshot rollback testing.
5. Obtain independent review of LSM/BPF/Guardian authority, Zero/Horizon process boundary and the host-root/hypervisor threat model.
6. Produce signed packages, installation/upgrade/rollback, off-host backup/restore, observability, operations runbooks and production acceptance.

### Release gates

Zero Horizon is not production-complete merely because CP167 or a component test passes. At minimum, release requires:

- an accepted ADR and stable cross-mode contracts;
- both adapters implemented for their declared support matrix;
- no silent downgrade or false Zero-protected claim in Host OS mode;
- verified real Auth and canonical SSDB GRID integration;
- provider qualification and Terminal V4 pilot closure;
- native hardware/rollback and independent security reviews appropriate to the claimed threat model;
- signed release/install/upgrade/rollback/backup/restore and operator runbooks.

## 6. Explicit non-goals and boundaries

- **Arcum Horizon is different and separate.** It is not Zero Horizon, not the Zero Security Core, and not the Horizon Execution Core. Its source, roadmap and release lifecycle stay in its own repository.
- Mini Horizon V2 is the source foundation for Horizon Execution Core, not a separate product that apps must deploy alongside Zero Horizon.
- Zero Security Core and Horizon Execution Core are logically integrated but not merged into one unrestricted privilege domain.
- Host OS mode does not inherit Zero OS security guarantees.
- No production readiness, confidential-host claim, hardware claim or completed external integration may be inferred from a local build, QEMU TCG run, static check or an unverified external report.

## 7. Planning/change-control rules

- This document and `MILESTONES.md` are the current planning references; `checkpoints/LATEST.md` remains the authority for this repository's verified ZH-CP state.
- Record the exact source branch, commit, evidence paths, commands, environment, results and limitations for every claimed implementation update.
- Preserve historical checkpoints; create new checkpoints rather than silently rewriting historical evidence.
- Use separate CP and ZH-CP namespaces where the source projects do.
- Mark a milestone complete only when its acceptance criteria are evidenced in this repository or linked to a reproducible, pinned external artifact and independently reviewed.
- No live deployment, production data change, host arming or release operation is authorized by a planning document alone.
