# ADR-0001 — Zero security authority and Mini Horizon runtime boundary

**Status:** PROPOSED — unified dual-mode architecture amendment added 2026-12-24; architecture/security review required before runtime code
**Original date:** 2026-12-18  
**Planning amendment:** 2026-12-24
**Scope:** TEST11R/zero-horizon
**Inputs:** Arcum Zero main at 8a64fd0e32a9c4b662737024da987b9be4aecc66; Mini Horizon V2 import at 8df788899e5a81c894a35b4418312a3dabb5cf78; current Zero-Horizon branch baseline a908c4ffb79366e4188cfcd5c6f1b58df6b84454.

This ADR is a proposed integration boundary derived from source inspection. It is not an accepted implementation, wire ABI, security qualification or authorization to deploy.

## Context

The product direction is:

- Arcum Zero is the parent protected-execution and security platform.
- Mini Horizon V2 is a subordinate local application/capability runtime embedded in the Zero product.
- Arcum Horizon is a separate standalone application and is not part of this repository.

The actual inspected Arcum Zero source is a C11 broker/owner/guest security project. The broker keeps an encrypted-volume DEK in secret memory and uses a pinned signed owner/broker protocol. Its production broker socket is not a general app runtime interface.

Mini Horizon V2 is a Rust library with an in-process LocalRuntime / LocalClient boundary. Its own integration map explicitly says no generic HTTP, WebSocket, MCP or browser transport is shipped, and that Rust structs are not a stable cross-process ABI.

## Proposed architecture amendment — unified Zero-Horizon Core and two operating modes (2026-12-24)

This amendment records the current product direction without accepting the ADR. It clarifies the product architecture while preserving the security-authority separation proposed below.

### Unified product architecture

Zero Horizon is one unified architecture and application ecosystem. The two integrated responsibilities are:

- **Zero Security Core:** trusted identity admission, security policy, measured workload admission, sealing, cryptographic/key custody, revocation and protected process lifecycle.
- **Horizon Execution Core:** application/provider registration, capability discovery and binding, scheduling, resource allocation, task lifecycle, recovery and app-facing state. The Mini Horizon V2 Rust source under `components/mini-horizon/` is the current implementation foundation for this responsibility.

They share versioned identity references, app and publisher identifiers, capability/provider contracts, task and lifecycle models, audit correlation and recovery semantics. They are not separate products. This does not mean all code runs in one process or that orchestration receives unrestricted security authority.

### Two deployment modes

**Host OS mode — without Zero OS:** the same Horizon Execution Core runs through a proposed Host OS adapter on a supported conventional operating system. The adapter uses and reports only host controls actually available, such as namespaces, cgroups, seccomp and service-manager boundaries. Its security profile is explicitly host-managed. It does not claim Zero OS measured admission, Zero-protected workload guarantees, Zero sealing, or resistance to privileged host administration, host root, kernel compromise or hypervisor compromise.

**Zero OS mode — with Zero OS:** the same Horizon Execution Core uses a proposed Zero-native adapter and Zero Security Core. Protected launches require authenticated, measured admission and Zero-owned lifecycle/revocation decisions. Zero-specific guarantees may be advertised only for the exact OS build, kernel, architecture and runtime path that have passed the relevant acceptance gates.

The two modes share application and capability contracts, not identical security claims. A workload declares its minimum security requirements. Host OS mode rejects Zero-only requirements. Zero OS mode fails closed on loss of Zero authority and never silently falls back to Host OS mode. Mode and security profile are explicit in admission receipts, task status and audit records.

### Unified core, compartmentalized authority

Horizon scheduling may request admission, query and stop through a narrow typed and authenticated interface. It may not mint trusted principal context, forge admission receipts, bypass manifest/measurement checks, access owner private keys or DEK material, or gain arbitrary protected-process signal authority. Providers and apps remain untrusted. The cryptographic broker stays small; arbitrary provider/application code is not loaded into its address space.

This updates the product relationship from “independent Mini Horizon runtime” to “Horizon Execution Core within Zero Horizon,” while retaining a separate privileged security-authority boundary. The existing proposed Zero-managed process group, typed transport and lifecycle acceptance requirements remain binding for Zero OS mode.

### External product boundary

Arcum Horizon remains a separate standalone project/repository. It is not Zero Horizon and must not be merged into this repository as the local execution engine. A future narrow remote-workforce adapter is optional and separately gated; both local modes must work without Arcum Horizon.

### Decision status

This amendment is **proposed**, not accepted. It does not approve runtime topology, freeze an ABI, waive any security gate, or authorize deployment. Architecture/security review must resolve identity authority, process boundaries, mode profiles, transport, failure semantics, cross-mode migration and the threat model before implementation is treated as production-ready.


## Component terminology and responsibility correction — 2026-12-24

Use **Zero Workload**, not “Zero Workforce”. “Zero Workforce” was an erroneous label in a conversational explanation and is not a Zero Horizon component or product.

The planned Zero Horizon runtime has two primary components:

- **Mini Horizon V2:** orchestration/control — application and provider catalogues, capability discovery/binding, scheduling, placement, task coordination and app-visible lifecycle.
- **Zero Workload:** workload execution/lifecycle — the common spawn/query/stop contract, process identity, launch/admission receipts, deadlines, termination and cleanup. It selects a Host OS backend without Zero OS or the Zero-native measured backend with Zero OS. This is a logical component boundary, not a claim that a standalone daemon/repository already exists.

**Zero Security Core** is the underlying privileged authority for Zero OS mode, not a third workforce/runtime product. It performs the security-sensitive identity, policy, measurement, cryptographic custody, sealing and revocation functions that the Zero Workload native backend must respect. Mini Horizon V2 cannot bypass this authority.

The CP167 owner-mediated measured dispatcher is evidence for the Zero-native Zero Workload backend, subject to source/evidence reconciliation in this repository. The Host OS backend must expose the same workload API shape but a distinctly reduced host-managed security profile; it must never label host-managed execution as Zero-protected.

## Proposed decision

### 1. Keep Zero as the only security authority

Zero must own:
- secure/armed state and protected execution admission;
- host and workload trust decisions;
- trusted application identity admission and the source of principal context;
- final policy allow/deny and revocation authority;
- lifecycle of protected processes and shutdown/recovery behavior;
- authority needed to admit or deny side effects.

Mini Horizon V2 may own:
- application-client manifests and local registration projections;
- capability/provider metadata and compatibility planning;
- dependency resolution and app-scoped binding preparation;
- scheduling, placement, resource allocation and task coordination/state;
- the V2-owned Rust/Python Client App Template and its generator.

Zero Workload owns the common workload execution/lifecycle interface:
- spawn, query and stop request semantics and typed receipts;
- execution backend selection for Host OS mode versus Zero OS mode;
- process/task identity, deadlines, termination, cleanup and retry behavior;
- forwarding Zero OS mode admission and protected lifecycle operations to Zero Security Core, without minting authority itself.

Mini Horizon must not mint its own production authority, trust caller-supplied tenant identity, turn discovery into permission, or bypass Zero's final allow/deny.

### 2. Do not place Mini Horizon inside the cryptographic broker process

**Recommendation:** keep the C broker's trusted computing base small. Do not link the Rust Mini Horizon runtime into arcum-broker or run arbitrary provider code in the broker address space.

The broker currently owns high-value secret state (the DEK and broker identity/session material). Loading a general application runtime, template loader, provider catalogue or third-party extension framework into that address space would combine the application/runtime attack surface with the cryptographic broker.

The intended product relationship is **embedded component, separate Zero-managed runtime boundary**, not a plugin loaded inside the broker.

### 3. A normal sidecar is not yet acceptable

A separate Mini Horizon process is not automatically protected by Zero.

The inspected production startup in src/broker.c currently registers only the broker's own PID through arcum_seal_add_pid(getpid()) before arming. src/seal.c has a PID map and an add-PID function, but there is no verified Zero-owned Mini Horizon process supervisor, multi-process protected-lifecycle test, child/restart handling or app-runtime admission contract in the inspected source.

The arming code includes a global existing-task blindfold sweep, foreign BPF-link descriptor handling and a last-protected-PID special case. A service started before arming may be affected by that sweep; a service started after arming is not shown to be admitted into the frozen protected PID set. Neither case constitutes a proven protected-runtime lifecycle.

Before a separate Mini Horizon process can be treated as part of the protected Zero environment, Zero must deliberately design and test a bounded protected-process group/lifecycle, including:
- exact process identity and PID-generation handling (PID reuse);
- process start, admission, seal, restart, drain and termination order;
- fork/exec races and all descendants;
- inherited seccomp and file-descriptor behavior;
- no unprotected fallback if one process cannot be admitted;
- root-side visibility/ptrace/pidfd/fd probes for each protected process;
- no interference with unrelated host processes;
- explicit recovery/reboot behavior.

Until this gate passes, any Mini Horizon process would be a development/test process only and must not be represented as protected or production-ready.

### 4. Add a separate, typed Zero-owned app transport

Do not reuse broker.sock, arcum_rpc, lab plaintext commands or the owner/broker AEAD session as the Mini Horizon app API. The broker socket has a different trust purpose and its production channel is specifically owner/broker authentication.

The integration needs a separately reviewed, versioned app-facing boundary. Candidate shape: a Zero-managed local runtime supervisor that embeds/hosts the Mini Horizon Rust library and exposes typed app operations over a narrowly scoped authenticated local transport. The exact wire format, caller identity proof, credential source, resource scope, audit behavior and cancellation semantics must be specified before implementation.

The runtime must receive trusted Zero-issued app/principal/authority context. An application cannot construct or inject AppVerifier, OperationAuthority, trusted identities, provider secrets or native driver handles.

### 5. The Client App Template remains V2-owned

Keep:
- components/mini-horizon/templates/client-app/;
- components/mini-horizon/tools/create_client_app.py;
- common app manifest and non-secret client.config.toml;
- Rust and Python template variants.

The template is a developer starter, not a privileged app and not a production transport. Existing apps preserve their stable app IDs and product-owned code. Do not report Python capability invocation as live until the Python V2 adapter/transport and typed calls are implemented and qualified.

### 6. Keep Arcum Horizon external and optional

Arcum Horizon remains in TEST11R/arcum-horizon, with its own source tree, checkpoints and releases. Do not copy or merge its application into Zero-Horizon.

A future narrow remote-coordination adapter is optional and must wait for actual Arcum Horizon H07, Auth, AMF and ANP contracts and their qualification. Local Mini Horizon V2 + Zero Workload execution must not depend on Arcum Horizon being available.

## Alternatives considered

| Option | Decision | Reason |
|---|---|---|
| Link Mini Horizon directly into arcum-broker | Reject | Expands the cryptographic broker TCB and mixes provider/app code with DEK custody. |
| Launch a normal unsealed sidecar and call it protected | Reject | A same-kernel host-root adversary may inspect it; current Zero production startup only enrolls the broker PID. |
| Reuse broker.sock / legacy arcum_rpc as the app API | Reject | The socket is a broker/owner security protocol; legacy plaintext/lab RPC is not the production app authority boundary. |
| Move Arcum Horizon into this repository | Reject | It is a distinct standalone product with remote-workforce authority and an independent lifecycle. |
| Keep Mini Horizon as an external standalone product | Reject as product direction | It conflicts with the stated Zero product architecture; the runtime should be Zero-owned, but still isolated from the broker. |

## Required integration acceptance tests

1. **Authority:** no runtime task is admitted before Zero is ready; unarmed/unknown/revoked authority denies; Mini Horizon cannot self-grant.
2. **Protected process lifecycle:** every process that can handle protected app state is enrolled and protected; post-arm spawns, fork, exec, PID reuse, restart and shutdown are covered.
3. **Root adversary:** test pre-arm positive controls and post-arm negative controls per process, including procfs, pidfd, ptrace, signals, pre-held descriptors and BPF link inventory. Blocked/inconclusive results never count as PASS.
4. **Broker isolation:** Mini Horizon/provider code cannot read or receive the DEK, owner private keys or broker signing material.
5. **Transport:** authenticated caller identity, bounded frames, exact app/tenant/resource scope, replay/stale-generation denial, cancellation and audit.
6. **Provider/app isolation:** at least two independent fixture apps share an eligible provider without sharing state, tasks, credentials, events, results, quotas or grants.
7. **Template:** generated Rust and Python apps validate their manifest/config; real typed capability calls are tested only for runtimes with a qualified adapter.
8. **Fail-closed lifecycle:** broker or supervisor crash/reboot/partial-start leaves the runtime unavailable, not silently downgraded to unprotected execution.

## Consequences and open questions

- Zero needs a reviewed protected-process management mechanism before Mini Horizon can run as a protected separate process.
- A C/Rust boundary or local transport needs to be designed; there is no current public cross-process Mini Horizon ABI.
- SSDB GRID remains the intended persistence backend, but durable service recovery is separately gated.
- Auth and AMF remain canonical authorization dependencies. Do not invent substitute production authority.
- The current Arcum Zero source is not host-confidential: T-124 is PARTIAL and all cited verifiers returned exit 77. The runtime integration must not be used to imply the underlying security objective is achieved.

## Next implementation slice

1. **Completed as a source-import slice (2026-12-24/26):** reconcile CP167 into `zero-core/` and `integration/zero-process-lifecycle/`, verify its source/evidence hashes and rerun local build, portable, lifecycle and RPC tests. Remaining: fresh live Zero OS 21C QEMU boot of the integrated path and production Mini Horizon provider composition.
2. Review this dual-mode amendment and decide the common identity/task/capability contracts, mode receipts and no-downgrade rules.
3. Define the Host OS adapter and its explicitly reduced host-managed security profile.
4. Define the Zero OS adapter around Zero-owned measured admission and the protected process group; retain the broker/key boundary.
5. Only after architecture/security approval, implement and qualify both adapters against the same app/task conformance suite.

**Status remains PROPOSED until reviewed and implemented.**

## Finalized dual-mode architecture for owner review — 2026-12-24

**AI work, NOT RELEASE, ready for owner review/acceptance. Not independently reviewed by a human specialist.**

This section records the implemented Host OS runtime boundary on top of PR #17. It does not accept ADR-0001, does not authorize deployment, and does not claim Zero-native kernel `APP_SPAWN` execution.

### Implemented composition

- **Mini Horizon V2** remains the orchestration/control component: Application, Action, Work Module, Capability and Provider registries; Client App Template; scheduling and task receipts.
- **Zero Workload** remains the execution/lifecycle component. Host OS mode launches unprivileged child processes with bounded environment, FD hygiene, rlimits, `no_new_privs`, per-app/per-task working directories, timeouts, SIGTERM/SIGKILL/reap cleanup, and an explicit reduced `host-managed` security profile. Detected host controls, including namespaces/seccomp/bwrap when present, are reported honestly. Missing controls never become Zero OS claims.
- **Zero-native mode** remains fail-closed. Zero-not-ready, missing/invalid admission receipts, expired leases and revoked policy generations deny execution. There is no Host OS fallback.
- **Auth** is an embedding boundary (`AuthAuthority`). The local Ed25519 adapter verifies signed enrollment, Work Module package signatures, short-lived grant passes, revocation and policy-generation fencing. Registry membership never authorizes invocation. Canonical Arcum Auth can replace this adapter later. Arcum Horizon stays a separate product.
- **Durability:** `DurableStore` plus a crash-safe file backend (fsynced temp-rename, append/checkpoint log, monotonic sequence/revision, SHA-256 tamper checks) persist registries, CAS revisions, quarantine/revocation state and idempotency receipts. An SSDB adapter seam matches the publisher-bound witness contract so canonical SSDB GRID can plug in without changing Mini Horizon core. The local file store is not host-root anti-rollback and is not the canonical SSDB service.
- **IPC:** a framed Unix-domain server authenticates app identity with an Ed25519 handshake and Linux peer credentials, then serves descriptor registration/lookup, invocation with idempotency keys, scoped observation and cancellation. Cross-app task lookup, cancel and event reads are denied. Rust and Python SDKs use this transport.

### Remaining external gates

- CP167 source `0fba671` is now reconciled into this workspace with its evidence ledger verified; live Zero-native kernel execution on the 21C Zero OS image is still not active.
- Canonical SSDB GRID service custody, production host qualification, Terminal V4 pilot and release operations remain open.


## Prototype evidence — ZH-CP-003 (2026-12-18)

A downstream-only, non-production lifecycle prototype now exists at
integration/zero-process-lifecycle/. It provides a bounded group state machine,
direct-child admission with a held release-gate contract, pidfd process identity,
/proc start-time and PID-namespace snapshots, two-phase enrollment/arm callbacks,
admission freeze, stale-reference denial and pidfd-based shutdown. Seven native
AArch64 scenarios and the same seven ASan/UBSan scenarios pass; x86-64
cross-compilation passes but was not run.

This evidence does not change the ADR status from PROPOSED. The callbacks are
test stubs and are not connected to Zero's BPF LSM. The current production
seal path still uses a single g_last_protected_pid, freezes its PID map, and
lacks qualified post-arm group admission. The prototype does not verify that a
caller-supplied child is actually blocked on its gate, does not contain forked
descendants, and must not be launched from the secret-bearing broker process.
A production supervisor, group-capable kernel admission API, descendant
controls, exec/descriptor hygiene and adversarial qualification remain
prerequisites.


## ZH-CP-004 — shared-gate process launcher and kernel admission contract (2026-12-18)

The non-production prototype under integration/zero-process-lifecycle/ has
moved from caller-supplied per-child socket gates to a manager-owned launcher
and one shared atomic futex gate. It opens executable ELF files before fork,
holds each direct child in a trusted bootstrap, applies no_new_privs and
descriptor hygiene, enrolls the whole set through callbacks, publishes one
group release state, executes via execveat on the already-open file descriptor,
and checks each exec status. It retains pidfds and reaps direct children using
waitid(P_PIDFD). Twelve native scenarios, twelve ASan/UBSan scenarios and
twelve GCC analyzer scenarios pass; x86-64 cross-compilation passes but was not
executed on the AArch64 host.

The proposed production kernel API, task identity, measured executable
enforcement, descendant policy and hostile-root acceptance gates are specified
in docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md. This does not change ADR-0001
from PROPOSED and does not qualify Zero security. The callbacks remain stubs;
the current single-g_last_protected_pid seal API is still unsuitable for group
admission. Mini Horizon has not been launched by this prototype.


### Task-storage feasibility preflight — ZH-T022

On era (Linux 7.0.0-1017-oracle, AArch64), the read-only preflight found
bpf_lsm_task_alloc, bpf_lsm_task_free, bpf_lsm_ptrace_access_check,
bpf_lsm_task_kill and bpf_lsm_bprm_check_security in running vmlinux BTF.
The installed UAPI exposes BPF_MAP_TYPE_TASK_STORAGE and task-storage helper
IDs 156/157; the matching LSM hook header declares the hooks.

This makes task storage the leading first kernel prototype candidate, not a
qualified implementation. No BPF map/program was created or loaded. The
verifier, task-storage pidfd map-update path, task_alloc clone-denial behavior,
thread-group leader handling and atomic group commit all remain untested.
See docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md and
checkpoints/TRYOUTS.md (ZH-T022).


### Exact Oracle 1017 task-storage source review — ZH-T026

A read-only reconstruction of Canonical linux-oracle-7.0 7.0.0-1017.21~24.04.1
confirms task_alloc runs after the child task's usage reference and BPF storage
pointer are initialized, but before PID/TGID/group_leader assignment and before
wake_up_new_task(). The hook can deny creation by returning an error.
The exact BPF LSM source lists task_alloc as sleepable and routes its default
helper lookup through tracing/base helpers where task_storage_get is
registered. The task-storage helper's RCU and task-refcount preconditions are
consistent with the observed task_alloc ordering.

This strengthens the feasibility case for a one-shot spawn permit consumed by
task_alloc and a child storage record attached before the child can run. It is
still only source/API evidence: no BTF-aware map creation, verifier run,
program load, hook attachment, spawn probe, fork/clone enforcement or
group-wide seal has been tested. ZH-015 remains PARTIAL and ADR-0001 remains
PROPOSED. See docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md and
checkpoints/TRYOUTS.md (ZH-T026).


## ZH-CP-005 — first exact-kernel task admission runtime proof (2026-12-18)

A standalone probe under integration/zero-process-lifecycle/kernel-probe/
now creates BPF task storage, loads a sleepable BPF LSM task_alloc program,
passes the Oracle 1017 kernel verifier and attaches the hook in a disposable
QEMU TCG guest booted from the exact host kernel image. The hook consumes a
one-shot supervisor permit atomically and attaches a child task-storage record
before the child can run. PIDFD lookup sees the marker after fork returns.
Tagged descendant fork, supervisor fork without a permit, legacy clone,
clone3, vfork and CLONE_THREAD are denied. A task created before hook attach
with no Zero storage record is allowed to fork, proving the final prototype
does not globally deny untracked tasks. Re-arming the permit admits exactly
one further child. Three consecutive guest boots passed; raw logs are
preserved in the kernel-probe results directory.

This is a narrow verifier/runtime proof for Oracle 7.0.0-1017 only. It does not
implement production supervisor identity or permit custody, group IDs/epochs,
multi-member group sealing, measured immutable exec, ptrace/task_kill target
resolution, reboot recovery or hostile-root resistance. The probe remains
disconnected from production Zero Core; no host BPF attachment or production
arming occurred. ZH-015 remains PARTIAL and ADR-0001 remains PROPOSED.


## ZH-CP-006 — post-reap task-storage lookup evidence (2026-12-18)

The disposable task_alloc probe now retains the admitted child's PIDFD after
checking its task-storage marker, terminates and reaps the child, and performs
another TASK_STORAGE lookup through that same still-open PIDFD. Lookup returns
ENOENT after exit/reaping; the prior marker is no longer reachable via that
PIDFD. The check passed in three consecutive fresh Oracle 1017 QEMU TCG boots.
Raw serial evidence is stored in the kernel-probe results folder and indexed
in checkpoints/TRYOUTS.md (ZH-T028).

This is not proof of exact backing-memory reclamation timing, PID reuse,
task_free/exit race safety or production lifecycle recovery. ZH-015 remains
PARTIAL and ADR-0001 remains PROPOSED.


## ZH-CP-014 — task-storage authority and map-FD custody review

The current production `zero-core/src/seal.c` remains a pre-arm PID enrollment
model: `arcum_seal_add_pid()` writes a PID-to-byte entry before arm,
`g_last_protected_pid` is a single-target gate, and `arcum_seal_arm()` freezes
the PID, owner and sealed-state maps before publishing the sealed flag. This
path does not provide post-arm dynamic child admission or typed task records.

The disposable ZH-T033–T035 typed task_alloc probe instead uses a separate
TASK_STORAGE map and user-space `BPF_MAP_UPDATE_ELEM` to seed/re-arm records.
Any process holding that map FD can perform those updates. Nonzero identity
fields are not authenticated. Copying this prototype into production would
therefore either conflict with production map freeze or introduce an
unauthenticated post-arm update path.

`docs/TASK-STORAGE-AUTHORITY-CUSTODY-REVIEW.md` records the source facts,
three candidate authority models (pre-authorized bounded budget,
kernel-mediated authenticated Zero command, native Zeromium LSM records),
required disposable experiments and hard gates. No option is selected and no
production source is changed. ADR-0001 remains PROPOSED; ZH-015 remains PARTIAL.


## ZH-CP-019 — BPF command custody candidate and production gap (2026-12-19)

A disposable candidate `bpf_lsm_bpf` owner-TGID guard denied tested commands
from a forked non-owner holding inherited map/program/link FDs and retained
owner positive controls. Three fresh exact Oracle 1017 QEMU boots passed.

Read-only review of current production `build_bpf_cmd_deny()` identified
unlisted BPF commands that fall through to allow, including MAP_CREATE,
OBJ_PIN, BTF_LOAD and MAP_FREEZE. No production `seal.c` change was made.
The candidate guard is not production parity. Pre-existing FDs before arm,
SCM_RIGHTS/procfs/pidfd_getfd, supported link detachment, owner TGID thread
custody and authenticated supervisor identity remain open. ADR-0001 remains
PROPOSED and ZH-015 remains PARTIAL. Detailed notes: `docs/BPF-COMMAND-CUSTODY-REVIEW.md`.


## ZH-CP-020 — pre-existing BPF FD holder custody (2026-12-19)

The disposable BPF command-custody test now creates a non-owner process before
`bpf_lsm_bpf` guard attach, leaving map FDs open across the guard transition.
After attach the owner passes guard program/link FDs via SCM_RIGHTS; the
pre-existing process is denied the tested BPF commands, and the map value
remains unchanged. Three fresh exact Oracle 1017 QEMU boots passed. This is
not production policy parity; `/proc/<pid>/fd`, `pidfd_getfd`, pinned objects
and the production BPF command-table gap remain open. ADR-0001 stays PROPOSED;
ZH-015 remains PARTIAL.


## ZH-CP-022 — exact pid_tgid owner binding and descriptor discovery (2026-12-19)

The disposable BPF command guard now compares the full pid_tgid rather than
TGID alone and rejects a sibling pthread within the same process. A pre-existing
non-owner can successfully recover owner map/link/program FDs through
pidfd_getfd and discover `anon_inode:bpf_link` through procfs, but BPF commands
through the recovered FDs remain EPERM. This confirms command mediation is
required; FD secrecy is not a valid boundary. Production remains unchanged and
still has TGID-based ownership. Single-thread owner lifecycle/delegation and
all other fd/pin paths remain open. ADR-0001 stays PROPOSED; ZH-015 remains
PARTIAL.
