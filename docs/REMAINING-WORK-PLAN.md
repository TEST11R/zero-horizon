# Zero-Horizon — Remaining Work and Acceptance Plan

**Original baseline:** 2026-12-20
**Planning addendum:** 2026-12-24
**Repository:** TEST11R/zero-horizon
**Baseline landing branch:** integration/mini-horizon-v2-import
**Baseline HEAD:** 9137c0012482972699bd72685fb7754e5249b3e9
**Baseline tree:** 2a1270bfecb15f38f032769ad732bc45e4593687

This is the current work plan for the unified Zero-Horizon workspace. It reconciles the source tree, CP-047/048 evidence, the milestone register, Mini Horizon V2 component roadmap and the live pilot acceptance checklist. It supersedes older handoff summaries when their status or test counts conflict with this document.


## 2026-12-24 architecture and source-status addendum

This addendum is the current planning direction and supersedes the older dependency order and “immediate next batch” below where they conflict. The detailed CP-047–CP-066 descriptions in this document remain historical evidence from their recorded dates; they are not silently upgraded by this planning update.

**Product direction:** Zero Horizon has two primary runtime components — **Mini Horizon V2** (orchestration/control) and **Zero Workload** (workload execution/lifecycle) — supported by **Zero Security Core** as the underlying privileged authority in Zero OS mode. Zero Workload is a logical execution component boundary, not a claim that a standalone daemon/repository already exists. It has two execution backends: **Host OS backend without Zero OS**, and **Zero-native backend with Zero OS**. These are not separate products or app ecosystems. Security profiles differ; shared app/task/capability contracts do not. Do not invent a “Zero Workforce” component; that label was a terminology error.

Host OS mode is portable and uses only controls verified on the selected host. It must not claim Zero OS measured admission, Zero-protected workload semantics or resistance to host root/kernel/hypervisor compromise. Zero OS mode uses Zero-native authority and must fail closed rather than downgrade to Host OS mode. See [docs/DUAL-MODE-ARCHITECTURE-AND-PLAN.md](DUAL-MODE-ARCHITECTURE-AND-PLAN.md).

**CP167 source and evidence reconciliation:** the project owner's local era commit `0fba671e14747031b436fa2363e62b7634a305f7` (authenticated `APP_SPAWN`, `APP_QUERY`, `APP_STOP`, manifest-bound measured launches, owner-mediated TERM/KILL and retryable pidfd cleanup) was imported through `origin/grok/cp167-source-import-20261224` (HEAD `c579f0b8a1842f7c38dbdefb58b0436822920194`). Its 80 text/source/test/doc/script files are reconciled into `zero-core/` and `integration/zero-process-lifecycle/`. The 16 compressed CP161–CP167 QEMU serial logs omitted from the text-only GitHub export have been recovered from the preserved era evidence checkout into this workspace; CP161–CP166's 23-entry ledger and CP167's 44-entry ledger now verify. Local build/portable/lifecycle/RPC checks pass. A fresh 3/3 AArch64 QEMU TCG production-broker + measured-dispatch matrix on the current unified checkout also passes; it is not a live Zero OS 21C image, native KVM or hardware qualification.

**2026-12-26 implementation note (AI work, NOT RELEASE, not independently reviewed by a human specialist):** Host OS mode remains implemented. Zero Workload Slice C speaks the CP167 `APP_SPAWN`/`APP_QUERY`/`APP_STOP` Unix protocol and fails closed with no Host OS fallback when the broker socket is absent, the receipt is invalid, the lease expires, or the generation/grant is revoked. Mini Horizon V2 Action → Work Module → grant re-check → Zero-native path is proven against the local CP167 harness. The separate 21C x86_64 Milestone-2 lab disk image was freshly booted through OVMF UEFI on QEMU TCG on 2026-12-26; measured policy, boot-confirm, protected-store, query, lockdown and Tier-1 smoke markers passed. It remains a four-disk lab-key image with networking disabled; zero-app reports `overall=degraded`, SSDB/Mini Horizon/zero-ai are not installed, and `ai evaluate` returns 422 `unknown field actor`. The source `IMG.sha256` is stale and does not match the raw disk hash in `SHA256SUMS`. This is not the Zero Horizon integrated release image, not a one-disk build, and not native hardware qualification. Canonical Auth, SSDB GRID, Mini Horizon production integration, Terminal V4 pilot and release gates remain open.

**Planning source of truth:** keep Zero Horizon decisions, architecture, dependency order, milestones and acceptance plans in this repository. Keep Arcum Horizon separate in its own repository. Keep external CP and local ZH-CP namespaces distinct.


## 2026-12-26 Terminal V4 transport correction

ZH-T076 follows the local recovery/proxy-supervision source batch and records a live availability correction on `era`. The installed TLS proxy previously caught only `ssl.SSLError` during `SSLContext.wrap_socket`. Retained Terminal V4 journald output showed client disconnect/reset errors (`ENOTCONN` and `ECONNRESET`) escaping the User listener thread. The repository proxy now handles those errors as per-client failures, closes only the affected socket, continues accepting clients, and retains the two-listener fail-closed supervisor for actual listener failure.

The correction was installed as `/usr/local/bin/zero-horizon-tls-proxy` with a timestamped rollback copy; only `zero-horizon-terminal-v4.service` was restarted. The User and Admin listeners both returned HTTP 200 after restart and after five repeated abortive-reset cycles across both ports. Full pinned Rust 1.85 CI then passed with 19/19 combined Terminal installer/Panel/proxy tests. Exact checks, source/installed SHA-256 values, rollback path and scope are in `checkpoints/ZH-T076-2026-12-26.md`.

This closes only the observed Terminal User/Admin TLS listener availability defect on era. It does not close ZH-010: authenticated browser E2E, actual Terminal app enrollment/OAuth/publisher/release/grants, canonical SSDB/Auth/provider qualification and an independently closed harmless read remain required. Gateway browser use still requires account-owner legal acceptance. ZH-008, ZH-009, ZH-015, ADR-0001, Zero OS/hardware, multi-node and release gates remain partial/blocked as previously recorded. Do not promote any ZH-CP or external CP167 state from this transport fix.

## 1. Executive reality

Zero-Horizon has a substantial tested implementation. It is not an empty prototype. But it is also **not a production-ready protected execution platform**, and Mini Horizon V2 is **not yet an installed, isolated, persistent application runtime**.

There are three different completion questions:

1. **Has the development work been merged?** Yes. The final branch ancestry audit found zero unmerged local development branches, zero unmerged remote development branches and zero open PRs at the time of that audit. PRs #1–#5 are merged into the integration branch.
2. **Does the current source build and pass its recorded tests?** Yes, for the recorded environments. Current Mini Horizon V2 CI was rerun against this merged workspace on 2026-12-20 and passed. Zero Core full-build/portable tests and the CP-047 guest matrix passed on the merged source before the documentation-only CP-048 update.
3. **Does the platform yet satisfy the intended security and product guarantees in a real deployment?** No. CP-059 replaces the global task-list scans with a fixed 128-slot protected-group index. CP-060 additionally proves a reused numeric workload PID cannot cause the reaper to signal a new untracked process, and verifies that the 64-workload limit rejects admission 65. The remaining Zero Core work is broader task exit/reap, TID/thread, nested namespace/clone3 and durable recovery qualification, plus host/hardware and independent security review. The real Zero-managed Mini Horizon process boundary, canonical service/authority integrations and Terminal V4 live pilot are also not complete.

Do not convert a successful compile, QEMU TCG guest, isolated fixture, local SSDB process, owner-signed test manifest or merged PR into a production claim.

## 2. Verified baseline — what is already present

### Arcum Zero Core

- C11 broker/owner/guest implementation, encrypted-volume handling, secret-memory key custody, pinned owner/broker authentication and production plaintext-RPC denial.
- Production BPF LSM command mediation and exact owner-thread command custody, with the recorded deny-all / owner-mediated command matrix.
- BTF-typed TASK_STORAGE records, task_alloc child admission, bounded group membership and a shared 64-token spawn budget. The recorded workload includes two concurrent supervisors, one pthread and process descendants across fork/vfork/clone3/clone3(CLONE_PIDFD).
- fs-verity measured executable enforcement at the BPF bprm hook, strict owner-signed executable manifest creation and production-broker manifest verification.
- Local append-only seal recovery journal, generation synchronization, owner-proof recovery gate and short-write/fsync ambiguity fault tests.
- CP-047 userspace owner-channel revocation on socket close, a five-minute monotonic inactivity lease for the broker-held data key and authenticated LOCK.
- AArch64 Oracle 7.0.0-1017 QEMU TCG qualification, including broker/owner signed-manifest and authenticated object-flow evidence.
- x86-64 Ubuntu 6.17.0-42 QEMU TCG guest qualification (six boots across full seal-init and TASK_STORAGE arm-success) and x86-64 cross-compilation. This is not native x86 hardware-host qualification.

### Mini Horizon V2

- Rust in-process LocalRuntime/LocalClient foundation, app and provider catalogues, scoped registration, compatibility planning and app-scoped binding checks.
- Native in-memory task execution with deadlines, quotas, progress/events, cancellation, snapshot custody and stale-completion fencing.
- Provider package signature/manifest verification, quarantine/staging, health-channel and qualification-generation fences.
- Host-startup and recovery-planning code, plus a file-backed SSDB task-journal adapter intended to be compiled with the pinned SSDB storage source.
- V2-owned Rust/Python Client App Template and generator with stable app identity and pre-auth non-secret configuration.

### Current validation snapshot

| Area | Evidence observed | What it proves — and does not prove |
|---|---|---|
| Mini Horizon V2 | sh components/mini-horizon/ci/check.sh passed on the current merged workspace with Rust/Cargo 1.85.0: 151 Rust tests passed, 1 ignored; 12 client-template tests and 8 SSDB restart-evidence verifier tests passed; formatting, strict Clippy and optimized locked offline release passed. | The current Rust component and included fixture/verifier checks build and pass. It does not run the full provider isolation preflight, qualify a managed SSDB service restart, connect production Auth/AMF, or constitute a live Terminal pilot. |
| Zero Core | On CP-047 source: make -C zero-core -j2 all and make -C zero-core -j2 test-portable passed; BPF custody verifier passed. | Native AArch64 build/portable test suite passes in the recorded environment. No ordinary-host Zero arming or deployment occurred. |
| CP-047 owner/key lease | Three fresh Oracle 7.0.0-1017 AArch64 QEMU TCG runs passed signed-manifest broker/owner authentication, PUT/GET and same-channel LOCK. All reported state=GATED, seal=sealed, key_held=0. | The guest test path works under the documented test-only outer KVM/Firecracker/jailer bypass. The five-minute elapsed expiry is unit-tested deterministically, not waited out in QEMU. |
| x86-64 | Cross-compile passed; CP-044 recorded six x86-64 Ubuntu QEMU TCG boots. | Compile and emulated guest behavior, not native x86 hardware, accelerated KVM behavior or a broad kernel/distro matrix. |
| Provider isolation | The unchanged Bubblewrap/isolated-peer probes have passed in a disposable local Linux environment. Some designated VPS attempts failed because that host denied loopback/user-namespace setup. | The fixture's confinement/peer checks can work on an eligible host. They do not prove production provider activation or custody on the intended deployment host. |
| SSDB | Pinned SSDB file-storage and disposable live-service fixture checks have passed in documented local runs. | The tested engine/storage/service fixtures work. This does not close canonical witness custody, installed-service management, end-to-end V2 recovery or production restart/restore. |
| Git integration | CP-048 ancestry audit and PR #5 merged; final baseline is the HEAD above. | Development history is consolidated on the integration branch. main remains intentionally unchanged and no deployment occurred. |

## 3. Highest-priority remaining work — Arcum Zero security gates

These are real security blockers, not optional polish. Do not start protected Mini Horizon production composition until the required ZH-015 and ADR gates pass.

### Z0 — CP-047 LOCK/session boundary

**Current:** CP-051 implements LOCK as both data-key lock and owner-session revocation. After revoking the key lease, wiping the key, writing GATED and sending the authenticated OK state=GATED receipt, the production broker exits the receive loop. Common channel teardown clears the channel and revokes the supervisor session generation.

**Evidence:** The owner E2E test attempted a protected PUT on the exact same authenticated socket after the LOCK receipt. Any response fails the test. The affected broker/owner E2E binaries compiled, and the focused signed-manifest QEMU TCG guest passed 3/3 fresh AArch64 boots. Each log confirms same-channel denial, state=GATED, seal=sealed, key_held=0, and both key-lock and channel-close audit events. Evidence: zero-core/tests/results/zh050-lock-session-20261220/.

**Still open:** same-channel GET/UNLOCK and duplicate LOCK negatives; disconnect before/after receipt; receipt-write fault; repeated reconnect/LOCK races; queued command race; fresh-generation reconnect acceptance. CP-051 closes the previously identified same-channel PUT gap, not the complete lifecycle qualification.

### Z1 — dynamic kernel-side supervisor lease and protected-group revocation

**CP-053 — fixed lease and deadline enforcement:** The owner-signed session transcript v2 binds a fixed 24-hour TTL. After signature verification, the broker derives an absolute CLOCK_MONOTONIC expiry. The 48-byte BTF TASK_STORAGE record carries the deadline; BPF task_alloc denies new child allocation at or after expiry, refreshes TASK_STORAGE after helper pointer invalidation, verifies the inherited deadline and copies it into workload records. The broker checks expiry around command receive and uses an absolute-deadline encrypted-frame reader. The CP-053 portable lease/handshake and transport tests and its QEMU matrix passed.

**CP-054 — known-PID teardown:** A 3/3 QEMU test keeps a workload alive across expiry, proves new spawn denial, then owner-signals the known workload and supervisor PIDs and checks waitpid. This was manual known-PID teardown.

**CP-055 — automatic two-pass revoke:** Two pinned BPF task iterators now scan TASK_STORAGE records for the exact sealed group/generation/policy. The first marks active supervisor records REVOKED; the second acquires referenced task_struct objects and sends SIGKILL to matching supervisor/workload tasks. The owner-only reaper is called on lease expiry and after authenticated LOCK/channel close. The broker's own supervisor TGID is excluded from iterator SIGKILL; the broker retires only after successful group audit, and key/secret cleansing is ordered through LOCK or halt_now. Seccomp allows only BPF_MAP_LOOKUP_ELEM and BPF_ITER_CREATE, with the BPF LSM command hook applying the exact owner pid_tgid gate. Evidence and 12 compressed serial logs: zero-core/tests/results/zh055-automatic-group-teardown-20261220/final/. Final QEMU TCG matrix passed full-seal-init 3/3, arm-success 3/3, lease-expiry group teardown 3/3 and signed broker-owner LOCK 3/3.

**CP-056–CP-066 boundary:** CP-056 adds the packed CLOSED/in-flight counter, pending-task tracking, paired success/failure completion hooks and a five-second fail-closed drain. CP-057 adds sequential real-kernel transient fork/exit/reap churn. CP-058 forces a successful fork to remain inside sleepable task_alloc after reservation and before sched_process_fork publication; the owner closes admission while the ticket is outstanding, waits for zero, then kills and wait-reaps the supervisor and child. It also injects a post-reservation copy failure and proves pending-key rollback makes the later task_free callback idempotent. CP-059 replaces the global task-list scan with a fixed 128-slot array (64 workload admissions plus 64 supervisor slots), storing PID/role/start-time and resolving each PID through a referenced-task kfunc. The BPF map iterator revalidates exact TASK_STORAGE group/generation/policy/slot/role/lifecycle before signaling; every acquired task reference is released. Each revoke/kill pass scans 128 slots plus the terminal callback, so the two-pass log is exactly 258 callbacks irrespective of unrelated host task count. CP-059's init/arm/expiry/held-fork/failed-fork matrix passes 15/15 boots. CP-060 proves numeric PID reuse is rejected by workload start_time (3/3) and fills all 64 workload slots while denying admission 65 with EPERM (3/3). CP-061 enrolls two supervisors into distinct upper-half inventory slots; each publishes one workload, and expiry revokes/signals/reaps both supervisors and both workloads (3/3). CP-062 fills all 64 supervisor slots, rejects supervisor 65 with E2BIG, authorizes all 64 and expires/reaps all 64 (3/3); each run reports 258 callbacks, 64 matches/signals, zero failures and 64 wait-reaps. CP-063 changes supervisor publication to TASK_STORAGE-first ordering, transactionally restores PENDING after inventory-update failure, fails closed if rollback also fails, and repairs an unindexed partial record on retry without double-counting; its actual map-update fault matrix and one-supervisor expiry/reap passed 3/3 fresh AArch64 QEMU TCG boots. CP-064 then exits the broker/owner immediately after ARM and verifies in 3/3 fresh AArch64 QEMU TCG boots that a supervisor fork after the fixed deadline is denied with EPERM, while its already-running supervisor and workload survive beyond expiry because no independent reaper is active. CP-064 is a negative qualification and release blocker, not a teardown pass. CP-065 adds a pre-authorised exec-separated Guardian and passes 3/3 broker-owner-death plus 3/3 fixed-lease-expiry fresh AArch64 QEMU TCG boots. CP-066 adds a second frozen Guardian identity and a peer completion-token protocol; owner-death, lease-expiry and primary-crash/standby-takeover each pass 3/3 fresh boots. Every run denies broker-owner kill/pidfd_send_signal and unrelated-root BPF lookup, iterator creation and Guardian SIGKILL, then reports 258 callbacks, two exact matches, two accepted signals, zero failures and both members wait-reaped. Evidence and SHA256SUMS are under zero-core/tests/results/cp065-guardian-owner-loss-20261220/final/ and zero-core/tests/results/cp066-guardian-pair-failover-20261220/final/. The fixed 24-hour TTL has no in-place renewal.

**Remaining code/security work:**
1. Expand lifecycle qualification beyond CP-058–062: normal task exit/reap interleavings, PID/TID reuse outside the tested `ns_last_pid` case, nested PID namespaces, threads, clone3 flags, larger high-fan-in and simultaneous revoke/exit/admission. The held-fork/revoke, injected failed-fork rollback, 16-child concurrent wave, exact PID-reuse negative control, two-supervisor teardown and full 64-supervisor expiry are qualified; other variants remain open.
2. **Guardian crash/reaper recovery matrix — modeled failure cases now pass in disposable AArch64 QEMU TCG (ZH-T077, 3/3 per mode):** primary death after accepted signal progress (ZH073); primary death during live in-flight progress (ZH067); target exits and is auto-reaped before standby takeover while its captured progress slot remains addressable (ZH067); standby crash while primary is active (ZH068); and dual-Guardian loss with lease-expiry fail-closed behavior (ZH069). The exiting-target test harness now captures the workload inventory slot before task_free removes its identity, then seeds the fixed progress array by that slot; production enforcement code was not changed for this fix. Fresh CP166/CP167 production broker signed-manifest/AppArmor/Landlock/owner-mediated measured-dispatch QEMU tests also pass 3/3. Still open: a full production broker restart test with surviving old Guardian processes/map-FD custody, fresh owner proof and new Guardian-pair registration; durable recovery of live Guardian process identity is deliberately not inferred from the journal. The separate owner lease generation replay floor is already persisted in the local recovery journal and restored before the listener starts (see Z2 below and the restart handshake tests). Host-root/provider rollback protection for that journal remains open; these QEMU TCG tests do not qualify native hardware or production deployment. Keep both Guardians non-terminable by broker owner and unrelated root; do not weaken exact pid_tgid identity to a reusable PID or grant unrestricted root access to the reaper. Workload slots are not recycled within a group generation.
3. Keep the current signed supervisor lease fixed-TTL with no in-place renewal for the first release. Any future renewal/replacement must be owner-authenticated, generation-bound, broker-mediated and stale-generation safe; do not make frozen maps mutable to the supervisor.
4. **Owner lease generation restart floor — implemented and locally tested; full daemon/Guardian restart integration remains open.** `production_recovery_prepare()` reads and validates the append-only recovery journal before opening the broker listener, then restores `g_supervisor_authority.highest_generation` from the durable generation. The supervisor lease handshake test covers restart from ARMED and RECOVERED: stale generation 1 is denied and fresh owner-signed generation 2 is accepted. Still required: an end-to-end production broker restart with old Guardian processes retaining their old map/link FDs, fresh owner proof, and a newly registered Guardian pair, plus crash/snapshot rollback testing. A local journal is not a host-root/provider-proof anti-rollback anchor. Do not weaken exact owner identity to reusable PID or grant unrestricted root access to the reaper.
5. Prove map-FD custody remains closed through inherited/duplicated/transferred/pre-opened/rediscovered descriptors.
6. Qualify host/provider anti-rollback, physical power-loss, normal production KVM/Firecracker/jailer/attestation, native x86 host and independent kernel/BPF review.

**Acceptance:** supported-kernel tests show pre-deadline admission works; at/after deadline new admissions fail; the admission gate reaches a stable drained state; every successfully published admission is present in the frozen userspace inventory and exact TASK_STORAGE identity is revalidated before signaling; no task_alloc race leaves a runnable untracked child; bounded scans stay at 258 iterator callbacks for the two fixed 128-slot passes; owner loss and fixed lease expiry trigger the independently authorised Guardian to close/drain/revoke and reap all existing members. Primary mid-reaper interruption, standby crash and dual-Guardian loss now pass 3/3 per modeled scenario in disposable QEMU TCG. The owner lease generation replay floor is restored from the durable recovery journal and its ARMED/RECOVERED restart handshake tests pass; the full production broker + surviving old Guardian + fresh pair re-registration sequence, host-root anti-rollback and interrupted-reaper recovery across a host snapshot rollback remain release gates. The production broker signed-manifest/AppArmor/Landlock/owner-mediated dispatch path passes 3/3 AArch64 QEMU TCG runs; the separate 21C x86_64 lab image boots through UEFI but remains four-disk, lab-key, network-disabled and app-stack-degraded. All targeted processes must exit and be reaped; idle and fragmented encrypted frames cannot bypass expiry; repeated fresh boots, native KVM/Firecracker/physical qualification and independent kernel/BPF review remain required.

### Z2 — durable owner/lease/replay lifecycle

**Current:** The broker has an append-only local seal journal with PREPARING/ARMING/ARMED/RECOVERED/GUARDIAN_LOST transitions and an owner-proof gate. `production_recovery_prepare()` reads the journal and restores the authenticated supervisor lease generation replay floor before exposing the listener. `supervisor-lease-handshake-test` passes restart from ARMED and RECOVERED: a cryptographically valid stale generation-1 lease is rejected after process restart and a fresh owner-signed generation-2 proof is accepted. Recovery journal concurrency and fault tests also pass, including competing transitions, partial append, fsync errors and crash-cut state preservation. The local journal protects against accidental crash ambiguity, not a hostile host rolling it back.

**Remaining work:**
- Add an end-to-end production broker restart test with the old Guardian processes still holding their original map/link FDs, prove they fail closed/reap the old group, then require fresh owner proof before a new Guardian pair registers in the next generation. Unit/handshake restart tests alone do not prove that full process/kernel sequence.
- Define owner key rotation, owner replacement, delegation, credential revocation and recovery after uncertain disconnect.
- Tie the broker's lease generation, BPF group generation, app/runtime generation and recovery journal into one explicit transition protocol; current production ARM path checks generation equality and owner proof before registering/arming the pair.
- Add real storage crash/power-loss and reboot tests, including restored old snapshots.
- Introduce an anti-rollback anchor outside attacker-controlled local storage if the threat model includes host root/provider control. The exact trust anchor (for example, a hardware-backed monotonic/attested mechanism) must be selected and reviewed; a local journal or signed file alone is insufficient.

**Acceptance:** after process kill, host reboot, storage restore and ambiguous write, stale owner proof and stale lease generations are denied; recovery requires fresh owner proof; no key or workload is automatically released from an untrusted prior state.

### Z3 — normal production runtime and outer-host trust

**Current:** CP-042/047 QEMU broker-owner guests explicitly use a test-only --e2e-production-test flag that bypasses the outer nested KVM/Firecracker/jailer availability gate. The in-guest primitives are real, but this is not a normal production launch.

**Remaining work:**
- Run the normal production broker without the test-only outer-runtime bypass on an authorized KVM/Firecracker/jailer host.
- Qualify the actual image, kernel, initramfs, jailer configuration, cgroups/resource limits, network/filesystem setup, process supervision and shutdown/restart.
- Verify startup and recovery from fresh state, interrupted ARMING/ARMED, corrupted state, broker crash and machine reboot.
- Decide whether the claimed adversary includes a malicious VPS/provider root or hypervisor. The current evidence does not prove confidentiality against that layer.
- The current --require-host-confidential path deliberately blocks release because independent SEV-SNP/TDX attestation and session-bound key release are not implemented. If host-root confidentiality is a product promise, implement and independently verify the actual attestation quote, measurement, policy, freshness, owner binding and key-release flow. Do not treat QEMU TCG, /dev/kvm, a caller-supplied measurement or a self-reported TEE flag as attestation.

**Acceptance:** normal production launch path passes on designated supported hardware; the attestation/key-release policy is verified if required by the threat model; all test-only bypasses are absent from the production path and negative tests prove refusal when any required host proof is missing.

### Z4 — platform and independent security qualification

- Native x86-64 host execution (not just cross-compile or QEMU TCG).
- Supported kernel/distro/libc/compiler/filesystem matrix, including fs-verity and BTF differences and relevant user-namespace mappings.
- Physical power-cut/reboot and storage-flush qualification.
- Remaining BPF FD, pin, procfs, mount, namespace, io_uring and kernel-interface adversarial review.
- Independent kernel/BPF/LSM security review and explicit threat-model sign-off.

These gates are required before describing Zero as production-ready or claiming the original host-root protection objective has been achieved.

## 4. Zero ↔ Mini Horizon composition

**Current:** ADR-0001 is still marked PROPOSED. It correctly keeps Mini Horizon out of the secret-bearing broker process and says a normal sidecar is not protected merely because it is a separate process. The ZH-014 launcher is a non-production prototype with manager-owned launch, a shared gate, pidfd identity and direct-child lifecycle tests; its kernel callbacks remain test stubs.

**Remaining work:**
- Review and accept/revise ADR-0001 before implementation.
- Define a Zero-owned process supervisor and bounded protected runtime group using the accepted ZH-015 kernel interface.
- Keep the cryptographic broker's address space/TCB separate from Mini Horizon and all provider code.
- Create a versioned, typed app-facing local transport. It must derive tenant/app/principal/resource context from trusted Zero/Auth enrollment, never caller-supplied fields.
- Define request/reply framing, caller identity, app-scoped grants, deadlines, task IDs, progress/results, cancellation, replay protection, audit records and failure behavior.
- Prove broker keys, DEK and owner signing material are not exposed to Mini Horizon or providers.
- Ensure Zero not-ready, unarmed, revoked, restart or partial startup means no runtime task is admitted; never silently fall back to an unprotected process.

**Acceptance:** two isolated fixture apps use one Zero-managed Mini Horizon runtime without sharing identities, bindings, tasks, events, results, secrets, quotas or authority; a revoked app/provider cannot start or finish protected work; Zero remains the final policy decision-maker.

## 5. Mini Horizon V2 remaining platform work

The V2 local CI is green, but the current component is a library/native in-process runtime with fixture adapters. The remaining work is the transition from local mechanisms to real, authenticated, isolated services.

| Workstream | Already implemented / tested | Still actually missing |
|---|---|---|
| Contracts and extensibility | Architecture, capability/provider, app, workforce and extension design documents; Rust contracts and compatibility checks. | Formal review/freeze of V2-002, V2-002E and V2-002W; stable externally versioned wire contracts and approved extension ABI. |
| Capability/provider registry | In-memory scoped app/provider catalogues, indexed discovery, compatibility and stale revision protections. | Canonical durable registry integration, authenticated publisher/tenant authority and recovery of current signed catalogue state. |
| Bindings and grants | App/tenant-scoped in-process bindings and proof-gated access checks. | Real canonical Auth/AMF adapters, operation/effect-specific grants, credential rotation/revocation, current deployment/tenant/member/device evidence and destination recheck. |
| Dependency resolution/bootstrap | Planning, requirement/dependency resolution, host-startup preparation and recovery-input checks. | Actual service-owned bootstrap/provision/rollback pipeline that runs against verified installed providers and canonical persistence without creating partial app authority. |
| Native async task core | In-memory native task queue, progress/events, deadlines, quotas, cancellation, snapshots and stale completion fencing. | General typed capability invocation across provider transports; process/remote execution lifecycle; durable outcome/result retrieval under current authority after restart. The file journal stores request intent/outcome class, not arbitrary result payloads. |
| Package verification | Signed package manifest verification, compatibility checks, quarantine/staging and generation-fenced metadata. | Complete publisher trust root, immutable installed artifact custody, signed release chain, install/replace/rollback/uninstall workflow and audited operator approval. |
| Provider lifecycle/isolation | Health socket custody and qualification fencing; local disposable Bubblewrap and isolated-peer fixture probes passed in recorded environments. | Production supervised provider activation, exact package-to-child identity binding, process/resource/network isolation on the designated host, crash/restart/drain/upgrade/rollback/revocation and external side-effect reconciliation. Some srv22075 probes were explicitly denied by host policy; do not weaken them. |
| Persistence/recovery (SSDB) | FileTaskJournal adapter and CAS/readback/replay logic; pinned file-backed SSDB tests and disposable live service fixtures. | Canonical installed SSDB service integrated with V2 host startup; trusted insert-only witness custody (Build 006Z proved the ordinary fixture grant can rewrite the witness); managed service restart/restore and fresh authenticated V2 reconnect; durable task result custody if result retrieval across restart is required. |
| Client SDK and template | V2-owned Rust/Python starter/generator, stable app ID handling and pre-auth non-secret config; Rust in-process SDK examples and fixture reads. | Python V2 transport and general typed capability invocation; stable signed app enrollment, external process transport and independently qualified client authority. Template generation alone is not a working app runtime. |
| Capability-gap acquisition | Proposal/review/provider acquisition lifecycle specified. | End-to-end authenticated gap report, deduplication, contract review, provider build/qualification, signed registration, controlled enablement, app-specific grants and consumer notification. |
| Arcum adapters | Proposed boundaries and test fixtures exist. | Real Auth, AMF and SSDB adapters are blocked on their canonical reviewed contracts and service qualifications. ANP is required only for remote/federated execution. |
| Terminal V4 | Pinned source/fixtures and signed read compatibility labs exist. | Real installed Terminal identity, OAuth registration, verified publisher, signed release, exact V2 manifest/deployment revision, Ship/device FileRead grant, qualified provider/SSDB, approved cross-host route and one independently closed harmless read. |
| Release and operations | Local build/reproducibility, template/package verification and isolated restore drills. | Signed/version-pinned deployable bundles, managed install/update/rollback, off-host backup/restore, service restart, observability, runbooks, operator approval and production rollout evidence. |

### SSDB is a specific blocker, not a missing database stub

**CP-052 update:** SSDB-GRID Batch 402 now has a draft review branch implementing a building+flat+table-scoped, publisher-bound append-only row rule in both local Desk and remote RegistryCustody admission, plus an engine-held publisher provisioning path with per-epoch grants. Its local Authority/Reception suites pass, and a separate Mini Horizon experimental pin/runner passed the disposable service-recovery test across backup/restore and service restart. The canonical 8cf908c pin and canonical runner remain unchanged. Keep ZH-008 BLOCKED until SSDB PR #1 is reviewed/merged, the real V2 host owns the publisher, and production restart/restore/anti-rollback/fresh reconnect are qualified. Details: docs/CP-052-SSDB-BATCH-402-INTEGRATION.md.

The pinned SSDB-GRID FileWitness/ADR-016 implementation is a laboratory signed file checkpoint for the authority audit, not the Mini Horizon queued-fence witness row. It depends on a separately protected filesystem directory and explicitly does not supply a production publisher/intake service or a same-transaction SSDB write boundary. It is not sufficient to close Build 006Z. Keep ZH-008 blocked until the canonical engine/service supplies independent ordinary-grant-resistant witness publication, policy custody and restart/rollback evidence.

There is real file-backed SSDB adapter/test code. Some pinned SSDB client, storage and service fixtures have passed on disposable Linux. That is useful evidence, but not the same as an enrolled canonical SSDB service controlled by the production Mini Horizon host. The recovery witness must be written under an independently enforced insert-only custody policy; the recorded Build 006Z intentionally demonstrated that the ordinary fixture grant can rewrite it. The managed restart must observe the old service process exit, a new process start with the intended epoch, and fresh authenticated V2 readback. A file reopen, thread restart, marker or CLI stop response is not sufficient.

The task journal currently preserves replay/terminal outcome classification, not arbitrary result bytes. If users need result retrieval across restarts, design a separate read-only, deployment-bound result record with independent publication/authority checks. Do not turn a completion marker into permission to recompute or redispatch an uncertain effect.

### Terminal V4 pilot is a gated acceptance test

Do not call a pinned Terminal fixture a pilot. The first real pilot requires all three:
1. Stable V2 app ID matched to installed OAuth registration, verified publisher, signed Terminal artifact, exact manifest/version, tenant and deployment revision; independently verify the current Ship/device and exact FileRead grant.
2. Designated test host proves actual provider isolation and the approved SSDB service recovery/restore path, including stale/revoked denial.
3. One harmless provisioned file is read through the approved cross-host route and the exact bytes are independently verified and the operation independently closed. An uncertain result is reconciled, never blindly redispatched.

Production readiness after the pilot additionally requires Terminal Console/reconnect/access-revocation integration, signed install/update/rollback for both products, off-host restore and the designated-host rollout/operations checklist.

## 6. External and optional work — keep the boundaries clear

- **Arcum Horizon:** a separate repository/product. Its workforce allocation milestone H07 and the Auth/AMF/ANP contracts are external gates. The remote workforce adapter is optional for the first native-host Terminal pilot; native Mini Horizon execution must work without Horizon.
- **SSDB GRID:** canonical storage dependency; use the pinned source/contract and independently qualify installed service, witness custody, backup/restore and restart.
- **Auth / AMF:** canonical identity and operation authorization; do not replace them with V2-local fake production authority.
- **ANP:** remote/federated transport; not needed for the local-only first pilot, required before claiming multi-host/remote-worker execution.
- **main:** intentionally unchanged. Integration being complete does not mean mainline promotion or deployment. Promote only after the release/security acceptance gates and explicit approval.

## 7. Recommended execution order — updated 2026-12-24

1. **CP167 source reconciliation — DONE for import/local validation.** The exact source is imported with provenance; CP161–CP166 and CP167 evidence ledgers verify after restoring the omitted serial logs; the Zero Core build/portable suite and lifecycle/RPC tests pass locally. Still required: fresh AArch64 QEMU capture from this unified checkout and live Zero OS 21C image integration. Keep the external CP series distinct from ZH-CP history.
2. **Review ADR-0001 and approve the unified dual-mode architecture.** Define one Zero-Horizon core, its Zero Security and Horizon Execution responsibilities, the privilege boundary, mode selection, capability profiles, receipts and no-downgrade behavior. ADR-0001 remains PROPOSED until reviewed.
3. **Freeze shared contracts.** Define principal/app/publisher identity references, tenant scope, capability/provider bindings, task/attempt/generation lifecycle, deadlines, cancellation, audit, recovery and mode/security-profile receipts. Do not accept caller-supplied identity as proof.
4. **Implement Host OS mode (without Zero OS).** Build the host adapter, host capability discovery, least-privilege process launch, available isolation/resource controls and explicit degraded-profile reporting. Reject any workload that requires Zero-only controls.
5. **Integrate Zero OS mode (with Zero OS).** Wire Horizon scheduling to the reconciled owner-mediated dispatcher through typed authenticated requests/receipts. Validate measured manifest selection, admission, query, owner-mediated stop, revocation and retryable cleanup. Preserve the crypto-broker TCB boundary.
6. **Integrate canonical services and providers.** Complete real Arcum Auth enrollment, key rotation and revocation; canonical SSDB GRID publisher custody, persistence, restart/restore and anti-rollback; live provider registration/readiness/qualification. Add AMF/ANP routing only for explicitly enabled remote services.
7. **Qualify applications.** Run the same app/task/capability contract tests in both modes with separate security assertions. Complete the Terminal V4 first pilot with verified publisher/app identity, real grants, qualified provider/storage, an independently verified harmless operation and revocation tests.
8. **Close platform, security and operations gates.** Native KVM/Firecracker/jailer and TPM-backed anti-rollback/attestation where required; physical power-loss and provider-snapshot rollback; independent LSM/BPF/Guardian and host-root/hypervisor review; signed packages, install/upgrade/rollback, backup/restore, observability and runbooks.
9. **Keep Arcum Horizon optional and external.** Only add a narrow adapter after its own H07 and Auth/AMF/ANP/ANP-route contracts qualify. Zero Horizon's local Host OS and Zero OS modes must not require Arcum Horizon.

Parallel work is acceptable for non-conflicting contract drafts, host capability probes, test harnesses and external adapter reviews. Do not have two builders edit the same files or change the security-authority boundary without coordinated review.

## 8. Do not count these as completion

- Zero Core QEMU TCG tests as hardware isolation or host-root confidentiality.
- The CP-047 data-key inactivity timer as kernel TASK_STORAGE revocation.
- Socket-close revocation as descendant cleanup.
- The local seal journal as anti-rollback against host root/provider control.
- A compiled broker with --e2e-production-test as normal production launch.
- Cross-compiling x86-64 or booting an x86 QEMU TCG guest as native x86 hardware qualification.
- A Bubblewrap health probe as a production provider lifecycle.
- A file-backed SSDB adapter, fixture thread or test service as the canonical installed SSDB service.
- A V2 template or signed-read fixture as a Terminal V4 live pilot.
- A merged integration branch as mainline promotion, deployment or security approval.

## 9. Immediate next engineering batch

**First remaining host-level step: qualify the x86_64 BPF-LSM+BTF kernel candidate, then connect CP167 Zero-native dispatch through an authenticated 21C boot.** The separate 21C network-enabled x86_64 kernel candidate now has `CONFIG_INET=y`, `CONFIG_VIRTIO_NET=y` and `CONFIG_VIRTIO_PCI=y`; a disposable QEMU TCG initramfs passed 3/3 DHCP, gateway ping and DNS boots. This test used `lsm=capability` and direct `-kernel/-initrd`, so it does not qualify Zeromium policy, the UEFI/D4 measured boot chain or the app stack. The original four-disk lab image remains unchanged; its raw image SHA-256 is `c41061d5bd55c3c9611d049ab427732e390ae49a5225122b98a9ca7075bc9d64`, and its `IMG.sha256` manifest is now corrected and verifies. The original kernel is retained as a dated backup. The original 21C kernel config has BPF syscall/events but lacks `CONFIG_BPF_LSM` and `CONFIG_DEBUG_INFO_BTF`; CP167's `seal.c` uses raw `bpf(2)` map/program/link operations and needs BPF LSM plus kernel BTF. The 21C `/sys/kernel/security/zerocore/daemon` endpoint belongs to its separate `zcored` service and is not a drop-in CP167 broker interface. The first x86_64 BPF-LSM+BTF+network candidate built but CP167's `task_free` link returned `EBUSY`; a temporary trampoline diagnostic showed no existing extension or attached programs. The config had `CONFIG_FTRACE=y` but `CONFIG_FUNCTION_TRACER` disabled, so a second candidate is being built with `CONFIG_FUNCTION_TRACER=y`, `CONFIG_DYNAMIC_FTRACE=y` and `CONFIG_DYNAMIC_FTRACE_WITH_REGS=y`. It must then pass `run-x86-qemu-runtime-qualification.sh` and a combined Zeromium+BPF LSM policy/boot review. The x86_64 `arcum-broker` static cross-build is not runtime-qualified for the current image: `crypto.c` dlopens `libcrypto.so.3`, the static link emits glibc's dlopen warning, and the 21C rootfs has no `/lib` or `/usr/lib` runtime tree or x86_64 OpenSSL 3 library. No broker was staged. Resolve this with an audited x86_64 glibc + OpenSSL 3 runtime/link strategy or a reviewed crypto-backend change before integration. A fresh read-only `zero-app status --json` on era reports `overall=degraded`: no canonical SSDB GRID binary is pinned at `/var/lib/arcum-zero/bin/ssdb`, seven file-backed plaintext lab racks remain, embedded Mini Horizon is memory-lab with a DenyAll bundle verifier, Zero AI is CODE_ONLY, and component runtime/ANP router are not installed. The canonical `TEST11R/ssdb-grid` branch `build/canonical-grid` (HEAD `64f88a68`) explicitly labels itself laboratory-only; its latest checkpoint keeps the listener offline, `ssdb grid enable` refused, I-024 and D3/D4/D5/D6 open, and it is not a production dependency to install. `zero-app.service` is inactive; its unit declares `Delegate=cpu memory pids` and `ZERO_RUNTIME_CGROUP_ROOT=auto`, but its startup preparation has not been owner-approved or run. `zero-horizon.service` runs in Host OS mode because `/run/zero-core/supervisor.sock` is absent. Next: finish BPF-LSM+BTF qualification; resolve the x86 broker crypto runtime; obtain a production-qualified SSDB GRID release; start/qualify the delegated runtime only with owner approval; install/verify Mini Horizon bundle trust keys and component runtime; reconcile the `ai evaluate` actor schema; then activate the CP167 broker socket and rerun APP_SPAWN/APP_QUERY/APP_STOP through the integrated, measured 21C image. Native KVM/Firecracker/jailer and hardware/TPM qualification remain separate gates. No service was started/restarted and no SSDB enrollment or table mutation was performed during this audit.

**In parallel, documentation/contract work only:** revise ADR-0001 for Mini Horizon V2 + Zero Workload and the two operating modes; specify the Zero Workload Host OS and Zero-native backends, mode-specific security profiles, shared identity/task/capability models and fail-closed no-downgrade semantics. Do not declare the architecture accepted until reviewed.

**After source reconciliation and accepted contracts:** connect Horizon scheduling to the native dispatcher; implement the Host OS adapter; qualify both modes against a shared application/task conformance suite; then complete canonical Auth, SSDB GRID, provider readiness, optional AMF/ANP routing and the Terminal V4 pilot.

**Still open release gates:** native KVM/Firecracker/jailer and attestation where required, TPM-backed anti-rollback, physical power-loss and snapshot rollback, independent kernel/LSM/BPF/Guardian review, signed packages, install/upgrade/rollback, off-host backup/restore and production operations.

No deployment, production data mutation, service installation, ordinary-host Zero arming or main-branch promotion is authorized by this plan.


**ZH-T078 follow-up:** The BPF-LSM+BTF x86_64 candidate initially returned `EBUSY` for CP167's task_free link because `CONFIG_FUNCTION_TRACER` was disabled despite `CONFIG_FTRACE=y`. Enabling FUNCTION_TRACER, DYNAMIC_FTRACE and DYNAMIC_FTRACE_WITH_REGS resolved the immediate attach failure; full-seal-init, Guardian owner-death and task-free cleanup each passed once. Temporary kernel diagnostic instrumentation was removed and the source tree restored clean; clean candidate bzImage SHA-256 is `35abf642809462d6834ac690e726710e21eca644b29127bf812b5834b298d47a`. A 3-run, seven-mode CP167/Guardian matrix is in progress. This lab config also has DEBUG_FS, KPROBE_EVENTS and UPROBE_EVENTS enabled. Zeromium's source explicitly treats debugfs/tracefs and per-target tracing/probe mediation as an open gap; the BPF LSM candidate is not production-qualified until these interfaces are restricted and independently reviewed.


**ZH-T078 combined LSM result:** CP167 x86_64 now passes with both BPF LSM and Zeromium active. The combined stack correctly denies `bpf_probe_read_kernel` through `LOCKDOWN_BPF_READ_KERNEL`; Zero Core was updated to use BTF-typed direct field reads, and successful-fork publication now uses a `wake_up_new_task` fentry hook. The procfs exception is based on the exact 64-bit `/proc/cmdline` inode identity; a new guest assertion proves the owner can read cmdline/status, a non-owner is denied status with EPERM, and cmdline remains readable. Combined LSM QEMU matrix passed 21/21 (seven modes × three fresh runs); the additional procfs policy full-seal-init test passed. The x86 runner now includes Zeromium by default. The disposable initramfs still lacks readable `zcored` measurement and reports policy bind disabled, so this is not measured production boot. The x86 lab config also enables DEBUG_FS/KPROBE_EVENTS/UPROBE_EVENTS with FUNCTION_TRACER; tracefs/debugfs and per-target tracing/probe mediation remain security review gates. AArch64 parity qualification is in progress.


**ZH-T078 AArch64 parity result:** Built an AArch64 21C kernel with BPF LSM, BTF, FUNCTION_TRACER and DYNAMIC_FTRACE_WITH_ARGS; task_struct BTF parsed. Combined `capability,bpf,zeromium` QEMU Cortex-A72 TCG full-seal-init and procfs policy passed 3/3, and the full seven-mode Guardian/task-free matrix passed 21/21. All 21 logs show 18 BPF links loaded; CP102 primary/standby failover passed 3/3. AArch64 Image SHA-256 `61aaa2d5e031d656e287a4c2b0e9357566a487ac5901badfb9aeeb961f840588`. Evidence is in `checkpoints/evidence/ZH-T078-ARM64-COMBINED-LSM-20261226/`. The test rootfs still lacks readable zcored measurement and policy binding is disabled; this is not a measured production boot. The x86 and AArch64 combined LSM guest matrices are now both 21/21, but authenticated D4/zcored identity, tracefs/debugfs hardening, native hardware/TPM and independent review remain open.


## ZH-T078 cross-architecture combined LSM closure (2026-12-26)
The CP167/Guardian combined Zeromium+BPF LSM integration tranche is now complete for QEMU qualification: x86_64 passed 21/21 and AArch64 passed 21/21 across the same seven modes (42/42 total), with the procfs owner/non-owner policy E2E passing on both architectures. Evidence and SHA256SUMS are stored under `checkpoints/evidence/ZH-T078-X86-COMBINED-LSM-20261226/` and `checkpoints/evidence/ZH-T078-ARM64-COMBINED-LSM-20261226/`. The Zero Core BPF programs no longer use `bpf_probe_read_kernel`; they use BTF-typed direct reads, `wake_up_new_task` fentry for fork publication, and exact 64-bit procfs cmdline inode identity. This does **not** mean production qualification: the disposable initramfs lacks readable `zcored` measurement and policy binding remains disabled; DEBUG_FS/KPROBE_EVENTS/UPROBE_EVENTS and tracefs/debugfs mediation need hardening and independent review. The signed measured boot, KVM/Firecracker/jailer, TPM/provider anti-rollback, power-loss/snapshot rollback, external SSDB GRID/Arcum Auth/AMF/ANP/Mini Horizon integration, Terminal V4 app pilot, signed release operations, and owner sign-off remain outstanding.


## ZH-T082 — crash-recoverable local restore (2026-12-27 IST)

The local encrypted `.zhbak` restore path now has a durable prepared/committed journal, an owner-only `.restore-in-progress` guard, idempotent Panel startup rollback, and a Mini Horizon startup refusal while a restore remains unresolved. Panel integration tests pass 21/21, including subprocess SIGKILL at three restore cutpoints; the Rust 1.85 release suite passes 230/0/1 ignored across 41 harnesses, strict Clippy and `components/mini-horizon/ci/check.sh` pass. This does not qualify physical power loss, storage-controller behavior, provider snapshot rollback or off-host recovery. The custom AES-256-CTR/PBKDF2/HMAC envelope remains subject to independent cryptographic review. Canonical SSDB GRID and Zero Core/TPM state are not included in the local bundle; ZH-052.02 and ZH-011 remain IN PROGRESS. See `checkpoints/ZH-T082-2026-12-27.md`.


ZH-T083 adds a second crash boundary to local restore qualification: recovery itself can be SIGKILLed after one rollback rename and a subsequent invocation resumes; committed journals are finalized without undoing new state; invalid data-dir journal bindings fail closed without mutation. Panel integration suite now 24/24, broader Python integration discovery 29/29, and full Mini Horizon CI passes strict Clippy plus 269/0/1 ignored across 47 Rust harnesses and all build/Python checks. This remains process-kill evidence only, not physical power-loss/provider snapshot/off-host qualification. See `checkpoints/ZH-T083-2026-12-27.md`.


ZH-T084 adds strict same-origin evidence fallback to the Terminal V4 Administration login and sign-out CSRF gate. It accepts a single exact Origin or constrained browser Fetch Metadata/Referer proof, rejects duplicate/non-text/mismatched/cross-site evidence, and sets a same-origin Referrer-Policy for the Admin UI. Unit + crate tests pass (68/0/2 ignored); non-strict Clippy has no Admin-file warning. Signed-in Admin browser E2E and production deployment remain open; no operator token was provisioned and no service was restarted. See `checkpoints/ZH-T084-2026-12-27.md`.


ZH-T085 (2026-12-27) requalified the published fail-closed CP167 activation guard with full Mini Horizon CI: 269 Rust passed / 0 failed / 1 ignored across 47 harnesses, formatting, strict Clippy, builds and Python groups all pass. Raw CP167 socket reachability does not activate Zero-native and forced Zero OS fails closed; plaintext APP_* remains a test harness. This is not a real authenticated owner proxy, signed D4 boot, live APP_SPAWN receipt or hardware qualification. See `checkpoints/ZH-T085-2026-12-27.md`.


ZH-T086 closes the systemd ordering gap in T082/T083: the generated runtime unit now runs `zero-horizon-panel --recover-only --config ...` as `ExecStartPre`, before `mini-horizon-runtime`, and the helper is installed even when the HTTPS Panel is disabled. Invalid journals fail the pre-start step. Panel tests 28/28, broader integration 33/33 and full Mini Horizon CI 269/0/1 ignored across 47 Rust harnesses with strict Clippy/build/Python checks pass. Top-level activation state is now `zero_native_owner_proxy_verified`; a legacy raw-socket status token is not treated as native. The live `era` unit has not yet been updated/restarted, and controlled restore reboot/power-loss/provider rollback, off-host/canonical storage/Zero Core recovery and independent review remain open. See `checkpoints/ZH-T086-2026-12-27.md`.


ZH-T087 deployment (2026-12-27): the T086 recovery `ExecStartPre` hook, T086 Rust release runtime binary, Panel recovery helper and rendered CLI are installed on `era`; systemd daemon-reload and manual `--recover-only` under the service identity passed. Runtime, Panel and Terminal services were not restarted; existing process PIDs are unchanged. The next real start will exercise pre-start recovery, but the deployment has not yet been tested through a restart/reboot with an interrupted journal. See `checkpoints/ZH-T087-2026-12-27.md`.


ZH-T088 (2026-12-27): actual runtime systemd restart executed the recovery `ExecStartPre` successfully (journal-confirmed status 0 and `local runtime restore recovery complete`), then Mini Horizon started in Host OS mode. Panel was restarted to load T086 status behavior. T084 Admin-hardened Terminal V4 `arcum-zh-host` release binary was installed with a rollback copy, but Terminal was not restarted to preserve live User/Admin sessions. All HTTPS ports 39443/39444/39445 return 200. Real interrupted-restore rollback/reboot, physical power-loss/provider/off-host/full-platform recovery, independent crypto review, signed browser E2E, production CP167 owner proxy, signed D4 boot, canonical dependency integration and hardware gates remain open. See `checkpoints/ZH-T088-2026-12-27.md`.


## ZH-T090 — Zero Core host test requalification (2026-12-27)

The Zero Core host test runner has been reconciled with the current implementation and this AArch64 host without weakening security checks. Runtime directories in the fixture are created as private 0700 directories to satisfy the nonce-journal ownership/mode invariant. Auth-only broker readiness waits on the socket and pre-arm test pin/measurement files rather than sending plaintext STATUS. Stale output assertions were aligned with the current nonce and channel tests. The runner treats the host's Apport-piped core_pattern and x86-64-only ptrace/red-team probes as BLOCKED, and its evidence exporter now tolerates artifacts not generated on this architecture.

On ERA (Ubuntu 24.04 AArch64, 7.0.0-1017-oracle), `sudo make -j2 test` exits 0; the custody verifier covers recorded CP056–CP150 and CP081–CP102 source/marker checks. The host runner reports 147 PASS markers, 3 BLOCKED and 1 root-context SKIP. The separate non-root mode-0400 DAC test passes 1/1; Terminal V4's five non-root ignored tests pass 5/5. `make -j2 test-portable` and `make test-auth-lab` pass.

This is a host software qualification only. It does not qualify the Apport core-dump handler, x86-64 red-team probes, native KVM/Firecracker/jailer, measured D4/zcored guest, production CP167 owner proxy, actual Zero-native APP_SPAWN, physical power loss/provider snapshot/off-host recovery, independent security review or release. No live service or production data was changed.


## ZH-T091 — Terminal V4 Radio Phase 5 (2026-12-26)

T091 adds the local-lab Radio implementation on top of the Terminal V4 Phase 1–4 work. arcum-domain::radio defines Timeline posts, channel messages, member Inbox items/read state and blob metadata. arcum-store::radio provides a private per-Ship Purpose::Radio RACK, fence/counter, content-addressed local blobs and fixture provisioning. Terminal Bridge exposes authenticated Timeline/Chats/Inbox CRUD/read-state and blob upload/list/download routes; the Bridge UI adds Timeline, Chats, Inbox and Cloud Blobs panes.

Security and data rules in this tranche:
- Radio metadata is scoped to one Ship RACK. An Inbox recipient must resolve to an enrolled member of that same Ship.
- The user-visible Public timeline scope is still local to the current Ship; no global or cross-Ship feed/federation is claimed.
- Local blob directories/files use 0700/0600. Reads require a regular file, private mode, expected size and SHA-256 matching the content-addressed key; symlink substitutions and tampered bytes fail closed.
- Unique blob uploads reserve db-commercial quota using CAS before durable publication. Known pre-publication failures roll back; an ambiguous metadata write retains the reservation for reconciliation. Deduplicated content does not charge quota again.
- Blob upload limit is 8 MiB. Delete/GC, last-reference quota release, remote S3/Arcum-sharded storage, attachment picker in the UI, and event push/realtime transport remain unimplemented.

Verification on ERA / AArch64 using the Rust 1.89 workspace and an isolated /tmp Cargo target:
CARGO_TARGET_DIR=/tmp/zh-t091-radio-root cargo test -p arcum-domain -p arcum-store -p arcum-control -p arcum-zh-host --locked — 172 passed, 0 failed, 2 ignored. Non-strict cargo clippy for the same crates with --all-targets --locked exits 0; existing warnings across the older workspace remain. git diff --check and rustfmt checks for the two new Radio Rust modules pass. JavaScript syntax could not be checked because Node/Deno/QuickJS are not installed on ERA.

This is source and fixture qualification only. The live Bridge JSON config has not been changed to mount Radio, no services were restarted, and no live Radio database was provisioned. No browser E2E or canonical SSDB GRID test has run. Do not count the local libssdb adapter or test fixture as production SSDB GRID. No claim is made for global public feeds, real-time messaging, AI Pilot grant enforcement, cross-Ship inbox, or production attachments.

Next acceptance criteria:
1. Add and qualify canonical SSDB GRID persistence/restart/recovery and distinct live Radio store identity.
2. Add explicit authorization tests for cross-Ship reads/writes and prove the live runtime only exposes the current Ship's Radio.
3. Complete blob deletion/garbage collection/reference-count lifecycle and quota release with crash/reconciliation tests.
4. Add authenticated browser E2E on a disposable account and prove upload/download, no-store behavior, unread/read and cross-Ship denials; do not use production secrets.
5. Add attachment selection/linking in the UI and event/webhook/realtime delivery only after their independent contracts are specified.
6. Keep owner proxy, measured D4 boot, hardware/TPM, provider/off-host rollback, independent security review, signed packages and production release gates open.

No services were restarted, no live Radio configuration or production records were changed, no keys/tokens were read or modified, and no deployment or main-branch promotion was authorized by T091.
