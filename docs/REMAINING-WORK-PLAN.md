# Zero-Horizon — Remaining Work and Acceptance Plan

**Prepared:** 2026-12-20
**Repository:** TEST11R/zero-horizon
**Baseline landing branch:** integration/mini-horizon-v2-import
**Baseline HEAD:** 9137c0012482972699bd72685fb7754e5249b3e9
**Baseline tree:** 2a1270bfecb15f38f032769ad732bc45e4593687

This is the current work plan for the unified Zero-Horizon workspace. It reconciles the source tree, CP-047/048 evidence, the milestone register, Mini Horizon V2 component roadmap and the live pilot acceptance checklist. It supersedes older handoff summaries when their status or test counts conflict with this document.

## 1. Executive reality

Zero-Horizon has a substantial tested implementation. It is not an empty prototype. But it is also **not a production-ready protected execution platform**, and Mini Horizon V2 is **not yet an installed, isolated, persistent application runtime**.

There are three different completion questions:

1. **Has the development work been merged?** Yes. The final branch ancestry audit found zero unmerged local development branches, zero unmerged remote development branches and zero open PRs at the time of that audit. PRs #1–#5 are merged into the integration branch.
2. **Does the current source build and pass its recorded tests?** Yes, for the recorded environments. Current Mini Horizon V2 CI was rerun against this merged workspace on 2026-12-20 and passed. Zero Core full-build/portable tests and the CP-047 guest matrix passed on the merged source before the documentation-only CP-048 update.
3. **Does the platform yet satisfy the intended security and product guarantees in a real deployment?** No. CP-059 replaces the global task-list scans with a fixed 128-slot protected-group index. CP-060 additionally proves a reused numeric workload PID cannot cause the reaper to signal a new untracked process, and verifies that the 64-workload limit rejects admission 65. The remaining Zero Core work is broader task exit/reap, TID/thread and nested namespace/clone3 qualification, durable post-ARM Guardian restart/re-enrollment and identity reconstruction, production host/hardware qualification and independent security review. CP-073 qualifies the actual helper-return/ACCEPTED-persistence interruption and standby recovery case; CP-075 now qualifies broker-owned teardown after simultaneous loss of both Guardians. The real Zero-managed Mini Horizon process boundary, canonical service/authority integrations and Terminal V4 live pilot are also not complete.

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

**CP-056–CP-072 boundary:** CP-056 adds the packed CLOSED/in-flight counter, pending-task tracking, paired success/failure completion hooks and a five-second fail-closed drain. CP-057 adds sequential real-kernel transient fork/exit/reap churn. CP-058 forces a successful fork to remain inside sleepable task_alloc after reservation and before sched_process_fork publication; the owner closes admission while the ticket is outstanding, waits for zero, then kills and wait-reaps the supervisor and child. It also injects a post-reservation copy failure and proves pending-key rollback makes the later task_free callback idempotent. CP-059 replaces the global task-list scan with a fixed 128-slot array (64 workload admissions plus 64 supervisor slots), storing PID/role/start-time and resolving each PID through a referenced-task kfunc. The BPF map iterator revalidates exact TASK_STORAGE group/generation/policy/slot/role/lifecycle before signaling; every acquired task reference is released. Each revoke/kill pass scans 128 slots plus the terminal callback, so the two-pass log is exactly 258 callbacks irrespective of unrelated host task count. CP-059's init/arm/expiry/held-fork/failed-fork matrix passes 15/15 boots. CP-060 proves numeric PID reuse is rejected by workload start_time (3/3) and fills all 64 workload slots while denying admission 65 with EPERM (3/3). CP-061 enrolls two supervisors into distinct upper-half inventory slots; each publishes one workload, and expiry revokes/signals/reaps both supervisors and both workloads (3/3). CP-062 fills all 64 supervisor slots, rejects supervisor 65 with E2BIG, authorizes all 64 and expires/reaps all 64 (3/3); each run reports 258 callbacks, 64 matches/signals, zero failures and 64 wait-reaps. CP-063 changes supervisor publication to TASK_STORAGE-first ordering, transactionally restores PENDING after inventory-update failure, fails closed if rollback also fails, and repairs an unindexed partial record on retry without double-counting; its actual map-update fault matrix and one-supervisor expiry/reap passed 3/3 fresh AArch64 QEMU TCG boots. CP-064 then exits the broker/owner immediately after ARM and verifies in 3/3 fresh AArch64 QEMU TCG boots that a supervisor fork after the fixed deadline is denied with EPERM, while its already-running supervisor and workload survive beyond expiry because no independent reaper is active. CP-064 is a negative qualification and release blocker, not a teardown pass. CP-065 adds a pre-authorised exec-separated Guardian and passes 3/3 broker-owner-death plus 3/3 fixed-lease-expiry fresh AArch64 QEMU TCG boots. CP-066 adds a second frozen Guardian identity and a peer completion-token protocol; owner-death, lease-expiry and primary-crash/standby-takeover each pass 3/3 fresh boots. Every run denies broker-owner kill/pidfd_send_signal and unrelated-root BPF lookup, iterator creation and Guardian SIGKILL, then reports 258 callbacks, two exact matches, two accepted signals, zero failures and both members wait-reaped. Evidence and SHA256SUMS are under zero-core/tests/results/cp065-guardian-owner-loss-20261220/final/ and zero-core/tests/results/cp066-guardian-pair-failover-20261220/final/. The fixed 24-hour TTL has no in-place renewal. CP-067 adds a frozen 128-slot signal-progress map with UNTOUCHED, INFLIGHT and ACCEPTED states; the BPF kill pass persists INFLIGHT before signal delivery and ACCEPTED after successful delivery or a verified terminal state. The standby skips ACCEPTED slots, retries live INFLIGHT slots, and safely skips a stale INFLIGHT slot when its workload was already auto-reaped. ARM also verifies that a userspace update to the frozen progress map is denied with EPERM while BPF reaper writes remain functional. The three seeded-state scenarios passed 3/3 fresh AArch64 QEMU TCG boots each (9/9 total); every run reports 258 iterator callbacks and zero failed signals. Evidence and SHA256SUMS are under zero-core/tests/results/cp067-guardian-reaper-progress-20261221/final/. CP-068 kills the standby Guardian while the primary remains active, then exits the broker owner; the primary independently detects owner death, closes admission and reaps both protected members. This passed 3/3 fresh AArch64 QEMU TCG boots with 258 callbacks, two exact matches, two accepted signals and zero failures. It does not qualify simultaneous loss of both Guardians. Evidence is under zero-core/tests/results/cp068-standby-crash-primary-active-20261221/final/. CP-069 kills both Guardians after ARM, waits for the fixed supervisor lease to expire, and asks the still-running supervisor to fork. Across 3/3 fresh AArch64 QEMU TCG boots the post-expiry fork is denied with EPERM while the already-running workload remains alive. This establishes fail-closed admission after simultaneous Guardian loss, not automatic teardown: with both Guardians gone, no reaper remains to terminate existing members. Evidence is under zero-core/tests/results/cp069-dual-guardian-loss-20261221/final/. CP-070 adds a test-only direct update probe for Guardian identity slots 1 and 2 after ARM; both replacement pid_tgid writes are denied with EPERM in the same 3/3 fresh boots. This proves the frozen identity map cannot be rewritten by the broker after ARM; it does not implement Guardian restart or durable re-enrollment. CP-072 adds a bounded pre-ARM replacement API: only the last registered Guardian slot may be removed, only after its pidfd proves the Guardian dead. A live Guardian is rejected with EBUSY; pidfd POLLIN is observed before waitpid reaps the PID to avoid a numeric-PID reuse window; a dead Guardian's identity slot, task-storage and PID inventory entries are cleaned and the slot can be reused. After ARM, unregister is rejected with EPERM. The disposable QEMU test exercises dead-slot cleanup, replacement registration and post-ARM lockout. This passed 3/3 fresh AArch64 QEMU TCG boots; each also reran the CP-071 map-FD custody assertions. CP-071 adds a separate live-Guardian guest mode. A foreign pre-existing task receives a map FD inherited before ARM, a duplicate made before ARM, and a third FD transferred by SCM_RIGHTS after ARM. All three BPF_MAP_LOOKUP_ELEM attempts are denied with EPERM; pinned-map BPF_OBJ_GET rediscovery, BPF_OBJ_PIN and BPF_MAP_CREATE are also denied, while the owner retains map lookup. This passed 3/3 fresh AArch64 QEMU TCG boots. The updated default runner smoke matrix also passed 3/3 boots each for full-seal-init, map-fd-custody and guardian-lease-expiry (9/9 total).

**CP-074 — pidfd liveness and durable broker recovery:** pidfd_alive() now polls the retained pidfd rather than sending signal 0, so process-liveness checks remain available under the Guardian's signal-0 seccomp blindfold and AppArmor's signal policy. The focused liveness test covers live, exited and invalid descriptors. The seal recovery journal tests now recompute CRC after tampering and still reject duplicate sequence numbers and skipped state transitions. Before the broker reports a session armed, it reopens and validates the fsync'd journal state, generation and sequence. The broker/owner QEMU TCG matrix passed fresh startup 3/3 (ARMED generation 1, sequence 3), interrupted-ARMED recovery 3/3 (fresh owner proof closes generation 1, then ARMED generation 2, sequence 7), and corrupt-journal refusal 3/3; all nine runs include owner auth-unlock, same-session PUT/GET and HALTED/key_held=0 after channel close. The full make all, make test-portable, CP056–CP074 source checker, Python compilation, runner syntax checks and git diff --check passed. Evidence is under zero-core/tests/results/cp074-broker-recovery-20261221/release-final/. These tests establish local journal integrity and broker recovery behavior; they do not provide a hardware-backed anti-rollback floor against a malicious host root that can restore an older journal and its surrounding disk state.

**CP-076 — durable terminal Guardian-loss journal:** the recovery journal now records `GUARDIAN_LOST` (state 5) only from the exact active ARMED generation after broker confirmation that both retained Guardian pidfds are exit-ready. The broker fsyncs and re-reads the journal, verifies state=5/generation/sequence, logs a readback marker, and then invokes its CP-075 emergency reaper. Broker startup treats this terminal state as interrupted recovery and requires fresh owner proof plus a strictly higher generation; it cannot resume the old generation. Journal transition, CRC/replay and ambiguous-fsync tests pass; broker builds and the portable suite pass. One explicit AArch64 QEMU guest trace verifies state=5/generation=1/sequence=4, emergency reaping, HALTED and key wipe. However, repeated three-boot broker-level acceptance with per-run journal markers is not yet established due incomplete/stalled later-run logs; keep CP-076 PARTIAL until that isolated matrix passes 3/3. Evidence traces are in `/tmp` only and are not committed as acceptance evidence.

**CP-075 — automatic teardown after dual-Guardian loss:** the production broker now watches both Guardian pidfds during authenticated receive and invokes immediate owner-thread group revocation when both exit. A test-only QEMU fixture starts both Guardians, arms the broker, creates a protected child from the authorized supervisor, holds an authenticated owner channel, then lets both Guardians exit. The broker reaper terminates the protected child, accounts for the broker supervisor itself (`matched=1 signaled=1 failed=0 self=1`), halts and wipes the held key. The broker-level e2e passed 3/3 fresh AArch64 QEMU TCG boots; the focused receive watchdog also passed 3/3. Evidence and SHA256SUMS are under zero-core/tests/results/cp075-dual-guardian-broker-fallback-20261221/final/, with a timing-hardened 3/3 rerun in final/timing-hardened-rerun/; that follow-up changed only the test-fixture Guardian delay (12 seconds), held-channel client timeout (20 seconds) and runner wait window (25 seconds), not production timing. CP-075 closes the automatic teardown gap after simultaneous Guardian loss while the broker and authenticated session are alive; post-ARM Guardian restart/re-enrollment and durable reconstruction of Guardian identity/map/link custody across broker restart remain open.

**Remaining code/security work:**
1. Expand lifecycle qualification beyond CP-058–062: normal task exit/reap interleavings, PID/TID reuse outside the tested `ns_last_pid` case, nested PID namespaces, threads, clone3 flags, larger high-fan-in and simultaneous revoke/exit/admission. The held-fork/revoke, injected failed-fork rollback, 16-child concurrent wave, exact PID-reuse negative control, two-supervisor teardown and full 64-supervisor expiry are qualified; other variants remain open.
2. CP-066 closes the primary-Guardian-crash-before-reaper-completion case with one standby. CP-067 qualifies deterministic takeover from pre-seeded ACCEPTED, live-INFLIGHT and already-reaped-INFLIGHT slot states (3/3 fresh AArch64 QEMU TCG boots each). CP-073 now injects the actual interruption after send_signal_task returns success and before ACCEPTED persistence: the primary dies with the member still INFLIGHT, and the standby takes over and finishes the same generation. This passed 3/3 fresh AArch64 QEMU TCG boots, each with two matches, two accepted/signalled members and zero failures. CP-073 also handles a retry that observes PF_EXITING before helper entry by avoiding a duplicate signal; unreadable flags fail closed, and helper errors are only accepted with verified terminal task state. CP-068 qualifies standby crash while the primary remains active (3/3 fresh boots); the surviving primary later detects owner death and reaps both protected members. CP-069 qualifies simultaneous loss of both Guardians: after the fixed lease expires, new supervisor fork admission is denied with EPERM in 3/3 boots while the pre-existing workload remains alive. This is fail-closed admission only; without a surviving Guardian, existing tasks are not automatically reaped. CP-075 now qualifies automatic teardown after dual-Guardian loss in 3/3 fresh AArch64 QEMU TCG broker-level boots, with a second timing-hardened 3/3 rerun. Still open are durable reconstruction of Guardian identity/map/link custody across broker restart and post-ARM Guardian recovery/re-enrollment. CP-072 adds controlled pre-ARM re-enrollment only; it cannot replace a Guardian after ARM. CP-071 qualifies inherited, duplicated, pre-opened and SCM_RIGHTS-transferred BPF map descriptors plus pinned-map rediscovery after ARM; broader descriptor custody for every map/link type and every pre-existing holder remains subject to review. CP-070 only proves post-ARM identity-map writes are frozen; it does not provide a restart protocol. CP-074 now passes a live signed-owner-channel broker/owner e2e under the documented AArch64 QEMU TCG test-only outer-runtime bypass, with AppArmor/Landlock, both Guardians, owner-authenticated unlock, same-channel PUT/GET and fail-closed channel-close teardown. It also verifies durable ARMED journal readback on fresh startup and after interrupted-ARMED recovery. This is not qualification of the normal nested KVM/Firecracker/jailer production launch path or a native hardware deployment. Keep both Guardians non-terminable by broker owner and unrelated root; do not weaken exact pid_tgid identity to a reusable PID or grant unrestricted root access to the reaper. Workload slots are not recycled within a group generation.
3. Keep the current signed supervisor lease fixed-TTL with no in-place renewal for the first release. Any future renewal/replacement must be owner-authenticated, generation-bound, broker-mediated and stale-generation safe; do not make frozen maps mutable to the supervisor.
4. Tie lease generation, recovery journal, task group generation, supervisor pid_tgid/pidfd identity, Guardian identity and broker/Guardian restart into a durable transition. Process-local highest_generation is not a host-root-proof replay floor. Do not weaken exact owner identity to reusable PID or grant unrestricted root access to the reaper.
5. Prove map-FD custody remains closed through inherited/duplicated/transferred/pre-opened/rediscovered descriptors.
6. Qualify host/provider anti-rollback, physical power-loss, normal production KVM/Firecracker/jailer/attestation, native x86 host and independent kernel/BPF review.

**Acceptance:** supported-kernel tests show pre-deadline admission works; at/after deadline new admissions fail; the admission gate reaches a stable drained state; every successfully published admission is present in the frozen userspace inventory and exact TASK_STORAGE identity is revalidated before signaling; no task_alloc race leaves a runnable untracked child; bounded scans stay at 258 iterator callbacks for the two fixed 128-slot passes; owner loss and fixed lease expiry trigger the independently authorised Guardian to close/drain/revoke and reap all existing members; primary death during the helper-return/ACCEPTED-persistence interval is qualified by CP-073; standby crash is qualified by CP-068; simultaneous dual-Guardian-loss teardown is qualified by CP-075; post-ARM Guardian restart/re-enrollment and durable identity reconstruction still need qualification without stale-generation resurrection; live production broker signed-channel/AppArmor/Landlock e2e passes; all targeted processes exit and are reaped; idle and fragmented encrypted frames cannot bypass expiry; repeated fresh boots and independent kernel/BPF review pass.

### Z2 — durable owner/lease/replay lifecycle

**Current:** The broker has an append-only local seal journal with PREPARING/ARMING/ARMED recovery transitions and an owner-proof gate. CP-047's active supervisor authority object and its current channel state are in memory. The local journal protects against accidental crash ambiguity, not a hostile host rolling it back.

**Remaining work:**
- Persist/reconstruct the authoritative owner generation and revocation floor across daemon restart, owner death and reconnect; do not rely on process-local highest_generation.
- Define owner key rotation, owner replacement, delegation, credential revocation and recovery after uncertain disconnect.
- Tie the broker's lease generation, BPF group generation, app/runtime generation and recovery journal into one explicit transition protocol.
- Add real storage crash/power-loss and reboot tests, including partial writes, completed-but-unacknowledged writes, fsync failures and restored old snapshots.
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

## 7. Recommended execution order

1. **CP-047 hardening and threat-model review.** Resolve LOCK/session semantics and update the lock/reconnect tests. Review ADR-0001 and freeze the host-root/hypervisor adversary boundary.
2. **ZH-015 kernel authority decision.** Select the post-arm admission/revocation model; implement kernel-enforced generation/expiry/revocation and safe descendant/group teardown. Do not add another userspace-only lease layer as a substitute.
3. **Durable recovery and outer-host trust.** Persist owner/replay lifecycle, introduce a trusted anti-rollback anchor if required, run real power-loss tests, qualify normal KVM/Firecracker/jailer, and complete hardware attestation/key release if host-root confidentiality is required.
4. **Real Zero-managed Mini Horizon composition.** Build the process supervisor and typed local transport only after the accepted kernel interface and ADR gate pass.
5. **V2 platform gates.** Complete production provider lifecycle/isolation, general typed SDK transport, canonical Auth/AMF adapters and SSDB witness/service/restart recovery.
6. **Terminal V4 first pilot.** Complete actual enrollment/grant/provider/storage/cross-host proof and one independently closed harmless read.
7. **Release/operations.** Signed versioned bundles, install/update/rollback, off-host backup/restore, observability/runbooks and designated-host acceptance.
8. **Optional federation.** Arcum Horizon/ANP workforce adapter after its own H07 and trust gates; do not let this block local-first completion.

Parallel work is allowed for non-conflicting V2 template/contract work, test harnesses, platform matrix expansion and external adapter design. Do not parallelize edits to the broker/seal authority model or share a single source file across builders without explicit ownership.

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

CP-063 closes the in-process partial supervisor publication failure path: TASK_STORAGE-first promotion, exact PENDING rollback, fail-closed EOWNERDEAD when rollback itself fails, and idempotent same-process repair. The Oracle 7.0.0-1017 AArch64 QEMU TCG matrix passed 3/3 boots with 258 callbacks, one match/signal, zero failures and one wait-reap per run. CP-064 should target process-death boundaries that cannot be represented by same-process fault injection: owner death after TASK_STORAGE promotion before inventory commit, interrupted multi-supervisor revocation, and broker restart/stale-generation recovery. Continue broad task-exit/reap, PID/TID, namespace/thread/clone3 cases in parallel. Broader task exit/reap, PID/TID, namespace/thread/clone3 cases continue alongside. In parallel, continue canonical SSDB/Auth/AMF integration and ADR-0001 review, without bypassing their trust gates.

External/approval gates after that batch: independent kernel/BPF review, native x86 host, normal production KVM/Firecracker/jailer and attestation, physical power-loss/host-root anti-rollback, canonical SSDB service custody, accepted ADR-0001, then the first Terminal V4 pilot. Optional Arcum Horizon federation remains deferred and must not block the local pilot.

No deployment, production data mutation, service installation, ordinary-host Zero arming or main-branch promotion is authorized by this plan.

7. Complete cross-project product integration and release operations: Zero ↔ Mini Horizon V2 capability SDK and per-region Arcum Horizon, canonical SSDB GRID schemas, Arcum Auth trust bootstrap, AMF/ANP transport and routing, and the Terminal V4 pilot. Add reproducible install/upgrade, backup/restore, key rotation/revocation, monitoring, incident response and independent security sign-off.
