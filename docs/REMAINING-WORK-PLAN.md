# Zero Horizon — Remaining Production Work and Acceptance Gates

## Current verified software checkpoint — 2026-12-23/24

The integrated Zero Horizon branch is at CP167 (kernel-first measured supervisor plus bounded workload dispatch). CP130–CP145 establish
signed recovery capabilities, secret-memory custody, fork-child secret
unmapping, authority anti-replay, lease lifecycle invalidation and
recovery-journal tamper refusal. CP146 cross-builds the complete Zero Core
all target for x86-64 and passes 18 fresh x86-64 QEMU TCG boots across six
full-seal, Guardian owner-death, task-free, capacity, concurrent-reaper and
primary/standby-failover lanes. CP147 fixes the task-kill PID-map miss path
for enrolled forked workload descendants; CP148 proves untracked host tasks
retain their signal allow path; CP149 qualifies same-TGID sibling-thread
SIGCONT. CP150 adds three 16-process races against capability-authorized
recovery completion, with one RECOVERED append and fifteen EINVAL losers
per round. CP151/CP152 add a narrow namespace/mount and no-descendant
seccomp baseline to the isolated userspace lifecycle prototype. CP153 adds
mandatory explicit argv/envp, vector/byte bounds, a narrow environment
allowlist and no parent-environ fallback. CP154 adds deterministic cwd=/,
umask=0077, no-core and bounded open-FD/file-size rlimits before CHILD_READY.
Its 16 strict scenarios and ten repeats pass; GCC -fanalyzer, x86-64 cross-
build and production-style AArch64 object compile pass. ASan/UBSan passes
15 applicable scenarios in the CP152 compatibility build without the
no-descendant filter/test because the instrumented worker exits nonzero
under that filter. CP151–CP156 are prototype-only: no production BPF/Zero
policy changed and enroll/arm callbacks remain stubs. CP156 adds sealed
memfd snapshots; CP157 adds bounded Landlock filesystem/TCP restrictions to
the same isolated launcher, with 18 strict scenarios and ten repeats passing.
CP158 then removes the shared gate mapping from each workload address
space after RELEASED is acquired; the parent retains its own mapping. Its
post-exec maps regression confirms the gate is absent. CP159 adds a read-only
pidfd verifier for the workload TASK_STORAGE record created by the kernel
task_alloc/fork-publication hooks. It cross-checks the exact workload
inventory and (PID, kernel start_time) identity, rejects absent/dead/stale/
wrong-policy/supervisor targets and rechecks the records before returning;
three disposable AArch64 QEMU Guardian modes pass. At CP159, the production launcher sequence was still open; CP161–CP166 subsequently add and validate the broker-to-dedicated-supervisor kernel-first bridge. CP160 adds
a separate measured-source API: it opens the original FS-verity SHA-256 file
read-only, compares an expected digest and executes the same FD with no
unmeasured fallback. A temporary ext4 -O verity fixture passes the positive
path and the suite reaches 21/21 with ten full repeats. Wrong digest and
unmeasured files fail before fork. However, the positive fixture's digest was
read directly rather than taken from an owner-signed manifest; the production
caller still has to validate the owner signature and enroll the exact
device/inode/digest in Zero Core's BPF measured-exec map before ARM. CP160 by itself did not change the prototype's pre-arm callback ordering; CP161–CP166 subsequently add the Zero Core owner-thread/pidfd adapter and separate measured-supervisor sequence. The generic lifecycle APIs CP151–CP160 remain a separate prototype: /tmp is shared scratch, /proc/self EXECUTE is a memfd compatibility exception for the sealed mode, UDP/device/full-host policy is not proven, and that legacy userspace gate/callback mode is not kernel-owned admission. See
`docs/CP147-TASK-KILL-TASK-STORAGE-ENFORCEMENT.md`,
`docs/CP148-UNTRACKED-TASK-SIGNAL-POSITIVE-CONTROL.md`,
`docs/CP149-SAME-TGID-SIBLING-THREAD-SELF-SIGNAL.md`,
`docs/CP150-RECOVERY-CAPABILITY-COMPLETION-RACE.md`,
`docs/CP151-PROTOTYPE-NAMESPACE-MOUNT-SECCOMP.md`,
`docs/CP152-PROTOTYPE-NO-DESCENDANTS-SECCOMP.md`,
`docs/CP153-EXPLICIT-BOUNDED-CHILD-ENVIRONMENT.md`,
`docs/CP154-DEFAULT-LAUNCH-CONTEXT.md`,
`docs/CP156-SEALED-EXECUTABLE-SNAPSHOT.md`,
`docs/CP157-LANDLOCK-LIFECYCLE-POLICY.md`,
`docs/CP158-GATE-MAPPING-REMOVAL.md`,
`docs/CP159-ZERO-KERNEL-ADMISSION-INTEGRATION-GAP.md`,
`docs/CP160-FSVERITY-DIRECT-EXEC.md`,
`docs/CP161-CP166-KERNEL-FIRST-LAUNCH-INTEGRATION.md`,
`docs/CP167-SUPERVISOR-WORKLOAD-DISPATCH.md`,
`docs/X86-64-QEMU-RUNTIME-QUALIFICATION.md`,
`zero-core/docs/CP130-LEASE-PROOF-CAPABILITY.md`, and the CP130–CP160
evidence bundles.

CP146–CP149 add x86-64 guest-emulation coverage, not native x86 hardware
sign-off. CP150–CP154 and CP156–CP160 cross-compile x86 test binaries but do not execute
them on native x86. CP151–CP160 are userspace prototype policies, not
kernel-owned group admission or full sandboxing. CP156's sealed memfd snapshot prevents post-copy byte mutation but does not
authenticate the source. CP160 adds an FS-verity-measured direct-source exec variant with a positive ext4 runtime test; its standalone prototype test digest is not signed. CP161–CP166 add a distinct production-broker QEMU path that verifies an owner-signed two-entry FS-verity manifest, enrolls those exact images in the frozen Zero Core map and runs the dedicated measured supervisor in the kernel-first order. CP167 adds bounded measured workload dispatch and owner-mediated pidfd stop, validated on disposable AArch64 QEMU in standard and supervisor-first manifest orders. CP157's
Landlock scope is host-specific and does not provide a private per-app root,
UDP restriction or complete device/network policy. CP158 removes the gate
map only after release; it does not change the userspace nature of the commit
protocol or provide kernel-owned admission. These remain scoped
software checkpoints, not a production release gate. ZH-013, ZH-015 and
overall Zero Horizon remain PARTIAL.

## CP161–CP166 update — kernel-first supervisor bridge

CP161–CP166 close the previously open owner-thread/pidfd integration slice.
The kernel-admitted launcher now obtains post-ARM workload pidfds atomically
with `clone3(CLONE_PIDFD)`, revalidates the supervisor before each fork and
admits a child only after its pidfd-backed WORKLOAD record is verified.
Zero Core now has read-only owner-thread verifiers for the supervisor lease,
workload TASK_STORAGE/inventory and exact frozen FS-verity executable
identity. A bounded private pidfd RPC transports those requests to the
original seal-owner thread without exporting BPF map FDs or broker secrets.

The production broker now stages a separate measured supervisor, obtains an
owner-signed lease for its exact PID/TID, and transfers only the measured
executable FD, its pidfd and private RPC endpoint after ARM. The stub enters
the enforcing AppArmor profile and installs Landlock before the syscall
blindfold; the measured worker inherits both. The owner-manifest AArch64
QEMU fixture validates authenticated PUT/GET/LOCK, same-channel denial after
LOCK, data-key wipe and Guardian SIGKILL/reap of the separate supervisor.
See `docs/CP161-CP166-KERNEL-FIRST-LAUNCH-INTEGRATION.md`.

## CP167 update — bounded measured workload dispatch

CP167 closes the supervisor SPAWN/STOP/QUERY gap. The broker maps actual app
indexes from the owner-verified signed manifest, and the supervisor
independently validates the sealed catalog and measured app path. Workloads
launch through kernel-admitted groups; the original seal-owner thread
revalidates pidfd receipts and alone sends TERM/KILL through RPC v3. Standard
manifest ordering passes 3/3 QEMU runs; a supervisor-first manifest passes
1/1, proving that the supervisor record is not assumed to be last.

The remaining software integration is service composition and application
acceptance: Mini Horizon V2 provider registration/readiness, Arcum Auth
authorization/revocation, AMF/ANP route selection and Terminal V4 enrollment
plus remote-operation pilot. AppArmor packaging must install the exact
measured supervisor ix path for each deployed image.

## Remaining acceptance work (not documentation-only)

### A. Host and hardware trust
1. Qualify on native KVM and Firecracker/jailer, including the intended
   Ubuntu/Debian host matrix and guest kernel configuration.
2. Validate TPM-backed measured boot and monotonic anti-rollback on real
   hardware; test owner-key and generation continuity across TPM reset,
   firmware changes and recovery.
3. Perform controlled physical power removal and controller-cache-loss tests
   against persistent journal and encrypted-volume durability claims.
4. Test hostile provider snapshot/restore and full-disk rollback. A QEMU
   process kill/restart or same-VM guest reboot is not equivalent.
5. Re-test the provider isolation boundary with the actual Bubblewrap/jailer
   dependencies; the era host previously lacked /dev/kvm, TPM devices,
   Firecracker and bwrap, so this host cannot close these items.

### B. Independent security assurance
1. Commission and close an independent review of the kernel LSM, BPF hooks,
   Guardian/reaper, task identity lifecycle, root-host threat model,
   memfd_secret and lease-capability design.
2. Review capability-key lifetime, fork/exec unmapping, secretmem teardown,
   authority integrity sealing and broker call-path custody against the
   actual compiled release binary.
3. Turn review findings into tracked fixes and re-run adversarial tests;
   source-custody tests do not substitute for independent review.

### C. Canonical production service integration
1. Pin and qualify the canonical SSDB GRID release and its backup/restore,
   migration and schema custody; prior review-worktree test success is not an
   installed canonical service.
2. Integrate Arcum Auth with real enrolled identities, signature/key
   rotation, authorization and revocation—not fixture-only authentication.
3. Deploy AMF/ANP routing and capability/transport services with observed
   service discovery, policy enforcement, tenant isolation and failure
   handling.
4. Complete Arcum Horizon H01–H11 acceptance against live dependencies.
5. Complete Mini Horizon V2 production orchestration with real provider
   registrations, authorization, local/remote worker ownership and isolation.

### D. Terminal V4 first-customer pilot
1. Perform actual Terminal V4 install/enrollment on disposable and then
   approved pilot nodes using the production Zero image and Horizon service.
2. Verify auth separation for Operations and Administration, scoped
   capability acquisition, worker assignment, remote task execution,
   audit trail, disconnect/reconnect, revocation and recovery.
3. Qualify upgrades and failure recovery through the actual Terminal V4
   deployment pipeline. A compile-only SDK or a mocked provider is not an
   end-to-end pilot.

### E. Release engineering and operations
1. Produce reproducible signed Zero OS images and signed application bundles,
   verify signatures on install, and publish SBOM/provenance.
2. Implement installer, configuration/enrollment, upgrade, downgrade policy,
   fail-closed rollback, backup/restore and recovery runbooks.
3. Exercise key rotation, revocation, lost-owner recovery and backup
   restoration under fault injection.
4. Add production telemetry, health checks, audit retention, alert routing,
   incident response, disaster recovery and support procedures.
5. Run a staged release with rollback criteria and acceptance sign-off.

### F. Final release gate
Production-ready may be claimed only after A–E have objective evidence,
critical findings are closed, actual integrations are exercised end to end,
recovery has been independently reviewed, and release artifacts are signed
and reproducible. QEMU TCG/native unit tests alone cannot close this gate.

## Work ordering

The next software-only work should be the live Mini Horizon V2 + Zero Core
provider integration against canonical SSDB GRID, Arcum Auth and AMF/ANP
interfaces, followed by the Terminal V4 pilot. In parallel, schedule the
independent kernel/LSM/BPF review and reserve native hardware/provider test
environments. Keep the broker capability-lifecycle audit and cross-path
race/teardown tests in the release hardening queue.
