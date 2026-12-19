# ZH-015 disposable-kernel task-storage spawn-permit probe

This executable is a disposable-guest experiment. It is not a production
loader, is not linked to zero-core/src/seal.c, and must never be run against
the ordinary host kernel.

The first admission phase uses a BPF_MAP_TYPE_TASK_STORAGE map whose value is
a signed 32-bit demonstration integer. The ZH-T032/033 follow-on also builds
a userspace BTF object describing a
32-byte `zh_task_record` (group ID, generation, role, lifecycle state, spawn
permit and policy ID), creates a typed TASK_STORAGE map, and verifies
PIDFD-keyed update/lookup. A separate sleepable BPF LSM `task_alloc` program
now consumes that typed map: it requires an active supervisor role and a
one-shot permit, atomically consumes the permit at struct offset 24, and
creates the child record before the hook returns. The child inherits group ID,
generation and policy ID, but receives workload role, active lifecycle state
and no spawn permit. The original u32 hook remains as an earlier regression
baseline and is detached before the typed-hook experiment.

1. A task with no Zero task-storage record is outside this prototype's
   protected domain; its task creation is allowed unchanged.
2. In the typed-hook phase, a task with a record may create a child only when
   its role is supervisor, lifecycle state is active and spawn permit is 1.
3. The hook atomically consumes the typed permit with BPF compare-and-exchange.
4. Before security_task_alloc() returns, it attaches a child task-storage
   record inheriting group ID, generation and policy ID, with workload role,
   active lifecycle state and consumed permit. The legacy phase separately
   attaches the historical 0x5a17 marker.
5. A tagged child, or a supervisor whose permit was consumed, cannot create
   further tasks until the test harness re-arms its permit through a PIDFD-keyed
   task-storage update (this prototype does not authenticate that authority).
6. If child storage allocation fails, the hook returns -ENOMEM and fails
   closed.

The userspace harness checks:
- opening kernel vmlinux BTF and locating bpf_lsm_task_alloc;
- loading a minimal userspace BTF int type and creating the legacy task-storage map;
- loading a separate BTF struct type for the 32-byte task record and creating a typed TASK_STORAGE map;
- loading/verifying/attaching a second sleepable task_alloc program that reads typed role/state/permit fields and writes a fully initialized typed child record;
- PIDFD-keyed storage update and lookup;
- sleepable BPF LSM verifier acceptance and hook attachment;
- an untracked pre-existing task can still fork after hook attachment;
- a permitted supervisor creates a child whose task-storage marker is visible
  through its PIDFD immediately after fork() returns;
- that tagged workload cannot create a descendant;
- after the child exits and is reaped, lookup through its still-open PIDFD
  returns ENOENT rather than exposing the old task-storage marker;
- with guest pid_max narrowed to 301, PID 300 is allocated, retired and
  reallocated to a distinct task; the retained old PIDFD remains ENOENT and
  pidfd_send_signal(0) returns ESRCH, while the fresh PIDFD resolves the new
  task-storage marker and passes its liveness check;
- the consumed supervisor cannot fork, use legacy clone with or without
  CLONE_PARENT, use clone3 with no flags or selected CLONE_VM, CLONE_FS,
  CLONE_FILES, CLONE_SIGHAND|CLONE_VM and CLONE_SYSVSEM combinations, call
  vfork, or create a CLONE_THREAD thread; clone3 CLONE_PARENT is separately
  observed to fail syscall validation with EINVAL before task_alloc;
- a pre-existing untracked worker receives child PIDFDs over SCM_RIGHTS and
  performs 50,000 TASK_STORAGE lookups while each protected child exits and
  is reaped; every round must observe both the live marker and post-reap
  absence, with no wrong values or unexpected errors;
- re-arming the legacy and typed supervisors permits exactly one more child;
- typed child records inherit group ID/generation/policy ID, receive workload role and cannot create descendants; post-reap PIDFD lookup returns ENOENT;
- typed policy denies workload-role, inactive-supervisor and consumed-permit parents even when other record fields are valid; the frozen supervisor variant treats `spawn_permit` as a bounded per-task count and decrements it with up to three cmpxchg attempts; it also rejects zero group ID, generation and policy ID. Restoring a valid active supervisor record with nonzero identity and a fresh permit succeeds.

## Recorded disposable guest result

The guest boots the exact Canonical Oracle kernel image matching the host:
7.0.0-1017-oracle, package 7.0.0-1017.21~24.04.1, under QEMU 8.2.2
AArch64 TCG (virt, GICv3, 2 CPUs, 1 GiB RAM). It reports BPF LSM active and
/sys/kernel/btf/vmlinux present. The ZH-T027 admission probe passed in three consecutive fresh guest boots.
A follow-on build adding the post-reap PIDFD lookup check passed in three
consecutive fresh boots (ZH-T028). The next build also forced numeric PID 300
reuse and passed the old-versus-new PIDFD identity checks in three consecutive
fresh boots (ZH-T029). A subsequent build also ran four concurrent lookup/exit
rounds per guest, 50,000 lookups per round, across three more fresh boots
(ZH-T030): 600,000 total lookups, with both marker and absent outcomes in
every round and zero wrong values or unexpected errors. Raw serial captures
are preserved byte-exact as gzip files under results/. Their hashes are
listed in checkpoints/TRYOUTS.md; gzip uses -n -9 without timestamp metadata.

The ZH-T029 probe binary SHA256 is
2a7f3eff7321febb9c1ce4fb839861a73bc1679d1f893fc0580bb4286b42935d.
The ZH-T030 race-stress probe binary SHA256 is
3678f93c8c6635012a83fe543415e94ee361870c93802b095e1a1e70dd348813.
The ZH-T031 clone3 matrix probe binary SHA256 is
4feff759c474b7aab7bb08f16f41361df7ff8767467bda29d9e92dba335a22fe.
The corresponding ZH-T031 initramfs SHA256 is
f6c536548dc27f1bf4afca5f232b96535856a058f1bf0763962d755efedbba33.

The ZH-T032 typed-map probe binary SHA256 is
1fa135d34861aa603c4a76f25a5d69eb99151f96f1386dc82ee51fdacd9db463.
The corresponding initramfs SHA256 is
954f5ba35593ab85f3a507711db49f39b0b6fa94864e5cf2faeff776739f79fd.
The ZH-T033 typed-hook probe binary SHA256 is
86df22115ab5c40754f149304436a0fc38ccb0a873c645b850aa1c97ce54c3e5.
The corresponding initramfs SHA256 is
e73dc95f54c18961e9992497781fed3768a977e36f64e8fc8de9f304d7f8694e.
Three fresh guest boots passed typed map creation, typed-hook verifier/load,
record inheritance, workload-role denial, permit consumption/re-arm and all
prior checks. Exact compressed captures are recorded under ZH-T033.

The ZH-T035 identity-validation probe binary SHA256 is
2bdce5c46516d626d780b83601d6a626d7b3e47ffc1b8d8019a363eb0664b1f5.
The corresponding initramfs SHA256 is
a0cab684aaaa62aad360c4ffb56e7adc1bcf1bbcaed9a18b8338997f29e6c998.
Three fresh boots also passed zero group ID, zero generation and zero policy
ID denial cases, as recorded under ZH-T035 in checkpoints/TRYOUTS.md.

The ZH-T037 freeze-writer probe binary SHA256 is
5822b0f1f28fa2937c0744f8b3db8e33a7f8f35c1f4d75f78c9fcade1d88e6a3.
The corresponding initramfs SHA256 is
21a6676cf48bbb88981b18ae9ccb7b4d7eef078c8ec0305d1a60f6fd8a170792.
Three fresh boots confirmed TASK_STORAGE rejects BPF_F_RDONLY but permits
BPF-side child-record creation after BPF_MAP_FREEZE while user-space updates
remain EPERM; details are in ZH-T037 in checkpoints/TRYOUTS.md.

The ZH-T038 frozen typed-admission probe binary SHA256 is
0c0ed286637adc6e245ed1c3c98e332a72f5b72dd8a771a194a68ca0745fdc3b.
The corresponding initramfs SHA256 is
c77b4bd46408b54a172a8803a155809177104bdd6268f2b92af1f1b9f99350ef.
Three fresh boots confirmed the actual typed task_alloc hook can consume a
pre-seeded permit and create inherited child storage after freeze, while
user-space re-arm remains denied; details are in ZH-T038.

The ZH-T039 three-token frozen-budget probe binary SHA256 is
b3ccaa0a7bcf60ff77bf44cb1cefd61bc6cbe94f99026b92cf7cba9a95e2f57d.
The corresponding initramfs SHA256 is
f362e7eca15bebbb74d96deba61172fe2c7bf71d08ea90c39c07e74dd5ef2302.
Three fresh boots confirmed exactly three child admissions, parent budget
2/1/0, fourth-spawn denial and user-space re-arm denial; see ZH-T039.
This is a per-supervisor budget, not a group-wide shared counter.

Build on an AArch64 host with a static libc toolchain:

    make clean && make
    ./build/task-storage-spawn-probe --inspect-btf

The full probe is run from a temporary initramfs as guest PID 2 after the
init script boots the exact kernel and mounts procfs, sysfs and securityfs.
No BPF map, program or hook is created on the ordinary host.

## Strict limits

A PASS proves this mechanism only for the tested Oracle 1017 kernel build and
the tested task-creation paths. It does not prove every possible clone flag or
creation mechanism, concurrent multi-threaded supervisor issuance, exact
task-storage backing-memory reclamation timing or all task_free/exit races,
group-wide atomic seal/commit, immutable measured exec, ptrace/task-kill
policy integration, crash/reboot recovery, hostile-root resistance or
production integration. The PID-reuse result is limited to the tested PIDFD
lookup and signal-0 behavior on this exact kernel; it is not a proof of every
PID allocator namespace. The concurrent lookup/exit stress covers a bounded
lookup pattern only and does not prove every task_free/exit interleaving or
exact backing-memory reclamation timing.

The typed task_alloc program is still an isolated guest prototype, not a
production loader or authority mechanism. The original u32 hook remains a
separate regression phase. The typed program demonstrates field reads,
permit consumption and child-record inheritance, but does not establish
production group sealing, app scope, policy epoch, authenticated supervisor
identity or map-FD custody. Untracked
tasks are allowed, so production must ensure protected code and secrets are
never released to an unregistered task. Permit issuance and BPF map FD custody
also require a separately authenticated Zero authority design.

ZH-015 therefore remains PARTIAL. Do not wire this probe directly into
arcum_seal_add_pid() or arcum_seal_arm(), and do not claim that Mini Horizon
is protected by the current prototype.
