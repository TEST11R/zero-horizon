# ZH-015 disposable-kernel task-storage spawn-permit probe

This executable is a disposable-guest experiment. It is not a production
loader, is not linked to zero-core/src/seal.c, and must never be run against
the ordinary host kernel.

It creates a BPF_MAP_TYPE_TASK_STORAGE map using a small userspace BTF object
containing a signed 32-bit int, loads a sleepable BPF LSM program for
bpf_lsm_task_alloc, and attaches that hook inside the guest. The hook reads
the current task's storage record and implements a deliberately scoped policy:

1. A task with no Zero task-storage record is outside this prototype's
   protected domain; its task creation is allowed unchanged.
2. A task with a storage record may create a child only when its value is the
   one-shot permit value 1.
3. The hook atomically consumes that permit with BPF compare-and-exchange.
4. Before security_task_alloc() returns, it attaches a child task-storage
   record containing the marker 0x5a17.
5. A tagged child, or a supervisor whose permit was consumed, cannot create
   further tasks until a trusted supervisor re-arms its own permit through a
   PIDFD-keyed task-storage update.
6. If child storage allocation fails, the hook returns -ENOMEM and fails
   closed.

The userspace harness checks:
- opening kernel vmlinux BTF and locating bpf_lsm_task_alloc;
- loading a minimal userspace BTF int type and creating the task-storage map;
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
- re-arming the supervisor permits exactly one more child.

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

The prototype uses only a 32-bit demonstration value, not a production group
identifier, generation, member role, app scope or policy epoch. Untracked
tasks are allowed, so production must ensure protected code and secrets are
never released to an unregistered task. Permit issuance and BPF map FD custody
also require a separately authenticated Zero authority design.

ZH-015 therefore remains PARTIAL. Do not wire this probe directly into
arcum_seal_add_pid() or arcum_seal_arm(), and do not claim that Mini Horizon
is protected by the current prototype.
