# Zero protected-process admission contract

**Status:** proposed design contract for review; not an implemented kernel API.
**Scope:** establish a safe process identity, admission, arm, exec and lifecycle
boundary before Zero starts Mini Horizon as a protected subordinate runtime.

## 1. Why the existing seal API is insufficient

The pinned Arcum Zero source revision is
8a64fd0e32a9c4b662737024da987b9be4aecc66.

The current public C surface exposes arcum_seal_init(),
arcum_seal_add_pid(pid) and arcum_seal_arm(). In the implementation:

- arcum_seal_add_pid() writes a numeric PID key to the BPF hash map, then
  updates the process-global g_last_protected_pid.
- arcum_seal_arm() uses only that last PID for its protected-target checks
  and arm-time exclusions.
- The map is frozen as part of arm. There is no qualified post-arm member
  admission operation.
- Production broker.c calls arcum_seal_add_pid(getpid()) once and arms the
  broker itself.
- A child created after that one-PID enrollment is not thereby a member of the
  broker's protected set.

This makes multiple calls to arcum_seal_add_pid() an unsafe shortcut: the
latest PID becomes the single process-global arm target, while the other PID
entries do not gain a complete supervisor/lifecycle contract. This prototype
does not call that API.

## 2. Required authority separation

The production topology must have three separate roles:

1. **Broker:** retains its existing secret-bearing owner/broker duties. It must
   not fork the app runtime or provider processes. No application workload or
   provider code belongs in the broker address space.
2. **Zero runtime supervisor:** a separately started, measured and least-
   privilege process with no broker secrets. It owns app/provider launch,
   identity registration, lifecycle and audit. It must fail closed on restart
   or loss of the owning authority.
3. **Protected workload processes:** created by the supervisor through a
   controlled launch barrier. Each process is admitted before its workload
   image runs. They receive only an app-scoped capability interface, not BPF
   map FDs, privileged Zero controls or broker owner keys.

Mini Horizon remains an application/capability runtime under Zero authorization.
It does not become the security authority. Arcum Horizon remains an external,
optional service and is not part of this process tree.

## 3. Process identity and executable identity

### Process identity

The supervisor must not treat a numeric PID as a durable identity.

For every candidate, retain a pidfd and record enough immutable context to
reject stale references: group generation, process start time, PID-namespace
identity, role and an opaque member slot. Every operation must validate that
the handle still refers to the enrolled task.

The kernel-facing interface should receive the pidfd (or an equivalent kernel
task handle) and retain a reference to the task identity. A kernel-side member
record must be tied to the lifetime of the task, not merely a reusable integer
PID. If a numeric key is used internally, it must be paired with a kernel-
verified non-reusable task identity and lifecycle rules.

### Executable identity

A pre-opened executable FD prevents path replacement between admission and
exec, but it does not guarantee that the underlying inode's bytes cannot be
modified by another writer. File device/inode/size/mtime metadata is not a
cryptographic measurement.

Production admission must bind the member to an immutable measured executable:
- use a kernel-verifiable digest/measurement and immutable content mechanism;
- validate the image during the kernel exec path (for example, through an
  appropriate bprm/IMA/fs-verity integration);
- reject a different image, interpreter, set-ID transition or unapproved
  dynamic loader according to the workload policy;
- record the approved image measurement in audit evidence.

The prototype's ELF checks, openat2 path resolution and execveat file descriptor
are launch-hardening tests only; they are not a signed-image policy.

## 4. Admission state machine

The intended group state machine is:

| State | Allowed operation | Required invariant |
|---|---|---|
| PREPARING | create group, add held child | No workload image executes; membership is mutable only by the supervisor. |
| FROZEN | arm and commit | The complete member set is fixed; every pidfd/task and measured image is revalidated. |
| ACTIVE | typed workload operations, observe, drain | Only listed task identities are authorized; no silent membership expansion. |
| DRAINING | terminate and await exit | New work/admission denied; all members are signalled through stable handles. |
| STOPPED | audit and destroy | Every member has exited and handles/authority are revoked. |
| FAILED_CLOSED | abort only | Workload operations denied; every known member is terminated or reported as an explicit unresolved failure. |

Any failure before ACTIVE must prevent workload release. Any partial child
exec after the shared release point must trigger an abort of every member and
a failed checkpoint; it must never be reported as a successful group launch.

The prototype uses one shared atomic futex gate to commit all already-enrolled
children, rather than sending per-child release messages. It verifies each
child's exec status through a close-on-exec pipe. This is a stronger userspace
barrier but does not replace atomic kernel admission.

## 5. Required kernel API shape

The next implementation should be designed as a kernel-owned group handle
(for example, an anon-inode FD with versioned ioctl operations), not as repeated
writes to the existing single-PID map.

Minimum conceptual operations:

- GROUP_CREATE(policy, generation) — create an opaque group handle and bind it
  to an authorized, dedicated supervisor identity.
- GROUP_PREPARE_CHILD(role, measured_exec, app_scope) — install one bounded,
  one-shot spawn permit on that supervisor while the group is PREPARING. The
  permit binds the next eligible child to the group generation, role and
  executable policy. It is not a reusable PID allowlist entry.
- GROUP_TASK_ALLOC(child_task, clone_flags) — kernel-side admission point:
  consume the supervisor's permit exactly once and attach the child task's
  group record before that task can run. Reject unpermitted or out-of-state
  creation. This names the conceptual operation; the actual BPF LSM hook,
  helper availability, atomic consumption and timing remain unverified.
- GROUP_VERIFY(pidfd, expected_identity) — after creation, verify the exact
  task-storage record, pidfd identity, namespace and executable policy. This
  is a verification/recovery path, not the admission barrier.
- GROUP_SEAL() — freeze the expected membership and policy epoch, verify every
  admitted entry, then transition the complete group to FROZEN as one kernel-
  owned operation. Partial installation is failure.
- GROUP_COMMIT() — transition the group to ACTIVE only after the kernel
  confirms every member is guarded; the shared userspace gate may be released
  only after this operation succeeds.
- GROUP_DRAIN(deadline) — deny new work and begin controlled termination.
- GROUP_ABORT(reason) — revoke group authority and terminate/restrict every
  member; retain explicit failure evidence if a task cannot be contained.
- GROUP_QUERY() — return authenticated generation, policy epoch, member
  states and revocation status without leaking unrelated task metadata.

The lead candidate is BPF task storage plus a one-shot supervisor spawn permit
consumed from a task-allocation LSM hook before the child becomes runnable.
A post-fork pidfd update alone is not sufficient because the child exists
before the update. The candidate still needs exact-kernel verifier and runtime
proof. Do not assume helper use in task_alloc, atomic permit consumption,
task-pointer validity, or complete coverage of fork/clone variants.

## 6. Fork, clone, vfork and exec policy

The default policy after group sealing is **deny unregistered descendants**.

There are only two acceptable future choices:

1. Deny fork/clone/vfork for protected workloads and require all process
   creation to return through the trusted supervisor; or
2. Implement a kernel-mediated child-admission hook which makes child
   membership and policy effective before the child can execute user code or
   become externally observable as an unprotected task.

A userspace "notice child after fork and then add its PID" design has a race:
the child exists and can run before enrollment. Seccomp or a parent-side
monitor is not a substitute for proving atomic child admission.

Every exec must remain in the already admitted task identity and satisfy the
approved executable measurement. An execveat FD pins the file object, but
the kernel must verify immutable measured contents and policy at the actual
exec boundary.

No new member may join an ACTIVE group through the prototype. If workload
requirements need new workers, a future kernel API must provide atomic dynamic
admission or require a controlled group-generation rollover where all members
are stopped and the complete set is re-armed.

## 7. Supervisor lifecycle and fail-closed rules

- Supervisor must be started independently from the broker and must not inherit
  broker secrets, keys, mappings, file descriptors or environment.
- Child bootstrap must use a parent-death signal and verify the expected parent
  after setting it, to close the setup race.
- Before workload exec, clear inherited signal state, set no_new_privs, sanitize
  standard streams, and ensure unrelated descriptors do not survive exec.
- Supervisor shutdown drains every child by pidfd, waits to one shared deadline,
  escalates if required, then reaps direct children through waitid(P_PIDFD) and
  records each terminal status. It must not signal or wait by numeric PID when
  it has a pidfd.
- Supervisor crash causes children to terminate, not be adopted as implicitly
  protected workloads.
- Reboot destroys ephemeral process handles and group authority. Restart must
  require an owner-authorized fresh generation; no automatic re-arm from stale
  persisted PID records.
- An explicit FAILED_CLOSED state and durable audit record are required whenever
  termination or revocation cannot be confirmed.

## 8. Existing Arcum Zero evidence that constrains this design

The imported source tree includes the exact historical tryouts. Their findings
must be kept distinct from the new local lifecycle tests:

- **T-119:** the source Makefile describes a safe native real-process
  close_range plus clean-exec positive/negative test. That is useful descriptor
  hygiene evidence, not proof of a protected process group.
- **T-121:** the 2026-11-19 guest-t121-preopen-fix4 record says a previously
  acquired BPF link FD remained usable for fstat after arm; its root-visibility
  verifier is explicitly inconclusive. A later T-124 pre-open verifier is also
  inconclusive, so do not promote either into a complete descriptor-revocation
  claim.
- **T-122:** its nine tested BPF link/program identities were retained in the
  tested guest, but the verifier explicitly says reboot, hostile host, missing
  process oracles and complete invisibility were not proven.
- **T-123:** the recorded clean guest-root test opened /proc/1/mem read-only
  after seal; no memory bytes were read. This is an observed metadata/memory
  handle, not proof that secret contents were extracted, but it is a material
  residual access path.
- **T-124:** the process-oracle verifier returned ESRCH for both protected and
  nonexistent PIDs, which does not prove general process invisibility. The
  root-visibility result remained inconclusive. T-124 remains PARTIAL, not a
  security PASS.
- Several adjacent link-retention checks explicitly label their result
  INCONCLUSIVE rather than PASS. Do not treat exit 77/BLOCKED or absence of an
  observed attack as positive security evidence.

The lifecycle prototype cannot close any of these host-root, BPF-link, procfs,
pid-oracle or reboot gaps.

## 9. Acceptance matrix before Mini Horizon integration

The actual kernel-backed group implementation must have positive and negative
tests for:

1. wrong supervisor, wrong generation, duplicate member and foreign pidfd;
2. task exit, PID reuse, namespace change and pidfd close races;
3. complete multi-member admission, atomic group seal and partial-seal failure;
4. fork/clone/vfork race before and after freeze;
5. exec-by-path replacement, inode mutation, changed measurement and
   interpreter/dynamic-loader substitution;
6. pre-opened procfs/BPF handles, descriptor inheritance and all relevant
   target-operation hooks;
7. post-arm BPF link detachment/unpin and map-update attempts;
8. supervisor exit before commit, after commit and during drain;
9. restart, host reboot, stale generations and owner-authorized re-enrollment;
10. hostile guest-root probes and the separately declared host/hypervisor threat
    boundary.

Only after this matrix is reviewed and passed should the Zero runtime supervisor
be permitted to host Mini Horizon as a protected workload. Until then, this
design and the userspace prototype are groundwork only.

## 10. Explicit non-goals

This contract does not claim protection from a malicious provider hypervisor,
kernel exploit, firmware compromise, host console/snapshot access or a hostile
outer host. Those threat boundaries require separate hardware/host evidence.

## 11. Source-level feasibility finding — task storage is the lead candidate

The installed development kernel provides a promising existing primitive that
should be tested before considering a custom anon-inode group ioctl.

### Observed on the era kernel

On Linux 7.0.0-1017-oracle AArch64, the running
/sys/kernel/btf/vmlinux strings contain all of these BPF LSM wrapper names:

- bpf_lsm_task_alloc
- bpf_lsm_task_free
- bpf_lsm_ptrace_access_check
- bpf_lsm_task_kill
- bpf_lsm_bprm_check_security

The matching installed kernel header
/usr/src/linux-headers-7.0.0-1017-oracle/include/linux/lsm_hook_defs.h
declares the corresponding task_alloc, task_free, ptrace_access_check,
task_kill, and bprm_check_security hooks. The installed BPF UAPI header
exposes BPF_MAP_TYPE_TASK_STORAGE, task_storage_get helper ID 156 and
task_storage_delete helper ID 157.

The host preflight is reproducible with:

    integration/zero-process-lifecycle/scripts/check-task-storage-prereqs.sh

That script only reads BTF strings and installed headers. It does not create
maps, load/attach BPF, or prove verifier acceptance.

### Why this is a better candidate than a numeric PID hash

Linux task storage associates a value with a kernel task_struct, and the
storage is automatically removed when that task is destroyed. The helper
bpf_task_storage_get is documented for BPF LSM program type. The task-storage
map interface also documents pidfd-based userspace access to task entries.
This offers a credible route to bind admission to task lifetime rather than a
reusable numeric PID.

References:
- eBPF task storage map semantics:
  https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_TASK_STORAGE/
- bpf_task_storage_get helper and supported BPF program types:
  https://docs.ebpf.io/linux/helper-function/bpf_task_storage_get/
- BPF LSM program type:
  https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_LSM/

### Proposed first kernel prototype

Use a BPF task-storage map with a compact value such as:

- group identifier;
- group generation / policy epoch;
- member role;
- lifecycle state or immutable authorization flags;
- measured executable policy reference.

Do not make a post-fork userspace pidfd map update the only admission step:
the child exists before that update, and root-side observation or ptrace may
race the update. Instead, prototype a one-shot spawn permit on a dedicated
Zero supervisor task:

1. The Zero supervisor has a task-storage record granting it the supervisor
   role for one group in PREPARING state.
2. Before each launch, the supervisor publishes one bounded, one-shot spawn
   permit containing the group generation and child role. The launch path is
   serialized; the supervisor is single-threaded for the first prototype.
3. Its fork/clone operation enters the BPF LSM task_alloc hook. The hook reads
   the current supervisor's task-storage record, verifies PREPARING and the
   outstanding permit, atomically consumes that permit, then creates the child
   task-storage record on the new task_struct before it can be scheduled.
4. The child remains in the userspace shared gate. The supervisor obtains a
   pidfd and verifies that the task-storage record, task identity and measured
   executable policy agree with its expected member.
5. If the task_alloc hook sees a protected workload as current and its group
   is FROZEN or ACTIVE, it denies new task allocation by default. This is the
   fork/clone/vfork and thread-creation boundary; no after-the-fact userspace
   watcher is relied upon.
6. The group state is changed to FROZEN/ACTIVE only after every member is
   present and the group-seal operation has verified every entry. Only then
   is the shared userspace gate released.

This is a candidate protocol, not an implemented one. The first disposable
kernel proof must show that task_alloc runs in the expected part of
copy_process(), that the task pointer is valid for task_storage_get(), that
the verifier accepts the helper and atomic permit consumption, and that an
LSM denial prevents the child from reaching user code.

For ptrace and task_kill, the guard should resolve the task-storage entry for
the target task's group leader (or explicitly enroll every existing thread).
The simplest first policy is a single-threaded workload: only the leader is
admitted, and task_alloc denies every later thread/process creation. The
exact group_leader BTF access and helper use still require verifier tests.

The supervisor should use pidfd-keyed task-storage lookup/update where
supported to verify and manage the exact admitted task. It must not treat that
userspace pidfd update path as a substitute for the task_alloc admission
barrier. Group state should be held in a separate BPF policy map keyed by
group identifier/epoch. All map values must be populated and verified before
the state becomes ACTIVE and maps are frozen against further userspace writes.

A bprm_check_security hook is a candidate for enforcing measured executable
transitions. task_free or the task-storage lifetime itself can support cleanup.
The final order of map freeze, state publication, whole-group seal and gate
commit must be proven atomic enough that no workload executes while its
membership or policy can still change.

### Exact Oracle 1017 source and helper-path findings

The running host is 7.0.0-1017-oracle; the installed matching header
package is linux-headers-7.0.0-1017-oracle 7.0.0-1017.21~24.04.1.
I reconstructed the matching Canonical source package
linux-oracle-7.0 7.0.0-1017.21~24.04.1 from its Launchpad .dsc, orig
tarball and release diff. The orig tarball and diff SHA256 values match the
checksums declared in that .dsc. The relevant resulting source files were
patched from that release diff before inspection; this is stronger than the
earlier generic upstream 7.0 source review.

Relevant exact-release observations:

- In kernel/fork.c, dup_task_struct() sets tsk->usage to 1 and initializes
  tsk->bpf_storage to NULL before returning the new task. copy_process()
  then calls security_task_alloc(p, clone_flags). Only later does it assign
  p->pid, p->group_leader and p->tgid; wake_up_new_task(p) is later
  still. The task-allocation hook therefore receives a valid task pointer with
  an initialized storage slot and positive usage refcount, but no assigned
  PID/TGID/group-leader identity yet.
- In security/security.c, security_task_alloc() first calls
  lsm_task_alloc(task), then call_int_hook(task_alloc, task, clone_flags).
  A nonzero hook return is propagated and creation follows the fork failure
  cleanup path. This is a real deny point before the child is made runnable.
- In include/linux/lsm_hook_defs.h, the hook is declared as
  int task_alloc(struct task_struct *task, u64 clone_flags). The generated
  BPF LSM hook set includes it; it is not among the disabled hooks. It is
  listed in sleepable_lsm_hooks, so a sleepable LSM program is available for
  this hook in this exact source package.
- The exact BPF LSM verifier dispatch in kernel/bpf/bpf_lsm.c falls back to
  tracing_prog_func_proto(). That chain reaches bpf_base_func_proto(),
  where BPF_FUNC_task_storage_get and BPF_FUNC_task_storage_delete are
  registered. Their prototypes accept a BTF-typed struct task_struct *.
  The trampoline's sleepable entry acquires rcu_read_lock_trace(), matching
  the RCU requirement enforced by bpf_task_storage_get(). This source path
  supports trying the helper in this hook; it is not verifier/runtime proof.
- bpf_task_storage_get() checks bpf_rcu_lock_held(), reads the task's
  storage pointer, and creates storage only when task->usage is nonzero and
  BPF_LOCAL_STORAGE_GET_F_CREATE is requested. The ordering above satisfies
  the source-level preconditions at security_task_alloc(). Allocation errors
  return NULL and must become a fail-closed hook denial.
- The exact storage-map allocator rejects creation unless BPF_F_NO_PREALLOC
  is set, max_entries is zero, key_size equals sizeof(int), value_size is
  nonzero, and BTF key/value IDs are present; it also checks that the BTF key
  type is i32. The imported Zero bpf_map_create() wrapper has fields for BTF
  IDs but does not set them, and currently creates only ARRAY/HASH maps. It
  has no TASK_STORAGE or task storage helper path yet.
- Userspace TASK_STORAGE lookup/update/delete resolves the key as a PIDFD
  using pidfd_get_pid() and then finds the existing task. That is suitable
  for post-creation verification/recovery, not pre-runnable child admission.
  Task storage is released from free_task() through bpf_task_storage_free()
  as the task lifetime ends.

Source provenance and inspected files:

- Launchpad source .dsc:
  https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/linux-oracle-7.0/7.0.0-1017.21~24.04.1/linux-oracle-7.0_7.0.0-1017.21~24.04.1.dsc
- Original kernel source tarball:
  https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/linux-oracle-7.0/7.0.0-1017.21~24.04.1/linux-oracle-7.0_7.0.0.orig.tar.gz
- Exact Ubuntu package patch:
  https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/linux-oracle-7.0/7.0.0-1017.21~24.04.1/linux-oracle-7.0_7.0.0-1017.21~24.04.1.diff.gz
- SHA256: .dsc 1958f04f619b206e2b42abfb7564a4a078904c9684cb760b526fcd835b3c338c;
  orig tarball c6343795c8c7e4feff55f5b309365c8e0eaf49cd6abcb412e32315313f149536;
  package diff 3615b39baef8246dc3361ca0947660a806a8d877b4c62159c31fbb2f7ff81e88.
- Reconstructed patched kernel/fork.c SHA256:
  138826f43b9c0361c76f26bf70ddc0f4df09ef1ec3ab2090ed29a202117eb9de.

This is an exact-release source/API review, not a BPF runtime test. It does not
prove verifier acceptance for task_storage_get() in task_alloc, actual
runtime RCU/helper behavior, atomic one-shot permit consumption, BPF program
attachment, clone-path coverage or group-wide sealing. These remain separate
disposable-kernel gates.

### Critical qualifications before selecting this architecture

1. The current bpf_map_create() wrapper does not populate BTF key/value IDs
   and cannot create a BPF task-storage map as written. The map requires
   BTF-aware creation and the correct BPF_F_NO_PREALLOC / zero-capacity
   semantics; use the exact-release allocator rules above when extending the wrapper.
2. Confirm that this exact running kernel accepts BPF_MAP_UPDATE_ELEM with
   a pidfd key for task storage, and that the supervisor's permissions are
   constrained to its own authorized group. Treat this as a verification and
   recovery interface, not the only child-admission mechanism. Do not rely on
   generic docs alone.
3. The LSM task_alloc hook must be shown to run for every relevant clone path
   before the new task can execute, and the new task_struct must be valid for
   task_storage_get at that point. Test fork, clone, clone3, vfork, thread
   creation, CLONE_PARENT, concurrent permit reuse, fork failure and supervisor
   races in a disposable kernel.
4. Existing guard hooks receive a task_struct pointer target. If admission is
   attached only to a thread-group leader, ptrace/task-kill must resolve
   target->group_leader before querying storage, or every existing thread
   must be admitted explicitly. The simple first pilot should launch a single-
   threaded workload and deny new thread/task creation once ACTIVE.
5. The group ACTIVE state, map freeze and final gate authorization must not
   have a window where task-storage entries are user-modifiable or where
   workload code runs before all task guards are effective.
6. bprm_check_security must enforce immutable measured image content. An inode
   handle and file metadata are not sufficient; test fs-verity/IMA or another
   kernel-enforced immutable measurement.
7. Prove that task-storage deletion on task destruction cannot leave a stale
   authorization and that the task-free/exit race fails closed.

**Decision at ZH-T026:** BPF task storage was selected for the first
disposable-kernel feasibility spike, but not as a production architecture.
The static header/BTF and exact-source review alone did not prove runtime
behavior. ZH-T027 in section 12 subsequently passed TASK_STORAGE map creation,
pidfd update/lookup, verifier acceptance, task_alloc attachment, one-shot
permit consumption, pre-runnable child tagging and the listed fork/clone
denials in a disposable Oracle 1017 guest. Production group sealing,
authenticated supervisor/permit custody, complete task-creation coverage,
measured immutable exec and recovery remain unproven.


## 12. First disposable-kernel runtime proof — ZH-T027

A minimal implementation of the task-storage spawn-permit candidate now passes
a real BPF verifier and task-creation test in a disposable QEMU guest running
the exact Oracle kernel build installed on the development host.

### Guest and test identity

- Kernel: Linux 7.0.0-1017-oracle, Ubuntu package
  7.0.0-1017.21~24.04.1, AArch64.
- Kernel build string observed in the guest:
  #21~24.04.1-Ubuntu SMP Mon Nov 16 17:28:05 UTC 2026.
- QEMU: 8.2.2, AArch64 virt, GICv3, 2 vCPUs, 1 GiB RAM, TCG software
  emulation. No /dev/kvm was present, so this was not a hardware-accelerated VM.
- Guest LSM list included bpf; /sys/kernel/btf/vmlinux was present.
  Guest lockdown reported [none]; unprivileged BPF remained disabled.
- Kernel Image SHA256:
  1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.
- Static probe binary SHA256:
  2093ee8535ed2a6414bf9ba0e99e6830e6e0894d322985e30e63432f9d8d01b2.
- Raw output from three fresh boots is preserved at
  integration/zero-process-lifecycle/kernel-probe/results/.

### Implemented in the disposable probe

The probe is separate from zero-core/src/seal.c and uses raw bpf(2)
syscalls. It loads a small userspace BTF object containing signed 32-bit int
for the task-storage map's key/value type, creates a
BPF_MAP_TYPE_TASK_STORAGE map with BPF_F_NO_PREALLOC, zero max entries and
BTF IDs, then uses PIDFD-keyed update/lookup on the supervisor task.

It loads a BPF_PROG_TYPE_LSM program for bpf_lsm_task_alloc with
BPF_F_SLEEPABLE, and attaches it using BPF_LINK_CREATE with BPF_LSM_MAC.
The verifier accepts the program and the link attaches.

The tested task policy is intentionally minimal:

- If the current task has no Zero task-storage record, it is outside this
  prototype's protected domain and task creation is allowed unchanged.
- If a record exists, only the value 1 is a valid one-shot spawn permit.
- The hook atomically compares/exchanges that permit from 1 to 0.
- It creates a child task-storage record with marker 0x5a17 on the new
  task_struct pointer before security_task_alloc() returns.
- A tagged child, or a supervisor with a consumed permit, cannot create a
  further task. A child-storage allocation failure returns -ENOMEM.

This allows ordinary unrelated tasks to continue creating processes while
forcing tasks explicitly admitted into this prototype's protected domain to
use the supervisor permit path. The distinction matters: a global no-permit
means deny rule would also block unrelated kernel and user task creation.

### Exact positive and negative results

Each successful guest run verified all of the following:

1. Plain ARRAY map creation control passed.
2. Minimal userspace BTF load passed.
3. TASK_STORAGE map creation passed.
4. Userspace PIDFD-keyed task-storage update and lookup passed.
5. Sleepable task_alloc BPF LSM program passed the kernel verifier.
6. BPF LSM hook attachment passed.
7. A task created before hook attachment, with no Zero storage record, was
   able to fork after attachment.
8. A supervisor with permit 1 forked a child; the child's 0x5a17 storage
   marker was visible through its PIDFD immediately after fork returned.
9. That tagged workload's own attempt to fork a descendant was denied.
10. The supervisor's permit was observed as 0 after use; another fork was
    denied with EPERM.
11. Legacy clone with and without CLONE_PARENT, clone3 without
    CLONE_PARENT, vfork and CLONE_THREAD were each denied without a permit.
12. Re-arming the supervisor by PIDFD-keyed task-storage update admitted
    exactly one further child and consumed the permit again.
13. For each protected child, the harness retained its PIDFD, terminated and
    reaped the child, then queried task storage through the still-open PIDFD.
    Lookup returned ENOENT rather than exposing the old marker.

Three consecutive fresh QEMU boots all emitted
ZH015_QEMU_GUEST_PROBE_PASS. Each included both legacy clone variants
(with and without CLONE_PARENT). No workqueue worker creation failure
occurred with the final scoped policy.

### Important design refinements discovered during the probe

- For map key/value BTF, the task-storage map accepted a separately loaded
  userspace BTF int object. Passing the kernel vmlinux BTF FD as the map's
  map-BTF object returned EPERM; using a minimal userspace BTF object passed.
  The vmlinux BTF FD remains the source for resolving the LSM attach function.
- The first verifier attempt accidentally passed a scalar rather than the
  task_alloc child task pointer. Preserving the LSM context and loading
  argument 0 as struct task_struct * corrected the verifier failure.
- The first policy denied every task_alloc without a permit, including tasks
  outside the protected domain. That produced a kernel workqueue thread
  creation failure during guest shutdown. The final program allows a current
  task with no Zero storage record and applies the permit rule only to tagged
  tasks. The untracked-task fork control now passes, and the final guest shuts
  down without the workqueue warning.

### Scope of this PASS and what it does not prove

ZH-T027 is PASS for this specific task_alloc + TASK_STORAGE spawn-permit
prototype on the tested Oracle 7.0.0-1017 kernel in QEMU TCG. It is not a
production security qualification and does not close ZH-015.

Not yet proven:

- remaining clone flag combinations and every other kernel task-creation
  path. The tested subset was fork, legacy clone with SIGCHLD, legacy clone
  with CLONE_PARENT, clone3 without CLONE_PARENT, vfork and CLONE_THREAD.
  A separate clone3 request with CLONE_PARENT returned EINVAL during syscall
  validation, before task_alloc, and is not counted as an LSM denial.
- Concurrent or multi-threaded supervisor permit issuance. The intended
  first pilot remains a dedicated single-threaded supervisor.
- PID reuse races, task_free/exit races, fork allocation failures and
  supervisor-crash races. The tested post-reap PIDFD lookup returns ENOENT,
  but that alone does not prove the exact timing of task-storage memory
  reclamation or every exit/free interleaving.
- Production identity/authentication of the supervisor, safe custody of the
  task-storage map FD, authorization of PIDFD map updates, group IDs/generations,
  roles, app scopes or policy epochs.
- Multiple-member group preparation, atomic whole-group seal/commit or a
  group-wide release gate.
- Ptrace/task-kill integration, target thread-group resolution, immutable
  measured executable enforcement or bprm_check_security.
- Supervisor drain/abort/reboot behavior, persistent policy recovery,
  hostile-root resistance, outer hypervisor confidentiality or production
  deployment.

Because tasks without storage remain ungoverned, production must ensure that
protected app code and secrets are never released to an unregistered task.
The authority that creates the supervisor record and provisions its one-shot
permit must itself be trusted and separately qualified.

The prototype remains under
integration/zero-process-lifecycle/kernel-probe/. It is not called from
broker startup or production Zero arming. The ordinary era host was used
only to build the static test binary and read its BTF in inspect-only mode;
all BPF map creation, program loading, verifier execution, link attachment and
process tests occurred in the QEMU guest.


## 13. Numeric PID reuse and retained PIDFD identity — ZH-T029

A follow-on disposable-kernel test now exercises actual numeric PID reuse
rather than relying only on the post-reap PIDFD lookup result.

The guest sets kernel.pid_max to 301. Because this caps the PID range but
does not reset the allocator cursor, the harness creates and reaps tasks until
PID 300 is allocated. It retains that task's PIDFD, verifies its TASK_STORAGE
marker while alive, allows it to exit, reaps it, and confirms the old PIDFD
lookup returns ENOENT. It then creates another task and observes numeric PID
300 reused by that distinct task.

On the new task, a fresh PIDFD resolves the new 0x5a17 marker. The retained
old PIDFD still returns ENOENT. pidfd_send_signal(old_pidfd, 0) returns
ESRCH, while the same liveness check on the new PIDFD succeeds. The guest
restores pid_max to 32768 before continuing the rest of the probe.

This complete matrix passed in three consecutive fresh QEMU TCG boots of the
exact Oracle 7.0.0-1017.21~24.04.1 AArch64 kernel. Probe binary SHA256:
2a7f3eff7321febb9c1ce4fb839861a73bc1679d1f893fc0580bb4286b42935d.
Initramfs SHA256:
815b492ed82457a97abf2e4ef43156f87e541e19548743d4b75896649c7553af.
Exact serial capture hashes and paths are recorded in ZH-T029 in
checkpoints/TRYOUTS.md.

This proves the tested numeric PID 300 reuse sequence remains isolated by
retained PIDFD identity for TASK_STORAGE lookup and signal-0 behavior. It
does not prove exact backing-memory reclamation timing, all task_free/exit
interleavings, PID namespace variants, failed-fork cleanup or production
supervisor lifecycle behavior. The probe remains separate from
zero-core/src/seal.c; ZH-015 remains PARTIAL.


## 14. Concurrent task-storage lookup during exit/reaping — ZH-T030

A pre-existing untracked observer process is now created before the BPF LSM
hook is attached. It inherits the TASK_STORAGE map FD. For each protected
child, the parent passes the child's PIDFD to the observer over a Unix
SOCK_SEQPACKET socket using SCM_RIGHTS. The observer performs 50,000 map
lookups: its first lookup must see the child's 0x5a17 marker while the child
is held; after acknowledging that observation, it continues querying while
the parent releases the child, waits for exit and reaps it.

Each round must observe both the live marker and a no-entry result
(ENOENT/ESRCH), with no unexpected syscall errors and no unexpected value.
Four rounds per guest passed in three consecutive fresh QEMU TCG boots:
600,000 lookups total, 3,338 marker hits, 596,662 absent results, zero wrong
values and zero unexpected errors. Numeric PID 300 reuse and the previous
admission/clone tests also passed in each boot.

Probe binary SHA256:
3678f93c8c6635012a83fe543415e94ee361870c93802b095e1a1e70dd348813.
Initramfs SHA256:
72072942486dca75d79ac486e5c0e097a44f90441945e52516bab2b1cf2bf32d.
Exact serial capture hashes and paths are recorded under ZH-T030 in
checkpoints/TRYOUTS.md.

This is a bounded concurrent lookup/exit stress result. It does not prove all
task_free/exit interleavings, exact backing-memory reclamation timing,
failed-fork cleanup, every PID namespace variant or production lifecycle
safety. The observer is a test process and does not establish authenticated
production supervisor authority. ZH-015 remains PARTIAL.


## 15. Selected clone3 flag-combination coverage — ZH-T031

The task_alloc probe now exercises clone3 with no flags and with the following
valid combinations: CLONE_VM, CLONE_FS, CLONE_FILES,
CLONE_SIGHAND | CLONE_VM, and CLONE_SYSVSEM. With the supervisor's one-shot
permit consumed, all six requests are denied with EPERM by the attached
task_alloc hook.

A separate clone3 CLONE_PARENT request returns EINVAL during syscall
validation before task_alloc. This is a pre-hook validation result, not a
hook denial. Legacy clone with CLONE_PARENT remains separately denied by the
hook with EPERM.

The selected matrix passed in three consecutive fresh QEMU TCG boots of the
exact Oracle 7.0.0-1017.21~24.04.1 AArch64 kernel. The same runs also passed
numeric PID 300 reuse and four concurrent lookup/exit stress rounds per
guest. Across the three guests, the observer recorded 3,187 marker hits,
596,813 absent results, zero wrong values and zero unexpected errors.
Probe binary SHA256:
4feff759c474b7aab7bb08f16f41361df7ff8767467bda29d9e92dba335a22fe.
Initramfs SHA256:
f6c536548dc27f1bf4afca5f232b96535856a058f1bf0763962d755efedbba33.
Capture hashes and paths are recorded under ZH-T031 in
checkpoints/TRYOUTS.md.

This is selected flag coverage only. It does not establish denial for every
clone3 flag, namespace/credential combination, clone failure path or other
kernel task-creation entry point. ZH-015 remains PARTIAL.


## 16. BTF-typed task-record schema prototype — ZH-T032

The disposable probe now defines a 32-byte `zh_task_record` BTF struct with
`group_id` u64, `generation` u64, `role` u32, `lifecycle_state` u32,
`spawn_permit` u32 and `policy_id` u32. The expected offsets are 0, 8, 16,
20, 24 and 28 bytes respectively. Compile-time assertions pin the record
size and permit offset. A separately created TASK_STORAGE map uses the
struct as its BTF value type; the guest successfully performs PIDFD-keyed
update and lookup and verifies all 32 bytes. Three fresh exact Oracle 1017
QEMU boots passed this check along with the prior admission and lifetime tests.

This does not yet change the active task_alloc hook. That hook still uses a
32-bit demonstration value and does not copy group ID, generation, policy ID
or role/state into child records. The typed-map experiment is not a production
ABI, not an authenticated authority mechanism, and not evidence of group-wide
seal/commit. The next prototype step is to convert the hook and userspace
harness together, then test inheritance and state transitions. ZH-015 remains
PARTIAL.


## 17. Typed task_alloc enforcement prototype — ZH-T033

A second sleepable BPF LSM `task_alloc` program now consumes the BTF-typed
32-byte TASK_STORAGE record. It permits creation only when the current record
has supervisor role, active lifecycle state and `spawn_permit=1`. It atomically
consumes the permit at byte offset 24, then creates a complete child record
before the hook returns. The child inherits group ID, generation and policy
ID, while role becomes workload, lifecycle state active and spawn permit zero.

Three fresh exact Oracle 1017 QEMU TCG boots passed verifier/load/attach,
child-record PIDFD lookup, workload-role descendant denial, parent permit
consumption, second-spawn denial, supervisor re-arm and one further admitted
child. Child task-storage lookup through a retained PIDFD returned ENOENT
after exit and reaping. The legacy-u32 hook remains a separate regression
phase and is detached before the typed hook is attached.

This is still an isolated test hook. Untracked tasks are allowed. Any process
that obtains the map FD can update records; there is no authenticated
supervisor identity, map-FD custody or issuance serialization. This does not
provide whole-group atomic seal/commit, measured immutable exec, production
Zero integration, hostile-root resistance or reboot recovery. ZH-015 remains
PARTIAL.


## 18. Typed admission negative matrix — ZH-T034

The disposable typed task_alloc harness now verifies explicit EPERM denials
for workload role with permit=1, supervisor role with inactive lifecycle
state, and active supervisor role with consumed permit. It restores the valid
supervisor role/state/permit tuple and confirms that valid child admission,
record inheritance, workload descendant denial, permit consumption and
re-arm continue to pass. Three fresh exact Oracle 1017 QEMU TCG boots passed
the negative matrix and the full typed/legacy regression.

This does not solve authority: any process holding the TASK_STORAGE map FD
can update the supervisor's record in this prototype. There is no
authenticated supervisor identity, map-FD custody, cross-task group permit
serialization, atomic group seal/commit, measured exec or reboot recovery.
ZH-015 remains PARTIAL.


## 19. Nonzero typed identity validation — ZH-T035

The typed task_alloc hook now requires nonzero group ID, generation and
policy ID before considering role, lifecycle state or spawn permit. Each
zero-valued field was tested independently and denied with EPERM; restoring
the valid nonzero identity preserved the tested child inheritance and
one-shot admission path. Three fresh exact Oracle 1017 QEMU TCG boots passed.

These checks only reject empty fields. They do not authenticate the values,
prove ownership or prevent a process holding the map FD from rewriting them.
Trusted supervisor identity, map-FD custody, group-wide atomic seal/commit,
measured exec and reboot recovery remain open. ZH-015 remains PARTIAL.


## 20. Frozen TASK_STORAGE writer behavior — ZH-T037

On the exact tested Oracle 1017 kernel, TASK_STORAGE rejects `BPF_F_RDONLY`
with EINVAL. A normal typed TASK_STORAGE map can instead be frozen with
`BPF_MAP_FREEZE`: user-space map updates then return EPERM, while a sleepable
BPF LSM `task_alloc` program can still create a child record with
`bpf_task_storage_get(..., BPF_LOCAL_STORAGE_GET_F_CREATE)`. PIDFD lookup
observes the record; user-space mutation remains denied; post-reap lookup
returns ENOENT. Three fresh QEMU boots passed.

This demonstrates map-writer separation for the tested map/kernel, not
authenticated authority. The BPF writer used in this test is intentionally
permissive. A production hook still needs a seeded/authorized group budget,
restricted program loading and immutable link custody. ZH-015 remains PARTIAL.


## 21. Frozen typed supervisor admission — ZH-T038

The actual typed task_alloc program now passes a pre-seeded supervisor record
through `BPF_MAP_FREEZE`: after freeze, it atomically consumes the supervisor
permit and creates an inherited child record with BPF task-storage helpers.
User-space updates/re-arm remain EPERM. PIDFD lookup verifies parent permit
consumption and child identity/role/state; workload descendant creation is
denied; post-reap child lookup returns ENOENT. Three fresh exact Oracle 1017
QEMU boots passed.

This proves one pre-seeded child permit only. A bounded multi-child group
budget, authenticated supervisor, program-load/link custody, production
integration and hostile-root/reboot qualification remain open. ZH-015
remains PARTIAL.


## 22. Frozen per-supervisor spawn budget — ZH-T039

The frozen typed task_alloc hook now consumes a pre-seeded per-supervisor
count of three using bounded cmpxchg attempts. It admits exactly three
children, decrements the parent record to 2, 1 and 0, denies a fourth spawn,
and rejects user-space re-arm after freeze. Each child receives the inherited
identity and workload role. Three fresh exact Oracle 1017 QEMU boots passed.

This is not a group-wide shared budget across multiple supervisors. Contended
writer stress, authenticated authority, BPF program/link custody and
production integration remain open. ZH-015 remains PARTIAL.


## 23. Frozen shared group budget and supervisor binding — ZH-T040

A disposable BPF_MAP_TYPE_HASH group map keyed by group ID now stores a
16-byte generation/policy/remaining record. The group-aware task_alloc hook
requires the supervisor task record's generation and policy ID to match the
group record before spending. Missing group keys and mismatches deny without
consuming budget. The hook atomically decrements the shared count with
bounded cmpxchg attempts and creates the inherited child record.

Both maps are frozen against user-space updates before the hook is attached.
Two independent supervisors shared a budget of two; a synchronized
two-supervisor race against one token admitted exactly one child and denied
the other. Three fresh exact Oracle 1017 QEMU boots passed.

This proves a shared counter in the disposable guest, not authenticated
supervisor identity. Group identity values remain pre-seeded consistency
fields, not cryptographic credentials. N-way contention, supervisor
revocation, BPF program/link custody, production group seal/commit, measured
exec and reboot recovery remain open. ZH-015 remains PARTIAL.


## 24. BPF command custody candidate and production gap — ZH-T041

A disposable candidate BPF LSM program attached to `bpf_lsm_bpf` allows the
owner TGID and denies every tested BPF command from a forked non-owner holding
inherited map/program/link FDs. Map lookup/update/delete/create, program load,
link create/update/detach, object pin/get, BTF load, map enumeration and
map-FD-by-ID were denied; owner map create/program load/map update/link create
positive controls passed. Three fresh exact Oracle 1017 QEMU boots passed.

This candidate is not the current production `build_bpf_cmd_deny()`. That
function uses an explicit denylist plus selected owner-only inventory checks,
then allows unmatched commands. Source review identifies at least
BPF_MAP_CREATE, BPF_OBJ_PIN, BPF_BTF_LOAD and BPF_MAP_FREEZE as commands not
explicitly denied or owner-gated by that function. No production code was
changed. A full command allowlist/denylist review is required before arming.

The LSM link type used in this probe returns EOPNOTSUPP for owner
BPF_LINK_DETACH, so successful detach of a supported link type is not yet
proved. Pre-existing FDs before arm, SCM_RIGHTS, procfs/pidfd_getfd, pinned
object and owner TGID thread custody remain open. ZH-015 remains PARTIAL.


## 25. Pre-existing BPF descriptors and SCM_RIGHTS — ZH-T042

The disposable command-custody test now creates a non-owner before the
`bpf_lsm_bpf` candidate guard is loaded/attached. That process already holds
owner-map and data-map FDs. After guard attachment, the owner transfers the
actual guard link and program FDs using Unix `SCM_RIGHTS`. The pre-existing
process is denied the tested map, program, link, object, BTF and enumeration
commands with EPERM; the owner verifies its data-map value did not change.
Three fresh exact Oracle 1017 QEMU boots passed.

This does not cover `/proc/<pid>/fd`, `pidfd_getfd`, all FD duplication paths,
pinned-object discovery, owner TGID/thread compromise or every supported
link type. It remains a candidate guard, not production parity. The production
command-table gap remains open. ZH-015 remains PARTIAL.


## 26. Eight-supervisor shared-budget contention — ZH-T043

The disposable group-aware task_alloc program uses eight bounded cmpxchg
attempts to spend one shared group token. Eight supervisor processes released
concurrently against a pre-seeded budget of four admitted exactly four
children and denied four; no overspend occurred in three fresh exact Oracle
1017 QEMU boots. The same runs re-passed the two-supervisor/one-token test
and pre-existing FD custody.

This is bounded eight-supervisor/four-token evidence, not arbitrary N-way
contention or production qualification. The retry loop can deny closed when
heavier contention exhausts its eight attempts. ZH-015 remains PARTIAL.


## 27. Exact owner pid_tgid and FD discovery/duplication — ZH-T044

The disposable command guard now binds its owner record to the complete
64-bit pid_tgid rather than TGID alone. Owner-thread map/program/link positive
controls pass, while a sibling pthread sharing the TGID is denied
BPF_MAP_CREATE. The non-owner pre-existing holder successfully duplicates
the owner's map/link/program FDs with pidfd_getfd and can read the procfs
link target `anon_inode:bpf_link`; opening that link path returns ENXIO.
BPF commands through recovered FDs remain EPERM, and the owner map state is
unchanged. Three fresh exact Oracle 1017 QEMU boots passed.

This is not authenticated Zero identity. The production guard still uses
TGID-level owner identity and has not been changed. Single-thread owner
lifecycle/delegation, all FD recovery routes, pinned-object access and
production command-table gaps remain open. ZH-015 remains PARTIAL.



## 28. Cross-group budget isolation and zero-budget non-borrowing — ZH-T045

The disposable group-aware admission prototype now runs three supervisors in
separate groups concurrently. Two groups with one token each independently
admit one child; both are then denied a second spawn. A zero-budget third
group is denied while a fourth unused group retains three tokens. Final
remaining counts and group generation/policy metadata are checked, and the
frozen group map rejects user-space replenish attempts. The worker IPC result
includes a worker index and rejects duplicate/missing result identities.

Three fresh exact Oracle 1017 QEMU TCG boots passed. This tests group-keyed
budget isolation in the disposable hook only. It does not provide
cryptographic supervisor identity, safe group lifecycle/revocation/restart,
production command mediation, whole-group atomic seal/commit, measured exec
or crash/reboot recovery. ZH-015 remains PARTIAL and ADR-0001 remains PROPOSED.



## 29. Full candidate BPF command-ID matrix — ZH-T046

The disposable non-owner custody fixture now submits all 36 distinct command
values in the selected UAPI `enum bpf_cmd` and requires EPERM from the
candidate command hook. A Python enum-to-table consistency check runs from the
probe Makefile and prevents silent coverage drift. Three fresh exact Oracle
1017 QEMU TCG boots passed. This establishes candidate deny-all command-ID
coverage only; production `build_bpf_cmd_deny()` still has default-allow gaps
and no production policy change has been made. ZH-015 remains PARTIAL.


## 30. Production BPF command policy and verifier qualification — ZH-CP-030

The earlier candidate/production gap recorded in sections 24–29 is historical
and has been superseded. The current production `build_bpf_cmd_deny()` has
8 explicit deny-all commands and 28 commands mediated by the frozen exact
64-bit pid_tgid owner map; there is no unrestricted default-allow path.
A same-TGID sibling thread does not inherit owner authority.

The BTF member reader now traverses anonymous struct/union members, and the
`build_getattr_deny()` early-allow branches now land on an explicit R0=0
return. The production `arcum_seal_selfcheck()` checks BTF offsets and
ptrace/task-kill branch targets. In three fresh exact Oracle 1017 AArch64
QEMU TCG boots, full production `arcum_seal_init()` loaded and pinned all
13 BPF LSM links. The real production BPF command hook denied all 36 distinct
UAPI commands to non-owners; valid-attribute owner/non-owner tests covered
map create/lookup/next-key/freeze and object pin/get.

## 31. AArch64 full arm and post-arm custody pilot — ZH-CP-031

The AArch64 arm path is no longer the earlier ENOTSUP stub. It now uses
`PTRACE_GETREGSET`/`PTRACE_SETREGSET`, an `svc #0; brk #0` remote syscall
trampoline, remote no_new_privs/seccomp installation and AArch64 syscall
filters for pidfd and signal-0 blindfolding. Foreign BPF link discovery
recognizes both common anon_inode spellings.

Three fresh exact Oracle 1017 QEMU TCG boots passed full `arcum_seal_arm()`.
A pre-arm foreign holder inherited all 13 BPF link FDs and a data-map FD;
arm remotely closed all 13 links, blindfolded three tasks, froze maps and
published sealed=1. Post-arm pidfd_open/pidfd_getfd and signal-0 probes were
hidden. Valid BPF map create/lookup and object pin/get from the foreign holder
were denied, while owner map lookup/object get/map create remained available.
The exact owner thread alone could send SIGTERM/SIGKILL to the protected
worker; non-owner SIGTERM and owner SIGUSR1 were denied.

This is a disposable guest pilot. It does not close the remaining ZH-015
requirements: authenticated supervisor authority, owner TID lifecycle,
complete multi-member group admission/commit/revoke/restart, measured immutable
exec, full task/clone/namespace coverage, crash/reboot recovery, all possible
FD/mount/proc attack paths or independent security review. It does not prove
resistance to a malicious provider hypervisor or kernel exploit. Mini Horizon
protected launch remains blocked; ADR-0001 remains PROPOSED.

## 32. Bounded production pre-enrolled group membership — ZH-CP-032

The production singleton g_last_protected_pid has been replaced by a bounded
64-member set. Each entry keeps the numeric TGID and a retained pidfd. The
new arcum_seal_add_pidfd() validates the kernel-reported pidfd target,
requires it to be live, duplicates the descriptor and records the TGID.
arcum_seal_add_pid() remains as a compatibility wrapper that opens a pidfd.
Registration requires the exact owner thread captured by arcum_seal_init()
and is refused after sealing.

Both foreign BPF-link revocation and existing-task blindfolding now exclude
all still-live enrolled members. The code checks each retained pidfd before
treating a numeric PID as protected, so if an enrolled task exits and its PID
is reused, the new process does not inherit the old member's exemption. Arm
preflight checks every member's pidfd and PID-map entry, and rechecks liveness
after the remote revocation/blindfold work and before installing the local
pidfd seccomp filter.

Three fresh exact Oracle 7.0.0-1017 AArch64 QEMU TCG boots passed full
production arm with two protected members. The test also passes a stale
reaped pidfd to the new API and requires rejection. All 13 production BPF
LSM links are still revoked from the foreign holder; group map state is frozen
before sealed=1.

This is a bounded pre-enrolled set. It does not propagate membership to
fork/clone descendants and is not a replacement for the disposable
bpf_lsm_task_alloc + typed TASK_STORAGE group-admission prototype. Production
TASK_STORAGE, one-shot spawn permits, complete group transaction semantics
and recovery remain separate ZH-015 gates.

## 33. Parallel ZH-032 primitives — supervisor lease, measured exec and recovery

The CP-032 parallel workstreams add three independently tested primitives:

- Supervisor lease: owner-signed, domain-separated lease transcript binds the
  existing handshake context to an exact 64-bit pid_tgid and monotonic
  generation. Exact identity/generation checks, replay rejection, rotation and
  subject revocation are tested. It is not wired into broker authentication or
  the production BPF owner map; no persisted credential/death/restart lifecycle
  is claimed.
- Measured executable: an fd-bound API requires an fs-verity SHA-256
  digest, records inode/device/size/metadata and checks the same descriptor.
  The host fixture tested fail-closed behavior for a normal non-verity file,
  invalid fd and directory. A verity-enabled positive test was not available,
  and no bprm LSM authorization is wired.
- Recovery journal: checksummed fixed-size PREPARING/ARMING/ARMED/RECOVERED
  records, generation/sequence monotonicity, private no-follow directory/file,
  single-link file, flock serialization and fsync. Corruption and unsafe-path
  tests pass. It is not connected to broker startup, owner key release or
  restoring workload/kernel state; the owner-proof gate currently accepts a
  caller-provided boolean and must be wired to actual cryptographic proof.

All three are included in the bulk integration branch and make test-portable.
They are building blocks, not completed production controls.

## 34. Production descendant admission through TASK_STORAGE — ZH-CP-034

The production seal now creates a BTF-typed BPF_MAP_TYPE_TASK_STORAGE map
and a shared generation/policy-bound group budget map. A sleepable
bpf_lsm_task_alloc LSM program is loaded and attached as the 14th owned link.
An enrolled active supervisor may create child tasks only while a shared
64-token budget remains. The hook consumes each permit using bounded atomic
compare/exchange and attaches a complete 32-byte workload record to the child
before task allocation completes. Workload records carry zero spawn permits,
so a child cannot create another task. Missing/inactive/invalid parent
records, group mismatch, zero budget or storage failure deny the allocation.

arcum_seal_add_pidfd() seeds an enrolled supervisor task record. The
TASK_STORAGE and group budget maps are pinned and frozen against userspace
updates during arm before sealed=1. Kernel BPF helpers continue writing
child task-storage records after map freeze.

The production ptrace, task_getpgid, task_getscheduler and task_kill guards
now consult TASK_STORAGE, protecting descendants without a separate userspace
PID registration call. The exact owner thread can terminate a tagged
descendant with SIGTERM/SIGKILL, but a non-owner supervisor cannot. This
closes the earlier gap where only processes enumerated in the initial PID map
were subject to task protection.

Three full-init and three full-arm fresh QEMU boots on exact Oracle
7.0.0-1017 AArch64 passed. Each arm boot loaded/pinned 14 links, enrolled two
supervisors, consumed the 64 shared permits, proved all 64 children could not
fork, proved a second supervisor saw the same exhausted budget, hid descendant
getpgid/ptrace and enforced owner-only descendant signals.

Limitations remain: the CAS uses eight bounded retries and has not had a
high-contention concurrent stress test; complete group transaction/restart
semantics, signed supervisor lease integration, clone/task_free/exit/namespace
coverage, measured-exec enforcement, recovery wiring, x86-64 runtime and
independent security review remain open.

## 35. Owner-signed broker lease gates TASK_STORAGE supervisor promotion — ZH-CP-035

Production TASK_STORAGE enrollment now creates a PENDING record with zero
spawn permits and no lease cookie. The sleepable task_alloc program refuses
to create children for a tracked task unless its record is an active
SUPERVISOR, has a nonzero lease cookie, and its group generation/policy match
the shared budget. Successful children inherit the cookie in their 40-byte
workload record and remain unable to spawn further descendants.

The broker's production handshake now performs the normal pinned mutual
owner/broker authentication first, then a second encrypted lease exchange.
The broker names its exact local pid_tgid and monotonic session generation.
The remote owner signs the domain-separated session transcript including the
hash of the first handshake transcript. The broker verifies the pinned
owner signature and generation before returning AZLA1. A replay or invalid
signature does not authorize the kernel record.

At startup the production broker initializes BPF and enrols itself as PENDING,
but deliberately does not arm, enter AppArmor, apply Landlock or install
seccomp. After the signed session lease verifies, the broker promotes its
pending TASK_STORAGE record, then arms BPF and applies AppArmor, Landlock and
seccomp. The owner client uses the lease-aware handshake for both production
connection operations. The arm API additionally refuses unless every
pre-enrolled group member has been authorized.

The channel-level integration test covers a valid signed session, exact
broker-thread pid_tgid, handshake-hash binding, tampered signature rejection
without authority mutation, replayed generation rejection and higher
generation renewal. The AArch64 QEMU task admission test separately proves
both pending supervisors are denied spawn before test-only proof promotion,
then revalidates the production descendant controls.

Limits: the QEMU test does not run the full production daemon and remote owner
together; that full end-to-end daemon integration remains to be exercised. The
kernel cookie is a nonzero 64-bit discriminator, not the full signature digest.
Broker authority generation is process-local, and lease expiry, revocation,
owner death/restart and durable generation persistence remain open.

## 36. Concurrent supervisor and clone-family admission — ZH-CP-036

The production TASK_STORAGE task_alloc hook is now stress-tested with two
authorized supervisors released from a common barrier. Each attempts 32 child
allocations concurrently against the same group budget, cycling through
fork, vfork and clone3. Each supervisor is expected to admit 11 fork, 11 vfork
and 10 clone3 children. Fork/clone3 children attempt a further fork; the vfork
child makes a raw clone syscall and exits immediately without returning
through user-space frames that share the parent's vfork stack. Every nested
attempt must fail with EPERM.

Three fresh Oracle 7.0.0-1017 AArch64 QEMU arm boots passed this scenario.
All 64 admissions succeeded without CAS admission loss, each child was denied
further task creation, and both supervisors observed the shared budget
exhausted after their concurrent batches. Existing pending-record denial,
descendant getpgid/ptrace and signal controls, owner termination, stale-pidfd,
14-link revocation and blindfold checks remain passing.

This is a bounded two-supervisor stress pilot. It does not prove arbitrary
high-fan-in lock-free progress, every clone flag/combination, pthread or
namespace paths, all task_free/exit races, or restart/revoke/rollover
semantics. The eight-retry CAS remains fail-closed but can deny under extreme
contention. ZH-015 remains PARTIAL.

## 37. Full broker-owner QEMU integration pilot — ZH-CP-037

The actual production broker and owner code now run together in a disposable
AArch64 QEMU guest, separately from the earlier direct-seal harness and
socketpair-only lease test. Three fresh boots pass the complete sequence:
real owner identity generation and encrypted-volume creation; broker
production startup; pinned mutual owner/broker handshake; channel-bound signed
supervisor lease; pending TASK_STORAGE supervisor promotion; 14-link BPF arm;
AppArmor policy load and enforcing profile transition; Landlock; seccomp;
owner key release; authenticated same-channel PUT/GET round-trip.

AppArmor policy load is now performed during production daemon startup before
BPF hook attachment, because apparmor_parser is a short-lived setup process
whose dynamic loader needs getattr on trusted shared libraries. The broker
does not enter the profile until the signed owner lease promotes TASK_STORAGE
and BPF arm succeeds. It then applies AppArmor, Landlock and seccomp before
accepting authenticated commands or releasing a key.

The QEMU-only arcum-broker-test --e2e-production-test switch bypasses only
nested KVM/Firecracker/jailer availability. The guest must still pass
secretmem, BPF LSM, BTF, AppArmor and Landlock checks. The owner e2e binary
uses production owner code and the real encrypted lease and key-release
protocol; its test-only addition performs PUT/GET on the same channel and
compares returned plaintext without starting a new post-arm process.

This is a QEMU integration pilot, not a production runtime or host-confidential
attestation qualification. ZH-015 remains PARTIAL.

## 38. Broker recovery journal gates BPF generation and key release — ZH-CP-038

The production broker validates the durable seal-recovery journal after
acquiring its singleton lock but before creating/listening on the broker
socket. A clean/RECOVERED state starts the next PREPARING generation.
An interrupted PREPARING/ARMING/ARMED state is retained and requires a new
channel-bound owner-signed lease before the prior generation can be closed or
a new one armed. Corrupt, unsafe, truncated or aliased journal data and
generation overflow stop startup before listener creation.

A new owner-only arcum_seal_set_group_generation() API synchronizes the
journal-selected generation into both the BPF shared group-budget map and
in-memory TASK_STORAGE generation. It is restricted to the exact seal-owner
thread and must execute before any member enrollment, authorization or arm.
The broker calls it after arcum_seal_init() and before enrolling its pending
supervisor. This prevents a restored journal generation from disagreeing with
the BPF parent/child admission records.

After a verified new owner lease, the broker closes the interrupted journal
generation through the owner-proof gate, begins the next generation, persists
ARMING, promotes the pending TASK_STORAGE supervisor, arms BPF and applies
AppArmor, Landlock and seccomp. It persists ARMED only after all confinement
steps succeed; the broker accepts owner commands and releases a key only
after the ARMED transition succeeds.

The AppArmor profile permits file locking only under /run/** so the broker
can lock and fsync the private recovery journal. Three fresh QEMU boots
passed from IDLE generation 0 to ARMED generation 1; three seeded interrupted
ARMED generation-1 boots required owner proof and passed recovery to ARMED
generation 2; one corrupt-journal boot failed closed before socket creation.

This is local crash-state handling, not a trusted anti-rollback root against
host root/provider hypervisor. The test seeds a prior journal fixture rather
than physically crashing and rebooting a running VM. Durable reconnect lease
generation, lease revocation/expiry, owner-death cleanup and a real power-loss
matrix remain open. ZH-015 remains PARTIAL.


## 39. fs-verity measured executable admission at bprm — ZH-CP-039

The production seal now attaches and retains a fifteenth BPF LSM link at
`bpf_lsm_bprm_check_security`. For protected TASK_STORAGE tasks, the hook
preserves the existing role, lifecycle, policy, generation and owner-lease
checks, then requires an fs-verity inode and a match in the frozen measured
executable allow map. The map key is the userspace device number plus inode;
the kernel's internal `dev_t` is converted from its 20-bit-minor encoding to
Linux `new_encode_dev()` before lookup. Size, mode and UID are compared with
the enrolled measurement record. Any missing or mismatched entry fails
closed with `-EPERM`.

The seal owner can enroll an already-open read-only executable through
`arcum_seal_add_measured_exec_fd()`. Enrollment requires a regular executable,
no set-ID bits, and an fs-verity SHA-256 measurement; it retains a duplicate
descriptor, checks the map round-trip and freezes the map at arm. The BPF
hook does not recompute SHA-256 at each exec: the digest is captured at
enrollment and fs-verity protects the referenced inode contents.

The supervisor-role branch was corrected to skip the complete two-instruction
deny macro. The generated bprm program now uses a 192-instruction construction
buffer; the current builder emits 131 instructions. The static custody checker
also verifies the exact device-number conversion sequence and vectors.

Three fresh Oracle 7.0.0-1017 AArch64 QEMU boots passed the complete fixture:
the registered fs-verity executable ran and exited 42; an unregistered
fs-verity executable and a non-verity executable were each denied with
`EPERM`. Each boot emitted `ZH039_MEASURED_EXEC_POSITIVE_NEGATIVE_PASS`
with 15 BPF LSM links active. No kernel panic, BUG or workqueue warning
appeared.

A further seven QEMU boots verified the adjacent production broker/owner path
with the 15-link seal: three clean starts reached KEY_HELD and completed
same-channel authenticated PUT/GET; three interrupted-ARMED starts required
fresh owner proof, advanced to generation 2 and completed the same
round-trip; one corrupt journal failed closed before listener creation.
No kernel fault signature appeared.

Limits remain: the guest qualification covers ext4 fs-verity on this Oracle
AArch64 kernel and the initial user namespace only. Other filesystems,
kernels, architectures and user-namespace UID mappings need separate tests.
The guest fixture explicitly enrolls its approved executable; the production
broker does not yet populate the allow map from a signed application
manifest/runtime policy. That owner-approved executable-selection and
broker/runtime enrollment wiring remains open. BPF relies on fs-verity for
content immutability rather than recomputing the digest during exec. ZH-015
remains PARTIAL; hardware attestation, hostile-hypervisor resistance and
independent kernel/BPF review are not established.


## CP-080 production namespace-transition gate — 2026-12-21

The production BPF LSM task_alloc implementation now consumes the second hook argument, clone_flags, before reading the parent TASK_STORAGE record or consulting the shared spawn budget. It ANDs the flags with the complete supported namespace mask (CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET and CLONE_NEWTIME) and returns EPERM for any namespace-bearing clone/clone3 task allocation. This makes namespace creation a policy denial independent of remaining supervisor quota.

The seccomp blindfold separately denies unshare(2) and setns(2). Both architecture-specific self-installation paths (owner and Guardian) and both pre-existing-task injection paths contain those rules. Children created after installation inherit the filter through normal seccomp inheritance.

The Guardian-backed production guest acceptance checks the arming owner, Guardian, and one pre-existing foreign process for unshare/setns denial; then checks legacy clone, all eight clone3 namespace flags, all seven CLONE_NEWUSER pairings, and an ordinary-fork positive control from an enrolled supervisor whose spawn budget remains available. The full matrix passed 3/3 fresh AArch64 Oracle 7.0.0-1017 QEMU TCG boots and 3/3 fresh x86_64 Ubuntu 6.17.0-42 QEMU TCG boots. Evidence and SHA256SUMS are under zero-core/tests/results/cp080-namespace-transition-denial-20261221/.

This closes the tested namespace-transition paths in those guest configurations only. It does not establish native hardware/KVM/Firecracker/jailer qualification, hostile outer-host/provider-root containment, host reboot/power-loss anti-rollback, broad kernel/distro compatibility, or independent kernel/BPF/LSM review. ZH-015 remains PARTIAL.


## CP-081 implementation note — exact final-task identity retirement

The production implementation now has a bounded BPF hash index keyed by the exact task PID/TID plus start_time, with the stable inventory slot as its value. Successful sched_process_fork publication updates the fixed inventory slot and then the identity index before releasing the in-flight admission reservation. Both maps are pinned, and the identity index is frozen against userspace mutation before ARM.

The task_free path uses this independent identity index because TASK_STORAGE lifetime is not assumed to extend through final task release. It verifies the inventory entry's PID, workload role and start_time, preserves reaper progress while it is INFLIGHT or explicitly test-held, resets eligible progress before freeing the slot, and removes the exact identity entry. Missing identity, lookup failure or failed map mutation does not authorize clearing a potentially live or reused slot. Failed-fork completion remains on the pending-ticket path and releases one reservation only.

CP-081 guest qualification passed 3/3 fresh AArch64 and 3/3 fresh x86_64 QEMU TCG boots. The stress fixture covered one pthread TID, 16 sequential exits, 16 high-fan-in exits, one active sibling, and normal group reaping. This validates the named successful-workload retirement cases; it does not establish all reaper races, supervisor-slot retirement, reboot recovery or native hardware security.


## CP-082 implementation note — enrolled supervisor exit and final-free retirement

The production seal now attaches an owned sched_process_exit raw tracepoint. The program obtains the verifier-trusted current task, reads the still-attached TASK_STORAGE record, and only publishes supervisor identity after exact group ID, generation, policy, role, lifecycle and reserved-slot checks. The disposable guest now exercises two independently enrolled supervisor leaders occupying distinct upper-half slots. It reads PID and start_time from the exiting task, revalidates the fixed upper-half supervisor inventory slot, writes the exact task identity to that inventory record and publishes the independent (PID,start_time)-to-slot hash entry. The new link is retained in the production owned-link list; the owned hook count is 18.

The final task_free completion hook now accepts both WORKLOAD and SUPERVISOR inventory roles. It resolves the exact identity index, verifies that PID, role and start_time still match the reserved inventory slot, preserves INFLIGHT/test-held reaper progress, clears eligible progress before the inventory entry and then deletes the identity hash record. Failures do not authorize reuse of a potentially live or reused identity slot.

CP-082's disposable Guardian-backed guest verifies two distinct supervisor slots before exit; confirms one identity entry while the live sibling remains; then requires both supervisor slots and the workload slot to be empty and the identity-index count to be zero after the bounded reaper reports three matches/signals and final task_free. Three fresh AArch64 and three fresh x86_64 QEMU TCG boots passed. This is not a full lifecycle, reboot or production hardware qualification.


## 10. CP151 prototype note — inherited namespace/mount seccomp baseline

The isolated `integration/zero-process-lifecycle` launcher (CP151) now
installs an architecture-checked seccomp deny baseline after
PR_SET_NO_NEW_PRIVS and before its child-ready message. It returns EACCES
for the tested unshare, setns, mount, umount2, pivot_root, open_tree,
move_mount, fsopen, fsconfig, fsmount and mount_setattr syscall entry points.
Unexpected syscall architectures are terminated. The filter is inherited
through execveat and is exercised by a post-exec worker before its success
marker is written.

This is only userspace launcher hardening. The lifecycle prototype's
enrollment and arm callbacks remain test stubs; CP151 does not attach a
production BPF LSM, call arcum_seal_add_pid()/arcum_seal_arm(), or establish
kernel-owned child membership. The profile allows unlisted syscalls, does
not cover all clone/clone3 namespace mechanisms, and is not a workload
allowlist, complete sandbox, or substitute for the atomic task_alloc
admission contract in Sections 5–6. CP151 evidence is stored at
`integration/zero-process-lifecycle/results/cp151-namespace-seccomp-20261223/`.
ZH-015 remains PARTIAL.


## 11. CP152 prototype note — deny standard workload descendants

CP152 extends the isolated lifecycle prototype's inherited seccomp baseline
to deny the standard fork, vfork, clone and clone3 syscall entry points with
EACCES after workload exec. The worker test asserts failure through
fork()/vfork() wrappers and direct clone/clone3 syscalls. This is the
prototype's conservative no-descendant option; ordinary workload threads
and in-workload worker processes are intentionally unsupported.

The strict native suite and ten repeats exercise the full deny policy. The
ASan/UBSan compatibility build omits those four process-creation deny entries
and the dedicated test because the instrumented worker exits nonzero when the
filter is applied; the internal sanitizer operation causing this was not
isolated. The x86-64 binary is cross-compiled only.

This still is not the kernel-owned child-admission contract in Sections 5–6.
It has not been attached to production Zero Core and does not establish
kernel membership, immutable measured exec, complete sandboxing or
production descendant containment. A production implementation must retain
a kernel-enforced deny-unregistered-descendants rule or provide atomic child
admission before a new task can execute. Evidence:
`integration/zero-process-lifecycle/results/cp152-no-descendants-seccomp-20261223/`.


## 12. CP153 prototype note — explicit bounded argv/envp

CP153 requires caller-supplied argv and envp before the launcher opens an
executable or forks. There is no fallback to the supervisor's ambient
environ. argv is bounded to 128 entries, 64 KiB aggregate and 4 KiB per
entry; envp is bounded to 128 entries, 32 KiB aggregate and 4 KiB per entry.
Environment entries must be unique valid KEY=VALUE strings, with names
restricted to PATH, LANG, LC_ALL, TZ and APP_*. LD_PRELOAD, PYTHONPATH,
ZP_TEST_* and all other unapproved names are rejected.

This only bounds and filters the explicit environment selected by the
trusted supervisor; it does not parse or authorize signed app manifests,
validate the semantic meaning of arguments, or prove the supplied APP_*
values safe. It is still a userspace prototype and does not replace
kernel-owned task membership, measured immutable exec, or production LSM
policy. Evidence:
`integration/zero-process-lifecycle/results/cp153-explicit-child-environment-20261223/`.


## 13. CP154 prototype note — deterministic launch context

CP154 configures the held-child bootstrap's working directory to /, sets
umask 0077, disables core dumps with RLIMIT_CORE=0, caps RLIMIT_NOFILE at
64 (or the lower inherited hard limit), and caps RLIMIT_FSIZE at 64 MiB (or
the lower inherited hard limit). The RLIMIT_NOFILE reduction occurs only
after stdio has been established and inherited non-stdio descriptors have
been marked CLOEXEC. The post-exec workload test checks these values along
with the existing environment, seccomp and FD conditions.

This is launch hygiene, not filesystem isolation: / is not a private root,
and the launcher does not install a per-workload mount namespace or Landlock
allowlist. At CP154 the executable FD pinned an inode, but did not freeze its
contents. CP155's fs-verity enable probe returned EOPNOTSUPP for
FS_IOC_ENABLE_VERITY on the tested /data ext4 mount; that result does not
establish that other ext4 mounts/configurations cannot support fs-verity.
CP156 subsequently adds a sealed MFD_EXEC copy in the isolated lifecycle
prototype. That prevents post-snapshot writes to the copied image, but does
not authenticate the source or provide a cryptographic approval/measurement.
Evidence: integration/zero-process-lifecycle/results/cp154-default-launch-context-20261223/
and integration/zero-process-lifecycle/results/cp156-sealed-exec-memfd-20261223/.
