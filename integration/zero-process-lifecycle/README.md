# Zero protected-process lifecycle prototype

**Status: non-production prototype. It is not connected to Arcum Zero's BPF LSM or production arming.**

This is a downstream-only engineering slice in the isolated zero-horizon
worktree. It does not modify the imported upstream Zero Core implementation.

## What it implements

- A bounded 32-member group with one generation and one shared commit gate.
- A single shared memfd page containing an atomic state word; the mapping is
  shared by every pre-exec child and is woken with a process-shared futex.
- Manager-owned direct-child creation. Callers do not hand the manager an
  arbitrary PID and a presumed gate descriptor.
- Executable opening via openat2() with RESOLVE_NO_SYMLINKS and
  RESOLVE_NO_MAGICLINKS; the target must be a regular executable ELF64,
  little-endian binary for the host architecture, and must not have set-ID bits.
- The executable is opened before fork() and invoked later using
  execveat(AT_EMPTY_PATH) on that already-open descriptor. Replacing the path
  after admission does not change which inode the child executes.
- A trusted child bootstrap which sets PR_SET_PDEATHSIG=SIGKILL,
  PR_SET_NO_NEW_PRIVS, resets inherited signal dispositions/mask, redirects
  stdin/stdout/stderr to /dev/null, and marks all inherited descriptors
  CLOEXEC before reporting READY and waiting on the shared gate.
- pidfd retention and direct-child reaping via waitid(P_PIDFD), with recorded
  exit status, plus /proc start-time and PID-namespace identity snapshots,
  plus executable inode metadata in the member reference.
- Two-phase callbacks: enroll every member, then call the group-arm callback
  exactly once. No application workload executes before the shared gate commit.
- One atomic release transition wakes all pre-created children. Each child
  then uses execveat; a close-on-exec status pipe reports success by EOF or
  an exec error by an explicit error message.
- Fail-closed group abort on enrollment, arm, exec, identity or timeout failure.
- No admission after freeze, pidfd-based shutdown, and a parent-death signal
  which terminates children if the supervisor exits unexpectedly.

## Lifecycle protocol

1. zp_group_init() creates the shared gate in WAITING.
2. zp_group_spawn_exec_held() opens and validates an ELF executable, forks a
   direct child, and waits for the child bootstrap's READY message. The child
   is not executing application code; it is blocked at the shared group gate.
3. The supervisor retains a pidfd and records process identity and executable
   inode metadata for each child.
4. zp_group_freeze() verifies every member, calls the enrollment callback
   for every member, rechecks identities, then calls the group-arm callback.
   Any failure changes the gate to ABORTED and terminates the group.
5. zp_group_release_all() performs one release-store of RELEASED, wakes all
   waiters, and verifies each close-on-exec status channel. An exec failure or
   timeout aborts the group.
6. zp_group_shutdown() signals members by pidfd, waits to a shared deadline,
   then escalates to pidfd SIGKILL.

The atomic gate removes the previous per-member release-send window. The group
is already expected to be enrolled and armed before the shared commit is
published. This is still userspace coordination, not a kernel security group.

## Test evidence

The test executable has 12 scenarios:

1. multi-member two-phase admission and one shared atomic release;
2. admission denied after freeze;
3. partial enrollment failure aborts every member before exec;
4. arm failure prevents workload execution;
5. process exit before freeze blocks admission;
6. executable inode remains pinned across path replacement;
7. symlink executable target rejected;
8. execveat failure is reported and aborts the group;
9. child starts with no_new_privs, null stdio and no inherited high-numbered FD;
10. 32-member limit enforced; a 33rd launch is rejected;
11. shutdown before release keeps workloads unexecuted;
12. supervisor death terminates an already-exec'd workload.

On the era host (Linux 7.0.0-1017-oracle, AArch64, GCC 13.3.0), all 12
scenarios pass with strict warnings, AddressSanitizer + UndefinedBehaviorSanitizer,
and GCC -fanalyzer. An x86-64 cross-build also compiles with -Werror, but
that binary has not been executed on this AArch64 host.

Run:

    make test

## Security boundary and unresolved gaps

This prototype is a lifecycle and launcher test seam, not a Zero security
mechanism. The enrollment and arm callbacks are test stubs. They do not call
arcum_seal_add_pid() or arcum_seal_arm().

Important limits:

- The executable file descriptor pins an inode, not immutable file contents.
  Another writer with access to the same inode could modify bytes before exec.
  Production requires a kernel-verified immutable measurement (for example,
  fs-verity/IMA or an equivalent measured-exec contract).
- The supplied argv and envp are trusted supervisor inputs. The prototype does
  not parse manifests, validate arguments, sanitize every environment
  variable, set working directory, create namespaces/cgroups, or install a
  workload-specific seccomp/Landlock policy.
- The process that calls fork() must be a dedicated supervisor with no broker
  secrets in its address space. Never call this launcher from the
  secret-bearing Arcum Zero broker.
- PR_SET_PDEATHSIG covers supervisor exit for this direct-child topology;
  it is not a restart protocol. Supervisor restart, adoption and reboot
  recovery are not implemented. The tested behavior is fail-closed termination.
- Children are not allowed to be added after the group freezes. The prototype
  does not prevent an executed workload from calling fork/clone and creating
  unregistered descendants. A kernel policy must deny this by default or
  perform atomic kernel-mediated descendant admission.
- The executable identity in zp_process_ref is metadata, not a cryptographic
  image digest and not an LSM-enforced exec authorization.
- The callbacks do not prove BPF LSM hook attachment, map membership, map
  immutability, hostile-root resistance, PID-oracle resistance, complete
  process invisibility, or host confidentiality.
- The current zero-core/src/seal.c still stores a single
  g_last_protected_pid; arcum_seal_arm() uses that single PID in arm-time
  logic and freezes the PID map. Production broker.c enrolls only its own PID.
  Do not connect this group prototype to that API as though it supports groups.

The proposed kernel contract and evidence analysis are recorded in
docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md. No Mini Horizon process is
protected merely because this prototype can launch it.

No BPF program was loaded, no production broker was started, no production
arming occurred, no host policy/service was changed, and no destructive guest
test or deployment was performed.


## Disposable kernel admission probe (ZH-015)

A separate experimental BPF program and harness now live under
integration/zero-process-lifecycle/kernel-probe/. In a disposable QEMU TCG
guest running the exact Oracle 7.0.0-1017 kernel, the task-storage map
creation, sleepable task_alloc LSM verifier/attachment, one-shot permit
consumption, pre-runnable child tagging, untracked-task allow control,
descendant denial, and selected fork/clone variants passed in three fresh
guest boots. This is not wired to the lifecycle callbacks or production Zero
Core. The raw serial logs and exact limits are recorded in the kernel-probe
README and its results directory. ZH-015 remains PARTIAL; the probe is not
production admission or group sealing.
