# Zero protected-process lifecycle prototype

**Status: non-production prototype. It is not connected to Arcum Zero's BPF LSM or production arming.**

This is a downstream-only engineering slice in the isolated zero-horizon
worktree. It does not modify the imported upstream Zero Core implementation.

## What it implements

- A bounded 32-member group with one generation and one shared commit gate.
- A single shared memfd page containing an atomic state word; the mapping is
  shared by every pre-exec child and is woken with a process-shared futex.
  After a child observes RELEASED, its trusted bootstrap unmaps the page
  before execveat; application code does not retain the commit-control map.
- Manager-owned direct-child creation. Callers do not hand the manager an
  arbitrary PID and a presumed gate descriptor.
- Executable opening via openat2() with RESOLVE_NO_SYMLINKS and
  RESOLVE_NO_MAGICLINKS; the target must be a regular executable ELF64,
  little-endian binary for the host architecture, must not have set-ID bits,
  and must be no larger than 128 MiB.
- Before fork(), the validated source is copied into an MFD_EXEC memfd. The
  launcher verifies the source stat tuple remained unchanged during the copy,
  validates the copied ELF header, sets its executable mode, and applies
  F_SEAL_WRITE, F_SEAL_GROW, F_SEAL_SHRINK and F_SEAL_EXEC together with
  F_SEAL_SEAL. It reads the seal set back and verifies that pwrite is denied.
  The child later executes this sealed snapshot through execveat(AT_EMPTY_PATH).
  Mutating or replacing the original source inode after snapshot creation
  cannot change the copied bytes the child executes.
- A trusted child bootstrap which sets PR_SET_PDEATHSIG=SIGKILL,
  PR_SET_NO_NEW_PRIVS, resets inherited signal dispositions/mask, redirects
  stdin/stdout/stderr to /dev/null, then closes every inherited descriptor
  except the sealed image and child-status channel before reporting READY and
  waiting on the shared gate.
- Deterministic launch context before READY: working directory `/`, umask
  `0077`, core dumps disabled, `RLIMIT_NOFILE` capped at 64 (or a lower
  inherited hard limit), and `RLIMIT_FSIZE` capped at 64 MiB (or a lower
  inherited hard limit). The open-file limit is applied only after stdio setup
  and non-bootstrap inherited descriptors have been closed.
- Explicit launch vectors only: the parent environment is never inherited.
  argv is bounded to 128 entries / 64 KiB total / 4 KiB per entry. envp is
  bounded to 128 entries / 32 KiB total / 4 KiB per entry, requires unique
  valid KEY=VALUE entries and permits only PATH, LANG, LC_ALL, TZ and APP_*.
  Loader/runtime injection variables and the ZP_TEST_* namespace are denied.
  The filter validates vectors before opening/forking the child.
- An architecture-checked inherited seccomp baseline is installed before
  READY. It returns EACCES for fork, vfork, clone and clone3, preventing the
  workload from creating descendant processes or threads after group commit.
  It also denies unshare, setns, mount, umount2, pivot_root and the tested new
  mount API syscalls (open_tree, move_mount, fsopen, fsconfig, fsmount and
  mount_setattr). Unknown architecture fails closed.
- A fail-closed Landlock ABI-4+ ruleset is installed before READY. Runtime
  directories are read/execute-only, /etc is read-only, /proc/self is
  read/execute for the sealed memfd exec compatibility path, and /tmp gets
  only read/write/regular-file creation. TCP bind/connect are denied. The
  prototype does not provide a private /tmp root, UDP policy or complete
  filesystem/device/network containment; see CP157.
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
- The trusted child bootstrap unmaps the shared admission/commit page after
  acquiring RELEASED and before execveat. A workload regression confirms the
  gate memfd mapping is absent from /proc/self/maps after exec.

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
published. The application no longer retains the gate mapping after exec.
This is still userspace coordination, not a kernel security group.

## Test evidence

The test executable has 19 scenarios:

1. multi-member two-phase admission and one shared atomic release;
2. admission denied after freeze;
3. partial enrollment failure aborts every member before exec;
4. arm failure prevents workload execution;
5. process exit before freeze blocks admission;
6. sealed executable snapshot survives in-place source-inode mutation and
   replacement of the original pathname;
7. executable images larger than 128 MiB are rejected before fork;
8. symlink executable target rejected;
9. execveat failure is reported and aborts the group;
10. explicit child environment, with no parent-environment inheritance,
    rejected LD_PRELOAD/PYTHONPATH/ZP_TEST_* values, duplicate/invalid keys,
    oversized entries and bounded vector counts;
11. after RELEASED, the trusted bootstrap unmaps the shared gate before
    exec; the application confirms /proc/self/maps contains no gate mapping;
12. inherited Landlock policy permits required runtime/config and /tmp
    access while denying a DAC-readable /dev/shm file for read/write and
    denying TCP bind/connect;
13. child inherits the namespace/mount seccomp baseline and receives EACCES
    from the tested unshare, setns and mount-family syscalls;
14. child cannot create descendants through fork, vfork, clone or clone3;
15. child starts with no_new_privs, cwd=/, umask=0077, bounded core,
    file-size and open-FD limits, null stdio and no inherited high-numbered FD;
16. 32-member limit enforced; a 33rd launch is rejected;
17. shutdown before release keeps workloads unexecuted;
18. active-group revocation and generation restart reject stale references;
19. supervisor death terminates an already-exec'd workload.

On the era host (Linux 7.0.0-1017-oracle, AArch64, Landlock ABI 8,
GCC 13.3.0), all 19 scenarios pass with strict warnings and the full suite
also passed ten consecutive repeat runs. GCC -fanalyzer emitted no
diagnostics and its normal-policy binary passed all 19 scenarios. ASan +
UBSan with leak detection passed 18 applicable scenarios in the CP152
sanitizer-compat build; it omits only the process-creation deny entries and
dedicated no-descendant test because the instrumented worker exits nonzero
under that filter. A production-style AArch64 object compile passed, and an
x86-64 cross-build compiled with -Werror; the x86 binary was not executed on
native hardware. Evidence is stored under
results/cp158-gate-mapping-removal-20261223/.

Run:

    make test

## Security boundary and unresolved gaps

This prototype is a lifecycle and launcher test seam, not a Zero security
mechanism. The enrollment and arm callbacks are test stubs. They do not call
arcum_seal_add_pid() or arcum_seal_arm().

Important limits:

- Removing the gate mapping prevents post-exec workload writes to that shared
  control page, but it does not make userspace callbacks a kernel security
  authority. Parent and broker trust boundaries still require production
  kernel-backed admission and a reviewed broker/Guardian design.
- The launcher executes an anonymous memfd snapshot sealed against further
  writes, growth, shrinkage and executable-bit changes. This prevents later
  mutation of the copied snapshot, but it does not authenticate the source,
  prove that it was approved, provide a cryptographic digest to the enrollment
  authority, or establish a kernel-enforced measured-exec decision. The source
  inode metadata in zp_process_ref is not a content hash. Production still
  requires a reviewed signed-manifest and kernel-verified immutable measurement
  path (for example, fs-verity/IMA or an equivalent measured-exec contract).
  The 128 MiB cap is a bounded prototype policy, not a compatibility promise
  for all production application images.
- The supplied argv and envp remain trusted supervisor inputs, but CP153
  now enforces exact vector bounds, unique KEY=VALUE entries, a narrow
  environment-name allowlist and no parent-environment fallback. It does
  not parse signed app manifests or validate semantic argument meaning.
  The fixed working directory is /; it does not accept a per-app working
  directory or create namespaces/cgroups. Seccomp denies only the listed
  process-creation and namespace/mount syscalls and permits the rest of the
  syscall surface; it is not a complete syscall allowlist.
- CP157 adds Landlock, but /tmp remains a shared writable scratch area rather
  than a per-app private root. /proc/self has EXECUTE access for memfd
  compatibility; TCP bind/connect are denied, but UDP and other network
  paths are not contained. Landlock's device/metadata and other untested
  surfaces are not claimed isolated. Production requires a reviewed
  per-tenant path policy, private scratch roots, a complete network policy,
  and integration with the production Zero authority.
- The process that calls fork() must be a dedicated supervisor with no broker
  secrets in its address space. Never call this launcher from the
  secret-bearing Arcum Zero broker.
- PR_SET_PDEATHSIG covers supervisor exit for this direct-child topology;
  it is not a restart protocol. Supervisor restart, adoption and reboot
  recovery are not implemented. The tested behavior is fail-closed termination.
- Children are not allowed to be added after the group freezes. CP152's
  prototype seccomp policy blocks the standard fork, vfork, clone and clone3
  creation entry points after exec, so the conservative workload cannot create
  descendant processes or threads. This also means ordinary thread pools and
  in-workload worker processes are intentionally unsupported by this policy.
  It does not prove kernel-owned atomic dynamic admission; production must
  retain a kernel policy that denies unregistered descendants or atomically
  admits each child before it can run.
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
