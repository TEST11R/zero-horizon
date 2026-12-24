# Zero protected-process lifecycle prototype

**Status: prototype plus a separately tested kernel-first integration seam.** The legacy userspace callback mode remains non-production. The kernel-first mode now has a Zero Core owner adapter, read-only pidfd/FS-verity verifiers, an owner-thread RPC bridge and a disposable AArch64 production-broker supervisor bootstrap (CP161–CP166). This does not yet provide the complete production application dispatch API or a Mini Horizon provider pilot.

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
- The default prototype API, `zp_group_spawn_exec_held()`, copies its
  validated source into an MFD_EXEC memfd. It verifies the source stat tuple
  before/after the copy, validates the copied ELF, applies
  F_SEAL_WRITE/GROW/SHRINK/EXEC/SEAL, reads the seal set back and verifies
  pwrite is denied. The child executes that sealed snapshot through
  execveat(AT_EMPTY_PATH).
- The separate measured API, `zp_group_spawn_measured_exec_held()`, opens
  the original read-only FS-verity file with openat2(), requires a 32-byte
  SHA-256 measurement equal to the caller-supplied expected digest, rechecks
  source stat identity, and executes that exact original FD using
  execveat(AT_EMPTY_PATH). It does not copy to memfd and has no unmeasured
  fallback. The caller must source the expected digest from the owner-signed
  app manifest and ensure Zero Core has enrolled the same device/inode/digest
  before the kernel BPF measured-exec hook is armed. The BPF hook remains the
  final authorization authority.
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
  directories are read/execute-only, /etc is read-only, and /tmp gets only
  read/write/regular-file creation. In sealed-memfd mode, /proc/self also
  receives EXECUTE for the tested memfd exec compatibility path. In measured
  FS-verity mode, that broad /proc/self EXECUTE grant is withheld; the
  launcher adds READ_FILE|EXECUTE only to the exact source inode via its
  /proc/self/fd O_PATH alias, with device/inode equality checked first.
  TCP bind/connect are denied. The prototype does not provide a private
  /tmp root, UDP policy or complete filesystem/device/network containment;
  see CP157 and CP160.
- pidfd retention and direct-child reaping via waitid(P_PIDFD), with recorded
  exit status, plus /proc start-time and PID-namespace identity snapshots,
  plus executable device/inode/size/mtime, integrity mode and (for FS-verity
  launches) the exact 32-byte measured SHA-256 in the member reference.
  Reference validation compares both integrity mode and digest.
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

## CP161–CP166: kernel-first Zero Core integration seam

This is a distinct mode from the legacy userspace callback prototype above.
It is initialized with `zp_group_init_kernel_admitted()`, whose callbacks
are supplied by Zero Core's `admission_owner.c` adapter rather than test
stubs. That adapter calls the real owner-thread-only supervisor and workload
pidfd verifiers and checks the workload's reported device/inode/size/digest
against the frozen owner-enrolled FS-verity allow map.

The cross-process bridge in `zp_kernel_admission_rpc.c` uses a private
`SOCK_SEQPACKET` channel. Each request transfers exactly one pidfd with
`SCM_RIGHTS`; the original Zero Core seal-owner thread handles the request.
The request is bound to an increasing sequence, generation, policy, lease
proof and workload identity. Replayed sequences, stale sessions, wrong
digests and unexpected PIDs are rejected. Zero Core multiplexes this control
socket in its Guardian-aware encrypted receive loop, so the BPF verifier
never moves to a worker thread.

After ARM, kernel-admitted launches use `clone3(CLONE_PIDFD)` to receive the
child pidfd atomically, because `pidfd_open()` is intentionally blindfolded.
The owner callback verifies the child TASK_STORAGE/inventory record before
the child can be admitted to the held group. The production broker's
dedicated supervisor is owner-leased for its exact PID/TID, has no broker
secret mappings or BPF map FDs, and inherits enforcing AppArmor and Landlock
domains from a pre-ARM stub. Authenticated LOCK revokes and Guardian-reaps
that separate supervisor.

**Boundary:** this proves the kernel-first supervisor/owner/RPC bridge in
disposable QEMU. The retained group does not yet have a complete public
SPAWN/STOP/QUERY application dispatch API or live Mini Horizon provider
integration. The legacy enroll/arm callbacks remain prototype stubs and must
not be confused with the kernel-first Zero Core adapter.

## Lifecycle protocol

1. zp_group_init() creates the shared gate in WAITING.
2. The caller chooses either `zp_group_spawn_exec_held()` for the sealed
   snapshot prototype or `zp_group_spawn_measured_exec_held()` for an
   FS-verity SHA-256 source descriptor. The measured variant has no fallback.
   The launcher forks a direct child and waits for its READY message. The
   child is not executing application code; it is blocked at the shared gate.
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

The test executable has 21 scenarios (the positive FS-verity scenario
runs when `ZP_TEST_FSVERITY_EXEC` supplies a pre-enabled SHA-256 file):

1. multi-member two-phase admission and one shared atomic release;
2. admission denied after freeze;
3. partial enrollment failure aborts every member before exec;
4. arm failure prevents workload execution;
5. process exit before freeze blocks admission;
6. sealed executable snapshot survives in-place source-inode mutation and
   replacement of the original pathname;
7. executable images larger than 128 MiB are rejected before fork;
8. ordinary/unmeasured executable rejected by the measured API before fork,
   zero manifest digest rejected, and no memfd fallback used;
9. positive FS-verity SHA-256 source launches by its original FD when the
   optional fixture is supplied; wrong digest rejected before fork, the
   reference retains the measurement and altered digest becomes ESTALE;
10. symlink executable target rejected;
11. execveat failure is reported and aborts the group;
12. explicit child environment, with no parent-environment inheritance,
    rejected LD_PRELOAD/PYTHONPATH/ZP_TEST_* values, duplicate/invalid keys,
    oversized entries and bounded vector counts;
13. after RELEASED, the trusted bootstrap unmaps the shared gate before
    exec; the application confirms /proc/self/maps contains no gate mapping;
14. inherited Landlock policy permits required runtime/config and /tmp
    access while denying a DAC-readable /dev/shm file for read/write and
    denying TCP bind/connect;
15. child inherits the namespace/mount seccomp baseline and receives EACCES
    from the tested unshare, setns and mount-family syscalls;
16. child cannot create descendants through fork, vfork, clone or clone3;
17. child starts with no_new_privs, cwd=/, umask=0077, bounded core,
    file-size and open-FD limits, null stdio and no inherited high-numbered FD;
18. 32-member limit enforced; a 33rd launch is rejected;
19. shutdown before release keeps workloads unexecuted;
20. active-group revocation and generation restart reject stale references;
21. supervisor death terminates an already-exec'd workload.

The measured-source case also proves that a wrong FS-verity manifest digest is
rejected before fork, and that altering the returned reference digest causes
ESTALE during reference validation.

On era (Linux 7.0.0-1017-oracle, AArch64, Landlock ABI 8, GCC 13.3.0),
the strict suite passes 21/21 with a provisioned ext4 `-O verity` fixture.
The positive test runs the FS-verity-measured original executable descriptor
through the actual launcher and Landlock policy; wrong SHA-256 and unmeasured
sources fail before fork without memfd fallback. Ten complete positive-suite
repeats pass. GCC -fanalyzer emitted no diagnostics; the production-style
AArch64 object compile and x86-64 cross-build pass. ASan/UBSan passes the
applicable scenarios with the CP152 process-creation compatibility exception.
The x86 binary was cross-compiled but not executed on native x86. Evidence is
stored under results/cp160-fsverity-source-launch-20261223/.

Run the portable suite without a positive FS-verity fixture:

    make test

Run the positive measured-source scenario with a pre-enabled SHA-256
FS-verity executable (the caller-supplied digest in this test is measured
from the fixture; production must use the owner-signed manifest entry):

    ZP_TEST_FSVERITY_EXEC=/absolute/path/to/verity-enabled-elf make test

## Security boundary and unresolved gaps

This prototype is a lifecycle and launcher test seam, not a Zero security
mechanism. In the legacy userspace prototype mode, the enrollment and arm
callbacks remain test stubs; they do not call `arcum_seal_add_pid()` or
`arcum_seal_arm()`. The separate kernel-first mode does not use those
callbacks: it calls the Zero Core owner adapter, which performs read-only
pidfd/TASK_STORAGE/inventory/FS-verity checks on the original owner thread.

Important limits:

- Removing the gate mapping prevents post-exec workload writes to that shared
  control page, but it does not make userspace callbacks a kernel security
  authority. Parent and broker trust boundaries still require production
  kernel-backed admission and a reviewed broker/Guardian design.
- The sealed-memfd API still protects copied bytes only; it does not
  authenticate the source or make that mode a Zero-authorized measured exec.
  Use the separate FS-verity measured API for files that must satisfy Zero's
  bprm measured-exec policy. That API validates the measured SHA-256 against
  the expected digest, but it does not itself validate an owner signature.
  The caller must obtain the digest from the signed manifest, enroll that
  exact file via Zero Core before fork, and let the kernel BPF hook make the
  final allow/deny decision. The standalone CP160 lifecycle fixture measures
  a test binary directly and is not itself a signed-manifest test. Separately,
  CP161–CP166 validate the Zero Core production-broker supervisor path against
  an owner-signed two-entry FS-verity manifest and frozen allow map in
  disposable AArch64 QEMU. The public application workload-dispatch API is
  still open. The sealed memfd 128 MiB cap remains a bounded prototype policy.
- The supplied argv and envp remain trusted supervisor inputs, but CP153
  now enforces exact vector bounds, unique KEY=VALUE entries, a narrow
  environment-name allowlist and no parent-environment fallback. It does
  not parse signed app manifests or validate semantic argument meaning.
  The fixed working directory is /; it does not accept a per-app working
  directory or create namespaces/cgroups. Seccomp denies only the listed
  process-creation and namespace/mount syscalls and permits the rest of the
  syscall surface; it is not a complete syscall allowlist.
- CP157 adds Landlock, but /tmp remains shared writable scratch rather than
  a per-app private root. In sealed-memfd mode /proc/self has EXECUTE for
  compatibility; in CP160 measured mode that broad grant is removed and
  EXECUTE|READ_FILE is granted only to the exact source inode. TCP
  bind/connect are denied, but UDP and other network paths are not contained.
  Device/metadata and other untested surfaces are not claimed isolated.
  Production still requires per-tenant path policy, private scratch roots,
  complete network/device policy and integration with Zero's broker.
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
- In sealed-snapshot mode, zp_process_ref records source inode metadata,
  not a cryptographic image digest. In measured mode it records the measured
  FS-verity SHA-256 and integrity-mode tag; that still is not an owner
  signature or BPF allow decision. The production caller must connect the
  signed manifest, Zero Core measured-exec enrollment and this launch API.
- The legacy prototype callbacks do not prove BPF LSM hook attachment,
  map membership or map immutability. The CP161–CP166 owner adapter does
  exercise the real verifier and frozen maps in a disposable guest, but this
  does not prove hostile-root resistance, PID-oracle resistance, complete
  process invisibility or host confidentiality.
- CP161–CP166 add a tested multi-member protected supervisor/workload
  path in Zero Core TASK_STORAGE and inventory. They do not yet expose the
  complete application dispatch API or a live Mini Horizon provider pipeline.

The proposed kernel contract and evidence analysis are recorded in
docs/PROTECTED-PROCESS-ADMISSION-CONTRACT.md. No Mini Horizon process is
protected merely because this prototype can launch it.

No production host service or live user deployment was changed. The
CP161–CP166 acceptance fixture deliberately starts the production-profile
broker, loads/arms the Zero BPF LSM and exercises Guardian revocation inside
disposable AArch64 QEMU guests; this is not native KVM/Firecracker or hardware
qualification, and it does not deploy the broker on the live host.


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
