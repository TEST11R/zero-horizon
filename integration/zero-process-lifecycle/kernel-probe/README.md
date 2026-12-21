# ZH-015 disposable-kernel task-storage spawn-permit probe

This executable is a disposable-guest experiment. It is not a production
loader, is not linked to zero-core/src/seal.c, and must never be run against
the ordinary host kernel.

The first admission phase uses a BPF_MAP_TYPE_TASK_STORAGE map whose value is
a signed 32-bit demonstration integer. The ZH-T032/033 follow-on builds a
userspace BTF object describing a 32-byte `zh_task_record` (group ID,
generation, role, lifecycle state, spawn permit and policy ID), creates a
typed TASK_STORAGE map, and verifies PIDFD-keyed update/lookup. A sleepable
BPF LSM `task_alloc` prototype consumes a per-supervisor count in that record
and creates inherited child records. It remains in the probe as a regression
baseline. The ZH-T040 follow-on adds a separate BPF_MAP_TYPE_HASH group-budget
map keyed by group ID; its 16-byte value binds generation and policy ID to a
shared remaining-child count. The new group-aware hook validates the task
record against the group record, atomically decrements the shared count with
bounded compare/exchange retries, and writes the child record before the hook
returns. TASK_STORAGE and group-budget maps are seeded before BPF_MAP_FREEZE:
userspace updates are then denied while BPF-side task storage and budget writes
continue. The per-supervisor hook and group-wide hook are separate test
programs; the latter does not use the task record's `spawn_permit` as its
shared counter.

1. A task with no Zero task-storage record is outside this prototype's
   protected domain; its task creation is allowed unchanged.
2. In the typed-hook phase, a task with a record may create a child only when
   its role is supervisor, lifecycle state is active and spawn permit is 1.
3. The hook atomically consumes the typed permit with BPF compare-and-exchange.
4. Before security_task_alloc() returns, it attaches a child task-storage
   record inheriting group ID, generation and policy ID, with workload role,
   active lifecycle state and consumed permit. The legacy phase separately
   attaches the historical 0x5a17 marker.
5. In the per-supervisor baseline, a tagged child or supervisor with an
   exhausted per-task count cannot create further tasks. The test harness can
   re-arm only before freeze; this prototype does not authenticate that
   authority.
6. In the group-aware phase, all supervisors with the same group ID,
   generation and policy ID share one frozen HASH-map counter. A task record
   with a mismatched generation/policy or a group ID without a group record is
   denied before spending a token. A three-attempt cmpxchg loop decrements the
   shared counter and fails closed on exhaustion or repeated contention.
7. If child storage allocation fails, the hook returns -ENOMEM and fails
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
- typed policy denies workload-role, inactive-supervisor and consumed-permit parents even when other record fields are valid; the frozen per-supervisor variant treats `spawn_permit` as a bounded per-task count and decrements it with up to three cmpxchg attempts; it also rejects zero group ID, generation and policy ID;
- a separate frozen group-budget HASH map binds `group_id` to `generation`, `policy_id` and `remaining`; two independent valid supervisors share the same budget and cannot exceed it;
- a supervisor with a mismatched generation, mismatched policy ID, or no matching group-budget key is denied before a group token is consumed;
- two supervisors released from a shared barrier against one final group token produce exactly one admitted child and one EPERM denial; no duplicate budget spend is observed.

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
The CP-078 follow-up extends the selected `clone3` negative matrix to eight namespace flags (`CLONE_NEWNS`, `CLONE_NEWCGROUP`, `CLONE_NEWUTS`, `CLONE_NEWIPC`, `CLONE_NEWUSER`, `CLONE_NEWPID`, `CLONE_NEWNET`, `CLONE_NEWTIME`). Three fresh AArch64 Oracle 7.0.0-1017 QEMU TCG boots passed all eight as EPERM denials from `task_alloc`; full evidence is in `results/cp078-namespace-clone3-20261221/`. This remains a disposable prototype and does not cover `unshare`, `setns`, every clone flag or production policy.

The CP-079 follow-up adds seven valid pairwise clone3 namespace combinations, each pairing CLONE_NEWUSER with CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWPID, CLONE_NEWNET or CLONE_NEWTIME. Three independent fresh AArch64 Oracle 7.0.0-1017 QEMU TCG boots passed each combination as an EPERM denial from the task_alloc hook, with all eight individual CP-078 namespace-flag denials and the preceding TASK_STORAGE regression matrix also passing. Exact compressed raw serial captures and hashes: results/cp079-namespace-clone3-pairs-20261221/. This remains a disposable prototype; it does not test unshare, setns, every clone flag or production policy.

The CP-079 probe binary SHA256 is
c4ab95f5e7bcb09d0682b447d33139019367016ef6be50952c207db95bde088b.
The corresponding Oracle 7.0.0-1017 kernel Image SHA256 is
1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a.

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

The ZH-T039 three-token per-supervisor probe binary SHA256 is
b3ccaa0a7bcf60ff77bf44cb1cefd61bc6cbe94f99026b92cf7cba9a95e2f57d.
The corresponding initramfs SHA256 is
f362e7eca15bebbb74d96deba61172fe2c7bf71d08ea90c39c07e74dd5ef2302.
Three fresh boots confirmed exactly three per-supervisor child admissions,
parent count 2/1/0, fourth-spawn denial and user-space re-arm denial; see
ZH-T039.

The ZH-T040 shared-group-budget probe binary SHA256 is
7cf0c61a5e61203dc65fb1effbab8fa82fc8621379c316719db6cf451e988e00.
The corresponding initramfs SHA256 is
5ea3c61dbde130f2ad75b5e7548836bcbf3ca3ed9504dc3cf96b13b971769282.
Three fresh boots passed: two independent supervisors sharing one frozen
budget; task/group generation and policy binding; denial for a missing group
record; a synchronized two-supervisor race with one remaining token (exactly
one admitted, one denied); and userspace update/replenish denial after freeze.
Each run also passed the existing 200,000-lookup task-storage exit/reap stress
check and the full legacy/typed admission matrix. Concurrent lookup totals
across the three boots: 212 marker hits, 599,788 absent results, zero wrong
values and zero unexpected errors.

Compressed `gzip -n -9` serial captures:
- run 1 `oracle-1017-qemu-tcg-shared-group-budget-race-run-1.serial.log.gz` — SHA256 `74922a4902f4a2ba339e71b8688b4f04cd1950e4833f117cd575ae403ffbd4d8`.
- run 2 `oracle-1017-qemu-tcg-shared-group-budget-race-run-2.serial.log.gz` — SHA256 `33064c4f845e3b3a7cfa579d3eaab909169dacd92d1f777bd7074e9ba4f105d3`.
- run 3 `oracle-1017-qemu-tcg-shared-group-budget-race-run-3.serial.log.gz` — SHA256 `fd1ea24bcf38fedf5e0364b58cc283d10e189829aafddfe18fda80faed9ef918`.

Static strict AArch64 build, GCC analyzer, x86-64 compile-only and
ASan/UBSan BTF-inspection passed. The separate 12-case zero-process lifecycle
suite also passed in full.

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

The typed/group-aware task_alloc programs are still isolated guest prototypes,
not production loaders or authority mechanisms. The original u32 hook and
per-supervisor counter remain regression baselines. The group-aware prototype
proves only a pre-seeded, frozen group budget; its generation and policy fields
are consistency bindings, not cryptographic authentication. Untracked tasks
are still allowed by this scoped probe. It does not establish production group
seal/commit, trusted supervisor identity, group membership issuance, BPF
program-load/link custody, app scope, measured exec, crash/reboot recovery or
hostile-root resistance. BPF map and program FDs are still inherited by test
processes; no production FD-custody policy is proved.

ZH-015 therefore remains PARTIAL. Do not wire this probe directly into
arcum_seal_add_pid() or arcum_seal_arm(), and do not claim that Mini Horizon
is protected by the current prototype.


## ZH-T041 BPF command custody candidate

The probe now also locates `bpf_lsm_bpf` in vmlinux BTF and, inside the guest,
loads a candidate owner-TGID BPF LSM command guard. It allows the test owner
and denies all BPF commands from a non-owner fork child holding inherited map,
program and link FDs. The non-owner command matrix includes map lookup/update/
delete/create, program load, link create/update/detach, object pin/get, BTF
load, map-key enumeration and map-FD-by-ID. Owner map create, program load,
map update and link create positive controls are exercised.

The ZH-T041 probe binary SHA256 is
f214e7530c1cac2ef8ccb316f6457dbda152cf83a4da9b684fb7905aab184c9d.
The corresponding initramfs SHA256 is
3896dc902b8988bd354d552f6c74a9f269255276755e96a48a4ece93948c3165.
Three fresh exact guest boots passed. Serial hashes and the production
`build_bpf_cmd_deny()` policy gap are documented in `checkpoints/TRYOUTS.md`
(ZH-T041) and `docs/BPF-COMMAND-CUSTODY-REVIEW.md`. This is a candidate guard,
not production parity.


### ZH-T042 — pre-existing BPF FD holder

The custody probe now forks its non-owner holder before the `bpf_lsm_bpf`
candidate guard is loaded or attached. That process already owns map FDs when
the guard is installed. The owner then transfers the live guard program and
link FDs to it with `SCM_RIGHTS`. All tested non-owner BPF commands remain
EPERM, and the owner confirms that the holder did not change its data map.
Three fresh exact Oracle 1017 QEMU boots passed. This still does not cover
`/proc/<pid>/fd`, `pidfd_getfd`, pinned-object discovery or production command
policy parity.

The ZH-T042 probe binary SHA256 is
d06ad15f47a4eed303e7ebf705193d2debfd971feb358c83198cdbcc2e9b4454.
The corresponding initramfs SHA256 is
9cc2f7c3dc19174cc0c440c37911a33cc02f7971eb2f92e5696f7c962bc43eac.
Serial hashes are recorded in `checkpoints/TRYOUTS.md` (ZH-T042).


### ZH-T043 — eight-supervisor/four-token race

The group-budget hook now performs up to eight statically unrolled cmpxchg
attempts. The new fixture seeds eight independent supervisors and one shared
group record with four tokens, freezes both maps, and releases all eight from
a shared start barrier. Three fresh exact Oracle 1017 guest boots admitted
exactly four children and denied four with no budget overspend. The loop is
bounded and fails closed under higher contention; this is not an unbounded
concurrency/soak claim.

Probe binary SHA256: `c1f52408c43b2b61a76971b0053e06dda8fb9ff7a160f63af8124de7754cbcb3`
Initramfs SHA256: `b8ed55c5a63076e5b204007304a6e772e902ae494e4259b26436d7e1055fcc07`
Serial hashes are recorded in `checkpoints/TRYOUTS.md` (ZH-T043).


### ZH-T044 — exact pid_tgid owner + pidfd_getfd/procfs discovery

The candidate BPF command guard stores and compares the full 64-bit
`pid_tgid` value. The owning thread's positive controls pass while a sibling
pthread in the same TGID is denied BPF_MAP_CREATE. The non-owner pre-existing
holder successfully obtains duplicate map/link/program FDs from the owner via
`pidfd_getfd`; `/proc/<owner>/fd/<link>` reveals `anon_inode:bpf_link`, while
opening that path returns ENXIO. BPF commands through the recovered FDs remain
EPERM, and the owner's map value remains unchanged. Three fresh guest boots
passed. This demonstrates command mediation, not descriptor secrecy, is the
required boundary. Production guard remains unchanged and still uses TGID.

The ZH-T044 probe binary SHA256 is
e54aeb02ea5f9bddaa609400adf250a1f0434e9eed5992ae636eb44fdbd8428b.
The corresponding initramfs SHA256 is
9dc0808670e1f8653f376fd1a0e19238785a4e694930245c79bcc9d8806bf44a.
Serial hashes are recorded in `checkpoints/TRYOUTS.md` (ZH-T044).



### ZH-T045 — multi-group isolation and zero-budget non-borrowing

The group-budget probe now releases three supervisors in distinct groups from
one barrier. Groups A and B each start with one token and independently admit
one child, then deny a second spawn. Group C starts at zero and is denied
immediately, while group D retains an unused three-token budget. The test
checks all four groups' generation/policy metadata, confirms D remains at
three, and verifies that user-space cannot replenish the frozen map. Worker
results carry their worker index so concurrent completion order cannot
misattribute one group's result to another.

Three fresh exact Oracle 1017 QEMU TCG boots passed. Each completed the full
probe and 600,000 lookup/exit observations across the three runs had zero
wrong values or unexpected errors. Probe binary SHA256:
`e90c946e275950caccd80d68d793af3cf7fefeacf84dda7b7e20841017dd24ee`.
Initramfs SHA256:
`02646bda85fcf8a12467e50860c54070abf69cf28a77bd0fa44484c941fde6ed`.
Serial capture hashes are recorded in `checkpoints/TRYOUTS.md` (ZH-T045).
This is a disposable isolation proof; it does not authenticate supervisors
or close production authority, group lifecycle/revoke/restart, whole-group
seal/commit or reboot/crash requirements.



### ZH-T046 — full distinct UAPI `bpf_cmd` candidate matrix

The pre-existing non-owner BPF custody holder now submits every distinct
command value in the configured `linux/bpf.h` `enum bpf_cmd` with a zeroed
attribute. The deny-all candidate `bpf_lsm_bpf` guard must return EPERM for
all 36 distinct numeric values; `BPF_PROG_RUN` is an alias and is not counted
twice. This is in addition to the existing descriptor inheritance, SCM_RIGHTS,
pidfd_getfd, procfs discovery, recovered-FD and owner positive-control tests.

`check_bpf_command_enum.py` parses the configured header and verifies the
source table has every distinct enum value exactly once. The Makefile invokes
this check as part of `make all`, so newly added UAPI command values cannot be
silently omitted from the candidate matrix. Three fresh exact Oracle 1017
QEMU TCG boots passed all 36 denials and the full probe. Probe binary SHA256:
`c3dc7e3357ddf0dc7cbb5903bf4797035687f1714877247645d467e5d1facb34`.
Initramfs SHA256:
`2fc32d4ab0a6c52209d735cbeebeac6df03649a05d69397ec339b69615a3335a`.
Serial hashes are recorded in `checkpoints/TRYOUTS.md` (ZH-T046).

This verifies only the disposable deny-all non-owner candidate. Production
`build_bpf_cmd_deny()` is unchanged and remains a denylist with default allow
for unmatched commands; owner success for every command and authenticated
production authority remain unqualified.
