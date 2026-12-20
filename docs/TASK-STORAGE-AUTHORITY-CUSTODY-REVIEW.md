# ZH-015 — task-storage authority and map-FD custody review

**Status:** DESIGN REVIEW / NOT APPROVED FOR PRODUCTION
**Date:** 2026-12-19
**Scope:** reconcile the disposable typed `task_alloc` proof with the current production `zero-core/src/seal.c` authority and arming model.

This review records source facts and candidate designs. It is not a production implementation, security approval, or authorization to change `zero-core/src/seal.c`.

## 1. Source facts from current production `seal.c`

The current production seal path is materially different from the disposable typed task-storage probe:

- `g_pids_fd` is a `BPF_MAP_TYPE_HASH` keyed by a 32-bit PID with a one-byte value. It is created with `BPF_F_RDONLY_PROG`.
- `g_owner_fd` is a one-entry array containing the owner TGID, also created with `BPF_F_RDONLY_PROG`.
- `arcum_seal_add_pid(pid)` updates the PID hash before arming and stores the most recent PID in `g_last_protected_pid`.
- `arcum_seal_arm()` requires `g_last_protected_pid > 0`, verifies that one PID is present, then freezes the PID map, owner map and sealed-state map. It verifies that later user-space updates fail with `EPERM`.
- The arm path sets the sealed flag only after the map freezes and existing-task blindfold work. The `build_bpf_cmd_deny()` hook also denies link/program/map control commands to non-owner TGIDs after seal.
- The current API is therefore a pre-arm PID enrollment model with a single `g_last_protected_pid` gate. It does not implement post-arm child admission, typed task records, group ID/generation, or a dynamic supervisor permit protocol.

Do not infer group capability from the existence of the PID hash. The map can hold multiple entries, but the arm precondition and runtime bookkeeping are still single-last-PID oriented.

## 2. Source facts from the disposable probe

The ZH-T033–T035 probe has a separate BTF-typed 32-byte `zh_task_record` and a sleepable BPF LSM `task_alloc` hook. The hook reads group ID, generation, role, lifecycle state, spawn permit and policy ID; it validates nonzero identity, supervisor role, active state and one-shot permit; atomically consumes the permit; and attaches an inherited child record before the child can run.

The probe's current user-space harness still updates the TASK_STORAGE record through `BPF_MAP_UPDATE_ELEM` to seed and re-arm the supervisor. This is intentionally test-only. A process that holds the map FD can perform the same update. The probe does not authenticate the caller, bind identity fields to a trusted owner, or establish safe map-FD custody. Nonzero fields are structural checks, not cryptographic identity.

## 3. The production gap

There are two incompatible lifecycle models today:

1. Production `seal.c`: user-space preloads a PID set, freezes it at arm, and disallows further user-space map updates.
2. Disposable typed probe: a user-space holder of the TASK_STORAGE map FD can seed and re-arm records after the hook is attached.

The first model cannot dynamically admit new children after the PID map is frozen. The second model cannot be treated as secure authority because map-FD possession is sufficient to mutate permits and identity fields.

Therefore the disposable hook must not be copied into production `seal.c` as-is. It would either lose its re-arm path under map freeze or preserve an unauthenticated post-arm map-update path.

## 4. Candidate authority models (not yet selected)

### A. Pre-authorized bounded spawn budget

Zero seeds a bounded group manifest and spawn budget before arming. After arming, BPF alone consumes budget atomically and writes per-task records. User space cannot mutate the manifest or task records. This avoids a user-space re-arm operation but imposes a fixed admission budget and requires proof that the exact map types accept the intended user-read-only / BPF-writable flags and helpers on each supported kernel.

### B. Zero-owned authenticated admission command

A protected Zero supervisor requests a narrowly scoped admission/re-arm operation through a kernel-mediated interface. The kernel verifies the supervisor identity, group ID, generation, lifecycle state, nonce/replay protection and requested transition before changing task state. A BPF LSM `task_prctl` hook or a native Zeromium LSM interface are candidates, not decisions. Merely checking TGID or possession of a map FD is insufficient unless the trusted supervisor process itself is protected and the threat model explicitly covers its threads and inherited descriptors.

### C. Native Zeromium LSM task records

Move authoritative per-task record ownership into the native kernel LSM layer. `task_alloc` can inherit and validate kernel-owned group metadata, and a dedicated Zero control interface can authorize state transitions. This is the strongest alignment with a kernel-owned authority boundary, but it requires a kernel ABI, locking/lifetime review, task-free/exit handling, fork/clone coverage and a separately qualified control channel.

No option is accepted by this document. The choice must be reviewed against the actual threat model, supported kernels, restart/recovery behavior and Zero's broker isolation requirement.

## 5. Required experiments before choosing

1. On disposable guests only, test whether `BPF_F_RDONLY_USER` is accepted for the exact TASK_STORAGE and group metadata map types. Verify user-space update denial and BPF-side child-record creation separately. Do not infer support from generic map documentation.
2. Test map freeze semantics independently from `BPF_F_RDONLY_USER` and `BPF_F_RDONLY_PROG`; record which writer classes remain able to update each map.
3. Test inherited, duplicated and transferred map FDs: fork/exec inheritance, `SCM_RIGHTS`, `/proc/<pid>/fd`, `pidfd_getfd`, and stale descriptors held before arm.
4. Test BPF syscall policy for owner and non-owner TGIDs, including map update/delete, map ID/FD discovery, program load, link update/detach and BTF discovery after arm.
5. If a kernel-mediated re-arm command is prototyped, test wrong task, wrong group, stale generation, replayed nonce, duplicate request, concurrent request, revoked supervisor and supervisor restart.
6. Test task-record creation and cleanup across all supported clone/task-creation paths, PID reuse, namespaces, allocation failure and `task_free`/exit races.
7. Keep native Zeromium LSM implementation and BPF-only implementation as separate alternatives until the authority model is selected.

## 6. Hard gates

- No production `zero-core/src/seal.c` edits until the authority model is accepted.
- No production BPF map, hook, arming, service installation or Mini Horizon launch as part of these experiments.
- No claim that map freeze alone provides dynamic group admission.
- No claim that nonzero group ID/generation/policy ID authenticates a task.
- No claim that a map FD is secret or that file-descriptor possession is an adequate authorization check.
- No Mini Horizon protected-execution claim until group admission, measured exec, descendant policy, recovery and hostile-root acceptance tests pass.

**Current result:** ZH-015 remains PARTIAL. ADR-0001 remains PROPOSED. The next implementation slice is a disposable map-writer/FD-custody experiment, not production integration.


## 7. ZH-T037 map-freeze writer experiment

On the exact Oracle 1017 kernel, `BPF_F_RDONLY` is rejected with EINVAL for
`BPF_MAP_TYPE_TASK_STORAGE`. However, a normal BTF-typed TASK_STORAGE map can
be frozen with `BPF_MAP_FREEZE`: subsequent user-space map updates return
EPERM, while a sleepable BPF LSM `task_alloc` program can still create child
storage using `bpf_task_storage_get(..., BPF_LOCAL_STORAGE_GET_F_CREATE)`.
The child record remains visible through PIDFD lookup; a later user-space
update is still denied; after reaping, lookup returns ENOENT. This passed in
three fresh exact Oracle 1017 QEMU boots.

This makes a frozen, BPF-writable TASK_STORAGE map a promising candidate for
production task records on this kernel. It does not by itself authenticate
the BPF program or supervisor, define a group budget, stop an unauthorized
BPF program from being loaded, or protect link custody. The writer test was
intentionally permissive and must not be treated as policy enforcement.

Next experiment: seed a typed supervisor record and bounded group budget
before freezing; attach the actual typed admission program; verify it consumes
the budget and creates inherited child records after freeze while all
user-space updates remain EPERM. Separately verify that production BPF LSM
policy prevents unauthorized program load/link manipulation after arm.


## 8. ZH-T038 frozen typed-admission experiment

The actual typed task_alloc policy—not merely a permissive writer—was tested
against a frozen TASK_STORAGE map. The harness seeds the supervisor record
before `BPF_MAP_FREEZE`, attaches the typed hook after freeze, then creates a
child. The hook reads the pre-seeded supervisor record, atomically consumes
the permit, and creates the inherited child record. Parent PIDFD lookup
confirms permit consumption; child PIDFD lookup confirms group/generation/
policy inheritance and workload role. The child cannot spawn descendants.
User-space re-arm returns EPERM and a subsequent parent fork is denied. This
passed in three fresh exact Oracle 1017 QEMU boots.

This is a strong candidate for the per-task record writer boundary: seed before
arm, freeze user-space updates, and let the preloaded BPF policy consume a
pre-authorized permit and write child records. It only proves one pre-seeded
child permit. It does not provide a multi-child group budget, dynamic trusted
re-arm, authenticated supervisor identity, BPF program-load/link custody or
production hostile-root guarantees.

Next: prototype a bounded group spawn budget that is seeded before freeze and
consumed atomically by the BPF hook, while keeping user-space writes denied.
Separately verify that the production `bpf_lsm_bpf` policy prevents
unauthorized program load, map/FD discovery and link update/detach after arm.


## 9. ZH-T039 bounded per-supervisor budget after freeze

The frozen typed task_alloc path now treats the supervisor's `spawn_permit`
field as a bounded count. A record with count 3 is seeded before freeze. The
BPF hook rejects zero and performs a bounded, statically unrolled set of up to
three cmpxchg attempts to decrement one token. It admits exactly three child
records, observes parent counts 2, 1 and 0, and denies a fourth child.
User-space re-arm after freeze remains EPERM. Each child receives inherited
group/generation/policy identity and workload role and cannot create
descendants. This passed in three fresh exact Oracle 1017 QEMU boots.

This is a per-task/per-supervisor budget only. It is not a group-wide counter
shared by multiple supervisors. The bounded retry behavior has not been
stress-tested with competing writers; on repeated cmpxchg failure the hook
fails closed. A true group-wide budget requires a separate shared group
record and its own atomicity/lifetime tests.


## 10. ZH-T040 group-wide shared budget and task/group identity binding

The latest disposable program adds a separate HASH map keyed by 64-bit group
ID. Its 16-byte value contains generation, policy ID and remaining budget.
The task_alloc hook validates a supervisor task record against the group
record before spending; generation/policy mismatch or missing group key
denies before decrement. It uses three statically unrolled cmpxchg attempts
to decrement the shared value. Both task-storage and group-budget maps are
seeded before freeze; user-space writes are denied after freeze while BPF
continues to write child records and decrement the shared budget.

Three fresh exact Oracle 1017 QEMU boots passed two supervisors sharing a
budget of two, negative generation/policy/missing-group tests, and a
synchronized two-supervisor race against one token: one child admitted, one
denied in every run. Existing 600,000 bounded lookup/exit observations also
passed with zero wrong values/errors.

This closes the earlier per-supervisor-only budget limitation at the prototype
level: multiple supervisors now reference one shared group counter. It does
not authenticate those supervisors. The group ID/generation/policy tuple is
only checked for consistency against the frozen group record; the record must
still be created by a trusted Zero authority before freeze. N-way contention,
group lifecycle/cleanup/revocation, program-load/link custody and production
seal integration remain open.


## 11. ZH-T041 BPF command guard and production denylist gap

A separate candidate BPF LSM `bpf_lsm_bpf` program was tested in three fresh
exact Oracle 1017 QEMU boots. It allows the stored owner TGID and denies all
BPF commands from a forked non-owner with inherited map/program/link FDs.
The non-owner map lookup/update/delete/create, program load, link
create/update/detach, object pin/get, BTF load, map-key enumeration and
map-FD-by-ID calls returned EPERM. Owner positive controls for map create,
program load, map update and link create succeeded. This candidate is
intentionally deny-all for non-owner BPF commands.

Read-only inspection of production `build_bpf_cmd_deny()` shows a narrower
policy: explicit denials for link detach/update/create, program detach/load/
attach and map update/delete; selected object/map/program/BTF/link inventory
commands are sent through an owner-TGID check; unmatched commands fall
through to allow. At least MAP_CREATE, OBJ_PIN, BTF_LOAD and MAP_FREEZE are
not explicitly denied or owner-gated. This is a source finding, not a
production runtime test. The candidate guard is not production parity and no
production `seal.c` change was made.

The tested BPF_LSM link type returns EOPNOTSUPP for owner BPF_LINK_DETACH;
therefore the non-owner EPERM proves command interception but not successful
detach control on a link type that supports detach. The forked non-owner
received inherited FDs after guard attachment; pre-existing process FDs before
arm, SCM_RIGHTS/pidfd_getfd/procfs transfer and pinned-object lifecycle remain
open. See `docs/BPF-COMMAND-CUSTODY-REVIEW.md` for detailed findings and next
experiments.


## 12. ZH-T042 pre-existing process and SCM_RIGHTS custody

The follow-up custody harness forks a non-owner before `bpf_lsm_bpf` guard
attachment. That process already holds the owner and data map FDs. After the
guard attaches, the owner transfers the live guard link/program FDs through
SCM_RIGHTS. The pre-existing process is denied the tested BPF commands and
the owner observes its data-map value unchanged. Three fresh Oracle 1017
QEMU boots passed.

This closes the simple after-attach-fork-only gap for map FDs: it now tests a
process that existed and held FDs before the guard was installed. It does not
cover procfs FD access, pidfd_getfd, pre-pinned objects, every duplication
path, or compromised owner TGID/thread authority. Production command-table
gaps identified in ZH-T041 remain unmodified.


## 13. ZH-T043 eight-supervisor contention and bounded retry qualification

The group-aware task_alloc program now makes eight statically unrolled
cmpxchg attempts to decrement the frozen group counter. An eight-supervisor
harness seeds all task records and one group record with budget four, then
releases eight processes concurrently through a shared-memory atomic start
barrier. Exactly four children are admitted, four are denied, and the counter
ends at zero. This passed in three fresh exact Oracle 1017 QEMU boots. The
same runs re-passed the two-supervisor race, pre-existing FD/SCM_RIGHTS
custody and prior tests.

This is a bounded eight-supervisor/four-token contention sample, not a soak
or proof for arbitrary fan-in. The bounded loop can fail closed if all eight
compare/exchange attempts lose contention. Larger N, different budgets, many
groups and restart/revocation semantics remain unqualified.


## 14. ZH-T044 pidfd_getfd, procfs discovery and exact thread identity

The candidate owner identity has been tightened from TGID to the complete
64-bit pid_tgid. This rejects a sibling pthread in the same TGID while
retaining owner-thread positive controls. The owner map is a frozen array with
a u64 value; the candidate BPF hook compares it with the full helper result.

The pre-existing non-owner holder successfully duplicates the owner's data
map, guard link and guard program FDs using pidfd_getfd. It can read the
`/proc/<owner>/fd/<link>` symlink (`anon_inode:bpf_link`), but a direct open
returns ENXIO. BPF commands through pidfd-duplicated descriptors remain
EPERM. The owner map value is unchanged. This confirms command mediation, not
FD secrecy, must carry the control boundary.

Exact pid_tgid binding is still not authenticated principal identity. It
creates an owner-thread lifecycle problem: what happens if that TID exits,
restarts, delegates or is replaced? Production still has TGID-level owner
checks; no production change was made.



## 28. Cross-group isolation and non-borrowing — ZH-T045

The disposable group-aware task_alloc probe now runs three supervisors in
separate groups concurrently. Two groups each have one token and each admit
one child, after which a second spawn from either supervisor is denied. A
third group has a zero-token budget and is denied even though a fourth,
otherwise unused group retains three tokens. The test verifies all four
remaining counts and generation/policy tuples, and confirms frozen-map
user-space replenishment remains EPERM. Worker results carry their own index
so concurrent completion order cannot be mistaken for creation order.

Three fresh exact Oracle 1017 QEMU TCG boots passed, with zero wrong values or
unexpected errors in 600,000 concurrent lookup/exit observations. This
strengthens evidence that the disposable group map separates accounting by
group ID. It does not make those IDs cryptographic identities or prove a
trusted supervisor. Group creation/membership/revoke/restart, authenticated
authority, task_free/exit lifetime, production BPF command policy and
whole-group seal/commit remain open. ZH-015 remains PARTIAL.



## 29. Complete candidate BPF command-ID coverage — ZH-T046

The disposable BPF custody test now verifies that the pre-existing non-owner
holder receives EPERM for all 36 distinct numeric values in the configured
`enum bpf_cmd`. A header/table checker is wired into the probe build and
rejects missing, extra or duplicated enum entries. Three fresh exact Oracle
1017 QEMU TCG boots passed the full matrix, along with existing FD custody,
exact pid_tgid, group-budget and task lifecycle checks.

This is full command-ID coverage for a deny-all candidate, not a production
allowlist. The production `build_bpf_cmd_deny()` remains a denylist with
unmatched-command default allow; no production code changed. Safe command
exceptions, valid owner behavior for all commands, authenticated supervisor
identity and FD/pin custody remain open. ZH-015 remains PARTIAL.
