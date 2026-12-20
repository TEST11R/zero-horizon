# ZH-015 — BPF command custody and program/link control review

**Status:** DISPOSABLE GUEST PROTOTYPE + PRODUCTION SOURCE GAP REVIEW
**Date:** 2026-12-19
**Scope:** `bpf_lsm_bpf` command mediation, non-owner access to inherited BPF FDs, and the current production command decision table.

This review does not modify production `zero-core/src/seal.c`, load any BPF program on the ordinary host, or approve a production policy. The runtime experiment described below ran only in fresh disposable Oracle 1017 QEMU TCG guests.

## 1. Disposable owner-TGID guard experiment — ZH-T041

The probe loads a separate sleepable-independent BPF LSM program attached to `bpf_lsm_bpf`. It reads the requested BPF command and the current task's TGID, looks up a frozen owner-TGID map, permits commands from the owner TGID, and returns `-EPERM` for every BPF command from a non-owner. This candidate policy is deliberately deny-all for non-owner commands; it is not copied from production bytecode.

The harness creates and seeds an owner map and a data map, freezes the owner map, attaches the guard, then forks a non-owner. The child inherits the data-map FD, owner-map FD, guard program FD and guard link FD. It attempts:

- `BPF_MAP_LOOKUP_ELEM`, `BPF_MAP_UPDATE_ELEM`, `BPF_MAP_DELETE_ELEM`, and `BPF_MAP_CREATE`;
- `BPF_PROG_LOAD`;
- `BPF_LINK_CREATE`, `BPF_LINK_UPDATE`, and `BPF_LINK_DETACH`;
- `BPF_OBJ_PIN` and `BPF_OBJ_GET`;
- `BPF_BTF_LOAD`;
- `BPF_MAP_GET_NEXT_KEY` and `BPF_MAP_GET_FD_BY_ID`.

All tested non-owner operations return `EPERM`, including map lookup. The owner positive controls create a map, load a socket-filter program, update a map, and create an additional LSM link while the guard is attached. This demonstrates that the candidate can preserve owner operation while denying tested commands from a forked non-owner that holds inherited FDs.

Three consecutive fresh exact Canonical Oracle 7.0.0-1017.21~24.04.1 AArch64 QEMU TCG boots passed the guard verifier/load/attach, non-owner command matrix and owner positive controls. The same full probe also re-ran the group budget, identity binding, two-supervisor race and prior legacy/typed admission tests. There were no workqueue warnings.

Concurrent task-storage lookup/exit observations in the same boots totaled 600,000: 220 marker hits, 599,780 absent results, zero wrong values and zero unexpected errors.

### Evidence

- Probe binary SHA256: `f214e7530c1cac2ef8ccb316f6457dbda152cf83a4da9b684fb7905aab184c9d`.
- Initramfs SHA256: `3896dc902b8988bd354d552f6c74a9f269255276755e96a48a4ece93948c3165`.
- Compressed serial captures (`gzip -n -9`):
  - run 1 `oracle-1017-qemu-tcg-bpf-command-guard-denyall-run-1.serial.log.gz` — SHA256 `e2f2c0729e6aab5a7011f7a99a46b6e338183d9856154e3e16d2d978c6939ce3`.
  - run 2 `oracle-1017-qemu-tcg-bpf-command-guard-denyall-run-2.serial.log.gz` — SHA256 `067ae472aa35d913e5c524cf871915104fe271a67f9a1c4e53ee40c0bd1c52e8`.
  - run 3 `oracle-1017-qemu-tcg-bpf-command-guard-denyall-run-3.serial.log.gz` — SHA256 `faee56ffbd92fa3e96a27afa3342429db591edceaa2214f4a8d9a464d40e435b`.
- Strict AArch64 build, GCC `-fanalyzer`, x86-64 compile-only and ASan/UBSan BTF-inspection passed.
- All 12 native zero-process lifecycle tests passed.

## 2. Current production BPF command policy — CP-028/CP-029/CP-030

The current production `build_bpf_cmd_deny()` has **8 explicit deny-all
commands, 28 exact-owner-pid_tgid-mediated commands, and zero unrestricted
default-allow commands** across the 36 distinct numeric values in the selected
UAPI `enum bpf_cmd`.

- Explicit deny-all: `BPF_MAP_UPDATE_ELEM`, `BPF_MAP_DELETE_ELEM`,
  `BPF_PROG_LOAD`, `BPF_PROG_ATTACH`, `BPF_PROG_DETACH`, `BPF_LINK_CREATE`,
  `BPF_LINK_UPDATE`, and `BPF_LINK_DETACH`.
- Every other distinct command routes through the frozen 64-bit
  `bpf_get_current_pid_tgid()` owner map. This includes `BPF_MAP_CREATE`,
  `BPF_OBJ_PIN`, `BPF_BTF_LOAD`, `BPF_MAP_FREEZE`, batch operations,
  `BPF_PROG_TEST_RUN`, `BPF_ITER_CREATE`, and `BPF_PROG_BIND_MAP`.
- `BPF_PROG_RUN` is an alias of `BPF_PROG_TEST_RUN`; it is not counted twice.

CP-028 removed the 16-command default-allow fall-through. CP-029 changed the
owner map from TGID to the complete 64-bit pid_tgid, so a sibling thread in the
same process does not inherit BPF command authority. The source checker now
verifies the complete 36-command disposition, no default allow, the getattr
branch targets, BTF anonymous-union traversal, task-kill branch targets and
the AArch64 blindfold syscall set.

### Runtime qualification — production bytecode

The guest test links the actual production `src/seal.c` builders; it does not
substitute the separate deny-all candidate. On the exact Oracle
`7.0.0-1017.21~24.04.1` AArch64 kernel in disposable QEMU TCG guests:

- `arcum_seal_selfcheck()` passed, including BTF offsets, ptrace/kill branch
  checks, socket-filter execution and frozen-map checks.
- Full production `arcum_seal_init()` loaded and pinned all 13 BPF LSM links.
- A non-owner was denied all 36 distinct BPF command IDs with `EPERM`.
  Valid-attribute non-owner checks include map create, map lookup, map next
  key, map freeze, object pin and object get.
- Owner positive controls passed for map create/lookup/next-key/freeze,
  object pin/get. After full arm, owner map lookup, object get and map create
  still passed.
- A same-TGID sibling thread was denied BPF map creation.
- The full production init/command-policy suite passed three fresh boots.

The historical CP-024 candidate results remain useful, but CP-030 is separate
production-bytecode evidence. It is still guest qualification, not hostile
hypervisor/root proof or independent kernel-security review.

## 3. Link-detach policy

`BPF_LINK_DETACH` is explicitly deny-all after sealing, including for the
owner. The current design retains and pins the production links; it does not
provide an owner detach exception. The earlier candidate experiment observed
`EOPNOTSUPP` for an owner detach attempt on the tested LSM link type, but that
is not the current production policy. A future owner detach/unload workflow
needs a separate reviewed state transition and tests for a link type that
supports detachment.

## 4. Authority and custody — current evidence and limits

- The command owner is the exact 64-bit pid_tgid of one owner thread, stored
  in a frozen map. This is stronger than TGID membership but is not a
  cryptographic credential or authenticated supervisor identity. Thread
  death, TID reuse, restart and delegation are not solved.
- In the full AArch64 arm guest, an unprotected process inherited all 13
  production BPF link FDs and a data-map FD before arm. The arm path remotely
  closed all 13 link FDs in that process. Its inherited data-map FD remained,
  but valid `BPF_MAP_CREATE`, `BPF_MAP_LOOKUP_ELEM`, `BPF_OBJ_GET` and
  `BPF_OBJ_PIN` operations were denied with `EPERM` after arm.
- The owner retained valid map lookup, object get and map create after arm.
  The exact owner thread alone may send `SIGTERM` or `SIGKILL` to protected
  workers; a non-owner `SIGTERM` and owner `SIGUSR1` were denied.
- The arm path installed pidfd/signal-0 blindfolding. After arm,
  `pidfd_open`, `pidfd_getfd` (including use of a pidfd opened before arm),
  and `kill(pid, 0)` returned `ESRCH` in the guest tests.
- The tests cover the recorded BPF FD and pin cases, one foreign holder, and
  the tested proc/pidfd routes. They do not prove every possible kernel handle,
  mount, namespace, procfs, io_uring, or kernel attack surface is closed.
- All runtime tests ran inside disposable Oracle 1017 QEMU guests. No
  production BPF program was loaded or armed on the ordinary `era` host.

## 5. Remaining acceptance work

1. Authenticate the Zero supervisor and bind the owner map to a reviewed
   enrollment/credential lifecycle; pid_tgid alone is not a cryptographic
   principal.
2. Define owner-thread death, restart, TID reuse, credential rotation and
   delegation. Prove stale owner authority cannot be inherited or resurrected.
3. Complete the production task-storage group model: authenticated supervisor
   permits, group ID/generation/policy epoch, multiple-member atomic commit,
   revocation, restart and stale-record cleanup.
4. Implement and qualify kernel-measured immutable executable enforcement;
   the userspace pre-opened inode is not a content measurement.
5. Finish clone/fork/vfork/clone3/task_free/exit path coverage, namespace
   combinations, concurrent supervisor semantics and task-storage reclamation
   races beyond the current bounded experiments.
6. Qualify crash, partial arm, supervisor death, reboot and fail-closed
   recovery. The AArch64 arm test is a successful guest pilot, not a complete
   reboot/recovery qualification.
7. Expand adversarial guest testing to remaining FD/pin/mount/proc interfaces
   and obtain independent kernel/BPF security review. The hypervisor/provider
   root threat remains outside this guest test.
8. Run native x86-64 runtime regression and define the supported architecture,
   libc and kernel matrix. The x86-64 build in this pass is compile-only.
9. Keep protected Mini Horizon integration blocked until ZH-015's group,
   authority, measured-exec and recovery exit criteria are independently met.

**Current result:** production BPF command mediation and the AArch64 full arm
path now pass the recorded disposable-guest matrices. ZH-015 remains PARTIAL;
ADR-0001 remains PROPOSED. No ordinary-host arming, deployment or Mini Horizon
protected launch was performed.

## 6. ZH-T042 pre-existing FD holder and SCM_RIGHTS transfer

The custody harness was extended so the non-owner holder process is forked
before `bpf_lsm_bpf` guard load/attach. It therefore already has the owner
map and data map FDs when the guard is later attached. After guard attachment,
the owner transfers the live guard link FD and guard program FD to that
pre-existing process over a Unix `SOCK_SEQPACKET` socket using `SCM_RIGHTS`.
The holder then executes the same BPF command matrix. All tested commands
return EPERM, and the owner confirms the data map still contains the
owner-written value after the holder exits.

This passed in three consecutive fresh exact Oracle 1017 QEMU TCG boots, with
the full typed/group-budget/legacy regression also passing. The test now covers
map FDs held before guard attachment and guard link/program FDs transferred
after attachment to a pre-existing process. It does not cover `/proc/<pid>/fd`,
`pidfd_getfd`, all possible file-handle duplication paths, pinned link access,
or a compromised owner TGID/thread.


## 7. ZH-T042 pre-existing descriptors and SCM_RIGHTS

The next test creates the non-owner process before guard load/attach. It
already holds the owner/data map FDs. After guard attach, the owner sends the
actual guard link FD and guard program FD over Unix `SOCK_SEQPACKET` using
`SCM_RIGHTS`. The pre-existing process then performs the same tested BPF
command matrix; every operation returns EPERM, and the owner verifies the
data map value is unchanged. Three fresh exact Oracle 1017 QEMU boots passed.

This covers a pre-existing process with open map FDs and a post-attach FD
transfer of the program/link descriptors. It still does not cover
`/proc/<pid>/fd`, `pidfd_getfd`, all duplication routes, bpffs pin paths, or a
compromised owner TGID/thread. The production denylist gap in section 2 remains
open; no production source was changed.


## 8. ZH-T044 exact pid_tgid binding and descriptor discovery

The disposable guard's owner map now stores the complete 64-bit
`bpf_get_current_pid_tgid()` value. Owner positive controls from the creating
thread pass. A sibling pthread in the same TGID is denied BPF_MAP_CREATE,
proving TGID membership alone is not the candidate's authority criterion.
This is a single-thread owner identity, not an authenticated principal;
thread death/restart and authority delegation are not yet designed.

The pre-existing non-owner holder successfully used `pidfd_getfd` to
duplicate the owner's data-map, guard-link and guard-program descriptors.
`readlink` of `/proc/<owner>/fd/<link>` revealed `anon_inode:bpf_link`;
opening that procfs link returned ENXIO. Using the duplicated FDs did not
bypass the `bpf_lsm_bpf` command guard: all tested commands still returned
EPERM, and the owner data-map value remained unchanged. This demonstrates
that FD secrecy cannot be the relied-upon boundary; command authorization
must mediate use of recovered descriptors.

Three fresh exact Oracle 1017 QEMU boots passed. Production `seal.c` remains
unchanged and still has the TGID-level command-owner check and the unlisted
command fall-through recorded above.



## 9. ZH-T046 complete distinct UAPI command matrix in disposable candidate

The candidate custody test now submits all 36 distinct numeric values from
the configured `linux/bpf.h` `enum bpf_cmd` using a zeroed `bpf_attr` from the
pre-existing non-owner holder. Each returns EPERM under the deny-all candidate
`bpf_lsm_bpf` guard in three fresh exact Oracle 1017 QEMU TCG boots. The test
continues to cover a pre-existing process with map FDs before guard attach,
post-attach SCM_RIGHTS transfer of guard program/link FDs, pidfd_getfd
attempts, procfs link discovery, exact pid_tgid sibling-thread denial and
owner positive controls for map create, program load, map update and link
create.

Added `check_bpf_command_enum.py` and wired it into the probe Makefile. The
checker canonicalizes enum aliases and verifies that the candidate matrix
contains every distinct command exactly once, failing the build on missing,
extra or duplicate entries. `BPF_PROG_RUN` is an alias for
`BPF_PROG_TEST_RUN` and is counted once.

This closes the candidate non-owner command-ID coverage gap for the selected
UAPI header. It does **not** close the production gap in section 2: production
ZH-CP-028 changes the unmatched-command path from default allow to the
existing owner-TGID mediation block. This closes the source-level unrestricted
BPF command path for non-owner tasks: the eight explicit deny-all commands
remain denied to everyone, and the other 28 distinct UAPI command values now
require the stored owner TGID. The owner identity is still a broker-process
TGID rather than an authenticated kernel principal; this is a containment
improvement, not completion of BPF authority or FD custody. ZH-015 remains
PARTIAL.


## 10. Production command disposition before CP-028 — ZH-T047 (historical)

This table preserves the source-level control-flow disposition before
ZH-CP-028 changed the unmatched-command path. It is retained as historical
CP-025 evidence; it is no longer the current production disposition. The
current policy is recorded in section 11 below.

| UAPI value | Command | Current production disposition after seal |
|---:|---|---|
| 0 | `BPF_MAP_CREATE` | **Default allow (historical)** |
| 1 | `BPF_MAP_LOOKUP_ELEM` | Owner-TGID only |
| 2 | `BPF_MAP_UPDATE_ELEM` | **Deny all** |
| 3 | `BPF_MAP_DELETE_ELEM` | **Deny all** |
| 4 | `BPF_MAP_GET_NEXT_KEY` | Owner-TGID only |
| 5 | `BPF_PROG_LOAD` | **Deny all** |
| 6 | `BPF_OBJ_PIN` | **Default allow (historical)** |
| 7 | `BPF_OBJ_GET` | Owner-TGID only |
| 8 | `BPF_PROG_ATTACH` | **Deny all** |
| 9 | `BPF_PROG_DETACH` | **Deny all** |
| 10 | `BPF_PROG_TEST_RUN` (`BPF_PROG_RUN` alias) | **Default allow (historical)** |
| 11 | `BPF_PROG_GET_NEXT_ID` | Owner-TGID only |
| 12 | `BPF_MAP_GET_NEXT_ID` | Owner-TGID only |
| 13 | `BPF_PROG_GET_FD_BY_ID` | Owner-TGID only |
| 14 | `BPF_MAP_GET_FD_BY_ID` | Owner-TGID only |
| 15 | `BPF_OBJ_GET_INFO_BY_FD` | Owner-TGID only |
| 16 | `BPF_PROG_QUERY` | **Default allow (historical)** |
| 17 | `BPF_RAW_TRACEPOINT_OPEN` | **Default allow (historical)** |
| 18 | `BPF_BTF_LOAD` | **Default allow (historical)** |
| 19 | `BPF_BTF_GET_FD_BY_ID` | Owner-TGID only |
| 20 | `BPF_TASK_FD_QUERY` | **Default allow (historical)** |
| 21 | `BPF_MAP_LOOKUP_AND_DELETE_ELEM` | **Default allow (historical)** |
| 22 | `BPF_MAP_FREEZE` | **Default allow (historical)** |
| 23 | `BPF_BTF_GET_NEXT_ID` | Owner-TGID only |
| 24 | `BPF_MAP_LOOKUP_BATCH` | **Default allow (historical)** |
| 25 | `BPF_MAP_LOOKUP_AND_DELETE_BATCH` | **Default allow (historical)** |
| 26 | `BPF_MAP_UPDATE_BATCH` | **Default allow (historical)** |
| 27 | `BPF_MAP_DELETE_BATCH` | **Default allow (historical)** |
| 28 | `BPF_LINK_CREATE` | **Deny all** |
| 29 | `BPF_LINK_UPDATE` | **Deny all** |
| 30 | `BPF_LINK_GET_FD_BY_ID` | Owner-TGID only |
| 31 | `BPF_LINK_GET_NEXT_ID` | Owner-TGID only |
| 32 | `BPF_ENABLE_STATS` | **Default allow (historical)** |
| 33 | `BPF_ITER_CREATE` | **Default allow (historical)** |
| 34 | `BPF_LINK_DETACH` | **Deny all** |
| 35 | `BPF_PROG_BIND_MAP` | **Default allow (historical)** |

**Source inventory:** 8 explicit deny-all commands, 12 owner-TGID-only
commands, and 16 default-allow commands across the 36 distinct numeric
commands in the selected UAPI header. `BPF_PROG_RUN` is an alias of
`BPF_PROG_TEST_RUN` and is not counted separately.

The bold default-allow entries are not proof that each operation is an
exploitable bypass; each command has its own kernel validation and object
semantics. They are proof that the current `bpf_lsm_bpf` command bytecode does
not apply an explicit command-specific non-owner deny or owner check to those
IDs. In particular, map creation, object pinning, BTF loading, map freeze,
batch mutation, raw tracepoint open, iterator creation and program binding
must receive an explicit reviewed policy decision rather than silently
inheriting the allow branch.

ZH-T046 proves only that the separate disposable deny-all candidate denies
all 36 command IDs to a non-owner using zeroed attributes. It does not test
this production bytecode, does not select legitimate owner exceptions and
does not establish that every command is supported by the running kernel.
A production rewrite must include a decision for all commands and valid,
command-specific owner/non-owner test attributes; unsupported operations
must be distinguished from policy denials.

## 11. CP-028 — unmatched BPF commands now require owner mediation

The production `build_bpf_cmd_deny()` bytecode previously fell through to an
unconditional allow at instruction 31 for 16 of the 36 distinct UAPI command
values. CP-028 replaces that fall-through with a forward jump into the same
owner-TGID lookup used by the 12 inventory/discovery commands. The 8 explicit
deny-all commands remain denied for both owner and non-owner tasks.

| Current disposition after seal | Count | Commands |
|---|---:|---|
| Explicit deny-all | 8 | MAP_UPDATE_ELEM, MAP_DELETE_ELEM, PROG_LOAD, PROG_ATTACH, PROG_DETACH, LINK_CREATE, LINK_UPDATE, LINK_DETACH |
| Exact owner-pid_tgid only | 28 | Every other distinct UAPI `enum bpf_cmd` value in the reviewed 36-command header |
| Unrestricted default allow | **0** | None |

The new default path is `I_JA(1)` at instruction 31, targeting the existing
owner check at instruction 33. Instruction 32 is an unreachable exit guard.
Existing explicit command branches retain their original jump targets. At
CP-028 time the owner was still TGID-based and the production bytecode had not
been runtime qualified. CP-029 superseded that identity with the complete
64-bit pid_tgid and added same-TGID sibling-thread denial.

CP-030 then attached the actual production bytecode in disposable Oracle 1017
QEMU guests, passed full `arcum_seal_init()` with all 13 links loaded/pinned,
and qualified all 36 owner/non-owner command IDs with valid-attribute cases.
CP-031 added the AArch64 full arm path and post-arm custody tests. Current
evidence and limitations are recorded in sections 2–5 and 12–13. The 28
owner-mediated commands still need command-specific semantics review and
independent security review; authenticated owner lifecycle and hostile-root
resistance are not established. ZH-015 remains PARTIAL.


## 12. CP-029/CP-030 — exact owner pid_tgid and production command qualification

The production BPF command owner is the full 64-bit `pid_tgid`, not TGID.
The command hook's owner map is frozen at arm. A sibling pthread in the same
TGID is denied `BPF_MAP_CREATE`. The production bytecode now has 8 explicit
deny-all commands, 28 exact-owner-pid_tgid-mediated commands and no
unrestricted default-allow path.

The exact Oracle 1017 guest test calls `arcum_seal_selfcheck()`, then full
production `arcum_seal_init()`. All 13 BPF LSM links load and pin. The test
activates the command guard in its disposable harness and checks all 36
distinct UAPI command values: the non-owner receives `EPERM` for all 36;
the owner receives `EPERM` for the 8 explicit deny-all commands and reaches
kernel command validation for the remaining 28. Valid-attribute tests cover
owner map create/lookup/next-key/freeze and object pin/get; valid-attribute
non-owner map create/lookup/next-key/freeze and object pin/get are denied.
Three fresh QEMU TCG boots passed.

BTF lookup was corrected to recurse through anonymous struct/union members
(`struct file`/`struct dentry` contain the relevant path/name members in
anonymous unions). `build_getattr_deny()` early allow branches were corrected
to target the explicit `R0=0` return rather than the following exit; the
previous bytecode failed the Oracle 1017 verifier because R0 could contain a
map value pointer at exit. The production selfcheck now validates the
getattr branch targets and the dedicated task-kill branch layout.

## 13. CP-031 — AArch64 full arm and post-arm custody qualification

Added the AArch64 counterpart to the ptrace arming path using
`PTRACE_GETREGSET`/`PTRACE_SETREGSET` with `NT_PRSTATUS`, an `svc #0; brk #0`
remote syscall trampoline, AArch64 `prctl` injection, and an AArch64 seccomp
filter. The filter blocks `pidfd_open` (434), `pidfd_getfd` (438), and
signal-0 probes for `kill` (129), `tkill` (130), `tgkill` (131) and
`pidfd_send_signal` (424), returning `ESRCH`. BPF-link FD discovery accepts
both `anon_inode:bpf_link` and `anon_inode:bpf-link`.

The production `task_kill` program is now separate from the ptrace/getpgid
guard. Only the exact owner thread may send `SIGTERM` or `SIGKILL` to a
protected worker; non-owner signals and other owner signals are denied. The
owner shutdown exception is explicit and is tested.

Three fresh exact Oracle 1017 AArch64 QEMU TCG boots passed the full
`arcum_seal_arm()` path. In each run: all 13 production LSM links loaded and
pinned; an unprotected foreign process inherited all 13 link FDs and a data
map FD before arm; the arm path remotely closed all 13 foreign link FDs;
three existing tasks were blindfolded; pidfd/signal-0 seccomp blindfold was
installed; and the sealed map reached 1 with map state frozen. After arm,
`pidfd_open`, `pidfd_getfd` using a pre-arm pidfd, and `kill(pid,0)` were
blocked with `ESRCH`. The foreign process's valid map create/lookup and
object pin/get calls were denied with `EPERM`; the owner retained map lookup,
object get and map create. A non-owner `SIGTERM` and owner `SIGUSR1` were
disallowed; owner `SIGTERM` and `SIGKILL` were allowed.

Compressed raw serial captures are preserved under
`zero-core/tests/results/oracle-1017-full-production-seal-command-policy-run-{1,2,3}.serial.log.gz`
and
`zero-core/tests/results/oracle-1017-aarch64-full-arm-run-{1,2,3}.serial.log.gz`.
All six final boots had no kernel panic, BUG or workqueue warning. The
reproducible runner is `zero-core/scripts/run-production-bpf-guest.sh`.

This is a full-arm guest pilot, not proof against a malicious provider
hypervisor, kernel exploit or every possible in-guest root attack. It does not
close authenticated supervisor authority, group lifecycle, measured immutable
exec, all clone/task lifetime paths, crash/reboot recovery or independent
security review. ZH-015 remains PARTIAL.
