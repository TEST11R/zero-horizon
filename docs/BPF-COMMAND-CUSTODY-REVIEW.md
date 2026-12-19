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

## 2. Production `build_bpf_cmd_deny()` source audit — gap found

The current production function in `zero-core/src/seal.c` is not the deny-all candidate tested above. It has an explicit deny list for:

- `BPF_LINK_DETACH` (34), `BPF_LINK_UPDATE` (29), `BPF_LINK_CREATE` (28);
- `BPF_PROG_DETACH` (9), `BPF_PROG_LOAD` (5), `BPF_PROG_ATTACH` (8);
- `BPF_MAP_UPDATE_ELEM` (2), `BPF_MAP_DELETE_ELEM` (3).

It sends a selected object/map/program/BTF/link inventory command set through an owner-TGID check. However, commands not matched by either the explicit deny list or the owner-only inventory checks fall through to the allow instruction. In particular, the current source does not explicitly deny or owner-gate:

- `BPF_MAP_CREATE` (0);
- `BPF_OBJ_PIN` (6);
- `BPF_BTF_LOAD` (18);
- `BPF_MAP_FREEZE` (22).

This is a source-level review finding, not a production runtime exploit demonstration. It means the current production command guard does not implement a complete non-owner BPF command allowlist. Do not equate the disposable deny-all candidate with current production behavior.

The production path already has additional bpffs inode/file hooks and map-freeze steps, but those do not change the command-table fact above. Any production change must be reviewed against the complete kernel `bpf(2)` command enum, map-FD/ID discovery, pin/unpin paths, BPF link lifecycle and legitimate Zero owner operations.

## 3. Link-detach limitation observed

The non-owner command guard denied `BPF_LINK_DETACH` with `EPERM` at the `bpf_lsm_bpf` hook. During a separate owner positive-control attempt, `BPF_LINK_DETACH` on the tested LSM link type returned `EOPNOTSUPP` even for the owner. Therefore this experiment proves command mediation reaches the non-owner call, but does not prove a successful owner detach operation or full detach control for a link type that supports detachment. A supported detachable link type must be qualified separately before making that claim.

## 4. Authority and custody limitations

- The test owner identity is a TGID stored in a frozen map. It is not a cryptographic credential, per-thread identity or proof of an authenticated Zero supervisor.
- The child inherited BPF FDs across `fork()` after the candidate guard was attached. This covers inherited descriptors for a forked non-owner, but does not yet cover pre-existing processes holding FDs before arm, `SCM_RIGHTS` transfer, `/proc/<pid>/fd`, `pidfd_getfd`, pinned-object discovery, or every bpffs path.
- The disposable candidate denies all non-owner commands. CP-028 separately changed production's unmatched-command path to require the existing owner-TGID lookup; this is source-level hardening, not runtime qualification of the production bytecode.
- Existing BPF programs/links created before arm, FD aliases, owner TGID threads and same-UID/root processes remain part of the outstanding threat analysis.
- No production `seal.c` source was modified. No production program was loaded or armed. No Mini Horizon workload was launched.

## 5. Required next steps

1. Review and decide the production BPF command policy: preferably explicit command allowlists for non-owner and owner, or a deny-by-default table with documented exceptions. Include map create/freeze, object pin/get, BTF load, program load/attach, link create/update/detach and inventory operations.
2. Add table-driven tests against every UAPI `enum bpf_cmd` value for owner and non-owner. Verify error codes and that no command falls through unintentionally.
3. Add pre-existing-process FD-custody tests: process holds map and link FDs before arm; test inherited/duplicated descriptors and `SCM_RIGHTS` transfer after arm. Cover `/proc` and `pidfd_getfd` where supported.
4. Qualify a link type with real update/detach support and verify owner/non-owner behavior with valid link FDs; separately test pin/unpin and bpffs metadata paths.
5. Review owner TGID thread trust and process restart/recovery before choosing a production authority interface.

**Current result:** the candidate deny-all BPF LSM guard passed in three disposable boots; production source audit identified unlisted BPF commands that currently fall through to allow. No production code was changed. ADR-0001 remains PROPOSED and ZH-015 remains PARTIAL.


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
Existing explicit command branches retain their original jump targets. The
policy remains TGID-based and the owner TGID is still initialized from the
broker process PID. This does not authenticate the owner against a hostile
host root, prove safe owner thread lifecycle, or revoke pre-existing object
FDs. It also does not establish that all 28 owner-mediated commands have safe
command-specific attributes or that the owner should retain all of them.

The disposable CP-024/T-046 candidate continues to provide runtime evidence
that all 36 command IDs are denied to a non-owner on three fresh Oracle 1017
QEMU boots. That candidate uses exact `pid_tgid` binding and is not the
production bytecode. CP-028 itself is a production source change, but it has
not been attached or executed on the host; no production BPF attachment or
arming was performed. Before treating this policy as qualified, add a
production-bytecode verifier/guest test and valid-attribute owner/non-owner
cases, including MAP_CREATE, OBJ_PIN, BTF_LOAD, MAP_FREEZE, batch operations,
PROG_TEST_RUN, ITER_CREATE and PROG_BIND_MAP. ZH-015 remains PARTIAL.
