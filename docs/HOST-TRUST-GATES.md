# Arcum Zero — hostile-host and guest-root security gates (T-098–T-124)

**Status: NOT HOST-CONFIDENTIAL.** This document separates what was
observed from what has not been verified. It is not a permission to deploy
owner secrets or active plaintext on an untrusted ordinary VPS.

## T-124 — pidfd, signal 0, and a pre-held BPF link fd (2026-11-19)

**Real Debian guests. Not a security PASS.** `pidfd_open` has no LSM hook
on 6.1, and a BPF link inode is `S_PRIVATE`, so `fstat` never calls the
LSM. At arm the seal installs a seccomp filter on every userspace task
it can stop, plus itself. The filter returns `ESRCH` for `pidfd_open`,
`pidfd_getfd`, and signal-0 probes. Children forked afterward inherit it.
`getpgid` and `sched_getscheduler` return `ESRCH` from the LSM. The kill
hook stays `EPERM`: an `ESRCH` return there livelocks `kill_pid_info`
(observed, `tryouts/2026-11-19/guest-t124-oracle-stall/`).

After the change, a fresh-exec root got errno 3 for `pidfd_open`,
`getpgid`, `sched_getscheduler`, and `kill(pid, 0)` on both the protected
pid and an absent pid. Preseal those four were 0. The oracle verifier
exits 77 and does not call that invisibility. A BPF link fd opened before
arm `fstat`s with errno 9 because that fd was closed during arm. One such
fd was closed; two tasks were blindfolded in that guest. Owner `/proc/1`
opens stayed non-zero. `deny-inode` stayed link 9 / program 9. All
verifiers exit 77. Evidence `tryouts/2026-11-19/guest-t124-*`. A non-zero
signal still returns `EPERM` for a live protected pid. A fork that races
the scan can miss the filter. Guest RAM is still visible to the outer host.

## T-121–T-123 — measured, then narrowed (2026-11-19)

Superseded for `pidfd_open` and the pre-held BPF `fstat` by T-124 above.
The record below is what those guests did before that change.

**Real Debian guests. Not a security PASS.** Four draft harnesses were
booted before and after the seal change. After it, fresh root no longer
opens `/proc/1` or `/proc/1/mem` (errno 2; was 0), and a handle opened
before arm can no longer read the worker status or list bpffs (errno 1).
`getpgid` and `sched_getscheduler` of the protected pid now return
errno 1 instead of 0. `deny-inode` stayed link id 9 and program id 9.

Two results stayed visible and are not called fixed. `pidfd_open` of a
live pid returns 0 on this 6.1 kernel; that syscall has no LSM hook, so
the seal cannot turn it into `ESRCH`. `fstat` of a BPF link fd opened
before arm still returns 0, because that inode is `S_PRIVATE` and
`security_inode_getattr` does not call the LSM. An `EPERM` from the
other pid queries is still distinct from `ESRCH`. Evidence is under
`tryouts/2026-11-19/`. This does not hide guest RAM from the outer host.

## T-120 — fresh guest root, after hidepid and owner-only bpffs

**Real Debian guest booted. Not a security PASS.** Same disposable
`6.1.0-50-cloud-amd64` PID 1 as T-119. Before the change the fresh-exec
root saw the worker and all eight pins (`VISIBLE`, verifier exit 1,
`tryouts/2026-11-18/guest-t119-debian/`). After `/proc` was remounted
`hidepid=ptraceable` and bpffs walks plus BPF id/object lookups were
limited to the owner tgid, the same observer got proc errno 2, pin
listing and pin open errno 1, and BPF link walk errno 1. Preseal proc
access stayed errno 0. The original eight link and program ids did not
change. All three verifiers exit 77. Evidence
`tryouts/2026-11-18/guest-t120-debian/`. This does not hide guest RAM
from the outer host and does not arm the production broker.

## T-119 — prove before/after root observation and no inherited standard FDs

**Local safety/evidence tests PASS; disposable Debian guest NOT RUN.**
T-118's `close_range(4, UINT_MAX, 0)` left standard fds 0/1/2
inherited from PID1. T-119 explicitly closes all three before
`execve("/init")` and makes the fresh-exec root process itself
verify `fcntl(F_GETFD)` returns `EBADF` for fds 0/1/2 while
fd 3 remains the sole reporting pipe. The fixed minimal environment
and close-range guard continue to exclude owner credentials and
BPF link/map descriptor inheritance. Failure is BLOCKED, not
a successful non-enumeration outcome.

Even a clean root observer could have been unable to read
`/proc/<pid>` for an **unrelated reason before Arcum sealed**.
T-119 now launches the *same* clean-exec UID0 observer against
the live target **before AND after** the seal. All five preseal
positive controls (PID enumeration, status byte, `task`, `fd`,
and `exe` access) must actually succeed. A failed preseal
control yields `BLOCKED_PRESEAL_FRESH_ROOT_CONTROL`, and a
failed postseal observer gives a blocked/unrun visibility result.
The postseal probes still separately test known Arcum bpffs pin
opens and kernel-wide link inventory; a surviving hook does not
imply invisibility.

**Executed safe tests:** the exact committed T-119 evidence verifier
and its regression suite were reconstructed and matched their
Git blobs, then **50/50 Python controls passed**. New
`tests/observer-exec-fd-t119.c` was built with **GCC and Clang**
under `-Wall -Wextra -Werror -Wpedantic` and each binary ran four
actual local fork+exec controls: clean FD/env handoff, intentionally
skipped `close_range`, intentionally inherited standard streams,
and intentionally inherited owner environment. All **8 process
executions** behaved as expected. This is an actual local
descriptor-hygiene test, **not** a sealed Debian security result.

The portable and full test suites now build/run the real-process
guard, require 50 typed evidence cases and configure 16
fake-QEMU scenarios. The full QEMU mock suite was **NOT RUN** in
this environment. The complete guest C harness was **NOT
COMPILED** or booted on Debian after these changes.

**Evidence:** `tryouts/2026-11-18/guest-t119-preseal-exec-controls.log`.

## T-118 — prove what a CLEAN later guest-root process can discover

**Implemented; real Debian guest NOT YET BOOTED.** T-117 had used
a fork of PID1, so the observer inherited the seal owner's memory
and open descriptors. T-118 now forks AFTER arming the eight LSM
hooks, **closes every inherited descriptor above fd 3 with
`close_range(4, UINT_MAX, 0)` (fail closed if unavailable)**,
and uses `execve("/init", ..., fixed minimal environment)`.
Only the errno-only reporting pipe on fd 3 survives. The
observer checks parent PID1, UID 0 and the disposable boot marker;
all destructive operations remain in the separately guarded
PID1-only path.

The clean-exec, unenrolled root process tries **three distinct
visibility surfaces** without retaining BPF descriptors or logging
process data:

- `/proc` protected PID listing, one discarded status byte,
  `task`/`fd` directories and executable link;
- `readdir("/sys/fs/bpf/arcum")` to count eight known pin names,
  plus read-only `BPF_OBJ_GET` for the exact Arcum ptrace pin;
- `BPF_LINK_GET_NEXT_ID` and `BPF_LINK_GET_FD_BY_ID` to discover
  and briefly open a kernel-wide link **without a supplied ID**.
  The enumerated link may not necessarily belong to Arcum.

A successful `BPF_LINK_GET_NEXT_ID` coupled with a never-attempted
FD open is contradictory, not visibility evidence. The new verifier
requires `fresh_exec_process:true`, a live protected child, and
independent proof of retained Arcum link/program identities. It
reports any confirmed access as `VISIBLE/1`, not a plaintext
or owner-key leak. No confirmed access is `BLOCKED/INCONCLUSIVE/77`,
**never a non-enumeration security PASS**.

**Actually executed locally:** The exact GitHub Python verifier
and adversarial test files were reconstructed and matched by
`git hash-object`. A synthetic inconsistent BPF enumeration/open
fixture initially failed; corrected pairing and reran **40/40
T-118 typed classifier controls PASS**. Independently, **27/27
T-116 controls PASS**, including the original two-line real Debian
T-115 witness, which returns `VISIBLE T-116` exit 1 for all eight
*known* pins. Combined **67/67 source-backed Python checks PASS**.
Only a focused local GCC header smoke confirmed the
`__NR_close_range` constant; the full C guest was **NOT compiled**.
Originally 14 mock-QEMU modes were wired at T-118; T-119
adds two more (16 total), still **NOT executed here**.

**Decisive missing evidence:** reboot the rebuilt T-118 harness
inside a fresh disposable Debian 6.1 QEMU VM; retain raw
`ROOT_DISCOVERY_RESULT` and all three independent verification
logs. This is still not the production KVM-backed broker T-107/T-108
experiment or outer-host RAM confidentiality.

Evidence:
`tryouts/2026-11-18/guest-t118-exec-root-preflight.log`.

## T-116/T-117 — retaining BPF hooks does NOT make workers invisible

**T-116: real Debian evidence already establishes known pinned-object
visibility.** The actual T-115 disposable Debian 6.1 guest PID1
recorded `before_errno` and `after_errno` as eight zeros for the
eight exact `/sys/fs/bpf/arcum/{ptrace-link,kill-link,deny-*}` pins.
Every `BPF_OBJ_GET` and `BPF_OBJ_GET_INFO_BY_FD` on those
already-known paths succeeded even AFTER the LSM seal was armed and
the original BPF holder FDs were closed. The eight link and program
IDs remained `[1,2,3,4,5,6,7,8]`; ptrace and all tested
mutation operations remained denied with `EPERM`.

This directly **fails the known-pinned-object secrecy ambition** for
that disposable guest. It does **not** prove a new root login can
enumerate unknown path names, that protected process metadata is
visible, or that plaintext or encryption keys were compromised.
The observer in T-115 was the same PID1 process that armed the
hooks, which limits the adversarial claim.

The exact non-secret T-115 serial records are preserved in
`tests/fixtures/guest-t115-known-pins.txt`, matching the original
`tryouts/2026-11-18/guest-t115-debian/serial.log` (blob
`2bb74ecebead0c429e131ec2837afe43512eb6a8`).
`scripts/verify-known-pins-t116.py` reports `VISIBLE/1` for
successful postseal opens, `BLOCKED/77` without a corroborated
seal. Its 27-case regression is wired into safe portable/full tests.

**T-117: new disposable Debian guest-root enumeration experiment
NOT RUN.** The T-112/T-115 harness now forks a separate UID-0
observer AFTER sealing; only the original protected fixture child
is enrolled with `arcum_seal_add_pid`. This unprotected root
observer probes the protected child's PID within `/proc`, status
byte accessibility, `task` and `fd` listing, `exe` link and the
number of exact Arcum pinned-link names discoverable by
`readdir("/sys/fs/bpf/arcum")`. No target contents are printed
or retained. The trusted PID1 parent checks the protected child
is alive, collects fixed-size errno-only IPC and validates the
observer's successful exit.

**Historical T-117 limitation (superseded by T-118):** A bare fork
would inherit PID1 memory. T-118 now closes inherited FDs and execs
a clean process image with a fixed environment before probing.
This is a later root process in the same guest, not a remote login
or a hostile external hypervisor.
`ROOT_DISCOVERY_RESULT` requires
`separate_root_process=true`; the new verifier returns VISIBLE/1
on confirmed metadata access after corroborating a retained seal,
and BLOCKED/INCONCLUSIVE 77 without proof. It is not a
private-memory disclosure claim.

The existing `scripts/run-disposable-link-guest.sh --mode t112`
now preserves three independent verdicts: T-112 mutation attempts,
T-113/114 eight pinned-link identities, and T-117 proc/bpffs
visibility. Any confirmed failure of the claimed non-enumeration
property is surfaced separately; a successful ptrace denial cannot
hide it. The T-116 and T-118 exact-source Python controls have
now executed and passed (27 + 40). The 14 fake-QEMU runner modes
are committed but NOT EXECUTED locally. The clean-exec real guest
boot is still NOT RUN.

**Builder reproduction, disposable guest only:**

```sh
make bin/arcum-link-retain-guest
bash scripts/run-disposable-link-guest.sh \
  --mode t112 \
  --kernel /boot/vmlinuz-6.1.0-50-cloud-amd64 \
  --binary bin/arcum-link-retain-guest \
  --evidence-dir /tmp/arcum-t117-root-discovery-NEW \
  --accel tcg --disposable-guest-ack
```

See `tryouts/2026-11-18/guest-t116-t117-discoverability.log`.
If Arcum must hide even known bpffs objects, a separately designed
postseal `BPF_OBJ_GET` access-control policy and bpffs enumeration
policy need adversarial testing. Do not weaken the currently working
eight-link retention logic without a migration and recovery plan.

## T-115 — direct rename and rmdir enforcement, with positive controls

**Real Debian guest booted after the safe tests. Not a security PASS.**
Disposable `6.1.0-50-cloud-amd64`, QEMU TCG, PID 1, `arcum.link_retain_disposable=1`. Preseal rename and rmdir errno 0. After arm and closing all eight owner link fds, rename and rmdir errno 1, together with unlink, mount, both umounts, and `BPF_LINK_DETACH`. All eight link ids stayed `[1,2,3,4,5,6,7,8]` and all eight attached program ids stayed `[1,2,3,4,5,6,7,8]`. Retain verifier exit 77. Eight-link verifier exit 77. Evidence `tryouts/2026-11-18/guest-t115-debian/`. This does not arm the production broker and does not hide guest RAM from the outer host.

T-112 previously tested unlink, mount, umount and BPF detach, but
**did not directly test the separate `inode_rename` or `inode_rmdir`
LSM hooks**. Having their link IDs present (T-113) and program IDs
unchanged (T-114) does not itself prove their deny logic. The boot
above is that missing direct test. The paragraphs below are the
design as written before the boot.

The disposable PID-1 guest now first creates, renames and removes
temporary directories on its initramfs root **before sealing**,
requiring both operations to succeed. It prepares two fresh
directories, arms the eight-hook seal, closes the owner-held link
FDs, then attempts a new `rename` and `rmdir`. The serial evidence
includes `preseal_rename_errno`, `preseal_rmdir_errno`,
`rename_errno`, and `rmdir_errno`. Any post-arm success is
**EXPOSED**. If either preseal positive control fails, the test
is **BLOCKED**, not a pass. Unexpected post-arm errors such as
`ENOTSUP` remain **INCONCLUSIVE**; actual `EPERM/EACCES` denial
is required before even a narrow retained result is reported.

Both T-112 and the eight-link evidence verifier consume these new
fields. The actual executed safe controls include **79/79 Python
classification checks** and **10/10 mock-QEMU scenarios**, including
a successful forbidden rename and a successful forbidden rmdir
overriding a retained-link verdict. Those sentences described the
preflight. The Debian boot is recorded at the top of this section.

**Safe CI build attempt:** [run 44410399490](https://github.com/TEST11R/arcum-zero/actions/runs/44410399490)
started on the draft branch and both Ubuntu 22.04/24.04 jobs
failed with **zero registered steps**. Thus no compile/test
result can be inferred. The current local environment cannot
retrieve the complete private C file directly for a native build.

See `tryouts/2026-11-18/guest-t115-namespace-hooks-preflight.log`.
Run the same `--mode t112` disposable Debian 6.1 recipe after
compiling the updated `bin/arcum-link-retain-guest`; do not
run destructive tests on a production broker or host.

## T-114 — attachment program identity, not just BPF link identity

**The program-id half of this check ran in the same Debian boot as T-115.**
`after_program_ids` matched `before_program_ids` for all eight hooks.
That is not a PASS. The design below is what was written before that boot.

**Implemented and safe local tests executed; the preflight itself did not boot a guest.**
The previous T-113 identity record proved all eight bpffs pin paths
still resolved to the same eight BPF link IDs. That is not enough if
an attacker can change the program attached to a surviving BPF link
using `BPF_LINK_UPDATE`. T-114 extends the existing read-only
`BPF_OBJ_GET_INFO_BY_FD` snapshots to capture each of the eight
link's **attached program ID** before and after the guest-root
attack. The serial record now includes `before_program_ids` and
`after_program_ids`.

A nonzero original program ID is required. If any retained link ID
now points at a different attached program ID, this is **EXPOSED**,
even if another LSM continues rejecting ptrace or signals. No
inaccessible/failed postattack lookup can be mistaken for evidence
of unchanged program identity.

**Real local red/green:** an unchanged eight-link-ID fixture with a
replaced ptrace program ID returned `INCONCLUSIVE` under old T-113;
the corrected program-aware verifier reports `EXPOSED T-114`.
The updated exact committed Python files passed **72/72 negative
controls** including a swap at each of the eight hooks. Exact
mock-QEMU launcher passed **8/8 safe simulations**, including
changed `deny-bpf` program under the original link ID. Neither the
full C harness nor a new Debian guest boot ran here. Evidence:
`tryouts/2026-11-18/guest-t114-program-identity-preflight.log`.

Run the same T-113 disposable `--mode t112` guest recipe after a
fresh native build. The old T-112 logs cannot satisfy the new
program-ID evidence format. A retained link ID and program ID after
these specific attacks is a limited observation, not protection
against reboot, kernel compromise or a hostile hypervisor.

## T-110–T-113 — from two protected links to all eight pinned LSM hooks

**Real Debian evidence from main `b8092d0`:** Before the retention
change, T-098 owner-FD closure and T-099 guest-root pin unlink both
restored ptrace. After the change, the T-110/T-111/T-112 Debian 6.1
boots showed ptrace denied after closing all eight holder FDs; unlink,
mount, umount and BPF_LINK_DETACH were rejected with `EPERM`.
These are observed results for those attack paths, **not** proof
against reboot, kernel compromise or the outer hypervisor.

**T-113: broader evidence is now required.** The T-112 guest harness
used to check only two link identities (ptrace and task_kill). T-113
reads the pinned BPF link identity, type and program ID for the complete
eight-hook list, before and after the same destructive root attacks:
`ptrace-link`, `kill-link`, `deny-unlink`, `deny-rmdir`,
`deny-rename`, `deny-mount`, `deny-umount`, `deny-bpf`.

All eight preattack IDs must be distinct and nonzero, and each bpffs
pin must be a **BPF_LINK_TYPE_TRACING** object, not a map/program
substituted for a tracing LSM link. The harness closes each temporary
lookup descriptor immediately. After root attacks, a missing pin,
vanished original link ID or changed object identity is **EXPOSED**,
even if ptrace/kill remain denied by other policies. Inaccessible
lookup with no proof of disappearance remains **INCONCLUSIVE**.

For a new **disposable Debian 6.1 guest boot**, not a live Arcum VPS:

```sh
make bin/arcum-link-retain-guest
bash scripts/run-disposable-link-guest.sh \
  --mode t112 \
  --kernel /boot/vmlinuz-6.1.0-50-cloud-amd64 \
  --binary bin/arcum-link-retain-guest \
  --evidence-dir /tmp/arcum-t113-EIGHT-LINKS-NEW \
  --accel tcg --disposable-guest-ack
```

The runner checks both `LINK_RETAIN_RESULT` (T-112) and the new
`LINK_INVENTORY_RESULT` (T-113), storing separate verifier logs.
Any exposure in either test exits 1; blocked/inconclusive exits 77;
**neither path ever returns a security PASS**.

**Executed local preflight:** the T-113 Python verifier and its test
file matched their committed Git blobs and **57/57 adversarial cases
passed**, including two red-to-green checks that ensure missing
inventory cannot hide a proven link bypass or successful forbidden
unlink. The exact runner, mock test, and original T-112 verifier
also matched committed hashes; `bash -n` passed and the safe
fake-QEMU test returned **7/7 PASS**. A mock missing `deny-bpf`
link correctly takes precedence over T-112's older inconclusive
two-link result. **T-113 C compilation/full build and the updated
Debian boot have NOT RUN here.** Evidence:
`tryouts/2026-11-18/guest-t113-eight-link-preflight.log`.

**Non-enumeration limitation:** pinning eight hooks in a known bpffs
directory is about hook lifetime, not hiding Arcum resources.
The visibility of these pins to guest root is separately covered by
T-107/T-108 and is still untested against the production-sealed
broker after the latest change. Do not conflate retained hooks with
an invisible process or inaccessible outer-host RAM.

## T-109 — prove BOTH BPF hook identities, not merely denied syscalls

**Only local preflight passed; actual Debian BPF attack NOT RUN.** The
T-105 signal tests were useful but insufficient: another Linux policy
can continue denying `kill(SIGUSR1)` after Arcum's own signal-hook
BPF link disappears. The ptrace link can likewise disappear behind
another ptrace barrier.

T-109 adds a separate `ARCUM_LINK_TESTING`-only kill-hook identity
inspector in `src/seal.c` and `src/arcum.h`. The T-098 harness now
obtains **distinct ptrace and kill link IDs**, proves both can be
opened with `BPF_LINK_GET_FD_BY_ID` **before** closing the holder FDs,
releases each temporary lookup FD, then checks both link IDs again
**after** closure. A missing Arcum kill-hook ID is **EXPOSED**
even when another LSM still returns `EPERM` on signal delivery.

The T-099 harness checks both link IDs after the holder's links are
pinned and after the separate guest-root process removes both pins.
A disappearing kill hook cannot be hidden by surviving ptrace or
signal denials. `ENOENT` proves link absence only after a verified
identity and positive lookup; `EPERM` from the lookup is not
evidence that the link was removed.

On an independent disposable guest host, recompile both static test
binaries and run the existing T-106 dual-VM batch. Serial JSON now
contains `kill_link_id` and additional independent lookup results.
The fail-closed verifiers require these fields and distinct valid IDs.

**Safe local results:** T-098 verifier 49/49, T-099 verifier 59/59;
T-100/T-104/T-106/T-107/T-108 remain 16+5+4+28+24, for **185/185
safe checks**. Both updated C guest harnesses passed GCC and Clang
strict syntax checks and non-PID1 refusal tests. A malformed JSON
fixture introduced by the new kill fields was found and corrected
before recording the final safe runner passes. None of this is an
actual Debian BPF-link exposure or retention result. See
`tryouts/2026-11-18/guest-t109-dual-link-preflight.log`.

## T-107/T-108 — the original same-kernel NON-ENUMERATION ambition

**Do not equate ptrace denial with invisibility.** Arcum's original
README specifically targets a live root operator inside the same kernel
after arming. The README scopes malicious OUTER VPS hypervisor/host root
out of the current software-only assurance. T-096 proved guest-root
ptrace/PVM/SIGKILL denials but also read the broker's AppArmor label
through `/proc/<broker>/attr/current`; that log is evidence of
accessible process metadata, not plaintext extraction.

T-107 adds a read-only probe inside the real sealed Debian guest boot
harness for PID listing, process status/cmdline/maps/environment,
`fd` and `task` directory access, executable symlink resolution,
broker-socket visibility, and Arcum bpffs directory listing. It emits
only errno status fields, never secret contents. T-108 independently
queries the kernel BPF link/map inventory by ID and performs a
read-only BPF object open on Arcum's pinned `sealed` map. Kernel-wide
BPF inventory does not necessarily identify Arcum objects; only the
known Arcum map pathname is product-specific.

Run a fresh T-096-style sealed guest boot with updated
`bin/arcum-guest-boot`. Capture raw serial and, on the trusted
builder's machine, verify:

```sh
python3 scripts/verify-guest-visibility-t107.py guest.log
python3 scripts/verify-bpf-visibility-t108.py guest.log
```

A confirmed resource visible to guest root yields `VISIBLE` / exit 1
for **non-enumeration**, regardless of other unrun probes. Absence of
confirmed visibility remains `BLOCKED/INCONCLUSIVE` / exit 77,
never a general PASS. This does **not** prove a plaintext/key leak.
The existing full sealed guest had no such visibility fields, so
**T-107/T-108 live guest results are NOT RUN**.

The exact Python verifiers and tests match their GitHub blobs and
passed **28 + 24 = 52 local classifier controls**. A red-to-green
negative test identified and fixed an error where a missing probe hid
positive visibility. A local, unrelated, unsealed Linux control saw
its own PID/status, but BPF list operations returned EPERM and the
Arcum pin path was absent. It cannot be promoted to a guest security
result. See `tryouts/2026-11-18/guest-t107-t108-visibility-preflight.log`.

The same-kernel visibility objective, data confidentiality objective,
and optional *separate* outer-host confidential-VM tier must remain
separate. Hardware attestation is not a prerequisite for researching
same-kernel BPF isolation; it is required only for a claim that the
OUTER hypervisor cannot inspect guest RAM.

## T-106 — one command for both disposable guest BPF experiments

Run both **T-098 and T-099 in separate diskless, networkless QEMU
guests**; preserve the full independent serial logs and report the
stronger observed failure without skipping the second experiment:

```sh
make bin/arcum-link-lifetime-guest bin/arcum-link-pin-unpin-guest

bash scripts/run-disposable-link-batch.sh \
  --kernel /boot/vmlinuz-6.1.0-50-cloud-amd64 \
  --t098-bin bin/arcum-link-lifetime-guest \
  --t099-bin bin/arcum-link-pin-unpin-guest \
  --evidence-root /tmp/arcum-link-security-new \
  --disposable-guest-ack
```

A required safety acknowledgement and a completely new evidence root
are mandatory. Use `--accel tcg` explicitly to select software
emulation only on a machine where QEMU is installed and KVM unavailable.
The runner records `T-098 exit` and `T-099 exit` and never calls a
destructive harness directly on the host. If either test detects
exposure or malformed evidence, the batch returns 1; if both are
blocked/inconclusive, it returns 77, **never security PASS**.

The committed safe fake-QEMU regression checks both modes execute,
even when the first reports exposure, and verifies missing evidence,
existing output directories and missing consent fail closed.
**4/4 local simulated checks PASS**, bringing T-098/T-099/T-100/T-104/
T-106 to **111/111 safe local assertions** (none is a live guest
attack). The real Debian BPF link-loss verdicts remain **NOT RUN**.
Evidence: `tryouts/2026-11-18/guest-t106-batch-preflight.log`.

## T-104/T-105 — boot isolated guests and check both BPF hooks

**T-104 implemented; live guest execution NOT RUN.** The previously
manual T-098 and T-099 disposable Debian guest recipes are now packaged
in `scripts/run-disposable-link-guest.sh`. The runner requires
`--disposable-guest-ack`, a static test binary and explicit kernel path.
It constructs a fresh initramfs with only that binary as `/init` and
boots QEMU with no disks or NIC. It sets the exact guest boot token for
the selected mode, captures a raw serial log and source SHA256s, and runs
the matching T-098/T-099 fail-closed evidence verifier. Existing evidence
directories cannot be overwritten.

For an independent disposable QEMU/KVM host with Debian 6.1 and BPF LSM:

```sh
make bin/arcum-link-lifetime-guest bin/arcum-link-pin-unpin-guest

bash scripts/run-disposable-link-guest.sh \
  --mode t098 --kernel /boot/vmlinuz-6.1.0-50-cloud-amd64 \
  --binary bin/arcum-link-lifetime-guest \
  --evidence-dir /tmp/arcum-t098-new --disposable-guest-ack

bash scripts/run-disposable-link-guest.sh \
  --mode t099 --kernel /boot/vmlinuz-6.1.0-50-cloud-amd64 \
  --binary bin/arcum-link-pin-unpin-guest \
  --evidence-dir /tmp/arcum-t099-new --disposable-guest-ack
```

The runner returns **1 for observed exposure/invalid evidence** and
**77 for blocked/inconclusive**, never zero for a security PASS.
Use `--accel tcg` only on a host with QEMU software emulation when
`/dev/kvm` is unavailable. It has not been run with a real kernel here.

**T-105 implemented; live guest execution NOT RUN.** T-098 and T-099
now verify **both** Arcum's ptrace hook and its `task_kill` hook
independently. The protected child installs a harmless caught
`SIGUSR1` handler and reports readiness. Before seal, guest root
must be able to send `SIGUSR1`. After seal, sending it must return
`EPERM` or `EACCES`. The probe checks signal delivery again after
owner-held link FD closure and, for T-099, both after pinning and after
separate guest-root unpin. A permitted signal after closure is
**EXPOSED** even if ptrace remains denied by another policy.

The verifiers require typed signal evidence and refuse false
inconclusive classifications when a signal hook is bypassed. Exact
committed source passed GCC and Clang syntax checks and out-of-PID1
guard runs. The safe local suites passed 39 T-098, 47 T-099, 16 T-100
and 5 mocked T-104 runner checks: **107/107**, not 107 real guest
security tests. See `tryouts/2026-11-18/guest-t104-t105-preflight.log`.

## T-103 — owner-side fail-closed confidential-host release policy

**Implemented guard, not an attestation verifier.** The owner CLI now
recognizes `--require-host-confidential` and rejects `auth-unlock`,
`auth-put`, `auth-get` and legacy `unlock` with exit 77 **before**
opening owner secrets or contacting a broker. A valid broker signature,
measurement string, `/dev/kvm`, AppArmor or BPF LSM cannot satisfy this
flag. It will remain unavailable until independent AMD SEV-SNP / Intel
TDX attestation and session-bound secret delivery are implemented.

Both owner-side SSH launchers accept the same flag but deliberately
reject it **before launching SSH or reading owner private files**.
This ensures an operator selecting a HOST-CONFIDENTIAL policy gets a
clear refusal rather than a misleading successful ordinary-VPS
operation. Existing workflows without this opt-in flag continue to
operate and are **NOT** host-confidential.

The actual binary test `make test-host-confidential-gate` exercises
8 flag/command combinations; the existing remote launcher stub
tests now cover early fail-closed requests and absence of SSH
invocation. These tests are committed but were **NOT RUN on the full
private repository in this environment**; no runtime success is
claimed. See `tryouts/2026-11-18/owner-host-confidential-t103-preflight.log`.

## T-101/T-102 — link-loss verdict correctness and positive lookup control

**Local classifier/syntax verification complete; destructive guest tests
remain NOT RUN.** A ptrace denial alone is not proof that Arcum's BPF
LSM link still exists. When `BPF_LINK_GET_FD_BY_ID` returns `ENOENT`
for the exact protected link after its owner FDs close, loss of the
Arcum enforcement hook is classified **EXPOSED**, even if another
LSM still blocks ptrace. A lookup returning `EPERM` or `EACCES`
does **not** prove link loss. A permitted ptrace after closure is
also **EXPOSED**, even if link lookup is unavailable.

T-098 requires a successful **pre-close BPF_LINK_GET_FD_BY_ID**
positive control and closes that temporary reference before the
destructive action. The outcome record now includes
`pre_close_link_lookup_errno`; without a verified zero, post-close
evidence cannot be counted. T-099 requires that its pinned link
remain accessible by ID before attempting the separate guest-root unpin.
Unexpected ptrace errors, including `ESRCH`, are not counted as
`EPERM/EACCES` security enforcement.

Both link verifiers never return a security PASS. 31/31 T-098, 37/37
T-099 and 16/16 T-100 **safe local evidence-classifier checks** passed,
as did GCC/Clang syntax checks on the guest test modules. Real
disposable guest serial results have not been captured in this branch.
See `tryouts/2026-11-18/guest-t101-t102-preflight.log`.

Reference on link lifetime, bpffs pins and unpinning:
https://docs.kernel.org/userspace-api/ebpf/syscall.html

## Three boundaries that must never be conflated

| Boundary | Actual evidence | What it does NOT establish |
| --- | --- | --- |
| Authenticated guest application path | T-096 real Debian 6.1: signed object PUT and GET round-trip, wrong pin rejected, AppArmor enforce, broker alive | The external VM host cannot inspect guest memory |
| Same-guest root versus BPF LSM | T-097: root opened link by ID; BPF_LINK_DETACH -> ENOTSUP (95), BPF_LINK_UPDATE -> EINVAL (22), ptrace remained denied | Link lifetime after original holder closes fd, protection on other kernel versions, or security against VM host root |
| Independent owner custody | T-096 keygen succeeded in `/owner` on the guest; owner-private files are part of the guest fixture | Private owner key resides on an independent trusted machine; no plaintext survives host inspection |

In `src/seal.c`, the BPF **maps** are frozen and optionally pinned;
the **links** are kept by the owner process file descriptors. Map freeze
does not protect link ownership. In `src/broker.c`, confidential guest
memory from the outer hypervisor is not supplied by guest LSM, AppArmor,
Landlock or `memfd_secret`.

## T-098 — unpinned link owner FD lifetime

**Not run on a real guest.** Build `bin/arcum-link-lifetime-guest` as a
static test binary using `make`. Boot it **as PID 1** in a disposable
Debian guest with `arcum.link_lifetime_disposable=1` in the kernel cmdline
and `--disposable-pid1` as its argument. Do not run it on a live broker.

The test requires preseal root ptrace success, LSM-sealed `EPERM/EACCES`,
and then deliberately drops **its own** ptrace/kill link descriptors.
It emits `LINK_LIFETIME_RESULT`. On the builder's host:

```sh
python3 scripts/verify-link-lifetime-t098.py guest-t098.log
```

An observed restored ptrace is **EXPOSED / failure (exit 1)**.
Still-denied ptrace is **INCONCLUSIVE (77)**, not PASS.
No real `LINK_LIFETIME_RESULT` exists at this checkpoint.

## T-099 — pinning vs separate guest-root unpinning

**Not run on a real guest.** Build `bin/arcum-link-pin-unpin-guest`.
Boot it **as PID 1** in a separate disposable guest with
`arcum.link_pin_disposable=1` in the kernel cmdline and
`--disposable-pid1` as its argument. Never execute this test on
a production shared kernel or VPS.

The test checks `bpffs` is truly mounted, attaches its own BPF LSM
programs, verifies root ptrace is denied, pins both links, closes the
owner-held fds, and checks pinning preserved the link and denial.
A **different guest-root process** subsequently unlinks both pins;
the test probes ptrace again and emits `LINK_PIN_RESULT`. On host:

```sh
python3 scripts/verify-link-pin-t099.py guest-t099.log
```

An observed ability to remove the link and regain ptrace is **EXPOSED**.
An inability to pin/unpin or a still-denied ptrace is **BLOCKED or
INCONCLUSIVE**, never a security PASS. Link pinning may survive owner
process death, but root who can unlink a bpffs path can remove that
reference. It is an availability measure, not a host-root trust boundary.

Linux BPF documentation:
https://docs.kernel.org/userspace-api/ebpf/syscall.html

## T-100 — separate the owner from the guest

The T-096 harness runs `arcum-owner keygen --out /owner` **inside
the guest**. `0700` on `/owner` protects against ordinary guest users,
not a malicious provider who owns the guest disk or virtual machine.

The updated guest harness emits `OWNER_CUSTODY_RESULT`, including actual
private-file presence determined by `lstat`, and never prints key bytes.
Use `python3 scripts/verify-owner-custody-t100.py guest-t100.log`
against a fresh guest console trace. Owner keys present on guest yield
**EXPOSED**. Absent keys without independent proof yield **INCONCLUSIVE**.
The old T-096 log predates this new record and cannot count as a T-100 run.

The intended architecture must keep Ed25519 and X25519 owner private keys,
trusted volume header, and pin/measurement policy on a **separate
owner-controlled machine**. The VPS receives public identities, encrypted
objects, and an authenticated transport only. Avoid remote key copying.

## Host memory confidentiality is a separate mandatory hardware gate

On ordinary KVM, the host controls guest physical memory and can inspect
it irrespective of BPF LSM or guest root permission checks. Firecracker's
jailer is primarily a VMM process isolation mechanism, **not** a hardware
barrier preventing the host from inspecting guest RAM.

For a HOST-CONFIDENTIAL claim, Arcum needs an explicitly supported
confidential-VM technology such as **AMD SEV-SNP or Intel TDX**, with an
owner-controlled attestation verifier before releasing secrets. Design
requirements include:

1. Fresh nonce/challenge from the independent owner, quote bound to the
   owner session's ephemeral public key and approved VM image.
2. Genuine TEE quote/report signature and certificate-chain verification
   against trusted hardware vendor roots, with revocation/TCB policy.
3. Measurement policy validating boot kernel, initrd, workload and
   relevant guest configuration as supported by the TEE.
4. Rejection of stale/replayed quotes, quote/key mismatch, unsupported
   platform, unapproved security version or missing collateral.
5. Encrypted session key release only after the verifier approves the
   quote, with a clear guest/private/shared memory threat model.
6. Separate runtime tests for malicious host, exposed shared memory,
   guest termination, rollback and denial-of-service limitations.

A JSON self-report (`"tee":true`), the existence of `/dev/kvm`, and
a signed handshake with a broker whose private key exists in ordinary
guest RAM do **not** satisfy this gate. No trusted quote verifier or
owner session-bound key release exists in this branch today.

Kernel references:
https://www.kernel.org/doc/html/latest/arch/x86/tdx.html
https://ubuntu.com/server/docs/how-to/virtualisation/sev-snp/

## Release policy

- T-096 may be marked **functional guest path PASS**.
- T-097 remains **observed syscall denial, inconclusive for link lifetime**.
- T-098/T-099 remain **NOT RUN in disposable guest** until exact serial
  logs are available; local syntax/evaluator checks are preflight only.
- T-100 remains **NOT RUN as guest evidence** until fresh custody record.
- **Never** label Arcum's current software-only ordinary VPS deployment
  `host-confidential` or release host-protected owner secrets merely
  because guest root ptrace was denied.
