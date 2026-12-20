# Zero-Horizon Checkpoint — ZH-CP-003

**Date:** 2026-12-18
**Repository:** TEST11R/zero-horizon
**Shared integration branch base:** integration/mini-horizon-v2-import at b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21 (remote head verified through GitHub API)
**Isolated worktree:** /var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6
**Isolated branch:** work/zero-lifecycle-b5a2fe6
**Local implementation commit:** dfa6fc16e617394fa33a78c3b818e21a83ff3d1c (not pushed)
**Scope:** Zero protected-process lifecycle prototype; Mini Horizon implementation was not touched.
**Stage:** **PARTIAL — non-production lifecycle prototype implemented and tested; Zero kernel admission/arming integration remains unqualified.**

## 1. Repository and isolation state

- The isolated worktree was created from exact base commit b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21 under UID 993 on host era.
- Its branch is work/zero-lifecycle-b5a2fe6.
- The shared checkout at /data/zero-horizon remains on integration/mini-horizon-v2-import, clean at the base commit. No edits were made there.
- The remote integration branch was checked through the GitHub connector and still pointed to b5a2fe601d4fdf78919c0c0efb454d1b7fddcc21 at the time of this checkpoint.
- Direct SSH access to origin from the isolated host failed with Permission denied (publickey). No remote push was attempted.
- Direct commands through the SentinelX execution path succeeded in the isolated worktree, including file creation, compilation and tests. No Fleet-specific command denial or policy result was available in this session; do not attribute the earlier restriction to a verified Fleet policy.

## 2. Lifecycle prototype implemented

New downstream-only module: integration/zero-process-lifecycle/

Files:
- include/zp_lifecycle.h
- src/zp_lifecycle.c
- tests/test_lifecycle.c
- Makefile
- README.md

Implemented behaviors:
- bounded process group (32 members) and unique generation;
- direct-child admission only;
- retained pidfd per admitted process;
- identity snapshot using /proc start-time plus PID namespace device/inode;
- stale generation and process-identity rejection;
- held Unix socketpair release-gate contract;
- two-phase callback protocol: enroll all members, then one group-arm callback;
- no release token until the complete set passes;
- post-freeze admission denial;
- fail-closed abort of all members after partial enrollment, arm or release failure;
- pidfd-based SIGTERM / bounded wait / pidfd SIGKILL shutdown path;
- no fallback signal by numeric PID.

The prototype does not spawn children and relies on a trusted launcher to create each direct child blocked behind the supplied gate. The API cannot independently prove that a child is blocked on that gate. Descendant creation after release is not monitored or prevented.

## 3. Test evidence

Environment:
- Host: era
- Kernel: Linux 7.0.0-1017-oracle, aarch64
- Native compiler: GCC 13.3.0
- Strict flags: -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE

Native command:
make clean && make test

Result: exit 0; seven scenarios passed:
1. group enrollment, stale-generation rejection and gated release;
2. post-freeze admission denial;
3. partial enrollment failure aborts all held processes before arm/release;
4. pidfd-based shutdown and wait;
5. arm-callback failure aborts held process before release;
6. process exit before freeze prevents group admission;
7. partial release failure kills already-released and still-held members.

Sanitizer command:
make CFLAGS='-std=c11 -O1 -g -Wall -Wextra -Werror -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer' test

Result: exit 0; all seven scenarios passed under AddressSanitizer and UndefinedBehaviorSanitizer.

x86-64 compile-only:
make CC=x86_64-linux-gnu-gcc all

Compiler: x86_64-linux-gnu-gcc 13.3.0
Result: compile succeeded with -Werror. The produced x86-64 binary was not executed on the AArch64 host. Build artifacts were cleaned.

Static analyzer:
cc -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -fanalyzer -I include -o /tmp/zp-lifecycle-analyzer src/zp_lifecycle.c tests/test_lifecycle.c

Result: no analyzer warnings; the resulting seven-scenario test executable passed. The analyzer first exposed a descriptor leak in the failure-test fixture; that fixture was fixed before the final clean run.

## 4. Critical production integration gaps

This prototype is NOT a production Zero protection mechanism:
- callback functions in tests are stubs; no call into arcum_seal_add_pid() or arcum_seal_arm() occurred;
- current Zero Core seal code has a single g_last_protected_pid path and freezes the PID map during arm;
- current broker startup enrolls only its own PID;
- no qualified group-capable BPF interface exists in this branch;
- gate blocking is a trusted-launcher precondition, not kernel-attested by this module;
- descendants/fork/clone after release are not contained by this prototype;
- no supervisor crash, host reboot, exec measurement, descriptor-hygiene or root-adversary qualification was performed;
- the full upstream make test-portable suite remains uncompleted on native x86-64;
- Arcum Zero T-124 remains PARTIAL; no production arming/security conclusion follows from this work.

No production arming, broker startup, service installation, host policy change, destructive BPF guest test, Mini Horizon launch or deployment was performed.

## 5. Next acceptance work

1. Review the prototype and tests for API/ownership semantics; preserve the explicit non-production boundary.
2. Define a real Zero-owned process supervisor outside the secret-bearing broker address space.
3. Design a group-capable Zero kernel admission API, including complete member set registration and arm-time treatment of every member; do not wire this prototype to the current single-last-PID behavior.
4. Define kernel-enforced fork/clone/exec and descendant policy, or prove an equivalent admission/rejection mechanism.
5. Qualify held spawn/exec, pidfd identity, PID reuse, partial startup, restart, drain, shutdown, supervisor crash and reboot.
6. Run the full Arcum Zero portable C suite on native x86-64 and review T-119 through T-124.
7. Only after those gates pass should the Mini Horizon process composition be implemented. Arcum Horizon remains external and was not imported.
