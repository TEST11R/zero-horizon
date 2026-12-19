# Zero-Horizon Checkpoint — ZH-CP-031

**Date:** 2026-12-19
**Repository:** TEST11R/zero-horizon
**Isolated worktree:** `/var/lib/sentinelx/zero-horizon-dot-lifecycle-b5a2fe6`
**Branch:** `work/zero-lifecycle-b5a2fe6`
**Parent checkpoint:** ZH-CP-030
**Scope:** AArch64 full `arcum_seal_arm()` path, remote foreign BPF-link FD revocation, pidfd/signal blindfold and post-arm owner/non-owner custody.

## Changes

- Added AArch64 `PTRACE_GETREGSET`/`PTRACE_SETREGSET` support using `NT_PRSTATUS` and `struct user_pt_regs`.
- Added an AArch64 `svc #0; brk #0` remote syscall trampoline for closing foreign BPF-link FDs and injecting `prctl()` operations.
- Remote blindfold injection sets `PR_SET_NO_NEW_PRIVS` and then `PR_SET_SECCOMP`.
- Added the AArch64 seccomp filter for `pidfd_open` (434), `pidfd_getfd` (438), `kill` (129), `tkill` (130), `tgkill` (131), and `pidfd_send_signal` (424). pidfd access and signal-0 probes return ESRCH.
- Foreign BPF-link discovery accepts both `anon_inode:bpf_link` and `anon_inode:bpf-link` spellings.
- Replaced the generic task-kill guard with a dedicated production policy: only the exact owner thread may send SIGTERM or SIGKILL to protected workers. Non-owner signals and other owner signals are denied.
- Added a reproducible guest runner: `zero-core/scripts/run-production-bpf-guest.sh`.

## Full-arm runtime evidence

Exact Canonical Oracle `7.0.0-1017.21~24.04.1` AArch64 kernel; QEMU 8.2.2 TCG, `virt`/GICv3, 2 vCPUs, 1 GiB RAM. Three fresh boots passed.

Each run:

1. Passed production `arcum_seal_selfcheck()` and loaded/pinned all 13 production BPF LSM links.
2. Created a protected worker and a separate unprotected foreign holder before arm. The foreign holder inherited all 13 production BPF link FDs and a data-map FD.
3. `arcum_seal_arm()` remotely closed all 13 foreign link FDs and blindfolded three existing tasks.
4. Froze map state and published `sealed=1`.
5. Denied `pidfd_open`, `pidfd_getfd` (including through a pidfd opened before arm), and `kill(pid,0)` with ESRCH.
6. Denied the foreign holder's valid BPF map create/lookup and object pin/get calls with EPERM, despite its pre-existing map FD. Owner map lookup, object get and map create remained allowed.
7. Denied non-owner SIGTERM and owner SIGUSR1. Exact owner-thread SIGTERM and SIGKILL were allowed, and the protected worker was successfully shut down.

All three boots passed `ZH031_AARCH64_FULL_ARM_PASS`; no kernel panic, BUG or workqueue warning. Compressed serial evidence is in `zero-core/tests/results/oracle-1017-aarch64-full-arm-run-{1,2,3}.serial.log.gz`. Full details and hashes are in ZH-T050.

## Build/regression status

- Native AArch64 `make all`: PASS.
- Native AArch64 `make test-portable`: PASS.
- `make CC=x86_64-linux-gnu-gcc all`: PASS, compile-only; no x86 runtime was executed.
- Final AArch64 `make all`, `make test-portable` and x86-64 cross-build all completed with zero compiler warnings after cleanup.
- Source checker and runner shell syntax: PASS.
- Build warning cleanup: guarded duplicate `_GNU_SOURCE` definitions, checked four previously ignored guest pipe writes, and enlarged Landlock test path buffers.

## Remaining limits

ZH-015 remains PARTIAL. The guest pilot does not prove resistance to a malicious provider hypervisor, kernel exploit or every possible in-guest root interface. Authenticated supervisor identity and owner-thread lifecycle, complete multi-member group admission/commit/revoke/restart, measured immutable exec, remaining task/clone/namespace paths, crash/reboot recovery and independent security review remain open. Protected Mini Horizon launch remains blocked. No ordinary-host BPF program was loaded or armed, and no deployment or push was performed.
