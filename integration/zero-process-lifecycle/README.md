# Zero protected-process lifecycle prototype

Status: prototype, non-production, not wired to Arcum Zero arming.

This is the missing lifecycle slice before Mini Horizon runtime composition.
It is isolated under integration/ and does not modify imported upstream Zero
Core files.

## Implemented

- Single process-group generation with a bounded 32-member admission set.
- Direct-child admission while each child is held behind a private Unix socketpair gate.
- Retained Linux pidfd handles, plus /proc start-time and PID-namespace
  device/inode snapshots to detect stale identity and PID reuse.
- Two-phase admission: enroll every member, then call one group-arm callback.
- No child receives a release byte until all enrollments and the arm callback pass.
- Post-freeze admission is rejected.
- Any enrollment, identity or release failure latches FAILED_CLOSED and terminates
  the held group through pidfds. There is no kill(pid) fallback.
- Shutdown closes unreleased gates, sends SIGTERM to active members, waits,
  then sends pidfd SIGKILL after the grace window.

## Gate contract

The launcher must create every direct child behind a private Unix socketpair gate before
calling zp_group_admit_held(). The child blocks reading exactly one byte. It
must exit on EOF or any byte other than ZP_RELEASE_BYTE. The parent transfers
the write descriptor to the group. The module does not spawn or exec workloads.
The C API verifies direct-child ownership and pins that process with a pidfd,
but it cannot independently prove that the child is blocked on the supplied
gate. That remains a trusted-launcher precondition and a qualification gap.

## Security boundary and open gaps

This is a process-lifecycle state machine and test seam, not a Zero security
mechanism. Test callbacks are stubs; they do not call production BPF LSM code.

The current zero-core/src/seal.c and zero-core/src/broker.c interface is not
qualified for multi-process group admission:

- arcum_seal_add_pid() updates the PID map but also sets one
  g_last_protected_pid.
- arcum_seal_arm() uses that one last PID in arm-time checks and exclusions.
- The PID map is frozen during arm; no qualified post-arm admission exists.
- Descendant creation after freeze is not monitored or dynamically admitted.
- The production broker enrolls only getpid() and arms itself.
- Do not call a fork-based launcher from the secret-bearing broker address
  space; a fork child could inherit process state and sensitive mappings.

Production integration still needs a reviewed supervisor outside the broker,
a genuinely group-capable Zero kernel interface, controlled spawn/exec and
descriptor hygiene, descendant policy/enforcement, crash/reboot handling,
and root-adversary tests. No Mini Horizon process launched using this prototype
may be described as protected.

## Build

Requires Linux pidfd_open and pidfd_send_signal support:

    make test

Tests use disposable held child fixtures and pidfds only. They do not load BPF,
arm Zero, change host policy, start services, or launch Mini Horizon/provider code.
