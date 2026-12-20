# CP-055 — automatic protected-group discovery and revocation

Date: 2026-12-20
Branch: work/zh050-lock-witness-authority
Parent: CP-054 / 7ace6eef914cfd36932ca9bfef2387248add95d3

## Implemented

CP-055 adds two pinned BPF task-iterator programs attached to the kernel's
bpf_iter_task BTF function:

1. **Admission-revoke pass.** It walks task_struct entries and finds TASK_STORAGE
   records matching the exact enrolled group ID, group generation and policy.
   Every matching active supervisor record is changed to the REVOKED lifecycle
   state. task_alloc already requires ACTIVE supervisor lifecycle, so later
   child admissions are denied.
2. **Group-kill pass.** It discovers matching supervisor/workload records,
   obtains a referenced task_struct with bpf_task_acquire, sends SIGKILL
   through bpf_send_signal_task, then releases the task reference. The owner
   TGID is excluded from this pass so the broker cannot kill the iterator
   executing inside itself.

The iterator programs bake the group ID, generation and policy into their
instructions; they do not accept a caller-supplied PID list. The task reference
means a recycled numeric PID cannot redirect the signal to an unrelated task.
The owner-only arcum_seal_reap_expired_group entry point enforces the exact
stored monotonic lease deadline. The immediate
arcum_seal_revoke_group_now entry point is used after authenticated LOCK or
channel close. Reaper failure goes through halt_now, which cleanses the
broker secret page and prevents a new owner session.

The seccomp BPF syscall filter now permits only BPF_MAP_LOOKUP_ELEM and
BPF_ITER_CREATE; all other BPF commands remain denied. The BPF LSM command
hook independently gates the permitted commands to the exact owner
pid_tgid. The two iterator links are pinned separately from the existing
15 LSM links. The inherited foreign-link cleanup buffers were raised from 16
to 64 entries to cover the additional iterator descriptors.

If the broker itself is the enrolled supervisor, the revoke pass marks its
supervisor record REVOKED, the kill pass excludes the broker, and the broker
retires only after the group-revoke audit. Authenticated LOCK has already
cleansed the data key and delivered the final GATED receipt before this
retirement. On lease expiry or a channel close without LOCK, the broker uses
the ordinary halt_now path so its secret page is explicitly cleansed.

## Evidence

Retained serial logs, input hash inventories and SHA-256 checksums:
zero-core/tests/results/zh055-automatic-group-teardown-20261220/final/.

Final acceptance on the Oracle Linux 7.0.0-1017 AArch64 kernel under QEMU TCG:

- BPF full-seal-init: **3/3** fresh boots.
- Two-supervisor arm-success: **3/3** fresh boots.
- Lease-expiry and automatic group teardown: **3/3** fresh boots. The guest
  verifies that reaping is denied before the deadline, the supervisor
  lifecycle-revoke pass runs, both the supervisor and a still-live workload
  receive SIGKILL, and the child subreaper waitpid-reaps both.
- Signed-manifest production broker/owner E2E: **3/3** fresh boots. Each checks
  same-channel post-LOCK PUT denial, owner-session revocation, the protected
  group-revoke audit, and broker self-retirement after LOCK.
- Native AArch64 build, portable test suite, x86-64 compile-only build,
  BPF-command-custody checker, both runner shell syntax checks and
  git diff --check: PASS.

The broker-owner guest keeps the CP-047 test-only outer
nested-KVM/Firecracker/jailer capability bypass. It still exercises the actual
in-guest broker/owner authentication, BPF/LSM policy, seccomp, key handling
and command path.

## Important limitations — ZH-015 remains PARTIAL

- The two iterator passes scan the kernel task list, so cost is O(total visible
  tasks), not O(protected-group size). The separate 64-token child budget
  does not make task discovery bounded. A dedicated bounded group index or
  equivalent is still required before calling this a bounded reaper.
- There is no in-flight task_alloc drain barrier. A fork/task-allocation
  operation that passed the ACTIVE check before the revoke pass may still be
  completing while the second iterator pass runs. This concurrency window
  needs a kernel-level admission/drain protocol and adversarial test.
- The broker verifies that SIGKILL was accepted for every matched task, but
  it does not synchronously waitpid every arbitrary descendant. The guest
  separately proves process exit/reaping for its known supervisor/workload
  pair using PR_SET_CHILD_SUBREAPER; generic production reaping remains open.
- task_free/exit, in-flight clone/fork, PID/TID reuse, namespace, thread,
  high-fan-in, simultaneous revoke/admission and task-exit races are not
  independently qualified.
- Lease renewal is not implemented; the lease remains fixed at 24 hours.
- A failed revoke halts and cleanses the broker, but external descendants
  whose signal operation failed may still need recovery handling.
- No native x86 host, normal production KVM/Firecracker/jailer,
  host/provider anti-rollback, physical power-loss, host attestation or
  independent kernel/BPF review is established by QEMU TCG.

Therefore CP-055 advances automatic discovery, lifecycle revocation and
SIGKILL delivery for matching enrolled tasks on the tested kernel. It does
not close ZH-015 or authorize production deployment.
