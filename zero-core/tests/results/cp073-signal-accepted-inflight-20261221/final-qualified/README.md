# ZH-CP-073 guest evidence

Date: 2026-12-21
Mode: guardian-primary-crash-after-signal
Guest kernel: AArch64 Image, SHA-256 1f143b8a46d824071514aa8764dafcf3c9b3d5b5f9f0513918aaba5fdf74c30a
Guest test binary: arcum-bpf-command-policy-guest, SHA-256 258033078c11b28650de50187f633aa3fd0273af078760f38790ba1e231c56a7

## Scenario

This test exercises the interval between a successful
bpf_send_signal_task(SIGKILL) return and persistence of the member's
ACCEPTED progress state. A test-only HOLD value leaves the workload slot
INFLIGHT after the helper has accepted SIGKILL. The test then kills the
primary Guardian. The standby detects primary pidfd death, resumes the same
group/generation/slot and completes the protected-group revoke.

The reaper reads task_struct.flags immediately before the helper call. If
PF_EXITING is already set, it does not send a duplicate signal and records
the member as accepted. If the kernel read fails, the reaper fails closed.
On helper errors (EPERM, ESRCH, EAGAIN), acceptance requires a verified
terminal-state condition (PF_EXITING, non-zero exit_state or TASK_DEAD);
an errno by itself is never treated as proof.

## Result

3/3 independent fresh AArch64 QEMU TCG boots passed.

Every run contains:
- ZH073_SIGNAL_ACCEPTED_PROGRESS_INFLIGHT_PASS
- arcum-guardian-standby: failover revoke complete matched=2 signaled=2 failed=0
- [Arcum Zero] guest exit=0

The primary was killed with progress still INFLIGHT. The standby finished
the two protected-member teardown operations and persisted ACCEPTED.

The HOLD bit and interrupt trigger are available only to the link-test guest
harness; the production broker cannot enable the fault-injection state.

## Validation

On the same source revision:
- make all — passed
- make test-portable — passed
- python3 scripts/check-bpf-command-custody.py — passed (CP056–CP073)
- python3 -m py_compile scripts/check-bpf-command-custody.py — passed
- bash -n scripts/run-production-bpf-guest.sh — passed
- git diff --check — passed

SHA256SUMS records all raw and compressed serial logs.

## Boundaries

This is guest-mode AArch64 QEMU TCG evidence, not native-host, KVM
acceleration, Firecracker/jailer, hostile-provider-root or hardware-attestation
evidence. CP-073 closes the actual signal-accepted/ACCEPTED-persistence
interruption case. It does not close simultaneous dual-Guardian-loss teardown,
post-ARM Guardian restart/re-enrollment, production service composition,
host-root confidentiality or independent security review. No deployment or
main merge occurred.
