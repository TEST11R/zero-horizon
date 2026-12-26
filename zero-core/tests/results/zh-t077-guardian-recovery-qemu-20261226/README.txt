ZH-T077 Guardian recovery qualification — AArch64 QEMU TCG
Date: 2026-12-26 IST
Kernel: Oracle 7.0.0-1017 AArch64; kernel SHA256 recorded in input-sha256.txt.
Runner: zero-core/scripts/run-production-bpf-guest.sh
Runs: 5 Guardian recovery modes x 3 fresh disposable QEMU boots = 15/15. The full matrix was rerun after both the slot-capture fix and CP081 explicit-unused-FD initializer cleanup; final source and binary hashes are in input-sha256.txt.

Modes and required markers:
- primary-crash-after-signal: ZH073_SIGNAL_ACCEPTED_PROGRESS_INFLIGHT_PASS (3/3)
- primary-crash-inflight-progress: ZH067_STANDBY_RESUMED_INFLIGHT_LIVE_PASS (3/3)
- primary-crash-inflight-exiting-progress: ZH067_STANDBY_SKIPPED_REAPED_INFLIGHT_PASS (3/3)
- standby-crash-primary-active: ZH068_PRIMARY_SURVIVED_STANDBY_CRASH_PASS (3/3)
- both-crash-expiry-failclosed: ZH069_DUAL_GUARDIAN_LOSS_LEASE_FAIL_CLOSED_PASS (3/3)

A test-harness defect was found in the exiting-progress mode: it looked up the
workload inventory slot after task_free had correctly removed the identity.
The test now captures the slot before exit and seeds the fixed progress array
by that captured slot after auto-reap. Production enforcement code was not
changed for this fix. The corrected mode passes 3/3.

Every retained serial log was checked for its expected marker and absence of
Kernel panic/BUG/workqueue-warning signatures. This is QEMU TCG evidence only;
it is not native KVM, physical hardware, TPM anti-rollback or independent
security review. The test suite emitted one pre-existing missing-field
initializer compiler warning in CP081 test code; build and QEMU runs passed.
