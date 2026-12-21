# CP-075 timing-hardened broker emergency-reaper rerun

Date: 2026-12-21
Result: 3/3 independent fresh AArch64 QEMU TCG boots passed.

This rerun uses the same broker emergency-reaper source and test-only fixture as the primary CP-075 evidence bundle, with test-timing hardening after one earlier stress run showed the voluntary Guardian self-exit could happen before the owner-side authenticated handshake had time to complete.

Test-only timing changes:
- Guardian fixture self-exit is delayed to 12 seconds after monitor setup.
- The owner e2e client uses a 20-second socket timeout only when the explicit held-channel test hook is active.
- The runner allows 25 seconds for the owner-held-channel marker.
- No production broker, Guardian, lease or reaper timing was changed.

All three serial logs contain:
- ZH075_OWNER_CHANNEL_HELD
- ZH075_BROKER_EMERGENCY_REAPER_PASS
- both Guardian pidfds exited; activating broker owner-thread emergency reaper
- protected-group revoke reason=both-guardians-lost matched=1 signaled=1 failed=0 self=1
- halt both-guardians-lost-emergency-reaper-complete
- key_held=0

The broker itself is the authorized supervisor (self=1), so it is not SIGKILLed by its own iterator. The reaper signals the one protected workload (matched=1, signaled=1) and the broker then retires itself through the fail-closed halt path. The guest runner independently verifies that the workload PID is absent or zombie, the broker is HALTED, and its held key has been wiped.

RUN_INPUT_SHA256.txt preserves hashes for the kernel, broker and owner e2e test binaries, AppArmor parser and per-run initramfs/serial inputs. SHA256SUMS verifies each retained raw and compressed serial log. Large generated initramfs files are not retained.

The kernel is the AArch64 guest image used by the CP-074 test fixture. This remains QEMU TCG evidence under the test-only outer-runtime packaging bypass, not native KVM/Firecracker/jailer, hardware, x86, malicious-host-root anti-rollback or production deployment qualification.
