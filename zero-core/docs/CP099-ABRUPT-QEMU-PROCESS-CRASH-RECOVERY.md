# CP099 — persistent journal recovery after abrupt QEMU-process termination

- Date: 2026-12-22
- Branch: `work/cp096-full-lock-receipt-prefix-e2e-20261222`
- Status: VALIDATED for abrupt QEMU-process death followed by fresh-QEMU recovery from the same persistent ext4 virtio disk, AArch64 QEMU TCG only.

CP095 demonstrated recovery across a guest-kernel reboot in one running QEMU process. CP099 adds a distinct failure boundary: the host kills the entire QEMU process after the guest has durably recorded terminal Guardian-loss state, then creates a new QEMU process with the exact same persistent disk image.

## Execution

Each of three independent cycles uses a fresh 128 MiB ext4 virtio disk.

1. The first guest boots under QEMU TCG, creates disposable owner keys and an encrypted volume, authenticates the owner, loads 18 BPF hooks, registers and attaches both Guardians, and arms generation 1.
2. The test-only dual-Guardian-loss trigger terminates both Guardians. The broker emergency reaper writes `GUARDIAN_LOST` state 5 / generation 1 / sequence 4 and verifies the journal readback.
3. The guest computes SHA-256 fingerprints of both owner private-key files and the encrypted volume, runs `sync`, emits `CP099_DURABLE_CUT_POINT_READY`, and waits without issuing further disk writes.
4. The host waits for that serial marker, sends `SIGKILL` to the first QEMU process, and observes exit status 137. No guest `reboot -f` or guest kernel `Restarting system` occurs.
5. A new QEMU process boots with the same kernel/initramfs and the same persistent disk image. ext4 reports `recovery complete`; the initramfs verifies the original owner private keys and encrypted volume byte-for-byte before starting the broker.
6. The fresh broker reconstructs new volatile BPF and Guardian state, detects state 5 / generation 1 / sequence 4, requires fresh owner proof, closes generation 1, and durably arms generation 2 / sequence 8.

## Acceptance

- Three independent persistent-disk cycles passed (3/3).
- Each first QEMU process was killed by the host with exit status 137 after the durable cut-point marker.
- Each second QEMU process mounted the same disk and reported ext4 journal recovery.
- All owner-key and encrypted-volume fingerprints matched across the process crash.
- Each recovery broker loaded 18 fresh BPF links and registered fresh Guardian slots 1 and 2.
- Each recovery detected terminal journal state 5 / generation 1 / sequence 4 and required fresh owner proof.
- Each recovery closed generation 1 and verified `ARMED generation=2 sequence=8` by readback.
- A combined independent scan rechecked all three transcripts and required absence of the graceful guest-reboot marker.
- The prior CP095 guest-kernel reboot mode was rerun after the shared runner readiness change and passed 1/1.
- Static source-custody and shell syntax checks passed; evidence hashes validate in `zero-core/tests/results/cp099-qemu-process-crash-recovery-20261222/`.

## Runner correction

The shared owner-channel readiness loop previously used `kill -0` to test an owner client that had entered the intentional signal-0 blindfold. That check could falsely treat the blindfolded client as dead. Readiness now depends on the explicit `ZH075_OWNER_CHANNEL_HELD` marker with a bounded timeout; it no longer relies on a signal-0 probe. The source-custody checker enforces this rule.

## Boundary

This is an abrupt QEMU-process crash/restart experiment, not physical host power loss. The host OS, host kernel and host page cache remain alive. It does not test a host reboot, electrical power removal, storage-controller write-cache loss, provider snapshot rollback, hostile-provider anti-rollback, or a hardware monotonic trust anchor. It is QEMU TCG and retains the existing test-only outer-runtime bypass/fault injection; it is not native KVM/Firecracker/jailer or a production deployment test. The available host has no `/dev/kvm` or TPM device. ZH-015 and overall Zero Horizon remain PARTIAL.
