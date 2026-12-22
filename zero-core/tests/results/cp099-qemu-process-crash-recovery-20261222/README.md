# CP099 — persistent-journal recovery after abrupt QEMU-process termination

**Result: PASS, 3/3 independent persistent-disk recovery cycles.**

Each cycle uses a fresh 128 MiB ext4 virtio disk. The first AArch64 guest boots under QEMU TCG, generates the disposable owner keypair and encrypted volume, authenticates the owner, loads 18 BPF hooks, registers and attaches both Guardians, arms generation 1, and then loses both Guardians. The broker emergency reaper writes `GUARDIAN_LOST` state 5 / generation 1 / sequence 4 and verifies the journal readback. The guest then writes and fsyncs SHA-256 fingerprints for both owner private-key files and the encrypted volume, calls `sync`, emits `CP099_DURABLE_CUT_POINT_READY`, and waits without issuing further disk writes.

The host observes the serial marker and sends SIGKILL to the first QEMU process. All three host kill results are exit 137. A new QEMU process is then started with the same kernel, initramfs and exact same persistent disk image. The second guest boot increments the durable boot counter, runs ext4 journal recovery, verifies the original private keys and encrypted volume are byte-identical, rebuilds its BPF and Guardian state, detects the persisted terminal journal, requires fresh owner proof, closes generation 1, and durably arms generation 2 / sequence 8.

## Acceptance

For each of three fresh disks:
- exactly one `CP099_PERSISTENT_GUEST_BOOT=1` and one `=2`;
- first QEMU reached the post-fsync cut point;
- host killed the first QEMU process, exit 137;
- no guest kernel `Restarting system` event occurred between boots;
- the second kernel reports `EXT4-fs (vda): recovery complete`;
- owner Ed25519/X25519 private keys and encrypted volume pass SHA-256 byte-identity checks before second broker start;
- second broker reads `state=5 generation=1 sequence=4` and requires fresh owner proof;
- 18 fresh BPF hooks and Guardian slots 1 and 2 are registered on both boots;
- fresh owner proof closes generation 1 and `ARMED generation=2 sequence=8 readback=verified` is observed;
- `CP099_PERSISTED_JOURNAL_RECOVERED_AFTER_QEMU_PROCESS_CRASH` appears.

A combined independent scan passed these assertions for all three transcripts. Per-run compressed logs, QEMU kill result markers, input/disk hashes and source hashes are retained here. Disk images are not committed because they contain disposable owner private keys and encrypted test data.

## Scope and limitations

This is an abrupt QEMU-process crash/restart test, not physical host power loss. The host OS, host kernel and host page cache remain alive; this does not test controller write-cache loss, electrical power removal, server reboot, provider snapshots, or a malicious host restoring an old disk image. It is QEMU TCG and uses the existing test-only outer-runtime bypass and fault injection; it is not native KVM/Firecracker/jailer or a production deployment. It does not create a hardware-backed anti-rollback floor. ZH-015 and overall Zero Horizon remain PARTIAL.
