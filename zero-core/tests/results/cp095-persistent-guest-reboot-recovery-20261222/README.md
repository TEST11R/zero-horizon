# CP095 — persistent guest reboot and broker recovery

Date: 2026-12-22
Branch: work/cp095-persistent-guest-reboot-recovery-20261222
Base: CP094

## Scenario

CP095 runs the actual broker/owner dual-Guardian-loss scenario in one
QEMU TCG process with a persistent ext4 virtio block device. The kernel is
Linux 7.0.0-1017-oracle (AArch64).

The initramfs creates fresh volatile process state on every kernel boot. Only
these items are bind-mounted from the persistent ext4 disk:
- /run/arcum/seal-recovery.log (the terminal journal survives; other
  runtime files such as sockets, state, broker identities, PIDs and daemon logs
  are removed/recreated);
- /arcum/owner (the original Ed25519/X25519 owner keys);
- /vol (the original encrypted arcum.vol).

On boot 1, the real production-test broker starts with fresh state, initializes
the BPF LSM/18 hooks, enrolls both Guardians, accepts owner authentication,
arms generation 1, then both Guardians are lost. The broker owner-thread
emergency reaper durably writes GUARDIAN_LOST state 5, generation 1,
sequence 4, fsync/readback verified, and reaps the protected workload. The
initramfs syncs the disk and calls reboot -f, causing the QEMU machine to
restart the guest kernel while retaining the same virtio disk.

On boot 2, a fresh kernel starts with no prior BPF maps, pinned links, Guardian
tasks, sockets or in-memory keys. It mounts the same disk, reuses the exact
owner key pair and encrypted volume, reads the persisted terminal journal,
and requires fresh owner proof before it closes generation 1 and prepares
generation 2. The new broker loads 18 BPF hooks again, registers a fresh
primary and standby Guardian pair in generation 2, arms, and fsync/readback
verifies ARMED generation 2, sequence 8. The owner channel then closes and
the broker/Guardians retire cleanly.

## Acceptance — three independent persistent disks, six guest kernel boots

All 3/3 QEMU TCG cycles passed. Each cycle contains:
- exactly one CP095_PERSISTENT_GUEST_BOOT=1 and one =2;
- durable GUARDIAN_LOST journal generation 1/sequence 4 before reboot;
- a kernel reboot in the same QEMU instance;
- reuse of the original owner public/private key material and encrypted volume;
- fresh kernel BPF initialization (18 hooks on each boot);
- fresh primary and standby Guardian registrations on each boot;
- second boot detects state=5 generation=1 sequence=4;
- fresh owner proof accepted; generation 1 closed and generation 2 prepared;
- generation 2/sequence 8 reaches ARMED with fsync/readback verification;
- CP095_PERSISTED_JOURNAL_RECOVERED_AFTER_KERNEL_REBOOT.

All three persistent filesystems report clean after guest shutdown. Disk image
hashes are retained in persistent-disk-sha256.txt; the disk images themselves
are deliberately not copied because they contain private owner keys and the
encrypted volume. The three initramfs images, serial captures and normalized
logs are retained.

## Smoke test

A separate minimal QEMU smoke test also demonstrated one QEMU process rebooting
the same guest kernel against an ext4 virtio disk: boot 1 wrote counter 1,
rebooted, boot 2 mounted the same disk and read counter 2. Its compressed serial
capture is included.

## Regression and boundary

This checkpoint qualifies a real guest kernel reboot and persistent ext4 journal
recovery under QEMU TCG software emulation. It does not simulate physical power
removal, host reset, storage-controller cache loss, provider snapshot rollback,
or malicious-host anti-rollback. The connected era host has no /dev/kvm,
/dev/tpm0 or /dev/tpmrm0; native KVM and hardware TPM monotonic counters
cannot be qualified here.

The broker test is the checked-in ARCUM_TEST_HOOKS production-test e2e path;
it explicitly bypasses nested KVM/Firecracker/jailer and the fs-verity measured
execution fixture. This is not production deployment qualification. A native
hardware/TPM-backed anti-rollback authority, physical power-loss validation,
independent kernel/BPF/LSM review, production Zero/Mini Horizon app composition,
canonical SSDB/Auth/AMF integration, Terminal V4 pilot and signed operational
release remain open. ZH-015 and overall Zero Horizon remain PARTIAL.
