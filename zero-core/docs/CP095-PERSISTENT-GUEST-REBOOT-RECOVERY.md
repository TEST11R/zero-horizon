# CP095 — persistent guest reboot and broker recovery

## Result

CP095 validates one guest-kernel reboot in the actual broker/owner production-test e2e path while retaining a persistent ext4 virtio disk across the reset. The QEMU process remains alive; the guest kernel restarts; ext4 replays its journal and is mounted by a fresh initramfs instance.

Three independent cycles pass (3/3). Each cycle uses its own 128 MiB persistent disk and contains two guest kernel boots. All three cycles verify byte-identical owner-key and encrypted-volume SHA-256 fingerprints across the reboot.

## What survives and what is rebuilt

Immediately before the first reboot, the guest records SHA-256 fingerprints for both owner private-key files and the encrypted volume. On the second boot, before the new broker starts, it verifies those exact fingerprints. Thus reuse means byte-identical material, not merely files at the same paths. The ext4 disk persists only:
- /run/arcum/seal-recovery.log;
- /arcum/owner (the disposable test Ed25519/X25519 owner key pair);
- /vol/arcum.vol (the encrypted test volume).

At each kernel boot, the initramfs clears every other /run/arcum entry, including sockets, state, broker identity/measurement files, PID, locks, previous daemon log and Guardian handoff artifacts. The new kernel starts with fresh BPF maps/links and fresh processes.

## Boot 1

The owner authenticates to the broker; the broker loads 18 BPF hooks, registers two Guardians, receives both attach acknowledgements and arms generation 1. The two Guardians then self-exit under the test-only dual-loss trigger. The broker owner-thread emergency reaper:
- records GUARDIAN_LOST state 5, generation 1, sequence 4;
- fsyncs and verifies the durable journal readback;
- revokes its protected workload and halts with key_held=0.

The guest syncs the disk and calls reboot -f. The same QEMU process resets and boots the Linux kernel again with the same virtio disk.

## Boot 2

The fresh kernel mounts the same disk. The initramfs reuses the exact original owner key pair and encrypted volume. It does not reuse process IDs, Guardian tasks, BPF state, links or sockets.

The broker reads the persisted terminal journal:
state 5, generation 1, sequence 4; owner proof required. It loads 18 new BPF hooks, registers fresh primary and standby Guardians in generation 2, verifies their attachment, and refuses to arm until the owner supplies fresh proof using the persisted owner key. After proof:
- interrupted generation 1 is closed;
- generation 2 is prepared;
- owner lease is authorized for generation 2;
- BPF/AppArmor/Landlock/seccomp arm;
- the journal reaches ARMED generation 2, sequence 8 with fsync/readback verification.

The owner channel then closes and the second-boot broker/Guardians retire cleanly.

## Acceptance

Three independent persistent disks passed. For every run:
- one CP095_PERSISTENT_GUEST_BOOT=1 and one =2;
- guest serial confirms reboot: Restarting system;
- state 5 / generation 1 / sequence 4 journal persisted before reset;
- same owner keys and encrypted volume reused after reset;
- 18 BPF links freshly loaded on each kernel boot;
- Guardian slots 1 and 2 registered freshly on each boot;
- fresh owner proof accepted for generation rollover;
- generation 2 / sequence 8 ARMED with verified readback;
- CP095_PERSISTED_JOURNAL_RECOVERED_AFTER_KERNEL_REBOOT emitted;
- ext4 filesystem is clean after guest shutdown.

Full Zero Core/portable tests, native lifecycle suite (13 scenarios) plus 10 repeats, exact BPF UAPI enum, production source-custody and Mini Horizon full CI passed. The existing Mini Horizon recovered-client-process fixture remains ignored by its explicit checked-in contract.

Evidence:
zero-core/tests/results/cp095-persistent-guest-reboot-recovery-20261222/

Persistent ext4 disk images are not committed because they contain test owner key material and the encrypted volume. Only their SHA256 values are retained.

## Boundary

This validates guest-kernel reboot recovery under QEMU TCG. It is stronger than a new-process test against a pre-seeded journal because the same QEMU machine and persistent virtual block device are reused through the guest reboot. It does not simulate physical server power removal, host reboot, controller cache loss, provider snapshot rollback or hostile-host anti-rollback.

The connected era host is AArch64 and has no /dev/kvm, /dev/tpm0 or /dev/tpmrm0. Native KVM and TPM-backed monotonic anti-rollback cannot be qualified here. The broker e2e path explicitly uses ARCUM_TEST_HOOKS and bypasses nested KVM/Firecracker/jailer and the fs-verity measured-exec fixture; this is not a production deployment test.

Physical power-loss tests, hardware monotonic anti-rollback, native virtualization/jailer qualification, independent kernel/BPF/LSM review, production Zero/Mini Horizon app composition, canonical SSDB/Auth/AMF integration, Terminal V4 live pilot, signed release and operations remain open. ZH-015 and the overall Zero Horizon release remain PARTIAL.
