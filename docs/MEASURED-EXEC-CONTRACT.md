# Measured executable admission contract

## Enrollment

The measured-exec primitive accepts an already-open read-only file descriptor
only when the object is a regular, non-empty executable, not set-ID, and the
filesystem reports an fs-verity SHA-256 digest through
`FS_IOC_MEASURE_VERITY`. It records the version, algorithm, device, inode,
size, mode, uid and digest. It rechecks the same descriptor before accepting
the measurement, failing closed when fs-verity is absent, unsupported, or
reports another algorithm.

The seal owner calls `arcum_seal_add_measured_exec_fd()` before protected-task
enrollment or arming. The API checks owner-thread identity, requires `O_RDONLY`, duplicates
and retains the descriptor, inserts the exact measurement in a bounded BPF
hash map, verifies the map round-trip and freezes the map before publishing
the sealed state. Keeping the inode referenced prevents an unlinked inode
number from being recycled while the admission record is live.

## Exec-time enforcement

The production `bpf_lsm_bprm_check_security` hook applies only to tasks
already enrolled in the protected TASK_STORAGE domain. It validates the
supervisor/workload role, active lifecycle, group generation/policy and
owner-lease cookie before examining the executable.

The hook resolves `linux_binprm->file->f_inode`, requires the kernel
`S_VERITY` inode flag, and looks up the frozen allow map by superblock device
and inode. The kernel's internal `dev_t` layout uses a 20-bit minor field;
the BPF program converts it to the userspace `new_encode_dev()` layout before
the map lookup. This is necessary because `stat.st_dev` and
`super_block.s_dev` represent the same device with different bit layouts.

After a map hit, BPF also compares inode size, mode and kuid value against the
measurement record. A miss or any mismatch returns `-EPERM`. Untracked tasks
and pre-seal startup execs preserve the existing behavior.

The BPF hook does not recalculate SHA-256 at every exec. The SHA-256 fs-verity
digest is obtained and stored during enrollment; fs-verity then protects the
content of that referenced inode against modification, while the retained
descriptor and device/inode key bind exec admission to that same object.
This is not a hardware root of trust and does not defend against a malicious
kernel or hypervisor.

## Qualification boundary

The disposable guest fixture exercises one approved SHA-256 fs-verity
executable, an unregistered fs-verity executable, and an ordinary
non-verity executable. The approved file must execute and return its expected
exit status; both negative cases must fail with `EPERM`. The runner performs
fresh Oracle AArch64 QEMU boots and records input and serial-log hashes.

The currently qualified filesystem/kernel combination is ext4 fs-verity on
the Oracle 7.0.0-1017 AArch64 guest used by this test. Other kernels,
filesystems, user-namespace mappings and architectures require separate
qualification. In particular, the UID comparison relies on the tested
initial-user-namespace identity mapping.
