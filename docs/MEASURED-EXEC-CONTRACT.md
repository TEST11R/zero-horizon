# Measured executable admission contract

## Implemented primitive

The measured-exec module accepts an already-open file descriptor and returns
a record only when the object is a regular, non-empty executable, not set-ID,
and the filesystem reports an fs-verity SHA-256 digest through
FS_IOC_MEASURE_VERITY. It records device, inode, size, mode, uid and digest.
It rechecks the same descriptor and fails closed when fs-verity is absent,
unsupported, or reports another algorithm.

A caller must retain and execute the same descriptor with
execveat(fd, "", argv, envp, AT_EMPTY_PATH). Reopening a pathname after
measurement would lose the inode binding.

## Not yet production enforcement

This is not yet a production immutable-exec policy. The digest is not wired
into bpf_lsm_bprm_check_security; no kernel map currently authorizes the
measured digest at exec time. It therefore does not prevent an otherwise
permitted process from executing a different file. The module and tests are
a fail-closed measurement substrate and integration seam only.

The filesystem fs-verity trust model and kernel verifier must be qualified
on each supported filesystem/kernel combination. This does not establish a
hardware root of trust or resist a malicious hypervisor.
