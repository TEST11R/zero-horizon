# CP118 evidence — nonce journal anchored runtime directory

- **Date:** 2026-12-22
- **Status:** VALIDATED — integrity and fault tests 3/3; both ASan+UBSan binaries pass.
- **Change:** one validated runtime dirfd is used for openat journal access and parent-directory fsync.
- **Directory requirements:** real directory, owner equals effective service UID, no group/world permission bits, no symlink final component.
- **Negative controls:** 0755 runtime directory rejected by read and append; symlinked runtime directory rejected by read and append.
- **Regression coverage retained:** FIFO nonblocking rejection; 16 process writers; file/directory fsync faults; process-crash cutpoints; all 64 short-write prefixes; 8 MiB capacity edge; malformed digest lengths; file corruption, hardlink, symlink and mode rejection.
- **Verdict:** PASS for the local path-consistency and runtime-directory checks.
- **Boundary:** no hostile host-root, physical power-loss, controller-cache-loss or provider/hardware anti-rollback claim.

See matrix.txt, repeated-test.log, sanitizer.log, source-sha256.txt, SHA256SUMS and full-regression logs under regressions/.
