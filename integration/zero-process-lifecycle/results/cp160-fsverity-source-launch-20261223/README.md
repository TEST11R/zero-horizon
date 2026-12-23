# CP160 evidence bundle — FS-verity direct-source launch

Environment:
- Host: era; Linux 7.0.0-1017-oracle; AArch64; GCC 13.3.0; Landlock ABI 8.
- Positive filesystem: 128 MiB ext4 image formatted with -O verity and
  mounted at /mnt/cp160-fsverity-test.
- FS-verity: CONFIG_FS_VERITY=y; SHA-256; 4096-byte Merkle block size.

Results:
- strict-positive-fsverity.log: 21/21 lifecycle scenarios pass, including a
  positive measured-source execution, wrong-digest rejection and unmeasured
  no-fallback rejection.
- repeat-1.log through repeat-10.log and repeat-summary.log: 10/10 complete
  positive-suite repeat runs pass.
- strict-default-no-fixture.log: default suite passes and reports the optional
  positive FS-verity fixture as SKIP when no path is supplied.
- gcc-analyzer.log and gcc-analyzer-result.txt: no diagnostics.
- asan-ubsan-build.log and asan-ubsan-run.log: applicable scenarios pass
  under the CP152 compatibility build.
- production-aarch64-compile.log: production-style object compile passes.
- x86_64-cross-compile.log: x86-64 cross-build passes; binary not executed.
- environment.txt and source-sha256.txt: environment and source hashes.
- verity-fixture.txt: exact ext4 feature, FS-verity config, inode identity and
  measured SHA-256 digest used by the positive fixture.
- SHA256SUMS: checksums for every retained evidence file.

The positive fixture digest was measured directly for test plumbing. It was
not owner-signed. Production still needs the signed manifest -> Zero Core
measured-exec enrollment -> kernel bprm enforcement path and kernel-first
spawn sequencing. No production Zero service or BPF policy changed.
