# CP159 read-only workload-record verifier — evidence

The binary was built from the CP159 source and executed in three separate
QEMU AArch64 guests booted with the Ubuntu 7.0.0-1017-oracle kernel copied
to /tmp/cp159-vmlinuz-7.0.0-1017-oracle. The runner used the disposable
gproc-mininit-root initramfs template and never attached destructive BPF
hooks to the live era host kernel.

Three modes were run once each:
- guardian-primary-crash-failover.serial.log.gz
- guardian-primary-crash-partial-progress.serial.log.gz
- guardian-primary-crash-inflight-progress.serial.log.gz

Each guest log contains the CP159 positive verifier marker, missing
TASK_STORAGE/dead-pidfd rejection marker, stale-generation/wrong-policy/
supervisor-role rejection marker, and the existing Guardian/reaper mode
success marker. The logs are retained compressed byte-for-byte from the
QEMU runner because original serial output uses CRLF line endings.

Build/static artifacts:
- guest-build.stdout.log and guest-build.stderr.log;
- gcc-analyzer.log and gcc-analyzer-result.txt;
- strict-object-compile.txt;
- source-and-binary-sha256.txt;
- qemu-input-sha256.txt, the runner's original input/output hashes;
- environment.txt;
- SHA256SUMS for this evidence directory.

The guest suite had one unrelated pre-existing CP081 missing-field-initializer
warning at guest-bpf-command-policy.c:1199; it did not affect the build or
the CP159 results.
