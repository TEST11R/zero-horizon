# Zero-Horizon Checkpoint — ZH-CP-040 (owner-signed measured-exec manifests)

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Worktree: /var/lib/sentinelx/zero-horizon-measured-exec-cp039
Branch: work/zh040-manifest-enrollment
Parent: ZH-CP-039 (650c8fea24b225230fdc916702b3cbcc491cf497)

CP-040 connects CP-039 fs-verity bprm enforcement to owner-signed application
executable manifests. The owner CLI and production broker share the same
manifest implementation:

1. arcum_exec_manifest_create_file() creates a canonical, Ed25519-signed
   manifest from existing SHA-256 fs-verity executable measurements. It uses
   openat2 to reject symlinks/magic links in every path component and creates
   an exclusive mode-0600 output, fsyncing the file and parent directory.
2. Production broker requires --exec-manifest PATH, pins the verification
   key from the encrypted volume header, and calls
   arcum_exec_manifest_enroll() after BPF setup but before broker
   TASK_STORAGE enrollment. The helper verifies the private manifest file,
   owner signature, stable file identity, exact fs-verity digest for each
   path, and passes the same open FD to the seal enrollment callback.
3. Any missing/invalid signature, wrong owner key, digest mismatch, absent
   fs-verity, unsafe path or failed enrollment aborts production startup
   before supervisor promotion. The only manifest omission exception is
   compiled into the explicitly test-only broker e2e binary.

## Runtime evidence

Three fresh QEMU TCG boots passed on Oracle 7.0.0-1017 AArch64 with an ext4
fs-verity volume. All emitted
ZH040_SIGNED_MANIFEST_MEASURED_EXEC_PASS:
- Valid owner-signed manifest enrolled the approved executable.
- Wrong owner key, modified signature and signed digest mismatch were denied
  before the enrollment callback.
- Exclusive manifest creation refused to overwrite an existing document.
- Approved executable ran with its expected exit status.
- Unregistered fs-verity and ordinary non-verity executables were denied with
  EPERM.

Evidence:
- zero-core/tests/results/oracle-1017-cp040-measured-exec-manifest-run-{1,2,3}.serial.log.gz
- zero-core/tests/results/oracle-1017-cp040-measured-exec-manifest-input-sha256.txt

## Build and tests

- AArch64 broker, test broker, owner CLI and manifest guest build: PASS.
- Manifest parser, signature, path-resolution and CLI negative tests: PASS.
- Full AArch64 make test-portable: PASS after the preflight and error-return fix.
- x86-64 make BIN=bin-x86 CC=x86_64-linux-gnu-gcc all: PASS compile-only on final code; this is not x86-64 runtime qualification.
- Complete broker daemon + real volume-pinned owner-key + signed manifest +
  authenticated owner session guest scenario remains open; the shared
  enrollment helper itself is what the three QEMU runs qualify.

## Remaining qualification

ZH-015 remains PARTIAL. Remaining items include production TASK_STORAGE
descendant admission and one-shot spawn permits; atomic group lifecycle and
revocation/restart; remaining clone/task_free/exit/namespace/concurrency
coverage; true storage crash/power-loss qualification and trusted
anti-rollback root; complete broker-level signed-manifest startup e2e;
native x86-64 runtime and broader kernel/filesystem/UID mapping matrix;
hostile-root/hypervisor analysis; and independent kernel/BPF security review.

No ordinary-host arming, production deployment, push, or shared integration
checkout modification occurred.
