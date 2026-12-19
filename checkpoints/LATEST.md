# Zero-Horizon Checkpoint — ZH-CP-039 (fs-verity measured-exec bprm enforcement)

Date: 2026-12-19
Repository: TEST11R/zero-horizon
Worktree: /var/lib/sentinelx/zero-horizon-measured-exec-cp039
Branch: work/zh039-measured-exec-bprm
Parent: ZH-CP-038 (eafd5ba)

CP-039 adds the fifteenth retained BPF LSM link,
`bpf_lsm_bprm_check_security`, to enforce measured executable admission for
protected TASK_STORAGE tasks. Before executable inspection, the program
preserves the existing role, lifecycle, generation, policy and owner-lease
checks. It then requires the kernel fs-verity inode flag, finds an exact
device/inode entry in the frozen allow map, and compares inode size, mode and
UID with the enrolled measurement. Missing or mismatched entries fail with
`-EPERM`.

The owner-only `arcum_seal_add_measured_exec_fd()` API accepts an already-open
read-only regular executable only when it is non-empty, not set-ID and has an
fs-verity SHA-256 measurement. It rechecks the descriptor, retains a duplicate,
inserts the 72-byte measurement record, checks the map round-trip and freezes
the allow map at arm. The BPF hook does not recalculate SHA-256 at exec time:
fs-verity provides content immutability for the measured inode while the
retained descriptor prevents inode-number reuse during enrollment.

Two defects uncovered by the guest tests were fixed. First, the supervisor
role branch skipped only the diagnostic store rather than the complete
two-instruction deny macro; its branch offset and static jump verifier now
skip both instructions. Second, Linux kernel-internal `dev_t` uses
`major<<20 | minor`, whereas userspace `stat.st_dev` uses
`new_encode_dev()`. The BPF builder now performs the same conversion before
the allow-map lookup. Size, mode and kuid comparisons are BTF-offset based.
The generated bprm program needs 131 instructions, so its construction and
self-check buffers/limit are 192 rather than 128.

## Runtime evidence

Exact Oracle 7.0.0-1017 AArch64 kernel, QEMU TCG, ext4 fs-verity fixture.

Three fresh measured-exec guest boots passed:
- The registered SHA-256 fs-verity executable ran and exited with status 42.
- An unregistered fs-verity executable was denied with `EPERM`.
- An ordinary non-verity executable was denied with `EPERM`.
- Every run emitted `ZH039_MEASURED_EXEC_POSITIVE_NEGATIVE_PASS` with all
  15 BPF LSM links loaded and pinned.
- No kernel panic, BUG or workqueue warning was present.

Seven adjacent broker/owner regression boots passed with the 15-link seal:
- Three clean journal starts reached KEY_HELD and completed same-channel
  authenticated PUT/GET at generation 1.
- Three interrupted-ARMED starts required a fresh owner proof, recovered
  generation 1, advanced to generation 2, reached KEY_HELD and completed the
  same-channel PUT/GET.
- One corrupt-journal boot failed closed before listener creation and before
  the BPF links were attached.
- No kernel panic, BUG or workqueue warning was present.

## Build and regression

- AArch64 measured-exec guest, broker and owner binaries: PASS.
- `make test-portable`: PASS, including measured-exec primitive,
  supervisor-lease, durable recovery, owner-channel, RPC, link-lifetime,
  process-visibility and adversarial evidence tests.
- `python3 scripts/check-bpf-command-custody.py`: PASS, including measured
  exec, supervisor branch offset, device-number encoding vectors and 192
  instruction builder capacity checks.
- x86-64 `make BIN=bin-x86 CC=x86_64-linux-gnu-gcc all`: PASS, compile-only.
- `git diff --check`: PASS.

Evidence (compressed serial logs and input hashes):
- `zero-core/tests/results/oracle-1017-measured-exec-run-{1,2,3}.serial.log.gz`
- `zero-core/tests/results/oracle-1017-measured-exec-input-sha256.txt`
- `zero-core/tests/results/oracle-1017-cp039-broker-fresh-run-{1,2,3}.serial.log.gz`
- `zero-core/tests/results/oracle-1017-cp039-broker-interrupted-armed-run-{1,2,3}.serial.log.gz`
- `zero-core/tests/results/oracle-1017-cp039-broker-corrupt-journal-run-1.serial.log.gz`
- Corresponding `*-input-sha256.txt` files are retained beside the logs.

## Limits and remaining work

The guest explicitly enrolls its approved fixture. The production broker does
not yet populate the allow map from a signed application manifest or runtime
policy. Owner-approved executable selection and broker/runtime enrollment
wiring remain open. The BPF hook relies on fs-verity for content immutability;
it does not recalculate the SHA-256 digest during each exec.

Qualification covers ext4 fs-verity on this Oracle AArch64 kernel and the
initial user namespace only. Other filesystems, kernel versions, architectures
and UID mappings need separate qualification. This does not establish hardware
attestation, host-root or hostile-hypervisor resistance, or independent
kernel/BPF security review.

ZH-015 remains PARTIAL. No ordinary-host arming, production deployment or
push was performed. The shared integration checkout was not modified.
