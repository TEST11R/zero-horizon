# CP160 — FS-verity measured-source execution path

Date: 2026-12-23
Status: VALIDATED for the isolated userspace lifecycle prototype on era
Branch: work/cp096-full-lock-receipt-prefix-e2e-20261222
Host: era, Linux 7.0.0-1017-oracle, AArch64, GCC 13.3.0
Landlock ABI: 8

## Implementation

Adds a distinct `zp_group_spawn_measured_exec_held()` API. It does not change
the default `zp_group_spawn_exec_held()` sealed-memfd prototype path.

The measured variant:
1. requires an absolute path and a nonzero expected 32-byte SHA-256 digest;
2. opens the original source read-only with openat2() and
   RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
3. requires a regular, executable, non-set-ID ELF64 image for the host
   architecture;
4. calls FS_IOC_MEASURE_VERITY and requires FS_VERITY_HASH_ALG_SHA256;
5. compares the measured digest with the caller-supplied expected digest;
6. verifies source stat identity is unchanged around the measurement; and
7. returns the original source FD for execveat(AT_EMPTY_PATH), with no copy to
   memfd and no unmeasured fallback.

The member reference now includes an integrity-mode tag. Measured-source
references include the 32-byte FS-verity SHA-256 digest; sealed-snapshot
references keep the sealed-snapshot tag and a zero digest. Reference
validation compares the integrity mode and digest as well as the existing
process and executable identity fields.

## Landlock compatibility

The measured-source child does not receive broad EXECUTE access on
/proc/self. Its bootstrap opens the exact `/proc/self/fd/N` alias as O_PATH,
checks that its device/inode match the retained executable FD, and grants
READ_FILE | EXECUTE only to that exact inode. The sealed-memfd path retains
the earlier /proc/self EXECUTE compatibility rule.

This exact-file rule was exercised on the test ext4 FS-verity volume; the
measured-source workload executed through the actual held-child launcher and
Landlock policy.

## Tests

The new negative test copies the normal test ELF to the host's non-FS-verity
filesystem and calls the measured API. The ioctl returns EOPNOTSUPP on the
tested host; the spawn is rejected before fork, group member count stays
zero, and no marker appears. A zero expected digest is rejected with
EKEYREJECTED.

For the positive test, a temporary 128 MiB ext4 image was formatted with
`mkfs.ext4 -O verity`, mounted at /mnt/cp160-fsverity-test, and a test ELF
was enabled with FS_IOC_ENABLE_VERITY using SHA-256 and a 4096-byte Merkle
block size. The measured test then proves:
- a deliberately altered expected digest is rejected with EKEYREJECTED
  before fork;
- the correct measured digest spawns the original source FD behind the
  shared commit gate;
- the workload does not execute before release;
- after release it runs and writes its marker;
- the member reference records the FS-verity integrity mode and digest; and
- an altered digest in a copied process reference is rejected with ESTALE.

The positive fixture's digest is obtained directly with FS_IOC_MEASURE_VERITY
for plumbing coverage. This test does not sign or validate an owner manifest.

## Verification on era

- Strict lifecycle suite with positive FS-verity fixture: 21/21 PASS.
- Ten complete positive-suite repeat runs: 10/10 PASS.
- Default no-fixture suite: PASS; optional positive fixture reports SKIP.
- GCC 13.3.0 -fanalyzer: no diagnostics.
- ASan + UBSan with leak detection: PASS for the applicable scenarios; the
  CP152 compatibility build omits the no-descendant seccomp entries/test.
- Production-style AArch64 object compile with `-Wall -Wextra -Werror`: PASS.
- x86-64 cross-build with `-Wall -Wextra -Werror`: PASS; not executed on
  native x86 hardware.
- `git diff --check`: PASS.
- Evidence and SHA256SUMS:
  `integration/zero-process-lifecycle/results/cp160-fsverity-source-launch-20261223/`.

## Security boundary and remaining production work

The expected digest argument is a trust input. This API measures the file and
compares it; it does not validate an owner Ed25519 signature itself. The
production caller must obtain the digest from the owner-signed app manifest,
ensure Zero Core has enrolled the exact same device/inode/digest in its
measured-exec allow map before ARM, and let the kernel BPF bprm hook make the
final authorization decision. If the file is not in the kernel allow map,
the kernel should reject exec.

The lifecycle prototype still uses its userspace preparation/enroll/arm
callbacks and forks children before those callbacks. Zero Core's production
task_alloc hook instead creates child TASK_STORAGE records during fork from
an already-authorized/armed supervisor. CP159 supplies a read-only verifier
for those kernel-created records, but CP160 does not wire the two orderings
together. The kernel-first production sequence remains open.

No Zero Core BPF source, map, link, broker service, live supervisor or
production policy was changed. FS-verity was qualified only on a temporary
ext4 test volume on the AArch64 era host. Native KVM/Firecracker/TPM,
power-loss/provider rollback, independent security review, live SSDB GRID /
Arcum Auth / AMF integration, Terminal V4 pilot, and signed release/upgrade/
rollback remain open. Overall Zero Horizon remains PARTIAL.
