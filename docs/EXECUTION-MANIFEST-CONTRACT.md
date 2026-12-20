# Owner-signed measured-executable manifest

## Purpose

CP-039 added kernel-side fs-verity executable enforcement and the
owner-only arcum_seal_add_measured_exec_fd() enrollment primitive. CP-040
connects that primitive to an owner-signed application executable manifest.
A production broker must not silently run with an empty measured-executable
allow map.

## Canonical signed document

The UTF-8/ASCII document is a canonical, line-oriented byte sequence. The
signature covers the exact bytes of the body, including each terminating LF:

    arcum-zero-exec-manifest-v1
    count=N
    entry=<64 lowercase SHA-256 hex>:<lowercase hex absolute path>

There is exactly one entry= line per count. The final line is:

    signature=<128 lowercase Ed25519 signature hex>

The signature line is not part of the signed body. CR, NUL, uppercase hex,
noncanonical counts, duplicate paths, extra lines, and paths containing
empty, . or .. components are rejected. The manifest is bounded to 32
entries and 32 KiB; an executable path is bounded to 512 bytes.

Each executable digest is the SHA-256 fs-verity measurement, not an ordinary
file hash. The owner CLI arcum-owner manifest-create --owner DIR --output
FILE --exec ABSOLUTE_PATH ... opens every entry read-only and refuses to
create a document unless every file is a regular, non-empty, executable,
non-set-ID fs-verity file with a SHA-256 digest. The document is created
exclusively with mode 0600, fsyncs both the file and its containing directory,
and is never silently overwritten. Executable path resolution uses openat2
with RESOLVE_NO_SYMLINKS and RESOLVE_NO_MAGICLINKS; symlinked directory
components and procfs magic links are rejected.

## Broker enrollment

Production startup requires --exec-manifest PATH. The broker checks the
manifest file as a bounded regular non-symlink file with a single link and
private permissions, then verifies the Ed25519 signature against the owner
public key pinned in the volume header. For each signed path it uses openat2 with RESOLVE_NO_SYMLINKS and
RESOLVE_NO_MAGICLINKS to open the absolute path without following symlinks
in any component, obtains the kernel fs-verity measurement, and compares the
full SHA-256 digest to the signed entry. Only then does it call
arcum_seal_add_measured_exec_fd() using that exact open descriptor.

Enrollment happens after BPF links are initialized but before the broker PID
is enrolled into TASK_STORAGE. This ordering is required: the existing seal
API closes executable enrollment once protected group membership or a
supervisor authorization exists. The allow map is frozen with the other seal
state at arm. Any absent, malformed, incorrectly signed, mismatched, missing,
non-fs-verity or unsupported entry aborts production startup before a
supervisor can be promoted.

The disposable production e2e QEMU harness has an explicit test-only exception
for its initramfs, which does not provide a verity-enabled root filesystem.
The separate signed-manifest measured-exec guest exercises the same
arcum_exec_manifest_enroll() routine used by the broker, with an ext4
fs-verity volume, an owner-generated Ed25519 key, wrong-key and tampered
signature rejection, signed digest mismatch rejection, and positive/negative
bprm execution cases.
That exception is compiled only with ARCUM_TEST_HOOKS and the explicit
--e2e-production-test option. It is not an option in the production broker
binary. A real production fs-verity manifest guest qualification remains
required before claiming the full broker enrollment path has passed runtime
qualification.

## Security and qualification boundary

The owner signature authenticates the approved path/digest list relative to
the owner public key already pinned in the encrypted volume. The broker
rechecks each file's current fs-verity digest and enrolls the inode referenced
by the descriptor. The kernel bprm hook then enforces the frozen device/inode
entry for protected tasks. The kernel does not recompute SHA-256 for every
exec; fs-verity supplies content immutability for the measured inode.

This does not add hardware attestation, defend against a compromised kernel or
hypervisor, or create a trusted anti-rollback store. Runtime qualification
currently remains ext4 fs-verity on the Oracle 7.0.0-1017 AArch64 QEMU guest.
