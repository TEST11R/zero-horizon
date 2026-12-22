# CP118 — nonce-journal anchored runtime-directory custody

## Change

The journal previously opened runtime/nonces through a pathname and later
reopened runtime by pathname to fsync the parent directory. A rename or
symlink substitution between those path resolutions could make the directory
fsync refer to a different directory inode than the journal file descriptor.

The implementation now:

1. Opens the runtime directory once with O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK.
2. Validates with fstat that it is a directory owned by the effective service
   UID and has no group/world permissions.
3. Opens nonces relative to the validated descriptor with openat().
4. Uses the same directory descriptor for the post-file-fsync directory sync.
5. Holds the existing shared/exclusive file locks throughout read/append.

The runtime directory's ownership/mode and the file's regular-file, owner,
single-link, mode and size constraints are checked independently.

## Qualification

The integrity test changes the runtime directory to mode 0755 and requires
both read and append to fail; it then restores 0700. It also places a symlink
at an alternate runtime pathname and requires both APIs to reject it. The
existing FIFO substitution, journal corruption, CP112 process-crash,
CP113 short-write, CP114 size, CP115 concurrency, CP116 input-length and
CP117 nonblocking-open matrices remain in the two focused test binaries.

Both focused test binaries pass three consecutive native runs and separate
AddressSanitizer/UndefinedBehaviorSanitizer builds.

## Boundary

This binds path resolution and directory fsync to one inode. It does not
protect an already-open directory inode from privileged host-root mutation,
prove physical power-loss/controller-cache durability, prevent provider
snapshot rollback, or supply a hardware-backed monotonic anti-rollback floor.
