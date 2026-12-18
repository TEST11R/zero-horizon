#ifndef ARCUM_OWNER_KEYFILE_H
#define ARCUM_OWNER_KEYFILE_H
#include <stdint.h>

/* Read one canonical 32-byte key, encoded as 64 lowercase hex characters
 * optionally followed by a single LF (legacy keygen output).
 * secret=1 also requires private single-link regular file, mode 0600
 * or narrower, and owner == current effective UID. All key reads
 * require a private, eUID-owned parent directory (0700 or tighter)
 * with symlink-free path components and no upward '..' traversal;
 * local './' components remain supported. The file is opened relative
 * to the verified parent dirfd. Return 0 on success, -1 on error.
 */
int arcum_owner_read_key32(const char *path, uint8_t out[32], int secret);
/* Create a NEW 0600 keyfile, never overwrite an existing owner key.
 * Writes exactly 64 lowercase hex + LF and requires file+directory
 * fsync before reporting success. Requires an eUID-owned private (0700
 * or tighter) real parent directory, and refuses symlinks in every
 * parent path component; rejects upward '..' components and uses
 * openat/unlinkat under one anchored dirfd.
 * Returns -1 on any failure.
 */
int arcum_owner_write_new_key32(const char *path, const uint8_t key[32]);

#endif
