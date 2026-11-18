#ifndef ARCUM_OWNER_KEYFILE_H
#define ARCUM_OWNER_KEYFILE_H
#include <stdint.h>

/* Read one canonical 32-byte key, encoded as 64 lowercase hex characters
 * optionally followed by a single LF (legacy keygen output).
 * secret=1 also requires private single-link regular file, mode 0600
 * or narrower, and owner == current effective UID. Never follow
 * a final-component symlink. Return 0 on success, -1 on error.
 */
int arcum_owner_read_key32(const char *path, uint8_t out[32], int secret);
#endif
