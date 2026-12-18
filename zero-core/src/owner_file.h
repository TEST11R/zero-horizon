#ifndef ARCUM_OWNER_FILE_H
#define ARCUM_OWNER_FILE_H
#include <stddef.h>
#include <stdint.h>

/* Create a new owner-local plaintext output file, never clobber an
 * existing path/symlink. Return 0 only after full data and parent
 * directory entry are fsynced. Caller retains ownership of data.
 */
int arcum_owner_write_new_object(const char *path, const uint8_t *data, size_t len);
#endif
