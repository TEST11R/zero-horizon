#ifndef ARCUM_MEASURED_EXEC_H
#define ARCUM_MEASURED_EXEC_H
#include <stdint.h>
#include <sys/types.h>
#define ARCUM_EXEC_PATH_MAX 512u
#define ARCUM_EXEC_MEASURE_SHA256 1u
#define ARCUM_EXEC_MEASURE_DIGEST_SIZE 32u
struct arcum_exec_measurement {
    uint32_t version;
    uint32_t algorithm;
    uint64_t device;
    uint64_t inode;
    uint64_t size;
    uint32_t mode;
    uint32_t uid;
    uint8_t digest[ARCUM_EXEC_MEASURE_DIGEST_SIZE];
};
/* Requires a regular executable, no set-ID bits, and filesystem fs-verity
 * protection with a SHA-256 digest. Ordinary hashing is not a substitute. */
/* Open a signed absolute executable path without following symlinks or
 * procfs magic links in any path component. Fails closed if openat2 is absent. */
int arcum_exec_open_path(const char *absolute_path);
int arcum_exec_measure_fd(int fd, struct arcum_exec_measurement *out);
/* Re-measures the same open descriptor; pass that descriptor to
 * execveat(AT_EMPTY_PATH) after successful checking. */
int arcum_exec_measure_matches_fd(int fd,
                                  const struct arcum_exec_measurement *expected);
#endif
