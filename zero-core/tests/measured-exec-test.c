#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "measured_exec.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define CHECK(x, msg) do { if (!(x)) { \
    fprintf(stderr, "FAIL measured-exec: %s line=%d errno=%d\n", msg, __LINE__, errno); \
    return 1; \
} } while (0)
int main(void) {
    char path[] = "/tmp/arcum-measured-exec-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "create fixture");
    static const char bytes[] = "#!/bin/sh\nexit 0\n";
    CHECK(write(fd, bytes, sizeof bytes - 1) == (ssize_t)(sizeof bytes - 1),
          "write fixture");
    CHECK(fchmod(fd, 0500) == 0, "make executable");
    struct arcum_exec_measurement measurement;
    memset(&measurement, 0xa5, sizeof measurement);
    errno = 0;
    int rc = arcum_exec_measure_fd(fd, &measurement);
    if (rc == 0) {
        CHECK(measurement.version == 1 &&
              measurement.algorithm == ARCUM_EXEC_MEASURE_SHA256 &&
              measurement.size == sizeof bytes - 1, "fs-verity metadata");
        CHECK(arcum_exec_measure_matches_fd(fd, &measurement) == 0,
              "same descriptor matches");
        measurement.digest[0] ^= 1;
        CHECK(arcum_exec_measure_matches_fd(fd, &measurement) == -1 &&
              errno == EKEYREJECTED, "digest substitution rejected");
        puts("PASS measured-exec: fs-verity SHA-256 measurement and tamper detection");
    } else {
        CHECK(measurement.version == 0, "failure clears output record");
        CHECK(errno == ENODATA || errno == EOPNOTSUPP ||
              errno == ENOTTY || errno == EINVAL || errno == EPERM,
              "unmeasured file fails closed with recognized error");
        puts("PASS measured-exec: ordinary executable rejected without fs-verity");
    }
    struct arcum_exec_measurement bad;
    errno = 0;
    CHECK(arcum_exec_measure_fd(-1, &bad) == -1 && errno == EINVAL,
          "invalid descriptor rejected");
    CHECK(close(fd) == 0 && unlink(path) == 0, "remove fixture");
    char dirpath[] = "/tmp/arcum-measured-dir-XXXXXX";
    CHECK(mkdtemp(dirpath) != NULL, "create directory fixture");
    int dirfd = open(dirpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dirfd >= 0, "open directory fixture");
    errno = 0;
    CHECK(arcum_exec_measure_fd(dirfd, &bad) == -1 && errno == EACCES,
          "directory rejected as executable");
    CHECK(close(dirfd) == 0 && rmdir(dirpath) == 0, "remove directory fixture");
    puts("PASS measured-exec: invalid FDs and non-executable objects fail closed");
    return 0;
}
