#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "measured_exec.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/fsverity.h>
#include <linux/openat2.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#define ARCUM_FSVERITY_DIGEST_MAX 64u

int arcum_exec_open_path(const char *absolute_path) {
    if (!absolute_path || absolute_path[0] != '/' ||
        strlen(absolute_path) < 2u ||
        strlen(absolute_path) > ARCUM_EXEC_PATH_MAX) {
        errno = EINVAL;
        return -1;
    }
#if defined(SYS_openat2)
    struct open_how how;
    memset(&how, 0, sizeof how);
    how.flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    return (int)syscall(SYS_openat2, AT_FDCWD, absolute_path,
                        &how, sizeof how);
#else
    errno = ENOSYS;
    return -1;
#endif
}

static int valid_exec_stat(const struct stat *st) {
    if (!S_ISREG(st->st_mode) || st->st_size <= 0 ||
        !(st->st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) ||
        (st->st_mode & (S_ISUID | S_ISGID))) {
        errno = EACCES;
        return -1;
    }
    return 0;
}
static int same_stat_identity(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size && a->st_mode == b->st_mode &&
           a->st_uid == b->st_uid &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}
static int constant_time_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}
int arcum_exec_measure_fd(int fd, struct arcum_exec_measurement *out) {
    if (fd < 0 || !out) { errno = EINVAL; return -1; }
    memset(out, 0, sizeof *out);
    struct stat before, after;
    if (fstat(fd, &before) != 0 || valid_exec_stat(&before) != 0) return -1;
    struct {
        struct fsverity_digest header;
        uint8_t bytes[ARCUM_FSVERITY_DIGEST_MAX];
    } measured;
    memset(&measured, 0, sizeof measured);
    measured.header.digest_size = ARCUM_FSVERITY_DIGEST_MAX;
    measured.header.digest_algorithm = 0;
    if (ioctl(fd, FS_IOC_MEASURE_VERITY, &measured.header) != 0) return -1;
    if (measured.header.digest_algorithm != FS_VERITY_HASH_ALG_SHA256 ||
        measured.header.digest_size != ARCUM_EXEC_MEASURE_DIGEST_SIZE) {
        errno = EPROTONOSUPPORT;
        return -1;
    }
    if (fstat(fd, &after) != 0 || !same_stat_identity(&before, &after)) {
        errno = ESTALE;
        return -1;
    }
    out->version = 1;
    out->algorithm = ARCUM_EXEC_MEASURE_SHA256;
    out->device = (uint64_t)before.st_dev;
    out->inode = (uint64_t)before.st_ino;
    out->size = (uint64_t)before.st_size;
    out->mode = (uint32_t)before.st_mode;
    out->uid = (uint32_t)before.st_uid;
    memcpy(out->digest, measured.bytes, sizeof out->digest);
    memset(&measured, 0, sizeof measured);
    return 0;
}
int arcum_exec_measure_matches_fd(int fd,
                                  const struct arcum_exec_measurement *expected) {
    if (!expected || expected->version != 1 ||
        expected->algorithm != ARCUM_EXEC_MEASURE_SHA256) {
        errno = EINVAL;
        return -1;
    }
    struct arcum_exec_measurement actual;
    if (arcum_exec_measure_fd(fd, &actual) != 0) return -1;
    int matches = actual.version == expected->version &&
                  actual.algorithm == expected->algorithm &&
                  actual.device == expected->device &&
                  actual.inode == expected->inode &&
                  actual.size == expected->size &&
                  actual.mode == expected->mode &&
                  actual.uid == expected->uid &&
                  constant_time_equal(actual.digest, expected->digest,
                                      sizeof actual.digest);
    memset(&actual, 0, sizeof actual);
    if (!matches) { errno = EKEYREJECTED; return -1; }
    return 0;
}
