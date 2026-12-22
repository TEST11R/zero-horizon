/* Strict fail-closed nonce journal. The broker's previous fopen("r")
 * treated every read-open failure as "nonce not seen" and accepted truncated
 * or malformed records. Its O_APPEND write also accepted short writes and
 * never checked fsync(), so crash-durable replay history was not verified.
 *
 * The journal lives in the broker's runtime tree. It is not a cryptographic
 * root of trust: an adversarial host root able to delete or roll back this
 * file can still erase history. Signed session and AEAD proofs remain
 * independently required. File locks serialize readers and appenders even
 * when the journal API is exercised by more than one process.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nonce_journal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define RECORD_BYTES 65u
#define MAX_JOURNAL_BYTES (8u * 1024u * 1024u)

static int valid_hex(const char *hex) {
    /* Bound the scan before indexing the fixed-width digest. In particular,
     * short caller strings must not cause reads beyond their NUL terminator. */
    if (!hex || strnlen(hex, RECORD_BYTES) != 64u) return 0;
    for (size_t i = 0; i < 64u; i++) {
        char x = hex[i];
        if (!((x >= '0' && x <= '9') || (x >= 'a' && x <= 'f')))
            return 0;
    }
    return hex[64] == 0;
}

static int open_runtime_dir(const char *runtime) {
    if (!runtime || !*runtime) {
        errno = EINVAL;
        return -1;
    }
    int dirfd = open(runtime, O_RDONLY | O_DIRECTORY | O_NONBLOCK |
                     O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) return -1;
    struct stat st;
    if (fstat(dirfd, &st) != 0) {
        int saved = errno;
        close(dirfd);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 077) != 0) {
        close(dirfd);
        errno = EPERM;
        return -1;
    }
    return dirfd;
}

static int close_journal(int fd, int dirfd, int result) {
    int saved = errno;
    int close_error = 0;
    if (close(fd) != 0) close_error = errno;
    if (close(dirfd) != 0 && close_error == 0) close_error = errno;
    if (close_error != 0) {
        errno = close_error;
        return -1;
    }
    errno = saved;
    return result;
}

static int check_fd(int fd, struct stat *st) {
    if (fstat(fd, st) != 0) return -1;
    if (!S_ISREG(st->st_mode) || st->st_nlink != 1 ||
        st->st_uid != geteuid() || (st->st_mode & 077) ||
        st->st_size < 0 || (uint64_t)st->st_size > MAX_JOURNAL_BYTES ||
        st->st_size % RECORD_BYTES != 0) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static int journal_contains_locked(int fd, off_t size,
                                   const char *digest_hex) {
    int result = 0;
    for (off_t offset = 0; offset < size; offset += RECORD_BYTES) {
        char record[RECORD_BYTES];
        size_t n = 0;
        while (n < RECORD_BYTES) {
            ssize_t got = pread(fd, record + n, RECORD_BYTES - n,
                                offset + (off_t)n);
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) {
                errno = EBADMSG;
                return -1;
            }
            n += (size_t)got;
        }
        if (record[64] != '\n') {
            errno = EBADMSG;
            return -1;
        }
        for (size_t i = 0; i < 64; i++) {
            char x = record[i];
            if (!((x >= '0' && x <= '9') || (x >= 'a' && x <= 'f'))) {
                errno = EBADMSG;
                return -1;
            }
        }
        if (memcmp(record, digest_hex, 64) == 0) result = 1;
    }
    return result;
}

int arcum_nonce_journal_seen(const char *runtime, const char *digest_hex) {
    if (!valid_hex(digest_hex)) return -1;
    int dirfd = open_runtime_dir(runtime);
    if (dirfd < 0) return errno == ENOENT ? 0 : -1;

    int fd = openat(dirfd, "nonces",
                    O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        int saved = errno;
        if (close(dirfd) != 0) return -1;
        errno = saved;
        return saved == ENOENT ? 0 : -1;
    }

    struct stat st;
    if (flock(fd, LOCK_SH) != 0 || check_fd(fd, &st) != 0)
        return close_journal(fd, dirfd, -1);

    int result = journal_contains_locked(fd, st.st_size, digest_hex);
    return close_journal(fd, dirfd, result);
}

/* Atomic replay claim: duplicate detection and durable append occur while
 * holding the same exclusive file lock. Returns 0 for the sole successful
 * claimant, 1 if the digest was already claimed, and -1 on uncertainty. */
int arcum_nonce_journal_claim(const char *runtime, const char *digest_hex) {
    if (!valid_hex(digest_hex)) return -1;
    int dirfd = open_runtime_dir(runtime);
    if (dirfd < 0) return -1;

    int fd = openat(dirfd, "nonces",
                    O_CREAT | O_RDWR | O_APPEND | O_NONBLOCK |
                    O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        int saved = errno;
        if (close(dirfd) != 0) return -1;
        errno = saved;
        return -1;
    }

    struct stat st;
    if (flock(fd, LOCK_EX) != 0 || check_fd(fd, &st) != 0)
        return close_journal(fd, dirfd, -1);
    int seen = journal_contains_locked(fd, st.st_size, digest_hex);
    if (seen != 0) return close_journal(fd, dirfd, seen);
    if ((uint64_t)st.st_size > MAX_JOURNAL_BYTES - RECORD_BYTES) {
        errno = ENOSPC;
        return close_journal(fd, dirfd, -1);
    }

    char record[RECORD_BYTES];
    memcpy(record, digest_hex, 64);
    record[64] = '\n';
    ssize_t n;
    do { n = write(fd, record, sizeof record); }
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof record) {
        if (n >= 0) errno = EIO;
        return close_journal(fd, dirfd, -1);
    }
    if (fsync(fd) != 0) return close_journal(fd, dirfd, -1);
    if (fsync(dirfd) != 0) return close_journal(fd, dirfd, -1);
    return close_journal(fd, dirfd, 0);
}

int arcum_nonce_journal_commit(const char *runtime, const char *digest_hex) {
    if (!valid_hex(digest_hex)) return -1;
    int dirfd = open_runtime_dir(runtime);
    if (dirfd < 0) return -1;

    /* Use openat against the one validated directory fd, then an exclusive
     * file lock. This binds the append and directory fsync to the same
     * directory inode even if the runtime pathname is renamed concurrently. */
    int fd = openat(dirfd, "nonces",
                    O_CREAT | O_WRONLY | O_APPEND | O_NONBLOCK |
                    O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        int saved = errno;
        if (close(dirfd) != 0) return -1;
        errno = saved;
        return -1;
    }

    struct stat st;
    if (flock(fd, LOCK_EX) != 0 || check_fd(fd, &st) != 0 ||
        (uint64_t)st.st_size > MAX_JOURNAL_BYTES - RECORD_BYTES)
        return close_journal(fd, dirfd, -1);

    char record[RECORD_BYTES];
    memcpy(record, digest_hex, 64);
    record[64] = '\n';
    ssize_t n;
    do { n = write(fd, record, sizeof record); }
    while (n < 0 && errno == EINTR);
    /* A short write leaves a truncated record. Fail closed; a later
     * read rejects the malformed length. This is not a silent success. */
    if (n != (ssize_t)sizeof record)
        return close_journal(fd, dirfd, -1);
    if (fsync(fd) != 0)
        return close_journal(fd, dirfd, -1);
    /* Always sync the anchored parent directory, including existing-file
     * appends, so a prior failed creator's directory sync is retried. */
    if (fsync(dirfd) != 0)
        return close_journal(fd, dirfd, -1);
    return close_journal(fd, dirfd, 0);
}
