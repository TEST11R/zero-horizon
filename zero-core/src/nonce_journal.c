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
#include <stdio.h>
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
static int journal_path(char path[512], const char *runtime) {
    if (!runtime || !*runtime) return -1;
    int n = snprintf(path, 512, "%s/nonces", runtime);
    return n > 0 && n < 512 ? 0 : -1;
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
int arcum_nonce_journal_seen(const char *runtime, const char *digest_hex) {
    char path[512];
    if (journal_path(path, runtime) || !valid_hex(digest_hex)) return -1;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    struct stat st;
    int result = -1;
    /* Readers must not observe an in-progress append from another process. */
    if (flock(fd, LOCK_SH) != 0 || check_fd(fd, &st) != 0) goto done;
    result = 0;
    for (off_t offset = 0; offset < st.st_size; offset += RECORD_BYTES) {
        char record[RECORD_BYTES];
        size_t n = 0;
        while (n < RECORD_BYTES) {
            ssize_t got = read(fd, record + n, RECORD_BYTES - n);
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) { result = -1; goto done; }
            n += (size_t)got;
        }
        if (record[64] != '\n') { result = -1; goto done; }
        for (size_t i = 0; i < 64; i++) {
            char x = record[i];
            if (!((x >= '0' && x <= '9') || (x >= 'a' && x <= 'f'))) {
                result = -1;
                goto done;
            }
        }
        if (memcmp(record, digest_hex, 64) == 0) result = 1;
    }
done:
    if (close(fd) != 0) return -1;
    return result;
}
int arcum_nonce_journal_commit(const char *runtime, const char *digest_hex) {
    char path[512];
    if (journal_path(path, runtime) || !valid_hex(digest_hex)) return -1;
    /* Use an exclusive open-file-description lock so concurrent writers
     * cannot interleave records and readers cannot inspect a partial append.
     * Always sync the parent directory: a previous creator may have returned
     * failure after file fsync but before its directory fsync. */
    int fd = open(path, O_CREAT | O_WRONLY | O_APPEND |
                  O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    struct stat st;
    int result = -1;
    if (flock(fd, LOCK_EX) != 0 || check_fd(fd, &st) != 0 ||
        (uint64_t)st.st_size > MAX_JOURNAL_BYTES - RECORD_BYTES) goto done;
    char record[RECORD_BYTES];
    memcpy(record, digest_hex, 64);
    record[64] = '\n';
    ssize_t n;
    do { n = write(fd, record, sizeof record); }
    while (n < 0 && errno == EINTR);
    /* A short write leaves a truncated record. Fail closed; a later
     * read rejects the malformed length. This is not a silent success. */
    if (n != (ssize_t)sizeof record) goto done;
    if (fsync(fd) != 0) goto done;
    int dir = open(runtime, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) goto done;
    int synced = fsync(dir);
    int closed = close(dir);
    if (synced != 0 || closed != 0) goto done;
    result = 0;
done:
    if (close(fd) != 0) return -1;
    return result;
}
