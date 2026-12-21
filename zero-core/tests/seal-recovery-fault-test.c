#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "seal_recovery.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int inject_short_pwrite;
static int inject_fsync_error;

ssize_t __real_pwrite(int fd, const void *buf, size_t count, off_t offset);
int __real_fsync(int fd);

ssize_t __wrap_pwrite(int fd, const void *buf, size_t count, off_t offset) {
    if (inject_short_pwrite) {
        inject_short_pwrite = 0;
        size_t short_count = count < 7u ? count : 7u;
        return __real_pwrite(fd, buf, short_count, offset);
    }
    return __real_pwrite(fd, buf, count, offset);
}

int __wrap_fsync(int fd) {
    if (inject_fsync_error) {
        inject_fsync_error = 0;
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}

#define CHECK(x, m) do { if (!(x)) { \
    fprintf(stderr, "FAIL seal-recovery-fault: %s line=%d errno=%d\n", \
            (m), __LINE__, errno); return 1; } } while (0)

static int make_private_dir(char out[64], const char *suffix) {
    int n = snprintf(out, 64, "/tmp/arcum-recovery-%s-XXXXXX", suffix);
    if (n < 0 || n >= 64 || !mkdtemp(out)) return -1;
    return chmod(out, 0700);
}

static int remove_journal_dir(const char *dir) {
    char path[128];
    int n = snprintf(path, sizeof path, "%s/seal-recovery.log", dir);
    if (n < 0 || (size_t)n >= sizeof path) return -1;
    if (unlink(path) != 0 && errno != ENOENT) return -1;
    return rmdir(dir);
}

int main(void) {
    char short_dir[64], sync_dir[64];
    struct arcum_seal_recovery_status status;

    CHECK(make_private_dir(short_dir, "short") == 0, "create short-write directory");
    CHECK(arcum_seal_recovery_begin(short_dir, 1) == 0,
          "write initial preparing record");
    inject_short_pwrite = 1;
    CHECK(arcum_seal_recovery_mark_arming(short_dir, 1) == -1 && errno == EIO,
          "short append is reported as I/O failure");
    CHECK(arcum_seal_recovery_read(short_dir, &status) == -1,
          "partial trailing record fails closed on next read");
    CHECK(remove_journal_dir(short_dir) == 0, "cleanup short-write directory");

    CHECK(make_private_dir(sync_dir, "fsync") == 0, "create fsync directory");
    CHECK(arcum_seal_recovery_begin(sync_dir, 1) == 0,
          "write fsync test preparing record");
    inject_fsync_error = 1;
    CHECK(arcum_seal_recovery_mark_arming(sync_dir, 1) == -1 && errno == EIO,
          "failed fsync is surfaced to caller");
    /* The complete record may remain visible in page cache after fsync fails.
     * The broker must treat ARMING as interrupted and require fresh owner proof;
     * it must never infer that failed fsync means the transition did not occur. */
    CHECK(arcum_seal_recovery_read(sync_dir, &status) == 0 &&
          status.state == ARCUM_RECOVERY_ARMING &&
          status.generation == 1 && status.sequence == 2,
          "ambiguous fully-written transition is visible as ARMING");
    CHECK(arcum_seal_recovery_mark_armed(sync_dir, 1) == 0,
          "finish recovery fixture through ARMED");
    inject_fsync_error = 1;
    CHECK(arcum_seal_recovery_guardians_lost(sync_dir, 1, 1) == -1 && errno == EIO,
          "Guardian-loss fsync error is surfaced");
    CHECK(arcum_seal_recovery_read(sync_dir, &status) == 0 &&
          status.state == ARCUM_RECOVERY_GUARDIAN_LOST &&
          status.generation == 1 && status.sequence == 4,
          "ambiguous Guardian-loss commit remains terminal and visible");
    CHECK(remove_journal_dir(sync_dir) == 0, "cleanup fsync directory");

    puts("PASS seal recovery faults: partial append fails closed; ARMING and dual-Guardian-loss fsync ambiguity remain owner-proof gated");
    return 0;
}
