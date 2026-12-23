#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "seal_recovery.h"
#include "lease-capability-fixture.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int inject_short_pwrite;
static int inject_fsync_error;
static int fail_fsync_call;
static int fsync_call_count;
static int crash_fsync_mode;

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
    fsync_call_count++;
    if (inject_fsync_error ||
        (fail_fsync_call > 0 && fsync_call_count == fail_fsync_call)) {
        inject_fsync_error = 0;
        errno = EIO;
        return -1;
    }
    if (crash_fsync_mode == 1)
        _exit(77); /* process dies after pwrite, before fsync */
    int rc = __real_fsync(fd);
    if (crash_fsync_mode == 2)
        _exit(78); /* process dies after successful fsync, before caller returns */
    return rc;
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
    char short_dir[64], sync_dir[64], crash_dir[64], create_crash_dir[64];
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

    /* CP127: on the first record, fsync #1 is the journal file and fsync #2
     * is the parent directory. Fail only the second call to isolate the
     * directory-entry durability boundary. */
    char directory_sync_dir[64];
    CHECK(make_private_dir(directory_sync_dir, "directory-sync") == 0,
          "create parent-directory fsync fixture");
    fsync_call_count = 0;
    fail_fsync_call = 2;
    CHECK(arcum_seal_recovery_begin(directory_sync_dir, 11) == -1 &&
          errno == EIO,
          "parent-directory fsync error is returned after file fsync succeeds");
    fail_fsync_call = 0;
    CHECK(fsync_call_count == 2,
          "directory fsync failure injection reached exactly second sync");
    CHECK(arcum_seal_recovery_read(directory_sync_dir, &status) == 0 &&
          status.state == ARCUM_RECOVERY_PREPARING &&
          status.generation == 11 && status.sequence == 1,
          "ambiguous first record remains visible after directory fsync error");
    CHECK(arcum_seal_recovery_complete(directory_sync_dir, 11, NULL, 0, NULL) == -1 &&
          errno == EACCES,
          "directory-fsync uncertainty still requires fresh owner proof");
    CHECK(test_seal_recovery_complete_with_owner_lease(directory_sync_dir, 11) == 0,
          "verified fresh owner proof closes ambiguous PREPARING generation");
    CHECK(arcum_seal_recovery_begin(directory_sync_dir, 12) == 0 &&
          arcum_seal_recovery_mark_arming(directory_sync_dir, 12) == 0 &&
          arcum_seal_recovery_mark_armed(directory_sync_dir, 12) == 0,
          "higher generation can proceed after proof-gated directory-fsync recovery");
    CHECK(arcum_seal_recovery_read(directory_sync_dir, &status) == 0 &&
          status.state == ARCUM_RECOVERY_ARMED &&
          status.generation == 12,
          "higher generation state is durable and readable after directory-fsync recovery");
    CHECK(remove_journal_dir(directory_sync_dir) == 0,
          "cleanup parent-directory fsync fixture");

    CHECK(make_private_dir(crash_dir, "crash") == 0,
          "create process-crash journal directory");
    CHECK(arcum_seal_recovery_begin(crash_dir, 7) == 0,
          "write crash fixture PREPARING record");
    pid_t child = fork();
    CHECK(child >= 0, "fork crash-before-fsync writer");
    if (child == 0) {
        crash_fsync_mode = 1;
        (void)arcum_seal_recovery_mark_arming(crash_dir, 7);
        _exit(79);
    }
    int child_status = 0;
    CHECK(waitpid(child, &child_status, 0) == child && WIFEXITED(child_status) &&
          WEXITSTATUS(child_status) == 77,
          "writer process died after pwrite and before fsync");
    CHECK(arcum_seal_recovery_read(crash_dir, &status) == 0 &&
          status.state == ARCUM_RECOVERY_ARMING && status.generation == 7 &&
          status.sequence == 2,
          "next process observes exact complete ARMING record after pre-fsync crash");

    child = fork();
    CHECK(child >= 0, "fork crash-after-fsync writer");
    if (child == 0) {
        crash_fsync_mode = 2;
        (void)arcum_seal_recovery_mark_armed(crash_dir, 7);
        _exit(80);
    }
    child_status = 0;
    CHECK(waitpid(child, &child_status, 0) == child && WIFEXITED(child_status) &&
          WEXITSTATUS(child_status) == 78,
          "writer process died after successful fsync and before return");
    CHECK(arcum_seal_recovery_read(crash_dir, &status) == 0 &&
          status.state == ARCUM_RECOVERY_ARMED && status.generation == 7 &&
          status.sequence == 3,
          "next process observes exact ARMED record after post-fsync crash");

    CHECK(make_private_dir(create_crash_dir, "create-crash") == 0,
          "create first-record directory-sync crash fixture");
    child = fork();
    CHECK(child >= 0, "fork crash between new-file and directory fsync");
    if (child == 0) {
        crash_fsync_mode = 2;
        (void)arcum_seal_recovery_begin(create_crash_dir, 9);
        _exit(81);
    }
    child_status = 0;
    CHECK(waitpid(child, &child_status, 0) == child && WIFEXITED(child_status) &&
          WEXITSTATUS(child_status) == 78,
          "new-journal writer died after file fsync before parent-directory fsync");
    CHECK(arcum_seal_recovery_read(create_crash_dir, &status) == 0 &&
          status.state == ARCUM_RECOVERY_PREPARING && status.generation == 9 &&
          status.sequence == 1,
          "next process observes exact first record after file-fsync/directory-fsync cut");
    CHECK(remove_journal_dir(create_crash_dir) == 0,
          "cleanup first-record directory-sync crash fixture");

    errno = 0;
    CHECK(arcum_seal_recovery_complete(crash_dir, 7, NULL, 0, NULL) == -1 && errno == EACCES,
          "restart cannot mark recovery complete without verified owner proof");
    CHECK(remove_journal_dir(crash_dir) == 0,
          "cleanup process-crash journal directory");

    puts("PASS seal recovery faults: partial append fails closed; file and parent-directory fsync errors are distinct and fail closed; crash cuts preserve exact owner-proof-gated state");
    return 0;
}
