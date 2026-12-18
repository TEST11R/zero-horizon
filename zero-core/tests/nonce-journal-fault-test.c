/* Fault injection for nonce-journal fsync errors, using GNU ld wrapping.
 * The module must return FAIL when either the journal data fsync or the
 * new journal's parent-directory fsync fails. No privileged operations.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nonce_journal.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int __real_fsync(int fd);
static int fsync_count;
static int fail_call;
int __wrap_fsync(int fd) {
    ++fsync_count;
    if (fsync_count == fail_call) {
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}
#define CHECK(x, msg) do { if (!(x)) { \
    fprintf(stderr, "FAIL nonce journal fsync injection: %s line=%d\n", \
            msg, __LINE__); return 1; \
} } while (0)

int main(void) {
    char dir[] = "/tmp/arcum-nonce-durable-XXXXXX";
    CHECK(mkdtemp(dir), "create private directory");
    char path[512], digest[65];
    CHECK(snprintf(path, sizeof path, "%s/nonces", dir) <
          (int)sizeof path, "journal pathname");
    memset(digest, 'a', 64);
    digest[64] = 0;

    fsync_count = 0;
    fail_call = 0;
    CHECK(arcum_nonce_journal_commit(dir, digest) == 0,
          "new journal normal commit");
    CHECK(fsync_count == 2, "new journal fsyncs file and directory");
    CHECK(arcum_nonce_journal_seen(dir, digest) == 1, "committed record readable");

    fsync_count = 0;
    fail_call = 0;
    CHECK(arcum_nonce_journal_commit(dir, digest) == 0,
          "existing journal normal commit");
    CHECK(fsync_count == 1, "existing journal only file fsync");
    CHECK(unlink(path) == 0, "reset journal for failure injection");

    fsync_count = 0;
    fail_call = 1;
    CHECK(arcum_nonce_journal_commit(dir, digest) == -1,
          "injected data fsync failure refuses success");
    CHECK(fsync_count == 1, "data fsync injection actually triggered");
    CHECK(unlink(path) == 0, "reset file after data sync failure");

    fsync_count = 0;
    fail_call = 2;
    CHECK(arcum_nonce_journal_commit(dir, digest) == -1,
          "injected directory fsync failure refuses success");
    CHECK(fsync_count == 2, "directory fsync injection triggered");

    fsync_count = 0;
    fail_call = 1;
    CHECK(arcum_nonce_journal_commit(dir, digest) == -1,
          "existing journal data fsync failure refuses success");
    CHECK(fsync_count == 1, "existing journal only data fsync attempted");
    CHECK(unlink(path) == 0 && rmdir(dir) == 0, "cleanup fixture");
    puts("PASS nonce journal fsync failures fail closed; new file syncs parent directory");
    return 0;
}
