/* Fault injection for nonce-journal fsync errors and process-crash cutpoints.
 * Process exits model a dead writer followed by reopen in the same running
 * kernel. They do NOT establish power-loss, controller-cache or directory
 * durability across physical power removal.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nonce_journal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern int __real_fsync(int fd);
extern ssize_t __real_write(int fd, const void *buf, size_t count);
static int fsync_count;
static int fail_call;
static int crash_fsync_call;
static int crash_after_complete_write;
static ssize_t short_write_prefix;
int __wrap_fsync(int fd) {
    ++fsync_count;
    if (fsync_count == fail_call) {
        errno = EIO;
        return -1;
    }
    int rc = __real_fsync(fd);
    if (rc == 0 && fsync_count == crash_fsync_call) _exit(78);
    return rc;
}
ssize_t __wrap_write(int fd, const void *buf, size_t count) {
    if (short_write_prefix > 0 && count > (size_t)short_write_prefix) {
        size_t prefix = (size_t)short_write_prefix;
        short_write_prefix = 0;
        return __real_write(fd, buf, prefix);
    }
    ssize_t rc = __real_write(fd, buf, count);
    if (crash_after_complete_write && rc == (ssize_t)count) {
        crash_after_complete_write = 0;
        _exit(77);
    }
    return rc;
}
#define CHECK(x, msg) do { if (!(x)) { \
    fprintf(stderr, "FAIL nonce journal fault qualification: %s line=%d\\n", \
            msg, __LINE__); return 1; \
} } while (0)

static void fill_digest(char digest[65], char byte) {
    memset(digest, byte, 64);
    digest[64] = 0;
}
static int wait_for_exit(pid_t pid, int expected, const char *what) {
    int status = 0;
    pid_t got;
    do { got = waitpid(pid, &status, 0); } while (got < 0 && errno == EINTR);
    if (got != pid || !WIFEXITED(status) || WEXITSTATUS(status) != expected) {
        fprintf(stderr, "FAIL nonce journal child status: %s expected=%d status=%d errno=%d\\n",
                what, expected, status, errno);
        return -1;
    }
    return 0;
}

int main(void) {
    char dir[] = "/tmp/arcum-nonce-durable-XXXXXX";
    CHECK(mkdtemp(dir), "create private directory");
    char path[512], digest[65];
    CHECK(snprintf(path, sizeof path, "%s/nonces", dir) <
          (int)sizeof path, "journal pathname");
    fill_digest(digest, 'a');

    fsync_count = 0; fail_call = 0; crash_fsync_call = 0;
    CHECK(arcum_nonce_journal_commit(dir, digest) == 0,
          "new journal normal commit");
    CHECK(fsync_count == 2, "new journal fsyncs file and directory");
    CHECK(arcum_nonce_journal_seen(dir, digest) == 1, "committed record readable");

    fsync_count = 0; fail_call = 0;
    CHECK(arcum_nonce_journal_commit(dir, digest) == 0,
          "existing journal normal commit");
    CHECK(fsync_count == 2, "existing journal fsyncs file and parent directory");
    CHECK(unlink(path) == 0, "reset journal for failure injection");

    fsync_count = 0; fail_call = 1;
    CHECK(arcum_nonce_journal_commit(dir, digest) == -1,
          "injected data fsync failure refuses success");
    CHECK(fsync_count == 1, "data fsync injection actually triggered");
    CHECK(unlink(path) == 0, "reset file after data sync failure");

    fsync_count = 0; fail_call = 2;
    CHECK(arcum_nonce_journal_commit(dir, digest) == -1,
          "injected directory fsync failure refuses success");
    CHECK(fsync_count == 2, "directory fsync injection triggered");

    fsync_count = 0; fail_call = 1;
    CHECK(arcum_nonce_journal_commit(dir, digest) == -1,
          "existing journal data fsync failure refuses success");
    CHECK(fsync_count == 1, "existing journal file-fsync injection stops before directory fsync");
    fail_call = 2;
    fsync_count = 0;
    CHECK(arcum_nonce_journal_commit(dir, digest) == -1,
          "existing journal directory fsync failure refuses success");
    CHECK(fsync_count == 2, "existing journal directory fsync injection triggered");
    fail_call = 0;
    CHECK(arcum_nonce_journal_seen(dir, digest) == 1,
          "record with failed directory fsync remains conservatively replay-visible");
    CHECK(unlink(path) == 0, "reset before process-crash matrix");

    for (int failed_sync = 1; failed_sync <= 2; ++failed_sync) {
        char claim_fail_dir[] = "/tmp/arcum-nonce-claim-fsync-XXXXXX";
        CHECK(mkdtemp(claim_fail_dir), "create atomic-claim fsync fixture");
        char claim_fail_digest[65], claim_fail_path[512];
        fill_digest(claim_fail_digest, failed_sync == 1 ? '7' : '8');
        CHECK(snprintf(claim_fail_path, sizeof claim_fail_path, "%s/nonces",
                       claim_fail_dir) < (int)sizeof claim_fail_path,
              "atomic-claim fsync journal path");
        fsync_count = 0; fail_call = failed_sync;
        CHECK(arcum_nonce_journal_claim(claim_fail_dir,
                                        claim_fail_digest) == -1,
              "atomic claim refuses file or directory fsync uncertainty");
        CHECK(fsync_count == failed_sync,
              "atomic-claim fsync failure injection hit intended step");
        fail_call = 0;
        CHECK(arcum_nonce_journal_claim(claim_fail_dir,
                                        claim_fail_digest) == 1,
              "uncertain atomic claim remains replay-consumed on retry");
        CHECK(arcum_nonce_journal_seen(claim_fail_dir,
                                       claim_fail_digest) == 1,
              "uncertain atomic claim is conservatively replay-visible");
        CHECK(unlink(claim_fail_path) == 0 && rmdir(claim_fail_dir) == 0,
              "cleanup atomic-claim fsync fixture");
    }

    /* Seed a pre-existing journal so the first cutpoint is an append. */
    char base_digest[65], before_sync_digest[65], after_sync_digest[65];
    fill_digest(base_digest, 'b');
    fill_digest(before_sync_digest, 'c');
    fill_digest(after_sync_digest, 'd');
    fsync_count = 0; fail_call = 0;
    CHECK(arcum_nonce_journal_commit(dir, base_digest) == 0,
          "seed existing journal for crash tests");

    pid_t child = fork();
    CHECK(child >= 0, "fork before-file-fsync writer");
    if (child == 0) {
        fsync_count = 0; fail_call = 0; crash_fsync_call = 0;
        crash_after_complete_write = 1;
        (void)arcum_nonce_journal_claim(dir, before_sync_digest);
        _exit(90);
    }
    CHECK(wait_for_exit(child, 77, "complete write before file fsync") == 0,
          "writer process died after complete record write before file fsync");
    CHECK(arcum_nonce_journal_seen(dir, base_digest) == 1,
          "pre-existing journal seed survives write cutpoint");
    CHECK(arcum_nonce_journal_seen(dir, before_sync_digest) == 1,
          "reopen sees complete appended nonce after writer death before fsync");

    child = fork();
    CHECK(child >= 0, "fork after-file-fsync writer");
    if (child == 0) {
        fsync_count = 0; fail_call = 0; crash_fsync_call = 1;
        crash_after_complete_write = 0;
        (void)arcum_nonce_journal_claim(dir, after_sync_digest);
        _exit(91);
    }
    CHECK(wait_for_exit(child, 78, "existing journal after file fsync") == 0,
          "writer process died after successful file fsync and before return");
    CHECK(arcum_nonce_journal_seen(dir, after_sync_digest) == 1,
          "reopen sees fsynced nonce after writer death before return");

    /* A new file has a second durability step: its parent directory fsync.
     * Exit immediately after the file fsync, before that directory fsync. */
    char new_dir[] = "/tmp/arcum-nonce-newfile-XXXXXX";
    CHECK(mkdtemp(new_dir), "create fresh directory for new-journal cutpoint");
    char new_digest[65], new_path[512];
    fill_digest(new_digest, 'e');
    CHECK(snprintf(new_path, sizeof new_path, "%s/nonces", new_dir) <
          (int)sizeof new_path, "new journal pathname");
    child = fork();
    CHECK(child >= 0, "fork new-journal writer");
    if (child == 0) {
        fsync_count = 0; fail_call = 0; crash_fsync_call = 1;
        crash_after_complete_write = 0;
        (void)arcum_nonce_journal_claim(new_dir, new_digest);
        _exit(92);
    }
    CHECK(wait_for_exit(child, 78, "new journal after file fsync before parent fsync") == 0,
          "new-journal writer died after file fsync before parent-directory fsync");
    CHECK(access(new_path, F_OK) == 0, "new journal entry visible after child death");
    CHECK(arcum_nonce_journal_seen(new_dir, new_digest) == 1,
          "reopen detects nonce in new journal before parent-directory fsync");

    /* Every incomplete record prefix must leave a malformed journal that
     * cannot be interpreted as a fresh nonce or appended to again. */
    char partial_digest[65];
    fill_digest(partial_digest, 'f');
    for (size_t prefix = 1; prefix < 65; ++prefix) {
        char partial_dir[] = "/tmp/arcum-nonce-prefix-XXXXXX";
        CHECK(mkdtemp(partial_dir), "create short-write prefix fixture");
        char partial_path[512];
        CHECK(snprintf(partial_path, sizeof partial_path, "%s/nonces",
                       partial_dir) < (int)sizeof partial_path,
              "short-write journal pathname");
        fsync_count = 0; fail_call = 0; crash_fsync_call = 0;
        crash_after_complete_write = 0;
        short_write_prefix = (ssize_t)prefix;
        CHECK(arcum_nonce_journal_commit(partial_dir, partial_digest) == -1,
              "short write must not report a nonce commit");
        short_write_prefix = 0;
        struct stat partial_st;
        CHECK(stat(partial_path, &partial_st) == 0 &&
              partial_st.st_size == (off_t)prefix,
              "fault hook writes the exact selected prefix");
        CHECK(arcum_nonce_journal_seen(partial_dir, partial_digest) == -1,
              "every incomplete record prefix is rejected, not treated as unseen");
        CHECK(arcum_nonce_journal_commit(partial_dir, partial_digest) == -1,
              "journal with incomplete record refuses subsequent append");
        CHECK(arcum_nonce_journal_claim(partial_dir, partial_digest) == -1,
              "refuse atomic claim against malformed short-write journal");
        CHECK(unlink(partial_path) == 0 && rmdir(partial_dir) == 0,
              "cleanup short-write prefix fixture");
    }

    /* Multiple independent writer processes must serialize complete records.
     * A pipe releases all children together so open/create and append paths race. */
    char concurrent_dir[] = "/tmp/arcum-nonce-concurrent-XXXXXX";
    CHECK(mkdtemp(concurrent_dir), "create concurrent writer fixture");
    enum { CONCURRENT_WRITERS = 16 };
    int gate[2];
    CHECK(pipe(gate) == 0, "create concurrent writer start gate");
    pid_t writers[CONCURRENT_WRITERS];
    for (unsigned i = 0; i < CONCURRENT_WRITERS; ++i) {
        writers[i] = fork();
        CHECK(writers[i] >= 0, "fork concurrent nonce writer");
        if (writers[i] == 0) {
            close(gate[1]);
            char token;
            ssize_t got;
            do { got = read(gate[0], &token, 1); } while (got < 0 && errno == EINTR);
            close(gate[0]);
            if (got != 1) _exit(81);
            fsync_count = 0; fail_call = 0; crash_fsync_call = 0;
            crash_after_complete_write = 0; short_write_prefix = 0;
            char concurrent_digest[65];
            memset(concurrent_digest, '0', 64);
            concurrent_digest[0] = "0123456789abcdef"[i];
            concurrent_digest[64] = 0;
            _exit(arcum_nonce_journal_claim(concurrent_dir,
                                              concurrent_digest) == 0 ? 0 : 82);
        }
    }
    close(gate[0]);
    char release_tokens[CONCURRENT_WRITERS];
    memset(release_tokens, 'r', sizeof release_tokens);
    CHECK(write(gate[1], release_tokens, sizeof release_tokens) ==
          (ssize_t)sizeof release_tokens, "release all concurrent writers");
    CHECK(close(gate[1]) == 0, "close concurrent writer gate");
    for (unsigned i = 0; i < CONCURRENT_WRITERS; ++i)
        CHECK(wait_for_exit(writers[i], 0, "concurrent nonce writer") == 0,
              "all concurrent writers commit successfully");
    char concurrent_path[512];
    CHECK(snprintf(concurrent_path, sizeof concurrent_path, "%s/nonces",
                   concurrent_dir) < (int)sizeof concurrent_path,
          "concurrent journal pathname");
    struct stat concurrent_st;
    CHECK(stat(concurrent_path, &concurrent_st) == 0 &&
          concurrent_st.st_size == (off_t)(CONCURRENT_WRITERS * 65u),
          "concurrent journal contains exactly 16 complete records");
    for (unsigned i = 0; i < CONCURRENT_WRITERS; ++i) {
        char concurrent_digest[65];
        memset(concurrent_digest, '0', 64);
        concurrent_digest[0] = "0123456789abcdef"[i];
        concurrent_digest[64] = 0;
        CHECK(arcum_nonce_journal_seen(concurrent_dir, concurrent_digest) == 1,
              "every concurrent writer digest is present after reopen");
    }
    CHECK(unlink(concurrent_path) == 0 && rmdir(concurrent_dir) == 0,
          "cleanup concurrent journal fixture");

    /* All processes try to claim the exact same nonce at once. Exactly one
     * may append; every loser must observe the winner under the same lock. */
    char claim_race_dir[] = "/tmp/arcum-nonce-claim-race-XXXXXX";
    CHECK(mkdtemp(claim_race_dir), "create same-nonce atomic-claim fixture");
    int claim_gate[2];
    CHECK(pipe(claim_gate) == 0, "create atomic-claim start gate");
    pid_t claimers[CONCURRENT_WRITERS];
    char shared_digest[65];
    fill_digest(shared_digest, '9');
    for (unsigned i = 0; i < CONCURRENT_WRITERS; ++i) {
        claimers[i] = fork();
        CHECK(claimers[i] >= 0, "fork same-nonce claimant");
        if (claimers[i] == 0) {
            close(claim_gate[1]);
            char token;
            ssize_t got;
            do { got = read(claim_gate[0], &token, 1); }
            while (got < 0 && errno == EINTR);
            close(claim_gate[0]);
            if (got != 1) _exit(83);
            fsync_count = 0; fail_call = 0; crash_fsync_call = 0;
            crash_after_complete_write = 0; short_write_prefix = 0;
            int claim = arcum_nonce_journal_claim(claim_race_dir, shared_digest);
            _exit(claim == 0 ? 0 : claim == 1 ? 1 : 84);
        }
    }
    close(claim_gate[0]);
    char claim_tokens[CONCURRENT_WRITERS];
    memset(claim_tokens, 'c', sizeof claim_tokens);
    CHECK(write(claim_gate[1], claim_tokens, sizeof claim_tokens) ==
          (ssize_t)sizeof claim_tokens, "release all same-nonce claimers");
    CHECK(close(claim_gate[1]) == 0, "close same-nonce claim gate");
    unsigned claim_winners = 0, claim_duplicates = 0;
    for (unsigned i = 0; i < CONCURRENT_WRITERS; ++i) {
        int status = 0;
        pid_t got;
        do { got = waitpid(claimers[i], &status, 0); }
        while (got < 0 && errno == EINTR);
        CHECK(got == claimers[i] && WIFEXITED(status),
              "same-nonce claimant exited normally");
        if (WEXITSTATUS(status) == 0) claim_winners++;
        else if (WEXITSTATUS(status) == 1) claim_duplicates++;
        else CHECK(0, "same-nonce claimant returned only winner or duplicate");
    }
    CHECK(claim_winners == 1 && claim_duplicates == CONCURRENT_WRITERS - 1,
          "exactly one of 16 same-nonce processes wins atomic claim");
    char claim_race_path[512];
    CHECK(snprintf(claim_race_path, sizeof claim_race_path, "%s/nonces",
                   claim_race_dir) < (int)sizeof claim_race_path,
          "same-nonce journal pathname");
    struct stat claim_race_st;
    CHECK(stat(claim_race_path, &claim_race_st) == 0 &&
          claim_race_st.st_size == 65,
          "same-nonce race appends exactly one complete record");
    CHECK(arcum_nonce_journal_seen(claim_race_dir, shared_digest) == 1,
          "same-nonce race winner survives reopen");
    CHECK(unlink(claim_race_path) == 0 && rmdir(claim_race_dir) == 0,
          "cleanup same-nonce atomic-claim fixture");

    /* The journal has a strict 8 MiB bound. Exercise the largest
     * record-aligned file below that limit, then an aligned oversize file. */
    char capacity_dir[] = "/tmp/arcum-nonce-capacity-XXXXXX";
    CHECK(mkdtemp(capacity_dir), "create capacity-bound fixture");
    char capacity_path[512], capacity_digest[65], capacity_next[65];
    CHECK(snprintf(capacity_path, sizeof capacity_path, "%s/nonces",
                   capacity_dir) < (int)sizeof capacity_path,
          "capacity journal pathname");
    fill_digest(capacity_digest, 'a');
    fill_digest(capacity_next, 'b');
    const size_t max_bytes = 8u * 1024u * 1024u;
    const size_t max_valid_bytes = (max_bytes / 65u) * 65u;
    char record[65];
    memcpy(record, capacity_digest, 64);
    record[64] = '\n';
    char *capacity_data = malloc(max_valid_bytes);
    CHECK(capacity_data != NULL, "allocate maximum valid journal fixture");
    for (size_t offset = 0; offset < max_valid_bytes; offset += 65u)
        memcpy(capacity_data + offset, record, sizeof record);
    int capacity_fd = open(capacity_path,
                           O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    CHECK(capacity_fd >= 0, "create maximum valid journal");
    size_t capacity_written = 0;
    while (capacity_written < max_valid_bytes) {
        ssize_t wrote = write(capacity_fd, capacity_data + capacity_written,
                              max_valid_bytes - capacity_written);
        if (wrote < 0 && errno == EINTR) continue;
        CHECK(wrote > 0, "write maximum valid journal fixture");
        capacity_written += (size_t)wrote;
    }
    free(capacity_data);
    CHECK(fsync(capacity_fd) == 0 && close(capacity_fd) == 0,
          "sync maximum valid journal fixture");
    struct stat capacity_st;
    CHECK(stat(capacity_path, &capacity_st) == 0 &&
          (size_t)capacity_st.st_size == max_valid_bytes,
          "maximum journal is record-aligned below 8 MiB");
    CHECK(arcum_nonce_journal_seen(capacity_dir, capacity_digest) == 1,
          "reader accepts the maximum valid record-aligned journal");
    CHECK(arcum_nonce_journal_commit(capacity_dir, capacity_next) == -1,
          "commit refuses to exceed the 8 MiB journal bound");
    CHECK(arcum_nonce_journal_claim(capacity_dir, capacity_next) == -1,
          "atomic claim refuses to exceed the 8 MiB journal bound");
    CHECK(stat(capacity_path, &capacity_st) == 0 &&
          (size_t)capacity_st.st_size == max_valid_bytes,
          "capacity refusal leaves maximum journal unchanged");

    capacity_fd = open(capacity_path, O_WRONLY | O_APPEND | O_CLOEXEC);
    CHECK(capacity_fd >= 0 &&
          write(capacity_fd, record, sizeof record) == (ssize_t)sizeof record &&
          fsync(capacity_fd) == 0 && close(capacity_fd) == 0,
          "construct aligned journal just above 8 MiB");
    CHECK(arcum_nonce_journal_seen(capacity_dir, capacity_digest) == -1,
          "reader rejects journal larger than 8 MiB");
    CHECK(arcum_nonce_journal_commit(capacity_dir, capacity_next) == -1,
          "commit rejects oversized journal before append");
    CHECK(arcum_nonce_journal_claim(capacity_dir, capacity_next) == -1,
          "atomic claim rejects oversized journal before append");
    CHECK(unlink(capacity_path) == 0 && rmdir(capacity_dir) == 0,
          "cleanup capacity-bound fixture");

    CHECK(unlink(path) == 0 && rmdir(dir) == 0,
          "cleanup existing-journal fixture");
    CHECK(unlink(new_path) == 0 && rmdir(new_dir) == 0,
          "cleanup new-journal fixture");
    puts("PASS nonce journal fsync errors fail closed; three process-crash cutpoints reopen with replay detection");
    puts("PASS nonce journal rejects all 64 incomplete 1..64-byte record prefixes and refuses further append");
    puts("PASS nonce journal accepts the largest record-aligned file below 8 MiB and rejects oversized journals");
    puts("PASS 16 simultaneous unique nonce claims all serialize and sync complete records");
    puts("PASS 16 simultaneous same-nonce claims produce exactly one winner and 15 replay refusals");
    puts("PASS atomic nonce claim fails closed on file/directory fsync uncertainty, corruption and capacity limits");
    puts("BOUNDARY process death/reopen in one kernel only; no physical power-loss or directory-durability claim");
    return 0;
}
