/* Unprivileged nonce-journal integrity and durability regression.
 * No KVM, BPF, crypto, AppArmor, secretmem or root capabilities needed. */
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
#include <unistd.h>

#define CHECK(x, msg) do { if (!(x)) { \
    fprintf(stderr, "FAIL nonce-journal %s at line %d errno=%d\n", \
            msg, __LINE__, errno); return 1; \
} } while (0)

static int change_byte(const char *path, off_t where, char value) {
    int fd = open(path, O_RDWR | O_NOFOLLOW);
    if (fd < 0) return -1;
    int rc = pwrite(fd, &value, 1, where) == 1 ? 0 : -1;
    if (close(fd) != 0) rc = -1;
    return rc;
}
int main(void) {
    char home[] = "/tmp/arcum-nonce-journal-XXXXXX";
    CHECK(mkdtemp(home), "create private fixture");
    char path[512], alias[512], external[512];
    CHECK(snprintf(path, sizeof path, "%s/nonces", home) <
          (int)sizeof path, "record path");
    CHECK(snprintf(alias, sizeof alias, "%s/alias", home) <
          (int)sizeof alias, "alias path");
    CHECK(snprintf(external, sizeof external, "%s/other", home) <
          (int)sizeof external, "external path");
    char a[65], b[65], upper[65], invalid[65];
    memset(a, 'a', 64); a[64] = 0;
    memset(b, 'b', 64); b[64] = 0;
    memset(upper, 'A', 64); upper[64] = 0;
    memset(invalid, 'a', 64); invalid[5] = '/'; invalid[64] = 0;

    CHECK(arcum_nonce_journal_seen(home, a) == 0, "missing journal means fresh");
    CHECK(arcum_nonce_journal_commit(home, a) == 0, "durably commit first nonce");
    CHECK(arcum_nonce_journal_seen(home, a) == 1, "detect replayed first nonce");
    CHECK(arcum_nonce_journal_seen(home, b) == 0, "second nonce still fresh");
    CHECK(arcum_nonce_journal_commit(home, b) == 0, "durably commit second nonce");
    CHECK(arcum_nonce_journal_seen(home, b) == 1, "detect replayed second nonce");
    char claim_digest[65];
    memset(claim_digest, 'c', 64);
    claim_digest[64] = 0;
    CHECK(arcum_nonce_journal_claim(home, claim_digest) == 0,
          "atomic claim accepts fresh digest");
    CHECK(arcum_nonce_journal_claim(home, claim_digest) == 1,
          "atomic claim rejects duplicate digest");
    CHECK(arcum_nonce_journal_seen(home, claim_digest) == 1,
          "atomic claim is visible to replay lookup");
    struct stat st;
    CHECK(stat(path, &st) == 0 && st.st_size == 195 &&
          (st.st_mode & 077) == 0, "three exact 65-byte private records including atomic claim");
    CHECK(arcum_nonce_journal_seen(home, upper) == -1,
          "reject uppercase digest lookup");
    CHECK(arcum_nonce_journal_commit(home, invalid) == -1,
          "reject malformed digest append");
    CHECK(arcum_nonce_journal_commit(home, "") == -1,
          "reject empty digest append");
    CHECK(arcum_nonce_journal_seen(home, "abc") == -1,
          "reject short digest lookup without reading beyond terminator");
    CHECK(arcum_nonce_journal_commit(home, "abc") == -1,
          "reject short digest append without reading beyond terminator");
    CHECK(arcum_nonce_journal_claim(home, "abc") == -1,
          "reject short digest claim without reading beyond terminator");
    char digest_length_probe[68];
    for (size_t length = 0; length <= 66u; ++length) {
        if (length == 64u) continue;
        memset(digest_length_probe, 'a', length);
        digest_length_probe[length] = 0;
        CHECK(arcum_nonce_journal_seen(home, digest_length_probe) == -1,
              "reject every non-64-byte digest lookup length");
        CHECK(arcum_nonce_journal_commit(home, digest_length_probe) == -1,
              "reject every non-64-byte digest append length");
        CHECK(arcum_nonce_journal_claim(home, digest_length_probe) == -1,
              "reject every non-64-byte digest claim length");
    }

    CHECK(change_byte(path, 64, '!') == 0, "inject malformed record terminator");
    CHECK(arcum_nonce_journal_seen(home, a) == -1,
          "reject malformed record even when first nonce would match");
    CHECK(change_byte(path, 64, '\n') == 0, "restore first record");
    CHECK(change_byte(path, 90, 'Z') == 0, "inject nonlowercase hex into second");
    CHECK(arcum_nonce_journal_seen(home, a) == -1,
          "reject malformed trailing journal record");
    CHECK(change_byte(path, 90, 'b') == 0, "restore second record");
    CHECK(arcum_nonce_journal_seen(home, a) == 1, "recover after repair");

    int fd = open(path, O_WRONLY | O_APPEND | O_NOFOLLOW);
    CHECK(fd >= 0 && write(fd, "x", 1) == 1, "inject incomplete record");
    CHECK(close(fd) == 0, "close corrupted journal");
    CHECK(arcum_nonce_journal_seen(home, a) == -1, "reject truncated record");
    CHECK(arcum_nonce_journal_commit(home, b) == -1,
          "refuse append to truncated record");
    CHECK(truncate(path, 130) == 0, "repair journal length");

    CHECK(link(path, alias) == 0, "create hardlink alias");
    CHECK(arcum_nonce_journal_seen(home, a) == -1,
          "reject multi-link journal read");
    CHECK(arcum_nonce_journal_commit(home, b) == -1,
          "reject multi-link journal append");
    CHECK(unlink(alias) == 0, "drop hardlink alias");
    CHECK(chmod(path, 0644) == 0, "broaden journal permissions");
    CHECK(arcum_nonce_journal_seen(home, a) == -1,
          "reject world-readable journal");
    CHECK(arcum_nonce_journal_commit(home, b) == -1,
          "reject world-readable append");
    CHECK(chmod(path, 0600) == 0, "restore private journal permissions");
    CHECK(chmod(home, 0755) == 0, "broaden runtime directory permissions");
    CHECK(arcum_nonce_journal_seen(home, a) == -1,
          "reject group/world-accessible runtime directory read");
    CHECK(arcum_nonce_journal_commit(home, b) == -1,
          "reject group/world-accessible runtime directory append");
    CHECK(arcum_nonce_journal_claim(home, b) == -1,
          "reject group/world-accessible runtime directory claim");
    CHECK(chmod(home, 0700) == 0, "restore private runtime directory");

    char dir_alias[512];
    CHECK(snprintf(dir_alias, sizeof dir_alias, "%s/dir-alias", home) <
          (int)sizeof dir_alias, "runtime directory alias path");
    CHECK(symlink(home, dir_alias) == 0, "create runtime directory symlink");
    CHECK(arcum_nonce_journal_seen(dir_alias, a) == -1,
          "reject symlinked runtime directory read");
    CHECK(arcum_nonce_journal_commit(dir_alias, b) == -1,
          "reject symlinked runtime directory append");
    CHECK(arcum_nonce_journal_claim(dir_alias, b) == -1,
          "reject symlinked runtime directory claim");
    CHECK(unlink(dir_alias) == 0, "remove runtime directory symlink");

    CHECK(unlink(path) == 0, "remove journal before FIFO substitution");
    CHECK(mkfifo(path, 0600) == 0, "replace journal with FIFO");
    CHECK(arcum_nonce_journal_seen(home, a) == -1,
          "reject FIFO journal read without blocking");
    CHECK(arcum_nonce_journal_commit(home, a) == -1,
          "reject FIFO journal append without blocking");
    CHECK(arcum_nonce_journal_claim(home, a) == -1,
          "reject FIFO journal claim without blocking");
    CHECK(unlink(path) == 0, "remove FIFO journal fixture");
    fd = open(external, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && write(fd, "safe", 4) == 4 && close(fd) == 0,
          "create external fixture");
    CHECK(symlink(external, path) == 0, "replace journal with symlink");
    CHECK(arcum_nonce_journal_seen(home, a) == -1, "refuse symlink read");
    CHECK(arcum_nonce_journal_commit(home, a) == -1, "refuse symlink write");
    CHECK(arcum_nonce_journal_claim(home, a) == -1, "refuse symlink claim");
    char bytes[4];
    fd = open(external, O_RDONLY);
    CHECK(fd >= 0 && read(fd, bytes, sizeof bytes) == 4 &&
          memcmp(bytes, "safe", 4) == 0 && close(fd) == 0,
          "symlink target unchanged");
    CHECK(unlink(path) == 0, "remove symlink");
    CHECK(arcum_nonce_journal_commit(home, a) == 0,
          "new private journal starts after removal");
    CHECK(arcum_nonce_journal_seen(home, a) == 1,
          "freshly committed journal can be read");

    CHECK(unlink(external) == 0 && unlink(path) == 0 &&
          rmdir(home) == 0, "cleanup fixtures");
    puts("PASS nonce journal exact records, durable append, corruption, symlink, alias and mode rejection");
    return 0;
}
