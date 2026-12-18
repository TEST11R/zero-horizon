/* T-086: deterministic adversarial ancestor rename and symlink replacement.
 * Verify that key READ and WRITE stay anchored to the open directory fd.
 * No threads or timing assumptions: a linker wrap swaps the parent path
 * immediately after the final parent-directory openat() succeeds.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "owner_keyfile.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *vault, *moved, *decoy;
static int attack_armed, attack_fired, attack_error;
extern int __real_openat(int dirfd, const char *pathname, int flags, ...);
int __wrap_openat(int dirfd, const char *pathname, int flags, ...) {
    int result;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode_t mode = (mode_t)va_arg(args, int);
        va_end(args);
        result = __real_openat(dirfd, pathname, flags, mode);
    } else {
        result = __real_openat(dirfd, pathname, flags);
    }
    if (result >= 0 && attack_armed && (flags & O_DIRECTORY) &&
        strcmp(pathname, "vault") == 0) {
        attack_armed = 0;
        if (rename(vault, moved) != 0 || symlink(decoy, vault) != 0)
            attack_error = 1;
        else
            attack_fired++;
    }
    return result;
}

#define CHECK(ok, msg) do { if (!(ok)) { \
    fprintf(stderr, "FAIL T-086 %s at line %d (errno=%d)\n", msg, __LINE__, errno); \
    return 1; } } while (0)

static void seed(uint8_t key[32], unsigned base) {
    for (int i = 0; i < 32; ++i) key[i] = (uint8_t)(base + (unsigned)i * 13u);
}

static int matches(const char *file, const uint8_t expected[32]) {
    uint8_t out[32] = {0};
    int ok = arcum_owner_read_key32(file, out, 1) == 0 &&
             memcmp(out, expected, sizeof out) == 0;
    explicit_bzero(out, sizeof out);
    return ok;
}

int main(void) {
    char dir[] = "/tmp/arcum-dirfd-race-XXXXXX";
    CHECK(mkdtemp(dir) != NULL, "fixture");
    char p_vault[512], p_moved[512], p_decoy[512];
    char vkey[512], mkey[512], dkey[512];
    CHECK(snprintf(p_vault, sizeof p_vault, "%s/vault", dir) < (int)sizeof p_vault, "vault name");
    CHECK(snprintf(p_moved, sizeof p_moved, "%s/moved", dir) < (int)sizeof p_moved, "moved name");
    CHECK(snprintf(p_decoy, sizeof p_decoy, "%s/decoy", dir) < (int)sizeof p_decoy, "decoy name");
    CHECK(snprintf(vkey, sizeof vkey, "%s/key", p_vault) < (int)sizeof vkey, "vault key");
    CHECK(snprintf(mkey, sizeof mkey, "%s/key", p_moved) < (int)sizeof mkey, "moved key");
    CHECK(snprintf(dkey, sizeof dkey, "%s/key", p_decoy) < (int)sizeof dkey, "decoy key");
    vault = p_vault; moved = p_moved; decoy = p_decoy;
    CHECK(mkdir(vault, 0700) == 0 && mkdir(decoy, 0700) == 0, "private dirs");
    uint8_t owner[32], forged[32];
    seed(owner, 17); seed(forged, 193);
    CHECK(arcum_owner_write_new_key32(dkey, forged) == 0, "forged decoy fixture");

    attack_armed = 1;
    CHECK(arcum_owner_write_new_key32(vkey, owner) == 0, "create anchored despite rename");
    CHECK(attack_fired == 1 && !attack_error, "write attack executed");
    CHECK(matches(mkey, owner), "winner stored in original dirfd");
    CHECK(matches(dkey, forged), "attacker decoy not overwritten");
    uint8_t unexpected[32]; memset(unexpected, 0xa5, sizeof unexpected);
    CHECK(arcum_owner_read_key32(vkey, unexpected, 1) != 0, "symlinked parent rejected after attack");
    for (size_t i=0; i<sizeof unexpected; i++) CHECK(unexpected[i]==0, "failure output zero");
    CHECK(unlink(vault) == 0 && rename(moved, vault) == 0, "restore original vault");

    attack_armed = 1;
    CHECK(arcum_owner_read_key32(vkey, unexpected, 1) == 0, "read anchored despite rename");
    CHECK(attack_fired == 2 && !attack_error, "read attack executed");
    CHECK(memcmp(unexpected, owner, sizeof owner) == 0, "authentic key returned");
    CHECK(matches(dkey, forged) && matches(mkey, owner), "source and decoy intact");
    CHECK(unlink(vault)==0 && rename(moved, vault)==0, "restore after read");
    CHECK(unlink(vkey)==0 && unlink(dkey)==0 &&
          rmdir(vault)==0 && rmdir(decoy)==0 && rmdir(dir)==0, "cleanup");
    explicit_bzero(owner, sizeof owner);
    explicit_bzero(forged, sizeof forged);
    explicit_bzero(unexpected, sizeof unexpected);
    puts("PASS T-086 anchored key dirfd: write/read resist deterministic ancestor rename and symlink swap");
    return 0;
}
