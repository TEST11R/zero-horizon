/* Disposable Linux memfd_secret broker identity test (not production).
 * Exit 0 PASS, 1 FAIL, 77 BLOCKED (feature unavailable).
 */
#include "arcum.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>
#include <dirent.h>

#define CHECK(x, s) do { if (!(x)) { fprintf(stderr, "FAIL %s line=%d\n", s, __LINE__); return 1; } } while (0)

static int count_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)))
        if (e->d_name[0] != '.') n++;
    closedir(d);
    return n;
}

int main(void) {
    struct arcum_broker_identity id = {0};
    int before = count_fds();
    if (arcum_broker_identity_generate(&id) != 0) {
        int e = errno;
        if (e == ENOSYS || e == EPERM || e == EACCES ||
            e == EOPNOTSUPP || e == ENOMEM) {
            fprintf(stderr, "BLOCKED broker identity secretmem errno=%d\n", e);
            return 77;
        }
        fprintf(stderr, "FAIL broker identity generation errno=%d\n", e);
        return 1;
    }
    CHECK(count_fds() == before, "secret fd closed after mmap");
    CHECK(id.private_page && id.page_len == 4096, "secret page mapped");
    CHECK(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0, "non-dumpable");
    struct rlimit core = {0};
    CHECK(getrlimit(RLIMIT_CORE, &core) == 0 && core.rlim_cur == 0, "core disabled");
    static const uint8_t message[] = "arcum-test-broker-hello";
    uint8_t sig[64];
    CHECK(arcum_broker_identity_sign(&id, message, sizeof message - 1, sig) == 0,
          "identity sign");
    CHECK(arcum_ed25519_verify(id.public_key, message,
                                sizeof message - 1, sig) == 0, "identity verify");
    sig[0] ^= 1;
    CHECK(arcum_ed25519_verify(id.public_key, message,
                                sizeof message - 1, sig) != 0, "tamper denied");
    CHECK(arcum_broker_identity_generate(&id) != 0, "duplicate generation refused");
    arcum_broker_identity_destroy(&id);
    CHECK(id.private_page == NULL && id.page_len == 0,
          "identity wiped and unmapped");
    puts("PASS ephemeral broker identity in secretmem with FD closed, non-dumpable and signing");
    return 0;
}
