/* Ephemeral broker Ed25519 identity with no persisted private key.
 * Private key lives in one memfd_secret page with its FD closed.
 * This is a pre-arming component, NOT a substitute for an outward root seal.
 * Identity pinning MUST happen before hostile root arrives and the same
 * process must arm, otherwise a new identity must be enrolled.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_memfd_secret
#define __NR_memfd_secret 447
#endif

int arcum_broker_identity_generate(struct arcum_broker_identity *id) {
    if (!id || id->private_page != NULL || id->page_len != 0) return -1;
    if (arcum_crypto_init() != 0) return -1;
    /* Deny core dumps as early as possible. MADV_DONTDUMP alone is not
     * sufficient for secretmem pages (see project T-015). */
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) return -1;
    struct rlimit core = {.rlim_cur = 0, .rlim_max = 0};
    if (setrlimit(RLIMIT_CORE, &core) != 0) return -1;
    const size_t page = 4096;
    int fd = (int)syscall(__NR_memfd_secret, 0);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)page) != 0) {close(fd);return -1;}
    void *secret = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    /* Closing the live secretmem fd is mandatory: pidfd_getfd+ mmap can
     * otherwise duplicate the descriptor and extract the private key. */
    int close_rc = close(fd);
    if (secret == MAP_FAILED || close_rc != 0) {
        if (secret != MAP_FAILED) munmap(secret, page);
        return -1;
    }
    if (madvise(secret, page, MADV_DONTDUMP) != 0) {
        munmap(secret, page);
        return -1;
    }
    uint8_t priv[32] = {0}, pub[32] = {0};
    int rc = arcum_ed25519_keygen(pub, priv);
    if (rc == 0) {
        memcpy(secret, priv, sizeof priv);
        memcpy(id->public_key, pub, sizeof pub);
        id->private_page = secret;
        id->page_len = page;
    } else {
        arcum_cleanse(secret, page);
        munmap(secret, page);
    }
    arcum_cleanse(priv, sizeof priv);
    arcum_cleanse(pub, sizeof pub);
    return rc;
}

int arcum_broker_identity_sign(const struct arcum_broker_identity *id,
                                const uint8_t *msg, size_t n,
                                uint8_t sig[64]) {
    if (!id || !id->private_page || id->page_len != 4096 ||
        !sig || (!msg && n)) return -1;
    return arcum_ed25519_sign((const uint8_t *)id->private_page, msg, n, sig);
}

void arcum_broker_identity_destroy(struct arcum_broker_identity *id) {
    if (!id) return;
    if (id->private_page && id->page_len == 4096) {
        arcum_cleanse(id->private_page, id->page_len);
        munmap(id->private_page, id->page_len);
    }
    arcum_cleanse(id, sizeof *id);
}
