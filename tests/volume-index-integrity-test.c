/* Malicious on-disk index/header mutation regression.
 *
 * The empty object index in a new Arcum volume is STILL AES-GCM encrypted:
 * length=8. A hostile host root may alter the length field, but MUST NOT
 * convert an unauthenticated index into a valid "empty" object list.
 *
 * No production broker or DEK release path used. This test creates a fresh
 * volume with disposable owner keys and mutates the file directly.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_memfd_secret
#define __NR_memfd_secret 447
#endif

#define CHECK(ok, what) do { if (!(ok)) { \
    fprintf(stderr, "FAIL volume-index %s line=%d errno=%d\n", what, __LINE__, errno); \
    return 1; \
} } while (0)

static int overwrite(int fd, off_t offset, const uint8_t *p, size_t n) {
    if (pwrite(fd, p, n, offset) != (ssize_t)n) return -1;
    return fsync(fd);
}
static int expect_integrity(const char *file, const uint8_t dek[32],
                            const char *name, const char *reason) {
    uint8_t *plaintext = NULL;
    size_t len = 0;
    int get_rc = volume_get(file, dek, name, &plaintext, &len);
    if (plaintext) {
        arcum_cleanse(plaintext, len);
        free(plaintext);
        fprintf(stderr, "FAIL unexpected plaintext after %s\n", reason);
        return -1;
    }
    static const uint8_t value[] = "not-committed";
    int put_rc = volume_put(file, dek, name, value, sizeof value - 1);
    if (get_rc != AR_INTEGRITY || put_rc != AR_INTEGRITY) {
        fprintf(stderr, "FAIL %s GET=%d PUT=%d expected=%d\n",
                reason, get_rc, put_rc, AR_INTEGRITY);
        return -1;
    }
    return 0;
}
static int expect_value(const char *file, const uint8_t dek[32],
                        const char *name, const uint8_t *expected, size_t expected_len) {
    uint8_t *pt = NULL;
    size_t n = 0;
    int rc = volume_get(file, dek, name, &pt, &n);
    int ok = rc == AR_OK && pt && n == expected_len &&
             memcmp(pt, expected, expected_len) == 0;
    if (pt) {
        arcum_cleanse(pt, n ? n : 1);
        free(pt);
    }
    return ok ? 0 : -1;
}

int main(void) {
    /* The existing AEAD implementation requires secretmem scratch; a
     * capable build with this syscall disabled must not claim a PASS. */
    int secret_fd = (int)syscall(__NR_memfd_secret, 0);
    if (secret_fd < 0) {
        if (errno == ENOSYS || errno == EPERM || errno == EACCES ||
            errno == EOPNOTSUPP) {
            puts("BLOCKED volume index test: memfd_secret unavailable");
            return 77;
        }
        fprintf(stderr, "FAIL volume index secretmem probe errno=%d\n", errno);
        return 1;
    }
    close(secret_fd);
    CHECK(arcum_crypto_init() == 0, "crypto init");
    char root[] = "/tmp/arcum-volume-index-XXXXXX";
    CHECK(mkdtemp(root) != NULL, "temporary directory");
    char volume[512];
    CHECK(snprintf(volume, sizeof volume, "%s/volume.arcum", root) <
          (int)sizeof volume, "volume path");
    uint8_t ed_pub[32], ed_priv[32], x_pub[32], x_priv[32], dek[32];
    CHECK(arcum_ed25519_keygen(ed_pub, ed_priv) == 0, "owner ed25519");
    CHECK(arcum_x25519_keygen(x_pub, x_priv) == 0, "owner x25519");
    CHECK(volume_create(volume, ed_pub, x_pub) == AR_OK, "create encrypted index");
    CHECK(volume_owner_unwrap(volume, x_priv, dek) == AR_OK, "owner unwrap");

    uint8_t *not_found = NULL;
    size_t not_found_len = 0;
    CHECK(volume_get(volume, dek, "entry", &not_found, &not_found_len) ==
          AR_NOTFOUND && not_found == NULL, "authenticated empty index");

    int fd = open(volume, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    CHECK(fd >= 0, "open disposable volume");
    uint8_t length[4], tag[16], stable_before[32], stable_after[32];
    CHECK(pread(fd, length, sizeof length, ARCUM_OFF_INDEX_CT_LEN) ==
          (ssize_t)sizeof length, "read index length");
    CHECK(pread(fd, tag, sizeof tag, ARCUM_OFF_INDEX_TAG) ==
          (ssize_t)sizeof tag, "read index tag");
    CHECK(length[0] == 8 && length[1] == 0 && length[2] == 0 &&
          length[3] == 0, "new empty index length authenticated as 8");
    CHECK(volume_stable_hash(volume, stable_before) == AR_OK, "baseline stable hash");

    const uint8_t zero_length[4] = {0,0,0,0};
    CHECK(overwrite(fd, ARCUM_OFF_INDEX_CT_LEN, zero_length, 4) == 0,
          "inject zero index length");
    CHECK(volume_stable_hash(volume, stable_after) == AR_OK &&
          memcmp(stable_before, stable_after, 32) == 0,
          "zero index length is outside the stable prefix");
    CHECK(expect_integrity(volume, dek, "entry", "zero-length index") == 0,
          "reject unauthenticated zero-length index on GET and PUT");
    CHECK(overwrite(fd, ARCUM_OFF_INDEX_CT_LEN, length, 4) == 0,
          "restore authenticated index length");

    static const uint8_t value[] = "private-index-integrity";
    CHECK(volume_put(volume, dek, "entry", value, sizeof value - 1) == AR_OK,
          "normal authenticated PUT");
    CHECK(expect_value(volume, dek, "entry", value, sizeof value - 1) == 0,
          "normal authenticated GET");

    /* This is a genuine DAC test when not root. The previous GET used
     * O_RDWR and was denied by a mode-0400 encrypted-volume file even
     * though it never wrote data. Never claim DAC proof as root (which
     * may have CAP_DAC_OVERRIDE). */
    if (geteuid() != 0) {
        CHECK(chmod(volume, 0400) == 0, "make encrypted volume read-only");
        CHECK(expect_value(volume, dek, "entry", value, sizeof value - 1) == 0,
              "GET requires only read permission");
        static const uint8_t forbidden[] = "not-written";
        CHECK(volume_put(volume, dek, "entry", forbidden,
                         sizeof forbidden - 1) != AR_OK,
              "PUT must not succeed on mode-0400 volume");
        CHECK(chmod(volume, 0600) == 0, "restore writable encrypted volume");
    } else {
        puts("SKIP mode-0400 DAC regression: effective UID 0");
    }


    CHECK(pread(fd, length, sizeof length, ARCUM_OFF_INDEX_CT_LEN) ==
          (ssize_t)sizeof length, "read populated index length");
    CHECK(pread(fd, tag, sizeof tag, ARCUM_OFF_INDEX_TAG) ==
          (ssize_t)sizeof tag, "read populated index tag");
    CHECK(overwrite(fd, ARCUM_OFF_INDEX_CT_LEN, zero_length, 4) == 0,
          "zero populated index length");
    CHECK(expect_integrity(volume, dek, "entry", "populated zero index") == 0,
          "populated index cannot be hidden");
    CHECK(overwrite(fd, ARCUM_OFF_INDEX_CT_LEN, length, 4) == 0,
          "restore populated index length");

    uint8_t corrupted_tag[16];
    memcpy(corrupted_tag, tag, sizeof tag);
    corrupted_tag[0] ^= 1;
    CHECK(overwrite(fd, ARCUM_OFF_INDEX_TAG, corrupted_tag, sizeof corrupted_tag) == 0,
          "inject wrong GCM tag");
    CHECK(expect_integrity(volume, dek, "entry", "forged index tag") == 0,
          "corrupted GCM tag denied");
    CHECK(overwrite(fd, ARCUM_OFF_INDEX_TAG, tag, sizeof tag) == 0,
          "restore authentic GCM tag");
    uint8_t index_byte;
    CHECK(pread(fd, &index_byte, 1, ARCUM_INDEX_OFF) == 1,
          "read encrypted index byte");
    uint8_t changed_index = (uint8_t)(index_byte ^ 1);
    CHECK(overwrite(fd, ARCUM_INDEX_OFF, &changed_index, 1) == 0,
          "flip encrypted index ciphertext");
    CHECK(expect_integrity(volume, dek, "entry", "modified index ciphertext") == 0,
          "index ciphertext modification denied");
    CHECK(overwrite(fd, ARCUM_INDEX_OFF, &index_byte, 1) == 0,
          "restore encrypted index ciphertext");


    const uint8_t short_length[4] = {7,0,0,0};
    CHECK(overwrite(fd, ARCUM_OFF_INDEX_CT_LEN, short_length, 4) == 0,
          "index length below minimum");
    CHECK(expect_integrity(volume, dek, "entry", "undersized index") == 0,
          "undersized index denied");
    const uint8_t huge_length[4] = {0xff,0xff,0xff,0x7f};
    CHECK(overwrite(fd, ARCUM_OFF_INDEX_CT_LEN, huge_length, 4) == 0,
          "index length over maximum");
    CHECK(expect_integrity(volume, dek, "entry", "oversized index") == 0,
          "oversized index denied");
    CHECK(overwrite(fd, ARCUM_OFF_INDEX_CT_LEN, length, 4) == 0,
          "restore index length");
    CHECK(expect_value(volume, dek, "entry", value, sizeof value - 1) == 0,
          "valid file remains decryptable after restoring header");

    close(fd);
    arcum_cleanse(dek, sizeof dek);
    arcum_cleanse(x_priv, sizeof x_priv);
    arcum_cleanse(ed_priv, sizeof ed_priv);
    unlink(volume);
    rmdir(root);
    puts("PASS encrypted volume index length 0/short/oversize and GCM tag tamper rejected");
    return 0;
}
