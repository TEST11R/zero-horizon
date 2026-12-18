#include "arcum.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

struct objrec {
    char name[64];
    uint64_t plain_len;
    uint64_t file_off;
    uint64_t cipher_len;
    uint8_t nonce[12];
    uint8_t tag[16];
};

#define REC_SIZE (64 + 8 + 8 + 8 + 12 + 16)

static int open_volume(const char *path, int flags, mode_t mode) {
    int fd = open(path, flags, mode);
    if (fd < 0 && errno == ELOOP) return -AR_SYMLINK;
    if (fd < 0) return -AR_ERR;
    return fd;
}

static int read_full(int fd, void *buf, size_t n) {
    uint8_t *p = buf;
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, p + off, n - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        /* A zero-progress write is not success. Never spin forever if
         * the filesystem/device reports zero for a nonempty write. */
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int check_magic(const uint8_t hdr[ARCUM_HEADER_SIZE]) {
    if (memcmp(hdr, "ARCZVOL1", 8) != 0) return -1;
    if (get_u32(hdr + 8) != 1) return -1;
    if (get_u32(hdr + 12) != ARCUM_HEADER_SIZE) return -1;
    return 0;
}

int volume_read_header(const char *path, uint8_t hdr[ARCUM_HEADER_SIZE]) {
    int fd = open_volume(path, O_RDONLY | O_NOFOLLOW, 0);
    if (fd < 0) return -fd;
    int rc = AR_ERR;
    if (read_full(fd, hdr, ARCUM_HEADER_SIZE) == 0 && check_magic(hdr) == 0) rc = AR_OK;
    close(fd);
    return rc;
}

int volume_stable_hash(const char *path, uint8_t out[32]) {
    uint8_t hdr[ARCUM_HEADER_SIZE];
    int rc = volume_read_header(path, hdr);
    if (rc != AR_OK) return rc;
    rc = arcum_sha256(hdr, ARCUM_STABLE_LEN, out);
    arcum_cleanse(hdr, sizeof hdr);
    return rc == 0 ? AR_OK : AR_ERR;
}

static int wrap_dek(const uint8_t owner_x_pub[32], const uint8_t dek[32], uint8_t eph_pub[32],
                    uint8_t nonce[12], uint8_t wrapped[48]) {
    uint8_t eph_priv[32], shared[32], key[32];
    int rc = AR_ERR;
    if (arcum_x25519_keygen(eph_pub, eph_priv) != 0) goto out;
    if (arcum_random(nonce, 12) != 0) goto out;
    if (arcum_x25519_shared(eph_priv, owner_x_pub, shared) != 0) goto out;
    if (arcum_hkdf_sha256(key, shared, 32, nonce, 12, "arcum-zero-dek-wrap-v1") != 0) goto out;
    if (arcum_aead_encrypt(key, nonce, (const uint8_t *)"ARCZ-WRAP-v1", 12, dek, 32, wrapped, wrapped + 32) != 0)
        goto out;
    rc = AR_OK;
out:
    arcum_cleanse(eph_priv, sizeof eph_priv);
    arcum_cleanse(shared, sizeof shared);
    arcum_cleanse(key, sizeof key);
    return rc;
}

static int unwrap_with(const uint8_t priv[32], const uint8_t eph_pub[32], const uint8_t nonce[12],
                       const uint8_t wrapped[48], uint8_t dek[32], const char *info, const char *aad) {
    uint8_t shared[32], key[32];
    int rc = AR_INTEGRITY;
    if (arcum_x25519_shared(priv, eph_pub, shared) != 0) goto out;
    if (arcum_hkdf_sha256(key, shared, 32, nonce, 12, info) != 0) goto out;
    if (arcum_aead_decrypt(key, nonce, (const uint8_t *)aad, strlen(aad), wrapped, 32, wrapped + 32, dek) != 0)
        goto out;
    rc = AR_OK;
out:
    arcum_cleanse(shared, sizeof shared);
    arcum_cleanse(key, sizeof key);
    if (rc != AR_OK) arcum_cleanse(dek, 32);
    return rc;
}

static int encrypt_index(const uint8_t dek[32], const struct objrec *recs, uint32_t count,
                         uint8_t nonce[12], uint8_t *ct, uint32_t *ct_len, uint8_t tag[16]) {
    if (count > ARCUM_MAX_OBJECTS) return AR_FULL;
    size_t plain_len = 8 + (size_t)count * REC_SIZE;
    if (plain_len > ARCUM_INDEX_MAX) return AR_FULL;
    uint8_t *plain = calloc(1, plain_len);
    if (!plain) return AR_ERR;
    put_u32(plain, count);
    put_u32(plain + 4, 0);
    for (uint32_t i = 0; i < count; i++) {
        uint8_t *r = plain + 8 + (size_t)i * REC_SIZE;
        memcpy(r, recs[i].name, 64);
        put_u64(r + 64, recs[i].plain_len);
        put_u64(r + 72, recs[i].file_off);
        put_u64(r + 80, recs[i].cipher_len);
        memcpy(r + 88, recs[i].nonce, 12);
        memcpy(r + 100, recs[i].tag, 16);
    }
    if (arcum_random(nonce, 12) != 0) {
        arcum_cleanse(plain, plain_len);
        free(plain);
        return AR_ERR;
    }
    int rc = arcum_aead_encrypt(dek, nonce, (const uint8_t *)"ARCZ-INDEX-v1", 13, plain, plain_len, ct, tag);
    arcum_cleanse(plain, plain_len);
    free(plain);
    if (rc != 0) return AR_ERR;
    *ct_len = (uint32_t)plain_len;
    return AR_OK;
}

static int decrypt_index(const uint8_t dek[32], const uint8_t hdr[ARCUM_HEADER_SIZE],
                         struct objrec *recs, uint32_t *count) {
    uint32_t ct_len = get_u32(hdr + ARCUM_OFF_INDEX_CT_LEN);
    /* There is no valid unencrypted or absent index. Even a new empty
     * volume has an AES-GCM authenticated 8-byte index (count=0, flags=0).
     * Treat ct_len=0 as corruption, never as an empty volume: otherwise
     * an attacker able to edit the header could erase the index length
     * and bypass authentication, causing false NOTFOUND and letting PUT
     * overwrite metadata without first verifying the original index. */
    if (ct_len < 8 || ct_len > ARCUM_INDEX_MAX) return AR_INTEGRITY;
    uint8_t *plain = malloc(ct_len);
    if (!plain) return AR_ERR;
    int rc = arcum_aead_decrypt(dek, hdr + ARCUM_OFF_INDEX_NONCE, (const uint8_t *)"ARCZ-INDEX-v1", 13,
                                hdr + ARCUM_INDEX_OFF, ct_len, hdr + ARCUM_OFF_INDEX_TAG, plain);
    if (rc != 0) {
        arcum_cleanse(plain, ct_len);
        free(plain);
        return AR_INTEGRITY;
    }
    uint32_t n = get_u32(plain);
    if (n > ARCUM_MAX_OBJECTS || 8 + (size_t)n * REC_SIZE != ct_len) {
        arcum_cleanse(plain, ct_len);
        free(plain);
        return AR_INTEGRITY;
    }
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *r = plain + 8 + (size_t)i * REC_SIZE;
        memset(&recs[i], 0, sizeof recs[i]);
        memcpy(recs[i].name, r, 63);
        recs[i].name[63] = 0;
        recs[i].plain_len = get_u64(r + 64);
        recs[i].file_off = get_u64(r + 72);
        recs[i].cipher_len = get_u64(r + 80);
        memcpy(recs[i].nonce, r + 88, 12);
        memcpy(recs[i].tag, r + 100, 16);
    }
    *count = n;
    arcum_cleanse(plain, ct_len);
    free(plain);
    return AR_OK;
}

int volume_create(const char *path, const uint8_t ed_pub[32], const uint8_t x_pub[32]) {
    uint8_t dek[32], eph[32], nonce[12], wrapped[48];
    uint8_t hdr[ARCUM_HEADER_SIZE];
    uint8_t index_nonce[12], tag[16];
    uint8_t index_ct[ARCUM_INDEX_MAX];
    uint32_t index_len = 0;
    int fd = -1;
    int created = 0;
    int rc = AR_ERR;
    memset(hdr, 0, sizeof hdr);
    if (arcum_random(dek, 32) != 0) goto out;
    if (wrap_dek(x_pub, dek, eph, nonce, wrapped) != AR_OK) goto out;
    if (encrypt_index(dek, NULL, 0, index_nonce, index_ct, &index_len, tag) != AR_OK) goto out;
    memcpy(hdr, "ARCZVOL1", 8);
    put_u32(hdr + 8, 1);
    put_u32(hdr + 12, ARCUM_HEADER_SIZE);
    memcpy(hdr + ARCUM_OFF_OWNER_ED, ed_pub, 32);
    memcpy(hdr + ARCUM_OFF_OWNER_X, x_pub, 32);
    memcpy(hdr + ARCUM_OFF_WRAP_EPH, eph, 32);
    memcpy(hdr + ARCUM_OFF_WRAP_NONCE, nonce, 12);
    memcpy(hdr + ARCUM_OFF_WRAPPED_DEK, wrapped, 48);
    memcpy(hdr + ARCUM_OFF_INDEX_NONCE, index_nonce, 12);
    put_u32(hdr + ARCUM_OFF_INDEX_CT_LEN, index_len);
    memcpy(hdr + ARCUM_OFF_INDEX_TAG, tag, 16);
    memcpy(hdr + ARCUM_INDEX_OFF, index_ct, index_len);
    fd = open_volume(path, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW, 0600);
    if (fd == -AR_SYMLINK) {
        rc = AR_SYMLINK;
        goto out;
    }
    if (fd == -AR_ERR && errno == EEXIST) {
        struct stat st;
        if (lstat(path, &st) == 0 && S_ISLNK(st.st_mode)) {
            rc = AR_SYMLINK;
            goto out;
        }
        rc = AR_EXISTS;
        goto out;
    }
    if (fd < 0) {
        rc = AR_ERR;
        goto out;
    }
    created = 1;
    if (write_full(fd, hdr, sizeof hdr) != 0) {
        rc = AR_ERR;
        goto out;
    }
    if (fsync(fd) != 0) {
        rc = AR_ERR;
        goto out;
    }
    rc = AR_OK;
out:
    if (fd >= 0) close(fd);
    if (rc != AR_OK && created) unlink(path);
    arcum_cleanse(dek, sizeof dek);
    arcum_cleanse(eph, sizeof eph);
    arcum_cleanse(nonce, sizeof nonce);
    arcum_cleanse(wrapped, sizeof wrapped);
    arcum_cleanse(hdr, sizeof hdr);
    arcum_cleanse(index_nonce, sizeof index_nonce);
    arcum_cleanse(tag, sizeof tag);
    arcum_cleanse(index_ct, sizeof index_ct);
    return rc;
}

int volume_owner_unwrap(const char *path, const uint8_t x_priv[32], uint8_t dek[32]) {
    uint8_t hdr[ARCUM_HEADER_SIZE];
    int rc = volume_read_header(path, hdr);
    if (rc != AR_OK) return rc;
    rc = unwrap_with(x_priv, hdr + ARCUM_OFF_WRAP_EPH, hdr + ARCUM_OFF_WRAP_NONCE,
                     hdr + ARCUM_OFF_WRAPPED_DEK, dek, "arcum-zero-dek-wrap-v1", "ARCZ-WRAP-v1");
    arcum_cleanse(hdr, sizeof hdr);
    return rc;
}

static int valid_name(const char *name) {
    size_t n = name ? strlen(name) : 0;
    if (n == 0 || n > 63) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                 c == '.' || c == '_' || c == '-';
        if (!ok) return 0;
    }
    return 1;
}

/* GET must not acquire a writable FD; only the encrypted index and
 * authenticated ciphertext are read. PUT explicitly opts into O_RDWR.
 * This matters for read-only mounts, DAC policy and future capability-
 * scoped object access; O_NOFOLLOW remains mandatory for both. */
static int load_header_for_access(const char *path, uint8_t hdr[ARCUM_HEADER_SIZE],
                                  int *fd_out, int access_mode) {
    if (access_mode != O_RDONLY && access_mode != O_RDWR) return AR_ERR;
    int fd = open_volume(path, access_mode | O_NOFOLLOW | O_CLOEXEC, 0);
    if (fd < 0) return -fd;
    if (read_full(fd, hdr, ARCUM_HEADER_SIZE) != 0 || check_magic(hdr) != 0) {
        close(fd);
        return AR_INTEGRITY;
    }
    *fd_out = fd;
    return AR_OK;
}
static int load_for_update(const char *path, uint8_t hdr[ARCUM_HEADER_SIZE], int *fd_out) {
    return load_header_for_access(path, hdr, fd_out, O_RDWR);
}
static int load_for_read(const char *path, uint8_t hdr[ARCUM_HEADER_SIZE], int *fd_out) {
    return load_header_for_access(path, hdr, fd_out, O_RDONLY);
}

int volume_put(const char *path, const uint8_t dek[32], const char *name,
               const uint8_t *pt, size_t pt_len) {
    if (!valid_name(name) || pt_len > ARCUM_MAX_PLAIN) return AR_ERR;
    uint8_t hdr[ARCUM_HEADER_SIZE];
    uint8_t stable[ARCUM_STABLE_LEN];
    struct objrec recs[ARCUM_MAX_OBJECTS];
    uint32_t count = 0;
    int fd = -1;
    uint8_t *ct = NULL;
    int rc = load_for_update(path, hdr, &fd);
    if (rc != AR_OK) return rc;
    memcpy(stable, hdr, ARCUM_STABLE_LEN);
    rc = decrypt_index(dek, hdr, recs, &count);
    if (rc != AR_OK) goto out;
    off_t end = lseek(fd, 0, SEEK_END);
    if (end < ARCUM_HEADER_SIZE) {
        rc = AR_INTEGRITY;
        goto out;
    }
    if ((uint64_t)end + pt_len > 8ull * 1024ull * 1024ull) {
        rc = AR_FULL;
        goto out;
    }
    int slot = -1;
    for (uint32_t i = 0; i < count; i++) {
        if (strcmp(recs[i].name, name) == 0) slot = (int)i;
    }
    if (slot < 0) {
        if (count >= ARCUM_MAX_OBJECTS) {
            rc = AR_FULL;
            goto out;
        }
        slot = (int)count;
        count++;
        memset(&recs[slot], 0, sizeof recs[slot]);
        snprintf(recs[slot].name, sizeof recs[slot].name, "%s", name);
    }
    ct = malloc(pt_len ? pt_len : 1);
    if (!ct) {
        rc = AR_ERR;
        goto out;
    }
    uint8_t obj_nonce[12], obj_tag[16];
    if (arcum_random(obj_nonce, 12) != 0) {
        rc = AR_ERR;
        goto out;
    }
    uint8_t aad[128];
    uint8_t le[16];
    put_u64(le, (uint64_t)pt_len);
    put_u64(le + 8, (uint64_t)end);
    int aad_n = snprintf((char *)aad, sizeof aad, "ARCZ-OBJ-v1|%s|", name);
    if (aad_n < 0 || (size_t)aad_n + 16 > sizeof aad) {
        rc = AR_ERR;
        goto out;
    }
    memcpy(aad + aad_n, le, 16);
    if (arcum_aead_encrypt(dek, obj_nonce, aad, (size_t)aad_n + 16, pt, pt_len, ct, obj_tag) != 0) {
        rc = AR_ERR;
        goto out;
    }
    if (lseek(fd, end, SEEK_SET) < 0 || write_full(fd, ct, pt_len) != 0 ||
        fsync(fd) != 0) {
        /* Do not publish an authenticated index pointing to ciphertext
         * that has not yet been acknowledged durable by the filesystem.
         * The final header rewrite is still in-place, NOT atomic. */
        rc = AR_ERR;
        goto out;
    }
    recs[slot].plain_len = pt_len;
    recs[slot].file_off = (uint64_t)end;
    recs[slot].cipher_len = pt_len;
    memcpy(recs[slot].nonce, obj_nonce, 12);
    memcpy(recs[slot].tag, obj_tag, 16);
    uint8_t index_nonce[12], index_tag[16], index_ct[ARCUM_INDEX_MAX];
    uint32_t index_len = 0;
    rc = encrypt_index(dek, recs, count, index_nonce, index_ct, &index_len, index_tag);
    if (rc != AR_OK) goto out;
    memcpy(hdr + ARCUM_OFF_INDEX_NONCE, index_nonce, 12);
    put_u32(hdr + ARCUM_OFF_INDEX_CT_LEN, index_len);
    memcpy(hdr + ARCUM_OFF_INDEX_TAG, index_tag, 16);
    memset(hdr + ARCUM_INDEX_OFF, 0, ARCUM_INDEX_MAX);
    memcpy(hdr + ARCUM_INDEX_OFF, index_ct, index_len);
    if (memcmp(hdr, stable, ARCUM_STABLE_LEN) != 0) {
        rc = AR_INTEGRITY;
        goto out;
    }
    if (lseek(fd, 0, SEEK_SET) < 0 || write_full(fd, hdr, ARCUM_HEADER_SIZE) != 0 || fsync(fd) != 0) {
        rc = AR_ERR;
        goto out;
    }
    rc = AR_OK;
    arcum_cleanse(obj_nonce, sizeof obj_nonce);
    arcum_cleanse(obj_tag, sizeof obj_tag);
    arcum_cleanse(index_nonce, sizeof index_nonce);
    arcum_cleanse(index_tag, sizeof index_tag);
    arcum_cleanse(index_ct, sizeof index_ct);
    arcum_cleanse(aad, sizeof aad);
out:
    if (ct) {
        arcum_cleanse(ct, pt_len ? pt_len : 1);
        free(ct);
    }
    arcum_cleanse(hdr, sizeof hdr);
    arcum_cleanse(recs, sizeof recs);
    if (fd >= 0) close(fd);
    return rc;
}

int volume_get(const char *path, const uint8_t dek[32], const char *name,
               uint8_t **pt_out, size_t *pt_len) {
    if (!valid_name(name)) return AR_ERR;
    uint8_t hdr[ARCUM_HEADER_SIZE];
    struct objrec recs[ARCUM_MAX_OBJECTS];
    uint32_t count = 0;
    int fd = -1;
    uint8_t *ct = NULL;
    uint8_t *pt = NULL;
    int rc = load_for_read(path, hdr, &fd);
    if (rc != AR_OK) return rc;
    rc = decrypt_index(dek, hdr, recs, &count);
    if (rc != AR_OK) goto out;
    const struct objrec *found = NULL;
    for (uint32_t i = 0; i < count; i++) {
        if (strcmp(recs[i].name, name) == 0) found = &recs[i];
    }
    if (!found) {
        rc = AR_NOTFOUND;
        goto out;
    }
    if (found->cipher_len != found->plain_len || found->plain_len > ARCUM_MAX_PLAIN ||
        found->file_off < ARCUM_HEADER_SIZE) {
        rc = AR_INTEGRITY;
        goto out;
    }
    ct = malloc(found->cipher_len ? found->cipher_len : 1);
    pt = malloc(found->plain_len ? found->plain_len : 1);
    if (!ct || !pt) {
        rc = AR_ERR;
        goto out;
    }
    if (lseek(fd, (off_t)found->file_off, SEEK_SET) < 0 || read_full(fd, ct, found->cipher_len) != 0) {
        rc = AR_INTEGRITY;
        goto out;
    }
    uint8_t aad[128];
    uint8_t le[16];
    put_u64(le, found->plain_len);
    put_u64(le + 8, found->file_off);
    int aad_n = snprintf((char *)aad, sizeof aad, "ARCZ-OBJ-v1|%s|", found->name);
    if (aad_n < 0 || (size_t)aad_n + 16 > sizeof aad) {
        rc = AR_ERR;
        goto out;
    }
    memcpy(aad + aad_n, le, 16);
    if (arcum_aead_decrypt(dek, found->nonce, aad, (size_t)aad_n + 16, ct, found->cipher_len, found->tag, pt) != 0) {
        rc = AR_INTEGRITY;
        goto out;
    }
    *pt_out = pt;
    *pt_len = found->plain_len;
    pt = NULL;
    rc = AR_OK;
    arcum_cleanse(aad, sizeof aad);
out:
    if (ct) {
        arcum_cleanse(ct, found && found->cipher_len ? found->cipher_len : 1);
        free(ct);
    }
    if (pt) {
        arcum_cleanse(pt, found && found->plain_len ? found->plain_len : 1);
        free(pt);
    }
    arcum_cleanse(hdr, sizeof hdr);
    arcum_cleanse(recs, sizeof recs);
    if (fd >= 0) close(fd);
    return rc;
}
