#include "arcum.h"

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

/* AES-256-GCM. The key schedule lives in a memfd_secret scratch, not in an
 * OpenSSL EVP context. On a CPU with AES-NI the schedule and the block
 * function are inline asm: round-key bytes are loaded into XMM and are not
 * written to a C stack array. The portable path keeps the block state in
 * that same scratch. A zero block's first AddRoundKey equals the raw key,
 * which is why a stack-resident state showed up under single-step.
 *
 * A tracer who single-steps still sees the round key in XMM for the
 * instruction that uses it. That is a register residual, not a stack copy.
 * arcum_aead_selfcheck() compares this code to OpenSSL.
 */

#ifndef __NR_memfd_secret
#define __NR_memfd_secret 447
#endif

static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

static uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}

static void expand_key(const uint8_t key[32], uint8_t *rk) {
    const volatile uint8_t *k = key;
    volatile uint8_t *w = rk;
    for (int i = 0; i < 32; i++) w[i] = k[i];
    uint8_t rcon = 0x01;
    for (int i = 8; i < 60; i++) {
        uint8_t t0 = w[(i - 1) * 4 + 0];
        uint8_t t1 = w[(i - 1) * 4 + 1];
        uint8_t t2 = w[(i - 1) * 4 + 2];
        uint8_t t3 = w[(i - 1) * 4 + 3];
        if (i % 8 == 0) {
            uint8_t r0 = sbox[t1];
            uint8_t r1 = sbox[t2];
            uint8_t r2 = sbox[t3];
            uint8_t r3 = sbox[t0];
            t0 = (uint8_t)(r0 ^ rcon);
            t1 = r1;
            t2 = r2;
            t3 = r3;
            rcon = xtime(rcon);
        } else if (i % 8 == 4) {
            t0 = sbox[t0];
            t1 = sbox[t1];
            t2 = sbox[t2];
            t3 = sbox[t3];
        }
        w[i * 4 + 0] = (uint8_t)(w[(i - 8) * 4 + 0] ^ t0);
        w[i * 4 + 1] = (uint8_t)(w[(i - 8) * 4 + 1] ^ t1);
        w[i * 4 + 2] = (uint8_t)(w[(i - 8) * 4 + 2] ^ t2);
        w[i * 4 + 3] = (uint8_t)(w[(i - 8) * 4 + 3] ^ t3);
    }
}

static void add_round(uint8_t st[16], const volatile uint8_t *rk) {
    for (int i = 0; i < 16; i++) st[i] ^= rk[i];
}

static void sub_bytes(uint8_t st[16]) {
    for (int i = 0; i < 16; i++) st[i] = sbox[st[i]];
}

static void shift_rows(uint8_t st[16]) {
    uint8_t t;
    t = st[1];
    st[1] = st[5];
    st[5] = st[9];
    st[9] = st[13];
    st[13] = t;
    t = st[2];
    st[2] = st[10];
    st[10] = t;
    t = st[6];
    st[6] = st[14];
    st[14] = t;
    t = st[15];
    st[15] = st[11];
    st[11] = st[7];
    st[7] = st[3];
    st[3] = t;
}

static void mix_columns(uint8_t st[16]) {
    for (int c = 0; c < 4; c++) {
        uint8_t *p = st + 4 * c;
        uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
        p[0] = (uint8_t)(xtime(a0) ^ (uint8_t)(xtime(a1) ^ a1) ^ a2 ^ a3);
        p[1] = (uint8_t)(a0 ^ xtime(a1) ^ (uint8_t)(xtime(a2) ^ a2) ^ a3);
        p[2] = (uint8_t)(a0 ^ a1 ^ xtime(a2) ^ (uint8_t)(xtime(a3) ^ a3));
        p[3] = (uint8_t)((uint8_t)(xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3));
    }
}

static void aes_encrypt_block(const uint8_t *rk, const uint8_t in[16], uint8_t out[16], uint8_t st[16]) {
    volatile uint8_t *s = st;
    const volatile uint8_t *vin = in;
    for (int i = 0; i < 16; i++) s[i] = vin[i];
    const volatile uint8_t *vrk = rk;
    add_round(st, vrk);
    for (int round = 1; round <= 13; round++) {
        sub_bytes(st);
        shift_rows(st);
        mix_columns(st);
        add_round(st, vrk + (size_t)round * 16);
    }
    sub_bytes(st);
    shift_rows(st);
    add_round(st, vrk + 14u * 16u);
    for (int i = 0; i < 16; i++) out[i] = s[i];
    for (int i = 0; i < 16; i++) s[i] = 0;
}

static void gcm_mul(uint8_t y[16], const uint8_t h[16]) {
    uint8_t z[16];
    uint8_t v[16];
    memset(z, 0, 16);
    memcpy(v, h, 16);
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 8; j++) {
            if (y[i] & (uint8_t)(1u << (7 - j))) {
                for (int k = 0; k < 16; k++) z[k] ^= v[k];
            }
            int lsb = v[15] & 1;
            for (int k = 15; k > 0; k--) v[k] = (uint8_t)((v[k] >> 1) | (v[k - 1] << 7));
            v[0] = (uint8_t)(v[0] >> 1);
            if (lsb) v[0] ^= 0xe1;
        }
    }
    memcpy(y, z, 16);
    arcum_cleanse(v, sizeof v);
    arcum_cleanse(z, sizeof z);
}

static void ghash_block(uint8_t y[16], const uint8_t h[16], const uint8_t block[16]) {
    for (int i = 0; i < 16; i++) y[i] ^= block[i];
    gcm_mul(y, h);
}

static void inc32(uint8_t ctr[16]) {
    for (int i = 15; i >= 12; i--) {
        ctr[i]++;
        if (ctr[i] != 0) break;
    }
}

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
}

struct scratch {
    int fd;
    uint8_t *p;
    size_t n;
};

static int scratch_open(struct scratch *s) {
    s->fd = -1;
    s->p = NULL;
    s->n = 4096;
    s->fd = (int)syscall(__NR_memfd_secret, 0);
    if (s->fd < 0) return -1;
    if (ftruncate(s->fd, (off_t)s->n) < 0) {
        close(s->fd);
        s->fd = -1;
        return -1;
    }
    s->p = mmap(NULL, s->n, PROT_READ | PROT_WRITE, MAP_SHARED, s->fd, 0);
    if (s->p == MAP_FAILED) {
        close(s->fd);
        s->fd = -1;
        s->p = NULL;
        return -1;
    }
    /* The fd is not needed once the page is mapped, and leaving it in the
     * table gives pidfd_getfd a handle. */
    close(s->fd);
    s->fd = -1;
    explicit_bzero(s->p, s->n);
    madvise(s->p, s->n, MADV_DONTDUMP);
    return 0;
}

static void scratch_close(struct scratch *s) {
    if (s->p) {
        explicit_bzero(s->p, s->n);
        munmap(s->p, s->n);
        s->p = NULL;
    }
}

static int tag_equal(const uint8_t *a, const uint8_t *b) {
    unsigned diff = 0;
    for (int i = 0; i < 16; i++) diff |= (unsigned)(a[i] ^ b[i]);
    return diff == 0;
}

#if defined(__x86_64__) || defined(__i386__)
static int aesni_ok(void) {
    static int cached = -1;
    unsigned int a, b, c, d;
    if (cached >= 0) return cached;
    cached = 0;
    if (__get_cpuid(1, &a, &b, &c, &d) && (c & bit_AES)) cached = 1;
    return cached;
}

/* AES-256 assist. xmm1 is the current low block, xmm3 the high block.
 * ASSIST1 consumes xmm3 and writes a new low block. ASSIST2 consumes that
 * and writes a new high block. Offsets are bytes from the schedule base.
 */
#define AESNI_ASSIST1(OFF, RCON)                                      \
    "aeskeygenassist $" RCON ", %%xmm3, %%xmm2\n\t"                   \
    "pshufd $0xff, %%xmm2, %%xmm2\n\t"                                \
    "movdqa %%xmm1, %%xmm4\n\t"                                       \
    "pslldq $4, %%xmm4\n\t"                                           \
    "pxor %%xmm4, %%xmm1\n\t"                                         \
    "pslldq $4, %%xmm4\n\t"                                           \
    "pxor %%xmm4, %%xmm1\n\t"                                         \
    "pslldq $4, %%xmm4\n\t"                                           \
    "pxor %%xmm4, %%xmm1\n\t"                                         \
    "pxor %%xmm2, %%xmm1\n\t"                                         \
    "movdqu %%xmm1, " OFF "(%[rk])\n\t"

#define AESNI_ASSIST2(OFF)                                            \
    "aeskeygenassist $0x00, %%xmm1, %%xmm2\n\t"                       \
    "pshufd $0xaa, %%xmm2, %%xmm2\n\t"                                \
    "movdqa %%xmm3, %%xmm4\n\t"                                       \
    "pslldq $4, %%xmm4\n\t"                                           \
    "pxor %%xmm4, %%xmm3\n\t"                                         \
    "pslldq $4, %%xmm4\n\t"                                           \
    "pxor %%xmm4, %%xmm3\n\t"                                         \
    "pslldq $4, %%xmm4\n\t"                                           \
    "pxor %%xmm4, %%xmm3\n\t"                                         \
    "pxor %%xmm2, %%xmm3\n\t"                                         \
    "movdqu %%xmm3, " OFF "(%[rk])\n\t"

#define AESNI_WIPE                                                        \
    "pxor %%xmm0, %%xmm0\n\t"                                             \
    "pxor %%xmm1, %%xmm1\n\t"                                             \
    "pxor %%xmm2, %%xmm2\n\t"                                             \
    "pxor %%xmm3, %%xmm3\n\t"                                             \
    "pxor %%xmm4, %%xmm4\n\t"

__attribute__((noinline)) static void aesni_expand(const uint8_t *key, uint8_t *rk) {
    __asm__ volatile(
        "movdqu (%[key]), %%xmm1\n\t"
        "movdqu 16(%[key]), %%xmm3\n\t"
        "movdqu %%xmm1, 0(%[rk])\n\t"
        "movdqu %%xmm3, 16(%[rk])\n\t"
        AESNI_ASSIST1("32", "0x01")
        AESNI_ASSIST2("48")
        AESNI_ASSIST1("64", "0x02")
        AESNI_ASSIST2("80")
        AESNI_ASSIST1("96", "0x04")
        AESNI_ASSIST2("112")
        AESNI_ASSIST1("128", "0x08")
        AESNI_ASSIST2("144")
        AESNI_ASSIST1("160", "0x10")
        AESNI_ASSIST2("176")
        AESNI_ASSIST1("192", "0x20")
        AESNI_ASSIST2("208")
        AESNI_ASSIST1("224", "0x40")
        AESNI_WIPE
        :
        : [key] "r"(key), [rk] "r"(rk)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "memory");
}

__attribute__((noinline)) static void aesni_encrypt(const uint8_t *rk, const uint8_t *in, uint8_t *out) {
    __asm__ volatile(
        "movdqu (%[in]), %%xmm0\n\t"
        "movdqu 0(%[rk]), %%xmm1\n\t"
        "pxor %%xmm1, %%xmm0\n\t"
        "movdqu 16(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 32(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 48(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 64(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 80(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 96(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 112(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 128(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 144(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 160(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 176(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 192(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 208(%[rk]), %%xmm1\n\t"
        "aesenc %%xmm1, %%xmm0\n\t"
        "movdqu 224(%[rk]), %%xmm1\n\t"
        "aesenclast %%xmm1, %%xmm0\n\t"
        "movdqu %%xmm0, (%[out])\n\t"
        AESNI_WIPE
        :
        : [rk] "r"(rk), [in] "r"(in), [out] "r"(out)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "memory");
}

#endif

static void encrypt_block(const uint8_t *rk, const uint8_t in[16], uint8_t out[16], uint8_t *st) {
#if defined(__x86_64__) || defined(__i386__)
    if (aesni_ok()) aesni_encrypt(rk, in, out);
    else aes_encrypt_block(rk, in, out, st);
#else
    aes_encrypt_block(rk, in, out, st);
#endif
}

static int gcm_crypt(int enc, const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, uint8_t tag[16]) {
    if (!key || !nonce || !tag) return -1;
    if ((in_len && !in) || (aad_len && !aad)) return -1;
    if (in_len && !out) return -1;
    if (in_len > 8u * 1024u * 1024u) return -1;
    struct scratch sc;
    if (scratch_open(&sc) != 0) return -1;
    uint8_t *rk = sc.p;
    uint8_t *st = sc.p + 512;
#if defined(__x86_64__) || defined(__i386__)
    if (aesni_ok()) aesni_expand(key, rk);
    else expand_key(key, rk);
#else
    expand_key(key, rk);
#endif
    uint8_t h[16], j0[16], e0[16], y[16];
    uint8_t zero[16];
    memset(zero, 0, 16);
    encrypt_block(rk, zero, h, st);
    memset(j0, 0, 16);
    memcpy(j0, nonce, 12);
    j0[15] = 1;
    encrypt_block(rk, j0, e0, st);
    memset(y, 0, 16);

    uint8_t block[16];
    size_t off = 0;
    while (off < aad_len) {
        memset(block, 0, 16);
        size_t n = aad_len - off;
        if (n > 16) n = 16;
        memcpy(block, aad + off, n);
        ghash_block(y, h, block);
        off += n;
    }

    uint8_t ctr[16];
    memcpy(ctr, j0, 16);
    inc32(ctr);
    off = 0;
    while (off < in_len) {
        uint8_t ks[16];
        encrypt_block(rk, ctr, ks, st);
        inc32(ctr);
        size_t n = in_len - off;
        if (n > 16) n = 16;
        for (size_t i = 0; i < n; i++) out[off + i] = in[off + i] ^ ks[i];
        memset(block, 0, 16);
        if (enc) memcpy(block, out + off, n);
        else memcpy(block, in + off, n);
        ghash_block(y, h, block);
        arcum_cleanse(ks, sizeof ks);
        off += n;
    }
    uint8_t lenb[16];
    put_be64(lenb, (uint64_t)aad_len * 8);
    put_be64(lenb + 8, (uint64_t)in_len * 8);
    ghash_block(y, h, lenb);
    if (enc) {
        for (int i = 0; i < 16; i++) tag[i] = y[i] ^ e0[i];
    } else {
        uint8_t expect[16];
        for (int i = 0; i < 16; i++) expect[i] = y[i] ^ e0[i];
        if (!tag_equal(expect, tag)) {
            if (in_len) explicit_bzero(out, in_len);
            arcum_cleanse(expect, sizeof expect);
            arcum_cleanse(h, sizeof h);
            arcum_cleanse(e0, sizeof e0);
            arcum_cleanse(y, sizeof y);
            arcum_cleanse(j0, sizeof j0);
            arcum_cleanse(ctr, sizeof ctr);
            scratch_close(&sc);
            return -1;
        }
        arcum_cleanse(expect, sizeof expect);
    }
    arcum_cleanse(h, sizeof h);
    arcum_cleanse(e0, sizeof e0);
    arcum_cleanse(y, sizeof y);
    arcum_cleanse(j0, sizeof j0);
    arcum_cleanse(ctr, sizeof ctr);
    arcum_cleanse(block, sizeof block);
    arcum_cleanse(lenb, sizeof lenb);
    arcum_cleanse(zero, sizeof zero);
    scratch_close(&sc);
    return 0;
}

int arcum_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *ct, uint8_t tag[16]) {
    return gcm_crypt(1, key, nonce, aad, aad_len, pt, pt_len, ct, tag);
}

int arcum_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t ct_len,
                       const uint8_t tag[16], uint8_t *pt) {
    return gcm_crypt(0, key, nonce, aad, aad_len, ct, ct_len, pt, (uint8_t *)tag);
}
