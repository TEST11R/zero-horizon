#include "arcum.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* OpenSSL 3 ABI, resolved at runtime so the build does not need libssl-dev.
 * AEAD control codes are stable OpenSSL values. */
#define ARCUM_EVP_CTRL_AEAD_SET_IVLEN 0x9
#define ARCUM_EVP_CTRL_AEAD_GET_TAG 0x10
#define ARCUM_EVP_CTRL_AEAD_SET_TAG 0x11

typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_cipher_st EVP_CIPHER;
typedef struct evp_md_st EVP_MD;

static void *g_lib;
static int g_ready;

static EVP_PKEY_CTX *(*p_CTX_new_from_name)(void *, const char *, const char *);
static int (*p_keygen_init)(EVP_PKEY_CTX *);
static int (*p_generate)(EVP_PKEY_CTX *, EVP_PKEY **);
static void (*p_CTX_free)(EVP_PKEY_CTX *);
static int (*p_get_raw_pub)(const EVP_PKEY *, unsigned char *, size_t *);
static int (*p_get_raw_priv)(const EVP_PKEY *, unsigned char *, size_t *);
static EVP_PKEY *(*p_raw_pub)(void *, const char *, const char *, const unsigned char *, size_t);
static EVP_PKEY *(*p_raw_priv)(void *, const char *, const char *, const unsigned char *, size_t);
static EVP_PKEY_CTX *(*p_CTX_new)(EVP_PKEY *, void *);
static int (*p_derive_init)(EVP_PKEY_CTX *);
static int (*p_derive_set_peer)(EVP_PKEY_CTX *, EVP_PKEY *);
static int (*p_derive)(EVP_PKEY_CTX *, unsigned char *, size_t *);
static void (*p_PKEY_free)(EVP_PKEY *);
static EVP_MD_CTX *(*p_MD_new)(void);
static void (*p_MD_free)(EVP_MD_CTX *);
static int (*p_SignInit)(EVP_MD_CTX *, EVP_PKEY_CTX **, const EVP_MD *, void *, EVP_PKEY *);
static int (*p_Sign)(EVP_MD_CTX *, unsigned char *, size_t *, const unsigned char *, size_t);
static int (*p_VerifyInit)(EVP_MD_CTX *, EVP_PKEY_CTX **, const EVP_MD *, void *, EVP_PKEY *);
static int (*p_Verify)(EVP_MD_CTX *, const unsigned char *, size_t, const unsigned char *, size_t);
static const EVP_MD *(*p_sha256)(void);
static int (*p_Digest)(const void *, size_t, unsigned char *, unsigned int *, const EVP_MD *, void *);
static unsigned char *(*p_HMAC)(const EVP_MD *, const void *, int, const unsigned char *, size_t,
                                unsigned char *, unsigned int *);
static const EVP_CIPHER *(*p_aes_256_gcm)(void);
static EVP_CIPHER_CTX *(*p_CIPHER_new)(void);
static void (*p_CIPHER_free)(EVP_CIPHER_CTX *);
static int (*p_EncInit)(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *, const unsigned char *, const unsigned char *);
static int (*p_EncUpdate)(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int);
static int (*p_EncFinal)(EVP_CIPHER_CTX *, unsigned char *, int *);
static int (*p_DecInit)(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *, const unsigned char *, const unsigned char *);
static int (*p_DecUpdate)(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int);
static int (*p_DecFinal)(EVP_CIPHER_CTX *, unsigned char *, int *);
static int (*p_CIPHER_ctrl)(EVP_CIPHER_CTX *, int, int, void *);
static void (*p_cleanse)(void *, size_t);

static void *need(const char *sym) {
    void *p = dlsym(g_lib, sym);
    if (!p) arcum_die("libcrypto missing symbol %s", sym);
    return p;
}

int arcum_crypto_init(void) {
    if (g_ready) return 0;
    g_lib = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (!g_lib) arcum_die("dlopen libcrypto.so.3 failed: %s", dlerror());
    p_CTX_new_from_name = need("EVP_PKEY_CTX_new_from_name");
    p_keygen_init = need("EVP_PKEY_keygen_init");
    p_generate = need("EVP_PKEY_generate");
    p_CTX_free = need("EVP_PKEY_CTX_free");
    p_get_raw_pub = need("EVP_PKEY_get_raw_public_key");
    p_get_raw_priv = need("EVP_PKEY_get_raw_private_key");
    p_raw_pub = need("EVP_PKEY_new_raw_public_key_ex");
    p_raw_priv = need("EVP_PKEY_new_raw_private_key_ex");
    p_CTX_new = need("EVP_PKEY_CTX_new");
    p_derive_init = need("EVP_PKEY_derive_init");
    p_derive_set_peer = need("EVP_PKEY_derive_set_peer");
    p_derive = need("EVP_PKEY_derive");
    p_PKEY_free = need("EVP_PKEY_free");
    p_MD_new = need("EVP_MD_CTX_new");
    p_MD_free = need("EVP_MD_CTX_free");
    p_SignInit = need("EVP_DigestSignInit");
    p_Sign = need("EVP_DigestSign");
    p_VerifyInit = need("EVP_DigestVerifyInit");
    p_Verify = need("EVP_DigestVerify");
    p_sha256 = need("EVP_sha256");
    p_Digest = need("EVP_Digest");
    p_HMAC = need("HMAC");
    p_aes_256_gcm = need("EVP_aes_256_gcm");
    p_CIPHER_new = need("EVP_CIPHER_CTX_new");
    p_CIPHER_free = need("EVP_CIPHER_CTX_free");
    p_EncInit = need("EVP_EncryptInit_ex");
    p_EncUpdate = need("EVP_EncryptUpdate");
    p_EncFinal = need("EVP_EncryptFinal_ex");
    p_DecInit = need("EVP_DecryptInit_ex");
    p_DecUpdate = need("EVP_DecryptUpdate");
    p_DecFinal = need("EVP_DecryptFinal_ex");
    p_CIPHER_ctrl = need("EVP_CIPHER_CTX_ctrl");
    p_cleanse = need("OPENSSL_cleanse");
    g_ready = 1;
    return 0;
}

void arcum_cleanse(void *p, size_t n) {
    if (!p || !n) return;
    if (g_ready && p_cleanse) p_cleanse(p, n);
    else explicit_bzero(p, n);
}

int arcum_sha256(const void *data, size_t n, uint8_t out[32]) {
    if (!g_ready) return -1;
    unsigned int len = 0;
    if (p_Digest(data, n, out, &len, p_sha256(), NULL) != 1 || len != 32) return -1;
    return 0;
}

int arcum_sha256_file(const char *path, uint8_t out[32]) {
    uint8_t *buf = NULL;
    size_t n = 0;
    if (arcum_read_file(path, &buf, &n, 64 * 1024 * 1024) != 0) return -1;
    int rc = arcum_sha256(buf, n, out);
    arcum_cleanse(buf, n);
    free(buf);
    return rc;
}

static int keygen(const char *name, uint8_t pub[32], uint8_t priv[32]) {
    EVP_PKEY_CTX *ctx = p_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *pkey = NULL;
    if (!ctx || p_keygen_init(ctx) != 1 || p_generate(ctx, &pkey) != 1) {
        if (ctx) p_CTX_free(ctx);
        return -1;
    }
    size_t publen = 32, privlen = 32;
    int rc = 0;
    if (p_get_raw_pub(pkey, pub, &publen) != 1 || publen != 32) rc = -1;
    if (p_get_raw_priv(pkey, priv, &privlen) != 1 || privlen != 32) rc = -1;
    p_PKEY_free(pkey);
    p_CTX_free(ctx);
    return rc;
}

int arcum_ed25519_keygen(uint8_t pub[32], uint8_t priv[32]) { return keygen("ED25519", pub, priv); }
int arcum_x25519_keygen(uint8_t pub[32], uint8_t priv[32]) { return keygen("X25519", pub, priv); }

int arcum_ed25519_sign(const uint8_t priv[32], const uint8_t *msg, size_t len, uint8_t sig[64]) {
    EVP_PKEY *pkey = p_raw_priv(NULL, "ED25519", NULL, priv, 32);
    if (!pkey) return -1;
    EVP_MD_CTX *md = p_MD_new();
    if (!md) {
        p_PKEY_free(pkey);
        return -1;
    }
    size_t siglen = 64;
    int rc = -1;
    if (p_SignInit(md, NULL, NULL, NULL, pkey) == 1 &&
        p_Sign(md, sig, &siglen, msg, len) == 1 && siglen == 64) {
        rc = 0;
    }
    p_MD_free(md);
    p_PKEY_free(pkey);
    return rc;
}

int arcum_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t len, const uint8_t sig[64]) {
    EVP_PKEY *pkey = p_raw_pub(NULL, "ED25519", NULL, pub, 32);
    if (!pkey) return -1;
    EVP_MD_CTX *md = p_MD_new();
    if (!md) {
        p_PKEY_free(pkey);
        return -1;
    }
    int rc = -1;
    if (p_VerifyInit(md, NULL, NULL, NULL, pkey) == 1 &&
        p_Verify(md, sig, 64, msg, len) == 1) {
        rc = 0;
    }
    p_MD_free(md);
    p_PKEY_free(pkey);
    return rc;
}

int arcum_x25519_shared(const uint8_t priv[32], const uint8_t peer_pub[32], uint8_t shared[32]) {
    EVP_PKEY *ours = p_raw_priv(NULL, "X25519", NULL, priv, 32);
    EVP_PKEY *peer = p_raw_pub(NULL, "X25519", NULL, peer_pub, 32);
    if (!ours || !peer) {
        if (ours) p_PKEY_free(ours);
        if (peer) p_PKEY_free(peer);
        return -1;
    }
    EVP_PKEY_CTX *ctx = p_CTX_new(ours, NULL);
    size_t slen = 32;
    int rc = -1;
    if (ctx && p_derive_init(ctx) == 1 && p_derive_set_peer(ctx, peer) == 1 &&
        p_derive(ctx, shared, &slen) == 1 && slen == 32) {
        rc = 0;
    }
    if (ctx) p_CTX_free(ctx);
    p_PKEY_free(ours);
    p_PKEY_free(peer);
    return rc;
}

int arcum_hkdf_sha256(uint8_t out[32], const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *salt, size_t salt_len, const char *info) {
    uint8_t prk[32];
    unsigned int prk_len = 0;
    uint8_t zeros[32];
    const uint8_t *saltp = salt;
    int saltl = (int)salt_len;
    if (!salt || salt_len == 0) {
        memset(zeros, 0, sizeof zeros);
        saltp = zeros;
        saltl = 32;
    }
    if (!p_HMAC(p_sha256(), saltp, saltl, ikm, ikm_len, prk, &prk_len) || prk_len != 32) {
        arcum_cleanse(prk, sizeof prk);
        arcum_cleanse(zeros, sizeof zeros);
        return -1;
    }
    uint8_t msg[128];
    size_t infolen = strlen(info);
    if (infolen + 1 > sizeof msg) {
        arcum_cleanse(prk, sizeof prk);
        return -1;
    }
    memcpy(msg, info, infolen);
    msg[infolen] = 0x01;
    unsigned int outlen = 0;
    int rc = 0;
    if (!p_HMAC(p_sha256(), prk, 32, msg, infolen + 1, out, &outlen) || outlen != 32) rc = -1;
    arcum_cleanse(prk, sizeof prk);
    arcum_cleanse(msg, sizeof msg);
    arcum_cleanse(zeros, sizeof zeros);
    return rc;
}

static int aead_openssl(int enc, const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *in, size_t in_len,
                        uint8_t *out, uint8_t tag[16]) {
    if (in_len > 8 * 1024 * 1024) return -1;
    EVP_CIPHER_CTX *ctx = p_CIPHER_new();
    if (!ctx) return -1;
    int rc = -1;
    int len = 0;
    int ok = 1;
    if (enc) {
        if (p_EncInit(ctx, p_aes_256_gcm(), NULL, NULL, NULL) != 1) ok = 0;
        if (ok && p_CIPHER_ctrl(ctx, ARCUM_EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1) ok = 0;
        if (ok && p_EncInit(ctx, NULL, NULL, key, nonce) != 1) ok = 0;
        if (ok && aad && aad_len && p_EncUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) ok = 0;
        if (ok && in_len && p_EncUpdate(ctx, out, &len, in, (int)in_len) != 1) ok = 0;
        int final_len = 0;
        if (ok && p_EncFinal(ctx, out + (in_len ? len : 0), &final_len) != 1) ok = 0;
        if (ok && p_CIPHER_ctrl(ctx, ARCUM_EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1) ok = 0;
    } else {
        if (p_DecInit(ctx, p_aes_256_gcm(), NULL, NULL, NULL) != 1) ok = 0;
        if (ok && p_CIPHER_ctrl(ctx, ARCUM_EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1) ok = 0;
        if (ok && p_DecInit(ctx, NULL, NULL, key, nonce) != 1) ok = 0;
        if (ok && aad && aad_len && p_DecUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) ok = 0;
        if (ok && in_len && p_DecUpdate(ctx, out, &len, in, (int)in_len) != 1) ok = 0;
        if (ok && p_CIPHER_ctrl(ctx, ARCUM_EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1) ok = 0;
        int final_len = 0;
        if (ok && p_DecFinal(ctx, out + (in_len ? len : 0), &final_len) != 1) ok = 0;
    }
    p_CIPHER_free(ctx);
    if (ok) rc = 0;
    return rc;
}

int arcum_aead_selfcheck(void) {
    static const size_t pts[] = {0, 1, 15, 16, 17, 32, 1000};
    static const size_t aads[] = {0, 1, 3, 16, 20};
    for (size_t pi = 0; pi < sizeof pts / sizeof pts[0]; pi++) {
        for (size_t ai = 0; ai < sizeof aads / sizeof aads[0]; ai++) {
            size_t pt_len = pts[pi];
            size_t aad_len = aads[ai];
            uint8_t key[32], nonce[12];
            uint8_t *pt = calloc(1, pt_len ? pt_len : 1);
            uint8_t *aad = calloc(1, aad_len ? aad_len : 1);
            uint8_t *ct_o = calloc(1, pt_len ? pt_len : 1);
            uint8_t *ct_l = calloc(1, pt_len ? pt_len : 1);
            uint8_t *out = calloc(1, pt_len ? pt_len : 1);
            uint8_t tag_o[16], tag_l[16];
            if (!pt || !aad || !ct_o || !ct_l || !out) return -1;
            if (arcum_random(key, 32) || arcum_random(nonce, 12)) return -1;
            if (pt_len && arcum_random(pt, pt_len)) return -1;
            if (aad_len && arcum_random(aad, aad_len)) return -1;
            if (aead_openssl(1, key, nonce, aad_len ? aad : NULL, aad_len, pt_len ? pt : NULL, pt_len, ct_o, tag_o) != 0)
                return -1;
            if (arcum_aead_encrypt(key, nonce, aad_len ? aad : NULL, aad_len, pt_len ? pt : NULL, pt_len, ct_l, tag_l) != 0) {
                fprintf(stderr, "aead: local encrypt failed pt=%zu aad=%zu\n", pt_len, aad_len);
                return -1;
            }
            if (memcmp(ct_o, ct_l, pt_len) != 0 || memcmp(tag_o, tag_l, 16) != 0) {
                fprintf(stderr, "aead: openssl mismatch pt=%zu aad=%zu\n", pt_len, aad_len);
                return -1;
            }
            if (arcum_aead_decrypt(key, nonce, aad_len ? aad : NULL, aad_len, ct_l, pt_len, tag_l, out) != 0)
                return -1;
            if (pt_len && memcmp(pt, out, pt_len) != 0) return -1;
            tag_l[0] ^= 1;
            if (arcum_aead_decrypt(key, nonce, aad_len ? aad : NULL, aad_len, ct_l, pt_len, tag_l, out) == 0)
                return -1;
            arcum_cleanse(key, sizeof key);
            free(pt);
            free(aad);
            free(ct_o);
            free(ct_l);
            free(out);
        }
    }
    return 0;
}
