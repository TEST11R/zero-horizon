#include "arcum.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int read_hex_key(const char *path, uint8_t *out, size_t n) {
    uint8_t *buf = NULL;
    size_t len = 0;
    if (arcum_read_file(path, &buf, &len, 4096) != 0) return -1;
    char *s = malloc(len + 1);
    if (!s) {
        free(buf);
        return -1;
    }
    memcpy(s, buf, len);
    s[len] = 0;
    free(buf);
    for (char *p = s; *p; p++) {
        if (*p == '\n' || *p == '\r' || *p == ' ') *p = 0;
    }
    int rc = arcum_hex_decode_exact(s, out, n);
    explicit_bzero(s, len + 1);
    free(s);
    return rc;
}

static int write_hex_key(const char *path, const uint8_t *key, size_t n) {
    char hex[128];
    if (n * 2 + 2 > sizeof hex) return -1;
    arcum_hex_encode(key, n, hex, sizeof hex);
    size_t L = strlen(hex);
    hex[L] = '\n';
    return arcum_write_file_mode(path, hex, L + 1, 0600);
}

static int selftest(void) {
    if (arcum_crypto_init() != 0) return 1;
    if (arcum_seal_selfcheck() != 0) return 1;
    uint8_t ed_pub[32], ed_priv[32], x_pub[32], x_priv[32];
    uint8_t sig[64];
    const char *msg = "arcum-selftest";
    if (arcum_ed25519_keygen(ed_pub, ed_priv) != 0) return 1;
    if (arcum_ed25519_sign(ed_priv, (const uint8_t *)msg, strlen(msg), sig) != 0) return 1;
    if (arcum_ed25519_verify(ed_pub, (const uint8_t *)msg, strlen(msg), sig) != 0) return 1;
    sig[0] ^= 1;
    if (arcum_ed25519_verify(ed_pub, (const uint8_t *)msg, strlen(msg), sig) == 0) return 1;
    if (arcum_x25519_keygen(x_pub, x_priv) != 0) return 1;
    uint8_t eph_pub[32], eph_priv[32], shared1[32], shared2[32];
    if (arcum_x25519_keygen(eph_pub, eph_priv) != 0) return 1;
    if (arcum_x25519_shared(eph_priv, x_pub, shared1) != 0) return 1;
    if (arcum_x25519_shared(x_priv, eph_pub, shared2) != 0) return 1;
    if (memcmp(shared1, shared2, 32) != 0) return 1;
    if (arcum_aead_selfcheck() != 0) return 1;
    uint8_t key[32], nonce[12], pt[32], ct[32], tag[16], out[32];
    if (arcum_random(key, 32) || arcum_random(nonce, 12) || arcum_random(pt, 32)) return 1;
    if (arcum_aead_encrypt(key, nonce, (const uint8_t *)"aad", 3, pt, 32, ct, tag) != 0) return 1;
    if (arcum_aead_decrypt(key, nonce, (const uint8_t *)"aad", 3, ct, 32, tag, out) != 0) return 1;
    if (memcmp(pt, out, 32) != 0) return 1;
    tag[0] ^= 1;
    if (arcum_aead_decrypt(key, nonce, (const uint8_t *)"aad", 3, ct, 32, tag, out) == 0) return 1;
    printf("OK selftest\n");
    arcum_cleanse(ed_priv, sizeof ed_priv);
    arcum_cleanse(x_priv, sizeof x_priv);
    arcum_cleanse(eph_priv, sizeof eph_priv);
    arcum_cleanse(key, sizeof key);
    arcum_cleanse(pt, sizeof pt);
    return 0;
}

static int do_keygen(const char *dir) {
    if (arcum_crypto_init() != 0) return 1;
    if (arcum_mkdir_p(dir, 0700) != 0) arcum_die("mkdir");
    uint8_t ed_pub[32], ed_priv[32], x_pub[32], x_priv[32];
    if (arcum_ed25519_keygen(ed_pub, ed_priv) != 0 || arcum_x25519_keygen(x_pub, x_priv) != 0)
        arcum_die("keygen");
    char path[512];
    snprintf(path, sizeof path, "%s/ed25519.pub", dir);
    if (write_hex_key(path, ed_pub, 32) != 0) arcum_die("write ed pub");
    snprintf(path, sizeof path, "%s/ed25519.priv", dir);
    if (write_hex_key(path, ed_priv, 32) != 0) arcum_die("write ed priv");
    snprintf(path, sizeof path, "%s/x25519.pub", dir);
    if (write_hex_key(path, x_pub, 32) != 0) arcum_die("write x pub");
    snprintf(path, sizeof path, "%s/x25519.priv", dir);
    if (write_hex_key(path, x_priv, 32) != 0) arcum_die("write x priv");
    arcum_cleanse(ed_priv, sizeof ed_priv);
    arcum_cleanse(x_priv, sizeof x_priv);
    printf("OK owner=%s\n", dir);
    return 0;
}

static int do_unlock(const char *runtime, const char *owner, const char *volume,
                     const char *expect, const char *nonce_hex, const char *dump_path) {
    if (arcum_crypto_init() != 0) return 1;
    uint8_t ed_priv[32], x_priv[32], dek[32];
    char path[512];
    snprintf(path, sizeof path, "%s/ed25519.priv", owner);
    if (read_hex_key(path, ed_priv, 32) != 0) arcum_die("read ed priv");
    snprintf(path, sizeof path, "%s/x25519.priv", owner);
    if (read_hex_key(path, x_priv, 32) != 0) arcum_die("read x priv");
    int urc = volume_owner_unwrap(volume, x_priv, dek);
    if (urc != AR_OK) arcum_die("unwrap at-rest dek failed (%d)", urc);
    char sock[512];
    snprintf(sock, sizeof sock, "%s/broker.sock", runtime);
    char *sess = NULL;
    if (arcum_rpc(sock, "SESSION", &sess) != 0) arcum_die("session rpc failed");
    char session_pub[80] = {0};
    char measurement[80] = {0};
    const char *sp = strstr(sess, "pub=");
    const char *mp = strstr(sess, "measurement=");
    if (!sp || !mp) arcum_die("bad session response: %s", sess);
    sscanf(sp, "pub=%79s", session_pub);
    sscanf(mp, "measurement=%79s", measurement);
    free(sess);
    if (expect && strcmp(expect, measurement) != 0) {
        fprintf(stderr, "arcum-owner: measurement mismatch\n");
        arcum_cleanse(dek, sizeof dek);
        arcum_cleanse(ed_priv, sizeof ed_priv);
        arcum_cleanse(x_priv, sizeof x_priv);
        return 4;
    }
    uint8_t spub[32], eph_pub[32], eph_priv[32], shared[32], key[32], wn[12], wrapped[48], nonce[32], sig[64];
    if (arcum_hex_decode_exact(session_pub, spub, 32) != 0) arcum_die("bad session pub");
    if (nonce_hex) {
        if (arcum_hex_decode_exact(nonce_hex, nonce, 32) != 0) arcum_die("bad nonce");
    } else if (arcum_random(nonce, 32) != 0) {
        arcum_die("rng");
    }
    if (arcum_random(wn, 12) != 0 || arcum_x25519_keygen(eph_pub, eph_priv) != 0) arcum_die("eph");
    if (arcum_x25519_shared(eph_priv, spub, shared) != 0) arcum_die("ecdh");
    if (arcum_hkdf_sha256(key, shared, 32, wn, 12, "arcum-zero-session-wrap-v1") != 0) arcum_die("hkdf");
    if (arcum_aead_encrypt(key, wn, (const uint8_t *)"ARCZ-SESSION-v1", 15, dek, 32, wrapped, wrapped + 32) != 0)
        arcum_die("session wrap");
    char eh[65], wh[25], hh[97], nh[65];
    arcum_hex_encode(eph_pub, 32, eh, sizeof eh);
    arcum_hex_encode(wn, 12, wh, sizeof wh);
    arcum_hex_encode(wrapped, 48, hh, sizeof hh);
    arcum_hex_encode(nonce, 32, nh, sizeof nh);
    char message[2048];
    if (arcum_unlock_message(message, sizeof message, measurement, nh, eh, wh, hh) != 0) arcum_die("msg");
    if (arcum_ed25519_sign(ed_priv, (uint8_t *)message, strlen(message), sig) != 0) arcum_die("sign");
    char sigh[129];
    arcum_hex_encode(sig, 64, sigh, sizeof sigh);
    char *req = malloc(4096);
    if (!req) arcum_die("oom");
    snprintf(req, 4096, "UNLOCK nonce=%s sig=%s eph=%s wn=%s wrapped=%s", nh, sigh, eh, wh, hh);
    if (dump_path) {
        char *line = malloc(strlen(req) + 2);
        sprintf(line, "%s\n", req);
        if (arcum_write_file_mode(dump_path, line, strlen(line), 0600) != 0) arcum_die("dump");
        free(line);
    }
    char *resp = NULL;
    int rpc = arcum_rpc(sock, req, &resp);
    free(req);
    arcum_cleanse(dek, sizeof dek);
    arcum_cleanse(ed_priv, sizeof ed_priv);
    arcum_cleanse(x_priv, sizeof x_priv);
    arcum_cleanse(eph_priv, sizeof eph_priv);
    arcum_cleanse(shared, sizeof shared);
    arcum_cleanse(key, sizeof key);
    arcum_cleanse(wrapped, sizeof wrapped);
    if (rpc != 0) arcum_die("unlock rpc failed");
    printf("%s\n", resp);
    int ok = strncmp(resp, "OK", 2) == 0;
    free(resp);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    const char *cmd = NULL;
    const char *dir = NULL, *runtime = NULL, *owner = NULL, *volume = NULL;
    const char *expect = NULL, *nonce = NULL, *dump = NULL, *broker_pin = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) dir = argv[++i];
        else if (strcmp(argv[i], "--runtime") == 0 && i + 1 < argc) runtime = argv[++i];
        else if (strcmp(argv[i], "--owner") == 0 && i + 1 < argc) owner = argv[++i];
        else if (strcmp(argv[i], "--volume") == 0 && i + 1 < argc) volume = argv[++i];
        else if (strcmp(argv[i], "--expect") == 0 && i + 1 < argc) expect = argv[++i];
        else if (strcmp(argv[i], "--broker-pin") == 0 && i + 1 < argc) broker_pin = argv[++i];
        else if (strcmp(argv[i], "--nonce-hex") == 0 && i + 1 < argc) nonce = argv[++i];
        else if (strcmp(argv[i], "--dump-request") == 0 && i + 1 < argc) dump = argv[++i];
        else if (!cmd) cmd = argv[i];
        else {
            fprintf(stderr, "unknown arg %s\n", argv[i]);
            return 1;
        }
    }
    if (!cmd) {
        fprintf(stderr, "usage: arcum-owner keygen|selftest|unlock ...\n");
        return 1;
    }
    if (strcmp(cmd, "selftest") == 0) return selftest();
    if (strcmp(cmd, "keygen") == 0) {
        if (!dir) arcum_die("keygen needs --out");
        return do_keygen(dir);
    }
    if (strcmp(cmd, "auth-status") == 0) {
        /* A diagnostic lab-only handshake, NOT production authorization.
         * Broker identity is supplied explicitly, never fetched from the
         * socket currently being authenticated. */
        if (!runtime || !owner || !broker_pin || !expect)
            arcum_die("auth-status needs --runtime --owner --broker-pin --expect");
        return arcum_owner_auth_status_test(runtime, owner, broker_pin, expect);
    }
    if (strcmp(cmd, "unlock") == 0) {
        if (!runtime || !owner || !volume) arcum_die("unlock needs --runtime --owner --volume");
        return do_unlock(runtime, owner, volume, expect, nonce, dump);
    }
    fprintf(stderr, "unknown command\n");
    return 1;
}
