#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include "exec_manifest.h"
#include "measured_exec.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>

#define CHECK(x, m) do { if (!(x)) { \
    fprintf(stderr, "FAIL exec-manifest: %s line=%d errno=%d\n", \
            (m), __LINE__, errno); return 1; } } while (0)

static void hex_encode(const uint8_t *src, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2u] = digits[src[i] >> 4];
        out[i * 2u + 1u] = digits[src[i] & 15u];
    }
    out[n * 2u] = '\0';
}

static int make_body(char *out, size_t cap, const uint8_t digest[32],
                     const char *path) {
    char digest_hex[65], path_hex[ARCUM_EXEC_MANIFEST_PATH_MAX * 2u + 1u];
    size_t path_len = strlen(path);
    if (path_len == 0u || path_len > ARCUM_EXEC_MANIFEST_PATH_MAX)
        return -1;
    hex_encode(digest, 32u, digest_hex);
    hex_encode((const uint8_t *)path, path_len, path_hex);
    int n = snprintf(out, cap,
        "arcum-zero-exec-manifest-v1\ncount=1\nentry=%s:%s\n",
        digest_hex, path_hex);
    memset(digest_hex, 0, sizeof digest_hex);
    memset(path_hex, 0, sizeof path_hex);
    return n < 0 || (size_t)n >= cap ? -1 : n;
}

static int sign_document(const uint8_t *body, size_t body_len,
                         const uint8_t private_key[32], uint8_t *out,
                         size_t cap, size_t *out_len) {
    uint8_t signature[64];
    char signature_hex[129];
    int n;
    if (arcum_ed25519_sign(private_key, body, body_len, signature) != 0)
        return -1;
    hex_encode(signature, sizeof signature, signature_hex);
    if (body_len + 10u + 128u + 1u > cap) {
        arcum_cleanse(signature, sizeof signature);
        arcum_cleanse(signature_hex, sizeof signature_hex);
        return -1;
    }
    memcpy(out, body, body_len);
    n = snprintf((char *)out + body_len, cap - body_len,
                 "signature=%s\n", signature_hex);
    arcum_cleanse(signature, sizeof signature);
    arcum_cleanse(signature_hex, sizeof signature_hex);
    if (n < 0 || (size_t)n != 139u) return -1;
    *out_len = body_len + (size_t)n;
    return 0;
}

int main(void) {
    uint8_t pub[32], priv[32], other_pub[32], other_priv[32], digest[32];
    uint8_t document[ARCUM_EXEC_MANIFEST_MAX_BYTES];
    char body[2048];
    size_t document_len = 0;
    struct arcum_exec_manifest parsed;
    memset(digest, 0x5a, sizeof digest);

    CHECK(arcum_crypto_init() == 0, "crypto init");
    CHECK(arcum_ed25519_keygen(pub, priv) == 0, "owner keygen");
    CHECK(arcum_ed25519_keygen(other_pub, other_priv) == 0, "other keygen");
    int body_len = make_body(body, sizeof body, digest, "/opt/arcum/bin/worker");
    CHECK(body_len > 0, "canonical body");
    CHECK(arcum_exec_manifest_parse_body((const uint8_t *)body,
          (size_t)body_len, &parsed) == 0, "parse valid body");
    CHECK(parsed.version == 1u && parsed.count == 1u, "parsed version/count");
    CHECK(strcmp(parsed.entries[0].path, "/opt/arcum/bin/worker") == 0,
          "parsed path");
    CHECK(memcmp(parsed.entries[0].digest, digest, sizeof digest) == 0,
          "parsed digest");
    CHECK(sign_document((const uint8_t *)body, (size_t)body_len, priv,
          document, sizeof document, &document_len) == 0, "sign document");
    CHECK(arcum_exec_manifest_verify(document, document_len, pub,
          &parsed) == 0, "verify owner-signed document");
    CHECK(parsed.count == 1u, "verified entry count");

    document[body_len + 10u] ^= 1u;
    CHECK(arcum_exec_manifest_verify(document, document_len, pub,
          &parsed) == -1, "tampered signature denied");
    document[body_len + 10u] ^= 1u;
    CHECK(arcum_exec_manifest_verify(document, document_len, other_pub,
          &parsed) == -1, "wrong owner key denied");

    char bad[2048];
    int n = snprintf(bad, sizeof bad,
        "arcum-zero-exec-manifest-v1\ncount=1\nentry=%s:2e2e2f6574632f706173737764\n",
        "0000000000000000000000000000000000000000000000000000000000000000");
    CHECK(n > 0 && arcum_exec_manifest_parse_body((const uint8_t *)bad,
          (size_t)n, &parsed) == -1, "parent traversal denied");
    n = snprintf(bad, sizeof bad,
        "arcum-zero-exec-manifest-v1\ncount=1\nentry=%s:2f6f70742f617070\nextra=x\n",
        "0000000000000000000000000000000000000000000000000000000000000000");
    CHECK(n > 0 && arcum_exec_manifest_parse_body((const uint8_t *)bad,
          (size_t)n, &parsed) == -1, "trailing record denied");
    n = snprintf(bad, sizeof bad,
        "arcum-zero-exec-manifest-v1\ncount=1\nentry=%s:2f2f6f70742f617070\n",
        "0000000000000000000000000000000000000000000000000000000000000000");
    CHECK(n > 0 && arcum_exec_manifest_parse_body((const uint8_t *)bad,
          (size_t)n, &parsed) == -1, "empty path component denied");
    n = snprintf(bad, sizeof bad,
        "arcum-zero-exec-manifest-v1\ncount=01\nentry=%s:2f6f70742f617070\n",
        "0000000000000000000000000000000000000000000000000000000000000000");
    CHECK(n > 0 && arcum_exec_manifest_parse_body((const uint8_t *)bad,
          (size_t)n, &parsed) == -1, "noncanonical count denied");

    char dir[] = "/tmp/arcum-exec-path-XXXXXX";
    CHECK(mkdtemp(dir) != NULL, "create path fixture directory");
    char real_dir[256], link_dir[256], file_path[256], file_link[256];
    CHECK(snprintf(real_dir, sizeof real_dir, "%s/real", dir) > 0,
          "format real directory");
    CHECK(snprintf(link_dir, sizeof link_dir, "%s/linked", dir) > 0,
          "format linked directory");
    CHECK(mkdir(real_dir, 0700) == 0, "create real directory");
    CHECK(snprintf(file_path, sizeof file_path, "%s/worker", real_dir) > 0,
          "format executable path");
    int path_fd = open(file_path, O_CREAT | O_EXCL | O_WRONLY, 0700);
    CHECK(path_fd >= 0 && write(path_fd, "x", 1) == 1 &&
          close(path_fd) == 0, "create executable path fixture");
    int opened = arcum_exec_open_path(file_path);
    CHECK(opened >= 0 && close(opened) == 0, "close no-link path descriptor");
    CHECK(symlink(real_dir, link_dir) == 0, "create parent symlink");
    char linked_path[256];
    CHECK(snprintf(linked_path, sizeof linked_path, "%s/worker", link_dir) > 0,
          "format parent symlink path");
    errno = 0;
    CHECK(arcum_exec_open_path(linked_path) == -1,
          "reject symlinked parent directory");
    CHECK(snprintf(file_link, sizeof file_link, "%s/worker-link", real_dir) > 0,
          "format final symlink");
    CHECK(symlink(file_path, file_link) == 0, "create final symlink");
    errno = 0;
    CHECK(arcum_exec_open_path(file_link) == -1, "reject final symlink");
    errno = 0;
    CHECK(arcum_exec_open_path("/proc/self/exe") == -1,
          "reject procfs magic link");
    CHECK(unlink(file_link) == 0 && unlink(link_dir) == 0 &&
          unlink(file_path) == 0 && rmdir(real_dir) == 0 &&
          rmdir(dir) == 0, "cleanup path fixtures");

    arcum_cleanse(pub, sizeof pub);
    arcum_cleanse(priv, sizeof priv);
    arcum_cleanse(other_pub, sizeof other_pub);
    arcum_cleanse(other_priv, sizeof other_priv);
    arcum_cleanse(document, sizeof document);
    arcum_cleanse(body, sizeof body);
    arcum_cleanse(bad, sizeof bad);
    puts("PASS exec manifest: canonical parsing, owner Ed25519 verification, tamper, key substitution, path grammar and openat2 symlink/magic-link rejection");
    return 0;
}
