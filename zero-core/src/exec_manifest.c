#include "exec_manifest.h"
#include "arcum.h"

#include <errno.h>
#include <string.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/memfd.h>
#ifndef SYS_memfd_create
#define SYS_memfd_create 319
#endif

static int bad_manifest(void) {
    errno = EBADMSG;
    return -1;
}

static int hex_nibble(uint8_t c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    return -1;
}

static int decode_hex(const uint8_t *src, size_t chars,
                      uint8_t *dst, size_t dst_cap) {
    if (!src || !dst || (chars & 1u) != 0 || chars / 2u > dst_cap)
        return bad_manifest();
    for (size_t i = 0; i < chars / 2u; i++) {
        int hi = hex_nibble(src[i * 2u]);
        int lo = hex_nibble(src[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return bad_manifest();
        dst[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(chars / 2u);
}

static int read_line(const uint8_t *body, size_t len, size_t *offset,
                     const uint8_t **line, size_t *line_len) {
    if (!body || !offset || !line || !line_len || *offset >= len)
        return bad_manifest();
    size_t start = *offset;
    size_t end = start;
    while (end < len && body[end] != '\n') {
        if (body[end] == '\r' || body[end] == 0) return bad_manifest();
        end++;
    }
    if (end == len) return bad_manifest();
    *line = body + start;
    *line_len = end - start;
    *offset = end + 1u;
    return 0;
}

static int valid_absolute_path(const uint8_t *path, size_t len) {
    if (!path || len < 2u || len > ARCUM_EXEC_MANIFEST_PATH_MAX ||
        path[0] != '/' || path[len - 1u] == '/')
        return 0;

    size_t component = 1u;
    for (size_t i = 1u; i <= len; i++) {
        if (i < len && (path[i] < 0x20u || path[i] > 0x7eu))
            return 0;
        if (i == len || path[i] == '/') {
            size_t n = i - component;
            if (n == 0u ||
                (n == 1u && path[component] == '.') ||
                (n == 2u && path[component] == '.' &&
                 path[component + 1u] == '.'))
                return 0;
            component = i + 1u;
        }
    }
    return 1;
}

static int parse_count(const uint8_t *line, size_t len, size_t *out) {
    static const char prefix[] = "count=";
    if (!line || !out || len <= sizeof prefix - 1u ||
        memcmp(line, prefix, sizeof prefix - 1u) != 0)
        return bad_manifest();
    size_t value = 0;
    for (size_t i = sizeof prefix - 1u; i < len; i++) {
        if (line[i] < '0' || line[i] > '9') return bad_manifest();
        if (value > (ARCUM_EXEC_MANIFEST_MAX_ENTRIES / 10u))
            return bad_manifest();
        value = value * 10u + (size_t)(line[i] - '0');
        if (value > ARCUM_EXEC_MANIFEST_MAX_ENTRIES)
            return bad_manifest();
    }
    if (value == 0u || (len > sizeof prefix - 1u && line[sizeof prefix - 1u] == '0'))
        return bad_manifest();
    *out = value;
    return 0;
}

int arcum_exec_manifest_parse_body(const uint8_t *body, size_t body_len,
                                   struct arcum_exec_manifest *out) {
    static const uint8_t header[] = "arcum-zero-exec-manifest-v1\n";
    struct arcum_exec_manifest parsed;
    const uint8_t *line = NULL;
    size_t line_len = 0, offset = 0, count = 0;

    if (!out) return bad_manifest();
    memset(out, 0, sizeof *out);
    if (!body || body_len == 0u ||
        body_len > ARCUM_EXEC_MANIFEST_MAX_BYTES ||
        body_len < sizeof header - 1u ||
        memcmp(body, header, sizeof header - 1u) != 0 ||
        memchr(body, 0, body_len) != NULL)
        return bad_manifest();

    memset(&parsed, 0, sizeof parsed);
    parsed.version = 1u;
    offset = sizeof header - 1u;
    if (read_line(body, body_len, &offset, &line, &line_len) != 0 ||
        parse_count(line, line_len, &count) != 0)
        return bad_manifest();

    for (size_t i = 0; i < count; i++) {
        static const char prefix[] = "entry=";
        uint8_t path_bytes[ARCUM_EXEC_MANIFEST_PATH_MAX];
        size_t path_chars, path_len;
        if (read_line(body, body_len, &offset, &line, &line_len) != 0 ||
            line_len <= sizeof prefix - 1u + 64u + 1u ||
            memcmp(line, prefix, sizeof prefix - 1u) != 0) {
            arcum_cleanse(&parsed, sizeof parsed);
            return bad_manifest();
        }
        const uint8_t *value = line + sizeof prefix - 1u;
        size_t value_len = line_len - (sizeof prefix - 1u);
        if (value_len < 67u || value[64] != ':' ||
            decode_hex(value, 64u, parsed.entries[i].digest,
                       sizeof parsed.entries[i].digest) != 32) {
            arcum_cleanse(&parsed, sizeof parsed);
            return bad_manifest();
        }
        path_chars = value_len - 65u;
        if (path_chars == 0u || (path_chars & 1u) != 0 ||
            path_chars / 2u > sizeof path_bytes) {
            arcum_cleanse(&parsed, sizeof parsed);
            return bad_manifest();
        }
        int decoded = decode_hex(value + 65u, path_chars,
                                 path_bytes, sizeof path_bytes);
        if (decoded <= 0) {
            arcum_cleanse(&parsed, sizeof parsed);
            return bad_manifest();
        }
        path_len = (size_t)decoded;
        if (!valid_absolute_path(path_bytes, path_len)) {
            arcum_cleanse(path_bytes, sizeof path_bytes);
            arcum_cleanse(&parsed, sizeof parsed);
            return bad_manifest();
        }
        memcpy(parsed.entries[i].path, path_bytes, path_len);
        parsed.entries[i].path[path_len] = '\0';
        arcum_cleanse(path_bytes, sizeof path_bytes);
        for (size_t j = 0; j < i; j++) {
            if (strcmp(parsed.entries[j].path, parsed.entries[i].path) == 0) {
                arcum_cleanse(&parsed, sizeof parsed);
                return bad_manifest();
            }
        }
    }

    if (offset != body_len) {
        arcum_cleanse(&parsed, sizeof parsed);
        return bad_manifest();
    }
    parsed.count = count;
    *out = parsed;
    arcum_cleanse(&parsed, sizeof parsed);
    return 0;
}

int arcum_exec_manifest_verify(const uint8_t *document, size_t document_len,
                               const uint8_t owner_ed25519_pub[32],
                               struct arcum_exec_manifest *out) {
    static const char sig_prefix[] = "signature=";
    const size_t footer_len = sizeof sig_prefix - 1u + 128u + 1u;
    uint8_t signature[ARCUM_EXEC_MANIFEST_SIGNATURE_BYTES] = {0};
    struct arcum_exec_manifest parsed;
    size_t body_len;
    int rc = -1;

    if (!out) return bad_manifest();
    memset(out, 0, sizeof *out);
    memset(&parsed, 0, sizeof parsed);
    if (!document || !owner_ed25519_pub ||
        document_len <= footer_len ||
        document_len > ARCUM_EXEC_MANIFEST_MAX_BYTES)
        return bad_manifest();
    body_len = document_len - footer_len;
    if (document[body_len] != 's' ||
        memcmp(document + body_len, sig_prefix, sizeof sig_prefix - 1u) != 0 ||
        document[document_len - 1u] != '\n' ||
        decode_hex(document + body_len + sizeof sig_prefix - 1u,
                   128u, signature, sizeof signature) != 64) {
        arcum_cleanse(signature, sizeof signature);
        return bad_manifest();
    }
    if (arcum_exec_manifest_parse_body(document, body_len, &parsed) != 0)
        goto done;
    if (arcum_crypto_init() != 0 ||
        arcum_ed25519_verify(owner_ed25519_pub, document, body_len,
                             signature) != 0) {
        errno = EKEYREJECTED;
        goto done;
    }
    *out = parsed;
    rc = 0;
done:
    arcum_cleanse(signature, sizeof signature);
    arcum_cleanse(&parsed, sizeof parsed);
    return rc;
}


static int same_manifest_stat(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size && a->st_mode == b->st_mode &&
           a->st_uid == b->st_uid && a->st_nlink == b->st_nlink &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

int arcum_exec_manifest_enroll_snapshot(const char *manifest_path,
                               const uint8_t owner_ed25519_pub[32],
                               arcum_exec_manifest_enroll_fn enroll,
                               void *context,
                               int *sealed_document_fd,
                               size_t *sealed_document_size,
                               struct arcum_exec_manifest *verified_manifest,
                               size_t *registered_count) {
    struct stat before, after;
    struct arcum_exec_manifest manifest;
    uint8_t *document = NULL;
    size_t document_len = 0, registered = 0;
    int manifest_fd = -1;
    int rc = -1;

    memset(&manifest, 0, sizeof manifest);
    if (registered_count) *registered_count = 0;
    if (sealed_document_fd) *sealed_document_fd = -1;
    if (sealed_document_size) *sealed_document_size = 0;
    if (verified_manifest) memset(verified_manifest, 0, sizeof *verified_manifest);
    if (!manifest_path || !*manifest_path || !owner_ed25519_pub || !enroll) {
        errno = EINVAL;
        return -1;
    }
    manifest_fd = open(manifest_path,
                       O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (manifest_fd < 0) return -1;
    if (fstat(manifest_fd, &before) != 0 ||
        !S_ISREG(before.st_mode) || before.st_nlink != 1 ||
        before.st_uid != geteuid() || (before.st_mode & 077) != 0 ||
        before.st_size <= 0 ||
        (uint64_t)before.st_size > ARCUM_EXEC_MANIFEST_MAX_BYTES) {
        errno = EPERM;
        goto done;
    }
    document_len = (size_t)before.st_size;
    document = malloc(document_len);
    if (!document) goto done;
    size_t have = 0;
    while (have < document_len) {
        ssize_t n = read(manifest_fd, document + have, document_len - have);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            errno = n == 0 ? EIO : errno;
            goto done;
        }
        have += (size_t)n;
    }
    uint8_t extra = 0;
    ssize_t extra_n;
    do { extra_n = read(manifest_fd, &extra, 1); }
    while (extra_n < 0 && errno == EINTR);
    if (extra_n != 0 || fstat(manifest_fd, &after) != 0 ||
        !same_manifest_stat(&before, &after)) {
        errno = ESTALE;
        goto done;
    }
    if (close(manifest_fd) != 0) {
        manifest_fd = -1;
        goto done;
    }
    manifest_fd = -1;

    if (arcum_exec_manifest_verify(document, document_len,
                                   owner_ed25519_pub, &manifest) != 0)
        goto done;

    int exec_fds[ARCUM_EXEC_MANIFEST_MAX_ENTRIES];
    struct arcum_exec_measurement measurements[ARCUM_EXEC_MANIFEST_MAX_ENTRIES];
    for (size_t i = 0; i < ARCUM_EXEC_MANIFEST_MAX_ENTRIES; i++)
        exec_fds[i] = -1;
    memset(measurements, 0, sizeof measurements);

    /* Preflight every path, inode and digest before the first BPF allow-map
     * mutation. A bad later entry must not leave earlier executables partially
     * enrolled when the broker aborts startup. */
    for (size_t i = 0; i < manifest.count; i++) {
        const struct arcum_exec_manifest_entry *entry = &manifest.entries[i];
        exec_fds[i] = arcum_exec_open_path(entry->path);
        if (exec_fds[i] < 0) goto enrollment_done;
        if (arcum_exec_measure_fd(exec_fds[i], &measurements[i]) != 0)
            goto enrollment_done;
        uint8_t digest_diff = 0;
        for (size_t j = 0; j < sizeof entry->digest; j++)
            digest_diff |= (uint8_t)(measurements[i].digest[j] ^
                                     entry->digest[j]);
        if (digest_diff != 0) {
            errno = EKEYREJECTED;
            goto enrollment_done;
        }
    }

    for (size_t i = 0; i < manifest.count; i++) {
        if (enroll(exec_fds[i], context) != 0) {
            if (registered_count) *registered_count = registered;
            goto enrollment_done;
        }
        registered++;
        if (registered_count) *registered_count = registered;
    }
    if (sealed_document_fd) {
        int snapshot_fd = (int)syscall(SYS_memfd_create,
            "arcum-signed-exec-manifest", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (snapshot_fd < 0) goto enrollment_done;
        size_t written = 0;
        while (written < document_len) {
            ssize_t n = write(snapshot_fd, document + written,
                              document_len - written);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                int saved = n == 0 ? EIO : errno;
                close(snapshot_fd);
                errno = saved;
                goto enrollment_done;
            }
            written += (size_t)n;
        }
        if (fcntl(snapshot_fd, F_ADD_SEALS,
                  F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) != 0 ||
            lseek(snapshot_fd, 0, SEEK_SET) < 0) {
            int saved = errno;
            close(snapshot_fd);
            errno = saved;
            goto enrollment_done;
        }
        *sealed_document_fd = snapshot_fd;
        if (sealed_document_size) *sealed_document_size = document_len;
    }
    if (verified_manifest) *verified_manifest = manifest;
    rc = 0;
enrollment_done:
    {
        int saved = errno;
        for (size_t i = 0; i < ARCUM_EXEC_MANIFEST_MAX_ENTRIES; i++) {
            if (exec_fds[i] >= 0) close(exec_fds[i]);
        }
        arcum_cleanse(measurements, sizeof measurements);
        errno = saved;
    }
done:
    if (manifest_fd >= 0) close(manifest_fd);
    if (document) {
        arcum_cleanse(document, document_len);
        free(document);
    }
    arcum_cleanse(&manifest, sizeof manifest);
    if (rc != 0 && verified_manifest)
        memset(verified_manifest, 0, sizeof *verified_manifest);
    return rc;
}


int arcum_exec_manifest_enroll(const char *manifest_path,
                               const uint8_t owner_ed25519_pub[32],
                               arcum_exec_manifest_enroll_fn enroll,
                               void *context,
                               size_t *registered_count) {
    return arcum_exec_manifest_enroll_snapshot(manifest_path,
        owner_ed25519_pub, enroll, context, NULL, NULL, NULL,
        registered_count);
}

static int write_manifest_exclusive(const char *path,
                                    const uint8_t *data, size_t len) {
    char parent[ARCUM_EXEC_MANIFEST_MAX_BYTES];
    const char *leaf = path ? strrchr(path, '/') : NULL;
    const char *base = leaf ? leaf + 1u : path;
    int dirfd = -1, fd = -1, rc = -1, created = 0;
    if (!path || !*path || !base || !*base ||
        strlen(path) >= sizeof parent) {
        errno = EINVAL;
        return -1;
    }
    if (!leaf) {
        memcpy(parent, ".", 2u);
    } else if (leaf == path) {
        memcpy(parent, "/", 2u);
    } else {
        size_t n = (size_t)(leaf - path);
        memcpy(parent, path, n);
        parent[n] = 0;
    }
    dirfd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0) goto done;
    fd = openat(dirfd, base, O_CREAT | O_EXCL | O_WRONLY |
                O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) goto done;
    created = 1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            errno = n == 0 ? EIO : errno;
            goto done;
        }
        off += (size_t)n;
    }
    if (fsync(fd) != 0) goto done;
    if (close(fd) != 0) { fd = -1; goto done; }
    fd = -1;
    if (fsync(dirfd) != 0) goto done;
    rc = 0;
done:
    {
        int saved = errno;
        if (fd >= 0) close(fd);
        if (rc != 0 && created && dirfd >= 0) {
            (void)unlinkat(dirfd, base, 0);
            (void)fsync(dirfd);
        }
        if (dirfd >= 0) close(dirfd);
        errno = saved;
    }
    return rc;
}

int arcum_exec_manifest_create_file(const char *output_path,
                                    const char *const *exec_paths,
                                    size_t exec_count,
                                    const uint8_t owner_ed25519_pub[32],
                                    const uint8_t owner_ed25519_priv[32]) {
    char body[ARCUM_EXEC_MANIFEST_MAX_BYTES];
    uint8_t document[ARCUM_EXEC_MANIFEST_MAX_BYTES];
    uint8_t signature[ARCUM_EXEC_MANIFEST_SIGNATURE_BYTES];
    struct arcum_exec_manifest parsed;
    size_t body_len = 0, document_len = 0;
    int rc = -1;

    memset(body, 0, sizeof body);
    memset(document, 0, sizeof document);
    memset(signature, 0, sizeof signature);
    memset(&parsed, 0, sizeof parsed);
    if (!output_path || !exec_paths || exec_count == 0u ||
        exec_count > ARCUM_EXEC_MANIFEST_MAX_ENTRIES ||
        !owner_ed25519_pub || !owner_ed25519_priv) {
        errno = EINVAL;
        goto done;
    }
    int n = snprintf(body, sizeof body,
                     "arcum-zero-exec-manifest-v1\ncount=%zu\n",
                     exec_count);
    if (n < 0 || (size_t)n >= sizeof body) goto done;
    body_len = (size_t)n;

    for (size_t i = 0; i < exec_count; i++) {
        struct arcum_exec_measurement measurement;
        char digest_hex[65];
        char path_hex[ARCUM_EXEC_PATH_MAX * 2u + 1u];
        size_t path_len;
        int fd = -1;
        memset(&measurement, 0, sizeof measurement);
        memset(digest_hex, 0, sizeof digest_hex);
        memset(path_hex, 0, sizeof path_hex);
        if (!exec_paths[i]) {
            errno = EINVAL;
            goto done;
        }
        path_len = strlen(exec_paths[i]);
        if (path_len < 2u || path_len > ARCUM_EXEC_PATH_MAX) {
            errno = EINVAL;
            goto done;
        }
        fd = arcum_exec_open_path(exec_paths[i]);
        if (fd < 0) goto done;
        if (arcum_exec_measure_fd(fd, &measurement) != 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            arcum_cleanse(&measurement, sizeof measurement);
            goto done;
        }
        if (close(fd) != 0) {
            arcum_cleanse(&measurement, sizeof measurement);
            goto done;
        }
        if (arcum_hex_encode(measurement.digest, sizeof measurement.digest,
                             digest_hex, sizeof digest_hex) != 0 ||
            arcum_hex_encode((const uint8_t *)exec_paths[i], path_len,
                             path_hex, sizeof path_hex) != 0) {
            arcum_cleanse(&measurement, sizeof measurement);
            goto done;
        }
        n = snprintf(body + body_len, sizeof body - body_len,
                     "entry=%s:%s\n", digest_hex, path_hex);
        arcum_cleanse(digest_hex, sizeof digest_hex);
        arcum_cleanse(path_hex, sizeof path_hex);
        arcum_cleanse(&measurement, sizeof measurement);
        if (n < 0 || (size_t)n >= sizeof body - body_len) {
            errno = E2BIG;
            goto done;
        }
        body_len += (size_t)n;
    }

    if (arcum_exec_manifest_parse_body((const uint8_t *)body,
                                       body_len, &parsed) != 0)
        goto done;
    if (arcum_crypto_init() != 0 ||
        arcum_ed25519_sign(owner_ed25519_priv, (const uint8_t *)body,
                           body_len, signature) != 0)
        goto done;
    memcpy(document, body, body_len);
    char signature_hex[129];
    memset(signature_hex, 0, sizeof signature_hex);
    if (arcum_hex_encode(signature, sizeof signature,
                         signature_hex, sizeof signature_hex) != 0)
        goto done;
    n = snprintf((char *)document + body_len,
                 sizeof document - body_len,
                 "signature=%s\n", signature_hex);
    arcum_cleanse(signature_hex, sizeof signature_hex);
    if (n != 139) {
        errno = EIO;
        goto done;
    }
    document_len = body_len + (size_t)n;
    if (arcum_exec_manifest_verify(document, document_len,
                                   owner_ed25519_pub, &parsed) != 0)
        goto done;
    if (write_manifest_exclusive(output_path, document, document_len) != 0)
        goto done;
    rc = 0;
done:
    arcum_cleanse(body, sizeof body);
    arcum_cleanse(document, sizeof document);
    arcum_cleanse(signature, sizeof signature);
    arcum_cleanse(&parsed, sizeof parsed);
    return rc;
}
