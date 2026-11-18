/* Strict bounded key parser. Key bytes must never enter a dynamically
 * allocated plaintext buffer; the small stack encoding is zeroized.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "owner_keyfile.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int hex_digit(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    return -1;
}

static int open_private_key_parent(const char *path, const char **leaf_out);

int arcum_owner_read_key32(const char *path, uint8_t out[32], int secret) {
    /* All failure exits, including failed open/symlink rejection, must
     * leave a provided key destination empty. */
    if (!out) return -1;
    explicit_bzero(out, 32);
    if (!path || !*path) return -1;
    const char *leaf = NULL;
    int dir = open_private_key_parent(path, &leaf);
    if (dir < 0) return -1;
    int fd = openat(dir, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    int dir_close = close(dir);
    if (fd < 0) return -1;
    if (dir_close != 0) {
        (void)close(fd);
        return -1;
    }
    char buf[67] = {0}; /* 64 lowercase hex, optional LF, +1 overflow check */
    uint8_t decoded[32] = {0};
    int status = -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_nlink != 1 ||
        (secret && (st.st_uid != geteuid() || (st.st_mode & 077) != 0)))
        goto done;
    size_t n = 0;
    while (n < sizeof buf) {
        ssize_t r = read(fd, buf + n, sizeof buf - n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) {
            if (r < 0) goto done;
            break;
        }
        n += (size_t)r;
    }
    /* 67 bytes means the key contains more data than accepted; even
     * if it begins with the expected key and newline, fail closed. */
    if (!(n == 64 || (n == 65 && buf[64] == '\n'))) goto done;
    for (size_t i = 0; i < 32; i++) {
        int hi = hex_digit((unsigned char)buf[2*i]);
        int lo = hex_digit((unsigned char)buf[2*i+1]);
        if (hi < 0 || lo < 0) goto done;
        decoded[i] = (uint8_t)((hi << 4) | lo);
    }
    status = 0;
done:
    if (close(fd) != 0) status = -1;
    /* Do not publish even a correctly parsed secret if close failed.
     * On error, the caller's key destination is always all zero. */
    if (status == 0) memcpy(out, decoded, 32);
    else explicit_bzero(out, 32);
    explicit_bzero(decoded, sizeof decoded);
    explicit_bzero(buf, sizeof buf);
    return status;
}

/* Anchor creation, synchronization and failure cleanup to the SAME open
 * directory. O_NOFOLLOW on the parent rejects an alias symlink, while the
 * uid and mode check prevents generating keys in a shared/writable directory.
 */
static int open_private_key_parent(const char *path, const char **leaf_out) {
    const char *slash = strrchr(path, '/');
    const char *leaf = slash ? slash + 1 : path;
    if (!*leaf || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0)
        return -1;

    /* Resolve each directory component with O_NOFOLLOW, so intermediate
     * symlinks cannot redirect key creation. Retain each verified dirfd
     * until the next one is opened. Reject ambiguous repeated separators. */
    int dir = open(path[0] == '/' ? "/" : ".",
                   O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) return -1;
    const char *cursor = path + (path[0] == '/' ? 1 : 0);
    while (slash && cursor < slash) {
        const char *end = memchr(cursor, '/', (size_t)(slash - cursor));
        if (!end) end = slash;
        if (end == cursor) { (void)close(dir); return -1; }
        size_t len = (size_t)(end - cursor);
        /* Reject parent-directory escapes. Preserve ./ relative path
         * compatibility while refusing components that traverse upward. */
        if (len == 2 && cursor[0] == '.' && cursor[1] == '.') {
            (void)close(dir);
            return -1;
        }
        char *component = malloc(len + 1);
        if (!component) { (void)close(dir); return -1; }
        memcpy(component, cursor, len);
        component[len] = 0;
        int next = openat(dir, component,
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        free(component);
        int closed = close(dir);
        if (next < 0) return -1;
        if (closed != 0) {
            (void)close(next);
            return -1;
        }
        dir = next;
        cursor = end + 1;
    }
    if (slash && slash > path && slash[-1] == '/') {
        (void)close(dir);
        return -1;
    }
    struct stat st;
    if (fstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        (void)close(dir);
        return -1;
    }
    *leaf_out = leaf;
    return dir;
}

int arcum_owner_write_new_key32(const char *path, const uint8_t key[32]) {
    if (!path || !*path || !key) return -1;
    const char *leaf = NULL;
    int dir = open_private_key_parent(path, &leaf);
    if (dir < 0) return -1;
    char hex[65];
    static const char alphabet[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        hex[2*i] = alphabet[key[i] >> 4];
        hex[2*i+1] = alphabet[key[i] & 15];
    }
    hex[64] = '\n';
    int fd = openat(dir, leaf,
                    O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        explicit_bzero(hex, sizeof hex);
        (void)close(dir);
        return -1;
    }
    int ok = 0;
    if (fchmod(fd, 0600) != 0) goto done;
    size_t n = 0;
    while (n < sizeof hex) {
        ssize_t w = write(fd, hex + n, sizeof hex - n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) goto done;
        n += (size_t)w;
    }
    if (fsync(fd) != 0) goto done;
    ok = 1;
done:
    if (close(fd) != 0) ok = 0;
    if (ok && fsync(dir) != 0) ok = 0;
    if (!ok) (void)unlinkat(dir, leaf, 0);
    if (close(dir) != 0) ok = 0;
    explicit_bzero(hex, sizeof hex);
    return ok ? 0 : -1;
}
