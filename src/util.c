#include "arcum.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

void arcum_die(const char *fmt, ...) {
    va_list ap;
    fputs("arcum: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

int arcum_random(void *buf, size_t n) {
    uint8_t *p = buf;
    size_t off = 0;
    while (off < n) {
        ssize_t r = syscall(SYS_getrandom, p + off, n - off, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        /* A zero-byte random syscall must not spin forever. */
        if (r == 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

int arcum_hex_encode(const uint8_t *in, size_t n, char *out, size_t cap) {
    static const char *H = "0123456789abcdef";
    /* Reject overflow before computing the required encoded capacity. */
    if (!out || (n && !in) || n > (SIZE_MAX - 1u) / 2u ||
        cap < n * 2u + 1u) return -1;
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = H[in[i] >> 4];
        out[i * 2 + 1] = H[in[i] & 0xf];
    }
    out[n * 2] = 0;
    return 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int arcum_hex_decode_exact(const char *in, uint8_t *out, size_t outlen) {
    /* Never let an overflowing byte count make an invalid input look exact.
     * On a well-sized destination, clear partially decoded key material. */
    if (!in || (outlen && !out) || outlen > SIZE_MAX / 2u) return -1;
    size_t n = strlen(in);
    if (n != outlen * 2u) {
        if (outlen) explicit_bzero(out, outlen);
        return -1;
    }
    for (size_t i = 0; i < outlen; i++) {
        int hi = hex_nibble(in[i * 2]);
        int lo = hex_nibble(in[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            if (outlen) explicit_bzero(out, outlen);
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

int arcum_mkdir_p(const char *path, mode_t mode) {
    char buf[512];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof buf) return -1;
    memcpy(buf, path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (buf[i] != '/') continue;
        buf[i] = 0;
        if (mkdir(buf, mode) < 0 && errno != EEXIST) return -1;
        buf[i] = '/';
    }
    if (mkdir(buf, mode) < 0 && errno != EEXIST) return -1;
    return 0;
}

int arcum_write_file_mode(const char *path, const void *data, size_t n, mode_t mode) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW, mode);
    if (fd < 0) return -1;
    const uint8_t *p = data;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    if (fsync(fd) < 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

int arcum_read_file(const char *path, uint8_t **out, size_t *out_len, size_t max) {
    if (!out || !out_len) return -1;
    *out = NULL;
    *out_len = 0;
    if (!path || !*path) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    /* Read at most max+1 bytes, the final byte serving as a strict
     * overflow probe. SIZE_MAX cannot be exceeded by representable
     * file lengths, so avoid overflow of the upper bound itself. */
    size_t limit = max == SIZE_MAX ? SIZE_MAX : max + 1u;
    size_t cap = limit < 4096u ? limit : 4096u;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return -1;
    }
    size_t n = 0;
    int ok = 0;
    for (;;) {
        if (n == cap) {
            if (n >= limit) break;
            size_t next = cap > limit / 2u ? limit : cap * 2u;
            if (next <= cap) break;
            uint8_t *grown = realloc(buf, next);
            if (!grown) break;
            buf = grown;
            cap = next;
        }
        ssize_t got = read(fd, buf + n, cap - n);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) break;
        if (got == 0) {
            if (n <= max) ok = 1;
            break;
        }
        n += (size_t)got;
    }
    if (close(fd) != 0) ok = 0;
    if (!ok) {
        explicit_bzero(buf, cap);
        free(buf);
        return -1;
    }
    *out = buf;
    *out_len = n;
    return 0;
}

int arcum_unlock_message(char *out, size_t cap, const char *measurement,
                         const char *nonce, const char *eph, const char *wn,
                         const char *wrapped) {
    int n = snprintf(out, cap,
                     "ARCUM-UNLOCK-v1\nmeasurement=%s\nnonce=%s\neph=%s\nwn=%s\nwrapped=%s\n",
                     measurement, nonce, eph, wn, wrapped);
    if (n < 0 || (size_t)n >= cap) return -1;
    return 0;
}

int arcum_rpc(const char *sockpath, const char *req, char **resp_out) {
    if (!resp_out) return -1;
    *resp_out = NULL;
    if (!sockpath || !req) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    char *buf = NULL;
    size_t cap = 0;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    size_t sl = strlen(sockpath);
    if (sl == 0 || sl >= sizeof addr.sun_path) goto failed;
    memcpy(addr.sun_path, sockpath, sl + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) goto failed;
    size_t len = strlen(req);
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, req + off, len - off, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) goto failed;
        off += (size_t)w;
    }
    if (len == 0 || req[len - 1] != '\n') {
        ssize_t w;
        do { w = send(fd, "\n", 1, MSG_NOSIGNAL); }
        while (w < 0 && errno == EINTR);
        if (w != 1) goto failed;
    }
    cap = 4096;
    buf = malloc(cap);
    if (!buf) goto failed;
    const size_t limit = 2u * 1024u * 1024u;
    size_t n = 0;
    int complete = 0;
    while (n < limit) {
        if (n + 1 >= cap) {
            size_t next = cap < limit ? cap * 2u : cap + 1u;
            char *grown = realloc(buf, next);
            if (!grown) goto failed;
            buf = grown;
            cap = next;
        }
        size_t want = cap - n - 1u;
        if (want > limit - n) want = limit - n;
        ssize_t r = recv(fd, buf + n, want, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        size_t count = (size_t)r;
        if (memchr(buf + n, '\0', count) != NULL) goto failed;
        char *newline = memchr(buf + n, '\n', count);
        n += count;
        if (newline) {
            if (newline != buf + n - 1u || n <= 1u) goto failed;
            complete = 1;
            break;
        }
    }
    if (!complete) goto failed;
    if (close(fd) != 0) { fd = -1; goto failed; }
    fd = -1;
    buf[n - 1u] = '\0';
    *resp_out = buf;
    return 0;
failed:
    if (fd >= 0) (void)close(fd);
    if (buf) { explicit_bzero(buf, cap); free(buf); }
    return -1;
}
