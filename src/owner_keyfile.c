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
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int hex_digit(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    return -1;
}

int arcum_owner_read_key32(const char *path, uint8_t out[32], int secret) {
    /* All failure exits, including failed open/symlink rejection, must
     * leave a provided key destination empty. */
    if (!out) return -1;
    explicit_bzero(out, 32);
    if (!path || !*path) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;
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
