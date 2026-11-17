/* Binary AF_UNIX transport for the EXPERIMENTAL authenticated channel.
 *
 * Strict length bounds and exact reads prevent truncated or concatenated
 * frames from being passed to the AEAD decoder. No legacy plaintext request
 * handler uses this module. The caller must authenticate both identities
 * and transcript BEFORE arcum_channel_init.
 *
 * On any failure, destroy the channel state. The caller MUST close the
 * socket; continuing on a partially written/read encrypted stream would
 * risk nonce reuse or frame desynchronization. Use blocking stream fds.
 */
#include "arcum.h"
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define ARCUM_WIRE_HDR 13u
#define ARCUM_WIRE_TAG 16u

static int send_exact(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t sent = send(fd, p, n, MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (sent == 0) return -1;
        p += (size_t)sent;
        n -= (size_t)sent;
    }
    return 0;
}
static int recv_exact(int fd, uint8_t *p, size_t n) {
    while (n) {
        ssize_t got = recv(fd, p, n, 0);
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (got == 0) return -1;
        p += (size_t)got;
        n -= (size_t)got;
    }
    return 0;
}
static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
int arcum_channel_socket_send(int fd, struct arcum_channel *s,
                              const uint8_t *plain, size_t n) {
    if (!s) return -1;
    if (fd < 0 || !s->initialized || n > ARCUM_CHANNEL_MAX_PLAIN ||
        (!plain && n)) {
        arcum_channel_clear(s);
        return -1;
    }
    const size_t cap = ARCUM_WIRE_HDR + n + ARCUM_WIRE_TAG;
    uint8_t *frame = malloc(cap);
    if (!frame) {
        arcum_channel_clear(s);
        return -1;
    }
    size_t written = 0;
    int ok = arcum_channel_seal(s, plain, n, frame, cap, &written) == 0 &&
             written == cap && send_exact(fd, frame, written) == 0;
    arcum_cleanse(frame, cap);
    free(frame);
    if (!ok) {
        arcum_channel_clear(s);
        return -1;
    }
    return 0;
}

int arcum_channel_socket_recv(int fd, struct arcum_channel *s,
                              uint8_t *plain, size_t capacity,
                              size_t *written) {
    if (written) *written = 0;
    if (!s) return -1;
    if (fd < 0 || !s->initialized || !plain || !written) {
        arcum_channel_clear(s);
        return -1;
    }
    uint8_t header[ARCUM_WIRE_HDR];
    if (recv_exact(fd, header, sizeof header) != 0) {
        arcum_channel_clear(s);
        return -1;
    }
    uint32_t n = read_be32(header + 9);
    if (n > ARCUM_CHANNEL_MAX_PLAIN || (size_t)n > capacity) {
        arcum_channel_clear(s);
        return -1;
    }
    const size_t total = ARCUM_WIRE_HDR + (size_t)n + ARCUM_WIRE_TAG;
    uint8_t *frame = malloc(total);
    if (!frame) {
        arcum_channel_clear(s);
        return -1;
    }
    memcpy(frame, header, sizeof header);
    int ok = recv_exact(fd, frame + ARCUM_WIRE_HDR,
                        (size_t)n + ARCUM_WIRE_TAG) == 0 &&
             arcum_channel_open(s, frame, total, plain, capacity, written) == 0;
    arcum_cleanse(frame, total);
    free(frame);
    if (!ok) {
        arcum_channel_clear(s);
        if (written) *written = 0;
        return -1;
    }
    return 0;
}
