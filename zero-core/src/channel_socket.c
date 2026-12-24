/* Binary AF_UNIX transport for the EXPERIMENTAL authenticated channel.
 *
 * Strict length bounds and exact reads prevent truncated or concatenated
 * frames from being passed to the AEAD decoder. No legacy plaintext request
 * handler uses this module. The caller must authenticate both identities
 * and transcript BEFORE arcum_channel_init.
 *
 * On any failure, destroy the channel state. The caller MUST close the
 * socket; continuing on a partially written/read encrypted stream would
 * risk nonce reuse or frame desynchronization. Writes use an absolute
 * monotonic deadline even when the caller selects the default send API.
 */
#include "arcum.h"
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define ARCUM_WIRE_HDR 13u
#define ARCUM_WIRE_TAG 16u
#define ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS UINT64_C(5000000000)


static int monotonic_now_ns(uint64_t *out) {
    struct timespec ts;
    if (!out || clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L ||
        (uint64_t)ts.tv_sec >
            (UINT64_MAX - (uint64_t)ts.tv_nsec) / UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    *out = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
    return 0;
}

/* poll + MSG_DONTWAIT prevents an idle or deliberately fragmented peer from
 * holding a lease past its absolute deadline. Recompute remaining time after
 * EINTR and every partial read; the header and encrypted body share one clock. */
static int send_exact_until(int fd, const uint8_t *p, size_t n,
                            uint64_t deadline_ns) {
    while (n) {
        uint64_t now_ns = 0;
        if (monotonic_now_ns(&now_ns) != 0)
            return -1;
        if (now_ns >= deadline_ns) {
            errno = ETIMEDOUT;
            return -1;
        }
        uint64_t remaining_ns = deadline_ns - now_ns;
        uint64_t wait_ms = remaining_ns / UINT64_C(1000000) +
                           (remaining_ns % UINT64_C(1000000) != 0);
        int timeout_ms = wait_ms > INT_MAX ? INT_MAX : (int)wait_ms;
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int ready = poll(&pfd, 1, timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (ready == 0)
            continue;
        if (pfd.revents & POLLNVAL) {
            errno = EBADF;
            return -1;
        }
        if (monotonic_now_ns(&now_ns) != 0)
            return -1;
        if (now_ns >= deadline_ns) {
            errno = ETIMEDOUT;
            return -1;
        }
        ssize_t sent = send(fd, p, n, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return -1;
        }
        if (sent == 0) {
            errno = EIO;
            return -1;
        }
        p += (size_t)sent;
        n -= (size_t)sent;
    }
    return 0;
}

static int recv_exact_until(int fd, uint8_t *p, size_t n, uint64_t deadline_ns) {
    while (n) {
        uint64_t now_ns = 0;
        if (monotonic_now_ns(&now_ns) != 0)
            return -1;
        if (now_ns >= deadline_ns) {
            errno = ETIMEDOUT;
            return -1;
        }
        uint64_t remaining_ns = deadline_ns - now_ns;
        uint64_t wait_ms = remaining_ns / UINT64_C(1000000) +
                           (remaining_ns % UINT64_C(1000000) != 0);
        int timeout_ms = wait_ms > INT_MAX ? INT_MAX : (int)wait_ms;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int ready = poll(&pfd, 1, timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (ready == 0)
            continue;
        if (pfd.revents & POLLNVAL) {
            errno = EBADF;
            return -1;
        }
        if (monotonic_now_ns(&now_ns) != 0)
            return -1;
        if (now_ns >= deadline_ns) {
            errno = ETIMEDOUT;
            return -1;
        }
        ssize_t got = recv(fd, p, n, MSG_DONTWAIT);
        if (got < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return -1;
        }
        if (got == 0) {
            errno = ECONNRESET;
            return -1;
        }
        p += (size_t)got;
        n -= (size_t)got;
    }
    return 0;
}
int arcum_socket_send_exact_until(int fd, const uint8_t *buffer, size_t length,
                                  uint64_t deadline_ns) {
    if (fd < 0 || (!buffer && length != 0) || deadline_ns == 0) {
        errno = EINVAL;
        return -1;
    }
    return send_exact_until(fd, buffer, length, deadline_ns);
}

int arcum_socket_recv_exact_until(int fd, uint8_t *buffer, size_t length,
                                  uint64_t deadline_ns) {
    if (fd < 0 || (!buffer && length != 0) || deadline_ns == 0) {
        errno = EINVAL;
        return -1;
    }
    return recv_exact_until(fd, buffer, length, deadline_ns);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
int arcum_channel_socket_send(int fd, struct arcum_channel *s,
                              const uint8_t *plain, size_t n) {
    if (!s) return -1;
    uint64_t now_ns = 0;
    if (monotonic_now_ns(&now_ns) != 0) {
        arcum_channel_clear(s);
        return -1;
    }
    if (now_ns > UINT64_MAX - ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS) {
        errno = EOVERFLOW;
        arcum_channel_clear(s);
        return -1;
    }
    return arcum_channel_socket_send_until(fd, s, plain, n,
                                           now_ns + ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS);
}

int arcum_channel_socket_send_until(int fd, struct arcum_channel *s,
                                    const uint8_t *plain, size_t n,
                                    uint64_t deadline_ns) {
    if (!s) return -1;
    if (fd < 0 || !s->initialized || n > ARCUM_CHANNEL_MAX_PLAIN ||
        (!plain && n) || deadline_ns == 0) {
        arcum_channel_clear(s);
        errno = EINVAL;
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
             written == cap && send_exact_until(fd, frame, written, deadline_ns) == 0;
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
    uint64_t now_ns = 0;
    if (monotonic_now_ns(&now_ns) != 0) {
        arcum_channel_clear(s);
        return -1;
    }
    if (now_ns > UINT64_MAX - ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS) {
        errno = EOVERFLOW;
        arcum_channel_clear(s);
        return -1;
    }
    return arcum_channel_socket_recv_until(fd, s, plain, capacity, written,
                                           now_ns + ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS);
}

int arcum_channel_socket_recv_until(int fd, struct arcum_channel *s,
                                    uint8_t *plain, size_t capacity,
                                    size_t *written, uint64_t deadline_ns) {
    if (written) *written = 0;
    if (!s) return -1;
    if (fd < 0 || !s->initialized || !plain || !written || deadline_ns == 0) {
        arcum_channel_clear(s);
        errno = EINVAL;
        return -1;
    }
    uint8_t header[ARCUM_WIRE_HDR];
    if (recv_exact_until(fd, header, sizeof header, deadline_ns) != 0) {
        arcum_channel_clear(s);
        return -1;
    }
    uint32_t n = read_be32(header + 9);
    if (n > ARCUM_CHANNEL_MAX_PLAIN || (size_t)n > capacity) {
        arcum_channel_clear(s);
        errno = EMSGSIZE;
        return -1;
    }
    const size_t total = ARCUM_WIRE_HDR + (size_t)n + ARCUM_WIRE_TAG;
    uint8_t *frame = malloc(total);
    if (!frame) {
        arcum_channel_clear(s);
        return -1;
    }
    memcpy(frame, header, sizeof header);
    int ok = recv_exact_until(fd, frame + ARCUM_WIRE_HDR,
                              (size_t)n + ARCUM_WIRE_TAG, deadline_ns) == 0 &&
             arcum_channel_open(s, frame, total, plain, capacity, written) == 0;
    arcum_cleanse(frame, total);
    free(frame);
    if (!ok) {
        arcum_channel_clear(s);
        *written = 0;
        return -1;
    }
    return 0;
}


/* CP-075: keep both Guardian pidfds in the broker receive wait set. A single
 * Guardian exit is a failover event; loss of both is owner death. Guardian
 * readiness is always processed before socket readability so queued commands
 * cannot cross the dual-loss boundary. POLLNVAL is descriptor corruption, not
 * proof that a Guardian exited, and therefore fails closed as EBADF. */
static int recv_exact_until_watch(int fd, uint8_t *p, size_t n,
                                      uint64_t deadline_ns,
                                      int *primary_pidfd,
                                      int *standby_pidfd,
                                      int control_fd,
                                      arcum_owner_control_service_fn service_fn,
                                      void *service_context) {
    if (!primary_pidfd || !standby_pidfd ||
        (control_fd >= 0 && !service_fn) ||
        (control_fd < 0 && service_fn != NULL) ||
        control_fd == fd ||
        (control_fd >= 0 &&
         (control_fd == *primary_pidfd || control_fd == *standby_pidfd))) {
        errno = EINVAL;
        return -1;
    }
    while (n) {
        uint64_t now_ns = 0;
        if (monotonic_now_ns(&now_ns) != 0)
            return -1;
        if (now_ns >= deadline_ns) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (*primary_pidfd < 0 && *standby_pidfd < 0) {
            errno = EOWNERDEAD;
            return -1;
        }
        uint64_t remaining_ns = deadline_ns - now_ns;
        uint64_t wait_ms = remaining_ns / UINT64_C(1000000) +
                           (remaining_ns % UINT64_C(1000000) != 0);
        int timeout_ms = wait_ms > INT_MAX ? INT_MAX : (int)wait_ms;
        struct pollfd watched[4] = {
            { .fd = fd, .events = POLLIN, .revents = 0 },
            { .fd = *primary_pidfd, .events = POLLIN, .revents = 0 },
            { .fd = *standby_pidfd, .events = POLLIN, .revents = 0 },
            { .fd = control_fd, .events = POLLIN, .revents = 0 },
        };
        nfds_t count = control_fd >= 0 ? 4u : 3u;
        int ready = poll(watched, count, timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (ready == 0) continue;

        /* Do not reinterpret an invalid local fd as a dead Guardian. */
        if (((*primary_pidfd >= 0) && (watched[1].revents & POLLNVAL)) ||
            ((*standby_pidfd >= 0) && (watched[2].revents & POLLNVAL))) {
            errno = EBADF;
            return -1;
        }
        if ((*primary_pidfd >= 0) && watched[1].revents != 0 &&
            !(watched[1].revents & POLLIN)) {
            errno = EIO;
            return -1;
        }
        if ((*standby_pidfd >= 0) && watched[2].revents != 0 &&
            !(watched[2].revents & POLLIN)) {
            errno = EIO;
            return -1;
        }
        if (*primary_pidfd >= 0 && (watched[1].revents & POLLIN)) {
            close(*primary_pidfd);
            *primary_pidfd = -1;
        }
        if (*standby_pidfd >= 0 && (watched[2].revents & POLLIN)) {
            close(*standby_pidfd);
            *standby_pidfd = -1;
        }
        if (*primary_pidfd < 0 && *standby_pidfd < 0) {
            errno = EOWNERDEAD;
            return -1;
        }
        /* Owner-control RPC is processed after Guardian liveness transitions
         * and before network data. The callback runs synchronously here, on
         * the original owner thread, and cannot extend this frame deadline. */
        if (control_fd >= 0) {
            if (watched[3].revents & POLLNVAL) {
                errno = EBADF;
                return -1;
            }
            if (watched[3].revents & (POLLERR | POLLHUP)) {
                errno = ECONNRESET;
                return -1;
            }
            if (watched[3].revents & POLLIN) {
                if (service_fn(control_fd, service_context) != 0)
                    return -1;
                continue;
            }
        }
        if (watched[0].revents & POLLNVAL) {
            errno = EBADF;
            return -1;
        }
        if (watched[0].revents & (POLLERR | POLLHUP)) {
            errno = ECONNRESET;
            return -1;
        }
        if (!(watched[0].revents & POLLIN))
            continue;
        if (monotonic_now_ns(&now_ns) != 0)
            return -1;
        if (now_ns >= deadline_ns) {
            errno = ETIMEDOUT;
            return -1;
        }
        ssize_t got = recv(fd, p, n, MSG_DONTWAIT);
        if (got < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return -1;
        }
        if (got == 0) {
            errno = ECONNRESET;
            return -1;
        }
        p += (size_t)got;
        n -= (size_t)got;
    }
    return 0;
}

int arcum_channel_socket_recv_until_guardians_control(
        int fd, struct arcum_channel *s, uint8_t *plain, size_t capacity,
        size_t *written, uint64_t deadline_ns,
        int *guardian_primary_pidfd, int *guardian_standby_pidfd,
        int control_fd, arcum_owner_control_service_fn service_fn,
        void *service_context) {
    if (written) *written = 0;
    if (!s) return -1;
    if (fd < 0 || !s->initialized || !plain || !written || deadline_ns == 0 ||
        !guardian_primary_pidfd || !guardian_standby_pidfd ||
        (control_fd >= 0 && !service_fn) ||
        (control_fd < 0 && service_fn != NULL) ||
        control_fd == fd ||
        (control_fd >= 0 &&
         (control_fd == *guardian_primary_pidfd ||
          control_fd == *guardian_standby_pidfd))) {
        arcum_channel_clear(s);
        errno = EINVAL;
        return -1;
    }
    /* The lease expiry is an upper bound, not permission for a peer to hold
     * one partial frame open for the entire lease. Cap each frame at the same
     * absolute five-second deadline used by the default encrypted transport. */
    uint64_t now_ns = 0;
    if (monotonic_now_ns(&now_ns) != 0) {
        arcum_channel_clear(s);
        return -1;
    }
    if (now_ns > UINT64_MAX - ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS) {
        arcum_channel_clear(s);
        errno = EOVERFLOW;
        return -1;
    }
    uint64_t frame_deadline_ns = now_ns + ARCUM_CHANNEL_DEFAULT_IO_TIMEOUT_NS;
    if (deadline_ns > frame_deadline_ns)
        deadline_ns = frame_deadline_ns;
    uint8_t header[ARCUM_WIRE_HDR];
    if (recv_exact_until_watch(fd, header, sizeof header, deadline_ns,
                                   guardian_primary_pidfd,
                                   guardian_standby_pidfd,
                                   control_fd, service_fn,
                                   service_context) != 0) {
        arcum_channel_clear(s);
        return -1;
    }
    uint32_t n = read_be32(header + 9);
    if (n > ARCUM_CHANNEL_MAX_PLAIN || (size_t)n > capacity) {
        arcum_channel_clear(s);
        errno = EMSGSIZE;
        return -1;
    }
    const size_t total = ARCUM_WIRE_HDR + (size_t)n + ARCUM_WIRE_TAG;
    uint8_t *frame = malloc(total);
    if (!frame) {
        arcum_channel_clear(s);
        return -1;
    }
    memcpy(frame, header, sizeof header);
    int ok = recv_exact_until_watch(fd, frame + ARCUM_WIRE_HDR,
                                        (size_t)n + ARCUM_WIRE_TAG,
                                        deadline_ns, guardian_primary_pidfd,
                                        guardian_standby_pidfd, control_fd,
                                        service_fn, service_context) == 0 &&
             arcum_channel_open(s, frame, total, plain, capacity, written) == 0;
    arcum_cleanse(frame, total);
    free(frame);
    if (!ok) {
        arcum_channel_clear(s);
        *written = 0;
        return -1;
    }
    return 0;
}


int arcum_channel_socket_recv_until_guardians(
        int fd, struct arcum_channel *s, uint8_t *plain, size_t capacity,
        size_t *written, uint64_t deadline_ns,
        int *guardian_primary_pidfd, int *guardian_standby_pidfd) {
    return arcum_channel_socket_recv_until_guardians_control(
        fd, s, plain, capacity, written, deadline_ns,
        guardian_primary_pidfd, guardian_standby_pidfd,
        -1, NULL, NULL);
}
