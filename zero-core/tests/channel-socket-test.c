/* Actual local AF_UNIX socketpair regression for experimental frames.
 * Does not invoke or arm the production broker; keys are test-only.
 */
#include "arcum.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <stdlib.h>

#define CHECK(c,what) do { if (!(c)) { fprintf(stderr,"FAIL %s line=%d\n",what,__LINE__); return 1; } } while (0)

static uint64_t deadline_after_ms(uint64_t ms) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec + ms * UINT64_C(1000000);
}

static int init_pair(struct arcum_channel *o, struct arcum_channel *b) {
    uint8_t shared[32];
    const uint8_t transcript[] = "arcum-zero-channel:test-only-pinned-context";
    memset(shared, 0x59, sizeof shared);
    return arcum_channel_init(o, shared, transcript, sizeof transcript - 1, 0) ||
           arcum_channel_init(b, shared, transcript, sizeof transcript - 1, 1);
}

struct owner_control_test_context {
    int network_peer_fd;
    struct arcum_channel *sender;
    int calls;
};

static int owner_control_test_service(int control_fd, void *opaque) {
    struct owner_control_test_context *context = opaque;
    char command = 0;
    ssize_t n;
    if (!context || !context->sender || context->network_peer_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    do { n = recv(control_fd, &command, 1, 0); }
    while (n < 0 && errno == EINTR);
    if (n != 1 || command != 'R') {
        errno = EPROTO;
        return -1;
    }
    context->calls++;
    static const uint8_t message[] = "owner-rpc-serviced";
    return arcum_channel_socket_send(context->network_peer_fd,
                                     context->sender,
                                     message, sizeof message - 1u);
}

static int test_owner_control_multiplex(void) {
    int network[2] = {-1, -1};
    int control[2] = {-1, -1};
    int primary_pipe[2] = {-1, -1};
    int standby_pipe[2] = {-1, -1};
    struct arcum_channel owner, broker;
    uint8_t plain[128];
    size_t written = 0;
    struct owner_control_test_context context;

    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, network) == 0,
          "owner-control network socketpair");
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, control) == 0,
          "owner-control RPC socketpair");
    CHECK(pipe(primary_pipe) == 0 && pipe(standby_pipe) == 0,
          "owner-control Guardian watch descriptors");
    CHECK(init_pair(&owner, &broker) == 0,
          "owner-control encrypted channel init");
    memset(&context, 0, sizeof context);
    context.network_peer_fd = network[0];
    context.sender = &owner;

    CHECK(send(control[0], "R", 1, MSG_NOSIGNAL) == 1,
          "queue one owner-control request");
    CHECK(arcum_channel_socket_recv_until_guardians_control(
              network[1], &broker, plain, sizeof plain, &written,
              deadline_after_ms(1000),
              &primary_pipe[0], &standby_pipe[0],
              control[1], owner_control_test_service, &context) == 0,
          "control callback serviced without starving encrypted receive");
    CHECK(context.calls == 1 &&
          written == sizeof "owner-rpc-serviced" - 1u &&
          memcmp(plain, "owner-rpc-serviced", written) == 0,
          "owner-control callback ran once and encrypted stream resumed");
    arcum_channel_clear(&owner);
    arcum_channel_clear(&broker);
    close(network[0]); close(network[1]);
    close(control[0]); close(control[1]);
    close(primary_pipe[0]); close(primary_pipe[1]);
    close(standby_pipe[0]); close(standby_pipe[1]);
    puts("PASS Guardian-aware encrypted receive services one owner-control RPC on the same thread before resuming network frame receive");
    return 0;
}

int main(void) {
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair");
    struct arcum_channel owner, broker;
    CHECK(init_pair(&owner, &broker) == 0, "channel init");
    const uint8_t req[] = "GET name=private";
    const uint8_t reply[] = "OK pt=encrypted";
    uint8_t plain[512], frame[512];
    size_t n=0, nf=0;
    CHECK(arcum_channel_socket_send(fds[0], &owner, req, sizeof req - 1) == 0,
          "socket encrypted request");
    CHECK(arcum_channel_socket_recv(fds[1], &broker, plain, sizeof plain, &n) == 0 &&
          n == sizeof req - 1 && memcmp(plain, req, n) == 0,
          "broker accepted encrypted socket request");
    CHECK(arcum_channel_socket_send(fds[1], &broker, reply, sizeof reply - 1) == 0,
          "socket encrypted response");
    CHECK(arcum_channel_socket_recv(fds[0], &owner, plain, sizeof plain, &n) == 0 &&
          n == sizeof reply - 1 && memcmp(plain, reply, n) == 0,
          "owner accepted encrypted socket reply");
    CHECK(arcum_channel_socket_send(fds[0], &owner, req, sizeof req - 1) == 0,
          "deadline send");
    CHECK(arcum_channel_socket_recv_until(fds[1], &broker, plain, sizeof plain, &n,
          deadline_after_ms(1000)) == 0 &&
          n == sizeof req - 1 && memcmp(plain, req, n) == 0,
          "deadline receiver accepts a complete frame before expiry");
    CHECK(arcum_channel_socket_send(fds[0], &owner, NULL, 0) == 0,
          "socket empty encrypted request");
    CHECK(arcum_channel_socket_recv(fds[1], &broker, plain, sizeof plain, &n) == 0 &&
          n == 0, "socket empty request authenticated");
    arcum_channel_clear(&owner);
    arcum_channel_clear(&broker);
    close(fds[0]); close(fds[1]);

    /* A truncated stream must invalidate the receiver keys/counters. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair truncated");
    CHECK(init_pair(&owner, &broker) == 0, "init truncated");
    const uint8_t broken[] = {1,0,0,0};
    CHECK(send(fds[0], broken, sizeof broken, 0) == (ssize_t)sizeof broken,
          "send truncated header");
    CHECK(shutdown(fds[0], SHUT_WR) == 0, "shutdown writer");
    CHECK(arcum_channel_socket_recv(fds[1], &broker, plain, sizeof plain, &n) != 0 &&
          broker.initialized == 0 && n == 0, "truncated stream closes channel");
    arcum_channel_clear(&owner);
    close(fds[0]); close(fds[1]);

    /* Every incomplete prefix of the exact authenticated GATED receipt must
     * fail closed. This covers EOF at every byte boundary: partial 13-byte
     * header, complete header with partial ciphertext/tag, and empty EOF. */
    static const uint8_t gated_receipt[] = "OK state=GATED\n";
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0,
          "socketpair prefix source");
    CHECK(init_pair(&owner, &broker) == 0, "init prefix source");
    CHECK(arcum_channel_seal(&owner, gated_receipt,
                             sizeof gated_receipt - 1u,
                             frame, sizeof frame, &nf) == 0,
          "seal exact GATED receipt for prefix matrix");
    CHECK(nf == 44u, "GATED receipt frame length remains 44 bytes");
    arcum_channel_clear(&owner);
    arcum_channel_clear(&broker);
    close(fds[0]);
    close(fds[1]);

    for (size_t prefix = 0; prefix < nf; ++prefix) {
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0,
              "socketpair incomplete receipt prefix");
        CHECK(init_pair(&owner, &broker) == 0,
              "init incomplete receipt prefix");
        CHECK(arcum_channel_seal(&owner, gated_receipt,
                                 sizeof gated_receipt - 1u,
                                 frame, sizeof frame, &nf) == 0,
              "seal GATED receipt prefix fixture");
        CHECK(nf == 44u, "prefix fixture frame length remains 44 bytes");
        if (prefix != 0u) {
            CHECK(send(fds[0], frame, prefix, 0) == (ssize_t)prefix,
                  "send incomplete GATED receipt prefix");
        }
        CHECK(shutdown(fds[0], SHUT_WR) == 0,
              "end incomplete GATED receipt stream");
        size_t prefix_written = 99u;
        int prefix_rc = arcum_channel_socket_recv(
            fds[1], &broker, plain, sizeof plain, &prefix_written);
        if (prefix_rc == 0 || broker.initialized != 0 ||
            prefix_written != 0u) {
            fprintf(stderr,
                    "FAIL incomplete GATED receipt prefix=%zu/%zu accepted or retained channel state\n",
                    prefix, nf);
            return 1;
        }
        arcum_channel_clear(&owner);
        close(fds[0]);
        close(fds[1]);
    }
    puts("PASS all 44 incomplete authenticated GATED receipt prefixes rejected and channel state cleared");

    /* Untrusted length is rejected before allocating a frame body. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair oversize");
    CHECK(init_pair(&owner, &broker) == 0, "init oversize");
    uint8_t huge[13] = {0};
    huge[0] = 1;
    uint32_t bad = ARCUM_CHANNEL_MAX_PLAIN + 1;
    huge[9] = (uint8_t)(bad >> 24); huge[10] = (uint8_t)(bad >> 16);
    huge[11] = (uint8_t)(bad >> 8); huge[12] = (uint8_t)bad;
    CHECK(send(fds[0], huge, sizeof huge, 0) == (ssize_t)sizeof huge,
          "send oversize length");
    CHECK(arcum_channel_socket_recv(fds[1], &broker, plain, sizeof plain, &n) != 0 &&
          broker.initialized == 0, "oversize frame rejected");
    arcum_channel_clear(&owner);
    close(fds[0]); close(fds[1]);

    /* An idle channel must not wait beyond an already-expired lease. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair expired idle");
    CHECK(init_pair(&owner, &broker) == 0, "init expired idle");
    errno = 0;
    uint64_t expired = deadline_after_ms(0);
    CHECK(arcum_channel_socket_recv_until(fds[1], &broker, plain, sizeof plain,
          &n, expired) != 0 && errno == ETIMEDOUT &&
          broker.initialized == 0 && n == 0,
          "expired idle channel fails immediately and clears keys");
    arcum_channel_clear(&owner);
    close(fds[0]); close(fds[1]);

    /* Partial encrypted frame cannot keep the reader alive past one absolute
     * deadline by trickling bytes between poll wakeups. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair partial deadline");
    CHECK(init_pair(&owner, &broker) == 0, "init partial deadline");
    CHECK(send(fds[0], broken, sizeof broken, 0) == (ssize_t)sizeof broken,
          "send partial deadline header");
    errno = 0;
    CHECK(arcum_channel_socket_recv_until(fds[1], &broker, plain, sizeof plain,
          &n, deadline_after_ms(20)) != 0 && errno == ETIMEDOUT &&
          broker.initialized == 0 && n == 0,
          "partial frame is bounded by its absolute lease deadline");
    arcum_channel_clear(&owner);
    close(fds[0]); close(fds[1]);

    /* Tampered frame sent over the actual socket fails AEAD verification. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair tamper");
    CHECK(init_pair(&owner, &broker) == 0, "init tamper");
    CHECK(arcum_channel_seal(&owner, req, sizeof req - 1,
                             frame, sizeof frame, &nf) == 0, "seal for tamper");
    frame[nf - 1] ^= 1;
    CHECK(send(fds[0], frame, nf, 0) == (ssize_t)nf, "send tampered frame");
    CHECK(arcum_channel_socket_recv(fds[1], &broker, plain, sizeof plain, &n) != 0 &&
          broker.initialized == 0 && n == 0, "tamper rejects socket and wipes state");
    arcum_channel_clear(&owner);
    close(fds[0]); close(fds[1]);

    /* Chunked writes are reassembled into exactly one encrypted frame. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair chunked");
    CHECK(init_pair(&owner, &broker) == 0, "init chunked");
    CHECK(arcum_channel_seal(&owner, req, sizeof req - 1,
                             frame, sizeof frame, &nf) == 0, "seal for split");
    CHECK(send(fds[0], frame, 3, 0) == 3, "chunk one");
    CHECK(send(fds[0], frame + 3, 10, 0) == 10, "chunk two");
    CHECK(send(fds[0], frame + 13, nf - 13, 0) == (ssize_t)(nf - 13),
          "chunk body");
    CHECK(arcum_channel_socket_recv(fds[1], &broker, plain, sizeof plain, &n) == 0 &&
          n == sizeof req - 1 && memcmp(plain, req, n) == 0,
          "chunked framed message reassembled");
    arcum_channel_clear(&owner);
    arcum_channel_clear(&broker);
    close(fds[0]); close(fds[1]);

    /* A non-reading peer must not hold a partial send loop beyond one
     * absolute deadline. A maximum-size encrypted frame exceeds the small
     * AF_UNIX send buffer; poll/MSG_DONTWAIT must time out and clear keys. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0,
          "socketpair send backpressure deadline");
    CHECK(init_pair(&owner, &broker) == 0,
          "init send backpressure deadline");
    int small_send_buffer = 1024;
    CHECK(setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &small_send_buffer,
                     sizeof small_send_buffer) == 0,
          "set bounded AF_UNIX send buffer");
    uint8_t *large_plain = malloc(ARCUM_CHANNEL_MAX_PLAIN);
    CHECK(large_plain != NULL, "allocate maximum-size send fixture");
    memset(large_plain, 0x6d, ARCUM_CHANNEL_MAX_PLAIN);
    errno = 0;
    uint64_t send_deadline = deadline_after_ms(50);
    int send_rc = arcum_channel_socket_send_until(
        fds[0], &owner, large_plain, ARCUM_CHANNEL_MAX_PLAIN, send_deadline);
    CHECK(send_rc != 0 && errno == ETIMEDOUT && owner.initialized == 0,
          "non-reading peer cannot extend send beyond absolute deadline");
    free(large_plain);
    arcum_channel_clear(&broker);
    close(fds[0]); close(fds[1]);

    /* Trickle a partial frame across one absolute receive deadline. The
     * second two-byte fragment arrives before the old per-read timeout, but
     * must not restart the 50 ms frame deadline. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0,
          "socketpair receive slow-trickle deadline");
    CHECK(init_pair(&owner, &broker) == 0,
          "init receive slow-trickle deadline");
    uint8_t slow_prefix[4] = {1, 2, 3, 4};
    uint64_t receive_deadline = deadline_after_ms(50);
    CHECK(send(fds[0], slow_prefix, 2, 0) == 2,
          "send first partial-frame fragment");
    struct timespec slow_pause = {.tv_sec = 0, .tv_nsec = 30000000L};
    while (nanosleep(&slow_pause, &slow_pause) != 0 && errno == EINTR) {}
    CHECK(send(fds[0], slow_prefix + 2, 2, 0) == 2,
          "send second partial-frame fragment before old idle timeout");
    errno = 0;
    CHECK(arcum_channel_socket_recv_until(fds[1], &broker, plain, sizeof plain,
          &n, receive_deadline) != 0 && errno == ETIMEDOUT &&
          broker.initialized == 0 && n == 0,
          "partial-frame trickle cannot restart absolute receive deadline");
    arcum_channel_clear(&owner);
    close(fds[0]); close(fds[1]);

    CHECK(test_owner_control_multiplex() == 0,
          "owner-control multiplex regression");
    puts("PASS authenticated AF_UNIX transport: two-way, absolute send/receive deadlines, idle/partial slow-trickle expiry, backpressure, truncated, oversized and tampered");
    return 0;
}
