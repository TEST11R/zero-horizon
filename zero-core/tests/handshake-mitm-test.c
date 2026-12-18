/* Active untrusted AF_UNIX relay changes signed handshake bytes.
 * Fixture-only; no production broker, BPF or root capabilities required.
 */
#include "arcum.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/time.h>

static int xfer_read(int fd, uint8_t *p, size_t n) {
    while (n) {
        ssize_t k = recv(fd, p, n, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}
static int xfer_send(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t k = send(fd, p, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}
static int one(int attack) {
    int left[2], right[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, left) ||
        socketpair(AF_UNIX, SOCK_STREAM, 0, right)) return 1;
    struct timeval tv = {.tv_sec = 3};
    for (int j = 0; j < 2; j++) {
        setsockopt(left[j], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(right[j], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    uint8_t op[32], os[32], bp[32], bs[32];
    char measurement[65];
    memset(measurement, 'a', 64);
    measurement[64] = 0;
    if (arcum_crypto_init() != 0 ||
        arcum_ed25519_keygen(op, os) || arcum_ed25519_keygen(bp, bs))
        return 1;

    pid_t owner = fork();
    if (owner < 0) return 1;
    if (owner == 0) {
        close(left[1]);
        close(right[0]);
        close(right[1]);
        struct arcum_channel c = {0};
        int ok = arcum_handshake_owner(left[0], os, op, bp, measurement, &c) == 0;
        arcum_channel_clear(&c);
        close(left[0]);
        _exit(ok ? 0 : 1);
    }
    pid_t broker = fork();
    if (broker < 0) return 1;
    if (broker == 0) {
        close(right[1]);
        close(left[0]);
        close(left[1]);
        struct arcum_channel c = {0};
        int ok = arcum_handshake_broker(right[0], bs, bp, op, measurement, &c) == 0;
        arcum_channel_clear(&c);
        close(right[0]);
        _exit(ok ? 0 : 1);
    }
    close(left[0]);
    close(right[0]);
    uint8_t client[40], server[104], auth[104];
    int relayed = xfer_read(left[1], client, sizeof client) == 0;
    if (relayed) {
        if (attack == 2) client[8] ^= 1; /* owner challenge */
        relayed = xfer_send(right[1], client, sizeof client) == 0;
    }
    if (relayed) relayed = xfer_read(right[1], server, sizeof server) == 0;
    if (relayed) {
        if (attack == 1) server[8] ^= 1; /* broker X25519 ephemeral */
        relayed = xfer_send(left[1], server, sizeof server) == 0;
    }
    if (attack == 3 && relayed) {
        relayed = xfer_read(left[1], auth, sizeof auth) == 0;
        if (relayed) {
            auth[40] ^= 1; /* owner signature */
            relayed = xfer_send(right[1], auth, sizeof auth) == 0;
        }
    }
    close(left[1]);
    close(right[1]);
    int so = 0, sb = 0;
    waitpid(owner, &so, 0);
    waitpid(broker, &sb, 0);
    int owner_denied = WIFEXITED(so) && WEXITSTATUS(so) != 0;
    int broker_denied = WIFEXITED(sb) && WEXITSTATUS(sb) != 0;
    return owner_denied && broker_denied ? 0 : 1;
}

int main(void) {
    if (one(1)) { puts("FAIL broker ephemeral substitution"); return 1; }
    if (one(2)) { puts("FAIL challenge substitution"); return 1; }
    if (one(3)) { puts("FAIL owner authorization signature substitution"); return 1; }
    puts("PASS active AF_UNIX relay rejects broker key, challenge and owner signature substitution");
    return 0;
}
