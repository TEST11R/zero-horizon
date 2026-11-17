/* Pre-arming enrollment and authenticated socket test.
 * Owner and broker generate signing keys AFTER fork so neither process
 * inherits the other's private key. Pins travel only over explicitly
 * trusted pipes before the hostile-root phase. NOT a production seal.
 * Returns 77 if memfd_secret is unavailable.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/time.h>

static int full_write(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t k = write(fd, p, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}
static int full_read(int fd, uint8_t *p, size_t n) {
    while (n) {
        ssize_t k = read(fd, p, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}
static int test(void) {
    int s[2], trusted[2], pin[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, s) ||
        pipe(trusted) || pipe(pin)) return 1;
    struct timeval tv = {.tv_sec = 3};
    for (int k = 0; k < 2; k++) {
        setsockopt(s[k], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        setsockopt(s[k], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    char measurement[65];
    memset(measurement, 'a', 64);
    measurement[64] = 0;

    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        close(s[0]);
        close(trusted[0]);
        close(pin[1]);
        struct arcum_broker_identity broker = {0};
        if (arcum_broker_identity_generate(&broker) != 0) _exit(77);
        uint8_t owner_pub[32];
        int ok = full_write(trusted[1], broker.public_key, 32) == 0 &&
                 full_read(pin[0], owner_pub, 32) == 0;
        close(trusted[1]);
        close(pin[0]);
        struct arcum_channel channel = {0};
        if (ok) ok = arcum_handshake_broker(s[1], broker.private_page,
                                            broker.public_key, owner_pub,
                                            measurement, &channel) == 0;
        if (ok) {
            uint8_t buf[128];
            size_t n = 0;
            ok = arcum_channel_socket_recv(s[1], &channel, buf, sizeof buf, &n) == 0 &&
                 n == sizeof "HELLO" - 1 && memcmp(buf, "HELLO", n) == 0;
            if (ok) ok = arcum_channel_socket_send(s[1], &channel,
                         (const uint8_t *)"READY!", sizeof "READY!" - 1) == 0;
        }
        arcum_channel_clear(&channel);
        arcum_broker_identity_destroy(&broker);
        close(s[1]);
        _exit(ok ? 0 : 1);
    }

    close(s[1]);
    close(trusted[1]);
    close(pin[0]);
    uint8_t broker_pin[32], owner_pub[32], owner_priv[32];
    int ok = full_read(trusted[0], broker_pin, 32) == 0;
    close(trusted[0]);
    if (ok) ok = arcum_crypto_init() == 0 && arcum_ed25519_keygen(owner_pub, owner_priv) == 0;
    if (ok) ok = full_write(pin[1], owner_pub, 32) == 0;
    close(pin[1]);
    struct arcum_channel channel = {0};
    if (ok) ok = arcum_handshake_owner(s[0], owner_priv, owner_pub, broker_pin,
                                       measurement, &channel) == 0;
    if (ok) ok = arcum_channel_socket_send(s[0], &channel,
                                          (const uint8_t *)"HELLO", sizeof "HELLO" - 1) == 0;
    uint8_t answer[128];
    size_t n = 0;
    if (ok) ok = arcum_channel_socket_recv(s[0], &channel, answer,
                                           sizeof answer, &n) == 0 &&
                 n == sizeof "READY!" - 1 && memcmp(answer, "READY!", n) == 0;
    arcum_channel_clear(&channel);
    close(s[0]);
    arcum_cleanse(owner_priv, sizeof owner_priv);
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return 1;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 77) return 77;
    return ok && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}
int main(void) {
    int rc = test();
    if (rc == 0)
        puts("PASS enrolled secretmem broker identity and authenticated AF_UNIX channel across separate key-generating processes");
    else if (rc == 77)
        puts("BLOCKED memfd_secret unavailable");
    else
        puts("FAIL enrolled handshake");
    return rc;
}
