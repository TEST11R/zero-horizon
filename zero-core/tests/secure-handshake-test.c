/* Two-process authenticated AF_UNIX handshake regression.
 * No production broker or persisted identity keys are used.
 * The forked child has a separate address space and protects a test-only
 * application request using the established channel keys.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <signal.h>

#define REQUIRE(cond, why) do { if (!(cond)) { fprintf(stderr, "FAIL %s line=%d\n", why, __LINE__); return 1; } } while (0)

/* 0 accepted; 1 wrong broker pin, 2 wrong owner pin, 3 wrong measurement. */
static int one(int mode) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return 1;
    struct timeval to = {.tv_sec = 3, .tv_usec = 0};
    for (int i = 0; i < 2; i++) {
        setsockopt(pair[i], SOL_SOCKET, SO_RCVTIMEO, &to, sizeof to);
        setsockopt(pair[i], SOL_SOCKET, SO_SNDTIMEO, &to, sizeof to);
    }
    uint8_t owner_pub[32], owner_priv[32], broker_pub[32], broker_priv[32];
    uint8_t decoy_pub[32], decoy_priv[32];
    if (arcum_crypto_init() != 0) return 1;
    if (arcum_ed25519_keygen(owner_pub, owner_priv) ||
        arcum_ed25519_keygen(broker_pub, broker_priv) ||
        arcum_ed25519_keygen(decoy_pub, decoy_priv)) return 1;
    char measurement[65];
    memset(measurement, 'a', 64);
    measurement[64] = 0;
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        close(pair[0]);
        struct arcum_channel chan = {0};
        int ok = arcum_handshake_broker(pair[1], broker_priv, broker_pub,
                                        mode == 2 ? decoy_pub : owner_pub,
                                        measurement, &chan) == 0;
        if (ok) {
            uint8_t in[128];
            size_t n = 0;
            ok = arcum_channel_socket_recv(pair[1], &chan, in, sizeof in, &n) == 0 &&
                 n == sizeof "GET protected" - 1 &&
                 memcmp(in, "GET protected", n) == 0;
            const uint8_t reply[] = "OK ciphertext";
            if (ok) ok = arcum_channel_socket_send(pair[1], &chan, reply, sizeof reply - 1) == 0;
        }
        arcum_channel_clear(&chan);
        close(pair[1]);
        _exit(ok ? 0 : 1);
    }
    close(pair[1]);
    struct arcum_channel chan = {0};
    char wrong_measure[65];
    memcpy(wrong_measure, measurement, sizeof measurement);
    wrong_measure[0] = 'b';
    int ok = arcum_handshake_owner(pair[0], owner_priv, owner_pub,
                                   mode == 1 ? decoy_pub : broker_pub,
                                   mode == 3 ? wrong_measure : measurement,
                                   &chan) == 0;
    if (ok) {
        const uint8_t req[] = "GET protected";
        uint8_t out[128];
        size_t n = 0;
        ok = arcum_channel_socket_send(pair[0], &chan, req, sizeof req - 1) == 0;
        if (ok) ok = arcum_channel_socket_recv(pair[0], &chan, out, sizeof out, &n) == 0 &&
                     n == sizeof "OK ciphertext" - 1 &&
                     memcmp(out, "OK ciphertext", n) == 0;
    }
    arcum_channel_clear(&chan);
    close(pair[0]);
    int status = 0;
    if (waitpid(child, &status, 0) < 0) return 1;
    int server_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    arcum_cleanse(owner_priv, sizeof owner_priv);
    arcum_cleanse(broker_priv, sizeof broker_priv);
    arcum_cleanse(decoy_priv, sizeof decoy_priv);
    if (mode == 0) return (ok && server_ok) ? 0 : 1;
    return (!ok && !server_ok) ? 0 : 1;
}

int main(void) {
    REQUIRE(one(0) == 0, "valid pinned owner+broker handshake and encrypted GET roundtrip");
    REQUIRE(one(1) == 0, "wrong broker identity denied");
    REQUIRE(one(2) == 0, "wrong owner identity denied");
    REQUIRE(one(3) == 0, "wrong measurement denied");
    puts("PASS forked authenticated AF_UNIX handshake and negative identity/measurement tests");
    return 0;
}
