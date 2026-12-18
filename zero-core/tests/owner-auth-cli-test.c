/* Test-only owner CLI authenticated STATUS over an actual AF_UNIX listener.
 * Requires no KVM/BPF/secretmem; never touches production daemon.
 * Tests the reusable owner_auth_client.c entrypoint, not key release.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/time.h>

static int one(int mode) {
    char root[] = "/tmp/arcum-auth-client-XXXXXX";
    if (!mkdtemp(root)) return 1;
    uint8_t owner_pub[32], owner_priv[32], broker_pub[32], broker_priv[32];
    if (arcum_crypto_init() != 0 ||
        arcum_ed25519_keygen(owner_pub, owner_priv) != 0 ||
        arcum_ed25519_keygen(broker_pub, broker_priv) != 0) return 1;
    char path[256], hex[65];
    if (arcum_hex_encode(owner_pub, 32, hex, sizeof hex) != 0) return 1;
    snprintf(path, sizeof path, "%s/ed25519.pub", root);
    FILE *f = fopen(path, "wb");
    if (!f) return 1;
    fprintf(f, "%s\n", hex);
    fclose(f);
    if (arcum_hex_encode(owner_priv, 32, hex, sizeof hex) != 0) return 1;
    snprintf(path, sizeof path, "%s/ed25519.priv", root);
    f = fopen(path, "wb");
    if (!f) return 1;
    fprintf(f, "%s\n", hex);
    fclose(f);
    char pin[65];
    if (arcum_hex_encode(broker_pub, 32, pin, sizeof pin) != 0) return 1;
    if (mode == 1) pin[0] = pin[0] == '0' ? '1' : '0';

    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) return 1;
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s/broker.sock", root);
    if (bind(listener, (void *)&addr, sizeof addr) != 0 ||
        listen(listener, 1) != 0) return 1;
    char measurement[65], owner_expected[65];
    memset(measurement, 'a', 64);
    measurement[64] = 0;
    memcpy(owner_expected, measurement, sizeof measurement);
    if (mode == 2) owner_expected[0] = 'b';

    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        int fd = accept(listener, NULL, NULL);
        close(listener);
        if (fd < 0) _exit(2);
        struct timeval tv = {.tv_sec = 3};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        struct arcum_channel channel = {0};
        int ok = arcum_handshake_broker(fd, broker_priv, broker_pub,
                                         owner_pub, measurement, &channel) == 0;
        if (ok) {
            uint8_t command[64];
            size_t n = 0;
            ok = arcum_channel_socket_recv(fd, &channel, command,
                                            sizeof command, &n) == 0 &&
                 n == sizeof "STATUS" - 1 && memcmp(command, "STATUS", n) == 0;
            if (ok) {
                const char *reply =
                    mode == 3 ? "OK profile=lab authenticated=test-only" :
                    mode == 4 ? "OK profile=lab authenticated=test-only measurement=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" :
                    "OK profile=lab authenticated=test-only measurement=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
                ok = arcum_channel_socket_send(fd, &channel,
                        (const uint8_t *)reply, strlen(reply)) == 0;
            }
        }
        arcum_channel_clear(&channel);
        close(fd);
        _exit(ok ? 0 : 1);
    }
    close(listener);
    int ok = arcum_owner_auth_status_test(root, root, pin, owner_expected) == 0;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return 1;
    int server_ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    snprintf(path, sizeof path, "%s/broker.sock", root);
    unlink(path);
    snprintf(path, sizeof path, "%s/ed25519.pub", root);
    unlink(path);
    snprintf(path, sizeof path, "%s/ed25519.priv", root);
    unlink(path);
    rmdir(root);
    arcum_cleanse(owner_priv, sizeof owner_priv);
    arcum_cleanse(broker_priv, sizeof broker_priv);
    if (mode == 0) return ok && server_ok ? 0 : 1;
    if (mode >= 3) return !ok && server_ok ? 0 : 1;
    return !ok && !server_ok ? 0 : 1;
}

int main(void) {
    if (one(0) || one(1) || one(2) || one(3) || one(4)) {
        puts("FAIL owner CLI authenticated STATUS test");
        return 1;
    }
    puts("PASS owner CLI auth-status correct pin, fake pin, measurement, malformed signed reply and wrong signed reply measurement");
    return 0;
}
