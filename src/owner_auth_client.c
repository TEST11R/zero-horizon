/* Test-only owner CLI client for encrypted STATUS on arcum-broker-test.
 * The broker Ed25519 pin MUST come from an independently trusted pre-arm
 * enrollment, not a value first fetched from the untrusted socket.
 * No production GET, PUT, UNLOCK or key-release operation is enabled.
 */
#include "arcum.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int read_identity_hex(const char *path, uint8_t out[32]) {
    uint8_t *data = NULL;
    size_t n = 0;
    if (arcum_read_file(path, &data, &n, 256) != 0) return -1;
    while (n && (data[n - 1] == '\n' || data[n - 1] == '\r')) n--;
    int rc = -1;
    if (n == 64) {
        char hex[65];
        memcpy(hex, data, 64);
        hex[64] = 0;
        rc = arcum_hex_decode_exact(hex, out, 32);
        arcum_cleanse(hex, sizeof hex);
    }
    arcum_cleanse(data, n);
    free(data);
    return rc;
}

int arcum_owner_auth_status_test(const char *runtime, const char *owner_dir,
                                  const char *broker_pin_hex,
                                  const char *expected_measurement) {
    if (!runtime || !owner_dir || !broker_pin_hex || !expected_measurement)
        return 1;
    uint8_t broker_pin[32] = {0}, owner_pub[32] = {0}, owner_priv[32] = {0};
    struct arcum_channel channel = {0};
    int fd = -1;
    int rc = 1;
    char path[512];
    if (arcum_hex_decode_exact(broker_pin_hex, broker_pin, 32) != 0)
        goto done;
    if (snprintf(path, sizeof path, "%s/ed25519.pub", owner_dir) >= (int)sizeof path ||
        read_identity_hex(path, owner_pub) != 0) goto done;
    if (snprintf(path, sizeof path, "%s/ed25519.priv", owner_dir) >= (int)sizeof path ||
        read_identity_hex(path, owner_priv) != 0) goto done;
    if (arcum_crypto_init() != 0) goto done;
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) goto done;
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path, sizeof addr.sun_path,
                     "%s/broker.sock", runtime);
    if (n <= 0 || (size_t)n >= sizeof addr.sun_path ||
        connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0)
        goto done;
    if (arcum_handshake_owner(fd, owner_priv, owner_pub, broker_pin,
                              expected_measurement, &channel) != 0)
        goto done;
    const uint8_t status[] = "STATUS";
    if (arcum_channel_socket_send(fd, &channel,
                                   status, sizeof status - 1) != 0)
        goto done;
    uint8_t response[256] = {0};
    size_t length = 0;
    if (arcum_channel_socket_recv(fd, &channel,
                                   response, sizeof response - 1,
                                   &length) != 0 || length < 3 ||
        memcmp(response, "OK ", 3) != 0) {
        arcum_cleanse(response, sizeof response);
        goto done;
    }
    response[length] = 0;
    printf("%s\n", (char *)response);
    arcum_cleanse(response, sizeof response);
    rc = 0;
done:
    if (fd >= 0) close(fd);
    arcum_channel_clear(&channel);
    arcum_cleanse(owner_priv, sizeof owner_priv);
    arcum_cleanse(owner_pub, sizeof owner_pub);
    arcum_cleanse(broker_pin, sizeof broker_pin);
    return rc;
}
