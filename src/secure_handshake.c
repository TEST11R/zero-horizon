/* Software-only, mutually authenticated, pre-pinned owner/broker handshake.
 * Wired into T-059 production broker, but real-world out-of-band identity
 * pin enrollment and post-arm host-root link self-protection remain unverified.
 * Both parties independently know the other party's Ed25519 public key.
 * The caller must allocate private signing keys and resulting session state
 * in protected memory before a post-arming host-root adversary arrives.
 * Connection must be closed on any nonzero return.
 */
#include "arcum.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static const uint8_t client_magic[8] = {'A','R','Z','C','0','0','0','1'};
static const uint8_t broker_magic[8] = {'A','R','Z','B','0','0','0','1'};
static const uint8_t owner_magic[8] = {'A','R','Z','O','0','0','0','1'};
static const uint8_t broker_ready[] = "ARCUM-BROKER-READY-v1";
static const uint8_t owner_ready[] = "ARCUM-OWNER-READY-v1";
static const uint8_t broker_accept[] = "ARCUM-BROKER-ACCEPT-v1";

static int send_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t k = send(fd, p, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}
static int recv_all(int fd, uint8_t *p, size_t n) {
    while (n) {
        ssize_t k = recv(fd, p, n, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}
static int valid_measurement(const char *s) {
    if (!s || strlen(s) != 64) return 0;
    for (size_t i = 0; i < 64; i++) {
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    }
    return 1;
}
static int encode32(const uint8_t in[32], char out[65]) {
    return arcum_hex_encode(in, 32, out, 65);
}
static int make_authorization_transcript(char *msg, size_t cap,
                                         const uint8_t owner_id[32],
                                         const uint8_t broker_id[32],
                                         const char *measurement,
                                         const char *challenge_hex,
                                         const char *owner_ephem_hex,
                                         const char *broker_ephem_hex) {
    char own[65], broker[65];
    if (encode32(owner_id, own) != 0 || encode32(broker_id, broker) != 0)
        return -1;
    return arcum_owner_auth_transcript(msg, cap, own, broker, measurement,
                                       challenge_hex, owner_ephem_hex,
                                       broker_ephem_hex);
}

int arcum_handshake_owner(int fd, const uint8_t owner_priv[32],
                           const uint8_t owner_pub[32],
                           const uint8_t pinned_broker_pub[32],
                           const char *expected_measurement,
                           struct arcum_channel *out) {
    if (fd < 0 || !owner_priv || !owner_pub || !pinned_broker_pub || !out ||
        !valid_measurement(expected_measurement)) return -1;
    arcum_channel_clear(out);
    uint8_t chal[32] = {0}, eph_priv[32] = {0}, eph_pub[32] = {0};
    uint8_t shared[32] = {0}, sig[64] = {0};
    uint8_t hello[40], reply[104], auth[104];
    uint8_t confirmation[64] = {0};
    char chal_h[65], broker_eph_h[65], owner_eph_h[65], transcript[768];
    size_t confirmation_len = 0;
    int rc = -1;
    if (arcum_crypto_init() != 0 || arcum_random(chal, sizeof chal) != 0 ||
        encode32(chal, chal_h) != 0) goto done;
    memcpy(hello, client_magic, sizeof client_magic);
    memcpy(hello + 8, chal, 32);
    if (send_all(fd, hello, sizeof hello) != 0 ||
        recv_all(fd, reply, sizeof reply) != 0 ||
        memcmp(reply, broker_magic, 8) != 0 ||
        encode32(reply + 8, broker_eph_h) != 0 ||
        arcum_owner_hello_verify(pinned_broker_pub, expected_measurement,
                                 chal_h, broker_eph_h, reply + 40) != 0)
        goto done;
    if (arcum_x25519_keygen(eph_pub, eph_priv) != 0 ||
        encode32(eph_pub, owner_eph_h) != 0 ||
        arcum_owner_auth_sign(sig, owner_priv, owner_pub,
                              pinned_broker_pub, expected_measurement,
                              chal_h, owner_eph_h, broker_eph_h) != 0 ||
        arcum_x25519_shared(eph_priv, reply + 8, shared) != 0)
        goto done;
    memcpy(auth, owner_magic, sizeof owner_magic);
    memcpy(auth + 8, eph_pub, 32);
    memcpy(auth + 40, sig, 64);
    if (send_all(fd, auth, sizeof auth) != 0) goto done;
    int n = make_authorization_transcript(transcript, sizeof transcript,
                                           owner_pub, pinned_broker_pub,
                                           expected_measurement, chal_h,
                                           owner_eph_h, broker_eph_h);
    if (n <= 0 || arcum_channel_init(out, shared, (const uint8_t *)transcript,
                                     (size_t)n, 0) != 0)
        goto done;
    if (arcum_channel_socket_recv(fd, out, confirmation, sizeof confirmation,
                                  &confirmation_len) != 0 ||
        confirmation_len != sizeof broker_ready - 1 ||
        memcmp(confirmation, broker_ready, sizeof broker_ready - 1) != 0)
        goto done;
    if (arcum_channel_socket_send(fd, out, owner_ready,
                                  sizeof owner_ready - 1) != 0 ||
        arcum_channel_socket_recv(fd, out, confirmation, sizeof confirmation,
                                  &confirmation_len) != 0 ||
        confirmation_len != sizeof broker_accept - 1 ||
        memcmp(confirmation, broker_accept, sizeof broker_accept - 1) != 0)
        goto done;
    rc = 0;
done:
    arcum_cleanse(chal, sizeof chal);
    arcum_cleanse(eph_priv, sizeof eph_priv);
    arcum_cleanse(eph_pub, sizeof eph_pub);
    arcum_cleanse(shared, sizeof shared);
    arcum_cleanse(sig, sizeof sig);
    arcum_cleanse(auth, sizeof auth);
    arcum_cleanse(confirmation, sizeof confirmation);
    arcum_cleanse(transcript, sizeof transcript);
    if (rc != 0) arcum_channel_clear(out);
    return rc;
}

int arcum_handshake_broker(int fd, const uint8_t broker_priv[32],
                            const uint8_t broker_pub[32],
                            const uint8_t pinned_owner_pub[32],
                            const char *local_measurement,
                            struct arcum_channel *out) {
    if (fd < 0 || !broker_priv || !broker_pub || !pinned_owner_pub || !out ||
        !valid_measurement(local_measurement)) return -1;
    arcum_channel_clear(out);
    uint8_t eph_priv[32] = {0}, eph_pub[32] = {0};
    uint8_t shared[32] = {0}, sig[64] = {0};
    uint8_t hello[40], reply[104], auth[104];
    uint8_t confirmation[64] = {0};
    char chal_h[65], broker_eph_h[65], owner_eph_h[65], transcript[768];
    size_t confirmation_len = 0;
    int rc = -1;
    if (arcum_crypto_init() != 0 ||
        recv_all(fd, hello, sizeof hello) != 0 ||
        memcmp(hello, client_magic, 8) != 0 ||
        encode32(hello + 8, chal_h) != 0 ||
        arcum_x25519_keygen(eph_pub, eph_priv) != 0 ||
        encode32(eph_pub, broker_eph_h) != 0 ||
        arcum_owner_hello_sign(sig, broker_priv, broker_pub,
                                local_measurement, chal_h,
                                broker_eph_h) != 0) goto done;
    memcpy(reply, broker_magic, sizeof broker_magic);
    memcpy(reply + 8, eph_pub, 32);
    memcpy(reply + 40, sig, 64);
    if (send_all(fd, reply, sizeof reply) != 0 ||
        recv_all(fd, auth, sizeof auth) != 0 ||
        memcmp(auth, owner_magic, 8) != 0 ||
        encode32(auth + 8, owner_eph_h) != 0 ||
        arcum_owner_auth_verify(pinned_owner_pub, broker_pub,
                                 local_measurement, chal_h, owner_eph_h,
                                 broker_eph_h, auth + 40) != 0 ||
        arcum_x25519_shared(eph_priv, auth + 8, shared) != 0)
        goto done;
    int n = make_authorization_transcript(transcript, sizeof transcript,
                                           pinned_owner_pub, broker_pub,
                                           local_measurement, chal_h,
                                           owner_eph_h, broker_eph_h);
    if (n <= 0 || arcum_channel_init(out, shared, (const uint8_t *)transcript,
                                     (size_t)n, 1) != 0 ||
        arcum_channel_socket_send(fd, out, broker_ready,
                                   sizeof broker_ready - 1) != 0)
        goto done;
    if (arcum_channel_socket_recv(fd, out, confirmation, sizeof confirmation,
                                   &confirmation_len) != 0 ||
        confirmation_len != sizeof owner_ready - 1 ||
        memcmp(confirmation, owner_ready, sizeof owner_ready - 1) != 0 ||
        arcum_channel_socket_send(fd, out, broker_accept,
                                  sizeof broker_accept - 1) != 0)
        goto done;
    rc = 0;
done:
    arcum_cleanse(eph_priv, sizeof eph_priv);
    arcum_cleanse(eph_pub, sizeof eph_pub);
    arcum_cleanse(shared, sizeof shared);
    arcum_cleanse(sig, sizeof sig);
    arcum_cleanse(reply, sizeof reply);
    arcum_cleanse(auth, sizeof auth);
    arcum_cleanse(confirmation, sizeof confirmation);
    arcum_cleanse(transcript, sizeof transcript);
    if (rc != 0) arcum_channel_clear(out);
    return rc;
}
