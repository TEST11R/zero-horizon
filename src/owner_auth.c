/* Owner-to-broker authorization proof, experimental and not network-wired.
 *
 * The broker must verify this proof against the owner's Ed25519 public key
 * already pinned in the encrypted volume header. The owner must FIRST
 * verify a genuine broker identity / fresh challenge with its own pin.
 * Both peer ephemeral keys are bound, preventing key-substitution between
 * the two halves of a future mutually authenticated handshake.
 */
#include "arcum.h"
#include <stdio.h>
#include <string.h>

static int is_hex32(const char *s) {
    if (!s || strlen(s) != 64) return 0;
    for (size_t i = 0; i < 64; ++i)
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return 1;
}

int arcum_owner_auth_transcript(char *out, size_t cap,
                                const char *owner_ed_pub,
                                const char *pinned_broker_ed_pub,
                                const char *expected_measurement,
                                const char *owner_challenge,
                                const char *owner_session_pub,
                                const char *broker_session_pub) {
    if (!out || cap == 0 || !is_hex32(owner_ed_pub) ||
        !is_hex32(pinned_broker_ed_pub) ||
        !is_hex32(expected_measurement) || !is_hex32(owner_challenge) ||
        !is_hex32(owner_session_pub) || !is_hex32(broker_session_pub))
        return -1;
    int n = snprintf(out, cap,
        "arcum-zero-owner-auth-v1\n"
        "role=owner\n"
        "owner_ed25519=%s\n"
        "broker_ed25519=%s\n"
        "measurement=%s\n"
        "owner_challenge=%s\n"
        "owner_x25519=%s\n"
        "broker_x25519=%s\n",
        owner_ed_pub, pinned_broker_ed_pub, expected_measurement,
        owner_challenge, owner_session_pub, broker_session_pub);
    if (n < 0 || (size_t)n >= cap) {
        out[0] = 0;
        return -1;
    }
    return n;
}

static int build(char *out, size_t cap,
                 const uint8_t owner_pub[32], const uint8_t broker_pub[32],
                 const char *measure, const char *challenge,
                 const char *owner_ephemeral, const char *broker_ephemeral) {
    char owner_hex[65], broker_hex[65];
    if (!owner_pub || !broker_pub ||
        arcum_hex_encode(owner_pub, 32, owner_hex, sizeof owner_hex) != 0 ||
        arcum_hex_encode(broker_pub, 32, broker_hex, sizeof broker_hex) != 0)
        return -1;
    return arcum_owner_auth_transcript(out, cap, owner_hex, broker_hex,
                                       measure, challenge, owner_ephemeral,
                                       broker_ephemeral);
}

int arcum_owner_auth_sign(uint8_t signature[64],
                           const uint8_t owner_ed_priv[32],
                           const uint8_t owner_ed_pub[32],
                           const uint8_t pinned_broker_ed_pub[32],
                           const char *measurement,
                           const char *owner_challenge,
                           const char *owner_session_pub,
                           const char *broker_session_pub) {
    if (!signature || !owner_ed_priv) return -1;
    char msg[768];
    int n = build(msg, sizeof msg, owner_ed_pub, pinned_broker_ed_pub,
                  measurement, owner_challenge, owner_session_pub,
                  broker_session_pub);
    if (n <= 0 || arcum_crypto_init() != 0) return -1;
    int rc = arcum_ed25519_sign(owner_ed_priv, (const uint8_t *)msg,
                                (size_t)n, signature);
    arcum_cleanse(msg, sizeof msg);
    return rc;
}

int arcum_owner_auth_verify(const uint8_t pinned_owner_ed_pub[32],
                             const uint8_t pinned_broker_ed_pub[32],
                             const char *measurement,
                             const char *owner_challenge,
                             const char *owner_session_pub,
                             const char *broker_session_pub,
                             const uint8_t signature[64]) {
    if (!signature) return -1;
    char msg[768];
    int n = build(msg, sizeof msg, pinned_owner_ed_pub, pinned_broker_ed_pub,
                  measurement, owner_challenge, owner_session_pub,
                  broker_session_pub);
    if (n <= 0 || arcum_crypto_init() != 0) return -1;
    int rc = arcum_ed25519_verify(pinned_owner_ed_pub, (const uint8_t *)msg,
                                  (size_t)n, signature);
    arcum_cleanse(msg, sizeof msg);
    return rc;
}
