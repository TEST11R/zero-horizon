/* Canonical transcript for a future pre-pinned broker identity handshake.
 * Not proof of authenticated transport by itself. The owner must verify
 * an Ed25519 signature with a broker identity key pinned BEFORE host root
 * becomes untrusted, and must verify the expected measurement. A channel
 * that copies a public key from this same untrusted socket has no trust.
 */
#include "arcum.h"
#include <stdio.h>
#include <string.h>

static int hex32(const char *s) {
    if (!s || strlen(s) != 64) return 0;
    for (size_t i = 0; i < 64; i++)
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return 1;
}

int arcum_owner_hello_transcript(char *out, size_t cap,
                                  const char *identity_pub,
                                  const char *expected_measurement,
                                  const char *owner_challenge,
                                  const char *session_pub) {
    if (!out || cap == 0 || !hex32(identity_pub) ||
        !hex32(expected_measurement) || !hex32(owner_challenge) ||
        !hex32(session_pub)) return -1;

    /* Explicit roles, domain separation and length-fixed lowercase hex
     * defeat ambiguous parsing and cross-protocol transcript reuse. */
    int n = snprintf(out, cap,
        "arcum-zero-owner-channel-v1\n"
        "role=broker\n"
        "identity_ed25519=%s\n"
        "measurement=%s\n"
        "owner_challenge=%s\n"
        "session_x25519=%s\n",
        identity_pub, expected_measurement, owner_challenge, session_pub);
    if (n < 0 || (size_t)n >= cap) {
        out[0] = 0;
        return -1;
    }
    return n;
}

/* The signing half requires a broker identity provisioned before hostile
 * host-root access; no such provisioning is done by this module. */
int arcum_owner_hello_sign(uint8_t sig[64],
                           const uint8_t identity_priv[32],
                           const uint8_t identity_pub[32],
                           const char *expected_measurement,
                           const char *owner_challenge,
                           const char *session_pub) {
    if (!sig || !identity_priv || !identity_pub) return -1;
    char identity_hex[65], transcript[512];
    if (arcum_hex_encode(identity_pub, 32, identity_hex, sizeof identity_hex) != 0)
        return -1;
    int n = arcum_owner_hello_transcript(transcript, sizeof transcript,
                                        identity_hex, expected_measurement,
                                        owner_challenge, session_pub);
    if (n <= 0 || arcum_crypto_init() != 0) return -1;
    return arcum_ed25519_sign(identity_priv, (const uint8_t *)transcript,
                              (size_t)n, sig);
}

/* Verify ONLY with the out-of-band pinned identity public key.
 * An identity supplied by the same untrusted socket is not pinned. */
int arcum_owner_hello_verify(const uint8_t pinned_identity_pub[32],
                             const char *expected_measurement,
                             const char *owner_challenge,
                             const char *session_pub,
                             const uint8_t sig[64]) {
    if (!pinned_identity_pub || !sig) return -1;
    char identity_hex[65], transcript[512];
    if (arcum_hex_encode(pinned_identity_pub, 32, identity_hex, sizeof identity_hex) != 0)
        return -1;
    int n = arcum_owner_hello_transcript(transcript, sizeof transcript,
                                        identity_hex, expected_measurement,
                                        owner_challenge, session_pub);
    if (n <= 0 || arcum_crypto_init() != 0) return -1;
    return arcum_ed25519_verify(pinned_identity_pub, (const uint8_t *)transcript,
                                (size_t)n, sig);
}
