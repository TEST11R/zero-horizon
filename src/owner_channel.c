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
