/* Strict, length-delimited owner-side parsing of authenticated broker
 * application replies. The AEAD record proves wire authenticity, but
 * MUST NOT make a partial "OK" or an ambiguous SESSION reply successful.
 *
 * This parser is portable and side-effect-free. It neither stores keys nor
 * makes any claim about host-root, broker enrollment or kernel sealing.
 */
#include "arcum.h"
#include <string.h>

static int lowercase_hex64(const uint8_t *p) {
    for (size_t i = 0; i < 64; ++i) {
        uint8_t c = p[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return 0;
    }
    return 1;
}

/* Returns 0 for an exact canonical SESSION reply, -1 for malformed
 * protocol bytes, -2 for a correctly formatted but wrong measurement.
 * The output is always empty on failure. The caller must still decode
 * and validate the X25519 public key cryptographically. */
int arcum_owner_parse_session_reply(const uint8_t *wire, size_t length,
                                    const char *expected_measurement,
                                    char out_session_pub_hex[65]) {
    static const uint8_t prefix[] = "OK pub=";
    static const uint8_t separator[] = " measurement=";
    const size_t pub_off = sizeof prefix - 1;
    const size_t sep_off = pub_off + 64;
    const size_t measurement_off = sep_off + sizeof separator - 1;
    const size_t total = measurement_off + 64 + 1;  /* LF */
    if (!out_session_pub_hex) return -1;
    memset(out_session_pub_hex, 0, 65);
    if (!wire || !expected_measurement ||
        strlen(expected_measurement) != 64 ||
        !lowercase_hex64((const uint8_t *)expected_measurement) ||
        length != total ||
        memcmp(wire, prefix, sizeof prefix - 1) != 0 ||
        memcmp(wire + sep_off, separator, sizeof separator - 1) != 0 ||
        wire[total - 1] != '\n' ||
        !lowercase_hex64(wire + pub_off) ||
        !lowercase_hex64(wire + measurement_off))
        return -1;
    if (memcmp(wire + measurement_off, expected_measurement, 64) != 0)
        return -2;
    memcpy(out_session_pub_hex, wire + pub_off, 64);
    out_session_pub_hex[64] = 0;
    return 0;
}

int arcum_owner_unlock_reply_success(const uint8_t *wire, size_t length) {
    static const uint8_t expected[] = "OK state=KEY_HELD\n";
    return wire && length == sizeof expected - 1 &&
           memcmp(wire, expected, sizeof expected - 1) == 0;
}
