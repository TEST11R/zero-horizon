/* Single-allocation GET reply encoder.
 * Normal broker replies fit a small stack buffer. GET may return up to
 * ARCUM_MAX_PLAIN bytes and is hex-encoded by the legacy text protocol.
 * The broker MUST wipe and free the returned buffer after sending.
 * No implicit truncation and no second plaintext-hex copy.
 */
#include "arcum.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int arcum_rpc_encode_get_reply(const uint8_t *pt, size_t pt_len,
                               char **reply_out, size_t *wire_len_out) {
    if (reply_out) *reply_out = NULL;
    if (wire_len_out) *wire_len_out = 0;
    if (!reply_out || !wire_len_out ||
        (pt_len && !pt) || pt_len > ARCUM_MAX_PLAIN ||
        pt_len > (SIZE_MAX - 8u) / 2u)
        return -1;
    /* "OK pt=" (6) + 2 chars per byte + LF (1) + NUL (1). */
    size_t cap = 8u + 2u * pt_len;
    char *reply = malloc(cap);
    if (!reply) return -1;
    static const char hex[] = "0123456789abcdef";
    memcpy(reply, "OK pt=", 6);
    for (size_t i = 0; i < pt_len; i++) {
        reply[6 + 2 * i] = hex[pt[i] >> 4];
        reply[7 + 2 * i] = hex[pt[i] & 15];
    }
    reply[6 + 2 * pt_len] = '\n';
    reply[7 + 2 * pt_len] = 0;
    *reply_out = reply;
    *wire_len_out = 7u + 2u * pt_len;
    return 0;
}
