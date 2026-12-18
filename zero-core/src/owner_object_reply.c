/* Strict length-delimited owner-side object result parsing.
 * AEAD protects a channel frame; the caller must additionally validate
 * the semantic response before touching the local output file.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int arcum_owner_put_reply_success(const uint8_t *wire, size_t wire_len) {
    static const uint8_t ok[] = "OK\n";
    return wire && wire_len == sizeof ok - 1 &&
           memcmp(wire, ok, sizeof ok - 1) == 0;
}

int arcum_owner_parse_get_reply(const uint8_t *wire, size_t wire_len,
                                uint8_t **plain_out, size_t *plain_len_out) {
    if (plain_out) *plain_out = NULL;
    if (plain_len_out) *plain_len_out = 0;
    if (!plain_out || !plain_len_out || !wire ||
        wire_len < 7 || wire_len > ARCUM_CHANNEL_MAX_PLAIN ||
        memcmp(wire, "OK pt=", 6) != 0 ||
        wire[wire_len - 1] != '\n')
        return -1;
    size_t hex_len = wire_len - 7;
    if ((hex_len & 1) || hex_len / 2 > ARCUM_MAX_PLAIN) return -1;
    size_t n = hex_len / 2;
    uint8_t *pt = malloc(n ? n : 1);
    if (!pt) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned hi = wire[6 + 2 * i], lo = wire[7 + 2 * i];
        if (hi >= '0' && hi <= '9') hi -= '0';
        else if (hi >= 'a' && hi <= 'f') hi = hi - 'a' + 10;
        else goto bad;
        if (lo >= '0' && lo <= '9') lo -= '0';
        else if (lo >= 'a' && lo <= 'f') lo = lo - 'a' + 10;
        else goto bad;
        pt[i] = (uint8_t)((hi << 4) | lo);
    }
    *plain_out = pt;
    *plain_len_out = n;
    return 0;
bad:
    explicit_bzero(pt, n ? n : 1);
    free(pt);
    return -1;
}
