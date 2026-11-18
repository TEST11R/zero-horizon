/* Single-frame text RPC size budget for Arcum's authenticated channel.
 * Exact upper bounds avoid silent drops or memory exhaustion when a
 * hex-encoded object would exceed the 256-KiB AEAD frame limit.
 * Larger objects require a future binary/chunked protocol.
 */
#include "arcum.h"

int arcum_rpc_get_single_frame_fits(size_t object_len) {
    /* "OK pt=" + two hex characters/byte + LF */
    const size_t overhead = sizeof "OK pt=\n" - 1u;
    return ARCUM_CHANNEL_MAX_PLAIN >= overhead &&
           object_len <= ARCUM_MAX_PLAIN &&
           object_len <= (ARCUM_CHANNEL_MAX_PLAIN - overhead) / 2u;
}

int arcum_rpc_put_single_frame_fits(size_t name_len, size_t object_len) {
    /* "PUT name=" + NAME + " pt=" + two hex characters/byte */
    const size_t overhead = sizeof "PUT name=" - 1u +
                            sizeof " pt=" - 1u;
    if (name_len == 0 || name_len >= 64 ||
        object_len > ARCUM_MAX_PLAIN ||
        ARCUM_CHANNEL_MAX_PLAIN < overhead ||
        name_len > ARCUM_CHANNEL_MAX_PLAIN - overhead)
        return 0;
    return object_len <= (ARCUM_CHANNEL_MAX_PLAIN - overhead - name_len) / 2u;
}

/* Canonical, LF-delimited authenticated protocol error. Do not type the
 * string independently at call sites: a literal \\n used to appear on
 * the wire instead of the required newline byte. */
const char *arcum_rpc_get_oversize_error(void) {
    return "ERR response-too-large\n";
}
