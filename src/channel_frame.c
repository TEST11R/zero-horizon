/* Authenticated-channel frame primitive (NOT yet wired to production RPC).
 *
 * The caller MUST first verify an Ed25519 broker identity against a key
 * pinned before hostile host-root access, and validate a fresh challenge
 * plus the expected measurement. The transcript supplied here must be
 * the one authenticated by that handshake. This module itself neither
 * provisions identities nor authenticates a broker.
 *
 * Caller must allocate state in protected memory on the broker side.
 * No plaintext AF_UNIX GET/PUT interface is enabled by this module.
 */
#include "arcum.h"
#include <stdint.h>
#include <string.h>

#define ARCUM_CH_HEADER 13u
#define ARCUM_CH_TAG 16u
static const uint8_t k_frame_domain[] = "arcum-zero-frame-v1";

/* All wire integers are unsigned big-endian, with zero-based counters. */
static void put64(uint8_t *p, uint64_t n) {
    for (int i = 7; i >= 0; --i) { p[i] = (uint8_t)n; n >>= 8; }
}
static uint64_t get64(const uint8_t *p) {
    uint64_t n = 0;
    for (int i = 0; i < 8; i++) n = (n << 8) | p[i];
    return n;
}
static void put32(uint8_t *p, uint32_t n) {
    for (int i = 3; i >= 0; --i) { p[i] = (uint8_t)n; n >>= 8; }
}
static uint32_t get32(const uint8_t *p) {
    uint32_t n = 0;
    for (int i = 0; i < 4; i++) n = (n << 8) | p[i];
    return n;
}
static void frame_nonce(uint8_t out[12], uint8_t typ, uint64_t seq) {
    out[0] = 'A'; out[1] = 'Z'; out[2] = 'C'; out[3] = typ;
    put64(out + 4, seq);
}

/* Role 0=owner, 1=broker. Each direction gets an independent HKDF key.
 * The transcript hash is used as salt and carried in the state so a
 * successful handshake can be audited without keeping transcript text. */
int arcum_channel_init(struct arcum_channel *s, const uint8_t shared[32],
                       const uint8_t *verified_transcript, size_t transcript_len,
                       int role) {
    if (!s || !shared || !verified_transcript || !transcript_len ||
        transcript_len > 2048 || (role != 0 && role != 1)) return -1;
    memset(s, 0, sizeof *s);
    if (arcum_crypto_init() != 0 ||
        arcum_sha256(verified_transcript, transcript_len, s->transcript_hash) != 0)
        return -1;
    uint8_t c2s[32], s2c[32];
    int rc = 0;
    if (arcum_hkdf_sha256(c2s, shared, 32, s->transcript_hash, 32,
                          "arcum-zero-channel-v1-owner-to-broker") != 0 ||
        arcum_hkdf_sha256(s2c, shared, 32, s->transcript_hash, 32,
                          "arcum-zero-channel-v1-broker-to-owner") != 0) rc = -1;
    if (rc == 0) {
        memcpy(s->send_key, role == 0 ? c2s : s2c, 32);
        memcpy(s->recv_key, role == 0 ? s2c : c2s, 32);
        s->role = (uint8_t)role;
        s->initialized = 1;
    }
    arcum_cleanse(c2s, sizeof c2s);
    arcum_cleanse(s2c, sizeof s2c);
    if (rc != 0) arcum_cleanse(s, sizeof *s);
    return rc;
}

int arcum_channel_seal(struct arcum_channel *s, const uint8_t *plain,
                       size_t n, uint8_t *frame, size_t capacity,
                       size_t *written) {
    if (written) *written = 0;
    if (!s || !s->initialized || !frame || !written ||
        (!plain && n) || n > ARCUM_CHANNEL_MAX_PLAIN ||
        n > (size_t)UINT32_MAX || s->send_seq == UINT64_MAX ||
        capacity < ARCUM_CH_HEADER + ARCUM_CH_TAG ||
        n > capacity - ARCUM_CH_HEADER - ARCUM_CH_TAG) return -1;
    uint8_t typ = s->role == 0 ? 1 : 2;
    frame[0] = typ;
    put64(frame + 1, s->send_seq);
    put32(frame + 9, (uint32_t)n);
    uint8_t nonce[12], aad[sizeof k_frame_domain - 1 + ARCUM_CH_HEADER];
    frame_nonce(nonce, typ, s->send_seq);
    memcpy(aad, k_frame_domain, sizeof k_frame_domain - 1);
    memcpy(aad + sizeof k_frame_domain - 1, frame, ARCUM_CH_HEADER);
    int rc = arcum_aead_encrypt(s->send_key, nonce, aad, sizeof aad,
                                plain, n, frame + ARCUM_CH_HEADER,
                                frame + ARCUM_CH_HEADER + n);
    arcum_cleanse(nonce, sizeof nonce);
    arcum_cleanse(aad, sizeof aad);
    if (rc != 0) {
        arcum_cleanse(frame, ARCUM_CH_HEADER + n + ARCUM_CH_TAG);
        return -1;
    }
    s->send_seq++;
    *written = ARCUM_CH_HEADER + n + ARCUM_CH_TAG;
    return 0;
}

int arcum_channel_open(struct arcum_channel *s, const uint8_t *frame,
                       size_t frame_len, uint8_t *plain, size_t capacity,
                       size_t *written) {
    if (written) *written = 0;
    if (!s || !s->initialized || !frame || !plain || !written ||
        frame_len < ARCUM_CH_HEADER + ARCUM_CH_TAG ||
        s->recv_seq == UINT64_MAX) return -1;
    uint8_t typ = s->role == 0 ? 2 : 1;
    uint32_t n = get32(frame + 9);
    if (frame[0] != typ || get64(frame + 1) != s->recv_seq ||
        n > ARCUM_CHANNEL_MAX_PLAIN || (size_t)n > capacity ||
        (size_t)n != frame_len - ARCUM_CH_HEADER - ARCUM_CH_TAG) return -1;
    uint8_t nonce[12], aad[sizeof k_frame_domain - 1 + ARCUM_CH_HEADER];
    frame_nonce(nonce, typ, s->recv_seq);
    memcpy(aad, k_frame_domain, sizeof k_frame_domain - 1);
    memcpy(aad + sizeof k_frame_domain - 1, frame, ARCUM_CH_HEADER);
    int rc = arcum_aead_decrypt(s->recv_key, nonce, aad, sizeof aad,
                                frame + ARCUM_CH_HEADER, n,
                                frame + ARCUM_CH_HEADER + n, plain);
    arcum_cleanse(nonce, sizeof nonce);
    arcum_cleanse(aad, sizeof aad);
    if (rc != 0) {
        /* GCM implementations may output unauthenticated bytes before
         * checking the tag; never expose those bytes to the caller. */
        arcum_cleanse(plain, n);
        return -1;
    }
    s->recv_seq++;
    *written = n;
    return 0;
}

void arcum_channel_clear(struct arcum_channel *s) {
    if (s) arcum_cleanse(s, sizeof *s);
}
