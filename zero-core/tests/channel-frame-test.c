/* Host-independent channel-frame regression; no live production RPC. */
#include "arcum.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define REQUIRE(ok, msg) do { if (!(ok)) { fprintf(stderr, "FAIL %s (line %d)\n", msg, __LINE__); return 1; } } while (0)

int main(void) {
    const uint8_t transcript[] = "arcum-zero-owner-channel-v1\nrole=broker\nchallenge=known\n";
    uint8_t shared[32], wrong[32];
    memset(shared, 0x7b, sizeof shared);
    memset(wrong, 0x7c, sizeof wrong);
    struct arcum_channel owner, broker, attacker, wrong_transcript;
    REQUIRE(arcum_channel_init(&owner, shared, transcript, sizeof transcript - 1, 0) == 0, "owner init");
    REQUIRE(arcum_channel_init(&broker, shared, transcript, sizeof transcript - 1, 1) == 0, "broker init");
    REQUIRE(memcmp(owner.send_key, broker.recv_key, 32) == 0, "matching request key");
    REQUIRE(memcmp(owner.recv_key, broker.send_key, 32) == 0, "matching response key");
    REQUIRE(memcmp(owner.send_key, owner.recv_key, 32) != 0, "direction separation");
    REQUIRE(arcum_channel_init(&attacker, wrong, transcript, sizeof transcript - 1, 1) == 0, "attacker init");
    uint8_t different[sizeof transcript];
    memcpy(different, transcript, sizeof transcript);
    different[sizeof transcript - 3] ^= 1;
    REQUIRE(arcum_channel_init(&wrong_transcript, shared, different, sizeof different - 1, 1) == 0,
            "different transcript init");

    const uint8_t req[] = "GET name=private";
    uint8_t frame[1024], mutated[1024], plain[1024], reply[1024];
    size_t nf = 0, np = 0;
    REQUIRE(arcum_channel_seal(&owner, req, sizeof req - 1, frame, sizeof frame, &nf) == 0,
            "owner seals request");
    REQUIRE(nf == sizeof req - 1 + 29, "framed payload length");
    REQUIRE(frame[0] == 1, "request direction");
    REQUIRE(memcmp(frame + 13, req, sizeof req - 1) != 0, "request ciphertext not plaintext");

    struct arcum_channel pristine_broker = broker;
    /* Every one-bit mutation of every wire byte must be rejected,
     * including header type, sequence, length, ciphertext and tag. */
    for (size_t i = 0; i < nf; i++) {
        memcpy(mutated, frame, nf);
        mutated[i] ^= 0x01;
        struct arcum_channel untouched = pristine_broker;
        size_t output_bytes = 999;
        REQUIRE(arcum_channel_open(&untouched, mutated, nf, plain, sizeof plain,
                                    &output_bytes) != 0,
                "every single-byte wire mutation rejected");
        REQUIRE(output_bytes == 0 && untouched.recv_seq == 0,
                "mutated frame cannot advance receive counter");
        arcum_channel_clear(&untouched);
    }

    memset(plain, 0xaa, sizeof plain);
    REQUIRE(arcum_channel_open(&attacker, frame, nf, plain, sizeof plain, &np) != 0,
            "wrong shared secret rejected");
    REQUIRE(np == 0 && !plain[0], "failure clears unauthenticated output");
    REQUIRE(arcum_channel_open(&wrong_transcript, frame, nf, plain, sizeof plain, &np) != 0,
            "different authenticated transcript rejected");

    memcpy(mutated, frame, nf);
    mutated[13] ^= 1;
    REQUIRE(arcum_channel_open(&broker, mutated, nf, plain, sizeof plain, &np) != 0,
            "ciphertext tamper rejected");
    REQUIRE(broker.recv_seq == 0, "failed tag does not advance counter");
    memcpy(mutated, frame, nf);
    mutated[nf - 1] ^= 1;
    REQUIRE(arcum_channel_open(&broker, mutated, nf, plain, sizeof plain, &np) != 0,
            "tag tamper rejected");
    memcpy(mutated, frame, nf);
    mutated[0] = 2;
    REQUIRE(arcum_channel_open(&broker, mutated, nf, plain, sizeof plain, &np) != 0,
            "reflection/direction rejected");
    memcpy(mutated, frame, nf);
    mutated[8] = 1;
    REQUIRE(arcum_channel_open(&broker, mutated, nf, plain, sizeof plain, &np) != 0,
            "counter tamper rejected");
    memcpy(mutated, frame, nf);
    mutated[12] ^= 1;
    REQUIRE(arcum_channel_open(&broker, mutated, nf, plain, sizeof plain, &np) != 0,
            "length tamper rejected");
    REQUIRE(arcum_channel_open(&broker, frame, nf - 1, plain, sizeof plain, &np) != 0,
            "truncation rejected");
    REQUIRE(arcum_channel_open(&owner, frame, nf, plain, sizeof plain, &np) != 0,
            "owner cannot decrypt its own request");

    REQUIRE(arcum_channel_open(&broker, frame, nf, plain, sizeof plain, &np) == 0,
            "legitimate request accepted");
    REQUIRE(np == sizeof req - 1 && memcmp(plain, req, np) == 0, "plaintext roundtrip");
    REQUIRE(broker.recv_seq == 1, "receive counter advances");
    REQUIRE(arcum_channel_open(&broker, frame, nf, plain, sizeof plain, &np) != 0,
            "replayed request rejected");

    const uint8_t rsp[] = "OK pt=secret";
    size_t nr = 0;
    REQUIRE(arcum_channel_seal(&broker, rsp, sizeof rsp - 1, reply, sizeof reply, &nr) == 0,
            "broker seals reply");
    REQUIRE(reply[0] == 2, "response direction");
    REQUIRE(arcum_channel_open(&owner, reply, nr, plain, sizeof plain, &np) == 0,
            "owner opens reply");
    REQUIRE(np == sizeof rsp - 1 && memcmp(plain, rsp, np) == 0,
            "encrypted reply authenticates");

    const uint8_t req2[] = "PUT name=test";
    uint8_t f1[128], f2[128]; size_t n1=0, n2=0;
    REQUIRE(arcum_channel_seal(&owner, req2, sizeof req2 - 1, f1, sizeof f1, &n1) == 0,
            "second request sealed");
    REQUIRE(arcum_channel_seal(&owner, req2, sizeof req2 - 1, f2, sizeof f2, &n2) == 0,
            "third request sealed");
    REQUIRE(arcum_channel_open(&broker, f2, n2, plain, sizeof plain, &np) != 0,
            "out of order rejected");
    REQUIRE(arcum_channel_open(&broker, f1, n1, plain, sizeof plain, &np) == 0,
            "expected sequence accepted");
    REQUIRE(arcum_channel_open(&broker, f2, n2, plain, sizeof plain, &np) == 0,
            "next sequence accepted");
    /* An authenticated empty frame must not be confused with EOF. */
    size_t empty_len = 0;
    REQUIRE(arcum_channel_seal(&owner, NULL, 0, f1, sizeof f1, &empty_len) == 0 &&
            empty_len == 29, "authenticated empty request");
    REQUIRE(arcum_channel_open(&broker, f1, empty_len, plain, sizeof plain, &np) == 0 &&
            np == 0, "empty request authenticated");


    REQUIRE(arcum_channel_seal(&owner, req, sizeof req - 1, f1, 28, &n1) != 0,
            "small destination denied");
    REQUIRE(arcum_channel_init(&attacker, shared, transcript, 0, 0) != 0,
            "zero transcript denied");
    REQUIRE(arcum_channel_init(&attacker, shared, transcript, sizeof transcript - 1, 2) != 0,
            "unknown role denied");
    owner.send_seq = UINT64_MAX;
    REQUIRE(arcum_channel_seal(&owner, req, sizeof req - 1, frame, sizeof frame, &nf) != 0,
            "nonce exhaustion denied");
    broker.recv_seq = UINT64_MAX;
    REQUIRE(arcum_channel_open(&broker, frame, nf, plain, sizeof plain, &np) != 0,
            "receive exhaustion denied");

    arcum_channel_clear(&pristine_broker);
    const uint8_t *bytes = (const uint8_t *)&pristine_broker;
    for (size_t i = 0; i < sizeof pristine_broker; i++)
        REQUIRE(bytes[i] == 0, "clear wipes channel secrets");

    arcum_channel_clear(&owner);
    arcum_channel_clear(&broker);
    arcum_channel_clear(&wrong_transcript);
    puts("PASS channel frames: AEAD, direction separation, tamper/replay, zeroization");
    return 0;
}
