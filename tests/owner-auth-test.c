/* Isolated signed owner-authorization checks, NOT live RPC. */
#include "arcum.h"
#include <stdio.h>
#include <string.h>

#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL %s line=%d\n", msg, __LINE__); return 1; } } while (0)

int main(void) {
    uint8_t opub[32], opriv[32], bpub[32], bpriv[32], otherpub[32], otherpriv[32], sig[64];
    CHECK(arcum_crypto_init() == 0, "crypto init");
    CHECK(arcum_ed25519_keygen(opub, opriv) == 0, "owner keygen");
    CHECK(arcum_ed25519_keygen(bpub, bpriv) == 0, "broker keygen");
    CHECK(arcum_ed25519_keygen(otherpub, otherpriv) == 0, "decoy keygen");
    char measure[65], challenge[65], owner_eph[65], broker_eph[65], msg[768];
    memset(measure, 'b', 64); measure[64] = 0;
    memset(challenge, 'c', 64); challenge[64] = 0;
    memset(owner_eph, 'd', 64); owner_eph[64] = 0;
    memset(broker_eph, 'e', 64); broker_eph[64] = 0;

    CHECK(arcum_owner_auth_sign(sig, opriv, opub, bpub,
                                 measure, challenge, owner_eph, broker_eph) == 0, "sign");
    CHECK(arcum_owner_auth_verify(opub, bpub, measure, challenge,
                                   owner_eph, broker_eph, sig) == 0, "verify");
    CHECK(arcum_owner_auth_verify(otherpub, bpub, measure, challenge,
                                   owner_eph, broker_eph, sig) != 0, "forged owner");
    CHECK(arcum_owner_auth_verify(opub, otherpub, measure, challenge,
                                   owner_eph, broker_eph, sig) != 0, "substituted broker pin");

    measure[0] ^= 1;
    CHECK(arcum_owner_auth_verify(opub, bpub, measure, challenge,
                                   owner_eph, broker_eph, sig) != 0, "wrong measurement");
    measure[0] ^= 1;
    challenge[0] ^= 1;
    CHECK(arcum_owner_auth_verify(opub, bpub, measure, challenge,
                                   owner_eph, broker_eph, sig) != 0, "replayed challenge");
    challenge[0] ^= 1;
    owner_eph[0] ^= 1;
    CHECK(arcum_owner_auth_verify(opub, bpub, measure, challenge,
                                   owner_eph, broker_eph, sig) != 0, "owner ephemeral swapped");
    owner_eph[0] ^= 1;
    broker_eph[0] ^= 1;
    CHECK(arcum_owner_auth_verify(opub, bpub, measure, challenge,
                                   owner_eph, broker_eph, sig) != 0, "broker ephemeral swapped");
    broker_eph[0] ^= 1;
    sig[0] ^= 1;
    CHECK(arcum_owner_auth_verify(opub, bpub, measure, challenge,
                                   owner_eph, broker_eph, sig) != 0, "bad signature");
    sig[0] ^= 1;

    char owner_hex[65], broker_hex[65];
    CHECK(arcum_hex_encode(opub, 32, owner_hex, sizeof owner_hex) == 0, "owner hex");
    CHECK(arcum_hex_encode(bpub, 32, broker_hex, sizeof broker_hex) == 0, "broker hex");
    int n = arcum_owner_auth_transcript(msg, sizeof msg, owner_hex, broker_hex,
                                       measure, challenge, owner_eph, broker_eph);
    CHECK(n > 0 && strstr(msg, "role=owner\n") && strstr(msg, "owner_x25519="), "transcript");
    owner_eph[0] = 'X';
    CHECK(arcum_owner_auth_transcript(msg, sizeof msg, owner_hex, broker_hex,
                                      measure, challenge, owner_eph, broker_eph) == -1,
          "malformed owner ephemeral");
    owner_eph[0] = 'd';
    CHECK(arcum_owner_auth_transcript(msg, 5, owner_hex, broker_hex,
                                      measure, challenge, owner_eph, broker_eph) == -1 &&
          msg[0] == 0, "truncation denied");

    arcum_cleanse(opriv, sizeof opriv);
    arcum_cleanse(bpriv, sizeof bpriv);
    arcum_cleanse(otherpriv, sizeof otherpriv);
    puts("PASS owner mutual authentication proof (isolated)");
    return 0;
}
