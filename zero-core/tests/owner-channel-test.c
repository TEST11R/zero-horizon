/* Host-independent transcript canonicalization tests; not a signature test. */
#include "arcum.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    char identity[65], measure[65], challenge[65], session[65];
    memset(identity, 'a', 64); identity[64] = 0;
    memset(measure, 'b', 64); measure[64] = 0;
    memset(challenge, 'c', 64); challenge[64] = 0;
    memset(session, 'd', 64); session[64] = 0;

    char a[512], b[512];
    int n = arcum_owner_hello_transcript(a, sizeof a,
                                           identity, measure, challenge, session);
    if (n <= 0 || (size_t)n != strlen(a) ||
        !strstr(a, "role=broker\n") || !strstr(a, "owner_challenge=")) return 1;
    int n2 = arcum_owner_hello_transcript(b, sizeof b,
                                            identity, measure, challenge, session);
    if (n2 != n || strcmp(a, b) != 0) return 2;
    challenge[0] = 'e';
    if (arcum_owner_hello_transcript(b, sizeof b,
                                       identity, measure, challenge, session) < 0 ||
        strcmp(a, b) == 0) return 3;

    challenge[0] = 'c';
    identity[0] = 'A'; /* ambiguous uppercase is invalid */
    if (arcum_owner_hello_transcript(b, sizeof b,
                                       identity, measure, challenge, session) >= 0) return 4;
    identity[0] = 'a';

    if (arcum_owner_hello_transcript(b, 8,
                                       identity, measure, challenge, session) >= 0 ||
        b[0] != 0) return 5;
    if (arcum_owner_hello_transcript(b, sizeof b,
                                       identity, measure, NULL, session) >= 0) return 6;
    if (arcum_owner_hello_transcript(b, sizeof b,
                                       identity, measure, challenge, "invalid") >= 0) return 7;
    /* Signature authentication is meaningful only with a key pinned
     * independently of the untrusted socket. Test with an explicit
     * public key here; no live identity provisioning is implied. */
    if (arcum_crypto_init() != 0) return 8;
    uint8_t id_pub[32], id_priv[32], other_pub[32], other_priv[32], sig[64];
    if (arcum_ed25519_keygen(id_pub, id_priv) != 0 ||
        arcum_ed25519_keygen(other_pub, other_priv) != 0) return 9;
    if (arcum_owner_hello_sign(sig, id_priv, id_pub,
                                measure, challenge, session) != 0) return 10;
    if (arcum_owner_hello_verify(id_pub, measure, challenge, session, sig) != 0)
        return 11;
    if (arcum_owner_hello_verify(other_pub, measure, challenge, session, sig) == 0)
        return 12; /* forged server identity */
    challenge[0] = 'e';
    if (arcum_owner_hello_verify(id_pub, measure, challenge, session, sig) == 0)
        return 13; /* stale challenge / replay */
    challenge[0] = 'c';
    session[0] = 'e';
    if (arcum_owner_hello_verify(id_pub, measure, challenge, session, sig) == 0)
        return 14; /* substituted ephemeral session public key */
    session[0] = 'd';
    measure[0] = 'e';
    if (arcum_owner_hello_verify(id_pub, measure, challenge, session, sig) == 0)
        return 15; /* substituted measurement */
    measure[0] = 'b';
    sig[0] ^= 1;
    if (arcum_owner_hello_verify(id_pub, measure, challenge, session, sig) == 0)
        return 16; /* modified signature */
    arcum_cleanse(id_priv, sizeof id_priv);
    arcum_cleanse(other_priv, sizeof other_priv);
    puts("PASS channel transcript");
    return 0;
}
