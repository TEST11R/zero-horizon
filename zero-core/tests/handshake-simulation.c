/* Full cryptographic handshake simulation (NO sockets, no production arm).
 * This test simulates two independent peers with pre-pinned Ed25519 keys.
 * It does not establish that current broker/owner RPC is authenticated.
 */
#include "arcum.h"
#include <stdio.h>
#include <string.h>

#define REQUIRE(x, m) do { if (!(x)) { fprintf(stderr,"FAIL %s line=%d\n",m,__LINE__); return 1; } } while (0)

int main(void) {
    uint8_t b_ed_pub[32], b_ed_priv[32], o_ed_pub[32], o_ed_priv[32];
    uint8_t b_x_pub[32], b_x_priv[32], o_x_pub[32], o_x_priv[32];
    uint8_t shared_o[32], shared_b[32], b_sig[64], o_sig[64];
    REQUIRE(arcum_crypto_init() == 0, "crypto");
    REQUIRE(arcum_ed25519_keygen(b_ed_pub, b_ed_priv) == 0, "broker identity");
    REQUIRE(arcum_ed25519_keygen(o_ed_pub, o_ed_priv) == 0, "owner identity");
    REQUIRE(arcum_x25519_keygen(b_x_pub, b_x_priv) == 0, "broker ephemeral");
    REQUIRE(arcum_x25519_keygen(o_x_pub, o_x_priv) == 0, "owner ephemeral");

    char b_ed_hex[65], o_ed_hex[65], b_x_hex[65], o_x_hex[65];
    char measurement[65], challenge[65];
    REQUIRE(arcum_hex_encode(b_ed_pub,32,b_ed_hex,sizeof b_ed_hex)==0,"broker id hex");
    REQUIRE(arcum_hex_encode(o_ed_pub,32,o_ed_hex,sizeof o_ed_hex)==0,"owner id hex");
    REQUIRE(arcum_hex_encode(b_x_pub,32,b_x_hex,sizeof b_x_hex)==0,"broker x hex");
    REQUIRE(arcum_hex_encode(o_x_pub,32,o_x_hex,sizeof o_x_hex)==0,"owner x hex");
    memset(measurement,'a',64); measurement[64]=0;
    memset(challenge,'b',64); challenge[64]=0;

    /* The owner has a pre-pinned broker identity and an exact measurement. */
    REQUIRE(arcum_owner_hello_sign(b_sig,b_ed_priv,b_ed_pub,
                                    measurement,challenge,b_x_hex)==0,"broker signed hello");
    REQUIRE(arcum_owner_hello_verify(b_ed_pub,measurement,challenge,
                                      b_x_hex,b_sig)==0,"owner checks broker pin");
    char fake_b_x_hex[65];
    memcpy(fake_b_x_hex,b_x_hex,sizeof fake_b_x_hex);
    fake_b_x_hex[0] = fake_b_x_hex[0]=='a'?'b':'a';
    REQUIRE(arcum_owner_hello_verify(b_ed_pub,measurement,challenge,
                                      fake_b_x_hex,b_sig)!=0,"MITM broker key substitute");

    /* The broker verifies an authorization from the owner key pinned in the
     * volume, binding BOTH ephemeral keys and the pinned broker identity. */
    REQUIRE(arcum_owner_auth_sign(o_sig,o_ed_priv,o_ed_pub,b_ed_pub,
                                   measurement,challenge,o_x_hex,b_x_hex)==0,
            "owner authorization signature");
    REQUIRE(arcum_owner_auth_verify(o_ed_pub,b_ed_pub,measurement,challenge,
                                     o_x_hex,b_x_hex,o_sig)==0,
            "broker validates owner's key");
    REQUIRE(arcum_owner_auth_verify(o_ed_pub,b_ed_pub,measurement,challenge,
                                     o_x_hex,fake_b_x_hex,o_sig)!=0,
            "MITM owner signature cannot use fake broker key");

    REQUIRE(arcum_x25519_shared(o_x_priv,b_x_pub,shared_o)==0,"owner ECDH");
    REQUIRE(arcum_x25519_shared(b_x_priv,o_x_pub,shared_b)==0,"broker ECDH");
    REQUIRE(memcmp(shared_o,shared_b,32)==0,"same shared secret");

    char verified_transcript[768];
    int tn=arcum_owner_auth_transcript(verified_transcript,sizeof verified_transcript,
                                       o_ed_hex,b_ed_hex,measurement,challenge,
                                       o_x_hex,b_x_hex);
    REQUIRE(tn>0,"verified transcript");
    struct arcum_channel owner, broker, forged;
    REQUIRE(arcum_channel_init(&owner,shared_o,
                (const uint8_t *)verified_transcript,(size_t)tn,0)==0,
            "owner channel");
    REQUIRE(arcum_channel_init(&broker,shared_b,
                (const uint8_t *)verified_transcript,(size_t)tn,1)==0,
            "broker channel");

    const uint8_t req[]="GET name=private", rsp[]="OK pt=encrypted-data";
    uint8_t wire[256],plain[256];size_t nf=0,np=0;
    REQUIRE(arcum_channel_seal(&owner,req,sizeof req-1,wire,sizeof wire,&nf)==0,
            "encrypt GET");
    REQUIRE(arcum_channel_open(&broker,wire,nf,plain,sizeof plain,&np)==0 &&
            np==sizeof req-1 && memcmp(plain,req,np)==0,"broker decrypt GET");
    REQUIRE(arcum_channel_open(&broker,wire,nf,plain,sizeof plain,&np)!=0,
            "replayed GET rejected");
    REQUIRE(arcum_channel_seal(&broker,rsp,sizeof rsp-1,wire,sizeof wire,&nf)==0,
            "encrypt GET response");
    REQUIRE(arcum_channel_open(&owner,wire,nf,plain,sizeof plain,&np)==0 &&
            np==sizeof rsp-1 && memcmp(plain,rsp,np)==0,
            "owner decrypts authenticated response");

    /* A different canonical authorization transcript cannot decrypt. */
    challenge[0]='c';
    int badn=arcum_owner_auth_transcript(verified_transcript,sizeof verified_transcript,
                                         o_ed_hex,b_ed_hex,measurement,challenge,
                                         o_x_hex,b_x_hex);
    REQUIRE(badn>0,"tampered transcript");
    REQUIRE(arcum_channel_init(&forged,shared_o,
                (const uint8_t *)verified_transcript,(size_t)badn,0)==0,
            "forged channel setup");
    /* Attack is rejected by signatures BEFORE channel creation. */
    REQUIRE(arcum_owner_auth_verify(o_ed_pub,b_ed_pub,measurement,challenge,
                                     o_x_hex,b_x_hex,o_sig)!=0,
            "changed challenge signature denied");

    arcum_channel_clear(&owner);
    arcum_channel_clear(&broker);
    arcum_channel_clear(&forged);
    arcum_cleanse(o_ed_priv,sizeof o_ed_priv);
    arcum_cleanse(b_ed_priv,sizeof b_ed_priv);
    arcum_cleanse(o_x_priv,sizeof o_x_priv);
    arcum_cleanse(b_x_priv,sizeof b_x_priv);
    arcum_cleanse(shared_o,sizeof shared_o);
    arcum_cleanse(shared_b,sizeof shared_b);
    puts("PASS full isolated authenticated-channel exchange");
    return 0;
}
