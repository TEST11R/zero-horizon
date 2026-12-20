#include "supervisor_lease.h"
#include "arcum.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#define CHECK(x,m) do { if (!(x)) { fprintf(stderr,"FAIL supervisor lease: %s line=%d errno=%d",m,__LINE__,errno); return 1; } } while (0)
static int sign_grant(uint8_t sig[64], const uint8_t priv[32],
    const uint8_t owner[32], const uint8_t broker[32], const char *measurement,
    const char *challenge, const char *owner_eph, const char *broker_eph,
    uint64_t subject, uint64_t generation) {
    char transcript[1024];
    int n=arcum_supervisor_lease_transcript(transcript,sizeof transcript,owner,broker,
        measurement,challenge,owner_eph,broker_eph,subject,generation);
    int rc=n>0?arcum_ed25519_sign(priv,(const uint8_t *)transcript,(size_t)n,sig):-1;
    memset(transcript,0,sizeof transcript);
    return rc;
}
int main(void) {
    struct arcum_supervisor_authority authority;
    arcum_supervisor_authority_init(&authority);
    uint8_t owner_pub[32],owner_priv[32],broker_pub[32],broker_priv[32],sig[64];
    CHECK(arcum_crypto_init()==0,"crypto init");
    CHECK(arcum_ed25519_keygen(owner_pub,owner_priv)==0,"owner keygen");
    CHECK(arcum_ed25519_keygen(broker_pub,broker_priv)==0,"broker keygen");
    char measure[65],challenge[65],oe[65],be[65];
    memset(measure,'a',64);measure[64]=0;
    memset(challenge,'b',64);challenge[64]=0;
    memset(oe,'c',64);oe[64]=0;
    memset(be,'d',64);be[64]=0;
    const uint64_t subject=((uint64_t)1234<<32)|1235;
    CHECK(sign_grant(sig,owner_priv,owner_pub,broker_pub,measure,challenge,oe,be,subject,1)==0,"sign grant");
    CHECK(arcum_supervisor_lease_grant(&authority,subject,1,owner_pub,broker_pub,measure,challenge,oe,be,sig)==0,"grant exact principal");
    CHECK(authority.current.expires_at_ns != 0,"grant has finite monotonic expiry");
    CHECK(arcum_supervisor_lease_check(&authority,subject,1)==0,"exact principal accepted");
    CHECK(arcum_supervisor_lease_check_at(&authority,subject,1,
        authority.current.expires_at_ns - 1)==0,"lease valid immediately before deadline");
    errno=0;
    CHECK(arcum_supervisor_lease_check_at(&authority,subject,1,
        authority.current.expires_at_ns)==-1 && errno==EPERM,
        "lease expires at its exact monotonic deadline");
    errno=0;
    CHECK(arcum_supervisor_lease_check_at(&authority,subject,1,
        authority.current.expires_at_ns + 1)==-1 && errno==EPERM,
        "lease remains expired after deadline");
    CHECK(arcum_supervisor_lease_check(&authority,subject+1,1)==-1 && errno==EPERM,"different thread denied");
    CHECK(arcum_supervisor_lease_check(&authority,subject,2)==-1,"wrong generation denied");
    CHECK(arcum_supervisor_lease_grant(&authority,subject,1,owner_pub,broker_pub,measure,challenge,oe,be,sig)==-1 && errno==EALREADY,"replayed generation denied");
    sig[0]^=1;
    CHECK(arcum_supervisor_lease_grant(&authority,subject,2,owner_pub,broker_pub,measure,challenge,oe,be,sig)==-1,"tampered signature denied");
    sig[0]^=1;
    CHECK(arcum_supervisor_lease_revoke(&authority,subject+1,1)==-1,"foreign revoke denied");
    CHECK(arcum_supervisor_lease_revoke(&authority,subject,1)==0,"subject self-revoke");
    CHECK(arcum_supervisor_lease_check(&authority,subject,1)==-1,"revoked lease denied");
    CHECK(sign_grant(sig,owner_priv,owner_pub,broker_pub,measure,challenge,oe,be,subject,2)==0,"sign rotated grant");
    CHECK(arcum_supervisor_lease_grant(&authority,subject,2,owner_pub,broker_pub,measure,challenge,oe,be,sig)==0,"higher generation rotates");
    CHECK(authority.current.expires_at_ns != 0,"rotated generation has expiry");
    CHECK(arcum_supervisor_lease_check(&authority,subject,2)==0,"new generation accepted");
    CHECK(arcum_supervisor_lease_check(&authority,subject,1)==-1,"old generation denied");
    arcum_cleanse(owner_priv,sizeof owner_priv);
    arcum_cleanse(broker_priv,sizeof broker_priv);
    puts("PASS supervisor lease: signed TTL, exact pid_tgid, deadline boundary, replay rejection, revoke and monotonic rotation");
    return 0;
}
