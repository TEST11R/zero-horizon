#include "supervisor_lease.h"
#include "secretmem_layout.h"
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
    /* Bind the capability MAC key into a test secretmem image at the exact
     * broker layout offset; the LOCK helper must preserve this slot. */
    uint8_t secret_mapping[512];
    memset(secret_mapping, 0xA5, sizeof secret_mapping);
    errno = 0;
    CHECK(arcum_supervisor_lease_capability_bind_secretmem(NULL) == -1 &&
          errno == EINVAL,
          "null secretmem capability state is rejected before binding");
    CHECK(arcum_supervisor_lease_capability_bind_secretmem(
          secret_mapping + 320) == 0,
          "bind process capability key into secret mapping");
    CHECK(arcum_supervisor_lease_capability_bind_secretmem(
          secret_mapping + 320) == 0,
          "rebinding the exact same capability state is idempotent");
    uint8_t alternate_secret_state[64];
    memset(alternate_secret_state, 0x5A, sizeof alternate_secret_state);
    errno = 0;
    CHECK(arcum_supervisor_lease_capability_bind_secretmem(
          alternate_secret_state) == -1 && errno == EALREADY,
          "capability key cannot be rebound to another secretmem mapping");
    for (size_t i = 0; i < sizeof alternate_secret_state; i++)
        CHECK(alternate_secret_state[i] == 0x5A,
              "refused alternate mapping remains untouched");
    struct arcum_supervisor_authority authority;
    CHECK(arcum_supervisor_authority_init(&authority) == 0,
          "initialize authenticated authority");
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
    struct arcum_supervisor_authority stale_same_address_snapshot = authority;
    struct arcum_supervisor_lease_capability capability = {{0}};
    CHECK(arcum_supervisor_lease_capability_issue(&authority, subject, 1,
          &capability) == 0,
          "mint recovery capability from signed active lease");
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 1) == 0,
          "recovery capability valid before LOCK wipe");

    /* CP142: every authenticated capability field and the MAC are covered by
     * validation, and failed checks are observationally read-only. */
    struct arcum_supervisor_lease_capability pristine_capability = capability;
    struct arcum_supervisor_authority authority_before_cap_checks = authority;
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject + 1, 1) == -1,
          "caller subject mismatch rejects an otherwise valid recovery capability");
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 2) == -1,
          "caller generation mismatch rejects an otherwise valid recovery capability");
    capability = pristine_capability;
    capability.opaque[0] ^= 0x01;
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 1) == -1,
          "tampered capability domain magic is rejected");
    capability = pristine_capability;
    capability.opaque[8] ^= 0x01;
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 1) == -1,
          "tampered capability subject field is rejected");
    capability = pristine_capability;
    capability.opaque[16] ^= 0x01;
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 1) == -1,
          "tampered capability generation field is rejected");
    capability = pristine_capability;
    capability.opaque[24] ^= 0x01;
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 1) == -1,
          "tampered capability expiry field is rejected");
    capability = pristine_capability;
    capability.opaque[32] ^= 0x01;
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 1) == -1,
          "tampered capability signed-proof digest is rejected");
    capability = pristine_capability;
    capability.opaque[64] ^= 0x01;
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 1) == -1,
          "tampered capability MAC is rejected");
    capability = pristine_capability;
    CHECK(memcmp(&authority, &authority_before_cap_checks,
          sizeof authority) == 0,
          "failed capability checks leave canonical authority state unchanged");
    arcum_supervisor_lease_capability_clear(&pristine_capability);
    memset(&authority_before_cap_checks, 0, sizeof authority_before_cap_checks);

    uint8_t saved_capability_state[64];
    memcpy(saved_capability_state, secret_mapping + 320,
           sizeof saved_capability_state);
    CHECK(arcum_secretmem_wipe_except_two(secret_mapping,
          sizeof secret_mapping, 256, 64, 320, 64) == 0,
          "simulate ordinary LOCK/expiry secretmem wipe");
    CHECK(secret_mapping[0] == 0 && secret_mapping[255] == 0 &&
          secret_mapping[256] == 0xA5 && secret_mapping[319] == 0xA5 &&
          memcmp(secret_mapping + 320, saved_capability_state,
                 sizeof saved_capability_state) == 0 &&
          secret_mapping[384] == 0,
          "LOCK wipe zeroes transient data while preserving channel and exact capability state bytes");
    memset(saved_capability_state, 0, sizeof saved_capability_state);
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 1) == 0,
          "same recovery capability remains valid after ordinary LOCK wipe");
    struct arcum_supervisor_lease_capability forged_capability = {{0}};
    struct arcum_supervisor_authority stale_copy = authority;
    CHECK(arcum_supervisor_lease_capability_issue(&stale_copy, subject, 1,
          &forged_capability) == -1,
          "byte-identical authority copy at another address cannot mint a capability");
    CHECK(arcum_supervisor_lease_capability_check(&capability, &stale_copy,
          subject, 1) == -1,
          "byte-identical authority copy at another address cannot validate an issued capability");
    struct arcum_supervisor_authority forged_authority = authority;
    forged_authority.current.proof_digest[0] ^= 1;
    CHECK(arcum_supervisor_lease_capability_issue(&forged_authority, subject,
          1, &forged_capability) == -1,
          "tampered public authority fields cannot mint a recovery capability");
    arcum_supervisor_lease_capability_clear(&forged_capability);
    struct arcum_supervisor_authority forged_floor = authority;
    forged_floor.highest_generation = 0;
    CHECK(arcum_supervisor_lease_capability_issue(&forged_floor, subject,
          1, &forged_capability) == -1,
          "tampered public generation floor cannot mint a recovery capability");
    arcum_supervisor_lease_capability_clear(&forged_capability);
    CHECK(arcum_supervisor_authority_restore_generation(&authority, 0) == -1 &&
          authority.highest_generation == 1,
          "authenticated generation floor cannot be lowered while lease is active");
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
    CHECK(arcum_supervisor_authority_restore_generation(&authority, 0) == -1 &&
          authority.highest_generation == 1,
          "revoked authority retains monotonic floor and refuses rollback");
    CHECK(sign_grant(sig,owner_priv,owner_pub,broker_pub,measure,challenge,oe,be,subject,2)==0,"sign rotated grant");
    CHECK(arcum_supervisor_lease_grant(&authority,subject,2,owner_pub,broker_pub,measure,challenge,oe,be,sig)==0,"higher generation rotates");
    CHECK(authority.current.expires_at_ns != 0,"rotated generation has expiry");
    CHECK(arcum_supervisor_lease_check(&authority,subject,2)==0,"new generation accepted");
    CHECK(arcum_supervisor_lease_check(&authority,subject,1)==-1,"old generation denied");
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 1) == -1,
          "generation rotation invalidates the previously issued recovery capability");
    struct arcum_supervisor_lease_capability rotated_capability = {{0}};
    CHECK(arcum_supervisor_lease_capability_issue(&authority, subject, 2,
          &rotated_capability) == 0,
          "new generation receives a fresh recovery capability");
    CHECK(arcum_supervisor_lease_capability_check(&rotated_capability,
          &authority, subject, 2) == 0,
          "new generation capability validates before revocation");
    CHECK(arcum_supervisor_lease_revoke(&authority, subject, 2) == 0,
          "generation-2 authority revocation succeeds");
    CHECK(arcum_supervisor_lease_capability_check(&rotated_capability,
          &authority, subject, 2) == -1,
          "revoking the live lease invalidates its outstanding recovery capability");
    CHECK(arcum_supervisor_lease_grant(&authority, subject, 2, owner_pub,
          broker_pub, measure, challenge, oe, be, sig) == -1 &&
          errno == EALREADY,
          "revocation does not permit reuse of the same generation");
    authority = stale_same_address_snapshot;
    CHECK(arcum_supervisor_lease_check(&authority,subject,1)==-1,
          "restoring an old byte-identical snapshot at the same address is rejected by current secretmem MAC");
    CHECK(arcum_supervisor_lease_capability_check(&capability, &authority,
          subject, 1) == -1,
          "restoring an old byte-identical authority snapshot cannot validate its previously issued capability");
    CHECK(arcum_supervisor_lease_capability_issue(&authority, subject, 1,
          &forged_capability) == -1,
          "restoring an old byte-identical authority snapshot cannot mint a fresh capability");
    arcum_supervisor_lease_capability_clear(&capability);
    arcum_supervisor_lease_capability_clear(&forged_capability);
    arcum_supervisor_lease_capability_clear(&rotated_capability);

    arcum_cleanse(owner_priv,sizeof owner_priv);
    arcum_cleanse(broker_priv,sizeof broker_priv);
    puts("PASS supervisor lease: signed TTL, exact pid_tgid, deadline boundary, replay rejection, revoke and monotonic rotation");
    return 0;
}
