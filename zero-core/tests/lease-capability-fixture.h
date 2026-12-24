#ifndef ARCUM_TEST_LEASE_CAPABILITY_FIXTURE_H
#define ARCUM_TEST_LEASE_CAPABILITY_FIXTURE_H
#include "arcum.h"
#include "seal_recovery.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

/* Build a genuine Ed25519-signed lease fixture and complete the recovery
 * journal with a capability minted from the active authority. */
static int test_seal_recovery_complete_with_owner_lease(const char *runtime,
                                                         uint64_t previous_generation) {
    if (!runtime || previous_generation == UINT64_MAX) {
        errno = EINVAL;
        return -1;
    }
    uint8_t owner_priv[32] = {0}, owner_pub[32] = {0};
    uint8_t broker_priv[32] = {0}, broker_pub[32] = {0};
    uint8_t signature[64] = {0};
    struct arcum_supervisor_authority authority;
    struct arcum_supervisor_lease_capability capability;
    memset(&authority, 0, sizeof authority);
    memset(&capability, 0, sizeof capability);
    char measurement[65], challenge[65], owner_ephemeral[65], broker_ephemeral[65];
    memset(measurement, 'a', 64); measurement[64] = 0;
    memset(challenge, 'b', 64); challenge[64] = 0;
    memset(owner_ephemeral, 'c', 64); owner_ephemeral[64] = 0;
    memset(broker_ephemeral, 'd', 64); broker_ephemeral[64] = 0;
    uint32_t pid = (uint32_t)getpid();
    uint64_t subject = ((uint64_t)(pid ? pid : 1u) << 32) | (uint64_t)(pid ? pid : 1u);
    uint64_t lease_generation = previous_generation + 1;
    char transcript[1024];
    int rc = -1;
    int transcript_len = 0;

    if (arcum_crypto_init() != 0 ||
        arcum_ed25519_keygen(owner_pub, owner_priv) != 0 ||
        arcum_ed25519_keygen(broker_pub, broker_priv) != 0)
        goto out;
    transcript_len = arcum_supervisor_lease_transcript(
        transcript, sizeof transcript, owner_pub, broker_pub, measurement,
        challenge, owner_ephemeral, broker_ephemeral, subject,
        lease_generation);
    if (transcript_len <= 0 ||
        arcum_ed25519_sign(owner_priv, (const uint8_t *)transcript,
                           (size_t)transcript_len, signature) != 0)
        goto out;
    if (arcum_supervisor_authority_init(&authority) != 0)
        goto out;
    if (arcum_supervisor_lease_grant(&authority, subject, lease_generation,
            owner_pub, broker_pub, measurement, challenge,
            owner_ephemeral, broker_ephemeral, signature) != 0 ||
        arcum_supervisor_lease_capability_issue(&authority, subject,
            lease_generation, &capability) != 0)
        goto out;

    /* CP143: exercise the public recovery-journal entrypoint, not only the
     * lease validator. No failed capability may append RECOVERED. */
    struct arcum_seal_recovery_status before, after;
    if (arcum_seal_recovery_read(runtime, &before) != 0)
        goto out;
    static const size_t tamper_offsets[] = {0, 8, 16, 24, 32, 64};
    for (size_t i = 0; i < sizeof tamper_offsets / sizeof tamper_offsets[0]; i++) {
        capability.opaque[tamper_offsets[i]] ^= 0x01;
        errno = 0;
        int denied = arcum_seal_recovery_complete(runtime, previous_generation,
            &authority, subject, &capability);
        capability.opaque[tamper_offsets[i]] ^= 0x01;
        if (denied != -1 || errno != EACCES ||
            arcum_seal_recovery_read(runtime, &after) != 0 ||
            before.state != after.state ||
            before.generation != after.generation ||
            before.sequence != after.sequence) {
            errno = EPROTO;
            goto out;
        }
    }
    errno = 0;
    if (arcum_seal_recovery_complete(runtime, previous_generation, &authority,
            subject + 1, &capability) != -1 || errno != EACCES ||
        arcum_seal_recovery_read(runtime, &after) != 0 ||
        before.state != after.state || before.generation != after.generation ||
        before.sequence != after.sequence) {
        errno = EPROTO;
        goto out;
    }
    errno = 0;
    if (arcum_seal_recovery_complete(runtime, previous_generation + 1,
            &authority, subject, &capability) != -1 || errno != EACCES ||
        arcum_seal_recovery_read(runtime, &after) != 0 ||
        before.state != after.state || before.generation != after.generation ||
        before.sequence != after.sequence) {
        errno = EPROTO;
        goto out;
    }
    rc = arcum_seal_recovery_complete(runtime, previous_generation,
            &authority, subject, &capability);
out:
    arcum_supervisor_lease_capability_clear(&capability);
    arcum_cleanse(&authority, sizeof authority);
    arcum_cleanse(owner_priv, sizeof owner_priv);
    arcum_cleanse(broker_priv, sizeof broker_priv);
    arcum_cleanse(signature, sizeof signature);
    arcum_cleanse(transcript, sizeof transcript);
    return rc;
}
#endif
