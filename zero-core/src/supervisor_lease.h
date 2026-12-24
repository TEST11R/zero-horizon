#ifndef ARCUM_SUPERVISOR_LEASE_H
#define ARCUM_SUPERVISOR_LEASE_H
#include <stdint.h>
#include <stddef.h>

#define ARCUM_SUPERVISOR_SESSION_LEASE_TTL_NS UINT64_C(86400000000000) /* 24 hours */
struct arcum_supervisor_lease {
    uint64_t subject_pid_tgid;
    uint64_t generation;
    uint64_t expires_at_ns;
    uint8_t proof_digest[32];
    uint8_t active;
};
struct arcum_supervisor_authority {
    uint64_t highest_generation;
    struct arcum_supervisor_lease current;
    uint64_t owner_address;
    /* Process-authenticated integrity seal over the mutable authority state.
     * Direct field writes are invalid and are rejected by all check/issue APIs. */
    uint8_t integrity_mac[32];
};
/* Opaque-by-convention, process-authenticated proof capability. Its fixed
 * byte representation is not authority by itself: only issue() can create a
 * valid MAC under the private process key, and check() rebinds it to the live
 * authority, subject, generation, expiry and signed lease digest. */
struct arcum_supervisor_lease_capability {
    uint8_t opaque[96];
};
int arcum_supervisor_authority_init(struct arcum_supervisor_authority *authority);
int arcum_supervisor_authority_restore_generation(
    struct arcum_supervisor_authority *authority, uint64_t generation);
/* Owner signs a domain-separated transcript binding the regular authenticated
 * owner/broker fields to a precise local principal and monotonically new epoch. */
int arcum_supervisor_lease_transcript(char *out, size_t cap,
    const uint8_t owner_ed_pub[32], const uint8_t broker_ed_pub[32],
    const char *measurement, const char *challenge,
    const char *owner_ephemeral, const char *broker_ephemeral,
    uint64_t subject_pid_tgid, uint64_t generation);
int arcum_supervisor_lease_grant(struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid, uint64_t generation,
    const uint8_t owner_ed_pub[32], const uint8_t broker_ed_pub[32],
    const char *measurement, const char *challenge,
    const char *owner_ephemeral, const char *broker_ephemeral,
    const uint8_t signature[64]);
int arcum_supervisor_lease_check(const struct arcum_supervisor_authority *authority,
    uint64_t observed_pid_tgid, uint64_t generation);
int arcum_supervisor_lease_check_at(const struct arcum_supervisor_authority *authority,
    uint64_t observed_pid_tgid, uint64_t generation, uint64_t now_ns);
int arcum_supervisor_lease_capability_issue(
    const struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid, uint64_t generation,
    struct arcum_supervisor_lease_capability *out);
int arcum_supervisor_lease_capability_check(
    const struct arcum_supervisor_lease_capability *capability,
    const struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid, uint64_t generation);
void arcum_supervisor_lease_capability_clear(
    struct arcum_supervisor_lease_capability *capability);
/* Production broker binds the process MAC key plus current-authority MAC
 * to a contiguous 64-byte slot inside memfd_secret before opening the
 * listener. Tests may omit this and use the process-local fallback. */
int arcum_supervisor_lease_capability_bind_secretmem(
    uint8_t capability_state_storage[64]);
int arcum_supervisor_lease_revoke(struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid, uint64_t generation);
/* Session-bound lease transcript uses the SHA-256 of the already verified
 * owner/broker handshake transcript, so no unauthenticated handshake fields
 * are reintroduced on the second exchange. */
int arcum_supervisor_session_lease_transcript(char *out, size_t cap,
    const uint8_t owner_ed_pub[32], const uint8_t broker_ed_pub[32],
    const char *measurement, const uint8_t handshake_hash[32],
    uint64_t subject_pid_tgid, uint64_t generation);
int arcum_supervisor_session_lease_grant(
    struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid, uint64_t generation,
    const uint8_t owner_ed_pub[32], const uint8_t broker_ed_pub[32],
    const char *measurement, const uint8_t handshake_hash[32],
    const uint8_t signature[64]);

#endif
