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
};
void arcum_supervisor_authority_init(struct arcum_supervisor_authority *authority);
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
