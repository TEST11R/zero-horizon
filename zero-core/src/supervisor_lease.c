#include "supervisor_lease.h"
#include "arcum.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int monotonic_deadline(uint64_t *out) {
    struct timespec ts;
    if (!out || clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L ||
        (uint64_t)ts.tv_sec >
            (UINT64_MAX - (uint64_t)ts.tv_nsec) / UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    uint64_t now = (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
                   (uint64_t)ts.tv_nsec;
    if (now > UINT64_MAX - ARCUM_SUPERVISOR_SESSION_LEASE_TTL_NS) {
        errno = EOVERFLOW;
        return -1;
    }
    *out = now + ARCUM_SUPERVISOR_SESSION_LEASE_TTL_NS;
    return 0;
}

void arcum_supervisor_authority_init(struct arcum_supervisor_authority *authority) {
    if (authority) memset(authority, 0, sizeof *authority);
}

int arcum_supervisor_lease_transcript(char *out, size_t cap,
    const uint8_t owner_ed_pub[32], const uint8_t broker_ed_pub[32],
    const char *measurement, const char *challenge,
    const char *owner_ephemeral, const char *broker_ephemeral,
    uint64_t subject_pid_tgid, uint64_t generation) {
    if (!out || cap == 0 || !owner_ed_pub || !broker_ed_pub ||
        !measurement || !challenge || !owner_ephemeral || !broker_ephemeral ||
        subject_pid_tgid == 0 || (uint32_t)(subject_pid_tgid >> 32) == 0 ||
        (uint32_t)subject_pid_tgid == 0 || generation == 0) {
        errno = EINVAL;
        return -1;
    }
    char base[768], owner_hex[65], broker_hex[65];
    if (arcum_hex_encode(owner_ed_pub, 32, owner_hex, sizeof owner_hex) != 0 ||
        arcum_hex_encode(broker_ed_pub, 32, broker_hex, sizeof broker_hex) != 0)
        return -1;
    int n = arcum_owner_auth_transcript(base, sizeof base, owner_hex, broker_hex,
        measurement, challenge, owner_ephemeral, broker_ephemeral);
    if (n <= 0) { errno = EINVAL; return -1; }
    int written = snprintf(out, cap,
        "arcum-zero-supervisor-lease-v2\n"
        "subject_pid_tgid=%llu\n"
        "generation=%llu\n"
        "lease_ttl_ns=%llu\n"
        "%s",
        (unsigned long long)subject_pid_tgid,
        (unsigned long long)generation,
        (unsigned long long)ARCUM_SUPERVISOR_SESSION_LEASE_TTL_NS, base);
    memset(base, 0, sizeof base);
    if (written < 0 || (size_t)written >= cap) {
        out[0] = 0;
        errno = ENOSPC;
        return -1;
    }
    return written;
}

int arcum_supervisor_lease_grant(struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid, uint64_t generation,
    const uint8_t owner_ed_pub[32], const uint8_t broker_ed_pub[32],
    const char *measurement, const char *challenge,
    const char *owner_ephemeral, const char *broker_ephemeral,
    const uint8_t signature[64]) {
    if (!authority || !signature || generation == 0 ||
        generation <= authority->highest_generation) {
        errno = EALREADY;
        return -1;
    }
    char transcript[1024];
    int n = arcum_supervisor_lease_transcript(transcript, sizeof transcript,
        owner_ed_pub, broker_ed_pub, measurement, challenge,
        owner_ephemeral, broker_ephemeral, subject_pid_tgid, generation);
    if (n <= 0) return -1;
    if (arcum_crypto_init() != 0 ||
        arcum_ed25519_verify(owner_ed_pub, (const uint8_t *)transcript,
                             (size_t)n, signature) != 0) {
        memset(transcript, 0, sizeof transcript);
        errno = EKEYREJECTED;
        return -1;
    }
    uint8_t digest[32];
    if (arcum_sha256(transcript, (size_t)n, digest) != 0) {
        memset(transcript, 0, sizeof transcript);
        return -1;
    }
    memset(transcript, 0, sizeof transcript);
    uint64_t expires_at_ns = 0;
    if (monotonic_deadline(&expires_at_ns) != 0) {
        memset(digest, 0, sizeof digest);
        return -1;
    }
    memset(&authority->current, 0, sizeof authority->current);
    authority->current.subject_pid_tgid = subject_pid_tgid;
    authority->current.generation = generation;
    authority->current.expires_at_ns = expires_at_ns;
    memcpy(authority->current.proof_digest, digest, sizeof digest);
    authority->current.active = 1;
    authority->highest_generation = generation;
    memset(digest, 0, sizeof digest);
    return 0;
}

int arcum_supervisor_lease_check_at(const struct arcum_supervisor_authority *authority,
    uint64_t observed_pid_tgid, uint64_t generation, uint64_t now_ns) {
    if (!authority || !authority->current.active || now_ns == 0 ||
        authority->current.expires_at_ns == 0 ||
        now_ns >= authority->current.expires_at_ns ||
        observed_pid_tgid == 0 ||
        authority->current.subject_pid_tgid != observed_pid_tgid ||
        authority->current.generation != generation ||
        authority->highest_generation != generation) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

int arcum_supervisor_lease_check(const struct arcum_supervisor_authority *authority,
    uint64_t observed_pid_tgid, uint64_t generation) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L ||
        (uint64_t)ts.tv_sec >
            (UINT64_MAX - (uint64_t)ts.tv_nsec) / UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    uint64_t now_ns = (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)ts.tv_nsec;
    return arcum_supervisor_lease_check_at(authority, observed_pid_tgid,
                                            generation, now_ns);
}

int arcum_supervisor_lease_revoke(struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid, uint64_t generation) {
    if (!authority || !authority->current.active ||
        authority->current.subject_pid_tgid != subject_pid_tgid ||
        authority->current.generation != generation ||
        authority->highest_generation != generation) {
        errno = EPERM;
        return -1;
    }
    memset(&authority->current, 0, sizeof authority->current);
    return 0;
}

int arcum_supervisor_session_lease_transcript(char *out, size_t cap,
    const uint8_t owner_ed_pub[32], const uint8_t broker_ed_pub[32],
    const char *measurement, const uint8_t handshake_hash[32],
    uint64_t subject_pid_tgid, uint64_t generation) {
    if (!out || cap == 0 || !owner_ed_pub || !broker_ed_pub ||
        !measurement || !handshake_hash ||
        subject_pid_tgid == 0 || (uint32_t)(subject_pid_tgid >> 32) == 0 ||
        (uint32_t)subject_pid_tgid == 0 || generation == 0 ||
        strlen(measurement) != 64) {
        errno = EINVAL;
        return -1;
    }
    char owner_hex[65], broker_hex[65], handshake_hex[65];
    if (arcum_hex_encode(owner_ed_pub,32,owner_hex,sizeof owner_hex)!=0 ||
        arcum_hex_encode(broker_ed_pub,32,broker_hex,sizeof broker_hex)!=0 ||
        arcum_hex_encode(handshake_hash,32,handshake_hex,sizeof handshake_hex)!=0)
        return -1;
    int n=snprintf(out,cap,
        "arcum-zero-supervisor-session-lease-v2\\n"
        "owner_ed25519=%s\\n"
        "broker_ed25519=%s\\n"
        "measurement=%s\\n"
        "handshake_sha256=%s\\n"
        "subject_pid_tgid=%llu\\n"
        "generation=%llu\\n"
        "lease_ttl_ns=%llu\\n",
        owner_hex,broker_hex,measurement,handshake_hex,
        (unsigned long long)subject_pid_tgid,
        (unsigned long long)generation,
        (unsigned long long)ARCUM_SUPERVISOR_SESSION_LEASE_TTL_NS);
    arcum_cleanse(owner_hex,sizeof owner_hex);
    arcum_cleanse(broker_hex,sizeof broker_hex);
    arcum_cleanse(handshake_hex,sizeof handshake_hex);
    if(n<0||(size_t)n>=cap){
        out[0]=0;
        errno=ENOSPC;
        return -1;
    }
    return n;
}

int arcum_supervisor_session_lease_grant(
    struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid, uint64_t generation,
    const uint8_t owner_ed_pub[32], const uint8_t broker_ed_pub[32],
    const char *measurement, const uint8_t handshake_hash[32],
    const uint8_t signature[64]) {
    if(!authority||!signature||generation==0||
       generation<=authority->highest_generation){
        errno=EALREADY;
        return -1;
    }
    char transcript[1024];
    int n=arcum_supervisor_session_lease_transcript(transcript,sizeof transcript,
        owner_ed_pub,broker_ed_pub,measurement,handshake_hash,
        subject_pid_tgid,generation);
    if(n<=0)return -1;
    if(arcum_crypto_init()!=0||
       arcum_ed25519_verify(owner_ed_pub,(const uint8_t*)transcript,(size_t)n,
                            signature)!=0){
        arcum_cleanse(transcript,sizeof transcript);
        errno=EKEYREJECTED;
        return -1;
    }
    uint8_t digest[32];
    if(arcum_sha256(transcript,(size_t)n,digest)!=0){
        arcum_cleanse(transcript,sizeof transcript);
        return -1;
    }
    arcum_cleanse(transcript,sizeof transcript);
    uint64_t expires_at_ns = 0;
    if (monotonic_deadline(&expires_at_ns) != 0) {
        arcum_cleanse(digest, sizeof digest);
        return -1;
    }
    memset(&authority->current,0,sizeof authority->current);
    authority->current.subject_pid_tgid=subject_pid_tgid;
    authority->current.generation=generation;
    authority->current.expires_at_ns=expires_at_ns;
    memcpy(authority->current.proof_digest,digest,sizeof digest);
    authority->current.active=1;
    authority->highest_generation=generation;
    arcum_cleanse(digest,sizeof digest);
    return 0;
}
