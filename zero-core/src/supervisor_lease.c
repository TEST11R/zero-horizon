#include "supervisor_lease.h"
#include "arcum.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdatomic.h>
#include <sched.h>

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

static int lease_authority_state_seal(
    struct arcum_supervisor_authority *authority);
static int lease_authority_state_check(
    const struct arcum_supervisor_authority *authority);

int arcum_supervisor_authority_init(struct arcum_supervisor_authority *authority) {
    if (!authority) { errno = EINVAL; return -1; }
    memset(authority, 0, sizeof *authority);
    authority->owner_address = (uint64_t)(uintptr_t)authority;
    return lease_authority_state_seal(authority);
}

int arcum_supervisor_authority_restore_generation(
    struct arcum_supervisor_authority *authority, uint64_t generation) {
    if (!authority || lease_authority_state_check(authority) != 0 ||
        authority->current.active ||
        generation < authority->highest_generation) {
        errno = EACCES;
        return -1;
    }
    authority->highest_generation = generation;
    return lease_authority_state_seal(authority);
}


#define LEASE_CAP_DATA_BYTES 64u
#define LEASE_CAP_MAC_BYTES 32u
#define LEASE_CAP_INFO "arcum-zero-recovery-capability-v1"
#define LEASE_AUTHORITY_INFO "arcum-zero-supervisor-authority-state-v1"
#define LEASE_AUTHORITY_DATA_BYTES 73u

static uint8_t lease_capability_fallback_state[64];
static uint8_t *lease_capability_process_key = lease_capability_fallback_state;
static uint8_t *lease_authority_current_mac =
    lease_capability_fallback_state + 32;
static atomic_int lease_capability_key_state = ATOMIC_VAR_INIT(0);

/* State 0=uninitialized, 1=initializing, 2=ready, -1=permanent failure. */
static int lease_capability_key_get(void) {
    int state = atomic_load_explicit(&lease_capability_key_state,
                                     memory_order_acquire);
    if (state == 2) return arcum_crypto_init();
    if (state < 0) { errno = EIO; return -1; }
    int expected = 0;
    if (atomic_compare_exchange_strong_explicit(
            &lease_capability_key_state, &expected, 1,
            memory_order_acq_rel, memory_order_acquire)) {
        if (arcum_random(lease_capability_fallback_state, 32) == 0) {
            memset(lease_capability_fallback_state + 32, 0, 32);
            lease_capability_process_key = lease_capability_fallback_state;
            lease_authority_current_mac = lease_capability_fallback_state + 32;
            atomic_store_explicit(&lease_capability_key_state, 2,
                                  memory_order_release);
            return arcum_crypto_init();
        }
        arcum_cleanse(lease_capability_fallback_state,
                      sizeof lease_capability_fallback_state);
        atomic_store_explicit(&lease_capability_key_state, -1,
                              memory_order_release);
        errno = EIO;
        return -1;
    }
    do {
        sched_yield();
        state = atomic_load_explicit(&lease_capability_key_state,
                                     memory_order_acquire);
    } while (state == 1);
    if (state != 2) { errno = EIO; return -1; }
    return arcum_crypto_init();
}

static uint64_t lease_cap_read_u64(const uint8_t *p) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; i++)
        value = (value << 8) | p[i];
    return value;
}

static void lease_cap_write_u64(uint8_t *p, uint64_t value) {
    for (unsigned i = 0; i < 8; i++)
        p[7u - i] = (uint8_t)(value >> (i * 8u));
}

int arcum_supervisor_lease_capability_bind_secretmem(
    uint8_t capability_state_storage[64]) {
    if (!capability_state_storage) { errno = EINVAL; return -1; }
    int expected = 0;
    if (!atomic_compare_exchange_strong_explicit(
            &lease_capability_key_state, &expected, 1,
            memory_order_acq_rel, memory_order_acquire)) {
        while (expected == 1) {
            sched_yield();
            expected = atomic_load_explicit(&lease_capability_key_state,
                                            memory_order_acquire);
        }
        if (expected == 2 &&
            lease_capability_process_key == capability_state_storage &&
            lease_authority_current_mac == capability_state_storage + 32)
            return 0;
        errno = EALREADY;
        return -1;
    }
    arcum_cleanse(lease_capability_fallback_state,
                  sizeof lease_capability_fallback_state);
    if (arcum_random(capability_state_storage, 32) != 0) {
        arcum_cleanse(capability_state_storage, 64);
        atomic_store_explicit(&lease_capability_key_state, -1,
                              memory_order_release);
        errno = EIO;
        return -1;
    }
    memset(capability_state_storage + 32, 0, 32);
    lease_capability_process_key = capability_state_storage;
    lease_authority_current_mac = capability_state_storage + 32;
    atomic_store_explicit(&lease_capability_key_state, 2,
                          memory_order_release);
    return 0;
}

static int lease_cap_constant_equal(const uint8_t *a, const uint8_t *b,
                                    size_t n);

static int lease_authority_state_mac(
    const struct arcum_supervisor_authority *authority,
    uint8_t out[LEASE_CAP_MAC_BYTES]) {
    if (!authority || !out || lease_capability_key_get() != 0) return -1;
    uint8_t data[LEASE_AUTHORITY_DATA_BYTES];
    lease_cap_write_u64(data, authority->highest_generation);
    lease_cap_write_u64(data + 8, authority->current.subject_pid_tgid);
    lease_cap_write_u64(data + 16, authority->current.generation);
    lease_cap_write_u64(data + 24, authority->current.expires_at_ns);
    memcpy(data + 32, authority->current.proof_digest, 32);
    data[64] = authority->current.active;
    lease_cap_write_u64(data + 65, authority->owner_address);
    int rc = arcum_hkdf_sha256(out, data, sizeof data,
        lease_capability_process_key, 32, LEASE_AUTHORITY_INFO);
    arcum_cleanse(data, sizeof data);
    return rc;
}

static int lease_authority_state_seal(
    struct arcum_supervisor_authority *authority) {
    uint8_t mac[LEASE_CAP_MAC_BYTES];
    if (lease_authority_state_mac(authority, mac) != 0) return -1;
    memcpy(authority->integrity_mac, mac, sizeof mac);
    memcpy(lease_authority_current_mac, mac, sizeof mac);
    arcum_cleanse(mac, sizeof mac);
    return 0;
}

static int lease_authority_state_check(
    const struct arcum_supervisor_authority *authority) {
    uint8_t expected[LEASE_CAP_MAC_BYTES];
    if (!authority ||
        authority->owner_address != (uint64_t)(uintptr_t)authority ||
        lease_authority_state_mac(authority, expected) != 0)
        return -1;
    int valid = lease_cap_constant_equal(expected,
        authority->integrity_mac, sizeof expected) &&
        lease_cap_constant_equal(expected,
        lease_authority_current_mac, sizeof expected);
    arcum_cleanse(expected, sizeof expected);
    if (!valid) errno = EKEYREJECTED;
    return valid ? 0 : -1;
}

static int lease_capability_mac(const uint8_t data[LEASE_CAP_DATA_BYTES],
                                uint8_t out[LEASE_CAP_MAC_BYTES]) {
    if (lease_capability_key_get() != 0) return -1;
    return arcum_hkdf_sha256(out, data, LEASE_CAP_DATA_BYTES,
                             lease_capability_process_key, 32,
                             LEASE_CAP_INFO);
}

static int lease_cap_constant_equal(const uint8_t *a, const uint8_t *b,
                                    size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

int arcum_supervisor_lease_capability_issue(
    const struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid, uint64_t generation,
    struct arcum_supervisor_lease_capability *out) {
    if (!authority || !out || subject_pid_tgid == 0 || generation == 0 ||
        arcum_supervisor_lease_check(authority, subject_pid_tgid,
                                     generation) != 0) {
        if (out) arcum_cleanse(out, sizeof *out);
        errno = EACCES;
        return -1;
    }
    struct arcum_supervisor_lease_capability candidate;
    memset(&candidate, 0, sizeof candidate);
    memcpy(candidate.opaque, "ARCPROF1", 8);
    lease_cap_write_u64(candidate.opaque + 8, subject_pid_tgid);
    lease_cap_write_u64(candidate.opaque + 16, generation);
    lease_cap_write_u64(candidate.opaque + 24,
                         authority->current.expires_at_ns);
    memcpy(candidate.opaque + 32, authority->current.proof_digest, 32);
    if (lease_capability_mac(candidate.opaque, candidate.opaque + 64) != 0) {
        arcum_cleanse(&candidate, sizeof candidate);
        arcum_cleanse(out, sizeof *out);
        return -1;
    }
    memcpy(out, &candidate, sizeof candidate);
    arcum_cleanse(&candidate, sizeof candidate);
    return 0;
}

int arcum_supervisor_lease_capability_check(
    const struct arcum_supervisor_lease_capability *capability,
    const struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid, uint64_t generation) {
    if (!capability || !authority || subject_pid_tgid == 0 ||
        generation == 0 ||
        memcmp(capability->opaque, "ARCPROF1", 8) != 0 ||
        lease_cap_read_u64(capability->opaque + 8) != subject_pid_tgid ||
        lease_cap_read_u64(capability->opaque + 16) != generation ||
        !authority->current.active ||
        authority->current.subject_pid_tgid != subject_pid_tgid ||
        authority->current.generation != generation ||
        authority->current.expires_at_ns !=
            lease_cap_read_u64(capability->opaque + 24) ||
        !lease_cap_constant_equal(authority->current.proof_digest,
                                  capability->opaque + 32, 32)) {
        errno = EACCES;
        return -1;
    }
    uint8_t expected[LEASE_CAP_MAC_BYTES];
    if (lease_capability_mac(capability->opaque, expected) != 0)
        return -1;
    int mac_ok = lease_cap_constant_equal(expected,
        capability->opaque + LEASE_CAP_DATA_BYTES, sizeof expected);
    arcum_cleanse(expected, sizeof expected);
    if (!mac_ok ||
        arcum_supervisor_lease_check(authority, subject_pid_tgid,
                                     generation) != 0) {
        errno = EACCES;
        return -1;
    }
    return 0;
}

void arcum_supervisor_lease_capability_clear(
    struct arcum_supervisor_lease_capability *capability) {
    if (capability) arcum_cleanse(capability, sizeof *capability);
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
    if (!authority || !signature || generation == 0) {
        errno = EINVAL;
        return -1;
    }
    if (lease_authority_state_check(authority) != 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    if (generation <= authority->highest_generation) {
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
    if (lease_authority_state_seal(authority) != 0) {
        arcum_cleanse(&authority->current, sizeof authority->current);
        arcum_cleanse(authority->integrity_mac,
                      sizeof authority->integrity_mac);
        return -1;
    }
    return 0;
}

int arcum_supervisor_lease_check_at(const struct arcum_supervisor_authority *authority,
    uint64_t observed_pid_tgid, uint64_t generation, uint64_t now_ns) {
    if (!authority || lease_authority_state_check(authority) != 0 ||
        !authority->current.active || now_ns == 0 ||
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
    if (!authority || lease_authority_state_check(authority) != 0 ||
        !authority->current.active ||
        authority->current.subject_pid_tgid != subject_pid_tgid ||
        authority->current.generation != generation ||
        authority->highest_generation != generation) {
        errno = EPERM;
        return -1;
    }
    memset(&authority->current, 0, sizeof authority->current);
    return lease_authority_state_seal(authority);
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
    if(!authority||!signature||generation==0){
        errno=EINVAL;
        return -1;
    }
    if(lease_authority_state_check(authority)!=0){
        errno=EKEYREJECTED;
        return -1;
    }
    if(generation<=authority->highest_generation){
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
    if(lease_authority_state_seal(authority)!=0){
        arcum_cleanse(&authority->current,sizeof authority->current);
        arcum_cleanse(authority->integrity_mac,sizeof authority->integrity_mac);
        return -1;
    }
    return 0;
}
