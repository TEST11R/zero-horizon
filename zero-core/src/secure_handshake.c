/* Software-only, mutually authenticated, pre-pinned owner/broker handshake.
 * Wired into T-059 production broker, but real-world out-of-band identity
 * pin enrollment and post-arm host-root link self-protection remain unverified.
 * Both parties independently know the other party's Ed25519 public key.
 * The caller must allocate private signing keys and resulting session state
 * in protected memory before a post-arming host-root adversary arrives.
 * Connection must be closed on any nonzero return.
 */
#include "arcum.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static const uint8_t client_magic[8] = {'A','R','Z','C','0','0','0','1'};
static const uint8_t broker_magic[8] = {'A','R','Z','B','0','0','0','1'};
static const uint8_t owner_magic[8] = {'A','R','Z','O','0','0','0','1'};
static const uint8_t broker_ready[] = "ARCUM-BROKER-READY-v1";
static const uint8_t owner_ready[] = "ARCUM-OWNER-READY-v1";
static const uint8_t broker_accept[] = "ARCUM-BROKER-ACCEPT-v1";
#define ARCUM_HANDSHAKE_TIMEOUT_NS UINT64_C(5000000000)

static int handshake_deadline(uint64_t *deadline_ns) {
    struct timespec ts;
    if (!deadline_ns || clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L ||
        (uint64_t)ts.tv_sec >
            (UINT64_MAX - (uint64_t)ts.tv_nsec) / UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    uint64_t now = (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
                   (uint64_t)ts.tv_nsec;
    if (now > UINT64_MAX - ARCUM_HANDSHAKE_TIMEOUT_NS) {
        errno = EOVERFLOW;
        return -1;
    }
    *deadline_ns = now + ARCUM_HANDSHAKE_TIMEOUT_NS;
    return 0;
}

static int valid_measurement(const char *s) {
    if (!s || strlen(s) != 64) return 0;
    for (size_t i = 0; i < 64; i++) {
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    }
    return 1;
}
static int encode32(const uint8_t in[32], char out[65]) {
    return arcum_hex_encode(in, 32, out, 65);
}
static int make_authorization_transcript(char *msg, size_t cap,
                                         const uint8_t owner_id[32],
                                         const uint8_t broker_id[32],
                                         const char *measurement,
                                         const char *challenge_hex,
                                         const char *owner_ephem_hex,
                                         const char *broker_ephem_hex) {
    char own[65], broker[65];
    if (encode32(owner_id, own) != 0 || encode32(broker_id, broker) != 0)
        return -1;
    return arcum_owner_auth_transcript(msg, cap, own, broker, measurement,
                                       challenge_hex, owner_ephem_hex,
                                       broker_ephem_hex);
}

static int handshake_owner_until(int fd, const uint8_t owner_priv[32],
                                 const uint8_t owner_pub[32],
                                 const uint8_t pinned_broker_pub[32],
                                 const char *expected_measurement,
                                 struct arcum_channel *out,
                                 uint64_t deadline_ns) {
    if (fd < 0 || !owner_priv || !owner_pub || !pinned_broker_pub || !out ||
        !valid_measurement(expected_measurement)) return -1;
    arcum_channel_clear(out);
    uint8_t chal[32] = {0}, eph_priv[32] = {0}, eph_pub[32] = {0};
    uint8_t shared[32] = {0}, sig[64] = {0};
    uint8_t hello[40], reply[104], auth[104];
    uint8_t confirmation[64] = {0};
    char chal_h[65], broker_eph_h[65], owner_eph_h[65], transcript[768];
    size_t confirmation_len = 0;
    int rc = -1;
    if (deadline_ns == 0 || arcum_crypto_init() != 0 ||
        arcum_random(chal, sizeof chal) != 0 ||
        encode32(chal, chal_h) != 0) goto done;
    memcpy(hello, client_magic, sizeof client_magic);
    memcpy(hello + 8, chal, 32);
    if (arcum_socket_send_exact_until(fd, hello, sizeof hello, deadline_ns) != 0 ||
        arcum_socket_recv_exact_until(fd, reply, sizeof reply, deadline_ns) != 0 ||
        memcmp(reply, broker_magic, 8) != 0 ||
        encode32(reply + 8, broker_eph_h) != 0 ||
        arcum_owner_hello_verify(pinned_broker_pub, expected_measurement,
                                 chal_h, broker_eph_h, reply + 40) != 0)
        goto done;
    if (arcum_x25519_keygen(eph_pub, eph_priv) != 0 ||
        encode32(eph_pub, owner_eph_h) != 0 ||
        arcum_owner_auth_sign(sig, owner_priv, owner_pub,
                              pinned_broker_pub, expected_measurement,
                              chal_h, owner_eph_h, broker_eph_h) != 0 ||
        arcum_x25519_shared(eph_priv, reply + 8, shared) != 0)
        goto done;
    memcpy(auth, owner_magic, sizeof owner_magic);
    memcpy(auth + 8, eph_pub, 32);
    memcpy(auth + 40, sig, 64);
    if (arcum_socket_send_exact_until(fd, auth, sizeof auth, deadline_ns) != 0) goto done;
    int n = make_authorization_transcript(transcript, sizeof transcript,
                                           owner_pub, pinned_broker_pub,
                                           expected_measurement, chal_h,
                                           owner_eph_h, broker_eph_h);
    if (n <= 0 || arcum_channel_init(out, shared, (const uint8_t *)transcript,
                                     (size_t)n, 0) != 0)
        goto done;
    if (arcum_channel_socket_recv_until(fd, out, confirmation,
                                        sizeof confirmation, &confirmation_len,
                                        deadline_ns) != 0 ||
        confirmation_len != sizeof broker_ready - 1 ||
        memcmp(confirmation, broker_ready, sizeof broker_ready - 1) != 0)
        goto done;
    if (arcum_channel_socket_send_until(fd, out, owner_ready,
                                        sizeof owner_ready - 1, deadline_ns) != 0 ||
        arcum_channel_socket_recv_until(fd, out, confirmation,
                                        sizeof confirmation, &confirmation_len,
                                        deadline_ns) != 0 ||
        confirmation_len != sizeof broker_accept - 1 ||
        memcmp(confirmation, broker_accept, sizeof broker_accept - 1) != 0)
        goto done;
    rc = 0;
done:
    arcum_cleanse(chal, sizeof chal);
    arcum_cleanse(eph_priv, sizeof eph_priv);
    arcum_cleanse(eph_pub, sizeof eph_pub);
    arcum_cleanse(shared, sizeof shared);
    arcum_cleanse(sig, sizeof sig);
    arcum_cleanse(auth, sizeof auth);
    arcum_cleanse(confirmation, sizeof confirmation);
    arcum_cleanse(transcript, sizeof transcript);
    if (rc != 0) arcum_channel_clear(out);
    return rc;
}

int arcum_handshake_owner(int fd, const uint8_t owner_priv[32],
                          const uint8_t owner_pub[32],
                          const uint8_t pinned_broker_pub[32],
                          const char *expected_measurement,
                          struct arcum_channel *out) {
    uint64_t deadline_ns = 0;
    if (handshake_deadline(&deadline_ns) != 0) {
        if (out) arcum_channel_clear(out);
        return -1;
    }
    return handshake_owner_until(fd, owner_priv, owner_pub, pinned_broker_pub,
                                 expected_measurement, out, deadline_ns);
}

static int handshake_broker_until(int fd, const uint8_t broker_priv[32],
                                  const uint8_t broker_pub[32],
                                  const uint8_t pinned_owner_pub[32],
                                  const char *local_measurement,
                                  struct arcum_channel *out,
                                  uint64_t deadline_ns) {
    if (fd < 0 || !broker_priv || !broker_pub || !pinned_owner_pub || !out ||
        !valid_measurement(local_measurement)) return -1;
    arcum_channel_clear(out);
    uint8_t eph_priv[32] = {0}, eph_pub[32] = {0};
    uint8_t shared[32] = {0}, sig[64] = {0};
    uint8_t hello[40], reply[104], auth[104];
    uint8_t confirmation[64] = {0};
    char chal_h[65], broker_eph_h[65], owner_eph_h[65], transcript[768];
    size_t confirmation_len = 0;
    int rc = -1;
    if (deadline_ns == 0 || arcum_crypto_init() != 0 ||
        arcum_socket_recv_exact_until(fd, hello, sizeof hello, deadline_ns) != 0 ||
        memcmp(hello, client_magic, 8) != 0 ||
        encode32(hello + 8, chal_h) != 0 ||
        arcum_x25519_keygen(eph_pub, eph_priv) != 0 ||
        encode32(eph_pub, broker_eph_h) != 0 ||
        arcum_owner_hello_sign(sig, broker_priv, broker_pub,
                                local_measurement, chal_h,
                                broker_eph_h) != 0) goto done;
    memcpy(reply, broker_magic, sizeof broker_magic);
    memcpy(reply + 8, eph_pub, 32);
    memcpy(reply + 40, sig, 64);
    if (arcum_socket_send_exact_until(fd, reply, sizeof reply, deadline_ns) != 0 ||
        arcum_socket_recv_exact_until(fd, auth, sizeof auth, deadline_ns) != 0 ||
        memcmp(auth, owner_magic, 8) != 0 ||
        encode32(auth + 8, owner_eph_h) != 0 ||
        arcum_owner_auth_verify(pinned_owner_pub, broker_pub,
                                 local_measurement, chal_h, owner_eph_h,
                                 broker_eph_h, auth + 40) != 0 ||
        arcum_x25519_shared(eph_priv, auth + 8, shared) != 0)
        goto done;
    int n = make_authorization_transcript(transcript, sizeof transcript,
                                           pinned_owner_pub, broker_pub,
                                           local_measurement, chal_h,
                                           owner_eph_h, broker_eph_h);
    if (n <= 0 || arcum_channel_init(out, shared, (const uint8_t *)transcript,
                                     (size_t)n, 1) != 0 ||
        arcum_channel_socket_send_until(fd, out, broker_ready,
                                        sizeof broker_ready - 1, deadline_ns) != 0)
        goto done;
    if (arcum_channel_socket_recv_until(fd, out, confirmation,
                                        sizeof confirmation, &confirmation_len,
                                        deadline_ns) != 0 ||
        confirmation_len != sizeof owner_ready - 1 ||
        memcmp(confirmation, owner_ready, sizeof owner_ready - 1) != 0 ||
        arcum_channel_socket_send_until(fd, out, broker_accept,
                                        sizeof broker_accept - 1, deadline_ns) != 0)
        goto done;
    rc = 0;
done:
    arcum_cleanse(eph_priv, sizeof eph_priv);
    arcum_cleanse(eph_pub, sizeof eph_pub);
    arcum_cleanse(shared, sizeof shared);
    arcum_cleanse(sig, sizeof sig);
    arcum_cleanse(reply, sizeof reply);
    arcum_cleanse(auth, sizeof auth);
    arcum_cleanse(confirmation, sizeof confirmation);
    arcum_cleanse(transcript, sizeof transcript);
    if (rc != 0) arcum_channel_clear(out);
    return rc;
}

int arcum_handshake_broker(int fd, const uint8_t broker_priv[32],
                           const uint8_t broker_pub[32],
                           const uint8_t pinned_owner_pub[32],
                           const char *local_measurement,
                           struct arcum_channel *out) {
    uint64_t deadline_ns = 0;
    if (handshake_deadline(&deadline_ns) != 0) {
        if (out) arcum_channel_clear(out);
        return -1;
    }
    return handshake_broker_until(fd, broker_priv, broker_pub,
                                  pinned_owner_pub, local_measurement,
                                  out, deadline_ns);
}

/* The signed lease exchange runs inside the already established encrypted
 * channel. The broker, not the remote owner, chooses the exact local
 * pid_tgid and generation; the owner signs that binding together with the
 * original verified handshake transcript hash. */
#include "supervisor_lease.h"
#include <sys/syscall.h>
#include <unistd.h>

static void lease_put64(uint8_t *p,uint64_t v) {
    for(int i=7;i>=0;i--){p[i]=(uint8_t)v;v>>=8;}
}
static uint64_t lease_get64(const uint8_t *p) {
    uint64_t v=0;for(int i=0;i<8;i++)v=(v<<8)|p[i];return v;
}
static int lease_subject_current(uint64_t *out) {
    if(!out){errno=EINVAL;return -1;}
    long tid=syscall(SYS_gettid);
    pid_t pid=getpid();
    if(pid<=0||tid<=0||(uint64_t)pid>UINT32_MAX||(uint64_t)tid>UINT32_MAX){
        errno=ERANGE;return -1;
    }
    *out=((uint64_t)(uint32_t)pid<<32)|(uint32_t)tid;
    return 0;
}

int arcum_handshake_owner_lease(int fd,const uint8_t owner_priv[32],
    const uint8_t owner_pub[32],const uint8_t pinned_broker_pub[32],
    const char *expected_measurement,struct arcum_channel *out) {
    if(!out||!owner_priv||!owner_pub||!pinned_broker_pub)return -1;
    uint64_t deadline_ns = 0;
    if (handshake_deadline(&deadline_ns) != 0) {
        arcum_channel_clear(out);
        return -1;
    }
    if (handshake_owner_until(fd, owner_priv, owner_pub, pinned_broker_pub,
                              expected_measurement, out, deadline_ns) != 0)
        return -1;
    uint8_t request[21]={0},proof[85]={0},signature[64]={0};
    char transcript[1024];
    uint64_t subject=0,generation=0;
    size_t n=0;
    int rc=-1;
    if(arcum_channel_socket_recv_until(fd,out,request,sizeof request,&n,
                                       deadline_ns)!=0||
       n!=sizeof request||memcmp(request,"AZLQ1",5)!=0)goto done;
    subject=lease_get64(request+5);
    generation=lease_get64(request+13);
    if(subject==0||(uint32_t)(subject>>32)==0||(uint32_t)subject==0||generation==0)
        goto done;
    int transcript_len=arcum_supervisor_session_lease_transcript(
        transcript,sizeof transcript,owner_pub,pinned_broker_pub,
        expected_measurement,out->transcript_hash,subject,generation);
    if(transcript_len<=0||arcum_ed25519_sign(owner_priv,
        (const uint8_t*)transcript,(size_t)transcript_len,signature)!=0)
        goto done;
    memcpy(proof,"AZLP1",5);
    lease_put64(proof+5,subject);
    lease_put64(proof+13,generation);
    memcpy(proof+21,signature,sizeof signature);
    if(arcum_channel_socket_send_until(fd,out,proof,sizeof proof,deadline_ns)!=0)goto done;
    uint8_t ack[8]={0};
    size_t ack_len=0;
    if(arcum_channel_socket_recv_until(fd,out,ack,sizeof ack,&ack_len,
                                       deadline_ns)!=0 ||
       ack_len!=5 || memcmp(ack,"AZLA1",5)!=0) {
        arcum_cleanse(ack,sizeof ack);
        goto done;
    }
    arcum_cleanse(ack,sizeof ack);
    uint8_t digest[32];
    if(arcum_sha256(transcript,(size_t)transcript_len,digest)!=0)goto done;
    out->supervisor_pid_tgid=subject;
    out->supervisor_generation=generation;
    out->supervisor_lease_verified=1;
    memcpy(out->supervisor_lease_digest,digest,sizeof digest);
    arcum_cleanse(digest,sizeof digest);
    rc=0;
done:
    arcum_cleanse(request,sizeof request);
    arcum_cleanse(proof,sizeof proof);
    arcum_cleanse(signature,sizeof signature);
    arcum_cleanse(transcript,sizeof transcript);
    if(rc!=0)arcum_channel_clear(out);
    return rc;
}

static int handshake_broker_lease_for_subject(
    int fd, const uint8_t broker_priv[32], const uint8_t broker_pub[32],
    const uint8_t pinned_owner_pub[32], const char *local_measurement,
    struct arcum_supervisor_authority *authority, uint64_t subject,
    uint64_t generation, struct arcum_channel *out) {
    if (!out || !authority || !broker_priv || !broker_pub ||
        !pinned_owner_pub || subject == 0 ||
        (uint32_t)(subject >> 32) == 0 || (uint32_t)subject == 0 ||
        generation == 0) {
        errno = EINVAL;
        return -1;
    }
    uint64_t deadline_ns = 0;
    if (handshake_deadline(&deadline_ns) != 0) {
        arcum_channel_clear(out);
        return -1;
    }
    if (handshake_broker_until(fd, broker_priv, broker_pub, pinned_owner_pub,
                               local_measurement, out, deadline_ns) != 0)
        return -1;
    uint8_t request[21] = {0}, proof[85] = {0};
    uint64_t proof_subject = 0, proof_generation = 0;
    size_t n = 0;
    int rc = -1;

    memcpy(request, "AZLQ1", 5);
    lease_put64(request + 5, subject);
    lease_put64(request + 13, generation);
    if (arcum_channel_socket_send_until(fd, out, request, sizeof request,
                                        deadline_ns) != 0 ||
        arcum_channel_socket_recv_until(fd, out, proof, sizeof proof, &n,
                                        deadline_ns) != 0 ||
        n != sizeof proof || memcmp(proof, "AZLP1", 5) != 0)
        goto done;

    proof_subject = lease_get64(proof + 5);
    proof_generation = lease_get64(proof + 13);
    if (proof_subject != subject || proof_generation != generation) {
        errno = EKEYREJECTED;
        goto done;
    }
    if (arcum_supervisor_session_lease_grant(
            authority, subject, generation, pinned_owner_pub, broker_pub,
            local_measurement, out->transcript_hash, proof + 21) != 0) {
        static const uint8_t denied[] = "AZLD1";
        (void)arcum_channel_socket_send_until(
            fd, out, denied, sizeof denied - 1u, deadline_ns);
        goto done;
    }
    {
        static const uint8_t accepted[] = "AZLA1";
        if (arcum_channel_socket_send_until(
                fd, out, accepted, sizeof accepted - 1u, deadline_ns) != 0)
            goto done;
    }
    out->supervisor_pid_tgid = subject;
    out->supervisor_generation = generation;
    out->supervisor_lease_verified = 1;
    memcpy(out->supervisor_lease_digest,
           authority->current.proof_digest, 32);
    rc = 0;

done:
    arcum_cleanse(request, sizeof request);
    arcum_cleanse(proof, sizeof proof);
    if (rc != 0) arcum_channel_clear(out);
    return rc;
}

int arcum_handshake_broker_lease(int fd, const uint8_t broker_priv[32],
    const uint8_t broker_pub[32], const uint8_t pinned_owner_pub[32],
    const char *local_measurement,
    struct arcum_supervisor_authority *authority,
    uint64_t generation, struct arcum_channel *out) {
    uint64_t subject = 0;
    if (lease_subject_current(&subject) != 0) {
        if (out) arcum_channel_clear(out);
        return -1;
    }
    return handshake_broker_lease_for_subject(
        fd, broker_priv, broker_pub, pinned_owner_pub, local_measurement,
        authority, subject, generation, out);
}

int arcum_handshake_broker_lease_subject(
    int fd, const uint8_t broker_priv[32], const uint8_t broker_pub[32],
    const uint8_t pinned_owner_pub[32], const char *local_measurement,
    struct arcum_supervisor_authority *authority, uint64_t subject,
    uint64_t generation, struct arcum_channel *out) {
    return handshake_broker_lease_for_subject(
        fd, broker_priv, broker_pub, pinned_owner_pub, local_measurement,
        authority, subject, generation, out);
}
