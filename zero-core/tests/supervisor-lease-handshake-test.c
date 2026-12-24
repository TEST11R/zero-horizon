#include "arcum.h"
#include "supervisor_lease.h"
#include "seal_recovery.h"
#include "lease-capability-fixture.h"

#include <pthread.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <sys/time.h>

#define CHECK(x,m) do { if (!(x)) { fprintf(stderr,"FAIL supervisor lease handshake: %s line=%d\n",m,__LINE__); return 1; } } while (0)

struct broker_args {
    int fd;
    const uint8_t *broker_priv;
    const uint8_t *broker_pub;
    const uint8_t *owner_pub;
    const char *measurement;
    struct arcum_supervisor_authority *authority;
    uint64_t generation;
    uint64_t requested_subject;
    int rc;
    int error_number;
    uint64_t subject;
    uint8_t digest[32];
};

static void *broker_thread(void *opaque) {
    struct broker_args *a=(struct broker_args *)opaque;
    struct arcum_channel ch;
    memset(&ch,0,sizeof ch);
    errno = 0;
    a->rc = a->requested_subject != 0
        ? arcum_handshake_broker_lease_subject(
            a->fd, a->broker_priv, a->broker_pub, a->owner_pub,
            a->measurement, a->authority, a->requested_subject, a->generation, &ch)
        : arcum_handshake_broker_lease(
            a->fd, a->broker_priv, a->broker_pub, a->owner_pub,
            a->measurement, a->authority, a->generation, &ch);
    a->error_number = errno;
    if(a->rc==0) {
        a->subject=ch.supervisor_pid_tgid;
        memcpy(a->digest,ch.supervisor_lease_digest,32);
        if(!ch.supervisor_lease_verified) a->rc=-2;
    }
    arcum_channel_clear(&ch);
    close(a->fd);
    return NULL;
}

static int run_exchange(const uint8_t owner_priv[32],const uint8_t owner_pub[32],
                        const uint8_t broker_priv[32],const uint8_t broker_pub[32],
                        const char *measurement,
                        struct arcum_supervisor_authority *authority,
                        uint64_t generation,int expect_success) {
    uint64_t previous_generation=authority->highest_generation;
    int sv[2];
    if(socketpair(AF_UNIX,SOCK_STREAM,0,sv)!=0)return -1;
    struct broker_args args={
        .fd=sv[0],.broker_priv=broker_priv,.broker_pub=broker_pub,
        .owner_pub=owner_pub,.measurement=measurement,
        .authority=authority,.generation=generation,.rc=-99
    };
    pthread_t thread;
    if(pthread_create(&thread,NULL,broker_thread,&args)!=0){
        close(sv[0]);close(sv[1]);return -1;
    }
    struct arcum_channel owner_channel;
    memset(&owner_channel,0,sizeof owner_channel);
    int owner_rc=arcum_handshake_owner_lease(sv[1],owner_priv,owner_pub,
        broker_pub,measurement,&owner_channel);
    int owner_verified=owner_channel.supervisor_lease_verified;
    uint64_t owner_subject=owner_channel.supervisor_pid_tgid;
    uint64_t owner_generation=owner_channel.supervisor_generation;
    uint8_t owner_digest[32];
    memcpy(owner_digest,owner_channel.supervisor_lease_digest,32);
    arcum_channel_clear(&owner_channel);
    close(sv[1]);
    pthread_join(thread,NULL);
    int ok;
    if(expect_success) {
        ok=owner_rc==0&&owner_verified&&args.rc==0&&args.subject==owner_subject&&
           owner_generation==generation&&
           memcmp(owner_digest,args.digest,32)==0&&
           authority->current.active&&
           authority->current.generation==generation&&
           authority->current.subject_pid_tgid==args.subject&&
           authority->current.expires_at_ns!=0&&
           arcum_supervisor_lease_check_at(authority,args.subject,generation,
               authority->current.expires_at_ns-1)==0&&
           arcum_supervisor_lease_check_at(authority,args.subject,generation,
               authority->current.expires_at_ns)==-1&&
           memcmp(authority->current.proof_digest,args.digest,32)==0;
    } else {
        ok=owner_rc!=0&&args.rc!=0&&
           authority->highest_generation==previous_generation;
    }
    arcum_cleanse(owner_digest,sizeof owner_digest);
    return ok?0:-1;
}

static int run_exchange_for_subject(
    const uint8_t owner_priv[32], const uint8_t owner_pub[32],
    const uint8_t broker_priv[32], const uint8_t broker_pub[32],
    const char *measurement, struct arcum_supervisor_authority *authority,
    uint64_t generation, uint64_t requested_subject) {
    int sv[2];
    if (!authority || requested_subject == 0 ||
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return -1;
    struct broker_args args = {
        .fd = sv[0], .broker_priv = broker_priv, .broker_pub = broker_pub,
        .owner_pub = owner_pub, .measurement = measurement,
        .authority = authority, .generation = generation,
        .requested_subject = requested_subject, .rc = -99
    };
    pthread_t thread;
    if (pthread_create(&thread, NULL, broker_thread, &args) != 0) {
        close(sv[0]); close(sv[1]);
        return -1;
    }
    struct arcum_channel owner_channel;
    memset(&owner_channel, 0, sizeof owner_channel);
    int owner_rc = arcum_handshake_owner_lease(
        sv[1], owner_priv, owner_pub, broker_pub, measurement,
        &owner_channel);
    int owner_verified = owner_channel.supervisor_lease_verified;
    uint64_t owner_subject = owner_channel.supervisor_pid_tgid;
    uint64_t owner_generation = owner_channel.supervisor_generation;
    uint8_t owner_digest[32];
    memcpy(owner_digest, owner_channel.supervisor_lease_digest,
           sizeof owner_digest);
    arcum_channel_clear(&owner_channel);
    close(sv[1]);
    pthread_join(thread, NULL);
    int ok = owner_rc == 0 && owner_verified && args.rc == 0 &&
        owner_subject == requested_subject && args.subject == requested_subject &&
        owner_generation == generation &&
        authority->current.active &&
        authority->current.subject_pid_tgid == requested_subject &&
        authority->current.generation == generation &&
        memcmp(owner_digest, args.digest, sizeof owner_digest) == 0 &&
        memcmp(authority->current.proof_digest, args.digest, 32) == 0;
    arcum_cleanse(owner_digest, sizeof owner_digest);
    return ok ? 0 : -1;
}

static int test_designated_local_supervisor_subject(
    const uint8_t owner_priv[32], const uint8_t owner_pub[32],
    const uint8_t broker_priv[32], const uint8_t broker_pub[32],
    const char *measurement,
    struct arcum_supervisor_authority *authority) {
    pid_t supervisor = fork();
    if (supervisor < 0) return -1;
    if (supervisor == 0) {
        for (;;) pause();
    }
    uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                       (uint32_t)supervisor;
    int rc = run_exchange_for_subject(owner_priv, owner_pub, broker_priv,
                                      broker_pub, measurement, authority,
                                      authority->highest_generation + 1u,
                                      subject);
    int saved = errno;
    if (rc == 0 && (authority->current.subject_pid_tgid != subject ||
                    authority->current.generation !=
                        authority->highest_generation))
        rc = -1;
    if (authority->current.active)
        (void)arcum_supervisor_lease_revoke(
            authority, subject, authority->current.generation);
    (void)kill(supervisor, SIGKILL);
    int status = 0;
    while (waitpid(supervisor, &status, 0) < 0 && errno == EINTR) {}
    errno = saved;
    if (rc != 0 || !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL)
        return -1;
    puts("PASS owner-signed lease can bind a distinct local supervisor PID/TID without substituting the broker owner process");
    return 0;
}

/* After the authenticated cryptographic handshake, trickle a partial
 * encrypted supervisor-lease proof. The broker's one absolute deadline must
 * still expire five seconds after it began the complete handshake, rather
 * than granting a new five-second window after each byte. */
static int run_lease_proof_trickle_timeout(
    const uint8_t owner_priv[32], const uint8_t owner_pub[32],
    const uint8_t broker_priv[32], const uint8_t broker_pub[32],
    const char *measurement, struct arcum_supervisor_authority *authority,
    uint64_t generation) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    struct timeval receive_timeout = {.tv_sec = 5, .tv_usec = 0};
    if (setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO,
                   &receive_timeout, sizeof receive_timeout) != 0) {
        close(sv[0]); close(sv[1]); return -1;
    }
    struct broker_args args = {
        .fd = sv[0], .broker_priv = broker_priv, .broker_pub = broker_pub,
        .owner_pub = owner_pub, .measurement = measurement,
        .authority = authority, .generation = generation, .rc = -99,
        .error_number = 0,
    };
    pthread_t thread;
    if (pthread_create(&thread, NULL, broker_thread, &args) != 0) {
        close(sv[0]); close(sv[1]); return -1;
    }
    struct arcum_channel owner_channel;
    memset(&owner_channel, 0, sizeof owner_channel);
    int owner_rc = arcum_handshake_owner(sv[1], owner_priv, owner_pub,
                                         broker_pub, measurement,
                                         &owner_channel);
    uint8_t request[32] = {0};
    size_t request_len = 0;
    int request_ok = owner_rc == 0 &&
        arcum_channel_socket_recv(sv[1], &owner_channel, request,
                                  sizeof request, &request_len) == 0 &&
        request_len == 21 && memcmp(request, "AZLQ1", 5) == 0;
    uint8_t proof[85] = {0};
    memcpy(proof, "AZLP1", 5);
    uint8_t frame[160];
    size_t frame_len = 0;
    int sealed = request_ok &&
        arcum_channel_seal(&owner_channel, proof, sizeof proof,
                           frame, sizeof frame, &frame_len) == 0 &&
        frame_len > 2;
    int sent_first = sealed && send(sv[1], frame, 1, MSG_NOSIGNAL) == 1;
    struct timespec pause = {.tv_sec = 3, .tv_nsec = 0};
    if (sent_first) {
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }
    int sent_second = sent_first &&
        send(sv[1], frame + 1, 1, MSG_NOSIGNAL) == 1;
    pause.tv_sec = 3;
    pause.tv_nsec = 0;
    if (sent_second) {
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }
    arcum_channel_clear(&owner_channel);
    close(sv[1]);
    pthread_join(thread, NULL);
    arcum_cleanse(request, sizeof request);
    arcum_cleanse(proof, sizeof proof);
    arcum_cleanse(frame, sizeof frame);
    if (!request_ok || !sent_first || !sent_second || args.rc == 0 ||
        args.error_number != ETIMEDOUT || authority->highest_generation >= generation ||
        !authority->current.active || authority->current.generation >= generation) {
        fprintf(stderr,
                "FAIL lease proof trickle request=%d first=%d second=%d rc=%d errno=%d highest=%llu\n",
                request_ok, sent_first, sent_second, args.rc, args.error_number,
                (unsigned long long)authority->highest_generation);
        return -1;
    }
    puts("PASS supervisor lease proof slow-trickle is bounded by the original absolute handshake deadline");
    return 0;
}

static int run_persisted_generation_floor_restart(
    const uint8_t owner_priv[32], const uint8_t owner_pub[32],
    const uint8_t broker_priv[32], const uint8_t broker_pub[32],
    const char *measurement) {
    char runtime[] = "/tmp/arcum-lease-restart-floor-XXXXXX";
    if (!mkdtemp(runtime) || chmod(runtime, 0700) != 0) return -1;
    char journal[512];
    if (snprintf(journal, sizeof journal, "%s/seal-recovery.log", runtime) >=
        (int)sizeof journal) return -1;
    int rc = -1;
    struct arcum_seal_recovery_status status;
    struct arcum_supervisor_authority restarted;
    struct arcum_supervisor_lease_capability capability = {{0}};
    /* Previous broker committed ARMED generation 1. */
    if (arcum_seal_recovery_begin(runtime, 1) != 0 ||
        arcum_seal_recovery_mark_arming(runtime, 1) != 0 ||
        arcum_seal_recovery_mark_armed(runtime, 1) != 0 ||
        arcum_seal_recovery_read(runtime, &status) != 0 ||
        status.state != ARCUM_RECOVERY_ARMED || status.generation != 1)
        goto out;
    /* Exact production restart rule: restore the lease replay floor from
     * the durable journal before accepting any new handshake. */
    if (arcum_supervisor_authority_init(&restarted) != 0 ||
        arcum_supervisor_authority_restore_generation(
            &restarted, status.generation) != 0)
        goto out;
    /* The previous owner's signature is still cryptographically valid, but
     * a generation-1 lease must not survive the broker process restart. */
    if (run_exchange(owner_priv, owner_pub, broker_priv, broker_pub,
                     measurement, &restarted, 1, 0) != 0 ||
        restarted.highest_generation != 1 || restarted.current.active)
        goto out;
    /* A fresh owner proof at the strictly higher generation is accepted. */
    if (run_exchange(owner_priv, owner_pub, broker_priv, broker_pub,
                     measurement, &restarted, 2, 1) != 0 ||
        restarted.highest_generation != 2 || !restarted.current.active ||
        restarted.current.generation != 2)
        goto out;
    /* Only after the verified generation-2 lease may recovery close the old
     * generation and prepare/arm the next durable journal generation. */
    uint64_t subject = restarted.current.subject_pid_tgid;
    if (arcum_seal_recovery_complete(runtime, 1, NULL, 0, NULL) != -1 ||
        errno != EACCES ||
        arcum_supervisor_lease_capability_issue(&restarted, subject, 2,
                                                &capability) != 0 ||
        arcum_supervisor_lease_capability_check(&capability, &restarted,
                                                subject, 2) != 0)
        goto out;
    struct arcum_supervisor_authority forged = restarted;
    forged.current.proof_digest[0] ^= 1;
    struct arcum_supervisor_lease_capability forged_capability = {{0}};
    int forged_issue_rc = arcum_supervisor_lease_capability_issue(
        &forged, subject, 2, &forged_capability);
    arcum_supervisor_lease_capability_clear(&forged_capability);
    struct arcum_supervisor_lease_capability tampered = capability;
    tampered.opaque[64] ^= 0x80;
    struct arcum_supervisor_lease_capability expired = {{0}};
    uint64_t saved_expiry = restarted.current.expires_at_ns;
    restarted.current.expires_at_ns = 1;
    int expired_issue_rc = arcum_supervisor_lease_capability_issue(
        &restarted, subject, 2, &expired);
    restarted.current.expires_at_ns = saved_expiry;
    arcum_supervisor_lease_capability_clear(&expired);
    if (forged_issue_rc == 0 || expired_issue_rc == 0 ||
        arcum_supervisor_lease_capability_check(&tampered, &restarted,
                                                subject, 2) != -1 ||
        arcum_supervisor_lease_capability_check(&capability, &restarted,
                                                subject + 1, 2) != -1 ||
        arcum_supervisor_lease_capability_check(&capability, &restarted,
                                                subject, 1) != -1 ||
        arcum_seal_recovery_complete(runtime, 1, &restarted, subject,
                                     &capability) != 0 ||
        arcum_supervisor_lease_revoke(&restarted, subject, 2) != 0 ||
        arcum_supervisor_lease_capability_check(&capability, &restarted,
                                                subject, 2) != -1) {
        arcum_supervisor_lease_capability_clear(&capability);
        goto out;
    }
    arcum_supervisor_lease_capability_clear(&capability);
    if (arcum_seal_recovery_begin(runtime, 2) != 0 ||
        arcum_seal_recovery_mark_arming(runtime, 2) != 0 ||
        arcum_seal_recovery_mark_armed(runtime, 2) != 0 ||
        arcum_seal_recovery_read(runtime, &status) != 0 ||
        status.state != ARCUM_RECOVERY_ARMED || status.generation != 2)
        goto out;
    rc = 0;
out:
    arcum_supervisor_lease_capability_clear(&capability);
    if (unlink(journal) != 0 && errno != ENOENT) rc = -1;
    if (rmdir(runtime) != 0) rc = -1;
    return rc;
}

static int run_recovered_generation_floor_restart(
    const uint8_t owner_priv[32], const uint8_t owner_pub[32],
    const uint8_t broker_priv[32], const uint8_t broker_pub[32],
    const char *measurement) {
    char runtime[] = "/tmp/arcum-lease-recovered-floor-XXXXXX";
    if (!mkdtemp(runtime) || chmod(runtime, 0700) != 0) return -1;
    char journal[512];
    if (snprintf(journal, sizeof journal, "%s/seal-recovery.log", runtime) >=
        (int)sizeof journal) return -1;
    int rc = -1;
    struct arcum_seal_recovery_status status;
    struct arcum_supervisor_authority restarted;
    /* Previous broker completed owner-proof recovery of generation 1, but
     * died after RECOVERED was fsynced and before the next owner lease. */
    if (arcum_seal_recovery_begin(runtime, 1) != 0 ||
        arcum_seal_recovery_mark_arming(runtime, 1) != 0 ||
        arcum_seal_recovery_mark_armed(runtime, 1) != 0 ||
        test_seal_recovery_complete_with_owner_lease(runtime, 1) != 0 ||
        arcum_seal_recovery_read(runtime, &status) != 0 ||
        status.state != ARCUM_RECOVERY_RECOVERED || status.generation != 1)
        goto out;
    /* production_recovery_prepare() sees RECOVERED, persists PREPARING for
     * generation 2, and seeds the in-memory lease replay floor from gen 1. */
    if (arcum_supervisor_authority_init(&restarted) != 0 ||
        arcum_supervisor_authority_restore_generation(
            &restarted, status.generation) != 0)
        goto out;
    if (restarted.highest_generation != 1 ||
        arcum_seal_recovery_begin(runtime, 2) != 0 ||
        arcum_seal_recovery_read(runtime, &status) != 0 ||
        status.state != ARCUM_RECOVERY_PREPARING || status.generation != 2)
        goto out;
    /* A cryptographically valid old lease still cannot be replayed after
     * process restart, despite the previous recovery being RECOVERED. */
    if (run_exchange(owner_priv, owner_pub, broker_priv, broker_pub,
                     measurement, &restarted, 1, 0) != 0 ||
        restarted.highest_generation != 1 || restarted.current.active)
        goto out;
    if (run_exchange(owner_priv, owner_pub, broker_priv, broker_pub,
                     measurement, &restarted, 2, 1) != 0 ||
        restarted.highest_generation != 2 || !restarted.current.active ||
        restarted.current.generation != 2)
        goto out;
    if (arcum_seal_recovery_mark_arming(runtime, 2) != 0 ||
        arcum_seal_recovery_mark_armed(runtime, 2) != 0 ||
        arcum_seal_recovery_read(runtime, &status) != 0 ||
        status.state != ARCUM_RECOVERY_ARMED || status.generation != 2)
        goto out;
    rc = 0;
out:
    if (unlink(journal) != 0 && errno != ENOENT) rc = -1;
    if (rmdir(runtime) != 0) rc = -1;
    return rc;
}

int main(void) {
    CHECK(arcum_crypto_init()==0,"crypto init");
    uint8_t owner_pub[32],owner_priv[32],broker_pub[32],broker_priv[32];
    CHECK(arcum_ed25519_keygen(owner_pub,owner_priv)==0,"owner keygen");
    CHECK(arcum_ed25519_keygen(broker_pub,broker_priv)==0,"broker keygen");
    char measurement[65];
    memset(measurement,'a',64);measurement[64]=0;
    struct arcum_supervisor_authority authority;
    CHECK(arcum_supervisor_authority_init(&authority) == 0,
          "initialize authenticated supervisor authority");
    uint8_t handshake_hash[32], bad_signature[64];
    memset(handshake_hash, 0x5a, sizeof handshake_hash);
    uint64_t test_subject=((uint64_t)(uint32_t)getpid()<<32)|(uint32_t)getpid();
    char lease_transcript[1024];
    int lease_len=arcum_supervisor_session_lease_transcript(
        lease_transcript,sizeof lease_transcript,owner_pub,broker_pub,
        measurement,handshake_hash,test_subject,1);
    CHECK(lease_len>0,"session lease transcript");
    CHECK(arcum_ed25519_sign(owner_priv,(const uint8_t*)lease_transcript,
        (size_t)lease_len,bad_signature)==0,"session lease test signature");
    bad_signature[7]^=0x80;
    errno=0;
    CHECK(arcum_supervisor_session_lease_grant(&authority,test_subject,1,
        owner_pub,broker_pub,measurement,handshake_hash,bad_signature)==-1 &&
        errno==EKEYREJECTED,"tampered session signature rejected");
    CHECK(authority.highest_generation==0&&!authority.current.active,
          "invalid session signature does not mutate authority");
    arcum_cleanse(lease_transcript,sizeof lease_transcript);
    arcum_cleanse(bad_signature,sizeof bad_signature);
    arcum_cleanse(handshake_hash,sizeof handshake_hash);
    CHECK(run_exchange(owner_priv,owner_pub,broker_priv,broker_pub,measurement,
                       &authority,1,1)==0,"first signed lease exchange");
    CHECK(run_exchange(owner_priv,owner_pub,broker_priv,broker_pub,measurement,
                       &authority,1,0)==0,"replayed generation denied");
    CHECK(run_exchange(owner_priv,owner_pub,broker_priv,broker_pub,measurement,
                       &authority,2,1)==0,"higher generation rotates");
    CHECK(authority.highest_generation==2&&authority.current.active,
          "authority retains monotonic active generation");
    uint64_t active_subject = authority.current.subject_pid_tgid;
    CHECK(arcum_supervisor_lease_revoke(&authority, active_subject, 2) == 0,
          "channel close revokes active supervisor session");
    CHECK(!authority.current.active && authority.highest_generation == 2,
          "channel revoke clears authority but retains replay floor");
    CHECK(arcum_supervisor_lease_check(&authority, active_subject, 2) == -1,
          "revoked channel cannot authorize later operations");
    CHECK(run_exchange(owner_priv,owner_pub,broker_priv,broker_pub,measurement,
                       &authority,2,0)==0,
          "revoked generation cannot be replayed on a new channel");
    CHECK(run_exchange(owner_priv,owner_pub,broker_priv,broker_pub,measurement,
                       &authority,3,1)==0,
          "fresh higher generation accepted after channel revocation");
    CHECK(test_designated_local_supervisor_subject(
              owner_priv, owner_pub, broker_priv, broker_pub,
              measurement, &authority) == 0,
          "owner-signed lease binds a distinct local supervisor PID/TID");
    CHECK(run_persisted_generation_floor_restart(owner_priv, owner_pub,
          broker_priv, broker_pub, measurement) == 0,
          "broker restart restores durable generation floor, rejects stale lease and accepts fresh higher owner proof");
    puts("PASS broker restart restores durable recovery generation before session lease verification; stale generation 1 denied and fresh generation 2 accepted");
    CHECK(run_recovered_generation_floor_restart(owner_priv, owner_pub,
          broker_priv, broker_pub, measurement) == 0,
          "restart after RECOVERED journal state prepares generation 2 and still requires a fresh higher owner lease");
    puts("PASS restart from RECOVERED generation 1 prepares generation 2, denies stale generation 1 lease and accepts fresh generation 2 proof");
    /* Restarted helper instances replace the process's canonical authority
     * MAC binding. Rebuild this test's outer authority from its known durable
     * generation before the final reconnect/deadline scenario. */
    CHECK(arcum_supervisor_authority_init(&authority) == 0 &&
          arcum_supervisor_authority_restore_generation(&authority, 2) == 0 &&
          run_exchange(owner_priv, owner_pub, broker_priv, broker_pub,
                       measurement, &authority, 3, 1) == 0,
          "rebuild active generation-3 authority after simulated broker restarts");
    CHECK(run_lease_proof_trickle_timeout(owner_priv, owner_pub, broker_priv,
          broker_pub, measurement, &authority, 4) == 0,
          "slow-trickle supervisor lease proof cannot restart the handshake deadline");
    arcum_cleanse(owner_priv,sizeof owner_priv);
    arcum_cleanse(broker_priv,sizeof broker_priv);
    puts("PASS supervisor lease handshake: signed TTL, exact principal, deadline boundary, replay denial, channel-close revocation and higher-generation reconnect");
    return 0;
}
