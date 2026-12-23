#include "arcum.h"
#include "nonce_journal.h"
#include "supervisor_lease.h"
#include "owner_key_lease.h"
#include "seal_recovery.h"
#include "secretmem_layout.h"
#include "exec_manifest.h"
#include "measured_exec.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define ARCUM_SECRET_CHANNEL_OFFSET 256u
#define ARCUM_SECRET_CAPABILITY_KEY_OFFSET \
    (ARCUM_SECRET_CHANNEL_OFFSET + sizeof(struct arcum_channel))
#define ARCUM_SECRET_CAPABILITY_KEY_BYTES 32u
#define ARCUM_SECRET_AUTHORITY_MAC_BYTES 32u
#define ARCUM_SECRET_CAPABILITY_STATE_BYTES \
    (ARCUM_SECRET_CAPABILITY_KEY_BYTES + ARCUM_SECRET_AUTHORITY_MAC_BYTES)
#define ARCUM_SECRET_CAPABILITY_STATE_END \
    (ARCUM_SECRET_CAPABILITY_KEY_OFFSET + ARCUM_SECRET_CAPABILITY_STATE_BYTES)
_Static_assert(ARCUM_SECRET_CAPABILITY_STATE_END <= 4096u,
               "broker capability state must fit inside the secretmem page");

#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef __NR_memfd_secret
#define __NR_memfd_secret 447
#endif
#ifndef __NR_ptrace
#define __NR_ptrace 101
#endif

static uint8_t *g_secret;
static const size_t g_secret_len = 4096;
static int g_wipe_fd = -1;
static char g_runtime[384];
static char g_volume[384];
static char g_policy[384];
static char g_exec_manifest[512];
static char g_self[384];
static char g_profile[16];
static char g_canonical[512];
static char g_sock[400];
static uint8_t g_image[32];
static uint8_t g_policy_hash[32];
static uint8_t g_stable[32];
static int g_key_held;
static int g_seccomp;
static int g_sealed;
static int g_supervise;
static volatile pid_t g_watch_target;
/* Production signing identity. Private half is one closed-fd secretmem page.
 * Never written to disk. Lab --auth-test keeps its own identity. */
static struct arcum_broker_identity g_broker_id;
/* Remote owner-signed supervisor lease authority. It is initialized once and
 * generations are monotonic across authenticated channel reconnects. */
static struct arcum_supervisor_authority g_supervisor_authority;
/* Data-key lease is distinct from the frozen TASK_STORAGE admission record.
 * Each signed owner channel can refresh it; it expires on CLOCK_MONOTONIC. */
static struct arcum_owner_key_lease g_owner_key_lease;
static int g_lock_requested;
static uint64_t g_supervisor_subject_pid_tgid;
/* Durable session generation and interrupted-arm recovery state. The local
 * journal is evidence against accidental crash/restart, not a trusted
 * anti-rollback root against host root or the provider hypervisor. */
static uint64_t g_recovery_generation;
static uint64_t g_recovery_previous_generation;
static int g_recovery_owner_proof_required;
#ifdef ARCUM_TEST_HOOKS
/* Only the disposable QEMU e2e binary may waive KVM/Firecracker/jailer
 * availability. All in-guest security primitives remain hard requirements. */
static int g_e2e_production_test;
static int g_e2e_partial_receipt_injected;
static int g_e2e_peer_reset;
static int e2e_dual_guardian_loss_enabled(void) {
    const char *value = getenv("ARCUM_E2E_DUAL_GUARDIAN_LOSS");
    return value && strcmp(value, "1") == 0;
}

/* Disposable-guest barrier: wait until the owner has closed the LOCK channel
 * before attempting the final GATED receipt, making receipt-loss deterministic. */
static int e2e_wait_for_lock_receipt_disconnect(void) {
    const char *path = getenv("ARCUM_E2E_LOCK_RECEIPT_GATE");
    if (!path || !*path) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char marker = 0;
    ssize_t n;
    do { n = read(fd, &marker, 1); } while (n < 0 && errno == EINTR);
    int saved = errno;
    close(fd);
    if (n != 1 || (marker != 'D' && marker != 'R')) {
        errno = n < 0 ? saved : EPROTO;
        return -1;
    }
    if (marker == 'R') {
        g_e2e_peer_reset = 1;
        fprintf(stderr, "arcum-broker: CP104 owner abortively closed the LOCK channel before GATED receipt attempt\n");
    } else
        fprintf(stderr, "arcum-broker: CP084 owner disconnected before GATED receipt attempt\n");
    return 0;
}

/* CP086 rendezvous: the owner pipelines LOCK plus additional encrypted
 * commands. The broker waits before sending its sole GATED receipt so the
 * guest can prove those frames were already queued when LOCK closed the loop. */
static int e2e_wait_for_lock_pipeline_release(void) {
    const char *path = getenv("ARCUM_E2E_LOCK_PIPELINE_GATE");
    if (!path || !*path) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    fprintf(stderr,
            "arcum-broker: CP086 LOCK accepted; waiting with queued follow-up frames unread\n");
    char marker = 0;
    ssize_t n;
    do { n = read(fd, &marker, 1); } while (n < 0 && errno == EINTR);
    int saved = errno;
    close(fd);
    if (n != 1 || marker != 'P') {
        errno = n < 0 ? saved : EPROTO;
        return -1;
    }
    fprintf(stderr,
            "arcum-broker: CP086 pipeline barrier released; sending sole GATED receipt\n");
    return 0;
}

/* Fault-inject a truncated but correctly encrypted GATED frame. The owner
 * receives a valid length header and only a prefix of ciphertext/tag; socket
 * close then exercises the real strict-frame receive failure path. */
static int e2e_send_partial_gated_receipt(int fd, struct arcum_channel *ch,
                                         const char *resp) {
    const char *value = getenv("ARCUM_E2E_LOCK_RECEIPT_PARTIAL_BYTES");
    if (!value || !*value || strcmp(resp, "OK state=GATED\n") != 0)
        return 0;
    char *end = NULL;
    errno = 0;
    unsigned long requested = strtoul(value, &end, 10);
    if (errno != 0 || !end || *end != '\0' || requested == 0) {
        errno = EINVAL;
        return -1;
    }
    uint8_t frame[64];
    size_t written = 0;
    size_t plain_len = strlen(resp);
    if (arcum_channel_seal(ch, (const uint8_t *)resp, plain_len,
                           frame, sizeof frame, &written) != 0 ||
        written == 0 || requested >= written) {
        arcum_cleanse(frame, sizeof frame);
        errno = EINVAL;
        return -1;
    }
    size_t sent = 0;
    while (sent < (size_t)requested) {
        ssize_t n = send(fd, frame + sent, (size_t)requested - sent,
                         MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            arcum_cleanse(frame, sizeof frame);
            arcum_channel_clear(ch);
            errno = saved;
            return -1;
        }
        if (n == 0) {
            arcum_cleanse(frame, sizeof frame);
            arcum_channel_clear(ch);
            errno = EIO;
            return -1;
        }
        sent += (size_t)n;
    }
    arcum_cleanse(frame, sizeof frame);
    arcum_channel_clear(ch);
    g_e2e_partial_receipt_injected = 1;
    fprintf(stderr,
            "arcum-broker: CP085 transmitted partial GATED receipt bytes=%zu total=%zu; terminating framed channel\n",
            sent, written);
    fflush(stderr);
    errno = EIO;
    return 1;
}
#endif


/* Non-NULL only while an authenticated production command is in flight.
 * Replies then go out as channel frames, not plaintext. */
static struct arcum_channel *g_reply_channel;

static int reply_send(int cfd, const char *resp) {
    if (!resp) return -1;
    size_t n = strlen(resp);
    if (g_reply_channel) {
        if (!g_reply_channel->initialized) return -1;
#ifdef ARCUM_TEST_HOOKS
        int partial = e2e_send_partial_gated_receipt(cfd, g_reply_channel,
                                                     resp);
        if (partial != 0) return -1;
#endif
        return arcum_channel_socket_send(cfd, g_reply_channel,
                                         (const uint8_t *)resp, n);
    }
    /* Legacy lab RPC is a stream too. A short positive send is NOT a
     * complete response; the authenticated path above remains framed. */
    return arcum_stream_send_all(cfd, resp, n);
}
#ifdef ARCUM_TEST_HOOKS
/* Lab-only encrypted STATUS fixture, never a production DEK interface. */
static int g_auth_test;
static struct arcum_broker_identity g_auth_identity;
#endif

static void watcher_on_signal(int sig) {
    pid_t t = g_watch_target;
    if (t > 0) kill(t, SIGTERM);
    for (int i = 0; i < 50; i++) {
        if (t <= 0 || kill(t, 0) < 0) break;
        struct timespec ts = {.tv_nsec = 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    if (t > 0) kill(t, SIGKILL);
    _exit(128 + sig);
}

/* Separate process. Polls TracerPid and SIGKILLs the broker. This is not a
 * seal: root stops this process first, then attaches. It only catches a
 * tracer who leaves the watcher running. */
static int watcher_main(pid_t target) {
    g_watch_target = target;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = watcher_on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    char wpid[420];
    snprintf(wpid, sizeof wpid, "%s/watcher.pid", g_runtime);
    char body[32];
    snprintf(body, sizeof body, "%d\n", (int)getpid());
    arcum_write_file_mode(wpid, body, strlen(body), 0600);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/status", (int)target);
    for (;;) {
        if (kill(target, 0) < 0) _exit(0);
        FILE *f = fopen(path, "r");
        int tracer = 0;
        if (f) {
            char line[256];
            while (fgets(line, sizeof line, f)) {
                if (sscanf(line, "TracerPid: %d", &tracer) == 1) break;
            }
            fclose(f);
        }
        if (tracer > 0) {
            kill(target, SIGKILL);
            _exit(0);
        }
        struct timespec ts = {.tv_nsec = 2 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
}

static void write_state(const char *state) {
    char path[420];
    char body[1024];
    snprintf(path, sizeof path, "%s/state", g_runtime);
    snprintf(body, sizeof body,
             "state=%s\nprofile=%s\nseal=%s\nseccomp=%s\nkey_held=%d\nclaim=%s\n",
             state, g_profile, g_sealed ? "sealed" : "unsealed", g_seccomp ? "denylist" : "off", g_key_held,
             strcmp(g_profile, "production") == 0 ? "sealed-required" : "lab-only-not-a-sealed-environment");
    arcum_write_file_mode(path, body, strlen(body), 0600);
}

static void wipe_secret(void) {
    if (g_secret) explicit_bzero(g_secret, g_secret_len);
    g_key_held = 0;
}

/* The channel and process capability MAC key survive a normal LOCK/expiry
 * wipe. The DEK, ephemeral key and transient bytes do not. Full process
 * teardown still calls wipe_secret() and clears the entire secretmem page. */
static void wipe_held_key_preserve_channel(void) {
    if (g_secret &&
        (g_secret_len < ARCUM_SECRET_CAPABILITY_STATE_END ||
         arcum_secretmem_wipe_except_two(g_secret, g_secret_len,
             ARCUM_SECRET_CHANNEL_OFFSET, sizeof(struct arcum_channel),
             ARCUM_SECRET_CAPABILITY_KEY_OFFSET,
             ARCUM_SECRET_CAPABILITY_STATE_BYTES) != 0)) {
        /* Any layout ambiguity wipes the whole mapping and fails closed. */
        explicit_bzero(g_secret, g_secret_len);
    }
    g_key_held = 0;
}

static int monotonic_now_ns(uint64_t *out) {
    if (!out) { errno = EINVAL; return -1; }
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 ||
        ts.tv_nsec >= 1000000000L ||
        (uint64_t)ts.tv_sec >
        (UINT64_MAX - (uint64_t)ts.tv_nsec) / UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    *out = (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec;
    if (*out == 0) { errno = EINVAL; return -1; }
    return 0;
}

static int refresh_owner_key_lease(uint64_t generation) {
    uint64_t now = 0;
    if (monotonic_now_ns(&now) != 0) return -1;
    return arcum_owner_key_lease_renew(&g_owner_key_lease, generation, now,
                                      ARCUM_OWNER_KEY_LEASE_DEFAULT_TTL_NS);
}

/* Safe both between sockets and while a channel is open: the active channel
 * bytes are preserved so a subsequent LOCK/UNLOCK or ERR reply can be sent. */
static int expire_owner_key_lease_if_due(void) {
    uint64_t now = 0;
    if (monotonic_now_ns(&now) != 0) return -1;
    int expired = arcum_owner_key_lease_expire(&g_owner_key_lease, now);
    if (expired < 0) return -1;
    if (expired) {
        wipe_held_key_preserve_channel();
        write_state("GATED");
        fprintf(stderr,
                "arcum-broker: owner data-key lease expired after 300 seconds without a signed owner channel; key wiped\n");
    }
    return expired;
}

static int owner_key_lease_poll_timeout_ms(void) {
    if (expire_owner_key_lease_if_due() < 0) return -2;
    uint64_t now = 0;
    if (monotonic_now_ns(&now) != 0) return -2;
    return arcum_owner_key_lease_remaining_ms(&g_owner_key_lease, now);
}

static void halt_now(int cfd, const char *why) __attribute__((noreturn));
static void halt_now(int cfd, const char *why) {
    fprintf(stderr, "arcum-broker: halt %s\n", why ? why : "unknown");
    char line[256];
    snprintf(line, sizeof line, "ERR halt %s\n", why);
    if (cfd >= 0) {
        if (g_reply_channel && g_reply_channel->initialized)
            (void)reply_send(cfd, line);
        else {
            ssize_t w = send(cfd, line, strlen(line), MSG_NOSIGNAL);
            (void)w;
        }
    }
    wipe_secret();
    if (g_broker_id.private_page)
        arcum_broker_identity_destroy(&g_broker_id);
#ifdef ARCUM_TEST_HOOKS
    if (g_auth_identity.private_page)
        arcum_broker_identity_destroy(&g_auth_identity);
#endif
    g_key_held = 0;
    write_state("HALTED");
    if (g_wipe_fd >= 0) {
        ssize_t w = write(g_wipe_fd, "H\n", 2);
        (void)w;
    }
    _exit(3);
}

static void on_signal(int sig) {
    if (g_secret) explicit_bzero(g_secret, g_secret_len);
    if (g_broker_id.private_page && g_broker_id.page_len)
        explicit_bzero(g_broker_id.private_page, g_broker_id.page_len);
#ifdef ARCUM_TEST_HOOKS
    if (g_auth_identity.private_page && g_auth_identity.page_len)
        explicit_bzero(g_auth_identity.private_page, g_auth_identity.page_len);
#endif
    if (g_wipe_fd >= 0) {
        char b = 'Z';
        ssize_t w = write(g_wipe_fd, &b, 1);
        (void)w;
    }
    _exit(128 + sig);
}

static int guard_inputs(int cfd) {
    uint8_t now[32];
    if (arcum_sha256_file(g_self, now) != 0 || memcmp(now, g_image, 32) != 0) {
        halt_now(cfd, "image");
    }
    if (arcum_sha256_file(g_policy, now) != 0 || memcmp(now, g_policy_hash, 32) != 0) {
        halt_now(cfd, "policy");
    }
    if (volume_stable_hash(g_volume, now) != AR_OK || memcmp(now, g_stable, 32) != 0) {
        halt_now(cfd, "volume-stable");
    }
    arcum_cleanse(now, sizeof now);
    return 0;
}

static int measurement_hex(char out[65]) {
    uint8_t image[32], stable[32], policy[32], gh[32], meas[32];
    if (arcum_sha256_file(g_self, image) != 0) return -1;
    if (volume_stable_hash(g_volume, stable) != AR_OK) return -1;
    if (arcum_sha256_file(g_policy, policy) != 0) return -1;
    if (arcum_sha256(g_canonical, strlen(g_canonical), gh) != 0) return -1;
    char image_h[65], stable_h[65], policy_h[65], gate_h[65];
    arcum_hex_encode(image, 32, image_h, sizeof image_h);
    arcum_hex_encode(stable, 32, stable_h, sizeof stable_h);
    arcum_hex_encode(policy, 32, policy_h, sizeof policy_h);
    arcum_hex_encode(gh, 32, gate_h, sizeof gate_h);
    char msg[1200];
    int n = snprintf(msg, sizeof msg,
                     "arcum-zero-measure-v1\nimage=%s\nvolume_stable=%s\npolicy=%s\ngate=%s\nprofile=%s\n",
                     image_h, stable_h, policy_h, gate_h, g_profile);
    if (n < 0 || (size_t)n >= sizeof msg) return -1;
    if (arcum_sha256(msg, (size_t)n, meas) != 0) return -1;
    arcum_hex_encode(meas, 32, out, 65);
    arcum_cleanse(image, sizeof image);
    arcum_cleanse(stable, sizeof stable);
    arcum_cleanse(policy, sizeof policy);
    arcum_cleanse(meas, sizeof meas);
    arcum_cleanse(msg, sizeof msg);
    return 0;
}

/* Public pin and measurement only. The owner must copy these during the
 * trusted pre-arm window. A later rewrite of either file makes an honest
 * owner fail closed; it does not mint a private key. */
static int write_enrollment(void) {
    char pin[65], meas[65], path[420];
    if (arcum_hex_encode(g_broker_id.public_key, 32, pin, sizeof pin) != 0)
        return -1;
    if (measurement_hex(meas) != 0) return -1;
    snprintf(path, sizeof path, "%s/broker-identity.pub", g_runtime);
    if (arcum_write_file_mode(path, pin, 64, 0644) != 0) return -1;
    snprintf(path, sizeof path, "%s/broker-measurement.hex", g_runtime);
    if (arcum_write_file_mode(path, meas, 64, 0644) != 0) return -1;
    fprintf(stderr, "arcum-broker: enrolled public identity (private key is secretmem-only)\n");
    return 0;
}

static int field_copy(const char *line, const char *key, char *out, size_t cap) {
    size_t klen = strlen(key);
    for (const char *p = line; (p = strstr(p, key)); p += klen) {
        if ((p == line || p[-1] == ' ') && p[klen] == '=') {
            const char *v = p + klen + 1;
            size_t n = 0;
            while (v[n] && v[n] != ' ' && v[n] != '\n') n++;
            if (n + 1 > cap) return -1;
            memcpy(out, v, n);
            out[n] = 0;
            return 0;
        }
    }
    return -1;
}

/* Replay admission invariant: nonce_seen() is only an early reject. The
 * authoritative nonce_claim() runs after successful owner-wrapper decryption
 * and atomically tests/appends under one journal lock. The current broker
 * still handles connections synchronously because its protected DEK/channel
 * globals are not per-request state; do not parallelize dispatch until those
 * secrets and all request state are isolated per connection. */
static int nonce_seen(const uint8_t nonce[32]) {
    uint8_t dig[32] = {0};
    char hex[65] = {0};
    if (arcum_sha256(nonce, 32, dig) != 0 ||
        arcum_hex_encode(dig, 32, hex, sizeof hex) != 0) {
        arcum_cleanse(dig, sizeof dig);
        arcum_cleanse(hex, sizeof hex);
        return -1;
    }
    int result = arcum_nonce_journal_seen(g_runtime, hex);
    arcum_cleanse(dig, sizeof dig);
    arcum_cleanse(hex, sizeof hex);
    return result;
}

static int nonce_claim(const uint8_t nonce[32]) {
    uint8_t dig[32] = {0};
    char hex[65] = {0};
    if (arcum_sha256(nonce, 32, dig) != 0 ||
        arcum_hex_encode(dig, 32, hex, sizeof hex) != 0) {
        arcum_cleanse(dig, sizeof dig);
        arcum_cleanse(hex, sizeof hex);
        return -1;
    }
    int result = arcum_nonce_journal_claim(g_runtime, hex);
    arcum_cleanse(dig, sizeof dig);
    arcum_cleanse(hex, sizeof hex);
    return result;
}

#ifdef ARCUM_TEST_HOOKS
/* CP121: model a broker process dying after the nonce journal has durably
 * claimed UNLOCK, but before KEY_HELD publication or the owner ACK. This hook
 * is compiled only into the disposable broker-test binary. */
static void e2e_crash_after_nonce_claim_if_enabled(void) {
    const char *value = getenv("ARCUM_E2E_CRASH_AFTER_NONCE_CLAIM");
    if (value && strcmp(value, "1") == 0) {
        fprintf(stderr,
                "CP121_CRASH_AFTER_DURABLE_NONCE_CLAIM before_key_publication_ack\n");
        fflush(stderr);
        _exit(97);
    }
}

/* CP122: model loss of the owner ACK after KEY_HELD was written to the
 * non-authoritative status file. Restart must rebuild GATED with no DEK. */
static void e2e_crash_after_key_state_if_enabled(void) {
    const char *value = getenv("ARCUM_E2E_CRASH_AFTER_KEY_STATE");
    if (value && strcmp(value, "1") == 0) {
        fprintf(stderr,
                "CP122_CRASH_AFTER_KEY_HELD_STATE before_owner_ack\n");
        fflush(stderr);
        _exit(98);
    }
}
#endif

static void handle(int cfd, char *line, int authenticated) {
    guard_inputs(cfd);
    char *sp = strchr(line, ' ');
    char cmd[32];
    if (sp) {
        size_t n = (size_t)(sp - line);
        if (n >= sizeof cmd) n = sizeof cmd - 1;
        memcpy(cmd, line, n);
        cmd[n] = 0;
    } else {
        snprintf(cmd, sizeof cmd, "%s", line);
    }
    /* Only small STATUS/error replies use this stack buffer.
     * Large hex GET data uses one bounded heap response, wiped on send. */
    char resp[512];
    /* Plaintext production commands stay denied, including after a
     * signed UNLOCK design that never pinned the broker. Authenticated
     * dispatch (authenticated=1) is reached only after arcum_handshake_broker. */
    if (!authenticated && !arcum_rpc_command_allowed(g_profile, cmd)) {
        snprintf(resp, sizeof resp, "ERR owner-channel-required\n");
        reply_send(cfd, resp);
        return;
    }
    if (strcmp(cmd, "STATUS") == 0 || strcmp(cmd, "MEASURE") == 0) {
        char meas[65];
        if (measurement_hex(meas) != 0) halt_now(cfd, "measure");
        char image[65];
        arcum_hex_encode(g_image, 32, image, sizeof image);
        snprintf(resp, sizeof resp,
                 "OK state=%s seal=%s seccomp=%s profile=%s key_held=%d image=%s measurement=%s\n",
                 g_key_held ? "KEY_HELD" : "GATED", g_sealed ? "sealed" : "unsealed",
                 g_seccomp ? "denylist" : "off", g_profile, g_key_held,
                 image, meas);
        reply_send(cfd, resp);
        return;
    }
    if (strcmp(cmd, "SESSION") == 0) {
        uint8_t pub[32], priv[32];
        if (arcum_x25519_keygen(pub, priv) != 0) halt_now(cfd, "session-key");
        memcpy(g_secret + 32, priv, 32);
        arcum_cleanse(priv, sizeof priv);
        char pubh[65], meas[65];
        arcum_hex_encode(pub, 32, pubh, sizeof pubh);
        if (measurement_hex(meas) != 0) halt_now(cfd, "measure");
        snprintf(resp, sizeof resp, "OK pub=%s measurement=%s\n", pubh, meas);
        reply_send(cfd, resp);
        return;
    }
    if (strcmp(cmd, "UNLOCK") == 0) {
        char nonce_h[80], sig_h[160], eph_h[80], wn_h[40], wrapped_h[128];
        char meas[65];
        if (measurement_hex(meas) != 0) halt_now(cfd, "measure");
        if (field_copy(line, "nonce", nonce_h, sizeof nonce_h) != 0 ||
            field_copy(line, "sig", sig_h, sizeof sig_h) != 0 ||
            field_copy(line, "eph", eph_h, sizeof eph_h) != 0 ||
            field_copy(line, "wn", wn_h, sizeof wn_h) != 0 ||
            field_copy(line, "wrapped", wrapped_h, sizeof wrapped_h) != 0) {
            snprintf(resp, sizeof resp, "ERR bad-args\n");
            reply_send(cfd, resp);
            return;
        }
        char msg[2048];
        if (arcum_unlock_message(msg, sizeof msg, meas, nonce_h, eph_h, wn_h, wrapped_h) != 0) {
            halt_now(cfd, "bad-args");
        }
        uint8_t sig[64];
        uint8_t hdr[ARCUM_HEADER_SIZE];
        if (arcum_hex_decode_exact(sig_h, sig, 64) != 0 || volume_read_header(g_volume, hdr) != AR_OK) {
            halt_now(cfd, "bad-signature");
        }
        uint8_t ed_pub[32];
        memcpy(ed_pub, hdr + ARCUM_OFF_OWNER_ED, 32);
        arcum_cleanse(hdr, sizeof hdr);
        if (arcum_ed25519_verify(ed_pub, (uint8_t *)msg, strlen(msg), sig) != 0) {
            arcum_cleanse(sig, sizeof sig);
            halt_now(cfd, "bad-signature");
        }
        uint8_t nonce[32], eph[32], wn[12], wrapped[48];
        if (arcum_hex_decode_exact(nonce_h, nonce, 32) != 0 ||
            arcum_hex_decode_exact(eph_h, eph, 32) != 0 ||
            arcum_hex_decode_exact(wn_h, wn, 12) != 0 ||
            arcum_hex_decode_exact(wrapped_h, wrapped, 48) != 0) {
            halt_now(cfd, "bad-args");
        }
        int seen = nonce_seen(nonce);
        if (seen < 0) halt_now(cfd, "nonce-store");
        if (seen) {
            arcum_cleanse(nonce, sizeof nonce);
            snprintf(resp, sizeof resp, "ERR replay\n");
            reply_send(cfd, resp);
            return;
        }
        if (g_key_held) {
            snprintf(resp, sizeof resp, "ERR already-held\n");
            reply_send(cfd, resp);
            return;
        }
        uint8_t shared[32], key[32];
        if (arcum_x25519_shared(g_secret + 32, eph, shared) != 0 ||
            arcum_hkdf_sha256(key, shared, 32, wn, 12, "arcum-zero-session-wrap-v1") != 0 ||
            arcum_aead_decrypt(key, wn, (const uint8_t *)"ARCZ-SESSION-v1", 15, wrapped, 32, wrapped + 32,
                               g_secret) != 0) {
            arcum_cleanse(shared, sizeof shared);
            arcum_cleanse(key, sizeof key);
            halt_now(cfd, "unwrap");
        }
        arcum_cleanse(shared, sizeof shared);
        arcum_cleanse(key, sizeof key);
        explicit_bzero(g_secret + 32, 32);
        int nonce_claimed = nonce_claim(nonce);
        if (nonce_claimed < 0) halt_now(cfd, "nonce-store");
        if (nonce_claimed > 0) {
            /* This request decrypted a valid owner wrapper, but another
             * claimant already durably consumed the nonce. Wipe only the
             * provisional DEK; keep the authenticated channel alive. */
            explicit_bzero(g_secret, 32);
            arcum_cleanse(nonce, sizeof nonce);
            arcum_cleanse(wrapped, sizeof wrapped);
            arcum_cleanse(msg, sizeof msg);
            snprintf(resp, sizeof resp, "ERR replay\n");
            reply_send(cfd, resp);
            return;
        }
#ifdef ARCUM_TEST_HOOKS
        e2e_crash_after_nonce_claim_if_enabled();
#endif
        g_key_held = 1;
        g_secret[64] = 1;
        write_state("KEY_HELD");
#ifdef ARCUM_TEST_HOOKS
        e2e_crash_after_key_state_if_enabled();
#endif
        snprintf(resp, sizeof resp, "OK state=KEY_HELD\n");
        reply_send(cfd, resp);
        arcum_cleanse(nonce, sizeof nonce);
        arcum_cleanse(wrapped, sizeof wrapped);
        arcum_cleanse(msg, sizeof msg);
        return;
    }
    if (strcmp(cmd, "LOCK") == 0) {
        if (!authenticated) {
            snprintf(resp, sizeof resp, "ERR owner-channel-required\n");
            reply_send(cfd, resp);
            return;
        }
        /* The production loop sends the receipt only after wiping the DEK. */
        g_lock_requested = 1;
        return;
    }
    if (strcmp(cmd, "PUT") == 0 || strcmp(cmd, "GET") == 0) {
        if (!g_key_held) {
            snprintf(resp, sizeof resp, "ERR locked\n");
            reply_send(cfd, resp);
            return;
        }
        char name[64];
        if (field_copy(line, "name", name, sizeof name) != 0) {
            snprintf(resp, sizeof resp, "ERR bad-args\n");
            reply_send(cfd, resp);
            return;
        }
        if (strcmp(cmd, "PUT") == 0) {
            const char *pt_at = strstr(line, " pt=");
            if (!pt_at) {
                snprintf(resp, sizeof resp, "ERR bad-args\n");
                reply_send(cfd, resp);
                return;
            }
            const char *pt_h = pt_at + 4;
            size_t hexlen = strlen(pt_h);
            if (hexlen % 2 || hexlen / 2 > ARCUM_MAX_PLAIN) {
                snprintf(resp, sizeof resp, "ERR bad-args\n");
                reply_send(cfd, resp);
                return;
            }
            size_t pt_len = hexlen / 2;
            uint8_t *pt = malloc(pt_len ? pt_len : 1);
            if (!pt) halt_now(cfd, "oom");
            if (arcum_hex_decode_exact(pt_h, pt, pt_len) != 0) {
                arcum_cleanse(pt, pt_len ? pt_len : 1);
                free(pt);
                snprintf(resp, sizeof resp, "ERR bad-args\n");
                reply_send(cfd, resp);
                return;
            }
            int rc = volume_put(g_volume, g_secret, name, pt, pt_len);
            arcum_cleanse(pt, pt_len ? pt_len : 1);
            free(pt);
            if (rc == AR_INTEGRITY) halt_now(cfd, "integrity");
            if (rc != AR_OK) {
                snprintf(resp, sizeof resp, "ERR put %d\n", rc);
                reply_send(cfd, resp);
                return;
            }
            snprintf(resp, sizeof resp, "OK\n");
            reply_send(cfd, resp);
            return;
        }
        uint8_t *pt = NULL;
        size_t pt_len = 0;
        int rc = volume_get(g_volume, g_secret, name, &pt, &pt_len);
        if (rc == AR_INTEGRITY) halt_now(cfd, "integrity");
        if (rc == AR_NOTFOUND) {
            snprintf(resp, sizeof resp, "ERR notfound\n");
            reply_send(cfd, resp);
            return;
        }
        if (rc != AR_OK) {
            snprintf(resp, sizeof resp, "ERR get %d\n", rc);
            reply_send(cfd, resp);
            return;
        }
        /* The authenticated channel carries at most one 256-KiB frame.
         * Text-encoded GET responses double object size; refuse an
         * oversized single-frame response explicitly instead of sending
         * nothing and leaving the owner waiting for a timeout. Lab text
         * RPC retains the preexisting object-size behavior. */
        if (g_reply_channel && !arcum_rpc_get_single_frame_fits(pt_len)) {
            arcum_cleanse(pt, pt_len ? pt_len : 1);
            free(pt);
            reply_send(cfd, arcum_rpc_get_oversize_error());
            return;
        }
        char *get_reply = NULL;
        size_t wire_len = 0;
        if (arcum_rpc_encode_get_reply(pt, pt_len,
                                       &get_reply, &wire_len) != 0) {
            arcum_cleanse(pt, pt_len ? pt_len : 1);
            free(pt);
            halt_now(cfd, "oom");
        }
        arcum_cleanse(pt, pt_len ? pt_len : 1);
        free(pt);
        /* The only ordinary-memory plaintext-hex response copy exists
         * for the duration of the send. Clear even when send fails. */
        (void)reply_send(cfd, get_reply);
        arcum_cleanse(get_reply, wire_len + 1u);
        free(get_reply);
        return;
    }
    if (strcmp(cmd, "ZERO") == 0) {
        halt_now(cfd, "zero");
    }
#ifdef ARCUM_TEST_HOOKS
    if (strcmp(cmd, "HOLD") == 0) {
        uint8_t dig[32];
        if (arcum_sha256("arcum-hold-v1", 14, dig) != 0) halt_now(cfd, "hold");
        memcpy(g_secret + 128, dig, 16);
        explicit_bzero(dig, sizeof dig);
        snprintf(resp, sizeof resp, "OK hold\n");
        reply_send(cfd, resp);
        return;
    }
    if (strcmp(cmd, "SYSCALL") == 0) {
        errno = 0;
        long r = syscall(__NR_ptrace, 0, 0, 0, 0);
        int e = errno;
        snprintf(resp, sizeof resp, "OK ret=%ld errno=%d\n", r, e);
        reply_send(cfd, resp);
        return;
    }
    if (strcmp(cmd, "PRCTL") == 0) {
        errno = 0;
        long r = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
        int e = errno;
        snprintf(resp, sizeof resp, "OK ret=%ld errno=%d\n", r, e);
        reply_send(cfd, resp);
        return;
    }
#endif
    snprintf(resp, sizeof resp, "ERR unsupported\n");
    reply_send(cfd, resp);
}

#ifdef ARCUM_TEST_HOOKS
static void handle_authenticated_status_test(int cfd) {
    /* Test-only: the DEK and object GET/PUT/UNLOCK stay inaccessible. */
    guard_inputs(cfd);
    uint8_t hdr[ARCUM_HEADER_SIZE];
    if (volume_read_header(g_volume, hdr) != AR_OK) return;
    uint8_t owner[32];
    memcpy(owner, hdr + ARCUM_OFF_OWNER_ED, sizeof owner);
    arcum_cleanse(hdr, sizeof hdr);
    char measurement[65];
    if (measurement_hex(measurement) != 0) return;
    struct arcum_channel channel = {0};
    int ok = arcum_handshake_broker(
        cfd, (const uint8_t *)g_auth_identity.private_page,
        g_auth_identity.public_key, owner, measurement, &channel) == 0;
    uint8_t command[32] = {0};
    size_t n = 0;
    if (ok)
        ok = arcum_channel_socket_recv(cfd, &channel, command,
                                       sizeof command, &n) == 0 &&
             n == sizeof "STATUS" - 1 && memcmp(command, "STATUS", n) == 0;
    if (ok) {
        char reply[192];
        int k = snprintf(reply, sizeof reply,
                         "OK profile=lab authenticated=test-only measurement=%s",
                         measurement);
        if (k > 0 && (size_t)k < sizeof reply)
            arcum_channel_socket_send(cfd, &channel,
                                      (const uint8_t *)reply, (size_t)k);
        arcum_cleanse(reply, sizeof reply);
    }
    arcum_cleanse(command, sizeof command);
    arcum_cleanse(owner, sizeof owner);
    arcum_channel_clear(&channel);
}
#endif


static int broker_enroll_measured_exec(int fd, void *context) {
    (void)context;
    return arcum_seal_add_measured_exec_fd(fd);
}

static int log_supervisor_group_revoke(uint64_t generation,
                                         uint64_t lease_expires_ns,
                                         int immediate,
                                         const char *reason) {
    if (!g_sealed) return 0;
    struct arcum_seal_reap_result result;
    fprintf(stderr,
            "arcum-broker: protected-group revoke begin reason=%s immediate=%d generation=%llu\n",
            reason ? reason : "unknown", immediate,
            (unsigned long long)generation);
    fflush(stderr);
    int rc = immediate
        ? arcum_seal_revoke_group_now(generation, &result)
        : arcum_seal_reap_expired_group(generation, lease_expires_ns, &result);
    if (rc != 0) {
        int saved = errno;
        fprintf(stderr,
                "arcum-broker: CRITICAL protected-group revoke failed reason=%s generation=%llu: %s\n",
                reason ? reason : "unknown",
                (unsigned long long)generation, strerror(saved));
        fflush(stderr);
        /* A broker that cannot prove group revocation must never accept a
         * fresh owner channel or continue a partially revoked generation. */
        halt_now(-1, "protected-group-revoke-failed");
    }
    fprintf(stderr,
            "arcum-broker: protected-group revoke reason=%s matched=%llu signaled=%llu failed=%llu self=%llu\n",
            reason ? reason : "unknown",
            (unsigned long long)result.matched,
            (unsigned long long)result.signaled,
            (unsigned long long)result.failed,
            (unsigned long long)result.self_member);
    return result.self_member ? 1 : 0;
}


/* Read and advance the durable broker-session journal before attaching BPF.
 * An interrupted PREPARING/ARMING/ARMED record cannot be discarded during
 * startup: a fresh channel-bound owner lease must close it before a new
 * generation is started or any supervisor is promoted. */
static int production_recovery_prepare(void) {
    struct arcum_seal_recovery_status status;
    if (arcum_seal_recovery_read(g_runtime, &status) != 0) {
        fprintf(stderr, "arcum-broker: recovery journal invalid or unsafe: %s\n",
                strerror(errno));
        return -1;
    }
    if (status.generation == UINT64_MAX) {
        errno = EOVERFLOW;
        return -1;
    }
    g_recovery_previous_generation = status.generation;
    g_recovery_generation = status.generation + 1;
    g_recovery_owner_proof_required = 0;
    switch (status.state) {
    case ARCUM_RECOVERY_IDLE:
    case ARCUM_RECOVERY_RECOVERED:
        if (arcum_seal_recovery_begin(g_runtime, g_recovery_generation) != 0) {
            fprintf(stderr, "arcum-broker: cannot begin recovery generation %llu: %s\n",
                    (unsigned long long)g_recovery_generation, strerror(errno));
            return -1;
        }
        break;
    case ARCUM_RECOVERY_PREPARING:
    case ARCUM_RECOVERY_ARMING:
    case ARCUM_RECOVERY_ARMED:
    case ARCUM_RECOVERY_GUARDIAN_LOST:
        g_recovery_owner_proof_required = 1;
        fprintf(stderr,
                "arcum-broker: interrupted recovery state=%u generation=%llu; fresh owner proof required for generation=%llu\n",
                status.state, (unsigned long long)status.generation,
                (unsigned long long)g_recovery_generation);
        break;
    default:
        errno = EBADMSG;
        return -1;
    }
    /* The lease verifier's in-process replay window starts from the last
     * durable generation. This prevents an older owner lease being accepted
     * merely because the broker process restarted. */
    if (arcum_supervisor_authority_restore_generation(
            &g_supervisor_authority, status.generation) != 0)
        arcum_die("cannot authenticate restored supervisor generation floor: %s",
                  strerror(errno));
    fprintf(stderr,
            "arcum-broker: recovery journal state=%u generation=%llu sequence=%llu; session generation=%llu%s\n",
            status.state, (unsigned long long)status.generation,
            (unsigned long long)status.sequence,
            (unsigned long long)g_recovery_generation,
            g_recovery_owner_proof_required ? " owner-proof-required" : "");
    return 0;
}


#define BROKER_GUARDIAN_WIRE_MAGIC UINT32_C(0x5a475731)
#define BROKER_GUARDIAN_FD_COUNT 8U

struct broker_guardian_wire {
    uint32_t magic;
    uint32_t status;
    uint64_t pid_tgid;
    uint64_t generation;
    uint64_t lease_expires_ns;
};

static int g_guardian_pair_ready;
static int g_guardian_primary_pidfd = -1;
static int g_guardian_standby_pidfd = -1;
static int g_guardian_pair_starting;

static int broker_guardian_send_fds(int sock,
                                    const struct broker_guardian_wire *wire,
                                    const int *fds, size_t count) {
    char control[CMSG_SPACE(sizeof(int) * BROKER_GUARDIAN_FD_COUNT)];
    struct iovec iov = {.iov_base = (void *)wire, .iov_len = sizeof *wire};
    struct msghdr msg;
    if (!wire || !fds || count != BROKER_GUARDIAN_FD_COUNT) {
        errno = EINVAL;
        return -1;
    }
    memset(&msg, 0, sizeof msg);
    memset(control, 0, sizeof control);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = CMSG_SPACE(sizeof(int) * count);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg) {
        errno = EINVAL;
        return -1;
    }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * count);
    memcpy(CMSG_DATA(cmsg), fds, sizeof(int) * count);
    ssize_t n;
    do { n = sendmsg(sock, &msg, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof *wire ? 0 : -1;
}

static int broker_guardian_recv_fds(int sock,
                                    struct broker_guardian_wire *wire,
                                    int fds[BROKER_GUARDIAN_FD_COUNT]) {
    char control[CMSG_SPACE(sizeof(int) * BROKER_GUARDIAN_FD_COUNT)];
    struct iovec iov = {.iov_base = wire, .iov_len = sizeof *wire};
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    memset(control, 0, sizeof control);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    ssize_t n;
    do { n = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC); }
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof *wire ||
        (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        wire->magic != BROKER_GUARDIAN_WIRE_MAGIC) {
        errno = EPROTO;
        return -1;
    }
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET ||
        cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len != CMSG_LEN(sizeof(int) * BROKER_GUARDIAN_FD_COUNT)) {
        errno = EPROTO;
        return -1;
    }
    memcpy(fds, CMSG_DATA(cmsg), sizeof(int) * BROKER_GUARDIAN_FD_COUNT);
    return 0;
}

static int broker_guardian_send_ready(int sock, uint64_t identity) {
    struct broker_guardian_wire ready = {
        .magic = BROKER_GUARDIAN_WIRE_MAGIC,
        .pid_tgid = identity,
    };
    ssize_t n;
    do { n = send(sock, &ready, sizeof ready, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof ready ? 0 : -1;
}

/* Child-only unmapping of inherited broker secret pages. These are MAP_SHARED
 * secretmem pages: never cleanse them in a fork child, because that would erase
 * the parent's still-live keys. Unmapping affects only this child's address
 * space. The same helper is used by Guardian exec children and test workload
 * children that deliberately remain alive without the broker's secrets. */
static int broker_drop_inherited_secret_mappings(void) {
    if (g_secret) {
        if (munmap(g_secret, g_secret_len) != 0) return -1;
        g_secret = NULL;
    }
    if (g_broker_id.private_page && g_broker_id.page_len) {
        if (munmap(g_broker_id.private_page,
                   g_broker_id.page_len) != 0)
            return -1;
        g_broker_id.private_page = NULL;
        g_broker_id.page_len = 0;
    }
#ifdef ARCUM_TEST_HOOKS
    if (g_auth_identity.private_page && g_auth_identity.page_len) {
        if (munmap(g_auth_identity.private_page,
                   g_auth_identity.page_len) != 0)
            return -1;
        g_auth_identity.private_page = NULL;
        g_auth_identity.page_len = 0;
    }
#endif
    return 0;
}

/* Same executable, distinct exec entrypoint. The child closes every inherited
 * descriptor except its one authenticated broker-control socket. */
static pid_t broker_guardian_launch(int *socket_out, uint64_t *identity_out) {
    int sockets[2] = {-1, -1};
    if (!socket_out || !identity_out ||
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) != 0)
        return -1;
    struct timeval timeout = {.tv_sec = 10, .tv_usec = 0};
    (void)setsockopt(sockets[0], SOL_SOCKET, SO_RCVTIMEO,
                     &timeout, sizeof timeout);
    (void)setsockopt(sockets[1], SOL_SOCKET, SO_RCVTIMEO,
                     &timeout, sizeof timeout);
    pid_t child = fork();
    if (child < 0) {
        int saved = errno;
        close(sockets[0]);
        close(sockets[1]);
        errno = saved;
        return -1;
    }
    if (child == 0) {
        close(sockets[0]);
        if (broker_drop_inherited_secret_mappings() != 0) _exit(125);
        if (sockets[1] != 3) {
            if (dup3(sockets[1], 3, 0) < 0) _exit(121);
            close(sockets[1]);
        } else {
            int flags = fcntl(3, F_GETFD);
            if (flags < 0 || fcntl(3, F_SETFD, flags & ~FD_CLOEXEC) < 0)
                _exit(122);
        }
        if (syscall(SYS_close_range, 4u, UINT_MAX, 0u) != 0)
            _exit(123);
        execl("/proc/self/exe", "arcum-broker", "--guardian-worker", (char *)NULL);
        _exit(124);
    }
    close(sockets[1]);
    struct broker_guardian_wire ready;
    ssize_t n;
    do { n = recv(sockets[0], &ready, sizeof ready, 0); }
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof ready ||
        ready.magic != BROKER_GUARDIAN_WIRE_MAGIC ||
        ready.status != 0 || ready.pid_tgid == 0 ||
        (pid_t)(uint32_t)(ready.pid_tgid >> 32) != child ||
        (pid_t)(uint32_t)ready.pid_tgid != child) {
        int saved = n < 0 ? errno : EPROTO;
        close(sockets[0]);
        (void)kill(child, SIGKILL);
        (void)waitpid(child, NULL, 0);
        errno = saved;
        return -1;
    }
    *socket_out = sockets[0];
    *identity_out = ready.pid_tgid;
    return child;
}

static int broker_guardian_worker_main(void) {
    const int sock = 3;
    int fds[BROKER_GUARDIAN_FD_COUNT];
    for (size_t i = 0; i < BROKER_GUARDIAN_FD_COUNT; i++) fds[i] = -1;
    if (arcum_seal_guardian_prepare() != 0 ||
        arcum_seccomp_deny_dangerous() != 0) {
        fprintf(stderr, "arcum-guardian: confinement setup failed: %s\n",
                strerror(errno));
        return 91;
    }
    uint64_t identity = ((uint64_t)(uint32_t)getpid() << 32) |
                        (uint32_t)syscall(SYS_gettid);
    if (broker_guardian_send_ready(sock, identity) != 0) {
        fprintf(stderr, "arcum-guardian: READY failed: %s\n", strerror(errno));
        return 92;
    }
    struct broker_guardian_wire handoff;
    if (broker_guardian_recv_fds(sock, &handoff, fds) != 0 ||
        handoff.generation == 0 || handoff.lease_expires_ns == 0) {
        fprintf(stderr, "arcum-guardian: descriptor handoff failed: %s\n",
                strerror(errno));
        return 93;
    }
    if (arcum_seal_guardian_attach(fds[1], fds[2], fds[3], fds[4], fds[5],
                                   handoff.generation,
                                   handoff.lease_expires_ns) != 0) {
        fprintf(stderr, "arcum-guardian: descriptor validation failed: %s\n",
                strerror(errno));
        return 94;
    }
    char ack = 'A';
    ssize_t n;
    do { n = send(sock, &ack, 1, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    if (n != 1) return 95;
    char mode = 0;
    do { n = recv(sock, &mode, 1, 0); }
    while (n < 0 && errno == EINTR);
    if (n != 1 || (mode != 'P' && mode != 'S'
#ifdef ARCUM_TEST_HOOKS
                   && !(mode == 'X' && e2e_dual_guardian_loss_enabled())
#endif
                   )) return 96;

    /* Enter the same mandatory AppArmor profile used by the broker after
     * successful attachment; the pre-opened descriptors are the worker's
     * entire post-arm authority surface. */
    if (!arcum_apparmor_available() ||
        arcum_apparmor_apply("arcum-broker") != 0) {
        fprintf(stderr, "arcum-guardian: AppArmor transition failed\n");
        return 97;
    }
#ifdef ARCUM_TEST_HOOKS
    if (mode == 'X' && e2e_dual_guardian_loss_enabled()) {
        /* Test-only autonomous Guardian crash after ARM. The delay lets the
         * owner complete an authenticated round-trip and hold the channel;
         * the broker must then notice both pidfds and run its own reaper. */
        fprintf(stderr, "arcum-guardian: test-only dual-loss self-exit armed\n");
        fflush(stderr);
        struct timespec delay = {.tv_sec = 12, .tv_nsec = 0};
        while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {}
        _exit(0);
    }
#endif
    struct arcum_seal_reap_result result;
    memset(&result, 0, sizeof result);
    int rc = mode == 'S'
        ? arcum_seal_guardian_monitor_standby(fds[6], fds[7], &result)
        : arcum_seal_guardian_monitor(fds[0], &result);
    if (rc != 0 || result.failed != 0 ||
        result.matched != result.signaled) {
        fprintf(stderr,
                "arcum-guardian: reaper failed mode=%c rc=%d matched=%llu signaled=%llu failed=%llu errno=%d\n",
                mode, rc, (unsigned long long)result.matched,
                (unsigned long long)result.signaled,
                (unsigned long long)result.failed, errno);
        return 98;
    }
    if (mode == 'P') {
        char completed = 'D';
        do { n = write(fds[7], &completed, 1); }
        while (n < 0 && errno == EINTR);
        if (n != 1) {
            fprintf(stderr, "arcum-guardian: completion handoff failed\n");
            return 99;
        }
    }
    fprintf(stderr, "arcum-guardian: worker exit mode=%c matched=%llu signaled=%llu failed=0\n",
            mode, (unsigned long long)result.matched,
            (unsigned long long)result.signaled);
    for (size_t i = 0; i < BROKER_GUARDIAN_FD_COUNT; i++) close(fds[i]);
    close(sock);
    return 0;
}

static int production_guardian_pair_start(void) {
    if (g_guardian_pair_ready) return 0;
    if (g_guardian_pair_starting) {
        errno = EBUSY;
        return -1;
    }
    g_guardian_pair_starting = 1;
    int primary_sock = -1, standby_sock = -1;
    int primary_pidfd = -1, standby_pidfd = -1, owner_pidfd = -1;
    int peer[2] = {-1, -1};
    int reaper_fds[5] = {-1, -1, -1, -1, -1};
    pid_t primary = -1, standby = -1;
    int rc = -1;
    uint64_t primary_identity = 0, standby_identity = 0;
    primary = broker_guardian_launch(&primary_sock, &primary_identity);
    standby = broker_guardian_launch(&standby_sock, &standby_identity);
    if (primary < 0 || standby < 0) goto out;
    primary_pidfd = (int)syscall(SYS_pidfd_open, primary, 0);
    standby_pidfd = (int)syscall(SYS_pidfd_open, standby, 0);
    if (primary_pidfd < 0 || standby_pidfd < 0 ||
        arcum_seal_register_guardian_pidfd_slot(primary_pidfd,
                                                 primary_identity, 1) != 0 ||
        arcum_seal_register_guardian_pidfd_slot(standby_pidfd,
                                                 standby_identity, 2) != 0)
        goto out;
    owner_pidfd = arcum_seal_guardian_export_owner_pidfd();
    if (owner_pidfd < 0 || arcum_seal_guardian_export_fds(reaper_fds) != 0 ||
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, peer) != 0)
        goto out;
    struct broker_guardian_wire handoff = {
        .magic = BROKER_GUARDIAN_WIRE_MAGIC,
        .generation = g_recovery_generation,
        .lease_expires_ns = g_supervisor_authority.current.expires_at_ns,
    };
    int primary_fds[BROKER_GUARDIAN_FD_COUNT] = {
        owner_pidfd, reaper_fds[0], reaper_fds[1], reaper_fds[2],
        reaper_fds[3], reaper_fds[4], standby_pidfd, peer[0]
    };
    int standby_fds[BROKER_GUARDIAN_FD_COUNT] = {
        owner_pidfd, reaper_fds[0], reaper_fds[1], reaper_fds[2],
        reaper_fds[3], reaper_fds[4], primary_pidfd, peer[1]
    };
    if (broker_guardian_send_fds(primary_sock, &handoff, primary_fds,
                                  BROKER_GUARDIAN_FD_COUNT) != 0 ||
        broker_guardian_send_fds(standby_sock, &handoff, standby_fds,
                                  BROKER_GUARDIAN_FD_COUNT) != 0)
        goto out;
    for (size_t i = 0; i < 5; i++) { close(reaper_fds[i]); reaper_fds[i] = -1; }
    close(owner_pidfd); owner_pidfd = -1;
    close(peer[0]); peer[0] = -1;
    close(peer[1]); peer[1] = -1;
    char primary_ack = 0, standby_ack = 0;
    ssize_t n;
    do { n = recv(primary_sock, &primary_ack, 1, 0); }
    while (n < 0 && errno == EINTR);
    if (n != 1 || primary_ack != 'A') goto out;
    do { n = recv(standby_sock, &standby_ack, 1, 0); }
    while (n < 0 && errno == EINTR);
    if (n != 1 || standby_ack != 'A') goto out;
    char standby_mode = 'S', primary_mode = 'P';
#ifdef ARCUM_TEST_HOOKS
    if (e2e_dual_guardian_loss_enabled())
        standby_mode = primary_mode = 'X';
#endif
    do { n = send(standby_sock, &standby_mode, 1, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    if (n != 1) goto out;
    do { n = send(primary_sock, &primary_mode, 1, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    if (n != 1) goto out;
    /* Keep broker-owned pidfd references only after both Guardian workers
     * have attached and accepted their monitor modes. The workers receive
     * separate SCM_RIGHTS copies. */
    g_guardian_primary_pidfd = primary_pidfd;
    primary_pidfd = -1;
    g_guardian_standby_pidfd = standby_pidfd;
    standby_pidfd = -1;
    g_guardian_pair_ready = 1;
    rc = 0;
    fprintf(stderr, "arcum-broker: two Guardians registered and attached before ARM generation=%llu\n",
            (unsigned long long)g_recovery_generation);
out:
    if (primary_sock >= 0) close(primary_sock);
    if (standby_sock >= 0) close(standby_sock);
    if (primary_pidfd >= 0) close(primary_pidfd);
    if (standby_pidfd >= 0) close(standby_pidfd);
    if (owner_pidfd >= 0) close(owner_pidfd);
    for (size_t i = 0; i < 5; i++) if (reaper_fds[i] >= 0) close(reaper_fds[i]);
    if (peer[0] >= 0) close(peer[0]);
    if (peer[1] >= 0) close(peer[1]);
    if (rc != 0) {
        if (primary > 0) { (void)kill(primary, SIGKILL); (void)waitpid(primary, NULL, 0); }
        if (standby > 0) { (void)kill(standby, SIGKILL); (void)waitpid(standby, NULL, 0); }
    }
    g_guardian_pair_starting = 0;
    return rc;
}

/* Seal only after the remote owner has signed a session-bound supervisor
 * lease. The local BPF task record is pending until this transition succeeds. */
static int production_arm_after_owner_lease(int cfd, struct arcum_channel *ch) {
    if (!ch || !ch->initialized || !ch->supervisor_lease_verified ||
        ch->supervisor_pid_tgid == 0 || ch->supervisor_generation == 0 ||
        arcum_supervisor_lease_check(&g_supervisor_authority,
            ch->supervisor_pid_tgid, ch->supervisor_generation) != 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    if (g_sealed) {
        if (ch->supervisor_pid_tgid != g_supervisor_subject_pid_tgid) {
            errno = EPERM;
            return -1;
        }
        return 0;
    }
    if (ch->supervisor_generation != g_recovery_generation) {
        errno = EKEYREJECTED;
        fprintf(stderr, "arcum-broker: owner lease generation %llu does not match recovery generation %llu\n",
                (unsigned long long)ch->supervisor_generation,
                (unsigned long long)g_recovery_generation);
        return -1;
    }
    if (g_recovery_owner_proof_required) {
        struct arcum_supervisor_lease_capability recovery_capability = {{0}};
        int capability_issued = arcum_supervisor_lease_capability_issue(
            &g_supervisor_authority, ch->supervisor_pid_tgid,
            ch->supervisor_generation, &recovery_capability);
        int recovery_completed = capability_issued == 0 ?
            arcum_seal_recovery_complete(g_runtime,
                g_recovery_previous_generation, &g_supervisor_authority,
                ch->supervisor_pid_tgid, &recovery_capability) : -1;
        arcum_supervisor_lease_capability_clear(&recovery_capability);
        if (capability_issued != 0 || recovery_completed != 0) {
            fprintf(stderr, "arcum-broker: owner proof capability could not close interrupted recovery generation %llu: %s\n",
                    (unsigned long long)g_recovery_previous_generation,
                    strerror(errno));
            return -1;
        }
        g_recovery_owner_proof_required = 0;
        if (arcum_seal_recovery_begin(g_runtime, g_recovery_generation) != 0) {
            fprintf(stderr, "arcum-broker: cannot begin recovered session generation %llu: %s\n",
                    (unsigned long long)g_recovery_generation, strerror(errno));
            return -1;
        }
        fprintf(stderr, "arcum-broker: owner proof accepted; interrupted generation %llu closed, next generation %llu prepared\n",
                (unsigned long long)g_recovery_previous_generation,
                (unsigned long long)g_recovery_generation);
    }
    if (arcum_seal_recovery_mark_arming(g_runtime,
            g_recovery_generation) != 0) {
        fprintf(stderr, "arcum-broker: recovery journal ARMING transition failed: %s\n",
                strerror(errno));
        return -1;
    }
    if (arcum_seal_authorize_supervisor(ch->supervisor_pid_tgid,
            ch->supervisor_generation,
            g_supervisor_authority.current.expires_at_ns,
            ch->supervisor_lease_digest) != 0) {
        fprintf(stderr, "arcum-broker: owner lease did not authorize TASK_STORAGE supervisor: %s\n",
                strerror(errno));
        return -1;
    }
    if (production_guardian_pair_start() != 0) {
        arcum_die("production Guardian pair startup/registration failed closed: %s",
                  strerror(errno));
    }
    /* The policy was parsed at production startup before BPF links were
     * attached. Apply the already-loaded enforcing profile only after the
     * owner-signed lease has promoted TASK_STORAGE and BPF arm succeeds. */
    if (arcum_seal_arm() != 0) {
        fprintf(stderr, "arcum-broker: BPF seal arm failed after owner lease: %s\n",
                strerror(errno));
        return -1;
    }
    if (!arcum_apparmor_available() ||
        arcum_apparmor_apply("arcum-broker") != 0) {
        fprintf(stderr, "arcum-broker: AppArmor enforcing transition failed after BPF arm\n");
        return -1;
    }
    if (arcum_landlock_restrict(g_runtime, g_volume, g_policy) != 0) {
        fprintf(stderr, "arcum-broker: landlock restriction failed: %s\n",
                strerror(errno));
        return -1;
    }
    if (arcum_seccomp_deny_dangerous() != 0) {
        fprintf(stderr, "arcum-broker: seccomp install failed: %s\n",
                strerror(errno));
        return -1;
    }
    if (arcum_seal_recovery_mark_armed(g_runtime,
            g_recovery_generation) != 0) {
        fprintf(stderr, "arcum-broker: recovery journal ARMED transition failed: %s\n",
                strerror(errno));
        return -1;
    }
    /* The append path fsyncs the journal and its parent when first created.
     * Re-open and validate the durable chain before reporting the session
     * armed; a write success alone is not a sufficient recovery checkpoint. */
    struct arcum_seal_recovery_status armed_status;
    if (arcum_seal_recovery_read(g_runtime, &armed_status) != 0) {
        fprintf(stderr, "arcum-broker: recovery journal ARMED readback I/O/validation failed: %s\n",
                strerror(errno));
        return -1;
    }
    if (armed_status.state != ARCUM_RECOVERY_ARMED ||
        armed_status.generation != g_recovery_generation ||
        armed_status.sequence == 0) {
        errno = EKEYREJECTED;
        fprintf(stderr, "arcum-broker: recovery journal ARMED readback mismatch: %s\n",
                strerror(errno));
        return -1;
    }
    fprintf(stderr,
            "arcum-broker: recovery journal ARMED generation=%llu sequence=%llu readback=verified\n",
            (unsigned long long)armed_status.generation,
            (unsigned long long)armed_status.sequence);
    g_supervisor_subject_pid_tgid = ch->supervisor_pid_tgid;
    g_sealed = 1;
    g_seccomp = 1;
    write_state("GATED");
    fprintf(stderr,
            "arcum-broker: owner lease accepted pid_tgid=%llu generation=%llu; BPF/AppArmor/Landlock/seccomp armed\n",
            (unsigned long long)ch->supervisor_pid_tgid,
            (unsigned long long)ch->supervisor_generation);
    (void)cfd;
    return 0;
}

/* One accepted production connection. Plaintext is a fixed refusal.
 * Magic 'A' continues into the pinned handshake, then one or more
 * encrypted commands on the same socket (SESSION then UNLOCK). */
static void serve_production(int cfd) {
    struct timeval timeout = {.tv_sec = 5, .tv_usec = 0};
    if (setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) != 0 ||
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) != 0)
        return;
    unsigned char first = 0;
    ssize_t peek;
    do {
        peek = recv(cfd, &first, 1, MSG_PEEK);
    } while (peek < 0 && errno == EINTR);
    if (peek != 1 || first != 'A') {
        char junk[128];
        do {
            peek = recv(cfd, junk, sizeof junk, 0);
        } while (peek < 0 && errno == EINTR);
        reply_send(cfd, "ERR owner-channel-required\n");
        return;
    }
    if (!g_broker_id.private_page || !g_secret) return;
    uint8_t hdr[ARCUM_HEADER_SIZE];
    if (volume_read_header(g_volume, hdr) != AR_OK) return;
    uint8_t owner[32];
    memcpy(owner, hdr + ARCUM_OFF_OWNER_ED, 32);
    arcum_cleanse(hdr, sizeof hdr);
    char measurement[65];
    if (measurement_hex(measurement) != 0) {
        arcum_cleanse(owner, sizeof owner);
        return;
    }
    struct arcum_channel *ch = (struct arcum_channel *)(
        g_secret + ARCUM_SECRET_CHANNEL_OFFSET);
    if (g_supervisor_authority.highest_generation == UINT64_MAX) {
        arcum_cleanse(owner, sizeof owner);
        return;
    }
    uint64_t next_generation = g_supervisor_authority.highest_generation + 1;
    if (arcum_handshake_broker_lease(cfd,
            (const uint8_t *)g_broker_id.private_page,
            g_broker_id.public_key, owner, measurement,
            &g_supervisor_authority, next_generation, ch) != 0) {
        int handshake_errno = errno;
        fprintf(stderr,
                "arcum-broker: pre-auth owner handshake failed errno=%d\n",
                handshake_errno);
        fflush(stderr);
        arcum_channel_clear(ch);
        arcum_cleanse(owner, sizeof owner);
        errno = handshake_errno;
        return;
    }
    arcum_cleanse(owner, sizeof owner);
    const uint64_t lease_subject = ch->supervisor_pid_tgid;
    const uint64_t lease_generation = ch->supervisor_generation;
    const uint64_t lease_expires_ns = g_supervisor_authority.current.expires_at_ns;
    if (expire_owner_key_lease_if_due() < 0)
        halt_now(cfd, "owner-key-lease-clock");
    if (production_arm_after_owner_lease(cfd, ch) != 0)
        halt_now(cfd, "owner-supervisor-lease-arm");
#ifdef ARCUM_TEST_HOOKS
    if (e2e_dual_guardian_loss_enabled()) {
        /* The broker is the authorized supervisor in this fixture. Create a
         * real protected descendant after ARM so the emergency fallback must
         * revoke both the workload and its supervisor, not just clear state. */
        pid_t workload = fork();
        if (workload < 0)
            halt_now(cfd, "e2e-protected-workload-fork");
        if (workload == 0) {
            if (broker_drop_inherited_secret_mappings() != 0) _exit(125);
            for (;;) pause();
            _exit(0);
        }
        fprintf(stderr, "ZH075_PROTECTED_WORKLOAD_PID=%d\n", (int)workload);
        fflush(stderr);
    }
#endif
    if (g_key_held && refresh_owner_key_lease(lease_generation) != 0)
        halt_now(cfd, "owner-key-lease-refresh");
    g_reply_channel = ch;
    int session_locked = 0;
    const char *revoke_reason = "channel-close";
    /* Channel frames support up to ARCUM_CHANNEL_MAX_PLAIN. An 8-KiB
     * stack array silently capped production PUTs to about 4 KiB of
     * hex-decoded data. Allocate the defined maximum once and wipe it
     * even on malformed/failed receive, rather than retaining secret
     * object hex in an ordinary stack frame. +1 is for the local NUL. */
    const size_t cmd_cap = ARCUM_CHANNEL_MAX_PLAIN + 1u;
    char *cmd = malloc(cmd_cap);
    if (!cmd) halt_now(cfd, "oom");
    for (;;) {
        size_t n = 0;
        if (!ch->initialized ||
            arcum_supervisor_lease_check(&g_supervisor_authority,
                lease_subject, lease_generation) != 0) {
            log_supervisor_group_revoke(lease_generation, lease_expires_ns,
                                        0, "lease-expired-before-receive");
            halt_now(cfd, "owner-supervisor-lease-expired");
        }
        if (arcum_channel_socket_recv_until_guardians(cfd, ch,
                    (uint8_t *)cmd, ARCUM_CHANNEL_MAX_PLAIN, &n,
                    lease_expires_ns, &g_guardian_primary_pidfd,
                    &g_guardian_standby_pidfd) != 0) {
            if (errno == EOWNERDEAD) {
                revoke_reason = "both-guardians-lost";
                fprintf(stderr,
                        "arcum-broker: both Guardian pidfds exited; activating broker owner-thread emergency reaper\n");
                fflush(stderr);
                if (arcum_seal_recovery_guardians_lost(g_runtime,
                        g_recovery_generation, 1) != 0) {
                    fprintf(stderr,
                            "arcum-broker: durable dual-Guardian-loss record failed: %s\n",
                            strerror(errno));
                    halt_now(cfd, "guardian-loss-journal-failed");
                }
                struct arcum_seal_recovery_status lost_status;
                if (arcum_seal_recovery_read(g_runtime, &lost_status) != 0 ||
                    lost_status.state != ARCUM_RECOVERY_GUARDIAN_LOST ||
                    lost_status.generation != g_recovery_generation ||
                    lost_status.sequence == 0) {
                    halt_now(cfd, "guardian-loss-journal-readback");
                }
                fprintf(stderr,
                        "arcum-broker: durable Guardian-loss journal state=%u generation=%llu sequence=%llu readback=verified\n",
                        lost_status.state,
                        (unsigned long long)lost_status.generation,
                        (unsigned long long)lost_status.sequence);
                fflush(stderr);
            }
            if (arcum_supervisor_lease_check(&g_supervisor_authority,
                    lease_subject, lease_generation) != 0) {
                log_supervisor_group_revoke(lease_generation, lease_expires_ns,
                                            0, "lease-expired-during-receive");
                halt_now(cfd, "owner-supervisor-lease-expired");
            }
            break;
        }
        if (arcum_supervisor_lease_check(&g_supervisor_authority,
                lease_subject, lease_generation) != 0) {
            log_supervisor_group_revoke(lease_generation, lease_expires_ns,
                                        0, "lease-expired-after-receive");
            halt_now(cfd, "owner-supervisor-lease-expired");
        }
        if (n == 0 || n > ARCUM_CHANNEL_MAX_PLAIN || memchr(cmd, 0, n))
            break;
        cmd[n] = 0;
        if (expire_owner_key_lease_if_due() < 0)
            halt_now(cfd, "owner-key-lease-clock");
        handle(cfd, cmd, 1);
        if (g_lock_requested) {
            g_lock_requested = 0;
            session_locked = 1;
            if (arcum_owner_key_lease_revoke(&g_owner_key_lease,
                                             lease_generation) < 0)
                halt_now(cfd, "owner-key-lease-revoke");
            wipe_held_key_preserve_channel();
            write_state("GATED");
            fprintf(stderr,
                    "arcum-broker: owner-authenticated LOCK revoked the held data key\n");
#ifdef ARCUM_TEST_HOOKS
            if (e2e_wait_for_lock_pipeline_release() != 0) {
                fprintf(stderr,
                        "arcum-broker: CP086 pipeline test gate failed: %s\n",
                        strerror(errno));
                fflush(stderr);
                break;
            }
            if (e2e_wait_for_lock_receipt_disconnect() != 0) {
                fprintf(stderr,
                        "arcum-broker: CP084 receipt-disconnect test gate failed: %s\n",
                        strerror(errno));
                fflush(stderr);
                break; /* common session/group revoke still runs */
            }
#endif
            if (!ch->initialized ||
                reply_send(cfd, "OK state=GATED\n") != 0) {
                int receipt_errno = errno;
#ifdef ARCUM_TEST_HOOKS
                if (g_e2e_partial_receipt_injected)
                    fprintf(stderr,
                            "arcum-broker: LOCK GATED receipt delivery failed after partial frame; continuing revoke errno=%d\n",
                            receipt_errno);
                else if (g_e2e_peer_reset)
                    fprintf(stderr,
                            "arcum-broker: LOCK GATED receipt delivery failed after peer reset; continuing revoke errno=%d\n",
                            receipt_errno);
                else
#endif
                    fprintf(stderr,
                            "arcum-broker: LOCK GATED receipt delivery failed after peer disconnect; continuing revoke errno=%d\n",
                            receipt_errno);
                fflush(stderr);
                break;
            }
            fprintf(stderr,
                    "arcum-broker: LOCK GATED receipt delivered; channel closing\n");
            /* LOCK is also the owner-session revocation boundary. The GATED
             * receipt is the final frame on this channel: do not accept a
             * second command (including another UNLOCK) before peer close. */
            break;
        } else if (g_key_held &&
                   refresh_owner_key_lease(lease_generation) != 0) {
            halt_now(cfd, "owner-key-lease-refresh");
        }
        const int healthy = ch->initialized;
        arcum_cleanse(cmd, n + 1);
        if (!healthy) break;
    }
    arcum_cleanse(cmd, cmd_cap);
    free(cmd);
    g_reply_channel = NULL;
    arcum_channel_clear(ch);
    /* Channel authorization ends at socket close. Preserve highest_generation
     * so a later connection must present a fresh, strictly newer owner proof. */
    if (arcum_supervisor_lease_revoke(&g_supervisor_authority,
            lease_subject, lease_generation) != 0)
        halt_now(-1, "owner-session-revoke");
    /* LOCK's authenticated GATED receipt was the final channel frame.
     * Channel loss is also terminal: revoke matching supervisor TASK_STORAGE
     * lifecycle records, then SIGKILL matching enrolled group members before
     * the broker accepts no further commands from this session. */
    fprintf(stderr,
            "arcum-broker: owner session lease revoked on channel close generation=%llu\n",
            (unsigned long long)lease_generation);
    int broker_is_group_supervisor =
        log_supervisor_group_revoke(lease_generation, lease_expires_ns, 1,
                                    session_locked ? "owner-lock" : revoke_reason);
    if (strcmp(revoke_reason, "both-guardians-lost") == 0) {
        /* Both independent reapers are gone. The original owner thread has
         * just completed emergency group revoke; now retire the broker and
         * wipe its DEK/private identity instead of returning to accept(). */
        fprintf(stderr, "arcum-broker: dual-Guardian emergency revoke complete; halting broker\n");
        fflush(stderr);
        halt_now(-1, "both-guardians-lost-emergency-reaper-complete");
    }
    if (broker_is_group_supervisor) {
        if (session_locked) {
            /* LOCK has already revoked/wiped the held data key and delivered
             * the final GATED receipt. Retire only after the group audit. */
            fprintf(stderr, "arcum-broker: retiring self after LOCK group revoke\n");
            fflush(stderr);
            _exit(0);
        }
        /* On disconnect/expiry without LOCK, use the ordinary halt path so
         * the secret page is explicitly cleansed before process retirement. */
        halt_now(-1, "supervisor-channel-closed");
    }
}

static int daemon_main(void) {
    if (arcum_mkdir_p(g_runtime, 0700) != 0) arcum_die("mkdir runtime");
    if (g_supervise) {
        pid_t child = fork();
        if (child < 0) arcum_die("supervise fork: %s", strerror(errno));
        if (child > 0) return watcher_main(child);
    }
    if (arcum_crypto_init() != 0) return 1;
    struct arcum_probe probe;
    if (arcum_probe_run(&probe) != 0) arcum_die("probe failed");
    snprintf(g_canonical, sizeof g_canonical, "%s", probe.canonical);
    if (strcmp(g_profile, "production") == 0 && !probe.production_capable) {
#ifdef ARCUM_TEST_HOOKS
        if (g_e2e_production_test) {
            /* Do not waive any in-guest security primitive. Only nested
             * hypervisor/runtime packaging gates are bypassed. */
            if (!probe.secretmem_ok || !probe.bpf_lsm_ok ||
                !probe.apparmor || !probe.landlock_ok || !probe.btf) {
                fprintf(stderr,
                        "arcum: e2e production prerequisites missing: %s\n",
                        probe.block_reason);
                write_state("UNARMED");
                return 2;
            }
            fprintf(stderr,
                    "arcum: TEST-ONLY production e2e: bypassing nested KVM/Firecracker/jailer; secretmem, BPF LSM, BTF, AppArmor and Landlock verified\n");
        } else
#endif
        {
            fprintf(stderr, "arcum: production arm refused: %s\n", probe.block_reason);
            write_state("UNARMED");
            return 2;
        }
    }
    if (strcmp(g_profile, "production") == 0 &&
        !arcum_production_owner_channel_ready()) {
        fprintf(stderr, "arcum: production arm refused: owner-channel-required\n");
        write_state("UNARMED");
        return 2;
    }
    if (strcmp(g_profile, "production") != 0 && strcmp(g_profile, "lab") != 0) {
        arcum_die("profile must be lab or production");
    }
    if (strcmp(g_profile, "production") == 0 && !g_exec_manifest[0]) {
#ifdef ARCUM_TEST_HOOKS
        if (!g_e2e_production_test)
            arcum_die("production requires an owner-signed --exec-manifest");
        fprintf(stderr, "arcum-broker: TEST-ONLY measured-exec manifest bypass (initramfs has no fs-verity fixture)\n");
#else
        arcum_die("production requires an owner-signed --exec-manifest");
#endif
    }
    if (arcum_sha256_file(g_self, g_image) != 0) arcum_die("cannot hash executable");
    if (arcum_sha256_file(g_policy, g_policy_hash) != 0) arcum_die("cannot hash policy");
    if (volume_stable_hash(g_volume, g_stable) != AR_OK) arcum_die("cannot hash volume");

    int sfd = (int)syscall(__NR_memfd_secret, 0);
    if (sfd < 0) arcum_die("memfd_secret failed: %s", strerror(errno));
    if (ftruncate(sfd, (off_t)g_secret_len) < 0) arcum_die("secret truncate: %s", strerror(errno));
    g_secret = mmap(NULL, g_secret_len, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    if (g_secret == MAP_FAILED) arcum_die("secret mmap: %s", strerror(errno));
    /* pidfd_getfd of this fd, then mmap, returns the secret bytes. The
     * mapping holds its own reference. Drop the fd. */
    close(sfd);
    explicit_bzero(g_secret, g_secret_len);
    mlock(g_secret, g_secret_len);
    madvise(g_secret, g_secret_len, MADV_DONTDUMP);
    /* Keep the proof-capability key and current authority MAC in the same
     * secretmem mapping as DEK/channel state, immediately after the channel. */
    if (g_secret_len < ARCUM_SECRET_CAPABILITY_STATE_END ||
        arcum_supervisor_lease_capability_bind_secretmem(
            g_secret + ARCUM_SECRET_CAPABILITY_KEY_OFFSET) != 0)
        arcum_die("cannot bind supervisor recovery capability key to secretmem: %s",
                  strerror(errno));

    prctl(PR_SET_DUMPABLE, 0);
    struct rlimit rl = {.rlim_cur = 0, .rlim_max = 0};
    setrlimit(RLIMIT_CORE, &rl);

    if (strcmp(g_profile, "production") == 0) {
        if (arcum_broker_identity_generate(&g_broker_id) != 0)
            arcum_die("production broker identity: %s", strerror(errno));
        if (write_enrollment() != 0)
            arcum_die("production identity enrollment publish failed");
    }

    char wiped[420];
    snprintf(wiped, sizeof wiped, "%s/wiped", g_runtime);
    g_wipe_fd = open(wiped, O_CREAT | O_RDWR | O_TRUNC | O_NOFOLLOW, 0600);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    signal(SIGHUP, on_signal);

    char lockp[420];
    snprintf(lockp, sizeof lockp, "%s/broker.lock", g_runtime);
    int lfd = open(lockp, O_CREAT | O_RDWR | O_NOFOLLOW, 0600);
    if (lfd < 0 || flock(lfd, LOCK_EX | LOCK_NB) < 0) arcum_die("broker already running or lock failed");

    /* Validate and prepare the durable recovery generation before creating
     * the listener. A corrupt/interrupted journal must never expose a broker
     * socket before its owner-proof recovery gate is established. */
    if (strcmp(g_profile, "production") == 0) {
        if (arcum_supervisor_authority_init(&g_supervisor_authority) != 0)
            arcum_die("cannot initialize authenticated supervisor authority: %s",
                      strerror(errno));
        arcum_owner_key_lease_init(&g_owner_key_lease);
        if (production_recovery_prepare() != 0)
            arcum_die("production recovery journal preparation failed: %s",
                      strerror(errno));
    }

#ifdef ARCUM_TEST_HOOKS
    if (g_auth_test) {
        if (strcmp(g_profile, "lab") != 0)
            arcum_die("--auth-test is lab-only");
        if (arcum_broker_identity_generate(&g_auth_identity) != 0)
            arcum_die("lab auth identity requires memfd_secret: %s", strerror(errno));
        char pin[65], path[420];
        if (arcum_hex_encode(g_auth_identity.public_key, 32,
                             pin, sizeof pin) != 0)
            arcum_die("identity pin hex");
        snprintf(path, sizeof path, "%s/broker-auth-pin.hex", g_runtime);
        /* Only a TEST enrollment artifact. Never infer a trusted pin from
         * this file after an adversarial host-root phase has begun. */
        if (arcum_write_file_mode(path, pin, strlen(pin), 0600) != 0)
            arcum_die("write test enrollment public key");
        /* Trusted pre-arm TEST artifact only; unlike a plaintext MEASURE
         * RPC it is never served from the authenticated fixture socket.
         * A root adversary could replace this file: do not use it after
         * the trusted enrollment phase or in production. */
        char measurement[65];
        if (measurement_hex(measurement) != 0)
            arcum_die("test enrollment measurement");
        snprintf(path, sizeof path, "%s/broker-auth-measurement.hex", g_runtime);
        if (arcum_write_file_mode(path, measurement, strlen(measurement), 0600) != 0)
            arcum_die("write test measurement");
    }
#endif
    snprintf(g_sock, sizeof g_sock, "%s/broker.sock", g_runtime);
    if (strlen(g_sock) >= sizeof(((struct sockaddr_un *)0)->sun_path)) arcum_die("runtime path too long");
    unlink(g_sock);
    int srv = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (srv < 0) arcum_die("socket: %s", strerror(errno));
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, g_sock, strlen(g_sock) + 1);
    if (bind(srv, (struct sockaddr *)&addr, sizeof addr) < 0) arcum_die("bind: %s", strerror(errno));
    if (chmod(g_sock, 0600) < 0) arcum_die("chmod socket");
    if (listen(srv, 16) < 0) arcum_die("listen");
    char pidp[420];
    snprintf(pidp, sizeof pidp, "%s/broker.pid", g_runtime);
    char pidb[32];
    snprintf(pidb, sizeof pidb, "%d\n", (int)getpid());
    arcum_write_file_mode(pidp, pidb, strlen(pidb), 0600);

    /* Attach BPF LSM links and pre-enrol the broker task, but keep its
     * TASK_STORAGE record pending. Only a verified owner-signed session
     * lease may promote the record and trigger final arm. This keeps
     * unauthenticated connections from opening spawn authority or sealing. */
    if (strcmp(g_profile, "production") == 0) {
        /* Load policy while still unconfined and before BPF task_alloc/getattr
         * guards are attached. The broker does not enter the profile until a
         * verified owner lease has promoted TASK_STORAGE and BPF arm passes. */
        const char *aa_profile = "enforcement/apparmor/arcum-broker";
        if (access(aa_profile, R_OK) != 0)
            aa_profile = "/arcum/apparmor/arcum-broker";
        if (!arcum_apparmor_available() ||
            arcum_apparmor_load(aa_profile) != 0)
            arcum_die("production requires a loadable AppArmor broker policy");
        if (arcum_seal_init() != 0) arcum_die("bpf lsm seal init failed");
        if (arcum_seal_set_group_generation(g_recovery_generation) != 0)
            arcum_die("cannot synchronize BPF group generation to recovery journal: %s",
                      strerror(errno));
        /* The measurement API is intentionally closed once any protected
         * TASK_STORAGE member has been enrolled. Register the signed app
         * executables in this owner-only pre-enrollment window. */
        if (g_exec_manifest[0]) {
            uint8_t header[ARCUM_HEADER_SIZE];
            uint8_t owner_pub[32];
            size_t registered = 0;
            if (volume_read_header(g_volume, header) != AR_OK)
                arcum_die("cannot read owner pin for executable manifest");
            memcpy(owner_pub, header + ARCUM_OFF_OWNER_ED, sizeof owner_pub);
            arcum_cleanse(header, sizeof header);
            if (arcum_exec_manifest_enroll(g_exec_manifest, owner_pub,
                    broker_enroll_measured_exec, NULL, &registered) != 0) {
                int saved = errno;
                arcum_cleanse(owner_pub, sizeof owner_pub);
                arcum_die("owner-signed measured-exec manifest enrollment failed: %s",
                          strerror(saved));
            }
            arcum_cleanse(owner_pub, sizeof owner_pub);
            fprintf(stderr,
                    "arcum-broker: owner-signed measured-exec manifest accepted entries=%zu\n",
                    registered);
        }
        if (arcum_seal_add_pid(getpid()) != 0)
            arcum_die("bpf lsm seal add broker pid failed");
        g_sealed = 0;
        g_seccomp = 0;
    } else {
        if (arcum_landlock_available() > 0)
            arcum_landlock_restrict(g_runtime, g_volume, g_policy);
        if (arcum_seccomp_deny_dangerous() != 0)
            arcum_die("seccomp install failed: %s", strerror(errno));
        g_sealed = 0;
        g_seccomp = 1;
    }
    write_state("GATED");
    fprintf(stderr, "arcum-broker: listening %s profile=%s seal=%s\n", g_sock, g_profile, g_sealed ? "sealed" : "unsealed");

    for (;;) {
        if (strcmp(g_profile, "production") == 0) {
            int timeout_ms = owner_key_lease_poll_timeout_ms();
            if (timeout_ms == -2)
                halt_now(-1, "owner-key-lease-clock");
            struct pollfd listener = {.fd = srv, .events = POLLIN};
            int ready = poll(&listener, 1, timeout_ms);
            if (ready < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (ready == 0) continue; /* next pass expires and wipes the key */
            if (!(listener.revents & POLLIN)) {
                if (listener.revents & (POLLERR | POLLHUP | POLLNVAL)) break;
                continue;
            }
            if (expire_owner_key_lease_if_due() < 0)
                halt_now(-1, "owner-key-lease-clock");
        }
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (strcmp(g_profile, "production") == 0) {
            serve_production(cfd);
            close(cfd);
            continue;
        }
#ifdef ARCUM_TEST_HOOKS
        if (g_auth_test) {
            /* Auth-test is a STRICT binary-only fixture. Never silently
             * downgrade to legacy plaintext commands on this socket.
             * A stalled client must not hold the single-threaded broker
             * accept loop open indefinitely. */
            struct timeval timeout = {.tv_sec = 3, .tv_usec = 0};
            if (setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO,
                           &timeout, sizeof timeout) == 0 &&
                setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO,
                           &timeout, sizeof timeout) == 0) {
                unsigned char first = 0;
                ssize_t peek;
                do { peek = recv(cfd, &first, 1, MSG_PEEK); }
                while (peek < 0 && errno == EINTR);
                if (peek == 1 && first == 'A')
                    handle_authenticated_status_test(cfd);
            }
            close(cfd);
            continue;
        }
#endif
        size_t cap = 700000;
        char *buf = malloc(cap);
        if (!buf) halt_now(cfd, "oom");
        size_t n = 0;
        int bad = 0;
        while (n + 1 < cap) {
            ssize_t r = recv(cfd, buf + n, cap - n - 1, 0);
            if (r < 0) {
                if (errno == EINTR) continue;
                bad = 1;
                break;
            }
            if (r == 0) break;
            n += (size_t)r;
            buf[n] = 0;
            if (memchr(buf, '\n', n)) break;
        }
        if (!bad && n > 0) {
            char *nl = strchr(buf, '\n');
            if (nl) *nl = 0;
            handle(cfd, buf, 0);
        }
        arcum_cleanse(buf, n ? n : 1);
        free(buf);
        close(cfd);
    }
    if (g_broker_id.private_page)
        arcum_broker_identity_destroy(&g_broker_id);
#ifdef ARCUM_TEST_HOOKS
    if (g_auth_identity.private_page)
        arcum_broker_identity_destroy(&g_auth_identity);
#endif
    wipe_secret();
    return 0;
}

static int cmd_init(const char *ed_hex, const char *x_hex) {
    if (arcum_crypto_init() != 0) return 1;
    uint8_t ed[32], x[32];
    if (arcum_hex_decode_exact(ed_hex, ed, 32) != 0 || arcum_hex_decode_exact(x_hex, x, 32) != 0)
        arcum_die("owner public keys must be 32-byte hex");
    if (arcum_mkdir_p(g_runtime, 0700) != 0) arcum_die("mkdir runtime");
    int rc = volume_create(g_volume, ed, x);
    if (rc == AR_SYMLINK) arcum_die("volume path is a symlink");
    if (rc == AR_EXISTS) arcum_die("volume already exists");
    if (rc != AR_OK) arcum_die("volume create failed (%d)", rc);
    g_key_held = 0;
    snprintf(g_profile, sizeof g_profile, "lab");
    write_state("GATED");
    printf("OK volume=%s\n", g_volume);
    return 0;
}

static int cmd_arm(void) {
    struct arcum_probe probe;
    if (arcum_probe_run(&probe) != 0) return 1;
    char path[420];
    snprintf(path, sizeof path, "%s/arm-decision.json", g_runtime);
    if (arcum_mkdir_p(g_runtime, 0700) != 0) return 1;
    FILE *f = fopen(path, "w");
    if (!f) return 1;
    arcum_probe_json(&probe, f);
    fclose(f);
    if (strcmp(g_profile, "production") == 0) {
        if (!probe.production_capable) {
            fprintf(stderr, "arcum: production refused: %s\n", probe.block_reason);
            return 2;
        }
        if (!arcum_production_owner_channel_ready()) {
            fprintf(stderr, "arcum: production refused: owner-channel-required\n");
            return 2;
        }
        printf("OK profile=production capable=1\n");
        return 0;
    }
    printf("OK profile=lab capable=%d seal=unsealed claim=lab-only-not-a-sealed-environment\n",
           probe.production_capable);
    return 0;
}

static int cmd_client(int argc, char **argv) {
    snprintf(g_sock, sizeof g_sock, "%s/broker.sock", g_runtime);
    if (argc < 1) arcum_die("client command missing");
    const char *sub = argv[0];
    char *req = NULL;
    if (strcmp(sub, "status") == 0 || strcmp(sub, "measure") == 0 || strcmp(sub, "session") == 0 ||
        strcmp(sub, "zero") == 0 || strcmp(sub, "hold") == 0 || strcmp(sub, "syscall") == 0 ||
        strcmp(sub, "prctl") == 0) {
        char tmp[64];
        snprintf(tmp, sizeof tmp, "%s", sub);
        for (char *p = tmp; *p; p++) {
            if (*p >= 'a' && *p <= 'z') *p = (char)(*p - 32);
        }
        if (strcmp(sub, "measure") == 0) snprintf(tmp, sizeof tmp, "MEASURE");
        req = strdup(tmp);
    } else if (strcmp(sub, "put") == 0) {
        if (argc < 3) arcum_die("put <name> <file>");
        uint8_t *data = NULL;
        size_t n = 0;
        if (arcum_read_file(argv[2], &data, &n, ARCUM_MAX_PLAIN) != 0) arcum_die("read plaintext");
        char *hex = malloc(n * 2 + 1);
        if (!hex) arcum_die("oom");
        arcum_hex_encode(data, n, hex, n * 2 + 1);
        arcum_cleanse(data, n ? n : 1);
        free(data);
        req = malloc(strlen(hex) + strlen(argv[1]) + 32);
        if (!req) arcum_die("oom");
        sprintf(req, "PUT name=%s pt=%s", argv[1], hex);
        arcum_cleanse(hex, n * 2 + 1);
        free(hex);
    } else if (strcmp(sub, "get") == 0) {
        if (argc < 3) arcum_die("get <name> <file>");
        req = malloc(strlen(argv[1]) + 32);
        sprintf(req, "GET name=%s", argv[1]);
    } else if (strcmp(sub, "raw") == 0) {
        if (argc < 2) arcum_die("raw <file>");
        uint8_t *data = NULL;
        size_t n = 0;
        if (arcum_read_file(argv[1], &data, &n, 2000000) != 0) arcum_die("read raw");
        req = malloc(n + 1);
        memcpy(req, data, n);
        req[n] = 0;
        free(data);
        char *nl = strchr(req, '\n');
        if (nl) *nl = 0;
    } else {
        arcum_die("unknown client command");
    }
    char *resp = NULL;
    if (arcum_rpc(g_sock, req, &resp) != 0) {
        fprintf(stderr, "arcum: broker unreachable\n");
        free(req);
        return 1;
    }
    free(req);
    printf("%s\n", resp);
    int ok = strncmp(resp, "OK", 2) == 0;
    if (ok && strcmp(sub, "get") == 0) {
        char *pt = strstr(resp, "pt=");
        if (!pt) ok = 0;
        else {
            pt += 3;
            size_t hexlen = strlen(pt);
            if (hexlen % 2) ok = 0;
            else {
                size_t n = hexlen / 2;
                uint8_t *buf = malloc(n ? n : 1);
                if (!buf || arcum_hex_decode_exact(pt, buf, n) != 0) ok = 0;
                else if (arcum_write_file_mode(argv[2], buf, n, 0600) != 0) ok = 0;
                if (buf) {
                    explicit_bzero(buf, n ? n : 1);
                    free(buf);
                }
            }
        }
    }
    free(resp);
    return ok ? 0 : 1;
}

static void usage(void) {
    fprintf(stderr,
            "usage:\n"
            "  arcum-broker init --runtime DIR --volume PATH --ed-pub HEX --x-pub HEX\n"
            "  arcum-broker daemon --runtime DIR --volume PATH --policy PATH --profile lab|production [--exec-manifest PATH] [--supervise] [--self PATH]\n"
            "  arcum-broker arm --runtime DIR --profile lab|production\n"
            "  arcum-broker client --runtime DIR status|measure|session|put|get|zero|hold|syscall|raw\n");
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--guardian-worker") == 0)
        return broker_guardian_worker_main();
    const char *cmd = NULL;
    const char *ed = NULL, *xpub = NULL;
    snprintf(g_profile, sizeof g_profile, "lab");
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--runtime") == 0 && i + 1 < argc) snprintf(g_runtime, sizeof g_runtime, "%s", argv[++i]);
        else if (strcmp(argv[i], "--volume") == 0 && i + 1 < argc) snprintf(g_volume, sizeof g_volume, "%s", argv[++i]);
        else if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) snprintf(g_policy, sizeof g_policy, "%s", argv[++i]);
        else if (strcmp(argv[i], "--exec-manifest") == 0 && i + 1 < argc) {
            const char *manifest_path = argv[++i];
            if (strlen(manifest_path) >= sizeof g_exec_manifest)
                arcum_die("exec manifest path too long");
            memcpy(g_exec_manifest, manifest_path, strlen(manifest_path) + 1u);
        }
        else if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc) snprintf(g_profile, sizeof g_profile, "%s", argv[++i]);
        else if (strcmp(argv[i], "--self") == 0 && i + 1 < argc) snprintf(g_self, sizeof g_self, "%s", argv[++i]);
        else if (strcmp(argv[i], "--supervise") == 0) g_supervise = 1;
#ifdef ARCUM_TEST_HOOKS
        else if (strcmp(argv[i], "--auth-test") == 0) g_auth_test = 1;
        else if (strcmp(argv[i], "--e2e-production-test") == 0) g_e2e_production_test = 1;
#endif
        else if (strcmp(argv[i], "--ed-pub") == 0 && i + 1 < argc) ed = argv[++i];
        else if (strcmp(argv[i], "--x-pub") == 0 && i + 1 < argc) xpub = argv[++i];
        else if (argv[i][0] != '-' && !cmd) cmd = argv[i];
        else if (cmd) {
            if (strcmp(cmd, "client") == 0) return cmd_client(argc - i, argv + i);
            usage();
            return 1;
        }
    }
    if (!cmd) {
        usage();
        return 1;
    }
    if (!g_self[0]) {
        char buf[384];
        ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
        if (n < 0) arcum_die("readlink exe");
        buf[n] = 0;
        char *del = strstr(buf, " (deleted)");
        if (del) *del = 0;
        snprintf(g_self, sizeof g_self, "%s", buf);
    }
    if (strcmp(cmd, "init") == 0) {
        if (!g_runtime[0] || !g_volume[0] || !ed || !xpub) arcum_die("init needs --runtime --volume --ed-pub --x-pub");
        return cmd_init(ed, xpub);
    }
    if (strcmp(cmd, "daemon") == 0) {
        if (!g_runtime[0] || !g_volume[0] || !g_policy[0]) arcum_die("daemon needs --runtime --volume --policy");
        return daemon_main();
    }
    if (strcmp(cmd, "arm") == 0) {
        if (!g_runtime[0]) arcum_die("arm needs --runtime");
        return cmd_arm();
    }
    if (strcmp(cmd, "client") == 0) {
        usage();
        return 1;
    }
    usage();
    return 1;
}
