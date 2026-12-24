#include "arcum.h"
#include "owner_file.h"
#include "owner_keyfile.h"
#include "exec_manifest.h"
#include "measured_exec.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <sys/un.h>
#include <unistd.h>

static int channel_exchange(int fd, struct arcum_channel *ch, const char *cmd,
                            char *resp, size_t cap, size_t *reply_len);
#ifdef ARCUM_TEST_HOOKS
static int g_e2e_roundtrip;
static int g_e2e_app_dispatch;
static int g_e2e_lock_after_roundtrip;
static int g_e2e_lock_drop_receipt;
static int g_e2e_lock_reset_receipt;
static int g_e2e_lock_half_close;
static int g_e2e_preauth_stall;
static int g_e2e_preauth_trickle;
static int g_e2e_lock_partial_receipt;
static int g_e2e_lock_pipeline;
static unsigned int g_e2e_hold_after_roundtrip_ms;


static int owner_e2e_parse_task_reply(const char *response, size_t response_len,
                                     const char *expected_state,
                                     uint64_t *task_id) {
    static const char prefix[] = "OK task=";
    char suffix[64];
    size_t prefix_len = sizeof prefix - 1u;
    int n;
    if (!response || !task_id || response_len <= prefix_len ||
        response_len >= 128u || memcmp(response, prefix, prefix_len) != 0)
        return -1;
    n = snprintf(suffix, sizeof suffix, " state=%s\n", expected_state);
    if (n < 0 || (size_t)n >= sizeof suffix ||
        response_len <= prefix_len + (size_t)n ||
        memcmp(response + response_len - (size_t)n, suffix, (size_t)n) != 0)
        return -1;
    size_t digits_len = response_len - prefix_len - (size_t)n;
    if (digits_len == 0 || digits_len > 20u) return -1;
    char digits[21];
    memcpy(digits, response + prefix_len, digits_len);
    digits[digits_len] = '\0';
    if (digits[0] == '0') return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long value = strtoull(digits, &end, 10);
    if (errno || !end || *end || value == 0) return -1;
    *task_id = (uint64_t)value;
    return 0;
}

static int owner_e2e_app_dispatch(int fd, struct arcum_channel *ch) {
    char response[256], command[128];
    size_t response_len = 0;
    uint64_t task_id = 0, queried_id = 0;
    memset(response, 0, sizeof response);
    int exchange_rc = channel_exchange(fd, ch, "APP_SPAWN index=1", response,
                                       sizeof response, &response_len);
    int parse_rc = exchange_rc == 0
        ? owner_e2e_parse_task_reply(response, response_len, "RUNNING", &task_id)
        : -1;
    if (exchange_rc != 0 || parse_rc != 0) {
        fprintf(stderr,
            "auth-unlock: CP167 measured APP_SPAWN rejected exchange=%d parse=%d len=%zu response=[%.*s] errno=%d\n",
            exchange_rc, parse_rc, response_len, (int)response_len, response,
            errno);
        return -1;
    }
    puts("ZH167_APP_SPAWN_RUNNING_PASS");

    memset(response, 0, sizeof response);
    response_len = 0;
    int n = snprintf(command, sizeof command, "APP_QUERY task=%llu",
                     (unsigned long long)task_id);
    if (n < 0 || (size_t)n >= sizeof command ||
        channel_exchange(fd, ch, command, response, sizeof response,
                         &response_len) != 0 ||
        owner_e2e_parse_task_reply(response, response_len, "RUNNING",
                                   &queried_id) != 0 || queried_id != task_id) {
        fprintf(stderr, "auth-unlock: CP167 live APP_QUERY rejected\n");
        return -1;
    }
    puts("ZH167_APP_QUERY_LIVE_PASS");

    memset(response, 0, sizeof response);
    response_len = 0;
    n = snprintf(command, sizeof command, "APP_STOP task=%llu",
                 (unsigned long long)task_id);
    if (n < 0 || (size_t)n >= sizeof command ||
        channel_exchange(fd, ch, command, response, sizeof response,
                         &response_len) != 0 ||
        owner_e2e_parse_task_reply(response, response_len, "STOPPED",
                                   &queried_id) != 0 || queried_id != task_id) {
        fprintf(stderr, "auth-unlock: CP167 APP_STOP rejected\n");
        return -1;
    }
    puts("ZH167_APP_STOP_PIDFD_PASS");

    memset(response, 0, sizeof response);
    response_len = 0;
    n = snprintf(command, sizeof command, "APP_QUERY task=%llu",
                 (unsigned long long)task_id);
    if (n < 0 || (size_t)n >= sizeof command ||
        channel_exchange(fd, ch, command, response, sizeof response,
                         &response_len) != 0 ||
        owner_e2e_parse_task_reply(response, response_len, "STOPPED",
                                   &queried_id) != 0 || queried_id != task_id) {
        fprintf(stderr, "auth-unlock: CP167 post-STOP QUERY rejected\n");
        return -1;
    }
    puts("ZH167_APP_QUERY_STOPPED_PASS");

    /* The first signed manifest entry is deliberately the supervisor image.
     * It is signed and enrolled for boot, but must never be dispatchable as an
     * application. The app entry following it must still launch by actual
     * manifest index; broker policy must not assume supervisor is last. */
    memset(response, 0, sizeof response);
    response_len = 0;
    if (channel_exchange(fd, ch, "APP_SPAWN index=0", response,
                         sizeof response, &response_len) != 0 ||
        response_len != strlen("ERR app-dispatch-denied\n") ||
        memcmp(response, "ERR app-dispatch-denied\n", response_len) != 0) {
        fprintf(stderr, "auth-unlock: CP167 supervisor-image selector was not denied\n");
        return -1;
    }
    puts("ZH167_SUPERVISOR_NOT_DISPATCHABLE_PASS");
    return 0;
}

static int owner_e2e_channel_roundtrip(int fd, struct arcum_channel *ch) {
    static const uint8_t plain[] = "arcum-owner-broker-same-session-roundtrip-v1";
    char hex[sizeof plain * 2 + 1];
    char put_req[256], get_req[128], response[512];
    uint8_t *got = NULL;
    size_t response_len = 0, got_len = 0;
    int rc = -1;
    memset(hex, 0, sizeof hex);
    memset(put_req, 0, sizeof put_req);
    memset(get_req, 0, sizeof get_req);
    memset(response, 0, sizeof response);
    if (arcum_hex_encode(plain, sizeof plain - 1, hex, sizeof hex) != 0)
        goto done;
    int n = snprintf(put_req, sizeof put_req, "PUT name=e2e-proof pt=%s", hex);
    if (n < 0 || (size_t)n >= sizeof put_req ||
        channel_exchange(fd, ch, put_req, response, sizeof response,
                         &response_len) != 0 ||
        !arcum_owner_put_reply_success((const uint8_t *)response,
                                       response_len))
        goto done;
    memset(response, 0, sizeof response);
    response_len = 0;
    n = snprintf(get_req, sizeof get_req, "GET name=e2e-proof");
    if (n < 0 || (size_t)n >= sizeof get_req ||
        channel_exchange(fd, ch, get_req, response, sizeof response,
                         &response_len) != 0 ||
        arcum_owner_parse_get_reply((const uint8_t *)response, response_len,
                                    &got, &got_len) != 0)
        goto done;
    if (got_len != sizeof plain - 1 ||
        memcmp(got, plain, sizeof plain - 1) != 0)
        goto done;
    puts("PASS same-session authenticated PUT/GET round-trip after KEY_HELD");
    rc = 0;
done:
    if (got) { arcum_cleanse(got, got_len ? got_len : 1); free(got); }
    arcum_cleanse(hex, sizeof hex);
    arcum_cleanse(put_req, sizeof put_req);
    arcum_cleanse(get_req, sizeof get_req);
    arcum_cleanse(response, sizeof response);
    return rc;
}
#endif

static int selftest(void) {
    if (arcum_crypto_init() != 0) return 1;
    if (arcum_seal_selfcheck() != 0) return 1;
    uint8_t ed_pub[32], ed_priv[32], x_pub[32], x_priv[32];
    uint8_t sig[64];
    const char *msg = "arcum-selftest";
    if (arcum_ed25519_keygen(ed_pub, ed_priv) != 0) return 1;
    if (arcum_ed25519_sign(ed_priv, (const uint8_t *)msg, strlen(msg), sig) != 0) return 1;
    if (arcum_ed25519_verify(ed_pub, (const uint8_t *)msg, strlen(msg), sig) != 0) return 1;
    sig[0] ^= 1;
    if (arcum_ed25519_verify(ed_pub, (const uint8_t *)msg, strlen(msg), sig) == 0) return 1;
    if (arcum_x25519_keygen(x_pub, x_priv) != 0) return 1;
    uint8_t eph_pub[32], eph_priv[32], shared1[32], shared2[32];
    if (arcum_x25519_keygen(eph_pub, eph_priv) != 0) return 1;
    if (arcum_x25519_shared(eph_priv, x_pub, shared1) != 0) return 1;
    if (arcum_x25519_shared(x_priv, eph_pub, shared2) != 0) return 1;
    if (memcmp(shared1, shared2, 32) != 0) return 1;
    if (arcum_aead_selfcheck() != 0) return 1;
    uint8_t key[32], nonce[12], pt[32], ct[32], tag[16], out[32];
    if (arcum_random(key, 32) || arcum_random(nonce, 12) || arcum_random(pt, 32)) return 1;
    if (arcum_aead_encrypt(key, nonce, (const uint8_t *)"aad", 3, pt, 32, ct, tag) != 0) return 1;
    if (arcum_aead_decrypt(key, nonce, (const uint8_t *)"aad", 3, ct, 32, tag, out) != 0) return 1;
    if (memcmp(pt, out, 32) != 0) return 1;
    tag[0] ^= 1;
    if (arcum_aead_decrypt(key, nonce, (const uint8_t *)"aad", 3, ct, 32, tag, out) == 0) return 1;
    printf("OK selftest\n");
    arcum_cleanse(ed_priv, sizeof ed_priv);
    arcum_cleanse(x_priv, sizeof x_priv);
    arcum_cleanse(eph_priv, sizeof eph_priv);
    arcum_cleanse(key, sizeof key);
    arcum_cleanse(pt, sizeof pt);
    return 0;
}

static int do_keygen(const char *dir) {
    if (arcum_crypto_init() != 0) return 1;
    if (arcum_mkdir_p(dir, 0700) != 0) arcum_die("mkdir");
    /* Refuse to regenerate any part of an existing owner identity.
     * Failing midway through a four-file generation must never replace
     * old private keys and make an encrypted volume unrecoverable. */
    const char *parts[] = {"ed25519.pub","ed25519.priv",
                           "x25519.pub","x25519.priv"};
    char existing[512];
    for (size_t i = 0; i < sizeof parts / sizeof parts[0]; i++) {
        int n = snprintf(existing, sizeof existing, "%s/%s", dir, parts[i]);
        struct stat st;
        if (n < 0 || (size_t)n >= sizeof existing ||
            lstat(existing, &st) == 0 || errno != ENOENT)
            arcum_die("owner identity files already exist or are inaccessible");
    }
    uint8_t ed_pub[32], ed_priv[32], x_pub[32], x_priv[32];
    if (arcum_ed25519_keygen(ed_pub, ed_priv) != 0 || arcum_x25519_keygen(x_pub, x_priv) != 0)
        arcum_die("keygen");
    char path[512];
    snprintf(path, sizeof path, "%s/ed25519.pub", dir);
    if (arcum_owner_write_new_key32(path, ed_pub) != 0) arcum_die("write ed pub");
    snprintf(path, sizeof path, "%s/ed25519.priv", dir);
    if (arcum_owner_write_new_key32(path, ed_priv) != 0) arcum_die("write ed priv");
    snprintf(path, sizeof path, "%s/x25519.pub", dir);
    if (arcum_owner_write_new_key32(path, x_pub) != 0) arcum_die("write x pub");
    snprintf(path, sizeof path, "%s/x25519.priv", dir);
    if (arcum_owner_write_new_key32(path, x_priv) != 0) arcum_die("write x priv");
    arcum_cleanse(ed_priv, sizeof ed_priv);
    arcum_cleanse(x_priv, sizeof x_priv);
    printf("OK owner=%s\n", dir);
    return 0;
}


static int do_manifest_create(const char *owner, const char *output,
                              const char *const *exec_paths, size_t exec_count) {
    uint8_t owner_pub[32] = {0}, owner_priv[32] = {0};
    char owner_pub_path[512], owner_priv_path[512];
    int rc = 1;

    if (!owner || !output || !exec_paths || exec_count == 0u ||
        exec_count > ARCUM_EXEC_MANIFEST_MAX_ENTRIES) {
        errno = EINVAL;
        return 1;
    }
    if (arcum_crypto_init() != 0) goto done;
    if (snprintf(owner_pub_path, sizeof owner_pub_path,
                 "%s/ed25519.pub", owner) >= (int)sizeof owner_pub_path ||
        snprintf(owner_priv_path, sizeof owner_priv_path,
                 "%s/ed25519.priv", owner) >= (int)sizeof owner_priv_path)
        goto done;
    if (arcum_owner_read_key32(owner_pub_path, owner_pub, 0) != 0 ||
        arcum_owner_read_key32(owner_priv_path, owner_priv, 1) != 0)
        goto done;
    if (arcum_exec_manifest_create_file(output, exec_paths, exec_count,
                                        owner_pub, owner_priv) != 0)
        goto done;
    printf("OK signed fs-verity executable manifest entries=%zu output=%s\n",
           exec_count, output);
    rc = 0;
done:
    arcum_cleanse(owner_pub, sizeof owner_pub);
    arcum_cleanse(owner_priv, sizeof owner_priv);
    return rc;
}

static int do_unlock(const char *runtime, const char *owner, const char *volume,
                     const char *expect, const char *nonce_hex, const char *dump_path) {
    if (arcum_crypto_init() != 0) return 1;
    uint8_t ed_priv[32], x_priv[32], dek[32];
    char path[512];
    snprintf(path, sizeof path, "%s/ed25519.priv", owner);
    if (arcum_owner_read_key32(path, ed_priv, 1) != 0) arcum_die("read ed priv");
    snprintf(path, sizeof path, "%s/x25519.priv", owner);
    if (arcum_owner_read_key32(path, x_priv, 1) != 0) arcum_die("read x priv");
    int urc = volume_owner_unwrap(volume, x_priv, dek);
    if (urc != AR_OK) arcum_die("unwrap at-rest dek failed (%d)", urc);
    char sock[512];
    snprintf(sock, sizeof sock, "%s/broker.sock", runtime);
    char *sess = NULL;
    if (arcum_rpc(sock, "SESSION", &sess) != 0) arcum_die("session rpc failed");
    char session_pub[80] = {0};
    char measurement[80] = {0};
    const char *sp = strstr(sess, "pub=");
    const char *mp = strstr(sess, "measurement=");
    if (!sp || !mp) arcum_die("bad session response: %s", sess);
    sscanf(sp, "pub=%79s", session_pub);
    sscanf(mp, "measurement=%79s", measurement);
    free(sess);
    if (expect && strcmp(expect, measurement) != 0) {
        fprintf(stderr, "arcum-owner: measurement mismatch\n");
        arcum_cleanse(dek, sizeof dek);
        arcum_cleanse(ed_priv, sizeof ed_priv);
        arcum_cleanse(x_priv, sizeof x_priv);
        return 4;
    }
    uint8_t spub[32], eph_pub[32], eph_priv[32], shared[32], key[32], wn[12], wrapped[48], nonce[32], sig[64];
    if (arcum_hex_decode_exact(session_pub, spub, 32) != 0) arcum_die("bad session pub");
    if (nonce_hex) {
        if (arcum_hex_decode_exact(nonce_hex, nonce, 32) != 0) arcum_die("bad nonce");
    } else if (arcum_random(nonce, 32) != 0) {
        arcum_die("rng");
    }
    if (arcum_random(wn, 12) != 0 || arcum_x25519_keygen(eph_pub, eph_priv) != 0) arcum_die("eph");
    if (arcum_x25519_shared(eph_priv, spub, shared) != 0) arcum_die("ecdh");
    if (arcum_hkdf_sha256(key, shared, 32, wn, 12, "arcum-zero-session-wrap-v1") != 0) arcum_die("hkdf");
    if (arcum_aead_encrypt(key, wn, (const uint8_t *)"ARCZ-SESSION-v1", 15, dek, 32, wrapped, wrapped + 32) != 0)
        arcum_die("session wrap");
    char eh[65], wh[25], hh[97], nh[65];
    arcum_hex_encode(eph_pub, 32, eh, sizeof eh);
    arcum_hex_encode(wn, 12, wh, sizeof wh);
    arcum_hex_encode(wrapped, 48, hh, sizeof hh);
    arcum_hex_encode(nonce, 32, nh, sizeof nh);
    char message[2048];
    if (arcum_unlock_message(message, sizeof message, measurement, nh, eh, wh, hh) != 0) arcum_die("msg");
    if (arcum_ed25519_sign(ed_priv, (uint8_t *)message, strlen(message), sig) != 0) arcum_die("sign");
    char sigh[129];
    arcum_hex_encode(sig, 64, sigh, sizeof sigh);
    char *req = malloc(4096);
    if (!req) arcum_die("oom");
    snprintf(req, 4096, "UNLOCK nonce=%s sig=%s eph=%s wn=%s wrapped=%s", nh, sigh, eh, wh, hh);
    if (dump_path) {
        char *line = malloc(strlen(req) + 2);
        sprintf(line, "%s\n", req);
        if (arcum_write_file_mode(dump_path, line, strlen(line), 0600) != 0) arcum_die("dump");
        free(line);
    }
    char *resp = NULL;
    int rpc = arcum_rpc(sock, req, &resp);
    free(req);
    arcum_cleanse(dek, sizeof dek);
    arcum_cleanse(ed_priv, sizeof ed_priv);
    arcum_cleanse(x_priv, sizeof x_priv);
    arcum_cleanse(eph_priv, sizeof eph_priv);
    arcum_cleanse(shared, sizeof shared);
    arcum_cleanse(key, sizeof key);
    arcum_cleanse(wrapped, sizeof wrapped);
    if (rpc != 0) arcum_die("unlock rpc failed");
    printf("%s\n", resp);
    int ok = strncmp(resp, "OK", 2) == 0;
    free(resp);
    return ok ? 0 : 1;
}

static int owner_connect(const char *runtime) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
#ifdef ARCUM_TEST_HOOKS
    /* The held-channel Guardian-loss fixture may wait for slow QEMU
     * scheduling before the authenticated round-trip completes. Keep its
     * socket deadline longer than the deliberate Guardian crash delay. */
    if (g_e2e_hold_after_roundtrip_ms != 0)
        tv.tv_sec = 20;
#endif
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) != 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path, sizeof addr.sun_path, "%s/broker.sock", runtime);
    if (n <= 0 || (size_t)n >= sizeof addr.sun_path ||
        connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

#ifdef ARCUM_TEST_HOOKS
/* Open a real AF_UNIX broker connection, send only the first owner-handshake
 * magic byte, and leave the remaining fixed-size hello incomplete beyond the
 * broker's five-second accepted-socket receive deadline. The subsequent real
 * owner connection in do_auth_unlock proves the listener was not poisoned. */
static int owner_e2e_preauth_stall(const char *runtime) {
    int fd = owner_connect(runtime);
    if (fd < 0) return -1;
    const uint8_t first_magic_byte = 'A';
    ssize_t sent;
    do { sent = send(fd, &first_magic_byte, 1, MSG_NOSIGNAL); }
    while (sent < 0 && errno == EINTR);
    if (sent != 1) {
        int saved = sent < 0 ? errno : EIO;
        close(fd);
        errno = saved;
        return -1;
    }
    puts("PASS owner opened a pre-auth connection and sent only one handshake magic byte");
    struct timespec stall = {.tv_sec = 7, .tv_nsec = 0};
    while (nanosleep(&stall, &stall) != 0) {
        if (errno != EINTR) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
    }
    close(fd);
    puts("PASS stalled pre-auth peer closed after the broker deadline window");
    puts("ZH105_PREAUTH_HANDSHAKE_TIMEOUT_PASS");
    return 0;
}
/* CP106: trickle a second HELLO byte just before the old five-second
 * per-recv idle timeout. The broker must enforce one absolute deadline for
 * the complete HELLO, not restart its clock after each byte. */
static int owner_e2e_preauth_trickle(const char *runtime) {
    int fd = owner_connect(runtime);
    if (fd < 0) return -1;
    const uint8_t magic_prefix[2] = {'A', 'R'};
    ssize_t sent;
    do { sent = send(fd, magic_prefix, 1, MSG_NOSIGNAL); }
    while (sent < 0 && errno == EINTR);
    if (sent != 1) {
        int saved = sent < 0 ? errno : EIO;
        close(fd); errno = saved; return -1;
    }
    puts("PASS CP106 slow-trickle peer sent first HELLO byte");
    struct timespec pause = {.tv_sec = 4, .tv_nsec = 0};
    while (nanosleep(&pause, &pause) != 0) {
        if (errno != EINTR) { int saved = errno; close(fd); errno = saved; return -1; }
    }
    do { sent = send(fd, magic_prefix + 1, 1, MSG_NOSIGNAL); }
    while (sent < 0 && errno == EINTR);
    if (sent != 1) {
        int saved = sent < 0 ? errno : EIO;
        close(fd); errno = saved; return -1;
    }
    puts("PASS CP106 slow-trickle peer sent second HELLO byte at four seconds");
    pause.tv_sec = 3;
    pause.tv_nsec = 0;
    while (nanosleep(&pause, &pause) != 0) {
        if (errno != EINTR) { int saved = errno; close(fd); errno = saved; return -1; }
    }
    close(fd);
    puts("PASS CP106 slow-trickle peer closed after absolute deadline window");
    puts("ZH106_PREAUTH_ABSOLUTE_DEADLINE_PASS");
    return 0;
}
#endif

static int channel_exchange(int fd, struct arcum_channel *ch, const char *cmd,
                            char *resp, size_t cap, size_t *reply_len) {
    size_t n = 0;
    if (reply_len) *reply_len = 0;
    if (!cmd || !resp || !reply_len || cap < 2) return -1;
    if (arcum_channel_socket_send(fd, ch, (const uint8_t *)cmd, strlen(cmd)) != 0)
        return -1;
    if (arcum_channel_socket_recv(fd, ch, (uint8_t *)resp, cap - 1, &n) != 0)
        return -1;
    /* Treat the wire frame as counted binary bytes until the exact
     * protocol grammar has been verified. Hidden NUL/suffix bytes
     * may never be silently discarded by string parsers. */
    if (n == 0 || n >= cap || memchr(resp, 0, n) != NULL) {
        arcum_cleanse(resp, cap);
        return -1;
    }
    resp[n] = 0;
    *reply_len = n;
    return 0;
}

/* Production unlock. The broker pin and expected measurement must already
 * be known. This does not read broker-identity.pub itself: a file the
 * host root can replace is not a pin source. */
static int do_auth_unlock(const char *runtime, const char *owner, const char *volume,
                          const char *expect, const char *broker_pin_hex) {
    if (!expect || !broker_pin_hex) return 1;
    if (arcum_crypto_init() != 0) return 1;
    uint8_t ed_priv[32], ed_pub[32], x_priv[32], dek[32], pin[32];
    uint8_t spub[32], eph_pub[32], eph_priv[32], shared[32], key[32];
    uint8_t wn[12], wrapped[48], nonce[32], sig[64];
    char path[512];
    struct arcum_channel ch;
    int fd = -1;
    int rc = 1;
    char sess[512], resp[512], message[2048], req[4096];
    memset(&ch, 0, sizeof ch);
    explicit_bzero(ed_priv, sizeof ed_priv);
    explicit_bzero(ed_pub, sizeof ed_pub);
    explicit_bzero(x_priv, sizeof x_priv);
    explicit_bzero(dek, sizeof dek);
    explicit_bzero(pin, sizeof pin);
    explicit_bzero(eph_priv, sizeof eph_priv);
    explicit_bzero(shared, sizeof shared);
    explicit_bzero(key, sizeof key);
    explicit_bzero(wrapped, sizeof wrapped);
    snprintf(path, sizeof path, "%s/ed25519.pub", owner);
    if (arcum_owner_read_key32(path, ed_pub, 0) != 0) goto done;
    snprintf(path, sizeof path, "%s/ed25519.priv", owner);
    if (arcum_owner_read_key32(path, ed_priv, 1) != 0) goto done;
    snprintf(path, sizeof path, "%s/x25519.priv", owner);
    if (arcum_owner_read_key32(path, x_priv, 1) != 0) goto done;
    if (arcum_hex_decode_exact(broker_pin_hex, pin, 32) != 0) goto done;
    if (volume_owner_unwrap(volume, x_priv, dek) != AR_OK) goto done;
#ifdef ARCUM_TEST_HOOKS
    if (g_e2e_preauth_stall && owner_e2e_preauth_stall(runtime) != 0) {
        perror("auth-unlock: CP105 pre-auth slow-client probe");
        goto done;
    }
    if (g_e2e_preauth_trickle && owner_e2e_preauth_trickle(runtime) != 0) {
        perror("auth-unlock: CP106 pre-auth slow-trickle probe");
        goto done;
    }
#endif
    fd = owner_connect(runtime);
    if (fd < 0) goto done;
    if (arcum_handshake_owner_lease(fd, ed_priv, ed_pub, pin, expect, &ch) != 0) goto done;
    size_t sess_len = 0, reply_len = 0;
    if (channel_exchange(fd, &ch, "SESSION", sess, sizeof sess, &sess_len) != 0)
        goto done;
    char session_pub[65] = {0};
    int session_rc = arcum_owner_parse_session_reply((const uint8_t *)sess,
                         sess_len, expect, session_pub);
    if (session_rc != 0) {
        fprintf(stderr, "auth-unlock: session reply rejected rc=%d len=%zu\n",
                session_rc, sess_len);
        if (session_rc == -2) rc = 4;
        goto done;
    }
    if (arcum_hex_decode_exact(session_pub, spub, 32) != 0) goto done;
    if (arcum_random(nonce, 32) != 0 || arcum_random(wn, 12) != 0 ||
        arcum_x25519_keygen(eph_pub, eph_priv) != 0) goto done;
    if (arcum_x25519_shared(eph_priv, spub, shared) != 0) goto done;
    if (arcum_hkdf_sha256(key, shared, 32, wn, 12, "arcum-zero-session-wrap-v1") != 0) goto done;
    if (arcum_aead_encrypt(key, wn, (const uint8_t *)"ARCZ-SESSION-v1", 15, dek, 32, wrapped, wrapped + 32) != 0)
        goto done;
    char eh[65], wh[25], hh[97], nh[65], sigh[129];
    arcum_hex_encode(eph_pub, 32, eh, sizeof eh);
    arcum_hex_encode(wn, 12, wh, sizeof wh);
    arcum_hex_encode(wrapped, 48, hh, sizeof hh);
    arcum_hex_encode(nonce, 32, nh, sizeof nh);
    /* Sign the owner's pretrusted expected measurement, never a
     * string extracted from a loosely parsed broker reply. */
    if (arcum_unlock_message(message, sizeof message, expect, nh, eh, wh, hh) != 0) goto done;
    if (arcum_ed25519_sign(ed_priv, (uint8_t *)message, strlen(message), sig) != 0) goto done;
    arcum_hex_encode(sig, 64, sigh, sizeof sigh);
    int kn = snprintf(req, sizeof req, "UNLOCK nonce=%s sig=%s eph=%s wn=%s wrapped=%s",
                      nh, sigh, eh, wh, hh);
    if (kn < 0 || (size_t)kn >= sizeof req) goto done;
    if (channel_exchange(fd, &ch, req, resp, sizeof resp, &reply_len) != 0)
        goto done;
    /* A verified AEAD record is not a successful unlock receipt merely
     * because it begins with OK. Do not accept OKAY, bare OK, partial
     * success, NUL-suffix, or unrelated authenticated command replies. */
    if (!arcum_owner_unlock_reply_success((const uint8_t *)resp, reply_len)) {
        fprintf(stderr, "auth-unlock: receipt rejected len=%zu\n", reply_len);
        if (reply_len > 0 && reply_len < sizeof resp &&
            memcmp(resp, "ERR", 3) == 0)
            fprintf(stderr, "auth-unlock: %.*s\n", (int)reply_len, resp);
        goto done;
    }
    puts("OK state=KEY_HELD");
    fflush(stdout);
#ifdef ARCUM_TEST_HOOKS
    if (g_e2e_app_dispatch && owner_e2e_app_dispatch(fd, &ch) != 0)
        goto done;
    if (g_e2e_roundtrip && owner_e2e_channel_roundtrip(fd, &ch) != 0) {
        fprintf(stderr, "auth-unlock: same-session object round-trip failed\n");
        goto done;
    }
    if (g_e2e_hold_after_roundtrip_ms != 0) {
        struct timespec delay = {
            .tv_sec = (time_t)(g_e2e_hold_after_roundtrip_ms / 1000U),
            .tv_nsec = (long)(g_e2e_hold_after_roundtrip_ms % 1000U) * 1000000L,
        };
        puts("ZH075_OWNER_CHANNEL_HELD");
        fflush(stdout);
        while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {}
    }
    if (g_e2e_lock_pipeline) {
        static const struct {
            const char *command;
            const char *label;
        } pipeline[] = {
            {"LOCK", "LOCK"},
            {"PUT name=queued-after-lock pt=00", "queued PUT"},
            {"GET name=queued-after-lock", "queued GET"},
            {"UNLOCK nonce=queued-after-lock", "queued UNLOCK"},
            {"LOCK", "queued duplicate LOCK"},
        };
        for (size_t i = 0; i < sizeof pipeline / sizeof pipeline[0]; i++) {
            if (arcum_channel_socket_send(fd, &ch,
                    (const uint8_t *)pipeline[i].command,
                    strlen(pipeline[i].command)) != 0) {
                fprintf(stderr,
                        "auth-unlock: failed to pipeline %s before GATED receipt\n",
                        pipeline[i].label);
                goto done;
            }
        }
        puts("PASS owner pipelined LOCK plus four follow-up commands without waiting for a receipt");
        int gatefd = open("/run/arcum/lock-pipeline-gate",
                          O_WRONLY | O_CLOEXEC);
        if (gatefd < 0) {
            perror("auth-unlock: open CP086 pipeline gate");
            goto done;
        }
        const char released = 'P';
        ssize_t gate_n;
        do { gate_n = write(gatefd, &released, 1); }
        while (gate_n < 0 && errno == EINTR);
        int gate_errno = errno;
        close(gatefd);
        if (gate_n != 1) {
            errno = gate_errno;
            perror("auth-unlock: release CP086 pipeline gate");
            goto done;
        }

        /* The one GATED frame belongs to LOCK. No response is permitted for
         * any already-queued request; the broker must close this channel. */
        size_t gated_len = 0;
        static const char gated_reply[] = "OK state=GATED\n";
        if (arcum_channel_socket_recv(fd, &ch, (uint8_t *)resp,
                sizeof resp - 1u, &gated_len) != 0 ||
            gated_len != sizeof gated_reply - 1u ||
            memcmp(resp, gated_reply, sizeof gated_reply - 1u) != 0) {
            fprintf(stderr, "auth-unlock: exact final GATED receipt rejected in CP086 pipeline test\n");
            goto done;
        }
        puts("PASS owner received exactly one final GATED receipt for pipelined LOCK");
        size_t unexpected_len = 0;
        int extra_rc = arcum_channel_socket_recv(fd, &ch, (uint8_t *)resp,
                sizeof resp - 1u, &unexpected_len);
        if (extra_rc == 0 || ch.initialized) {
            fprintf(stderr,
                    "auth-unlock: broker produced an extra response for a command queued after LOCK (len=%zu)\n",
                    unexpected_len);
            goto done;
        }
        close(fd);
        fd = -1;
        arcum_channel_clear(&ch);
        arcum_cleanse(resp, sizeof resp);
        puts("PASS no queued PUT/GET/UNLOCK/duplicate-LOCK response; channel closed after GATED");
        puts("ZH086_LOCK_PIPELINED_COMMANDS_CLOSED_PASS");
    } else if (g_e2e_lock_partial_receipt) {
        static const uint8_t lock_command[] = "LOCK";
        if (arcum_channel_socket_send(fd, &ch, lock_command,
                                      sizeof lock_command - 1u) != 0) {
            fprintf(stderr, "auth-unlock: unable to send LOCK before partial receipt test\n");
            goto done;
        }
        size_t partial_len = 0;
        int recv_rc = arcum_channel_socket_recv(fd, &ch, (uint8_t *)resp,
                                                sizeof resp - 1u,
                                                &partial_len);
        if (recv_rc == 0 || ch.initialized) {
            fprintf(stderr,
                    "auth-unlock: truncated GATED receipt was accepted as a complete frame\n");
            goto done;
        }
        close(fd);
        fd = -1;
        arcum_channel_clear(&ch);
        arcum_cleanse(resp, sizeof resp);
        puts("PASS owner rejected truncated authenticated GATED receipt and destroyed channel state");
        puts("ZH085_LOCK_RECEIPT_PARTIAL_PASS");
    } else if (g_e2e_lock_reset_receipt) {
        static const uint8_t lock_command[] = "LOCK";
        if (arcum_channel_socket_send(fd, &ch, lock_command,
                                      sizeof lock_command - 1u) != 0) {
            fprintf(stderr, "auth-unlock: unable to send LOCK before reset test\n");
            goto done;
        }
        int gatefd = open("/run/arcum/lock-receipt-gate",
                          O_WRONLY | O_CLOEXEC);
        if (gatefd < 0) {
            perror("auth-unlock: open CP103 reset receipt gate");
            goto done;
        }
        /* FIFO open is the rendezvous with the broker immediately before
         * reply_send. SO_LINGER=0 makes close abortive, producing RST on the
         * stream rather than a graceful FIN. */
        struct linger reset = {.l_onoff = 1, .l_linger = 0};
        if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset) != 0) {
            perror("auth-unlock: set abortive SO_LINGER");
            close(gatefd);
            goto done;
        }
        if (close(fd) != 0) {
            fd = -1;
            perror("auth-unlock: abortive close after LOCK");
            close(gatefd);
            goto done;
        }
        fd = -1;
        arcum_channel_clear(&ch);
        const char released = 'R';
        ssize_t gate_n;
        do { gate_n = write(gatefd, &released, 1); }
        while (gate_n < 0 && errno == EINTR);
        int gate_errno = errno;
        close(gatefd);
        if (gate_n != 1) {
            errno = gate_errno;
            perror("auth-unlock: release CP103 RST gate");
            goto done;
        }
        puts("PASS owner sent LOCK then abortively reset the socket before GATED receipt attempt");
        puts("ZH104_LOCK_RECEIPT_PEER_RST_PASS");
    } else if (g_e2e_lock_half_close) {
        static const uint8_t lock_command[] = "LOCK";
        static const char gated_reply[] = "OK state=GATED\n";
        char trailing = 0;
        size_t gated_len = 0;
        if (arcum_channel_socket_send(fd, &ch, lock_command,
                                      sizeof lock_command - 1u) != 0 ||
            shutdown(fd, SHUT_WR) != 0) {
            perror("auth-unlock: send LOCK and half-close write side");
            goto done;
        }
        puts("PASS owner sent LOCK and FIN-half-closed its write side");
        if (arcum_channel_socket_recv(fd, &ch, (uint8_t *)resp,
                sizeof resp - 1u, &gated_len) != 0 ||
            gated_len != sizeof gated_reply - 1u ||
            memcmp(resp, gated_reply, sizeof gated_reply - 1u) != 0) {
            fprintf(stderr, "auth-unlock: half-closed owner did not receive exact GATED receipt\n");
            goto done;
        }
        puts("PASS owner received final GATED receipt after write-side FIN");
        ssize_t trailing_n;
        do { trailing_n = recv(fd, &trailing, 1, 0); }
        while (trailing_n < 0 && errno == EINTR);
        if (trailing_n != 0) {
            fprintf(stderr, "auth-unlock: expected EOF immediately after final GATED frame, recv=%zd errno=%d\n",
                    trailing_n, errno);
            goto done;
        }
        close(fd);
        fd = -1;
        arcum_channel_clear(&ch);
        arcum_cleanse(resp, sizeof resp);
        puts("PASS broker closed channel after one GATED receipt; owner observed EOF");
        puts("ZH103_LOCK_WRITE_HALF_CLOSE_PASS");
    } else if (g_e2e_lock_drop_receipt) {
        static const uint8_t lock_command[] = "LOCK";
        if (arcum_channel_socket_send(fd, &ch, lock_command,
                                      sizeof lock_command - 1u) != 0) {
            fprintf(stderr, "auth-unlock: unable to send LOCK before receipt-abandonment\n");
            goto done;
        }
        puts("PASS owner sent authenticated LOCK frame before receipt abandonment");
        int gatefd = open("/run/arcum/lock-receipt-gate",
                          O_WRONLY | O_CLOEXEC);
        if (gatefd < 0) {
            perror("auth-unlock: open CP084 receipt gate");
            goto done;
        }
        /* Opening the FIFO rendezvous proves broker has processed LOCK and
         * is waiting immediately before reply_send. Disconnect before release. */
        (void)shutdown(fd, SHUT_RDWR);
        close(fd);
        fd = -1;
        arcum_channel_clear(&ch);
        const char released = 'D';
        ssize_t gate_n;
        do { gate_n = write(gatefd, &released, 1); }
        while (gate_n < 0 && errno == EINTR);
        int gate_errno = errno;
        close(gatefd);
        if (gate_n != 1) {
            errno = gate_errno;
            perror("auth-unlock: release CP084 receipt gate");
            goto done;
        }
        puts("PASS owner disconnected before receiving the GATED receipt");
        puts("ZH084_LOCK_RECEIPT_ABANDONED_PASS");
    } else if (g_e2e_lock_after_roundtrip) {
        size_t lock_len = 0;
        static const char lock_reply[] = "OK state=GATED\n";
        if (channel_exchange(fd, &ch, "LOCK", resp, sizeof resp,
                             &lock_len) != 0 ||
            lock_len != sizeof lock_reply - 1u ||
            memcmp(resp, lock_reply, sizeof lock_reply - 1u) != 0) {
            fprintf(stderr, "auth-unlock: owner LOCK receipt rejected\n");
            goto done;
        }
        puts("PASS same-session owner LOCK receipt");

        /* LOCK closes this exact authenticated channel. Prove no further
         * command can obtain a response; even "ERR locked" means the session
         * was left usable and is therefore a failure. */
        static const struct {
            const char *command;
            const char *description;
        } post_lock_probes[] = {
            {"PUT name=after-lock pt=00", "PUT"},
            {"GET name=after-lock", "GET"},
            {"UNLOCK nonce=after-lock", "UNLOCK"},
            {"LOCK", "duplicate LOCK"},
        };
        for (size_t i = 0;
             i < sizeof post_lock_probes / sizeof post_lock_probes[0]; i++) {
            size_t after_lock_len = 0;
            if (channel_exchange(fd, &ch, post_lock_probes[i].command,
                                 resp, sizeof resp, &after_lock_len) == 0) {
                fprintf(stderr,
                        "auth-unlock: same channel accepted %s after LOCK "
                        "(reply length=%zu)\\n",
                        post_lock_probes[i].description, after_lock_len);
                goto done;
            }
            printf("PASS same-channel %s denied after LOCK\\n",
                   post_lock_probes[i].description);
        }
        puts("PASS same-channel PUT/GET/UNLOCK/duplicate-LOCK denial after LOCK");
        puts("ZH083_LOCK_CHANNEL_NEGATIVE_MATRIX_PASS");
    }
#endif
    rc = 0;
done:
    if (fd >= 0) close(fd);
    arcum_channel_clear(&ch);
    arcum_cleanse(ed_priv, sizeof ed_priv);
    arcum_cleanse(ed_pub, sizeof ed_pub);
    arcum_cleanse(x_priv, sizeof x_priv);
    arcum_cleanse(dek, sizeof dek);
    arcum_cleanse(pin, sizeof pin);
    arcum_cleanse(eph_priv, sizeof eph_priv);
    arcum_cleanse(shared, sizeof shared);
    arcum_cleanse(key, sizeof key);
    arcum_cleanse(wrapped, sizeof wrapped);
    arcum_cleanse(spub, sizeof spub);
    arcum_cleanse(eph_pub, sizeof eph_pub);
    arcum_cleanse(wn, sizeof wn);
    arcum_cleanse(nonce, sizeof nonce);
    arcum_cleanse(sig, sizeof sig);
    arcum_cleanse(sess, sizeof sess);
    arcum_cleanse(resp, sizeof resp);
    arcum_cleanse(message, sizeof message);
    arcum_cleanse(req, sizeof req);
    return rc;
}

/* Explicit owner-authenticated key revocation. The broker clears the held
 * DEK while preserving this encrypted channel long enough to return GATED. */
static int do_auth_lock(const char *runtime, const char *owner,
                        const char *broker_pin_hex, const char *expect) {
    if (!runtime || !owner || !broker_pin_hex || !expect ||
        arcum_crypto_init() != 0)
        return 1;
    uint8_t ed_priv[32] = {0}, ed_pub[32] = {0}, pin[32] = {0};
    struct arcum_channel ch = {0};
    int fd = -1, rc = 1;
    char path[512], response[128];
    size_t response_len = 0;
    if (snprintf(path, sizeof path, "%s/ed25519.pub", owner) >=
            (int)sizeof path ||
        arcum_owner_read_key32(path, ed_pub, 0) != 0)
        goto done;
    if (snprintf(path, sizeof path, "%s/ed25519.priv", owner) >=
            (int)sizeof path ||
        arcum_owner_read_key32(path, ed_priv, 1) != 0)
        goto done;
    if (arcum_hex_decode_exact(broker_pin_hex, pin, sizeof pin) != 0)
        goto done;
    fd = owner_connect(runtime);
    if (fd < 0 ||
        arcum_handshake_owner_lease(fd, ed_priv, ed_pub, pin, expect, &ch) != 0 ||
        channel_exchange(fd, &ch, "LOCK", response, sizeof response,
                         &response_len) != 0)
        goto done;
    static const char expected[] = "OK state=GATED\n";
    if (response_len != sizeof expected - 1u ||
        memcmp(response, expected, sizeof expected - 1u) != 0)
        goto done;
    puts("OK state=GATED");
    rc = 0;
done:
    if (fd >= 0) close(fd);
    arcum_channel_clear(&ch);
    arcum_cleanse(ed_priv, sizeof ed_priv);
    arcum_cleanse(ed_pub, sizeof ed_pub);
    arcum_cleanse(pin, sizeof pin);
    arcum_cleanse(response, sizeof response);
    return rc;
}

/* Authenticated object commands require a fresh signed broker handshake,
 * but do not release a DEK or consult any untrusted broker-side pin file.
 * Only the pinned owner Ed25519 key is needed after prior KEY_HELD UNLOCK. */
static int valid_object_name(const char *name) {
    size_t len = name ? strlen(name) : 0;
    if (len == 0 || len > 63) return 0;
    for (size_t i=0; i<len; i++) {
        unsigned char ch=(unsigned char)name[i];
        if (!((ch>='a' && ch<='z') || (ch>='A' && ch<='Z') ||
              (ch>='0' && ch<='9') || ch=='.' || ch=='_' || ch=='-'))
            return 0;
    }
    return 1;
}
static int do_auth_object(const char *runtime,const char *owner,
                          const char *broker_pin,const char *expect,
                          const char *name,const char *input,
                          const char *out_path,int put) {
    if (!runtime||!owner||!broker_pin||!expect||!valid_object_name(name) ||
        (put && !input) || (!put && !out_path) || arcum_crypto_init()!=0)
        return 1;
    uint8_t ed_priv[32]={0},ed_pub[32]={0},pin[32]={0};
    uint8_t *input_data=NULL,*output_data=NULL;
    size_t input_len=0,output_len=0;
    struct arcum_channel ch;
    memset(&ch,0,sizeof ch);
    int fd=-1,rc=1;
    char path[512];
    char *request=NULL,*response=NULL;
    size_t request_cap=0,response_len=0;
    if (snprintf(path,sizeof path,"%s/ed25519.pub",owner)>=(int)sizeof path ||
        arcum_owner_read_key32(path,ed_pub,0)!=0) goto done;
    if (snprintf(path,sizeof path,"%s/ed25519.priv",owner)>=(int)sizeof path ||
        arcum_owner_read_key32(path,ed_priv,1)!=0) goto done;
    if (arcum_hex_decode_exact(broker_pin,pin,32)!=0) goto done;
    if (put) {
        if (arcum_read_file(input,&input_data,&input_len,ARCUM_MAX_PLAIN)!=0)
            goto done;
        if (!arcum_rpc_put_single_frame_fits(strlen(name),input_len))
            goto done; /* no silent oversized / truncated PUT */
        request_cap=9u+strlen(name)+4u+2u*input_len+1u;
    } else {
        request_cap=sizeof "GET name=" + strlen(name);
    }
    request=malloc(request_cap);
    response=malloc(ARCUM_CHANNEL_MAX_PLAIN+1u);
    if (!request||!response) goto done;
    int n;
    if (put) {
        n=snprintf(request,request_cap,"PUT name=%s pt=",name);
        if (n<0 || (size_t)n+2u*input_len+1u>request_cap ||
            arcum_hex_encode(input_data,input_len,request+n,
                             request_cap-(size_t)n)!=0) goto done;
    } else {
        n=snprintf(request,request_cap,"GET name=%s",name);
        if (n<0 || (size_t)n>=request_cap) goto done;
    }
    fd=owner_connect(runtime);
    if (fd<0 ||
        arcum_handshake_owner_lease(fd,ed_priv,ed_pub,pin,expect,&ch)!=0 ||
        arcum_channel_socket_send(fd,&ch,(uint8_t *)request,strlen(request))!=0 ||
        arcum_channel_socket_recv(fd,&ch,(uint8_t *)response,
                                  ARCUM_CHANNEL_MAX_PLAIN,&response_len)!=0 ||
        response_len==0 || memchr(response,0,response_len)!=NULL)
        goto done;
    if (put) {
        if (!arcum_owner_put_reply_success((uint8_t *)response,response_len))
            goto done;
        puts("OK stored");
    } else {
        if (arcum_owner_parse_get_reply((uint8_t *)response,response_len,
                                        &output_data,&output_len)!=0 ||
            arcum_owner_write_new_object(out_path,output_data,output_len)!=0)
            goto done;
        printf("OK retrieved bytes=%zu\n",output_len);
    }
    rc=0;
done:
    if (fd>=0) close(fd);
    arcum_channel_clear(&ch);
    arcum_cleanse(ed_priv,sizeof ed_priv);
    arcum_cleanse(ed_pub,sizeof ed_pub);
    arcum_cleanse(pin,sizeof pin);
    if (input_data) { arcum_cleanse(input_data,input_len?input_len:1); free(input_data); }
    if (output_data) { arcum_cleanse(output_data,output_len?output_len:1); free(output_data); }
    if (request) { arcum_cleanse(request,request_cap); free(request); }
    if (response) { arcum_cleanse(response,ARCUM_CHANNEL_MAX_PLAIN+1u); free(response); }
    return rc;
}

int main(int argc, char **argv) {
    const char *cmd = NULL;
    const char *dir = NULL, *runtime = NULL, *owner = NULL, *volume = NULL;
    const char *expect = NULL, *nonce = NULL, *dump = NULL, *broker_pin = NULL;
    const char *name = NULL, *input = NULL, *output = NULL;
    const char *exec_paths[ARCUM_EXEC_MANIFEST_MAX_ENTRIES];
    size_t exec_count = 0;
    int require_host_confidential = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) dir = argv[++i];
        else if (strcmp(argv[i], "--runtime") == 0 && i + 1 < argc) runtime = argv[++i];
        else if (strcmp(argv[i], "--owner") == 0 && i + 1 < argc) owner = argv[++i];
        else if (strcmp(argv[i], "--volume") == 0 && i + 1 < argc) volume = argv[++i];
        else if (strcmp(argv[i], "--expect") == 0 && i + 1 < argc) expect = argv[++i];
        else if (strcmp(argv[i], "--broker-pin") == 0 && i + 1 < argc) broker_pin = argv[++i];
        else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) name = argv[++i];
        else if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) input = argv[++i];
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) output = argv[++i];
        else if (strcmp(argv[i], "--exec") == 0 && i + 1 < argc && exec_count < ARCUM_EXEC_MANIFEST_MAX_ENTRIES) exec_paths[exec_count++] = argv[++i];
        else if (strcmp(argv[i], "--nonce-hex") == 0 && i + 1 < argc) nonce = argv[++i];
        else if (strcmp(argv[i], "--dump-request") == 0 && i + 1 < argc) dump = argv[++i];
        else if (strcmp(argv[i], "--require-host-confidential") == 0) require_host_confidential = 1;
#ifdef ARCUM_TEST_HOOKS
        else if (strcmp(argv[i], "--e2e-roundtrip") == 0) g_e2e_roundtrip = 1;
        else if (strcmp(argv[i], "--e2e-app-dispatch") == 0) g_e2e_app_dispatch = 1;
        else if (strcmp(argv[i], "--e2e-hold-after-roundtrip-ms") == 0 &&
                 i + 1 < argc) {
            char *end = NULL;
            errno = 0;
            unsigned long value = strtoul(argv[++i], &end, 10);
            if (errno != 0 || !end || *end != '\0' || value == 0 ||
                value > 30000UL) {
                fprintf(stderr, "invalid --e2e-hold-after-roundtrip-ms\n");
                return 2;
            }
            g_e2e_hold_after_roundtrip_ms = (unsigned int)value;
        }
        else if (strcmp(argv[i], "--e2e-lock-after-roundtrip") == 0)
            g_e2e_lock_after_roundtrip = 1;
        else if (strcmp(argv[i], "--e2e-lock-drop-receipt") == 0)
            g_e2e_lock_drop_receipt = 1;
        else if (strcmp(argv[i], "--e2e-lock-reset-receipt") == 0)
            g_e2e_lock_reset_receipt = 1;
        else if (strcmp(argv[i], "--e2e-lock-half-close") == 0)
            g_e2e_lock_half_close = 1;
        else if (strcmp(argv[i], "--e2e-preauth-stall") == 0)
            g_e2e_preauth_stall = 1;
        else if (strcmp(argv[i], "--e2e-preauth-trickle") == 0)
            g_e2e_preauth_trickle = 1;
        else if (strcmp(argv[i], "--e2e-lock-partial-receipt") == 0)
            g_e2e_lock_partial_receipt = 1;
        else if (strcmp(argv[i], "--e2e-lock-pipeline") == 0)
            g_e2e_lock_pipeline = 1;
#endif
        else if (!cmd) cmd = argv[i];
        else {
            fprintf(stderr, "unknown arg %s\n", argv[i]);
            return 1;
        }
    }
    if (!cmd) {
        fprintf(stderr, "usage: arcum-owner keygen|manifest-create|selftest|unlock|auth-unlock|auth-lock|auth-put|auth-get|auth-status ...\n");
        return 1;
    }
    /* T-103: a valid broker signature and a sealed guest LSM are not proof
     * against the outer VPS/hypervisor root. There is no hardware quote
     * verifier or owner-bound attested session in this release. If a caller
     * explicitly requests host confidentiality, refuse BEFORE reading any
     * owner private key, opening an object, or contacting the broker.
     * Do not accept /dev/kvm, a measurement string, or self-reported TEE
     * flags as a substitute for independently verified attestation. */
    if (require_host_confidential) {
        if (strcmp(cmd, "auth-unlock") == 0 ||
            strcmp(cmd, "auth-put") == 0 ||
            strcmp(cmd, "auth-get") == 0 ||
            strcmp(cmd, "unlock") == 0) {
            fprintf(stderr, "BLOCKED host-confidential release: independent SEV-SNP/TDX attestation and session-bound key release are not implemented\n");
            return 77;
        }
        fprintf(stderr, "invalid --require-host-confidential for non-release command\n");
        return 2;
    }
    if (strcmp(cmd, "auth-get") == 0 || strcmp(cmd, "auth-put") == 0) {
        if (!runtime || !owner || !broker_pin || !expect || !name ||
            (strcmp(cmd,"auth-put")==0 && !input) ||
            (strcmp(cmd,"auth-get")==0 && !dir)) {
            fprintf(stderr,"auth-get/auth-put require --runtime --owner --broker-pin --expect --name and --out/--input\n");
            return 1;
        }
        return do_auth_object(runtime,owner,broker_pin,expect,name,input,dir,
                              strcmp(cmd,"auth-put")==0);
    }
    if (strcmp(cmd, "manifest-create") == 0) {
        if (!owner || !output || exec_count == 0u)
            arcum_die("manifest-create needs --owner DIR --output FILE and one or more --exec PATH arguments");
        return do_manifest_create(owner, output, exec_paths, exec_count);
    }
    if (strcmp(cmd, "selftest") == 0) return selftest();
    if (strcmp(cmd, "keygen") == 0) {
        if (!dir) arcum_die("keygen needs --out");
        return do_keygen(dir);
    }
    if (strcmp(cmd, "auth-status") == 0) {
        /* A diagnostic lab-only handshake, NOT production authorization.
         * Broker identity is supplied explicitly, never fetched from the
         * socket currently being authenticated. */
        if (!runtime || !owner || !broker_pin || !expect)
            arcum_die("auth-status needs --runtime --owner --broker-pin --expect");
        return arcum_owner_auth_status_test(runtime, owner, broker_pin, expect);
    }
    if (strcmp(cmd, "auth-unlock") == 0) {
        if (!runtime || !owner || !volume || !broker_pin || !expect)
            arcum_die("auth-unlock needs --runtime --owner --volume --broker-pin --expect");
        return do_auth_unlock(runtime, owner, volume, expect, broker_pin);
    }
    if (strcmp(cmd, "auth-lock") == 0) {
        if (!runtime || !owner || !broker_pin || !expect)
            arcum_die("auth-lock needs --runtime --owner --broker-pin --expect");
        return do_auth_lock(runtime, owner, broker_pin, expect);
    }
    if (strcmp(cmd, "unlock") == 0) {
        if (!runtime || !owner || !volume) arcum_die("unlock needs --runtime --owner --volume");
        return do_unlock(runtime, owner, volume, expect, nonce, dump);
    }
    fprintf(stderr, "unknown command\n");
    return 1;
}
