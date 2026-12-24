#ifndef ARCUM_H
#define ARCUM_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#define ARCUM_VERSION "0.1.0"

/* On-disk volume header. Stable prefix [0, ARCUM_STABLE_LEN) is covered by
 * measurement and must not change after init. Layout is little-endian.
 *  0 magic[8] "ARCZVOL1"
 *  8 version u32 = 1
 * 12 header_size u32 = 4096
 * 16 flags u32 = 0
 * 20 reserved u32 = 0
 * 24 owner_ed25519_pub[32]
 * 56 owner_x25519_pub[32]
 * 88 wrap_eph_pub[32]
 * 120 wrap_nonce[12]
 * 132 wrapped_dek[48]   32-byte ciphertext + 16-byte GCM tag
 * 180 stable end
 * 180 index_nonce[12]
 * 192 index_ct_len u32
 * 196 index_tag[16]
 * 212 index ciphertext
 */
#define ARCUM_HEADER_SIZE 4096
#define ARCUM_STABLE_LEN 180
#define ARCUM_INDEX_OFF 212
#define ARCUM_INDEX_MAX 3072
#define ARCUM_MAX_OBJECTS 16
#define ARCUM_MAX_PLAIN (256u * 1024u)
#define ARCUM_OFF_OWNER_ED 24
#define ARCUM_OFF_OWNER_X 56
#define ARCUM_OFF_WRAP_EPH 88
#define ARCUM_OFF_WRAP_NONCE 120
#define ARCUM_OFF_WRAPPED_DEK 132
#define ARCUM_OFF_INDEX_NONCE 180
#define ARCUM_OFF_INDEX_CT_LEN 192
#define ARCUM_OFF_INDEX_TAG 196

enum {
    AR_OK = 0,
    AR_ERR = 1,
    AR_INTEGRITY = 2,
    AR_NOTFOUND = 3,
    AR_DENIED = 4,
    AR_FULL = 5,
    AR_SYMLINK = 6,
    AR_EXISTS = 7
};

struct arcum_probe {
    int kvm_ok;
    int kvm_api;
    int kvm_exit_reason;
    int kvm_io_ok;
    int secretmem_ok;
    int secret_proc_errno;
    int secret_pvm_errno;
    int secret_peek_errno;
    int landlock_ok;
    int landlock_errno;
    int bpf_socket_ok;
    int bpf_lsm_ok;
    int bpf_lsm_errno;
    int apparmor;
    int securityfs_errno; /* 0 if already mounted or mount succeeded */
    int devmem_errno;
    int kcore_errno;
    int userns_ok;
    int firecracker;
    int jailer;
    int btf;
    int kvm_secret_errno; /* 0 if secretmem-backed KVM_RUN succeeded */
    int production_capable;
    char kernel[160];
    char os_id[64];
    char os_version[64];
    char lsm[160];
    char block_reason[512];
    char canonical[512];
};

void arcum_die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void arcum_cleanse(void *p, size_t n);
int arcum_random(void *buf, size_t n);
int arcum_hex_encode(const uint8_t *in, size_t n, char *out, size_t cap);
int arcum_hex_decode_exact(const char *in, uint8_t *out, size_t outlen);
int arcum_sha256(const void *data, size_t n, uint8_t out[32]);
int arcum_sha256_file(const char *path, uint8_t out[32]);
int arcum_mkdir_p(const char *path, mode_t mode);
int arcum_write_file_mode(const char *path, const void *data, size_t n, mode_t mode);
int arcum_read_file(const char *path, uint8_t **out, size_t *out_len, size_t max);
int arcum_crypto_init(void);
int arcum_ed25519_keygen(uint8_t pub[32], uint8_t priv[32]);
int arcum_x25519_keygen(uint8_t pub[32], uint8_t priv[32]);
int arcum_ed25519_sign(const uint8_t priv[32], const uint8_t *msg, size_t len, uint8_t sig[64]);
int arcum_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t len, const uint8_t sig[64]);
int arcum_x25519_shared(const uint8_t priv[32], const uint8_t peer_pub[32], uint8_t shared[32]);
int arcum_hkdf_sha256(uint8_t out[32], const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *salt, size_t salt_len, const char *info);
int arcum_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *ct, uint8_t tag[16]);
int arcum_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t ct_len,
                       const uint8_t tag[16], uint8_t *pt);
int arcum_aead_selfcheck(void);
int arcum_rpc(const char *sockpath, const char *req, char **resp_out);
/* Fail-closed local RPC policy. This is not a substitute for owner auth. */
/* Pure authenticated single-frame text request/response capacity checks. */
/* Caller must arcum_cleanse(reply, wire_len+1) and free on success. */
int arcum_rpc_encode_get_reply(const uint8_t *pt, size_t pt_len,
                               char **reply_out, size_t *wire_len_out);
/* Complete plaintext lab Unix-stream send, never a framed production AEAD. */
int arcum_stream_send_all(int fd, const void *data, size_t len);
int arcum_rpc_get_single_frame_fits(size_t object_len);
const char *arcum_rpc_get_oversize_error(void);
int arcum_rpc_put_single_frame_fits(size_t name_len, size_t object_len);
int arcum_rpc_command_allowed(const char *profile, const char *command);
int arcum_production_owner_channel_ready(void);
/* Domain-separated transcript only; does not itself authenticate any key. */
int arcum_owner_hello_transcript(char *out, size_t cap,
                                 const char *identity_pub,
                                 const char *expected_measurement,
                                 const char *owner_challenge,
                                 const char *session_pub);
/* Experimental transcript-bound AEAD frame primitive.
 * MUST NOT be used until the broker identity and transcript are verified.
 * Allocate state in secret memory on the broker. 0=owner, 1=broker. */
#define ARCUM_CHANNEL_MAX_PLAIN (256u * 1024u)
struct arcum_channel {
    uint8_t send_key[32];
    uint8_t recv_key[32];
    uint8_t transcript_hash[32];
    uint64_t send_seq;
    uint64_t recv_seq;
    uint8_t role;
    uint8_t initialized;
    uint8_t supervisor_lease_verified;
    uint8_t reserved_lease[7];
    uint64_t supervisor_pid_tgid;
    uint64_t supervisor_generation;
    uint8_t supervisor_lease_digest[32];
};
int arcum_channel_init(struct arcum_channel *s, const uint8_t shared[32],
                       const uint8_t *verified_transcript, size_t transcript_len,
                       int role);
int arcum_channel_seal(struct arcum_channel *s, const uint8_t *plain,
                       size_t n, uint8_t *frame, size_t capacity,
                       size_t *written);
int arcum_channel_open(struct arcum_channel *s, const uint8_t *frame,
                       size_t frame_len, uint8_t *plain, size_t capacity,
                       size_t *written);
void arcum_channel_clear(struct arcum_channel *s);
/* Ephemeral pre-arming broker identity held in memfd_secret.
 * Caller MUST initialize struct to zero and retain the same process
 * until arm. Identity public key must be pinned by owner out of band
 * before post-arm host root becomes untrusted. */
struct arcum_broker_identity {
    uint8_t public_key[32];
    void *private_page;
    size_t page_len;
};
int arcum_broker_identity_generate(struct arcum_broker_identity *id);
int arcum_broker_identity_sign(const struct arcum_broker_identity *id,
                                const uint8_t *msg, size_t n,
                                uint8_t sig[64]);
void arcum_broker_identity_destroy(struct arcum_broker_identity *id);

/* Explicit two-party signed handshake on an existing connected socket.
 * Caller provides OUT-OF-BAND pinned peer identity and local signing key.
 * Never use before arming in an untrusted-root environment; broker signing
 * key and returned channel state belong in protected memory.
 * Wired into production SESSION/UNLOCK in T-059 (QEMU guest test), but
 * broker key enrollment must be independently trusted and the outward
 * root security boundary remains unverified on stock hosts. */
/* TEST-ONLY owner command to exercise the real broker-test auth fixture.
 * Not a trusted source of broker public key, and not production key release. */
int arcum_owner_auth_status_test(const char *runtime, const char *owner_dir,
                                  const char *broker_pin_hex,
                                  const char *expected_measurement);

int arcum_handshake_owner(int fd, const uint8_t owner_priv[32],
                          const uint8_t owner_pub[32],
                          const uint8_t pinned_broker_pub[32],
                          const char *expected_measurement,
                          struct arcum_channel *out);
int arcum_handshake_broker(int fd, const uint8_t broker_priv[32],
                           const uint8_t broker_pub[32],
                           const uint8_t pinned_owner_pub[32],
                           const char *local_measurement,
                           struct arcum_channel *out);
/* Production variant: the ordinary mutual handshake is followed by an
 * owner-signed lease bound to the verified channel transcript, exact local
 * pid_tgid and monotonic generation. */
struct arcum_supervisor_authority;
int arcum_handshake_owner_lease(int fd, const uint8_t owner_priv[32],
                                const uint8_t owner_pub[32],
                                const uint8_t pinned_broker_pub[32],
                                const char *expected_measurement,
                                struct arcum_channel *out);
int arcum_handshake_broker_lease(int fd, const uint8_t broker_priv[32],
                                 const uint8_t broker_pub[32],
                                 const uint8_t pinned_owner_pub[32],
                                 const char *local_measurement,
                                 struct arcum_supervisor_authority *authority,
                                 uint64_t generation,
                                 struct arcum_channel *out);
/* Explicit local-supervisor variant. The subject must already identify a
 * local protected PID/TID that the owner will authorize in Zero Core. The
 * remote owner signs the exact subject and generation; no current-PID
 * substitution is permitted. */
int arcum_handshake_broker_lease_subject(
                                 int fd, const uint8_t broker_priv[32],
                                 const uint8_t broker_pub[32],
                                 const uint8_t pinned_owner_pub[32],
                                 const char *local_measurement,
                                 struct arcum_supervisor_authority *authority,
                                 uint64_t subject_pid_tgid,
                                 uint64_t generation,
                                 struct arcum_channel *out);

/* Authenticated binary AF_UNIX framing; production uses this after signed handshake. */
int arcum_channel_socket_send(int fd, struct arcum_channel *s,
                              const uint8_t *plain, size_t n);
int arcum_channel_socket_recv(int fd, struct arcum_channel *s,
                              uint8_t *plain, size_t capacity,
                              size_t *written);
/* Send an exact byte sequence before an absolute CLOCK_MONOTONIC deadline. */
int arcum_socket_send_exact_until(int fd, const uint8_t *buffer, size_t length,
                                  uint64_t deadline_ns);
/* Receive an exact byte sequence before an absolute CLOCK_MONOTONIC deadline.
 * Used by every phase of the pinned owner/broker handshake. */
int arcum_socket_recv_exact_until(int fd, uint8_t *buffer, size_t length,
                                  uint64_t deadline_ns);
/* Send one complete authenticated frame before an absolute CLOCK_MONOTONIC deadline. */
int arcum_channel_socket_send_until(int fd, struct arcum_channel *s,
                                    const uint8_t *plain, size_t n,
                                    uint64_t deadline_ns);
/* Receive one complete authenticated frame before an absolute
 * CLOCK_MONOTONIC deadline. Idle and partial-frame reads share that deadline. */
int arcum_channel_socket_recv_until(int fd, struct arcum_channel *s,
                                    uint8_t *plain, size_t capacity,
                                    size_t *written, uint64_t deadline_ns);
/* Production broker receive path: monitor both Guardian pidfds while waiting
 * for an authenticated frame. One dead peer is removed for standby failover;
 * both dead peers return EOWNERDEAD to the exact owner thread. */
typedef int (*arcum_owner_control_service_fn)(int control_fd,
                                                   void *context);
/* Variant that services one owner-control packet on the same original
 * seal-owner thread while waiting for encrypted data. Guardian events are
 * processed first; the partial network frame keeps its original deadline. */
int arcum_channel_socket_recv_until_guardians_control(
                                    int fd, struct arcum_channel *s,
                                    uint8_t *plain, size_t capacity,
                                    size_t *written, uint64_t deadline_ns,
                                    int *guardian_primary_pidfd,
                                    int *guardian_standby_pidfd,
                                    int control_fd,
                                    arcum_owner_control_service_fn service_fn,
                                    void *service_context);
int arcum_channel_socket_recv_until_guardians(
                                    int fd, struct arcum_channel *s,
                                    uint8_t *plain, size_t capacity,
                                    size_t *written, uint64_t deadline_ns,
                                    int *guardian_primary_pidfd,
                                    int *guardian_standby_pidfd);

/* Experimental owner Ed25519 authorization, with both ephemeral
 * X25519 public keys and the pinned broker Ed25519 identity in transcript. */
/* Strict production owner application-reply semantics.
 * SESSION parser: 0 exact, -1 malformed, -2 unexpected measurement.
 * Output public hex is cleared on any failure.
 * No key release or attestation claim is made by these parsers. */
int arcum_owner_parse_session_reply(const uint8_t *wire, size_t length,
                                    const char *expected_measurement,
                                    char out_session_pub_hex[65]);
int arcum_owner_unlock_reply_success(const uint8_t *wire, size_t length);
/* Length-delimited object responses. Caller wipes+frees returned plaintext. */
int arcum_owner_put_reply_success(const uint8_t *wire, size_t wire_len);
int arcum_owner_parse_get_reply(const uint8_t *wire, size_t wire_len,
                                uint8_t **plain_out, size_t *plain_len_out);


int arcum_owner_auth_transcript(char *out, size_t cap,
                                const char *owner_ed_pub,
                                const char *pinned_broker_ed_pub,
                                const char *expected_measurement,
                                const char *owner_challenge,
                                const char *owner_session_pub,
                                const char *broker_session_pub);
int arcum_owner_auth_sign(uint8_t signature[64],
                           const uint8_t owner_ed_priv[32],
                           const uint8_t owner_ed_pub[32],
                           const uint8_t pinned_broker_ed_pub[32],
                           const char *measurement,
                           const char *owner_challenge,
                           const char *owner_session_pub,
                           const char *broker_session_pub);
int arcum_owner_auth_verify(const uint8_t pinned_owner_ed_pub[32],
                             const uint8_t pinned_broker_ed_pub[32],
                             const char *measurement,
                             const char *owner_challenge,
                             const char *owner_session_pub,
                             const char *broker_session_pub,
                             const uint8_t signature[64]);

int arcum_owner_hello_sign(uint8_t sig[64],
                           const uint8_t identity_priv[32],
                           const uint8_t identity_pub[32],
                           const char *expected_measurement,
                           const char *owner_challenge,
                           const char *session_pub);
int arcum_owner_hello_verify(const uint8_t pinned_identity_pub[32],
                             const char *expected_measurement,
                             const char *owner_challenge,
                             const char *session_pub,
                             const uint8_t sig[64]);
int arcum_unlock_message(char *out, size_t cap, const char *measurement,
                         const char *nonce, const char *eph, const char *wn,
                         const char *wrapped);

int volume_create(const char *path, const uint8_t ed_pub[32], const uint8_t x_pub[32]);
int volume_read_header(const char *path, uint8_t hdr[ARCUM_HEADER_SIZE]);
int volume_stable_hash(const char *path, uint8_t out[32]);
int volume_owner_unwrap(const char *path, const uint8_t x_priv[32], uint8_t dek[32]);
int volume_put(const char *path, const uint8_t dek[32], const char *name,
               const uint8_t *pt, size_t pt_len);
int volume_get(const char *path, const uint8_t dek[32], const char *name,
               uint8_t **pt_out, size_t *pt_len);

int arcum_probe_run(struct arcum_probe *p);
void arcum_probe_json(const struct arcum_probe *p, FILE *out);
int arcum_seccomp_deny_dangerous(void);

/* Outward enforcement: BPF LSM, Landlock, AppArmor */
int arcum_seal_available(void);
int arcum_seal_probe(int *err_out);
int arcum_seal_init(void);
int arcum_seal_add_pid(pid_t pid);
/* Retains a duplicate pidfd and binds the protected TGID to that stable task identity. */
int arcum_seal_add_pidfd(int pidfd);

struct arcum_seal_workload_receipt {
    uint64_t group_id;
    uint64_t generation;
    uint64_t start_time;
    uint64_t lease_expires_ns;
    uint32_t pid;
    uint32_t policy_id;
    uint32_t inventory_slot;
    uint32_t reserved;
};
/* Read-only verification of a workload record created by the kernel's
 * task_alloc/fork-publication hooks. Never seeds, repairs or modifies
 * TASK_STORAGE, the inventory, identity index or admission budget. The
 * caller must supply the broker's expected session generation/policy. */
int arcum_seal_verify_workload_pidfd(int pidfd,
                                     uint64_t expected_generation,
                                     uint32_t expected_policy_id,
                                     struct arcum_seal_workload_receipt *out);

/* Register a pre-exec'd, single-thread Guardian before ARM. Its TASK_STORAGE
 * role is not part of the kill inventory and it receives only reaper BPF commands. */
int arcum_seal_register_guardian_pidfd(int pidfd, uint64_t guardian_pid_tgid);
int arcum_seal_register_guardian_pidfd_slot(int pidfd, uint64_t guardian_pid_tgid, uint32_t slot);
int arcum_seal_unregister_guardian_pidfd_slot(uint32_t slot);
/* Guardian child: attach only the five inherited reaper descriptors, then
 * bind reaper authority to its own exact pid_tgid. */
int arcum_seal_guardian_attach(int revoke_link_fd, int kill_link_fd,
                               int stats_fd, int admission_state_fd,
                               int sealed_fd, uint64_t generation,
                               uint64_t lease_expires_ns);
int arcum_seal_guardian_prepare(void);
int arcum_seal_guardian_export_fds(int out_fds[5]);
int arcum_seal_guardian_export_owner_pidfd(void);
/* Synchronize the single pre-enrollment BPF group budget to the durable
 * broker-session generation. Owner thread only; must precede add_pidfd/arm. */
int arcum_seal_set_group_generation(uint64_t generation);
/* Enrol an already-open, read-only fs-verity SHA-256 executable descriptor.
 * The exact descriptor is retained until process exit; must precede arm. */
int arcum_seal_add_measured_exec_fd(int fd);
/* Read-only owner-thread lookup of a manifest-enrolled, FS-verity SHA-256
 * identity after the exec allow map is frozen by ARM. */
int arcum_seal_verify_measured_exec_identity(
    uint64_t device, uint64_t inode, uint64_t size,
    const uint8_t expected_sha256[32]);
/* Owner-thread read of the currently attached workload policy identifier. */
int arcum_seal_get_task_policy_id(uint32_t *policy_id_out);
/* Promote a pending pre-enrolled task to supervisor only after the broker
 * verifies the owner's signed session lease. Caller is the original seal
 * owner thread; subject must resolve to the retained pidfd identity. */
int arcum_seal_authorize_supervisor(uint64_t subject_pid_tgid,
                                    uint64_t generation,
                                    uint64_t lease_expires_ns,
                                    const uint8_t proof_digest[32]);

struct arcum_seal_supervisor_receipt {
    uint64_t group_id;
    uint64_t generation;
    uint64_t lease_expires_ns;
    uint64_t lease_cookie;
    uint32_t pid;
    uint32_t policy_id;
    uint32_t inventory_slot;
    uint32_t spawn_permit;
};
/* Read-only owner-thread verification of an already-authorized supervisor.
 * The caller supplies the exact verified lease expiry and proof digest used
 * by arcum_seal_authorize_supervisor(); no map is seeded or modified. */
int arcum_seal_verify_supervisor_pidfd(
    int pidfd, uint64_t expected_generation, uint32_t expected_policy_id,
    uint64_t expected_lease_expires_ns, const uint8_t proof_digest[32],
    struct arcum_seal_supervisor_receipt *out);
struct arcum_seal_reap_result {
    uint64_t matched;
    uint64_t signaled;
    uint64_t failed;
    uint64_t self_member; /* owner process is itself in the sealed supervisor group */
};
/* Exact owner thread only; scans the kernel task list and sends SIGKILL by
 * referenced task_struct for expired members. This reports signal acceptance,
 * not userspace wait/reap completion or race-free fork-drain acceptance. */
int arcum_seal_reap_expired_group(uint64_t generation,
                                  uint64_t lease_expires_ns,
                                  struct arcum_seal_reap_result *out);
/* Authenticated LOCK or socket-loss path: mark matching supervisor
 * records REVOKED, then SIGKILL matching enrolled group members. */
int arcum_seal_revoke_group_now(uint64_t generation,
                                struct arcum_seal_reap_result *out);
int arcum_seal_guardian_monitor(int owner_pidfd,
                                struct arcum_seal_reap_result *out);
int arcum_seal_guardian_monitor_standby(int primary_pidfd, int completion_fd,
                                        struct arcum_seal_reap_result *out);
int arcum_seal_arm(void);
int arcum_seal_selfcheck(void);
#ifdef ARCUM_LINK_TESTING
/* Only present in arcum-seal-try, never in production broker. */
int arcum_seal_test_ptrace_link_id(uint32_t *out);
int arcum_seal_test_kill_link_id(uint32_t *out);
int arcum_seal_test_replace_ptrace(void);
/* Destructive: ONLY a PID-1 disposable guest harness may invoke this. */
int arcum_seal_test_close_owned_links(void);
/* T-099: test-only bpffs pinning of own BPF LSM link instances. */
int arcum_seal_test_pin_owned_links(void);
/* Disposable-only deterministic fork/revoke interleaving support. */
int arcum_seal_test_prepare_held_fork(uint64_t user_address);
int arcum_seal_test_prepare_held_progress_reset(uint64_t user_address);
int arcum_seal_test_read_admission_state(uint64_t *state);
int arcum_seal_test_find_inventory_slot(uint32_t pid, uint32_t *slot);
int arcum_seal_test_inventory_snapshot(uint32_t *pids, uint32_t *roles,
                                       size_t capacity);
int arcum_seal_test_inventory_identity_count(size_t *count);
int arcum_seal_test_set_reaper_progress(uint32_t slot, uint32_t state);
int arcum_seal_test_get_reaper_progress(uint32_t slot, uint32_t *state);
int arcum_seal_test_guardian_reenrollment_denied(uint32_t slot,
                                                   uint64_t replacement_pid_tgid);
int arcum_seal_test_guardian_slot_empty(uint32_t slot);
int arcum_seal_test_pidfd_alive(int pidfd);

int arcum_seal_test_fail_next_supervisor_task_storage_update(int error_number);
int arcum_seal_test_fail_supervisor_task_storage_update_after(
    unsigned int successful_updates, int error_number);
int arcum_seal_test_fail_next_supervisor_inventory_update(int error_number);
int arcum_seal_test_read_supervisor_publication(int pidfd, uint32_t slot,
                                                 uint32_t *storage_role,
                                                 uint32_t *indexed_pid,
                                                 uint32_t *indexed_role);
int arcum_seal_test_read_sealed(uint32_t *value);
int arcum_seal_test_export_reaper_fds(int out_fds[2]);
/* Disposable CP059 verifier probe for map iteration and referenced task lookup. */
int arcum_seal_test_probe_bounded_map_iterator(void);
#endif
/* Pure path-layout gate: no Landlock syscall or privileges required. */
int arcum_landlock_layout_safe(const char *runtime_dir, const char *volume_path,
                               const char *policy_path);
int arcum_landlock_available(void);
int arcum_landlock_restrict(const char *runtime_dir, const char *volume_path,
                             const char *policy_path);
int arcum_landlock_restrict_apps(const char *runtime_dir,
                                 const char *volume_path,
                                 const char *policy_path,
                                 const char *apps_directory);
/* Pure kernel-label verifier; exact profile and enforce-mode only. */
int arcum_apparmor_label_enforcing(const char *label, size_t label_len,
                                   const char *profile);
int arcum_apparmor_available(void);
int arcum_apparmor_load(const char *profile_path);
int arcum_apparmor_apply(const char *profile_name);
int arcum_apparmor_current_is_enforcing(const char *profile_name);

#endif
