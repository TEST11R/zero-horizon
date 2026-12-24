#include "admission_owner.h"

#include <errno.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <string.h>
#include <time.h>

static int digest_is_nonzero(const uint8_t digest[32]) {
    uint8_t value = 0;
    if (!digest) return 0;
    for (size_t i = 0; i < 32; i++) value |= digest[i];
    return value != 0;
}

static int digest_equal(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t difference = 0;
    if (!a || !b) return 0;
    for (size_t i = 0; i < 32; i++)
        difference |= (uint8_t)(a[i] ^ b[i]);
    return difference == 0;
}

static int monotonic_now_ns(uint64_t *out) {
    struct timespec now;
    if (!out || clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;
    if (now.tv_sec < 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1000000000L ||
        (uint64_t)now.tv_sec >
            (UINT64_MAX - (uint64_t)now.tv_nsec) / UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    *out = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
           (uint64_t)now.tv_nsec;
    return 0;
}

static int verify_supervisor(int pidfd, uint64_t generation,
                             uint32_t policy_id, uint64_t lease_expires_ns,
                             const uint8_t proof_digest[32], void *opaque) {
    struct arcum_admission_owner_context *context = opaque;
    struct arcum_seal_supervisor_receipt receipt;
    uint64_t now_ns;

    if (!context || pidfd < 0 ||
        generation != context->generation ||
        policy_id != context->policy_id ||
        lease_expires_ns != context->lease_expires_ns ||
        !digest_equal(proof_digest, context->lease_proof_digest)) {
        errno = EKEYREJECTED;
        return -1;
    }
    if (monotonic_now_ns(&now_ns) != 0)
        return -1;
    if (lease_expires_ns <= now_ns) {
        errno = ETIMEDOUT;
        return -1;
    }
    memset(&receipt, 0, sizeof receipt);
    if (arcum_seal_verify_supervisor_pidfd(
            pidfd, generation, policy_id, lease_expires_ns,
            context->lease_proof_digest, &receipt) != 0)
        return -1;
    if (receipt.pid != (uint32_t)context->supervisor_pid ||
        receipt.generation != context->generation ||
        receipt.policy_id != context->policy_id ||
        receipt.lease_expires_ns != context->lease_expires_ns ||
        receipt.group_id == 0 || receipt.lease_cookie == 0 ||
        receipt.inventory_slot < 64u || receipt.inventory_slot >= 128u) {
        memset(&receipt, 0, sizeof receipt);
        errno = EKEYREJECTED;
        return -1;
    }
    if (context->group_id == 0)
        context->group_id = receipt.group_id;
    else if (context->group_id != receipt.group_id) {
        memset(&receipt, 0, sizeof receipt);
        errno = ESTALE;
        return -1;
    }
    memset(&receipt, 0, sizeof receipt);
    return 0;
}

static int verify_workload(int pidfd, const struct zp_process_ref *ref,
                           uint32_t policy_id, void *opaque) {
    struct arcum_admission_owner_context *context = opaque;
    struct arcum_seal_workload_receipt receipt;
    uint64_t now_ns;
    uint8_t digest_nonzero = 0;

    if (!context || !ref || pidfd < 0 ||
        policy_id != context->policy_id ||
        ref->generation != context->generation ||
        ref->pid <= 0 || ref->role < ZP_ROLE_SUPERVISOR ||
        ref->role > ZP_ROLE_PROVIDER ||
        ref->exec_integrity != ZP_EXEC_INTEGRITY_FSVERITY_SHA256 ||
        ref->exec_device == 0 || ref->exec_inode == 0 ||
        ref->exec_size == 0 ||
        (ref->identity_source == ZP_IDENTITY_SOURCE_KERNEL_PIDFD &&
         (ref->start_ticks != 0 || ref->pid_ns_device != 0 ||
          ref->pid_ns_inode != 0)) ||
        (ref->identity_source == ZP_IDENTITY_SOURCE_PROCFS &&
         (ref->start_ticks == 0 || ref->pid_ns_inode == 0)) ||
        (ref->identity_source != ZP_IDENTITY_SOURCE_KERNEL_PIDFD &&
         ref->identity_source != ZP_IDENTITY_SOURCE_PROCFS)) {
        errno = EKEYREJECTED;
        return -1;
    }
    for (size_t i = 0; i < sizeof ref->exec_sha256; i++)
        digest_nonzero |= ref->exec_sha256[i];
    if (digest_nonzero == 0) {
        errno = EKEYREJECTED;
        return -1;
    }

    memset(&receipt, 0, sizeof receipt);
    if (arcum_seal_verify_workload_pidfd(
            pidfd, context->generation, context->policy_id, &receipt) != 0)
        return -1;
    if (receipt.pid != (uint32_t)ref->pid ||
        receipt.generation != context->generation ||
        receipt.policy_id != context->policy_id ||
        receipt.group_id == 0 ||
        (context->group_id != 0 && receipt.group_id != context->group_id) ||
        receipt.start_time == 0 ||
        receipt.lease_expires_ns == 0) {
        memset(&receipt, 0, sizeof receipt);
        errno = EKEYREJECTED;
        return -1;
    }
    if (monotonic_now_ns(&now_ns) != 0) {
        memset(&receipt, 0, sizeof receipt);
        return -1;
    }
    if (receipt.lease_expires_ns <= now_ns) {
        memset(&receipt, 0, sizeof receipt);
        errno = ETIMEDOUT;
        return -1;
    }
    /* Bind the supervisor-supplied image identity to the immutable owner
     * allow-map entry and the retained source FD, not merely to a digest sent
     * over the RPC channel. The kernel bprm LSM remains final exec authority. */
    if (arcum_seal_verify_measured_exec_identity(
            ref->exec_device, ref->exec_inode, ref->exec_size,
            ref->exec_sha256) != 0) {
        memset(&receipt, 0, sizeof receipt);
        return -1;
    }
    memset(&receipt, 0, sizeof receipt);
    return 0;
}

static int signal_workload(int pidfd, const struct zp_process_ref *ref,
                           uint32_t policy_id, int signal_number,
                           void *opaque) {
    struct arcum_admission_owner_context *context = opaque;
    if (!context || !ref || pidfd < 0 ||
        policy_id != context->policy_id ||
        ref->generation != context->generation ||
        ref->role != ZP_ROLE_PROVIDER ||
        (signal_number != SIGTERM && signal_number != SIGKILL)) {
        errno = EKEYREJECTED;
        return -1;
    }
    /* Re-read TASK_STORAGE, inventory, identity index, lease and budget
     * immediately before signal delivery. This callback runs only on the
     * original seal-owner thread, which is the explicit BPF task_kill actor. */
    if (verify_workload(pidfd, ref, policy_id, context) != 0)
        return -1;
#ifdef SYS_pidfd_send_signal
    return (int)syscall(SYS_pidfd_send_signal, pidfd, signal_number, NULL, 0u);
#else
    errno = ENOSYS;
    return -1;
#endif
}

int arcum_admission_owner_configure(
    struct zp_kernel_admission_rpc_owner *owner,
    struct arcum_admission_owner_context *context,
    uint64_t generation, uint32_t policy_id,
    uint64_t lease_expires_ns, pid_t supervisor_pid,
    const uint8_t lease_proof_digest[32]) {
    uint64_t now_ns;

    if (!owner || !context || generation == 0 || policy_id == 0 ||
        lease_expires_ns == 0 || supervisor_pid <= 0 ||
        !digest_is_nonzero(lease_proof_digest)) {
        errno = EINVAL;
        return -1;
    }
    if (monotonic_now_ns(&now_ns) != 0)
        return -1;
    if (lease_expires_ns <= now_ns) {
        errno = ETIMEDOUT;
        return -1;
    }

    memset(context, 0, sizeof *context);
    context->generation = generation;
    context->policy_id = policy_id;
    context->lease_expires_ns = lease_expires_ns;
    context->supervisor_pid = supervisor_pid;
    memcpy(context->lease_proof_digest, lease_proof_digest,
           sizeof context->lease_proof_digest);

    memset(owner, 0, sizeof *owner);
    owner->generation = generation;
    owner->policy_id = policy_id;
    owner->lease_expires_ns = lease_expires_ns;
    owner->expected_supervisor_pid = supervisor_pid;
    memcpy(owner->proof_digest, lease_proof_digest,
           sizeof owner->proof_digest);
    owner->verify_supervisor = verify_supervisor;
    owner->verify_workload = verify_workload;
    owner->signal_workload = signal_workload;
    owner->context = context;
    return 0;
}

void arcum_admission_owner_clear(
    struct zp_kernel_admission_rpc_owner *owner,
    struct arcum_admission_owner_context *context) {
    if (owner) memset(owner, 0, sizeof *owner);
    if (context) memset(context, 0, sizeof *context);
}
