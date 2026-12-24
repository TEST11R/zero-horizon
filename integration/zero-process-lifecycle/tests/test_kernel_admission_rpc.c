#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "zp_kernel_admission_rpc.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c, m) do { if (!(c)) { \
    fprintf(stderr, "FAIL %s:%d: %s errno=%d\n", \
            __FILE__, __LINE__, (m), errno); return -1; } } while (0)

struct owner_test_context {
    pid_t owner_pid;
    pid_t supervisor_pid;
    uint64_t generation;
    uint32_t policy_id;
    uint64_t lease_expires_ns;
    uint8_t proof_digest[32];
    int supervisor_calls;
    int workload_calls;
    int signal_calls;
};

static int supervisor_verify(int pidfd, uint64_t generation,
                             uint32_t policy_id, uint64_t lease_expires_ns,
                             const uint8_t proof_digest[32], void *opaque) {
    struct owner_test_context *ctx = opaque;
    struct pollfd p = {.fd = pidfd, .events = POLLIN, .revents = 0};
    if (!ctx || getpid() != ctx->owner_pid ||
        generation != ctx->generation || policy_id != ctx->policy_id ||
        lease_expires_ns != ctx->lease_expires_ns ||
        memcmp(proof_digest, ctx->proof_digest, 32) != 0 ||
        fcntl(pidfd, F_GETFD) < 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    if (poll(&p, 1, 0) != 0 || p.revents != 0) {
        errno = ESRCH;
        return -1;
    }
    ctx->supervisor_calls++;
    return 0;
}

static int workload_verify(int pidfd, const struct zp_process_ref *ref,
                           uint32_t policy_id, void *opaque) {
    struct owner_test_context *ctx = opaque;
    struct pollfd p = {.fd = pidfd, .events = POLLIN, .revents = 0};
    if (!ctx || getpid() != ctx->owner_pid || !ref ||
        policy_id != ctx->policy_id || ref->generation != ctx->generation ||
        ref->pid <= 0 || ref->role != ZP_ROLE_PROVIDER ||
        ref->exec_integrity != ZP_EXEC_INTEGRITY_FSVERITY_SHA256 ||
        ref->exec_sha256[0] != 0x42 ||
        ref->exec_device != 3 || ref->exec_inode != 4 ||
        fcntl(pidfd, F_GETFD) < 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    if (poll(&p, 1, 0) != 0 || p.revents != 0) {
        errno = ESRCH;
        return -1;
    }
    ctx->workload_calls++;
    return 0;
}

static int workload_signal(int pidfd, const struct zp_process_ref *ref,
                           uint32_t policy_id, int signal_number,
                           void *opaque) {
    struct owner_test_context *ctx = opaque;
    if (!ctx || getpid() != ctx->owner_pid || !ref ||
        policy_id != ctx->policy_id || ref->generation != ctx->generation ||
        ref->role != ZP_ROLE_PROVIDER ||
        (signal_number != SIGTERM && signal_number != SIGKILL) ||
        fcntl(pidfd, F_GETFD) < 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    ctx->signal_calls++;
    return (int)syscall(SYS_pidfd_send_signal, pidfd, signal_number, NULL, 0u);
}

static int monotonic_after(uint64_t *out) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 ||
        (uint64_t)ts.tv_sec > (UINT64_MAX - (uint64_t)ts.tv_nsec) /
                               UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    *out = (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec + UINT64_C(60000000000);
    return 0;
}

static int child_client(int socket_fd, uint64_t expiry,
                        const uint8_t proof[32]) {
    struct zp_kernel_admission_rpc_client client;
    struct zp_process_ref ref;
    pid_t workload;
    int workload_pidfd = -1;
    int status = 0;

    if (zp_kernel_admission_rpc_client_init(&client, socket_fd, 7, 3,
                                             expiry, proof) != 0)
        return 10;
    if (zp_kernel_admission_rpc_verify_supervisor(7, &client) != 0)
        return 11;

    workload = fork();
    if (workload < 0) return 12;
    if (workload == 0) {
        for (;;) pause();
    }
    workload_pidfd = (int)syscall(SYS_pidfd_open, workload, 0);
    if (workload_pidfd < 0) {
        (void)kill(workload, SIGKILL);
        (void)waitpid(workload, NULL, 0);
        return 13;
    }

    memset(&ref, 0, sizeof ref);
    ref.generation = 7;
    ref.start_ticks = 123;
    ref.pid_ns_device = 1;
    ref.pid_ns_inode = 2;
    ref.exec_device = 3;
    ref.exec_inode = 4;
    ref.exec_size = 4096;
    ref.exec_mtime_ns = 55;
    memset(ref.exec_sha256, 0x42, sizeof ref.exec_sha256);
    ref.exec_integrity = ZP_EXEC_INTEGRITY_FSVERITY_SHA256;
    ref.slot = 5;
    ref.pid = workload;
    ref.role = ZP_ROLE_PROVIDER;

    if (zp_kernel_admission_rpc_verify_workload(
            workload_pidfd, &ref, &client) != 0) {
        status = 14;
        goto done;
    }

    /* Owner callback denies an unexpected measured digest. */
    ref.exec_sha256[0] = 0x43;
    errno = 0;
    if (zp_kernel_admission_rpc_verify_workload(
            workload_pidfd, &ref, &client) != -1 ||
        errno != EKEYREJECTED) {
        status = 15;
        goto done;
    }
    ref.exec_sha256[0] = 0x42;
    if (zp_kernel_admission_rpc_signal_workload(
            workload_pidfd, &ref, SIGTERM, &client) != 0) {
        status = 19;
        goto done;
    }

    /* A stale generation is rejected by the owner before invoking BPF. */
    client.generation = 8;
    errno = 0;
    if (zp_kernel_admission_rpc_verify_supervisor(8, &client) != -1 ||
        errno != ESTALE) {
        status = 16;
        goto done;
    }

    /* Replaying an older sequence on the same inherited socket is rejected. */
    client.generation = 7;
    client.next_sequence = 0;
    errno = 0;
    if (zp_kernel_admission_rpc_verify_supervisor(7, &client) != -1 ||
        errno != EPROTO) {
        status = 17;
        goto done;
    }

done:
    if (workload_pidfd >= 0) close(workload_pidfd);
    if (kill(workload, SIGKILL) != 0 && errno != ESRCH) status = 18;
    {
        int child_status = 0;
        while (waitpid(workload, &child_status, 0) < 0 && errno == EINTR) {}
    }
    memset(&client, 0, sizeof client);
    close(socket_fd);
    return status;
}

static int test_owner_thread_pidfd_rpc(void) {
    int sockets[2] = {-1, -1};
    pid_t supervisor;
    struct owner_test_context context;
    struct zp_kernel_admission_rpc_owner owner;
    uint64_t expiry = 0;
    uint8_t proof[32];

    CHECK(monotonic_after(&expiry) == 0, "compute positive lease expiry");
    memset(proof, 0xa5, sizeof proof);
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) == 0,
          "create private owner/supervisor socketpair");
    {
        struct timeval timeout = {.tv_sec = 5, .tv_usec = 0};
        CHECK(setsockopt(sockets[0], SOL_SOCKET, SO_RCVTIMEO,
                         &timeout, sizeof timeout) == 0 &&
              setsockopt(sockets[0], SOL_SOCKET, SO_SNDTIMEO,
                         &timeout, sizeof timeout) == 0 &&
              setsockopt(sockets[1], SOL_SOCKET, SO_RCVTIMEO,
                         &timeout, sizeof timeout) == 0 &&
              setsockopt(sockets[1], SOL_SOCKET, SO_SNDTIMEO,
                         &timeout, sizeof timeout) == 0,
              "bound RPC socket blocking time");
    }

    supervisor = fork();
    CHECK(supervisor >= 0, "fork secret-free supervisor RPC fixture");
    if (supervisor == 0) {
        close(sockets[0]);
        _exit(child_client(sockets[1], expiry, proof));
    }

    close(sockets[1]);
    memset(&context, 0, sizeof context);
    context.owner_pid = getpid();
    context.supervisor_pid = supervisor;
    context.generation = 7;
    context.policy_id = 3;
    context.lease_expires_ns = expiry;
    memcpy(context.proof_digest, proof, sizeof proof);

    memset(&owner, 0, sizeof owner);
    owner.generation = context.generation;
    owner.policy_id = context.policy_id;
    owner.lease_expires_ns = context.lease_expires_ns;
    owner.expected_supervisor_pid = supervisor;
    memcpy(owner.proof_digest, proof, sizeof proof);
    owner.verify_supervisor = supervisor_verify;
    owner.verify_workload = workload_verify;
    owner.signal_workload = workload_signal;
    owner.context = &context;

    /* Child performs four sequential requests. Each call executes the
     * verifier callbacks here, on the original owner thread. */
    for (unsigned int i = 0; i < 5; i++)
        CHECK(zp_kernel_admission_rpc_serve_one(sockets[0], &owner) == 0,
              "serve one pidfd request on owner thread");

    int status = 0;
    pid_t waited;
    do { waited = waitpid(supervisor, &status, 0); }
    while (waited < 0 && errno == EINTR);
    close(sockets[0]);
    CHECK(waited == supervisor && WIFEXITED(status) &&
          WEXITSTATUS(status) == 0,
          "supervisor client completes success/negative/replay cases");
    CHECK(context.supervisor_calls == 1 && context.workload_calls == 2 &&
          context.signal_calls == 1,
          "only valid supervisor/workload/signal requests reach owner callbacks");
    CHECK(owner.last_sequence == 4,
          "owner tracks strictly increasing non-replayed request sequence");
    puts("PASS admission RPC transfers supervisor/workload pidfds by SCM_RIGHTS to the original owner thread");
    puts("PASS RPC binds peer PID, session generation, policy, lease proof, workload ref and measured digest");
    puts("PASS RPC rejects stale generation, wrong image digest and replayed request sequence");
    puts("PASS workload TERM is delivered only through the original owner-thread pidfd callback");
    memset(proof, 0, sizeof proof);
    memset(&context, 0, sizeof context);
    memset(&owner, 0, sizeof owner);
    return 0;
}

int main(void) {
    if (test_owner_thread_pidfd_rpc() != 0)
        return 1;
    puts("PASS all kernel-admission RPC tests");
    return 0;
}
