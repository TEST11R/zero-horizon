#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../include/zp_kernel_admission_rpc.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

struct __attribute__((packed)) zp_admission_request {
    uint32_t magic;
    uint16_t version;
    uint16_t operation;
    uint64_t sequence;
    uint64_t generation;
    uint64_t lease_expires_ns;
    uint32_t policy_id;
    uint32_t pid;
    uint32_t role;
    uint32_t integrity;
    uint32_t slot;
    uint32_t identity_source;
    int32_t signal_number;
    uint64_t start_ticks;
    uint64_t pid_ns_device;
    uint64_t pid_ns_inode;
    uint64_t exec_device;
    uint64_t exec_inode;
    uint64_t exec_size;
    int64_t exec_mtime_ns;
    uint8_t lease_proof_digest[32];
    uint8_t exec_sha256[32];
};

struct __attribute__((packed)) zp_admission_response {
    uint32_t magic;
    uint16_t version;
    uint16_t operation;
    uint64_t sequence;
    int32_t status;
    int32_t error_number;
};

_Static_assert(sizeof(struct zp_admission_request) == 180,
               "admission request wire ABI");
_Static_assert(sizeof(struct zp_admission_response) == 24,
               "admission response wire ABI");

static uint8_t digest_nonzero(const uint8_t digest[32]) {
    uint8_t value = 0;
    for (size_t i = 0; i < 32; i++) value |= digest[i];
    return value;
}

static int socket_is_seqpacket(int fd) {
    int type = 0;
    socklen_t size = sizeof type;
    if (fd < 0 || fcntl(fd, F_GETFD) < 0) return -1;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) != 0)
        return -1;
    if (type != SOCK_SEQPACKET) {
        errno = EPROTOTYPE;
        return -1;
    }
    return 0;
}

static int monotonic_now_ns(uint64_t *out) {
    struct timespec ts;
    if (!out || clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L ||
        (uint64_t)ts.tv_sec >
            (UINT64_MAX - (uint64_t)ts.tv_nsec) / UINT64_C(1000000000)) {
        errno = EOVERFLOW;
        return -1;
    }
    *out = (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec;
    return 0;
}

static int pidfd_read_target(int pidfd, pid_t *pid_out) {
    char path[96], buffer[4096];
    int n, fd;
    ssize_t got;

    if (pidfd < 0 || !pid_out || fcntl(pidfd, F_GETFD) < 0)
        return -1;
    n = snprintf(path, sizeof path, "/proc/self/fdinfo/%d", pidfd);
    if (n <= 0 || (size_t)n >= sizeof path) {
        errno = EOVERFLOW;
        return -1;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    do { got = read(fd, buffer, sizeof buffer - 1u); }
    while (got < 0 && errno == EINTR);
    {
        int saved = errno;
        if (close(fd) != 0) return -1;
        errno = saved;
    }
    if (got <= 0) {
        errno = got == 0 ? EPROTO : errno;
        return -1;
    }
    buffer[got] = '\0';
    char *line = buffer;
    while (line < buffer + got) {
        char *endline = strchr(line, '\n');
        if (!endline) endline = buffer + got;
        if ((size_t)(endline - line) >= 4u &&
            memcmp(line, "Pid:", 4u) == 0) {
            char *cursor = line + 4;
            while (cursor < endline &&
                   (*cursor == ' ' || *cursor == '\t'))
                cursor++;
            errno = 0;
            char *parsed_end = NULL;
            long value = strtol(cursor, &parsed_end, 10);
            if (errno != 0 || parsed_end == cursor ||
                parsed_end > endline || value <= 0 || value > INT_MAX) {
                errno = EPROTO;
                return -1;
            }
            while (parsed_end < endline &&
                   (*parsed_end == ' ' || *parsed_end == '\t'))
                parsed_end++;
            if (parsed_end != endline) {
                errno = EPROTO;
                return -1;
            }
            *pid_out = (pid_t)value;
            return 0;
        }
        line = endline + (endline < buffer + got);
    }
    errno = EPROTO;
    return -1;
}

static int pidfd_is_live(int pidfd) {
    struct pollfd p = {.fd = pidfd, .events = POLLIN, .revents = 0};
    int rc;
    do { rc = poll(&p, 1, 0); } while (rc < 0 && errno == EINTR);
    if (rc < 0) return -1;
    if (rc != 0 || (p.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
        errno = ESRCH;
        return -1;
    }
    return 0;
}

static int send_request(int socket_fd,
                        const struct zp_admission_request *request,
                        int pidfd) {
    struct msghdr message;
    struct iovec iov;
    char control[CMSG_SPACE(sizeof(int))];
    struct cmsghdr *cmsg;
    ssize_t sent;

    memset(&message, 0, sizeof message);
    memset(control, 0, sizeof control);
    iov.iov_base = (void *)request;
    iov.iov_len = sizeof *request;
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof control;
    cmsg = CMSG_FIRSTHDR(&message);
    if (!cmsg) {
        errno = EPROTO;
        return -1;
    }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &pidfd, sizeof pidfd);

    do { sent = sendmsg(socket_fd, &message, MSG_NOSIGNAL); }
    while (sent < 0 && errno == EINTR);
    if (sent != (ssize_t)sizeof *request) {
        if (sent >= 0) errno = EIO;
        return -1;
    }
    return 0;
}

static int receive_response(int socket_fd, uint16_t operation,
                            uint64_t sequence) {
    struct zp_admission_response response;
    ssize_t got;
    do { got = recv(socket_fd, &response, sizeof response, MSG_TRUNC); }
    while (got < 0 && errno == EINTR);
    if (got != (ssize_t)sizeof response ||
        response.magic != ZP_KERNEL_ADMISSION_RPC_MAGIC ||
        response.version != ZP_KERNEL_ADMISSION_RPC_VERSION ||
        response.operation != operation || response.sequence != sequence ||
        (response.status != 0 && response.status != -1)) {
        errno = EPROTO;
        return -1;
    }
    if (response.status != 0) {
        errno = response.error_number > 0 ? response.error_number : EACCES;
        return -1;
    }
    return 0;
}

static int client_exchange(struct zp_kernel_admission_rpc_client *client,
                           struct zp_admission_request *request, int pidfd) {
    uint64_t sequence;
    if (!client || socket_is_seqpacket(client->socket_fd) != 0 ||
        pidfd < 0)
        return -1;
    if (client->next_sequence == UINT64_MAX) {
        errno = EOVERFLOW;
        return -1;
    }
    sequence = ++client->next_sequence;
    request->magic = ZP_KERNEL_ADMISSION_RPC_MAGIC;
    request->version = ZP_KERNEL_ADMISSION_RPC_VERSION;
    request->sequence = sequence;
    request->generation = client->generation;
    request->lease_expires_ns = client->lease_expires_ns;
    request->policy_id = client->policy_id;
    memcpy(request->lease_proof_digest, client->proof_digest,
           sizeof request->lease_proof_digest);

    if (send_request(client->socket_fd, request, pidfd) != 0)
        return -1;
    return receive_response(client->socket_fd, request->operation, sequence);
}

int zp_kernel_admission_rpc_client_init(
    struct zp_kernel_admission_rpc_client *client, int socket_fd,
    uint64_t generation, uint32_t policy_id, uint64_t lease_expires_ns,
    const uint8_t proof_digest[32]) {
    if (!client || socket_is_seqpacket(socket_fd) != 0 ||
        generation == 0 || policy_id == 0 || lease_expires_ns == 0 ||
        !proof_digest || digest_nonzero(proof_digest) == 0) {
        if (errno == 0) errno = EINVAL;
        return -1;
    }
    memset(client, 0, sizeof *client);
    client->socket_fd = socket_fd;
    client->generation = generation;
    client->policy_id = policy_id;
    client->lease_expires_ns = lease_expires_ns;
    memcpy(client->proof_digest, proof_digest, sizeof client->proof_digest);
    client->supervisor_pidfd = -1;
    return 0;
}

int zp_kernel_admission_rpc_client_set_supervisor_pidfd(
    struct zp_kernel_admission_rpc_client *client, int pidfd) {
    if (!client || pidfd < 0 || fcntl(pidfd, F_GETFD) < 0) {
        errno = EINVAL;
        return -1;
    }
    if (client->supervisor_pidfd >= 0 &&
        client->supervisor_pidfd != pidfd) {
        errno = EBUSY;
        return -1;
    }
    client->supervisor_pidfd = pidfd;
    return 0;
}

int zp_kernel_admission_rpc_verify_supervisor(uint64_t generation,
                                              void *context) {
    struct zp_kernel_admission_rpc_client *client = context;
    struct zp_admission_request request;
    int pidfd, rc, saved;
    int owned = 0;
    pid_t pid = getpid();

    if (!client || generation != client->generation || pid <= 0) {
        errno = ESTALE;
        return -1;
    }
    pidfd = client->supervisor_pidfd;
    if (pidfd < 0) {
        pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
        if (pidfd < 0) return -1;
        owned = 1;
    }
    memset(&request, 0, sizeof request);
    request.operation = ZP_KERNEL_ADMISSION_RPC_VERIFY_SUPERVISOR;
    request.pid = (uint32_t)pid;
    rc = client_exchange(client, &request, pidfd);
    saved = errno;
    if (owned) close(pidfd);
    errno = saved;
    return rc;
}

int zp_kernel_admission_rpc_verify_workload(
    int pidfd, const struct zp_process_ref *ref, void *context) {
    struct zp_kernel_admission_rpc_client *client = context;
    struct zp_admission_request request;

    if (!client || !ref || pidfd < 0 ||
        ref->generation != client->generation || ref->pid <= 0 ||
        ref->exec_integrity != ZP_EXEC_INTEGRITY_FSVERITY_SHA256 ||
        (ref->role < ZP_ROLE_SUPERVISOR || ref->role > ZP_ROLE_PROVIDER) ||
        (ref->identity_source != ZP_IDENTITY_SOURCE_PROCFS &&
         ref->identity_source != ZP_IDENTITY_SOURCE_KERNEL_PIDFD) ||
        digest_nonzero(ref->exec_sha256) == 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    memset(&request, 0, sizeof request);
    request.operation = ZP_KERNEL_ADMISSION_RPC_VERIFY_WORKLOAD;
    request.pid = (uint32_t)ref->pid;
    request.role = (uint32_t)ref->role;
    request.integrity = ref->exec_integrity;
    request.slot = ref->slot;
    request.identity_source = ref->identity_source;
    request.start_ticks = ref->start_ticks;
    request.pid_ns_device = ref->pid_ns_device;
    request.pid_ns_inode = ref->pid_ns_inode;
    request.exec_device = ref->exec_device;
    request.exec_inode = ref->exec_inode;
    request.exec_size = ref->exec_size;
    request.exec_mtime_ns = ref->exec_mtime_ns;
    memcpy(request.exec_sha256, ref->exec_sha256,
           sizeof request.exec_sha256);
    return client_exchange(client, &request, pidfd);
}

int zp_kernel_admission_rpc_signal_workload(
    int pidfd, const struct zp_process_ref *ref, int signal_number,
    void *context) {
    struct zp_kernel_admission_rpc_client *client = context;
    struct zp_admission_request request;
    if (!client || !ref || pidfd < 0 ||
        (signal_number != SIGTERM && signal_number != SIGKILL) ||
        ref->generation != client->generation || ref->pid <= 0 ||
        ref->exec_integrity != ZP_EXEC_INTEGRITY_FSVERITY_SHA256 ||
        (ref->role < ZP_ROLE_SUPERVISOR || ref->role > ZP_ROLE_PROVIDER) ||
        (ref->identity_source != ZP_IDENTITY_SOURCE_PROCFS &&
         ref->identity_source != ZP_IDENTITY_SOURCE_KERNEL_PIDFD) ||
        digest_nonzero(ref->exec_sha256) == 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    memset(&request, 0, sizeof request);
    request.operation = ZP_KERNEL_ADMISSION_RPC_SIGNAL_WORKLOAD;
    request.pid = (uint32_t)ref->pid;
    request.role = (uint32_t)ref->role;
    request.integrity = ref->exec_integrity;
    request.slot = ref->slot;
    request.identity_source = ref->identity_source;
    request.signal_number = signal_number;
    request.start_ticks = ref->start_ticks;
    request.pid_ns_device = ref->pid_ns_device;
    request.pid_ns_inode = ref->pid_ns_inode;
    request.exec_device = ref->exec_device;
    request.exec_inode = ref->exec_inode;
    request.exec_size = ref->exec_size;
    request.exec_mtime_ns = ref->exec_mtime_ns;
    memcpy(request.exec_sha256, ref->exec_sha256,
           sizeof request.exec_sha256);
    return client_exchange(client, &request, pidfd);
}

static int receive_request(int socket_fd,
                           struct zp_admission_request *request,
                           int *pidfd_out) {
    struct msghdr message;
    struct iovec iov;
    char control[CMSG_SPACE(sizeof(int) * 4u)];
    ssize_t got;
    int received_fd = -1;
    unsigned int descriptor_count = 0;
    int bad_control = 0;

    if (!request || !pidfd_out) {
        errno = EINVAL;
        return -1;
    }
    *pidfd_out = -1;
    memset(&message, 0, sizeof message);
    memset(control, 0, sizeof control);
    iov.iov_base = request;
    iov.iov_len = sizeof *request;
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof control;
    do {
        got = recvmsg(socket_fd, &message, MSG_CMSG_CLOEXEC | MSG_TRUNC);
    } while (got < 0 && errno == EINTR);
    if (got < 0) return -1;

    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&message);
         cmsg != NULL; cmsg = CMSG_NXTHDR(&message, cmsg)) {
        if (cmsg->cmsg_level != SOL_SOCKET ||
            cmsg->cmsg_type != SCM_RIGHTS ||
            cmsg->cmsg_len < CMSG_LEN(sizeof(int))) {
            bad_control = 1;
            continue;
        }
        size_t bytes = cmsg->cmsg_len - CMSG_LEN(0);
        size_t count = bytes / sizeof(int);
        if (bytes % sizeof(int) != 0) bad_control = 1;
        int *fds = (int *)CMSG_DATA(cmsg);
        for (size_t i = 0; i < count; i++) {
            if (descriptor_count == 0) received_fd = fds[i];
            else close(fds[i]);
            descriptor_count++;
        }
    }
    if (got != (ssize_t)sizeof *request ||
        (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 ||
        bad_control || descriptor_count != 1u || received_fd < 0) {
        if (received_fd >= 0) close(received_fd);
        errno = EPROTO;
        return -1;
    }
    *pidfd_out = received_fd;
    return 0;
}

static int response_send(int socket_fd, uint16_t operation,
                         uint64_t sequence, int status, int error_number) {
    struct zp_admission_response response;
    ssize_t sent;
    memset(&response, 0, sizeof response);
    response.magic = ZP_KERNEL_ADMISSION_RPC_MAGIC;
    response.version = ZP_KERNEL_ADMISSION_RPC_VERSION;
    response.operation = operation;
    response.sequence = sequence;
    response.status = status;
    response.error_number = status == 0 ? 0 :
        (error_number > 0 ? error_number : EACCES);
    do { sent = send(socket_fd, &response, sizeof response, MSG_NOSIGNAL); }
    while (sent < 0 && errno == EINTR);
    if (sent != (ssize_t)sizeof response) {
        if (sent >= 0) errno = EIO;
        return -1;
    }
    return 0;
}

int zp_kernel_admission_rpc_serve_one(
    int socket_fd, struct zp_kernel_admission_rpc_owner *owner) {
    struct zp_admission_request request;
    struct zp_process_ref ref;
    uint64_t now_ns = 0;
    uint8_t proof_diff = 0;
    pid_t target_pid = -1;
    int pidfd = -1, rc = -1, saved = EPROTO;
    int received = 0;

    if (socket_is_seqpacket(socket_fd) != 0 || !owner ||
        !owner->verify_supervisor || !owner->verify_workload ||
        !owner->signal_workload || owner->generation == 0 || owner->policy_id == 0 ||
        owner->lease_expires_ns == 0 ||
        owner->expected_supervisor_pid <= 0 ||
        digest_nonzero(owner->proof_digest) == 0) {
        if (errno == 0) errno = EINVAL;
        return -1;
    }
    memset(&request, 0, sizeof request);
    if (receive_request(socket_fd, &request, &pidfd) != 0) {
        saved = errno;
        return response_send(socket_fd, 0, 0, -1, saved);
    }
    received = 1;

    if (request.magic != ZP_KERNEL_ADMISSION_RPC_MAGIC ||
        request.version != ZP_KERNEL_ADMISSION_RPC_VERSION ||
        request.sequence == 0 || request.sequence <= owner->last_sequence ||
        request.generation != owner->generation ||
        request.policy_id != owner->policy_id ||
        request.lease_expires_ns != owner->lease_expires_ns ||
        (request.operation == ZP_KERNEL_ADMISSION_RPC_VERIFY_SUPERVISOR &&
         request.identity_source != ZP_IDENTITY_SOURCE_PROCFS) ||
        ((request.operation == ZP_KERNEL_ADMISSION_RPC_VERIFY_WORKLOAD ||
          request.operation == ZP_KERNEL_ADMISSION_RPC_SIGNAL_WORKLOAD) &&
         request.identity_source != ZP_IDENTITY_SOURCE_PROCFS &&
         request.identity_source != ZP_IDENTITY_SOURCE_KERNEL_PIDFD) ||
        (request.operation != ZP_KERNEL_ADMISSION_RPC_VERIFY_SUPERVISOR &&
         request.operation != ZP_KERNEL_ADMISSION_RPC_VERIFY_WORKLOAD &&
         request.operation != ZP_KERNEL_ADMISSION_RPC_SIGNAL_WORKLOAD)) {
        saved = request.generation != owner->generation ? ESTALE : EPROTO;
        goto done;
    }
    for (size_t i = 0; i < sizeof request.lease_proof_digest; i++)
        proof_diff |= (uint8_t)(request.lease_proof_digest[i] ^
                                owner->proof_digest[i]);
    if (request.operation == ZP_KERNEL_ADMISSION_RPC_VERIFY_SUPERVISOR) {
        /* The supervisor request carries only the lease proof. */
        if (proof_diff != 0 || digest_nonzero(request.exec_sha256) != 0 ||
            request.pid != (uint32_t)owner->expected_supervisor_pid ||
            request.role != 0 || request.integrity != 0 || request.slot != 0 ||
            request.start_ticks != 0 || request.pid_ns_device != 0 ||
            request.pid_ns_inode != 0 || request.exec_device != 0 ||
            request.exec_inode != 0 || request.exec_size != 0 ||
            request.exec_mtime_ns != 0) {
            saved = EKEYREJECTED;
            goto done;
        }
    } else if (request.operation == ZP_KERNEL_ADMISSION_RPC_VERIFY_WORKLOAD ||
               request.operation == ZP_KERNEL_ADMISSION_RPC_SIGNAL_WORKLOAD) {
        if (proof_diff != 0 || request.role < ZP_ROLE_SUPERVISOR ||
            request.role > ZP_ROLE_PROVIDER ||
            request.integrity != ZP_EXEC_INTEGRITY_FSVERITY_SHA256 ||
            digest_nonzero(request.exec_sha256) == 0 ||
            (request.operation == ZP_KERNEL_ADMISSION_RPC_VERIFY_WORKLOAD &&
             request.signal_number != 0) ||
            (request.operation == ZP_KERNEL_ADMISSION_RPC_SIGNAL_WORKLOAD &&
             request.signal_number != SIGTERM &&
             request.signal_number != SIGKILL)) {
            saved = EKEYREJECTED;
            goto done;
        }
    } else {
        saved = EOPNOTSUPP;
        goto done;
    }
    if (pidfd_is_live(pidfd) != 0 ||
        pidfd_read_target(pidfd, &target_pid) != 0 ||
        target_pid != (pid_t)request.pid) {
        saved = errno ? errno : ESTALE;
        goto done;
    }
    if (monotonic_now_ns(&now_ns) != 0 || owner->lease_expires_ns <= now_ns) {
        saved = errno ? errno : ETIMEDOUT;
        goto done;
    }

    owner->last_sequence = request.sequence;
    if (request.operation == ZP_KERNEL_ADMISSION_RPC_VERIFY_SUPERVISOR) {
        rc = owner->verify_supervisor(pidfd, request.generation,
                                      request.policy_id,
                                      request.lease_expires_ns,
                                      owner->proof_digest,
                                      owner->context);
    } else {
        memset(&ref, 0, sizeof ref);
        ref.generation = request.generation;
        ref.start_ticks = request.start_ticks;
        ref.pid_ns_device = request.pid_ns_device;
        ref.pid_ns_inode = request.pid_ns_inode;
        ref.exec_device = request.exec_device;
        ref.exec_inode = request.exec_inode;
        ref.exec_size = request.exec_size;
        ref.exec_mtime_ns = request.exec_mtime_ns;
        memcpy(ref.exec_sha256, request.exec_sha256,
               sizeof ref.exec_sha256);
        ref.exec_integrity = request.integrity;
        ref.identity_source = request.identity_source;
        ref.slot = request.slot;
        ref.pid = (pid_t)request.pid;
        ref.role = (enum zp_member_role)request.role;
        rc = owner->verify_workload(pidfd, &ref, request.policy_id,
                                    owner->context);
        if (rc == 0 &&
            request.operation == ZP_KERNEL_ADMISSION_RPC_SIGNAL_WORKLOAD) {
            /* Verify again inside the owner signal callback immediately
             * before delivery. The supervisor never signals protected tasks. */
            rc = owner->signal_workload(pidfd, &ref, request.policy_id,
                                        request.signal_number,
                                        owner->context);
        }
    }
    saved = rc == 0 ? 0 : (errno ? errno : EKEYREJECTED);

done:
    if (received && pidfd >= 0) close(pidfd);
    if (response_send(socket_fd, request.operation, request.sequence,
                      rc == 0 && saved == 0 ? 0 : -1, saved) != 0)
        return -1;
    return 0;
}
