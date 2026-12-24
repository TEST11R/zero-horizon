#include "arcum.h"
#include "admission_owner.h"
#include "measured_exec.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fsverity.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static pid_t measured_spawn_paused_pidfd(int *pidfd_out) {
#if defined(SYS_clone3)
    struct clone_args args;
    if (!pidfd_out) { errno = EINVAL; return -1; }
    *pidfd_out = -1;
    memset(&args, 0, sizeof args);
    args.flags = CLONE_PIDFD;
    args.pidfd = (uint64_t)(uintptr_t)pidfd_out;
    args.exit_signal = SIGCHLD;
    pid_t pid = (pid_t)syscall(SYS_clone3, &args, sizeof args);
    if (pid == 0) {
        for (;;) pause();
    }
    return pid;
#else
    (void)pidfd_out;
    errno = ENOSYS;
    return -1;
#endif
}



#define MEASURED_GUARDIAN_WIRE_MAGIC UINT32_C(0x5a475731)
#define MEASURED_GUARDIAN_FD_COUNT 8u

struct measured_guardian_wire {
    uint32_t magic;
    uint32_t status;
    uint64_t pid_tgid;
    uint64_t generation;
    uint64_t lease_expires_ns;
};

static int measured_guardian_send_ready(int sock, uint64_t identity) {
    struct measured_guardian_wire ready = {
        .magic = MEASURED_GUARDIAN_WIRE_MAGIC,
        .pid_tgid = identity,
    };
    ssize_t n;
    do { n = send(sock, &ready, sizeof ready, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof ready ? 0 : -1;
}

static int measured_guardian_send_fds(
    int sock, const struct measured_guardian_wire *wire,
    const int fds[MEASURED_GUARDIAN_FD_COUNT]) {
    char control[CMSG_SPACE(sizeof(int) * MEASURED_GUARDIAN_FD_COUNT)];
    struct iovec iov = {.iov_base = (void *)wire, .iov_len = sizeof *wire};
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    memset(control, 0, sizeof control);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg) { errno = EPROTO; return -1; }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len =
        CMSG_LEN(sizeof(int) * MEASURED_GUARDIAN_FD_COUNT);
    memcpy(CMSG_DATA(cmsg), fds,
           sizeof(int) * MEASURED_GUARDIAN_FD_COUNT);
    ssize_t n;
    do { n = sendmsg(sock, &msg, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof *wire ? 0 : -1;
}

static int measured_guardian_recv_fds(
    int sock, struct measured_guardian_wire *wire,
    int fds[MEASURED_GUARDIAN_FD_COUNT]) {
    char control[CMSG_SPACE(sizeof(int) * MEASURED_GUARDIAN_FD_COUNT)];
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
        wire->magic != MEASURED_GUARDIAN_WIRE_MAGIC) {
        errno = EPROTO;
        return -1;
    }
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET ||
        cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len !=
            CMSG_LEN(sizeof(int) * MEASURED_GUARDIAN_FD_COUNT)) {
        errno = EPROTO;
        return -1;
    }
    memcpy(fds, CMSG_DATA(cmsg),
           sizeof(int) * MEASURED_GUARDIAN_FD_COUNT);
    return 0;
}

static int measured_guardian_worker_main(void) {
    const int sock = 3;
    int fds[MEASURED_GUARDIAN_FD_COUNT];
    for (size_t i = 0; i < MEASURED_GUARDIAN_FD_COUNT; i++)
        fds[i] = -1;
    if (arcum_seal_guardian_prepare() != 0 ||
        arcum_seccomp_deny_dangerous() != 0) {
        perror("measured-exec Guardian prepare");
        return 91;
    }
    uint64_t identity = ((uint64_t)(uint32_t)getpid() << 32) |
                        (uint32_t)syscall(SYS_gettid);
    if (measured_guardian_send_ready(sock, identity) != 0) {
        perror("measured-exec Guardian READY");
        return 92;
    }
    struct measured_guardian_wire handoff;
    if (measured_guardian_recv_fds(sock, &handoff, fds) != 0 ||
        handoff.generation == 0 || handoff.lease_expires_ns == 0) {
        perror("measured-exec Guardian handoff");
        return 93;
    }
    if (arcum_seal_guardian_attach(fds[1], fds[2], fds[3], fds[4], fds[5],
                                   handoff.generation,
                                   handoff.lease_expires_ns) != 0) {
        perror("measured-exec Guardian attach");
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
    if (n != 1 || mode != 'Q') return 96;

    struct arcum_seal_reap_result reap;
    memset(&reap, 0, sizeof reap);
    int rc = arcum_seal_guardian_monitor(fds[0], &reap);
    if (rc != 0 || reap.failed != 0 || reap.matched == 0 ||
        reap.matched != reap.signaled) {
        fprintf(stderr,
                "FAIL measured-exec Guardian reaper rc=%d matched=%llu signaled=%llu failed=%llu errno=%d\n",
                rc, (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled,
                (unsigned long long)reap.failed, errno);
        return 97;
    }
    puts("PASS measured-exec Guardian exited after owner death and reaped the remaining protected workload");
    for (size_t i = 0; i < MEASURED_GUARDIAN_FD_COUNT; i++)
        if (fds[i] >= 0) close(fds[i]);
    close(sock);
    return 0;
}

static int measured_guardian_launch(pid_t *pid_out, int *sock_out,
                                    uint64_t *identity_out) {
    int sockets[2] = {-1, -1};
    if (!pid_out || !sock_out || !identity_out ||
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) != 0)
        return -1;
    pid_t child = fork();
    if (child < 0) {
        int saved = errno;
        close(sockets[0]); close(sockets[1]);
        errno = saved;
        return -1;
    }
    if (child == 0) {
        close(sockets[0]);
        if (dup3(sockets[1], 3, 0) < 0) _exit(101);
        if (sockets[1] != 3) close(sockets[1]);
        if (syscall(SYS_close_range, 4u, UINT_MAX, 0u) != 0) _exit(102);
        execl("/proc/self/exe", "arcum-measured-exec-guest",
              "--guardian-worker", (char *)NULL);
        _exit(103);
    }
    close(sockets[1]);
    struct timeval timeout = {.tv_sec = 10, .tv_usec = 0};
    (void)setsockopt(sockets[0], SOL_SOCKET, SO_RCVTIMEO,
                     &timeout, sizeof timeout);
    struct measured_guardian_wire ready;
    ssize_t n;
    do { n = recv(sockets[0], &ready, sizeof ready, 0); }
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof ready ||
        ready.magic != MEASURED_GUARDIAN_WIRE_MAGIC ||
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
    *pid_out = child;
    *sock_out = sockets[0];
    *identity_out = ready.pid_tgid;
    return 0;
}

static int measured_guardian_attach_and_start(uint64_t generation) {
    pid_t guardian = -1;
    uint64_t guardian_identity = 0;
    int guardian_sock = -1, guardian_pidfd = -1, owner_pidfd = -1;
    int exported[5] = {-1, -1, -1, -1, -1};
    int fds[MEASURED_GUARDIAN_FD_COUNT] = {-1,-1,-1,-1,-1,-1,-1,-1};
    struct measured_guardian_wire handoff = {
        .magic = MEASURED_GUARDIAN_WIRE_MAGIC,
        .generation = generation,
        .lease_expires_ns = UINT64_MAX,
    };
    int rc = -1;

    if (measured_guardian_launch(&guardian, &guardian_sock,
                                 &guardian_identity) != 0)
        return -1;
    guardian_pidfd = (int)syscall(SYS_pidfd_open, guardian, 0);
    if (guardian_pidfd < 0 ||
        arcum_seal_register_guardian_pidfd_slot(
            guardian_pidfd, guardian_identity, 1) != 0)
        goto out;
    owner_pidfd = arcum_seal_guardian_export_owner_pidfd();
    if (owner_pidfd < 0 || arcum_seal_guardian_export_fds(exported) != 0)
        goto out;
    fds[0] = owner_pidfd;
    for (size_t i = 0; i < 5; i++) fds[i + 1] = exported[i];
    /* The single-primary test mode never consumes slots 6/7; duplicate valid
     * descriptors keep the wire layout identical to the production worker. */
    fds[6] = owner_pidfd;
    fds[7] = owner_pidfd;
    if (measured_guardian_send_fds(guardian_sock, &handoff, fds) != 0)
        goto out;
    for (size_t i = 0; i < 5; i++) { close(exported[i]); exported[i] = -1; }
    close(owner_pidfd); owner_pidfd = -1;
    char ack = 0;
    ssize_t n;
    do { n = recv(guardian_sock, &ack, 1, 0); }
    while (n < 0 && errno == EINTR);
    if (n != 1 || ack != 'A') { errno = EPROTO; goto out; }
    char mode = 'Q';
    do { n = send(guardian_sock, &mode, 1, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    if (n != 1) { errno = EIO; goto out; }
    rc = 0;

out:
    {
        int saved = errno;
        for (size_t i = 0; i < 5; i++)
            if (exported[i] >= 0) close(exported[i]);
        if (owner_pidfd >= 0) close(owner_pidfd);
        if (guardian_pidfd >= 0) close(guardian_pidfd);
        if (guardian_sock >= 0) close(guardian_sock);
        if (rc != 0 && guardian > 0) {
            (void)kill(guardian, SIGKILL);
            (void)waitpid(guardian, NULL, 0);
        }
        errno = saved;
    }
    return rc;
}

int arcum_seal_test_exec_denial_stage(uint32_t *stage);

static int enable_verity(int fd) {
    struct fsverity_enable_arg arg;
    memset(&arg, 0, sizeof arg);
    arg.version = 1;
    arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
    arg.block_size = 4096;
    return ioctl(fd, FS_IOC_ENABLE_VERITY, &arg);
}

static int run_expected_exec(const char *path, int expected_status,
                             int expect_denied, const char *label) {
    pid_t child = fork();
    if (child < 0) {
        perror("fork measured-exec test");
        return -1;
    }
    if (child == 0) {
        char *const argv[] = {(char *)path, NULL};
        execve(path, argv, environ);
        int e = errno;
        if (expect_denied && e == EPERM) _exit(0);
        fprintf(stderr, "FAIL exec %s returned errno=%d (%s)\n",
                label, e, strerror(e));
        _exit(90);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        perror("waitpid measured-exec test");
        return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != expected_status) {
        uint32_t diagnostic = 0;
        int diag_rc = arcum_seal_test_exec_denial_stage(&diagnostic);
        fprintf(stderr, "FAIL %s status=0x%x expected exit=%d denied=%d diag_rc=%d denial_stage=%u errno=%d\n",
                label, status, expected_status, expect_denied,
                diag_rc, diagnostic, errno);
        return -1;
    }
    printf("PASS measured-exec %s\n", label);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--guardian-worker") == 0)
        return measured_guardian_worker_main();
    if (argc != 4) {
        fprintf(stderr, "usage: guest-measured-exec APPROVED UNREGISTERED PLAIN\n");
        return 2;
    }
    int approved = -1, unregistered = -1, plain = -1;
    int owner_supervisor_pidfd = -1;
    struct arcum_exec_measurement measurement;
    struct arcum_exec_measurement enrolled_measurement;
    memset(&measurement, 0, sizeof measurement);
    memset(&enrolled_measurement, 0, sizeof enrolled_measurement);

    if (arcum_seal_init() != 0) {
        perror("arcum_seal_init measured exec");
        return 1;
    }

    approved = open(argv[1], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    unregistered = open(argv[2], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    plain = open(argv[3], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (approved < 0 || unregistered < 0 || plain < 0) {
        perror("open measured-exec fixtures");
        return 1;
    }
    if (enable_verity(approved) != 0) {
        perror("FS_IOC_ENABLE_VERITY approved");
        return 1;
    }
    if (enable_verity(unregistered) != 0) {
        perror("FS_IOC_ENABLE_VERITY unregistered");
        return 1;
    }
    uint8_t digest_nonzero = 0;
    if (arcum_exec_measure_fd(approved, &measurement) == 0) {
        for (size_t i = 0; i < sizeof measurement.digest; i++)
            digest_nonzero |= measurement.digest[i];
    }
    if (measurement.version != 1 ||
        measurement.algorithm != ARCUM_EXEC_MEASURE_SHA256 ||
        digest_nonzero == 0) {
        perror("measure fs-verity approved executable");
        return 1;
    }
    printf("measured approved executable dev=%llu ino=%llu size=%llu\n",
           (unsigned long long)measurement.device,
           (unsigned long long)measurement.inode,
           (unsigned long long)measurement.size);

    /* Ordinary non-verity files must not be enrolable. */
    errno = 0;
    if (arcum_seal_add_measured_exec_fd(plain) == 0) {
        fprintf(stderr, "FAIL non-verity executable was enrolled\n");
        return 1;
    }
    puts("PASS measured-exec ordinary non-verity enrollment rejected");

    if (arcum_seal_add_measured_exec_fd(approved) != 0 ||
        arcum_seal_add_measured_exec_fd(approved) != 0) {
        perror("enrol measured SHA-256 executable");
        return 1;
    }
    enrolled_measurement = measurement;
    /* The kernel allow map and retained duplicate FD must survive closing
     * the caller's original descriptor. */
    close(approved);
    approved = -1;

    /* The second verity-enabled inode is intentionally not in the allow map. */
    close(unregistered);
    unregistered = -1;
    close(plain);
    plain = -1;
    memset(&measurement, 0, sizeof measurement);

    if (arcum_seal_add_pid(getpid()) != 0) {
        perror("enrol measured-exec supervisor");
        return 1;
    }
    uint64_t subject = ((uint64_t)(uint32_t)getpid() << 32) |
                       (uint32_t)syscall(SYS_gettid);
    uint8_t proof[32], owner_proof_digest[32];
    memset(proof, 0x39, sizeof proof);
    memcpy(owner_proof_digest, proof, sizeof owner_proof_digest);
    if (arcum_seal_authorize_supervisor(subject, 1, UINT64_MAX, proof) != 0) {
        perror("authorize measured-exec supervisor");
        return 1;
    }
    owner_supervisor_pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
    if (owner_supervisor_pidfd < 0) {
        perror("open supervisor pidfd before ARM");
        return 1;
    }
    memset(proof, 0, sizeof proof);
    if (measured_guardian_attach_and_start(1) != 0) {
        perror("start and attach measured-exec Guardian");
        return 1;
    }
    if (arcum_seal_arm() != 0) {
        perror("arm measured-exec seal");
        return 1;
    }

    {
        struct zp_kernel_admission_rpc_owner rpc_owner;
        struct arcum_admission_owner_context owner_context;
        struct zp_process_ref workload_ref, rejected_ref;
        struct stat approved_stat, pid_namespace_stat;
        pid_t workload = -1;
        int workload_pidfd = -1;
        int owner_pidfd = owner_supervisor_pidfd;

        if (owner_pidfd < 0 ||
            arcum_admission_owner_configure(
                &rpc_owner, &owner_context, 1, 1, UINT64_MAX, getpid(),
                owner_proof_digest) != 0) {
            perror("configure Zero Core owner-thread admission adapter");
            return 1;
        }
        if (rpc_owner.verify_supervisor(
                owner_pidfd, 1, 1, UINT64_MAX,
                owner_proof_digest, rpc_owner.context) != 0) {
            perror("verify real supervisor pidfd through owner adapter");
            close(owner_pidfd);
            arcum_admission_owner_clear(&rpc_owner, &owner_context);
            return 1;
        }
        puts("PASS Zero Core owner adapter verifies authorized supervisor pidfd and signed lease proof");

        if (stat(argv[1], &approved_stat) != 0 ||
            stat("/proc/self/ns/pid", &pid_namespace_stat) != 0) {
            perror("stat measured image/PID namespace for adapter test");
            close(owner_pidfd);
            arcum_admission_owner_clear(&rpc_owner, &owner_context);
            return 1;
        }
        workload = measured_spawn_paused_pidfd(&workload_pidfd);
        if (workload < 0 || workload_pidfd < 0) {
            perror("clone3(CLONE_PIDFD) kernel-created adapter workload");
            if (workload > 0) {
                (void)kill(workload, SIGKILL);
                (void)waitpid(workload, NULL, 0);
            }
            if (workload_pidfd >= 0) close(workload_pidfd);
            close(owner_pidfd);
            arcum_admission_owner_clear(&rpc_owner, &owner_context);
            return 1;
        }
        puts("PASS post-ARM workload pidfd received atomically through clone3(CLONE_PIDFD), not pidfd_open");

        memset(&workload_ref, 0, sizeof workload_ref);
        workload_ref.generation = 1;
        workload_ref.start_ticks = 1;
        workload_ref.pid_ns_device = (uint64_t)pid_namespace_stat.st_dev;
        workload_ref.pid_ns_inode = (uint64_t)pid_namespace_stat.st_ino;
        workload_ref.exec_device = enrolled_measurement.device;
        workload_ref.exec_inode = enrolled_measurement.inode;
        workload_ref.exec_size = enrolled_measurement.size;
        workload_ref.exec_mtime_ns =
            (int64_t)approved_stat.st_mtim.tv_sec * INT64_C(1000000000) +
            (int64_t)approved_stat.st_mtim.tv_nsec;
        memcpy(workload_ref.exec_sha256, enrolled_measurement.digest,
               sizeof workload_ref.exec_sha256);
        workload_ref.exec_integrity = ZP_EXEC_INTEGRITY_FSVERITY_SHA256;
        workload_ref.slot = 0;
        workload_ref.pid = workload;
        workload_ref.role = ZP_ROLE_PROVIDER;

        if (rpc_owner.verify_workload(
                workload_pidfd, &workload_ref, 1, rpc_owner.context) != 0) {
            perror("verify kernel-created workload pidfd and manifest image through owner adapter");
            (void)kill(workload, SIGKILL);
            (void)waitpid(workload, NULL, 0);
            close(workload_pidfd);
            close(owner_pidfd);
            arcum_admission_owner_clear(&rpc_owner, &owner_context);
            return 1;
        }
        puts("PASS Zero Core owner adapter verifies kernel TASK_STORAGE, inventory and frozen FS-verity image allow-map for workload pidfd");

        rejected_ref = workload_ref;
        rejected_ref.exec_sha256[0] ^= 1u;
        errno = 0;
        if (rpc_owner.verify_workload(
                workload_pidfd, &rejected_ref, 1, rpc_owner.context) == 0 ||
            errno != EKEYREJECTED) {
            fprintf(stderr, "FAIL owner adapter accepted workload with wrong image digest errno=%d\n",
                    errno);
            (void)kill(workload, SIGKILL);
            (void)waitpid(workload, NULL, 0);
            close(workload_pidfd);
            close(owner_pidfd);
            arcum_admission_owner_clear(&rpc_owner, &owner_context);
            return 1;
        }

        rejected_ref = workload_ref;
        rejected_ref.pid = getpid();
        errno = 0;
        if (rpc_owner.verify_workload(
                owner_pidfd, &rejected_ref, 1, rpc_owner.context) == 0 ||
            errno != EACCES) {
            fprintf(stderr, "FAIL owner adapter accepted supervisor as a workload errno=%d\n",
                    errno);
            (void)kill(workload, SIGKILL);
            (void)waitpid(workload, NULL, 0);
            close(workload_pidfd);
            close(owner_pidfd);
            arcum_admission_owner_clear(&rpc_owner, &owner_context);
            return 1;
        }
        puts("PASS Zero Core owner adapter rejects wrong measured digest and supervisor-role substitution");

        (void)kill(workload, SIGKILL);
        int workload_status = 0;
        while (waitpid(workload, &workload_status, 0) < 0 && errno == EINTR) {}
        close(workload_pidfd);
        close(owner_pidfd);
        arcum_admission_owner_clear(&rpc_owner, &owner_context);
        memset(owner_proof_digest, 0, sizeof owner_proof_digest);
    }

    if (arcum_seal_verify_measured_exec_identity(
            enrolled_measurement.device, enrolled_measurement.inode,
            enrolled_measurement.size, enrolled_measurement.digest) != 0) {
        perror("verify owner-enrolled measured-exec identity");
        return 1;
    }
    puts("PASS owner-thread measured-exec identity lookup matches frozen allow-map and retained fs-verity inode");
    {
        uint8_t wrong_digest[32];
        memcpy(wrong_digest, enrolled_measurement.digest,
               sizeof wrong_digest);
        wrong_digest[0] ^= 1u;
        errno = 0;
        if (arcum_seal_verify_measured_exec_identity(
                enrolled_measurement.device, enrolled_measurement.inode,
                enrolled_measurement.size, wrong_digest) == 0 ||
            errno != EKEYREJECTED) {
            fprintf(stderr, "FAIL measured-exec wrong digest accepted errno=%d\\n",
                    errno);
            memset(wrong_digest, 0, sizeof wrong_digest);
            return 1;
        }
        memset(wrong_digest, 0, sizeof wrong_digest);
        errno = 0;
        if (arcum_seal_verify_measured_exec_identity(
                enrolled_measurement.device, enrolled_measurement.inode,
                enrolled_measurement.size + 1u,
                enrolled_measurement.digest) == 0 ||
            errno != EKEYREJECTED) {
            fprintf(stderr, "FAIL measured-exec wrong size accepted errno=%d\\n",
                    errno);
            return 1;
        }
        errno = 0;
        if (arcum_seal_verify_measured_exec_identity(
                enrolled_measurement.device,
                enrolled_measurement.inode + 1u,
                enrolled_measurement.size,
                enrolled_measurement.digest) == 0 ||
            errno != ENOENT) {
            fprintf(stderr, "FAIL unregistered measured-exec inode accepted errno=%d\\n",
                    errno);
            return 1;
        }
        puts("PASS measured-exec identity lookup rejects wrong digest, size and unregistered inode");
    }

    if (run_expected_exec(argv[1], 42, 0, "registered SHA-256 fs-verity executable") != 0)
        return 1;
    if (run_expected_exec(argv[2], 0, 1, "unregistered but fs-verity executable") != 0)
        return 1;
    if (run_expected_exec(argv[3], 0, 1, "ordinary non-verity executable") != 0)
        return 1;

    /* Leave one kernel-created workload for the exec-separated Guardian to
     * reap after this owner/supervisor exits. The init script pauses briefly
     * after this process exits so the Guardian can report its final receipt. */
    pid_t keeper = fork();
    if (keeper < 0) {
        perror("spawn measured-exec Guardian cleanup workload");
        return 1;
    }
    if (keeper == 0) {
        for (;;) pause();
    }
    puts("PASS measured-exec test left a protected workload for Guardian cleanup");
    puts("ZH039_MEASURED_EXEC_POSITIVE_NEGATIVE_PASS");
    return 0;
}
