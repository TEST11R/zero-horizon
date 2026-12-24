#include "zp_lifecycle.h"
#include <elf.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fsverity.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <poll.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c,m) do { if (!(c)) { \
    fprintf(stderr, "FAIL %s:%d: %s errno=%d %s\n", __FILE__, __LINE__, \
            (m), errno, strerror(errno)); return -1; } } while (0)

struct cb_state { size_t enrolled, fail_on, arm_calls, arm_members; int fail_arm; };
static char self_executable[4096];
static char temp_directory[] = "/tmp/zp-lifecycle-XXXXXX";

struct kernel_admission_test_state {
    uint64_t generation;
    uint8_t expected_sha256[32];
    int supervisor_checks;
    int workload_checks;
    int reject_supervisor;
    int reject_workload;
};

static int kernel_test_verify_supervisor(uint64_t generation, void *context) {
    struct kernel_admission_test_state *state = context;
    if (!state || generation != state->generation || getpid() <= 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    state->supervisor_checks++;
    if (state->reject_supervisor) {
        errno = EKEYREJECTED;
        return -1;
    }
    return 0;
}

static int kernel_test_verify_workload(
    int pidfd, const struct zp_process_ref *ref, void *context) {
    struct kernel_admission_test_state *state = context;
    struct pollfd watched = {.fd = pidfd, .events = POLLIN, .revents = 0};
    int rc;
    if (!state || !ref || pidfd < 0 ||
        fcntl(pidfd, F_GETFD) < 0 ||
        ref->generation != state->generation ||
        ref->pid <= 0 ||
        ref->exec_integrity != ZP_EXEC_INTEGRITY_FSVERITY_SHA256 ||
        ref->role != ZP_ROLE_PROVIDER ||
        memcmp(ref->exec_sha256, state->expected_sha256, 32) != 0) {
        errno = EKEYREJECTED;
        return -1;
    }
    do { rc = poll(&watched, 1, 0); } while (rc < 0 && errno == EINTR);
    if (rc != 0 || watched.revents != 0) {
        errno = rc < 0 ? errno : ESRCH;
        return -1;
    }
    state->workload_checks++;
    if (state->reject_workload) {
        errno = EKEYREJECTED;
        return -1;
    }
    return 0;
}



static int kernel_test_signal_workload(
    int pidfd, const struct zp_process_ref *ref, int signal_number,
    void *context) {
    struct kernel_admission_test_state *state = context;
    if (!state || !ref || pidfd < 0 ||
        fcntl(pidfd, F_GETFD) < 0 ||
        ref->generation != state->generation || ref->pid <= 0 ||
        ref->role != ZP_ROLE_PROVIDER ||
        ref->identity_source != ZP_IDENTITY_SOURCE_KERNEL_PIDFD ||
        (signal_number != SIGTERM && signal_number != SIGKILL)) {
        errno = EKEYREJECTED;
        return -1;
    }
#ifdef SYS_pidfd_send_signal
    return (int)syscall(SYS_pidfd_send_signal, pidfd, signal_number, NULL, 0u);
#else
    errno = ENOSYS;
    return -1;
#endif
}



static int enroll_cb(const struct zp_process_ref *ref, void *context) {
    struct cb_state *state = context;
    if (!ref || ref->pid <= 0 || !ref->start_ticks || !ref->pid_ns_inode ||
        !ref->generation || !ref->exec_inode || !ref->exec_size) {
        errno = EINVAL;
        return -1;
    }
    state->enrolled++;
    if (state->fail_on && state->enrolled == state->fail_on) {
        errno = EACCES;
        return -1;
    }
    return 0;
}

static int arm_cb(uint64_t generation, size_t count, void *context) {
    struct cb_state *state = context;
    if (!generation || !count || count != state->enrolled) {
        errno = EPROTO;
        return -1;
    }
    state->arm_calls++;
    state->arm_members = count;
    if (state->fail_arm) { errno = EIO; return -1; }
    return 0;
}

static int worker_context_is_sanitized(void) {
    char cwd[PATH_MAX], target[128], *value;
    struct rlimit core_limit, nofile_limit, fsize_limit;
    mode_t original_umask;
    int fd;
    ssize_t n;
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) return -1;
    {
        int found = 0;
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "NoNewPrivs:", 11) == 0) {
                found = (strtol(line + 11, NULL, 10) == 1);
                break;
            }
        }
        fclose(fp);
        if (!found) { errno = EPERM; return -1; }
    }
    for (fd = 0; fd <= 2; fd++) {
        char path[64];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
        n = readlink(path, target, sizeof(target) - 1);
        if (n <= 0) return -1;
        target[n] = '\0';
        if (strcmp(target, "/dev/null") != 0) { errno = EPERM; return -1; }
    }
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/") != 0) {
        errno = EPERM;
        return -1;
    }
    original_umask = umask(0);
    (void)umask(original_umask);
    if (original_umask != 0077) { errno = EPERM; return -1; }
    if (getrlimit(RLIMIT_CORE, &core_limit) != 0 ||
        core_limit.rlim_cur != 0 || core_limit.rlim_max != 0) {
        errno = EPERM;
        return -1;
    }
    if (getrlimit(RLIMIT_NOFILE, &nofile_limit) != 0 ||
        nofile_limit.rlim_cur < 16 || nofile_limit.rlim_cur > 64 ||
        nofile_limit.rlim_max < nofile_limit.rlim_cur ||
        nofile_limit.rlim_max > 64) {
        errno = EPERM;
        return -1;
    }
    if (getrlimit(RLIMIT_FSIZE, &fsize_limit) != 0 ||
        fsize_limit.rlim_cur < 1024u * 1024u ||
        fsize_limit.rlim_cur > 64u * 1024u * 1024u ||
        fsize_limit.rlim_max < fsize_limit.rlim_cur ||
        fsize_limit.rlim_max > 64u * 1024u * 1024u) {
        errno = EPERM;
        return -1;
    }
    value = getenv("APP_TEST_CLOSED_FD");
    if (value && *value) {
        long inherited = strtol(value, NULL, 10);
        if (inherited < 3 || inherited > INT_MAX ||
            fcntl((int)inherited, F_GETFD) >= 0 || errno != EBADF) {
            errno = EPERM;
            return -1;
        }
    }
    return 0;
}

static int worker_namespace_syscalls_are_denied(void) {
    int probes = 0;
#ifdef SYS_unshare
    errno = 0;
    if (syscall(SYS_unshare, 0UL) != -1 || errno != EACCES) return -1;
    probes++;
#endif
#ifdef SYS_setns
    errno = 0;
    if (syscall(SYS_setns, -1, 0) != -1 || errno != EACCES) return -1;
    probes++;
#endif
#ifdef SYS_mount
    errno = 0;
    if (syscall(SYS_mount, NULL, "/", NULL, 0UL, NULL) != -1 ||
        errno != EACCES) return -1;
    probes++;
#endif
#ifdef SYS_umount2
    errno = 0;
    if (syscall(SYS_umount2, "/", 0) != -1 || errno != EACCES) return -1;
    probes++;
#endif
#ifdef SYS_pivot_root
    errno = 0;
    if (syscall(SYS_pivot_root, "/", "/") != -1 || errno != EACCES) return -1;
    probes++;
#endif
#ifdef SYS_open_tree
    errno = 0;
    if (syscall(SYS_open_tree, -100, "/", 0U) != -1 ||
        errno != EACCES) return -1;
    probes++;
#endif
#ifdef SYS_move_mount
    errno = 0;
    if (syscall(SYS_move_mount, -1, "", -1, "", 0U) != -1 ||
        errno != EACCES) return -1;
    probes++;
#endif
#ifdef SYS_fsopen
    errno = 0;
    if (syscall(SYS_fsopen, "tmpfs", 0U) != -1 || errno != EACCES) return -1;
    probes++;
#endif
#ifdef SYS_fsconfig
    errno = 0;
    if (syscall(SYS_fsconfig, -1, 0U, NULL, NULL, 0) != -1 ||
        errno != EACCES) return -1;
    probes++;
#endif
#ifdef SYS_fsmount
    errno = 0;
    if (syscall(SYS_fsmount, -1, 0U, 0U) != -1 || errno != EACCES) return -1;
    probes++;
#endif
#ifdef SYS_mount_setattr
    errno = 0;
    if (syscall(SYS_mount_setattr, -1, "", 0U, NULL, 0U) != -1 ||
        errno != EACCES) return -1;
    probes++;
#endif
    return probes >= 5 ? 0 : -1;
}

#ifndef ZP_LIFECYCLE_SANITIZER_COMPAT
static int worker_expect_child_creation_denied(long result) {
    if (result == -1 && errno == EACCES) return 0;
    if (result == 0) _exit(94); /* Policy miss: never let an accidental child live. */
    if (result > 0) {
        int status = 0;
        while (waitpid((pid_t)result, &status, 0) < 0 && errno == EINTR) {}
    }
    errno = EPROTO;
    return -1;
}

static int worker_process_creation_syscalls_are_denied(void) {
    int probes = 0;
    long result;

    errno = 0;
    result = (long)fork();
    if (worker_expect_child_creation_denied(result) != 0) return -1;
    probes++;

    errno = 0;
    result = (long)vfork();
    if (worker_expect_child_creation_denied(result) != 0) return -1;
    probes++;

#ifdef SYS_clone
    errno = 0;
    result = syscall(SYS_clone, (unsigned long)SIGCHLD,
                     NULL, NULL, NULL, 0UL);
    if (worker_expect_child_creation_denied(result) != 0) return -1;
    probes++;
#endif
#ifdef SYS_clone3
    errno = 0;
    result = syscall(SYS_clone3, NULL, 0UL);
    if (worker_expect_child_creation_denied(result) != 0) return -1;
    probes++;
#endif
    return probes >= 4 ? 0 : -1;
}
#endif

static int worker_mode(const char *mode, const char *marker, const char *denied_path) {
    int fd;
    const char payload[] = "EXECUTED\n";
    if (worker_context_is_sanitized() != 0) return 30;
    if (strcmp(mode, "namespace") == 0 &&
        worker_namespace_syscalls_are_denied() != 0)
        return 33;
    if (strcmp(mode, "gate-unmapped") == 0) {
        char maps[65536];
        size_t used = 0;
        int maps_fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
        if (maps_fd < 0) return 51;
        for (;;) {
            ssize_t n = read(maps_fd, maps + used, sizeof(maps) - 1u - used);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) { close(maps_fd); return 52; }
            if (n == 0) break;
            used += (size_t)n;
            if (used == sizeof(maps) - 1u) { close(maps_fd); return 53; }
        }
        close(maps_fd);
        maps[used] = '\0';
        if (strstr(maps, "zero-process-gate") != NULL) return 54;
    }
    if (strcmp(mode, "landlock") == 0) {
        char byte;
        int check_fd = open("/etc/os-release", O_RDONLY | O_CLOEXEC);
        if (check_fd < 0 || read(check_fd, &byte, 1) != 1) {
            if (check_fd >= 0) close(check_fd);
            return 36;
        }
        close(check_fd);
        if (!denied_path) return 37;
        errno = 0;
        check_fd = open(denied_path, O_RDONLY | O_CLOEXEC);
        if (check_fd >= 0) { close(check_fd); return 38; }
        if (errno != EACCES) return 39;
        errno = 0;
        check_fd = open(denied_path, O_WRONLY | O_CLOEXEC);
        if (check_fd >= 0) { close(check_fd); return 40; }
        if (errno != EACCES) return 41;
        {
            struct sockaddr_in address;
            int net_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (net_fd < 0) return 42;
            memset(&address, 0, sizeof address);
            address.sin_family = AF_INET;
            address.sin_port = htons(0);
            address.sin_addr.s_addr = htonl(INADDR_ANY);
            errno = 0;
            if (bind(net_fd, (struct sockaddr *)&address, sizeof address) == 0) {
                close(net_fd);
                return 43;
            }
            if (errno != EACCES) { close(net_fd); return 44; }
            address.sin_port = htons(9);
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            errno = 0;
            if (connect(net_fd, (struct sockaddr *)&address, sizeof address) == 0) {
                close(net_fd);
                return 45;
            }
            if (errno != EACCES) { close(net_fd); return 46; }
            close(net_fd);
        }
    }
    if (strcmp(mode, "explicit-env") == 0) {
        const char *profile = getenv("APP_PROFILE");
        if (getenv("ZP_PARENT_SECRET") != NULL ||
            getenv("LD_PRELOAD") != NULL ||
            getenv("PYTHONPATH") != NULL ||
            !profile || strcmp(profile, "clean") != 0)
            return 35;
    }
#ifndef ZP_LIFECYCLE_SANITIZER_COMPAT
    if (strcmp(mode, "no-descendants") == 0 &&
        worker_process_creation_syscalls_are_denied() != 0)
        return 34;
#endif
    fd = open(marker, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return 31;
    if (write(fd, payload, sizeof(payload) - 1) != (ssize_t)(sizeof(payload) - 1)) {
        close(fd);
        return 32;
    }
    close(fd);
    if (strcmp(mode, "linger") == 0) {
        for (;;) pause();
    }
    return 0;
}

static int spawn_worker_mode(struct zp_group *group, const char *mode,
                             const char *marker, enum zp_member_role role,
                             struct zp_process_ref *ref) {
    char *argv[5];
    char *envp[] = {"PATH=/usr/bin:/bin", "LANG=C", NULL};
    argv[0] = self_executable;
    argv[1] = "--zp-worker";
    argv[2] = (char *)mode;
    argv[3] = (char *)marker;
    argv[4] = NULL;
    return zp_group_spawn_exec_held(group, self_executable, argv, envp, role, ref);
}

static int spawn_worker(struct zp_group *group, int linger, const char *marker,
                        enum zp_member_role role, struct zp_process_ref *ref) {
    return spawn_worker_mode(group, linger ? "linger" : "exit",
                             marker, role, ref);
}

static int spawn_landlock_worker(struct zp_group *group, const char *marker,
                                 const char *denied_path,
                                 enum zp_member_role role,
                                 struct zp_process_ref *ref) {
    char *argv[6];
    char *envp[] = {"PATH=/usr/bin:/bin", "LANG=C", NULL};
    argv[0] = self_executable;
    argv[1] = "--zp-worker";
    argv[2] = "landlock";
    argv[3] = (char *)marker;
    argv[4] = (char *)denied_path;
    argv[5] = NULL;
    return zp_group_spawn_exec_held(group, self_executable, argv, envp, role, ref);
}

static int marker_absent(const char *path) {
    if (access(path, F_OK) == 0) { errno = EEXIST; return -1; }
    return errno == ENOENT ? 0 : -1;
}

static int marker_present(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    char buf[32];
    ssize_t n;
    if (fd < 0) return -1;
    n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n != 9 || memcmp(buf, "EXECUTED\n", 9) != 0) { errno = EPROTO; return -1; }
    return 0;
}

static int wait_marker(const char *path, int timeout_ms) {
    int elapsed;
    for (elapsed = 0; elapsed <= timeout_ms; elapsed += 10) {
        if (marker_present(path) == 0) return 0;
        if (errno != ENOENT && errno != EPROTO && errno != EAGAIN) return -1;
        usleep(10000);
    }
    errno = ETIMEDOUT;
    return -1;
}

static int reap(pid_t pid, int *status) {
    pid_t rc;
    do { rc = waitpid(pid, status, 0); } while (rc < 0 && errno == EINTR);
    return rc == pid ? 0 : -1;
}

static int wait_pidfd_exit(int pidfd, int timeout_ms) {
    struct pollfd p = {.fd = pidfd, .events = POLLIN | POLLHUP, .revents = 0};
    int rc;
    do { rc = poll(&p, 1, timeout_ms); } while (rc < 0 && errno == EINTR);
    if (rc == 1 && (p.revents & (POLLIN | POLLHUP))) return 0;
    if (rc == 0) errno = ETIMEDOUT;
    return -1;
}

static int make_path(char *out, size_t cap, const char *leaf) {
    int n = snprintf(out, cap, "%s/%s", temp_directory, leaf);
    if (n < 0 || n >= (int)cap) { errno = ENAMETOOLONG; return -1; }
    return 0;
}

static int test_two_phase_group_commit(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref a, b, stale;
    char m1[256], m2[256];


    CHECK(make_path(m1, sizeof(m1), "two-a.marker") == 0, "marker path a");
    CHECK(make_path(m2, sizeof(m2), "two-b.marker") == 0, "marker path b");
    CHECK(zp_group_init(&group, 2001) == 0, "init group");
    CHECK(spawn_worker(&group, 0, m1, ZP_ROLE_SUPERVISOR, &a) == 0, "spawn supervisor held");
    CHECK(spawn_worker(&group, 0, m2, ZP_ROLE_MINI_HORIZON, &b) == 0, "spawn runtime held");
    CHECK(marker_absent(m1) == 0 && marker_absent(m2) == 0, "neither workload executes before commit");
    CHECK(atomic_load_explicit(&group.gate->state, memory_order_acquire) == ZP_GATE_WAITING,
          "shared gate remains waiting");
    stale = a;
    stale.generation++;
    CHECK(zp_group_validate_ref(&group, &stale) == -1 && errno == ESTALE,
          "reject stale group generation");
    CHECK(zp_group_validate_ref(&group, &a) == 0, "validate current process identity");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0, "freeze entire group");
    CHECK(cb.enrolled == 2 && cb.arm_calls == 1 && cb.arm_members == 2,
          "all identities enrolled before one arm call");
    CHECK(group.state == ZP_GROUP_FROZEN, "group frozen before release");
    CHECK(zp_group_release_all(&group) == 0, "single group release commit");
    CHECK(group.state == ZP_GROUP_ACTIVE, "group active after all exec handshakes");
    CHECK(atomic_load_explicit(&group.gate->state, memory_order_acquire) == ZP_GATE_RELEASED,
          "one shared release state published");
    CHECK(wait_marker(m1, 2000) == 0 && wait_marker(m2, 2000) == 0,
          "both workloads execute after group commit");
    /* The marker is written just before worker_mode returns. Do not race an
     * orderly SIGTERM against that final return window: wait for kernel exit
     * on both retained pidfds before asserting their natural exit status. */
    CHECK(wait_pidfd_exit(group.members[0].pidfd, 2000) == 0 &&
          wait_pidfd_exit(group.members[1].pidfd, 2000) == 0,
          "both one-shot workers naturally exit after publishing markers");
    CHECK(zp_group_shutdown(&group, 10) == 0, "shutdown completed group");
    CHECK(group.members[0].reaped && WIFEXITED(group.members[0].wait_status) &&
          WEXITSTATUS(group.members[0].wait_status) == 0, "first worker reaped by pidfd");
    CHECK(group.members[1].reaped && WIFEXITED(group.members[1].wait_status) &&
          WEXITSTATUS(group.members[1].wait_status) == 0, "second worker reaped by pidfd");
    CHECK(zp_group_destroy(&group) == 0, "destroy group");
    puts("PASS shared atomic group commit; all children remain held until one release");
    return 0;
}

static int test_post_freeze_admission_denied(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref member, extra;
    char m1[256], late[256];


    CHECK(make_path(m1, sizeof(m1), "late-base.marker") == 0, "marker path");
    CHECK(make_path(late, sizeof(late), "late-child.marker") == 0, "late path");
    CHECK(zp_group_init(&group, 2002) == 0, "init");
    CHECK(spawn_worker(&group, 1, m1, ZP_ROLE_MINI_HORIZON, &member) == 0, "spawn held");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0, "freeze");
    CHECK(spawn_worker(&group, 0, late, ZP_ROLE_PROVIDER, &extra) == -1 && errno == EPERM,
          "post-freeze process creation denied before fork");
    CHECK(marker_absent(late) == 0, "late workload never launched");
    CHECK(zp_group_release_all(&group) == 0, "release frozen group");
    CHECK(wait_marker(m1, 2000) == 0, "original workload executes");
    CHECK(zp_group_shutdown(&group, 100) == 0, "shutdown");
    CHECK(group.members[0].reaped && WIFSIGNALED(group.members[0].wait_status) &&
          WTERMSIG(group.members[0].wait_status) == SIGTERM,
          "original child terminated and reaped by pidfd");
    CHECK(zp_group_destroy(&group) == 0, "destroy");
    puts("PASS post-freeze spawn denied");
    return 0;
}

static int test_partial_enrollment_aborts_all(void) {
    struct zp_group group;
    struct cb_state cb = {.fail_on = 2};
    struct zp_process_ref a, b;
    char m1[256], m2[256];


    CHECK(make_path(m1, sizeof(m1), "enroll-fail-a.marker") == 0, "path a");
    CHECK(make_path(m2, sizeof(m2), "enroll-fail-b.marker") == 0, "path b");
    CHECK(zp_group_init(&group, 2003) == 0, "init");
    CHECK(spawn_worker(&group, 0, m1, ZP_ROLE_SUPERVISOR, &a) == 0, "spawn a");
    CHECK(spawn_worker(&group, 0, m2, ZP_ROLE_PROVIDER, &b) == 0, "spawn b");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == -1, "inject second enrollment failure");
    CHECK(group.state == ZP_GROUP_FAILED_CLOSED && cb.enrolled == 2 && cb.arm_calls == 0,
          "no arm callback after partial enrollment");
    CHECK(group.members[0].reaped && group.members[1].reaped,
          "all aborted members reaped by pidfd");
    CHECK((WIFSIGNALED(group.members[0].wait_status) &&
           WTERMSIG(group.members[0].wait_status) == SIGKILL) ||
          (WIFEXITED(group.members[0].wait_status) &&
           WEXITSTATUS(group.members[0].wait_status) == 127),
          "first held member terminates on group abort");
    CHECK((WIFSIGNALED(group.members[1].wait_status) &&
           WTERMSIG(group.members[1].wait_status) == SIGKILL) ||
          (WIFEXITED(group.members[1].wait_status) &&
           WEXITSTATUS(group.members[1].wait_status) == 127),
          "second held member terminates on group abort");
    CHECK(marker_absent(m1) == 0 && marker_absent(m2) == 0, "no workload entered");
    CHECK(zp_group_destroy(&group) == 0, "destroy");
    puts("PASS partial enrollment aborts every held process before exec");
    return 0;
}

static int test_arm_failure_never_executes(void) {
    struct zp_group group;
    struct cb_state cb = {.fail_arm = 1};
    struct zp_process_ref member;
    char marker[256];


    CHECK(make_path(marker, sizeof(marker), "arm-fail.marker") == 0, "marker path");
    CHECK(zp_group_init(&group, 2004) == 0, "init");
    CHECK(spawn_worker(&group, 0, marker, ZP_ROLE_MINI_HORIZON, &member) == 0, "spawn held worker");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == -1, "inject arm callback failure");
    CHECK(group.state == ZP_GROUP_FAILED_CLOSED && cb.arm_calls == 1,
          "arm failure latched");
    CHECK(group.members[0].reaped &&
          ((WIFSIGNALED(group.members[0].wait_status) &&
            WTERMSIG(group.members[0].wait_status) == SIGKILL) ||
           (WIFEXITED(group.members[0].wait_status) &&
            WEXITSTATUS(group.members[0].wait_status) == 127)),
          "held worker terminated and reaped");
    CHECK(marker_absent(marker) == 0, "workload never executed");
    CHECK(zp_group_destroy(&group) == 0, "destroy");
    puts("PASS arm callback failure prevents workload exec");
    return 0;
}

static int test_process_exit_before_freeze(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref member;
    char marker[256];


    CHECK(make_path(marker, sizeof(marker), "exit-before-freeze.marker") == 0, "marker path");
    CHECK(zp_group_init(&group, 2005) == 0, "init");
    CHECK(spawn_worker(&group, 0, marker, ZP_ROLE_PROVIDER, &member) == 0, "spawn held worker");
    CHECK(kill(member.pid, SIGKILL) == 0, "kill disposable child fixture");
    CHECK(wait_pidfd_exit(group.members[0].pidfd, 1000) == 0,
          "observe exited task through pidfd");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == -1,
          "dead identity prevents freeze");
    CHECK(group.members[0].reaped && WIFSIGNALED(group.members[0].wait_status) &&
          WTERMSIG(group.members[0].wait_status) == SIGKILL,
          "manager reaps the exited child through pidfd");
    CHECK(group.state == ZP_GROUP_FAILED_CLOSED && cb.enrolled == 0 && cb.arm_calls == 0,
          "dead member never enrolled or armed");
    CHECK(zp_group_destroy(&group) == 0, "destroy");
    puts("PASS exited process identity blocks group freeze");
    return 0;
}

static int test_exec_image_is_sealed_snapshot(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref member;
    char exec_copy[256], moved[256], marker[256], replacement[256];
    char *argv[5], *envp[] = {"PATH=/usr/bin:/bin", "LANG=C", NULL};
    int source = -1, target = -1;
    char buffer[16384];
    ssize_t n;

    CHECK(make_path(exec_copy, sizeof(exec_copy), "pinned-executable") == 0, "copy path");
    CHECK(make_path(moved, sizeof(moved), "pinned-executable.old") == 0, "moved path");
    CHECK(make_path(marker, sizeof(marker), "pinned-image.marker") == 0, "marker path");
    CHECK(make_path(replacement, sizeof(replacement), "replacement.txt") == 0, "replacement path");
    source = open(self_executable, O_RDONLY | O_CLOEXEC);
    CHECK(source >= 0, "open test executable");
    target = open(exec_copy, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    if (target < 0) {
        int saved = errno;
        close(source);
        errno = saved;
        CHECK(target >= 0, "create test executable copy");
    }
    for (;;) {
        n = read(source, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            int saved = errno;
            close(source);
            close(target);
            errno = saved;
            return -1;
        }
        if (n == 0) break;
        if (write(target, buffer, (size_t)n) != n) {
            int saved = errno ? errno : EIO;
            close(source);
            close(target);
            errno = saved;
            return -1;
        }
    }
    close(source); source = -1;
    close(target); target = -1;
    CHECK(chmod(exec_copy, 0700) == 0, "chmod copy");

    CHECK(zp_group_init(&group, 2006) == 0, "init");
    argv[0] = exec_copy; argv[1] = "--zp-worker"; argv[2] = "exit";
    argv[3] = marker; argv[4] = NULL;
    CHECK(zp_group_spawn_exec_held(&group, exec_copy, argv, envp,
                                  ZP_ROLE_MINI_HORIZON, &member) == 0,
          "spawn from sealed executable snapshot");
    CHECK(rename(exec_copy, moved) == 0, "rename original executable path");
    target = open(moved, O_WRONLY | O_CLOEXEC);
    CHECK(target >= 0, "open original inode for post-snapshot mutation");
    CHECK(pwrite(target, "NOPE", 4, 0) == 4,
          "mutate original executable inode after snapshot creation");
    close(target); target = -1;
    target = open(exec_copy, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    CHECK(target >= 0, "install replacement at original executable path");
    CHECK(write(target, "not an executable image\n", 24) == 24, "write replacement");
    close(target); target = -1;

    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0, "freeze pinned image");
    CHECK(zp_group_release_all(&group) == 0, "exec pinned image");
    CHECK(wait_marker(marker, 2000) == 0,
          "sealed snapshot executes original bytes despite inode mutation and path replacement");
    CHECK(zp_group_shutdown(&group, 10) == 0, "shutdown");
    CHECK(group.members[0].reaped && WIFEXITED(group.members[0].wait_status) &&
          WEXITSTATUS(group.members[0].wait_status) == 0, "pinned worker exited and was reaped");
    CHECK(zp_group_destroy(&group) == 0, "destroy");
    puts("PASS sealed executable snapshot survives source inode mutation and path replacement");
    return 0;
}

static int test_exec_image_size_is_bounded(void) {
    struct zp_group group;
    struct zp_process_ref ref;
    char large_image[256], marker_path[256];
    char *argv[5], *envp[] = {"PATH=/usr/bin:/bin", "LANG=C", NULL};
    unsigned char header[4096];
    int source = -1, target = -1;
    ssize_t n;

    CHECK(make_path(large_image, sizeof(large_image), "oversized-executable") == 0,
          "oversized executable path");
    CHECK(make_path(marker_path, sizeof(marker_path), "oversized-executable.marker") == 0,
          "oversized executable marker path");
    source = open(self_executable, O_RDONLY | O_CLOEXEC);
    CHECK(source >= 0, "open ELF source for oversized fixture");
    n = read(source, header, sizeof(header));
    if (n != (ssize_t)sizeof(header)) {
        int saved = errno ? errno : EIO;
        close(source); source = -1; errno = saved;
        CHECK(0, "read ELF header fixture");
    }
    if (close(source) != 0) { source = -1; CHECK(0, "close ELF source fixture"); }
    source = -1;
    target = open(large_image, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    CHECK(target >= 0, "create sparse oversized executable fixture");
    if (write(target, header, sizeof(header)) != (ssize_t)sizeof(header)) {
        int saved = errno ? errno : EIO;
        close(target); target = -1; errno = saved;
        CHECK(0, "write valid ELF prefix");
    }
    if (ftruncate(target, (off_t)(128u * 1024u * 1024u + 1u)) != 0) {
        int saved = errno;
        close(target); target = -1; errno = saved;
        CHECK(0, "extend executable fixture beyond configured image bound");
    }
    if (close(target) != 0) { target = -1; CHECK(0, "close oversized executable fixture"); }
    target = -1;
    CHECK(chmod(large_image, 0700) == 0, "mark oversized ELF executable");

    CHECK(zp_group_init(&group, 2016) == 0, "init oversized-executable group");
    argv[0] = large_image; argv[1] = "--zp-worker"; argv[2] = "exit";
    argv[3] = marker_path; argv[4] = NULL;
    CHECK(zp_group_spawn_exec_held(&group, large_image, argv, envp,
                                  ZP_ROLE_PROVIDER, &ref) == -1 && errno == EFBIG,
          "oversized executable rejected before child creation");
    CHECK(group.member_count == 0 && marker_absent(marker_path) == 0,
          "oversized executable starts no child workload");
    CHECK(zp_group_destroy(&group) == 0, "destroy oversized-executable group");
    CHECK(unlink(large_image) == 0, "remove sparse oversized executable fixture");
    puts("PASS executable snapshot size is capped at 128 MiB before copy/fork");
    return 0;
}

static int test_measured_exec_rejects_unverified_source(void) {
    struct zp_group group;
    struct zp_process_ref ref;
    char copied[256], marker[256];
    uint8_t wrong_digest[32];
    unsigned char buffer[65536];
    int source = -1, target = -1;
    ssize_t n;
    size_t copied_bytes = 0;
    char *argv[5], *envp[] = {"PATH=/usr/bin:/bin", "LANG=C", NULL};

    memset(wrong_digest, 0x5a, sizeof wrong_digest);
    CHECK(make_path(copied, sizeof copied, "measured-source-unverified") == 0,
          "build unverified source path");
    CHECK(make_path(marker, sizeof marker, "measured-source-unverified.marker") == 0,
          "build measured source marker path");
    source = open(self_executable, O_RDONLY | O_CLOEXEC);
    CHECK(source >= 0, "open self ELF source");
    target = open(copied, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    CHECK(target >= 0, "create unverified executable copy");
    for (;;) {
        do { n = read(source, buffer, sizeof buffer); }
        while (n < 0 && errno == EINTR);
        if (n < 0) {
            int saved = errno;
            close(source); close(target);
            errno = saved;
            CHECK(0, "read source executable");
        }
        if (n == 0) break;
        size_t written = 0;
        while (written < (size_t)n) {
            ssize_t w = write(target, buffer + written, (size_t)n - written);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) {
                int saved = w < 0 ? errno : EIO;
                close(source); close(target);
                errno = saved;
                CHECK(0, "write unverified executable copy");
            }
            written += (size_t)w;
            copied_bytes += (size_t)w;
        }
    }
    CHECK(close(source) == 0, "close source executable");
    source = -1;
    CHECK(close(target) == 0, "close copied executable");
    target = -1;
    CHECK(copied_bytes > sizeof(Elf64_Ehdr), "copied ELF has content");
    CHECK(chmod(copied, 0700) == 0, "mark copied ELF executable");

    CHECK(zp_group_init(&group, 2022) == 0, "init measured-exec rejection group");
    argv[0] = copied; argv[1] = "--zp-worker"; argv[2] = "exit";
    argv[3] = marker; argv[4] = NULL;
    errno = 0;
    int spawn_result = zp_group_spawn_measured_exec_held(
        &group, copied, wrong_digest, argv, envp, ZP_ROLE_PROVIDER, &ref);
    int measured_errno = errno;
    CHECK(spawn_result == -1,
          "ordinary unmeasured executable cannot enter measured exec path");
    CHECK(measured_errno == ENODATA || measured_errno == EOPNOTSUPP ||
          measured_errno == ENOTTY || measured_errno == EKEYREJECTED,
          "unmeasured or wrong-digest source fails with measurement error");
    CHECK(group.member_count == 0,
          "measured exec failure occurs before child admission/fork");
    CHECK(marker_absent(marker) == 0,
          "unverified image never executes and produces no marker");

    errno = 0;
    CHECK(zp_group_spawn_measured_exec_held(
              &group, copied, (const uint8_t[32]){0},
              argv, envp, ZP_ROLE_PROVIDER, &ref) == -1 &&
          errno == EKEYREJECTED,
          "zero/absent manifest digest rejected");
    CHECK(group.member_count == 0 && marker_absent(marker) == 0,
          "zero digest also creates no child and never falls back");

    CHECK(zp_group_destroy(&group) == 0, "destroy measured-exec rejection group");
    CHECK(unlink(copied) == 0, "remove unverified executable copy");
    printf("PASS measured exec rejects unverified source before fork (errno=%d) with no memfd fallback\n",
           measured_errno);
    return 0;
}

static int test_measured_exec_runs_verified_source_when_available(void) {
    const char *verity_path = getenv("ZP_TEST_FSVERITY_EXEC");
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref ref, altered;
    struct { struct fsverity_digest header; uint8_t bytes[64]; } digest;
    char marker[256];
    char *argv[5], *envp[] = {"PATH=/usr/bin:/bin", "LANG=C", NULL};
    int source = -1;

    if (!verity_path || !*verity_path) {
        puts("SKIP positive FS-verity exec fixture not supplied (negative fail-closed test still runs)");
        return 0;
    }
    source = open(verity_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    CHECK(source >= 0, "open supplied FS-verity executable");
    memset(&digest, 0, sizeof digest);
    digest.header.digest_size = sizeof digest.bytes;
    CHECK(ioctl(source, FS_IOC_MEASURE_VERITY, &digest.header) == 0,
          "measure supplied FS-verity executable");
    CHECK(digest.header.digest_algorithm == FS_VERITY_HASH_ALG_SHA256 &&
          digest.header.digest_size == 32,
          "supplied manifest fixture uses FS-verity SHA-256");
    CHECK(make_path(marker, sizeof marker, "measured-exec.marker") == 0,
          "measured exec marker path");

    CHECK(zp_group_init(&group, 2023) == 0, "init measured exec group");
    argv[0] = (char *)verity_path; argv[1] = "--zp-worker";
    argv[2] = "exit"; argv[3] = marker; argv[4] = NULL;
    {
        uint8_t wrong_digest[32];
        memcpy(wrong_digest, digest.bytes, sizeof wrong_digest);
        wrong_digest[0] ^= 1u;
        errno = 0;
        CHECK(zp_group_spawn_measured_exec_held(&group, verity_path,
                  wrong_digest, argv, envp, ZP_ROLE_PROVIDER, &ref) == -1 &&
              errno == EKEYREJECTED,
              "wrong FS-verity manifest digest rejected before fork");
        CHECK(group.member_count == 0 && marker_absent(marker) == 0,
              "wrong digest creates no child and never falls back");
    }
    CHECK(zp_group_spawn_measured_exec_held(&group, verity_path,
              digest.bytes, argv, envp, ZP_ROLE_PROVIDER, &ref) == 0,
          "spawn exact FS-verity source descriptor behind group gate");
    close(source); source = -1;

    CHECK(ref.exec_integrity == ZP_EXEC_INTEGRITY_FSVERITY_SHA256 &&
          memcmp(ref.exec_sha256, digest.bytes, 32) == 0,
          "member ref records the exact measured SHA-256 digest");
    CHECK(zp_group_validate_ref(&group, &ref) == 0,
          "validate measured member identity");
    altered = ref;
    altered.exec_sha256[0] ^= 0x80u;
    CHECK(zp_group_validate_ref(&group, &altered) == -1 && errno == ESTALE,
          "reject member reference with altered measured digest");
    CHECK(marker_absent(marker) == 0,
          "FS-verity workload remains held until common gate release");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0,
          "freeze measured exec group");
    CHECK(zp_group_release_all(&group) == 0,
          "release measured exec group");
    CHECK(wait_marker(marker, 3000) == 0,
          "FS-verity-measured source executes through execveat");
    CHECK(wait_pidfd_exit(group.members[0].pidfd, 3000) == 0,
          "measured worker naturally exits");
    CHECK(zp_group_shutdown(&group, 10) == 0,
          "reap measured worker");
    CHECK(group.members[0].reaped && WIFEXITED(group.members[0].wait_status) &&
          WEXITSTATUS(group.members[0].wait_status) == 0,
          "measured worker exits successfully");
    CHECK(zp_group_destroy(&group) == 0, "destroy measured exec group");
    puts("PASS FS-verity SHA-256 source executes by original FD; digest identity is retained and tamper-checked");
    memset(&digest, 0, sizeof digest);
    return 0;
}

static int test_kernel_first_admission_mode_when_available(void) {
    const char *verity_path = getenv("ZP_TEST_FSVERITY_EXEC");
    struct kernel_admission_test_state state;
    struct zp_group group;
    struct cb_state legacy_callbacks = {0};
    struct zp_process_ref ref;
    struct { struct fsverity_digest header; uint8_t bytes[64]; } digest;
    char marker_fail[256], marker_ok[256];
    char *argv[5], *envp[] = {"PATH=/usr/bin:/bin", "LANG=C", NULL};
    int source = -1;

    if (!verity_path || !*verity_path) {
        puts("SKIP kernel-first launch adapter requires the positive FS-verity fixture");
        return 0;
    }
    memset(&state, 0, sizeof state);
    state.generation = 2024;
    source = open(verity_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    CHECK(source >= 0, "open kernel-first FS-verity fixture");
    memset(&digest, 0, sizeof digest);
    digest.header.digest_size = sizeof digest.bytes;
    CHECK(ioctl(source, FS_IOC_MEASURE_VERITY, &digest.header) == 0 &&
          digest.header.digest_algorithm == FS_VERITY_HASH_ALG_SHA256 &&
          digest.header.digest_size == 32,
          "measure kernel-first FS-verity fixture");
    memcpy(state.expected_sha256, digest.bytes, 32);
    CHECK(close(source) == 0, "close measured source fixture");
    source = -1;

    CHECK(make_path(marker_fail, sizeof marker_fail,
                    "kernel-first-recheck-abort.marker") == 0,
          "kernel-first abort marker path");
    state.reject_supervisor = 1;
    errno = 0;
    CHECK(zp_group_init_kernel_admitted(
              &group, state.generation, kernel_test_verify_supervisor,
              kernel_test_verify_workload,
              kernel_test_signal_workload, &state) == -1 &&
          errno == EKEYREJECTED,
          "kernel-first group creation is denied while supervisor is unarmed/revoked");
    state.reject_supervisor = 0;
    CHECK(zp_group_init_kernel_admitted(
              &group, state.generation, kernel_test_verify_supervisor,
              kernel_test_verify_workload,
              kernel_test_signal_workload, &state) == 0,
          "initialize only after supervisor/armed-state callback succeeds");
    CHECK(state.supervisor_checks == 2 && group.kernel_admitted,
          "kernel-first mode records pre-fork supervisor verification");

    argv[0] = (char *)verity_path; argv[1] = "--zp-worker";
    argv[2] = "exit"; argv[3] = marker_fail; argv[4] = NULL;
    errno = 0;
    CHECK(zp_group_spawn_exec_held(&group, verity_path, argv, envp,
                                   ZP_ROLE_PROVIDER, &ref) == -1 &&
          errno == EPERM,
          "kernel-first mode refuses sealed-memfd prototype launch");
    CHECK(group.member_count == 0,
          "rejected sealed launch forks no child");

    state.reject_workload = 1;
    errno = 0;
    CHECK(zp_group_spawn_measured_exec_held(
              &group, verity_path, state.expected_sha256, argv, envp,
              ZP_ROLE_PROVIDER, &ref) == -1 && errno == EKEYREJECTED,
          "kernel workload-record verifier can reject a newly forked child");
    CHECK(group.member_count == 0 && marker_absent(marker_fail) == 0,
          "child rejected by read-only kernel verifier is killed before group admission");
    state.reject_workload = 0;

    CHECK(zp_group_spawn_measured_exec_held(
              &group, verity_path, state.expected_sha256, argv, envp,
              ZP_ROLE_PROVIDER, &ref) == 0,
          "kernel-first mode launches only measured original source FD");
    CHECK(state.workload_checks == 2,
          "kernel-created workload record callback runs immediately after fork");

    errno = 0;
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb,
                         &legacy_callbacks) == -1 && errno == EPERM,
          "kernel-first mode cannot run prototype enroll/arm callbacks");
    CHECK(legacy_callbacks.enrolled == 0 && legacy_callbacks.arm_calls == 0,
          "prototype callbacks are never invoked in kernel-first mode");

    CHECK(zp_group_freeze_kernel_admitted(&group) == 0,
          "freeze by revalidating pre-armed supervisor and kernel workload records");
    CHECK(state.supervisor_checks == 5 && state.workload_checks == 3,
          "freeze rechecks supervisor and kernel-created workload record");
    CHECK(marker_absent(marker_fail) == 0,
          "kernel-first workload remains held before shared user gate release");

    /* Simulate the owner lease/Guardian verification becoming invalid between
     * freeze and release. The final pre-release recheck must abort held work. */
    state.reject_supervisor = 1;
    errno = 0;
    CHECK(zp_group_release_all(&group) == -1 && errno == EKEYREJECTED,
          "release rechecks the armed supervisor and fails closed on revocation");
    CHECK(group.state == ZP_GROUP_FAILED_CLOSED &&
          group.members[0].reaped,
          "failed final supervisor recheck kills and reaps held child");
    CHECK(marker_absent(marker_fail) == 0,
          "revoked kernel-first workload never executes");
    CHECK(zp_group_destroy(&group) == 0,
          "destroy aborted kernel-first group");

    state.reject_supervisor = 0;
    CHECK(make_path(marker_ok, sizeof marker_ok,
                    "kernel-first-success.marker") == 0,
          "kernel-first success marker path");
    CHECK(zp_group_init_kernel_admitted(
              &group, state.generation, kernel_test_verify_supervisor,
              kernel_test_verify_workload,
              kernel_test_signal_workload, &state) == 0,
          "reinitialize kernel-first group for valid release");
    argv[3] = marker_ok;
    CHECK(zp_group_spawn_measured_exec_held(
              &group, verity_path, state.expected_sha256, argv, envp,
              ZP_ROLE_PROVIDER, &ref) == 0,
          "spawn measured workload through reinitialized kernel-first group");
    CHECK(zp_group_freeze_kernel_admitted(&group) == 0,
          "revalidate kernel records before freeze");
    CHECK(zp_group_release_all(&group) == 0,
          "publish release only after final kernel admission revalidation");
    CHECK(state.supervisor_checks == 10 && state.workload_checks == 6,
          "supervisor and workload verifier callbacks ran before spawn, at freeze and at release");
    CHECK(wait_marker(marker_ok, 3000) == 0,
          "kernel-first measured workload executes after validated release");
    CHECK(wait_pidfd_exit(group.members[0].pidfd, 3000) == 0,
          "kernel-first measured workload naturally exits");
    CHECK(zp_group_shutdown(&group, 10) == 0,
          "shutdown successful kernel-first group");
    CHECK(group.members[0].reaped && WIFEXITED(group.members[0].wait_status) &&
          WEXITSTATUS(group.members[0].wait_status) == 0,
          "kernel-first measured workload exits successfully");
    CHECK(zp_group_destroy(&group) == 0,
          "destroy successful kernel-first group");
    memset(&digest, 0, sizeof digest);
    memset(&state, 0, sizeof state);
    puts("PASS kernel-first launch requires prior supervisor verification, measured exec and read-only child verification");
    puts("PASS kernel-first freeze/release revalidate kernel admission and abort held work after supervisor revocation");
    return 0;
}

static int test_symlink_exec_target_rejected(void) {
    struct zp_group group;
    struct zp_process_ref ref;
    char link_path[256], marker[256];
    char *argv[5], *envp[] = {"PATH=/usr/bin:/bin", NULL};

    CHECK(make_path(link_path, sizeof(link_path), "worker-symlink") == 0, "link path");
    CHECK(make_path(marker, sizeof(marker), "symlink-worker.marker") == 0, "marker path");
    CHECK(symlink(self_executable, link_path) == 0, "make symlink");
    CHECK(zp_group_init(&group, 2007) == 0, "init");
    argv[0] = link_path; argv[1] = "--zp-worker"; argv[2] = "exit";
    argv[3] = marker; argv[4] = NULL;
    CHECK(zp_group_spawn_exec_held(&group, link_path, argv, envp,
                                  ZP_ROLE_PROVIDER, &ref) == -1 && errno == ELOOP,
          "openat2 rejects symlink executable");
    CHECK(group.member_count == 0 && marker_absent(marker) == 0,
          "no process started for symlink target");
    CHECK(zp_group_destroy(&group) == 0, "destroy");
    puts("PASS symlink executable rejected before child creation");
    return 0;
}



static int test_environment_is_explicit_and_bounded(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref member;
    char marker[256], long_entry[4098];
    char many_values[129][32], *many_env[130];
    char large_values[9][4097], *large_env[10];
    char *argv[] = {self_executable, "--zp-worker", "explicit-env", NULL, NULL};
    char *valid_env[] = {
        "PATH=/usr/bin:/bin", "LANG=C", "APP_PROFILE=clean", NULL
    };
    char *bad_loader[] = {"LD_PRELOAD=/tmp/untrusted.so", NULL};
    char *bad_runtime[] = {"PYTHONPATH=/tmp/untrusted", NULL};
    char *bad_test_namespace[] = {"ZP_TEST_FLAG=not-allowed", NULL};
    char *bad_name[] = {"BAD-NAME=value", NULL};
    char *missing_equals[] = {"APP_MISSING_EQUALS", NULL};
    char *duplicate[] = {"APP_MODE=first", "APP_MODE=second", NULL};
    char *long_env[] = {long_entry, NULL};
    char *bad_argv[] = {NULL};
    char *many_argv[130];

    CHECK(make_path(marker, sizeof(marker), "explicit-env.marker") == 0,
          "explicit environment marker path");
    argv[3] = marker;
    CHECK(zp_group_init(&group, 2014) == 0,
          "initialize explicit environment group");

    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, NULL,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == EINVAL, "NULL environment vector is rejected");
    CHECK(zp_group_spawn_exec_held(&group, self_executable, bad_argv, valid_env,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == EINVAL, "missing argv[0] is rejected");
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, bad_loader,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == EACCES, "LD_PRELOAD is rejected");
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, bad_runtime,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == EACCES, "PYTHONPATH is rejected");
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, bad_test_namespace,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == EACCES, "test-only ZP_TEST namespace is rejected in all builds");
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, bad_name,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == EINVAL, "malformed environment key is rejected");
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, missing_equals,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == EINVAL, "environment entry without equals is rejected");
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, duplicate,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == EEXIST, "duplicate environment keys are rejected");

    memcpy(long_entry, "APP_DATA=", 9);
    memset(long_entry + 9, 'x', 4088);
    long_entry[4097] = '\0';
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, long_env,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == E2BIG, "overlong environment entry is rejected");

    for (size_t i = 0; i < 129; i++) {
        snprintf(many_values[i], sizeof(many_values[i]), "APP_V%03zu=x", i);
        many_env[i] = many_values[i];
    }
    many_env[129] = NULL;
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, many_env,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == E2BIG, "environment vector entry count is bounded");

    for (size_t i = 0; i < 9; i++) {
        int prefix = snprintf(large_values[i], sizeof(large_values[i]),
                              "APP_%02zu=", i);
        CHECK(prefix > 0 && prefix < 16, "format bounded environment key");
        memset(large_values[i] + prefix, 'v',
               sizeof(large_values[i]) - (size_t)prefix - 1u);
        large_values[i][sizeof(large_values[i]) - 1u] = '\0';
        large_env[i] = large_values[i];
    }
    large_env[9] = NULL;
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, large_env,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == E2BIG, "aggregate environment byte budget is bounded");

    {
        char *long_argv[] = {self_executable, long_entry, NULL};
        CHECK(zp_group_spawn_exec_held(&group, self_executable, long_argv, valid_env,
                                      ZP_ROLE_MINI_HORIZON, &member) == -1 &&
              errno == E2BIG, "overlong argument is rejected");
    }
    many_argv[0] = self_executable;
    for (size_t i = 1; i < 129; i++) many_argv[i] = "x";
    many_argv[129] = NULL;
    CHECK(zp_group_spawn_exec_held(&group, self_executable, many_argv, valid_env,
                                  ZP_ROLE_MINI_HORIZON, &member) == -1 &&
          errno == E2BIG, "argument vector entry count is bounded");

    CHECK(group.member_count == 0 && marker_absent(marker) == 0,
          "all invalid vectors fail before fork or workload execution");
    CHECK(setenv("ZP_PARENT_SECRET", "must-not-inherit", 1) == 0,
          "set parent-only sentinel");
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, valid_env,
                                  ZP_ROLE_MINI_HORIZON, &member) == 0,
          "spawn workload with exact explicit environment");
    CHECK(unsetenv("ZP_PARENT_SECRET") == 0,
          "remove parent-only sentinel after child launch");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0,
          "freeze explicit environment group");
    CHECK(zp_group_release_all(&group) == 0,
          "release explicit environment workload");
    CHECK(wait_marker(marker, 2000) == 0,
          "worker confirms parent sentinel absent and APP_PROFILE present");
    CHECK(wait_pidfd_exit(group.members[0].pidfd, 2000) == 0,
          "explicit environment worker exits");
    CHECK(zp_group_shutdown(&group, 10) == 0,
          "shutdown explicit environment group");
    CHECK(group.members[0].reaped && WIFEXITED(group.members[0].wait_status) &&
          WEXITSTATUS(group.members[0].wait_status) == 0,
          "explicit environment worker exits successfully");
    CHECK(zp_group_destroy(&group) == 0,
          "destroy explicit environment group");
    puts("PASS explicit child environment, no parent inheritance, allowlist and argv/envp bounds");
    return 0;
}

static int test_gate_mapping_removed_before_exec(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref member;
    char marker[256];

    CHECK(make_path(marker, sizeof(marker), "gate-unmapped.marker") == 0,
          "gate-unmapped marker path");
    CHECK(zp_group_init(&group, 2018) == 0, "init gate-unmapped group");
    CHECK(spawn_worker_mode(&group, "gate-unmapped", marker,
                            ZP_ROLE_MINI_HORIZON, &member) == 0,
          "spawn gate-unmapped workload behind commit gate");
    CHECK(marker_absent(marker) == 0,
          "workload remains held before group commit");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0,
          "freeze gate-unmapped group");
    CHECK(zp_group_release_all(&group) == 0,
          "release workload after enrollment and arm");
    CHECK(wait_marker(marker, 2000) == 0,
          "post-exec workload confirms shared gate mapping is absent");
    CHECK(wait_pidfd_exit(group.members[0].pidfd, 2000) == 0,
          "gate-unmapped workload exits");
    CHECK(zp_group_shutdown(&group, 10) == 0,
          "reap gate-unmapped workload");
    CHECK(group.members[0].reaped && WIFEXITED(group.members[0].wait_status) &&
          WEXITSTATUS(group.members[0].wait_status) == 0,
          "gate-unmapped workload exits successfully");
    CHECK(zp_group_destroy(&group) == 0, "destroy gate-unmapped group");
    puts("PASS application starts without inherited shared commit-gate mapping");
    return 0;
}

static int test_landlock_filesystem_policy_is_inherited(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref member;
    char marker[256];
    char denied_path[] = "/dev/shm/zp-landlock-denied-XXXXXX";
    const char secret[] = "readable-before-landlock\n";
    int denied_fd = -1;

    CHECK(make_path(marker, sizeof(marker), "landlock.marker") == 0,
          "Landlock marker path");
    denied_fd = mkstemp(denied_path);
    CHECK(denied_fd >= 0, "create DAC-readable file outside allowed roots");
    CHECK(write(denied_fd, secret, sizeof(secret) - 1u) ==
          (ssize_t)(sizeof(secret) - 1u), "write denied-path fixture");
    CHECK(fchmod(denied_fd, 0644) == 0, "make denied fixture DAC-readable");
    CHECK(close(denied_fd) == 0, "close denied-path fixture");
    denied_fd = -1;
    CHECK(access(denied_path, R_OK) == 0,
          "parent confirms denied fixture is normally readable");

    CHECK(zp_group_init(&group, 2017) == 0, "init Landlock group");
    CHECK(spawn_landlock_worker(&group, marker, denied_path,
                                ZP_ROLE_MINI_HORIZON, &member) == 0,
          "spawn Landlock workload behind group gate");
    CHECK(marker_absent(marker) == 0,
          "Landlock workload remains held before group commit");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0,
          "freeze Landlock group");
    CHECK(zp_group_release_all(&group) == 0,
          "release Landlock workload after policy installation");
    CHECK(wait_marker(marker, 2000) == 0,
          "worker reads permitted /etc config and writes /tmp marker, but cannot read or write /dev/shm");
    CHECK(wait_pidfd_exit(group.members[0].pidfd, 2000) == 0,
          "Landlock workload exits after access checks");
    CHECK(zp_group_shutdown(&group, 10) == 0,
          "shutdown Landlock group");
    CHECK(group.members[0].reaped && WIFEXITED(group.members[0].wait_status) &&
          WEXITSTATUS(group.members[0].wait_status) == 0,
          "Landlock workload exits successfully");
    CHECK(zp_group_destroy(&group) == 0, "destroy Landlock group");
    CHECK(unlink(denied_path) == 0, "remove denied-path fixture");
    puts("PASS Landlock denies unapproved filesystem paths while preserving runtime and /tmp");
    return 0;
}

static int test_namespace_mutation_seccomp_is_inherited(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref member;
    char marker[256];

    CHECK(make_path(marker, sizeof(marker), "namespace-seccomp.marker") == 0,
          "namespace seccomp marker path");
    CHECK(zp_group_init(&group, 2012) == 0, "init namespace seccomp group");
    CHECK(spawn_worker_mode(&group, "namespace", marker,
                            ZP_ROLE_MINI_HORIZON, &member) == 0,
          "spawn namespace-policy workload behind gate");
    CHECK(marker_absent(marker) == 0,
          "namespace-policy workload remains held before group commit");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0,
          "freeze namespace-policy group");
    CHECK(zp_group_release_all(&group) == 0,
          "release namespace-policy workload after seccomp install");
    CHECK(wait_marker(marker, 2000) == 0,
          "worker confirms namespace and mount syscalls return policy EACCES");
    CHECK(wait_pidfd_exit(group.members[0].pidfd, 2000) == 0,
          "namespace-policy worker exits after syscall matrix");
    CHECK(zp_group_shutdown(&group, 10) == 0,
          "shutdown namespace-policy group");
    CHECK(group.members[0].reaped && WIFEXITED(group.members[0].wait_status) &&
          WEXITSTATUS(group.members[0].wait_status) == 0,
          "namespace-policy worker exits successfully");
    CHECK(zp_group_destroy(&group) == 0,
          "destroy namespace-policy group");
    puts("PASS child seccomp denies unshare/setns and mount API family before workload READY/exec");
    return 0;
}

#ifndef ZP_LIFECYCLE_SANITIZER_COMPAT
static int test_workload_cannot_create_descendants(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref member;
    char marker[256];

    CHECK(make_path(marker, sizeof(marker), "no-descendants.marker") == 0,
          "no-descendants marker path");
    CHECK(zp_group_init(&group, 2013) == 0,
          "init no-descendants group");
    CHECK(spawn_worker_mode(&group, "no-descendants", marker,
                            ZP_ROLE_MINI_HORIZON, &member) == 0,
          "spawn no-descendants workload behind gate");
    CHECK(marker_absent(marker) == 0,
          "no-descendants workload remains held before commit");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0,
          "freeze no-descendants group");
    CHECK(zp_group_release_all(&group) == 0,
          "commit no-descendants workload");
    CHECK(wait_marker(marker, 2000) == 0,
          "worker confirms fork/vfork/clone/clone3 are denied with EACCES");
    CHECK(wait_pidfd_exit(group.members[0].pidfd, 2000) == 0,
          "no-descendants worker exits after creation probes");
    CHECK(zp_group_shutdown(&group, 10) == 0,
          "shutdown no-descendants group");
    CHECK(group.members[0].reaped && WIFEXITED(group.members[0].wait_status) &&
          WEXITSTATUS(group.members[0].wait_status) == 0,
          "no-descendants worker exits cleanly");
    CHECK(zp_group_destroy(&group) == 0,
          "destroy no-descendants group");
    puts("PASS fork/vfork/clone/clone3 descendant creation denied after group commit");
    return 0;
}
#endif

static int test_child_exec_context_is_sanitized(void) {

    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref member;
    char marker[256], fd_env[64];
    int source_fd, inherited_fd;
    char *argv[5];
    char *envp[3];

    CHECK(make_path(marker, sizeof(marker), "sanitized-context.marker") == 0, "marker path");
    source_fd = open("/etc/hosts", O_RDONLY | O_CLOEXEC);
    CHECK(source_fd >= 0, "open inherited-fd fixture");
    inherited_fd = fcntl(source_fd, F_DUPFD_CLOEXEC, 220);
    close(source_fd);
    CHECK(inherited_fd >= 220, "allocate high descriptor for inheritance test");
    snprintf(fd_env, sizeof(fd_env), "APP_TEST_CLOSED_FD=%d", inherited_fd);
    envp[0] = "PATH=/usr/bin:/bin";
    envp[1] = fd_env;
    envp[2] = NULL;
    argv[0] = self_executable;
    argv[1] = "--zp-worker";
    argv[2] = "exit";
    argv[3] = marker;
    argv[4] = NULL;

    CHECK(zp_group_init(&group, 2011) == 0, "init");
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, envp,
                                  ZP_ROLE_MINI_HORIZON, &member) == 0,
          "spawn sanitized child");
    close(inherited_fd);
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0, "freeze");
    CHECK(zp_group_release_all(&group) == 0, "release");
    CHECK(wait_marker(marker, 2000) == 0,
          "child confirms no_new_privs, stdio=/dev/null and inherited-fd closure");
    CHECK(zp_group_shutdown(&group, 10) == 0, "shutdown");
    CHECK(group.members[0].reaped && WIFEXITED(group.members[0].wait_status) &&
          WEXITSTATUS(group.members[0].wait_status) == 0,
          "sanitized child exits and is reaped");
    CHECK(zp_group_destroy(&group) == 0, "destroy");
    puts("PASS child exec has no_new_privs, null stdio, cwd=/, umask=077, bounded rlimits and no inherited high FD");
    return 0;
}

static int test_exec_failure_aborts_whole_group(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref member;
    char bad_image[256], marker[256];
    unsigned char image[20] = {0x7f, 'E', 'L', 'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT};
#if defined(__aarch64__)
    uint16_t machine = EM_AARCH64;
#else
    uint16_t machine = EM_X86_64;
#endif
    int fd;

    CHECK(make_path(bad_image, sizeof(bad_image), "truncated-elf") == 0, "bad image path");
    CHECK(make_path(marker, sizeof(marker), "exec-failure.marker") == 0, "marker path");
    memcpy(image + 18, &machine, sizeof(machine));
    fd = open(bad_image, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    CHECK(fd >= 0, "create truncated ELF fixture");
    CHECK(write(fd, image, sizeof(image)) == (ssize_t)sizeof(image), "write truncated ELF fixture");
    close(fd);

    CHECK(zp_group_init(&group, 2008) == 0, "init");
    {
        char *argv[] = {bad_image, "--zp-worker", "exit", marker, NULL};
        char *envp[] = {"PATH=/usr/bin:/bin", NULL};
        CHECK(zp_group_spawn_exec_held(&group, bad_image, argv, envp,
                                      ZP_ROLE_PROVIDER, &member) == 0,
              "admit ELF-shaped file for exec-time negative test");
    }
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0, "freeze bad-image group");
    CHECK(zp_group_release_all(&group) == -1, "execveat failure reported to supervisor");
    CHECK(group.state == ZP_GROUP_FAILED_CLOSED, "exec error latches failed closed");
    CHECK(group.members[0].reaped, "exec failure child reaped by pidfd");
    CHECK((WIFSIGNALED(group.members[0].wait_status) &&
           WTERMSIG(group.members[0].wait_status) == SIGKILL) ||
          (WIFEXITED(group.members[0].wait_status) &&
           WEXITSTATUS(group.members[0].wait_status) == 127),
          "failed exec process terminated");
    CHECK(marker_absent(marker) == 0, "failed executable never runs application workload");
    CHECK(zp_group_destroy(&group) == 0, "destroy");
    puts("PASS execveat failure is surfaced and group aborts fail closed");
    return 0;
}

static int test_group_capacity_is_bounded(void) {
    struct zp_group group;
    struct cb_state cb = {0};
    struct zp_process_ref refs[ZP_GROUP_MAX_MEMBERS], extra;
    char markers[ZP_GROUP_MAX_MEMBERS][256], extra_marker[256];
    char *argv[5], *envp[] = {"PATH=/usr/bin:/bin", "LANG=C", NULL};
    size_t i;

    CHECK(zp_group_init(&group, 2009) == 0, "init");
    for (i = 0; i < ZP_GROUP_MAX_MEMBERS; i++) {
        char leaf[48];
        snprintf(leaf, sizeof(leaf), "capacity-%zu.marker", i);
        CHECK(make_path(markers[i], sizeof(markers[i]), leaf) == 0, "build marker path");
        CHECK(spawn_worker(&group, 0, markers[i], ZP_ROLE_PROVIDER, &refs[i]) == 0,
              "spawn within group capacity");
    }
    CHECK(make_path(extra_marker, sizeof(extra_marker), "capacity-overflow.marker") == 0,
          "overflow marker path");
    argv[0] = self_executable; argv[1] = "--zp-worker"; argv[2] = "exit";
    argv[3] = extra_marker; argv[4] = NULL;
    CHECK(zp_group_spawn_exec_held(&group, self_executable, argv, envp,
                                  ZP_ROLE_PROVIDER, &extra) == -1 && errno == ENOSPC,
          "33rd process rejected");
    CHECK(group.member_count == ZP_GROUP_MAX_MEMBERS, "group remains within bound");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &cb) == 0, "freeze maximum-size group");
    CHECK(cb.enrolled == ZP_GROUP_MAX_MEMBERS && cb.arm_members == ZP_GROUP_MAX_MEMBERS,
          "all 32 members enrolled");
    CHECK(zp_group_release_all(&group) == 0, "commit max-size group");
    for (i = 0; i < ZP_GROUP_MAX_MEMBERS; i++)
        CHECK(wait_marker(markers[i], 3000) == 0, "member workload executed after commit");
    CHECK(zp_group_shutdown(&group, 3000) == 0, "shutdown maximum group");
    for (i = 0; i < ZP_GROUP_MAX_MEMBERS; i++) {
        if (!(group.members[i].reaped &&
              ((WIFEXITED(group.members[i].wait_status) &&
                WEXITSTATUS(group.members[i].wait_status) == 0) ||
               (WIFSIGNALED(group.members[i].wait_status) &&
                (WTERMSIG(group.members[i].wait_status) == SIGTERM ||
                 WTERMSIG(group.members[i].wait_status) == SIGKILL))))) {
            fprintf(stderr, "member %zu reaped=%d wait_status=0x%x pid=%ld\n",
                    i, group.members[i].reaped, group.members[i].wait_status,
                    (long)group.members[i].ref.pid);
            errno = EPROTO;
            return -1;
        }
    }
    CHECK(zp_group_destroy(&group) == 0, "destroy");
    puts("PASS 32-member group limit; 33rd launch rejected");
    return 0;
}

static int test_shutdown_before_release_aborts_gate(void) {
    struct zp_group group;
    struct zp_process_ref member;
    char marker[256];


    CHECK(make_path(marker, sizeof(marker), "shutdown-before-release.marker") == 0, "marker path");
    CHECK(zp_group_init(&group, 2010) == 0, "init");
    CHECK(spawn_worker(&group, 0, marker, ZP_ROLE_MINI_HORIZON, &member) == 0, "spawn held");
    CHECK(zp_group_shutdown(&group, 100) == 0, "shutdown frozen-unarmed group");
    CHECK(group.members[0].reaped, "held member reaped by pidfd");
    CHECK((WIFSIGNALED(group.members[0].wait_status) ||
           WIFEXITED(group.members[0].wait_status)), "held member cannot remain live");
    CHECK(marker_absent(marker) == 0, "workload remains unexecuted");
    CHECK(zp_group_destroy(&group) == 0, "destroy");
    puts("PASS shutdown before group release keeps workloads unexecuted");
    return 0;
}

static int orphan_manager_mode(const char *pidfile, const char *marker,
                                const char *releasefile) {
    struct zp_group group;
    struct zp_process_ref ref;
    struct cb_state cb = {0};
    FILE *fp;
    int elapsed;
    if (zp_group_init(&group, 2999) != 0) return 41;
    if (spawn_worker(&group, 1, marker, ZP_ROLE_MINI_HORIZON, &ref) != 0) return 42;
    if (zp_group_freeze(&group, enroll_cb, arm_cb, &cb) != 0) return 43;
    if (zp_group_release_all(&group) != 0) return 44;
    if (wait_marker(marker, 2000) != 0) return 45;
    fp = fopen(pidfile, "w");
    if (!fp) return 46;
    fprintf(fp, "%ld\n", (long)ref.pid);
    fclose(fp);
    /* Let the observer open a pidfd while the worker is alive. */
    for (elapsed = 0; elapsed < 3000; elapsed += 5) {
        if (access(releasefile, F_OK) == 0) break;
        if (errno != ENOENT) return 47;
        usleep(5000);
    }
    if (elapsed >= 3000) return 48;
    /* Simulate abrupt supervisor death without orderly group cleanup. */
    _exit(0);
}

static int test_active_group_abort_and_generation_restart(void) {
    struct zp_group group;
    struct cb_state first_cb = {0}, second_cb = {0};
    struct zp_process_ref old_a, old_b, fresh;
    char marker_a[256], marker_b[256], marker_fresh[256];

    CHECK(make_path(marker_a, sizeof(marker_a), "active-abort-a.marker") == 0, "first marker path");
    CHECK(make_path(marker_b, sizeof(marker_b), "active-abort-b.marker") == 0, "second marker path");
    CHECK(make_path(marker_fresh, sizeof(marker_fresh), "restart-fresh.marker") == 0, "restart marker path");
    CHECK(zp_group_init(&group, 2020) == 0, "initialize first generation");
    CHECK(spawn_worker(&group, 1, marker_a, ZP_ROLE_MINI_HORIZON, &old_a) == 0,
          "spawn first long-lived member");
    CHECK(spawn_worker(&group, 1, marker_b, ZP_ROLE_PROVIDER, &old_b) == 0,
          "spawn second long-lived member");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &first_cb) == 0,
          "freeze first generation");
    CHECK(zp_group_release_all(&group) == 0, "activate first generation");
    CHECK(wait_marker(marker_a, 2000) == 0 && wait_marker(marker_b, 2000) == 0,
          "both members reached workload execution");
    CHECK(zp_group_abort(&group) == 0, "revoke active group fail-closed");
    CHECK(group.state == ZP_GROUP_FAILED_CLOSED, "abort latches failed-closed state");
    CHECK(group.members[0].reaped && group.members[1].reaped,
          "abort reaps every group member through retained pidfds");
    CHECK(WIFSIGNALED(group.members[0].wait_status) &&
          WTERMSIG(group.members[0].wait_status) == SIGKILL &&
          WIFSIGNALED(group.members[1].wait_status) &&
          WTERMSIG(group.members[1].wait_status) == SIGKILL,
          "active members are forcibly revoked");
    CHECK(zp_group_shutdown(&group, 0) == -1 && errno == ECANCELED,
          "failed-closed group cannot be gracefully restarted in place");
    CHECK(zp_group_destroy(&group) == 0, "destroy revoked generation");

    CHECK(zp_group_init(&group, 2021) == 0, "initialize new generation after teardown");
    CHECK(spawn_worker(&group, 0, marker_fresh, ZP_ROLE_MINI_HORIZON, &fresh) == 0,
          "spawn member in new generation");
    CHECK(zp_group_validate_ref(&group, &old_a) == -1 && errno == ESTALE,
          "reject old-generation reference after restart");
    CHECK(zp_group_validate_ref(&group, &old_b) == -1 && errno == ESTALE,
          "reject second old-generation reference after restart");
    CHECK(zp_group_validate_ref(&group, &fresh) == 0,
          "accept new-generation process reference");
    CHECK(zp_group_freeze(&group, enroll_cb, arm_cb, &second_cb) == 0,
          "freeze restarted generation");
    CHECK(zp_group_release_all(&group) == 0, "commit restarted generation");
    CHECK(wait_marker(marker_fresh, 2000) == 0, "new-generation workload executes");
    CHECK(zp_group_shutdown(&group, 10) == 0, "shutdown restarted generation");
    CHECK(zp_group_destroy(&group) == 0, "destroy restarted generation");
    puts("PASS active-group revocation, pidfd reaping and stale-generation rejection after restart");
    return 0;
}

static int test_supervisor_death_kills_held_child(void) {
    char pidfile[256], marker[256], releasefile[256], text[64];
    pid_t manager;
    FILE *fp;
    long worker_pid = -1;
    int status, pidfd, rc, release_fd;
    struct pollfd pfd;

    CHECK(make_path(pidfile, sizeof(pidfile), "orphan-worker.pid") == 0, "pid path");
    CHECK(make_path(marker, sizeof(marker), "orphan-worker.marker") == 0, "marker path");
    CHECK(make_path(releasefile, sizeof(releasefile), "orphan-manager-release") == 0,
          "release path");
    manager = fork();
    CHECK(manager >= 0, "fork manager fixture");
    if (manager == 0) {
        execl(self_executable, self_executable, "--zp-orphan-manager",
              pidfile, marker, releasefile, (char *)NULL);
        _exit(127);
    }
    /* Manager publishes the child PID and waits; the child is still alive. */
    for (int elapsed = 0; elapsed < 3000 && access(pidfile, F_OK) != 0; elapsed += 5)
        usleep(5000);
    fp = fopen(pidfile, "r");
    CHECK(fp != NULL, "read worker pid");
    if (!fgets(text, sizeof(text), fp)) {
        int saved = errno ? errno : EIO;
        fclose(fp);
        (void)kill(manager, SIGKILL);
        (void)reap(manager, &status);
        errno = saved;
        CHECK(0, "read pid text");
    }
    fclose(fp);
    worker_pid = strtol(text, NULL, 10);
    CHECK(worker_pid > 0, "valid worker pid");
#ifdef SYS_pidfd_open
    pidfd = (int)syscall(SYS_pidfd_open, (pid_t)worker_pid, 0u);
#else
    pidfd = -1; errno = ENOSYS;
#endif
    CHECK(pidfd >= 0, "open pidfd for observed child before supervisor crash");
    release_fd = open(releasefile, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK(release_fd >= 0, "release manager crash barrier");
    close(release_fd);
    CHECK(reap(manager, &status) == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "manager fixture exits abruptly without orderly shutdown");
    pfd.fd = pidfd; pfd.events = POLLIN | POLLHUP; pfd.revents = 0;
    do { rc = poll(&pfd, 1, 3000); } while (rc < 0 && errno == EINTR);
    close(pidfd);
    CHECK(rc == 1 && (pfd.revents & (POLLIN | POLLHUP)),
          "parent-death signal terminates child even without manager cleanup");
    CHECK(marker_present(marker) == 0, "worker executed before supervisor exit");
    puts("PASS supervisor death signal terminates post-exec workload");
    return 0;
}

int main(int argc, char **argv) {
    ssize_t n;
    n = readlink("/proc/self/exe", self_executable, sizeof(self_executable) - 1);
    if (n <= 0 || (size_t)n >= sizeof(self_executable) - 1) {
        perror("readlink /proc/self/exe");
        return 1;
    }
    self_executable[n] = '\0';
    if (argc == 4 && strcmp(argv[1], "--zp-worker") == 0)
        return worker_mode(argv[2], argv[3], NULL);
    if (argc == 5 && strcmp(argv[1], "--zp-worker") == 0)
        return worker_mode(argv[2], argv[3], argv[4]);
    if (argc == 5 && strcmp(argv[1], "--zp-orphan-manager") == 0)
        return orphan_manager_mode(argv[2], argv[3], argv[4]);
    if (!mkdtemp(temp_directory)) { perror("mkdtemp"); return 1; }

    if (test_two_phase_group_commit() != 0 ||
        test_post_freeze_admission_denied() != 0 ||
        test_partial_enrollment_aborts_all() != 0 ||
        test_arm_failure_never_executes() != 0 ||
        test_process_exit_before_freeze() != 0 ||
        test_exec_image_is_sealed_snapshot() != 0 ||
        test_exec_image_size_is_bounded() != 0 ||
        test_measured_exec_rejects_unverified_source() != 0 ||
        test_measured_exec_runs_verified_source_when_available() != 0 ||
        test_kernel_first_admission_mode_when_available() != 0 ||
        test_symlink_exec_target_rejected() != 0 ||
        test_exec_failure_aborts_whole_group() != 0 ||
        test_environment_is_explicit_and_bounded() != 0 ||
        test_gate_mapping_removed_before_exec() != 0 ||
        test_landlock_filesystem_policy_is_inherited() != 0 ||
        test_namespace_mutation_seccomp_is_inherited() != 0 ||
#ifndef ZP_LIFECYCLE_SANITIZER_COMPAT
        test_workload_cannot_create_descendants() != 0 ||
#endif
        test_child_exec_context_is_sanitized() != 0 ||
        test_group_capacity_is_bounded() != 0 ||
        test_shutdown_before_release_aborts_gate() != 0 ||
        test_active_group_abort_and_generation_restart() != 0 ||
        test_supervisor_death_kills_held_child() != 0)
        return 1;
    puts("PASS all zero-process-lifecycle prototype tests");
    return 0;
}
