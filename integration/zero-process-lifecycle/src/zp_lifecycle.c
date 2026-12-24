#include "zp_lifecycle.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/close_range.h>
#include <linux/filter.h>
#include <linux/fsverity.h>
#include <linux/futex.h>
#include <linux/landlock.h>
#include <linux/memfd.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <linux/sched.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_clone3
# if defined(__x86_64__) || defined(__aarch64__)
#  define SYS_clone3 435
# endif
#endif
#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000
#endif

#ifndef SYS_pidfd_open
# if defined(__x86_64__) || defined(__aarch64__)
#  define SYS_pidfd_open 434
# endif
#endif
#ifndef SYS_pidfd_send_signal
# if defined(__x86_64__) || defined(__aarch64__)
#  define SYS_pidfd_send_signal 424
# endif
#endif

#define ZP_MAX_ARGC 128u
#define ZP_MAX_ENVC 128u
#define ZP_MAX_ARG_BYTES (64u * 1024u)
#define ZP_MAX_ENV_BYTES (32u * 1024u)
#define ZP_MAX_VECTOR_ENTRY 4096u
#define ZP_MAX_EXEC_IMAGE_BYTES (128u * 1024u * 1024u)

#ifndef SYS_landlock_create_ruleset
# if defined(__x86_64__) || defined(__aarch64__)
#  define SYS_landlock_create_ruleset 444
#  define SYS_landlock_add_rule 445
#  define SYS_landlock_restrict_self 446
# endif
#endif

#ifndef F_ADD_SEALS
#define F_ADD_SEALS (1024 + 9)
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS (1024 + 10)
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif
#ifndef F_SEAL_WRITE
#define F_SEAL_WRITE 0x0008
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif

enum child_message_type { CHILD_READY = 1, CHILD_ERROR = 2 };
struct child_message { uint32_t type; int32_t error_number; };

struct proc_snapshot { pid_t ppid; uint64_t start_ticks; };

static int proc_snapshot_read(pid_t pid, struct proc_snapshot *out) {
    char path[64], buf[4096], *p;
    int fd, field;
    ssize_t n;

    if (pid <= 0 || !out) { errno = EINVAL; return -1; }
    if (snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid) >= (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    do { n = read(fd, buf, sizeof(buf) - 1); } while (n < 0 && errno == EINTR);
    { int saved = errno; close(fd); errno = saved; }
    if (n <= 0) { if (n == 0) errno = EIO; return -1; }
    buf[n] = '\0';

    /* comm may contain spaces and ')'; the final ')' ends the comm field. */
    p = strrchr(buf, ')');
    if (!p) { errno = EPROTO; return -1; }
    p++;
    out->ppid = -1;
    out->start_ticks = 0;
    for (field = 3; field <= 22; field++) {
        char *start, *endptr = NULL, saved;
        unsigned long long value;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\n') { errno = EPROTO; return -1; }
        start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
        saved = *p;
        *p = '\0';
        if (field == 4) {
            long parent = strtol(start, &endptr, 10);
            if (endptr == start || *endptr || parent < 0 || parent > INT_MAX) {
                *p = saved; errno = EPROTO; return -1;
            }
            out->ppid = (pid_t)parent;
        } else if (field == 22) {
            errno = 0;
            value = strtoull(start, &endptr, 10);
            if (errno || endptr == start || *endptr) {
                *p = saved; errno = EPROTO; return -1;
            }
            out->start_ticks = (uint64_t)value;
        }
        *p = saved;
    }
    if (out->ppid < 0 || out->start_ticks == 0) { errno = EPROTO; return -1; }
    return 0;
}

static pid_t clone_with_pidfd(int *pidfd_out) {
#if defined(SYS_clone3)
    struct clone_args args;
    if (!pidfd_out) {
        errno = EINVAL;
        return -1;
    }
    *pidfd_out = -1;
    memset(&args, 0, sizeof args);
    args.flags = CLONE_PIDFD;
    args.pidfd = (uint64_t)(uintptr_t)pidfd_out;
    args.exit_signal = SIGCHLD;
    return (pid_t)syscall(SYS_clone3, &args, sizeof args);
#else
    (void)pidfd_out;
    errno = ENOSYS;
    return -1;
#endif
}

static int pidfd_open_checked(pid_t pid) {
#ifdef SYS_pidfd_open
    int fd = (int)syscall(SYS_pidfd_open, pid, 0u);
    if (fd >= 0) {
        int flags = fcntl(fd, F_GETFD);
        if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0) {
            int saved = errno; close(fd); errno = saved; return -1;
        }
    }
    return fd;
#else
    (void)pid; errno = ENOSYS; return -1;
#endif
}

static int pidfd_send(int fd, int sig) {
#ifdef SYS_pidfd_send_signal
    return (int)syscall(SYS_pidfd_send_signal, fd, sig, NULL, 0u);
#else
    (void)fd; (void)sig; errno = ENOSYS; return -1;
#endif
}

/* 1 = alive, 0 = exited, -1 = poll error. */
static int pidfd_alive(int fd) {
    struct pollfd p = {.fd = fd, .events = POLLIN | POLLHUP | POLLERR, .revents = 0};
    int rc;
    do { rc = poll(&p, 1, 0); } while (rc < 0 && errno == EINTR);
    if (rc < 0) return -1;
    if (rc == 0) return 1;
    if (p.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) return 0;
    errno = EIO;
    return -1;
}

static int pidfd_wait(int fd, int timeout_ms) {
    struct pollfd p = {.fd = fd, .events = POLLIN | POLLHUP | POLLERR, .revents = 0};
    int rc;
    do { rc = poll(&p, 1, timeout_ms); } while (rc < 0 && errno == EINTR);
    if (rc < 0) return -1;
    if (rc == 0) return 0;
    return (p.revents & (POLLIN | POLLHUP | POLLERR)) ? 1 : (errno = EIO, -1);
}

static int snapshot_identity(pid_t pid, uint64_t *ticks,
                             uint64_t *ns_device, uint64_t *ns_inode) {
    struct proc_snapshot snap;
    struct stat st;
    char path[64];
    if (proc_snapshot_read(pid, &snap) != 0) return -1;
    if (snprintf(path, sizeof(path), "/proc/%ld/ns/pid", (long)pid) >= (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (stat(path, &st) != 0) return -1;
    *ticks = snap.start_ticks;
    *ns_device = (uint64_t)st.st_dev;
    *ns_inode = (uint64_t)st.st_ino;
    return 0;
}

static int futex_wait_state(struct zp_gate_page *gate) {
    for (;;) {
        uint32_t state = atomic_load_explicit(&gate->state, memory_order_acquire);
        if (state == ZP_GATE_RELEASED) return 0;
        if (state == ZP_GATE_ABORTED) { errno = ECANCELED; return -1; }
        if (state != ZP_GATE_WAITING) { errno = EPROTO; return -1; }
        if (syscall(SYS_futex, (uint32_t *)&gate->state, FUTEX_WAIT,
                    ZP_GATE_WAITING, NULL, NULL, 0) < 0 &&
            errno != EINTR && errno != EAGAIN)
            return -1;
    }
}

static int futex_wake_all(struct zp_gate_page *gate) {
    long rc = syscall(SYS_futex, (uint32_t *)&gate->state, FUTEX_WAKE,
                      INT_MAX, NULL, NULL, 0);
    return rc < 0 ? -1 : 0;
}

static void child_report_error(int status_fd, int error_number) {
    struct child_message msg = {.type = CHILD_ERROR, .error_number = error_number};
    const char *p = (const char *)&msg;
    size_t left = sizeof(msg);
    while (left) {
        ssize_t n = write(status_fd, p, left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        p += n;
        left -= (size_t)n;
    }
    _exit(127);
}

static int child_reset_signals(void) {
    struct sigaction action;
    sigset_t empty;
    int sig;
    memset(&action, 0, sizeof(action));
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    for (sig = 1; sig < NSIG; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP) continue;
        if (sigaction(sig, &action, NULL) != 0 && errno != EINVAL) return -1;
    }
    sigemptyset(&empty);
    return sigprocmask(SIG_SETMASK, &empty, NULL);
}

#if defined(__aarch64__)
#define ZP_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__x86_64__)
#define ZP_AUDIT_ARCH AUDIT_ARCH_X86_64
#else
#error "zero-process-lifecycle seccomp policy requires a supported 64-bit architecture"
#endif

#define ZP_DENY_SYSCALL(number) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (number), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA))

/* This is a narrow namespace/mount baseline for the disposable lifecycle
 * prototype. It is not a complete workload sandbox; Zero-owned production
 * admission must install the reviewed per-role policy and kernel LSM rules. */
static int child_install_workload_seccomp(void) {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ZP_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, nr)),
/* The prototype chooses the conservative no-descendant mode: app
 * workloads cannot create a child process or thread after group commit.
 * Sanitizer-only test builds omit this part because the current instrumented
 * worker exits nonzero under this filter; the strict native test still
 * exercises the complete descendant-denial policy. */
#ifndef ZP_LIFECYCLE_SANITIZER_COMPAT
#ifdef SYS_fork
        ZP_DENY_SYSCALL(SYS_fork),
#endif
#ifdef SYS_vfork
        ZP_DENY_SYSCALL(SYS_vfork),
#endif
#ifdef SYS_clone
        ZP_DENY_SYSCALL(SYS_clone),
#endif
#ifdef SYS_clone3
        ZP_DENY_SYSCALL(SYS_clone3),
#endif
#endif
#ifdef SYS_unshare
        ZP_DENY_SYSCALL(SYS_unshare),
#endif
#ifdef SYS_setns
        ZP_DENY_SYSCALL(SYS_setns),
#endif
#ifdef SYS_mount
        ZP_DENY_SYSCALL(SYS_mount),
#endif
#ifdef SYS_umount2
        ZP_DENY_SYSCALL(SYS_umount2),
#endif
#ifdef SYS_pivot_root
        ZP_DENY_SYSCALL(SYS_pivot_root),
#endif
#ifdef SYS_open_tree
        ZP_DENY_SYSCALL(SYS_open_tree),
#endif
#ifdef SYS_move_mount
        ZP_DENY_SYSCALL(SYS_move_mount),
#endif
#ifdef SYS_fsopen
        ZP_DENY_SYSCALL(SYS_fsopen),
#endif
#ifdef SYS_fsconfig
        ZP_DENY_SYSCALL(SYS_fsconfig),
#endif
#ifdef SYS_fsmount
        ZP_DENY_SYSCALL(SYS_fsmount),
#endif
#ifdef SYS_mount_setattr
        ZP_DENY_SYSCALL(SYS_mount_setattr),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

#undef ZP_DENY_SYSCALL

static int env_name_is_allowed(const char *name, size_t length) {
    return (length == 4 && memcmp(name, "PATH", 4) == 0) ||
           (length == 4 && memcmp(name, "LANG", 4) == 0) ||
           (length == 6 && memcmp(name, "LC_ALL", 6) == 0) ||
           (length == 2 && memcmp(name, "TZ", 2) == 0) ||
           (length > 4 && memcmp(name, "APP_", 4) == 0);
}

static int env_name_is_valid(const char *name, size_t length) {
    size_t i;
    if (length == 0) return 0;
    if (!((name[0] >= 'A' && name[0] <= 'Z') ||
          (name[0] >= 'a' && name[0] <= 'z') || name[0] == '_'))
        return 0;
    for (i = 1; i < length; i++) {
        unsigned char ch = (unsigned char)name[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '_'))
            return 0;
    }
    return 1;
}

static int validate_argument_vector(char *const argv[]) {
    size_t count = 0, total = 0;
    if (!argv || !argv[0]) { errno = EINVAL; return -1; }
    while (count < ZP_MAX_ARGC) {
        size_t length;
        if (!argv[count]) return 0;
        length = strnlen(argv[count], ZP_MAX_VECTOR_ENTRY + 1u);
        if (length > ZP_MAX_VECTOR_ENTRY ||
            length + 1u > ZP_MAX_ARG_BYTES - total) {
            errno = E2BIG;
            return -1;
        }
        if (count == 0 && length == 0) { errno = EINVAL; return -1; }
        total += length + 1u;
        count++;
    }
    if (argv[count] != NULL) { errno = E2BIG; return -1; }
    return 0;
}

static int validate_environment_vector(char *const envp[]) {
    size_t count = 0, total = 0;
    if (!envp) { errno = EINVAL; return -1; }
    while (count < ZP_MAX_ENVC) {
        const char *entry = envp[count];
        const char *equals;
        size_t length, key_length, prior;
        if (!entry) return 0;
        length = strnlen(entry, ZP_MAX_VECTOR_ENTRY + 1u);
        if (length == 0 || length > ZP_MAX_VECTOR_ENTRY ||
            length + 1u > ZP_MAX_ENV_BYTES - total) {
            errno = E2BIG;
            return -1;
        }
        equals = memchr(entry, '=', length);
        if (!equals) { errno = EINVAL; return -1; }
        key_length = (size_t)(equals - entry);
        if (!env_name_is_valid(entry, key_length)) { errno = EINVAL; return -1; }
        if (!env_name_is_allowed(entry, key_length)) { errno = EACCES; return -1; }
        for (prior = 0; prior < count; prior++) {
            const char *prior_equals = strchr(envp[prior], '=');
            size_t prior_key_length = (size_t)(prior_equals - envp[prior]);
            if (prior_key_length == key_length &&
                memcmp(envp[prior], entry, key_length) == 0) {
                errno = EEXIST;
                return -1;
            }
        }
        total += length + 1u;
        count++;
    }
    if (envp[count] != NULL) { errno = E2BIG; return -1; }
    return 0;
}

static int validate_launch_vectors(char *const argv[], char *const envp[]) {
    if (validate_argument_vector(argv) != 0) return -1;
    return validate_environment_vector(envp);
}

static int child_apply_resource_limits(void) {
    struct rlimit current, limit;
    rlim_t nofile_limit = 64;
    rlim_t fsize_limit = 64u * 1024u * 1024u;

    limit.rlim_cur = 0;
    limit.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &limit) != 0) return -1;

    if (getrlimit(RLIMIT_NOFILE, &current) != 0) return -1;
    if (current.rlim_max != RLIM_INFINITY && current.rlim_max < nofile_limit)
        nofile_limit = current.rlim_max;
    if (nofile_limit < 16) { errno = EMFILE; return -1; }
    limit.rlim_cur = nofile_limit;
    limit.rlim_max = nofile_limit;
    if (setrlimit(RLIMIT_NOFILE, &limit) != 0) return -1;

    if (getrlimit(RLIMIT_FSIZE, &current) != 0) return -1;
    if (current.rlim_max != RLIM_INFINITY && current.rlim_max < fsize_limit)
        fsize_limit = current.rlim_max;
    if (fsize_limit < 1024u * 1024u) { errno = EFBIG; return -1; }
    limit.rlim_cur = fsize_limit;
    limit.rlim_max = fsize_limit;
    if (setrlimit(RLIMIT_FSIZE, &limit) != 0) return -1;

    return 0;
}

static int child_prepare_filesystem_context(void) {
    umask(0077);
    return chdir("/");
}

static int child_landlock_add_path(int ruleset_fd, const char *path,
                                   uint64_t access, uint64_t handled,
                                   struct stat *seen, size_t *seen_count) {
    struct landlock_path_beneath_attr rule;
    struct stat st;
    int path_fd = open(path, O_PATH | O_CLOEXEC | O_DIRECTORY);
    if (path_fd < 0) {
        if (errno == ENOENT || errno == ENOTDIR) return 0;
        return -1;
    }
    if (fstat(path_fd, &st) != 0) {
        int saved = errno; close(path_fd); errno = saved; return -1;
    }
    for (size_t i = 0; i < *seen_count; i++) {
        if (seen[i].st_dev == st.st_dev && seen[i].st_ino == st.st_ino) {
            close(path_fd);
            return 0;
        }
    }
    if (*seen_count >= 16u) {
        close(path_fd); errno = E2BIG; return -1;
    }
    memset(&rule, 0, sizeof rule);
    rule.allowed_access = access & handled;
    rule.parent_fd = path_fd;
    if (syscall(SYS_landlock_add_rule, ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH, &rule, 0) != 0) {
        int saved = errno; close(path_fd); errno = saved; return -1;
    }
    seen[(*seen_count)++] = st;
    close(path_fd);
    return 0;
}

static int child_landlock_add_exec_source(int ruleset_fd, int executable_fd,
                                           uint64_t handled) {
    struct landlock_path_beneath_attr rule;
    struct stat source_st, path_st;
    char proc_path[64];
    int n, path_fd;

    if (fstat(executable_fd, &source_st) != 0) return -1;
    if (!S_ISREG(source_st.st_mode)) { errno = EACCES; return -1; }
    n = snprintf(proc_path, sizeof proc_path, "/proc/self/fd/%d",
                 executable_fd);
    if (n <= 0 || (size_t)n >= sizeof proc_path) {
        errno = EOVERFLOW;
        return -1;
    }
    path_fd = open(proc_path, O_PATH | O_CLOEXEC);
    if (path_fd < 0) return -1;
    if (fstat(path_fd, &path_st) != 0 ||
        path_st.st_dev != source_st.st_dev ||
        path_st.st_ino != source_st.st_ino) {
        int saved = errno ? errno : ESTALE;
        close(path_fd);
        errno = saved;
        return -1;
    }
    memset(&rule, 0, sizeof rule);
    rule.allowed_access = (LANDLOCK_ACCESS_FS_EXECUTE |
                           LANDLOCK_ACCESS_FS_READ_FILE) & handled;
    rule.parent_fd = path_fd;
    if (syscall(SYS_landlock_add_rule, ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH, &rule, 0) != 0) {
        int saved = errno;
        close(path_fd);
        errno = saved;
        return -1;
    }
    close(path_fd);
    return 0;
}

/* Deny-by-default filesystem and TCP policy for the disposable prototype.
 * Runtime libraries are read/execute-only, /etc is read-only, and /tmp grants
 * only read/write/regular-file creation. Sealed-memfd mode grants EXECUTE on
 * /proc/self for the tested execveat compatibility path. Measured-source mode
 * withholds that broad EXECUTE right and grants READ_FILE|EXECUTE only to the
 * exact opened source inode after verifying its proc-fd alias by dev/inode.
 * Direct rules on anonymous MFD_EXEC memfds fail EBADFD on the tested kernel.
 * TCP bind/connect are denied on ABI >= 4; UDP and other network paths are
 * outside this policy. */
static int child_install_landlock(int executable_fd, int fsverity_source) {
#if defined(SYS_landlock_create_ruleset) && defined(SYS_landlock_add_rule) && \
    defined(SYS_landlock_restrict_self)
    struct landlock_ruleset_attr attr;
    struct stat seen[16];
    uint64_t handled_fs, readonly, writable, handled_net = 0;
    size_t seen_count = 0;
    long abi;
    int ruleset_fd;

    if (fcntl(executable_fd, F_GETFD) < 0) return -1;
    abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
                  LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 4) { errno = abi < 0 ? errno : EOPNOTSUPP; return -1; }

    handled_fs = LANDLOCK_ACCESS_FS_EXECUTE |
                 LANDLOCK_ACCESS_FS_WRITE_FILE |
                 LANDLOCK_ACCESS_FS_READ_FILE |
                 LANDLOCK_ACCESS_FS_READ_DIR |
                 LANDLOCK_ACCESS_FS_REMOVE_DIR |
                 LANDLOCK_ACCESS_FS_REMOVE_FILE |
                 LANDLOCK_ACCESS_FS_MAKE_CHAR |
                 LANDLOCK_ACCESS_FS_MAKE_DIR |
                 LANDLOCK_ACCESS_FS_MAKE_REG |
                 LANDLOCK_ACCESS_FS_MAKE_SOCK |
                 LANDLOCK_ACCESS_FS_MAKE_FIFO |
                 LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                 LANDLOCK_ACCESS_FS_MAKE_SYM;
#if defined(LANDLOCK_ACCESS_FS_REFER)
    if (abi >= 2) handled_fs |= LANDLOCK_ACCESS_FS_REFER;
#endif
#if defined(LANDLOCK_ACCESS_FS_TRUNCATE)
    if (abi >= 3) handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
#endif
    if (abi >= 4)
        handled_net = LANDLOCK_ACCESS_NET_BIND_TCP |
                      LANDLOCK_ACCESS_NET_CONNECT_TCP;

    memset(&attr, 0, sizeof attr);
    attr.handled_access_fs = handled_fs;
    attr.handled_access_net = handled_net;
    ruleset_fd = (int)syscall(SYS_landlock_create_ruleset,
                              &attr, sizeof attr, 0);
    if (ruleset_fd < 0) return -1;

    readonly = LANDLOCK_ACCESS_FS_EXECUTE |
               LANDLOCK_ACCESS_FS_READ_FILE |
               LANDLOCK_ACCESS_FS_READ_DIR;
    writable = LANDLOCK_ACCESS_FS_READ_FILE |
               LANDLOCK_ACCESS_FS_READ_DIR |
               LANDLOCK_ACCESS_FS_WRITE_FILE |
               LANDLOCK_ACCESS_FS_MAKE_REG;

    if (child_landlock_add_path(ruleset_fd, "/usr", readonly, handled_fs,
                                seen, &seen_count) != 0 ||
        child_landlock_add_path(ruleset_fd, "/lib", readonly, handled_fs,
                                seen, &seen_count) != 0 ||
        child_landlock_add_path(ruleset_fd, "/lib64", readonly, handled_fs,
                                seen, &seen_count) != 0 ||
        child_landlock_add_path(ruleset_fd, "/bin", readonly, handled_fs,
                                seen, &seen_count) != 0 ||
        child_landlock_add_path(ruleset_fd, "/sbin", readonly, handled_fs,
                                seen, &seen_count) != 0 ||
        child_landlock_add_path(ruleset_fd, "/etc",
                                LANDLOCK_ACCESS_FS_READ_FILE |
                                LANDLOCK_ACCESS_FS_READ_DIR,
                                handled_fs, seen, &seen_count) != 0 ||
        child_landlock_add_path(ruleset_fd, "/proc/self",
                                (LANDLOCK_ACCESS_FS_READ_FILE |
                                 LANDLOCK_ACCESS_FS_READ_DIR |
                                 (fsverity_source ? 0 :
                                  LANDLOCK_ACCESS_FS_EXECUTE)),
                                handled_fs, seen, &seen_count) != 0 ||
        child_landlock_add_path(ruleset_fd, "/tmp", writable, handled_fs,
                                seen, &seen_count) != 0 ||
        (fsverity_source &&
         child_landlock_add_exec_source(ruleset_fd, executable_fd,
                                        handled_fs) != 0)) {
        int saved = errno; close(ruleset_fd); errno = saved; return -1;
    }
    if (syscall(SYS_landlock_restrict_self, ruleset_fd, 0) != 0) {
        int saved = errno; close(ruleset_fd); errno = saved; return -1;
    }
    close(ruleset_fd);
    return 0;
#else
    (void)executable_fd;
    errno = ENOSYS;
    return -1;
#endif
}

static int child_close_unneeded_fds(int keep_a, int keep_b) {
    unsigned int first, second;
    if (keep_a < 3 || keep_b < 3 || keep_a == keep_b) {
        errno = EINVAL;
        return -1;
    }
    first = (unsigned int)(keep_a < keep_b ? keep_a : keep_b);
    second = (unsigned int)(keep_a < keep_b ? keep_b : keep_a);
    if (first > 3u &&
        syscall(SYS_close_range, 3u, first - 1u, 0u) != 0)
        return -1;
    if (second > first + 1u &&
        syscall(SYS_close_range, first + 1u, second - 1u, 0u) != 0)
        return -1;
    if (second < UINT_MAX &&
        syscall(SYS_close_range, second + 1u, UINT_MAX, 0u) != 0)
        return -1;
    return 0;
}

static void child_launch_exec(pid_t expected_parent, int executable_fd,
                              int status_fd, int fsverity_source,
                              struct zp_gate_page *gate, size_t gate_size,
                              char *const argv[], char *const envp[]) {
    int null_fd;

    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0)
        child_report_error(status_fd, errno);
    if (getppid() != expected_parent)
        child_report_error(status_fd, ECHILD);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        child_report_error(status_fd, errno);
    if (child_install_workload_seccomp() != 0)
        child_report_error(status_fd, errno);
    if (child_reset_signals() != 0)
        child_report_error(status_fd, errno);

    null_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null_fd < 0) child_report_error(status_fd, errno);
    if (dup2(null_fd, STDIN_FILENO) < 0 ||
        dup2(null_fd, STDOUT_FILENO) < 0 ||
        dup2(null_fd, STDERR_FILENO) < 0)
        child_report_error(status_fd, errno);
    if (null_fd > STDERR_FILENO) close(null_fd);

    /* Keep only the sealed image and child-status channel. The shared gate
     * remains mapped, so its memfd and every inherited supervisor/member FD
     * can be closed now. This also leaves descriptor headroom for Landlock
     * ruleset/path handles in maximum-size groups. */
    if (child_close_unneeded_fds(executable_fd, status_fd) != 0)
        child_report_error(status_fd, errno);
    /* Apply final descriptor limits after stdio is set up and every
     * non-bootstrap inherited descriptor has been closed. */
    if (child_apply_resource_limits() != 0)
        child_report_error(status_fd, errno);
    if (child_prepare_filesystem_context() != 0)
        child_report_error(status_fd, errno);
    if (child_install_landlock(executable_fd, fsverity_source) != 0)
        child_report_error(status_fd, errno);

    {
        struct child_message ready = {.type = CHILD_READY, .error_number = 0};
        const char *p = (const char *)&ready;
        size_t left = sizeof(ready);
        while (left) {
            ssize_t n = write(status_fd, p, left);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) child_report_error(status_fd, n < 0 ? errno : EIO);
            p += n;
            left -= (size_t)n;
        }
    }

    if (futex_wait_state(gate) != 0)
        child_report_error(status_fd, errno);
    /* The application must never inherit a view of the shared admission/
     * commit page. The trusted bootstrap needs it only until RELEASED has
     * been acquired; remove the mapping before exec while the parent retains
     * its independent mapping for group supervision. */
    if (munmap(gate, gate_size) != 0)
        child_report_error(status_fd, errno);
    syscall(SYS_execveat, executable_fd, "", argv, envp, AT_EMPTY_PATH);
    child_report_error(status_fd, errno);
}

static int validate_exec_elf_fd(int fd) {
    unsigned char ident[EI_NIDENT];
    uint16_t machine = 0;
    ssize_t n;
    do { n = pread(fd, ident, sizeof(ident), 0); }
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof(ident) ||
        memcmp(ident, ELFMAG, SELFMAG) != 0 ||
        ident[EI_CLASS] != ELFCLASS64 || ident[EI_DATA] != ELFDATA2LSB) {
        errno = ENOEXEC;
        return -1;
    }
    do { n = pread(fd, &machine, sizeof(machine), 18); }
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof(machine)) { errno = ENOEXEC; return -1; }
#if defined(__aarch64__)
    if (machine != EM_AARCH64) { errno = ENOEXEC; return -1; }
#elif defined(__x86_64__)
    if (machine != EM_X86_64) { errno = ENOEXEC; return -1; }
#else
    errno = ENOTSUP;
    return -1;
#endif
    return 0;
}

static int exec_source_stat_unchanged(const struct stat *expected,
                                      const struct stat *actual) {
    return expected->st_dev == actual->st_dev &&
           expected->st_ino == actual->st_ino &&
           expected->st_mode == actual->st_mode &&
           expected->st_uid == actual->st_uid &&
           expected->st_gid == actual->st_gid &&
           expected->st_size == actual->st_size &&
           expected->st_mtim.tv_sec == actual->st_mtim.tv_sec &&
           expected->st_mtim.tv_nsec == actual->st_mtim.tv_nsec &&
           expected->st_ctim.tv_sec == actual->st_ctim.tv_sec &&
           expected->st_ctim.tv_nsec == actual->st_ctim.tv_nsec;
}

/* Copy the validated source into an executable memfd and seal the copied
 * bytes before any child is forked. The source stat check detects ordinary
 * in-place writes racing the copy; the sealed memfd is the actual exec image. */
static int create_sealed_exec_image(int source_fd,
                                    const struct stat *source_stat) {
    struct stat before, after, copied;
    unsigned char buffer[65536];
    const int required_seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK |
                               F_SEAL_SEAL | F_SEAL_EXEC;
    off_t offset = 0;
    int memfd = -1;
    int seals;

    if (!source_stat || source_stat->st_size <= 0) { errno = ENOEXEC; return -1; }
    if ((uint64_t)source_stat->st_size > ZP_MAX_EXEC_IMAGE_BYTES) {
        errno = EFBIG;
        return -1;
    }
    if (fstat(source_fd, &before) != 0) return -1;
    if (!exec_source_stat_unchanged(source_stat, &before)) {
        errno = ESTALE;
        return -1;
    }

    memfd = (int)syscall(SYS_memfd_create, "zero-workload-image",
                         MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_EXEC);
    if (memfd < 0) return -1;

    while (offset < source_stat->st_size) {
        size_t wanted = sizeof(buffer);
        ssize_t n;
        size_t written = 0;
        off_t remaining = source_stat->st_size - offset;
        if (remaining < (off_t)wanted) wanted = (size_t)remaining;
        do { n = pread(source_fd, buffer, wanted, offset); }
        while (n < 0 && errno == EINTR);
        if (n <= 0) {
            if (n == 0) errno = ESTALE;
            goto fail;
        }
        while (written < (size_t)n) {
            ssize_t w = pwrite(memfd, buffer + written,
                               (size_t)n - written, offset + (off_t)written);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) {
                if (w == 0) errno = EIO;
                goto fail;
            }
            written += (size_t)w;
        }
        offset += n;
    }

    if (fstat(source_fd, &after) != 0) goto fail;
    if (!exec_source_stat_unchanged(source_stat, &after) ||
        !exec_source_stat_unchanged(&before, &after)) {
        errno = ESTALE;
        goto fail;
    }
    if (fstat(memfd, &copied) != 0) goto fail;
    if (!S_ISREG(copied.st_mode) || copied.st_size != source_stat->st_size) {
        errno = EIO;
        goto fail;
    }
    if (validate_exec_elf_fd(memfd) != 0) goto fail;
    if (fchmod(memfd, 0500) != 0) goto fail;
    if (fcntl(memfd, F_ADD_SEALS, required_seals) != 0) goto fail;
    seals = fcntl(memfd, F_GET_SEALS);
    if (seals < 0 || (seals & required_seals) != required_seals) {
        errno = EIO;
        goto fail;
    }
    {
        unsigned char probe = 0;
        errno = 0;
        if (pwrite(memfd, &probe, sizeof(probe), 0) != -1 || errno != EPERM) {
            errno = EIO;
            goto fail;
        }
    }
    return memfd;

fail:
    {
        int saved = errno;
        if (memfd >= 0) close(memfd);
        errno = saved;
    }
    return -1;
}

static int open_exec_image(const char *path, struct stat *st_out) {
    struct open_how how;
    int fd, sealed_fd;

    if (!path || path[0] != '/' || !st_out) { errno = EINVAL; return -1; }
    memset(&how, 0, sizeof(how));
    how.flags = O_RDONLY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    fd = (int)syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
    if (fd < 0) return -1;
    if (fstat(fd, st_out) != 0) goto fail;
    if (!S_ISREG(st_out->st_mode) ||
        (st_out->st_mode & (S_ISUID | S_ISGID)) != 0 ||
        (st_out->st_mode & 0111) == 0) {
        errno = EACCES;
        goto fail;
    }
    if (validate_exec_elf_fd(fd) != 0) goto fail;
    sealed_fd = create_sealed_exec_image(fd, st_out);
    if (sealed_fd < 0) goto fail;
    close(fd);
    return sealed_fd;
fail:
    {
        int saved = errno;
        close(fd);
        errno = saved;
    }
    return -1;
}

/* Open only a signed-manifest FS-verity image. The returned descriptor is
 * the original read-only inode, not a copied memfd. This is the launch path
 * that can satisfy Zero Core's bprm measured-exec policy after the broker has
 * enrolled the same device/inode/digest from the owner-signed manifest. */
static int open_measured_exec_image(const char *path,
                                    const uint8_t expected_sha256[32],
                                    struct stat *st_out,
                                    uint8_t measured_sha256_out[32]) {
    struct open_how how;
    struct stat before, after;
    struct {
        struct fsverity_digest header;
        uint8_t bytes[64];
    } measured;
    uint8_t nonzero = 0, diff = 0;
    int fd = -1;

    if (!path || path[0] != '/' || !expected_sha256 ||
        !st_out || !measured_sha256_out) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < 32; i++) nonzero |= expected_sha256[i];
    if (nonzero == 0) {
        errno = EKEYREJECTED;
        return -1;
    }

    memset(&how, 0, sizeof how);
    how.flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    fd = (int)syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof how);
    if (fd < 0) {
        fprintf(stderr, "zp-lifecycle: openat2 failed path=%s errno=%d\n", path, errno);
        return -1;
    }

    if (fstat(fd, &before) != 0) {
        fprintf(stderr, "zp-lifecycle: measured image fstat failed errno=%d\n", errno);
        goto fail;
    }
    if (!S_ISREG(before.st_mode) ||
        before.st_size <= 0 ||
        (before.st_mode & (S_ISUID | S_ISGID)) != 0 ||
        (before.st_mode & 0111) == 0) {
        errno = EACCES;
        goto fail;
    }
    if (validate_exec_elf_fd(fd) != 0) {
        fprintf(stderr, "zp-lifecycle: measured image ELF validation failed errno=%d\n", errno);
        goto fail;
    }

    memset(&measured, 0, sizeof measured);
    measured.header.digest_size = sizeof measured.bytes;
    if (ioctl(fd, FS_IOC_MEASURE_VERITY, &measured.header) != 0) {
        fprintf(stderr, "zp-lifecycle: FS_IOC_MEASURE_VERITY failed errno=%d\n", errno);
        goto fail;
    }
    if (measured.header.digest_algorithm != FS_VERITY_HASH_ALG_SHA256 ||
        measured.header.digest_size != 32u) {
        errno = EPROTONOSUPPORT;
        goto fail;
    }
    for (size_t i = 0; i < 32; i++)
        diff |= (uint8_t)(measured.bytes[i] ^ expected_sha256[i]);
    if (diff != 0) {
        fprintf(stderr, "zp-lifecycle: measured app digest differs from signed catalog\n");
        errno = EKEYREJECTED;
        goto fail;
    }

    if (fstat(fd, &after) != 0) {
        fprintf(stderr, "zp-lifecycle: measured image post-ioctl fstat failed errno=%d\n", errno);
        goto fail;
    }
    if (!exec_source_stat_unchanged(&before, &after)) {
        errno = ESTALE;
        goto fail;
    }
    *st_out = after;
    memcpy(measured_sha256_out, measured.bytes, 32);
    memset(&measured, 0, sizeof measured);
    return fd;

fail:
    {
        int saved = errno;
        memset(&measured, 0, sizeof measured);
        if (fd >= 0) close(fd);
        errno = saved;
    }
    return -1;
}

static long long monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (long long)ts.tv_sec * 1000LL + (long long)ts.tv_nsec / 1000000LL;
}

static int read_child_message(int fd, struct child_message *msg, int timeout_ms) {
    struct pollfd p = {.fd = fd, .events = POLLIN | POLLHUP, .revents = 0};
    int rc;
    ssize_t got;
    do { rc = poll(&p, 1, timeout_ms); } while (rc < 0 && errno == EINTR);
    if (rc < 0) return -1;
    if (rc == 0) { errno = ETIMEDOUT; return -1; }
    do { got = read(fd, msg, sizeof(*msg)); } while (got < 0 && errno == EINTR);
    if (got == 0) { errno = EPIPE; return 0; }
    if (got != (ssize_t)sizeof(*msg)) { if (got >= 0) errno = EPROTO; return -1; }
    return 1;
}

static int member_alive(const struct zp_member *member) {
    uint64_t ticks, ns_device, ns_inode;
    int alive;
    if (!member || member->pidfd < 0) { errno = EINVAL; return -1; }
    alive = pidfd_alive(member->pidfd);
    if (alive != 1) { if (alive == 0) errno = ESRCH; return -1; }
    if (member->ref.identity_source == ZP_IDENTITY_SOURCE_KERNEL_PIDFD) {
        /* pidfd pins the task identity. Zero Core separately validates its
         * exact TASK_STORAGE + inventory identity on every admission/release. */
        alive = pidfd_alive(member->pidfd);
        if (alive != 1) { if (alive == 0) errno = ESRCH; return -1; }
        return 0;
    }
    if (member->ref.identity_source != ZP_IDENTITY_SOURCE_PROCFS) {
        errno = EPROTO;
        return -1;
    }
    if (snapshot_identity(member->ref.pid, &ticks, &ns_device, &ns_inode) != 0)
        return -1;
    if (ticks != member->ref.start_ticks ||
        ns_device != member->ref.pid_ns_device ||
        ns_inode != member->ref.pid_ns_inode) {
        errno = ESTALE;
        return -1;
    }
    alive = pidfd_alive(member->pidfd);
    if (alive != 1) { if (alive == 0) errno = ESRCH; return -1; }
    return 0;
}

static void close_status(struct zp_member *member) {
    if (member->exec_status_fd >= 0) {
        close(member->exec_status_fd);
        member->exec_status_fd = -1;
    }
}

/* Reap only through the retained pidfd so PID reuse cannot redirect wait. */
static int reap_member(struct zp_member *member) {
    siginfo_t info;
    if (member->reaped) return 0;
    memset(&info, 0, sizeof(info));
    if (waitid(P_PIDFD, (id_t)member->pidfd, &info, WEXITED) != 0) {
        if (errno == ECHILD) {
            member->reaped = 1;
            return 0;
        }
        return -1;
    }
    if (info.si_pid == 0) { errno = EPROTO; return -1; }
    if (info.si_code == CLD_EXITED)
        member->wait_status = W_EXITCODE(info.si_status, 0);
    else if (info.si_code == CLD_KILLED || info.si_code == CLD_DUMPED)
        member->wait_status = W_EXITCODE(0, info.si_status);
    else {
        errno = EPROTO;
        return -1;
    }
    member->reaped = 1;
    return 0;
}

static int signal_member(struct zp_group *group,
                         struct zp_member *member, int signal_number) {
    if (!group || !member || member->pidfd < 0 ||
        (signal_number != SIGTERM && signal_number != SIGKILL)) {
        errno = EINVAL;
        return -1;
    }
    if (group->kernel_admitted) {
        if (!group->signal_kernel_workload) {
            errno = EPERM;
            return -1;
        }
        return group->signal_kernel_workload(
            member->pidfd, &member->ref, signal_number,
            group->kernel_admission_context);
    }
    return pidfd_send(member->pidfd, signal_number);
}

static int kill_all(struct zp_group *group) {
    size_t i;
    int result = 0;
    if (group->gate) {
        atomic_store_explicit(&group->gate->state, ZP_GATE_ABORTED, memory_order_release);
        if (futex_wake_all(group->gate) != 0) result = -1;
    }
    for (i = 0; i < group->member_count; i++) {
        struct zp_member *member = &group->members[i];
        int alive;
        if (member->pidfd < 0) continue;
        alive = pidfd_alive(member->pidfd);
        if (alive == 0) continue;
        if (alive < 0 ||
            (signal_member(group, member, SIGKILL) != 0 && errno != ESRCH))
            result = -1;
    }
    for (i = 0; i < group->member_count; i++) {
        if (group->members[i].pidfd >= 0) {
            if (pidfd_wait(group->members[i].pidfd, 1000) != 1 ||
                reap_member(&group->members[i]) != 0)
                result = -1;
        }
        close_status(&group->members[i]);
    }
    return result;
}

int zp_group_init(struct zp_group *group, uint64_t generation) {
    size_t i;
    int fd;
    long page_size;

    if (!group || generation == 0) { errno = EINVAL; return -1; }
    memset(group, 0, sizeof(*group));
    group->gate_fd = -1;
    for (i = 0; i < ZP_GROUP_MAX_MEMBERS; i++) {
        group->members[i].pidfd = -1;
        group->members[i].exec_status_fd = -1;
    }
    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) { errno = EINVAL; return -1; }
    fd = memfd_create("zero-process-gate", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return -1;
    if (ftruncate(fd, page_size) != 0 ||
        fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) != 0) {
        int saved = errno; close(fd); errno = saved; return -1;
    }
    group->gate = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
                       MAP_SHARED, fd, 0);
    if (group->gate == MAP_FAILED) {
        int saved = errno; group->gate = NULL; close(fd); errno = saved; return -1;
    }
    if (!atomic_is_lock_free(&group->gate->state)) {
        munmap(group->gate, (size_t)page_size);
        close(fd);
        group->gate = NULL;
        errno = ENOTSUP;
        return -1;
    }
    atomic_init(&group->gate->state, ZP_GATE_WAITING);
    group->generation = generation;
    group->owner_pid = getpid();
    group->state = ZP_GROUP_PREPARING;
    group->gate_fd = fd;
    group->gate_size = (size_t)page_size;
    return 0;
}

int zp_group_init_kernel_admitted(
    struct zp_group *group, uint64_t generation,
    zp_kernel_supervisor_verify_fn verify_supervisor,
    zp_kernel_workload_verify_fn verify_workload,
    zp_kernel_workload_signal_fn signal_workload,
    void *context) {
    int saved;

    if (!group || generation == 0 || !verify_supervisor || !verify_workload ||
        !signal_workload) {
        errno = EINVAL;
        return -1;
    }
    /* The Zero Core owner-thread adapter must attest that this process is the
     * authorized supervisor and the kernel enforcement/Guardian set is armed
     * before any workload fork can occur. */
    errno = 0;
    if (verify_supervisor(generation, context) != 0) {
        saved = errno ? errno : EKEYREJECTED;
        errno = saved;
        return -1;
    }
    if (zp_group_init(group, generation) != 0) return -1;
    group->kernel_admitted = 1;
    group->verify_kernel_supervisor = verify_supervisor;
    group->verify_kernel_workload = verify_workload;
    group->signal_kernel_workload = signal_workload;
    group->kernel_admission_context = context;
    return 0;
}

static int zp_group_spawn_exec_held_internal(
                             struct zp_group *group, const char *path,
                             const uint8_t expected_sha256[32],
                             int fsverity_source,
                             char *const argv[], char *const envp[],
                             enum zp_member_role role,
                             struct zp_process_ref *out_ref) {
    struct stat executable_stat;
    struct proc_snapshot snap = {0};
    struct zp_member member = {0};
    struct child_message msg;
    uint8_t measured_sha256[32] = {0};
    int executable_fd = -1, status_pipe[2] = {-1, -1};
    int pidfd = -1;
    pid_t pid;
    int message_rc;

    if (!group || !out_ref ||
        role < ZP_ROLE_SUPERVISOR || role > ZP_ROLE_PROVIDER ||
        (fsverity_source && !expected_sha256) ||
        (!fsverity_source && expected_sha256)) {
        errno = EINVAL;
        return -1;
    }
    if (group->kernel_admitted &&
        (!fsverity_source || !group->verify_kernel_workload ||
         !group->verify_kernel_supervisor)) {
        errno = EPERM;
        return -1;
    }
    member.pidfd = -1;
    member.exec_status_fd = -1;
    if (group->state != ZP_GROUP_PREPARING) { errno = EPERM; return -1; }
    if (group->member_count >= ZP_GROUP_MAX_MEMBERS) { errno = ENOSPC; return -1; }
    if (validate_launch_vectors(argv, envp) != 0) {
        fprintf(stderr, "zp-lifecycle: launch vector validation failed errno=%d\n", errno);
        return -1;
    }

    if (fsverity_source)
        executable_fd = open_measured_exec_image(path, expected_sha256,
                                                  &executable_stat,
                                                  measured_sha256);
    else
        executable_fd = open_exec_image(path, &executable_stat);
    if (executable_fd < 0) {
        fprintf(stderr, "zp-lifecycle: measured executable open failed path=%s errno=%d\n", path, errno);
        return -1;
    }
    member.ref.generation = group->generation;
    member.ref.role = role;
    member.ref.slot = (uint32_t)group->member_count;
    member.ref.exec_integrity = fsverity_source
        ? ZP_EXEC_INTEGRITY_FSVERITY_SHA256 : ZP_EXEC_INTEGRITY_SEALED_SNAPSHOT;
    member.ref.exec_device = (uint64_t)executable_stat.st_dev;
    member.ref.exec_inode = (uint64_t)executable_stat.st_ino;
    member.ref.exec_size = (uint64_t)executable_stat.st_size;
    member.ref.exec_mtime_ns =
        (int64_t)executable_stat.st_mtim.tv_sec * 1000000000LL +
        (int64_t)executable_stat.st_mtim.tv_nsec;
    if (fsverity_source)
        memcpy(member.ref.exec_sha256, measured_sha256,
               sizeof member.ref.exec_sha256);
    if (pipe2(status_pipe, O_CLOEXEC) != 0) {
        fprintf(stderr, "zp-lifecycle: status pipe creation failed errno=%d\n", errno);
        goto parent_fail;
    }

    /* A lease/Guardian can be revoked after group initialization. Revalidate
     * the authorized supervisor at the last userspace point before fork so a
     * stale supervisor cannot consume another kernel spawn permit. */
    if (group->kernel_admitted) {
        errno = 0;
        if (group->verify_kernel_supervisor(
                group->generation, group->kernel_admission_context) != 0) {
            int saved = errno ? errno : EKEYREJECTED;
            errno = saved;
            goto parent_fail;
        }
    }
    /* After Zero ARM, pidfd_open is intentionally blindfolded with
     * ESRCH. Kernel-admitted mode must receive the pidfd atomically from
     * clone3(CLONE_PIDFD); it must never fall back to opening by PID. */
    pid = group->kernel_admitted ?
        clone_with_pidfd(&pidfd) : fork();
    if (pid < 0) {
        fprintf(stderr, "zp-lifecycle: clone/fork failed errno=%d\n", errno);
        goto parent_fail;
    }
    if (pid == 0) {
        if (pidfd >= 0) close(pidfd);
        close(status_pipe[0]);
        child_launch_exec(group->owner_pid, executable_fd, status_pipe[1],
                          fsverity_source, group->gate, group->gate_size,
                          argv, envp);
        _exit(127);
    }

    close(status_pipe[1]);
    status_pipe[1] = -1;
    close(executable_fd);
    executable_fd = -1;

    member.ref.pid = pid;
    if (group->kernel_admitted) {
        member.ref.identity_source = ZP_IDENTITY_SOURCE_KERNEL_PIDFD;
        member.ref.start_ticks = 0;
        member.ref.pid_ns_device = 0;
        member.ref.pid_ns_inode = 0;
        /* clone3(CLONE_PIDFD) atomically binds the returned descriptor to
         * the child PID; unlike pidfd_open(), this remains available after
         * the supervisor's post-ARM pidfd syscall blindfold. */
        if (pidfd < 0 || pidfd_alive(pidfd) != 1) {
            if (pidfd >= 0) {
                close(pidfd);
                pidfd = -1;
            }
            errno = ESTALE;
            goto child_fail;
        }
    } else {
        pidfd = pidfd_open_checked(pid);
        if (pidfd < 0) goto child_fail;
    }
    if (!group->kernel_admitted) {
        if (proc_snapshot_read(pid, &snap) != 0) {
            fprintf(stderr, "zp-lifecycle: procfs child identity read failed pid=%ld errno=%d\n",
                    (long)pid, errno);
            goto child_fail;
        }
        if (snap.ppid != group->owner_pid) { errno = EPERM; goto child_fail; }
    }

    message_rc = read_child_message(status_pipe[0], &msg, ZP_EXEC_READY_TIMEOUT_MS);
    if (message_rc != 1 || msg.type != CHILD_READY) {
        if (message_rc == 1 && msg.type == CHILD_ERROR)
            errno = msg.error_number > 0 ? msg.error_number : EACCES;
        else if (message_rc == 0)
            errno = ECHILD;
        fprintf(stderr, "zp-lifecycle: child pre-exec setup failed type=%u child_errno=%d read_rc=%d\n",
                msg.type, msg.error_number, message_rc);
        goto child_fail;
    }

    member.pidfd = pidfd;
    member.exec_status_fd = status_pipe[0];
    member.state = ZP_MEMBER_HELD;
    member.ref.generation = group->generation;
    member.ref.pid = pid;
    member.ref.role = role;
    member.ref.slot = (uint32_t)group->member_count;
    if (fsverity_source)
        memcpy(member.ref.exec_sha256, measured_sha256,
               sizeof member.ref.exec_sha256);
    if (!group->kernel_admitted) {
        member.ref.identity_source = ZP_IDENTITY_SOURCE_PROCFS;
        member.ref.start_ticks = snap.start_ticks;
        if (snapshot_identity(pid, &member.ref.start_ticks,
                              &member.ref.pid_ns_device,
                              &member.ref.pid_ns_inode) != 0)
            goto child_fail;
    }
    member.ref.exec_device = (uint64_t)executable_stat.st_dev;
    member.ref.exec_inode = (uint64_t)executable_stat.st_ino;
    member.ref.exec_size = (uint64_t)executable_stat.st_size;
    member.ref.exec_mtime_ns =
        (int64_t)executable_stat.st_mtim.tv_sec * 1000000000LL +
        (int64_t)executable_stat.st_mtim.tv_nsec;
    if (pidfd_alive(pidfd) != 1) { errno = ESRCH; goto child_fail; }
    if (group->kernel_admitted) {
        errno = 0;
        if (group->verify_kernel_workload(
                pidfd, &member.ref, group->kernel_admission_context) != 0) {
            int saved = errno ? errno : EKEYREJECTED;
            fprintf(stderr, "zp-lifecycle: owner workload pidfd verification failed pid=%ld errno=%d\n",
                    (long)pid, saved);
            errno = saved;
            goto child_fail;
        }
    }

    group->members[group->member_count++] = member;
    *out_ref = member.ref;
    memset(measured_sha256, 0, sizeof measured_sha256);
    return 0;

child_fail:
    {
        int saved = errno;
        if (pidfd >= 0) {
            member.pidfd = pidfd;
            if (group->kernel_admitted &&
                member.ref.identity_source == ZP_IDENTITY_SOURCE_KERNEL_PIDFD)
                (void)signal_member(group, &member, SIGKILL);
            else
                (void)pidfd_send(pidfd, SIGKILL);
            (void)pidfd_wait(pidfd, 1000);
            close(pidfd);
        } else {
            /* The child remains our unreaped direct child until waitpid, so
             * the numeric PID cannot be recycled ahead of this cleanup. */
            (void)kill(pid, SIGKILL);
        }
        {
            int status;
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
        errno = saved;
    }
parent_fail:
    {
        int saved = errno;
        if (executable_fd >= 0) close(executable_fd);
        if (status_pipe[0] >= 0) close(status_pipe[0]);
        if (status_pipe[1] >= 0) close(status_pipe[1]);
        memset(measured_sha256, 0, sizeof measured_sha256);
        errno = saved;
    }
    return -1;
}

int zp_group_spawn_exec_held(struct zp_group *group, const char *path,
                             char *const argv[], char *const envp[],
                             enum zp_member_role role,
                             struct zp_process_ref *out_ref) {
    return zp_group_spawn_exec_held_internal(group, path, NULL, 0,
                                             argv, envp, role, out_ref);
}

int zp_group_spawn_measured_exec_held(
                             struct zp_group *group, const char *path,
                             const uint8_t expected_sha256[32],
                             char *const argv[], char *const envp[],
                             enum zp_member_role role,
                             struct zp_process_ref *out_ref) {
    if (!expected_sha256) { errno = EINVAL; return -1; }
    return zp_group_spawn_exec_held_internal(group, path, expected_sha256, 1,
                                             argv, envp, role, out_ref);
}

int zp_group_validate_ref(struct zp_group *group, const struct zp_process_ref *ref) {
    struct zp_member *member;
    if (!group || !ref) { errno = EINVAL; return -1; }
    if (ref->generation != group->generation || ref->slot >= group->member_count) {
        errno = ESTALE;
        return -1;
    }
    member = &group->members[ref->slot];
    if (member->ref.pid != ref->pid ||
        member->ref.start_ticks != ref->start_ticks ||
        member->ref.pid_ns_device != ref->pid_ns_device ||
        member->ref.pid_ns_inode != ref->pid_ns_inode ||
        member->ref.exec_device != ref->exec_device ||
        member->ref.exec_inode != ref->exec_inode ||
        member->ref.exec_size != ref->exec_size ||
        member->ref.exec_mtime_ns != ref->exec_mtime_ns ||
        member->ref.exec_integrity != ref->exec_integrity ||
        memcmp(member->ref.exec_sha256, ref->exec_sha256,
               sizeof ref->exec_sha256) != 0 ||
        member->ref.role != ref->role) {
        errno = ESTALE;
        return -1;
    }
    return member_alive(member);
}

int zp_group_abort(struct zp_group *group) {
    int rc;
    if (!group) { errno = EINVAL; return -1; }
    if (group->state == ZP_GROUP_STOPPED) return 0;
    group->state = ZP_GROUP_FAILED_CLOSED;
    rc = kill_all(group);
    if (rc != 0) errno = EIO;
    return rc;
}

static int zp_group_revalidate_kernel_admission(struct zp_group *group,
                                                   int mark_enrolled) {
    if (!group || !group->kernel_admitted ||
        !group->verify_kernel_supervisor ||
        !group->verify_kernel_workload) {
        errno = EPERM;
        return -1;
    }
    if (getpid() != group->owner_pid) {
        errno = ECHILD;
        return -1;
    }
    errno = 0;
    if (group->verify_kernel_supervisor(group->generation,
                                        group->kernel_admission_context) != 0) {
        if (errno == 0) errno = EKEYREJECTED;
        return -1;
    }
    for (size_t i = 0; i < group->member_count; i++) {
        struct zp_member *member = &group->members[i];
        if (member_alive(member) != 0) return -1;
        errno = 0;
        if (group->verify_kernel_workload(
                member->pidfd, &member->ref,
                group->kernel_admission_context) != 0) {
            if (errno == 0) errno = EKEYREJECTED;
            return -1;
        }
        if (mark_enrolled) member->state = ZP_MEMBER_ENROLLED;
    }
    return 0;
}

int zp_group_freeze_kernel_admitted(struct zp_group *group) {
    if (!group || !group->kernel_admitted ||
        group->state != ZP_GROUP_PREPARING || group->member_count == 0) {
        errno = EPERM;
        return -1;
    }
    if (zp_group_revalidate_kernel_admission(group, 1) != 0) {
        int saved = errno ? errno : EKEYREJECTED;
        (void)zp_group_abort(group);
        errno = saved;
        return -1;
    }
    group->state = ZP_GROUP_FROZEN;
    return 0;
}

int zp_group_freeze(struct zp_group *group, zp_enroll_fn enroll_fn,
                    zp_arm_fn arm_fn, void *context) {
    size_t i;
    int saved;
    if (!group || !enroll_fn || !arm_fn) { errno = EINVAL; return -1; }
    if (group->kernel_admitted) { errno = EPERM; return -1; }
    if (group->state != ZP_GROUP_PREPARING || group->member_count == 0) {
        errno = EPERM;
        return -1;
    }
    for (i = 0; i < group->member_count; i++) {
        struct zp_member *member = &group->members[i];
        if (member_alive(member) != 0) {
            saved = errno ? errno : ESTALE;
            (void)zp_group_abort(group);
            errno = saved;
            return -1;
        }
        errno = 0;
        if (enroll_fn(&member->ref, context) != 0) {
            saved = errno ? errno : EACCES;
            (void)zp_group_abort(group);
            errno = saved;
            return -1;
        }
        member->state = ZP_MEMBER_ENROLLED;
    }
    for (i = 0; i < group->member_count; i++) {
        if (member_alive(&group->members[i]) != 0) {
            saved = errno ? errno : ESTALE;
            (void)zp_group_abort(group);
            errno = saved;
            return -1;
        }
    }
    errno = 0;
    if (arm_fn(group->generation, group->member_count, context) != 0) {
        saved = errno ? errno : EACCES;
        (void)zp_group_abort(group);
        errno = saved;
        return -1;
    }
    for (i = 0; i < group->member_count; i++) {
        if (member_alive(&group->members[i]) != 0) {
            saved = errno ? errno : ESTALE;
            (void)zp_group_abort(group);
            errno = saved;
            return -1;
        }
    }
    group->state = ZP_GROUP_FROZEN;
    return 0;
}

int zp_group_release_all(struct zp_group *group) {
    size_t i;
    long wake_count;
    long long now, deadline;

    if (!group) { errno = EINVAL; return -1; }
    if (group->state != ZP_GROUP_FROZEN || !group->gate) {
        errno = EPERM;
        return -1;
    }
    if (group->kernel_admitted &&
        zp_group_revalidate_kernel_admission(group, 0) != 0) {
        int saved = errno ? errno : EKEYREJECTED;
        (void)zp_group_abort(group);
        errno = saved;
        return -1;
    }
    for (i = 0; i < group->member_count; i++) {
        if (group->members[i].state != ZP_MEMBER_ENROLLED ||
            member_alive(&group->members[i]) != 0) {
            int saved = errno ? errno : ESTALE;
            (void)zp_group_abort(group);
            errno = saved;
            return -1;
        }
    }

    /* One shared state transition is the group commit point. A process that
     * starts waiting later observes RELEASED and never misses the wake-up. */
    atomic_store_explicit(&group->gate->state, ZP_GATE_RELEASED, memory_order_release);
    wake_count = syscall(SYS_futex, (uint32_t *)&group->gate->state, FUTEX_WAKE,
                         INT_MAX, NULL, NULL, 0);
    if (wake_count < 0) {
        int saved = errno;
        (void)zp_group_abort(group);
        errno = saved;
        return -1;
    }

    now = monotonic_ms();
    if (now < 0) { int saved = errno; (void)zp_group_abort(group); errno = saved; return -1; }
    deadline = now + ZP_EXEC_COMMIT_TIMEOUT_MS;
    for (i = 0; i < group->member_count; i++) {
        struct zp_member *member = &group->members[i];
        struct child_message msg;
        long long current = monotonic_ms();
        int remaining, rc;
        if (current < 0) { int saved = errno; (void)zp_group_abort(group); errno = saved; return -1; }
        remaining = deadline > current ?
            (deadline - current > INT_MAX ? INT_MAX : (int)(deadline - current)) : 0;
        rc = read_child_message(member->exec_status_fd, &msg, remaining);
        if (rc != 0) {
            int saved = (rc < 0) ? errno : (msg.type == CHILD_ERROR ?
                (msg.error_number > 0 ? msg.error_number : EACCES) : EPROTO);
            (void)zp_group_abort(group);
            errno = saved;
            return -1;
        }
        /* EOF is success: close-on-exec removed the child's status writer. */
        close_status(member);
        member->state = ZP_MEMBER_EXECUTED;
    }
    group->state = ZP_GROUP_ACTIVE;
    return 0;
}

int zp_group_shutdown(struct zp_group *group, int grace_ms) {
    size_t i;
    int result = 0;
    long long now, deadline;

    if (!group || grace_ms < 0) { errno = EINVAL; return -1; }
    if (group->state == ZP_GROUP_STOPPED) return 0;
    if (group->state == ZP_GROUP_FAILED_CLOSED) { errno = ECANCELED; return -1; }
    if (group->state != ZP_GROUP_PREPARING &&
        group->state != ZP_GROUP_FROZEN &&
        group->state != ZP_GROUP_ACTIVE) {
        errno = EPERM;
        return -1;
    }
    now = monotonic_ms();
    if (now < 0) return -1;
    deadline = now + (long long)grace_ms;
    group->state = ZP_GROUP_DRAINING;
    if (group->gate) {
        atomic_store_explicit(&group->gate->state, ZP_GATE_ABORTED, memory_order_release);
        if (futex_wake_all(group->gate) != 0) result = -1;
    }

    for (i = 0; i < group->member_count; i++) {
        int alive = pidfd_alive(group->members[i].pidfd);
        if (alive == 0) continue;
        if (alive < 0 ||
            (signal_member(group, &group->members[i], SIGTERM) != 0 &&
             errno != ESRCH))
            result = -1;
    }
    for (i = 0; i < group->member_count; i++) {
        int remaining, wait_rc;
        long long current = monotonic_ms();
        if (current < 0) { result = -1; remaining = 0; }
        else {
            long long left = deadline - current;
            remaining = left > 0 ? (left > INT_MAX ? INT_MAX : (int)left) : 0;
        }
        wait_rc = pidfd_wait(group->members[i].pidfd, remaining);
        if (wait_rc < 0) {
            result = -1;
        } else if (wait_rc == 0) {
            int kill_wait;
            if (signal_member(group, &group->members[i], SIGKILL) != 0 &&
                errno != ESRCH)
                result = -1;
            kill_wait = pidfd_wait(group->members[i].pidfd, 1000);
            if (kill_wait != 1 || reap_member(&group->members[i]) != 0)
                result = -1;
        } else if (reap_member(&group->members[i]) != 0) {
            result = -1;
        }
    }
    if (result == 0) { group->state = ZP_GROUP_STOPPED; return 0; }
    group->state = ZP_GROUP_FAILED_CLOSED;
    errno = EIO;
    return -1;
}

int zp_group_destroy(struct zp_group *group) {
    size_t i;
    if (!group) { errno = EINVAL; return -1; }
    if (group->state != ZP_GROUP_STOPPED && group->state != ZP_GROUP_EMPTY) {
        if (zp_group_abort(group) != 0) return -1;
    }
    for (i = 0; i < group->member_count; i++) {
        close_status(&group->members[i]);
        if (group->members[i].pidfd >= 0) close(group->members[i].pidfd);
        group->members[i].pidfd = -1;
    }
    if (group->gate) {
        munmap(group->gate, group->gate_size);
        group->gate = NULL;
    }
    if (group->gate_fd >= 0) {
        close(group->gate_fd);
        group->gate_fd = -1;
    }
    group->member_count = 0;
    group->kernel_admitted = 0;
    group->verify_kernel_supervisor = NULL;
    group->verify_kernel_workload = NULL;
    group->signal_kernel_workload = NULL;
    group->kernel_admission_context = NULL;
    group->state = ZP_GROUP_EMPTY;
    return 0;
}
