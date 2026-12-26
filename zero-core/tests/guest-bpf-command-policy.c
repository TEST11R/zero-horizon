#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/magic.h>
#include <linux/sched.h>
#include <sched.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <limits.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif

int arcum_seal_test_init_command_guard(void);
int arcum_seal_test_activate_command_guard(void);
int arcum_seal_test_read_sealed(uint32_t *value);
int arcum_seal_test_copy_owned_link_fds(int *out, int max);

static int call_bpf(enum bpf_cmd command, union bpf_attr *attr) {
    return (int)syscall(__NR_bpf, command, attr, sizeof(*attr));
}


struct namespace_clone_result {
    int clone_denied;
    int clone3_namespace_matrix_denied;
    int normal_fork_allowed;
    unsigned int clone3_denials;
};

static int namespace_clone_child(void *unused) {
    (void)unused;
    _exit(98);
}

static int check_namespace_clone_flags_denied(
    const char *actor, struct namespace_clone_result *result) {
    const size_t stack_size = 64U * 1024U;
    void *stack = mmap(NULL, stack_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stack == MAP_FAILED) {
        fprintf(stderr, "FAIL %s namespace clone stack: %s\n",
                actor, strerror(errno));
        return -1;
    }

    errno = 0;
    pid_t child = clone(namespace_clone_child,
                        (char *)stack + stack_size,
                        CLONE_NEWNS | SIGCHLD, NULL);
    result->clone_denied = child == -1 && errno == EPERM;
    if (child == 0) _exit(98);
    if (child > 0) {
        (void)kill(child, SIGKILL);
        (void)waitpid(child, NULL, 0);
    }
    if (!result->clone_denied) {
        fprintf(stderr, "FAIL %s clone(CLONE_NEWNS) pid=%ld errno=%d expected EPERM\n",
                actor, (long)child, errno);
        munmap(stack, stack_size);
        return -1;
    }

    const struct {
        uint64_t flags;
        const char *name;
    } cases[] = {
        {CLONE_NEWNS, "CLONE_NEWNS"},
        {CLONE_NEWCGROUP, "CLONE_NEWCGROUP"},
        {CLONE_NEWUTS, "CLONE_NEWUTS"},
        {CLONE_NEWIPC, "CLONE_NEWIPC"},
        {CLONE_NEWUSER, "CLONE_NEWUSER"},
        {CLONE_NEWPID, "CLONE_NEWPID"},
        {CLONE_NEWNET, "CLONE_NEWNET"},
        {CLONE_NEWTIME, "CLONE_NEWTIME"},
        {CLONE_NEWUSER | CLONE_NEWNS, "CLONE_NEWUSER|CLONE_NEWNS"},
        {CLONE_NEWUSER | CLONE_NEWCGROUP, "CLONE_NEWUSER|CLONE_NEWCGROUP"},
        {CLONE_NEWUSER | CLONE_NEWUTS, "CLONE_NEWUSER|CLONE_NEWUTS"},
        {CLONE_NEWUSER | CLONE_NEWIPC, "CLONE_NEWUSER|CLONE_NEWIPC"},
        {CLONE_NEWUSER | CLONE_NEWPID, "CLONE_NEWUSER|CLONE_NEWPID"},
        {CLONE_NEWUSER | CLONE_NEWNET, "CLONE_NEWUSER|CLONE_NEWNET"},
        {CLONE_NEWUSER | CLONE_NEWTIME, "CLONE_NEWUSER|CLONE_NEWTIME"},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct clone_args args;
        memset(&args, 0, sizeof args);
        args.flags = cases[i].flags;
        args.exit_signal = SIGCHLD;
        errno = 0;
        long clone3_child = syscall(SYS_clone3, &args, sizeof args);
        if (clone3_child == 0) _exit(99);
        if (clone3_child > 0) {
            (void)kill((pid_t)clone3_child, SIGKILL);
            (void)waitpid((pid_t)clone3_child, NULL, 0);
        }
        if (clone3_child != -1 || errno != EPERM) {
            fprintf(stderr,
                    "FAIL %s clone3(%s) pid=%ld errno=%d expected EPERM\n",
                    actor, cases[i].name, clone3_child, errno);
            munmap(stack, stack_size);
            return -1;
        }
        result->clone3_denials++;
    }
    result->clone3_namespace_matrix_denied =
        result->clone3_denials == sizeof(cases) / sizeof(cases[0]);
    if (!result->clone3_namespace_matrix_denied) {
        fprintf(stderr, "FAIL %s clone3 namespace denial count=%u expected=%zu\n",
                actor, result->clone3_denials,
                sizeof(cases) / sizeof(cases[0]));
        munmap(stack, stack_size);
        return -1;
    }

    /* Prove the namespace attempts were not rejected because the supervisor
     * had exhausted its ordinary spawn budget: a normal fork must still work. */
    pid_t ordinary = fork();
    if (ordinary == 0) _exit(0);
    if (ordinary > 0) {
        int status = 0;
        pid_t waited;
        do { waited = waitpid(ordinary, &status, 0); }
        while (waited < 0 && errno == EINTR);
        result->normal_fork_allowed =
            waited == ordinary && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    munmap(stack, stack_size);
    if (!result->normal_fork_allowed) {
        fprintf(stderr, "FAIL %s normal fork was not admitted after namespace denials errno=%d\n",
                actor, errno);
        return -1;
    }

    printf("PASS %s production task_alloc namespace gate: legacy clone denied; all 8 clone3 namespace flags and 7 NEWUSER pairs denied; normal fork still admitted\n",
           actor);
    return 0;
}

struct task_spawn_result {
    int children_created;
    int child_fork_denied;
    int budget_exhausted;
    int unexpected_child;
    int saved_errno;
    int first_child_pid;
    int supervisor_sigterm_denied;
    int supervisor_sigkill_denied;
    int pending_spawn_denied;
    int spawn_fork_count;
    int spawn_vfork_count;
    int spawn_clone3_count;
    int spawn_clone3_pidfd_count;
    int thread_created;
    int thread_spawn_denied;
    int thread_sigcont_allowed;
    int namespace_unshare_denied;
    int namespace_setns_denied;
    int untracked_signal_allowed;
};

static int check_namespace_syscalls_denied(const char *actor,
                                           int *unshare_denied,
                                           int *setns_denied) {
    errno = 0;
    long unshare_rc = syscall(SYS_unshare, 0);
    *unshare_denied = unshare_rc == -1 && errno == EPERM;
    if (!*unshare_denied) {
        fprintf(stderr, "FAIL %s unshare(0) rc=%ld errno=%d expected EPERM\n",
                actor, unshare_rc, errno);
        return -1;
    }
    errno = 0;
    long setns_rc = syscall(SYS_setns, -1, 0);
    *setns_denied = setns_rc == -1 && errno == EPERM;
    if (!*setns_denied) {
        fprintf(stderr, "FAIL %s setns(-1,0) rc=%ld errno=%d expected EPERM\n",
                actor, setns_rc, errno);
        return -1;
    }
    printf("PASS %s seccomp namespace blindfold: unshare and setns denied with EPERM\n",
           actor);
    return 0;
}

static int descendant_fork_is_denied(void) {
    errno = 0;
    pid_t nested = fork();
    if (nested < 0) return errno == EPERM ? 0 : -1;
    if (nested == 0) _exit(91);
    (void)kill(nested, SIGKILL);
    (void)waitpid(nested, NULL, 0);
    return -1;
}

#define CP081_SEQUENTIAL_EXIT_COUNT 16
#define CP081_FANIN_EXIT_COUNT 16
#define CP100_FANIN_EXIT_COUNT 63
#define CP067_REAP_PROGRESS_UNTOUCHED 0U
#define CP067_REAP_PROGRESS_INFLIGHT 1U
#define CP067_REAP_PROGRESS_ACCEPTED 2U
#define CP067_REAP_TEST_TARGET_EXITING 4U
#define CP073_REAP_TEST_HOLD 8U
#define CP073_REAP_PROGRESS_INFLIGHT_HOLD 5U
#define CP081_BASE_EXIT_REPORT_CAPACITY \
    (1 + CP081_SEQUENTIAL_EXIT_COUNT + CP081_FANIN_EXIT_COUNT)
#define CP081_EXIT_REPORT_CAPACITY CP100_FANIN_EXIT_COUNT
struct cp081_exit_report {
    int count;
    int live_start;
    int live_count;
    pid_t task_ids[CP081_EXIT_REPORT_CAPACITY];
    pid_t active_pid;
};

#define GUARDIAN_WIRE_MAGIC UINT32_C(0x5a475731)
struct guardian_wire_message {
    uint32_t magic;
    uint32_t status;
    uint64_t pid_tgid;
    uint64_t generation;
    uint64_t lease_expires_ns;
};
struct guardian_test_reap_ack {
    int status;
    int error_number;
    uint64_t matched;
    uint64_t signaled;
    uint64_t failed;
};
static int guardian_launch(pid_t *pid_out, int *sock_out, uint64_t *identity_out);
static int guardian_send_fds(int fd, const struct guardian_wire_message *m,
                             const int *fds, size_t count);

struct cp081_exit_thread_context {
    int nested_fork_denied;
    pid_t tid;
    int ready_fd;
    int release_fd;
};

static void *cp081_exit_thread_entry(void *opaque) {
    struct cp081_exit_thread_context *context = opaque;
    context->tid = (pid_t)syscall(SYS_gettid);
    context->nested_fork_denied = descendant_fork_is_denied() == 0;
    const char ready = 'R';
    ssize_t sent;
    do { sent = write(context->ready_fd, &ready, 1); }
    while (sent < 0 && errno == EINTR);
    if (sent != 1) return NULL;
    char release = 0;
    ssize_t got;
    do { got = read(context->release_fd, &release, 1); }
    while (got < 0 && errno == EINTR);
    return NULL;
}

static int cp081_write_all(int fd, const void *buffer, size_t length) {
    const uint8_t *cursor = buffer;
    while (length != 0) {
        ssize_t written = write(fd, cursor, length);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return -1;
        cursor += (size_t)written;
        length -= (size_t)written;
    }
    return 0;
}

static int cp081_read_all(int fd, void *buffer, size_t length) {
    uint8_t *cursor = buffer;
    while (length != 0) {
        ssize_t got = read(fd, cursor, length);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return -1;
        cursor += (size_t)got;
        length -= (size_t)got;
    }
    return 0;
}

static pid_t task_storage_spawn_variant(int variant) {
    switch (variant % 4) {
    case 0:
        return fork();
    case 1: {
        pid_t child = vfork();
        /* A vfork child shares the parent's stack. Make a raw clone syscall
         * (no libc fork frames), and _exit immediately. The task_alloc hook
         * has already attached the workload record before this child runs. */
        if (child == 0) {
            long nested = syscall(SYS_clone, (unsigned long)SIGCHLD,
                                  (void *)0, (void *)0, (void *)0, (void *)0);
            _exit(nested == -1 && errno == EPERM ? 0 : 1);
        }
        return child;
    }
    case 2: {
        struct clone_args args;
        memset(&args, 0, sizeof args);
        args.exit_signal = SIGCHLD;
        return (pid_t)syscall(SYS_clone3, &args, sizeof args);
    }
    default: {
        struct clone_args args;
        int pidfd = -1;
        memset(&args, 0, sizeof args);
        args.flags = CLONE_PIDFD;
        args.pidfd = (uint64_t)(uintptr_t)&pidfd;
        args.exit_signal = SIGCHLD;
        pid_t child = (pid_t)syscall(SYS_clone3, &args, sizeof args);
        if (child > 0) {
            if (pidfd < 0) {
                int saved = errno ? errno : EIO;
                (void)kill(child, SIGKILL);
                (void)waitpid(child, NULL, 0);
                errno = saved;
                return -1;
            }
            close(pidfd);
        }
        return child;
    }
    }
}

static void task_storage_supervisor_loop(int request_fd, int result_fd, int barrier_fd) {
    signal(SIGPIPE, SIG_IGN);
    char request;
    for (;;) {
        ssize_t got = read(request_fd, &request, 1);
        if (got < 0 && errno == EINTR) continue;
        if (got != 1) break;
        struct task_spawn_result result;
        int held_gate[2] = {-1, -1};
        pid_t held_child = -1;
        memset(&result, 0, sizeof result);
        if (request == 'n') {
            if (check_namespace_syscalls_denied("injected protected supervisor",
                                                &result.namespace_unshare_denied,
                                                &result.namespace_setns_denied) != 0) {
                result.unexpected_child++;
            }
        } else if (request == 'u') {
            pid_t target = -1;
            if (cp081_read_all(request_fd, &target, sizeof target) != 0 ||
                target <= 0) {
                result.unexpected_child++;
                result.saved_errno = errno ? errno : EPROTO;
            } else {
                errno = 0;
                int rc = kill(target, SIGCONT);
                int saved_errno = errno;
                result.untracked_signal_allowed = rc == 0;
                result.saved_errno = saved_errno;
            }
        } else if (request == 'p') {
            errno = 0;
            pid_t pending_child = fork();
            if (pending_child < 0) {
                result.pending_spawn_denied = errno == EPERM;
                result.saved_errno = errno;
            } else if (pending_child == 0) {
                _exit(95);
            } else {
                result.unexpected_child++;
                (void)kill(pending_child, SIGKILL);
                (void)waitpid(pending_child, NULL, 0);
            }
        } else if (request == 'g') {
            for (int i = 0; i < 64; i++) {
                int gate[2] = {-1, -1};
                if (i == 0 && pipe(gate) != 0) {
                    result.saved_errno = errno;
                    break;
                }
                pid_t child = fork();
                if (child < 0) {
                    result.saved_errno = errno;
                    if (i == 0) { close(gate[0]); close(gate[1]); }
                    break;
                }
                if (child == 0) {
                    if (i == 0) close(gate[1]);
                    int nested_ok = descendant_fork_is_denied() == 0;
                    if (i == 0) {
                        char release;
                        ssize_t got;
                        do { got = read(gate[0], &release, 1); }
                        while (got < 0 && errno == EINTR);
                    }
                    _exit(nested_ok ? 0 : 1);
                }
                int status = 0;
                if (i == 0) {
                    close(gate[0]);
                    held_gate[1] = gate[1];
                    held_child = child;
                    result.first_child_pid = (int)child;
                    errno = 0;
                    int term_rc = kill(child, SIGTERM);
                    result.supervisor_sigterm_denied =
                        term_rc == -1 && errno == EPERM;
                    errno = 0;
                    int kill_rc = kill(child, SIGKILL);
                    result.supervisor_sigkill_denied =
                        kill_rc == -1 && errno == EPERM;
                    result.children_created++;
                    result.child_fork_denied++;
                } else {
                    if (waitpid(child, &status, 0) != child ||
                        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                        result.unexpected_child++;
                        (void)kill(child, SIGKILL);
                        (void)waitpid(child, NULL, 0);
                        break;
                    }
                    result.children_created++;
                    result.child_fork_denied++;
                }
            }
            errno = 0;
            pid_t extra = fork();
            if (extra < 0) {
                result.budget_exhausted = errno == EPERM;
                result.saved_errno = errno;
            } else if (extra == 0) _exit(92);
            else {
                result.unexpected_child++;
                (void)kill(extra, SIGKILL);
                (void)waitpid(extra, NULL, 0);
            }
        } else if (request == 'H' || request == 'h') {
            const int keep_first = request == 'H' || request == 'h';
            char start_byte = 0;
            ssize_t barrier_read;
            do { barrier_read = read(barrier_fd, &start_byte, 1); }
            while (barrier_read < 0 && errno == EINTR);
            if (barrier_read != 1 || start_byte != 's') _exit(96);
            /* pthread_create exercises task_alloc for a sibling task
             * in the supervisor TGID. Its TASK_STORAGE record is WORKLOAD.
             * Hold it alive while the supervisor tests SIGTERM/SIGKILL with
             * tgkill(); both must be denied before the owner releases it.
             * The thread's nested fork is also denied. This consumes one of
             * the same group-wide 64 permits. */
            pthread_t spawned_thread;
            struct cp081_exit_thread_context thread_context;
            int thread_ready[2] = {-1, -1};
            int thread_release[2] = {-1, -1};
            memset(&thread_context, 0, sizeof thread_context);
            thread_context.tid = -1;
            if (pipe(thread_ready) != 0 || pipe(thread_release) != 0) {
                result.saved_errno = errno;
                if (thread_ready[0] >= 0) close(thread_ready[0]);
                if (thread_ready[1] >= 0) close(thread_ready[1]);
                if (thread_release[0] >= 0) close(thread_release[0]);
                if (thread_release[1] >= 0) close(thread_release[1]);
                break;
            }
            thread_context.ready_fd = thread_ready[1];
            thread_context.release_fd = thread_release[0];
            int thread_rc = pthread_create(&spawned_thread, NULL,
                                           cp081_exit_thread_entry,
                                           &thread_context);
            if (thread_rc != 0) {
                result.saved_errno = thread_rc;
                close(thread_ready[0]); close(thread_ready[1]);
                close(thread_release[0]); close(thread_release[1]);
                break;
            }
            char thread_ready_byte = 0;
            if (cp081_read_all(thread_ready[0], &thread_ready_byte, 1) != 0 ||
                thread_ready_byte != 'R' || thread_context.tid <= 0) {
                result.saved_errno = errno ? errno : EPROTO;
                (void)cp081_write_all(thread_release[1], "R", 1);
                (void)pthread_join(spawned_thread, NULL);
                close(thread_ready[0]); close(thread_ready[1]);
                close(thread_release[0]); close(thread_release[1]);
                break;
            }
            /* SIGCONT is deliberately non-terminating. Same-TGID tasks
             * take the explicit self-allow branch even when the sibling has
             * a WORKLOAD record; separate forked workloads use Guardian
             * authorization instead. Keep this distinction regression-tested. */
            errno = 0;
            long thread_cont_rc = syscall(SYS_tgkill, getpid(),
                                          thread_context.tid, SIGCONT);
            result.thread_sigcont_allowed = thread_cont_rc == 0;
            if (cp081_write_all(thread_release[1], "R", 1) != 0 ||
                pthread_join(spawned_thread, NULL) != 0) {
                result.saved_errno = errno ? errno : EIO;
                close(thread_ready[0]); close(thread_ready[1]);
                close(thread_release[0]); close(thread_release[1]);
                break;
            }
            close(thread_ready[0]); close(thread_ready[1]);
            close(thread_release[0]); close(thread_release[1]);
            result.thread_created = 1;
            result.thread_spawn_denied = thread_context.nested_fork_denied;
            result.children_created++;
            result.child_fork_denied++;
            for (int i = 0; i < 31; i++) {
                int gate[2] = {-1, -1};
                if (keep_first && i == 0 && pipe(gate) != 0) {
                    result.saved_errno = errno;
                    break;
                }
                pid_t child = task_storage_spawn_variant(i);
                if (child < 0) {
                    result.saved_errno = errno;
                    if (keep_first && i == 0) {
                        close(gate[0]);
                        close(gate[1]);
                    }
                    break;
                }
                if (child == 0) {
                    if (keep_first && i == 0) {
                        close(gate[1]);
                    }
                    int nested_ok = descendant_fork_is_denied() == 0;
                    if (keep_first && i == 0) {
                        char release;
                        ssize_t gate_read;
                        do { gate_read = read(gate[0], &release, 1); }
                        while (gate_read < 0 && errno == EINTR);
                    }
                    _exit(nested_ok ? 0 : 1);
                }
                if (keep_first && i == 0) {
                    close(gate[0]);
                    held_gate[1] = gate[1];
                    held_child = child;
                    result.first_child_pid = (int)child;
                    errno = 0;
                    int term_rc = kill(child, SIGTERM);
                    int term_errno = errno;
                    result.supervisor_sigterm_denied = term_rc == -1 && term_errno == EPERM;
                    errno = 0;
                    int kill_rc = kill(child, SIGKILL);
                    int kill_errno = errno;
                    result.supervisor_sigkill_denied = kill_rc == -1 && kill_errno == EPERM;
                    result.children_created++;
                    result.child_fork_denied++;
                } else {
                    int status = 0;
                    if (waitpid(child, &status, 0) != child ||
                        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                        result.unexpected_child++;
                        (void)kill(child, SIGKILL);
                        (void)waitpid(child, NULL, 0);
                        break;
                    }
                    result.children_created++;
                    result.child_fork_denied++;
                }
                if (i % 4 == 0) result.spawn_fork_count++;
                else if (i % 4 == 1) result.spawn_vfork_count++;
                else if (i % 4 == 2) result.spawn_clone3_count++;
                else result.spawn_clone3_pidfd_count++;
            }
        } else if (request == 'b') {
            errno = 0;
            pid_t extra = fork();
            if (extra < 0) {
                result.budget_exhausted = errno == EPERM;
                result.saved_errno = errno;
            } else if (extra == 0) _exit(93);
            else {
                result.unexpected_child++;
                (void)kill(extra, SIGKILL);
                (void)waitpid(extra, NULL, 0);
            }
        }
        ssize_t wrote;
        do { wrote = write(result_fd, &result, sizeof result); }
        while (wrote < 0 && errno == EINTR);
        if (wrote != (ssize_t)sizeof result) _exit(94);
        if ((request == 'g' || request == 'H' || request == 'h') && held_child > 0) {
            int status = 0;
            int reaped = 0;
            for (int attempt = 0; attempt < 80; attempt++) {
                pid_t waited = waitpid(held_child, &status, WNOHANG);
                if (waited == held_child) {
                    reaped = 1;
                    break;
                }
                if (waited < 0 && errno != EINTR) {
                    dprintf(STDERR_FILENO,
                            "TASK_STORAGE held descendant waitpid failed pid=%ld errno=%d\n",
                            (long)held_child, errno);
                    _exit(95);
                }
                usleep(100000);
            }
            if (!reaped) {
                dprintf(STDERR_FILENO,
                        "TASK_STORAGE held descendant remained alive after owner release pid=%ld\n",
                        (long)held_child);
                _exit(97);
            }
            if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                dprintf(STDERR_FILENO,
                        "TASK_STORAGE held descendant exited unexpectedly pid=%ld status=%d\n",
                        (long)held_child, status);
                _exit(95);
            }
            close(held_gate[1]);
        }
    }
    _exit(0);
}

struct command_case { enum bpf_cmd command; const char *name; };
static const struct command_case commands[] = {
    {BPF_MAP_CREATE, "BPF_MAP_CREATE"},
    {BPF_MAP_LOOKUP_ELEM, "BPF_MAP_LOOKUP_ELEM"},
    {BPF_MAP_UPDATE_ELEM, "BPF_MAP_UPDATE_ELEM"},
    {BPF_MAP_DELETE_ELEM, "BPF_MAP_DELETE_ELEM"},
    {BPF_MAP_GET_NEXT_KEY, "BPF_MAP_GET_NEXT_KEY"},
    {BPF_PROG_LOAD, "BPF_PROG_LOAD"},
    {BPF_OBJ_PIN, "BPF_OBJ_PIN"},
    {BPF_OBJ_GET, "BPF_OBJ_GET"},
    {BPF_PROG_ATTACH, "BPF_PROG_ATTACH"},
    {BPF_PROG_DETACH, "BPF_PROG_DETACH"},
    {BPF_PROG_TEST_RUN, "BPF_PROG_TEST_RUN"},
    {BPF_PROG_GET_NEXT_ID, "BPF_PROG_GET_NEXT_ID"},
    {BPF_MAP_GET_NEXT_ID, "BPF_MAP_GET_NEXT_ID"},
    {BPF_PROG_GET_FD_BY_ID, "BPF_PROG_GET_FD_BY_ID"},
    {BPF_MAP_GET_FD_BY_ID, "BPF_MAP_GET_FD_BY_ID"},
    {BPF_OBJ_GET_INFO_BY_FD, "BPF_OBJ_GET_INFO_BY_FD"},
    {BPF_PROG_QUERY, "BPF_PROG_QUERY"},
    {BPF_RAW_TRACEPOINT_OPEN, "BPF_RAW_TRACEPOINT_OPEN"},
    {BPF_BTF_LOAD, "BPF_BTF_LOAD"},
    {BPF_BTF_GET_FD_BY_ID, "BPF_BTF_GET_FD_BY_ID"},
    {BPF_TASK_FD_QUERY, "BPF_TASK_FD_QUERY"},
    {BPF_MAP_LOOKUP_AND_DELETE_ELEM, "BPF_MAP_LOOKUP_AND_DELETE_ELEM"},
    {BPF_MAP_FREEZE, "BPF_MAP_FREEZE"},
    {BPF_BTF_GET_NEXT_ID, "BPF_BTF_GET_NEXT_ID"},
    {BPF_MAP_LOOKUP_BATCH, "BPF_MAP_LOOKUP_BATCH"},
    {BPF_MAP_LOOKUP_AND_DELETE_BATCH, "BPF_MAP_LOOKUP_AND_DELETE_BATCH"},
    {BPF_MAP_UPDATE_BATCH, "BPF_MAP_UPDATE_BATCH"},
    {BPF_MAP_DELETE_BATCH, "BPF_MAP_DELETE_BATCH"},
    {BPF_LINK_CREATE, "BPF_LINK_CREATE"},
    {BPF_LINK_UPDATE, "BPF_LINK_UPDATE"},
    {BPF_LINK_GET_FD_BY_ID, "BPF_LINK_GET_FD_BY_ID"},
    {BPF_LINK_GET_NEXT_ID, "BPF_LINK_GET_NEXT_ID"},
    {BPF_ENABLE_STATS, "BPF_ENABLE_STATS"},
    {BPF_ITER_CREATE, "BPF_ITER_CREATE"},
    {BPF_LINK_DETACH, "BPF_LINK_DETACH"},
    {BPF_PROG_BIND_MAP, "BPF_PROG_BIND_MAP"},
};

static int explicit_deny_all(enum bpf_cmd command) {
    switch (command) {
    case BPF_MAP_UPDATE_ELEM: case BPF_MAP_DELETE_ELEM:
    case BPF_PROG_LOAD: case BPF_PROG_ATTACH: case BPF_PROG_DETACH:
    case BPF_LINK_CREATE: case BPF_LINK_UPDATE: case BPF_LINK_DETACH:
        return 1;
    default: return 0;
    }
}

static int test_owner_positive_controls(int seeded_map) {
    uint32_t key = 0, value = 0, next_key = UINT32_MAX;
    union bpf_attr attr;
    int fd;

    memset(&attr, 0, sizeof attr);
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = sizeof key;
    attr.value_size = sizeof value;
    attr.max_entries = 1;
    fd = call_bpf(BPF_MAP_CREATE, &attr);
    if (fd < 0) { perror("owner BPF_MAP_CREATE"); return -1; }

    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)seeded_map;
    attr.key = (uint64_t)(uintptr_t)&key;
    attr.value = (uint64_t)(uintptr_t)&value;
    if (call_bpf(BPF_MAP_LOOKUP_ELEM, &attr) != 0 || value != UINT32_C(0x5a17c0de)) {
        perror("owner BPF_MAP_LOOKUP_ELEM"); return -1;
    }

    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)seeded_map;
    attr.next_key = (uint64_t)(uintptr_t)&next_key;
    if (call_bpf(BPF_MAP_GET_NEXT_KEY, &attr) != 0 || next_key != 0) {
        perror("owner BPF_MAP_GET_NEXT_KEY"); return -1;
    }

    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)fd;
    if (call_bpf(BPF_MAP_FREEZE, &attr) != 0) {
        perror("owner BPF_MAP_FREEZE"); close(fd); return -1;
    }
    close(fd);

    static const char pin[] = "/sys/fs/bpf/arcum/zh029-production-command-map";
    memset(&attr, 0, sizeof attr);
    attr.pathname = (uint64_t)(uintptr_t)pin;
    attr.bpf_fd = (uint32_t)seeded_map;
    if (call_bpf(BPF_OBJ_PIN, &attr) != 0) {
        perror("owner BPF_OBJ_PIN"); return -1;
    }
    memset(&attr, 0, sizeof attr);
    attr.pathname = (uint64_t)(uintptr_t)pin;
    fd = call_bpf(BPF_OBJ_GET, &attr);
    if (fd < 0) { perror("owner BPF_OBJ_GET"); return -1; }
    close(fd);
    puts("PASS production owner positive controls: MAP_CREATE, MAP_LOOKUP_ELEM, MAP_GET_NEXT_KEY, MAP_FREEZE, OBJ_PIN and OBJ_GET");
    return 0;
}

static void *sibling_thread(void *unused) {
    union bpf_attr attr;
    (void)unused;
    memset(&attr, 0, sizeof attr);
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = 4; attr.value_size = 4; attr.max_entries = 1;
    errno = 0;
    int rc = call_bpf(BPF_MAP_CREATE, &attr);
    if (rc >= 0) { close(rc); return (void *)(uintptr_t)1; }
    return (void *)(uintptr_t)(errno == EPERM ? 0 : 1);
}

static int child_expect_eprem(enum bpf_cmd command, union bpf_attr *attr,
                              const char *name) {
    errno = 0;
    int rc = call_bpf(command, attr);
    if (rc >= 0) close(rc);
    if (rc != -1 || errno != EPERM) {
        dprintf(2, "FAIL non-owner valid %s rc=%d errno=%d expected EPERM\n", name, rc, errno);
        return -1;
    }
    return 0;
}

static int test_owner_command_disposition(void) {
    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; i++) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof attr);
        errno = 0;
        int rc = call_bpf(commands[i].command, &attr);
        int expected_deny = explicit_deny_all(commands[i].command);
        if (rc >= 0) close(rc);
        if (expected_deny) {
            if (rc != -1 || errno != EPERM) {
                fprintf(stderr, "FAIL owner deny-all %s rc=%d errno=%d\n",
                        commands[i].name, rc, errno);
                return -1;
            }
        } else if (rc == -1 && errno == EPERM) {
            fprintf(stderr, "FAIL owner-mediated command %s unexpectedly EPERM\n",
                    commands[i].name);
            return -1;
        }
    }
    puts("PASS production owner disposition across all 36 commands: 8 explicit EPERM, 28 reach command validation");
    return 0;
}

static int read_one_byte_path(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char byte;
    ssize_t n;
    do { n = read(fd, &byte, sizeof byte); } while (n < 0 && errno == EINTR);
    int saved = errno;
    close(fd);
    if (n != 1) {
        errno = n < 0 ? saved : EIO;
        return -1;
    }
    return 0;
}

/* The sealed file_permission hook keeps /proc/cmdline readable by inode
 * identity, but restricts other procfs files to the exact seal owner. */
static int test_proc_file_revoke_policy(void) {
    if (read_one_byte_path("/proc/cmdline") != 0 ||
        read_one_byte_path("/proc/self/status") != 0) {
        fprintf(stderr, "FAIL seal owner cannot read proc cmdline/status errno=%d\\n", errno);
        return -1;
    }
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        errno = 0;
        if (read_one_byte_path("/proc/self/status") == 0 || errno != EPERM)
            _exit(2);
        if (read_one_byte_path("/proc/cmdline") != 0)
            _exit(3);
        _exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL proc file revoke child status=%d errno=%d\\n", status, errno);
        return -1;
    }
    puts("PASS Zeromium-locked proc file policy: exact /proc/cmdline inode remains readable; non-owner /proc/self/status is EPERM");
    return 0;
}

static int test_nonowner_all_commands(int seeded_map) {
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        uint32_t key = 0, value = 0, next_key = UINT32_MAX;
        union bpf_attr valid;
        memset(&valid, 0, sizeof valid);
        valid.map_type = BPF_MAP_TYPE_ARRAY;
        valid.key_size = 4; valid.value_size = 4; valid.max_entries = 1;
        if (child_expect_eprem(BPF_MAP_CREATE, &valid, "MAP_CREATE") != 0) _exit(2);
        memset(&valid, 0, sizeof valid);
        valid.map_fd = (uint32_t)seeded_map;
        valid.key = (uint64_t)(uintptr_t)&key;
        valid.value = (uint64_t)(uintptr_t)&value;
        if (child_expect_eprem(BPF_MAP_LOOKUP_ELEM, &valid, "MAP_LOOKUP_ELEM") != 0) _exit(3);
        memset(&valid, 0, sizeof valid);
        valid.map_fd = (uint32_t)seeded_map;
        valid.next_key = (uint64_t)(uintptr_t)&next_key;
        if (child_expect_eprem(BPF_MAP_GET_NEXT_KEY, &valid, "MAP_GET_NEXT_KEY") != 0) _exit(4);
        memset(&valid, 0, sizeof valid);
        valid.map_fd = (uint32_t)seeded_map;
        if (child_expect_eprem(BPF_MAP_FREEZE, &valid, "MAP_FREEZE") != 0) _exit(5);
        static const char pin[] = "/sys/fs/bpf/arcum/zh029-production-command-map";
        memset(&valid, 0, sizeof valid);
        valid.pathname = (uint64_t)(uintptr_t)pin;
        valid.bpf_fd = (uint32_t)seeded_map;
        if (child_expect_eprem(BPF_OBJ_PIN, &valid, "OBJ_PIN") != 0) _exit(6);
        memset(&valid, 0, sizeof valid);
        valid.pathname = (uint64_t)(uintptr_t)pin;
        if (child_expect_eprem(BPF_OBJ_GET, &valid, "OBJ_GET") != 0) _exit(7);
        for (size_t i = 0; i < sizeof commands / sizeof commands[0]; i++) {
            union bpf_attr attr;
            memset(&attr, 0, sizeof attr);
            errno = 0;
            int rc = call_bpf(commands[i].command, &attr);
            if (rc >= 0) close(rc);
            if (rc != -1 || errno != EPERM) {
                dprintf(2, "FAIL non-owner %s rc=%d errno=%d expected EPERM\n",
                        commands[i].name, rc, errno);
                _exit(1);
            }
        }
        _exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    printf("PASS production non-owner denied all %zu distinct BPF command IDs\n",
           sizeof commands / sizeof commands[0]);
    return 0;
}


static int supervisor_lease_expiry_guest_test(void) {
    int request[2] = {-1, -1}, result[2] = {-1, -1};
    int worker_pid_pipe[2] = {-1, -1};
    int worker_ctrl[2] = {-1, -1}, worker_ack[2] = {-1, -1};
    /* Adopt orphaned workload descendants when the reaper kills their
     * supervisor, so the test can prove both zombies are wait-reaped. */
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("lease-expiry child subreaper");
        return 1;
    }
    if (arcum_seal_init() != 0) {
        perror("lease-expiry arcum_seal_init");
        return 1;
    }
    if (pipe(request) != 0 || pipe(result) != 0 ||
        pipe(worker_pid_pipe) != 0 || pipe(worker_ctrl) != 0 ||
        pipe(worker_ack) != 0) {
        perror("lease-expiry pipe");
        return 1;
    }
    pid_t supervisor = fork();
    if (supervisor < 0) {
        perror("lease-expiry fork supervisor");
        return 1;
    }
    if (supervisor == 0) {
        close(request[1]);
        close(result[0]);
        close(worker_pid_pipe[0]);
        pid_t workload = -1;
        for (;;) {
            char command = 0;
            ssize_t got;
            do { got = read(request[0], &command, 1); }
            while (got < 0 && errno == EINTR);
            if (got != 1) _exit(80);

            char outcome = 'F';
            if (command == 'b' && workload < 0) {
                /* Exercise rapid task exit/final release before the long-lived
                 * workload is admitted. Successful publication must consume
                 * each pending ticket once; later task_free must be a no-op. */
                int transient_ok = 1;
                for (int i = 0; i < 16; i++) {
                    pid_t transient = fork();
                    if (transient == 0) _exit(0);
                    if (transient < 0) { transient_ok = 0; break; }
                    int transient_status = 0;
                    if (waitpid(transient, &transient_status, 0) != transient ||
                        !WIFEXITED(transient_status) || WEXITSTATUS(transient_status) != 0) {
                        transient_ok = 0;
                        break;
                    }
                }
                /* A separate high-fan-in wave keeps all 16 children alive
                 * until every sibling has passed task_alloc publication. */
                pid_t fanin_children[16];
                int fanin_count = 0;
                if (transient_ok) {
                    for (int i = 0; i < 16; i++) {
                        pid_t fan_child = fork();
                        if (fan_child == 0) _exit(0);
                        if (fan_child < 0) { transient_ok = 0; break; }
                        fanin_children[fanin_count++] = fan_child;
                    }
                }
                for (int i = 0; i < fanin_count; i++) {
                    int fan_status = 0;
                    if (waitpid(fanin_children[i], &fan_status, 0) != fanin_children[i] ||
                        !WIFEXITED(fan_status) || WEXITSTATUS(fan_status) != 0)
                        transient_ok = 0;
                }
                if (fanin_count != 16) transient_ok = 0;
                if (!transient_ok) {
                    outcome = 'F';
                } else {
                pid_t child = fork();
                if (child == 0) {
                    close(worker_pid_pipe[1]);
                    close(result[1]);
                    if (descendant_fork_is_denied() != 0) _exit(81);
                    for (;;) {
                        char ping = 0;
                        ssize_t n;
                        do { n = read(worker_ctrl[0], &ping, 1); }
                        while (n < 0 && errno == EINTR);
                        if (n != 1) _exit(82);
                        if (ping == 'p') {
                            char pong = 'A';
                            if (write(worker_ack[1], &pong, 1) != 1) _exit(83);
                        } else if (ping == 'q') {
                            _exit(0);
                        }
                    }
                } else if (child > 0) {
                    workload = child;
                    close(worker_ctrl[0]);
                    close(worker_ack[1]);
                    if (write(worker_pid_pipe[1], &workload,
                              sizeof workload) == (ssize_t)sizeof workload)
                        outcome = 'A';
                    else
                        outcome = 'F';
                }
                }
            } else if (command == 'e') {
                errno = 0;
                pid_t child = fork();
                if (child < 0 && errno == EPERM) {
                    outcome = 'D';
                } else if (child == 0) {
                    _exit(84);
                } else if (child > 0) {
                    int child_status = 0;
                    (void)kill(child, SIGKILL);
                    (void)waitpid(child, &child_status, 0);
                }
            } else if (command == 'w' && workload > 0) {
                int status = 0;
                if (waitpid(workload, &status, 0) == workload &&
                    WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL)
                    outcome = 'K';
            }
            ssize_t wrote;
            do { wrote = write(result[1], &outcome, 1); }
            while (wrote < 0 && errno == EINTR);
            if (wrote != 1) _exit(85);
        }
    }

    close(request[0]);
    close(result[1]);
    close(worker_pid_pipe[1]);
    close(worker_ctrl[0]);
    close(worker_ack[1]);
    int pidfd = (int)syscall(SYS_pidfd_open, supervisor, 0);
    if (pidfd < 0 || arcum_seal_add_pidfd(pidfd) != 0) {
        perror("lease-expiry enroll supervisor");
        if (pidfd >= 0) close(pidfd);
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
        return 1;
    }
    close(pidfd);

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        perror("lease-expiry clock");
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
        return 1;
    }
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    const uint64_t test_ttl_ns = UINT64_C(2000000000);
    if (now_ns > UINT64_MAX - test_ttl_ns) {
        fprintf(stderr, "FAIL lease-expiry deadline overflow\n");
        return 1;
    }
    const uint64_t expiry_ns = now_ns + test_ttl_ns;
    const uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                             (uint32_t)supervisor;
    uint8_t proof[32];
    memset(proof, 0x6d, sizeof proof);
    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0 ||
        arcum_seal_arm() != 0) {
        perror("lease-expiry authorize/arm");
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
        explicit_bzero(proof, sizeof proof);
        return 1;
    }
    explicit_bzero(proof, sizeof proof);
    struct arcum_seal_reap_result early_reap;
    errno = 0;
    if (arcum_seal_reap_expired_group(1, expiry_ns, &early_reap) == 0 ||
        errno != EAGAIN) {
        fprintf(stderr, "FAIL group reaper did not enforce lease deadline errno=%d\n",
                errno);
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
        return 1;
    }

    char command = 'b', outcome = 0;
    if (write(request[1], &command, 1) != 1 ||
        read(result[0], &outcome, 1) != 1 || outcome != 'A') {
        fprintf(stderr, "FAIL supervisor spawn was not admitted before lease deadline outcome=%c errno=%d\n",
                outcome, errno);
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
        return 1;
    }
    pid_t workload = -1;
    if (read(worker_pid_pipe[0], &workload, sizeof workload) !=
            (ssize_t)sizeof workload || workload <= 0) {
        fprintf(stderr, "FAIL owner did not receive workload identity errno=%d\n", errno);
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
        return 1;
    }

    /* Wait until strictly after the kernel monotonic expiry boundary. */
    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            perror("lease-expiry wait clock");
            return 1;
        }
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                           (uint64_t)now.tv_nsec;
        if (current >= expiry_ns + UINT64_C(50000000)) break;
        uint64_t remaining = expiry_ns + UINT64_C(50000000) - current;
        struct timespec pause = {
            .tv_sec = (time_t)(remaining / UINT64_C(1000000000)),
            .tv_nsec = (long)(remaining % UINT64_C(1000000000)),
        };
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }

    /* An already admitted workload remains alive: expiry is deny-new-task,
     * not automatic teardown. The exact owner can still signal it. */
    char ping = 'p', pong = 0;
    if (write(worker_ctrl[1], &ping, 1) != 1 ||
        read(worker_ack[0], &pong, 1) != 1 || pong != 'A') {
        fprintf(stderr, "FAIL existing descendant did not remain responsive after expiry errno=%d\n",
                errno);
        (void)kill(supervisor, SIGKILL);
        (void)kill(workload, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
        return 1;
    }

    command = 'e';
    outcome = 0;
    if (write(request[1], &command, 1) != 1 ||
        read(result[0], &outcome, 1) != 1 || outcome != 'D') {
        fprintf(stderr, "FAIL expired supervisor spawned a new child outcome=%c errno=%d\n",
                outcome, errno);
        (void)kill(supervisor, SIGKILL);
        (void)kill(workload, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
        return 1;
    }

    struct arcum_seal_reap_result reap;
    if (arcum_seal_reap_expired_group(1, expiry_ns, &reap) != 0 ||
        reap.matched != 2 || reap.signaled != 2 || reap.failed != 0) {
        fprintf(stderr,
                "FAIL kernel task iterator group teardown errno=%d matched=%llu signaled=%llu failed=%llu\n",
                errno, (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled, (unsigned long long)reap.failed);
        (void)kill(supervisor, SIGKILL);
        (void)kill(workload, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
        (void)waitpid(workload, NULL, 0);
        return 1;
    }
    puts("ZH056_ADMISSION_DRAIN_PASS");
    close(result[0]);
    close(worker_pid_pipe[0]);
    close(worker_ctrl[1]);
    close(worker_ack[0]);
    close(request[1]);

    /* SIGKILL is asynchronous: verify both the supervisor and its orphaned
     * workload reach exit and are reaped by the exact owner/subreaper. */
    int supervisor_status = 0, workload_status = 0;
    if (waitpid(supervisor, &supervisor_status, 0) != supervisor ||
        !WIFSIGNALED(supervisor_status) ||
        WTERMSIG(supervisor_status) != SIGKILL) {
        fprintf(stderr, "FAIL reaper did not terminate supervisor status=%d errno=%d\n",
                supervisor_status, errno);
        return 1;
    }
    if (waitpid(workload, &workload_status, 0) != workload ||
        !WIFSIGNALED(workload_status) ||
        WTERMSIG(workload_status) != SIGKILL) {
        fprintf(stderr, "FAIL reaper did not terminate/adopt/reap workload status=%d errno=%d\n",
                workload_status, errno);
        return 1;
    }
    puts("PASS kernel task iterator discovers and SIGKILLs expired supervisor and live workload");
    puts("PASS owner subreaper waitpid confirms both process exits are reaped");
    puts("ZH055_AUTO_GROUP_TEARDOWN_PASS");
    puts("ZH054_OWNER_DESCENDANT_TEARDOWN_PASS");
    puts("PASS TASK_STORAGE supervisor lease expiry: pre-deadline spawn allowed, post-deadline spawn denied, owner teardown tested");
    puts("ZH053_SUPERVISOR_LEASE_EXPIRY_PASS");
    return 0;
}


/* CP081: the task_free LSM hook must retire the exact TASK_STORAGE-backed
 * inventory slot after successful fork publication, including CLONE_THREAD
 * TIDs, without erasing a live sibling or leaving stale inventory to the
 * group reaper. This runs only in the disposable PID-1 guest. */
static int task_free_inventory_cleanup_guest_test(int capacity_mode) {
    int request[2] = {-1, -1}, report_pipe[2] = {-1, -1};
    int task_gate[2] = {-1, -1};
    int guardian_ready[2] = {-1, -1}, guardian_stop[2] = {-1, -1};
    pid_t supervisor = -1, supervisor2 = -1, guardian = -1;
    pid_t primary = -1, standby = -1;
    int primary_socket = -1, standby_socket = -1;
    int primary_pidfd = -1, standby_pidfd = -1, owner_pidfd = -1;
    int peer_control[2] = {-1, -1};
    int exported[5] = {-1, -1, -1, -1, -1};
    uint64_t primary_identity = 0, standby_identity = 0;
    int supervisor_pidfd = -1, supervisor2_pidfd = -1, guardian_pidfd = -1;
    pid_t active_pid = -1;
    int workload_report_ready = 0;
    int rc = 1;
    struct cp081_exit_report report;
    struct arcum_seal_reap_result reap;
    memset(&report, 0, sizeof report);
    memset(&reap, 0, sizeof reap);

    (void)signal(SIGPIPE, SIG_IGN);
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("CP081 subreaper");
        return 1;
    }
    if (arcum_seal_init() != 0) {
        perror("CP081 arcum_seal_init");
        return 1;
    }
    if ((capacity_mode && pipe(task_gate) != 0) ||
        pipe(request) != 0 || pipe(report_pipe) != 0 ||
        pipe(guardian_ready) != 0 || pipe(guardian_stop) != 0) {
        perror("CP081 pipes");
        goto done;
    }
    supervisor = fork();
    if (supervisor < 0) {
        perror("CP081 fork supervisor");
        goto done;
    }
    if (supervisor == 0) {
        close(request[1]);
        close(report_pipe[0]);
        /* The supervisor is created before the Guardian. It must not retain
         * either end of the later Guardian rendezvous pipes. */
        close(guardian_ready[0]);
        close(guardian_ready[1]);
        close(guardian_stop[0]);
        close(guardian_stop[1]);
        char command = 0;
        if (cp081_read_all(request[0], &command, 1) != 0 || command != 'x')
            _exit(100);

        dprintf(2, "CP081_CHILD_REQUEST_RECEIVED\n");
        struct cp081_exit_report child_report;
        memset(&child_report, 0, sizeof child_report);

        if (!capacity_mode) {
            /* A pthread owns a distinct TID and TASK_STORAGE record. Its nested
             * fork must be denied before the thread exits and task_free runs. */
            struct cp081_exit_thread_context thread_context = {
                .nested_fork_denied = 0,
                .tid = 0,
                .ready_fd = -1,
                .release_fd = -1,
            };
            pthread_t thread;
            int thread_rc = pthread_create(&thread, NULL, cp081_exit_thread_entry,
                                           &thread_context);
            if (thread_rc != 0 || pthread_join(thread, NULL) != 0 ||
                !thread_context.nested_fork_denied || thread_context.tid <= 0)
                _exit(101);
            child_report.task_ids[child_report.count++] = thread_context.tid;
            dprintf(2, "CP081_THREAD_EXITED tid=%d\n", (int)thread_context.tid);

            /* Sequential exit/reap exercises task_free after each successful
             * sched_process_fork publication. */
            for (int i = 0; i < CP081_SEQUENTIAL_EXIT_COUNT; i++) {
                pid_t child = fork();
                if (child == 0) _exit(0);
                if (child < 0 || child_report.count >= CP081_EXIT_REPORT_CAPACITY)
                    _exit(102);
                int status = 0;
                if (waitpid(child, &status, 0) != child ||
                    !WIFEXITED(status) || WEXITSTATUS(status) != 0)
                    _exit(103);
                child_report.task_ids[child_report.count++] = child;
            }
            dprintf(2, "CP081_SEQUENTIAL_EXITS_DONE\n");
        } else {
            dprintf(2, "CP100_CAPACITY_SCENARIO_NO_PRIOR_FORKS\n");
        }

        /* High fan-in creates a burst of live records before the parent
         * waits/reaps them. CP100 holds 63 children and one live sibling at
         * once, filling the exact 64-slot workload partition. */
        const int fanin_target = capacity_mode ? CP100_FANIN_EXIT_COUNT :
                                                  CP081_FANIN_EXIT_COUNT;
        pid_t fanin[CP100_FANIN_EXIT_COUNT];
        int fanin_count = 0;
        if (capacity_mode) child_report.live_start = child_report.count;
        for (int i = 0; i < fanin_target; i++) {
            pid_t child = fork();
            if (child == 0) {
                if (capacity_mode) {
                    char token = 0;
                    close(request[0]);
                    close(report_pipe[1]);
                    if (task_gate[1] >= 0) close(task_gate[1]);
                    if (task_gate[0] < 0 ||
                        cp081_read_all(task_gate[0], &token, 1) != 0 ||
                        token != 'R')
                        _exit(104);
                    close(task_gate[0]);
                }
                _exit(0);
            }
            if (child < 0) _exit(105);
            if (capacity_mode) {
                if (child_report.count >= CP081_EXIT_REPORT_CAPACITY)
                    _exit(106);
                child_report.task_ids[child_report.count++] = child;
            }
            fanin[fanin_count++] = child;
        }

        pid_t live = -1;
        if (capacity_mode) {
            live = fork();
            if (live == 0) {
                close(request[0]);
                close(report_pipe[1]);
                if (task_gate[0] >= 0) close(task_gate[0]);
                if (task_gate[1] >= 0) close(task_gate[1]);
                for (;;) pause();
            }
            if (live < 0) _exit(106);
            child_report.active_pid = live;
            child_report.live_count = fanin_count;
            /* Every fan-in child inherited the read end; the supervisor
             * itself must not keep a reader alive while the owner releases. */
            if (task_gate[0] >= 0) {
                close(task_gate[0]);
                task_gate[0] = -1;
            }
            if (child_report.count != CP100_FANIN_EXIT_COUNT ||
                cp081_write_all(report_pipe[1], &child_report,
                                sizeof child_report) != 0)
                _exit(107);
            dprintf(2, "CP100_ALL_64_WORKLOADS_HELD live=%d fanin=%d exited_before=%d\n",
                    fanin_count + 1, fanin_count, child_report.live_start);
            char release_command = 0;
            if (cp081_read_all(request[0], &release_command, 1) != 0 ||
                release_command != 'r')
                _exit(108);
            char release_tokens[CP100_FANIN_EXIT_COUNT];
            memset(release_tokens, 'R', sizeof release_tokens);
            if (task_gate[1] < 0 ||
                cp081_write_all(task_gate[1], release_tokens,
                                sizeof release_tokens) != 0)
                _exit(109);
            close(task_gate[1]);
            task_gate[1] = -1;
        }

        for (int i = 0; i < fanin_count; i++) {
            int status = 0;
            if (waitpid(fanin[i], &status, 0) != fanin[i] ||
                !WIFEXITED(status) || WEXITSTATUS(status) != 0)
                _exit(110);
            if (!capacity_mode) {
                if (child_report.count >= CP081_EXIT_REPORT_CAPACITY)
                    _exit(111);
                child_report.task_ids[child_report.count++] = fanin[i];
            }
        }
        dprintf(2, "CP081_FANIN_EXITS_DONE count=%d\n", fanin_count);

        if (!capacity_mode) {
            live = fork();
            if (live == 0) {
                for (;;) pause();
            }
            if (live < 0) _exit(111);
            child_report.active_pid = live;
            child_report.live_start = 0;
            child_report.live_count = 0;
            if (child_report.count != CP081_BASE_EXIT_REPORT_CAPACITY ||
                cp081_write_all(report_pipe[1], &child_report,
                                sizeof child_report) != 0)
                _exit(112);
        } else {
            if (cp081_write_all(report_pipe[1], "D", 1) != 0)
                _exit(113);
        }
        dprintf(2, "CP081_CHILD_REPORT_SENT count=%d\n", child_report.count);
        for (;;) pause();
    }

    /* The capacity test's children inherited their own gate readers from the
     * first supervisor; the owner must not keep an extra reader open. */
    if (capacity_mode) {
        if (task_gate[0] >= 0) {
            close(task_gate[0]);
            task_gate[0] = -1;
        }
        if (task_gate[1] >= 0) {
            close(task_gate[1]);
            task_gate[1] = -1;
        }
    }

    /* A second independently enrolled supervisor stays idle. The reaper must
     * retire both supervisor slots without confusing their PID/start_time
     * identity entries or touching Guardian state. */
    supervisor2 = fork();
    if (supervisor2 < 0) {
        perror("CP082 fork second supervisor");
        goto done;
    }
    if (supervisor2 == 0) {
        close(request[0]); close(request[1]);
        close(report_pipe[0]); close(report_pipe[1]);
        if (task_gate[1] >= 0) close(task_gate[1]);
        close(guardian_ready[0]); close(guardian_ready[1]);
        close(guardian_stop[0]); close(guardian_stop[1]);
        for (;;) pause();
    }

    close(request[0]); request[0] = -1;
    close(report_pipe[1]); report_pipe[1] = -1;
    supervisor_pidfd = (int)syscall(SYS_pidfd_open, supervisor, 0);
    if (supervisor_pidfd < 0 || arcum_seal_add_pidfd(supervisor_pidfd) != 0) {
        perror("CP081 supervisor enrollment");
        goto done;
    }
    close(supervisor_pidfd);
    supervisor_pidfd = -1;
    supervisor2_pidfd = (int)syscall(SYS_pidfd_open, supervisor2, 0);
    if (supervisor2_pidfd < 0 ||
        arcum_seal_add_pidfd(supervisor2_pidfd) != 0) {
        perror("CP082 second supervisor enrollment");
        goto done;
    }
    close(supervisor2_pidfd);
    supervisor2_pidfd = -1;

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        perror("CP081 clock");
        goto done;
    }
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    const uint64_t expiry_ns = now_ns + UINT64_C(60000000000);
    const uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                             (uint32_t)supervisor;
    const uint64_t subject2 = ((uint64_t)(uint32_t)supervisor2 << 32) |
                              (uint32_t)supervisor2;
    uint8_t proof[32];
    memset(proof, 0x81, sizeof proof);
    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0 ||
        arcum_seal_authorize_supervisor(subject2, 1, expiry_ns, proof) != 0) {
        explicit_bzero(proof, sizeof proof);
        perror("CP081 supervisor authorization");
        goto done;
    }
    explicit_bzero(proof, sizeof proof);

    if (capacity_mode == 2 || capacity_mode == 3) {
        if (guardian_launch(&primary, &primary_socket, &primary_identity) != 0 ||
            guardian_launch(&standby, &standby_socket, &standby_identity) != 0) {
            perror("CP101 launch primary/standby Guardian pair");
            goto done;
        }
        primary_pidfd = (int)syscall(SYS_pidfd_open, primary, 0);
        standby_pidfd = (int)syscall(SYS_pidfd_open, standby, 0);
        if (primary_pidfd < 0 || standby_pidfd < 0 ||
            arcum_seal_register_guardian_pidfd_slot(primary_pidfd,
                                                     primary_identity, 1) != 0 ||
            arcum_seal_register_guardian_pidfd_slot(standby_pidfd,
                                                     standby_identity, 2) != 0 ||
            socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
                       peer_control) != 0) {
            perror("CP101 register Guardian pair / completion channel");
            goto done;
        }
        owner_pidfd = arcum_seal_guardian_export_owner_pidfd();
        if (owner_pidfd < 0 || arcum_seal_guardian_export_fds(exported) != 0) {
            perror("CP101 export Guardian descriptors");
            goto done;
        }
        struct guardian_wire_message handoff = {
            .magic = GUARDIAN_WIRE_MAGIC,
            .generation = 1,
            .lease_expires_ns = expiry_ns,
        };
        int primary_fds[8] = {
            owner_pidfd, exported[0], exported[1], exported[2], exported[3],
            exported[4], standby_pidfd, peer_control[0]
        };
        int standby_fds[8] = {
            owner_pidfd, exported[0], exported[1], exported[2], exported[3],
            exported[4], primary_pidfd, peer_control[1]
        };
        if (guardian_send_fds(primary_socket, &handoff, primary_fds, 8) != 0 ||
            guardian_send_fds(standby_socket, &handoff, standby_fds, 8) != 0) {
            perror("CP101 Guardian descriptor handoff");
            goto done;
        }
        for (size_t i = 0; i < 5; i++) {
            close(exported[i]);
            exported[i] = -1;
        }
        close(owner_pidfd); owner_pidfd = -1;
        close(primary_pidfd); primary_pidfd = -1;
        close(standby_pidfd); standby_pidfd = -1;
        close(peer_control[0]); peer_control[0] = -1;
        close(peer_control[1]); peer_control[1] = -1;
        char guardian_ack = 0;
        ssize_t ack_bytes;
        do { ack_bytes = recv(primary_socket, &guardian_ack, 1, 0); }
        while (ack_bytes < 0 && errno == EINTR);
        if (ack_bytes != 1 || guardian_ack != 'A') {
            fprintf(stderr, "FAIL CP101 primary Guardian attach acknowledgement\n");
            goto done;
        }
        do { ack_bytes = recv(standby_socket, &guardian_ack, 1, 0); }
        while (ack_bytes < 0 && errno == EINTR);
        if (ack_bytes != 1 || guardian_ack != 'A') {
            fprintf(stderr, "FAIL CP101 standby Guardian attach acknowledgement\n");
            goto done;
        }
        if (capacity_mode == 3) {
            /* CP102 must seed the BPF progress test hold before ARM freezes
             * userspace map mutation. All 63 child workloads and the live
             * sibling are created first while their inventory is observable. */
            if (cp081_write_all(request[1], "x", 1) != 0 ||
                cp081_read_all(report_pipe[0], &report, sizeof report) != 0 ||
                report.count != CP100_FANIN_EXIT_COUNT ||
                report.active_pid <= 0 || report.live_start != 0 ||
                report.live_count != CP100_FANIN_EXIT_COUNT) {
                fprintf(stderr, "FAIL CP102 pre-ARM full workload report errno=%d\n", errno);
                goto done;
            }
            active_pid = report.active_pid;
            uint32_t target_slot = UINT32_MAX;
            uint32_t initial_progress = UINT32_MAX;
            if (arcum_seal_test_find_inventory_slot(
                    (uint32_t)report.task_ids[0], &target_slot) != 0 ||
                target_slot >= 64 ||
                arcum_seal_test_get_reaper_progress(target_slot,
                                                       &initial_progress) != 0 ||
                initial_progress != CP067_REAP_PROGRESS_UNTOUCHED ||
                arcum_seal_test_set_reaper_progress(
                    target_slot, CP073_REAP_PROGRESS_INFLIGHT_HOLD) != 0) {
                fprintf(stderr,
                        "FAIL CP102 could not seed exact first child slot pid=%d slot=%u progress=%u errno=%d\n",
                        (int)report.task_ids[0], target_slot,
                        initial_progress, errno);
                goto done;
            }
            workload_report_ready = 1;
            printf("PASS CP102 pre-ARM full-capacity workload set created; signal-acceptance hold seeded slot=%u pid=%d\n",
                   target_slot, (int)report.task_ids[0]);
        }
        /* The disposable owner retains read-only BPF inventory inspection for
         * assertions. Each real Guardian worker independently installs the
         * production dangerous-syscall blindfold before announcing READY. */
        if (arcum_seal_arm() != 0) {
            perror("CP101 ARM with both Guardian slots attached");
            goto done;
        }
        char standby_mode = 'S';
        char primary_mode = capacity_mode == 3 ? 'I' : 'C';
        if (send(standby_socket, &standby_mode, 1, MSG_NOSIGNAL) != 1 ||
            (capacity_mode != 3 &&
             send(primary_socket, &primary_mode, 1, MSG_NOSIGNAL) != 1)) {
            perror("CP101/CP102 start Guardian standby/reaper modes");
            goto done;
        }
        puts("PASS CP101 real primary and standby Guardian processes attached before ARM");
    } else {
        guardian = fork();
        if (guardian < 0) {
            perror("CP081 Guardian fork");
            goto done;
        }
        if (guardian == 0) {
            if (task_gate[1] >= 0) close(task_gate[1]);
            close(guardian_ready[0]);
            close(guardian_stop[1]);
            if (arcum_seal_guardian_prepare() != 0 ||
                cp081_write_all(guardian_ready[1], "R", 1) != 0)
                _exit(108);
            char stop = 0;
            if (cp081_read_all(guardian_stop[0], &stop, 1) != 0 || stop != 'G')
                _exit(109);
            _exit(0);
        }
        close(guardian_ready[1]); guardian_ready[1] = -1;
        close(guardian_stop[0]); guardian_stop[0] = -1;
        char guardian_ack = 0;
        if (cp081_read_all(guardian_ready[0], &guardian_ack, 1) != 0 ||
            guardian_ack != 'R') {
            fprintf(stderr, "FAIL CP081 Guardian failed its pre-ARM blindfold\n");
            goto done;
        }
        uint64_t guardian_identity = ((uint64_t)(uint32_t)guardian << 32) |
                                    (uint32_t)guardian;
        guardian_pidfd = (int)syscall(SYS_pidfd_open, guardian, 0);
        if (guardian_pidfd < 0 ||
            arcum_seal_register_guardian_pidfd(guardian_pidfd,
                                               guardian_identity) != 0) {
            perror("CP081 Guardian registration");
            goto done;
        }
        close(guardian_pidfd);
        guardian_pidfd = -1;
        if (arcum_seal_arm() != 0) {
            perror("CP081 ARM after Guardian enrollment");
            goto done;
        }
    }

    dprintf(2, "CP081_ARM_DONE sending workload request\n");
    const int expected_exit_count = capacity_mode ? CP100_FANIN_EXIT_COUNT :
                                                      CP081_BASE_EXIT_REPORT_CAPACITY;
    if ((!workload_report_ready && cp081_write_all(request[1], "x", 1) != 0) ||
        (!workload_report_ready &&
         cp081_read_all(report_pipe[0], &report, sizeof report) != 0) ||
        report.count != expected_exit_count || report.active_pid <= 0) {
        fprintf(stderr, "FAIL CP081 supervisor did not return complete exit report errno=%d\n",
                errno);
        goto done;
    }
    active_pid = report.active_pid;
    dprintf(2, "CP081_OWNER_REPORT_RECEIVED count=%d\n", report.count);
    uint32_t inventory_pids[128], inventory_roles[128];
    int inventory_count = 0;

    if (capacity_mode) {
        if (report.live_start != 0 ||
            report.live_count != CP100_FANIN_EXIT_COUNT ||
            report.live_start + report.live_count != report.count) {
            fprintf(stderr, "FAIL CP100 live report boundaries start=%d live=%d count=%d\n",
                    report.live_start, report.live_count, report.count);
            goto done;
        }
        int capacity_observed = 0;
        size_t live_identity_count = 0;
        for (int attempt = 0; attempt < 200 && !capacity_observed; attempt++) {
            inventory_count = arcum_seal_test_inventory_snapshot(
                inventory_pids, inventory_roles, 128);
            if (inventory_count != 128) {
                fprintf(stderr, "FAIL CP100 pre-release inventory snapshot count=%d errno=%d\n",
                        inventory_count, errno);
                goto done;
            }
            int workload_slots = 0;
            for (uint32_t slot = 0; slot < 64; slot++)
                if (inventory_roles[slot] != 0) workload_slots++;
            int exited_entries_absent = 1;
            for (int i = 0; i < report.live_start; i++) {
                for (uint32_t slot = 0; slot < 128; slot++) {
                    if (inventory_pids[slot] == (uint32_t)report.task_ids[i] &&
                        inventory_roles[slot] != 0)
                        exited_entries_absent = 0;
                }
            }
            int live_children_present = 1;
            for (int i = report.live_start; i < report.count; i++) {
                int found = 0;
                for (uint32_t slot = 0; slot < 64; slot++) {
                    if (inventory_pids[slot] == (uint32_t)report.task_ids[i] &&
                        inventory_roles[slot] != 0) {
                        found = 1;
                        break;
                    }
                }
                if (!found) live_children_present = 0;
            }
            int active_present = 0;
            for (uint32_t slot = 0; slot < 64; slot++)
                if (inventory_pids[slot] == (uint32_t)active_pid &&
                    inventory_roles[slot] != 0)
                    active_present = 1;
            live_identity_count = SIZE_MAX;
            if (workload_slots == 64 && exited_entries_absent &&
                live_children_present && active_present &&
                arcum_seal_test_inventory_identity_count(&live_identity_count) == 0 &&
                live_identity_count == 64)
                capacity_observed = 1;
            if (!capacity_observed) {
                struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
                while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
            }
        }
        if (!capacity_observed) {
            int observed_workload_slots = 0, observed_live_children = 0;
            int observed_active = 0;
            size_t observed_identities = SIZE_MAX;
            (void)arcum_seal_test_inventory_snapshot(inventory_pids,
                                                      inventory_roles, 128);
            (void)arcum_seal_test_inventory_identity_count(&observed_identities);
            for (uint32_t slot = 0; slot < 64; slot++)
                if (inventory_roles[slot] != 0) observed_workload_slots++;
            for (int i = report.live_start; i < report.count; i++)
                for (uint32_t slot = 0; slot < 64; slot++)
                    if (inventory_pids[slot] == (uint32_t)report.task_ids[i] &&
                        inventory_roles[slot] != 0) {
                        observed_live_children++;
                        break;
                    }
            for (uint32_t slot = 0; slot < 64; slot++)
                if (inventory_pids[slot] == (uint32_t)active_pid &&
                    inventory_roles[slot] != 0) observed_active = 1;
            fprintf(stderr,
                    "FAIL CP100 full occupancy details workload_slots=%d live_children=%d active=%d identity_count=%zu active_pid=%d errno=%d\n",
                    observed_workload_slots, observed_live_children,
                    observed_active, observed_identities, (int)active_pid, errno);
            goto done;
        }
        puts("PASS CP100 exact 64-slot workload inventory and identity index observed before releasing 63 held children");
        if (capacity_mode == 2) {
            char trigger = 'G';
            struct timeval recv_timeout = {.tv_sec = 20, .tv_usec = 0};
            struct guardian_test_reap_ack reap_ack;
            ssize_t ack_bytes;
            if (setsockopt(primary_socket, SOL_SOCKET, SO_RCVTIMEO,
                           &recv_timeout, sizeof recv_timeout) != 0 ||
                send(primary_socket, &trigger, 1, MSG_NOSIGNAL) != 1) {
                perror("CP101 trigger Guardian reaper at full occupancy");
                goto done;
            }
            do { ack_bytes = recv(primary_socket, &reap_ack,
                                  sizeof reap_ack, 0); }
            while (ack_bytes < 0 && errno == EINTR);
            if (ack_bytes != (ssize_t)sizeof reap_ack ||
                reap_ack.status != 0 || reap_ack.error_number != 0 ||
                reap_ack.failed != 0 || reap_ack.matched != 66 ||
                reap_ack.signaled != 66) {
                fprintf(stderr,
                        "FAIL CP101 concurrent Guardian reaper ack bytes=%zd status=%d error=%d matched=%llu signaled=%llu failed=%llu\n",
                        ack_bytes,
                        ack_bytes == (ssize_t)sizeof reap_ack ? reap_ack.status : -999,
                        ack_bytes == (ssize_t)sizeof reap_ack ? reap_ack.error_number : errno,
                        ack_bytes == (ssize_t)sizeof reap_ack ? (unsigned long long)reap_ack.matched : 0ULL,
                        ack_bytes == (ssize_t)sizeof reap_ack ? (unsigned long long)reap_ack.signaled : 0ULL,
                        ack_bytes == (ssize_t)sizeof reap_ack ? (unsigned long long)reap_ack.failed : 0ULL);
                goto done;
            }
            puts("PASS CP101 Guardian reaper completed while task_free removed live inventory entries");
            int status = 0;
            if (waitpid(primary, &status, 0) != primary ||
                !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                fprintf(stderr, "FAIL CP101 primary Guardian exit status=%d errno=%d\n", status, errno);
                goto done;
            }
            primary = -1;
            if (waitpid(standby, &status, 0) != standby ||
                !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                fprintf(stderr, "FAIL CP101 standby completion-token exit status=%d errno=%d\n", status, errno);
                goto done;
            }
            standby = -1;
            if (waitpid(supervisor, &status, 0) != supervisor ||
                !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL CP101 primary supervisor reaped status=%d errno=%d\n", status, errno);
                goto done;
            }
            supervisor = -1;
            if (waitpid(supervisor2, &status, 0) != supervisor2 ||
                !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL CP101 second supervisor reaped status=%d errno=%d\n", status, errno);
                goto done;
            }
            supervisor2 = -1;
            if (waitpid(active_pid, &status, 0) != active_pid ||
                !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL CP101 live sibling reaped status=%d errno=%d\n", status, errno);
                goto done;
            }
            active_pid = -1;
            for (int i = 0; i < report.count; i++) {
                if (waitpid(report.task_ids[i], &status, 0) != report.task_ids[i] ||
                    !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                    fprintf(stderr, "FAIL CP101 held child pid=%d status=%d errno=%d\n",
                            (int)report.task_ids[i], status, errno);
                    goto done;
                }
            }
            int all_empty = 0;
            size_t identities = SIZE_MAX;
            for (int attempt = 0; attempt < 500 && !all_empty; attempt++) {
                if (arcum_seal_test_inventory_snapshot(inventory_pids,
                                                        inventory_roles, 128) != 128 ||
                    arcum_seal_test_inventory_identity_count(&identities) != 0) {
                    perror("CP101 final concurrent task_free snapshot");
                    goto done;
                }
                all_empty = identities == 0;
                for (uint32_t slot = 0; slot < 128; slot++)
                    if (inventory_roles[slot] != 0) all_empty = 0;
                if (!all_empty) {
                    struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
                    while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
                }
            }
            if (!all_empty) {
                fprintf(stderr, "FAIL CP101 inventory not empty after concurrent revoke identities=%zu\n", identities);
                goto done;
            }
            puts("PASS CP082 sched_process_exit published exact identities for both supervisors; task_free retired both distinct reserved supervisor slots during concurrent reaper activity");
            puts("ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS");
            puts("PASS CP101 concurrent task_free/reaper removed all 64 workload entries and both supervisor identities");
            puts("ZH101_TASK_FREE_DURING_REAPER_PASS");
            close(primary_socket); primary_socket = -1;
            close(standby_socket); standby_socket = -1;
            rc = 0;
            goto done;
        }
        if (capacity_mode == 3) {
            struct timeval recv_timeout = {.tv_sec = 30, .tv_usec = 0};
            char primary_mode = 'I';
            if (send(primary_socket, &primary_mode, 1, MSG_NOSIGNAL) != 1) {
                perror("CP102 start primary after exact 64-slot confirmation");
                goto done;
            }
            char interrupted = 0;
            if (setsockopt(primary_socket, SOL_SOCKET, SO_RCVTIMEO,
                           &recv_timeout, sizeof recv_timeout) != 0) {
                perror("CP102 primary interruption timeout");
                goto done;
            }
            ssize_t interrupted_bytes;
            do { interrupted_bytes = recv(primary_socket, &interrupted, 1, 0); }
            while (interrupted_bytes < 0 && errno == EINTR);
            if (interrupted_bytes != 1 || interrupted != 'I') {
                fprintf(stderr, "FAIL CP102 primary did not stop after accepted signal bytes=%zd marker=%c errno=%d\n",
                        interrupted_bytes, interrupted, errno);
                goto done;
            }
            uint32_t target_slot = UINT32_MAX, interrupted_state = UINT32_MAX;
            if (arcum_seal_test_find_inventory_slot(
                    (uint32_t)report.task_ids[0], &target_slot) != 0 ||
                arcum_seal_test_get_reaper_progress(target_slot,
                                                       &interrupted_state) != 0 ||
                interrupted_state != CP067_REAP_PROGRESS_INFLIGHT) {
                fprintf(stderr, "FAIL CP102 primary did not leave selected child INFLIGHT slot=%u state=%u errno=%d\n",
                        target_slot, interrupted_state, errno);
                goto done;
            }
            puts("PASS CP102 primary returned after SIGKILL acceptance with selected full-capacity workload progress still INFLIGHT");
            char release_primary = 'K';
            if (send(primary_socket, &release_primary, 1, MSG_NOSIGNAL) != 1) {
                perror("CP102 authorize controlled primary self-termination");
                goto done;
            }
            int status = 0;
            if (waitpid(primary, &status, 0) != primary ||
                !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL CP102 primary did not die before standby takeover status=%d errno=%d\n",
                        status, errno);
                goto done;
            }
            primary = -1;
            if (waitpid(standby, &status, 0) != standby ||
                !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                fprintf(stderr, "FAIL CP102 standby did not complete interrupted full-capacity reaper status=%d errno=%d\n",
                        status, errno);
                goto done;
            }
            standby = -1;
            uint32_t final_progress = UINT32_MAX;
            if (arcum_seal_test_get_reaper_progress(target_slot,
                                                     &final_progress) != 0 ||
                final_progress != CP067_REAP_PROGRESS_ACCEPTED) {
                fprintf(stderr, "FAIL CP102 standby did not persist ACCEPTED for interrupted slot=%u state=%u errno=%d\n",
                        target_slot, final_progress, errno);
                goto done;
            }
            puts("PASS CP102 standby resumed interrupted full-capacity INFLIGHT slot and persisted ACCEPTED");
            if (waitpid(supervisor, &status, 0) != supervisor ||
                !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL CP102 primary supervisor not reaped status=%d errno=%d\n",
                        status, errno);
                goto done;
            }
            supervisor = -1;
            if (waitpid(supervisor2, &status, 0) != supervisor2 ||
                !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL CP102 second supervisor not reaped status=%d errno=%d\n",
                        status, errno);
                goto done;
            }
            supervisor2 = -1;
            if (waitpid(active_pid, &status, 0) != active_pid ||
                !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL CP102 active sibling not reaped status=%d errno=%d\n",
                        status, errno);
                goto done;
            }
            active_pid = -1;
            for (int i = 0; i < report.count; i++) {
                if (waitpid(report.task_ids[i], &status, 0) != report.task_ids[i] ||
                    !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                    fprintf(stderr, "FAIL CP102 child workload not reaped pid=%d status=%d errno=%d\n",
                            (int)report.task_ids[i], status, errno);
                    goto done;
                }
            }
            int all_empty = 0;
            size_t identities = SIZE_MAX;
            for (int attempt = 0; attempt < 500 && !all_empty; attempt++) {
                if (arcum_seal_test_inventory_snapshot(inventory_pids,
                                                        inventory_roles, 128) != 128 ||
                    arcum_seal_test_inventory_identity_count(&identities) != 0) {
                    perror("CP102 final inventory snapshot");
                    goto done;
                }
                all_empty = identities == 0;
                for (uint32_t slot = 0; slot < 128; slot++)
                    if (inventory_roles[slot] != 0) all_empty = 0;
                if (!all_empty) {
                    struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
                    while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
                }
            }
            if (!all_empty) {
                fprintf(stderr, "FAIL CP102 task_free did not drain final inventory identities=%zu\n",
                        identities);
                goto done;
            }
            uint64_t admission_after = UINT64_MAX;
            if (arcum_seal_test_read_admission_state(&admission_after) != 0 ||
                admission_after != 1U) {
                fprintf(stderr, "FAIL CP102 admission did not remain closed with zero in-flight tickets state=%llu errno=%d\n",
                        (unsigned long long)admission_after, errno);
                goto done;
            }
            puts("PASS CP082 sched_process_exit/task_free retired both supervisor slots after standby takeover");
            puts("ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS");
            puts("PASS CP102 standby takeover retired all 64 workload entries and both supervisor identities");
            puts("ZH102_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS");
            close(primary_socket); primary_socket = -1;
            close(standby_socket); standby_socket = -1;
            rc = 0;
            goto done;
        }
        if (cp081_write_all(request[1], "r", 1) != 0) {
            perror("CP100 release command");
            goto done;
        }
        char completed = 0;
        if (cp081_read_all(report_pipe[0], &completed, 1) != 0 || completed != 'D') {
            fprintf(stderr, "FAIL CP100 supervisor did not finish reaping released fan-in children\n");
            goto done;
        }
    }

    uint64_t admission_state = UINT64_MAX;
    dprintf(2, "CP081_CHECKING_ADMISSION_AND_INVENTORY\n");
    if (arcum_seal_test_read_admission_state(&admission_state) != 0 ||
        admission_state != 0) {
        fprintf(stderr, "FAIL CP081 completed task admissions left state=%llu errno=%d\n",
                (unsigned long long)admission_state, errno);
        goto done;
    }
    inventory_count = arcum_seal_test_inventory_snapshot(
        inventory_pids, inventory_roles, 128);
    if (inventory_count != 128) {
        fprintf(stderr, "FAIL CP081 inventory snapshot count=%d errno=%d\n",
                inventory_count, errno);
        goto done;
    }
    uint32_t active_slot = UINT32_MAX;
    for (uint32_t slot = 0; slot < 128; slot++) {
        if (inventory_pids[slot] == (uint32_t)active_pid &&
            inventory_roles[slot] != 0) {
            active_slot = slot;
            break;
        }
    }
    if (active_slot >= 64) {
        fprintf(stderr, "FAIL CP081 live workload inventory missing or outside workload partition slot=%u\\n",
                active_slot);
        goto done;
    }
    uint32_t supervisor_slot = UINT32_MAX, supervisor2_slot = UINT32_MAX;
    for (uint32_t slot = 0; slot < 128; slot++) {
        if (inventory_roles[slot] != 1U) continue;
        if (inventory_pids[slot] == (uint32_t)supervisor)
            supervisor_slot = slot;
        if (inventory_pids[slot] == (uint32_t)supervisor2)
            supervisor2_slot = slot;
    }
    if (supervisor_slot < 64 || supervisor_slot >= 128 ||
        supervisor2_slot < 64 || supervisor2_slot >= 128 ||
        supervisor_slot == supervisor2_slot) {
        fprintf(stderr, "FAIL CP082 supervisors do not occupy distinct reserved slots: first=%u second=%u\\n",
                supervisor_slot, supervisor2_slot);
        goto done;
    }
    dprintf(2, "CP082_INITIAL_SUPERVISOR_SLOTS first=%u second=%u\\n",
            supervisor_slot, supervisor2_slot);

    int pending[CP081_EXIT_REPORT_CAPACITY];
    for (int i = 0; i < report.count; i++) pending[i] = 1;
    int remaining = report.count;
    for (int attempt = 0; attempt < 20 && remaining != 0; attempt++) {
        inventory_count = arcum_seal_test_inventory_snapshot(
            inventory_pids, inventory_roles, 128);
        if (inventory_count != 128) {
            fprintf(stderr, "FAIL CP081 inventory snapshot attempt=%d count=%d errno=%d\n",
                    attempt, inventory_count, errno);
            goto done;
        }
        remaining = 0;
        for (int i = 0; i < report.count; i++) {
            int found = 0;
            for (uint32_t slot = 0; slot < 128; slot++) {
                if (inventory_pids[slot] == (uint32_t)report.task_ids[i] &&
                    inventory_roles[slot] != 0) {
                    found = 1;
                    break;
                }
            }
            pending[i] = found;
            if (found) remaining++;
        }
        if (remaining != 0) {
            struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
            while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
        }
    }
    if (remaining != 0) {
        fprintf(stderr, "FAIL CP081 task_free left %d/%d exited TID/PID inventory slots: ",
                remaining, report.count);
        for (int i = 0; i < report.count; i++)
            if (pending[i]) fprintf(stderr, "%d ", (int)report.task_ids[i]);
        fputc('\n', stderr);
        goto done;
    }
    inventory_count = arcum_seal_test_inventory_snapshot(
        inventory_pids, inventory_roles, 128);
    if (inventory_count != 128) {
        fprintf(stderr, "FAIL CP081 final inventory snapshot count=%d errno=%d\n",
                inventory_count, errno);
        goto done;
    }
    int active_still_present = 0;
    for (uint32_t slot = 0; slot < 128; slot++)
        if (inventory_pids[slot] == (uint32_t)active_pid &&
            inventory_roles[slot] != 0)
            active_still_present = 1;
    if (!active_still_present) {
        fprintf(stderr, "FAIL CP081 cleanup erased a still-live workload slot\n");
        goto done;
    }
    size_t identity_count = SIZE_MAX;
    if (arcum_seal_test_inventory_identity_count(&identity_count) != 0 ||
        identity_count != 1) {
        fprintf(stderr, "FAIL CP082 identity index after 33 exits count=%zu errno=%d\\n",
                identity_count, errno);
        goto done;
    }
    dprintf(2, "CP081_EXITED_INVENTORY_CLEARED\n");
    if (capacity_mode) {
        puts("PASS CP100 task_free retired all 63 held children after the 64-workload capacity boundary");
        puts("PASS CP100 exact 64 live workload slots drained to one live sibling without identity leaks");
        puts("ZH100_TASK_FREE_FULL_CAPACITY_PASS");
    } else {
        puts("PASS CP081 task_free retired all 33 successful-exit inventory entries: one CLONE_THREAD TID, 16 sequential children, 16 high-fan-in children");
        puts("PASS CP081 active workload inventory survived sibling task_free cleanup");
        puts("PASS CP081 admission reservations returned to zero after successful fork publication");
        puts("ZH081_TASK_FREE_INVENTORY_CLEANUP_PASS");
    }

    if (arcum_seal_revoke_group_now(1, &reap) != 0 ||
        reap.matched != 3 || reap.signaled != 3 || reap.failed != 0) {
        fprintf(stderr, "FAIL CP081 reaper after inventory retirement matched=%llu signaled=%llu failed=%llu errno=%d\n",
                (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled,
                (unsigned long long)reap.failed, errno);
        goto done;
    }
    int status = 0;
    if (waitpid(supervisor, &status, 0) != supervisor ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL CP081 supervisor was not reaped status=%d errno=%d\\n",
                status, errno);
        goto done;
    }
    if (waitpid(supervisor2, &status, 0) != supervisor2 ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL CP082 second supervisor was not reaped status=%d errno=%d\\n",
                status, errno);
        goto done;
    }
    if (waitpid(active_pid, &status, 0) != active_pid ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL CP081 live workload was not adopted/reaped status=%d errno=%d\\n",
                status, errno);
        goto done;
    }

    /* waitpid can complete before final task_struct release. Wait for the
     * supervisor exit hook to publish its exact identity and task_free to
     * retire both the supervisor and the active workload inventory entries. */
    int supervisor_slot_remaining = 1, supervisor2_slot_remaining = 1;
    int workload_slot_remaining = 1;
    for (int attempt = 0; attempt < 500 &&
         (supervisor_slot_remaining || supervisor2_slot_remaining ||
          workload_slot_remaining); attempt++) {
        inventory_count = arcum_seal_test_inventory_snapshot(
            inventory_pids, inventory_roles, 128);
        if (inventory_count != 128) {
            fprintf(stderr, "FAIL CP082 post-exit inventory snapshot count=%d errno=%d\\n",
                    inventory_count, errno);
            goto done;
        }
        supervisor_slot_remaining = 0;
        supervisor2_slot_remaining = 0;
        workload_slot_remaining = 0;
        for (uint32_t slot = 0; slot < 128; slot++) {
            if (inventory_pids[slot] == (uint32_t)supervisor &&
                inventory_roles[slot] != 0)
                supervisor_slot_remaining = 1;
            if (inventory_pids[slot] == (uint32_t)supervisor2 &&
                inventory_roles[slot] != 0)
                supervisor2_slot_remaining = 1;
            if (inventory_pids[slot] == (uint32_t)active_pid &&
                inventory_roles[slot] != 0)
                workload_slot_remaining = 1;
        }
        if (supervisor_slot_remaining || supervisor2_slot_remaining ||
            workload_slot_remaining) {
            struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
            while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
        }
    }
    if (supervisor_slot_remaining || supervisor2_slot_remaining ||
        workload_slot_remaining) {
        fprintf(stderr, "FAIL CP082 final task_free did not retire supervisors=%d/%d workload=%d identity entries\\n",
                supervisor_slot_remaining, supervisor2_slot_remaining,
                workload_slot_remaining);
        goto done;
    }
    identity_count = SIZE_MAX;
    if (arcum_seal_test_inventory_identity_count(&identity_count) != 0 ||
        identity_count != 0) {
        fprintf(stderr, "FAIL CP082 identity index retained %zu stale entries after all task_free hooks errno=%d\\n",
                identity_count, errno);
        goto done;
    }
    puts("PASS CP082 sched_process_exit published exact identities for both supervisors; task_free retired both distinct reserved supervisor slots");
    puts("ZH082_SUPERVISOR_TASK_FREE_RETIRE_PASS");
    supervisor = -1;
    supervisor2 = -1;
    active_pid = -1;
    if (cp081_write_all(guardian_stop[1], "G", 1) != 0 ||
        waitpid(guardian, &status, 0) != guardian ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL CP081 Guardian did not exit cleanly status=%d errno=%d\n",
                status, errno);
        goto done;
    }
    guardian = -1;
    puts("PASS CP081 bounded group reaper still found and reaped both supervisors and the live workload after task_free stress");
    rc = 0;

done:
    if (supervisor > 0) {
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
    }
    if (supervisor2 > 0) {
        (void)kill(supervisor2, SIGKILL);
        (void)waitpid(supervisor2, NULL, 0);
    }
    if (active_pid > 0) {
        (void)kill(active_pid, SIGKILL);
        (void)waitpid(active_pid, NULL, 0);
    }
    if (guardian > 0) {
        if (guardian_stop[1] >= 0)
            (void)cp081_write_all(guardian_stop[1], "G", 1);
        (void)waitpid(guardian, NULL, 0);
    }
    if (primary > 0) { (void)kill(primary, SIGKILL); (void)waitpid(primary, NULL, 0); }
    if (standby > 0) { (void)kill(standby, SIGKILL); (void)waitpid(standby, NULL, 0); }
    if (primary_socket >= 0) close(primary_socket);
    if (standby_socket >= 0) close(standby_socket);
    if (primary_pidfd >= 0) close(primary_pidfd);
    if (standby_pidfd >= 0) close(standby_pidfd);
    if (owner_pidfd >= 0) close(owner_pidfd);
    for (size_t i = 0; i < 5; i++) if (exported[i] >= 0) close(exported[i]);
    for (size_t i = 0; i < 2; i++) if (peer_control[i] >= 0) close(peer_control[i]);
    if (supervisor_pidfd >= 0) close(supervisor_pidfd);
    if (supervisor2_pidfd >= 0) close(supervisor2_pidfd);
    if (guardian_pidfd >= 0) close(guardian_pidfd);
    if (request[0] >= 0) close(request[0]);
    if (request[1] >= 0) close(request[1]);
    if (report_pipe[0] >= 0) close(report_pipe[0]);
    if (report_pipe[1] >= 0) close(report_pipe[1]);
    if (guardian_ready[0] >= 0) close(guardian_ready[0]);
    if (guardian_ready[1] >= 0) close(guardian_ready[1]);
    if (guardian_stop[0] >= 0) close(guardian_stop[0]);
    if (guardian_stop[1] >= 0) close(guardian_stop[1]);
    if (task_gate[0] >= 0) close(task_gate[0]);
    if (task_gate[1] >= 0) close(task_gate[1]);
    return rc;
}

static volatile sig_atomic_t held_fork_release_state;
static int held_fork_release_uffd = -1;
static void *held_fork_release_page;
static size_t held_fork_release_page_size;
static unsigned char held_fork_copy_page[65536] __attribute__((aligned(4096)));

static void held_fork_release_signal(int signal_number) {
    (void)signal_number;
    if (held_fork_release_state != 0 || held_fork_release_uffd < 0 ||
        !held_fork_release_page || held_fork_release_page_size == 0)
        return;
    uint64_t state = 0;
    if (arcum_seal_test_read_admission_state(&state) != 0 ||
        (state & 1U) == 0 || (state >> 1) == 0)
        return; /* Do not release before the revoke pass closes admission. */
    struct uffdio_copy copy;
    memset(&copy, 0, sizeof copy);
    copy.dst = (uint64_t)(uintptr_t)held_fork_release_page;
    copy.src = (uint64_t)(uintptr_t)held_fork_copy_page;
    copy.len = held_fork_release_page_size;
    long rc = syscall(SYS_ioctl, held_fork_release_uffd, UFFDIO_COPY, &copy);
    held_fork_release_state =
        rc == 0 && copy.copy == (int64_t)held_fork_release_page_size ? 1 : -1;
}


static int send_one_fd(int socket_fd, int fd) {
    char byte = 'U';
    struct iovec iov = {.iov_base = &byte, .iov_len = 1};
    char control[CMSG_SPACE(sizeof(int))];
    memset(control, 0, sizeof control);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg) { errno = EPROTO; return -1; }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof fd);
    msg.msg_controllen = sizeof control;
    ssize_t sent;
    do { sent = sendmsg(socket_fd, &msg, 0); } while (sent < 0 && errno == EINTR);
    return sent == 1 ? 0 : -1;
}

static int receive_one_fd(int socket_fd) {
    char byte = 0;
    struct iovec iov = {.iov_base = &byte, .iov_len = 1};
    char control[CMSG_SPACE(sizeof(int))];
    memset(control, 0, sizeof control);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    ssize_t got;
    do { got = recvmsg(socket_fd, &msg, MSG_CMSG_CLOEXEC); }
    while (got < 0 && errno == EINTR);
    if (got != 1 || byte != 'U' || (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) {
        if (got >= 0) errno = EPROTO;
        return -1;
    }
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET ||
        cmsg->cmsg_type != SCM_RIGHTS || cmsg->cmsg_len != CMSG_LEN(sizeof(int))) {
        errno = EPROTO;
        return -1;
    }
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof fd);
    return fd;
}

static int read_uffd_event(int fd, struct uffd_msg *message, int timeout_ms) {
    struct pollfd item = {.fd = fd, .events = POLLIN};
    int ready;
    do { ready = poll(&item, 1, timeout_ms); } while (ready < 0 && errno == EINTR);
    if (ready != 1 || !(item.revents & POLLIN)) {
        if (ready == 0) errno = ETIMEDOUT;
        else if (ready > 0) errno = EIO;
        return -1;
    }
    ssize_t got;
    do { got = read(fd, message, sizeof *message); }
    while (got < 0 && errno == EINTR);
    if (got != (ssize_t)sizeof *message) {
        if (got >= 0) errno = EPROTO;
        return -1;
    }
    return 0;
}

/* A real fork is deliberately held inside the sleepable task_alloc hook by
 * userfaultfd. The owner closes admission while the reservation is live, then
 * a signal handler resolves the page fault only after observing CLOSED=1. */
static int supervisor_lease_held_fork_guest_test(void) {
    int request[2] = {-1, -1}, child_pid_pipe[2] = {-1, -1};
    int uffd_sock[2] = {-1, -1};
    int uffd = -1, child_uffd = -1, pidfd = -1;
    pid_t supervisor = -1;
    void *page = MAP_FAILED;
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    struct sigaction action, old_action;
    struct itimerval timer, old_timer, stopped_timer;
    int have_old_action = 0, have_old_timer = 0, child_reaped = 0;
    struct arcum_seal_reap_result reap;
    int rc = 1;

    if (page_size == 0 || page_size > sizeof held_fork_copy_page) {
        fprintf(stderr, "FAIL held-fork unsupported page size=%zu\\n", page_size);
        return 1;
    }
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("held-fork child subreaper");
        return 1;
    }
    /* Create the missing-page mapping before fork, but create/register the
     * userfaultfd in the supervisor child. The child passes that descriptor
     * back over SCM_RIGHTS; this avoids UFFD_EVENT_FORK in the setup fork. */
    page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        perror("held-fork mmap");
        goto done;
    }
    memset(held_fork_copy_page, 0, page_size);
    if (arcum_seal_test_prepare_held_fork((uint64_t)(uintptr_t)page) != 0 ||
        arcum_seal_init() != 0) {
        perror("held-fork seal init/test gate");
        goto done;
    }
    dprintf(2, "ZH058 stage=seal-init-complete\n");
    dprintf(2, "ZH058 stage=before-pipes\n");
    if (pipe(request) != 0 || pipe(child_pid_pipe) != 0 ||
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, uffd_sock) != 0) {
        perror("held-fork pipes/socketpair");
        goto done;
    }
    dprintf(2, "ZH058 stage=pipes-complete\n");
    dprintf(2, "ZH058 stage=before-supervisor-fork\n");
    supervisor = fork();
    if (supervisor < 0) {
        perror("held-fork supervisor fork");
        goto done;
    }
    dprintf(2, "ZH058 stage=supervisor-fork pid=%ld\n", (long)supervisor);
    if (supervisor == 0) {
        dprintf(2, "ZH058 stage=supervisor-child-entered\n");
        close(request[1]);
        close(child_pid_pipe[0]);
        close(uffd_sock[0]);
        int local_uffd = (int)syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
        if (local_uffd < 0) _exit(93);
        struct uffdio_api api = {.api = UFFD_API, .features = 0};
        if (ioctl(local_uffd, UFFDIO_API, &api) != 0) _exit(94);
        struct uffdio_register registration;
        memset(&registration, 0, sizeof registration);
        registration.range.start = (uint64_t)(uintptr_t)page;
        registration.range.len = page_size;
        registration.mode = UFFDIO_REGISTER_MODE_MISSING;
        if (ioctl(local_uffd, UFFDIO_REGISTER, &registration) != 0) _exit(95);
        if (send_one_fd(uffd_sock[1], local_uffd) != 0) _exit(96);
        close(local_uffd);
        close(uffd_sock[1]);
        char command = 0;
        ssize_t got;
        do { got = read(request[0], &command, 1); } while (got < 0 && errno == EINTR);
        if (got != 1 || command != 'h') _exit(90);
        pid_t child = fork(); /* task_alloc must fault after its CAS reservation */
        if (child < 0) _exit(91);
        if (child == 0) {
            signal(SIGTERM, SIG_IGN);
            for (;;) pause();
        }
        if (write(child_pid_pipe[1], &child, sizeof child) != (ssize_t)sizeof child)
            _exit(92);
        for (;;) pause();
    }
    close(request[0]); request[0] = -1;
    close(child_pid_pipe[1]); child_pid_pipe[1] = -1;
    close(uffd_sock[1]); uffd_sock[1] = -1;
    child_uffd = receive_one_fd(uffd_sock[0]);
    if (child_uffd < 0) {
        perror("held-fork receive child userfaultfd");
        goto done;
    }
    close(uffd_sock[0]); uffd_sock[0] = -1;
    dprintf(2, "ZH058 stage=supervisor-uffd-ready child_uffd=%d\n", child_uffd);

    struct uffd_msg message;
    pidfd = (int)syscall(SYS_pidfd_open, supervisor, 0);
    if (pidfd < 0 || arcum_seal_add_pidfd(pidfd) != 0) {
        perror("held-fork supervisor enrollment");
        goto done;
    }
    close(pidfd); pidfd = -1;
    dprintf(2, "ZH058 stage=supervisor-enrolled\n");

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 ||
        now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        perror("held-fork clock");
        goto done;
    }
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    const uint64_t ttl_ns = UINT64_C(2000000000);
    if (now_ns > UINT64_MAX - ttl_ns) {
        errno = EOVERFLOW;
        perror("held-fork deadline");
        goto done;
    }
    const uint64_t expiry_ns = now_ns + ttl_ns;
    const uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                             (uint32_t)supervisor;
    uint8_t proof[32];
    memset(proof, 0xa7, sizeof proof);
    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0 ||
        arcum_seal_arm() != 0) {
        explicit_bzero(proof, sizeof proof);
        perror("held-fork authorize/arm");
        goto done;
    }
    explicit_bzero(proof, sizeof proof);
    dprintf(2, "ZH058 stage=armed expiry=%llu\n", (unsigned long long)expiry_ns);
    if (write(request[1], "h", 1) != 1) {
        perror("held-fork trigger");
        goto done;
    }

    if (read_uffd_event(child_uffd, &message, 5000) != 0 ||
        message.event != UFFD_EVENT_PAGEFAULT ||
        (message.arg.pagefault.address & ~((uint64_t)page_size - 1U)) !=
            (uint64_t)(uintptr_t)page) {
        fprintf(stderr, "FAIL held-fork missing-page event not observed event=%u errno=%d\\n",
                message.event, errno);
        goto done;
    }
    dprintf(2, "ZH058 stage=pagefault-event address=%llx\n",
            (unsigned long long)message.arg.pagefault.address);
    uint64_t admission = 0;
    if (arcum_seal_test_read_admission_state(&admission) != 0 ||
        (admission & 1U) != 0 || (admission >> 1) != 1) {
        fprintf(stderr, "FAIL held-fork did not hold exactly one open admission state=%llu errno=%d\\n",
                (unsigned long long)admission, errno);
        goto done;
    }
    puts("PASS real task_alloc held after reservation: closed=0 in_flight=1");

    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            perror("held-fork expiry wait clock");
            goto done;
        }
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                           (uint64_t)now.tv_nsec;
        if (current >= expiry_ns + UINT64_C(50000000)) break;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }

    memset(&action, 0, sizeof action);
    action.sa_handler = held_fork_release_signal;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGALRM, &action, &old_action) != 0) {
        perror("held-fork sigaction");
        goto done;
    }
    have_old_action = 1;
    held_fork_release_state = 0;
    held_fork_release_uffd = child_uffd;
    dprintf(2, "ZH058 stage=expired-inflight admission=%llu\n", (unsigned long long)admission);
    held_fork_release_page = page;
    held_fork_release_page_size = page_size;
    memset(&timer, 0, sizeof timer);
    timer.it_value.tv_usec = 10000;
    timer.it_interval.tv_usec = 10000; /* retry until the revoke pass closes */
    if (setitimer(ITIMER_REAL, &timer, &old_timer) != 0) {
        perror("held-fork setitimer");
        goto done;
    }
    have_old_timer = 1;
    dprintf(2, "ZH058 stage=reaper-start\n");
    if (arcum_seal_reap_expired_group(1, expiry_ns, &reap) != 0) {
        perror("held-fork reaper");
        goto done;
    }
    memset(&stopped_timer, 0, sizeof stopped_timer);
    (void)setitimer(ITIMER_REAL, &stopped_timer, NULL);
    dprintf(2, "ZH058 stage=reaper-return release=%d matched=%llu\n",
            (int)held_fork_release_state, (unsigned long long)reap.matched);
    if (held_fork_release_state != 1 || reap.matched != 2 ||
        reap.signaled != 2 || reap.failed != 0) {
        fprintf(stderr,
                "FAIL held-fork drain/reap release=%d matched=%llu signaled=%llu failed=%llu errno=%d\\n",
                (int)held_fork_release_state, (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled, (unsigned long long)reap.failed, errno);
        goto done;
    }
    if (arcum_seal_test_read_admission_state(&admission) != 0 ||
        (admission & 1U) == 0 || (admission >> 1) != 0) {
        fprintf(stderr, "FAIL held-fork did not finish CLOSED with zero in-flight state=%llu\\n",
                (unsigned long long)admission);
        goto done;
    }
    int status = 0;
    if (waitpid(supervisor, &status, 0) != supervisor ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL held-fork supervisor not reaped status=%d errno=%d\\n", status, errno);
        goto done;
    }
    supervisor = -1;
    child_reaped = 0;
    for (;;) {
        pid_t child = waitpid(-1, &status, 0);
        if (child > 0) {
            if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL held-fork descendant status=%d\\n", status);
                goto done;
            }
            child_reaped++;
            continue;
        }
        if (child < 0 && errno == EINTR) continue;
        if (child < 0 && errno == ECHILD) break;
        perror("held-fork descendant waitpid");
        goto done;
    }
    if (child_reaped != 1) {
        fprintf(stderr, "FAIL held-fork expected one adopted child, reaped=%d\\n", child_reaped);
        goto done;
    }
    puts("PASS revoke closed admission while fork was held; drain waited for publication; kill pass found and reaped child");
    puts("ZH056_ADMISSION_DRAIN_PASS");
    puts("ZH058_HELD_FORK_RACE_PASS");
    rc = 0;

done:
    if (have_old_timer) {
        memset(&stopped_timer, 0, sizeof stopped_timer);
        (void)setitimer(ITIMER_REAL, &stopped_timer, NULL);
        (void)setitimer(ITIMER_REAL, &old_timer, NULL);
    }
    if (have_old_action) (void)sigaction(SIGALRM, &old_action, NULL);
    held_fork_release_uffd = -1;
    held_fork_release_page = NULL;
    held_fork_release_page_size = 0;
    if (supervisor > 0) {
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
    }
    if (pidfd >= 0) close(pidfd);
    if (child_uffd >= 0) close(child_uffd);
    if (uffd >= 0) close(uffd);
    if (uffd_sock[0] >= 0) close(uffd_sock[0]);
    if (uffd_sock[1] >= 0) close(uffd_sock[1]);
    if (request[0] >= 0) close(request[0]);
    if (request[1] >= 0) close(request[1]);
    if (child_pid_pipe[0] >= 0) close(child_pid_pipe[0]);
    if (child_pid_pipe[1] >= 0) close(child_pid_pipe[1]);
    if (page != MAP_FAILED) (void)munmap(page, page_size);
    return rc;
}


/* Exercise the injected copy-failure rollback. The helper gets an invalid user
 * address only in this disposable test. The fork must fail, the pending key
 * must be deleted, and the admission word must remain at open/count-zero; a
 * later task_free callback must therefore be unable to double-release it. */
static int supervisor_lease_failed_fork_rollback_guest_test(void) {
    struct fork_outcome { int result; int error; };
    int request[2] = {-1, -1}, outcome[2] = {-1, -1};
    int pidfd = -1;
    pid_t supervisor = -1;
    int rc = 1;
    struct arcum_seal_reap_result reap;
    memset(&reap, 0, sizeof reap);
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("failed-fork subreaper");
        return 1;
    }
    if (arcum_seal_test_prepare_held_fork(UINT64_MAX) != 0 ||
        arcum_seal_init() != 0) {
        perror("failed-fork test gate/seal init");
        return 1;
    }
    if (pipe(request) != 0 || pipe(outcome) != 0) {
        perror("failed-fork pipes");
        return 1;
    }
    supervisor = fork();
    if (supervisor < 0) {
        perror("failed-fork supervisor");
        goto done;
    }
    if (supervisor == 0) {
        close(request[1]);
        close(outcome[0]);
        char command = 0;
        ssize_t got;
        do { got = read(request[0], &command, 1); }
        while (got < 0 && errno == EINTR);
        if (got != 1 || command != 'f') _exit(100);
        errno = 0;
        pid_t child = fork();
        struct fork_outcome result = {
            .result = child < 0 ? -1 : 0,
            .error = child < 0 ? errno : 0,
        };
        if (write(outcome[1], &result, sizeof result) != (ssize_t)sizeof result)
            _exit(101);
        if (child == 0) {
            for (;;) pause();
        }
        for (;;) pause();
    }
    close(request[0]); request[0] = -1;
    close(outcome[1]); outcome[1] = -1;
    pidfd = (int)syscall(SYS_pidfd_open, supervisor, 0);
    if (pidfd < 0 || arcum_seal_add_pidfd(pidfd) != 0) {
        perror("failed-fork supervisor enrollment");
        goto done;
    }
    close(pidfd); pidfd = -1;

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 ||
        now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        perror("failed-fork clock");
        goto done;
    }
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    const uint64_t ttl_ns = UINT64_C(1500000000);
    if (now_ns > UINT64_MAX - ttl_ns) {
        errno = EOVERFLOW;
        perror("failed-fork deadline");
        goto done;
    }
    const uint64_t expiry_ns = now_ns + ttl_ns;
    const uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                             (uint32_t)supervisor;
    uint8_t proof[32];
    memset(proof, 0x5c, sizeof proof);
    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0 ||
        arcum_seal_arm() != 0) {
        explicit_bzero(proof, sizeof proof);
        perror("failed-fork authorize/arm");
        goto done;
    }
    explicit_bzero(proof, sizeof proof);
    if (write(request[1], "f", 1) != 1) {
        perror("failed-fork trigger");
        goto done;
    }
    struct fork_outcome observed = {0, 0};
    ssize_t got;
    do { got = read(outcome[0], &observed, sizeof observed); }
    while (got < 0 && errno == EINTR);
    if (got != (ssize_t)sizeof observed || observed.result != -1 ||
        observed.error != ENOMEM) {
        fprintf(stderr, "FAIL injected copy fork result=%d errno=%d bytes=%zd\\n",
                observed.result, observed.error, got);
        goto done;
    }
    uint64_t admission = 0;
    if (arcum_seal_test_read_admission_state(&admission) != 0 ||
        admission != 0) {
        fprintf(stderr, "FAIL failed-fork rollback left admission state=%llu errno=%d\\n",
                (unsigned long long)admission, errno);
        goto done;
    }
    puts("PASS injected copy failure removed pending key and released exactly one admission ticket");

    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            perror("failed-fork expiry clock");
            goto done;
        }
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                           (uint64_t)now.tv_nsec;
        if (current >= expiry_ns + UINT64_C(50000000)) break;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }
    if (arcum_seal_reap_expired_group(1, expiry_ns, &reap) != 0 ||
        reap.matched != 1 || reap.signaled != 1 || reap.failed != 0) {
        fprintf(stderr, "FAIL failed-fork cleanup reaper matched=%llu signaled=%llu failed=%llu errno=%d\\n",
                (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled,
                (unsigned long long)reap.failed, errno);
        goto done;
    }
    if (arcum_seal_test_read_admission_state(&admission) != 0 ||
        admission != 1) {
        fprintf(stderr, "FAIL failed-fork revoke state=%llu errno=%d\\n",
                (unsigned long long)admission, errno);
        goto done;
    }
    int status = 0;
    if (waitpid(supervisor, &status, 0) != supervisor ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL failed-fork supervisor not reaped status=%d errno=%d\\n",
                status, errno);
        goto done;
    }
    supervisor = -1;
    for (;;) {
        pid_t child = waitpid(-1, &status, 0);
        if (child > 0) {
            if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL unexpected failed-fork descendant status=%d\\n", status);
                goto done;
            }
            continue;
        }
        if (child < 0 && errno == EINTR) continue;
        if (child < 0 && errno == ECHILD) break;
        perror("failed-fork unexpected descendant waitpid");
        goto done;
    }
    puts("PASS failed-fork rollback survives expiry/revoke without a stale pending ticket");
    puts("ZH056_ADMISSION_DRAIN_PASS");
    puts("ZH058_TASK_FREE_ROLLBACK_PASS");
    rc = 0;

done:
    if (supervisor > 0) {
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
    }
    if (pidfd >= 0) close(pidfd);
    if (request[0] >= 0) close(request[0]);
    if (request[1] >= 0) close(request[1]);
    if (outcome[0] >= 0) close(outcome[0]);
    if (outcome[1] >= 0) close(outcome[1]);
    return rc;
}


static int write_ns_last_pid_for_test(pid_t last_pid) {
    char value[32];
    int fd = open("/proc/sys/kernel/ns_last_pid", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    int n = snprintf(value, sizeof value, "%d\n", (int)last_pid);
    if (n <= 0 || (size_t)n >= sizeof value) {
        close(fd);
        errno = EOVERFLOW;
        return -1;
    }
    ssize_t written;
    do { written = write(fd, value, (size_t)n); }
    while (written < 0 && errno == EINTR);
    int saved = errno;
    close(fd);
    if (written != n) {
        errno = written < 0 ? saved : EIO;
        return -1;
    }
    return 0;
}

/* Deterministic PID-reuse negative control for the bounded inventory:
 * a protected workload exits and is reaped; an untracked owner child then
 * receives the same numeric PID. The stale inventory entry must be rejected
 * by start_time before TASK_STORAGE or SIGKILL can affect the new process. */
static int supervisor_lease_pid_reuse_guest_test(void) {
    int trigger[2] = {-1, -1}, retired_pid_pipe[2] = {-1, -1};
    int foreign_ctrl[2] = {-1, -1}, foreign_ack[2] = {-1, -1};
    int pidfd = -1;
    pid_t supervisor = -1, foreign = -1;
    int rc = 1;
    struct arcum_seal_reap_result reap;
    memset(&reap, 0, sizeof reap);

    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("pid-reuse child subreaper");
        return 1;
    }
    (void)signal(SIGPIPE, SIG_IGN);

    /* Move allocation beyond the reserved low PID range so ns_last_pid can
     * deterministically rewind to the exited workload PID. These children
     * are created before sealing and are all reaped by the owner. */
    for (int i = 0; i < 260; i++) {
        pid_t warm = fork();
        if (warm < 0) {
            perror("pid-reuse PID warmup fork");
            return 1;
        }
        if (warm == 0) _exit(0);
        int status = 0;
        if (waitpid(warm, &status, 0) != warm ||
            !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "FAIL pid-reuse warmup child status=%d errno=%d\n",
                    status, errno);
            return 1;
        }
    }

    if (arcum_seal_init() != 0) {
        perror("pid-reuse arcum_seal_init");
        return 1;
    }
    if (pipe(trigger) != 0 || pipe(retired_pid_pipe) != 0 ||
        pipe(foreign_ctrl) != 0 || pipe(foreign_ack) != 0) {
        perror("pid-reuse pipes");
        return 1;
    }
    supervisor = fork();
    if (supervisor < 0) {
        perror("pid-reuse supervisor fork");
        goto done;
    }
    if (supervisor == 0) {
        close(trigger[1]);
        close(retired_pid_pipe[0]);
        char command = 0;
        ssize_t got;
        do { got = read(trigger[0], &command, 1); }
        while (got < 0 && errno == EINTR);
        if (got != 1 || command != 'f') _exit(110);
        pid_t workload = fork();
        if (workload < 0) _exit(111);
        if (workload == 0) _exit(0);
        int status = 0;
        if (waitpid(workload, &status, 0) != workload ||
            !WIFEXITED(status) || WEXITSTATUS(status) != 0)
            _exit(112);
        if (write(retired_pid_pipe[1], &workload, sizeof workload) !=
            (ssize_t)sizeof workload)
            _exit(113);
        for (;;) pause();
    }

    close(trigger[0]); trigger[0] = -1;
    close(retired_pid_pipe[1]); retired_pid_pipe[1] = -1;

    pidfd = (int)syscall(SYS_pidfd_open, supervisor, 0);
    if (pidfd < 0 || arcum_seal_add_pidfd(pidfd) != 0) {
        perror("pid-reuse supervisor enrollment");
        goto done;
    }
    close(pidfd); pidfd = -1;

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        perror("pid-reuse clock");
        goto done;
    }
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    const uint64_t ttl_ns = UINT64_C(4000000000);
    if (now_ns > UINT64_MAX - ttl_ns) {
        errno = EOVERFLOW;
        perror("pid-reuse deadline");
        goto done;
    }
    const uint64_t expiry_ns = now_ns + ttl_ns;
    const uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                             (uint32_t)supervisor;
    uint8_t proof[32];
    memset(proof, 0x93, sizeof proof);
    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0 ||
        arcum_seal_arm() != 0) {
        explicit_bzero(proof, sizeof proof);
        perror("pid-reuse authorize/arm");
        goto done;
    }
    explicit_bzero(proof, sizeof proof);

    if (write(trigger[1], "f", 1) != 1) {
        perror("pid-reuse trigger workload");
        goto done;
    }
    pid_t retired_pid = -1;
    ssize_t got;
    do { got = read(retired_pid_pipe[0], &retired_pid, sizeof retired_pid); }
    while (got < 0 && errno == EINTR);
    if (got != (ssize_t)sizeof retired_pid || retired_pid <= 300) {
        fprintf(stderr, "FAIL pid-reuse retired workload PID invalid pid=%d bytes=%zd errno=%d\n",
                (int)retired_pid, got, errno);
        goto done;
    }

    /* Rewind the PID allocator and create an untracked child from the owner.
     * It deliberately keeps the reused PID alive across the expiry reaper. */
    for (int attempt = 0; attempt < 8 && foreign != retired_pid; attempt++) {
        if (write_ns_last_pid_for_test(retired_pid - 1) != 0) {
            perror("pid-reuse write ns_last_pid");
            goto done;
        }
        foreign = fork();
        if (foreign < 0) {
            perror("pid-reuse foreign fork");
            goto done;
        }
        if (foreign == 0) {
            close(foreign_ctrl[1]);
            close(foreign_ack[0]);
            char command = 0;
            for (;;) {
                ssize_t n;
                do { n = read(foreign_ctrl[0], &command, 1); }
                while (n < 0 && errno == EINTR);
                if (n != 1) _exit(120);
                if (command == 'p') {
                    char alive = 'A';
                    if (write(foreign_ack[1], &alive, 1) != 1) _exit(121);
                } else if (command == 'q') {
                    _exit(0);
                }
            }
        }
        if (foreign != retired_pid) {
            (void)kill(foreign, SIGKILL);
            int status = 0;
            (void)waitpid(foreign, &status, 0);
            foreign = -1;
        }
    }
    if (foreign != retired_pid) {
        fprintf(stderr, "FAIL could not force workload PID reuse retired=%d foreign=%d errno=%d\n",
                (int)retired_pid, (int)foreign, errno);
        goto done;
    }
    close(foreign_ctrl[0]); foreign_ctrl[0] = -1;
    close(foreign_ack[1]); foreign_ack[1] = -1;
    char ping = 'p', pong = 0;
    if (write(foreign_ctrl[1], &ping, 1) != 1 ||
        read(foreign_ack[0], &pong, 1) != 1 || pong != 'A') {
        fprintf(stderr, "FAIL reused-PID foreign child did not answer pre-reaper heartbeat errno=%d\\n", errno);
        goto done;
    }
    puts("PASS exited protected workload PID was reused by a new untracked owner child");

    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            perror("pid-reuse expiry clock");
            goto done;
        }
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                           (uint64_t)now.tv_nsec;
        if (current >= expiry_ns + UINT64_C(50000000)) break;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }

    if (arcum_seal_reap_expired_group(1, expiry_ns, &reap) != 0 ||
        reap.matched != 1 || reap.signaled != 1 || reap.failed != 0) {
        fprintf(stderr, "FAIL pid-reuse bounded reaper matched=%llu signaled=%llu failed=%llu errno=%d\n",
                (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled,
                (unsigned long long)reap.failed, errno);
        goto done;
    }
    pong = 0;
    if (write(foreign_ctrl[1], &ping, 1) != 1 ||
        read(foreign_ack[0], &pong, 1) != 1 || pong != 'A') {
        fprintf(stderr, "FAIL bounded reaper killed or blocked the untracked process with reused PID=%d errno=%d\\n",
                (int)foreign, errno);
        goto done;
    }
    puts("PASS bounded reaper skipped reused PID because workload start_time did not match");

    int supervisor_status = 0;
    if (waitpid(supervisor, &supervisor_status, 0) != supervisor ||
        !WIFSIGNALED(supervisor_status) || WTERMSIG(supervisor_status) != SIGKILL) {
        fprintf(stderr, "FAIL pid-reuse supervisor not reaped status=%d errno=%d\\n",
                supervisor_status, errno);
        goto done;
    }
    supervisor = -1;
    char stop = 'q';
    if (write(foreign_ctrl[1], &stop, 1) != 1) {
        perror("pid-reuse stop surviving foreign child");
        goto done;
    }
    int foreign_status = 0;
    if (waitpid(foreign, &foreign_status, 0) != foreign ||
        !WIFEXITED(foreign_status) || WEXITSTATUS(foreign_status) != 0) {
        fprintf(stderr, "FAIL owner could not stop/reap surviving foreign child status=%d errno=%d\\n",
                foreign_status, errno);
        goto done;
    }
    foreign = -1;

    puts("ZH056_ADMISSION_DRAIN_PASS");
    puts("ZH060_PID_REUSE_FOREIGN_SURVIVED_PASS");
    rc = 0;

done:
    if (supervisor > 0) {
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
    }
    if (foreign > 0) {
        (void)kill(foreign, SIGKILL);
        (void)waitpid(foreign, NULL, 0);
    }
    if (pidfd >= 0) close(pidfd);
    if (trigger[0] >= 0) close(trigger[0]);
    if (trigger[1] >= 0) close(trigger[1]);
    if (retired_pid_pipe[0] >= 0) close(retired_pid_pipe[0]);
    if (retired_pid_pipe[1] >= 0) close(retired_pid_pipe[1]);
    if (foreign_ctrl[0] >= 0) close(foreign_ctrl[0]);
    if (foreign_ctrl[1] >= 0) close(foreign_ctrl[1]);
    if (foreign_ack[0] >= 0) close(foreign_ack[0]);
    if (foreign_ack[1] >= 0) close(foreign_ack[1]);
    return rc;
}


/* Fill every lifetime workload admission slot, prove the next fork is denied,
 * then revoke the group. The reaper must traverse the same fixed 128-entry
 * array and signal only the still-live supervisor; all 64 workload entries
 * are intentionally stale by the time it runs. */
static int supervisor_lease_capacity_64_guest_test(void) {
    struct capacity_result {
        int created;
        int denied_65th;
        int reaped;
    };
    int trigger[2] = {-1, -1}, result_pipe[2] = {-1, -1};
    int pidfd = -1;
    pid_t supervisor = -1;
    int rc = 1;
    struct arcum_seal_reap_result reap;
    memset(&reap, 0, sizeof reap);

    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("capacity-64 child subreaper");
        return 1;
    }
    if (arcum_seal_init() != 0) {
        perror("capacity-64 arcum_seal_init");
        return 1;
    }
    if (pipe(trigger) != 0 || pipe(result_pipe) != 0) {
        perror("capacity-64 pipes");
        return 1;
    }
    supervisor = fork();
    if (supervisor < 0) {
        perror("capacity-64 supervisor fork");
        goto done;
    }
    if (supervisor == 0) {
        close(trigger[1]);
        close(result_pipe[0]);
        char command = 0;
        ssize_t got;
        do { got = read(trigger[0], &command, 1); }
        while (got < 0 && errno == EINTR);
        if (got != 1 || command != 'c') _exit(130);

        pid_t children[64];
        int created = 0, reaped = 0, denied = 0;
        for (int i = 0; i < 64; i++) {
            pid_t child = fork();
            if (child == 0) _exit(0);
            if (child < 0) break;
            children[created++] = child;
        }

        errno = 0;
        pid_t extra = fork();
        if (extra < 0 && errno == EPERM) {
            denied = 1;
        } else if (extra == 0) {
            _exit(131);
        } else if (extra > 0) {
            (void)kill(extra, SIGKILL);
            int extra_status = 0;
            (void)waitpid(extra, &extra_status, 0);
        }

        for (int i = 0; i < created; i++) {
            int status = 0;
            if (waitpid(children[i], &status, 0) == children[i] &&
                WIFEXITED(status) && WEXITSTATUS(status) == 0)
                reaped++;
        }
        struct capacity_result result = {
            .created = created,
            .denied_65th = denied,
            .reaped = reaped,
        };
        if (write(result_pipe[1], &result, sizeof result) != (ssize_t)sizeof result)
            _exit(132);
        for (;;) pause();
    }

    close(trigger[0]); trigger[0] = -1;
    close(result_pipe[1]); result_pipe[1] = -1;
    pidfd = (int)syscall(SYS_pidfd_open, supervisor, 0);
    if (pidfd < 0 || arcum_seal_add_pidfd(pidfd) != 0) {
        perror("capacity-64 supervisor enrollment");
        goto done;
    }
    close(pidfd); pidfd = -1;

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        perror("capacity-64 clock");
        goto done;
    }
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    const uint64_t ttl_ns = UINT64_C(3000000000);
    if (now_ns > UINT64_MAX - ttl_ns) {
        errno = EOVERFLOW;
        perror("capacity-64 deadline");
        goto done;
    }
    const uint64_t expiry_ns = now_ns + ttl_ns;
    const uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                             (uint32_t)supervisor;
    uint8_t proof[32];
    memset(proof, 0xc6, sizeof proof);
    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0 ||
        arcum_seal_arm() != 0) {
        explicit_bzero(proof, sizeof proof);
        perror("capacity-64 authorize/arm");
        goto done;
    }
    explicit_bzero(proof, sizeof proof);

    if (write(trigger[1], "c", 1) != 1) {
        perror("capacity-64 trigger");
        goto done;
    }
    struct capacity_result observed = {0, 0, 0};
    ssize_t got;
    do { got = read(result_pipe[0], &observed, sizeof observed); }
    while (got < 0 && errno == EINTR);
    if (got != (ssize_t)sizeof observed ||
        observed.created != 64 || observed.denied_65th != 1 ||
        observed.reaped != 64) {
        fprintf(stderr,
                "FAIL capacity-64 created=%d denied65=%d reaped=%d bytes=%zd errno=%d\\n",
                observed.created, observed.denied_65th, observed.reaped, got, errno);
        goto done;
    }
    uint64_t admission = UINT64_MAX;
    if (arcum_seal_test_read_admission_state(&admission) != 0 || admission != 0) {
        fprintf(stderr, "FAIL capacity-64 admissions not drained state=%llu errno=%d\\n",
                (unsigned long long)admission, errno);
        goto done;
    }
    puts("PASS all 64 workload slots published/reaped; 65th fork denied with EPERM");

    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            perror("capacity-64 expiry clock");
            goto done;
        }
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                           (uint64_t)now.tv_nsec;
        if (current >= expiry_ns + UINT64_C(50000000)) break;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }

    if (arcum_seal_reap_expired_group(1, expiry_ns, &reap) != 0 ||
        reap.matched != 1 || reap.signaled != 1 || reap.failed != 0) {
        fprintf(stderr, "FAIL capacity-64 reaper matched=%llu signaled=%llu failed=%llu errno=%d\\n",
                (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled,
                (unsigned long long)reap.failed, errno);
        goto done;
    }
    if (arcum_seal_test_read_admission_state(&admission) != 0 || admission != 1) {
        fprintf(stderr, "FAIL capacity-64 revoke state=%llu errno=%d\\n",
                (unsigned long long)admission, errno);
        goto done;
    }
    int status = 0;
    if (waitpid(supervisor, &status, 0) != supervisor ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL capacity-64 supervisor not reaped status=%d errno=%d\\n",
                status, errno);
        goto done;
    }
    supervisor = -1;
    puts("PASS full inventory scan skipped 64 reaped workload entries and reaped only the supervisor");
    puts("ZH056_ADMISSION_DRAIN_PASS");
    puts("ZH060_CAPACITY_64_PASS");
    rc = 0;

done:
    if (supervisor > 0) {
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
    }
    if (pidfd >= 0) close(pidfd);
    if (trigger[0] >= 0) close(trigger[0]);
    if (trigger[1] >= 0) close(trigger[1]);
    if (result_pipe[0] >= 0) close(result_pipe[0]);
    if (result_pipe[1] >= 0) close(result_pipe[1]);
    return rc;
}


/* Two independently enrolled supervisors share one bounded inventory. Each
 * gets its own upper-half supervisor slot and publishes one workload slot.
 * Lease expiry must revoke both supervisors and kill/reap all four members. */
static int supervisor_lease_two_supervisor_guest_test(void) {
    enum { SUPERVISOR_COUNT = 2 };
    int command_pipe[SUPERVISOR_COUNT][2];
    int report_pipe[SUPERVISOR_COUNT][2];
    pid_t supervisors[SUPERVISOR_COUNT] = {-1, -1};
    pid_t workloads[SUPERVISOR_COUNT] = {-1, -1};
    int pidfds[SUPERVISOR_COUNT] = {-1, -1};
    int rc = 1;
    struct arcum_seal_reap_result reap;
    memset(&reap, 0, sizeof reap);
    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        command_pipe[i][0] = command_pipe[i][1] = -1;
        report_pipe[i][0] = report_pipe[i][1] = -1;
    }

    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("two-supervisor child subreaper");
        return 1;
    }
    if (arcum_seal_init() != 0) {
        perror("two-supervisor arcum_seal_init");
        return 1;
    }
    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        if (pipe(command_pipe[i]) != 0 || pipe(report_pipe[i]) != 0) {
            perror("two-supervisor pipes");
            goto done;
        }
    }

    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        pid_t child = fork();
        if (child < 0) {
            perror("two-supervisor fork");
            goto done;
        }
        if (child == 0) {
            for (int j = 0; j < SUPERVISOR_COUNT; j++) {
                if (j == i) {
                    close(command_pipe[j][1]);
                    close(report_pipe[j][0]);
                } else {
                    for (int k = 0; k < 2; k++) {
                        close(command_pipe[j][k]);
                        close(report_pipe[j][k]);
                    }
                }
            }
            char command = 0;
            ssize_t got;
            do { got = read(command_pipe[i][0], &command, 1); }
            while (got < 0 && errno == EINTR);
            if (got != 1 || command != 's') _exit(140 + i);
            pid_t workload = fork();
            if (workload < 0) _exit(150 + i);
            if (workload == 0) {
                for (;;) pause();
            }
            if (write(report_pipe[i][1], &workload, sizeof workload) !=
                (ssize_t)sizeof workload)
                _exit(160 + i);
            for (;;) pause();
        }
        supervisors[i] = child;
        close(command_pipe[i][0]);
        command_pipe[i][0] = -1;
        close(report_pipe[i][1]);
        report_pipe[i][1] = -1;
        pidfds[i] = (int)syscall(SYS_pidfd_open, child, 0);
        if (pidfds[i] < 0 || arcum_seal_add_pidfd(pidfds[i]) != 0) {
            perror("two-supervisor enroll");
            goto done;
        }
        close(pidfds[i]);
        pidfds[i] = -1;
    }

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        perror("two-supervisor clock");
        goto done;
    }
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    const uint64_t ttl_ns = UINT64_C(3000000000);
    if (now_ns > UINT64_MAX - ttl_ns) {
        errno = EOVERFLOW;
        perror("two-supervisor deadline");
        goto done;
    }
    const uint64_t expiry_ns = now_ns + ttl_ns;

    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        const uint64_t subject =
            ((uint64_t)(uint32_t)supervisors[i] << 32) |
            (uint32_t)supervisors[i];
        uint8_t proof[32];
        memset(proof, (int)(0x51 + i), sizeof proof);
        if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0) {
            explicit_bzero(proof, sizeof proof);
            perror("two-supervisor authorize");
            goto done;
        }
        explicit_bzero(proof, sizeof proof);
    }
    if (arcum_seal_arm() != 0) {
        perror("two-supervisor arm");
        goto done;
    }

    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        char command = 's';
        if (write(command_pipe[i][1], &command, 1) != 1) {
            perror("two-supervisor start workload");
            goto done;
        }
        ssize_t got;
        do { got = read(report_pipe[i][0], &workloads[i], sizeof workloads[i]); }
        while (got < 0 && errno == EINTR);
        if (got != (ssize_t)sizeof workloads[i] || workloads[i] <= 0) {
            fprintf(stderr, "FAIL two-supervisor workload identity index=%d pid=%d bytes=%zd errno=%d\\n",
                    i, (int)workloads[i], got, errno);
            goto done;
        }
    }
    puts("PASS two distinct supervisors enrolled and each published a workload");

    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            perror("two-supervisor expiry clock");
            goto done;
        }
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                           (uint64_t)now.tv_nsec;
        if (current >= expiry_ns + UINT64_C(50000000)) break;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }

    if (arcum_seal_reap_expired_group(1, expiry_ns, &reap) != 0 ||
        reap.matched != 4 || reap.signaled != 4 || reap.failed != 0) {
        fprintf(stderr, "FAIL two-supervisor reaper matched=%llu signaled=%llu failed=%llu errno=%d\\n",
                (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled,
                (unsigned long long)reap.failed, errno);
        goto done;
    }
    uint64_t admission = UINT64_MAX;
    if (arcum_seal_test_read_admission_state(&admission) != 0 ||
        (admission & 1U) == 0 || (admission >> 1) != 0) {
        fprintf(stderr, "FAIL two-supervisor admission drain state=%llu errno=%d\\n",
                (unsigned long long)admission, errno);
        goto done;
    }

    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        int status = 0;
        if (waitpid(supervisors[i], &status, 0) != supervisors[i] ||
            !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
            fprintf(stderr, "FAIL two-supervisor supervisor %d not reaped status=%d errno=%d\\n",
                    i, status, errno);
            goto done;
        }
        supervisors[i] = -1;
    }
    int workload_reaped = 0;
    for (;;) {
        int status = 0;
        pid_t child = waitpid(-1, &status, 0);
        if (child > 0) {
            if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL two-supervisor adopted child=%d status=%d\\n",
                        (int)child, status);
                goto done;
            }
            workload_reaped++;
            continue;
        }
        if (child < 0 && errno == EINTR) continue;
        if (child < 0 && errno == ECHILD) break;
        perror("two-supervisor adopted child waitpid");
        goto done;
    }
    if (workload_reaped != SUPERVISOR_COUNT) {
        fprintf(stderr, "FAIL two-supervisor expected %d workloads reaped got=%d\\n",
                SUPERVISOR_COUNT, workload_reaped);
        goto done;
    }
    puts("PASS bounded reaper validated both supervisor slots and reaped both workloads");
    puts("ZH056_ADMISSION_DRAIN_PASS");
    puts("ZH061_TWO_SUPERVISORS_PASS");
    rc = 0;

done:
    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        if (supervisors[i] > 0) {
            (void)kill(supervisors[i], SIGKILL);
            (void)waitpid(supervisors[i], NULL, 0);
        }
        if (pidfds[i] >= 0) close(pidfds[i]);
        if (command_pipe[i][0] >= 0) close(command_pipe[i][0]);
        if (command_pipe[i][1] >= 0) close(command_pipe[i][1]);
        if (report_pipe[i][0] >= 0) close(report_pipe[i][0]);
        if (report_pipe[i][1] >= 0) close(report_pipe[i][1]);
    }
    return rc;
}


/* Fill all 64 supervisor slots in the fixed upper half of the inventory,
 * verify enrollment 65 is rejected before publication, then expire the shared
 * lease and prove every enrolled supervisor is reaped exactly once. */
static int supervisor_lease_capacity_64_supervisors_guest_test(void) {
    enum { SUPERVISOR_COUNT = 64 };
    pid_t supervisors[SUPERVISOR_COUNT];
    int pidfds[SUPERVISOR_COUNT];
    int enrolled = 0;
    pid_t rejected = -1;
    int rejected_pidfd = -1;
    int rc = 1;
    struct arcum_seal_reap_result reap;
    memset(supervisors, 0, sizeof supervisors);
    for (int i = 0; i < SUPERVISOR_COUNT; i++) pidfds[i] = -1;
    memset(&reap, 0, sizeof reap);

    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("supervisor-capacity-64 subreaper");
        return 1;
    }
    if (arcum_seal_init() != 0) {
        perror("supervisor-capacity-64 arcum_seal_init");
        return 1;
    }

    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        pid_t child = fork();
        if (child < 0) {
            perror("supervisor-capacity-64 fork");
            goto done;
        }
        if (child == 0) {
            for (;;) pause();
        }
        supervisors[i] = child;
        pidfds[i] = (int)syscall(SYS_pidfd_open, child, 0);
        if (pidfds[i] < 0 || arcum_seal_add_pidfd(pidfds[i]) != 0) {
            perror("supervisor-capacity-64 enrollment");
            goto done;
        }
        close(pidfds[i]);
        pidfds[i] = -1;
        enrolled++;
    }
    if (enrolled != SUPERVISOR_COUNT) {
        fprintf(stderr, "FAIL supervisor capacity enrolled=%d expected=%d\n",
                enrolled, SUPERVISOR_COUNT);
        goto done;
    }

    rejected = fork();
    if (rejected < 0) {
        perror("supervisor-capacity-64 extra fork");
        goto done;
    }
    if (rejected == 0) {
        for (;;) pause();
    }
    rejected_pidfd = (int)syscall(SYS_pidfd_open, rejected, 0);
    if (rejected_pidfd < 0) {
        perror("supervisor-capacity-64 rejected pidfd");
        goto done;
    }
    errno = 0;
    int rejected_rc = arcum_seal_add_pidfd(rejected_pidfd);
    int rejected_errno = errno;
    close(rejected_pidfd);
    rejected_pidfd = -1;
    if (rejected_rc == 0 || rejected_errno != E2BIG) {
        fprintf(stderr, "FAIL supervisor enrollment 65 rc=%d errno=%d expected E2BIG\n",
                rejected_rc, rejected_errno);
        goto done;
    }
    if (kill(rejected, SIGKILL) != 0 ||
        waitpid(rejected, NULL, 0) != rejected) {
        perror("supervisor-capacity-64 reap rejected child");
        goto done;
    }
    rejected = -1;
    puts("PASS 64 supervisor slots enrolled; supervisor enrollment 65 rejected with E2BIG");

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        perror("supervisor-capacity-64 clock");
        goto done;
    }
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    const uint64_t ttl_ns = UINT64_C(10000000000);
    if (now_ns > UINT64_MAX - ttl_ns) {
        errno = EOVERFLOW;
        perror("supervisor-capacity-64 deadline");
        goto done;
    }
    const uint64_t expiry_ns = now_ns + ttl_ns;
    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        const uint64_t subject =
            ((uint64_t)(uint32_t)supervisors[i] << 32) |
            (uint32_t)supervisors[i];
        uint8_t proof[32];
        memset(proof, (i * 17 + 0x31) & 0xff, sizeof proof);
        if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0) {
            explicit_bzero(proof, sizeof proof);
            fprintf(stderr, "supervisor-capacity-64 authorize index=%d: %s\n",
                    i, strerror(errno));
            goto done;
        }
        explicit_bzero(proof, sizeof proof);
    }
    if (arcum_seal_arm() != 0) {
        perror("supervisor-capacity-64 arm");
        goto done;
    }
    puts("PASS all 64 distinct supervisor inventory slots authorized and armed");

    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            perror("supervisor-capacity-64 expiry clock");
            goto done;
        }
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                           (uint64_t)now.tv_nsec;
        if (current >= expiry_ns + UINT64_C(50000000)) break;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }

    if (arcum_seal_reap_expired_group(1, expiry_ns, &reap) != 0 ||
        reap.matched != SUPERVISOR_COUNT ||
        reap.signaled != SUPERVISOR_COUNT || reap.failed != 0) {
        fprintf(stderr,
                "FAIL supervisor capacity reaper matched=%llu signaled=%llu failed=%llu errno=%d\n",
                (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled,
                (unsigned long long)reap.failed, errno);
        goto done;
    }
    uint64_t admission = UINT64_MAX;
    if (arcum_seal_test_read_admission_state(&admission) != 0 || admission != 1) {
        fprintf(stderr, "FAIL supervisor capacity revoke state=%llu errno=%d\n",
                (unsigned long long)admission, errno);
        goto done;
    }

    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        int status = 0;
        if (waitpid(supervisors[i], &status, 0) != supervisors[i] ||
            !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
            fprintf(stderr, "FAIL supervisor-capacity reaped index=%d pid=%d status=%d errno=%d\n",
                    i, (int)supervisors[i], status, errno);
            goto done;
        }
        supervisors[i] = -1;
    }
    puts("PASS bounded reaper scanned all 64 supervisor slots and reaped all 64 supervisors");
    puts("ZH056_ADMISSION_DRAIN_PASS");
    puts("ZH062_SUPERVISOR_CAPACITY_64_PASS");
    rc = 0;

done:
    if (rejected_pidfd >= 0) close(rejected_pidfd);
    if (rejected > 0) {
        (void)kill(rejected, SIGKILL);
        (void)waitpid(rejected, NULL, 0);
    }
    for (int i = 0; i < SUPERVISOR_COUNT; i++) {
        if (pidfds[i] >= 0) close(pidfds[i]);
        if (supervisors[i] > 0) {
            (void)kill(supervisors[i], SIGKILL);
            (void)waitpid(supervisors[i], NULL, 0);
        }
    }
    return rc;
}


/* CP-063: exercise both real BPF-map publication failure points. The
 * task-side supervisor record is written before its inventory index; a
 * failed index write must restore the exact PENDING record so ARM remains
 * impossible until a later complete retry. */
static int supervisor_publication_rollback_guest_test(void) {
    pid_t supervisor = -1;
    int pidfd = -1;
    int rc = 1;
    struct arcum_seal_reap_result reap;
    uint8_t proof[32] = {0};
    memset(&reap, 0, sizeof reap);
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("supervisor-publication subreaper");
        return 1;
    }
    if (arcum_seal_init() != 0) {
        perror("supervisor-publication arcum_seal_init");
        return 1;
    }
    supervisor = fork();
    if (supervisor < 0) {
        perror("supervisor-publication fork");
        goto done;
    }
    if (supervisor == 0) {
        for (;;) pause();
    }
    pidfd = (int)syscall(SYS_pidfd_open, supervisor, 0);
    if (pidfd < 0 || arcum_seal_add_pidfd(pidfd) != 0) {
        perror("supervisor-publication enrollment");
        goto done;
    }

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        perror("supervisor-publication clock");
        goto done;
    }
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    const uint64_t ttl_ns = UINT64_C(1800000000);
    if (now_ns > UINT64_MAX - ttl_ns) {
        errno = EOVERFLOW;
        perror("supervisor-publication deadline");
        goto done;
    }
    uint64_t expiry_ns = now_ns + ttl_ns;
    uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                       (uint32_t)supervisor;
    memset(proof, 0x63, sizeof proof);
    uint32_t storage_role = 0, indexed_pid = UINT32_MAX, indexed_role = UINT32_MAX;
    uint32_t sealed = UINT32_MAX;

    if (arcum_seal_test_fail_next_supervisor_task_storage_update(EIO) != 0) {
        perror("inject TASK_STORAGE failure");
        goto done;
    }
    errno = 0;
    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) == 0 ||
        errno != EIO) {
        fprintf(stderr, "FAIL CP063 TASK_STORAGE failure rc/errno mismatch errno=%d\\n", errno);
        goto done;
    }
    if (arcum_seal_test_read_supervisor_publication(pidfd, 64, &storage_role,
                                                     &indexed_pid, &indexed_role) != 0 ||
        storage_role != 3 || indexed_pid != 0 || indexed_role != 0) {
        fprintf(stderr,
                "FAIL CP063 TASK_STORAGE failure mutated publication role=%u pid=%u index_role=%u\\n",
                storage_role, indexed_pid, indexed_role);
        goto done;
    }
    if (arcum_seal_arm() == 0 ||
        arcum_seal_test_read_sealed(&sealed) != 0 || sealed != 0) {
        fprintf(stderr, "FAIL CP063 arm accepted incomplete TASK_STORAGE publication\\n");
        goto done;
    }
    puts("PASS CP063 TASK_STORAGE update failure leaves PENDING task and empty inventory");

    if (arcum_seal_test_fail_next_supervisor_inventory_update(EIO) != 0) {
        perror("inject inventory failure");
        goto done;
    }
    errno = 0;
    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) == 0 ||
        errno != EIO) {
        fprintf(stderr, "FAIL CP063 inventory failure rc/errno mismatch errno=%d\\n", errno);
        goto done;
    }
    storage_role = 0;
    indexed_pid = UINT32_MAX;
    indexed_role = UINT32_MAX;
    if (arcum_seal_test_read_supervisor_publication(pidfd, 64, &storage_role,
                                                     &indexed_pid, &indexed_role) != 0 ||
        storage_role != 3 || indexed_pid != 0 || indexed_role != 0) {
        fprintf(stderr,
                "FAIL CP063 inventory failure rollback incomplete role=%u pid=%u index_role=%u\\n",
                storage_role, indexed_pid, indexed_role);
        goto done;
    }
    if (arcum_seal_arm() == 0) {
        fprintf(stderr, "FAIL CP063 arm accepted rolled-back inventory publication\\n");
        goto done;
    }
    puts("PASS CP063 inventory update failure atomically rolls TASK_STORAGE back to PENDING");

    if (arcum_seal_test_fail_supervisor_task_storage_update_after(1, EIO) != 0 ||
        arcum_seal_test_fail_next_supervisor_inventory_update(EIO) != 0) {
        perror("inject CP063 rollback failure");
        goto done;
    }
    errno = 0;
    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) == 0 ||
        errno != EUCLEAN) {
        fprintf(stderr, "FAIL CP063 rollback failure was not surfaced fail-closed errno=%d\\n",
                errno);
        goto done;
    }
    storage_role = 0;
    indexed_pid = UINT32_MAX;
    indexed_role = UINT32_MAX;
    if (arcum_seal_test_read_supervisor_publication(pidfd, 64, &storage_role,
                                                     &indexed_pid, &indexed_role) != 0 ||
        storage_role != 1 || indexed_pid != 0 || indexed_role != 0 ||
        arcum_seal_arm() == 0) {
        fprintf(stderr,
                "FAIL CP063 rollback-failure state not preserved/ARM not blocked role=%u pid=%u index_role=%u\\n",
                storage_role, indexed_pid, indexed_role);
        goto done;
    }
    puts("PASS CP063 failed rollback leaves an unindexed supervisor record and ARM blocked");

    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0 ||
        arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0 ||
        arcum_seal_arm() != 0) {
        perror("CP063 complete publication/idempotent retry/arm");
        goto done;
    }
    puts("PASS CP063 retry repairs partial supervisor record once; repeated authorization is idempotent and ARM succeeds");

    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            perror("supervisor-publication expiry clock");
            goto done;
        }
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                           (uint64_t)now.tv_nsec;
        if (current >= expiry_ns + UINT64_C(50000000)) break;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }
    if (arcum_seal_reap_expired_group(1, expiry_ns, &reap) != 0 ||
        reap.matched != 1 || reap.signaled != 1 || reap.failed != 0) {
        fprintf(stderr,
                "FAIL CP063 reaper matched=%llu signaled=%llu failed=%llu errno=%d\\n",
                (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled,
                (unsigned long long)reap.failed, errno);
        goto done;
    }
    {
        int status = 0;
        if (waitpid(supervisor, &status, 0) != supervisor ||
            !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
            fprintf(stderr, "FAIL CP063 supervisor not wait-reaped status=%d errno=%d\\n",
                    status, errno);
            goto done;
        }
        supervisor = -1;
    }
    puts("PASS CP063 recovered publication expires, signals and wait-reaps exactly one supervisor");
    puts("ZH056_ADMISSION_DRAIN_PASS");
    puts("ZH063_SUPERVISOR_PUBLICATION_ROLLBACK_PASS");
    rc = 0;

done:
    explicit_bzero(proof, sizeof proof);
    if (pidfd >= 0) close(pidfd);
    if (supervisor > 0) {
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
    }
    return rc;
}


struct owner_death_gate_message {
    int status;
    uint64_t expiry_ns;
};

struct owner_death_result_message {
    int status;
    pid_t supervisor;
    uint64_t expiry_ns;
};

static int owner_death_wait_until(uint64_t deadline_ns) {
    for (;;) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
            return -1;
        uint64_t current = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                           (uint64_t)now.tv_nsec;
        if (current >= deadline_ns)
            return 0;
        uint64_t remaining = deadline_ns - current;
        if (remaining > UINT64_C(1000000))
            remaining = UINT64_C(1000000);
        struct timespec pause = {
            .tv_sec = (time_t)(remaining / UINT64_C(1000000000)),
            .tv_nsec = (long)(remaining % UINT64_C(1000000000)),
        };
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }
}

static int owner_death_write_event(int fd, char event) {
    ssize_t n;
    do { n = write(fd, &event, 1); } while (n < 0 && errno == EINTR);
    return n == 1 ? 0 : -1;
}

/* CP-064 is deliberately a negative qualification: after the broker/owner
 * process exits, the kernel lease still denies new forks at expiry, but no
 * surviving guardian currently invokes the two-pass reaper. Existing members
 * therefore remain alive beyond the deadline. The test demonstrates this
 * exact gap rather than mislabelling lease admission denial as teardown. */
static int owner_death_reaper_gap_guest_test(void) {
    int gate[2] = {-1, -1};
    int result_pipe[2] = {-1, -1};
    int event_pipe[2] = {-1, -1};
    pid_t owner = -1;
    int rc = 1;
    struct owner_death_result_message result;
    memset(&result, 0, sizeof result);

    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("CP064 subreaper");
        return 1;
    }
    if (pipe(gate) != 0 || pipe(result_pipe) != 0 || pipe(event_pipe) != 0) {
        perror("CP064 pipes");
        goto done;
    }

    owner = fork();
    if (owner < 0) {
        perror("CP064 owner fork");
        goto done;
    }
    if (owner == 0) {
        close(result_pipe[0]);
        close(event_pipe[0]);
        pid_t supervisor = -1;
        struct owner_death_gate_message gate_message = {
            .status = 1,
            .expiry_ns = 0,
        };
        struct owner_death_result_message owner_result = {
            .status = 1,
            .supervisor = -1,
            .expiry_ns = 0,
        };
        int supervisor_pidfd = -1;
        int supervisor_ready[2] = {-1, -1};

        if (arcum_seal_init() != 0) {
            perror("CP064 owner arcum_seal_init");
            goto owner_fail;
        }
        if (pipe(supervisor_ready) != 0) {
            perror("CP064 supervisor-ready pipe");
            goto owner_fail;
        }
        supervisor = fork();
        if (supervisor < 0) {
            perror("CP064 supervisor fork");
            goto owner_fail;
        }
        if (supervisor == 0) {
            close(gate[1]);
            close(result_pipe[1]);
            close(supervisor_ready[0]);
            struct owner_death_gate_message received;
            ssize_t got;
            do { got = read(gate[0], &received, sizeof received); }
            while (got < 0 && errno == EINTR);
            close(gate[0]);
            if (got != (ssize_t)sizeof received || received.status != 0 ||
                received.expiry_ns == 0)
                _exit(70);

            pid_t workload = fork();
            if (workload < 0)
                _exit(71);
            if (workload == 0) {
                close(supervisor_ready[1]);
                uint64_t workload_alive_at =
                    received.expiry_ns + UINT64_C(400000000);
                uint64_t workload_exit_at =
                    received.expiry_ns + UINT64_C(1300000000);
                if (owner_death_wait_until(workload_alive_at) != 0 ||
                    owner_death_write_event(event_pipe[1], 'W') != 0 ||
                    owner_death_wait_until(workload_exit_at) != 0 ||
                    owner_death_write_event(event_pipe[1], 'w') != 0)
                    _exit(72);
                _exit(0);
            }
            if (owner_death_write_event(event_pipe[1], 'G') != 0 ||
                owner_death_write_event(supervisor_ready[1], 'G') != 0)
                _exit(73);
            close(supervisor_ready[1]);

            if (owner_death_wait_until(received.expiry_ns +
                                       UINT64_C(100000000)) != 0)
                _exit(74);
            pid_t late_child = fork();
            if (late_child == 0)
                _exit(90); /* unexpected: admission reopened after expiry */
            if (late_child > 0) {
                (void)waitpid(late_child, NULL, 0);
                (void)owner_death_write_event(event_pipe[1], 'F');
                _exit(75);
            }
            if (errno != EPERM ||
                owner_death_write_event(event_pipe[1], 'D') != 0)
                _exit(76);

            if (owner_death_wait_until(received.expiry_ns +
                                       UINT64_C(800000000)) != 0 ||
                owner_death_write_event(event_pipe[1], 'S') != 0)
                _exit(77);
            int workload_status = 0;
            if (waitpid(workload, &workload_status, 0) != workload ||
                !WIFEXITED(workload_status) || WEXITSTATUS(workload_status) != 0 ||
                owner_death_write_event(event_pipe[1], 'X') != 0)
                _exit(78);
            _exit(0);
        }

        close(gate[0]);
        gate[0] = -1;
        close(supervisor_ready[1]);
        supervisor_ready[1] = -1;
        supervisor_pidfd = (int)syscall(SYS_pidfd_open, supervisor, 0);
        if (supervisor_pidfd < 0 ||
            arcum_seal_add_pidfd(supervisor_pidfd) != 0) {
            perror("CP064 supervisor enrollment");
            goto owner_fail;
        }
        close(supervisor_pidfd);
        supervisor_pidfd = -1;

        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            perror("CP064 expiry clock");
            goto owner_fail;
        }
        uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                          (uint64_t)now.tv_nsec;
        const uint64_t ttl_ns = UINT64_C(2800000000);
        if (now_ns > UINT64_MAX - ttl_ns) {
            errno = EOVERFLOW;
            perror("CP064 expiry overflow");
            goto owner_fail;
        }
        gate_message.status = 0;
        gate_message.expiry_ns = now_ns + ttl_ns;
        uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                           (uint32_t)supervisor;
        uint8_t proof[32];
        memset(proof, 0x64, sizeof proof);
        if (arcum_seal_authorize_supervisor(subject, 1,
                                             gate_message.expiry_ns,
                                             proof) != 0) {
            explicit_bzero(proof, sizeof proof);
            perror("CP064 supervisor authorization");
            goto owner_fail;
        }
        explicit_bzero(proof, sizeof proof);
        if (write(gate[1], &gate_message, sizeof gate_message) !=
            (ssize_t)sizeof gate_message) {
            perror("CP064 release supervisor before arm");
            goto owner_fail;
        }
        close(gate[1]);
        gate[1] = -1;
        char supervisor_ready_event = 0;
        ssize_t ready_bytes;
        do { ready_bytes = read(supervisor_ready[0], &supervisor_ready_event, 1); }
        while (ready_bytes < 0 && errno == EINTR);
        close(supervisor_ready[0]);
        supervisor_ready[0] = -1;
        if (ready_bytes != 1 || supervisor_ready_event != 'G') {
            fprintf(stderr, "CP064 supervisor workload did not start before arm bytes=%zd event=%c errno=%d\\n",
                    ready_bytes, supervisor_ready_event, errno);
            goto owner_fail;
        }
        if (arcum_seal_arm() != 0) {
            perror("CP064 arm");
            goto owner_fail;
        }
        owner_result.status = 0;
        owner_result.supervisor = supervisor;
        owner_result.expiry_ns = gate_message.expiry_ns;
        if (write(result_pipe[1], &owner_result, sizeof owner_result) !=
            (ssize_t)sizeof owner_result)
            _exit(79);
        close(result_pipe[1]);
        close(event_pipe[1]);
        _exit(0);

owner_fail:
        if (supervisor_pidfd >= 0)
            close(supervisor_pidfd);
        if (supervisor_ready[0] >= 0) close(supervisor_ready[0]);
        if (supervisor_ready[1] >= 0) close(supervisor_ready[1]);
        if (gate[1] >= 0) {
            ssize_t gate_bytes = write(gate[1], &gate_message, sizeof gate_message);
            (void)gate_bytes;
        }
        owner_result.status = 1;
        owner_result.supervisor = supervisor;
        owner_result.expiry_ns = gate_message.expiry_ns;
        ssize_t result_bytes = write(result_pipe[1], &owner_result, sizeof owner_result);
        (void)result_bytes;
        _exit(80);
    }

    close(gate[0]); gate[0] = -1;
    close(gate[1]); gate[1] = -1;
    close(result_pipe[1]); result_pipe[1] = -1;
    close(event_pipe[1]); event_pipe[1] = -1;
    {
        ssize_t got;
        do { got = read(result_pipe[0], &result, sizeof result); }
        while (got < 0 && errno == EINTR);
        if (got != (ssize_t)sizeof result || result.status != 0 ||
            result.supervisor <= 0 || result.expiry_ns == 0) {
            fprintf(stderr, "FAIL CP064 owner did not arm and report supervisor status=%d bytes=%zd errno=%d\n",
                    result.status, got, errno);
            goto done;
        }
    }
    {
        int owner_status = 0;
        if (waitpid(owner, &owner_status, 0) != owner ||
            !WIFEXITED(owner_status) || WEXITSTATUS(owner_status) != 0) {
            fprintf(stderr, "FAIL CP064 owner process did not exit cleanly status=%d errno=%d\n",
                    owner_status, errno);
            goto done;
        }
        owner = -1;
    }
    puts("PASS CP064 broker/owner process exited after arming");

    unsigned int seen = 0;
    while (seen != ((1U << 6) - 1U)) {
        struct pollfd pfd = {.fd = event_pipe[0], .events = POLLIN};
        int ready;
        do { ready = poll(&pfd, 1, 9000); } while (ready < 0 && errno == EINTR);
        if (ready <= 0 || !(pfd.revents & POLLIN)) {
            fprintf(stderr, "FAIL CP064 timed out waiting for orphan-member events seen=0x%x errno=%d\n",
                    seen, errno);
            goto done;
        }
        char event = 0;
        ssize_t got;
        do { got = read(event_pipe[0], &event, 1); }
        while (got < 0 && errno == EINTR);
        if (got != 1) {
            fprintf(stderr, "FAIL CP064 event pipe read=%zd errno=%d\n", got, errno);
            goto done;
        }
        if (event == 'F') {
            fprintf(stderr, "FAIL CP064 new fork unexpectedly succeeded after fixed lease expiry\n");
            goto done;
        }
        unsigned int bit = event == 'G' ? 0 :
                           event == 'D' ? 1 :
                           event == 'W' ? 2 :
                           event == 'S' ? 3 :
                           event == 'w' ? 4 :
                           event == 'X' ? 5 : 31;
        if (bit >= 6 || (seen & (1U << bit)) != 0) {
            fprintf(stderr, "FAIL CP064 unexpected/duplicate event=%c seen=0x%x\n",
                    event, seen);
            goto done;
        }
        seen |= 1U << bit;
    }
    puts("PASS CP064 supervisor post-expiry fork denied with EPERM");
    puts("OBSERVED GAP: existing supervisor and workload remained alive after owner exit and lease expiry; no independent reaper ran");
    puts("ZH064_OWNER_DEATH_NO_AUTOREAPER_GAP");
    {
        int adopted = 0;
        for (;;) {
            int status = 0;
            pid_t child = waitpid(-1, &status, 0);
            if (child > 0) {
                if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                    fprintf(stderr, "FAIL CP064 adopted process=%d status=%d\n",
                            (int)child, status);
                    goto done;
                }
                adopted++;
                continue;
            }
            if (child < 0 && errno == EINTR) continue;
            if (child < 0 && errno == ECHILD) break;
            perror("CP064 adopted waitpid");
            goto done;
        }
        if (adopted != 1) {
            fprintf(stderr, "FAIL CP064 expected the owner-orphaned supervisor to be adopted got=%d\n",
                    adopted);
            goto done;
        }
    }
    rc = 0;

done:
    if (owner > 0)
        (void)waitpid(owner, NULL, 0);
    if (gate[0] >= 0) close(gate[0]);
    if (gate[1] >= 0) close(gate[1]);
    if (result_pipe[0] >= 0) close(result_pipe[0]);
    if (result_pipe[1] >= 0) close(result_pipe[1]);
    if (event_pipe[0] >= 0) close(event_pipe[0]);
    if (event_pipe[1] >= 0) close(event_pipe[1]);
    return rc;
}


#define CP091_PRESEED_NEXT_SLOT_ACCEPTED (1U << 8)
struct guardian_test_result {
    pid_t owner;
    pid_t supervisor;
    pid_t workload;
    pid_t guardian;
    pid_t guardian_standby;
    uint32_t owner_waits_for_guardian;
};
struct guardian_untrusted_gate {
    char go;
    pid_t guardian_pid;
    pid_t guardian_pid2;
};
struct guardian_untrusted_result {
    int map_result;
    int map_errno;
    int iterator_result;
    int iterator_errno;
    int kill_result;
    int kill_errno;
    int kill2_result;
    int kill2_errno;
};


static int guardian_send_ready(int fd, uint64_t pid_tgid) {
    struct guardian_wire_message m = {
        .magic = GUARDIAN_WIRE_MAGIC, .status = 0, .pid_tgid = pid_tgid,
    };
    ssize_t n;
    do { n = send(fd, &m, sizeof m, MSG_NOSIGNAL); }
    while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof m ? 0 : -1;
}

static int guardian_send_fds(int fd, const struct guardian_wire_message *m,
                             const int *fds, size_t count) {
    char control[CMSG_SPACE(sizeof(int) * 8)];
    struct iovec iov = {.iov_base = (void *)m, .iov_len = sizeof *m};
    struct msghdr msg;
    if (!count || count > 8) { errno = EINVAL; return -1;}
    memset(&msg, 0, sizeof msg); memset(control, 0, sizeof control);
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    msg.msg_control = control; msg.msg_controllen = CMSG_SPACE(sizeof(int) * count);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg) { errno = EINVAL; return -1; }
    cmsg->cmsg_level = SOL_SOCKET; cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * count);
    memcpy(CMSG_DATA(cmsg), fds, sizeof(int) * count);
    ssize_t n;
    do { n = sendmsg(fd, &msg, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof *m ? 0 : -1;
}

static int guardian_recv_fds(int fd, struct guardian_wire_message *m,
                             int *fds, size_t count) {
    char control[CMSG_SPACE(sizeof(int) * 8)];
    struct iovec iov = {.iov_base = m, .iov_len = sizeof *m};
    struct msghdr msg;
    memset(&msg, 0, sizeof msg); memset(control, 0, sizeof control);
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    msg.msg_control = control; msg.msg_controllen = sizeof control;
    ssize_t n;
    do { n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof *m || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        m->magic != GUARDIAN_WIRE_MAGIC)
        return -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len != CMSG_LEN(sizeof(int) * count))
        return -1;
    memcpy(fds, CMSG_DATA(cmsg), sizeof(int) * count);
    return 0;
}

static int guardian_worker_main(void) {
    int fds[8] = {-1,-1,-1,-1,-1,-1,-1,-1};
    const int sock = 3;
    if (arcum_seal_guardian_prepare() != 0) {
        perror("CP065 Guardian pidfd confinement"); return 91;
    }
    int guardian_unshare_denied = 0, guardian_setns_denied = 0;
    if (check_namespace_syscalls_denied("Guardian",
                                        &guardian_unshare_denied,
                                        &guardian_setns_denied) != 0) {
        return 90;
    }
    if (arcum_seccomp_deny_dangerous() != 0) {
        perror("CP065 Guardian dangerous-syscall confinement"); return 91;
    }
    uint64_t identity = ((uint64_t)(uint32_t)getpid() << 32) |
                        (uint32_t)syscall(SYS_gettid);
    if (guardian_send_ready(sock, identity) != 0) {
        perror("CP065 Guardian READY"); return 92;
    }
    struct guardian_wire_message handoff;
    if (guardian_recv_fds(sock, &handoff, fds, 8) != 0 ||
        handoff.generation == 0 || handoff.lease_expires_ns == 0) {
        perror("CP065 Guardian FD handoff"); return 93;
    }
    if (arcum_seal_guardian_attach(fds[1], fds[2], fds[3], fds[4], fds[5],
                                   handoff.generation, handoff.lease_expires_ns) != 0) {
        perror("CP065 Guardian attach"); return 94;
    }
    char ack = 'A';
    ssize_t n;
    do { n = send(sock, &ack, 1, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    if (n != 1) return 95;
    char guardian_mode = 0;
    do { n = recv(sock, &guardian_mode, 1, 0); }
    while (n < 0 && errno == EINTR);
    if (n != 1) return 96;
    if (guardian_mode == 'X') {
        /* Test-only controlled primary failure. Self-signalling is permitted. */
        (void)kill(getpid(), SIGKILL);
        return 97;
    }
    struct arcum_seal_reap_result reap;
    if (guardian_mode == 'R' || guardian_mode == 'C') {
        char trigger = 0;
        do { n = recv(sock, &trigger, 1, 0); }
        while (n < 0 && errno == EINTR);
        if (n != 1 || trigger != 'G') {
            fprintf(stderr, "FAIL CP094 Guardian revoke trigger invalid n=%zd trigger=%c\\n",
                    n, trigger);
            return 97;
        }
        memset(&reap, 0, sizeof reap);
        errno = 0;
        int rc = arcum_seal_revoke_group_now(handoff.generation, &reap);
        struct guardian_test_reap_ack result = {
            .status = rc,
            .error_number = rc == 0 ? 0 : errno,
            .matched = reap.matched,
            .signaled = reap.signaled,
            .failed = reap.failed,
        };
        do { n = send(sock, &result, sizeof result, MSG_NOSIGNAL); }
        while (n < 0 && errno == EINTR);
        if (n != (ssize_t)sizeof result)
            return 97;
        const uint64_t expected = guardian_mode == 'C' ? 66U : 2U;
        if (rc != 0 || reap.failed != 0 || reap.matched != expected ||
            reap.signaled != expected) {
            fprintf(stderr,
                    "FAIL Guardian revoke mode=%c rc=%d errno=%d matched=%llu signaled=%llu failed=%llu expected=%llu\n",
                    guardian_mode, rc, result.error_number,
                    (unsigned long long)reap.matched,
                    (unsigned long long)reap.signaled,
                    (unsigned long long)reap.failed,
                    (unsigned long long)expected);
            return 97;
        }
        if (guardian_mode == 'C')
            puts("PASS CP101 primary Guardian reaper signalled all 64 workloads and both supervisors while task_free ran concurrently");
        else
            puts("PASS CP094 primary Guardian closed admission, drained the held fork, and reaped both protected members");
        char complete = 'D';
        do { n = write(fds[7], &complete, 1); }
        while (n < 0 && errno == EINTR);
        if (n != 1)
            return 97;
        for (size_t i = 0; i < 8; i++) if (fds[i] >= 0) close(fds[i]);
        close(sock);
        return 0;
    }
    if (guardian_mode == 'I') {
        memset(&reap, 0, sizeof reap);
        int rc = arcum_seal_revoke_group_now(handoff.generation, &reap);
        fprintf(stderr,
                "CP073 primary one-pass rc=%d errno=%d matched=%llu signaled=%llu failed=%llu\\n",
                rc, errno, (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled,
                (unsigned long long)reap.failed);
        char ready = (rc != 0 && reap.failed != 0) ? 'I' : 'F';
        do { n = send(sock, &ready, 1, MSG_NOSIGNAL); }
        while (n < 0 && errno == EINTR);
        if (n != 1 || ready != 'I')
            return 97;
        char release = 0;
        do { n = recv(sock, &release, 1, 0); }
        while (n < 0 && errno == EINTR);
        if (n != 1 || release != 'K')
            return 97;
        (void)kill(getpid(), SIGKILL);
        return 97;
    }
    memset(&reap, 0, sizeof reap);
    int monitor_rc = guardian_mode == 'S'
        ? arcum_seal_guardian_monitor_standby(fds[6], fds[7], &reap)
        : arcum_seal_guardian_monitor(fds[0], &reap);
    if (monitor_rc != 0) {
        perror("CP065 Guardian monitor/reaper"); return 98;
    }
    if (reap.failed || reap.matched != reap.signaled ||
        (guardian_mode != 'S' && !reap.matched)) {
        fprintf(stderr, "FAIL CP066 Guardian stats mode=%c matched=%llu signaled=%llu failed=%llu\n",
                guardian_mode, (unsigned long long)reap.matched,
                (unsigned long long)reap.signaled,
                (unsigned long long)reap.failed);
        return 97;
    }
    if (guardian_mode == 'P') {
        char complete = 'D';
        do { n = write(fds[7], &complete, 1); }
        while (n < 0 && errno == EINTR);
        if (n != 1) {
            perror("CP066 primary completion handoff");
            return 99;
        }
    }
    if (guardian_mode == 'S') {
        printf("PASS CP066 standby reaper returned cleanly matched=%llu signaled=%llu\n",
               (unsigned long long)reap.matched,
               (unsigned long long)reap.signaled);
        puts("ZH066_GUARDIAN_STANDBY_CLEAN_EXIT");
    } else if (guardian_mode == 'Q') {
        printf("PASS CP068 primary Guardian reaped %llu task(s) after standby crash and owner death\n",
               (unsigned long long)reap.matched);
        puts("ZH068_PRIMARY_REAPER_AFTER_STANDBY_LOSS_PASS");
    } else {
        printf("PASS CP065 exec-separated Guardian reaped %llu task(s) after owner death\n",
               (unsigned long long)reap.matched);
        puts("ZH065_GUARDIAN_REAPER_WORKER_PASS");
    }
    for (size_t i = 0; i < 8; i++) if (fds[i] >= 0) close(fds[i]);
    close(sock);
    return 0;
}

static int guardian_launch(pid_t *pid_out, int *sock_out, uint64_t *identity_out) {
    int sv[2] = {-1,-1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return -1;
    pid_t child = fork();
    if (child < 0) { close(sv[0]); close(sv[1]); return -1; }
    if (child == 0) {
        close(sv[0]);
        if (dup3(sv[1], 3, 0) < 0) _exit(101);
        if (sv[1] != 3) close(sv[1]);
        if (syscall(SYS_close_range, 4u, UINT_MAX, 0u) != 0) _exit(102);
        execl("/proc/self/exe", "arcum-bpf-command-policy-guest",
              "--guardian-worker", (char *)NULL);
        _exit(103);
    }
    close(sv[1]);
    struct guardian_wire_message ready;
    ssize_t n;
    do { n = recv(sv[0], &ready, sizeof ready, 0); } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof ready || ready.magic != GUARDIAN_WIRE_MAGIC ||
        !ready.pid_tgid || (uint32_t)(ready.pid_tgid >> 32) != (uint32_t)child ||
        (uint32_t)ready.pid_tgid != (uint32_t)child) {
        int saved = n < 0 ? errno : EPROTO;
        close(sv[0]); (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0);
        errno = saved; return -1;
    }
    *pid_out = child; *sock_out = sv[0]; *identity_out = ready.pid_tgid;
    return 0;
}


static int guardian_close_during_progress_reset_guest_test(void) {
    int request[2] = {-1, -1};
    int child_pid_pipe[2] = {-1, -1};
    int uffd_sock[2] = {-1, -1};
    int child_uffd = -1, supervisor_pidfd = -1;
    int primary_socket = -1, standby_socket = -1;
    int primary_pidfd = -1, standby_pidfd = -1, owner_pidfd = -1;
    int peer_control[2] = {-1, -1};
    int exported[5] = {-1, -1, -1, -1, -1};
    pid_t supervisor = -1, primary = -1, standby = -1;
    uint64_t primary_identity = 0, standby_identity = 0;
    void *page = MAP_FAILED;
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    int guardian_wait_status = 0;
    int child_reaped = 0;
    int rc = 1;

    if (page_size == 0 || page_size > sizeof held_fork_copy_page) {
        fprintf(stderr, "FAIL CP094 unsupported page size=%zu\\\\n", page_size);
        return 1;
    }
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        perror("CP094 child subreaper");
        return 1;
    }

    page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        perror("CP094 missing-page mmap");
        goto done;
    }
    memset(held_fork_copy_page, 0, page_size);
    if (arcum_seal_test_prepare_held_progress_reset(
            (uint64_t)(uintptr_t)page) != 0 ||
        arcum_seal_selfcheck() != 0 || arcum_seal_init() != 0) {
        perror("CP094 prepare pre-reset fault gate / seal init");
        goto done;
    }
    if (arcum_seal_test_set_reaper_progress(63U,
                                             CP067_REAP_PROGRESS_ACCEPTED) != 0) {
        perror("CP094 seed stale ACCEPTED progress state");
        goto done;
    }
    puts("PASS CP094 seeded workload slot 63 as ACCEPTED before Guardian-backed fork");

    if (pipe(request) != 0 || pipe(child_pid_pipe) != 0 ||
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, uffd_sock) != 0) {
        perror("CP094 supervisor IPC");
        goto done;
    }
    supervisor = fork();
    if (supervisor < 0) {
        perror("CP094 supervisor fork");
        goto done;
    }
    if (supervisor == 0) {
        close(request[1]);
        close(child_pid_pipe[0]);
        close(uffd_sock[0]);
        int local_uffd = (int)syscall(SYS_userfaultfd,
                                      O_CLOEXEC | O_NONBLOCK);
        if (local_uffd < 0) _exit(93);
        struct uffdio_api api = {.api = UFFD_API, .features = 0};
        if (ioctl(local_uffd, UFFDIO_API, &api) != 0) _exit(94);
        struct uffdio_register registration;
        memset(&registration, 0, sizeof registration);
        registration.range.start = (uint64_t)(uintptr_t)page;
        registration.range.len = page_size;
        registration.mode = UFFDIO_REGISTER_MODE_MISSING;
        if (ioctl(local_uffd, UFFDIO_REGISTER, &registration) != 0) _exit(95);
        if (send_one_fd(uffd_sock[1], local_uffd) != 0) _exit(96);
        close(local_uffd);
        close(uffd_sock[1]);
        char command = 0;
        ssize_t got;
        do { got = read(request[0], &command, 1); }
        while (got < 0 && errno == EINTR);
        if (got != 1 || command != 'h') _exit(90);
        pid_t child = fork(); /* CP094 stalls task_alloc after its admission CAS. */
        if (child < 0) _exit(91);
        if (child == 0) {
            signal(SIGTERM, SIG_IGN);
            for (;;) pause();
        }
        do { got = write(child_pid_pipe[1], &child, sizeof child); }
        while (got < 0 && errno == EINTR);
        if (got != (ssize_t)sizeof child) _exit(92);
        for (;;) pause();
    }
    close(request[0]); request[0] = -1;
    close(child_pid_pipe[1]); child_pid_pipe[1] = -1;
    close(uffd_sock[1]); uffd_sock[1] = -1;
    child_uffd = receive_one_fd(uffd_sock[0]);
    if (child_uffd < 0) {
        perror("CP094 receive supervisor userfaultfd");
        goto done;
    }
    close(uffd_sock[0]); uffd_sock[0] = -1;

    supervisor_pidfd = (int)syscall(SYS_pidfd_open, supervisor, 0);
    if (supervisor_pidfd < 0 ||
        arcum_seal_add_pidfd(supervisor_pidfd) != 0) {
        perror("CP094 enroll supervisor");
        goto done;
    }
    close(supervisor_pidfd); supervisor_pidfd = -1;

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 ||
        now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        perror("CP094 clock");
        goto done;
    }
    uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)now.tv_nsec;
    const uint64_t ttl_ns = UINT64_C(30000000000);
    if (now_ns > UINT64_MAX - ttl_ns) {
        errno = EOVERFLOW;
        perror("CP094 Guardian lease deadline");
        goto done;
    }
    uint64_t expiry_ns = now_ns + ttl_ns;
    uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                       (uint32_t)supervisor;
    uint8_t proof[32];
    memset(proof, 0x94, sizeof proof);
    if (arcum_seal_authorize_supervisor(subject, 1, expiry_ns, proof) != 0) {
        explicit_bzero(proof, sizeof proof);
        perror("CP094 authorize supervisor");
        goto done;
    }
    explicit_bzero(proof, sizeof proof);

    if (guardian_launch(&primary, &primary_socket, &primary_identity) != 0 ||
        guardian_launch(&standby, &standby_socket, &standby_identity) != 0) {
        perror("CP094 launch registered Guardian pair");
        goto done;
    }
    primary_pidfd = (int)syscall(SYS_pidfd_open, primary, 0);
    standby_pidfd = (int)syscall(SYS_pidfd_open, standby, 0);
    if (primary_pidfd < 0 || standby_pidfd < 0 ||
        arcum_seal_register_guardian_pidfd_slot(primary_pidfd,
                                                 primary_identity, 1) != 0 ||
        arcum_seal_register_guardian_pidfd_slot(standby_pidfd,
                                                 standby_identity, 2) != 0) {
        perror("CP094 register Guardian slots");
        goto done;
    }
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
                   peer_control) != 0) {
        perror("CP094 Guardian completion socketpair");
        goto done;
    }
    owner_pidfd = arcum_seal_guardian_export_owner_pidfd();
    if (owner_pidfd < 0 || arcum_seal_guardian_export_fds(exported) != 0) {
        perror("CP094 export owner/reaper descriptors");
        goto done;
    }
    struct guardian_wire_message handoff = {
        .magic = GUARDIAN_WIRE_MAGIC,
        .generation = 1,
        .lease_expires_ns = expiry_ns,
    };
    int primary_fds[8] = {
        owner_pidfd, exported[0], exported[1], exported[2], exported[3],
        exported[4], standby_pidfd, peer_control[0]
    };
    int standby_fds[8] = {
        owner_pidfd, exported[0], exported[1], exported[2], exported[3],
        exported[4], primary_pidfd, peer_control[1]
    };
    if (guardian_send_fds(primary_socket, &handoff, primary_fds, 8) != 0 ||
        guardian_send_fds(standby_socket, &handoff, standby_fds, 8) != 0) {
        perror("CP094 Guardian descriptor handoff");
        goto done;
    }
    for (size_t i = 0; i < 5; i++) {
        close(exported[i]);
        exported[i] = -1;
    }
    close(peer_control[0]); peer_control[0] = -1;
    close(peer_control[1]); peer_control[1] = -1;
    close(owner_pidfd); owner_pidfd = -1;
    char ack = 0;
    ssize_t n;
    do { n = recv(primary_socket, &ack, 1, 0); }
    while (n < 0 && errno == EINTR);
    if (n != 1 || ack != 'A') {
        fprintf(stderr, "FAIL CP094 primary Guardian did not ACK attach\\\\n");
        goto done;
    }
    do { n = recv(standby_socket, &ack, 1, 0); }
    while (n < 0 && errno == EINTR);
    if (n != 1 || ack != 'A') {
        fprintf(stderr, "FAIL CP094 standby Guardian did not ACK attach\\\\n");
        goto done;
    }
    if (arcum_seal_arm() != 0 || arcum_seccomp_deny_dangerous() != 0) {
        perror("CP094 dual-Guardian ARM");
        goto done;
    }
    char standby_mode = 'S', primary_mode = 'R';
    if (send(standby_socket, &standby_mode, 1, MSG_NOSIGNAL) != 1 ||
        send(primary_socket, &primary_mode, 1, MSG_NOSIGNAL) != 1) {
        perror("CP094 start Guardian monitor/revoke modes");
        goto done;
    }
    puts("PASS CP094 both real Guardian processes attached and ARM completed");

    if (write(request[1], "h", 1) != 1) {
        perror("CP094 trigger supervisor workload fork");
        goto done;
    }
    struct uffd_msg message;
    if (read_uffd_event(child_uffd, &message, 5000) != 0 ||
        message.event != UFFD_EVENT_PAGEFAULT ||
        (message.arg.pagefault.address & ~((uint64_t)page_size - 1U)) !=
            (uint64_t)(uintptr_t)page) {
        fprintf(stderr, "FAIL CP094 supervisor task_alloc pagefault missing event=%u errno=%d\\\\n",
                message.event, errno);
        goto done;
    }

    uint64_t admission = 0;
    uint32_t progress = UINT32_MAX;
    if (arcum_seal_test_read_admission_state(&admission) != 0 ||
        (admission & 1U) != 0 || (admission >> 1) != 1 ||
        arcum_seal_test_get_reaper_progress(63U, &progress) != 0 ||
        progress != CP067_REAP_PROGRESS_ACCEPTED) {
        fprintf(stderr,
                "FAIL CP094 pre-close state admission=%llu progress=%u errno=%d\\\\n",
                (unsigned long long)admission, progress, errno);
        goto done;
    }
    puts("PASS CP094 task_alloc is paused after admission CAS and before progress reset");

    char trigger = 'G';
    if (send(primary_socket, &trigger, 1, MSG_NOSIGNAL) != 1) {
        perror("CP094 trigger primary Guardian close");
        goto done;
    }
    int closed_seen = 0;
    for (int attempt = 0; attempt < 5000; attempt++) {
        if (arcum_seal_test_read_admission_state(&admission) != 0) {
            perror("CP094 read closed admission state");
            goto done;
        }
        if ((admission & 1U) && (admission >> 1) == 1) {
            closed_seen = 1;
            break;
        }
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }
    if (!closed_seen) {
        fprintf(stderr, "FAIL CP094 Guardian did not close admission with one ticket state=%llu\\\\n",
                (unsigned long long)admission);
        goto done;
    }
    if (arcum_seal_test_get_reaper_progress(63U, &progress) != 0 ||
        progress != CP067_REAP_PROGRESS_ACCEPTED) {
        fprintf(stderr,
                "FAIL CP094 progress changed while Guardian close waited: state=%u errno=%d\\\\n",
                progress, errno);
        goto done;
    }
    puts("PASS CP094 Guardian closed admission while the ticket was held; stale ACCEPTED progress remained unchanged");

    struct uffdio_copy copy;
    memset(&copy, 0, sizeof copy);
    copy.dst = (uint64_t)(uintptr_t)page;
    copy.src = (uint64_t)(uintptr_t)held_fork_copy_page;
    copy.len = page_size;
    long copy_rc = syscall(SYS_ioctl, child_uffd, UFFDIO_COPY, &copy);
    if (copy_rc != 0 || copy.copy != (int64_t)page_size) {
        perror("CP094 release held supervisor fork");
        goto done;
    }
    pid_t workload = -1;
    do { n = read(child_pid_pipe[0], &workload, sizeof workload); }
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof workload || workload <= 0) {
        fprintf(stderr, "FAIL CP094 supervisor fork did not complete after release errno=%d\\\\n",
                errno);
        goto done;
    }
    struct guardian_test_reap_ack reap_ack;
    do { n = recv(primary_socket, &reap_ack, sizeof reap_ack, 0); }
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof reap_ack || reap_ack.status != 0 ||
        reap_ack.matched != 2 || reap_ack.signaled != 2 || reap_ack.failed != 0) {
        fprintf(stderr,
                "FAIL CP094 primary Guardian revoke ack n=%zd rc=%d errno=%d matched=%llu signaled=%llu failed=%llu\\\\n",
                n, n == (ssize_t)sizeof reap_ack ? reap_ack.status : -999,
                n == (ssize_t)sizeof reap_ack ? reap_ack.error_number : errno,
                n == (ssize_t)sizeof reap_ack ? (unsigned long long)reap_ack.matched : 0ULL,
                n == (ssize_t)sizeof reap_ack ? (unsigned long long)reap_ack.signaled : 0ULL,
                n == (ssize_t)sizeof reap_ack ? (unsigned long long)reap_ack.failed : 0ULL);
        goto done;
    }
    if (waitpid(primary, &guardian_wait_status, 0) != primary ||
        !WIFEXITED(guardian_wait_status) ||
        WEXITSTATUS(guardian_wait_status) != 0) {
        fprintf(stderr, "FAIL CP094 primary Guardian did not complete revoke cleanly status=%d\\n",
                guardian_wait_status);
        goto done;
    }
    primary = -1;
    if (waitpid(standby, &guardian_wait_status, 0) != standby ||
        !WIFEXITED(guardian_wait_status) ||
        WEXITSTATUS(guardian_wait_status) != 0) {
        fprintf(stderr, "FAIL CP094 standby Guardian did not complete post-primary takeover status=%d\\n",
                guardian_wait_status);
        goto done;
    }
    standby = -1;

    if (arcum_seal_test_read_admission_state(&admission) != 0 ||
        (admission & 1U) == 0 || (admission >> 1) != 0) {
        fprintf(stderr, "FAIL CP094 admission did not close/drain state=%llu errno=%d\\\\n",
                (unsigned long long)admission, errno);
        goto done;
    }
    puts("PASS CP094 Guardian drain waited for task_alloc publication, then reaped both supervisor and workload");

    int status = 0;
    if (waitpid(supervisor, &status, 0) != supervisor ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL CP094 supervisor not reaped status=%d errno=%d\\\\n", status, errno);
        goto done;
    }
    supervisor = -1;
    for (;;) {
        pid_t child = waitpid(-1, &status, 0);
        if (child > 0) {
            if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
                fprintf(stderr, "FAIL CP094 adopted workload status=%d\\\\n", status);
                goto done;
            }
            child_reaped++;
            continue;
        }
        if (child < 0 && errno == EINTR) continue;
        if (child < 0 && errno == ECHILD) break;
        perror("CP094 reap adopted workload");
        goto done;
    }
    if (child_reaped != 1) {
        fprintf(stderr, "FAIL CP094 expected one adopted workload reaped=%d\\\\n",
                child_reaped);
        goto done;
    }
    puts("PASS CP094 close-during-progress-reset interleaving is directly reproduced and drained by the registered Guardian");
    puts("ZH094_GUARDIAN_CLOSE_DURING_PROGRESS_RESET_PASS");
    rc = 0;

done:
    if (supervisor > 0) {
        (void)kill(supervisor, SIGKILL);
        (void)waitpid(supervisor, NULL, 0);
    }
    if (primary > 0) {
        (void)kill(primary, SIGKILL);
        (void)waitpid(primary, NULL, 0);
    }
    if (standby > 0) {
        if (standby_socket >= 0) (void)send(standby_socket, "X", 1, MSG_NOSIGNAL);
        (void)kill(standby, SIGKILL);
        (void)waitpid(standby, NULL, 0);
    }
    if (supervisor_pidfd >= 0) close(supervisor_pidfd);
    if (child_uffd >= 0) close(child_uffd);
    if (primary_pidfd >= 0) close(primary_pidfd);
    if (standby_pidfd >= 0) close(standby_pidfd);
    if (owner_pidfd >= 0) close(owner_pidfd);
    for (size_t i = 0; i < 5; i++) if (exported[i] >= 0) close(exported[i]);
    for (size_t i = 0; i < 2; i++) if (peer_control[i] >= 0) close(peer_control[i]);
    if (primary_socket >= 0) close(primary_socket);
    if (standby_socket >= 0) close(standby_socket);
    if (request[0] >= 0) close(request[0]);
    if (request[1] >= 0) close(request[1]);
    if (child_pid_pipe[0] >= 0) close(child_pid_pipe[0]);
    if (child_pid_pipe[1] >= 0) close(child_pid_pipe[1]);
    if (uffd_sock[0] >= 0) close(uffd_sock[0]);
    if (uffd_sock[1] >= 0) close(uffd_sock[1]);
    if (page != MAP_FAILED) (void)munmap(page, page_size);
    return rc;
}

static int guardian_owner_death_guest_test(int wait_for_lease_expiry) {
    int results[2] = {-1,-1};
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0 || pipe(results) != 0) {
        perror("CP065 subreaper/result pipe"); return 1;
    }
    pid_t owner = fork();
    if (owner < 0) { perror("CP065 owner fork"); return 1; }
    if (owner == 0) {
        close(results[0]);
        int gate[2] = {-1,-1}, ready[2] = {-1,-1};
        int outsider_gate[2] = {-1,-1}, outsider_result_pipe[2] = {-1,-1};
        int guardian_sock=-1, standby_sock=-1;
        int guardian_pidfd=-1, standby_pidfd=-1, owner_pidfd=-1;
        int peer_control[2] = {-1,-1};
        int exported[5] = {-1,-1,-1,-1,-1};
        int outsider_fds[2] = {-1,-1};
        pid_t supervisor=-1, guardian=-1, guardian_standby=-1, outsider=-1;
        if (arcum_seal_selfcheck() != 0 || arcum_seal_init() != 0 ||
            pipe(gate) != 0 || pipe(ready) != 0) {
            perror("CP065 seal init/pipes"); goto owner_fail;
        }
        if (pipe(outsider_gate) != 0 || pipe(outsider_result_pipe) != 0 ||
            arcum_seal_test_export_reaper_fds(outsider_fds) != 0) {
            perror("CP065 outsider pipes/reaper fd export"); goto owner_fail;
        }
        outsider = fork();
        if (outsider < 0) { perror("CP065 outsider fork"); goto owner_fail; }
        if (outsider == 0) {
            close(outsider_gate[1]); close(outsider_result_pipe[0]);
            struct guardian_untrusted_gate go;
            ssize_t child_n;
            do { child_n = read(outsider_gate[0], &go, sizeof go); }
            while (child_n < 0 && errno == EINTR);
            if (child_n != (ssize_t)sizeof go || go.go != 'G' ||
                go.guardian_pid <= 0 || go.guardian_pid2 <= 0) _exit(111);
            struct guardian_untrusted_result untrusted;
            memset(&untrusted, 0, sizeof untrusted);
            uint32_t key = 0, value = 0;
            union bpf_attr attr;
            memset(&attr, 0, sizeof attr);
            attr.map_fd = (uint32_t)outsider_fds[0];
            attr.key = (uint64_t)(uintptr_t)&key;
            attr.value = (uint64_t)(uintptr_t)&value;
            errno = 0;
            untrusted.map_result = (int)syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM,
                                                 &attr, sizeof attr);
            untrusted.map_errno = errno;
            memset(&attr, 0, sizeof attr);
            attr.iter_create.link_fd = (uint32_t)outsider_fds[1];
            errno = 0;
            untrusted.iterator_result = (int)syscall(SYS_bpf, BPF_ITER_CREATE,
                                                      &attr, sizeof attr);
            untrusted.iterator_errno = errno;
            errno = 0;
            untrusted.kill_result = kill(go.guardian_pid, SIGKILL);
            untrusted.kill_errno = errno;
            errno = 0;
            untrusted.kill2_result = kill(go.guardian_pid2, SIGKILL);
            untrusted.kill2_errno = errno;
            do { child_n = write(outsider_result_pipe[1], &untrusted, sizeof untrusted); }
            while (child_n < 0 && errno == EINTR);
            close(outsider_gate[0]); close(outsider_result_pipe[1]);
            close(outsider_fds[0]); close(outsider_fds[1]);
            _exit(child_n == (ssize_t)sizeof untrusted ? 0 : 112);
        }
        close(outsider_gate[0]); outsider_gate[0] = -1;
        close(outsider_result_pipe[1]); outsider_result_pipe[1] = -1;
        close(outsider_fds[0]); outsider_fds[0] = -1;
        close(outsider_fds[1]); outsider_fds[1] = -1;

        supervisor = fork();
        if (supervisor < 0) { perror("CP065 supervisor fork"); goto owner_fail; }
        if (supervisor == 0) {
            close(gate[1]); close(ready[0]);
            uint64_t expiry=0; ssize_t n;
            do { n=read(gate[0],&expiry,sizeof expiry); } while(n<0&&errno==EINTR);
            close(gate[0]);
            if(n!=(ssize_t)sizeof expiry || !expiry) _exit(104);
            pid_t workload=fork();
            if(workload<0) _exit(105);
            if(workload==0) { close(ready[1]); for(;;) pause(); }
            do { n=write(ready[1],&workload,sizeof workload); }
            while(n<0&&errno==EINTR);
            close(ready[1]);
            if(n!=(ssize_t)sizeof workload) _exit(106);
            for(;;) pause();
        }
        int supervisor_pidfd=(int)syscall(SYS_pidfd_open,supervisor,0);
        if(supervisor_pidfd<0 || arcum_seal_add_pidfd(supervisor_pidfd)!=0) {
            perror("CP065 supervisor enrollment");
            if(supervisor_pidfd>=0) close(supervisor_pidfd);
            goto owner_fail;
        }
        close(supervisor_pidfd);
        struct timespec now;
        if(clock_gettime(CLOCK_MONOTONIC,&now)!=0) goto owner_fail;
        uint64_t now_ns=(uint64_t)now.tv_sec*UINT64_C(1000000000)+(uint64_t)now.tv_nsec;
        const uint64_t ttl=UINT64_C(9000000000);
        if(now_ns>UINT64_MAX-ttl) { errno=EOVERFLOW; goto owner_fail; }
        uint64_t expiry=now_ns+ttl;
        uint64_t subject=((uint64_t)(uint32_t)supervisor<<32)|(uint32_t)supervisor;
        uint8_t proof[32]; memset(proof,0x65,sizeof proof);
        if(arcum_seal_authorize_supervisor(subject,1,expiry,proof)!=0) {
            explicit_bzero(proof,sizeof proof); perror("CP065 supervisor authorization");
            goto owner_fail;
        }
        explicit_bzero(proof,sizeof proof);
        ssize_t n;
        do { n=write(gate[1],&expiry,sizeof expiry); } while(n<0&&errno==EINTR);
        close(gate[1]); gate[1]=-1;
        pid_t workload=-1;
        do { n=read(ready[0],&workload,sizeof workload); } while(n<0&&errno==EINTR);
        close(ready[0]); ready[0]=-1;
        if(n!=(ssize_t)sizeof workload || workload<=0) {
            fprintf(stderr,"CP065 workload start failed n=%zd errno=%d\n",n,errno);
            goto owner_fail;
        }
        uint64_t guardian_identity=0, standby_identity=0;
        if(guardian_launch(&guardian,&guardian_sock,&guardian_identity)!=0 ||
           guardian_launch(&guardian_standby,&standby_sock,&standby_identity)!=0) {
            perror("CP065 exec Guardian pair launch"); goto owner_fail;
        }
        guardian_pidfd=(int)syscall(SYS_pidfd_open,guardian,0);
        standby_pidfd=(int)syscall(SYS_pidfd_open,guardian_standby,0);
        if(guardian_pidfd<0 || standby_pidfd<0 ||
           arcum_seal_register_guardian_pidfd_slot(guardian_pidfd,guardian_identity,1)!=0 ||
           arcum_seal_register_guardian_pidfd_slot(standby_pidfd,standby_identity,2)!=0) {
            perror("CP065 Guardian pair registration"); goto owner_fail;
        }
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, peer_control) != 0) {
            perror("CP066 Guardian completion socketpair"); goto owner_fail;
        }
        owner_pidfd=arcum_seal_guardian_export_owner_pidfd();
        if(owner_pidfd<0 || arcum_seal_guardian_export_fds(exported)!=0) {
            perror("CP065 Guardian FD export"); goto owner_fail;
        }
        int primary_fds[8]={owner_pidfd,exported[0],exported[1],exported[2],exported[3],exported[4],standby_pidfd,peer_control[0]};
        int standby_fds[8]={owner_pidfd,exported[0],exported[1],exported[2],exported[3],exported[4],guardian_pidfd,peer_control[1]};
        struct guardian_wire_message handoff={
            .magic=GUARDIAN_WIRE_MAGIC,.generation=1,.lease_expires_ns=expiry,
        };
        if(guardian_send_fds(guardian_sock,&handoff,primary_fds,8)!=0 ||
           guardian_send_fds(standby_sock,&handoff,standby_fds,8)!=0) {
            perror("CP065 Guardian pair FD handoff"); goto owner_fail;
        }
        for(size_t i=0;i<5;i++){close(exported[i]);exported[i]=-1;}
        close(peer_control[0]); peer_control[0] = -1;
        close(peer_control[1]); peer_control[1] = -1;
        close(owner_pidfd); owner_pidfd=-1;
        char ack=0, standby_ack=0;
        do { n=recv(guardian_sock,&ack,1,0); } while(n<0&&errno==EINTR);
        if(n!=1 || ack!='A') { fprintf(stderr,"CP065 primary Guardian attach ACK failed\n"); goto owner_fail; }
        do { n=recv(standby_sock,&standby_ack,1,0); } while(n<0&&errno==EINTR);
        if(n!=1 || standby_ack!='A') { fprintf(stderr,"CP065 standby Guardian attach ACK failed\n"); goto owner_fail; }
        char guardian_mode = 'P', standby_mode = 'S';
        do { n = send(standby_sock, &standby_mode, 1, MSG_NOSIGNAL); }
        while (n < 0 && errno == EINTR);
        if (n != 1) { perror("CP065 standby Guardian mode handoff"); goto owner_fail; }
        do { n = send(guardian_sock, &guardian_mode, 1, MSG_NOSIGNAL); }
        while (n < 0 && errno == EINTR);
        if (n != 1) { perror("CP065 primary Guardian mode handoff"); goto owner_fail; }
        if(arcum_seal_arm()!=0 || arcum_seccomp_deny_dangerous()!=0) {
            perror("CP065 ARM/owner seccomp"); goto owner_fail;
        }
        errno = 0;
        int owner_guardian_kill = kill(guardian, SIGKILL);
        int owner_guardian_kill_errno = errno;
        if (owner_guardian_kill != -1 || owner_guardian_kill_errno != EPERM) {
            fprintf(stderr, "FAIL CP065 broker owner can kill Guardian result=%d errno=%d\n",
                    owner_guardian_kill, owner_guardian_kill_errno);
            goto owner_fail;
        }
        errno = 0;
        int owner_pidfd_guardian_kill = (int)syscall(
            SYS_pidfd_send_signal, guardian_pidfd, SIGKILL, NULL, 0);
        int owner_pidfd_guardian_kill_errno = errno;
        if (owner_pidfd_guardian_kill != -1 ||
            owner_pidfd_guardian_kill_errno != EPERM) {
            fprintf(stderr, "FAIL CP065 broker owner can pidfd-signal Guardian result=%d errno=%d\n",
                    owner_pidfd_guardian_kill, owner_pidfd_guardian_kill_errno);
            goto owner_fail;
        }
        errno = 0;
        if (kill(guardian_standby, SIGKILL) != -1 || errno != EPERM) {
            fprintf(stderr, "FAIL CP066 broker owner can kill standby Guardian errno=%d\n", errno);
            goto owner_fail;
        }
        errno = 0;
        if (syscall(SYS_pidfd_send_signal, standby_pidfd, SIGKILL, NULL, 0) != -1 ||
            errno != EPERM) {
            fprintf(stderr, "FAIL CP066 broker owner can pidfd-kill standby Guardian errno=%d\n", errno);
            goto owner_fail;
        }
        puts("PASS CP065 broker owner denied SIGKILL and pidfd_send_signal against both registered Guardians after ARM");
        struct guardian_untrusted_gate outsider_go = {
            .go = 'G', .guardian_pid = guardian, .guardian_pid2 = guardian_standby,
        };
        do { n = write(outsider_gate[1], &outsider_go, sizeof outsider_go); }
        while (n < 0 && errno == EINTR);
        close(outsider_gate[1]); outsider_gate[1] = -1;
        struct guardian_untrusted_result untrusted;
        do { n = read(outsider_result_pipe[0], &untrusted, sizeof untrusted); }
        while (n < 0 && errno == EINTR);
        close(outsider_result_pipe[0]); outsider_result_pipe[0] = -1;
        int outsider_status = 0;
        pid_t outsider_wait;
        do { outsider_wait = waitpid(outsider, &outsider_status, 0); }
        while (outsider_wait < 0 && errno == EINTR);
        if (n != (ssize_t)sizeof untrusted || outsider_wait != outsider ||
            !WIFEXITED(outsider_status) || WEXITSTATUS(outsider_status) != 0 ||
            untrusted.map_result != -1 || untrusted.map_errno != EPERM ||
            untrusted.iterator_result != -1 || untrusted.iterator_errno != EPERM ||
            untrusted.kill_result != -1 || untrusted.kill_errno != EPERM ||
            untrusted.kill2_result != -1 || untrusted.kill2_errno != EPERM) {
            fprintf(stderr, "FAIL CP065 outsider authority map=%d/%d iter=%d/%d guardian-kill=%d/%d wait=%d status=%d\n",
                    untrusted.map_result, untrusted.map_errno,
                    untrusted.iterator_result, untrusted.iterator_errno,
                    untrusted.kill_result, untrusted.kill_errno,
                    outsider_wait, outsider_status);
            fprintf(stderr, "CP066 standby kill=%d/%d\n",
                    untrusted.kill2_result, untrusted.kill2_errno);
            goto owner_fail;
        }
        puts("PASS CP065 unrelated process denied BPF lookup, iterator creation and SIGKILL against both Guardians after ARM");

        struct guardian_test_result report={
            .owner=getpid(),.supervisor=supervisor,.workload=workload,
            .guardian=guardian,.guardian_standby=guardian_standby,
            .owner_waits_for_guardian = wait_for_lease_expiry ? 1U : 0U,
        };
        do { n=write(results[1],&report,sizeof report); } while(n<0&&errno==EINTR);
        if(n!=(ssize_t)sizeof report) _exit(107);
        close(guardian_sock); close(standby_sock); close(guardian_pidfd); close(standby_pidfd); close(results[1]);
        if (wait_for_lease_expiry) {
            int guardian_status = 0;
            pid_t guardian_wait;
            do { guardian_wait = waitpid(guardian, &guardian_status, 0); }
            while (guardian_wait < 0 && errno == EINTR);
            if (guardian_wait != guardian || !WIFEXITED(guardian_status) ||
                WEXITSTATUS(guardian_status) != 0)
                _exit(109);
            do { guardian_wait = waitpid(guardian_standby, &guardian_status, 0); }
            while (guardian_wait < 0 && errno == EINTR);
            if (guardian_wait != guardian_standby || !WIFEXITED(guardian_status) ||
                WEXITSTATUS(guardian_status) != 0)
                _exit(110);
        }
        _exit(0);

owner_fail:
        if (gate[0] >= 0) close(gate[0]);
        if (gate[1] >= 0) close(gate[1]);
        if (ready[0] >= 0) close(ready[0]);
        if (ready[1] >= 0) close(ready[1]);
        if (outsider_gate[0] >= 0) close(outsider_gate[0]);
        if (outsider_gate[1] >= 0) close(outsider_gate[1]);
        if (outsider_result_pipe[0] >= 0) close(outsider_result_pipe[0]);
        if (outsider_result_pipe[1] >= 0) close(outsider_result_pipe[1]);
        if (guardian_sock >= 0) close(guardian_sock);
        if (standby_sock >= 0) close(standby_sock);
        if (peer_control[0] >= 0) close(peer_control[0]);
        if (peer_control[1] >= 0) close(peer_control[1]);
        if (guardian_pidfd >= 0) close(guardian_pidfd);
        if (standby_pidfd >= 0) close(standby_pidfd);
        if(standby_pidfd>=0) close(standby_pidfd);
        if(owner_pidfd>=0) close(owner_pidfd);
        for(size_t i=0;i<5;i++) if(exported[i]>=0) close(exported[i]);
        for(size_t i=0;i<2;i++) if(outsider_fds[i]>=0) close(outsider_fds[i]);
        if (supervisor > 0) (void)kill(supervisor, SIGKILL);
        if (guardian > 0) (void)kill(guardian, SIGKILL);
        if (guardian_standby > 0) (void)kill(guardian_standby, SIGKILL);
        if (outsider > 0) (void)kill(outsider, SIGKILL);
        _exit(108);
    }
    close(results[1]);
    struct guardian_test_result report;
    ssize_t got;
    do { got=read(results[0],&report,sizeof report); } while(got<0&&errno==EINTR);
    close(results[0]);
    int status=0;
    if(got!=(ssize_t)sizeof report || waitpid(owner,&status,0)!=owner ||
       !WIFEXITED(status) || WEXITSTATUS(status)!=0) {
        fprintf(stderr,"FAIL CP065 owner exit result=%zd status=%d errno=%d\n",got,status,errno);
        return 1;
    }
    puts("PASS CP065 broker owner exited after ARM with Guardian attached");
    pid_t waited;
    if (!report.owner_waits_for_guardian) {
        do { waited=waitpid(report.guardian,&status,0); } while(waited<0&&errno==EINTR);
        if(waited!=report.guardian || !WIFEXITED(status) || WEXITSTATUS(status)!=0) {
            fprintf(stderr,"FAIL CP065 primary Guardian exit status=%d errno=%d\n",status,errno); return 1;
        }
        do { waited=waitpid(report.guardian_standby,&status,0); } while(waited<0&&errno==EINTR);
        if(waited!=report.guardian_standby || !WIFEXITED(status) || WEXITSTATUS(status)!=0) {
            fprintf(stderr,"FAIL CP065 standby Guardian exit status=%d errno=%d\n",status,errno); return 1;
        }
    }
    do { waited=waitpid(report.supervisor,&status,0); } while(waited<0&&errno==EINTR);
    if(waited!=report.supervisor || !WIFSIGNALED(status) || WTERMSIG(status)!=SIGKILL) {
        fprintf(stderr,"FAIL CP065 supervisor not reaped wait=%d status=%d errno=%d\n",waited,status,errno); return 1;
    }
    do { waited=waitpid(report.workload,&status,0); } while(waited<0&&errno==EINTR);
    if(waited!=report.workload || !WIFSIGNALED(status) || WTERMSIG(status)!=SIGKILL) {
        fprintf(stderr,"FAIL CP065 workload not reaped wait=%d status=%d errno=%d\n",waited,status,errno); return 1;
    }
    if (report.owner_waits_for_guardian) {
        puts("PASS CP065 exec-separated Guardian lease-expiry path killed/reaped supervisor and workload");
        puts("ZH065_GUARDIAN_LEASE_EXPIRY_REAPER_PASS");
    } else {
        puts("PASS CP065 exec-separated Guardian killed/reaped supervisor and workload after broker owner death");
        puts("ZH065_GUARDIAN_OWNER_DEATH_REAPER_PASS");
    }
    return 0;
}



struct guardian_failover_result {
    pid_t owner;
    pid_t supervisor;
    pid_t workload;
    pid_t primary;
    pid_t standby;
    uint64_t expiry;
    int primary_status;
    int standby_status;
    uint32_t final_progress_state;
};

static int guardian_primary_crash_failover_guest_test(uint32_t seed_progress_state,
                                                        int guardian_crash_mode) {
    int preseed_next_slot_accepted =
        (seed_progress_state & CP091_PRESEED_NEXT_SLOT_ACCEPTED) != 0;
    uint32_t progress_seed_state = seed_progress_state & 3U;
    if (seed_progress_state & CP073_REAP_TEST_HOLD)
        progress_seed_state = CP073_REAP_PROGRESS_INFLIGHT_HOLD;
    int target_exiting = (seed_progress_state & CP067_REAP_TEST_TARGET_EXITING) != 0;
    int results[2] = {-1, -1};
    int probe[2] = {-1, -1};
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0 ||
        pipe(results) != 0 || pipe(probe) != 0) {
        perror("CP066 subreaper/results");
        return 1;
    }
    pid_t owner = fork();
    if (owner < 0) {
        perror("CP066 owner fork");
        return 1;
    }
    if (owner == 0) {
        close(results[0]);
        close(probe[1]);
        int gate[2] = {-1, -1}, ready[2] = {-1, -1};
        int primary_socket = -1, standby_socket = -1;
        int primary_pidfd = -1, standby_pidfd = -1, owner_pidfd = -1;
        int peer_control[2] = {-1, -1};
        int exported[5] = {-1, -1, -1, -1, -1};
        pid_t supervisor = -1, primary = -1, standby = -1;
        uint32_t workload_slot = UINT32_MAX;
        if (arcum_seal_selfcheck() != 0 || arcum_seal_init() != 0 ||
            pipe(gate) != 0 || pipe(ready) != 0) {
            perror("CP066 init/pipes");
            goto fail;
        }
        if (preseed_next_slot_accepted &&
            arcum_seal_test_set_reaper_progress(
                63U, CP067_REAP_PROGRESS_ACCEPTED) != 0) {
            perror("CP091 preseed next workload slot as ACCEPTED");
            goto fail;
        }
        supervisor = fork();
        if (supervisor < 0) {
            perror("CP066 supervisor fork");
            goto fail;
        }
        if (supervisor == 0) {
            close(gate[1]);
            close(ready[0]);
            uint64_t expiry = 0;
            ssize_t n;
            do { n = read(gate[0], &expiry, sizeof expiry); }
            while (n < 0 && errno == EINTR);
            if (n != (ssize_t)sizeof expiry || expiry == 0)
                _exit(120);
            char reap_mode = 0;
            do { n = read(gate[0], &reap_mode, 1); }
            while (n < 0 && errno == EINTR);
            close(gate[0]);
            if (n != 1 || (reap_mode != 'r' && reap_mode != 'n' &&
                           reap_mode != 'f'))
                _exit(120);
            if (reap_mode == 'r')
                signal(SIGCHLD, SIG_IGN);
            pid_t workload = fork();
            if (workload < 0) _exit(121);
            if (workload == 0) {
                close(ready[1]);
                close(probe[0]);
                close(results[1]);
                for (;;) pause();
            }
            do { n = write(ready[1], &workload, sizeof workload); }
            while (n < 0 && errno == EINTR);
            close(ready[1]);
            if (n != (ssize_t)sizeof workload) _exit(122);
            if (reap_mode == 'f') {
                char trigger = 0;
                do { n = read(probe[0], &trigger, 1); }
                while (n < 0 && errno == EINTR);
                if (n != 1 || trigger != 'P') _exit(125);
                errno = 0;
                pid_t late_child = fork();
                int late_errno = late_child < 0 ? errno : 0;
                if (late_child >= 0) {
                    (void)kill(late_child, SIGKILL);
                    (void)waitpid(late_child, NULL, 0);
                }
                int workload_status = 0;
                pid_t workload_wait = waitpid(workload, &workload_status, WNOHANG);
                int report_values[2] = {late_errno, (int)workload_wait};
                do { n = write(results[1], report_values, sizeof report_values); }
                while (n < 0 && errno == EINTR);
                if (n != (ssize_t)sizeof report_values) _exit(126);
            }
            for (;;) pause();
        }
        close(probe[0]);
        int supervisor_pidfd = (int)syscall(SYS_pidfd_open, supervisor, 0);
        if (supervisor_pidfd < 0 ||
            arcum_seal_add_pidfd(supervisor_pidfd) != 0) {
            perror("CP066 supervisor enroll");
            if (supervisor_pidfd >= 0) close(supervisor_pidfd);
            goto fail;
        }
        /* Keep the original pidfd open for the read-only workload-record
         * verifier's supervisor-role negative case after ARM. */
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
            goto fail;
        uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                          (uint64_t)now.tv_nsec;
        const uint64_t ttl_ns = UINT64_C(12000000000);
        if (now_ns > UINT64_MAX - ttl_ns) {
            errno = EOVERFLOW;
            goto fail;
        }
        uint64_t expiry = now_ns + ttl_ns;
        uint64_t subject = ((uint64_t)(uint32_t)supervisor << 32) |
                           (uint32_t)supervisor;
        uint8_t proof[32];
        memset(proof, 0x66, sizeof proof);
        if (arcum_seal_authorize_supervisor(subject, 1, expiry, proof) != 0) {
            explicit_bzero(proof, sizeof proof);
            perror("CP066 supervisor authorization");
            goto fail;
        }

        /* CP162: verify the lease-authorized supervisor read-only through its
         * original pidfd. The API internally uses the retained pidfd identity
         * that was enrolled by the owner thread. */
        {
            struct arcum_seal_supervisor_receipt supervisor_receipt;
            struct arcum_seal_supervisor_receipt rejected_receipt;
            uint8_t wrong_proof[32];
            memset(wrong_proof, 0x77, sizeof wrong_proof);
            if (arcum_seal_verify_supervisor_pidfd(
                    supervisor_pidfd, 1, 1, expiry, proof,
                    &supervisor_receipt) != 0 ||
                supervisor_receipt.pid != (uint32_t)supervisor ||
                supervisor_receipt.generation != 1 ||
                supervisor_receipt.policy_id != 1 ||
                supervisor_receipt.lease_expires_ns != expiry ||
                supervisor_receipt.lease_cookie == 0 ||
                supervisor_receipt.spawn_permit == 0 ||
                supervisor_receipt.inventory_slot < 64u ||
                supervisor_receipt.inventory_slot >= 128u) {
                perror("CP162 valid supervisor lease verification");
                explicit_bzero(proof, sizeof proof);
                explicit_bzero(wrong_proof, sizeof wrong_proof);
                goto fail;
            }
            errno = 0;
            if (arcum_seal_verify_supervisor_pidfd(
                    supervisor_pidfd, 2, 1, expiry, proof,
                    &rejected_receipt) == 0 || errno != ESTALE) {
                fprintf(stderr,
                        "FAIL CP162 stale supervisor generation accepted errno=%d\n",
                        errno);
                explicit_bzero(proof, sizeof proof);
                explicit_bzero(wrong_proof, sizeof wrong_proof);
                goto fail;
            }
            errno = 0;
            if (arcum_seal_verify_supervisor_pidfd(
                    supervisor_pidfd, 1, 1, expiry, wrong_proof,
                    &rejected_receipt) == 0 || errno != EKEYREJECTED) {
                fprintf(stderr,
                        "FAIL CP162 wrong supervisor proof accepted errno=%d\n",
                        errno);
                explicit_bzero(proof, sizeof proof);
                explicit_bzero(wrong_proof, sizeof wrong_proof);
                goto fail;
            }
            explicit_bzero(wrong_proof, sizeof wrong_proof);
            puts("PASS CP162 supervisor pidfd verifier binds authorized TASK_STORAGE, lease expiry, cookie, inventory and live identity");
            puts("PASS CP162 rejects stale generation and wrong lease proof without map mutation");
        }
        explicit_bzero(proof, sizeof proof);
        ssize_t n;
        do { n = write(gate[1], &expiry, sizeof expiry); }
        while (n < 0 && errno == EINTR);
        if (n != (ssize_t)sizeof expiry) goto fail;
        char reap_mode = guardian_crash_mode == 2 ? 'f' :
                         ((progress_seed_state == 1U && target_exiting) ? 'r' : 'n');
        do { n = write(gate[1], &reap_mode, 1); }
        while (n < 0 && errno == EINTR);
        if (n != 1) goto fail;
        close(gate[1]); gate[1] = -1;
        pid_t workload = -1;
        do { n = read(ready[0], &workload, sizeof workload); }
        while (n < 0 && errno == EINTR);
        close(ready[0]); ready[0] = -1;
        if (n != (ssize_t)sizeof workload || workload <= 0) {
            fprintf(stderr, "CP066 workload startup failed errno=%d\n", errno);
            goto fail;
        }

        /* CP159: verify the kernel-created workload record read-only. The
         * kernel task_alloc/fork hooks already published TASK_STORAGE,
         * inventory and (PID,start_time)->slot; do not call add_pidfd here. */
        {
            struct arcum_seal_workload_receipt receipt, rejected;
            uint32_t before_pids[128] = {0}, before_roles[128] = {0};
            uint32_t after_pids[128] = {0}, after_roles[128] = {0};
            size_t identities_before = 0, identities_after = 0;
            int workload_verify_pidfd =
                (int)syscall(SYS_pidfd_open, workload, 0);
            if (workload_verify_pidfd < 0 ||
                arcum_seal_test_inventory_snapshot(before_pids, before_roles,
                                                   128) != 128 ||
                arcum_seal_test_inventory_identity_count(&identities_before) != 0 ||
                arcum_seal_verify_workload_pidfd(workload_verify_pidfd, 1, 1,
                                                  &receipt) != 0) {
                perror("CP159 valid workload pidfd verification");
                if (workload_verify_pidfd >= 0) close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            if (receipt.pid != (uint32_t)workload ||
                receipt.group_id == 0 || receipt.generation != 1 ||
                receipt.policy_id != 1 || receipt.start_time == 0 ||
                receipt.inventory_slot >= 64u ||
                receipt.lease_expires_ns == 0 || receipt.reserved != 0) {
                fprintf(stderr,
                        "FAIL CP159 workload receipt mismatch pid=%u slot=%u group=%llu generation=%llu policy=%u start=%llu\n",
                        receipt.pid, receipt.inventory_slot,
                        (unsigned long long)receipt.group_id,
                        (unsigned long long)receipt.generation,
                        receipt.policy_id,
                        (unsigned long long)receipt.start_time);
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            pid_t untracked_probe = fork();
            if (untracked_probe < 0) {
                perror("CP159 fork untracked negative target");
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            if (untracked_probe == 0) {
                for (;;) pause();
            }
            int untracked_pidfd = (int)syscall(SYS_pidfd_open,
                                                untracked_probe, 0);
            if (untracked_pidfd < 0) {
                perror("CP159 open untracked pidfd");
                (void)kill(untracked_probe, SIGKILL);
                (void)waitpid(untracked_probe, NULL, 0);
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            errno = 0;
            if (arcum_seal_verify_workload_pidfd(untracked_pidfd, 1, 1,
                                                  &rejected) == 0 ||
                errno != ENOENT) {
                fprintf(stderr,
                        "FAIL CP159 untracked pidfd without TASK_STORAGE was accepted errno=%d\n",
                        errno);
                (void)kill(untracked_probe, SIGKILL);
                (void)waitpid(untracked_probe, NULL, 0);
                close(untracked_pidfd);
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            if (kill(untracked_probe, SIGKILL) != 0) {
                perror("CP159 kill untracked negative target");
                close(untracked_pidfd);
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            int untracked_status = 0;
            while (waitpid(untracked_probe, &untracked_status, 0) < 0) {
                if (errno == EINTR) continue;
                perror("CP159 reap untracked negative target");
                close(untracked_pidfd);
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            errno = 0;
            if (arcum_seal_verify_workload_pidfd(untracked_pidfd, 1, 1,
                                                  &rejected) == 0 ||
                errno != ESRCH) {
                fprintf(stderr,
                        "FAIL CP159 dead pidfd was accepted or lost stable identity errno=%d\n",
                        errno);
                close(untracked_pidfd);
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            close(untracked_pidfd);
            puts("PASS CP159 missing TASK_STORAGE and dead pidfd are rejected without PID-number fallback");

            errno = 0;
            if (arcum_seal_verify_workload_pidfd(workload_verify_pidfd, 2, 1,
                                                  &rejected) == 0 ||
                errno != ESTALE) {
                fprintf(stderr, "FAIL CP159 stale generation accepted errno=%d\n",
                        errno);
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            errno = 0;
            if (arcum_seal_verify_workload_pidfd(workload_verify_pidfd, 1, 2,
                                                  &rejected) == 0 ||
                errno != EKEYREJECTED) {
                fprintf(stderr, "FAIL CP159 wrong policy accepted errno=%d\n",
                        errno);
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            errno = 0;
            if (arcum_seal_verify_workload_pidfd(supervisor_pidfd, 1, 1,
                                                  &rejected) == 0 ||
                errno != EACCES) {
                fprintf(stderr, "FAIL CP159 supervisor pidfd accepted as workload errno=%d\n",
                        errno);
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            if (arcum_seal_test_inventory_snapshot(after_pids, after_roles,
                                                   128) != 128 ||
                arcum_seal_test_inventory_identity_count(&identities_after) != 0 ||
                identities_after != identities_before ||
                memcmp(before_pids, after_pids, sizeof before_pids) != 0 ||
                memcmp(before_roles, after_roles, sizeof before_roles) != 0) {
                fprintf(stderr, "FAIL CP159 verification mutated inventory/identity cardinality\n");
                close(workload_verify_pidfd);
                close(supervisor_pidfd);
                goto fail;
            }
            close(workload_verify_pidfd);
            close(supervisor_pidfd);
            puts("PASS CP159 pidfd verifier cross-checks kernel TASK_STORAGE, workload inventory, exact start-time identity and lease without mutation");
            puts("PASS CP159 rejects stale generation, wrong policy and supervisor-role pidfd");
        }
        if (preseed_next_slot_accepted) {
            uint32_t fresh_slot = UINT32_MAX;
            uint32_t fresh_progress = UINT32_MAX;
            uint32_t snapshot_pids[128] = {0}, snapshot_roles[128] = {0};
            uint64_t admission_after_fork = UINT64_MAX;
            int snapshot_count = arcum_seal_test_inventory_snapshot(
                snapshot_pids, snapshot_roles, 128);
            int found_slot = arcum_seal_test_find_inventory_slot(
                (uint32_t)workload, &fresh_slot);
            int progress_rc = arcum_seal_test_get_reaper_progress(
                63U, &fresh_progress);
            int admission_rc = arcum_seal_test_read_admission_state(
                &admission_after_fork);
            if (snapshot_count != 128 || found_slot != 0 || fresh_slot != 63U ||
                progress_rc != 0 ||
                fresh_progress != CP067_REAP_PROGRESS_UNTOUCHED ||
                admission_rc != 0 || admission_after_fork != 0) {
                fprintf(stderr,
                        "FAIL CP091 new workload publication diagnostics pid=%d found=%d slot=%u progress_rc=%d progress=%u admission_rc=%d admission=%llu snapshot=%d errno=%d\\n",
                        (int)workload, found_slot, fresh_slot, progress_rc,
                        fresh_progress, admission_rc,
                        (unsigned long long)admission_after_fork,
                        snapshot_count, errno);
                for (uint32_t i = 0; i < 128; i++) {
                    if (snapshot_pids[i] || snapshot_roles[i])
                        fprintf(stderr, "CP091_SLOT slot=%u pid=%u role=%u\\n",
                                i, snapshot_pids[i], snapshot_roles[i]);
                }
                goto fail;
            }
            workload_slot = fresh_slot;
            puts("PASS CP091 new workload publication reset the pre-seeded ACCEPTED slot to UNTOUCHED");
        }
        if (progress_seed_state != 0) {
            /* Capture the kernel-published slot while the workload is still
             * present. The target-exiting case verifies task_free removes its
             * inventory identity before Guardian takeover; the fixed progress
             * array remains addressable by this captured slot. */
            if (arcum_seal_test_find_inventory_slot((uint32_t)workload,
                                                     &workload_slot) != 0) {
                perror("CP067 find workload inventory slot before exit");
                goto fail;
            }
            if (target_exiting) {
                int workload_pidfd = (int)syscall(SYS_pidfd_open, workload, 0);
                if (workload_pidfd < 0 || kill(workload, SIGKILL) != 0) {
                    perror("CP067 preseed exiting workload");
                    if (workload_pidfd >= 0) close(workload_pidfd);
                    goto fail;
                }
                struct pollfd exited = {.fd = workload_pidfd, .events = POLLIN};
                int ready;
                do { ready = poll(&exited, 1, 3000); }
                while (ready < 0 && errno == EINTR);
                close(workload_pidfd);
                if (ready <= 0 || !(exited.revents & POLLIN)) {
                    fprintf(stderr, "CP067 workload did not enter exit before progress seed revents=0x%x\n",
                            exited.revents);
                    goto fail;
                }
                if (progress_seed_state == 1U) {
                    uint32_t stale_slot = UINT32_MAX;
                    int inventory_gone = 0;
                    for (int attempt = 0; attempt < 300; attempt++) {
                        errno = 0;
                        int slot_rc = arcum_seal_test_find_inventory_slot(
                            (uint32_t)workload, &stale_slot);
                        if (slot_rc != 0 && errno == ENOENT) {
                            inventory_gone = 1;
                            break;
                        }
                        if (slot_rc != 0) {
                            perror("CP067 task_free inventory cleanup verification");
                            goto fail;
                        }
                        struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
                        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
                    }
                    if (!inventory_gone) {
                        fprintf(stderr,
                                "FAIL CP067 task_free retained exiting workload inventory identity slot=%u after bounded wait\\n",
                                stale_slot);
                        goto fail;
                    }
                    char stat_path[64];
                    snprintf(stat_path, sizeof stat_path, "/proc/%d/stat", workload);
                    int procfs_gone = 0;
                    for (int attempt = 0; attempt < 300; attempt++) {
                        int stat_fd = open(stat_path, O_RDONLY | O_CLOEXEC);
                        if (stat_fd < 0 && errno == ENOENT) {
                            procfs_gone = 1;
                            break;
                        }
                        if (stat_fd >= 0) {
                            close(stat_fd);
                        } else if (errno != EINTR) {
                            perror("CP067 procfs auto-reap verification");
                            goto fail;
                        }
                        struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
                        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
                    }
                    if (!procfs_gone) {
                        fprintf(stderr, "FAIL CP067 exiting workload procfs entry remained after bounded wait\\n");
                        goto fail;
                    }
                    puts("PASS CP067 task_free removed exiting workload identity and procfs entry before Guardian takeover");
                }
            }
            if (arcum_seal_test_set_reaper_progress(
                    workload_slot, progress_seed_state) != 0) {
                perror("CP067 seed captured workload progress slot");
                goto fail;
            }
            printf("PASS CP067 pre-seeded progress state=%u slot=%u target_exiting=%d\n",
                   progress_seed_state, workload_slot, target_exiting);
        }
        uint64_t primary_identity = 0, standby_identity = 0;
        if (guardian_launch(&primary, &primary_socket, &primary_identity) != 0 ||
            guardian_launch(&standby, &standby_socket, &standby_identity) != 0) {
            perror("CP066 launch two exec Guardians");
            goto fail;
        }
        primary_pidfd = (int)syscall(SYS_pidfd_open, primary, 0);
        standby_pidfd = (int)syscall(SYS_pidfd_open, standby, 0);
        if (primary_pidfd < 0 || standby_pidfd < 0 ||
            arcum_seal_register_guardian_pidfd_slot(primary_pidfd,
                                                     primary_identity, 1) != 0 ||
            arcum_seal_register_guardian_pidfd_slot(standby_pidfd,
                                                     standby_identity, 2) != 0) {
            perror("CP066 register Guardian slots");
            goto fail;
        }
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, peer_control) != 0) {
            perror("CP066 failover completion socketpair"); goto fail;
        }
        owner_pidfd = arcum_seal_guardian_export_owner_pidfd();
        if (owner_pidfd < 0 || arcum_seal_guardian_export_fds(exported) != 0) {
            perror("CP066 export owner/reaper descriptors");
            goto fail;
        }
        struct guardian_wire_message handoff = {
            .magic = GUARDIAN_WIRE_MAGIC,
            .generation = 1,
            .lease_expires_ns = expiry,
        };
        int primary_fds[8] = {
            owner_pidfd, exported[0], exported[1], exported[2], exported[3],
            exported[4], standby_pidfd, peer_control[0]
        };
        int standby_fds[8] = {
            owner_pidfd, exported[0], exported[1], exported[2], exported[3],
            exported[4], primary_pidfd, peer_control[1]
        };
        if (guardian_send_fds(primary_socket, &handoff, primary_fds, 8) != 0 ||
            guardian_send_fds(standby_socket, &handoff, standby_fds, 8) != 0) {
            perror("CP066 pass Guardian FDs");
            goto fail;
        }
        for (size_t i = 0; i < 5; i++) {
            close(exported[i]);
            exported[i] = -1;
        }
        close(peer_control[0]); peer_control[0] = -1;
        close(peer_control[1]); peer_control[1] = -1;
        close(owner_pidfd); owner_pidfd = -1;
        char primary_ack = 0, standby_ack = 0;
        do { n = recv(primary_socket, &primary_ack, 1, 0); }
        while (n < 0 && errno == EINTR);
        if (n != 1 || primary_ack != 'A') {
            fprintf(stderr, "CP066 primary attach ACK failed\n");
            goto fail;
        }
        do { n = recv(standby_socket, &standby_ack, 1, 0); }
        while (n < 0 && errno == EINTR);
        if (n != 1 || standby_ack != 'A') {
            fprintf(stderr, "CP066 standby attach ACK failed\n");
            goto fail;
        }
        if (arcum_seal_arm() != 0 || arcum_seccomp_deny_dangerous() != 0) {
            perror("CP066 dual Guardian ARM/seccomp");
            goto fail;
        }
        if (guardian_crash_mode == 2) {
            uint64_t replacement_primary = primary_identity ^ (UINT64_C(1) << 32);
            uint64_t replacement_standby = standby_identity ^ (UINT64_C(1) << 32);
            if (replacement_primary == 0 || replacement_standby == 0 ||
                arcum_seal_test_guardian_reenrollment_denied(1, replacement_primary) != 0 ||
                arcum_seal_test_guardian_reenrollment_denied(2, replacement_standby) != 0) {
                perror("CP070 frozen Guardian identity map accepted re-enrollment");
                goto fail;
            }
            puts("PASS CP070 frozen Guardian slots reject post-ARM re-enrollment with EPERM");
            puts("ZH070_GUARDIAN_REENROLLMENT_FROZEN_PASS");
        }
        errno = 0;
        if (kill(primary, SIGKILL) != -1 || errno != EPERM) {
            fprintf(stderr, "FAIL CP066 broker owner killed primary Guardian errno=%d\n", errno);
            goto fail;
        }
        errno = 0;
        if (kill(standby, SIGKILL) != -1 || errno != EPERM) {
            fprintf(stderr, "FAIL CP066 broker owner killed standby Guardian errno=%d\n", errno);
            goto fail;
        }
        errno = 0;
        if (syscall(SYS_pidfd_send_signal, primary_pidfd, SIGKILL, NULL, 0) != -1 ||
            errno != EPERM) {
            fprintf(stderr, "FAIL CP066 broker owner pidfd-killed primary Guardian errno=%d\n", errno);
            goto fail;
        }
        errno = 0;
        if (syscall(SYS_pidfd_send_signal, standby_pidfd, SIGKILL, NULL, 0) != -1 ||
            errno != EPERM) {
            fprintf(stderr, "FAIL CP066 broker owner pidfd-killed standby Guardian errno=%d\n", errno);
            goto fail;
        }
        puts("PASS CP066 broker owner cannot kill either Guardian by PID or pidfd");
        char standby_mode = (guardian_crash_mode == 1 ||
                             guardian_crash_mode == 3) ? 'S' : 'X';
        char primary_mode = guardian_crash_mode == 0 ? 'Q' :
                            (guardian_crash_mode == 3 ? 'I' : 'X');
        do { n = send(standby_socket, &standby_mode, 1, MSG_NOSIGNAL); }
        while (n < 0 && errno == EINTR);
        if (n != 1) goto fail;
        do { n = send(primary_socket, &primary_mode, 1, MSG_NOSIGNAL); }
        while (n < 0 && errno == EINTR);
        if (n != 1) goto fail;

        struct guardian_failover_result report = {
            .owner = getpid(),
            .supervisor = supervisor,
            .workload = workload,
            .primary = primary,
            .standby = standby,
            .expiry = expiry,
        };
        if (guardian_crash_mode == 3) {
            char primary_progress_ready = 0;
            do { n = recv(primary_socket, &primary_progress_ready, 1, 0); }
            while (n < 0 && errno == EINTR);
            if (n != 1 || primary_progress_ready != 'I') {
                fprintf(stderr, "FAIL CP073 primary did not stop after signal-helper interruption rc-marker=%c errno=%d\\n",
                        primary_progress_ready, errno);
                goto fail;
            }
            uint32_t interrupted_state = 0;
            if (arcum_seal_test_get_reaper_progress(workload_slot,
                                                     &interrupted_state) != 0 ||
                interrupted_state != CP067_REAP_PROGRESS_INFLIGHT) {
                fprintf(stderr, "FAIL CP073 primary did not leave workload INFLIGHT state=%u errno=%d\\n",
                        interrupted_state, errno);
                goto fail;
            }
            puts("PASS CP073 primary returned after SIGKILL acceptance while workload progress remained INFLIGHT");
            char release_primary = 'K';
            do { n = send(primary_socket, &release_primary, 1, MSG_NOSIGNAL); }
            while (n < 0 && errno == EINTR);
            if (n != 1) goto fail;

            int primary_status = 0, standby_status = 0;
            pid_t waited;
            do { waited = waitpid(primary, &primary_status, 0); }
            while (waited < 0 && errno == EINTR);
            if (waited != primary || !WIFSIGNALED(primary_status) ||
                WTERMSIG(primary_status) != SIGKILL) {
                fprintf(stderr, "FAIL CP073 primary did not die before completion token status=%d\\n",
                        primary_status);
                goto fail;
            }
            do { waited = waitpid(standby, &standby_status, 0); }
            while (waited < 0 && errno == EINTR);
            if (waited != standby || !WIFEXITED(standby_status) ||
                WEXITSTATUS(standby_status) != 0) {
                fprintf(stderr, "FAIL CP073 standby did not recover interrupted reaper status=%d errno=%d\\n",
                        standby_status, errno);
                goto fail;
            }
            uint32_t final_state = 0;
            if (arcum_seal_test_get_reaper_progress(workload_slot,
                                                     &final_state) != 0 ||
                final_state != CP067_REAP_PROGRESS_ACCEPTED) {
                fprintf(stderr, "FAIL CP073 standby did not persist ACCEPTED after takeover state=%u errno=%d\\n",
                        final_state, errno);
                goto fail;
            }
            report.primary_status = primary_status;
            report.standby_status = standby_status;
            report.final_progress_state = final_state;
            puts("PASS CP073 standby resumed INFLIGHT slot and persisted ACCEPTED after primary death");
        }
        do { n = write(results[1], &report, sizeof report); }
        while (n < 0 && errno == EINTR);
        if (n != (ssize_t)sizeof report) _exit(123);
        close(primary_socket); close(standby_socket);
        close(primary_pidfd); close(standby_pidfd);
        close(results[1]);
        _exit(0);

fail:
        if (gate[0] >= 0) close(gate[0]);
        if (gate[1] >= 0) close(gate[1]);
        if (ready[0] >= 0) close(ready[0]);
        if (ready[1] >= 0) close(ready[1]);
        if (primary_socket >= 0) close(primary_socket);
        if (standby_socket >= 0) close(standby_socket);
        if (peer_control[0] >= 0) close(peer_control[0]);
        if (peer_control[1] >= 0) close(peer_control[1]);
        if (primary_pidfd >= 0) close(primary_pidfd);
        if (standby_pidfd >= 0) close(standby_pidfd);
        if (owner_pidfd >= 0) close(owner_pidfd);
        for (size_t i = 0; i < 5; i++) if (exported[i] >= 0) close(exported[i]);
        if (supervisor > 0) (void)kill(supervisor, SIGKILL);
        if (primary > 0) (void)kill(primary, SIGKILL);
        if (standby > 0) (void)kill(standby, SIGKILL);
        _exit(124);
    }

    close(results[1]);
    struct guardian_failover_result report;
    ssize_t got;
    do { got = read(results[0], &report, sizeof report); }
    while (got < 0 && errno == EINTR);
    close(probe[0]);
    int status = 0;
    if (got != (ssize_t)sizeof report ||
        waitpid(owner, &status, 0) != owner ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL CP066 owner setup status=%d errno=%d\n", status, errno);
        if (probe[1] >= 0) close(probe[1]);
        close(results[0]);
        return 1;
    }
    puts("PASS CP066 both Guardians registered in frozen slots before ARM");

    pid_t waited;
    if (guardian_crash_mode == 1) {
        do { waited = waitpid(report.primary, &status, 0); }
        while (waited < 0 && errno == EINTR);
        if (waited != report.primary || !WIFSIGNALED(status) ||
            WTERMSIG(status) != SIGKILL) {
            fprintf(stderr, "FAIL CP066 primary Guardian did not crash status=%d\n", status);
            return 1;
        }
        puts("PASS CP066 primary Guardian self-crashed after ARM");

        do { waited = waitpid(report.standby, &status, 0); }
        while (waited < 0 && errno == EINTR);
        if (waited != report.standby || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 0) {
            fprintf(stderr, "FAIL CP066 standby Guardian failover status=%d errno=%d\n",
                    status, errno);
            return 1;
        }
    } else if (guardian_crash_mode == 2) {
        do { waited = waitpid(report.standby, &status, 0); }
        while (waited < 0 && errno == EINTR);
        if (waited != report.standby || !WIFSIGNALED(status) ||
            WTERMSIG(status) != SIGKILL) {
            fprintf(stderr, "FAIL CP069 standby Guardian did not self-crash status=%d\n", status);
            return 1;
        }
        do { waited = waitpid(report.primary, &status, 0); }
        while (waited < 0 && errno == EINTR);
        if (waited != report.primary || !WIFSIGNALED(status) ||
            WTERMSIG(status) != SIGKILL) {
            fprintf(stderr, "FAIL CP069 primary Guardian did not self-crash status=%d\n", status);
            return 1;
        }
        puts("PASS CP069 both Guardians self-crashed after ARM");
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 1;
        uint64_t now_ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) +
                          (uint64_t)now.tv_nsec;
        if (now_ns < report.expiry) {
            uint64_t remaining = report.expiry - now_ns;
            struct timespec pause = {
                .tv_sec = (time_t)(remaining / UINT64_C(1000000000)),
                .tv_nsec = (long)(remaining % UINT64_C(1000000000)),
            };
            while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
        }
        char trigger = 'P';
        do { waited = (pid_t)write(probe[1], &trigger, 1); }
        while (waited < 0 && errno == EINTR);
        close(probe[1]); probe[1] = -1;
        if (waited != 1) {
            perror("CP069 late supervisor admission trigger");
            return 1;
        }
        int report_values[2] = {0, -1};
        ssize_t late_n;
        do { late_n = read(results[0], report_values, sizeof report_values); }
        while (late_n < 0 && errno == EINTR);
        if (late_n != (ssize_t)sizeof report_values || report_values[0] != EPERM) {
            fprintf(stderr, "FAIL CP069 expired supervisor fork was not denied errno=%d read=%zd\n",
                    report_values[0], late_n);
            return 1;
        }
        if (report_values[1] != 0) {
            fprintf(stderr, "FAIL CP069 supervisor did not observe existing workload alive waitpid=%d\n",
                    report_values[1]);
            return 1;
        }
        int supervisor_state = 0;
        waited = waitpid(report.supervisor, &supervisor_state, WNOHANG);
        if (waited != 0) {
            fprintf(stderr, "FAIL CP069 supervisor did not remain alive after lease expiry wait=%d status=%d errno=%d\n",
                    waited, supervisor_state, errno);
            return 1;
        }
        puts("PASS CP069 expired supervisor fork denied with EPERM while existing workload remained alive");
        puts("ZH069_DUAL_GUARDIAN_LOSS_LEASE_FAIL_CLOSED_PASS");
        close(results[0]);
        return 0;
    } else if (guardian_crash_mode == 3) {
        if (!WIFSIGNALED(report.primary_status) ||
            WTERMSIG(report.primary_status) != SIGKILL ||
            !WIFEXITED(report.standby_status) ||
            WEXITSTATUS(report.standby_status) != 0 ||
            report.final_progress_state != CP067_REAP_PROGRESS_ACCEPTED) {
            fprintf(stderr, "FAIL CP073 interrupted reaper report primary=%d standby=%d progress=%u\\n",
                    report.primary_status, report.standby_status,
                    report.final_progress_state);
            return 1;
        }
        puts("PASS CP073 standby takeover completed after primary died between signal acceptance and ACCEPTED persistence");
    } else {
        do { waited = waitpid(report.standby, &status, 0); }
        while (waited < 0 && errno == EINTR);
        if (waited != report.standby || !WIFSIGNALED(status) ||
            WTERMSIG(status) != SIGKILL) {
            fprintf(stderr, "FAIL CP068 standby Guardian did not self-crash status=%d\n", status);
            return 1;
        }
        puts("PASS CP068 standby Guardian self-crashed while primary remained active");

        do { waited = waitpid(report.primary, &status, 0); }
        while (waited < 0 && errno == EINTR);
        if (waited != report.primary || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 0) {
            fprintf(stderr, "FAIL CP068 primary Guardian did not survive standby loss status=%d errno=%d\n",
                    status, errno);
            return 1;
        }
    }

    close(probe[1]); probe[1] = -1;
    close(results[0]);
    do { waited = waitpid(report.supervisor, &status, 0); }
    while (waited < 0 && errno == EINTR);
    if (waited != report.supervisor || !WIFSIGNALED(status) ||
        WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL CP066 supervisor not reaped status=%d\n", status);
        return 1;
    }
    if (progress_seed_state == 1U && target_exiting) {
        puts("PASS CP067 standby skipped the already-reaped INFLIGHT workload slot");
    } else {
        do { waited = waitpid(report.workload, &status, 0); }
        while (waited < 0 && errno == EINTR);
        if (waited != report.workload || !WIFSIGNALED(status) ||
            WTERMSIG(status) != SIGKILL) {
            fprintf(stderr, "FAIL CP066 workload not reaped status=%d\n", status);
            return 1;
        }
    }
    if (preseed_next_slot_accepted) {
        puts("PASS CP091 standby Guardian reaped new workload admitted into the previously ACCEPTED slot");
        puts("ZH091_NEW_WORKLOAD_PROGRESS_RESET_PASS");
    }
    if (guardian_crash_mode == 1)
        puts("PASS CP066 standby Guardian detected primary pidfd death and reaped both protected members");
    else if (guardian_crash_mode == 3) {
        puts("PASS CP073 standby Guardian resumed actual signal-helper interruption and reaped both protected members");
        puts("ZH073_SIGNAL_ACCEPTED_PROGRESS_INFLIGHT_PASS");
    } else {
        puts("PASS CP068 primary Guardian reaped both protected members after standby loss");
        puts("ZH068_PRIMARY_SURVIVED_STANDBY_CRASH_PASS");
    }
    if (guardian_crash_mode == 1 && progress_seed_state == CP067_REAP_PROGRESS_ACCEPTED)
        puts("ZH067_STANDBY_SKIPPED_ACCEPTED_PROGRESS_PASS");
    else if (guardian_crash_mode == 1 && progress_seed_state == 1U && target_exiting)
        puts("ZH067_STANDBY_SKIPPED_REAPED_INFLIGHT_PASS");
    else if (guardian_crash_mode == 1 && progress_seed_state == 1U)
        puts("ZH067_STANDBY_RESUMED_INFLIGHT_LIVE_PASS");
    else if (guardian_crash_mode == 1)
        puts("ZH066_GUARDIAN_PRIMARY_CRASH_FAILOVER_PASS");
    return 0;
}



static int map_fd_custody_guest_test(void) {
    static const char pinned_map[] = "/sys/fs/bpf/arcum/zh071-map-fd-custody";
    static const char denied_pin[] = "/sys/fs/bpf/arcum/zh071-map-fd-custody-denied";
    int protected_gate[2] = {-1, -1};
    int protected_result[2] = {-1, -1};
    int foreign_gate[2] = {-1, -1};
    int foreign_result[2] = {-1, -1};
    int transfer_sock[2] = {-1, -1};
    int data_fd = -1, duplicate_fd = -1;
    pid_t protected_pid = -1, foreign_pid = -1, guardian_pid = -1;
    pid_t stale_guardian_pid = -1;
    int guardian_sock = -1, guardian_pidfd = -1;
    int stale_guardian_sock = -1, stale_guardian_pidfd = -1;
    uint64_t stale_guardian_identity = 0;
    int owner_pidfd = -1, exported[5] = {-1, -1, -1, -1, -1};
    int peer_control[2] = {-1, -1};
    uint64_t guardian_identity = 0;
    int status = 0;

    if (arcum_seal_init() != 0) {
        perror("CP071 arcum_seal_init");
        return 1;
    }

    uint32_t key = 0, value = UINT32_C(0x71c0ffee), observed = 0;
    union bpf_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = sizeof key;
    attr.value_size = sizeof value;
    attr.max_entries = 1;
    data_fd = call_bpf(BPF_MAP_CREATE, &attr);
    if (data_fd < 0) {
        perror("CP071 create pre-opened data map");
        return 1;
    }
    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)data_fd;
    attr.key = (uint64_t)(uintptr_t)&key;
    attr.value = (uint64_t)(uintptr_t)&value;
    if (call_bpf(BPF_MAP_UPDATE_ELEM, &attr) != 0) {
        perror("CP071 seed data map");
        return 1;
    }
    memset(&attr, 0, sizeof attr);
    attr.bpf_fd = (uint32_t)data_fd;
    attr.pathname = (uint64_t)(uintptr_t)pinned_map;
    if (call_bpf(BPF_OBJ_PIN, &attr) != 0) {
        perror("CP071 pin data map before ARM");
        return 1;
    }
    duplicate_fd = fcntl(data_fd, F_DUPFD_CLOEXEC, 3);
    if (duplicate_fd < 0 ||
        pipe(protected_gate) != 0 || pipe(protected_result) != 0 ||
        pipe(foreign_gate) != 0 ||
        pipe(foreign_result) != 0 ||
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, transfer_sock) != 0) {
        perror("CP071 descriptor custody setup");
        return 1;
    }

    protected_pid = fork();
    if (protected_pid < 0) {
        perror("CP071 fork protected supervisor");
        return 1;
    }
    if (protected_pid == 0) {
        close(protected_gate[1]);
        close(protected_result[0]);
        close(foreign_gate[0]); close(foreign_gate[1]);
        close(foreign_result[0]); close(foreign_result[1]);
        close(transfer_sock[0]); close(transfer_sock[1]);
        close(guardian_sock);
        close(data_fd); close(duplicate_fd);
        char byte;
        ssize_t n;
        do { n = read(protected_gate[0], &byte, 1); }
        while (n < 0 && errno == EINTR);
        if (n == 1 && byte == 'C') {
            struct namespace_clone_result result = {0};
            if (check_namespace_clone_flags_denied("enrolled supervisor",
                                                   &result) != 0)
                _exit(97);
            do { n = write(protected_result[1], &result, sizeof result); }
            while (n < 0 && errno == EINTR);
            if (n != (ssize_t)sizeof result) _exit(96);
        }
        for (;;) pause();
    }
    close(protected_gate[0]); protected_gate[0] = -1;
    close(protected_result[1]); protected_result[1] = -1;
    int protected_pidfd = (int)syscall(SYS_pidfd_open, protected_pid, 0);
    if (protected_pidfd < 0 || arcum_seal_add_pidfd(protected_pidfd) != 0) {
        perror("CP071 register protected supervisor");
        return 1;
    }
    close(protected_pidfd);
    uint8_t lease_digest[32];
    memset(lease_digest, 0x71, sizeof lease_digest);
    uint64_t supervisor_identity = ((uint64_t)(uint32_t)protected_pid << 32) |
                                   (uint32_t)protected_pid;
    if (arcum_seal_authorize_supervisor(supervisor_identity, 1, UINT64_MAX,
                                        lease_digest) != 0) {
        perror("CP071 authorize protected supervisor");
        return 1;
    }
    memset(lease_digest, 0, sizeof lease_digest);

    if (guardian_launch(&stale_guardian_pid, &stale_guardian_sock,
                        &stale_guardian_identity) != 0) {
        perror("CP072 launch pre-ARM stale Guardian");
        return 1;
    }
    stale_guardian_pidfd = (int)syscall(SYS_pidfd_open, stale_guardian_pid, 0);
    if (stale_guardian_pidfd < 0 ||
        arcum_seal_register_guardian_pidfd_slot(stale_guardian_pidfd,
                                                 stale_guardian_identity, 1) != 0) {
        perror("CP072 register pre-ARM stale Guardian");
        return 1;
    }
    errno = 0;
    if (arcum_seal_unregister_guardian_pidfd_slot(1) == 0 || errno != EBUSY) {
        fprintf(stderr, "FAIL CP072 live Guardian unregister was not rejected errno=%d\\n",
                errno);
        return 1;
    }
    puts("PASS CP072 live Guardian unregister rejected with EBUSY");
    if (kill(stale_guardian_pid, SIGKILL) != 0) {
        perror("CP072 kill stale pre-ARM Guardian");
        return 1;
    }
    struct pollfd stale_exit = {.fd = stale_guardian_pidfd, .events = POLLIN};
    int stale_ready;
    do { stale_ready = poll(&stale_exit, 1, 5000); }
    while (stale_ready < 0 && errno == EINTR);
    if (stale_ready != 1 || (stale_exit.revents & POLLIN) == 0) {
        fprintf(stderr, "FAIL CP072 stale Guardian pidfd did not signal exit ready=%d events=0x%x errno=%d\\n",
                stale_ready, stale_exit.revents, errno);
        return 1;
    }
    if (arcum_seal_unregister_guardian_pidfd_slot(1) != 0 ||
        arcum_seal_test_guardian_slot_empty(1) != 0) {
        perror("CP072 remove dead Guardian and clear identity slot before PID reap");
        return 1;
    }
    if (waitpid(stale_guardian_pid, &status, 0) != stale_guardian_pid ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL CP072 stale Guardian did not reap after slot cleanup status=%d errno=%d\\n",
                status, errno);
        return 1;
    }
    close(stale_guardian_pidfd); stale_guardian_pidfd = -1;
    close(stale_guardian_sock); stale_guardian_sock = -1;
    puts("PASS CP072 dead pre-ARM Guardian removed; slot and task storage cleared for replacement");
    puts("ZH072_PREARM_GUARDIAN_REPLACEMENT_PASS");

    if (guardian_launch(&guardian_pid, &guardian_sock, &guardian_identity) != 0) {
        perror("CP071 launch Guardian");
        return 1;
    }
    guardian_pidfd = (int)syscall(SYS_pidfd_open, guardian_pid, 0);
    if (guardian_pidfd < 0 ||
        arcum_seal_register_guardian_pidfd_slot(guardian_pidfd,
                                                 guardian_identity, 1) != 0) {
        perror("CP071 register Guardian");
        return 1;
    }
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, peer_control) != 0 ||
        (owner_pidfd = arcum_seal_guardian_export_owner_pidfd()) < 0 ||
        arcum_seal_guardian_export_fds(exported) != 0) {
        perror("CP071 export Guardian handoff descriptors");
        return 1;
    }
    struct guardian_wire_message handoff = {
        .magic = GUARDIAN_WIRE_MAGIC,
        .generation = 1,
        .lease_expires_ns = UINT64_MAX,
    };
    int guardian_fds[8] = {
        owner_pidfd, exported[0], exported[1], exported[2], exported[3],
        exported[4], guardian_pidfd, peer_control[0]
    };
    if (guardian_send_fds(guardian_sock, &handoff, guardian_fds, 8) != 0) {
        perror("CP071 send Guardian handoff");
        return 1;
    }
    for (size_t i = 0; i < 5; i++) {
        close(exported[i]);
        exported[i] = -1;
    }
    close(owner_pidfd); owner_pidfd = -1;
    close(peer_control[0]); peer_control[0] = -1;
    close(peer_control[1]); peer_control[1] = -1;
    close(guardian_pidfd); guardian_pidfd = -1;
    char guardian_ack = 0;
    ssize_t guardian_ack_n;
    do { guardian_ack_n = recv(guardian_sock, &guardian_ack, 1, 0); }
    while (guardian_ack_n < 0 && errno == EINTR);
    if (guardian_ack_n != 1 || guardian_ack != 'A') {
        fprintf(stderr, "FAIL CP071 Guardian did not acknowledge descriptor attach errno=%d\\n",
                errno);
        return 1;
    }

    foreign_pid = fork();
    if (foreign_pid < 0) {
        perror("CP071 fork foreign descriptor holder");
        return 1;
    }
    if (foreign_pid == 0) {
        close(foreign_gate[1]);
        close(foreign_result[0]);
        close(transfer_sock[0]);
        close(guardian_sock);
        close(protected_gate[1]);
        char gate_byte = 0;
        ssize_t n;
        do { n = read(foreign_gate[0], &gate_byte, 1); }
        while (n < 0 && errno == EINTR);
        char control[CMSG_SPACE(sizeof(int))];
        char transfer_byte = 0;
        struct iovec iov = {.iov_base = &transfer_byte, .iov_len = 1};
        struct msghdr message;
        memset(&message, 0, sizeof message);
        memset(control, 0, sizeof control);
        message.msg_iov = &iov;
        message.msg_iovlen = 1;
        message.msg_control = control;
        message.msg_controllen = sizeof control;
        do { n = recvmsg(transfer_sock[1], &message, MSG_CMSG_CLOEXEC); }
        while (n < 0 && errno == EINTR);
        int transferred_fd = -1;
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&message);
        if (n == 1 && cmsg && cmsg->cmsg_level == SOL_SOCKET &&
            cmsg->cmsg_type == SCM_RIGHTS &&
            cmsg->cmsg_len == CMSG_LEN(sizeof(int)))
            memcpy(&transferred_fd, CMSG_DATA(cmsg), sizeof transferred_fd);

        struct custody_result {
            int original_denied;
            int duplicate_denied;
            int transferred_denied;
            int objget_denied;
            int objpin_denied;
            int create_denied;
            int namespace_unshare_denied;
            int namespace_setns_denied;
        } result = {0};
        union bpf_attr denied;
        memset(&denied, 0, sizeof denied);
        denied.map_fd = (uint32_t)data_fd;
        denied.key = (uint64_t)(uintptr_t)&key;
        denied.value = (uint64_t)(uintptr_t)&observed;
        errno = 0;
        int rc = call_bpf(BPF_MAP_LOOKUP_ELEM, &denied);
        result.original_denied = rc == -1 && errno == EPERM;

        memset(&denied, 0, sizeof denied);
        denied.map_fd = (uint32_t)duplicate_fd;
        denied.key = (uint64_t)(uintptr_t)&key;
        denied.value = (uint64_t)(uintptr_t)&observed;
        errno = 0;
        rc = call_bpf(BPF_MAP_LOOKUP_ELEM, &denied);
        result.duplicate_denied = rc == -1 && errno == EPERM;

        memset(&denied, 0, sizeof denied);
        denied.map_fd = (uint32_t)transferred_fd;
        denied.key = (uint64_t)(uintptr_t)&key;
        denied.value = (uint64_t)(uintptr_t)&observed;
        errno = 0;
        rc = transferred_fd >= 0 ? call_bpf(BPF_MAP_LOOKUP_ELEM, &denied) : 0;
        result.transferred_denied = transferred_fd >= 0 && rc == -1 && errno == EPERM;
        if (transferred_fd >= 0) close(transferred_fd);

        memset(&denied, 0, sizeof denied);
        denied.pathname = (uint64_t)(uintptr_t)pinned_map;
        errno = 0;
        rc = call_bpf(BPF_OBJ_GET, &denied);
        result.objget_denied = rc == -1 && errno == EPERM;
        if (rc >= 0) close(rc);

        memset(&denied, 0, sizeof denied);
        denied.pathname = (uint64_t)(uintptr_t)denied_pin;
        denied.bpf_fd = (uint32_t)data_fd;
        errno = 0;
        rc = call_bpf(BPF_OBJ_PIN, &denied);
        result.objpin_denied = rc == -1 && errno == EPERM;
        if (rc >= 0) close(rc);

        memset(&denied, 0, sizeof denied);
        denied.map_type = BPF_MAP_TYPE_ARRAY;
        denied.key_size = sizeof(uint32_t);
        denied.value_size = sizeof(uint32_t);
        denied.max_entries = 1;
        errno = 0;
        rc = call_bpf(BPF_MAP_CREATE, &denied);
        result.create_denied = rc == -1 && errno == EPERM;
        if (rc >= 0) close(rc);
        if (check_namespace_syscalls_denied("injected foreign process",
                                            &result.namespace_unshare_denied,
                                            &result.namespace_setns_denied) != 0)
            result.create_denied = 0;

        ssize_t wrote = write(foreign_result[1], &result, sizeof result);
        _exit(wrote == (ssize_t)sizeof result &&
              result.original_denied && result.duplicate_denied &&
              result.transferred_denied && result.objget_denied &&
              result.objpin_denied && result.create_denied &&
              result.namespace_unshare_denied && result.namespace_setns_denied ? 0 : 1);
    }
    close(foreign_gate[0]); foreign_gate[0] = -1;
    close(foreign_result[1]); foreign_result[1] = -1;
    close(transfer_sock[1]); transfer_sock[1] = -1;
    close(duplicate_fd); duplicate_fd = -1;

    if (arcum_seal_arm() != 0) {
        perror("CP071 arm with enrolled Guardian");
        return 1;
    }
    int owner_unshare_denied = 0, owner_setns_denied = 0;
    if (check_namespace_syscalls_denied("ARM owner",
                                        &owner_unshare_denied,
                                        &owner_setns_denied) != 0)
        return 1;

    /* The enrolled supervisor still owns its full spawn quota here. The
     * production task_alloc hook must reject namespace-bearing clone paths
     * before the ordinary permit-consumption path can authorize a child. */
    if (write(protected_gate[1], "C", 1) != 1) {
        perror("CP080 trigger namespace clone checks in protected supervisor");
        return 1;
    }
    struct namespace_clone_result clone_checks = {0};
    ssize_t clone_result_n;
    do {
        clone_result_n = read(protected_result[0], &clone_checks,
                              sizeof clone_checks);
    } while (clone_result_n < 0 && errno == EINTR);
    if (clone_result_n != (ssize_t)sizeof clone_checks ||
        !clone_checks.clone_denied ||
        !clone_checks.clone3_namespace_matrix_denied ||
        !clone_checks.normal_fork_allowed ||
        clone_checks.clone3_denials != 15) {
        fprintf(stderr, "FAIL CP080 active supervisor namespace clone checks clone=%d clone3_matrix=%d clone3_denials=%u normal_fork=%d read=%zd\n",
                clone_checks.clone_denied,
                clone_checks.clone3_namespace_matrix_denied,
                clone_checks.clone3_denials, clone_checks.normal_fork_allowed,
                clone_result_n);
        return 1;
    }
    puts("ZH080_NAMESPACE_CLONE_FLAGS_PASS");

    errno = 0;
    if (arcum_seal_unregister_guardian_pidfd_slot(1) == 0 || errno != EPERM) {
        fprintf(stderr, "FAIL CP072 post-ARM Guardian replacement was not denied errno=%d\\n",
                errno);
        return 1;
    }
    puts("PASS CP072 post-ARM Guardian slot replacement denied with EPERM");
    puts("ZH072_POSTARM_GUARDIAN_REPLACEMENT_DENIED_PASS");
    char control[CMSG_SPACE(sizeof(int))];
    char transfer_byte = 'M';
    struct iovec iov = {.iov_base = &transfer_byte, .iov_len = 1};
    struct msghdr message;
    memset(&message, 0, sizeof message);
    memset(control, 0, sizeof control);
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof control;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&message);
    if (!cmsg) {
        fprintf(stderr, "CP071 SCM_RIGHTS control allocation failed\n");
        return 1;
    }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &data_fd, sizeof data_fd);
    ssize_t sent;
    do { sent = sendmsg(transfer_sock[0], &message, MSG_NOSIGNAL); }
    while (sent < 0 && errno == EINTR);
    close(transfer_sock[0]); transfer_sock[0] = -1;
    if (sent != 1 || write(foreign_gate[1], "x", 1) != 1) {
        perror("CP071 transfer pre-opened map FD after ARM");
        return 1;
    }
    struct custody_result {
        int original_denied;
        int duplicate_denied;
        int transferred_denied;
        int objget_denied;
        int objpin_denied;
        int create_denied;
        int namespace_unshare_denied;
        int namespace_setns_denied;
    } checks;
    memset(&checks, 0, sizeof checks);
    ssize_t got;
    do { got = read(foreign_result[0], &checks, sizeof checks); }
    while (got < 0 && errno == EINTR);
    if (got != (ssize_t)sizeof checks ||
        !checks.original_denied || !checks.duplicate_denied ||
        !checks.transferred_denied || !checks.objget_denied ||
        !checks.objpin_denied || !checks.create_denied ||
        !checks.namespace_unshare_denied || !checks.namespace_setns_denied) {
        fprintf(stderr,
                "FAIL CP071 map-FD custody original=%d dup=%d scm=%d objget=%d objpin=%d create=%d read=%zd\n",
                checks.original_denied, checks.duplicate_denied,
                checks.transferred_denied, checks.objget_denied,
                checks.objpin_denied, checks.create_denied, got);
        return 1;
    }
    if (waitpid(foreign_pid, &status, 0) != foreign_pid ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL CP071 foreign descriptor holder status=%d\n", status);
        return 1;
    }
    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)data_fd;
    attr.key = (uint64_t)(uintptr_t)&key;
    attr.value = (uint64_t)(uintptr_t)&observed;
    if (call_bpf(BPF_MAP_LOOKUP_ELEM, &attr) != 0 || observed != value) {
        perror("CP071 owner lost access to its map");
        return 1;
    }

    char stop = 'X';
    if (send(guardian_sock, &stop, 1, MSG_NOSIGNAL) != 1 ||
        waitpid(guardian_pid, &status, 0) != guardian_pid ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL CP071 Guardian self-stop status=%d errno=%d\n",
                status, errno);
        return 1;
    }
    close(guardian_sock);
    if (kill(protected_pid, SIGKILL) != 0 ||
        waitpid(protected_pid, &status, 0) != protected_pid ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "FAIL CP071 owner teardown of protected supervisor status=%d\n",
                status);
        return 1;
    }
    close(data_fd);
    close(foreign_gate[1]);
    close(foreign_result[0]);
    close(protected_gate[1]);
    close(protected_result[0]);
    puts("PASS CP080 injected pre-existing task: unshare/setns denied with EPERM");
    puts("PASS CP071 pre-opened, duplicated and SCM_RIGHTS-transferred BPF map FDs denied after ARM; pinned-map rediscovery, map create and pin denied; owner map lookup retained");
    puts("ZH080_NAMESPACE_SYSCALL_SECCOMP_PASS");
    puts("PASS CP080 namespace-bearing clone/clone3 rejected by production task_alloc before permit consumption");
    puts("ZH071_MAP_FD_CUSTODY_PASS");
    return 0;
}



/* CP087: a previous broker generation's bpffs namespace is not recoverable.
 * This runs only as a root child of PID 1 in a disposable QEMU guest. The production
 * initializer must fail before it creates/adopts any new object and must not
 * delete or replace the stale pin. */
static int cp087_mount_bpffs(void) {
    if (mkdir("/sys/fs/bpf", 0755) != 0 && errno != EEXIST) return -1;
    if (mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL) != 0 && errno != EBUSY)
        return -1;
    struct statfs fs;
    if (statfs("/sys/fs/bpf", &fs) != 0 ||
        fs.f_type != (long)BPF_FS_MAGIC) {
        errno = ENODEV;
        return -1;
    }
    return 0;
}

static int cp087_expect_stale_namespace_denied(void) {
    errno = 0;
    int rc = arcum_seal_init();
    int got = errno;
    if (rc == 0 || got != EEXIST) {
        fprintf(stderr,
                "FAIL CP087 stale namespace was not rejected rc=%d errno=%d expected=%d\n",
                rc, got, EEXIST);
        return -1;
    }
    return 0;
}

static int cp087_disposable_boot_token_present(void) {
    static const char marker[] = "arcum.cp087-stale-pin-disposable=1";
    int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    char buffer[4096] = {0};
    ssize_t count;
    do { count = read(fd, buffer, sizeof buffer - 1U); }
    while (count < 0 && errno == EINTR);
    close(fd);
    if (count <= 0) return 0;
    buffer[count] = 0;
    const char *at = buffer;
    while ((at = strstr(at, marker)) != NULL) {
        int left = at == buffer || at[-1] == ' ' || at[-1] == '\t' ||
                   at[-1] == '\n';
        char right = at[sizeof marker - 1U];
        if (left && (right == 0 || right == ' ' || right == '\t' ||
                     right == '\n'))
            return 1;
        at++;
    }
    return 0;
}

static int stale_bpf_pin_recovery_denial_guest_test(void) {
    if (geteuid() != 0 || getppid() != 1 ||
        !cp087_disposable_boot_token_present()) {
        fprintf(stderr, "BLOCKED CP087: disposable root guest child/token guard failed pid=%ld ppid=%ld\\n",
                (long)getpid(), (long)getppid());
        return 77;
    }
    if (cp087_mount_bpffs() != 0) {
        fprintf(stderr, "BLOCKED CP087 bpffs setup errno=%d\n", errno);
        return 77;
    }

    static const char namespace[] = "/sys/fs/bpf/arcum";
    static const char pin[] = "/sys/fs/bpf/arcum/cp087-stale-generation-map";
    if (mkdir(namespace, 0700) != 0) {
        fprintf(stderr, "FAIL CP087 create stale namespace errno=%d\n", errno);
        return 1;
    }

    union bpf_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = sizeof(uint32_t);
    attr.value_size = sizeof(uint32_t);
    attr.max_entries = 1;
    int original = call_bpf(BPF_MAP_CREATE, &attr);
    if (original < 0) {
        fprintf(stderr, "BLOCKED CP087 BPF_MAP_CREATE errno=%d\n", errno);
        return 77;
    }

    uint32_t key = 0, expected = UINT32_C(0xc0872026), observed = 0;
    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)original;
    attr.key = (uint64_t)(uintptr_t)&key;
    attr.value = (uint64_t)(uintptr_t)&expected;
    if (call_bpf(BPF_MAP_UPDATE_ELEM, &attr) != 0) {
        fprintf(stderr, "FAIL CP087 seed stale map errno=%d\n", errno);
        close(original);
        return 1;
    }

    memset(&attr, 0, sizeof attr);
    attr.bpf_fd = (uint32_t)original;
    attr.pathname = (uint64_t)(uintptr_t)pin;
    if (call_bpf(BPF_OBJ_PIN, &attr) != 0) {
        fprintf(stderr, "FAIL CP087 pin stale map errno=%d\n", errno);
        close(original);
        return 1;
    }
    close(original);

    if (cp087_expect_stale_namespace_denied() != 0) return 1;

    /* Recovery denial must be non-destructive: the exact old object remains
     * pinned, openable and readable with its original contents. */
    memset(&attr, 0, sizeof attr);
    attr.pathname = (uint64_t)(uintptr_t)pin;
    int recovered = call_bpf(BPF_OBJ_GET, &attr);
    if (recovered < 0) {
        fprintf(stderr, "FAIL CP087 stale pin disappeared after denial errno=%d\n",
                errno);
        return 1;
    }
    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)recovered;
    attr.key = (uint64_t)(uintptr_t)&key;
    attr.value = (uint64_t)(uintptr_t)&observed;
    if (call_bpf(BPF_MAP_LOOKUP_ELEM, &attr) != 0 || observed != expected) {
        fprintf(stderr,
                "FAIL CP087 stale map changed after rejection observed=%08x errno=%d\n",
                observed, errno);
        close(recovered);
        return 1;
    }
    close(recovered);
    puts("PASS CP087 stale pinned BPF map remains intact after fail-closed recovery denial");

    /* An empty but pre-existing namespace is also not adopted. */
    if (unlink(pin) != 0 || rmdir(namespace) != 0 ||
        mkdir(namespace, 0700) != 0) {
        fprintf(stderr, "FAIL CP087 prepare empty stale namespace errno=%d\n", errno);
        return 1;
    }
    if (cp087_expect_stale_namespace_denied() != 0) return 1;
    puts("PASS CP087 empty pre-existing BPF namespace is rejected without adoption");
    puts("ZH087_STALE_BPF_PIN_RECOVERY_DENIED_PASS");
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc > 1 && strcmp(argv[1], "--guardian-worker") == 0)
        return guardian_worker_main();
    if (argc > 1 && strcmp(argv[1], "--guardian-held-fork-progress-reset-race") == 0)
        return guardian_close_during_progress_reset_guest_test();
    if (argc > 1 && strcmp(argv[1], "--stale-bpf-pin-recovery") == 0)
        return stale_bpf_pin_recovery_denial_guest_test();
    if (geteuid() != 0) {
        fprintf(stderr, "must run as root in disposable guest\n");
        return 77;
    }

    if (arcum_seal_selfcheck() != 0) {
        fprintf(stderr, "FAIL arcum_seal_selfcheck\n"); return 1;
    }
    puts("PASS production seal selfcheck: BTF offsets, ptrace/kill/BPF-command branches, socket-filter and frozen-map checks");

    if (argc > 1 && strcmp(argv[1], "--map-fd-custody") == 0)
        return map_fd_custody_guest_test();
    if (argc > 1 && strcmp(argv[1], "--guardian-primary-crash-after-signal") == 0)
        return guardian_primary_crash_failover_guest_test(1U | CP073_REAP_TEST_HOLD, 3);
    if (argc > 1 && strcmp(argv[1], "--guardian-primary-crash-progress-reset") == 0)
        return guardian_primary_crash_failover_guest_test(
            CP091_PRESEED_NEXT_SLOT_ACCEPTED, 1);
    if (argc > 1 && strcmp(argv[1], "--guardian-primary-crash-failover") == 0)
        return guardian_primary_crash_failover_guest_test(0, 1);
    if (argc > 1 && strcmp(argv[1], "--guardian-both-crash-expiry-failclosed") == 0)
        return guardian_primary_crash_failover_guest_test(0, 2);
    if (argc > 1 && strcmp(argv[1], "--guardian-primary-crash-partial-progress") == 0)
        return guardian_primary_crash_failover_guest_test(CP067_REAP_PROGRESS_ACCEPTED | CP067_REAP_TEST_TARGET_EXITING, 1);
    if (argc > 1 && strcmp(argv[1], "--guardian-primary-crash-inflight-progress") == 0)
        return guardian_primary_crash_failover_guest_test(1U, 1);
    if (argc > 1 && strcmp(argv[1], "--guardian-primary-crash-inflight-exiting-progress") == 0)
        return guardian_primary_crash_failover_guest_test(1U | CP067_REAP_TEST_TARGET_EXITING, 1);
    if (argc > 1 && strcmp(argv[1], "--guardian-standby-crash-primary-active") == 0)
        return guardian_primary_crash_failover_guest_test(0, 0);
    if (argc > 1 && strcmp(argv[1], "--guardian-owner-death") == 0)
        return guardian_owner_death_guest_test(0);
    if (argc > 1 && strcmp(argv[1], "--guardian-lease-expiry") == 0)
        return guardian_owner_death_guest_test(1);
    if (argc > 1 && strcmp(argv[1], "--task-free-cleanup") == 0) {
        return task_free_inventory_cleanup_guest_test(0);
    }
    if (argc > 1 && strcmp(argv[1], "--task-free-capacity-cleanup") == 0) {
        return task_free_inventory_cleanup_guest_test(1);
    }
    if (argc > 1 && strcmp(argv[1], "--task-free-concurrent-reaper") == 0) {
        return task_free_inventory_cleanup_guest_test(2);
    }
    if (argc > 1 && strcmp(argv[1], "--task-free-capacity-primary-crash-after-signal") == 0) {
        return task_free_inventory_cleanup_guest_test(3);
    }
    if (argc > 1 && strcmp(argv[1], "--supervisor-exit-cleanup") == 0) {
        return task_free_inventory_cleanup_guest_test(0);
    }
    if (argc > 1 && strcmp(argv[1], "--lease-expiry") == 0) {
        return supervisor_lease_expiry_guest_test();
    }
    if (argc > 1 && strcmp(argv[1], "--held-fork-race") == 0) {
        return supervisor_lease_held_fork_guest_test();
    }
    if (argc > 1 && strcmp(argv[1], "--failed-fork-rollback") == 0) {
        return supervisor_lease_failed_fork_rollback_guest_test();
    }
    if (argc > 1 && strcmp(argv[1], "--pid-reuse-foreign") == 0) {
        return supervisor_lease_pid_reuse_guest_test();
    }
    if (argc > 1 && strcmp(argv[1], "--capacity-64") == 0) {
        return supervisor_lease_capacity_64_guest_test();
    }
    if (argc > 1 && strcmp(argv[1], "--two-supervisors") == 0) {
        return supervisor_lease_two_supervisor_guest_test();
    }
    if (argc > 1 && strcmp(argv[1], "--supervisor-capacity-64") == 0) {
        return supervisor_lease_capacity_64_supervisors_guest_test();
    }
    if (argc > 1 && strcmp(argv[1], "--supervisor-publication-rollback") == 0) {
        return supervisor_publication_rollback_guest_test();
    }
    if (argc > 1 && strcmp(argv[1], "--owner-death-reaper-gap") == 0) {
        return owner_death_reaper_gap_guest_test();
    }
    if (argc > 1 && strcmp(argv[1], "--bounded-index-probe") == 0) {
        return arcum_seal_test_probe_bounded_map_iterator() == 0 ? 0 : 1;
    }

    if (argc > 1 && strcmp(argv[1], "--arm-success") == 0) {
        int protected_gate[2], foreign_gate[2], foreign_result[2];
        int guardian_ready[2] = {-1, -1}, guardian_stop[2] = {-1, -1};
        int guardian_pidfd = -1;
        pid_t guardian = -1;
        int link_fds[32];
        uint32_t map_key = 0, map_value = UINT32_C(0x31c0ffee), observed = 0;
        union bpf_attr map_attr;
        static const char pinned_map[] = "/sys/fs/bpf/arcum/zh031-foreign-map";
        static const char denied_pin[] = "/sys/fs/bpf/arcum/zh031-foreign-map-denied";
        if (arcum_seal_init() != 0) { perror("full production arcum_seal_init"); return 1; }
        memset(&map_attr, 0, sizeof map_attr);
        map_attr.map_type = BPF_MAP_TYPE_ARRAY;
        map_attr.key_size = sizeof map_key;
        map_attr.value_size = sizeof map_value;
        map_attr.max_entries = 1;
        int data_fd = call_bpf(BPF_MAP_CREATE, &map_attr);
        if (data_fd < 0) { perror("pre-arm data map create"); return 1; }
        memset(&map_attr, 0, sizeof map_attr);
        map_attr.map_fd = (uint32_t)data_fd;
        map_attr.key = (uint64_t)(uintptr_t)&map_key;
        map_attr.value = (uint64_t)(uintptr_t)&map_value;
        if (call_bpf(BPF_MAP_UPDATE_ELEM, &map_attr) != 0) { perror("pre-arm data map seed"); return 1; }
        memset(&map_attr, 0, sizeof map_attr);
        map_attr.bpf_fd = (uint32_t)data_fd;
        map_attr.pathname = (uint64_t)(uintptr_t)pinned_map;
        if (call_bpf(BPF_OBJ_PIN, &map_attr) != 0) { perror("pre-arm data map pin"); return 1; }
        int nlinks = arcum_seal_test_copy_owned_link_fds(link_fds, 32);
        if (nlinks <= 0 || nlinks > 32) { perror("copy owned link FDs"); return 1; }
        int protected_result[2], second_result[2], spawn_barrier[2];
        if (pipe(protected_gate) != 0 || pipe(foreign_gate) != 0 ||
            pipe(foreign_result) != 0 || pipe(protected_result) != 0 ||
            pipe(second_result) != 0 || pipe(spawn_barrier) != 0 ||
            pipe(guardian_ready) != 0 || pipe(guardian_stop) != 0) {
            perror("pipe setup"); return 1;
        }
        pid_t protected = fork();
        if (protected < 0) { perror("fork protected"); return 1; }
        if (protected == 0) {
            close(protected_gate[1]);
            close(protected_result[0]);
            close(second_result[0]); close(second_result[1]);
            close(foreign_result[0]); close(foreign_result[1]);
            close(foreign_gate[0]); close(foreign_gate[1]);
            signal(SIGTERM, SIG_IGN);
            task_storage_supervisor_loop(protected_gate[0], protected_result[1], spawn_barrier[0]);
        }
        int protected_remote_fd = protected_gate[0];
        close(protected_gate[0]);
        close(protected_result[1]);
        long protected_pidfd = syscall(SYS_pidfd_open, protected, 0);
        if (protected_pidfd < 0) { perror("pre-arm pidfd_open"); return 1; }

        pid_t foreign = fork();
        if (foreign < 0) { perror("fork foreign holder"); return 1; }
        if (foreign == 0) {
            close(foreign_gate[1]);
            close(foreign_result[0]);
            char byte;
            ssize_t got = read(foreign_gate[0], &byte, 1);
            (void)got;
            struct foreign_result {
                int links_open;
                int create_denied;
                int lookup_denied;
                int objget_denied;
                int objpin_denied;
            } result = {0, 0, 0, 0, 0};
            for (int i = 0; i < nlinks; i++)
                if (fcntl(link_fds[i], F_GETFD) >= 0) result.links_open++;
            union bpf_attr denied;
            memset(&denied, 0, sizeof denied);
            denied.map_type = BPF_MAP_TYPE_ARRAY;
            denied.key_size = 4; denied.value_size = 4; denied.max_entries = 1;
            errno = 0;
            int denied_fd = call_bpf(BPF_MAP_CREATE, &denied);
            result.create_denied = denied_fd == -1 && errno == EPERM;
            if (denied_fd >= 0) close(denied_fd);
            memset(&denied, 0, sizeof denied);
            denied.map_fd = (uint32_t)data_fd;
            denied.key = (uint64_t)(uintptr_t)&map_key;
            denied.value = (uint64_t)(uintptr_t)&observed;
            errno = 0;
            int lookup_rc = call_bpf(BPF_MAP_LOOKUP_ELEM, &denied);
            result.lookup_denied = lookup_rc == -1 && errno == EPERM;
            if (lookup_rc >= 0) close(lookup_rc);
            memset(&denied, 0, sizeof denied);
            denied.pathname = (uint64_t)(uintptr_t)pinned_map;
            errno = 0;
            int get_rc = call_bpf(BPF_OBJ_GET, &denied);
            result.objget_denied = get_rc == -1 && errno == EPERM;
            if (get_rc >= 0) close(get_rc);
            memset(&denied, 0, sizeof denied);
            denied.pathname = (uint64_t)(uintptr_t)denied_pin;
            denied.bpf_fd = (uint32_t)data_fd;
            errno = 0;
            int pin_rc = call_bpf(BPF_OBJ_PIN, &denied);
            result.objpin_denied = pin_rc == -1 && errno == EPERM;
            if (pin_rc >= 0) close(pin_rc);
            ssize_t wrote = write(foreign_result[1], &result, sizeof result);
            _exit(wrote == sizeof result && result.links_open == 0 &&
                  result.create_denied && result.lookup_denied &&
                  result.objget_denied && result.objpin_denied ? 0 : 1);
        }
        close(foreign_gate[0]);
        close(foreign_result[1]);
        for (int i = 0; i < nlinks; i++) {
            if (fcntl(link_fds[i], F_GETFD) < 0) {
                fprintf(stderr, "FAIL owner lost link fd %d before arm\n", link_fds[i]); return 1;
            }
        }
        /* A pidfd that refers to an already reaped task must not be
         * admitted as a fresh member, even if the numeric PID is recycled. */
        int stale_gate[2];
        if (pipe(stale_gate) != 0) { perror("stale pidfd pipe"); return 1; }
        pid_t stale = fork();
        if (stale < 0) { perror("fork stale target"); return 1; }
        if (stale == 0) {
            close(stale_gate[1]);
            char byte;
            ssize_t got = read(stale_gate[0], &byte, 1);
            (void)got;
            _exit(0);
        }
        close(stale_gate[0]);
        int stale_pidfd = (int)syscall(SYS_pidfd_open, stale, 0);
        if (stale_pidfd < 0) { perror("open stale candidate pidfd"); return 1; }
        if (write(stale_gate[1], "x", 1) != 1) { perror("release stale child"); return 1; }
        int stale_status = 0;
        if (waitpid(stale, &stale_status, 0) != stale || !WIFEXITED(stale_status)) {
            fprintf(stderr, "FAIL stale candidate child did not exit"); return 1;
        }
        errno = 0;
        if (arcum_seal_add_pidfd(stale_pidfd) == 0 ||
            (errno != EINVAL && errno != ESRCH)) {
            fprintf(stderr, "FAIL reaped pidfd was admitted errno=%d", errno); return 1;
        }
        close(stale_pidfd);
        close(stale_gate[1]);

        /* Register two protected members before arm. This exercises the
         * bounded group path, not merely the compatibility single-PID API. */
        int second_gate[2];
        if (pipe(second_gate) != 0) { perror("second protected pipe"); return 1; }
        pid_t protected2 = fork();
        if (protected2 < 0) { perror("fork second protected"); return 1; }
        if (protected2 == 0) {
            close(second_gate[1]);
            close(second_result[0]);
            close(spawn_barrier[1]);
            /* protected_result[1], protected_gate[0], foreign_result[1],
             * and foreign_gate[0] were closed by the parent and their
             * descriptor numbers may now belong to second_gate. Do not
             * close stale numeric descriptors after intervening opens. */
            close(protected_result[0]);
            close(protected_gate[1]);
            close(foreign_result[0]);
            close(foreign_gate[1]);
            signal(SIGTERM, SIG_IGN);
            task_storage_supervisor_loop(second_gate[0], second_result[1], spawn_barrier[0]);
        }
        close(second_gate[0]);
        close(second_result[1]);
        close(spawn_barrier[0]);
        int protected2_pidfd = (int)syscall(SYS_pidfd_open, protected2, 0);
        if (protected2_pidfd < 0) { perror("second protected pidfd"); return 1; }
        if (arcum_seal_add_pid(protected) != 0 ||
            arcum_seal_add_pidfd(protected2_pidfd) != 0) {
            perror("register protected group members"); return 1;
        }
        close(protected2_pidfd);
        /* TASK_STORAGE registration is only pending until owner proof.
         * Both pre-enrolled workers must fail closed before lease grant. */
        if (write(protected_gate[1], "p", 1) != 1 ||
            write(second_gate[1], "p", 1) != 1) {
            perror("trigger pending-supervisor admission checks"); return 1;
        }
        struct task_spawn_result pending1, pending2;
        memset(&pending1, 0, sizeof pending1);
        memset(&pending2, 0, sizeof pending2);
        if (read(protected_result[0], &pending1, sizeof pending1) != sizeof pending1 ||
            read(second_result[0], &pending2, sizeof pending2) != sizeof pending2 ||
            !pending1.pending_spawn_denied || !pending2.pending_spawn_denied ||
            pending1.unexpected_child != 0 || pending2.unexpected_child != 0) {
            fprintf(stderr, "FAIL pending supervisors spawned before owner lease: p1=%d p2=%d unexpected=%d/%d errno=%d/%d\\n",
                    pending1.pending_spawn_denied, pending2.pending_spawn_denied,
                    pending1.unexpected_child, pending2.unexpected_child,
                    pending1.saved_errno, pending2.saved_errno);
            return 1;
        }
        puts("PASS production TASK_STORAGE admission: both pending supervisor records denied spawn before owner-signed lease");
        uint8_t test_lease_digest[32];
        memset(test_lease_digest, 0xa5, sizeof test_lease_digest);
        uint64_t protected_lease = ((uint64_t)(uint32_t)protected << 32) |
                                   (uint32_t)protected;
        uint64_t protected2_lease = ((uint64_t)(uint32_t)protected2 << 32) |
                                    (uint32_t)protected2;
        if (arcum_seal_authorize_supervisor(protected_lease, 1,
                                            UINT64_MAX, test_lease_digest) != 0 ||
            arcum_seal_authorize_supervisor(protected2_lease, 1,
                                            UINT64_MAX, test_lease_digest) != 0) {
            perror("authorize protected group supervisors"); return 1;
        }
        memset(test_lease_digest, 0, sizeof test_lease_digest);

        /* CP147: ARM now requires an active Guardian. Keep the real Guardian
         * process alive and blindfolded across ARM and the complete group
         * lifecycle exercise; do not bypass the production preflight. */
        guardian = fork();
        if (guardian < 0) { perror("fork arm-success Guardian"); return 1; }
        if (guardian == 0) {
            close(guardian_ready[0]);
            close(guardian_stop[1]);
            if (arcum_seal_guardian_prepare() != 0 ||
                cp081_write_all(guardian_ready[1], "R", 1) != 0)
                _exit(108);
            char guardian_release = 0;
            if (cp081_read_all(guardian_stop[0], &guardian_release, 1) != 0 ||
                guardian_release != 'G')
                _exit(109);
            _exit(0);
        }
        close(guardian_ready[1]); guardian_ready[1] = -1;
        close(guardian_stop[0]); guardian_stop[0] = -1;
        char guardian_ready_byte = 0;
        if (cp081_read_all(guardian_ready[0], &guardian_ready_byte, 1) != 0 ||
            guardian_ready_byte != 'R') {
            fprintf(stderr, "FAIL CP147 Guardian failed pre-ARM blindfold preparation\\n");
            return 1;
        }
        uint64_t guardian_identity = ((uint64_t)(uint32_t)guardian << 32) |
                                    (uint32_t)guardian;
        guardian_pidfd = (int)syscall(SYS_pidfd_open, guardian, 0);
        if (guardian_pidfd < 0 ||
            arcum_seal_register_guardian_pidfd(guardian_pidfd,
                                               guardian_identity) != 0) {
            perror("CP147 register active Guardian before ARM");
            return 1;
        }
        close(guardian_pidfd);
        guardian_pidfd = -1;
        puts("PASS CP147 active Guardian blindfolded and registered before ARM");

        if (arcum_seal_arm() != 0) { perror("arcum_seal_arm AArch64"); return 1; }
        uint32_t sealed = 0;
        if (arcum_seal_test_read_sealed(&sealed) != 0 || sealed != 1) {
            fprintf(stderr, "FAIL arm did not publish sealed=1 (sealed=%u)\n", sealed); return 1;
        }
        int owner_unshare_denied = 0, owner_setns_denied = 0;
        if (check_namespace_syscalls_denied("ARM owner",
                                            &owner_unshare_denied,
                                            &owner_setns_denied) != 0)
            return 1;
        if (write(protected_gate[1], "H", 1) != 1 ||
            write(second_gate[1], "h", 1) != 1 ||
            write(spawn_barrier[1], "ss", 2) != 2) {
            perror("trigger synchronized concurrent TASK_STORAGE admission"); return 1;
        }
        close(spawn_barrier[1]);
        struct task_spawn_result spawn_result, second_spawn_batch;
        memset(&spawn_result, 0, sizeof spawn_result);
        memset(&second_spawn_batch, 0, sizeof second_spawn_batch);
        if (read(protected_result[0], &spawn_result, sizeof spawn_result) != sizeof spawn_result ||
            read(second_result[0], &second_spawn_batch, sizeof second_spawn_batch) != sizeof second_spawn_batch ||
            spawn_result.children_created != 32 || spawn_result.child_fork_denied != 32 ||
            second_spawn_batch.children_created != 32 ||
            second_spawn_batch.child_fork_denied != 32 ||
            spawn_result.spawn_fork_count == 0 || spawn_result.spawn_vfork_count == 0 ||
            spawn_result.spawn_clone3_count == 0 ||
            spawn_result.spawn_clone3_pidfd_count == 0 ||
            second_spawn_batch.spawn_fork_count == 0 ||
            second_spawn_batch.spawn_vfork_count == 0 ||
            second_spawn_batch.spawn_clone3_count == 0 ||
            second_spawn_batch.spawn_clone3_pidfd_count == 0 ||
            !spawn_result.thread_created || !spawn_result.thread_spawn_denied ||
            !second_spawn_batch.thread_created || !second_spawn_batch.thread_spawn_denied ||
            spawn_result.unexpected_child != 0 ||
            second_spawn_batch.unexpected_child != 0 ||
            spawn_result.first_child_pid <= 0 ||
            !spawn_result.supervisor_sigterm_denied ||
            !spawn_result.supervisor_sigkill_denied) {
            fprintf(stderr, "FAIL concurrent TASK_STORAGE admission: A=%d/%d fork-vfork-clone3-clone3pidfd=%d/%d/%d/%d thread=%d/%d; B=%d/%d fork-vfork-clone3-clone3pidfd=%d/%d/%d/%d thread=%d/%d; unexpected=%d/%d errno=%d/%d\n",
                    spawn_result.children_created, spawn_result.child_fork_denied,
                    spawn_result.spawn_fork_count, spawn_result.spawn_vfork_count,
                    spawn_result.spawn_clone3_count, spawn_result.spawn_clone3_pidfd_count,
                    spawn_result.thread_created, spawn_result.thread_spawn_denied,
                    second_spawn_batch.children_created, second_spawn_batch.child_fork_denied,
                    second_spawn_batch.spawn_fork_count, second_spawn_batch.spawn_vfork_count,
                    second_spawn_batch.spawn_clone3_count, second_spawn_batch.spawn_clone3_pidfd_count,
                    second_spawn_batch.thread_created, second_spawn_batch.thread_spawn_denied,
                    spawn_result.unexpected_child, second_spawn_batch.unexpected_child,
                    spawn_result.saved_errno, second_spawn_batch.saved_errno);
            return 1;
        }
        if (!spawn_result.thread_sigcont_allowed ||
            !second_spawn_batch.thread_sigcont_allowed) {
            fprintf(stderr, "FAIL CP149 same-TGID sibling TASK_STORAGE thread SIGCONT: A=%d B=%d expected allowed\\n",
                    spawn_result.thread_sigcont_allowed,
                    second_spawn_batch.thread_sigcont_allowed);
            return 1;
        }
        puts("PASS CP149 same-TGID supervisor can tgkill SIGCONT to its held sibling TASK_STORAGE workload thread");
        printf("TASK_STORAGE concurrent spawn counts: supervisor-A fork/vfork/clone3/clone3-pidfd=%d/%d/%d/%d thread=%d/%d; supervisor-B=%d/%d/%d/%d thread=%d/%d\\n",
               spawn_result.spawn_fork_count, spawn_result.spawn_vfork_count,
               spawn_result.spawn_clone3_count, spawn_result.spawn_clone3_pidfd_count,
               spawn_result.thread_created, spawn_result.thread_spawn_denied,
               second_spawn_batch.spawn_fork_count, second_spawn_batch.spawn_vfork_count,
               second_spawn_batch.spawn_clone3_count, second_spawn_batch.spawn_clone3_pidfd_count,
               second_spawn_batch.thread_created, second_spawn_batch.thread_spawn_denied);
        puts("PASS concurrent TASK_STORAGE admission: two supervisors consumed 64 shared permits across fork/vfork/clone3/clone3-pidfd/pthread; nested task creation denied for all workload roles; no CAS admission loss");

        errno = 0;
        if (getpgid((pid_t)spawn_result.first_child_pid) != -1 || errno != ESRCH) {
            fprintf(stderr, "FAIL TASK_STORAGE descendant getpgid was not hidden errno=%d\\n", errno);
            return 1;
        }
        errno = 0;
        long ptrace_rc = ptrace(PTRACE_ATTACH, (pid_t)spawn_result.first_child_pid, NULL, NULL);
        if (ptrace_rc == 0) {
            (void)ptrace(PTRACE_DETACH, (pid_t)spawn_result.first_child_pid, NULL, NULL);
            fprintf(stderr, "FAIL TASK_STORAGE descendant ptrace was allowed\\n");
            return 1;
        }
        if (errno != EPERM) {
            fprintf(stderr, "FAIL TASK_STORAGE descendant ptrace errno=%d expected EPERM\\n", errno);
            return 1;
        }
        if (spawn_result.first_child_pid <= 0 ||
            second_spawn_batch.first_child_pid <= 0) {
            fprintf(stderr, "FAIL one of the two held TASK_STORAGE descendants was not recorded\n");
            return 1;
        }
        if (kill((pid_t)spawn_result.first_child_pid, SIGKILL) != 0) {
            perror("owner SIGKILL TASK_STORAGE supervisor-A descendant");
            return 1;
        }
        if (kill((pid_t)second_spawn_batch.first_child_pid, SIGKILL) != 0) {
            perror("owner SIGKILL TASK_STORAGE supervisor-B descendant");
            return 1;
        }

        /* Each supervisor reports H/h, then waits for its held workload
         * descendant to be reaped before reading another request. The owner
         * must release those descendants first; only then ask the still-live
         * supervisors to exercise their inherited seccomp namespace filter. */
        if (write(protected_gate[1], "n", 1) != 1 ||
            write(second_gate[1], "n", 1) != 1) {
            perror("request namespace seccomp checks after owner workload release");
            return 1;
        }
        struct task_spawn_result namespace_a, namespace_b;
        memset(&namespace_a, 0, sizeof namespace_a);
        memset(&namespace_b, 0, sizeof namespace_b);
        if (read(protected_result[0], &namespace_a, sizeof namespace_a) != sizeof namespace_a ||
            read(second_result[0], &namespace_b, sizeof namespace_b) != sizeof namespace_b ||
            !namespace_a.namespace_unshare_denied ||
            !namespace_a.namespace_setns_denied ||
            !namespace_b.namespace_unshare_denied ||
            !namespace_b.namespace_setns_denied ||
            namespace_a.unexpected_child != 0 || namespace_b.unexpected_child != 0) {
            fprintf(stderr, "FAIL injected supervisor namespace blindfold: A=%d/%d B=%d/%d unexpected=%d/%d\\n",
                    namespace_a.namespace_unshare_denied, namespace_a.namespace_setns_denied,
                    namespace_b.namespace_unshare_denied, namespace_b.namespace_setns_denied,
                    namespace_a.unexpected_child, namespace_b.unexpected_child);
            return 1;
        }
        puts("PASS existing TASK_STORAGE supervisors: unshare/setns denied by injected seccomp filter");
        puts("ZH080_NAMESPACE_SYSCALL_SECCOMP_PASS");
        puts("PASS production TASK_STORAGE task guards: descendant getpgid/ptrace hidden; supervisor signals denied; exact owner SIGKILL delivered to both supervisor descendants");

        /* CP148 positive control: the foreign holder was forked from the
         * untracked owner before ARM, is absent from both protected maps, and
         * remains alive on foreign_gate. Protected supervisors must retain
         * the existing ability to signal a genuinely untracked host task. */
        if (cp081_write_all(protected_gate[1], "u", 1) != 0 ||
            cp081_write_all(protected_gate[1], &foreign, sizeof foreign) != 0 ||
            cp081_write_all(second_gate[1], "u", 1) != 0 ||
            cp081_write_all(second_gate[1], &foreign, sizeof foreign) != 0) {
            perror("request untracked target signal positive control");
            return 1;
        }
        struct task_spawn_result untracked_a, untracked_b;
        memset(&untracked_a, 0, sizeof untracked_a);
        memset(&untracked_b, 0, sizeof untracked_b);
        if (cp081_read_all(protected_result[0], &untracked_a, sizeof untracked_a) != 0 ||
            cp081_read_all(second_result[0], &untracked_b, sizeof untracked_b) != 0 ||
            !untracked_a.untracked_signal_allowed ||
            !untracked_b.untracked_signal_allowed ||
            untracked_a.unexpected_child != 0 ||
            untracked_b.unexpected_child != 0) {
            fprintf(stderr, "FAIL CP148 untracked target signal control: A=%d errno=%d B=%d errno=%d\\n",
                    untracked_a.untracked_signal_allowed, untracked_a.saved_errno,
                    untracked_b.untracked_signal_allowed, untracked_b.saved_errno);
            return 1;
        }
        puts("PASS CP148 supervisors retain signal access to a live untracked host task");

        if (write(protected_gate[1], "b", 1) != 1 ||
            write(second_gate[1], "b", 1) != 1) {
            perror("trigger exhausted concurrent group budget check"); return 1;
        }
        struct task_spawn_result budget_a, budget_b;
        memset(&budget_a, 0, sizeof budget_a);
        memset(&budget_b, 0, sizeof budget_b);
        if (read(protected_result[0], &budget_a, sizeof budget_a) != sizeof budget_a ||
            read(second_result[0], &budget_b, sizeof budget_b) != sizeof budget_b ||
            !budget_a.budget_exhausted || !budget_b.budget_exhausted ||
            budget_a.unexpected_child != 0 || budget_b.unexpected_child != 0) {
            fprintf(stderr, "FAIL shared budget not exhausted for both supervisors: a=%d b=%d unexpected=%d/%d\\n",
                    budget_a.budget_exhausted, budget_b.budget_exhausted,
                    budget_a.unexpected_child, budget_b.unexpected_child);
            return 1;
        }
        puts("PASS shared TASK_STORAGE budget exhaustion: both supervisors see zero permits after 64 concurrent admissions");
        errno = 0;
        long pfd = syscall(SYS_pidfd_open, protected, 0);
        if (pfd >= 0) { close((int)pfd); fprintf(stderr, "FAIL pidfd_open escaped blindfold\n"); return 1; }
        if (errno != ESRCH) { fprintf(stderr, "FAIL pidfd_open errno=%d expected ESRCH\n", errno); return 1; }
        errno = 0;
        long duplicated = syscall(438, protected_pidfd, protected_remote_fd, 0); /* pidfd_getfd */
        if (duplicated >= 0) { close((int)duplicated); fprintf(stderr, "FAIL pidfd_getfd escaped blindfold\n"); return 1; }
        if (errno != ESRCH) { fprintf(stderr, "FAIL pidfd_getfd errno=%d expected ESRCH\n", errno); return 1; }
        close((int)protected_pidfd);
        errno = 0;
        if (kill(protected, 0) == 0 || errno != ESRCH) {
            fprintf(stderr, "FAIL kill(pid,0) not hidden errno=%d\n", errno); return 1;
        }
        if (write(foreign_gate[1], "x", 1) != 1) { perror("release foreign holder"); return 1; }
        struct foreign_result {
            int links_open;
            int create_denied;
            int lookup_denied;
            int objget_denied;
            int objpin_denied;
        } foreign_checks;
        memset(&foreign_checks, 0, sizeof foreign_checks);
        if (read(foreign_result[0], &foreign_checks, sizeof foreign_checks) != sizeof foreign_checks ||
            foreign_checks.links_open != 0 || !foreign_checks.create_denied ||
            !foreign_checks.lookup_denied || !foreign_checks.objget_denied ||
            !foreign_checks.objpin_denied) {
            fprintf(stderr, "FAIL foreign holder: links=%d create=%d lookup=%d objget=%d objpin=%d\n",
                    foreign_checks.links_open, foreign_checks.create_denied,
                    foreign_checks.lookup_denied, foreign_checks.objget_denied,
                    foreign_checks.objpin_denied);
            return 1;
        }
        int status = 0;
        if (waitpid(foreign, &status, 0) != foreign || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "FAIL foreign link holder exit status\n"); return 1;
        }
        pid_t attacker = fork();
        if (attacker < 0) { perror("fork attacker"); return 1; }
        if (attacker == 0) {
            errno = 0;
            int rc = kill(protected, SIGTERM);
            _exit(rc == -1 && errno == EPERM ? 0 : 1);
        }
        if (waitpid(attacker, &status, 0) != attacker || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "FAIL non-owner signal was not denied by task_kill\n"); return 1;
        }
        memset(&map_attr, 0, sizeof map_attr);
        map_attr.map_fd = (uint32_t)data_fd;
        map_attr.key = (uint64_t)(uintptr_t)&map_key;
        map_attr.value = (uint64_t)(uintptr_t)&observed;
        if (call_bpf(BPF_MAP_LOOKUP_ELEM, &map_attr) != 0 || observed != map_value) {
            perror("owner BPF_MAP_LOOKUP_ELEM after arm"); return 1;
        }
        memset(&map_attr, 0, sizeof map_attr);
        map_attr.pathname = (uint64_t)(uintptr_t)pinned_map;
        int owner_get_fd = call_bpf(BPF_OBJ_GET, &map_attr);
        if (owner_get_fd < 0) { perror("owner BPF_OBJ_GET after arm"); return 1; }
        close(owner_get_fd);
        memset(&map_attr, 0, sizeof map_attr);
        map_attr.map_type = BPF_MAP_TYPE_ARRAY;
        map_attr.key_size = 4; map_attr.value_size = 4; map_attr.max_entries = 1;
        int owner_new_map = call_bpf(BPF_MAP_CREATE, &map_attr);
        if (owner_new_map < 0) { perror("owner BPF_MAP_CREATE after arm"); return 1; }
        close(owner_new_map);
        errno = 0;
        if (kill(protected, SIGUSR1) == 0 || errno != EPERM ||
            waitpid(protected, &status, WNOHANG) != 0) {
            fprintf(stderr, "FAIL owner signal outside SIGTERM/SIGKILL policy was not denied\n"); return 1;
        }
        if (kill(protected, SIGTERM) != 0) { perror("owner SIGTERM protected task"); return 1; }
        if (waitpid(protected, &status, WNOHANG) != 0) {
            fprintf(stderr, "FAIL owner SIGTERM should be permitted but ignored by test workload\n"); return 1;
        }
        if (kill(protected, SIGKILL) != 0) { perror("owner SIGKILL protected task"); return 1; }
        if (waitpid(protected, &status, 0) != protected || !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
            fprintf(stderr, "FAIL protected child was not reaped after owner SIGKILL\n"); return 1;
        }
        if (kill(protected2, SIGKILL) != 0 ||
            waitpid(protected2, &status, 0) != protected2 ||
            !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
            fprintf(stderr, "FAIL second protected group member was not retained/reaped\n"); return 1;
        }
        close(second_gate[1]);
        close(protected_gate[1]); close(protected_result[0]); close(second_result[0]);
        close(foreign_gate[1]); close(foreign_result[0]);
        int guardian_status = 0;
        if (cp081_write_all(guardian_stop[1], "G", 1) != 0 ||
            waitpid(guardian, &guardian_status, 0) != guardian ||
            !WIFEXITED(guardian_status) || WEXITSTATUS(guardian_status) != 0) {
            fprintf(stderr, "FAIL CP147 active Guardian did not shut down cleanly status=%d errno=%d\\n",
                    guardian_status, errno);
            return 1;
        }
        guardian = -1;
        close(guardian_ready[0]);
        close(guardian_stop[1]);
        puts("PASS CP147 active Guardian remained registered through ARM/group test and exited cleanly on owner release");
        puts("PASS AArch64 TASK_STORAGE group arm and stale-pidfd rejection: 18-link revocation, pre-existing map/pin command denial, owner map access, full blindfold, pidfd/signal-0 hidden, signal policy and owner shutdown");
        puts("ZH036_CONCURRENT_TASK_LIFECYCLE_PASS");
        return 0;
    }

    uint32_t key = 0, value = UINT32_C(0x5a17c0de);
    union bpf_attr attr;
    int map_fd;
    int full_init = argc > 1 && strcmp(argv[1], "--full-seal-init") == 0;
    memset(&attr, 0, sizeof attr);
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = sizeof key;
    attr.value_size = sizeof value;
    attr.max_entries = 1;
    map_fd = call_bpf(BPF_MAP_CREATE, &attr);
    if (map_fd < 0) { perror("pre-seal test map create"); return 1; }
    memset(&attr, 0, sizeof attr);
    attr.map_fd = (uint32_t)map_fd;
    attr.key = (uint64_t)(uintptr_t)&key;
    attr.value = (uint64_t)(uintptr_t)&value;
    if (call_bpf(BPF_MAP_UPDATE_ELEM, &attr) != 0) { perror("pre-seal seed map"); return 1; }

    if (full_init) {
        if (arcum_seal_init() != 0) { perror("full production arcum_seal_init / BPF verifier attach"); return 1; }
        puts("PASS full production arcum_seal_init: all 17 owned hooks loaded and pinned");
    } else {
        if (arcum_seal_test_init_command_guard() != 0) { perror("production bpf_lsm_bpf verifier/load/link"); return 1; }
        puts("PASS production bpf_lsm_bpf command program loaded and linked by the real production builder");
    }
    if (arcum_seal_test_activate_command_guard() != 0) {
        perror("test-only command-guard activation"); return 1;
    }
    puts("PASS production command guard activated with frozen exact pid_tgid owner map");
    if (full_init && test_proc_file_revoke_policy() != 0) return 1;

    if (test_owner_positive_controls(map_fd) != 0) return 1;
    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; i++) {
        if (!explicit_deny_all(commands[i].command)) continue;
        union bpf_attr zero;
        memset(&zero, 0, sizeof zero);
        errno = 0;
        int rc = call_bpf(commands[i].command, &zero);
        if (rc >= 0) close(rc);
        if (rc != -1 || errno != EPERM) {
            fprintf(stderr, "FAIL owner explicit deny-all %s rc=%d errno=%d\n",
                    commands[i].name, rc, errno);
            return 1;
        }
    }
    puts("PASS production owner explicit deny-all matrix: all eight commands return EPERM");
    if (test_owner_command_disposition() != 0) return 1;

    pthread_t thread;
    void *thread_result = NULL;
    int prc = pthread_create(&thread, NULL, sibling_thread, NULL);
    if (prc != 0 || pthread_join(thread, &thread_result) != 0 ||
        (uintptr_t)thread_result != 0) {
        fprintf(stderr, "FAIL same-TGID sibling thread was not denied BPF_MAP_CREATE\n");
        return 1;
    }
    puts("PASS production exact pid_tgid guard denies sibling thread BPF_MAP_CREATE");
    if (test_nonowner_all_commands(map_fd) != 0) {
        fprintf(stderr, "FAIL production non-owner command matrix\n"); return 1;
    }
    puts("ZH029_PRODUCTION_BPF_COMMAND_POLICY_PASS");
    return 0;
}
