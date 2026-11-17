/* Guest/host probe: secretmem and the BPF LSM seal, together.
 * As pid 1 it mounts proc/sys, prints one RESULT line, and powers off.
 * A failure to load is a result, not a crash. This is not a production arm.
 *
 * The holder keeps a 32-byte canary in a memfd_secret mapping (fd closed
 * after the pidfd_getfd check) and the same bytes in an ordinary anonymous
 * page. Before the seal, root should read the ordinary page and fail to
 * read the secret page. After the seal, ptrace_access_check should refuse
 * attach, /proc/pid/mem, and process_vm_readv for that pid only.
 */
#include "arcum.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/reboot.h>
#include <linux/bpf.h>


#ifndef __NR_memfd_secret
#define __NR_memfd_secret 447
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif

static const unsigned char k_canary[32] = {
    'A','R','C','U','M','-','D','E','K','-','C','A','N','A','R','Y',
    '0','1','2','3','4','5','6','7','a','b','c','d','e','f','g','h'
};

struct holder_info {
    uint64_t secret;
    uint64_t plain;
    int fd;
    int secret_errno;
};

static void mount_vfs(void) {
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/sys/fs", 0755);
    mkdir("/sys/fs/bpf", 0755);
    mkdir("/sys/kernel", 0755);
    mkdir("/sys/kernel/security", 0755);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mount("securityfs", "/sys/kernel/security", "securityfs", 0, NULL);
}

static void open_console(void) {
    mkdir("/dev", 0755);
    if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) != 0) {
        mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3));
        mknod("/dev/console", S_IFCHR | 0600, makedev(5, 1));
        mknod("/dev/ttyS0", S_IFCHR | 0600, makedev(4, 64));
    }
    int fd = open("/dev/console", O_RDWR | O_NOCTTY);
    if (fd < 0) fd = open("/dev/ttyS0", O_RDWR | O_NOCTTY);
    if (fd >= 0) {
        dup2(fd, 0);
        dup2(fd, 1);
        dup2(fd, 2);
        if (fd > 2) close(fd);
    }
}

static int read_small(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        snprintf(buf, cap, "errno=%d", errno);
        return -1;
    }
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) {
        snprintf(buf, cap, "errno=%d", errno);
        return -1;
    }
    buf[n] = 0;
    for (ssize_t i = 0; i < n; i++) {
        if (buf[i] == '\n' || buf[i] == '\r') buf[i] = 0;
    }
    return 0;
}

static pid_t spawn_sleeper(void) {
    int p[2];
    if (pipe(p) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        close(p[0]);
        char b = 1;
        if (write(p[1], &b, 1) != 1) _exit(1);
        close(p[1]);
        for (;;) pause();
    }
    close(p[1]);
    char b = 0;
    if (read(p[0], &b, 1) != 1) {
        kill(pid, SIGKILL);
        close(p[0]);
        return -1;
    }
    close(p[0]);
    return pid;
}

/* Child holds the canary and waits on the socket for the parent to finish
 * the open-fd pidfd_getfd check before closing the secret fd. */
static pid_t spawn_holder(int *sock, struct holder_info *info) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        close(sv[0]);
        struct holder_info h;
        memset(&h, 0, sizeof h);
        int fd = (int)syscall(__NR_memfd_secret, 0);
        if (fd < 0) {
            h.secret_errno = errno;
        } else if (ftruncate(fd, 4096) != 0) {
            h.secret_errno = errno;
            close(fd);
        } else {
            void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (m == MAP_FAILED) {
                h.secret_errno = errno;
                close(fd);
            } else {
                memcpy(m, k_canary, sizeof k_canary);
                h.secret = (uint64_t)(uintptr_t)m;
                h.fd = fd;
            }
        }
        void *plain = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (plain != MAP_FAILED) {
            memcpy(plain, k_canary, sizeof k_canary);
            h.plain = (uint64_t)(uintptr_t)plain;
        }
        if (write(sv[1], &h, sizeof h) != (ssize_t)sizeof h) _exit(1);
        char cmd = 0;
        if (read(sv[1], &cmd, 1) != 1) _exit(1);
        if (h.fd > 0) close(h.fd);
        char ack = 1;
        if (write(sv[1], &ack, 1) != 1) _exit(1);
        for (;;) pause();
    }
    close(sv[1]);
    if (read(sv[0], info, sizeof *info) != (ssize_t)sizeof *info) {
        kill(pid, SIGKILL);
        close(sv[0]);
        return -1;
    }
    *sock = sv[0];
    return pid;
}

static int holder_close_fd(int sock) {
    char cmd = 1, ack = 0;
    if (write(sock, &cmd, 1) != 1) return -1;
    if (read(sock, &ack, 1) != 1) return -1;
    return 0;
}

/* 0 = attached and detached. Positive = errno. -1 = wait failed after attach. */
static int try_attach(pid_t pid) {
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) != 0) return errno;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}

/* Attach and leave the tracee stopped. 0 = stopped. Positive = errno. */
static int attach_stop(pid_t pid) {
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) != 0) return errno;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return 0;
}

static int try_signal(pid_t pid, int sig) {
    if (kill(pid, sig) != 0) return errno;
    return 0;
}

static int still_running(pid_t pid) {
    int st = 0;
    return waitpid(pid, &st, WNOHANG) == 0;
}

static int bytes_match(const unsigned char *b, size_t n) {
    return n == sizeof k_canary && memcmp(b, k_canary, sizeof k_canary) == 0;
}

/* *err is 0 and *match is 0/1 on a full read. *err is errno on failure. */
static void pvm_read(pid_t pid, uint64_t addr, int *err, int *match) {
    unsigned char buf[32];
    struct iovec local = {.iov_base = buf, .iov_len = sizeof buf};
    struct iovec remote = {.iov_base = (void *)(uintptr_t)addr, .iov_len = sizeof buf};
    ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (n < 0) {
        *err = errno;
        *match = 0;
        return;
    }
    *err = 0;
    *match = bytes_match(buf, (size_t)n);
}

static void proc_read(pid_t pid, uint64_t addr, int *err, int *match) {
    char path[64];
    unsigned char buf[32];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        *err = errno;
        *match = 0;
        return;
    }
    ssize_t n = pread(fd, buf, sizeof buf, (off_t)addr);
    int e = n < 0 ? errno : 0;
    close(fd);
    *err = e;
    *match = e == 0 && bytes_match(buf, (size_t)n);
}

static void peek_read(pid_t pid, uint64_t addr, int *err, int *match) {
    unsigned char buf[32];
    for (size_t off = 0; off < sizeof buf; off += sizeof(unsigned long)) {
        errno = 0;
        unsigned long w = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)(addr + off), NULL);
        if (errno) {
            *err = errno;
            *match = 0;
            return;
        }
        memcpy(buf + off, &w, sizeof w);
    }
    *err = 0;
    *match = bytes_match(buf, sizeof buf);
}

/* 0 and match=1 if the duplicated fd maps the canary. Else errno. */
static void pidfd_read(pid_t pid, int remote_fd, int *err, int *match) {
    int pfd = (int)syscall(__NR_pidfd_open, pid, 0);
    if (pfd < 0) {
        *err = errno;
        *match = 0;
        return;
    }
    int dfd = (int)syscall(__NR_pidfd_getfd, pfd, remote_fd, 0);
    int e = errno;
    close(pfd);
    if (dfd < 0) {
        *err = e;
        *match = 0;
        return;
    }
    void *m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, dfd, 0);
    e = errno;
    close(dfd);
    if (m == MAP_FAILED) {
        *err = e;
        *match = 0;
        return;
    }
    *err = 0;
    *match = bytes_match(m, sizeof k_canary);
    munmap(m, 4096);
}

/* The harness owns both LSM links. Only in a disposable PID-1 guest,
 * obtain the ptrace link ID from our own fd, then fork a separate uid-0
 * attacker process with all inherited BPF FDs closed. The attacker opens
 * that exact link BY ID and attempts BPF_LINK_DETACH.
 * Never enumerate/detach unrelated system links.
 */
struct link_detach_attempt {
    int getfd_errno;
    int detach_errno;
    int acquired;
    int detached;
};

static int detach_owned_ptrace_link_as_other_root(uint32_t id,
                                                   struct link_detach_attempt *r) {
    int p[2];
    if (pipe(p) != 0) return -1;
    pid_t attacker = fork();
    if (attacker < 0) { close(p[0]); close(p[1]); return -1; }
    if (attacker == 0) {
        close(p[0]);
        /* Keep one pipe endpoint at FD 3. Drop all inherited broker-side
         * link/map FDs so link access must come through GET_FD_BY_ID. */
        if (p[1] != 3) {
            if (dup2(p[1], 3) < 0) _exit(120);
            close(p[1]);
        }
        /* close_range (Linux 5.9+) prevents inheritance of unexpected
         * high-numbered BPF FDs; fallback is for older test kernels. */
#ifdef __NR_close_range
        if (syscall(__NR_close_range, 4, ~0U, 0U) != 0)
#endif
            for (int fd = 4; fd < 65536; fd++) close(fd);
        struct link_detach_attempt result = {0};
        union bpf_attr a;
        memset(&a, 0, sizeof a);
        a.link_id = id;
        int linkfd = (int)syscall(__NR_bpf, BPF_LINK_GET_FD_BY_ID, &a, sizeof a);
        if (linkfd < 0) result.getfd_errno = errno;
        else {
            result.acquired = 1;
            memset(&a, 0, sizeof a);
            a.link_detach.link_fd = (uint32_t)linkfd;
            if (syscall(__NR_bpf, BPF_LINK_DETACH, &a, sizeof a) == 0)
                result.detached = 1;
            else result.detach_errno = errno;
            close(linkfd);
        }
        ssize_t nw = write(3, &result, sizeof result);
        close(3);
        _exit(nw == (ssize_t)sizeof result ? 0 : 121);
    }
    close(p[1]);
    ssize_t n = read(p[0], r, sizeof *r);
    close(p[0]);
    int st = 0;
    if (waitpid(attacker, &st, 0) < 0 || !WIFEXITED(st) ||
        WEXITSTATUS(st) != 0 || n != (ssize_t)sizeof *r) return -1;
    return 0;
}

static void poweroff(void) {
    if (getpid() != 1) return;
    sync();
    syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_CMD_POWER_OFF, NULL);
}

int main(void) {
    if (getpid() == 1) {
        open_console();
        mount_vfs();
    }
    struct rlimit rl = {.rlim_cur = RLIM_INFINITY, .rlim_max = RLIM_INFINITY};
    setrlimit(RLIMIT_MEMLOCK, &rl);

    char lsm[256];
    char yama[64];
    char cmd[256];
    struct utsname ut;
    snprintf(lsm, sizeof lsm, "missing");
    snprintf(yama, sizeof yama, "missing");
    snprintf(cmd, sizeof cmd, "missing");
    memset(&ut, 0, sizeof ut);
    uname(&ut);
    read_small("/sys/kernel/security/lsm", lsm, sizeof lsm);
    read_small("/proc/sys/kernel/yama/ptrace_scope", yama, sizeof yama);
    read_small("/proc/cmdline", cmd, sizeof cmd);
    int btf = access("/sys/kernel/btf/vmlinux", R_OK) == 0;
    int secretmem_flag = strstr(cmd, "secretmem.enable=") != NULL;
    /* Destructive negative test is only opt-in from a disposable PID-1 guest. */
    int try_link_detach = getpid() == 1 &&
        strstr(cmd, "arcum.link_detach_test=1") != NULL;

    struct holder_info info;
    memset(&info, 0, sizeof info);
    int hsock = -1;
    pid_t holder = spawn_holder(&hsock, &info);
    pid_t other = spawn_sleeper();

    int getfd_open_err = -1, getfd_open_match = 0;
    int getfd_closed_err = -1, getfd_closed_match = 0;
    if (holder > 0 && info.secret_errno == 0 && info.fd > 0) {
        pidfd_read(holder, info.fd, &getfd_open_err, &getfd_open_match);
        if (holder_close_fd(hsock) != 0) getfd_closed_err = -1;
        else pidfd_read(holder, info.fd, &getfd_closed_err, &getfd_closed_match);
    }

    int attach_before = holder > 0 ? attach_stop(holder) : -1;
    int peek_sec_err = -1, peek_sec_match = 0;
    int peek_plain_err = -1, peek_plain_match = 0;
    if (attach_before == 0 && info.secret) peek_read(holder, info.secret, &peek_sec_err, &peek_sec_match);
    if (attach_before == 0 && info.plain) peek_read(holder, info.plain, &peek_plain_err, &peek_plain_match);
    if (attach_before == 0) ptrace(PTRACE_DETACH, holder, NULL, NULL);

    int proc_sec_b_err = -1, proc_sec_b_match = 0;
    int proc_plain_b_err = -1, proc_plain_b_match = 0;
    int pvm_sec_b_err = -1, pvm_sec_b_match = 0;
    int pvm_plain_b_err = -1, pvm_plain_b_match = 0;
    if (holder > 0 && info.secret) {
        proc_read(holder, info.secret, &proc_sec_b_err, &proc_sec_b_match);
        pvm_read(holder, info.secret, &pvm_sec_b_err, &pvm_sec_b_match);
    }
    if (holder > 0 && info.plain) {
        proc_read(holder, info.plain, &proc_plain_b_err, &proc_plain_b_match);
        pvm_read(holder, info.plain, &pvm_plain_b_err, &pvm_plain_b_match);
    }

    int seal_rc = arcum_seal_init();
    int seal_errno = seal_rc == 0 ? 0 : errno;
    int add_rc = -1, arm_rc = -1;
    if (seal_rc == 0 && holder > 0) {
        add_rc = arcum_seal_add_pid(holder);
        arm_rc = arcum_seal_arm();
    }

    int attach_after = holder > 0 ? try_attach(holder) : -1;
    int attach_other = other > 0 ? try_attach(other) : -1;
    int proc_sec_a_err = -1, proc_sec_a_match = 0;
    int proc_plain_a_err = -1, proc_plain_a_match = 0;
    int pvm_sec_a_err = -1, pvm_sec_a_match = 0;
    int pvm_plain_a_err = -1, pvm_plain_a_match = 0;
    if (holder > 0 && info.secret) {
        proc_read(holder, info.secret, &proc_sec_a_err, &proc_sec_a_match);
        pvm_read(holder, info.secret, &pvm_sec_a_err, &pvm_sec_a_match);
    }
    if (holder > 0 && info.plain) {
        proc_read(holder, info.plain, &proc_plain_a_err, &proc_plain_a_match);
        pvm_read(holder, info.plain, &pvm_plain_a_err, &pvm_plain_a_match);
    }
    int sigterm = holder > 0 ? try_signal(holder, SIGTERM) : -1;
    int sigkill = holder > 0 ? try_signal(holder, SIGKILL) : -1;
    usleep(100000);
    int alive = holder > 0 && still_running(holder);

    if (try_link_detach) {
        uint32_t link_id = 0;
        struct link_detach_attempt attack = {0};
        int id_rc = arm_rc == 0 && attach_after == EPERM ?
            arcum_seal_test_ptrace_link_id(&link_id) : -1;
        int id_errno = id_rc == 0 ? 0 : (arm_rc == 0 ? errno : ENOTSUP);
        int attempt_rc = id_rc == 0 ?
            detach_owned_ptrace_link_as_other_root(link_id, &attack) : -1;
        int attach_post_detach = attempt_rc == 0 ? try_attach(holder) : -1;
        const char *verdict = id_rc != 0 || attempt_rc != 0 ?
            "BLOCKED" : (attach_post_detach == 0 ? "FAIL" : "PARTIAL");
        /* FAIL means a separately forked root regained ptrace of the
         * protected canary holder. PARTIAL is not a proof of permanence. */
        printf("LINK-DETACH {\"kernel\":\"%s\",\"link_id\":%u,"
               "\"id_errno\":%d,\"getfd_errno\":%d,"
               "\"link_acquired\":%s,\"detach_errno\":%d,"
               "\"detach_called_success\":%s,\"attach_after_detach\":%d,"
               "\"verdict\":\"%s\"}\n",
               ut.release, link_id, id_errno, attack.getfd_errno,
               attack.acquired ? "true" : "false", attack.detach_errno,
               attack.detached ? "true" : "false", attach_post_detach,
               verdict);
        fflush(stdout);
    }

    printf("RESULT {\"kernel\":\"%s\",\"lsm\":\"%s\",\"yama\":\"%s\",\"btf\":%s,"
           "\"secretmem_flag\":%s,\"secret_errno\":%d,"
           "\"getfd_open\":%d,\"getfd_open_match\":%s,"
           "\"getfd_closed\":%d,\"getfd_closed_match\":%s,"
           "\"attach_before\":%d,"
           "\"peek_secret\":%d,\"peek_secret_match\":%s,"
           "\"peek_plain\":%d,\"peek_plain_match\":%s,"
           "\"proc_secret_before\":%d,\"proc_secret_before_match\":%s,"
           "\"proc_plain_before\":%d,\"proc_plain_before_match\":%s,"
           "\"pvm_secret_before\":%d,\"pvm_secret_before_match\":%s,"
           "\"pvm_plain_before\":%d,\"pvm_plain_before_match\":%s,"
           "\"seal_init\":%d,\"seal_errno\":%d,\"add_pid\":%d,\"arm\":%d,"
           "\"attach_after\":%d,\"attach_other\":%d,"
           "\"proc_secret_after\":%d,\"proc_secret_after_match\":%s,"
           "\"proc_plain_after\":%d,\"proc_plain_after_match\":%s,"
           "\"pvm_secret_after\":%d,\"pvm_secret_after_match\":%s,"
           "\"pvm_plain_after\":%d,\"pvm_plain_after_match\":%s,"
           "\"sigterm\":%d,\"sigkill\":%d,\"holder_alive\":%s}\n",
           ut.release[0] ? ut.release : "unknown",
           lsm, yama, btf ? "true" : "false",
           secretmem_flag ? "true" : "false", info.secret_errno,
           getfd_open_err, getfd_open_match ? "true" : "false",
           getfd_closed_err, getfd_closed_match ? "true" : "false",
           attach_before,
           peek_sec_err, peek_sec_match ? "true" : "false",
           peek_plain_err, peek_plain_match ? "true" : "false",
           proc_sec_b_err, proc_sec_b_match ? "true" : "false",
           proc_plain_b_err, proc_plain_b_match ? "true" : "false",
           pvm_sec_b_err, pvm_sec_b_match ? "true" : "false",
           pvm_plain_b_err, pvm_plain_b_match ? "true" : "false",
           seal_rc, seal_errno, add_rc, arm_rc,
           attach_after, attach_other,
           proc_sec_a_err, proc_sec_a_match ? "true" : "false",
           proc_plain_a_err, proc_plain_a_match ? "true" : "false",
           pvm_sec_a_err, pvm_sec_a_match ? "true" : "false",
           pvm_plain_a_err, pvm_plain_a_match ? "true" : "false",
           sigterm, sigkill, alive ? "true" : "false");
    fflush(stdout);
    (void)secretmem_flag;

    if (other > 0) kill(other, SIGKILL);
    if (holder > 0) kill(holder, SIGKILL);
    if (hsock >= 0) close(hsock);
    poweroff();
    int denied_proc = proc_plain_a_err != 0 && !proc_plain_a_match &&
                      proc_sec_a_err != 0 && !proc_sec_a_match;
    int denied_pvm = pvm_plain_a_err == EPERM && !pvm_plain_a_match &&
                     pvm_sec_a_err == EPERM && !pvm_sec_a_match;
    int ok = seal_rc == 0 && attach_after == EPERM && attach_other == 0 &&
             info.secret_errno == 0 && peek_plain_match && !peek_sec_match &&
             proc_plain_b_match && !proc_sec_b_match &&
             denied_proc && denied_pvm &&
             getfd_open_match && getfd_closed_err == EBADF && alive;
    return ok ? 0 : 2;
}
