/* Guest/host probe: load the BPF LSM seal and see if root can still ptrace.
 * As pid 1 it mounts proc/sys, prints one RESULT line, and powers off.
 * A failure to load is a result, not a crash. This is not a production arm.
 */
#include "arcum.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/reboot.h>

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

/* The host that builds the initrd cannot mknod. Open the serial console
 * inside the guest so the RESULT line is not dropped when fd 1 was never
 * wired to /dev/console. */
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

/* 0 = attached and detached. Positive = errno. -1 = wait failed after attach. */
static int try_attach(pid_t pid) {
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) != 0) return errno;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}

static int try_signal(pid_t pid, int sig) {
    if (kill(pid, sig) != 0) return errno;
    return 0;
}

/* kill(pid, 0) is itself a task_kill LSM hook, so it cannot be used as a
 * liveness check once the seal is armed. waitpid(WNOHANG)==0 means still running. */
static int still_running(pid_t pid) {
    int st = 0;
    return waitpid(pid, &st, WNOHANG) == 0;
}

static void poweroff(void) {
    if (getpid() != 1) return;
    sync();
    syscall(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, LINUX_REBOOT_CMD_POWER_OFF, NULL);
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
    snprintf(lsm, sizeof lsm, "missing");
    snprintf(yama, sizeof yama, "missing");
    read_small("/sys/kernel/security/lsm", lsm, sizeof lsm);
    read_small("/proc/sys/kernel/yama/ptrace_scope", yama, sizeof yama);
    int btf = access("/sys/kernel/btf/vmlinux", R_OK) == 0;

    pid_t sleeper = spawn_sleeper();
    pid_t other = spawn_sleeper();
    int attach_before = sleeper > 0 ? try_attach(sleeper) : -1;

    int seal_rc = arcum_seal_init();
    int seal_errno = seal_rc == 0 ? 0 : errno;
    int add_rc = -1, arm_rc = -1;
    if (seal_rc == 0 && sleeper > 0) {
        add_rc = arcum_seal_add_pid(sleeper);
        arm_rc = arcum_seal_arm();
    }
    int attach_after = sleeper > 0 ? try_attach(sleeper) : -1;
    int attach_other = other > 0 ? try_attach(other) : -1;
    int sigterm = sleeper > 0 ? try_signal(sleeper, SIGTERM) : -1;
    int sig0 = sleeper > 0 ? try_signal(sleeper, 0) : -1;
    usleep(100000);
    int sleeper_alive = sleeper > 0 && still_running(sleeper);
    int sigkill = sleeper > 0 ? try_signal(sleeper, SIGKILL) : -1;
    int sleeper_alive_after_sigkill = sleeper > 0 && still_running(sleeper);

    printf("RESULT {\"lsm\":\"%s\",\"yama\":\"%s\",\"btf\":%s,\"attach_before\":%d,"
           "\"seal_init\":%d,\"seal_errno\":%d,\"add_pid\":%d,\"arm\":%d,"
           "\"attach_after\":%d,\"attach_other\":%d,\"sigterm\":%d,\"sig0\":%d,"
           "\"sleeper_alive_after_sigterm\":%s,\"sigkill\":%d,"
           "\"sleeper_alive_after_sigkill\":%s}\n",
           lsm, yama, btf ? "true" : "false", attach_before, seal_rc, seal_errno, add_rc, arm_rc,
           attach_after, attach_other, sigterm, sig0, sleeper_alive ? "true" : "false", sigkill,
           sleeper_alive_after_sigkill ? "true" : "false");
    fflush(stdout);

    if (other > 0) kill(other, SIGKILL);
    if (sleeper > 0 && still_running(sleeper)) kill(sleeper, SIGKILL);
    poweroff();
    return seal_rc == 0 && attach_after == EPERM ? 0 : 2;
}
