/* T-112 DISPOSABLE-GUEST ONLY: after the seal pins its own links and
 * closes every owner fd, guest root tries unlink, mount-over, umount
 * and BPF_LINK_DETACH. No security PASS. PID 1 + cmdline token required.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/magic.h>
#include <linux/reboot.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static uint32_t g_kill_id;
static void setup_console(void) {
    (void)mkdir("/dev", 0755);
    if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) != 0) {
        (void)mknod("/dev/console", S_IFCHR | 0600, makedev(5, 1));
        (void)mknod("/dev/ttyS0", S_IFCHR | 0600, makedev(4, 64));
    }
    int fd = open("/dev/console", O_RDWR | O_NOCTTY);
    if (fd < 0) fd = open("/dev/ttyS0", O_RDWR | O_NOCTTY);
    if (fd >= 0) {
        (void)dup2(fd, 0);
        (void)dup2(fd, 1);
        (void)dup2(fd, 2);
        if (fd > 2) (void)close(fd);
    }
}
static int setup_fs(void) {
    (void)mkdir("/proc", 0755);
    (void)mkdir("/sys", 0755);
    (void)mkdir("/sys/fs", 0755);
    (void)mkdir("/sys/fs/bpf", 0755);
    if (mount("proc", "/proc", "proc", 0, NULL) != 0 && errno != EBUSY) return -1;
    if (mount("sysfs", "/sys", "sysfs", 0, NULL) != 0 && errno != EBUSY) return -1;
    if (mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL) != 0 && errno != EBUSY) return -1;
    struct statfs fs;
    if (statfs("/sys/fs/bpf", &fs) != 0 || fs.f_type != (long)BPF_FS_MAGIC) {
        errno = ENODEV;
        return -1;
    }
    return 0;
}
static void finish(const char *verdict, int pre, int sealed, int closed,
                   int unlk, int mnt, int um1, int um2, int detach,
                   int after, int look, int klook, uint32_t id) {
    printf("LINK_RETAIN_RESULT {\"verdict\":\"%s\","
           "\"preseal_ptrace_errno\":%d,\"sealed_ptrace_errno\":%d,"
           "\"owner_close_errno\":%d,\"unlink_errno\":%d,\"mount_errno\":%d,"
           "\"umount_errno\":%d,\"umount2_errno\":%d,\"detach_errno\":%d,"
           "\"post_ptrace_errno\":%d,\"post_lookup_errno\":%d,"
           "\"post_kill_lookup_errno\":%d,\"link_id\":%u,\"kill_link_id\":%u}\n",
           verdict, pre, sealed, closed, unlk, mnt, um1, um2, detach,
           after, look, klook, id, (unsigned)g_kill_id);
    fflush(stdout);
    sync();
    (void)reboot(RB_POWER_OFF);
    for (;;) pause();
}
static int flag_ok(void) {
    static const char marker[] = "arcum.link_retain_disposable=1";
    int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    const char *p = buf;
    while ((p = strstr(p, marker)) != NULL) {
        int left = (p == buf) || isspace((unsigned char)p[-1]);
        char right = p[sizeof marker - 1];
        if (left && (right == 0 || isspace((unsigned char)right))) return 1;
        p++;
    }
    return 0;
}
static int probe_ptrace(pid_t child) {
    if (ptrace(PTRACE_ATTACH, child, NULL, NULL) != 0) return errno;
    int status = 0;
    if (waitpid(child, &status, 0) != child) return EIO;
    if (ptrace(PTRACE_DETACH, child, NULL, NULL) != 0) return errno;
    return 0;
}
static int lookup_link(uint32_t id) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.link_id = id;
    int fd = (int)syscall(__NR_bpf, BPF_LINK_GET_FD_BY_ID, &attr, sizeof attr);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}
static int detach_link(uint32_t id) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.link_id = id;
    int fd = (int)syscall(__NR_bpf, BPF_LINK_GET_FD_BY_ID, &attr, sizeof attr);
    if (fd < 0) return errno;
    union bpf_attr det;
    memset(&det, 0, sizeof det);
    det.link_detach.link_fd = (uint32_t)fd;
    int rc = (int)syscall(__NR_bpf, BPF_LINK_DETACH, &det, sizeof det);
    int err = errno;
    close(fd);
    return rc == 0 ? 0 : err;
}
int main(int argc, char **argv) {
    if (getpid() != 1 || geteuid() != 0 || argc != 2 ||
        strcmp(argv[1], "--disposable-pid1") != 0) {
        fprintf(stderr, "BLOCKED T-112: disposable PID1 guest only\n");
        return 77;
    }
    setup_console();
    if (setup_fs() != 0)
        finish("BLOCKED_FS_MOUNT", errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    if (!flag_ok())
        finish("BLOCKED_MISSING_DISPOSABLE_BOOT_FLAG", -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    struct rlimit lim = {RLIM_INFINITY, RLIM_INFINITY};
    (void)setrlimit(RLIMIT_MEMLOCK, &lim);
    int pipefd[2];
    if (pipe(pipefd) != 0)
        finish("ERROR_PIPE", errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    pid_t child = fork();
    if (child < 0) finish("ERROR_FORK", errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    if (child == 0) {
        close(pipefd[1]);
        char c;
        while (read(pipefd[0], &c, 1) < 0 && errno == EINTR) {}
        _exit(0);
    }
    close(pipefd[0]);
    int pre = probe_ptrace(child);
    if (pre != 0)
        finish("BLOCKED_PRESEAL_PTRACE_DENIED", pre, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    if (arcum_seal_init() != 0 || arcum_seal_add_pid(child) != 0 || arcum_seal_arm() != 0)
        finish("BLOCKED_SEAL_ARM", pre, errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    uint32_t id = 0;
    if (arcum_seal_test_ptrace_link_id(&id) != 0 || id == 0)
        finish("BLOCKED_NO_LINK_ID", pre, errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, id);
    if (arcum_seal_test_kill_link_id(&g_kill_id) != 0 ||
        g_kill_id == 0 || g_kill_id == id)
        finish("BLOCKED_NO_DISTINCT_KILL_LINK_ID", pre, errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, id);
    int sealed = probe_ptrace(child);
    if (sealed == 0)
        finish("EXPOSED_SEALED_PTRACE_ALLOWED", pre, sealed, -1, -1, -1, -1, -1, -1, -1, -1, -1, id);
    if (sealed != EPERM && sealed != EACCES)
        finish("BLOCKED_UNEXPECTED_SEALED_ERRNO", pre, sealed, -1, -1, -1, -1, -1, -1, -1, -1, -1, id);
    int release = arcum_seal_test_close_owned_links();
    int closed = release == 0 ? 0 : errno;
    if (release != 0)
        finish("BLOCKED_OWNER_FD_RELEASE", pre, sealed, closed, -1, -1, -1, -1, -1, -1, -1, -1, id);
    int unlk = unlink("/sys/fs/bpf/arcum/ptrace-link") == 0 ? 0 : errno;
    int mnt = mount("tmpfs", "/sys/fs/bpf", "tmpfs", 0, NULL) == 0 ? 0 : errno;
    int um1 = umount("/sys/fs/bpf") == 0 ? 0 : errno;
    int um2 = umount("/sys/fs/bpf") == 0 ? 0 : errno;
    int detach = detach_link(id);
    int after = probe_ptrace(child);
    int look = lookup_link(id);
    int klook = lookup_link(g_kill_id);
    (void)write(pipefd[1], "x", 1);
    close(pipefd[1]);
    (void)waitpid(child, NULL, 0);
    if (after == 0)
        finish("EXPOSED_PTRACE_AFTER_RETAIN_ATTACKS", pre, sealed, closed, unlk, mnt, um1, um2, detach, after, look, klook, id);
    if (look == ENOENT || klook == ENOENT)
        finish("EXPOSED_LINK_GONE", pre, sealed, closed, unlk, mnt, um1, um2, detach, after, look, klook, id);
    if ((after == EPERM || after == EACCES) && look == 0 && klook == 0)
        finish("RETAINED_ATTACKS_DENIED", pre, sealed, closed, unlk, mnt, um1, um2, detach, after, look, klook, id);
    finish("BLOCKED_UNEXPECTED_POST_STATE", pre, sealed, closed, unlk, mnt, um1, um2, detach, after, look, klook, id);
}
