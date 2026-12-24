#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int ensure_dir(const char *p) {
    if (mkdir(p, 0755) == 0 || errno == EEXIST) return 0;
    dprintf(2, "init: mkdir %s: %s\n", p, strerror(errno));
    return -1;
}
static int do_mount(const char *src, const char *target, const char *type) {
    if (mount(src, target, type, MS_NOSUID | MS_NODEV, NULL) == 0) return 0;
    if (errno == EBUSY) return 0;
    dprintf(2, "init: mount %s on %s: %s\n", type, target, strerror(errno));
    return -1;
}
int main(int argc, char **argv) {
    (void)argc;
    ensure_dir("/proc"); ensure_dir("/sys"); ensure_dir("/dev");
    if (do_mount("proc", "/proc", "proc") != 0) return 101;
    if (do_mount("sysfs", "/sys", "sysfs") != 0) return 102;
    ensure_dir("/sys/kernel/security");
    if (do_mount("securityfs", "/sys/kernel/security", "securityfs") != 0) return 103;
    (void)do_mount("devtmpfs", "/dev", "devtmpfs");
    int console = open("/dev/console", O_RDWR | O_CLOEXEC);
    if (console >= 0) {
        (void)dup2(console, 0); (void)dup2(console, 1); (void)dup2(console, 2);
        if (console > 2) close(console);
    }
    dprintf(1, "[ZH044] x86-64 kernel=%s lsm=", "6.17.0-42-generic");
    char lsm_list[512] = {0};
    int lsm = open("/sys/kernel/security/lsm", O_RDONLY | O_CLOEXEC);
    if (lsm < 0) {
        dprintf(2, "init: active LSM list unavailable: %s\n", strerror(errno));
        return 105;
    }
    ssize_t lsm_n = read(lsm, lsm_list, sizeof(lsm_list) - 1);
    close(lsm);
    if (lsm_n <= 0 || !strstr(lsm_list, "bpf")) {
        dprintf(2, "init: BPF LSM is not active: %s\n", lsm_list);
        return 105;
    }
    if (access("/sys/kernel/btf/vmlinux", R_OK) != 0) {
        dprintf(2, "init: kernel BTF unavailable: %s\n", strerror(errno));
        return 106;
    }
    dprintf(1, "[ZH044] active LSM order: %s", lsm_list);
    const char *mode = (argc > 1 && argv[1] && argv[1][0] == '-') ?
                       argv[1] : getenv("ZH044_MODE");
    if (!mode || !*mode) mode = "--full-seal-init";
    pid_t child = fork();
    if (child < 0) { dprintf(2, "init: fork: %s\n", strerror(errno)); return 104; }
    if (child == 0) {
        char *const args[] = { "/arcum-bpf-command-policy-guest", (char *)mode, NULL };
        execv(args[0], args);
        dprintf(2, "init: exec guest: %s\n", strerror(errno));
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    int rc = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    dprintf(1, "[ZH044] guest mode %s exit=%d status=0x%x\n", mode, rc, status);
    if (rc == 0) {
        if (strcmp(mode, "--arm-success") == 0)
            dprintf(1, "ZH044_X86_64_TASK_STORAGE_ARM_PASS\n");
        else if (strcmp(mode, "--task-free-cleanup") == 0)
            dprintf(1, "ZH081_X86_64_TASK_FREE_INVENTORY_CLEANUP_PASS\n");
        else if (strcmp(mode, "--task-free-capacity-cleanup") == 0)
            dprintf(1, "ZH100_X86_64_TASK_FREE_FULL_CAPACITY_PASS\n");
        else if (strcmp(mode, "--task-free-concurrent-reaper") == 0)
            dprintf(1, "ZH101_X86_64_TASK_FREE_DURING_REAPER_PASS\n");
        else if (strcmp(mode, "--task-free-capacity-primary-crash-after-signal") == 0)
            dprintf(1, "ZH102_X86_64_FULL_CAPACITY_GUARDIAN_INFLIGHT_FAILOVER_PASS\n");
        else if (strcmp(mode, "--supervisor-exit-cleanup") == 0)
            dprintf(1, "ZH082_X86_64_SUPERVISOR_TASK_FREE_RETIRE_PASS\n");
        else
            dprintf(1, "ZH044_X86_64_FULL_SEAL_INIT_PASS\n");
    } else {
        dprintf(1, "ZH044_X86_64_GUEST_FAIL\n");
    }
    sync();
    (void)reboot(RB_POWER_OFF);
    for (;;) pause();
}
