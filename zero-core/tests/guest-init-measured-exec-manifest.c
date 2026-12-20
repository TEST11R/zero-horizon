#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int mkdir_p(const char *path) {
    char b[256];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof b) { errno = ENAMETOOLONG; return -1; }
    memcpy(b, path, n + 1u);
    for (size_t i = 1; i <= n; i++) {
        if (b[i] == '/' || b[i] == 0) {
            char saved = b[i];
            b[i] = 0;
            if (mkdir(b, 0755) != 0 && errno != EEXIST) return -1;
            b[i] = saved;
        }
    }
    return 0;
}
static void stop_guest(int status) {
    sync();
    (void)reboot(status == 0 ? RB_POWER_OFF : RB_POWER_OFF);
    _exit(status == 0 ? 0 : 1);
}
static int mount_guest_fs(const char *source, const char *target,
                          const char *type) {
    if (mount(source, target, type, 0, NULL) == 0) return 0;
    fprintf(stderr, "ZH040 init: mount %s on %s (%s): %s\n",
            source, target, type, strerror(errno));
    return -1;
}
int main(void) {
    if (mkdir_p("/proc") != 0 || mkdir_p("/sys") != 0 ||
        mkdir_p("/dev") != 0 || mkdir_p("/sys/kernel/security") != 0 ||
        mkdir_p("/mnt/verity") != 0 || mkdir_p("/tmp") != 0) {
        perror("ZH040 init: mkdir");
        stop_guest(1);
    }
    if (mount_guest_fs("proc", "/proc", "proc") != 0 ||
        mount_guest_fs("sysfs", "/sys", "sysfs") != 0 ||
        mount_guest_fs("devtmpfs", "/dev", "devtmpfs") != 0 ||
        mount_guest_fs("securityfs", "/sys/kernel/security", "securityfs") != 0 ||
        mount_guest_fs("/dev/vda", "/mnt/verity", "ext4") != 0)
        stop_guest(1);

    pid_t child = fork();
    if (child < 0) {
        perror("ZH040 init: fork");
        stop_guest(1);
    }
    if (child == 0) {
        char *const argv[] = {
            "/bin/arcum-measured-exec-manifest-guest",
            "/mnt/verity/approved",
            "/mnt/verity/unregistered",
            "/mnt/verity/plain",
            NULL
        };
        char *const envp[] = {
            "PATH=/bin",
            "LD_LIBRARY_PATH=/usr/lib/aarch64-linux-gnu",
            "HOME=/",
            NULL
        };
        execve(argv[0], argv, envp);
        perror("ZH040 init: exec guest test");
        _exit(127);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        perror("ZH040 init: waitpid");
        stop_guest(1);
    }
    int ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    printf("[ZH040] signed manifest guest exit status=0x%x\n", status);
    if (umount2("/mnt/verity", 0) != 0) {
        perror("ZH040 init: umount verity disk");
        ok = 0;
    }
    stop_guest(ok ? 0 : 1);
    return 1;
}
