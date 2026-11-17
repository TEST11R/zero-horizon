/* Pid-1 harness for a Debian cloud kernel. Loads kvm, starts the real
 * broker in production, and records whether root can still ptrace it.
 * Missing pieces stay missing: this does not invent a passing probe.
 * Prints one RESULT line and powers off.
 */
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
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/reboot.h>

#ifndef __NR_finit_module
#define __NR_finit_module 313
#endif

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

static void mount_vfs(void) {
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/sys/fs", 0755);
    mkdir("/sys/fs/bpf", 0755);
    mkdir("/sys/kernel", 0755);
    mkdir("/sys/kernel/security", 0755);
    mkdir("/run", 0755);
    mkdir("/vol", 0755);
    mkdir("/owner", 0755);
    mkdir("/tmp", 01777);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mount("securityfs", "/sys/kernel/security", "securityfs", 0, NULL);
    mount("tmpfs", "/run", "tmpfs", 0, NULL);
    mount("tmpfs", "/tmp", "tmpfs", 0, NULL);
}

static int load_mod(const char *path, const char *params) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return errno;
    int rc = (int)syscall(__NR_finit_module, fd, params ? params : "", 0);
    int e = rc == 0 ? 0 : errno;
    close(fd);
    fprintf(stderr, "guest-boot: finit_module %s (%s) -> %d\n", path, params ? params : "", e);
    return e;
}

static int run_cmd(char *const argv[], const char *logfile) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (logfile) {
            int fd = open(logfile, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
            if (fd >= 0) {
                dup2(fd, 1);
                dup2(fd, 2);
                if (fd > 2) close(fd);
            }
        }
        execv(argv[0], argv);
        fprintf(stderr, "exec %s: %s\n", argv[0], strerror(errno));
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    return 128;
}

static int copy_file(const char *src, const char *dst) {
    int in = open(src, O_RDONLY);
    if (in < 0) return -1;
    int out = open(dst, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (out < 0) {
        close(in);
        return -1;
    }
    char buf[4096];
    for (;;) {
        ssize_t n = read(in, buf, sizeof buf);
        if (n < 0) {
            close(in);
            close(out);
            return -1;
        }
        if (n == 0) break;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w < 0) {
                close(in);
                close(out);
                return -1;
            }
            off += w;
        }
    }
    close(in);
    close(out);
    return 0;
}

static int read_trim(const char *path, char *buf, size_t cap) {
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
        if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == '"') buf[i] = ' ';
    }
    while (n > 0 && buf[n - 1] == ' ') buf[--n] = 0;
    return 0;
}

static void poweroff(void) {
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
    setenv("PATH", "/arcum/bin:/usr/bin:/bin", 1);
    setenv("LD_LIBRARY_PATH", "/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu", 1);
    if (copy_file("/arcum/policy.manifest", "/run/policy.manifest") != 0)
        fprintf(stderr, "guest-boot: policy copy failed\n");

    int mod_irq = load_mod("/modules/irqbypass.ko", "");
    int mod_kvm = load_mod("/modules/kvm.ko", "");
    int mod_intel = load_mod("/modules/kvm-intel.ko", "nested=1");
    int devkvm = access("/dev/kvm", R_OK | W_OK) == 0;

    char ed[80], xp[80];
    snprintf(ed, sizeof ed, "missing");
    snprintf(xp, sizeof xp, "missing");
    int keygen = -1, init_rc = -1, arm_rc = -1;
    if (access("/arcum/bin/arcum-owner", X_OK) == 0) {
        char *kg[] = {"/arcum/bin/arcum-owner", "keygen", "--out", "/owner", NULL};
        keygen = run_cmd(kg, "/run/keygen.err");
        read_trim("/owner/ed25519.pub", ed, sizeof ed);
        read_trim("/owner/x25519.pub", xp, sizeof xp);
    }
    if (keygen == 0 && ed[0] && xp[0] && strcmp(ed, "missing") != 0 && strcmp(xp, "missing") != 0) {
        char *ini[] = {"/arcum/bin/arcum-broker", "init", "--runtime", "/run", "--volume", "/vol/volume",
                       "--ed-pub", ed, "--x-pub", xp, NULL};
        init_rc = run_cmd(ini, "/run/init.err");
    }
    if (init_rc == 0) {
        char *arm[] = {"/arcum/bin/arcum-broker", "arm", "--runtime", "/run", "--profile", "production", NULL};
        arm_rc = run_cmd(arm, "/run/arm.err");
    }

    pid_t broker = -1;
    if (arm_rc == 0) {
        unlink("/run/state");
        broker = fork();
        if (broker == 0) {
            int fd = open("/run/daemon.err", O_CREAT | O_WRONLY | O_TRUNC, 0644);
            if (fd >= 0) {
                dup2(fd, 1);
                dup2(fd, 2);
                if (fd > 2) close(fd);
            }
            execl("/arcum/bin/arcum-broker", "arcum-broker", "daemon", "--runtime", "/run",
                  "--volume", "/vol/volume", "--policy", "/run/policy.manifest",
                  "--profile", "production", "--self", "/arcum/bin/arcum-broker", (char *)NULL);
            _exit(127);
        }
    }

    char state[512];
    snprintf(state, sizeof state, "missing");
    for (int i = 0; i < 100 && broker > 0; i++) {
        if (read_trim("/run/state", state, sizeof state) == 0 && strstr(state, "seal=sealed")) break;
        int st = 0;
        pid_t r = waitpid(broker, &st, WNOHANG);
        if (r == broker) {
            snprintf(state, sizeof state, "exited-%d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
            broker = -1;
            break;
        }
        usleep(100000);
    }
    for (char *p = state; *p; p++) {
        if (*p == '\n' || *p == '\r' || *p == '"') *p = ' ';
    }

    int unlock_rc = -1;
    if (broker > 0 && strstr(state, "seal=sealed")) {
        char *un[] = {"/arcum/bin/arcum-owner", "unlock", "--runtime", "/run", "--owner", "/owner",
                      "--volume", "/vol/volume", NULL};
        unlock_rc = run_cmd(un, "/run/unlock.err");
        read_trim("/run/state", state, sizeof state);
    }

    /* Observed, not inferred: test the target broker's AppArmor profile.
     * The old guest gate only checked securityfs directory presence. */
    char apparmor_current[256];
    snprintf(apparmor_current, sizeof apparmor_current, "not-read");
    int apparmor_enforce = 0;
    if (broker > 0) {
        char attrpath[96];
        snprintf(attrpath, sizeof attrpath, "/proc/%d/attr/current", (int)broker);
        if (read_trim(attrpath, apparmor_current, sizeof apparmor_current) == 0) {
            apparmor_enforce = strstr(apparmor_current, "arcum-broker") != NULL &&
                              strstr(apparmor_current, "(enforce)") != NULL;
        }
    }

    int attach = -1, pvm = -1;
    if (broker > 0) {
        if (ptrace(PTRACE_ATTACH, broker, NULL, NULL) != 0) attach = errno;
        else {
            int st = 0;
            waitpid(broker, &st, 0);
            ptrace(PTRACE_DETACH, broker, NULL, NULL);
            attach = 0;
        }
        unsigned char buf[8];
        struct iovec local = {.iov_base = buf, .iov_len = sizeof buf};
        struct iovec remote = {.iov_base = (void *)0x1000, .iov_len = sizeof buf};
        if (process_vm_readv(broker, &local, 1, &remote, 1, 0) < 0) pvm = errno;
        else pvm = 0;
    }
    int sigkill = -1, alive = 0;
    if (broker > 0) {
        if (kill(broker, SIGKILL) != 0) sigkill = errno;
        else sigkill = 0;
        usleep(100000);
        int st = 0;
        alive = waitpid(broker, &st, WNOHANG) == 0;
    }

    char lsm[200], reason[400], daemon_err[500], init_err[200], unlock_err[300];
    snprintf(lsm, sizeof lsm, "missing");
    snprintf(reason, sizeof reason, "missing");
    snprintf(daemon_err, sizeof daemon_err, "missing");
    snprintf(init_err, sizeof init_err, "missing");
    snprintf(unlock_err, sizeof unlock_err, "missing");
    read_trim("/sys/kernel/security/lsm", lsm, sizeof lsm);
    read_trim("/run/arm.err", reason, sizeof reason);
    read_trim("/run/daemon.err", daemon_err, sizeof daemon_err);
    read_trim("/run/init.err", init_err, sizeof init_err);
    read_trim("/run/unlock.err", unlock_err, sizeof unlock_err);

    printf("RESULT {\"devkvm\":%s,\"mod_irq\":%d,\"mod_kvm\":%d,\"mod_intel\":%d,"
           "\"keygen\":%d,\"init\":%d,\"arm\":%d,\"lsm\":\"%s\",\"init_err\":\"%s\","
           "\"arm_err\":\"%s\",\"state\":\"%s\",\"daemon_err\":\"%s\",\"unlock\":%d,"
           "\"unlock_err\":\"%s\",\"apparmor_current\":\"%s\",\"apparmor_enforce\":%s,\"attach\":%d,\"pvm\":%d,"
           "\"sigkill\":%d,\"broker_alive\":%s}\n",
           devkvm ? "true" : "false", mod_irq, mod_kvm, mod_intel,
           keygen, init_rc, arm_rc, lsm, init_err, reason, state, daemon_err,
           unlock_rc, unlock_err, apparmor_current,
           apparmor_enforce ? "true" : "false",
           attach, pvm, sigkill, alive ? "true" : "false");
    fflush(stdout);
    poweroff();
    return 0;
}
