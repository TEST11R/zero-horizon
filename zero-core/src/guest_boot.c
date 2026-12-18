/* Pid-1 harness for a Debian cloud kernel. Loads kvm, starts the real
 * broker in production, and records whether root can still ptrace it.
 * Missing pieces stay missing: this does not invent a passing probe.
 * Prints one RESULT line and powers off.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <linux/bpf.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/reboot.h>

#ifndef __NR_finit_module
#define __NR_finit_module 313
#endif


/* T-107: read-only visibility audit from guest root after broker sealing.
 * A successful probe is an exposure of the NON-ENUMERATION property only.
 * Do not print any process data, secrets, paths found in proc contents,
 * environment, file descriptors, or object data. Return errno for denied
 * access, 0 for accessible, and -1 when the target was never checked. */
static int root_visibility_read_file(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno;
    unsigned char byte = 0;
    ssize_t n;
    do { n = read(fd, &byte, 1); } while (n < 0 && errno == EINTR);
    int result = n < 0 ? errno : 0;
    if (close(fd) != 0 && result == 0) result = errno;
    return result;
}
static int root_visibility_list_dir(const char *path) {
    DIR *dir = opendir(path);
    if (!dir) return errno;
    /* Merely opening a directory is not evidence its entries can be read. */
    errno = 0;
    (void)readdir(dir);
    int result = errno;
    if (closedir(dir) != 0 && result == 0) result = errno;
    return result;
}
static int root_visibility_pid_listed(pid_t target) {
    DIR *dir = opendir("/proc");
    if (!dir) return errno;
    char wanted[32];
    snprintf(wanted, sizeof wanted, "%ld", (long)target);
    int found = 0;
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, wanted) == 0) { found = 1; break; }
    }
    int scan_errno = errno;
    (void)closedir(dir);
    return found ? 0 : (scan_errno ? scan_errno : ENOENT);
}
static int root_visibility_proc_path(pid_t target, const char *part,
                                     int directory) {
    char path[128];
    int n = snprintf(path, sizeof path, "/proc/%ld/%s", (long)target, part);
    if (n < 0 || (size_t)n >= sizeof path) return ENAMETOOLONG;
    return directory ? root_visibility_list_dir(path)
                     : root_visibility_read_file(path);
}
static int root_visibility_exe_link(pid_t target) {
    char path[128], dest[2];
    int n = snprintf(path, sizeof path, "/proc/%ld/exe", (long)target);
    if (n < 0 || (size_t)n >= sizeof path) return ENAMETOOLONG;
    return readlink(path, dest, sizeof dest) < 0 ? errno : 0;
}
static int root_visibility_socket(void) {
    struct stat st;
    return lstat("/run/broker.sock", &st) == 0 ? 0 : errno;
}

/* T-108: strictly read-only BPF object discovery by guest root.
 * No BPF detach, update, map write or program load is attempted.
 * Opening a link/map FD just to inspect its availability is NOT
 * authorization to alter it and does NOT establish host confidentiality. */
#ifndef __NR_bpf
#define __NR_bpf 321
#endif
static int root_bpf_next_id(enum bpf_cmd command, uint32_t *id) {
    union bpf_attr attr;
    memset(&attr,0,sizeof attr);
    attr.start_id=0;
    int rc=(int)syscall(__NR_bpf,command,&attr,sizeof attr);
    if(rc!=0) return errno;
    if(!attr.next_id) return ENOENT;
    *id=attr.next_id;
    return 0;
}
static int root_bpf_open_id(enum bpf_cmd command,uint32_t id) {
    union bpf_attr attr;
    memset(&attr,0,sizeof attr);
    attr.link_id=id; /* GET_FD_BY_ID commands share this union slot. */
    int fd=(int)syscall(__NR_bpf,command,&attr,sizeof attr);
    if(fd<0) return errno;
    return close(fd)==0?0:errno;
}
static int root_bpf_open_pin(const char *path) {
    union bpf_attr attr;
    memset(&attr,0,sizeof attr);
    attr.pathname=(uint64_t)(uintptr_t)path;
    int fd=(int)syscall(__NR_bpf,BPF_OBJ_GET,&attr,sizeof attr);
    if(fd<0) return errno;
    return close(fd)==0?0:errno;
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

static void mount_vfs(void) {
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/sys/fs", 0755);
    mkdir("/sys/fs/bpf", 0755);
    mkdir("/sys/kernel", 0755);
    mkdir("/sys/kernel/security", 0755);
    mkdir("/run", 0755);
    mkdir("/vol", 0755);
    mkdir("/owner", 0700);
    (void)chmod("/owner", 0700);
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

static int copy_file(const char *src, const char *dst) __attribute__((unused));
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

static int read_tail(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        snprintf(buf, cap, "errno=%d", errno);
        return -1;
    }
    off_t end = lseek(fd, 0, SEEK_END);
    if (end < 0) {
        close(fd);
        snprintf(buf, cap, "errno=%d", errno);
        return -1;
    }
    size_t want = cap - 1;
    off_t start = end > (off_t)want ? end - (off_t)want : 0;
    if (lseek(fd, start, SEEK_SET) < 0) {
        close(fd);
        snprintf(buf, cap, "errno=%d", errno);
        return -1;
    }
    ssize_t n = read(fd, buf, want);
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

static int probe_plain_session(char *out, size_t cap) {
    snprintf(out, cap, "not-run");
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        snprintf(out, cap, "socket-errno-%d", errno);
        return -1;
    }
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof addr.sun_path, "/run/broker.sock");
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        snprintf(out, cap, "connect-errno-%d", errno);
        close(fd);
        return -1;
    }
    const char *msg = "SESSION\n";
    if (send(fd, msg, strlen(msg), MSG_NOSIGNAL) < 0) {
        snprintf(out, cap, "send-errno-%d", errno);
        close(fd);
        return -1;
    }
    char buf[160];
    ssize_t n = recv(fd, buf, sizeof buf - 1, 0);
    close(fd);
    if (n < 0) {
        snprintf(out, cap, "recv-errno-%d", errno);
        return -1;
    }
    buf[n] = 0;
    for (ssize_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 32 || c == '"' || c == '\\') buf[i] = ' ';
    }
    while (n > 0 && buf[n - 1] == ' ') buf[--n] = 0;
    snprintf(out, cap, "%s", buf);
    return strstr(buf, "owner-channel-required") != NULL ? 0 : 1;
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
    /* Policy must sit outside the writable runtime. Landlock refuses a
     * manifest nested under /run because a runtime write rule would
     * override the exact-inode read rule. */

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
                  "--volume", "/vol/volume", "--policy", "/arcum/policy.manifest",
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

    int plain_rc = -1, badpin_rc = -1, unlock_rc = -1;
    int sealed_put=-1, sealed_get=-1, object_equal=0, badpin_get=-1;
    char plain_resp[160];
    snprintf(plain_resp, sizeof plain_resp, "not-run");
    if (broker > 0 && strstr(state, "seal=sealed")) {
        plain_rc = probe_plain_session(plain_resp, sizeof plain_resp);
        char pin[80], meas[80];
        snprintf(pin, sizeof pin, "missing");
        snprintf(meas, sizeof meas, "missing");
        read_trim("/run/broker-identity.pub", pin, sizeof pin);
        read_trim("/run/broker-measurement.hex", meas, sizeof meas);
        if (strlen(pin) == 64 && strlen(meas) == 64) {
            char *bad[] = {"/arcum/bin/arcum-owner", "auth-unlock", "--runtime", "/run",
                           "--owner", "/owner", "--volume", "/vol/volume",
                           "--broker-pin",
                           "0000000000000000000000000000000000000000000000000000000000000000",
                           "--expect", meas, NULL};
            badpin_rc = run_cmd(bad, "/run/badpin.err");
            char *un[] = {"/arcum/bin/arcum-owner", "auth-unlock", "--runtime", "/run",
                          "--owner", "/owner", "--volume", "/vol/volume",
                          "--broker-pin", pin, "--expect", meas, NULL};
            unlock_rc = run_cmd(un, "/run/unlock.err");
            read_trim("/run/state", state, sizeof state);
            if (unlock_rc == 0 && strstr(state,"state=KEY_HELD") &&
                strstr(state,"seal=sealed")) {
                /* Disposable known binary fixture, not a real user secret. */
                static const unsigned char expected[] =
                    {0x41,0x52,0x43,0x55,0x4d,0x00,0xff,0x80,0x42,0x10,0x0a};
                int file=open("/tmp/arcum-object-in",
                              O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
                if (file>=0) {
                    int written=write(file,expected,sizeof expected)==(ssize_t)sizeof expected;
                    if (close(file)!=0) written=0;
                    if (written) {
                        char *put[]={"/arcum/bin/arcum-owner","auth-put",
                            "--runtime","/run","--owner","/owner",
                            "--broker-pin",pin,"--expect",meas,
                            "--name","sealed-probe","--input","/tmp/arcum-object-in",NULL};
                        sealed_put=run_cmd(put,"/run/sealed-put.err");
                        if (sealed_put==0) {
                            char *get[]={"/arcum/bin/arcum-owner","auth-get",
                                "--runtime","/run","--owner","/owner",
                                "--broker-pin",pin,"--expect",meas,
                                "--name","sealed-probe","--out","/tmp/arcum-object-out",NULL};
                            sealed_get=run_cmd(get,"/run/sealed-get.err");
                            if (sealed_get==0) {
                                unsigned char got[sizeof expected+1]={0};
                                int reader=open("/tmp/arcum-object-out",O_RDONLY|O_NOFOLLOW);
                                struct stat info;
                                if (reader>=0 && fstat(reader,&info)==0 &&
                                    info.st_size==(off_t)sizeof expected &&
                                    (info.st_mode&077)==0 &&
                                    read(reader,got,sizeof got)==(ssize_t)sizeof expected &&
                                    memcmp(got,expected,sizeof expected)==0)
                                    object_equal=1;
                                if (reader>=0) close(reader);
                            }
                        }
                        char *wrong[]={"/arcum/bin/arcum-owner","auth-get",
                            "--runtime","/run","--owner","/owner",
                            "--broker-pin",
                            "0000000000000000000000000000000000000000000000000000000000000000",
                            "--expect",meas,"--name","sealed-probe",
                            "--out","/tmp/arcum-bad-get",NULL};
                        badpin_get=run_cmd(wrong,"/run/sealed-bad-get.err");
                        if (access("/tmp/arcum-bad-get",F_OK)==0)
                            badpin_get=0; /* unexpected output is failure */
                    }
                }
            }
        }
    }

    /* T-107: the user-facing 'invisible to guest root' goal is stronger
     * than a ptrace denial. Record metadata visibility, NOT content bytes.
     * Probe the already-sealed real broker without changing its state. */
    int vis_pid=-1, vis_status=-1, vis_cmdline=-1, vis_maps=-1;
    int vis_environ=-1, vis_fd=-1, vis_task=-1, vis_exe=-1;
    int vis_sock=-1, vis_bpf=-1;
    if (broker > 0 && strstr(state, "seal=sealed")) {
        vis_pid=root_visibility_pid_listed(broker);
        vis_status=root_visibility_proc_path(broker, "status", 0);
        vis_cmdline=root_visibility_proc_path(broker, "cmdline", 0);
        vis_maps=root_visibility_proc_path(broker, "maps", 0);
        vis_environ=root_visibility_proc_path(broker, "environ", 0);
        vis_fd=root_visibility_proc_path(broker, "fd", 1);
        vis_task=root_visibility_proc_path(broker, "task", 1);
        vis_exe=root_visibility_exe_link(broker);
        vis_sock=root_visibility_socket();
        vis_bpf=root_visibility_list_dir("/sys/fs/bpf/arcum");
    }
    printf("ROOT_VISIBILITY_RESULT {\"sealed_broker_checked\":%s,"
           "\"pid_list_errno\":%d,\"status_errno\":%d,"
           "\"cmdline_errno\":%d,\"maps_errno\":%d,"
           "\"environ_errno\":%d,\"fd_dir_errno\":%d,"
           "\"task_dir_errno\":%d,\"exe_link_errno\":%d,"
           "\"socket_stat_errno\":%d,\"bpf_dir_errno\":%d}\n",
           (broker > 0 && strstr(state, "seal=sealed")) ? "true" : "false",
           vis_pid,vis_status,vis_cmdline,vis_maps,vis_environ,
           vis_fd,vis_task,vis_exe,vis_sock,vis_bpf);

    /* T-108: enumerate kernel BPF IDs and open Arcum's known map pin
     * WITHOUT modifying kernel BPF objects. Kernel-wide enumeration
     * shows visibility of BPF inventory, not necessarily this broker's
     * links. The pinned map pathname is Arcum-specific. */
    int bpf_link_list=-1,bpf_link_open=-1,bpf_map_list=-1;
    int bpf_map_open=-1,bpf_arcum_pin=-1;
    if (broker > 0 && strstr(state, "seal=sealed")) {
        uint32_t link_id=0,map_id=0;
        bpf_link_list=root_bpf_next_id(BPF_LINK_GET_NEXT_ID,&link_id);
        if (bpf_link_list==0)
            bpf_link_open=root_bpf_open_id(BPF_LINK_GET_FD_BY_ID,link_id);
        bpf_map_list=root_bpf_next_id(BPF_MAP_GET_NEXT_ID,&map_id);
        if (bpf_map_list==0)
            bpf_map_open=root_bpf_open_id(BPF_MAP_GET_FD_BY_ID,map_id);
        bpf_arcum_pin=root_bpf_open_pin("/sys/fs/bpf/arcum/sealed");
    }
    printf("BPF_VISIBILITY_RESULT {\"sealed_broker_checked\":%s,"
           "\"link_list_errno\":%d,\"link_open_errno\":%d,"
           "\"map_list_errno\":%d,\"map_open_errno\":%d,"
           "\"arcum_pin_open_errno\":%d}\n",
           (broker > 0 && strstr(state, "seal=sealed")) ? "true" : "false",
           bpf_link_list,bpf_link_open,bpf_map_list,bpf_map_open,bpf_arcum_pin);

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

    char lsm[200], reason[400], daemon_err[700], init_err[200], unlock_err[300];
    snprintf(lsm, sizeof lsm, "missing");
    snprintf(reason, sizeof reason, "missing");
    snprintf(daemon_err, sizeof daemon_err, "missing");
    snprintf(init_err, sizeof init_err, "missing");
    snprintf(unlock_err, sizeof unlock_err, "missing");
    read_trim("/sys/kernel/security/lsm", lsm, sizeof lsm);
    read_trim("/run/arm.err", reason, sizeof reason);
    read_tail("/run/daemon.err", daemon_err, sizeof daemon_err);
    read_trim("/run/init.err", init_err, sizeof init_err);
    read_trim("/run/unlock.err", unlock_err, sizeof unlock_err);

    printf("RESULT {\"devkvm\":%s,\"mod_irq\":%d,\"mod_kvm\":%d,\"mod_intel\":%d,"
           "\"keygen\":%d,\"init\":%d,\"arm\":%d,\"lsm\":\"%s\",\"init_err\":\"%s\","
           "\"arm_err\":\"%s\",\"state\":\"%s\",\"daemon_err\":\"%s\","
           "\"plain\":%d,\"plain_resp\":\"%s\",\"badpin\":%d,\"unlock\":%d,"
           "\"unlock_err\":\"%s\",\"apparmor_current\":\"%s\",\"apparmor_enforce\":%s,\"attach\":%d,\"pvm\":%d,"
           "\"sigkill\":%d,\"broker_alive\":%s}\n",
           devkvm ? "true" : "false", mod_irq, mod_kvm, mod_intel,
           keygen, init_rc, arm_rc, lsm, init_err, reason, state, daemon_err,
           plain_rc, plain_resp, badpin_rc, unlock_rc, unlock_err, apparmor_current,
           apparmor_enforce ? "true" : "false",
           attach, pvm, sigkill, alive ? "true" : "false");
    printf("OBJECT_RESULT {\"sealed_put\":%d,\"sealed_get\":%d,\"object_equal\":%s,\"badpin_get\":%d}\n",
           sealed_put,sealed_get,object_equal?"true":"false",badpin_get);
    char keygen_err[240], put_err[240], get_err[240];
    snprintf(keygen_err, sizeof keygen_err, "missing");
    snprintf(put_err, sizeof put_err, "missing");
    snprintf(get_err, sizeof get_err, "missing");
    read_trim("/run/keygen.err", keygen_err, sizeof keygen_err);
    read_trim("/run/sealed-put.err", put_err, sizeof put_err);
    read_trim("/run/sealed-get.err", get_err, sizeof get_err);
    printf("OBJECT_DIAG {\"keygen_err\":\"%s\",\"put_err\":\"%s\",\"get_err\":\"%s\"}\n",
           keygen_err, put_err, get_err);
    /* T-100: report OWNER CUSTODY separately from functional sealed PUT/GET.
     * This lab creates owner private keys on the guest volume; a host-root
     * adversary can inspect ordinary guest disk/RAM. Do not imply otherwise.
     * Never print owner private key material or claim attestation here. */
    struct stat guest_ed, guest_x;
    int guest_ed_present = lstat("/owner/ed25519.priv", &guest_ed) == 0;
    int guest_x_present = lstat("/owner/x25519.priv", &guest_x) == 0;
    printf("OWNER_CUSTODY_RESULT {\"guest_ed25519_private_present\":%s,"
           "\"guest_x25519_private_present\":%s,"
           "\"local_keygen_succeeded\":%s,"
           "\"independent_remote_owner_evidence\":false}\n",
           guest_ed_present ? "true" : "false",
           guest_x_present ? "true" : "false",
           keygen == 0 ? "true" : "false");
    fflush(stdout);
    poweroff();
    return 0;
}
