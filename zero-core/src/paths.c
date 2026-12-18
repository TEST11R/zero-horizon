/* Access-path probe for a memfd_secret page.
 * Reports what root can do with the fd still open, after it is closed,
 * and whether a core dump contains the secret canary. Does not claim a seal.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_memfd_secret
#define __NR_memfd_secret 447
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif
#ifndef __NR_process_vm_writev
#define __NR_process_vm_writev 311
#endif

static const char CANARY[] = "ARCM-CANARY-SECRET-7f3a9c";
static const char ANON_MARK[] = "ARCM-CANARY-ANON-bbbbbbbb";

struct attempt {
    int errno_or_zero;
    int saw_canary;
};

static int saw(const void *buf, size_t n) {
    if (n < sizeof CANARY - 1) return 0;
    for (size_t i = 0; i + sizeof CANARY - 1 <= n; i++) {
        if (memcmp((const uint8_t *)buf + i, CANARY, sizeof CANARY - 1) == 0) return 1;
    }
    return 0;
}

static struct attempt read_fd(int fd) {
    struct attempt a = {.errno_or_zero = 0, .saw_canary = 0};
    if (fd < 0) {
        a.errno_or_zero = errno ? errno : EBADF;
        return a;
    }
    uint8_t buf[64];
    ssize_t r = pread(fd, buf, sizeof buf, 0);
    if (r < 0) a.errno_or_zero = errno;
    else a.saw_canary = saw(buf, (size_t)r);
    return a;
}

static struct attempt mmap_fd(int fd) {
    struct attempt a = {0, 0};
    if (fd < 0) {
        a.errno_or_zero = errno ? errno : EBADF;
        return a;
    }
    void *p = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) {
        a.errno_or_zero = errno;
        return a;
    }
    a.saw_canary = saw(p, 64);
    munmap(p, 4096);
    return a;
}

struct child_info {
    unsigned long secret;
    unsigned long anon;
    int fd;
};

static int spawn_child(struct child_info *info, int *cmd_wr, int *data_rd, pid_t *pid_out) {
    int data[2], cmd[2];
    if (pipe(data) < 0 || pipe(cmd) < 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        close(data[0]);
        close(cmd[1]);
        int fd = (int)syscall(__NR_memfd_secret, 0);
        if (fd < 0) _exit(2);
        if (ftruncate(fd, 4096) < 0) _exit(3);
        char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) _exit(4);
        memcpy(m, CANARY, sizeof CANARY - 1);
        char *anon = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (anon == MAP_FAILED) _exit(5);
        memset(anon, 0, 4096);
        struct child_info out = {
            .secret = (unsigned long)m,
            .anon = (unsigned long)anon,
            .fd = fd,
        };
        if (write(data[1], &out, sizeof out) != (ssize_t)sizeof out) _exit(6);
        char op = 0;
        if (read(cmd[0], &op, 1) != 1) _exit(7);
        if (op == 'C') close(fd);
        char op2 = 0;
        if (read(cmd[0], &op2, 1) != 1) _exit(8);
        char rep[2] = {m[0], anon[0]};
        if (write(data[1], rep, 2) != 2) _exit(9);
        _exit(0);
    }
    close(data[1]);
    close(cmd[0]);
    struct child_info got;
    if (read(data[0], &got, sizeof got) != (ssize_t)sizeof got) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return -1;
    }
    *info = got;
    *cmd_wr = cmd[1];
    *data_rd = data[0];
    *pid_out = pid;
    return 0;
}

static int find_map_files(pid_t pid, unsigned long start, char *path, size_t cap) {
    char maps[64];
    snprintf(maps, sizeof maps, "/proc/%d/maps", (int)pid);
    FILE *f = fopen(maps, "r");
    if (!f) return -1;
    char line[512];
    int ok = -1;
    while (fgets(line, sizeof line, f)) {
        unsigned long s = 0, e = 0;
        if (sscanf(line, "%lx-%lx", &s, &e) != 2) continue;
        if (s != start) continue;
        snprintf(path, cap, "/proc/%d/map_files/%lx-%lx", (int)pid, s, e);
        ok = 0;
        break;
    }
    fclose(f);
    return ok;
}

static void json_attempt(FILE *out, const char *name, struct attempt a) {
    fprintf(out, "    \"%s_errno\": %d,\n    \"%s_canary\": %s", name, a.errno_or_zero, name,
            a.saw_canary ? "true" : "false");
}

static int file_contains(const char *path, const char *needle) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    char buf[4096];
    size_t nlen = strlen(needle);
    size_t fill = 0;
    int found = 0;
    while (!found) {
        size_t r = fread(buf + fill, 1, sizeof buf - fill, f);
        if (r == 0) break;
        size_t tot = fill + r;
        if (tot >= nlen) {
            for (size_t i = 0; i + nlen <= tot; i++) {
                if (memcmp(buf + i, needle, nlen) == 0) {
                    found = 1;
                    break;
                }
            }
        }
        if (tot > nlen) {
            memmove(buf, buf + tot - (nlen - 1), nlen - 1);
            fill = nlen - 1;
        } else fill = tot;
    }
    fclose(f);
    return found;
}

static void core_case(int dumpable, int dont_dump, int *produced, int *secret_in, int *anon_in, int *wcore) {
    *produced = 0;
    *secret_in = 0;
    *anon_in = 0;
    *wcore = 0;
    char dir[] = "/tmp/arcum-core-XXXXXX";
    if (!mkdtemp(dir)) return;
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        if (chdir(dir) != 0) _exit(2);
        prctl(PR_SET_DUMPABLE, dumpable);
        struct rlimit rl = {.rlim_cur = RLIM_INFINITY, .rlim_max = RLIM_INFINITY};
        setrlimit(RLIMIT_CORE, &rl);
        int fd = (int)syscall(__NR_memfd_secret, 0);
        if (fd < 0) _exit(3);
        if (ftruncate(fd, 4096) < 0) _exit(4);
        char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) _exit(5);
        memcpy(m, CANARY, sizeof CANARY - 1);
        if (dont_dump) madvise(m, 4096, MADV_DONTDUMP);
        close(fd);
        char *anon = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (anon == MAP_FAILED) _exit(6);
        memcpy(anon, ANON_MARK, sizeof ANON_MARK - 1);
        volatile char sink = m[0];
        (void)sink;
        abort();
    }
    int st = 0;
    waitpid(pid, &st, 0);
    *wcore = WIFSIGNALED(st) && WCOREDUMP(st);
    char corepath[512];
    snprintf(corepath, sizeof corepath, "%s/core", dir);
    if (access(corepath, R_OK) != 0) {
        snprintf(corepath, sizeof corepath, "%s/core.%d", dir, (int)pid);
    }
    if (access(corepath, R_OK) == 0) {
        *produced = 1;
        int s = file_contains(corepath, CANARY);
        int a = file_contains(corepath, ANON_MARK);
        *secret_in = s == 1;
        *anon_in = a == 1;
        unlink(corepath);
    }
    rmdir(dir);
}

static int config_security_off(void) {
    FILE *p = popen("zcat /proc/config.gz 2>/dev/null", "r");
    if (!p) return -1;
    char line[256];
    int off = -1;
    while (fgets(line, sizeof line, p)) {
        if (strcmp(line, "# CONFIG_SECURITY is not set\n") == 0) off = 1;
        else if (strncmp(line, "CONFIG_SECURITY=", 16) == 0) off = 0;
    }
    pclose(p);
    return off;
}

int main(int argc, char **argv) {
    const char *json_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) json_path = argv[++i];
    }
    if (!json_path) {
        fprintf(stderr, "usage: arcum-paths --json OUT\n");
        return 1;
    }
    struct child_info info;
    int cmd = -1;
    int data_rd = -1;
    pid_t pid = 0;
    if (spawn_child(&info, &cmd, &data_rd, &pid) != 0) {
        fprintf(stderr, "spawn failed\n");
        return 1;
    }

    int pidfd = (int)syscall(__NR_pidfd_open, pid, 0);
    int pidfd_errno = pidfd < 0 ? errno : 0;
    int stolen = -1;
    int stolen_errno = 0;
    if (pidfd >= 0) {
        stolen = (int)syscall(__NR_pidfd_getfd, pidfd, info.fd, 0);
        if (stolen < 0) stolen_errno = errno;
    }
    struct attempt open_pread = read_fd(stolen);
    struct attempt open_mmap = mmap_fd(stolen);
    if (stolen >= 0) close(stolen);

    char fdpath[64];
    snprintf(fdpath, sizeof fdpath, "/proc/%d/fd/%d", (int)pid, info.fd);
    int fd_reopen = open(fdpath, O_RDONLY);
    int fd_reopen_errno = fd_reopen < 0 ? errno : 0;
    struct attempt open_reopen = read_fd(fd_reopen);
    if (fd_reopen >= 0) close(fd_reopen);

    char mappath[128];
    int map_found = find_map_files(pid, info.secret, mappath, sizeof mappath);
    int map_fd = map_found == 0 ? open(mappath, O_RDONLY) : -1;
    int map_errno = map_fd < 0 ? errno : 0;
    struct attempt open_map = read_fd(map_fd);
    struct attempt open_map_mmap = mmap_fd(map_fd);
    if (map_fd >= 0) close(map_fd);

    uint8_t poke = 0x5a;
    struct iovec local = {.iov_base = &poke, .iov_len = 1};
    struct iovec remote = {.iov_base = (void *)info.secret, .iov_len = 1};
    errno = 0;
    ssize_t wr = process_vm_writev(pid, &local, 1, &remote, 1, 0);
    int pvm_write_errno = wr < 0 ? errno : 0;

    char mempath[64];
    snprintf(mempath, sizeof mempath, "/proc/%d/mem", (int)pid);
    int memfd = open(mempath, O_RDWR);
    int proc_write_errno = 0;
    if (memfd < 0) proc_write_errno = errno;
    else {
        if (pwrite(memfd, &poke, 1, (off_t)info.secret) < 0) proc_write_errno = errno;
        close(memfd);
    }

    int poke_errno = 0;
    int attach_ok = 0;
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) == 0) {
        attach_ok = 1;
        int st = 0;
        waitpid(pid, &st, 0);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)info.secret, (void *)(long)0x5a) < 0) poke_errno = errno;
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
    } else poke_errno = errno;

    /* Ask the child to close the secret fd, then repeat the steal attempts. */
    char op = 'C';
    if (write(cmd, &op, 1) != 1) {
        kill(pid, SIGKILL);
        return 1;
    }
    /* Give the child a moment to close before we look the fd up. The next
     * command is a separate byte; the close happens before the child blocks
     * on the second read. No extra sync is required beyond the pipe order:
     * we only continue after we have observed the fd path disappear or a
     * short retry loop. */
    int fd_gone = 0;
    for (int i = 0; i < 50; i++) {
        if (access(fdpath, F_OK) != 0) {
            fd_gone = 1;
            break;
        }
        usleep(1000);
    }

    int stolen2 = -1;
    int stolen2_errno = ENOENT;
    if (pidfd >= 0) {
        stolen2 = (int)syscall(__NR_pidfd_getfd, pidfd, info.fd, 0);
        stolen2_errno = stolen2 < 0 ? errno : 0;
    }
    struct attempt closed_pread = read_fd(stolen2);
    if (stolen2 < 0) closed_pread.errno_or_zero = stolen2_errno;
    struct attempt closed_mmap = mmap_fd(stolen2);
    if (stolen2 < 0) closed_mmap.errno_or_zero = stolen2_errno;
    if (stolen2 >= 0) close(stolen2);

    int map_fd2 = map_found == 0 ? open(mappath, O_RDONLY) : -1;
    int map2_errno = map_fd2 < 0 ? errno : 0;
    struct attempt closed_map = read_fd(map_fd2);
    if (map_fd2 >= 0) close(map_fd2);

    int reopen2 = open(fdpath, O_RDONLY);
    int reopen2_errno = reopen2 < 0 ? errno : 0;
    struct attempt closed_reopen = read_fd(reopen2);
    if (reopen2 < 0) closed_reopen.errno_or_zero = reopen2_errno;
    if (reopen2 >= 0) close(reopen2);

    char op2 = 'R';
    if (write(cmd, &op2, 1) != 1) {
        kill(pid, SIGKILL);
        return 1;
    }
    char rep[2] = {0, 0};
    if (read(data_rd, rep, 2) != 2) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return 1;
    }
    int st = 0;
    waitpid(pid, &st, 0);
    close(cmd);
    close(data_rd);
    if (pidfd >= 0) close(pidfd);
    int secret_byte_changed = rep[0] != (char)CANARY[0];

    int core1_prod = 0, core1_sec = 0, core1_anon = 0, core1_w = 0;
    int core0_prod = 0, core0_sec = 0, core0_anon = 0, core0_w = 0;
    int cored_prod = 0, cored_sec = 0, cored_anon = 0, cored_w = 0;
    core_case(1, 0, &core1_prod, &core1_sec, &core1_anon, &core1_w);
    core_case(0, 0, &core0_prod, &core0_sec, &core0_anon, &core0_w);
    core_case(1, 1, &cored_prod, &cored_sec, &cored_anon, &cored_w);

    int yama = access("/proc/sys/kernel/yama/ptrace_scope", F_OK) == 0;
    int sec_off = config_security_off();
    char core_pattern[128];
    memset(core_pattern, 0, sizeof core_pattern);
    FILE *cp = fopen("/proc/sys/kernel/core_pattern", "r");
    if (cp) {
        if (fgets(core_pattern, sizeof core_pattern, cp)) {
            char *nl = strchr(core_pattern, '\n');
            if (nl) *nl = 0;
        }
        fclose(cp);
    }

    FILE *out = fopen(json_path, "w");
    if (!out) return 1;
    fprintf(out,
            "{\n"
            "  \"yama_sysctl\": %s,\n"
            "  \"config_security_off\": %s,\n"
            "  \"ptrace_attach\": %s,\n"
            "  \"secret_byte_changed\": %s,\n"
            "  \"core_pattern\": \"%s\",\n"
            "  \"fd_open\": {\n",
            yama ? "true" : "false",
            sec_off < 0 ? "null" : (sec_off ? "true" : "false"),
            attach_ok ? "true" : "false",
            secret_byte_changed ? "true" : "false",
            core_pattern);
    fprintf(out, "    \"pidfd_open_errno\": %d,\n", pidfd_errno);
    fprintf(out, "    \"pidfd_getfd_errno\": %d,\n", stolen < 0 && stolen_errno ? stolen_errno : stolen_errno);
    json_attempt(out, "pread", open_pread);
    fprintf(out, ",\n");
    json_attempt(out, "mmap", open_mmap);
    fprintf(out, ",\n");
    fprintf(out, "    \"proc_fd_reopen_errno\": %d,\n", fd_reopen_errno);
    json_attempt(out, "proc_fd", open_reopen);
    fprintf(out, ",\n");
    fprintf(out, "    \"map_files_errno\": %d,\n", map_errno);
    json_attempt(out, "map_files", open_map);
    fprintf(out, ",\n");
    json_attempt(out, "map_files_mmap", open_map_mmap);
    fprintf(out, ",\n");
    fprintf(out, "    \"pvm_write_errno\": %d,\n", pvm_write_errno);
    fprintf(out, "    \"proc_mem_pwrite_errno\": %d,\n", proc_write_errno);
    fprintf(out, "    \"poke_errno\": %d\n", poke_errno);
    fprintf(out, "  },\n");
    fprintf(out, "  \"fd_closed\": {\n");
    fprintf(out, "    \"fd_path_gone\": %s,\n", fd_gone ? "true" : "false");
    fprintf(out, "    \"pidfd_getfd_errno\": %d,\n", stolen2_errno);
    json_attempt(out, "pread", closed_pread);
    fprintf(out, ",\n");
    json_attempt(out, "mmap", closed_mmap);
    fprintf(out, ",\n");
    fprintf(out, "    \"proc_fd_reopen_errno\": %d,\n", reopen2_errno);
    json_attempt(out, "proc_fd", closed_reopen);
    fprintf(out, ",\n");
    fprintf(out, "    \"map_files_errno\": %d,\n", map2_errno);
    json_attempt(out, "map_files", closed_map);
    fprintf(out, "\n  },\n");
    fprintf(out,
            "  \"core_dumpable_1\": {\"produced\": %s, \"wcore\": %s, \"secret_canary\": %s, \"anon_canary\": %s},\n"
            "  \"core_dumpable_0\": {\"produced\": %s, \"wcore\": %s, \"secret_canary\": %s, \"anon_canary\": %s},\n"
            "  \"core_dumpable_1_dontdump\": {\"produced\": %s, \"wcore\": %s, \"secret_canary\": %s, \"anon_canary\": %s}\n"
            "}\n",
            core1_prod ? "true" : "false", core1_w ? "true" : "false",
            core1_sec ? "true" : "false", core1_anon ? "true" : "false",
            core0_prod ? "true" : "false", core0_w ? "true" : "false",
            core0_sec ? "true" : "false", core0_anon ? "true" : "false",
            cored_prod ? "true" : "false", cored_w ? "true" : "false",
            cored_sec ? "true" : "false", cored_anon ? "true" : "false");
    fclose(out);
    printf("OK paths json=%s\n", json_path);
    return 0;
}
