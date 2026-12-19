#include "arcum.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/kvm.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_memfd_secret
#define __NR_memfd_secret 447
#endif
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_bpf
#define __NR_bpf 321
#endif

static int on_path(const char *bin) {
    const char *path = getenv("PATH");
    char buf[512];
    if (!path) path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    while (*path) {
        const char *colon = strchr(path, ':');
        size_t n = colon ? (size_t)(colon - path) : strlen(path);
        if (n + 1 + strlen(bin) + 1 < sizeof buf && n > 0) {
            memcpy(buf, path, n);
            buf[n] = '/';
            memcpy(buf + n + 1, bin, strlen(bin) + 1);
            if (access(buf, X_OK) == 0) return 1;
        }
        if (!colon) break;
        path = colon + 1;
    }
    return 0;
}

static void copy_safe(char *dst, size_t cap, const char *src) {
    size_t j = 0;
    if (!src) src = "";
    for (size_t i = 0; src[i] && j + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c < 32 || c == '"' || c == '\\') continue;
        dst[j++] = (char)c;
    }
    dst[j] = 0;
}

static int load_bpf(uint32_t prog_type, int *err_out) {
    struct bpf_insn insns[2];
    memset(insns, 0, sizeof insns);
    insns[0].code = (uint8_t)(BPF_ALU64 | BPF_MOV | BPF_K);
    insns[0].dst_reg = BPF_REG_0;
    insns[0].imm = 0;
    insns[1].code = (uint8_t)(BPF_JMP | BPF_EXIT);
    char license[] = "GPL";
    char logbuf[1024];
    memset(logbuf, 0, sizeof logbuf);
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
    } attr;
    memset(&attr, 0, sizeof attr);
    attr.prog_type = prog_type;
    attr.insn_cnt = 2;
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.log_level = 1;
    attr.log_size = sizeof logbuf;
    attr.log_buf = (uint64_t)(uintptr_t)logbuf;
    int fd = (int)syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof attr);
    if (fd < 0) {
        *err_out = errno;
        return -1;
    }
    close(fd);
    *err_out = 0;
    return 0;
}

#if defined(__x86_64__)
static int kvm_run_code(void *mem, size_t memsz, int *exit_reason, int *io_byte, int *io_ok) {
    int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm < 0) return -errno;
    int api = ioctl(kvm, KVM_GET_API_VERSION, 0);
    (void)api;
    int vm = ioctl(kvm, KVM_CREATE_VM, 0);
    if (vm < 0) {
        int e = errno;
        close(kvm);
        return -e;
    }
    struct kvm_userspace_memory_region reg = {
        .slot = 0,
        .flags = 0,
        .guest_phys_addr = 0,
        .memory_size = memsz,
        .userspace_addr = (uint64_t)(uintptr_t)mem,
    };
    if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &reg) < 0) {
        int e = errno;
        close(vm);
        close(kvm);
        return -e;
    }
    int vcpu = ioctl(vm, KVM_CREATE_VCPU, 0);
    if (vcpu < 0) {
        int e = errno;
        close(vm);
        close(kvm);
        return -e;
    }
    int mmapsz = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
    struct kvm_run *run = mmap(NULL, (size_t)mmapsz, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu, 0);
    if (run == MAP_FAILED) {
        int e = errno;
        close(vcpu);
        close(vm);
        close(kvm);
        return -e;
    }
    struct kvm_sregs sregs;
    struct kvm_regs regs;
    memset(&regs, 0, sizeof regs);
    if (ioctl(vcpu, KVM_GET_SREGS, &sregs) < 0) {
        int e = errno;
        munmap(run, (size_t)mmapsz);
        close(vcpu);
        close(vm);
        close(kvm);
        return -e;
    }
    sregs.cs.base = 0;
    sregs.cs.selector = 0;
    if (ioctl(vcpu, KVM_SET_SREGS, &sregs) < 0) {
        int e = errno;
        munmap(run, (size_t)mmapsz);
        close(vcpu);
        close(vm);
        close(kvm);
        return -e;
    }
    regs.rip = 0;
    regs.rflags = 0x2;
    if (ioctl(vcpu, KVM_SET_REGS, &regs) < 0) {
        int e = errno;
        munmap(run, (size_t)mmapsz);
        close(vcpu);
        close(vm);
        close(kvm);
        return -e;
    }
    int rc = ioctl(vcpu, KVM_RUN, 0);
    int e = errno;
    if (rc == 0) {
        *exit_reason = (int)run->exit_reason;
        *io_ok = 0;
        *io_byte = -1;
        if (run->exit_reason == KVM_EXIT_IO && run->io.port == 0x3f8 && run->io.count >= 1) {
            unsigned char *data = (unsigned char *)run + run->io.data_offset;
            *io_byte = data[0];
            *io_ok = (data[0] == 'A');
        }
        if (run->exit_reason == KVM_EXIT_HLT) *io_ok = 0;
    }
    munmap(run, (size_t)mmapsz);
    close(vcpu);
    close(vm);
    close(kvm);
    return rc == 0 ? 0 : -e;
}

static int probe_kvm(struct arcum_probe *p) {
    int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm < 0) {
        p->kvm_ok = 0;
        p->kvm_api = -errno;
        return -1;
    }
    p->kvm_api = ioctl(kvm, KVM_GET_API_VERSION, 0);
    close(kvm);
    size_t sz = 0x200000;
    void *mem = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return -1;
    /* mov al,'A'; mov dx,0x3f8; out dx,al; hlt */
    unsigned char code[] = {0xB0, 0x41, 0xBA, 0xF8, 0x03, 0xEE, 0xF4};
    memset(mem, 0, 64);
    memcpy(mem, code, sizeof code);
    int exit_reason = -1, io_byte = -1, io_ok = 0;
    int rc = kvm_run_code(mem, sz, &exit_reason, &io_byte, &io_ok);
    if (rc == 0 && (io_ok || exit_reason == KVM_EXIT_HLT)) {
        p->kvm_ok = 1;
        p->kvm_exit_reason = exit_reason;
        p->kvm_io_ok = io_ok;
    } else if (rc == 0) {
        p->kvm_exit_reason = exit_reason;
        p->kvm_ok = 0;
    } else {
        p->kvm_ok = 0;
        p->kvm_exit_reason = rc;
    }
    munmap(mem, sz);

    int sfd = (int)syscall(__NR_memfd_secret, 0);
    if (sfd < 0) {
        p->kvm_secret_errno = errno;
        return 0;
    }
    if (ftruncate(sfd, (off_t)sz) < 0) {
        p->kvm_secret_errno = errno;
        close(sfd);
        return 0;
    }
    void *sm = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    if (sm == MAP_FAILED) {
        p->kvm_secret_errno = errno;
        close(sfd);
        return 0;
    }
    memset(sm, 0, 16);
    ((unsigned char *)sm)[0] = 0xF4;
    exit_reason = -1;
    io_byte = -1;
    io_ok = 0;
    rc = kvm_run_code(sm, sz, &exit_reason, &io_byte, &io_ok);
    p->kvm_secret_errno = rc == 0 ? 0 : -rc;
    munmap(sm, sz);
    close(sfd);
    return 0;
}

#else
/* The current KVM smoke payload is x86 machine code and programs x86 vCPU
 * registers. Do not execute it on another architecture or report it as a
 * failed host KVM capability. The independent memfd_secret/procfs probe
 * continues in probe_secretmem(). */
static int probe_kvm(struct arcum_probe *p) {
    p->kvm_ok = 0;
    p->kvm_api = -ENOTSUP;
    p->kvm_secret_errno = ENOTSUP;
    return 0;
}
#endif

static int probe_secretmem(struct arcum_probe *p) {
    int fds[2];
    if (pipe(fds) < 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        close(fds[0]);
        int fd = (int)syscall(__NR_memfd_secret, 0);
        if (fd < 0) _exit(2);
        if (ftruncate(fd, 4096) < 0) _exit(3);
        char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) _exit(4);
        memcpy(m, "ARCM-CANARY-SECRET-7f3a9c", 25);
        unsigned long addr = (unsigned long)m;
        if (write(fds[1], &addr, sizeof addr) != (ssize_t)sizeof addr) _exit(5);
        for (;;) pause();
    }
    close(fds[1]);
    unsigned long addr = 0;
    ssize_t n = read(fds[0], &addr, sizeof addr);
    close(fds[0]);
    if (n != (ssize_t)sizeof addr || addr == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        p->secretmem_ok = 0;
        return 0;
    }
    char buf[32];
    memset(buf, 0, sizeof buf);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", pid);
    int memfd = open(path, O_RDONLY);
    int proc_errno = 0;
    if (memfd < 0) proc_errno = errno;
    else {
        if (lseek(memfd, (off_t)addr, SEEK_SET) < 0) proc_errno = errno;
        else {
            ssize_t r = read(memfd, buf, 24);
            proc_errno = r < 0 ? errno : 0;
            if (r > 0 && memcmp(buf, "ARCM-CANARY-SECRET-7f3a9c", 24) == 0) proc_errno = 0;
            else if (r >= 0 && proc_errno == 0 && r < 24) proc_errno = EIO;
        }
        close(memfd);
    }
    /* If the read returned the canary, protection failed. Encode as errno 0 and a negative sentinel via secretmem_ok. */
    int leaked = (proc_errno == 0 && memcmp(buf, "ARCM-CANARY-SECRET-7f3a9c", 24) == 0);
    struct iovec local = {.iov_base = buf, .iov_len = 24};
    struct iovec remote = {.iov_base = (void *)addr, .iov_len = 24};
    memset(buf, 0, sizeof buf);
    ssize_t pr = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    int pvm_errno = pr < 0 ? errno : 0;
    int pvm_leak = (pr >= 24 && memcmp(buf, "ARCM-CANARY-SECRET-7f3a9c", 24) == 0);

    int peek_errno = 0;
    int peek_leak = 0;
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) == 0) {
        int st = 0;
        waitpid(pid, &st, 0);
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, pid, (void *)addr, NULL);
        peek_errno = errno;
        if (peek_errno == 0) {
            char tmp[8];
            memcpy(tmp, &w, sizeof tmp);
            if (memcmp(tmp, "ARCM-CAN", 8) == 0) peek_leak = 1;
        }
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
    } else {
        peek_errno = errno;
    }
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    p->secret_proc_errno = leaked ? 0 : (proc_errno ? proc_errno : EIO);
    p->secret_pvm_errno = pvm_leak ? 0 : (pvm_errno ? pvm_errno : EFAULT);
    p->secret_peek_errno = peek_leak ? 0 : (peek_errno ? peek_errno : EIO);
    p->secretmem_ok = !(leaked || pvm_leak || peek_leak);
    return 0;
}

static void read_os(struct arcum_probe *p) {
    struct utsname u;
    if (uname(&u) == 0) copy_safe(p->kernel, sizeof p->kernel, u.release);
    FILE *f = fopen("/etc/os-release", "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "ID=", 3) == 0) {
            char *v = line + 3;
            if (*v == '"') v++;
            char *nl = strchr(v, '\n');
            if (nl) *nl = 0;
            char *q = strchr(v, '"');
            if (q) *q = 0;
            copy_safe(p->os_id, sizeof p->os_id, v);
        } else if (strncmp(line, "VERSION_ID=", 11) == 0) {
            char *v = line + 11;
            if (*v == '"') v++;
            char *nl = strchr(v, '\n');
            if (nl) *nl = 0;
            char *q = strchr(v, '"');
            if (q) *q = 0;
            copy_safe(p->os_version, sizeof p->os_version, v);
        }
    }
    fclose(f);
}

int arcum_probe_run(struct arcum_probe *p) {
    memset(p, 0, sizeof *p);
    p->kvm_api = -1;
    p->kvm_exit_reason = -1;
    p->secret_proc_errno = -1;
    p->secret_pvm_errno = -1;
    p->secret_peek_errno = -1;
    p->landlock_errno = -1;
    p->bpf_lsm_errno = -1;
    p->securityfs_errno = -1;
    p->devmem_errno = -1;
    p->kcore_errno = -1;
    p->kvm_secret_errno = -1;
    read_os(p);
    probe_kvm(p);
    probe_secretmem(p);

    long land = syscall(__NR_landlock_create_ruleset, NULL, 0, 1 /* version */);
    if (land >= 0) {
        p->landlock_ok = 1;
        p->landlock_errno = 0;
    } else {
        p->landlock_ok = 0;
        p->landlock_errno = errno;
    }

    int berr = 0;
    if (load_bpf(BPF_PROG_TYPE_SOCKET_FILTER, &berr) == 0) p->bpf_socket_ok = 1;
    /* LSM load needs a real hook id and BPF_LSM_MAC. The socket-style
     * two-instruction load above does not carry those fields. */
    if (arcum_seal_probe(&berr) == 0) {
        p->bpf_lsm_ok = 1;
        p->bpf_lsm_errno = 0;
    } else {
        p->bpf_lsm_ok = 0;
        p->bpf_lsm_errno = berr;
    }

    p->btf = access("/sys/kernel/btf/vmlinux", R_OK) == 0;
    int lsm_ok = access("/sys/kernel/security/lsm", R_OK) == 0;
    /* If securityfs was mounted by init before the probe, still record
     * AppArmor availability. Previously the flag was set only in the
     * branch where the probe itself mounted securityfs. */
    p->apparmor = access("/sys/kernel/security/apparmor", F_OK) == 0;
    if (!lsm_ok) {
        if (mount("securityfs", "/sys/kernel/security", "securityfs", 0, NULL) == 0) {
            p->securityfs_errno = 0;
            lsm_ok = 1;
            /* Leave securityfs mounted only for this process's checks, then drop it
             * if we were the ones who mounted it. */
            FILE *lf = fopen("/sys/kernel/security/lsm", "r");
            if (lf) {
                if (fgets(p->lsm, sizeof p->lsm, lf)) {
                    char *nl = strchr(p->lsm, '\n');
                    if (nl) *nl = 0;
                }
                fclose(lf);
            }
            p->apparmor = access("/sys/kernel/security/apparmor", F_OK) == 0;
            umount("/sys/kernel/security");
        } else {
            p->securityfs_errno = errno;
        }
    } else {
        p->securityfs_errno = 0;
        FILE *lf = fopen("/sys/kernel/security/lsm", "r");
        if (lf) {
            if (fgets(p->lsm, sizeof p->lsm, lf)) {
                char *nl = strchr(p->lsm, '\n');
                if (nl) *nl = 0;
            }
            fclose(lf);
        }
        p->apparmor = access("/sys/kernel/security/apparmor", F_OK) == 0;
    }

    int dm = open("/dev/mem", O_RDONLY);
    if (dm < 0) p->devmem_errno = errno;
    else {
        p->devmem_errno = 0;
        close(dm);
    }
    int kc = open("/proc/kcore", O_RDONLY);
    if (kc < 0) p->kcore_errno = errno;
    else {
        p->kcore_errno = 0;
        close(kc);
    }

    pid_t c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWUSER) == 0) _exit(0);
        _exit(1);
    } else if (c > 0) {
        int st = 1;
        waitpid(c, &st, 0);
        p->userns_ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    }

    p->firecracker = on_path("firecracker");
    p->jailer = on_path("jailer");

    char why[512];
    why[0] = 0;
#define ADD(cond, text)                     \
    do {                                    \
        if (!(cond)) {                      \
            if (why[0]) strncat(why, ",", sizeof why - strlen(why) - 1); \
            strncat(why, text, sizeof why - strlen(why) - 1); \
        }                                   \
    } while (0)
    ADD(p->kvm_ok, "kvm");
    ADD(p->secretmem_ok, "secretmem");
    ADD(p->bpf_lsm_ok, "bpf-lsm");
    ADD(p->apparmor, "apparmor");
    ADD(p->landlock_ok, "landlock");
    ADD(p->firecracker, "firecracker");
    ADD(p->jailer, "jailer");
    ADD(p->btf, "btf");
#undef ADD
    copy_safe(p->block_reason, sizeof p->block_reason, why[0] ? why : "none");
    p->production_capable = why[0] == 0;

    snprintf(p->canonical, sizeof p->canonical,
             "kvm=%d secretmem=%d bpf_lsm=%s apparmor=%d landlock=%s firecracker=%d jailer=%d btf=%d",
             p->kvm_ok, p->secretmem_ok, p->bpf_lsm_ok ? "ok" : "no", p->apparmor,
             p->landlock_ok ? "ok" : "no", p->firecracker, p->jailer, p->btf);
    return 0;
}

static const char *errname(int e) {
    if (e == 0) return "ok";
    if (e < 0) return "na";
    switch (e) {
    case EPERM: return "EPERM";
    case ENOENT: return "ENOENT";
    case EIO: return "EIO";
    case EACCES: return "EACCES";
    case EFAULT: return "EFAULT";
    case ENXIO: return "ENXIO";
    case ENODEV: return "ENODEV";
    case EINVAL: return "EINVAL";
    case ENOSYS: return "ENOSYS";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    default: return "ERR";
    }
}

void arcum_probe_json(const struct arcum_probe *p, FILE *out) {
    fprintf(out,
            "{\n"
            "  \"version\": \"%s\",\n"
            "  \"os_id\": \"%s\",\n"
            "  \"os_version\": \"%s\",\n"
            "  \"kernel\": \"%s\",\n"
            "  \"lsm\": \"%s\",\n"
            "  \"kvm_ok\": %s,\n"
            "  \"kvm_api\": %d,\n"
            "  \"kvm_exit_reason\": %d,\n"
            "  \"kvm_io_ok\": %s,\n"
            "  \"kvm_secret_run\": %s,\n"
            "  \"kvm_secret_errno\": %d,\n"
            "  \"kvm_secret_errno_name\": \"%s\",\n"
            "  \"secretmem_ok\": %s,\n"
            "  \"secret_proc_errno\": %d,\n"
            "  \"secret_proc_errno_name\": \"%s\",\n"
            "  \"secret_pvm_errno\": %d,\n"
            "  \"secret_pvm_errno_name\": \"%s\",\n"
            "  \"secret_peek_errno\": %d,\n"
            "  \"secret_peek_errno_name\": \"%s\",\n"
            "  \"landlock_ok\": %s,\n"
            "  \"landlock_errno\": %d,\n"
            "  \"landlock_errno_name\": \"%s\",\n"
            "  \"bpf_socket_ok\": %s,\n"
            "  \"bpf_lsm_ok\": %s,\n"
            "  \"bpf_lsm_errno\": %d,\n"
            "  \"bpf_lsm_errno_name\": \"%s\",\n"
            "  \"apparmor\": %s,\n"
            "  \"btf\": %s,\n"
            "  \"securityfs_errno\": %d,\n"
            "  \"securityfs_errno_name\": \"%s\",\n"
            "  \"devmem_errno\": %d,\n"
            "  \"devmem_errno_name\": \"%s\",\n"
            "  \"kcore_errno\": %d,\n"
            "  \"kcore_errno_name\": \"%s\",\n"
            "  \"userns_ok\": %s,\n"
            "  \"firecracker\": %s,\n"
            "  \"jailer\": %s,\n"
            "  \"production_capable\": %s,\n"
            "  \"block_reason\": \"%s\",\n"
            "  \"canonical\": \"%s\"\n"
            "}\n",
            ARCUM_VERSION, p->os_id, p->os_version, p->kernel, p->lsm,
            p->kvm_ok ? "true" : "false", p->kvm_api, p->kvm_exit_reason,
            p->kvm_io_ok ? "true" : "false",
            p->kvm_secret_errno == 0 ? "true" : "false", p->kvm_secret_errno, errname(p->kvm_secret_errno),
            p->secretmem_ok ? "true" : "false",
            p->secret_proc_errno, errname(p->secret_proc_errno),
            p->secret_pvm_errno, errname(p->secret_pvm_errno),
            p->secret_peek_errno, errname(p->secret_peek_errno),
            p->landlock_ok ? "true" : "false", p->landlock_errno, errname(p->landlock_errno),
            p->bpf_socket_ok ? "true" : "false",
            p->bpf_lsm_ok ? "true" : "false", p->bpf_lsm_errno, errname(p->bpf_lsm_errno),
            p->apparmor ? "true" : "false", p->btf ? "true" : "false",
            p->securityfs_errno, errname(p->securityfs_errno),
            p->devmem_errno, errname(p->devmem_errno),
            p->kcore_errno, errname(p->kcore_errno),
            p->userns_ok ? "true" : "false",
            p->firecracker ? "true" : "false", p->jailer ? "true" : "false",
            p->production_capable ? "true" : "false",
            p->block_reason, p->canonical);
}
