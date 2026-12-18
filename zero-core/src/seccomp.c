#include "arcum.h"

#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <asm/unistd.h>

int arcum_seccomp_deny_dangerous(void) {
    struct sock_filter f[96];
    int n = 0;
    f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned)offsetof(struct seccomp_data, nr));
#define DENY(nr)                                                         \
    do {                                                                 \
        f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)(nr), 0, 1); \
        f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)); \
    } while (0)
#ifdef __NR_ptrace
    DENY(__NR_ptrace);
#endif
#ifdef __NR_process_vm_readv
    DENY(__NR_process_vm_readv);
#endif
#ifdef __NR_process_vm_writev
    DENY(__NR_process_vm_writev);
#endif
#ifdef __NR_init_module
    DENY(__NR_init_module);
#endif
#ifdef __NR_finit_module
    DENY(__NR_finit_module);
#endif
#ifdef __NR_delete_module
    DENY(__NR_delete_module);
#endif
#ifdef __NR_kexec_load
    DENY(__NR_kexec_load);
#endif
#ifdef __NR_kexec_file_load
    DENY(__NR_kexec_file_load);
#endif
#ifdef __NR_reboot
    DENY(__NR_reboot);
#endif
#ifdef __NR_mount
    DENY(__NR_mount);
#endif
#ifdef __NR_umount2
    DENY(__NR_umount2);
#endif
#ifdef __NR_pivot_root
    DENY(__NR_pivot_root);
#endif
#ifdef __NR_bpf
    DENY(__NR_bpf);
#endif
#ifdef __NR_perf_event_open
    DENY(__NR_perf_event_open);
#endif
#ifdef __NR_userfaultfd
    DENY(__NR_userfaultfd);
#endif
#ifdef __NR_io_uring_setup
    DENY(__NR_io_uring_setup);
#endif
#ifdef __NR_open_by_handle_at
    DENY(__NR_open_by_handle_at);
#endif
#ifdef __NR_prctl
    DENY(__NR_prctl);
#endif
#ifdef __NR_kcmp
    DENY(__NR_kcmp);
#endif
#undef DENY
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    if (n > (int)(sizeof f / sizeof f[0])) return -1;
    struct sock_fprog prog = {.len = (unsigned short)n, .filter = f};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -1;
    return 0;
}
