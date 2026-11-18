/* DESTRUCTIVE DISPOSABLE-GUEST NEGATIVE CONTROL, never run on a VPS.
 * This test must be PID 1 of a throwaway QEMU/KVM guest and invoked with
 * --disposable-pid1. It creates ONLY its own Arcum BPF LSM link, freezes
 * its own protected-PID map, then asks guest root to open that link by
 * kernel ID and detach it through BPF_LINK_DETACH.
 *
 * Verdict EXPOSED means root detached a frozen LSM link and could ptrace
 * the previously protected child. This is a SECURITY FAILURE, not PASS.
 * If capabilities are absent, the outcome is BLOCKED (not a PASS).
 * The outside host/provider can inspect ordinary KVM guest RAM anyway;
 * this tests only the in-guest same-kernel root boundary.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/reboot.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_bpf
#define __NR_bpf 321
#endif
static void vfs(void) {
    mkdir("/proc",0755); mkdir("/sys",0755);
    mkdir("/sys/fs",0755); mkdir("/sys/fs/bpf",0755);
    mkdir("/sys/kernel",0755); mkdir("/sys/kernel/security",0755);
    (void)mount("proc","/proc","proc",0,NULL);
    (void)mount("sysfs","/sys","sysfs",0,NULL);
    (void)mount("securityfs","/sys/kernel/security","securityfs",0,NULL);
}
static void finish(const char *outcome,int errno_value,int initial,int after,
                   uint32_t link_id) {
    printf("LINK_RESULT {\"verdict\":\"%s\",\"errno\":%d,"
           "\"initial_ptrace\":%d,\"post_detach_ptrace\":%d,"
           "\"link_id\":%u}\n",
           outcome,errno_value,initial,after,link_id);
    fflush(stdout);
    sync();
    (void)reboot(RB_POWER_OFF);
    for(;;) pause();
}
static int disposable_guest_boot(void) {
    /* A marker in the KERNEL command line cannot be created by this
     * test binary. It requires booting a deliberately configured guest.
     * No testing is permitted merely because the caller is root. */
    int fd=open("/proc/cmdline",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return 0;
    char buf[4096];
    ssize_t n=read(fd,buf,sizeof buf-1);
    close(fd);
    if (n<=0) return 0;
    buf[n]=0;
    return strstr(buf,"arcum.link_detach_disposable=1")!=NULL;
}
int main(int argc,char **argv) {
    if (argc!=2 || strcmp(argv[1],"--disposable-pid1")!=0 ||
        getpid()!=1 || geteuid()!=0) {
        fprintf(stderr,"BLOCKED: run only as PID 1 in an isolated disposable guest\n");
        return 77;
    }
    vfs();
    if (!disposable_guest_boot())
        finish("BLOCKED_MISSING_DISPOSABLE_KERNEL_BOOT_FLAG",EPERM,-1,-1,0);
    struct rlimit lim={.rlim_cur=RLIM_INFINITY,.rlim_max=RLIM_INFINITY};
    (void)setrlimit(RLIMIT_MEMLOCK,&lim);
    int pipefd[2];
    if (pipe(pipefd)!=0) finish("ERROR_PIPE",errno,-1,-1,0);
    pid_t child=fork();
    if (child<0) finish("ERROR_FORK",errno,-1,-1,0);
    if (child==0) {
        close(pipefd[1]);
        char ch;
        while (read(pipefd[0],&ch,1)<0 && errno==EINTR) {}
        _exit(0);
    }
    close(pipefd[0]);
    /* Negative control: before Arcum installs any links, root MUST be
     * able to trace its own child. Otherwise later PTRACE_ATTACH denial
     * may be due to Yama, seccomp, AppArmor or capability restrictions,
     * and cannot be credited to the Arcum BPF LSM seal. */
    int pre_attach=-1;
    if (ptrace(PTRACE_ATTACH,child,NULL,NULL)<0) {
        pre_attach=errno;
    } else {
        int st=0;
        if (waitpid(child,&st,0)==child &&
            ptrace(PTRACE_DETACH,child,NULL,NULL)==0)
            pre_attach=0;
        else
            pre_attach=errno?errno:EIO;
    }
    if (pre_attach!=0)
        finish("BLOCKED_PREEXISTING_PTRACE_DENIAL",pre_attach,
               pre_attach,-1,0);
    if (arcum_seal_init()!=0 || arcum_seal_add_pid(child)!=0 ||
        arcum_seal_arm()!=0) finish("BLOCKED_SEAL_ARM",errno,-1,-1,0);
    uint32_t id=0;
    if (arcum_seal_test_ptrace_link_id(&id)!=0 || !id)
        finish("BLOCKED_NO_LINK_ID",errno,-1,-1,id);
    int initial=-1;
    if (ptrace(PTRACE_ATTACH,child,NULL,NULL)<0)
        initial=errno;
    else {
        int status=0; (void)waitpid(child,&status,0);
        (void)ptrace(PTRACE_DETACH,child,NULL,NULL);
        finish("FAIL_PROTECTION_ALREADY_BYPASSED",0,0,-1,id);
    }
    /* The test only attempts the exact link ID created above; it does
     * not enumerate/alter another broker's BPF links. */
    union bpf_attr get={0};
    get.link_id=id;
    int linkfd=(int)syscall(__NR_bpf,BPF_LINK_GET_FD_BY_ID,&get,sizeof get);
    if (linkfd<0) finish("BLOCKED_LINK_FD_BY_ID",errno,initial,-1,id);
    union bpf_attr det={0};
    det.link_detach.link_fd=(uint32_t)linkfd;
    int detached=(int)syscall(__NR_bpf,BPF_LINK_DETACH,&det,sizeof det);
    int detach_errno=detached==0?0:errno;
    close(linkfd);
    if (detached!=0) finish("DETACH_DENIED_OR_UNSUPPORTED",
                           detach_errno,initial,-1,id);
    int after=-1;
    if (ptrace(PTRACE_ATTACH,child,NULL,NULL)<0)
        after=errno;
    else {
        int status=0; (void)waitpid(child,&status,0);
        (void)ptrace(PTRACE_DETACH,child,NULL,NULL);
        after=0;
    }
    /* The task_kill BPF link remains active; exit the test child by
     * pipe rather than sending a blocked SIGKILL. */
    (void)write(pipefd[1],"x",1);
    close(pipefd[1]);
    (void)waitpid(child,NULL,0);
    if (after==0) finish("EXPOSED_ROOT_DETACHED_PTRACE_LSM",
                         0,initial,after,id);
    finish("DETACHED_BUT_OTHER_PTRACE_BARRIER",after,initial,after,id);
}
