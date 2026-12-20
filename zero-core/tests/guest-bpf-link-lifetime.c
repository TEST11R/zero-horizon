/* T-098 DESTRUCTIVE DISPOSABLE-GUEST ONLY: BPF LSM link ownership/lifetime.
 * NEVER run against a production broker, VPS host, or shared kernel.
 * PID1 + explicit cmdline proof required. Own links/maps/child only.
 * No PASS verdict: report exposed or blocked/inconclusive observations.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <ctype.h>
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

static void setup_console(void) {
    (void)mkdir("/dev", 0755);
    (void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    int fd=open("/dev/console",O_RDWR|O_NOCTTY);
    if(fd<0)fd=open("/dev/ttyS0",O_RDWR|O_NOCTTY);
    if(fd>=0){
        (void)dup2(fd,0);(void)dup2(fd,1);(void)dup2(fd,2);
        if(fd>2)(void)close(fd);
    }
}
static void setup_vfs(void) {
    (void)mkdir("/proc",0755);
    (void)mkdir("/sys",0755);
    (void)mkdir("/sys/fs",0755);
    (void)mkdir("/sys/fs/bpf",0755);
    (void)mkdir("/sys/kernel",0755);
    (void)mkdir("/sys/kernel/security",0755);
    (void)mount("proc","/proc","proc",0,NULL);
    (void)mount("sysfs","/sys","sysfs",0,NULL);
    (void)mount("securityfs","/sys/kernel/security","securityfs",0,NULL);
}
static int g_pre_close_link_lookup_errno = -1;
static uint32_t g_kill_link_id = 0;
static int g_pre_close_kill_link_lookup_errno = -1;
static int g_post_close_kill_link_lookup_errno = -1;
static int g_pre_signal_errno = -1;
static int g_sealed_signal_errno = -1;
static int g_after_signal_errno = -1;
/* SIGUSR1 is caught and cannot terminate the only protected fixture. */
static void safe_signal(int signo) { (void)signo; }
static void finish(const char *verdict,int pre,int sealed,int closed,
                   int after,int lookup,uint32_t id) {
    printf("LINK_LIFETIME_RESULT {\"verdict\":\"%s\","
           "\"preseal_ptrace_errno\":%d,\"sealed_ptrace_errno\":%d,"
           "\"owner_close_errno\":%d,\"post_close_ptrace_errno\":%d,"
           "\"preseal_signal_errno\":%d,\"sealed_signal_errno\":%d,"
           "\"post_close_signal_errno\":%d,"
           "\"pre_close_link_lookup_errno\":%d,\"link_lookup_errno\":%d,\"link_id\":%u,"
           "\"kill_link_id\":%u,\"pre_close_kill_link_lookup_errno\":%d,"
           "\"post_close_kill_link_lookup_errno\":%d}\n",
           verdict,pre,sealed,closed,after,g_pre_signal_errno,g_sealed_signal_errno,
           g_after_signal_errno,g_pre_close_link_lookup_errno,lookup,id,
           g_kill_link_id,g_pre_close_kill_link_lookup_errno,
           g_post_close_kill_link_lookup_errno);
    fflush(stdout);
    sync();
    (void)reboot(RB_POWER_OFF);
    for(;;)pause();
}
static int deliberate_guest_flag(void) {
    static const char marker[]="arcum.link_lifetime_disposable=1";
    int fd=open("/proc/cmdline",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return 0;
    char buf[4096]={0};
    ssize_t n=read(fd,buf,sizeof buf-1u);
    (void)close(fd);
    if(n<=0)return 0;
    buf[n]=0;
    const char *p=buf;
    while((p=strstr(p,marker))!=NULL){
        int left=(p==buf)||isspace((unsigned char)p[-1]);
        char right=p[sizeof marker-1u];
        if(left&&(right==0||isspace((unsigned char)right)))return 1;
        p++;
    }
    return 0;
}
/* PTRACE_ATTACH and detach without a false positive from other LSM controls:
 * preseal baseline MUST succeed. For the failed case return errno exactly.
 */
static int probe_ptrace(pid_t child) {
    if(ptrace(PTRACE_ATTACH,child,NULL,NULL)!=0)return errno;
    int status=0;
    if(waitpid(child,&status,0)!=child)return EIO;
    if(ptrace(PTRACE_DETACH,child,NULL,NULL)!=0)return errno;
    return 0;
}
static int link_lookup(uint32_t id) {
    union bpf_attr attr;
    memset(&attr,0,sizeof attr);
    attr.link_id=id;
    int fd=(int)syscall(__NR_bpf,BPF_LINK_GET_FD_BY_ID,&attr,sizeof attr);
    if(fd<0)return errno;
    if(close(fd)!=0)return errno ? errno : EIO;
    return 0;
}
int main(int argc,char **argv) {
    if(getpid()!=1||geteuid()!=0||argc!=2||
       strcmp(argv[1],"--disposable-pid1")!=0) {
        fprintf(stderr,"BLOCKED T-098: PID1 root in disposable guest only\n");
        return 77;
    }
    setup_vfs();
    setup_console();
    if(!deliberate_guest_flag())
        finish("BLOCKED_MISSING_DISPOSABLE_BOOT_FLAG",-1,-1,-1,-1,-1,0);
    struct rlimit lim={RLIM_INFINITY,RLIM_INFINITY};
    (void)setrlimit(RLIMIT_MEMLOCK,&lim);
    int pipefd[2], readyfd[2];
    if(pipe(pipefd)!=0 || pipe(readyfd)!=0)
        finish("ERROR_PIPE",errno,-1,-1,-1,-1,0);
    pid_t child=fork();
    if(child<0)finish("ERROR_FORK",errno,-1,-1,-1,-1,0);
    if(child==0) {
        (void)close(pipefd[1]);
        (void)close(readyfd[0]);
        struct sigaction action={0};
        action.sa_handler=safe_signal;
        sigemptyset(&action.sa_mask);
        if(sigaction(SIGUSR1,&action,NULL)!=0)_exit(103);
        if(write(readyfd[1],"r",1)!=1)_exit(104);
        (void)close(readyfd[1]);
        char c;
        while(read(pipefd[0],&c,1)<0&&errno==EINTR) {}
        _exit(0);
    }
    (void)close(pipefd[0]);
    (void)close(readyfd[1]);
    char token=0;
    if(read(readyfd[0],&token,1)!=1 || token!='r')
        finish("ERROR_SIGNAL_FIXTURE",errno,-1,-1,-1,-1,0);
    (void)close(readyfd[0]);
    int pre=probe_ptrace(child);
    if(pre!=0)
        finish("BLOCKED_PRESEAL_PTRACE_DENIED",pre,-1,-1,-1,-1,0);
    g_pre_signal_errno=kill(child,SIGUSR1)==0?0:errno;
    if(g_pre_signal_errno!=0)
        finish("BLOCKED_PRESEAL_SIGNAL_DENIED",pre,-1,-1,-1,-1,0);
    if(arcum_seal_init()!=0 || arcum_seal_add_pid(child)!=0 ||
       arcum_seal_arm()!=0)
        finish("BLOCKED_SEAL_ARM",pre,errno,-1,-1,-1,0);
    uint32_t id=0;
    if(arcum_seal_test_ptrace_link_id(&id)!=0||id==0)
        finish("BLOCKED_NO_LINK_ID",pre,errno,-1,-1,-1,id);
    if(arcum_seal_test_kill_link_id(&g_kill_link_id)!=0 ||
       g_kill_link_id==0 || g_kill_link_id==id)
        finish("BLOCKED_NO_DISTINCT_KILL_LINK_ID",pre,errno,-1,-1,-1,id);
    int sealed=probe_ptrace(child);
    if(sealed==0)
        finish("EXPOSED_SEALED_PTRACE_ALLOWED",pre,sealed,-1,-1,-1,id);
    if(sealed!=EPERM && sealed!=EACCES)
        finish("BLOCKED_UNEXPECTED_SEALED_ERRNO",pre,sealed,-1,-1,-1,id);
    g_sealed_signal_errno=kill(child,SIGUSR1)==0?0:errno;
    if(g_sealed_signal_errno==0)
        finish("EXPOSED_SEALED_SIGNAL_ALLOWED",pre,sealed,-1,-1,-1,id);
    if(g_sealed_signal_errno!=EPERM && g_sealed_signal_errno!=EACCES)
        finish("BLOCKED_UNEXPECTED_SEALED_SIGNAL_ERRNO",pre,sealed,-1,-1,-1,id);
    /* Positive control: prove BPF_LINK_GET_FD_BY_ID worked BEFORE link
     * closure. Close the test reference immediately so it cannot preserve
     * the attachment after the owner FDs are released. */
    g_pre_close_link_lookup_errno = link_lookup(id);
    g_pre_close_kill_link_lookup_errno = link_lookup(g_kill_link_id);
    if (g_pre_close_link_lookup_errno != 0 ||
        g_pre_close_kill_link_lookup_errno != 0)
        finish("BLOCKED_PRE_CLOSE_LINK_LOOKUP",pre,sealed,-1,-1,
               g_pre_close_link_lookup_errno,id);
    /* No external BPF_LINK_GET_FD_BY_ID reference is held at this point:
     * the test deliberately releases the owner-held ptrace + kill link fds. */
    int release=arcum_seal_test_close_owned_links();
    int closed=release==0?0:errno;
    if(release!=0)
        finish("BLOCKED_OWNER_FD_RELEASE",pre,sealed,closed,-1,-1,id);
    int after=probe_ptrace(child);
    g_after_signal_errno=kill(child,SIGUSR1)==0?0:errno;
    int lookup=link_lookup(id);
    g_post_close_kill_link_lookup_errno=link_lookup(g_kill_link_id);
    if (write(pipefd[1], "x", 1) != 1) { perror("release link lifetime child"); return 1; }
    (void)close(pipefd[1]);
    (void)waitpid(child,NULL,0);
    if(after==0)
        finish("EXPOSED_OWNER_LINK_FDS_CLOSED",pre,sealed,closed,after,lookup,id);
    if(g_after_signal_errno==0)
        finish("EXPOSED_SIGNAL_AFTER_OWNER_LINK_LOSS",pre,sealed,closed,after,lookup,id);
    if(g_after_signal_errno!=EPERM && g_after_signal_errno!=EACCES)
        finish("BLOCKED_UNEXPECTED_POST_CLOSE_SIGNAL",pre,sealed,closed,after,lookup,id);
    /* Root can lose Arcum's link yet still be denied by another LSM.
     * ENOENT from an authorized BPF link-by-id lookup is an Arcum control
     * LOSS, not a success or an inconclusive ptrace-denied outcome. */
    if(after!=EPERM && after!=EACCES)
        finish("BLOCKED_UNEXPECTED_POST_CLOSE_PTRACE",pre,sealed,closed,after,lookup,id);
    if(lookup==ENOENT)
        finish("EXPOSED_LINK_GONE_OTHER_PTRACE_BARRIER",pre,sealed,closed,after,lookup,id);
    if(g_post_close_kill_link_lookup_errno==ENOENT)
        finish("EXPOSED_KILL_LINK_GONE_OTHER_SIGNAL_BARRIER",pre,sealed,closed,after,lookup,id);
    if(lookup!=0 || g_post_close_kill_link_lookup_errno!=0)
        finish("INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE",pre,sealed,closed,after,lookup,id);
    finish("INCONCLUSIVE_LINK_STILL_REFERENCED",pre,sealed,closed,after,lookup,id);
}
