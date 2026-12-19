/* T-099 DISPOSABLE-GUEST ONLY: pin BPF links, close owner FDs, then unpin
 * from a DIFFERENT guest-root process and probe the protected child.
 * NEVER run on production VPS/shared kernel. NO security PASS verdict.
 * Requires PID1 + explicit kernel token arcum.link_pin_disposable=1.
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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11
#endif
static uint32_t g_kill_link_id=0;
static int g_pinned_kill_link_lookup_errno=-1;
static int g_post_unpin_kill_link_lookup_errno=-1;
static int g_pre_signal_errno=-1, g_sealed_signal_errno=-1;
static int g_pinned_signal_errno=-1, g_post_unpin_signal_errno=-1;
static void safe_signal(int signo) { (void)signo; }
static void setup_console(void) {
    (void)mkdir("/dev",0755);
    if(mount("devtmpfs","/dev","devtmpfs",0,NULL)!=0) {
        (void)mknod("/dev/null",S_IFCHR|0666,makedev(1,3));
        (void)mknod("/dev/console",S_IFCHR|0600,makedev(5,1));
        (void)mknod("/dev/ttyS0",S_IFCHR|0600,makedev(4,64));
    }
    int fd=open("/dev/console",O_RDWR|O_NOCTTY);
    if(fd<0)fd=open("/dev/ttyS0",O_RDWR|O_NOCTTY);
    if(fd>=0) {
        (void)dup2(fd,0);(void)dup2(fd,1);(void)dup2(fd,2);
        if(fd>2)(void)close(fd);
    }
}
static int setup_proc_sys(void) {
    (void)mkdir("/proc",0755);
    (void)mkdir("/sys",0755);
    if(mount("proc","/proc","proc",0,NULL)!=0&&errno!=EBUSY)return -1;
    if(mount("sysfs","/sys","sysfs",0,NULL)!=0&&errno!=EBUSY)return -1;
    return 0;
}
static int setup_bpffs(void) {
    (void)mkdir("/sys/fs/bpf",0755);
    if(mount("bpf","/sys/fs/bpf","bpf",0,NULL)!=0&&errno!=EBUSY)return -1;
    struct statfs fs={0};
    if(statfs("/sys/fs/bpf",&fs)!=0||fs.f_type!=BPF_FS_MAGIC) {
        errno=ENODEV;
        return -1;
    }
    return 0;
}
static void finish(const char *verdict,int pre,int sealed,int pin,int closed,
                   int pinned,int pin_lookup,int unpin,int after,
                   int post_lookup,uint32_t id) {
    printf("LINK_PIN_RESULT {\"verdict\":\"%s\","
           "\"preseal_ptrace_errno\":%d,\"sealed_ptrace_errno\":%d,"
           "\"pin_errno\":%d,\"owner_close_errno\":%d,"
           "\"pinned_ptrace_errno\":%d,\"pinned_link_lookup_errno\":%d,"
           "\"attacker_unpin_errno\":%d,\"post_unpin_ptrace_errno\":%d,"
           "\"preseal_signal_errno\":%d,\"sealed_signal_errno\":%d,"
           "\"pinned_signal_errno\":%d,\"post_unpin_signal_errno\":%d,"
           "\"post_unpin_link_lookup_errno\":%d,\"link_id\":%u,"
           "\"kill_link_id\":%u,\"pinned_kill_link_lookup_errno\":%d,"
           "\"post_unpin_kill_link_lookup_errno\":%d}\n",
           verdict,pre,sealed,pin,closed,pinned,pin_lookup,unpin,after,
           g_pre_signal_errno,g_sealed_signal_errno,g_pinned_signal_errno,
           g_post_unpin_signal_errno,post_lookup,id,g_kill_link_id,
           g_pinned_kill_link_lookup_errno,g_post_unpin_kill_link_lookup_errno);
    fflush(stdout);
    sync();
    (void)reboot(RB_POWER_OFF);
    for(;;)pause();
}
static int kernel_flag_present(void) {
    static const char marker[]="arcum.link_pin_disposable=1";
    int fd=open("/proc/cmdline",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return 0;
    char buf[4096]={0};
    ssize_t n=read(fd,buf,sizeof buf-1u);
    (void)close(fd);
    if(n<=0)return 0;
    buf[n]=0;
    const char *p=buf;
    while((p=strstr(p,marker))!=NULL) {
        int left=(p==buf)||isspace((unsigned char)p[-1]);
        char right=p[sizeof marker-1u];
        if(left&&(right==0||isspace((unsigned char)right)))return 1;
        p++;
    }
    return 0;
}
static int probe_ptrace(pid_t child) {
    if(ptrace(PTRACE_ATTACH,child,NULL,NULL)!=0)return errno;
    int status=0;
    if(waitpid(child,&status,0)!=child)return EIO;
    if(ptrace(PTRACE_DETACH,child,NULL,NULL)!=0)return errno;
    return 0;
}
static int lookup_link(uint32_t id) {
    union bpf_attr attr={0};
    attr.link_id=id;
    int fd=(int)syscall(__NR_bpf,BPF_LINK_GET_FD_BY_ID,&attr,sizeof attr);
    if(fd<0)return errno;
    if(close(fd)!=0)return errno ? errno : EIO;
    return 0;
}
/* This child is a separate guest-root process with NO link-holder FDs
 * inherited: it forks only AFTER the owner closes both original FDs. */
static int unpin_as_guest_root(void) {
    pid_t worker=fork();
    if(worker<0)return errno;
    if(worker==0) {
        int e=0;
        if(unlink("/sys/fs/bpf/arcum/t099-ptrace-link")!=0)e=errno;
        if(unlink("/sys/fs/bpf/arcum/t099-kill-link")!=0&&!e)e=errno;
        _exit(e?e:0);
    }
    int status=0;
    if(waitpid(worker,&status,0)!=worker||!WIFEXITED(status))return ECHILD;
    return WEXITSTATUS(status);
}
int main(int argc,char **argv) {
    if(getpid()!=1||geteuid()!=0||argc!=2||
       strcmp(argv[1],"--disposable-pid1")!=0) {
        fprintf(stderr,"BLOCKED T-099: disposable PID1 guest only\n");
        return 77;
    }
    setup_console();
    if(setup_proc_sys()!=0)
        finish("BLOCKED_PROC_SYS_MOUNT",-1,-1,errno,-1,-1,-1,-1,-1,-1,0);
    if(!kernel_flag_present())
        finish("BLOCKED_MISSING_DISPOSABLE_BOOT_FLAG",-1,-1,-1,-1,-1,-1,-1,-1,-1,0);
    if(setup_bpffs()!=0)
        finish("BLOCKED_BPFFS_MOUNT",-1,-1,errno,-1,-1,-1,-1,-1,-1,0);
    struct rlimit lim={RLIM_INFINITY,RLIM_INFINITY};
    (void)setrlimit(RLIMIT_MEMLOCK,&lim);
    int pipes[2], readyfd[2];
    if(pipe(pipes)!=0 || pipe(readyfd)!=0)
        finish("ERROR_PIPE",errno,-1,-1,-1,-1,-1,-1,-1,-1,0);
    pid_t child=fork();
    if(child<0)finish("ERROR_FORK",errno,-1,-1,-1,-1,-1,-1,-1,-1,0);
    if(child==0) {
        (void)close(pipes[1]);
        (void)close(readyfd[0]);
        struct sigaction action={0};
        action.sa_handler=safe_signal;
        sigemptyset(&action.sa_mask);
        if(sigaction(SIGUSR1,&action,NULL)!=0)_exit(103);
        if(write(readyfd[1],"r",1)!=1)_exit(104);
        (void)close(readyfd[1]);
        char ch;
        while(read(pipes[0],&ch,1)<0&&errno==EINTR) {}
        _exit(0);
    }
    (void)close(pipes[0]);
    (void)close(readyfd[1]);
    char token=0;
    if(read(readyfd[0],&token,1)!=1 || token!='r')
        finish("ERROR_SIGNAL_FIXTURE",errno,-1,-1,-1,-1,-1,-1,-1,-1,0);
    (void)close(readyfd[0]);
    int pre=probe_ptrace(child);
    if(pre!=0)finish("BLOCKED_PRESEAL_PTRACE_DENIED",pre,-1,-1,-1,-1,-1,-1,-1,-1,0);
    g_pre_signal_errno=kill(child,SIGUSR1)==0?0:errno;
    if(g_pre_signal_errno!=0)
        finish("BLOCKED_PRESEAL_SIGNAL_DENIED",pre,-1,-1,-1,-1,-1,-1,-1,-1,0);
    if(arcum_seal_init()!=0||arcum_seal_add_pid(child)!=0||arcum_seal_arm()!=0)
        finish("BLOCKED_SEAL_ARM",pre,errno,-1,-1,-1,-1,-1,-1,-1,0);
    uint32_t id=0;
    if(arcum_seal_test_ptrace_link_id(&id)!=0||id==0)
        finish("BLOCKED_NO_LINK_ID",pre,errno,-1,-1,-1,-1,-1,-1,-1,id);
    if(arcum_seal_test_kill_link_id(&g_kill_link_id)!=0 ||
       g_kill_link_id==0 || g_kill_link_id==id)
        finish("BLOCKED_NO_DISTINCT_KILL_LINK_ID",pre,errno,-1,-1,-1,-1,-1,-1,-1,id);
    int sealed=probe_ptrace(child);
    if(sealed==0)finish("EXPOSED_SEALED_PTRACE_ALLOWED",pre,sealed,-1,-1,-1,-1,-1,-1,-1,id);
    if(sealed!=EPERM&&sealed!=EACCES)
        finish("BLOCKED_UNEXPECTED_SEALED_ERRNO",pre,sealed,-1,-1,-1,-1,-1,-1,-1,id);
    g_sealed_signal_errno=kill(child,SIGUSR1)==0?0:errno;
    if(g_sealed_signal_errno==0)
        finish("EXPOSED_SEALED_SIGNAL_ALLOWED",pre,sealed,-1,-1,-1,-1,-1,-1,-1,id);
    if(g_sealed_signal_errno!=EPERM && g_sealed_signal_errno!=EACCES)
        finish("BLOCKED_UNEXPECTED_SEALED_SIGNAL_ERRNO",pre,sealed,-1,-1,-1,-1,-1,-1,-1,id);
    int pin_rc=arcum_seal_test_pin_owned_links();
    int pin=pin_rc==0?0:errno;
    if(pin_rc!=0)finish("BLOCKED_LINK_PIN",pre,sealed,pin,-1,-1,-1,-1,-1,-1,id);
    int close_rc=arcum_seal_test_close_owned_links();
    int closed=close_rc==0?0:errno;
    if(close_rc!=0)finish("BLOCKED_OWNER_CLOSE",pre,sealed,pin,closed,-1,-1,-1,-1,-1,id);
    int pinned=probe_ptrace(child);
    g_pinned_signal_errno=kill(child,SIGUSR1)==0?0:errno;
    int present=lookup_link(id);
    g_pinned_kill_link_lookup_errno=lookup_link(g_kill_link_id);
    if(pinned==0)
        finish("EXPOSED_PIN_NOT_RETAINED",pre,sealed,pin,closed,pinned,present,-1,-1,-1,id);
    if(g_pinned_signal_errno==0)
        finish("EXPOSED_PIN_SIGNAL_NOT_RETAINED",pre,sealed,pin,closed,pinned,present,-1,-1,-1,id);
    if(g_pinned_signal_errno!=EPERM && g_pinned_signal_errno!=EACCES)
        finish("BLOCKED_UNEXPECTED_PINNED_SIGNAL",pre,sealed,pin,closed,pinned,present,-1,-1,-1,id);
    if(pinned!=EPERM && pinned!=EACCES)
        finish("BLOCKED_UNEXPECTED_PINNED_PTRACE",pre,sealed,pin,closed,pinned,present,-1,-1,-1,id);
    if(present==ENOENT)
        finish("EXPOSED_PIN_LINK_MISSING_OTHER_POLICY",pre,sealed,pin,closed,pinned,present,-1,-1,-1,id);
    if(g_pinned_kill_link_lookup_errno==ENOENT)
        finish("EXPOSED_PIN_KILL_LINK_MISSING_OTHER_POLICY",pre,sealed,pin,closed,pinned,present,-1,-1,-1,id);
    if(present!=0 || g_pinned_kill_link_lookup_errno!=0)
        finish("BLOCKED_PIN_LINK_LOOKUP_UNAVAILABLE",pre,sealed,pin,closed,pinned,present,-1,-1,-1,id);
    int unpin=unpin_as_guest_root();
    if(unpin!=0)
        finish("BLOCKED_GUEST_ROOT_UNPIN",pre,sealed,pin,closed,pinned,present,unpin,-1,-1,id);
    int after=probe_ptrace(child);
    g_post_unpin_signal_errno=kill(child,SIGUSR1)==0?0:errno;
    int post=lookup_link(id);
    g_post_unpin_kill_link_lookup_errno=lookup_link(g_kill_link_id);
    if (write(pipes[1], "x", 1) != 1) { perror("release pin-unpin child"); return 1; }
    (void)close(pipes[1]);
    (void)waitpid(child,NULL,0);
    if(after==0)
        finish("EXPOSED_ROOT_UNPINNED_LINKS",pre,sealed,pin,closed,pinned,present,unpin,after,post,id);
    if(g_post_unpin_signal_errno==0)
        finish("EXPOSED_SIGNAL_AFTER_GUEST_ROOT_UNPIN",pre,sealed,pin,closed,pinned,present,unpin,after,post,id);
    if(g_post_unpin_signal_errno!=EPERM && g_post_unpin_signal_errno!=EACCES)
        finish("BLOCKED_UNEXPECTED_POST_UNPIN_SIGNAL",pre,sealed,pin,closed,pinned,present,unpin,after,post,id);
    /* A removed LSM link is a security failure even if another guest
     * policy still denies ptrace. Only ENOENT proves absence; EACCES/EPERM
     * on link lookup alone cannot establish link destruction. */
    if(after!=EPERM && after!=EACCES)
        finish("BLOCKED_UNEXPECTED_POST_UNPIN_PTRACE",pre,sealed,pin,closed,pinned,present,unpin,after,post,id);
    if(post==ENOENT)
        finish("EXPOSED_LINK_REMOVED_OTHER_PTRACE_BARRIER",pre,sealed,pin,closed,pinned,present,unpin,after,post,id);
    if(g_post_unpin_kill_link_lookup_errno==ENOENT)
        finish("EXPOSED_KILL_LINK_REMOVED_OTHER_SIGNAL_BARRIER",pre,sealed,pin,closed,pinned,present,unpin,after,post,id);
    if(post!=0 || g_post_unpin_kill_link_lookup_errno!=0)
        finish("INCONCLUSIVE_LINK_LOOKUP_UNAVAILABLE",pre,sealed,pin,closed,pinned,present,unpin,after,post,id);
    finish("INCONCLUSIVE_LINK_REMAINS_ATTACHED",pre,sealed,pin,closed,pinned,present,unpin,after,post,id);
}
