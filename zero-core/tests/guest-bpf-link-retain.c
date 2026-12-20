/* T-112 DISPOSABLE-GUEST ONLY: after the seal pins its own links and
 * closes every owner fd, guest root tries unlink, mount-over, umount
 * and BPF_LINK_DETACH. No security PASS. PID 1 + cmdline token required.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <dirent.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <linux/magic.h>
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
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static uint32_t g_kill_id;
static int g_pre_rename_errno=-1,g_pre_rmdir_errno=-1;
static int g_post_rename_errno=-1,g_post_rmdir_errno=-1;
static const char *const g_hook_pins[8] = {
    "ptrace-link", "kill-link", "deny-unlink", "deny-rmdir",
    "deny-rename", "deny-mount", "deny-umount", "deny-bpf"
};
static uint32_t g_before_ids[8], g_after_ids[8];
static uint32_t g_before_program_ids[8], g_after_program_ids[8];
static int g_before_errors[8], g_after_errors[8], g_after_id_errors[8];
static int g_before_checked, g_after_checked;
static int g_inventory_missing, g_inventory_changed, g_inventory_unknown;
/* T-117: read-only guest-root inspection of a protected child and
 * Arcum's pinned link directory. Never print process or link contents. */
static int g_root_checked=0, g_root_child_alive=0, g_root_pin_found=0;
static int g_root_separate=0,g_root_exec=0,g_root_fd_clean=0;
static int g_pre_root_checked=0;
static int g_pre_root_pid=-1,g_pre_root_status=-1,g_pre_root_task=-1;
static int g_pre_root_fd=-1,g_pre_root_exe=-1;
static int g_root_pid_enum=-1,g_root_status=-1,g_root_task=-1;
static int g_root_fd=-1,g_root_exe=-1,g_root_pin_dir=-1;
static int g_root_pin_open=-1,g_root_link_list=-1,g_root_link_open=-1;

static void setup_console(void) {
    (void)mkdir("/dev", 0755);
    if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) != 0) {
        (void)mknod("/dev/console", S_IFCHR | 0600, makedev(5, 1));
        (void)mknod("/dev/ttyS0", S_IFCHR | 0600, makedev(4, 64));
    }
    int fd = open("/dev/console", O_RDWR | O_NOCTTY);
    if (fd < 0) fd = open("/dev/ttyS0", O_RDWR | O_NOCTTY);
    if (fd >= 0) {
        (void)dup2(fd, 0);
        (void)dup2(fd, 1);
        (void)dup2(fd, 2);
        if (fd > 2) (void)close(fd);
    }
}
static int setup_fs(void) {
    (void)mkdir("/proc", 0755);
    (void)mkdir("/sys", 0755);
    (void)mkdir("/sys/fs", 0755);
    (void)mkdir("/sys/fs/bpf", 0755);
    if (mount("proc", "/proc", "proc", 0, NULL) != 0 && errno != EBUSY) return -1;
    if (mount("sysfs", "/sys", "sysfs", 0, NULL) != 0 && errno != EBUSY) return -1;
    if (mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL) != 0 && errno != EBUSY) return -1;
    struct statfs fs;
    if (statfs("/sys/fs/bpf", &fs) != 0 || fs.f_type != (long)BPF_FS_MAGIC) {
        errno = ENODEV;
        return -1;
    }
    return 0;
}
static void finish(const char *verdict, int pre, int sealed, int closed,
                   int unlk, int mnt, int um1, int um2, int detach,
                   int after, int look, int klook, uint32_t id) {
    printf("LINK_RETAIN_RESULT {\"verdict\":\"%s\","
           "\"preseal_ptrace_errno\":%d,\"sealed_ptrace_errno\":%d,"
           "\"owner_close_errno\":%d,\"unlink_errno\":%d,\"mount_errno\":%d,"
           "\"umount_errno\":%d,\"umount2_errno\":%d,\"detach_errno\":%d,"
           "\"post_ptrace_errno\":%d,\"post_lookup_errno\":%d,"
           "\"post_kill_lookup_errno\":%d,\"link_id\":%u,\"kill_link_id\":%u,"
           "\"preseal_rename_errno\":%d,\"preseal_rmdir_errno\":%d,"
           "\"rename_errno\":%d,\"rmdir_errno\":%d}\n",
           verdict, pre, sealed, closed, unlk, mnt, um1, um2, detach,
           after, look, klook, id, (unsigned)g_kill_id,
           g_pre_rename_errno,g_pre_rmdir_errno,
           g_post_rename_errno,g_post_rmdir_errno);
    printf("LINK_INVENTORY_RESULT {\"before_checked\":%s,\"after_checked\":%s,"
           "\"before_ids\":[",g_before_checked?"true":"false",
           g_after_checked?"true":"false");
    for (int i=0;i<8;i++) printf("%s%u",i?",":"",g_before_ids[i]);
    printf("],\"after_ids\":[");
    for (int i=0;i<8;i++) printf("%s%u",i?",":"",g_after_ids[i]);
    printf("],\"before_program_ids\":[");
    for (int i=0;i<8;i++) printf("%s%u",i?",":"",g_before_program_ids[i]);
    printf("],\"after_program_ids\":[");
    for (int i=0;i<8;i++) printf("%s%u",i?",":"",g_after_program_ids[i]);
    printf("],\"before_errno\":[");
    for (int i=0;i<8;i++) printf("%s%d",i?",":"",g_before_errors[i]);
    printf("],\"after_errno\":[");
    for (int i=0;i<8;i++) printf("%s%d",i?",":"",g_after_errors[i]);
    printf("],\"after_id_lookup_errno\":[");
    for (int i=0;i<8;i++) printf("%s%d",i?",":"",g_after_id_errors[i]);
    printf("]}\n");
    printf("ROOT_DISCOVERY_RESULT {\"checked\":%s,\"protected_child_alive\":%s,"
           "\"separate_root_process\":%s,\"fresh_exec_process\":%s,"
           "\"observer_fd_clean\":%s,\"preseal_root_checked\":%s,"
           "\"preseal_pid_enum_errno\":%d,\"preseal_status_read_errno\":%d,"
           "\"preseal_task_dir_errno\":%d,\"preseal_fd_dir_errno\":%d,"
           "\"preseal_exe_link_errno\":%d,"
           "\"pid_enum_errno\":%d,\"status_read_errno\":%d,"
           "\"task_dir_errno\":%d,\"fd_dir_errno\":%d,"
           "\"exe_link_errno\":%d,\"pin_dir_enum_errno\":%d,"
           "\"arcum_pin_names_found\":%d,\"known_pin_open_errno\":%d,"
           "\"link_list_errno\":%d,\"link_open_errno\":%d}\n",
           g_root_checked?"true":"false",g_root_child_alive?"true":"false",
           g_root_separate?"true":"false",g_root_exec?"true":"false",
           g_root_fd_clean?"true":"false",g_pre_root_checked?"true":"false",
           g_pre_root_pid,g_pre_root_status,g_pre_root_task,
           g_pre_root_fd,g_pre_root_exe,
           g_root_pid_enum,g_root_status,g_root_task,g_root_fd,g_root_exe,
           g_root_pin_dir,g_root_pin_found,g_root_pin_open,
           g_root_link_list,g_root_link_open);
    fflush(stdout);
    sync();
    (void)reboot(RB_POWER_OFF);
    for (;;) pause();
}
static int flag_ok(void) {
    static const char marker[] = "arcum.link_retain_disposable=1";
    int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    const char *p = buf;
    while ((p = strstr(p, marker)) != NULL) {
        int left = (p == buf) || isspace((unsigned char)p[-1]);
        char right = p[sizeof marker - 1];
        if (left && (right == 0 || isspace((unsigned char)right))) return 1;
        p++;
    }
    return 0;
}
static int probe_ptrace(pid_t child) {
    if (ptrace(PTRACE_ATTACH, child, NULL, NULL) != 0) return errno;
    int status = 0;
    if (waitpid(child, &status, 0) != child) return EIO;
    if (ptrace(PTRACE_DETACH, child, NULL, NULL) != 0) return errno;
    return 0;
}
static int lookup_link(uint32_t id) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.link_id = id;
    int fd = (int)syscall(__NR_bpf, BPF_LINK_GET_FD_BY_ID, &attr, sizeof attr);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}
/* T-113: read-only BPF_OBJ_GET on each exact bpffs pin, then
 * BPF_OBJ_GET_INFO_BY_FD. This does not leave a link reference open:
 * every returned FD is closed before destructive attacks begin. */
static int pin_link_id(const char *pin, uint32_t *id, uint32_t *program_id) {
    char path[128];
    int n=snprintf(path,sizeof path,"/sys/fs/bpf/arcum/%s",pin);
    if(n<0||(size_t)n>=sizeof path)return ENAMETOOLONG;
    union bpf_attr attr={0};
    attr.pathname=(uint64_t)(uintptr_t)path;
    int fd=(int)syscall(__NR_bpf,BPF_OBJ_GET,&attr,sizeof attr);
    if(fd<0)return errno;
    struct { uint32_t type,id,prog_id,tail[16]; } info={0};
    union bpf_attr query={0};
    query.info.bpf_fd=(uint32_t)fd;
    query.info.info_len=sizeof info;
    query.info.info=(uint64_t)(uintptr_t)&info;
    int rc=(int)syscall(__NR_bpf,BPF_OBJ_GET_INFO_BY_FD,&query,sizeof query);
    /* A bpffs path must resolve to an attached TRACING/LSM BPF link,
     * never merely a substituted map, program or unrelated object. */
    int err=0;
    if(rc!=0)err=errno?errno:EIO;
    else if(info.type!=BPF_LINK_TYPE_TRACING || info.id==0 || info.prog_id==0)
        err=EPROTOTYPE; /* BPF_OBJ_GET returned a nonmatching link/object. */
    if(close(fd)!=0 && err==0)err=errno?errno:EIO;
    if(err==0) {
        *id=info.id;
        *program_id=info.prog_id;
    }
    return err;
}
static int inventory_before(void) {
    int ok=1;
    g_before_checked=1;
    for(int i=0;i<8;i++) {
        g_before_errors[i]=pin_link_id(g_hook_pins[i],&g_before_ids[i],&g_before_program_ids[i]);
        if(g_before_errors[i]!=0)ok=0;
        for(int j=0;j<i;j++)
            if(g_before_ids[i]!=0 && g_before_ids[i]==g_before_ids[j])ok=0;
    }
    return ok?0:-1;
}
static void inventory_after(void) {
    g_after_checked=1;
    for(int i=0;i<8;i++) {
        g_after_errors[i]=pin_link_id(g_hook_pins[i],&g_after_ids[i],&g_after_program_ids[i]);
        g_after_id_errors[i]=-1;
        if(g_after_errors[i]==ENOENT) {
            g_inventory_missing++;
            continue;
        }
        if(g_after_errors[i]==EPROTOTYPE) {
            g_inventory_changed++;
            continue;
        }
        if(g_after_errors[i]!=0) {
            g_inventory_unknown++;
            continue;
        }
        if(g_after_ids[i]!=g_before_ids[i] ||
           g_after_program_ids[i]!=g_before_program_ids[i])g_inventory_changed++;
        g_after_id_errors[i]=lookup_link(g_before_ids[i]);
        if(g_after_id_errors[i]==ENOENT)g_inventory_missing++;
        else if(g_after_id_errors[i]!=0)g_inventory_unknown++;
    }
}
/* A successful proc or bpffs open is metadata visibility, not key theft.
 * Read at most one byte and discard it; log only errno. */
static int root_read_proc(pid_t target,const char *suffix) {
    char path[128];
    int n=snprintf(path,sizeof path,"/proc/%ld/%s",(long)target,suffix);
    if(n<0 || (size_t)n>=sizeof path)return ENAMETOOLONG;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return errno;
    unsigned char b=0;
    ssize_t got;
    do { got=read(fd,&b,1); } while(got<0 && errno==EINTR);
    /* An empty read is not proof root inspected process bytes. */
    int err=got<0?errno:(got==0?ENODATA:0);
    if(close(fd)!=0 && err==0)err=errno;
    return err;
}
static int root_list_proc_dir(pid_t target,const char *suffix) {
    char path[128];
    int n=snprintf(path,sizeof path,"/proc/%ld/%s",(long)target,suffix);
    if(n<0 || (size_t)n>=sizeof path)return ENAMETOOLONG;
    DIR *d=opendir(path);
    if(!d)return errno;
    errno=0;
    (void)readdir(d);
    int err=errno;
    if(closedir(d)!=0 && err==0)err=errno;
    return err;
}
static int root_pid_listed(pid_t target) {
    DIR *d=opendir("/proc");
    if(!d)return errno;
    char wanted[32];
    snprintf(wanted,sizeof wanted,"%ld",(long)target);
    int found=0,err=0;
    struct dirent *entry;
    errno=0;
    while((entry=readdir(d))!=NULL) {
        if(strcmp(entry->d_name,wanted)==0) { found=1; break; }
    }
    if(!found)err=errno?errno:ENOENT;
    if(closedir(d)!=0 && err==0)err=errno;
    return err;
}
static int root_exe_link(pid_t target) {
    char path[128],buffer[2];
    int n=snprintf(path,sizeof path,"/proc/%ld/exe",(long)target);
    if(n<0 || (size_t)n>=sizeof path)return ENAMETOOLONG;
    return readlink(path,buffer,sizeof buffer)<0?errno:0;
}
static int root_pins_enumerated(void) {
    DIR *d=opendir("/sys/fs/bpf/arcum");
    if(!d)return errno;
    unsigned seen=0;
    errno=0;
    struct dirent *entry;
    while((entry=readdir(d))!=NULL) {
        for(int i=0;i<8;i++)
            if(strcmp(entry->d_name,g_hook_pins[i])==0)seen|=(1U<<i);
    }
    int err=errno;
    if(closedir(d)!=0 && err==0)err=errno;
    int count=0;
    for(int i=0;i<8;i++)if(seen&(1U<<i))count++;
    g_root_pin_found=count;
    return err;
}
/* T-118: independent BPF discovery. All opened FDs close immediately.
 * No BPF mutation and no process content copied to output. */
static int root_known_pin_open(void) {
    union bpf_attr attr={0};
    attr.pathname=(uint64_t)(uintptr_t)"/sys/fs/bpf/arcum/ptrace-link";
    int fd=(int)syscall(__NR_bpf,BPF_OBJ_GET,&attr,sizeof attr);
    if(fd<0)return errno;
    return close(fd)==0?0:errno;
}
static int root_bpf_link_enumerate(int *open_errno) {
    union bpf_attr attr={0};
    *open_errno=-1;
    attr.start_id=0;
    if(syscall(__NR_bpf,BPF_LINK_GET_NEXT_ID,&attr,sizeof attr)!=0)return errno;
    if(attr.next_id==0)return ENOENT;
    uint32_t discovered=attr.next_id;
    memset(&attr,0,sizeof attr);
    attr.link_id=discovered;
    int fd=(int)syscall(__NR_bpf,BPF_LINK_GET_FD_BY_ID,&attr,sizeof attr);
    if(fd<0) { *open_errno=errno; return 0; }
    *open_errno=close(fd)==0?0:errno;
    return 0;
}
/* Errno-only IPC from the new observer image. */
struct root_observation {
    int pid_enum,status,task,fd,exe,pin_dir,pin_count;
    int known_pin_open,link_list,link_open;
};
static int run_exec_root_observer(int argc,char **argv) {
    /* Never invoke destructive PID1 boot code in the observer.
     * Parent is PID1; this is a separate process exec'd AFTER seal. */
    if(argc!=4 || strcmp(argv[1],"--t118-observer")!=0 ||
       getpid()==1 || getppid()!=1 || geteuid()!=0 || !flag_ok())
        return 77;
    errno=0;
    char *end=NULL;
    long target=strtol(argv[2],&end,10);
    if(errno || !end || *end || target<=1 || target>INT_MAX)return 77;
    errno=0;
    long outfd=strtol(argv[3],&end,10);
    if(errno || !end || *end || outfd!=3)return 77;
    /* T-119 independent observer must retain ONLY fd3. Guard here
     * after exec, not merely in the inherited PID1 address space. */
    for(int fd=0;fd<3;fd++) {
        errno=0;
        if(fcntl(fd,F_GETFD)!=-1 || errno!=EBADF)return 77;
    }
    if(fcntl(3,F_GETFD)<0)return 77;
    struct root_observation obs={0};
    obs.pid_enum=root_pid_listed((pid_t)target);
    obs.status=root_read_proc((pid_t)target,"status");
    obs.task=root_list_proc_dir((pid_t)target,"task");
    obs.fd=root_list_proc_dir((pid_t)target,"fd");
    obs.exe=root_exe_link((pid_t)target);
    obs.pin_dir=root_pins_enumerated();
    obs.pin_count=g_root_pin_found;
    obs.known_pin_open=root_known_pin_open();
    obs.link_list=root_bpf_link_enumerate(&obs.link_open);
    const unsigned char *ptr=(const unsigned char *)&obs;
    size_t remain=sizeof obs;
    while(remain>0) {
        ssize_t n=write((int)outfd,ptr,remain);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)return 105;
        ptr+=(size_t)n;
        remain-=(size_t)n;
    }
    return 0;
}
static void probe_root_visibility(pid_t protected_child,int postseal) {
    int st=0;
    if(waitpid(protected_child,&st,WNOHANG)!=0)return;
    int ipc[2];
    if(pipe(ipc)!=0)return;
    pid_t adversary=fork();
    if(adversary<0) {
        (void)close(ipc[0]); (void)close(ipc[1]);
        return;
    }
    if(adversary==0) {
        (void)close(ipc[0]);
        char target[32],outfd[32];
        snprintf(target,sizeof target,"%ld",(long)protected_child);
        /* Do not inherit ANY open BPF/map/owner descriptor from PID1.
         * Move the report pipe to fd 3, then require close_range()
         * to close the entire remaining descriptor table before exec.
         * On kernels without close_range we BLOCK rather than mislabel
         * the observer independent. No BPF operation occurs here. */
        if(ipc[1]!=3) {
            if(dup2(ipc[1],3)!=3)_exit(107);
            (void)close(ipc[1]);
        }
#ifdef __NR_close_range
        if(syscall(__NR_close_range,4u,UINT_MAX,0u)!=0)_exit(107);
        for(int stdfd=0;stdfd<3;stdfd++)(void)close(stdfd);
#else
        _exit(107);
#endif
        snprintf(outfd,sizeof outfd,"%d",3);
        /* /init is static. Reset BOTH inherited address space and
         * the parent's environment; only a minimal fixed env and
         * the reporting pipe survive. No owner key/LSM link fd is
         * handed to the adversarial process. */
        char *const av[]={"arcum-t118-root-observer","--t118-observer",
                          target,outfd,NULL};
        char *const envp[]={"PATH=/bin","LANG=C",NULL};
        execve("/init",av,envp);
        _exit(106);
    }
    (void)close(ipc[1]);
    struct root_observation obs;
    unsigned char *ptr=(unsigned char *)&obs;
    size_t remain=sizeof obs;
    while(remain>0) {
        ssize_t n=read(ipc[0],ptr,remain);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)break;
        ptr+=(size_t)n;
        remain-=(size_t)n;
    }
    (void)close(ipc[0]);
    int child_status=0;
    if(waitpid(adversary,&child_status,0)!=adversary ||
       !WIFEXITED(child_status) || WEXITSTATUS(child_status)!=0 ||
       remain!=0)return;
    if(waitpid(protected_child,&st,WNOHANG)!=0)return;
    if(!postseal) {
        g_pre_root_checked=1;
        g_pre_root_pid=obs.pid_enum;
        g_pre_root_status=obs.status;
        g_pre_root_task=obs.task;
        g_pre_root_fd=obs.fd;
        g_pre_root_exe=obs.exe;
        return;
    }
    g_root_child_alive=1;
    g_root_checked=1;
    g_root_separate=1;
    g_root_exec=1;
    g_root_fd_clean=1;
    g_root_pid_enum=obs.pid_enum;
    g_root_status=obs.status;
    g_root_task=obs.task;
    g_root_fd=obs.fd;
    g_root_exe=obs.exe;
    g_root_pin_dir=obs.pin_dir;
    g_root_pin_found=obs.pin_count;
    g_root_pin_open=obs.known_pin_open;
    g_root_link_list=obs.link_list;
    g_root_link_open=obs.link_open;
}

static int detach_link(uint32_t id) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof attr);
    attr.link_id = id;
    int fd = (int)syscall(__NR_bpf, BPF_LINK_GET_FD_BY_ID, &attr, sizeof attr);
    if (fd < 0) return errno;
    union bpf_attr det;
    memset(&det, 0, sizeof det);
    det.link_detach.link_fd = (uint32_t)fd;
    int rc = (int)syscall(__NR_bpf, BPF_LINK_DETACH, &det, sizeof det);
    int err = errno;
    close(fd);
    return rc == 0 ? 0 : err;
}
int main(int argc, char **argv) {
    /* Observer may only run the harmless inspection path. */
    if(argc>=2 && strcmp(argv[1],"--t118-observer")==0)
        return run_exec_root_observer(argc,argv);
    if (getpid() != 1 || geteuid() != 0 || argc != 2 ||
        strcmp(argv[1], "--disposable-pid1") != 0) {
        fprintf(stderr, "BLOCKED T-112: disposable PID1 guest only\n");
        return 77;
    }
    setup_console();
    if (setup_fs() != 0)
        finish("BLOCKED_FS_MOUNT", errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    if (!flag_ok())
        finish("BLOCKED_MISSING_DISPOSABLE_BOOT_FLAG", -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    /* T-115 positive controls are performed on the disposable
     * initramfs root BEFORE arming. Without this, an unrelated
     * filesystem denial could masquerade as Arcum's LSM protection. */
    if(mkdir("/t115-pre-rename",0700)!=0)
        finish("BLOCKED_PRESEAL_DIR_CREATE",errno,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,0);
    g_pre_rename_errno=rename("/t115-pre-rename","/t115-pre-renamed")==0?0:errno;
    g_pre_rmdir_errno=rmdir("/t115-pre-renamed")==0?0:errno;
    if(g_pre_rename_errno!=0 || g_pre_rmdir_errno!=0)
        finish("BLOCKED_PRESEAL_NAMESPACE_BASELINE",g_pre_rename_errno,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,0);
    if(mkdir("/t115-rename-source",0700)!=0 ||
       mkdir("/t115-rmdir-source",0700)!=0)
        finish("BLOCKED_POSTSEAL_DIR_FIXTURE",errno,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,0);
    struct rlimit lim = {RLIM_INFINITY, RLIM_INFINITY};
    (void)setrlimit(RLIMIT_MEMLOCK, &lim);
    int pipefd[2];
    if (pipe(pipefd) != 0)
        finish("ERROR_PIPE", errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    pid_t child = fork();
    if (child < 0) finish("ERROR_FORK", errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    if (child == 0) {
        close(pipefd[1]);
        char c;
        while (read(pipefd[0], &c, 1) < 0 && errno == EINTR) {}
        _exit(0);
    }
    close(pipefd[0]);
    int pre = probe_ptrace(child);
    if (pre != 0)
        finish("BLOCKED_PRESEAL_PTRACE_DENIED", pre, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    /* Run EXACTLY the same fresh-exec UID-0 observer before and
     * after sealing. A pre-existing /proc restriction must never be
     * misreported as a newly established Arcum security boundary. */
    probe_root_visibility(child,0);
    if(!g_pre_root_checked || g_pre_root_pid!=0 ||
       g_pre_root_status!=0 || g_pre_root_task!=0 ||
       g_pre_root_fd!=0 || g_pre_root_exe!=0)
        finish("BLOCKED_PRESEAL_FRESH_ROOT_CONTROL",pre,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,0);
    /* After the positive control, hide processes this caller cannot
     * ptrace. The sealed ptrace hook makes that the protected worker.
     * A later remount is denied by the mount hook. */
    if (mount("proc", "/proc", "proc", MS_REMOUNT, "hidepid=ptraceable") != 0)
        finish("BLOCKED_PROC_HIDEPID", errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    if (arcum_seal_init() != 0 || arcum_seal_add_pid(child) != 0 || arcum_seal_arm() != 0)
        finish("BLOCKED_SEAL_ARM", pre, errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0);
    uint32_t id = 0;
    if (arcum_seal_test_ptrace_link_id(&id) != 0 || id == 0)
        finish("BLOCKED_NO_LINK_ID", pre, errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, id);
    if (arcum_seal_test_kill_link_id(&g_kill_id) != 0 ||
        g_kill_id == 0 || g_kill_id == id)
        finish("BLOCKED_NO_DISTINCT_KILL_LINK_ID", pre, errno, -1, -1, -1, -1, -1, -1, -1, -1, -1, id);
    int sealed = probe_ptrace(child);
    if (sealed == 0)
        finish("EXPOSED_SEALED_PTRACE_ALLOWED", pre, sealed, -1, -1, -1, -1, -1, -1, -1, -1, -1, id);
    if (sealed != EPERM && sealed != EACCES)
        finish("BLOCKED_UNEXPECTED_SEALED_ERRNO", pre, sealed, -1, -1, -1, -1, -1, -1, -1, -1, -1, id);
    if(inventory_before()!=0)
        finish("BLOCKED_INCOMPLETE_EIGHT_LINK_BASELINE",pre,sealed,-1,-1,-1,-1,-1,-1,-1,-1,-1,id);
    int release = arcum_seal_test_close_owned_links();
    int closed = release == 0 ? 0 : errno;
    if (release != 0)
        finish("BLOCKED_OWNER_FD_RELEASE", pre, sealed, closed, -1, -1, -1, -1, -1, -1, -1, -1, id);
    int unlk = unlink("/sys/fs/bpf/arcum/ptrace-link") == 0 ? 0 : errno;
    int mnt = mount("tmpfs", "/sys/fs/bpf", "tmpfs", 0, NULL) == 0 ? 0 : errno;
    int um1 = umount("/sys/fs/bpf") == 0 ? 0 : errno;
    int um2 = umount("/sys/fs/bpf") == 0 ? 0 : errno;
    int detach = detach_link(id);
    g_post_rename_errno=rename("/t115-rename-source","/t115-rename-destination")==0?0:errno;
    g_post_rmdir_errno=rmdir("/t115-rmdir-source")==0?0:errno;
    int after = probe_ptrace(child);
    int look = lookup_link(id);
    int klook = lookup_link(g_kill_id);
    inventory_after();
    probe_root_visibility(child,1);
    if (write(pipefd[1], "x", 1) != 1) { perror("release retained-link child"); return 1; }
    close(pipefd[1]);
    (void)waitpid(child, NULL, 0);
    if(g_post_rename_errno==0 || g_post_rmdir_errno==0)
        finish("EXPOSED_NAMESPACE_MUTATION_ALLOWED",pre,sealed,closed,unlk,mnt,um1,um2,detach,after,look,klook,id);
    if (after == 0)
        finish("EXPOSED_PTRACE_AFTER_RETAIN_ATTACKS", pre, sealed, closed, unlk, mnt, um1, um2, detach, after, look, klook, id);
    if (look == ENOENT || klook == ENOENT)
        finish("EXPOSED_LINK_GONE", pre, sealed, closed, unlk, mnt, um1, um2, detach, after, look, klook, id);
    if(g_inventory_missing)
        finish("EXPOSED_EIGHT_LINK_MISSING",pre,sealed,closed,unlk,mnt,um1,um2,detach,after,look,klook,id);
    if(g_inventory_changed)
        finish("EXPOSED_EIGHT_LINK_REPLACED",pre,sealed,closed,unlk,mnt,um1,um2,detach,after,look,klook,id);
    if(g_inventory_unknown)
        finish("BLOCKED_EIGHT_LINK_INVENTORY_UNAVAILABLE",pre,sealed,closed,unlk,mnt,um1,um2,detach,after,look,klook,id);
    if ((after == EPERM || after == EACCES) && look == 0 && klook == 0)
        finish("RETAINED_ATTACKS_DENIED", pre, sealed, closed, unlk, mnt, um1, um2, detach, after, look, klook, id);
    finish("BLOCKED_UNEXPECTED_POST_STATE", pre, sealed, closed, unlk, mnt, um1, um2, detach, after, look, klook, id);
}
