#include "zp_lifecycle.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_pidfd_open
# if defined(__x86_64__) || defined(__aarch64__)
#  define SYS_pidfd_open 434
# endif
#endif
#ifndef SYS_pidfd_send_signal
# if defined(__x86_64__) || defined(__aarch64__)
#  define SYS_pidfd_send_signal 424
# endif
#endif

struct proc_snapshot { pid_t ppid; uint64_t start_ticks; };

static int proc_snapshot_read(pid_t pid, struct proc_snapshot *out) {
    char path[64], buf[4096], *p;
    int fd, field;
    ssize_t n;
    if (pid <= 0 || !out) { errno=EINVAL; return -1; }
    if (snprintf(path,sizeof(path),"/proc/%ld/stat",(long)pid)>=(int)sizeof(path)) { errno=ENAMETOOLONG; return -1; }
    fd=open(path,O_RDONLY|O_CLOEXEC);
    if (fd<0) return -1;
    do { n=read(fd,buf,sizeof(buf)-1); } while(n<0 && errno==EINTR);
    { int e=errno; close(fd); errno=e; }
    if(n<=0) { if(n==0) errno=EIO; return -1; }
    buf[n]='\0';
    /* comm may contain spaces and ')'; the last ')' closes the comm field. */
    p=strrchr(buf,')');
    if(!p) { errno=EPROTO; return -1; }
    p++; out->ppid=-1; out->start_ticks=0;
    for(field=3;field<=22;field++) {
        char *start,*endptr=NULL,saved;
        unsigned long long v;
        while(*p==' ' || *p=='\t') p++;
        if(!*p || *p=='\n') { errno=EPROTO; return -1; }
        start=p;
        while(*p && *p!=' ' && *p!='\t' && *p!='\n') p++;
        saved=*p; *p='\0';
        if(field==4) {
            long x=strtol(start,&endptr,10);
            if(endptr==start || *endptr || x<0 || x>INT_MAX) { *p=saved; errno=EPROTO; return -1; }
            out->ppid=(pid_t)x;
        } else if(field==22) {
            errno=0; v=strtoull(start,&endptr,10);
            if(errno || endptr==start || *endptr) { *p=saved; errno=EPROTO; return -1; }
            out->start_ticks=(uint64_t)v;
        }
        *p=saved;
    }
    if(out->ppid<0 || out->start_ticks==0) { errno=EPROTO; return -1; }
    return 0;
}

static int pidfd_open_checked(pid_t pid) {
#ifdef SYS_pidfd_open
    int fd=(int)syscall(SYS_pidfd_open,pid,0u);
    if(fd>=0) {
        int f=fcntl(fd,F_GETFD);
        if(f<0 || fcntl(fd,F_SETFD,f|FD_CLOEXEC)<0) { int e=errno; close(fd); errno=e; return -1; }
    }
    return fd;
#else
    (void)pid; errno=ENOSYS; return -1;
#endif
}
static int pidfd_send(int fd,int sig) {
#ifdef SYS_pidfd_send_signal
    return (int)syscall(SYS_pidfd_send_signal,fd,sig,NULL,0u);
#else
    (void)fd; (void)sig; errno=ENOSYS; return -1;
#endif
}
/* 1 alive, 0 exited, -1 error. */
static int pidfd_alive(int fd) {
    struct pollfd p={.fd=fd,.events=POLLIN|POLLHUP|POLLERR,.revents=0};
    int r; do { r=poll(&p,1,0); } while(r<0 && errno==EINTR);
    if(r<0) return -1;
    if(r==0) return 1;
    if(p.revents&(POLLIN|POLLHUP|POLLERR|POLLNVAL)) return 0;
    errno=EIO; return -1;
}
static int pidfd_wait(int fd,int ms) {
    struct pollfd p={.fd=fd,.events=POLLIN|POLLHUP|POLLERR,.revents=0};
    int r; do { r=poll(&p,1,ms); } while(r<0 && errno==EINTR);
    if(r<0) return -1;
    if(r==0) return 0;
    return (p.revents&(POLLIN|POLLHUP|POLLERR))?1:(errno=EIO,-1);
}
static int snapshot_identity(pid_t pid,uint64_t *ticks,uint64_t *dev,uint64_t *ino) {
    struct proc_snapshot s; struct stat st; char path[64];
    if(proc_snapshot_read(pid,&s)!=0) return -1;
    if(snprintf(path,sizeof(path),"/proc/%ld/ns/pid",(long)pid)>=(int)sizeof(path)) { errno=ENAMETOOLONG; return -1; }
    if(stat(path,&st)!=0) return -1;
    *ticks=s.start_ticks; *dev=(uint64_t)st.st_dev; *ino=(uint64_t)st.st_ino; return 0;
}
static int member_alive(const struct zp_member *m) {
    uint64_t t,d,i; int a=pidfd_alive(m->pidfd);
    if(a!=1) { if(a==0) errno=ESRCH; return -1; }
    if(snapshot_identity(m->ref.pid,&t,&d,&i)!=0) return -1;
    if(t!=m->ref.start_ticks || d!=m->ref.pid_ns_device || i!=m->ref.pid_ns_inode) { errno=ESTALE; return -1; }
    a=pidfd_alive(m->pidfd);
    if(a!=1) { if(a==0) errno=ESRCH; return -1; }
    return 0;
}
static void gate_close(struct zp_member *m) {
    if(m->release_fd>=0) { close(m->release_fd); m->release_fd=-1; }
}
static int kill_all(struct zp_group *g) {
    size_t i; int rc=0;
    for(i=0;i<g->member_count;i++) {
        struct zp_member *m=&g->members[i]; int a;
        gate_close(m); if(m->pidfd<0) continue;
        a=pidfd_alive(m->pidfd); if(a==0) continue;
        if(a<0 || (pidfd_send(m->pidfd,SIGKILL)!=0 && errno!=ESRCH)) rc=-1;
    }
    for(i=0;i<g->member_count;i++) if(g->members[i].pidfd>=0 && pidfd_wait(g->members[i].pidfd,1000)!=1) rc=-1;
    return rc;
}

int zp_group_init(struct zp_group *g,uint64_t generation) {
    size_t i;
    if(!g || !generation) { errno=EINVAL; return -1; }
    memset(g,0,sizeof(*g));
    for(i=0;i<ZP_GROUP_MAX_MEMBERS;i++) g->members[i].pidfd=g->members[i].release_fd=-1;
    g->generation=generation; g->owner_pid=getpid(); g->state=ZP_GROUP_PREPARING; return 0;
}

int zp_group_admit_held(struct zp_group *g,pid_t pid,int gate_fd,
                        enum zp_member_role role,struct zp_process_ref *out) {
    struct zp_member m; struct proc_snapshot s; size_t i; int flags,alive;
    if(!g || !out || pid<=0 || gate_fd<0 || role<ZP_ROLE_SUPERVISOR || role>ZP_ROLE_PROVIDER) { errno=EINVAL; return -1; }
    if(g->state!=ZP_GROUP_PREPARING) { errno=EPERM; return -1; }
    if(g->member_count>=ZP_GROUP_MAX_MEMBERS) { errno=ENOSPC; return -1; }
    for(i=0;i<g->member_count;i++) if(g->members[i].ref.pid==pid) { errno=EEXIST; return -1; }
    flags=fcntl(gate_fd,F_GETFD); if(flags<0) return -1;
    if(fcntl(gate_fd,F_SETFD,flags|FD_CLOEXEC)<0) return -1;
    memset(&m,0,sizeof(m)); m.pidfd=pidfd_open_checked(pid); m.release_fd=-1;
    if(m.pidfd<0) return -1;
    if(proc_snapshot_read(pid,&s)!=0) goto fail;
    if(s.ppid!=g->owner_pid) { errno=EPERM; goto fail; }
    if(snapshot_identity(pid,&m.ref.start_ticks,&m.ref.pid_ns_device,&m.ref.pid_ns_inode)!=0) goto fail;
    alive=pidfd_alive(m.pidfd); if(alive!=1) { if(alive==0) errno=ESRCH; goto fail; }
    m.ref.generation=g->generation; m.ref.pid=pid; m.ref.role=role; m.ref.slot=(uint32_t)g->member_count;
    m.state=ZP_MEMBER_HELD; m.release_fd=gate_fd;
    g->members[g->member_count]=m; *out=m.ref; g->member_count++; return 0;
fail:
    { int e=errno; close(m.pidfd); errno=e; } return -1;
}

int zp_group_validate_ref(struct zp_group *g,const struct zp_process_ref *r) {
    struct zp_member *m;
    if(!g || !r) { errno=EINVAL; return -1; }
    if(r->generation!=g->generation || r->slot>=g->member_count) { errno=ESTALE; return -1; }
    m=&g->members[r->slot];
    if(m->ref.pid!=r->pid || m->ref.start_ticks!=r->start_ticks ||
       m->ref.pid_ns_device!=r->pid_ns_device || m->ref.pid_ns_inode!=r->pid_ns_inode ||
       m->ref.role!=r->role) { errno=ESTALE; return -1; }
    return member_alive(m);
}

int zp_group_abort(struct zp_group *g) {
    int rc;
    if(!g) { errno=EINVAL; return -1; }
    if(g->state==ZP_GROUP_STOPPED) return 0;
    g->state=ZP_GROUP_FAILED_CLOSED; rc=kill_all(g); if(rc) errno=EIO; return rc;
}

int zp_group_freeze(struct zp_group *g,zp_enroll_fn enroll,zp_arm_fn arm,void *ctx) {
    size_t i; int saved;
    if(!g || !enroll || !arm) { errno=EINVAL; return -1; }
    if(g->state!=ZP_GROUP_PREPARING || !g->member_count) { errno=EPERM; return -1; }
    for(i=0;i<g->member_count;i++) {
        struct zp_member *m=&g->members[i];
        if(member_alive(m)!=0) {
            saved=errno?errno:ESTALE; (void)zp_group_abort(g); errno=saved; return -1;
        }
        errno=0;
        if(enroll(&m->ref,ctx)!=0) {
            saved=errno?errno:EACCES; (void)zp_group_abort(g); errno=saved; return -1;
        }
        m->state=ZP_MEMBER_ENROLLED;
    }
    for(i=0;i<g->member_count;i++) if(member_alive(&g->members[i])!=0) {
        saved=errno?errno:ESTALE; (void)zp_group_abort(g); errno=saved; return -1;
    }
    errno=0;
    if(arm(g->generation,g->member_count,ctx)!=0) {
        saved=errno?errno:EACCES; (void)zp_group_abort(g); errno=saved; return -1;
    }
    for(i=0;i<g->member_count;i++) if(member_alive(&g->members[i])!=0) {
        saved=errno?errno:ESTALE; (void)zp_group_abort(g); errno=saved; return -1;
    }
    g->state=ZP_GROUP_FROZEN; return 0;
}

int zp_group_release_all(struct zp_group *g) {
    size_t i;
    if(!g) { errno=EINVAL; return -1; }
    if(g->state!=ZP_GROUP_FROZEN) { errno=EPERM; return -1; }
    for(i=0;i<g->member_count;i++) {
        struct zp_member *m=&g->members[i]; unsigned char b=ZP_RELEASE_BYTE; ssize_t n;
        if(m->state!=ZP_MEMBER_ENROLLED || member_alive(m)!=0) {
            int e=errno?errno:ESTALE; (void)zp_group_abort(g); errno=e; return -1;
        }
        do { n=send(m->release_fd,&b,1,MSG_NOSIGNAL); } while(n<0 && errno==EINTR);
        if(n!=1) { int e=n<0?errno:EIO; (void)zp_group_abort(g); errno=e; return -1; }
        gate_close(m); m->state=ZP_MEMBER_RELEASED;
    }
    return 0;
}

static long long monotonic_ms(void) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts)!=0) return -1;
    return (long long)ts.tv_sec*1000LL + (long long)ts.tv_nsec/1000000LL;
}

int zp_group_shutdown(struct zp_group *g,int grace_ms) {
    size_t i; int rc=0; long long now,deadline;
    if(!g || grace_ms<0) { errno=EINVAL; return -1; }
    if(g->state==ZP_GROUP_STOPPED) return 0;
    if(g->state==ZP_GROUP_FAILED_CLOSED) { errno=ECANCELED; return -1; }
    now=monotonic_ms(); if(now<0) return -1;
    deadline=now+(long long)grace_ms;
    g->state=ZP_GROUP_DRAINING;
    for(i=0;i<g->member_count;i++) {
        struct zp_member *m=&g->members[i]; int a; gate_close(m);
        a=m->pidfd>=0?pidfd_alive(m->pidfd):0;
        if(a==0) continue;
        if(a<0 || (pidfd_send(m->pidfd,SIGTERM)!=0 && errno!=ESRCH)) rc=-1;
    }
    for(i=0;i<g->member_count;i++) {
        struct zp_member *m=&g->members[i]; int w,remaining; long long current;
        if(m->pidfd<0) continue;
        current=monotonic_ms();
        if(current<0) { rc=-1; remaining=0; }
        else {
            long long left=deadline-current;
            remaining=left>0?(left>INT_MAX?INT_MAX:(int)left):0;
        }
        w=pidfd_wait(m->pidfd,remaining);
        if(w<0) rc=-1;
        else if(w==0) {
            if(pidfd_send(m->pidfd,SIGKILL)!=0 && errno!=ESRCH) rc=-1;
            if(pidfd_wait(m->pidfd,1000)!=1) rc=-1;
        }
    }
    if(!rc) { g->state=ZP_GROUP_STOPPED; return 0; }
    g->state=ZP_GROUP_FAILED_CLOSED; errno=EIO; return -1;
}

int zp_group_destroy(struct zp_group *g) {
    size_t i;
    if(!g) { errno=EINVAL; return -1; }
    if(g->state!=ZP_GROUP_STOPPED && g->state!=ZP_GROUP_EMPTY) {
        if(zp_group_abort(g)!=0) return -1;
    }
    for(i=0;i<g->member_count;i++) {
        gate_close(&g->members[i]);
        if(g->members[i].pidfd>=0) close(g->members[i].pidfd);
        g->members[i].pidfd=-1;
    }
    g->member_count=0; g->state=ZP_GROUP_EMPTY;
    return 0;
}
