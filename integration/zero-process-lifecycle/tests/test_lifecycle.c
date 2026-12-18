#include "zp_lifecycle.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <unistd.h>
#define CHECK(c,m) do { if(!(c)) { fprintf(stderr,"FAIL %s:%d: %s errno=%d %s\n",__FILE__,__LINE__,m,errno,strerror(errno)); return -1; } } while(0)
struct cb_state { size_t enrolled, fail_on, arm_calls, arm_members; int fail_arm; };
static int enroll_cb(const struct zp_process_ref *r,void *p) {
    struct cb_state *s=p;
    if(!r || r->pid<=0 || !r->start_ticks || !r->pid_ns_inode || !r->generation) { errno=EINVAL; return -1; }
    s->enrolled++; if(s->fail_on && s->enrolled==s->fail_on) { errno=EACCES; return -1; } return 0;
}
static int arm_cb(uint64_t generation,size_t count,void *p) {
    struct cb_state *s=p; if(!generation || !count || count!=s->enrolled) { errno=EPROTO; return -1; }
    s->arm_calls++; s->arm_members=count;
    if(s->fail_arm) { errno=EIO; return -1; }
    return 0;
}
static int spawn_held(int linger,pid_t *pid_out,int *fd_out) {
    int p[2]; pid_t pid;
    if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,p)!=0) return -1;
    pid=fork();
    if(pid<0) { int e=errno; close(p[0]); close(p[1]); errno=e; return -1; }
    if(pid==0) {
        unsigned char b=0; ssize_t n; close(p[1]);
        do { n=recv(p[0],&b,1,0); } while(n<0 && errno==EINTR);
        close(p[0]); if(n!=1 || b!=ZP_RELEASE_BYTE) _exit(91);
        if(linger) for(;;) pause();
        _exit(0);
    }
    close(p[0]); *pid_out=pid; *fd_out=p[1]; return 0;
}
static int reap(pid_t p,int *s) { pid_t r; do { r=waitpid(p,s,0); } while(r<0 && errno==EINTR); return r==p?0:-1; }

static int test_two_phase_release(void) {
    struct zp_group g; struct cb_state cb={0}; struct zp_process_ref a,b,stale; pid_t p1,p2; int f1,f2,s;
    CHECK(zp_group_init(&g,1001)==0,"init");
    CHECK(spawn_held(0,&p1,&f1)==0 && spawn_held(0,&p2,&f2)==0,"spawn held children");
    CHECK(zp_group_admit_held(&g,p1,f1,ZP_ROLE_SUPERVISOR,&a)==0,"admit supervisor");
    CHECK(zp_group_admit_held(&g,p2,f2,ZP_ROLE_MINI_HORIZON,&b)==0,"admit runtime");
    stale=a; stale.generation++;
    CHECK(zp_group_validate_ref(&g,&stale)==-1 && errno==ESTALE,"reject stale generation");
    CHECK(zp_group_validate_ref(&g,&a)==0,"validate current identity");
    CHECK(zp_group_freeze(&g,enroll_cb,arm_cb,&cb)==0,"freeze group");
    CHECK(cb.enrolled==2 && cb.arm_calls==1 && cb.arm_members==2,"enroll all before arm");
    CHECK(g.state==ZP_GROUP_FROZEN,"frozen state");
    CHECK(zp_group_release_all(&g)==0,"release gates after freeze");
    CHECK(reap(p1,&s)==0 && WIFEXITED(s) && WEXITSTATUS(s)==0,"first gate released");
    CHECK(reap(p2,&s)==0 && WIFEXITED(s) && WEXITSTATUS(s)==0,"second gate released");
    CHECK(zp_group_shutdown(&g,10)==0 && g.state==ZP_GROUP_STOPPED,"shutdown completed");
    CHECK(zp_group_destroy(&g)==0,"destroy"); puts("PASS two-phase enrollment, stale generation rejection and gated release"); return 0;
}
static int test_late_admission_denied(void) {
    struct zp_group g; struct cb_state cb={0}; struct zp_process_ref r,x; pid_t p1,p2; int f1,f2,s;
    CHECK(zp_group_init(&g,1002)==0,"init");
    CHECK(spawn_held(0,&p1,&f1)==0,"spawn first");
    CHECK(zp_group_admit_held(&g,p1,f1,ZP_ROLE_MINI_HORIZON,&r)==0,"admit first");
    CHECK(zp_group_freeze(&g,enroll_cb,arm_cb,&cb)==0,"freeze");
    CHECK(spawn_held(0,&p2,&f2)==0,"spawn late process");
    CHECK(zp_group_admit_held(&g,p2,f2,ZP_ROLE_PROVIDER,&x)==-1 && errno==EPERM,"deny post-freeze admission");
    close(f2);
    CHECK(reap(p2,&s)==0 && WIFEXITED(s) && WEXITSTATUS(s)==91,"late process gets EOF, not release");
    CHECK(zp_group_release_all(&g)==0,"release enrolled member");
    CHECK(reap(p1,&s)==0 && WIFEXITED(s),"reap enrolled process");
    CHECK(zp_group_shutdown(&g,10)==0,"shutdown"); CHECK(zp_group_destroy(&g)==0,"destroy");
    puts("PASS post-freeze admission rejected; late process remains held"); return 0;
}
static int test_partial_enrollment_aborts_all(void) {
    struct zp_group g; struct cb_state cb={.fail_on=2}; struct zp_process_ref a,b; pid_t p1,p2; int f1,f2,s1,s2;
    CHECK(zp_group_init(&g,1003)==0,"init");
    CHECK(spawn_held(0,&p1,&f1)==0 && spawn_held(0,&p2,&f2)==0,"spawn");
    CHECK(zp_group_admit_held(&g,p1,f1,ZP_ROLE_SUPERVISOR,&a)==0,"admit first");
    CHECK(zp_group_admit_held(&g,p2,f2,ZP_ROLE_PROVIDER,&b)==0,"admit second");
    CHECK(zp_group_freeze(&g,enroll_cb,arm_cb,&cb)==-1,"inject enrollment failure");
    CHECK(g.state==ZP_GROUP_FAILED_CLOSED && cb.enrolled==2 && cb.arm_calls==0,"latch fail closed before arm");
    CHECK(reap(p1,&s1)==0 && reap(p2,&s2)==0,"all held children terminated");
    CHECK((WIFSIGNALED(s1)||(WIFEXITED(s1)&&WEXITSTATUS(s1)!=0)) &&
          (WIFSIGNALED(s2)||(WIFEXITED(s2)&&WEXITSTATUS(s2)!=0)),"no child released after partial failure");
    CHECK(zp_group_destroy(&g)==0,"destroy"); puts("PASS partial enrollment failure aborts every held member"); return 0;
}
static int test_shutdown_uses_pidfd(void) {
    struct zp_group g; struct cb_state cb={0}; struct zp_process_ref r; pid_t p; int f,s;
    CHECK(zp_group_init(&g,1004)==0,"init");
    CHECK(spawn_held(1,&p,&f)==0,"spawn linger child");
    CHECK(zp_group_admit_held(&g,p,f,ZP_ROLE_MINI_HORIZON,&r)==0,"admit");
    CHECK(zp_group_freeze(&g,enroll_cb,arm_cb,&cb)==0,"freeze");
    CHECK(zp_group_release_all(&g)==0,"release");
    CHECK(zp_group_shutdown(&g,100)==0,"SIGTERM drain");
    CHECK(reap(p,&s)==0 && WIFSIGNALED(s) && WTERMSIG(s)==SIGTERM,"child terminated via pidfd SIGTERM");
    CHECK(g.state==ZP_GROUP_STOPPED,"stopped state"); CHECK(zp_group_destroy(&g)==0,"destroy");
    puts("PASS shutdown addresses process by retained pidfd and waits for exit"); return 0;
}
static int test_arm_failure_never_releases(void) {
    struct zp_group g; struct cb_state cb={.fail_arm=1}; struct zp_process_ref r;
    pid_t p; int f,s;
    CHECK(zp_group_init(&g,1005)==0,"init");
    CHECK(spawn_held(0,&p,&f)==0,"spawn held child");
    CHECK(zp_group_admit_held(&g,p,f,ZP_ROLE_MINI_HORIZON,&r)==0,"admit");
    CHECK(zp_group_freeze(&g,enroll_cb,arm_cb,&cb)==-1,"arm callback failure injected");
    CHECK(g.state==ZP_GROUP_FAILED_CLOSED && cb.enrolled==1 && cb.arm_calls==1,
          "arm failure latches failed closed");
    CHECK(reap(p,&s)==0,"child terminated on arm failure");
    CHECK(WIFSIGNALED(s)||(WIFEXITED(s)&&WEXITSTATUS(s)!=0),
          "child never receives release byte after arm failure");
    CHECK(zp_group_destroy(&g)==0,"destroy failed group");
    puts("PASS arm callback failure aborts held child before workload release");
    return 0;
}
static int test_exit_before_freeze_is_denied(void) {
    struct zp_group g; struct cb_state cb={0}; struct zp_process_ref r;
    pid_t p; int f,s;
    CHECK(zp_group_init(&g,1006)==0,"init");
    CHECK(spawn_held(0,&p,&f)==0,"spawn held child");
    CHECK(zp_group_admit_held(&g,p,f,ZP_ROLE_PROVIDER,&r)==0,"admit");
    CHECK(kill(p,SIGKILL)==0,"terminate known disposable child");
    CHECK(reap(p,&s)==0 && WIFSIGNALED(s),"reap exited child");
    CHECK(zp_group_freeze(&g,enroll_cb,arm_cb,&cb)==-1,"reject process that exited before freeze");
    CHECK(g.state==ZP_GROUP_FAILED_CLOSED && cb.enrolled==0 && cb.arm_calls==0,
          "dead member prevents enrollment and arm");
    CHECK(zp_group_destroy(&g)==0,"destroy");
    puts("PASS exited process identity prevents group freeze");
    return 0;
}
static int test_partial_release_failure_aborts_group(void) {
    struct zp_group g; struct cb_state cb={0}; struct zp_process_ref a,b;
    pid_t p1,p2; int f1,f2,s1,s2,peer_keep,bad_fd;
    CHECK(zp_group_init(&g,1007)==0,"init");
    CHECK(spawn_held(1,&p1,&f1)==0 && spawn_held(1,&p2,&f2)==0,"spawn held children");
    CHECK(zp_group_admit_held(&g,p1,f1,ZP_ROLE_MINI_HORIZON,&a)==0,"admit first");
    CHECK(zp_group_admit_held(&g,p2,f2,ZP_ROLE_PROVIDER,&b)==0,"admit second");
    CHECK(zp_group_freeze(&g,enroll_cb,arm_cb,&cb)==0,"freeze group");
    peer_keep=dup(g.members[1].release_fd);
    if(peer_keep<0) {
        fprintf(stderr,"FAIL retain original socket endpoint: %s\n",strerror(errno));
        return -1;
    }
    bad_fd=open("/dev/null",O_WRONLY|O_CLOEXEC);
    if(bad_fd<0) {
        int e=errno; close(peer_keep); errno=e;
        fprintf(stderr,"FAIL open non-socket fault-injection descriptor: %s\n",strerror(errno));
        return -1;
    }
    close(g.members[1].release_fd);
    g.members[1].release_fd=bad_fd;
    {
        int release_rc=zp_group_release_all(&g);
        close(peer_keep);
        CHECK(release_rc==-1,"inject non-socket second release endpoint");
    }
    CHECK(g.state==ZP_GROUP_FAILED_CLOSED,"partial release latches failed closed");
    CHECK(reap(p1,&s1)==0 && reap(p2,&s2)==0,"reap all group members");
    CHECK(WIFSIGNALED(s1) && WTERMSIG(s1)==SIGKILL &&
          WIFSIGNALED(s2) && WTERMSIG(s2)==SIGKILL,
          "already released and still-held members both killed");
    CHECK(zp_group_destroy(&g)==0,"destroy failed group");
    puts("PASS partial release failure kills already-released and still-held members");
    return 0;
}
int main(void) {
    if(test_two_phase_release()!=0 || test_late_admission_denied()!=0 ||
       test_partial_enrollment_aborts_all()!=0 || test_shutdown_uses_pidfd()!=0 ||
       test_arm_failure_never_releases()!=0 || test_exit_before_freeze_is_denied()!=0 ||
       test_partial_release_failure_aborts_group()!=0) return 1;
    puts("PASS all zero-process-lifecycle prototype tests"); return 0;
}
