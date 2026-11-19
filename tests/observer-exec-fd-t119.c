#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef __NR_close_range
#error "T-119 requires Linux close_range"
#endif
extern char **environ;
static int observed_exec(void) {
    int invalid=0;
    for(int fd=0;fd<3;fd++) {
        errno=0;
        if(fcntl(fd,F_GETFD)!=-1 || errno!=EBADF)invalid=1;
    }
    if(fcntl(3,F_GETFD)<0)invalid=1;
    for(int fd=4;fd<32;fd++) {
        errno=0;
        if(fcntl(fd,F_GETFD)!=-1 || errno!=EBADF)invalid=1;
    }
    if(getenv("ARCUM_OWNER_SENTINEL")!=NULL)invalid=1;
    char result=invalid?'L':'C';
    if(write(3,&result,1)!=1)return 102;
    return invalid?1:0;
}
static int one_case(const char *name,int skip_range,int keep_stdio,int keep_env,int expect_leak) {
    int fds[2];
    if(pipe(fds)!=0)return 1;
    int secret=open("/dev/null",O_RDONLY);
    if(secret<4)return 2;
    if(setenv("ARCUM_OWNER_SENTINEL","secret-from-parent",1)!=0)return 3;
    pid_t child=fork();
    if(child<0)return 4;
    if(child==0) {
        close(fds[0]);
        if(fds[1]!=3) {
            if(dup2(fds[1],3)!=3)_exit(110);
            close(fds[1]);
        }
        if(!skip_range && syscall(__NR_close_range,4u,UINT_MAX,0u)!=0)_exit(111);
        if(!keep_stdio)for(int d=0;d<3;d++)close(d);
        char *const av[]={"arcum-t119","--check-exec",NULL};
        char *const clean_env[]={"PATH=/bin","LANG=C",NULL};
        execve("/proc/self/exe",av,keep_env?environ:clean_env);
        _exit(112);
    }
    close(fds[1]);
    close(secret);
    char result=0;
    ssize_t got=read(fds[0],&result,1);
    close(fds[0]);
    int status=0;
    if(waitpid(child,&status,0)!=child)return 5;
    int leak=got==1 && result=='L' && WIFEXITED(status) && WEXITSTATUS(status)==1;
    int clean=got==1 && result=='C' && WIFEXITED(status) && WEXITSTATUS(status)==0;
    unsetenv("ARCUM_OWNER_SENTINEL");
    if(!(expect_leak?leak:clean)) {
        fprintf(stderr,"FAIL T-119 %s got=%zd marker=%c waitstatus=%d\n",name,got,result,status);
        return 6;
    }
    printf("PASS T-119 %s\n",name);
    return 0;
}
int main(int argc,char **argv) {
    if(argc==2 && strcmp(argv[1],"--check-exec")==0)return observed_exec();
    if(argc!=1)return 77;
    if(one_case("clean",0,0,0,0)!=0)return 1;
    if(one_case("inherited-descriptor-negative",1,0,0,1)!=0)return 1;
    if(one_case("inherited-stdio-negative",0,1,0,1)!=0)return 1;
    if(one_case("inherited-environment-negative",0,0,1,1)!=0)return 1;
    puts("PASS T-119 clean exec isolation: 4 real local process checks");
    return 0;
}
