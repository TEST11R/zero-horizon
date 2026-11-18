/* T-092/T-093: zero-progress send and binary/truncated legacy RPC reply. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <sys/socket.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

enum { GOOD, SEND_ZERO, SHORT_SEND, SEND_EINTR, RECV_EMPTY, RECV_NO_LF, RECV_SUFFIX, RECV_NUL, RECV_HUGE, RECV_EINTR };
static int scenario, send_calls, recv_calls;
int __wrap_connect(int fd,const struct sockaddr *addr,socklen_t n) { (void)fd;(void)addr;(void)n;return 0; }
ssize_t __wrap_send(int fd,const void *data,size_t n,int flags) {
    (void)fd;(void)data;(void)flags;
    send_calls++;
    if(scenario==SEND_ZERO)return 0;
    if(scenario==SEND_EINTR && send_calls==1){errno=EINTR;return -1;}
    if(scenario==SHORT_SEND && send_calls==1)return n>2?2:(ssize_t)n;
    return (ssize_t)n;
}
ssize_t __wrap_recv(int fd,void *out,size_t max,int flags) {
    (void)fd;(void)flags;
    recv_calls++;
    if(scenario==RECV_EINTR && recv_calls==1){errno=EINTR;return -1;}
    if(scenario==RECV_HUGE){memset(out,'A',max);return (ssize_t)max;}
    if(recv_calls>1 && scenario!=RECV_EINTR)return 0;
    const char *msg="OK\n";
    size_t n=3;
    if(scenario==RECV_EMPTY)return 0;
    if(scenario==RECV_NO_LF){msg="OK";n=2;}
    if(scenario==RECV_SUFFIX){msg="OK\nJUNK";n=7;}
    if(scenario==RECV_NUL){msg="OK\0JUNK\n";n=8;}
    if(n>max)n=max;
    memcpy(out,msg,n);
    return (ssize_t)n;
}
#define CHECK(x,msg) do{if(!(x)){fprintf(stderr,"FAIL T-092/T-093 %s case=%d line=%d errno=%d\n",msg,scenario,__LINE__,errno);return 1;}}while(0)
static int attempt(int which,int expect_good) {
    scenario=which;send_calls=0;recv_calls=0;
    char *response=(char *)(uintptr_t)1;
    int rc=arcum_rpc("/tmp/mock.sock","STATUS",&response);
    if(expect_good){
       if(rc!=0 || !response || strcmp(response,"OK")!=0){free(rc==0?response:NULL);return 0;}
       free(response);return 1;
    }
    if(rc==0){free(response);return 0;}
    return response==NULL;
}
int main(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"--red-zero-send")) {
        scenario=SEND_ZERO;char *out=NULL; (void)arcum_rpc("/tmp/mock.sock","STATUS",&out);free(out);return 0;
    }
    CHECK(attempt(GOOD,1),"normal framed reply");
    CHECK(attempt(SHORT_SEND,1),"partial send progresses");
    CHECK(attempt(SEND_EINTR,1),"interrupted send retries");
    CHECK(attempt(RECV_EINTR,1),"interrupted recv retries");
    CHECK(attempt(SEND_ZERO,0),"zero-byte send denied");
    CHECK(attempt(RECV_EMPTY,0),"empty EOF denied");
    CHECK(attempt(RECV_NO_LF,0),"unterminated reply denied");
    CHECK(attempt(RECV_SUFFIX,0),"trailing reply data denied");
    CHECK(attempt(RECV_NUL,0),"hidden NUL denied");
    CHECK(attempt(RECV_HUGE,0),"overlimit frame denied");
    puts("PASS T-092/T-093 legacy RPC: no zero progress, strict newline, no NUL/suffix, size cap");
    return 0;
}
