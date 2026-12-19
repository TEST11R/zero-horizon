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

enum { GOOD, SEND_ZERO, SHORT_SEND, SEND_EINTR, RECV_EMPTY, RECV_NO_LF, RECV_SUFFIX, RECV_NUL, RECV_HUGE, RECV_EINTR, RECV_SPLIT, RECV_SPLIT_NUL, RECV_EXACT_LIMIT, RECV_EIO };
static int scenario, send_calls, recv_calls;
static size_t recv_total;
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
    if(scenario==RECV_EIO){errno=EIO;return -1;}
    if(scenario==RECV_EXACT_LIMIT){
        const size_t limit=2u*1024u*1024u;
        if(recv_total>=limit)return 0;
        size_t count=limit-recv_total;
        if(count>max)count=max;
        memset(out,'A',count);
        recv_total+=count;
        if(recv_total==limit)((char *)out)[count-1]='\n';
        return (ssize_t)count;
    }
    if(scenario==RECV_SPLIT || scenario==RECV_SPLIT_NUL){
        if(recv_calls==1){((char *)out)[0]='O';return 1;}
        const char *tail=scenario==RECV_SPLIT?"K\n":"K\0\n";
        size_t length=scenario==RECV_SPLIT?2:3;
        if(recv_calls==2){if(length>max)length=max;memcpy(out,tail,length);return (ssize_t)length;}
        return 0;
    }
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
/* AArch64 glibc may lower recv() to the fortified __recv_chk() entrypoint.
 * Keep the same deterministic mock semantics when that ABI is selected. */
ssize_t __wrap___recv_chk(int fd,void *out,size_t max,int flags,size_t buflen) {
    (void)buflen; /* The mock owns an allocation at least max bytes long. */
    return __wrap_recv(fd,out,max,flags);
}
#define CHECK(x,msg) do{if(!(x)){fprintf(stderr,"FAIL T-092/T-093 %s case=%d line=%d errno=%d\n",msg,scenario,__LINE__,errno);return 1;}}while(0)
static int attempt(int which,int expect_good) {
    scenario=which;send_calls=0;recv_calls=0;recv_total=0;
    char *response=(char *)(uintptr_t)1;
    int rc=arcum_rpc("/tmp/mock.sock","STATUS",&response);
    if(expect_good){
       if(rc!=0 || !response || strcmp(response,"OK")!=0){free(rc==0?response:NULL);return 0;}
       free(response);return 1;
    }
    if(rc==0){free(response);return 0;}
    return response==NULL;
}
static int exact_limit_reply(void) {
    scenario=RECV_EXACT_LIMIT;send_calls=0;recv_calls=0;recv_total=0;
    char *out=NULL;
    int rc=arcum_rpc("/tmp/mock.sock","STATUS",&out);
    if(rc!=0 || !out)return 0;
    size_t length=strlen(out);
    int ok=(length==2u*1024u*1024u-1u);
    for(size_t i=0;ok && i<length;i++)if(out[i]!='A')ok=0;
    free(out);
    return ok;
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
    CHECK(attempt(RECV_SPLIT,1),"fragmented response accepted");
    CHECK(attempt(RECV_SPLIT_NUL,0),"fragmented NUL rejected");
    CHECK(attempt(RECV_EIO,0),"receive EIO fail closed");
    CHECK(exact_limit_reply(),"exact 2MiB newline-terminated limit accepted");
    puts("PASS T-092/T-093/T-094 legacy RPC: no zero progress, strict/fragmented newline, NUL/suffix, exact size cap");
    return 0;
}
