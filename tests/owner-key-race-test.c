/* T-083: Concurrent create-only owner identity races, real production module. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "owner_keyfile.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROUNDS 24
#define WORKERS 12
#define CHECK(x,msg) do { if(!(x)) { fprintf(stderr,"FAIL T-083 %s: round=%d errno=%d\n",msg,r,errno);return 1;} }while(0)
static void key_for(uint8_t key[32],int round,int worker) {
  for(int i=0;i<32;i++) key[i]=(uint8_t)((round*37+worker*19+i*3+1)&255);
}
int main(void) {
  char dir[]="/tmp/arcum-owner-race-XXXXXX";
  int r=0;
  CHECK(mkdtemp(dir)!=NULL,"mkdtemp");
  char path[512];
  CHECK(snprintf(path,sizeof(path),"%s/ed25519.priv",dir)<(int)sizeof path,"path");
  int total=0;
  for(r=0;r<ROUNDS;r++) {
    int start[2],winner[2];
    CHECK(pipe(start)==0 && pipe(winner)==0,"pipes");
    pid_t child[WORKERS];
    for(int w=0;w<WORKERS;w++) {
      pid_t pid=fork();
      CHECK(pid>=0,"fork");
      if(pid==0) {
        (void)close(start[1]);(void)close(winner[0]);
        uint8_t token;
        if(read(start[0],&token,1)!=1)_exit(100);
        uint8_t key[32]; key_for(key,r,w);
        int ok=(arcum_owner_write_new_key32(path,key)==0);
        explicit_bzero(key,sizeof key);
        if(ok) {
          unsigned char id=(unsigned char)w;
          if(write(winner[1],&id,1)!=1)_exit(101);
        }
        _exit(0);
      }
      child[w]=pid;
    }
    CHECK(close(start[0])==0 && close(winner[1])==0,"close pipes");
    for(int w=0;w<WORKERS;w++) { uint8_t token=1; CHECK(write(start[1],&token,1)==1,"start token"); }
    CHECK(close(start[1])==0,"close start");
    int fail=0;
    for(int w=0;w<WORKERS;w++) {
      int st=0;
      if(waitpid(child[w],&st,0)!=child[w] || !WIFEXITED(st) || WEXITSTATUS(st)!=0)fail++;
    }
    CHECK(fail==0,"all child exits clean");
    uint8_t ids[WORKERS+1];
    ssize_t wins=read(winner[0],ids,sizeof ids);
    CHECK(close(winner[0])==0,"close winner pipe");
    CHECK(wins==1,"exactly one child created identity");
    CHECK(ids[0]<WORKERS,"winner worker id");
    uint8_t actual[32],expected[32];
    key_for(expected,r,ids[0]);
    CHECK(arcum_owner_read_key32(path,actual,1)==0 && memcmp(actual,expected,32)==0,"durable winning key matches writer");
    struct stat st;
    CHECK(lstat(path,&st)==0 && S_ISREG(st.st_mode) && st.st_nlink==1 &&
          st.st_size==65 && (st.st_mode&0777)==0600,"single private canonical identity");
    CHECK(unlink(path)==0,"unlink winner");
    total+=WORKERS;
  }
  CHECK(rmdir(dir)==0,"rmdir fixture");
  printf("PASS T-083 create-only parallel keygen: %d contenders over %d rounds; exactly one winner each round\n",total,ROUNDS);
  return 0;
}
