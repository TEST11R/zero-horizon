/* T-084 deterministic exhaustive length/max property tests against real src/util.c. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define CHECK(c,msg) do {if(!(c)){fprintf(stderr,"FAIL T-084 %s at len=%zu max=%zu errno=%d\n",msg,len,max,errno);return 1;}}while(0)
static unsigned char pattern(size_t i) { return (unsigned char)((i*131u + 17u)^((i>>3u)&255u)); }
static int replace_file(const char*path,size_t len) {
 int fd=open(path,O_CREAT|O_TRUNC|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600);
 if(fd<0)return -1;
 unsigned char buf[8192];
 for(size_t i=0;i<sizeof buf;i++) buf[i]=pattern(i);
 size_t off=0;
 while(off<len) {
  size_t n=len-off; if(n>sizeof buf)n=sizeof buf;
  ssize_t w=write(fd,buf,n);
  if(w<0&&errno==EINTR)continue;
  if(w<=0){(void)close(fd);return -1;}
  off+=(size_t)w;
 }
 return close(fd);
}
static int verify(const char*path,size_t len,size_t max) {
 uint8_t *out=(uint8_t *)(uintptr_t)0x1337;
 size_t got=SIZE_MAX;
 int rc=arcum_read_file(path,&out,&got,max);
 if(len>max) return rc!=0 && out==NULL && got==0;
 if(rc!=0||!out||got!=len) {free(out);return 0;}
 for(size_t i=0;i<got;i++) if(out[i]!=pattern(i)){free(out);return 0;}
 free(out);
 return 1;
}
int main(void) {
 char dir[]="/tmp/arcum-file-property-XXXXXX";
 size_t len=0,max=0;
 CHECK(mkdtemp(dir)!=NULL,"private fixture");
 char path[512];
 CHECK(snprintf(path,sizeof path,"%s/data",dir)<(int)sizeof path,"path");
 size_t cases=0;
 for(len=0;len<=8192;len++) {
  CHECK(replace_file(path,len)==0,"write fixture");
  size_t maxes[]={len?len-1:0,len,len+1,SIZE_MAX};
  for(size_t i=0;i<4;i++) {
    max=maxes[i];
    CHECK(verify(path,len,max),"max inclusive and data exact");
    cases++;
  }
 }
 const size_t large[]={8193,16383,16384,16385,65535,65536,65537};
 for(size_t i=0;i<sizeof large/sizeof large[0];i++) {
  len=large[i];
  CHECK(replace_file(path,len)==0,"write large fixture");
  size_t maxes[]={len-1,len,len+1,SIZE_MAX,0,1,4095,4096,4097};
  for(size_t j=0;j<sizeof maxes/sizeof maxes[0];j++) {
    max=maxes[j];
    CHECK(verify(path,len,max),"large boundary and data exact");
    cases++;
  }
 }
 CHECK(unlink(path)==0 && rmdir(dir)==0,"cleanup");
 printf("PASS T-084 bounded reader properties: %zu cases across 8200 file sizes and exact / under / over / SIZE_MAX limits\n",cases);
 return 0;
}
