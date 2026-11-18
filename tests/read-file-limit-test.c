/* Portable regression for the exact src/util.c arcum_read_file()
 * (linked with -ffunction-sections/-Wl,--gc-sections).
 * The limit is inclusive and must reject max+1, even when max < 4096.
 */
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

#define CHECK(c,m) do { if (!(c)) { \
    fprintf(stderr,"FAIL bounded read %s at %d errno=%d\n",m,__LINE__,errno); \
    return 1; } } while(0)
static int make_file(const char *path, size_t n) {
    int fd=open(path,O_CREAT|O_TRUNC|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0) return -1;
    uint8_t block[1024];
    memset(block,0xa7,sizeof block);
    while(n) {
        size_t take=n<sizeof block?n:sizeof block;
        if(write(fd,block,take)!=(ssize_t)take){close(fd);return -1;}
        n-=take;
    }
    return close(fd);
}
static int expect_read(const char *path, size_t max, size_t actual,
                       int should_pass) {
    uint8_t *buf=(uint8_t *)(uintptr_t)1;
    size_t len=SIZE_MAX;
    int result=arcum_read_file(path,&buf,&len,max);
    if(should_pass) {
        if(result!=0 || !buf || len!=actual) return -1;
        for(size_t i=0;i<len;i++)
            if(buf[i]!=0xa7){free(buf);return -1;}
        free(buf);
        return 0;
    }
    return result!=0 && buf==NULL && len==0 ? 0:-1;
}
int main(void) {
    char dir[]="/tmp/arcum-read-limit-XXXXXX";
    CHECK(mkdtemp(dir)!=NULL,"create fixture");
    char path[512],link[512];
    CHECK(snprintf(path,sizeof path,"%s/file",dir)<(int)sizeof path,"path");
    CHECK(snprintf(link,sizeof link,"%s/link",dir)<(int)sizeof link,"link");

    CHECK(make_file(path,0)==0,"empty fixture");
    CHECK(expect_read(path,0,0,1)==0,"zero-length within zero max");
    CHECK(expect_read(path,1,0,1)==0,"empty smaller than max");
    CHECK(make_file(path,1)==0,"one byte");
    CHECK(expect_read(path,0,1,0)==0,"one byte exceeds zero max");
    CHECK(expect_read(path,1,1,1)==0,"exact one-byte limit");
    CHECK(make_file(path,32)==0,"32 bytes");
    CHECK(expect_read(path,31,32,0)==0,"32 over 31 refused");
    CHECK(expect_read(path,32,32,1)==0,"32 inclusive");
    CHECK(make_file(path,33)==0,"33 bytes");
    CHECK(expect_read(path,32,33,0)==0,"33 over 32 refused");
    CHECK(make_file(path,4095)==0,"4095 bytes");
    CHECK(expect_read(path,4095,4095,1)==0,"4095 inclusive");
    CHECK(expect_read(path,4094,4095,0)==0,"4095 exceeds 4094");
    CHECK(make_file(path,4096)==0,"4096 bytes");
    CHECK(expect_read(path,4095,4096,0)==0,"4096 exceeds 4095");
    CHECK(expect_read(path,4096,4096,1)==0,"4096 inclusive");
    CHECK(make_file(path,4097)==0,"4097 bytes");
    CHECK(expect_read(path,4096,4097,0)==0,"4097 over boundary refused");
    CHECK(expect_read(path,4097,4097,1)==0,"4097 inclusive");
    CHECK(make_file(path,65536)==0,"larger fixture");
    CHECK(expect_read(path,65535,65536,0)==0,"large over limit");
    CHECK(expect_read(path,65536,65536,1)==0,"large exact inclusive");
    CHECK(symlink(path,link)==0,"symlink");
    CHECK(expect_read(link,65536,65536,0)==0,"nofollow");
    CHECK(unlink(link)==0 && unlink(path)==0 && rmdir(dir)==0,
          "cleanup");
    puts("PASS bounded file reader: zero, max inclusive, max+1 rejects, 4096 boundary and symlink");
    return 0;
}
