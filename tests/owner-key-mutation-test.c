/* T-082 deterministic grammar mutation regression on production key parser. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "owner_keyfile.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned cases;
#define CHECK(c,msg) do { if(!(c)) { fprintf(stderr,"FAIL key mutation: %s case=%u line=%d errno=%d\n", msg,cases,__LINE__,errno); return 1; } } while(0)
static int write_case(const char *path,const unsigned char *bytes,size_t n) {
    int fd=open(path,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return -1;
    size_t done=0;
    while(done<n) {
        ssize_t w=write(fd,bytes+done,n-done);
        if(w<0 && errno==EINTR)continue;
        if(w<=0){(void)close(fd);return -1;}
        done+=(size_t)w;
    }
    return close(fd);
}
static int invalid(const char *path) {
    unsigned char output[32];
    memset(output,0xa5,sizeof output);
    int rc=arcum_owner_read_key32(path,output,1);
    if(rc==0)return -1;
    for(size_t i=0;i<sizeof output;i++)if(output[i]!=0)return -1;
    return 0;
}
static int nibble(unsigned char ch) {
    if(ch>='0'&&ch<='9')return ch-'0';
    if(ch>='a'&&ch<='f')return ch-'a'+10;
    return -1;
}
static int valid(const char *path,const unsigned char hex[64]) {
    unsigned char output[32];
    if(arcum_owner_read_key32(path,output,1)!=0)return -1;
    for(size_t i=0;i<32;i++) {
        int hi=nibble(hex[2*i]),lo=nibble(hex[2*i+1]);
        if(hi<0||lo<0||output[i]!=(unsigned char)((hi<<4)|lo))return -1;
    }
    return 0;
}
int main(void) {
    char dir[]="/tmp/arcum-key-mutation-XXXXXX";
    CHECK(mkdtemp(dir)!=NULL,"fixture dir");
    char path[512];
    CHECK(snprintf(path,sizeof path,"%s/key",dir)<(int)sizeof path,"fixture path");
    unsigned char b[96];
    memset(b,'a',sizeof b);

    /* Entire length grammar 0..90, including exactly 64 and 65 LF. */
    for(size_t n=0;n<=90;n++) {
        memset(b,'a',sizeof b);b[64]='\n';
        CHECK(write_case(path,b,n)==0,"length fixture write");
        cases++;
        if(n==64||n==65) CHECK(valid(path,b)==0,"canonical length accepted");
        else CHECK(invalid(path)==0,"noncanonical length zero-on-error");
    }

    /* Every one of 64 positions, every valid lowercase hex nibble. */
    const unsigned char alphabet[]="0123456789abcdef";
    for(size_t i=0;i<64;i++) {
        for(size_t j=0;j<16;j++) {
            memset(b,'a',sizeof b);b[i]=alphabet[j];b[64]='\n';
            CHECK(write_case(path,b,65)==0,"valid mutation fixture write");
            cases++;
            CHECK(valid(path,b)==0,"all lowercase hex positions accepted");
        }
    }

    /* One illegal byte in each encoding position; prove zeroized failure. */
    const unsigned char bad[]={0x00,0xff,'G','A','/','\n','\r',' ','\t','+'};
    for(size_t i=0;i<64;i++) {
        for(size_t j=0;j<sizeof bad;j++) {
            memset(b,'a',sizeof b);b[i]=bad[j];b[64]='\n';
            CHECK(write_case(path,b,65)==0,"invalid mutation fixture write");
            cases++;
            CHECK(invalid(path)==0,"invalid character denied and cleared");
        }
    }

    /* A valid key+LF with any one byte of hidden extra data is invalid. */
    for(unsigned byte=0;byte<256;byte++) {
        memset(b,'a',sizeof b);b[64]='\n';b[65]=(unsigned char)byte;
        CHECK(write_case(path,b,66)==0,"suffix fixture write");
        cases++;
        CHECK(invalid(path)==0,"hidden suffix denied and cleared");
    }
    CHECK(unlink(path)==0 && rmdir(dir)==0,"cleanup");
    printf("PASS owner key mutation grammar: %u deterministic cases, all canonical/invalid lengths, bytes and suffixes\n",cases);
    return 0;
}
