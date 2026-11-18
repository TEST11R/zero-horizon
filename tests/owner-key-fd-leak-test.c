/* T-088: repeated positive/negative operations must never leak descriptors.
 * Test under a deliberately small RLIMIT_NOFILE and verify zero-on-error.
 */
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
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#define ROUNDS 1000
#define CHECK(c,msg) do {if(!(c)){fprintf(stderr,"FAIL T-088 %s at line=%d round=%d errno=%d\n",msg,__LINE__,i,errno);return 1;}}while(0)
static int count_open(void) {
    int n=0;
    for(int fd=0;fd<64;fd++) if(fcntl(fd,F_GETFD)>=0)n++;
    return n;
}
static int denied(const char *path) {
    unsigned char out[32];memset(out,0xa5,sizeof out);
    if(arcum_owner_read_key32(path,out,1)==0)return 0;
    for(size_t p=0;p<sizeof out;p++)if(out[p]!=0)return 0;
    return 1;
}
int main(void) {
    int i=0;
    struct rlimit rlimit={64,64};
    CHECK(setrlimit(RLIMIT_NOFILE,&rlimit)==0,"fd cap");
    char dir[]="/tmp/arcum-key-fd-leak-XXXXXX";
    CHECK(mkdtemp(dir)!=NULL,"fixture");
    char valid[512],bad[512],alias[512],alias_key[512],dotdot[512];
    CHECK(snprintf(valid,sizeof valid,"%s/key",dir)<(int)sizeof valid,"valid path");
    CHECK(snprintf(bad,sizeof bad,"%s/missing",dir)<(int)sizeof bad,"bad path");
    CHECK(snprintf(alias,sizeof alias,"%s/alias",dir)<(int)sizeof alias,"alias");
    CHECK(snprintf(alias_key,sizeof alias_key,"%s/alias/key",dir)<(int)sizeof alias_key,"alias key");
    CHECK(snprintf(dotdot,sizeof dotdot,"%s/../%s/key",dir,strrchr(dir,'/')+1)<(int)sizeof dotdot,"parent escape");
    unsigned char key[32];for(size_t j=0;j<32;j++)key[j]=(unsigned char)(j*9u+1u);
    CHECK(arcum_owner_write_new_key32(valid,key)==0,"seed owner key");
    CHECK(symlink(dir,alias)==0,"parent symlink fixture");
    const int before=count_open();
    for(i=0;i<ROUNDS;i++) {
        unsigned char out[32]={0};
        CHECK(arcum_owner_read_key32(valid,out,1)==0 && memcmp(out,key,32)==0,"valid owner read");
        CHECK(denied(bad),"missing key zeroed");
        CHECK(denied(alias_key),"symlink ancestor zeroed");
        CHECK(denied(dotdot),"parent escape zeroed");
        CHECK(arcum_owner_write_new_key32(valid,key)!=0,"existing key never overwritten");
        CHECK(count_open()==before,"no fd leak after five calls");
    }
    CHECK(unlink(alias)==0 && unlink(valid)==0 && rmdir(dir)==0,"cleanup");
    printf("PASS T-088 owner key descriptor cleanup: %d iterations x 5 operations with RLIMIT_NOFILE=64\n",ROUNDS);
    return 0;
}
