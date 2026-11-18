/* Test the exact production owner_keyfile.c without sockets or crypto.
 * Reject hidden suffix/uppercase/unsafe private files and erase output
 * on all parse/read/permission failures.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "owner_keyfile.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int __real_close(int fd);
static int fail_close_at, close_calls;
int __wrap_close(int fd) {
    if (fail_close_at && ++close_calls == fail_close_at) {
        (void)__real_close(fd);
        errno = EIO;
        return -1;
    }
    return __real_close(fd);
}

#define CHECK(c,m) do { if (!(c)) { \
    fprintf(stderr,"FAIL keyfile %s line %d errno=%d\n",m,__LINE__,errno); \
    return 1; } } while(0)
static void fillhex(char hex[67]) {
    const char *alphabet="0123456789abcdef";
    for(int i=0;i<64;i++) hex[i]=alphabet[i%16];
    hex[64]='\n';hex[65]=0;hex[66]=0;
}
static int replace(const char *p,const void *bytes,size_t n) {
    int fd=open(p,O_CREAT|O_TRUNC|O_WRONLY|O_CLOEXEC,0600);
    if(fd<0) return -1;
    ssize_t wr=write(fd,bytes,n);
    int closer=close(fd);
    return wr==(ssize_t)n && closer==0 ? 0:-1;
}
static int denied(const char *p,int secret) {
    uint8_t out[32];memset(out,0xa5,sizeof out);
    if(arcum_owner_read_key32(p,out,secret)==0) return 0;
    for(size_t i=0;i<sizeof out;i++) if(out[i]!=0) return 0;
    return 1;
}
int main(void) {
    char dir[]="/tmp/arcum-keyfile-XXXXXX";
    CHECK(mkdtemp(dir)!=NULL,"mkdtemp");
    char path[512], alias[512], linkpath[512];
    CHECK(snprintf(path,sizeof path,"%s/ed25519.priv",dir)<(int)sizeof path,"path");
    CHECK(snprintf(alias,sizeof alias,"%s/alias",dir)<(int)sizeof alias,"alias");
    CHECK(snprintf(linkpath,sizeof linkpath,"%s/symlink",dir)<(int)sizeof linkpath,"symlink");
    char hex[67];fillhex(hex);
    CHECK(replace(path,hex,65)==0,"write canonical key");
    uint8_t key[32]={0};
    CHECK(arcum_owner_read_key32(path,key,1)==0,"canonical LF accepted");
    CHECK(key[0]==0x01 && key[1]==0x23 && key[31]==0xef,
          "decoded bytes exact");
    CHECK(replace(path,hex,64)==0,"write bare 64 hex");
    CHECK(arcum_owner_read_key32(path,key,1)==0,"bare canonical accepted");
    CHECK(replace(path,hex,65)==0,"restore LF");
    hex[64]='\r';hex[65]='\n';
    CHECK(replace(path,hex,66)==0 && denied(path,1),"CRLF rejected");
    hex[64]='\n';hex[65]='x';
    CHECK(replace(path,hex,66)==0 && denied(path,1),"trailing data rejected");
    hex[64]='\n';hex[65]='\0';
    CHECK(replace(path,hex,66)==0 && denied(path,1),"hidden NUL suffix rejected");
    CHECK(replace(path,hex,67)==0 && denied(path,1),"overlong rejected");
    fillhex(hex);
    hex[0]='A';
    CHECK(replace(path,hex,65)==0 && denied(path,1),"uppercase rejected");
    fillhex(hex);
    hex[6]='!';
    CHECK(replace(path,hex,65)==0 && denied(path,1),"bad character rejected");
    fillhex(hex);
    CHECK(replace(path,hex,65)==0,"restore valid key");
    CHECK(chmod(path,0644)==0 && denied(path,1),"world-readable secret rejected");
    CHECK(arcum_owner_read_key32(path,key,0)==0,"public may be world readable");
    CHECK(chmod(path,0600)==0,"restore private");
    CHECK(link(path,alias)==0 && denied(path,1),"hardlinked private rejected");
    CHECK(unlink(alias)==0,"remove hardlink");
    CHECK(symlink(path,linkpath)==0 && denied(linkpath,1),"symlink rejected");
    CHECK(unlink(linkpath)==0,"remove symlink");
    CHECK(replace(path,hex,0)==0 && denied(path,1),"empty file rejected");
    CHECK(replace(path,hex,65)==0,"restore key");
    CHECK(arcum_owner_read_key32(path,key,1)==0,"key recovered after bad files");
    /* T-080: a secure key file is not secure when its containing path
     * can be redirected, even if its final component has O_NOFOLLOW. */
    char parent_link[512], parent_key[512];
    CHECK(snprintf(parent_link,sizeof parent_link,"%s/parent-alias",dir)<
          (int)sizeof parent_link,"parent alias path");
    CHECK(snprintf(parent_key,sizeof parent_key,
                   "%s/parent-alias/ed25519.priv",dir)<
          (int)sizeof parent_key,"key through alias path");
    CHECK(symlink(dir,parent_link)==0,"link parent directory");
    CHECK(denied(parent_key,1),"symlinked parent must reject and clear output");
    CHECK(unlink(parent_link)==0,"remove parent alias");
    CHECK(chmod(dir,0777)==0,"make owner key directory unsafe");
    CHECK(denied(path,1),"unsafe owner parent must reject and clear output");
    CHECK(chmod(dir,0700)==0,"restore directory privacy");
    CHECK(arcum_owner_read_key32(path,key,1)==0,
          "private canonical parent recovered after denial");
    /* T-081: failures while closing each traversed parent/file descriptor
     * must reject the key and clear the caller output (red before fix). */
    for (int step = 1; step <= 4; step++) {
        fail_close_at = step;
        close_calls = 0;
        CHECK(denied(path,1),"injected directory/file close failure rejected");
        fail_close_at = 0;
    }
    CHECK(denied("/does/not/exist/arcum-owner.key",1),"missing file rejected");
    CHECK(unlink(path)==0 && rmdir(dir)==0,"cleanup");
    puts("PASS owner keyfile strict 64-hex, no trailing bytes, permissions, symlink and zero-on-error");
    return 0;
}
