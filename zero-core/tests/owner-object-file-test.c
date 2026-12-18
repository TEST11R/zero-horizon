/* Exact production owner_file.c is linked directly, no crypto stubs.
 * Test no-clobber, exact bytes and the private output file mode.
 */
#include "owner_file.h"
#include <fcntl.h>
#include <stdint.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x,msg) do { if (!(x)) { \
    fprintf(stderr,"FAIL owner object output %s line=%d errno=%d\n",msg,__LINE__,errno); \
    return 1; } } while(0)

int main(void) {
    char dir[]="/tmp/arcum-object-out-XXXXXX";
    CHECK(mkdtemp(dir)!=NULL,"mkdtemp");
    char dest[512],linkname[512],target[512],empty[512];
    CHECK(snprintf(dest,sizeof dest,"%s/object",dir)<(int)sizeof dest,"object path");
    CHECK(snprintf(target,sizeof target,"%s/target",dir)<(int)sizeof target,"target path");
    CHECK(snprintf(linkname,sizeof linkname,"%s/symlink",dir)<(int)sizeof linkname,"link");
    CHECK(snprintf(empty,sizeof empty,"%s/empty",dir)<(int)sizeof empty,"empty");
    static const unsigned char payload[]={0,255,1,2,65,0,84};
    CHECK(arcum_owner_write_new_object(dest,payload,sizeof payload)==0,"fresh output");
    struct stat st;
    CHECK(stat(dest,&st)==0 && st.st_size==(off_t)sizeof payload &&
          (st.st_mode&077)==0,"private exact output mode and size");
    unsigned char got[sizeof payload+1]={0};
    int fd=open(dest,O_RDONLY|O_NOFOLLOW);
    CHECK(fd>=0 && read(fd,got,sizeof got)==(ssize_t)sizeof payload &&
          close(fd)==0 && memcmp(got,payload,sizeof payload)==0,"content");
    static const unsigned char altered[]={0x42};
    CHECK(arcum_owner_write_new_object(dest,altered,sizeof altered)!=0,"cannot clobber");
    fd=open(dest,O_RDONLY|O_NOFOLLOW);
    CHECK(fd>=0 && read(fd,got,sizeof got)==(ssize_t)sizeof payload &&
          close(fd)==0 && memcmp(got,payload,sizeof payload)==0,
          "existing object unchanged");
    fd=open(target,O_WRONLY|O_CREAT|O_EXCL,0600);
    CHECK(fd>=0 && write(fd,"SAFE",4)==4 && close(fd)==0,"make target");
    CHECK(symlink(target,linkname)==0,"create symlink");
    CHECK(arcum_owner_write_new_object(linkname,altered,sizeof altered)!=0,"symlink refused");
    char safe[4]={0};
    fd=open(target,O_RDONLY|O_NOFOLLOW);
    CHECK(fd>=0 && read(fd,safe,sizeof safe)==4 && close(fd)==0 &&
          memcmp(safe,"SAFE",4)==0,"symlink target not overwritten");
    CHECK(arcum_owner_write_new_object(empty,payload,0)==0,"zero-byte object");
    CHECK(arcum_owner_write_new_object(empty,NULL,1)!=0,
          "reject invalid nonzero pointer before open");
    CHECK(stat(empty,&st)==0 && st.st_size==0 && (st.st_mode&077)==0,
          "zero-byte private output");
    CHECK(unlink(dest)==0 && unlink(target)==0 && unlink(linkname)==0 &&
          unlink(empty)==0 && rmdir(dir)==0,"cleanup");
    puts("PASS owner object output: O_EXCL no-clobber, symlink refusal, binary and private mode");
    return 0;
}
