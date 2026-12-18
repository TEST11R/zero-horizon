/* Direct production keyfile writer test, including crash-durability
 * fault injection and refusal to replace existing owner private keys.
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
extern int __real_fsync(int fd);
static int calls, fail_at;
int __wrap_fsync(int fd) {
    calls++;
    if (calls == fail_at) { errno = EIO; return -1; }
    return __real_fsync(fd);
}
#define CHECK(e, msg) do { if (!(e)) { \
    fprintf(stderr, "FAIL keygen writer: %s line %d errno=%d\n", msg,__LINE__,errno); \
    return 1; } } while (0)

int main(void) {
    char dir[] = "/tmp/arcum-keygen-safe-XXXXXX";
    CHECK(mkdtemp(dir)!=NULL,"private fixture dir");
    char path[512], alternative[512];
    CHECK(snprintf(path,sizeof path,"%s/ed25519.priv",dir)<(int)sizeof path,"path");
    CHECK(snprintf(alternative,sizeof alternative,"%s/alias",dir)<
          (int)sizeof alternative,"alternative");
    uint8_t key[32], different[32], decoded[32];
    for (int i=0;i<32;i++) key[i]=(uint8_t)i;
    memset(different,0xff,sizeof different);

    calls=0;fail_at=0;
    CHECK(arcum_owner_write_new_key32(path,key)==0,"new key created");
    CHECK(calls==2,"new key fsyncs file and directory");
    struct stat st;
    CHECK(stat(path,&st)==0 && st.st_size==65 &&
          (st.st_mode&077)==0,"canonical private mode and 65 bytes");
    CHECK(arcum_owner_read_key32(path,decoded,1)==0 &&
          memcmp(decoded,key,32)==0,"canonical key readable");
    calls=0;
    CHECK(arcum_owner_write_new_key32(path,different)!=0,"existing key cannot be overwritten");
    CHECK(calls==0,"existing key not fsynced or opened for writing");
    CHECK(arcum_owner_read_key32(path,decoded,1)==0 &&
          memcmp(decoded,key,32)==0,"existing key remained unchanged");
    CHECK(unlink(path)==0,"remove first fixture");

    calls=0;fail_at=1;
    CHECK(arcum_owner_write_new_key32(path,key)!=0,"file fsync EIO refused");
    CHECK(calls==1 && access(path,F_OK)!=0,"failed file write removed");
    calls=0;fail_at=2;
    CHECK(arcum_owner_write_new_key32(path,key)!=0,"directory fsync EIO refused");
    CHECK(calls==2 && access(path,F_OK)!=0,"failed name persistence removed");

    /* T-081: no key may be created if closing an intermediate parent
     * descriptor fails. The original helper ignored these failures. */
    for (int step = 1; step <= 2; step++) {
        fail_close_at = step;
        close_calls = 0;
        calls = 0; fail_at = 0;
        CHECK(arcum_owner_write_new_key32(path,key)!=0,
              "injected intermediate directory close failure rejected");
        fail_close_at = 0;
        CHECK(access(path,F_OK)!=0,
              "intermediate close failure creates no identity file");
    }
    calls=0;fail_at=0;
    CHECK(arcum_owner_write_new_key32(path,key)==0,"recovery after EIO");
    CHECK(symlink(path,alternative)==0,"create symlink");
    CHECK(arcum_owner_write_new_key32(alternative,different)!=0,
          "symlink destination not replaced");
    CHECK(arcum_owner_read_key32(path,decoded,1)==0 &&
          memcmp(decoded,key,32)==0,"symlink target unchanged");
    CHECK(unlink(alternative)==0 && unlink(path)==0,
          "cleanup original key fixtures");

    /* An existing directory may be group/world writable. mkdir_p(...,0700)
     * does NOT fix its permissions: refuse to create identity in it. */
    char shared[512], shared_key[512], parent_link[512], link_key[512];
    CHECK(snprintf(shared,sizeof shared,"%s/shared",dir)<
          (int)sizeof shared,"shared path");
    CHECK(snprintf(shared_key,sizeof shared_key,"%s/shared/key",dir)<
          (int)sizeof shared_key,"shared key path");
    CHECK(snprintf(parent_link,sizeof parent_link,"%s/link-parent",dir)<
          (int)sizeof parent_link,"linked directory");
    CHECK(snprintf(link_key,sizeof link_key,"%s/link-parent/key",dir)<
          (int)sizeof link_key,"linked key path");
    CHECK(mkdir(shared,0700)==0 && chmod(shared,0777)==0,
          "make existing unsafe owner directory");
    calls=0;fail_at=0;
    CHECK(arcum_owner_write_new_key32(shared_key,key)!=0,
          "world-writable owner directory refused");
    CHECK(calls==0 && access(shared_key,F_OK)!=0,
          "unsafe parent does not create or sync keyfile");
    CHECK(chmod(shared,0700)==0 && rmdir(shared)==0,
          "restore and remove unsafe directory");
    CHECK(symlink(dir,parent_link)==0,"create symlinked parent");
    CHECK(arcum_owner_write_new_key32(link_key,key)!=0,
          "symlinked key parent refused");
    CHECK(access(link_key,F_OK)!=0 && unlink(parent_link)==0,
          "no key written through parent symlink");

    char inside[512], real_dir[512], mid_link[512], through_mid[512], double_sep[512];
    CHECK(snprintf(inside,sizeof inside,"%s/inside",dir)<
          (int)sizeof inside,"inside");
    CHECK(snprintf(real_dir,sizeof real_dir,"%s/inside/real",dir)<
          (int)sizeof real_dir,"real directory");
    CHECK(snprintf(mid_link,sizeof mid_link,"%s/intermediate",dir)<
          (int)sizeof mid_link,"intermediate alias");
    CHECK(snprintf(through_mid,sizeof through_mid,
                   "%s/intermediate/real/key",dir)<
          (int)sizeof through_mid,"through symlink");
    CHECK(snprintf(double_sep,sizeof double_sep,
                   "%s/inside//real/key",dir)<
          (int)sizeof double_sep,"double separator");
    CHECK(mkdir(inside,0700)==0 && mkdir(real_dir,0700)==0,
          "private nested directories");
    CHECK(symlink(inside,mid_link)==0,"intermediate symlink");
    CHECK(arcum_owner_write_new_key32(through_mid,key)!=0,
          "intermediate symlink cannot redirect key creation");
    CHECK(arcum_owner_write_new_key32(double_sep,key)!=0,
          "ambiguous parent directory separators rejected");
    CHECK(unlink(mid_link)==0 && rmdir(real_dir)==0 &&
          rmdir(inside)==0 && rmdir(dir)==0,
          "nested fixture cleanup");
    puts("PASS keygen new-only output: no-clobber, mode 0600, private symlink-free parent, fsync failures");
    return 0;
}
