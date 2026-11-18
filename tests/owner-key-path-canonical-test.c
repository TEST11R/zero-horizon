/* T-087: dotdot path components must never escape owner path traversal.
 * Negative tests also verify caller output always cleared on rejection.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "owner_keyfile.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x,s) do { if(!(x)){fprintf(stderr,"FAIL T-087 %s line=%d\n",s,__LINE__);return 1;} }while(0)
static int refused(const char *path) {
    uint8_t out[32]; memset(out,0xa5,sizeof out);
    if(arcum_owner_read_key32(path,out,1)==0) return 0;
    for(size_t i=0;i<sizeof out;i++) if(out[i]!=0)return 0;
    return 1;
}
int main(void) {
    char dir[]="/tmp/arcum-keypath-XXXXXX";
    CHECK(mkdtemp(dir)!=NULL,"private fixture");
    char clean[512], dot[512], dotdot[512], double_sep[512], dotdotdot[512];
    char dot_new[512], dotdot_new[512], clean_new[512];
    uint8_t key[32];for(size_t i=0;i<sizeof key;i++)key[i]=(uint8_t)(i+1);
    CHECK(snprintf(clean,sizeof clean,"%s/key",dir)<(int)sizeof clean,"path");
    CHECK(snprintf(dot,sizeof dot,"%s/./key",dir)<(int)sizeof dot,"dot");
    CHECK(snprintf(dotdot,sizeof dotdot,"%s/../%s/key",dir,strrchr(dir,'/')+1)<(int)sizeof dotdot,"dotdot");
    CHECK(snprintf(double_sep,sizeof double_sep,"%s//key",dir)<(int)sizeof double_sep,"double slash");
    CHECK(snprintf(dotdotdot,sizeof dotdotdot,"%s/./../%s/key",dir,strrchr(dir,'/')+1)<(int)sizeof dotdotdot,"multiple dots");
    CHECK(snprintf(clean_new,sizeof clean_new,"%s/new",dir)<(int)sizeof clean_new,"new path");
    CHECK(snprintf(dot_new,sizeof dot_new,"%s/./new",dir)<(int)sizeof dot_new,"new dot");
    CHECK(snprintf(dotdot_new,sizeof dotdot_new,"%s/../%s/new",dir,strrchr(dir,'/')+1)<(int)sizeof dotdot_new,"new dotdot");
    CHECK(arcum_owner_write_new_key32(clean,key)==0,"canonical create");
    uint8_t out[32];
    CHECK(arcum_owner_read_key32(clean,out,1)==0 && memcmp(key,out,32)==0,"canonical read");
    CHECK(arcum_owner_read_key32(dot,out,1)==0 && memcmp(key,out,32)==0,"dot path stays compatible");
    CHECK(refused(dotdot),"dotdot path read denied");
    CHECK(refused(double_sep),"double separator denied");
    CHECK(refused(dotdotdot),"nested dot aliases denied");
    CHECK(arcum_owner_write_new_key32(dot_new,key)==0,"dot path create stays compatible");
    CHECK(unlink(clean_new)==0,"cleanup dot-created key");
    CHECK(arcum_owner_write_new_key32(dotdot_new,key)!=0,"dotdot creation denied");
    CHECK(access(clean_new,F_OK)!=0,"parent escape attempts created nothing");
    CHECK(arcum_owner_write_new_key32(clean_new,key)==0,"canonical creation still works");
    CHECK(unlink(clean_new)==0 && unlink(clean)==0 && rmdir(dir)==0,"cleanup");
    puts("PASS T-087 key paths reject parent-directory escapes while allowing ./ aliases");
    return 0;
}
