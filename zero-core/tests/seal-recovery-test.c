#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "seal_recovery.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define CHECK(x,m) do{if(!(x)){fprintf(stderr,"FAIL seal-recovery: %s line=%d errno=%d\n",m,__LINE__,errno);return 1;}}while(0)
int main(void){
    char dir[]="/tmp/arcum-seal-recovery-XXXXXX";CHECK(mkdtemp(dir)!=NULL,"mkdtemp");CHECK(chmod(dir,0700)==0,"private mode");
    struct arcum_seal_recovery_status s;
    CHECK(arcum_seal_recovery_read(dir,&s)==0&&s.state==ARCUM_RECOVERY_IDLE&&s.sequence==0,"missing journal is idle");
    CHECK(arcum_seal_recovery_begin(dir,1)==0,"begin generation one");
    CHECK(arcum_seal_recovery_mark_arming(dir,1)==0,"mark arming");
    CHECK(arcum_seal_recovery_mark_armed(dir,1)==0,"mark armed");
    CHECK(arcum_seal_recovery_read(dir,&s)==0&&s.state==ARCUM_RECOVERY_ARMED&&s.generation==1&&s.sequence==3,"armed state persists");
    CHECK(arcum_seal_recovery_complete(dir,1,0)==-1&&errno==EACCES,"completion requires owner proof gate");
    CHECK(arcum_seal_recovery_complete(dir,1,1)==0,"complete after verified owner proof");
    CHECK(arcum_seal_recovery_begin(dir,1)==-1,"generation replay denied");
    CHECK(arcum_seal_recovery_begin(dir,2)==0,"new generation begins after recovery");
    CHECK(arcum_seal_recovery_mark_armed(dir,2)==-1,"invalid skipped transition denied");
    CHECK(arcum_seal_recovery_mark_arming(dir,2)==0,"new generation enters arming");
    CHECK(arcum_seal_recovery_mark_armed(dir,2)==0,"new generation armed");

    char path[512],alias[512],outside[512];snprintf(path,sizeof path,"%s/seal-recovery.log",dir);
    snprintf(alias,sizeof alias,"%s/alias",dir);snprintf(outside,sizeof outside,"%s/outside",dir);
    int fd=open(path,O_WRONLY|O_APPEND|O_CLOEXEC);CHECK(fd>=0&&write(fd,"x",1)==1&&close(fd)==0,"append truncated tail");
    CHECK(arcum_seal_recovery_read(dir,&s)==-1,"truncated record fails closed");
    CHECK(truncate(path,5*32)==0,"repair known test journal size");
    CHECK(link(path,alias)==0,"hardlink journal");
    CHECK(arcum_seal_recovery_read(dir,&s)==-1,"hardlink alias rejected");
    CHECK(unlink(alias)==0,"remove alias");
    CHECK(chmod(path,0644)==0,"broaden journal mode");
    CHECK(arcum_seal_recovery_read(dir,&s)==-1,"unsafe mode rejected");
    CHECK(chmod(path,0600)==0,"restore journal mode");
    CHECK(unlink(path)==0,"remove journal");
    fd=open(outside,O_CREAT|O_EXCL|O_WRONLY,0600);CHECK(fd>=0&&write(fd,"x",1)==1&&close(fd)==0,"outside file");
    CHECK(symlink(outside,path)==0,"symlink journal");
    CHECK(arcum_seal_recovery_read(dir,&s)==-1,"symlink refused");
    CHECK(unlink(path)==0&&unlink(outside)==0,"cleanup symlink fixtures");
    CHECK(rmdir(dir)==0,"cleanup directory");
    puts("PASS seal recovery: durable ordered transitions, monotonic generations, owner-proof gate, corruption and alias rejection");
    return 0;
}
