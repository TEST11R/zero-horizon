#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "seal_recovery.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#define REC_BYTES 32u
#define REC_MAX_BYTES (1024u * 1024u)
#define REC_VERSION 1u
#define REC_F_NAME "seal-recovery.log"
static void put16(uint8_t*p,uint16_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}
static void put32(uint8_t*p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(v>>(8*i));}
static void put64(uint8_t*p,uint64_t v){for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(v>>(8*i));}
static uint16_t get16(const uint8_t*p){return (uint16_t)(p[0]|((uint16_t)p[1]<<8));}
static uint32_t get32(const uint8_t*p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static uint64_t get64(const uint8_t*p){uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)p[i]<<(8*i);return v;}
static uint32_t crc32_bytes(const uint8_t*p,size_t n){
    uint32_t c=UINT32_C(0xffffffff);
    for(size_t i=0;i<n;i++){c^=p[i];for(unsigned j=0;j<8;j++)c=(c>>1)^(UINT32_C(0xedb88320)&(uint32_t)-(int32_t)(c&1));}
    return ~c;
}
struct rec_handle { int dirfd; int fd; int created; };
static void close_handle(struct rec_handle*h){if(h->fd>=0)close(h->fd);if(h->dirfd>=0)close(h->dirfd);h->fd=h->dirfd=-1;}
static int open_journal(const char*runtime,struct rec_handle*h){
    memset(h,0,sizeof *h);h->fd=h->dirfd=-1;
    if(!runtime||!*runtime){errno=EINVAL;return -1;}
    h->dirfd=open(runtime,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(h->dirfd<0)return -1;
    struct stat ds;
    if(fstat(h->dirfd,&ds)!=0||!S_ISDIR(ds.st_mode)||ds.st_uid!=geteuid()||(ds.st_mode&077)!=0){errno=EPERM;close_handle(h);return -1;}
    h->fd=openat(h->dirfd,REC_F_NAME,
                 O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
    if(h->fd<0){close_handle(h);return -1;}
    struct stat fs;
    if(fstat(h->fd,&fs)!=0||!S_ISREG(fs.st_mode)||fs.st_nlink!=1||fs.st_uid!=geteuid()||(fs.st_mode&077)!=0||fs.st_size<0||(uint64_t)fs.st_size>REC_MAX_BYTES||((uint64_t)fs.st_size%REC_BYTES)!=0){errno=EINVAL;close_handle(h);return -1;}
    if(flock(h->fd,LOCK_EX)!=0){close_handle(h);return -1;}
    h->created=(fs.st_size==0);
    return 0;
}
static int decode_record(const uint8_t b[REC_BYTES],struct arcum_seal_recovery_status*out){
    if(memcmp(b,"AZSR",4)!=0||get16(b+4)!=REC_VERSION||get32(b+28)!=0||get32(b+24)!=crc32_bytes(b,24)){errno=EBADMSG;return -1;}
    uint32_t state=get16(b+6);uint64_t gen=get64(b+8),seq=get64(b+16);
    if(state<ARCUM_RECOVERY_PREPARING||state>ARCUM_RECOVERY_GUARDIAN_LOST||gen==0||seq==0){errno=EBADMSG;return -1;}
    out->state=state;out->generation=gen;out->sequence=seq;return 0;
}
static int transition_ok(uint32_t old,uint32_t next,uint64_t oldgen,uint64_t gen){
    if(next==ARCUM_RECOVERY_PREPARING)
        return (old==ARCUM_RECOVERY_IDLE||old==ARCUM_RECOVERY_RECOVERED||
                old==ARCUM_RECOVERY_GUARDIAN_LOST)&&gen>oldgen;
    if(gen!=oldgen)return 0;
    if(next==ARCUM_RECOVERY_GUARDIAN_LOST)
        return old==ARCUM_RECOVERY_ARMED;
    if(next==ARCUM_RECOVERY_RECOVERED)
        return old==ARCUM_RECOVERY_PREPARING||old==ARCUM_RECOVERY_ARMING||
               old==ARCUM_RECOVERY_ARMED||old==ARCUM_RECOVERY_GUARDIAN_LOST;
    if(next==ARCUM_RECOVERY_ARMING)return old==ARCUM_RECOVERY_PREPARING;
    if(next==ARCUM_RECOVERY_ARMED)return old==ARCUM_RECOVERY_ARMING;
    if(next==ARCUM_RECOVERY_RECOVERED)
        return old==ARCUM_RECOVERY_PREPARING||old==ARCUM_RECOVERY_ARMING||old==ARCUM_RECOVERY_ARMED;
    return 0;
}
static int read_locked(int fd,struct arcum_seal_recovery_status*out){
    struct stat st;if(fstat(fd,&st)!=0)return -1;
    struct arcum_seal_recovery_status cur={ARCUM_RECOVERY_IDLE,0,0};
    uint8_t b[REC_BYTES];
    for(off_t off=0;off<st.st_size;off+=REC_BYTES){
        size_t have=0;while(have<sizeof b){ssize_t n=pread(fd,b+have,sizeof b-have,off+(off_t)have);if(n<0&&errno==EINTR)continue;if(n<=0){errno=EBADMSG;return -1;}have+=(size_t)n;}
        struct arcum_seal_recovery_status next;
        if(decode_record(b,&next)!=0||next.sequence!=cur.sequence+1||
           !transition_ok(cur.state,next.state,cur.generation,next.generation)) {errno=EBADMSG;return -1;}
        cur=next;
    }
    *out=cur;return 0;
}
static int append_locked(struct rec_handle*h,uint32_t state,uint64_t gen){
    struct arcum_seal_recovery_status cur;
    if(read_locked(h->fd,&cur)!=0)return -1;
    if(cur.sequence==UINT64_MAX||!transition_ok(cur.state,state,cur.generation,gen)){errno=EINVAL;return -1;}
    uint8_t b[REC_BYTES]={0};memcpy(b,"AZSR",4);put16(b+4,REC_VERSION);put16(b+6,(uint16_t)state);put64(b+8,gen);put64(b+16,cur.sequence+1);put32(b+24,crc32_bytes(b,24));
    ssize_t n;do{n=pwrite(h->fd,b,sizeof b,(off_t)(cur.sequence*REC_BYTES));}while(n<0&&errno==EINTR);
    if(n!=(ssize_t)sizeof b){errno=EIO;return -1;}
    if(fsync(h->fd)!=0)return -1;
    if(cur.sequence==0&&fsync(h->dirfd)!=0)return -1;
    return 0;
}
static int do_read(const char*runtime,struct arcum_seal_recovery_status*out){
    if(!out){errno=EINVAL;return -1;}
    struct rec_handle h;
    if(open_journal(runtime,&h)!=0)
        return -1;
    int rc=read_locked(h.fd,out);close_handle(&h);return rc;
}
int arcum_seal_recovery_read(const char*runtime,struct arcum_seal_recovery_status*out){return do_read(runtime,out);}
int arcum_seal_recovery_begin(const char*runtime,uint64_t gen){
    if(!gen){errno=EINVAL;return -1;}struct rec_handle h;if(open_journal(runtime,&h)!=0)return -1;
    int rc=append_locked(&h,ARCUM_RECOVERY_PREPARING,gen);close_handle(&h);return rc;
}
int arcum_seal_recovery_mark_arming(const char*runtime,uint64_t gen){
    struct rec_handle h;if(open_journal(runtime,&h)!=0)return -1;
    int rc=append_locked(&h,ARCUM_RECOVERY_ARMING,gen);close_handle(&h);return rc;
}
int arcum_seal_recovery_mark_armed(const char*runtime,uint64_t gen){
    struct rec_handle h;if(open_journal(runtime,&h)!=0)return -1;
    int rc=append_locked(&h,ARCUM_RECOVERY_ARMED,gen);close_handle(&h);return rc;
}
int arcum_seal_recovery_complete(const char*runtime,uint64_t gen,
    const struct arcum_supervisor_authority *authority,
    uint64_t subject_pid_tgid,
    const struct arcum_supervisor_lease_capability *capability){
    if(gen==UINT64_MAX || !authority || !subject_pid_tgid || !capability ||
       arcum_supervisor_lease_capability_check(capability, authority,
           subject_pid_tgid, gen + 1) != 0){
        errno=EACCES;
        return -1;
    }
    struct rec_handle h;if(open_journal(runtime,&h)!=0)return -1;
    int rc=append_locked(&h,ARCUM_RECOVERY_RECOVERED,gen);close_handle(&h);return rc;
}

int arcum_seal_recovery_guardians_lost(const char *runtime, uint64_t gen,
                                       int confirmed) {
    if (confirmed != 1) { errno = EACCES; return -1; }
    struct rec_handle h;
    if (open_journal(runtime, &h) != 0) return -1;
    struct arcum_seal_recovery_status cur;
    int rc = read_locked(h.fd, &cur);
    if (rc == 0 && (cur.state != ARCUM_RECOVERY_ARMED ||
                    cur.generation != gen)) {
        errno = EKEYREJECTED;
        rc = -1;
    }
    if (rc == 0) rc = append_locked(&h, ARCUM_RECOVERY_GUARDIAN_LOST, gen);
    close_handle(&h);
    return rc;
}
