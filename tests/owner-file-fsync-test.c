/* Inject fsync failures into ACTUAL src/owner_file.c, no root/KVM.
 * Success requires fsync(file) AND fsync(containing directory).
 * A fault must not return a successful authenticated GET file receipt.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "owner_file.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int __real_fsync(int fd);
static int call_count, fail_at;
int __wrap_fsync(int fd) {
    call_count++;
    if (call_count == fail_at) { errno = EIO; return -1; }
    return __real_fsync(fd);
}
#define CHECK(x, msg) do { if (!(x)) { \
    fprintf(stderr, "FAIL owner output fsync %s at %d\n", msg, __LINE__); \
    return 1; } } while (0)

int main(void) {
    char temp[] = "/tmp/arcum-owner-output-fsync-XXXXXX";
    CHECK(mkdtemp(temp) != NULL, "mkdtemp");
    char dest[512];
    CHECK(snprintf(dest,sizeof dest,"%s/object",temp)<(int)sizeof dest,"path");
    const uint8_t payload[] = {0, 255, 0x42, 13};
    call_count=0;fail_at=0;
    CHECK(arcum_owner_write_new_object(dest,payload,sizeof payload)==0,
          "normal durable output");
    CHECK(call_count==2,"file and directory synced exactly once each");
    CHECK(unlink(dest)==0,"reset output");

    call_count=0;fail_at=1;
    CHECK(arcum_owner_write_new_object(dest,payload,sizeof payload)!=0,
          "failed file fsync never reports success");
    CHECK(call_count==1,"fault executed on file fsync");
    CHECK(access(dest,F_OK)!=0,"file removed after file sync error");

    call_count=0;fail_at=2;
    CHECK(arcum_owner_write_new_object(dest,payload,sizeof payload)!=0,
          "failed directory fsync never reports success");
    CHECK(call_count==2,"fault executed on directory fsync");
    CHECK(access(dest,F_OK)!=0,"file removed after directory sync error");

    call_count=0;fail_at=0;
    CHECK(arcum_owner_write_new_object(dest,payload,sizeof payload)==0,
          "recovery after sync errors");
    CHECK(call_count==2,"both sync operations after recovery");

    struct stat st;
    CHECK(stat(dest,&st)==0 && st.st_size==(off_t)sizeof payload &&
          (st.st_mode & 077)==0,"exact private output");
    CHECK(unlink(dest)==0 && rmdir(temp)==0,"cleanup");
    puts("PASS owner output durability: file fsync and directory fsync failure injection");
    return 0;
}
