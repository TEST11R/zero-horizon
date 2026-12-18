/* Portable regression for the ACTUAL src/stream_io.c routine.
 * GNU ld --wrap=send injects short sends, EINTR, zero progress and EIO.
 * No KVM, root privileges or crypto dependencies.
 */
#include "arcum.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static int mode, calls, total;
static uint8_t captured[128];
ssize_t __wrap_send(int fd, const void *p, size_t len, int flags) {
    (void)fd;
    calls++;
    if (flags != MSG_NOSIGNAL) { errno = EINVAL; return -1; }
    if (mode == 0) return 0;
    if (mode == 1) { errno = EIO; return -1; }
    if (mode == 2 && calls == 1) { errno = EINTR; return -1; }
    size_t n = mode == 3 && len > 1 ? 1 : len;
    if (total + (int)n > (int)sizeof captured) { errno = EOVERFLOW; return -1; }
    memcpy(captured + total, p, n);
    total += (int)n;
    return (ssize_t)n;
}
#define CHECK(e, name) do { if (!(e)) { \
    fprintf(stderr, "FAIL stream send %s line=%d\n", name, __LINE__); \
    return 1; \
} } while (0)
int main(void) {
    static const uint8_t msg[] = {0, 1, 0xff, 42, 37, 0, 11};
    mode=0; calls=total=0;
    CHECK(arcum_stream_send_all(4,msg,sizeof msg) == -1, "zero send refused");
    CHECK(calls==1, "zero progress does not spin");
    mode=1; calls=total=0;
    CHECK(arcum_stream_send_all(4,msg,sizeof msg)==-1, "EIO refused");
    CHECK(calls==1, "EIO does not spin");
    mode=2; calls=total=0;
    CHECK(arcum_stream_send_all(4,msg,sizeof msg)==0, "EINTR retried");
    CHECK(calls==2 && total==(int)sizeof msg, "EINTR full length");
    CHECK(memcmp(captured,msg,sizeof msg)==0, "EINTR content");
    mode=3; calls=total=0;
    CHECK(arcum_stream_send_all(4,msg,sizeof msg)==0, "short sends completed");
    CHECK(calls==(int)sizeof msg && total==(int)sizeof msg, "short send count");
    CHECK(memcmp(captured,msg,sizeof msg)==0, "short send contents");
    calls=total=0;
    CHECK(arcum_stream_send_all(4,NULL,0)==0, "zero length allowed");
    CHECK(calls==0, "zero length does not send");
    CHECK(arcum_stream_send_all(4,NULL,1)==-1, "NULL data rejected");
    CHECK(arcum_stream_send_all(-1,msg,sizeof msg)==-1, "invalid fd rejected");
    puts("PASS lab socket send-all: EIO and zero fail, EINTR and partial writes retry");
    return 0;
}
