/* Test the ACTUAL static write_full() implementation in src/volume.c
 * without requiring KVM, secretmem or libcrypto. Linker --gc-sections
 * discards unrelated encrypted-volume entry points.
 *
 * A zero-progress write MUST fail, not create an infinite busy loop.
 * EINTR and legitimate short writes must still complete correctly.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>

static ssize_t arcum_mock_write(int fd, const void *data, size_t size);
#define write arcum_mock_write
#include "../src/volume.c"
#undef write

static int mode, calls, total_written;
static ssize_t arcum_mock_write(int fd, const void *data, size_t size) {
    (void)fd;
    (void)data;
    calls++;
    if (mode == 0) return 0; /* no forward progress */
    if (mode == 1) { errno = EIO; return -1; }
    if (mode == 2 && calls == 1) { errno = EINTR; return -1; }
    ssize_t result = (mode == 3 && size > 1) ? 1 : (ssize_t)size;
    total_written += (int)result;
    return result;
}
#define CHECK(x, label) do { if (!(x)) { \
    fprintf(stderr, "FAIL volume write progress %s line=%d\n", label, __LINE__); \
    return 1; \
} } while (0)

int main(void) {
    uint8_t bytes[9] = {0,1,2,3,4,5,6,7,8};
    mode = 0; calls = 0; total_written = 0;
    CHECK(write_full(1, bytes, sizeof bytes) == -1, "zero write must fail");
    CHECK(calls == 1, "zero progress must not spin");

    mode = 1; calls = 0; total_written = 0;
    CHECK(write_full(1, bytes, sizeof bytes) == -1, "EIO fails");
    CHECK(calls == 1, "EIO does not spin");

    mode = 2; calls = 0; total_written = 0;
    CHECK(write_full(1, bytes, sizeof bytes) == 0, "EINTR retries");
    CHECK(calls == 2 && total_written == 9, "EINTR retry completed");

    mode = 3; calls = 0; total_written = 0;
    CHECK(write_full(1, bytes, sizeof bytes) == 0, "partial writes retry");
    CHECK(calls == 9 && total_written == 9, "all bytes were written");
    CHECK(write_full(1, bytes, 0) == 0, "zero-length operation succeeds");
    puts("PASS volume write_full: zero progress denied, EIO denied, EINTR and short writes handled");
    return 0;
}
