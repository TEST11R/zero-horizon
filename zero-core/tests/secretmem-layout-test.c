#include "secretmem_layout.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(x, m) do { if (!(x)) { \
    fprintf(stderr, "FAIL secretmem layout: %s line=%d errno=%d\n", \
            (m), __LINE__, errno); return 1; } } while (0)

static int all_value(const uint8_t *p, size_t n, uint8_t value) {
    for (size_t i = 0; i < n; i++) if (p[i] != value) return 0;
    return 1;
}

int main(void) {
    uint8_t memory[512];
    memset(memory, 0xa5, sizeof memory);
    CHECK(arcum_secretmem_wipe_except_two(memory, sizeof memory,
          256, 64, 320, 64) == 0,
          "preserve channel and capability key in ascending order");
    CHECK(all_value(memory, 256, 0),
          "DEK, ephemeral and transient prefix wiped");
    CHECK(all_value(memory + 256, 64, 0xa5),
          "active channel preserved");
    CHECK(all_value(memory + 320, 64, 0xa5),
          "capability key and current-authority MAC immediately after channel preserved");
    CHECK(all_value(memory + 384, 128, 0),
          "remaining secretmem tail wiped");

    memset(memory, 0xa5, sizeof memory);
    CHECK(arcum_secretmem_wipe_except_two(memory, sizeof memory,
          384, 32, 64, 48) == 0,
          "preserve two ranges in reverse argument order");
    CHECK(all_value(memory, 64, 0) &&
          all_value(memory + 64, 48, 0xa5) &&
          all_value(memory + 112, 272, 0) &&
          all_value(memory + 384, 32, 0xa5) &&
          all_value(memory + 416, 96, 0),
          "reverse-order wipe preserves only the requested ranges");

    memset(memory, 0xa5, sizeof memory);
    errno = 0;
    CHECK(arcum_secretmem_wipe_except_two(memory, sizeof memory,
          64, 64, 96, 64) == -1 && errno == EINVAL,
          "overlapping preserved ranges rejected");
    CHECK(all_value(memory, sizeof memory, 0xa5),
          "invalid ranges rejected before modifying secret memory");
    errno = 0;
    CHECK(arcum_secretmem_wipe_except_two(memory, sizeof memory,
          500, 32, 64, 16) == -1 && errno == EINVAL,
          "out-of-bounds preserved range rejected");
    CHECK(all_value(memory, sizeof memory, 0xa5),
          "out-of-bounds range rejected before modifying secret memory");
    puts("PASS secretmem wipe preserves exactly the authenticated channel and capability key; invalid ranges fail without partial wipe");
    return 0;
}
