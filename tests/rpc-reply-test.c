/* Portable, crypto-independent GET response framing regression.
 * Runs without KVM/BPF/secretmem and checks both the production one-frame
 * maximum and the larger existing lab text response size.
 */
#include "arcum.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "FAIL GET reply test line=%d: %s\n", __LINE__, #expr); \
    return 1; \
} } while (0)

static int check_reply(const uint8_t *pt, size_t n) {
    char *wire = (char *)(uintptr_t)1;
    size_t wire_len = SIZE_MAX;
    CHECK(arcum_rpc_encode_get_reply(pt, n, &wire, &wire_len) == 0);
    CHECK(wire && wire_len == 7 + 2 * n);
    CHECK(memcmp(wire, "OK pt=", 6) == 0);
    CHECK(wire[wire_len - 1] == '\n' && wire[wire_len] == 0);
    CHECK(strlen(wire) == wire_len);
    if (n) {
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < n; i++) {
            CHECK(wire[6 + 2 * i] == hex[pt[i] >> 4]);
            CHECK(wire[7 + 2 * i] == hex[pt[i] & 15]);
        }
    }
    memset(wire, 0, wire_len + 1); /* production uses arcum_cleanse */
    free(wire);
    return 0;
}
int main(void) {
    CHECK(check_reply(NULL, 0) == 0);
    const uint8_t small[] = {0, 0xff, 1, 0x80, 0x42};
    CHECK(check_reply(small, sizeof small) == 0);
    uint8_t *max = malloc(ARCUM_MAX_PLAIN);
    CHECK(max != NULL);
    for (size_t i = 0; i < ARCUM_MAX_PLAIN; i++) max[i] = (uint8_t)i;
    CHECK(check_reply(max, 131068) == 0);
    CHECK(check_reply(max, ARCUM_MAX_PLAIN) == 0); /* lab compatible */
    char *wire = (char *)(uintptr_t)1;
    size_t len = SIZE_MAX;
    CHECK(arcum_rpc_encode_get_reply(max, ARCUM_MAX_PLAIN + 1u,
                                     &wire, &len) == -1);
    CHECK(wire == NULL && len == 0);
    CHECK(arcum_rpc_encode_get_reply(NULL, 1, &wire, &len) == -1);
    CHECK(wire == NULL && len == 0);
    CHECK(arcum_rpc_encode_get_reply(max, 1, NULL, &len) == -1);
    CHECK(arcum_rpc_encode_get_reply(max, 1, &wire, NULL) == -1);
    free(max);
    puts("PASS GET reply heap encoding: empty, bytes, max lab, single-frame and fail-closed bounds");
    return 0;
}
