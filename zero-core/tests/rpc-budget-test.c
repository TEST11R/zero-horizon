/* Portable boundary regression for authenticated single-frame text RPC.
 * No keys or KVM needed. Ensures caller receives explicit size rejection
 * instead of a silent socket failure for otherwise valid volume objects. */
#include "arcum.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define REQUIRE(x) do { if (!(x)) { \
    fprintf(stderr, "FAIL rpc frame budget at line %d\n", __LINE__); \
    return 1; \
} } while (0)

int main(void) {
    const size_t get_overhead = sizeof "OK pt=\n" - 1u;
    const size_t get_max = (ARCUM_CHANNEL_MAX_PLAIN - get_overhead) / 2u;
    REQUIRE(ARCUM_CHANNEL_MAX_PLAIN == 256u * 1024u);
    REQUIRE(ARCUM_MAX_PLAIN == 256u * 1024u);
    REQUIRE(get_max == 131068);
    REQUIRE(arcum_rpc_get_single_frame_fits(0));
    REQUIRE(arcum_rpc_get_single_frame_fits(1));
    REQUIRE(arcum_rpc_get_single_frame_fits(get_max - 1));
    REQUIRE(arcum_rpc_get_single_frame_fits(get_max));
    REQUIRE(!arcum_rpc_get_single_frame_fits(get_max + 1));
    REQUIRE(!arcum_rpc_get_single_frame_fits(ARCUM_MAX_PLAIN));
    REQUIRE(!arcum_rpc_get_single_frame_fits(SIZE_MAX));

    const size_t put_overhead = sizeof "PUT name=" - 1u +
                                sizeof " pt=" - 1u;
    const size_t put_max1 = (ARCUM_CHANNEL_MAX_PLAIN -
                             put_overhead - 1u) / 2u;
    const size_t put_max63 = (ARCUM_CHANNEL_MAX_PLAIN -
                              put_overhead - 63u) / 2u;
    REQUIRE(put_max1 == 131065);
    REQUIRE(put_max63 == 131034);
    REQUIRE(arcum_rpc_put_single_frame_fits(1, 0));
    REQUIRE(arcum_rpc_put_single_frame_fits(1, put_max1));
    REQUIRE(!arcum_rpc_put_single_frame_fits(1, put_max1 + 1));
    REQUIRE(arcum_rpc_put_single_frame_fits(63, put_max63));
    REQUIRE(!arcum_rpc_put_single_frame_fits(63, put_max63 + 1));
    REQUIRE(!arcum_rpc_put_single_frame_fits(0, 12));
    REQUIRE(!arcum_rpc_put_single_frame_fits(64, 12));
    REQUIRE(!arcum_rpc_put_single_frame_fits(SIZE_MAX, 12));
    REQUIRE(!arcum_rpc_put_single_frame_fits(1, ARCUM_MAX_PLAIN));
    REQUIRE(!arcum_rpc_put_single_frame_fits(1, SIZE_MAX));
    const char *error = arcum_rpc_get_oversize_error();
    REQUIRE(error != NULL);
    REQUIRE(strlen(error) == sizeof "ERR response-too-large\n" - 1u);
    REQUIRE(strcmp(error, "ERR response-too-large\n") == 0);
    REQUIRE(error[strlen(error) - 1] == '\n');
    puts("PASS authenticated GET/PUT single-frame text size budget boundaries");
    return 0;
}
