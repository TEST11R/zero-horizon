/* Host-independent regression for the production local RPC policy. */
#include "arcum.h"
#include <stdio.h>
#include <string.h>

static int require(int expected, const char *profile, const char *command) {
    int got = arcum_rpc_command_allowed(profile, command);
    if (expected != got) {
        fprintf(stderr, "FAIL profile=%s command=%s expected=%d got=%d\n",
                profile ? profile : "NULL", command ? command : "NULL",
                expected, got);
        return 1;
    }
    return 0;
}

int main(void) {
    int failed = 0;
    const char *danger[] = {"GET", "PUT", "UNLOCK"};
    for (size_t i = 0; i < sizeof danger / sizeof danger[0]; i++) {
        failed |= require(0, "production", danger[i]);
        failed |= require(1, "lab", danger[i]);
    }
    const char *formerly_open[] = {"STATUS", "MEASURE", "SESSION", "ZERO", "UNSUPPORTED"};
    for (size_t i = 0; i < sizeof formerly_open / sizeof formerly_open[0]; i++) {
        failed |= require(0, "production", formerly_open[i]);
        failed |= require(1, "lab", formerly_open[i]);
    }
    failed |= require(0, "experimental", "GET");
    failed |= require(0, "", "UNLOCK");
    failed |= require(0, NULL, "GET");
    failed |= require(0, "production", NULL);
    if (arcum_production_owner_channel_ready()) {
        fprintf(stderr, "FAIL: production owner channel must fail closed until implemented\n");
        failed = 1;
    }
    puts(failed ? "FAIL rpc policy" : "PASS rpc policy");
    return failed ? 1 : 0;
}
