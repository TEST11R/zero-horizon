/* AppArmor readback is authoritative only for an exact profile name
 * with a literal enforce-mode suffix. No securityfs or root needed. */
#include "arcum.h"
#include <stdio.h>
#include <string.h>

#define EXPECT(label, profile, want) do { \
    const char *text = (label); \
    size_t n = text ? strlen(text) : 0; \
    int got = arcum_apparmor_label_enforcing(text, n, profile); \
    if (!!got != !!(want)) { \
        fprintf(stderr, "FAIL AppArmor label expected %d got %d, line=%d\n", \
                !!(want), !!got, __LINE__); \
        return 1; \
    } \
} while (0)

int main(void) {
    EXPECT("arcum-broker (enforce)", "arcum-broker", 1);
    EXPECT("arcum-broker (enforce)\n", "arcum-broker", 1);
    EXPECT("arcum-broker (enforce) \n", "arcum-broker", 1);
    EXPECT("arcum-broker\t(enforce)", "arcum-broker", 0);
    EXPECT("arcum-broker (complain)", "arcum-broker", 0);
    EXPECT("arcum-broker (unconfined)", "arcum-broker", 0);
    EXPECT("unconfined", "arcum-broker", 0);
    EXPECT("arcum-broker-backdoor (enforce)", "arcum-broker", 0);
    EXPECT("arcum-broker//helper (enforce)", "arcum-broker", 0);
    EXPECT("arcum-broker (enforce) and unconfined", "arcum-broker", 0);
    EXPECT("arcum-broker (enforce) (complain)", "arcum-broker", 0);
    EXPECT("arcum-broker (enforce-extra)", "arcum-broker", 0);
    static const char terminal[] = "arcum-broker (enforce)";
    static const char hidden[] = "arcum-broker (enforce)\0attack";
    if (!arcum_apparmor_label_enforcing(terminal, sizeof terminal,
                                       "arcum-broker")) {
        fputs("FAIL counted terminal NUL rejected\n", stderr);
        return 1;
    }
    if (arcum_apparmor_label_enforcing(hidden, sizeof hidden - 1,
                                      "arcum-broker") != 0) {
        fputs("FAIL hidden NUL with suffix accepted\n", stderr);
        return 1;
    }
    EXPECT("arcum-broker (enforce)", "arcum-broker-backdoor", 0);
    EXPECT("arcum-broker (enforce)", "arcum-broker (enforce)", 0);
    EXPECT("", "arcum-broker", 0);
    EXPECT(NULL, "arcum-broker", 0);
    EXPECT("arcum-broker (enforce)", NULL, 0);
    EXPECT("arcum-broker (enforce)", "", 0);
    puts("PASS exact AppArmor profile/enforce-mode readback (no prefix confusion)");
    return 0;
}
