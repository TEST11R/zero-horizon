/* Arcum Zero local RPC capability gate.
 * Root on the host is an adversary; filesystem ownership and AF_UNIX
 * credentials cannot authenticate that root as the owner.
 *
 * Production must not process plaintext GET/PUT or a key-releasing UNLOCK
 * until an independently authenticated, pinned-key owner channel exists.
 * Lab retains the v1 interface for regression and backwards compatibility.
 */
#include "arcum.h"
#include <string.h>

int arcum_rpc_command_allowed(const char *profile, const char *command) {
    if (!profile || !command) return 0;
    if (strcmp(profile, "lab") == 0) return 1;
    if (strcmp(profile, "production") != 0) return 0;
    if (strcmp(command, "GET") == 0 || strcmp(command, "PUT") == 0 ||
        strcmp(command, "UNLOCK") == 0) return 0;
    return 1;
}

/* No authenticated software-owned broker identity or encrypted owner
 * channel is implemented yet. A production arm must therefore fail.
 * Replace only after an end-to-end authenticated, anti-replay channel
 * has its own adversarial tests. */
int arcum_production_owner_channel_ready(void) {
    return 0;
}
