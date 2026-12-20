#include "owner_key_lease.h"

#include <errno.h>
#include <limits.h>
#include <string.h>

void arcum_owner_key_lease_init(struct arcum_owner_key_lease *lease) {
    if (lease) memset(lease, 0, sizeof *lease);
}

int arcum_owner_key_lease_renew(struct arcum_owner_key_lease *lease,
                                uint64_t generation,
                                uint64_t now_ns,
                                uint64_t ttl_ns) {
    if (!lease || generation == 0 || now_ns == 0 || ttl_ns == 0 ||
        UINT64_MAX - now_ns < ttl_ns) {
        errno = EINVAL;
        return -1;
    }
    if (generation < lease->generation) {
        errno = ESTALE;
        return -1;
    }
    lease->generation = generation;
    lease->expires_at_ns = now_ns + ttl_ns;
    lease->active = 1;
    return 0;
}

int arcum_owner_key_lease_expire(struct arcum_owner_key_lease *lease,
                                 uint64_t now_ns) {
    if (!lease || now_ns == 0) {
        errno = EINVAL;
        return -1;
    }
    if (!lease->active) return 0;
    if (lease->expires_at_ns == 0) {
        errno = EBADMSG;
        return -1;
    }
    if (now_ns < lease->expires_at_ns) return 0;
    lease->active = 0;
    lease->expires_at_ns = 0;
    return 1;
}

int arcum_owner_key_lease_revoke(struct arcum_owner_key_lease *lease,
                                 uint64_t generation) {
    if (!lease || generation == 0) {
        errno = EINVAL;
        return -1;
    }
    if (!lease->active) return 0;
    if (lease->generation != generation) {
        errno = EPERM;
        return -1;
    }
    lease->active = 0;
    lease->expires_at_ns = 0;
    return 1;
}

int arcum_owner_key_lease_remaining_ms(
    const struct arcum_owner_key_lease *lease, uint64_t now_ns) {
    if (!lease || now_ns == 0) {
        errno = EINVAL;
        return -2;
    }
    if (!lease->active) return -1;
    if (lease->expires_at_ns == 0) {
        errno = EBADMSG;
        return -2;
    }
    if (now_ns >= lease->expires_at_ns) return 0;
    uint64_t remaining = lease->expires_at_ns - now_ns;
    uint64_t ms = remaining / UINT64_C(1000000);
    if (remaining % UINT64_C(1000000)) ms++;
    if (ms > (uint64_t)INT32_MAX) return INT32_MAX;
    return (int)ms;
}
