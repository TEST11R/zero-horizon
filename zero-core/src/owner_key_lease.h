#ifndef ARCUM_OWNER_KEY_LEASE_H
#define ARCUM_OWNER_KEY_LEASE_H

#include <stdint.h>

#define ARCUM_OWNER_KEY_LEASE_DEFAULT_TTL_NS UINT64_C(300000000000)

struct arcum_owner_key_lease {
    uint64_t generation;
    uint64_t expires_at_ns;
    uint8_t active;
};

void arcum_owner_key_lease_init(struct arcum_owner_key_lease *lease);

/* Renew on a verified owner-authenticated channel. A new channel may advance
 * the generation; multiple commands on the same channel may refresh it. */
int arcum_owner_key_lease_renew(struct arcum_owner_key_lease *lease,
                                uint64_t generation,
                                uint64_t now_ns,
                                uint64_t ttl_ns);

/* Returns 1 exactly when an active lease expires, 0 when still live/inactive,
 * and -1 for invalid arguments. Generation history is retained after expiry. */
int arcum_owner_key_lease_expire(struct arcum_owner_key_lease *lease,
                                 uint64_t now_ns);

/* Immediate explicit revocation. Repeating revoke while inactive is safe. */
int arcum_owner_key_lease_revoke(struct arcum_owner_key_lease *lease,
                                 uint64_t generation);

/* -1 means inactive; otherwise return remaining whole milliseconds rounded up. */
int arcum_owner_key_lease_remaining_ms(
    const struct arcum_owner_key_lease *lease, uint64_t now_ns);

#endif
