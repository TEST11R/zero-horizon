#include "owner_key_lease.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>

#define CHECK(x, m) do { \
    if (!(x)) { fprintf(stderr, "FAIL owner key lease: %s line=%d errno=%d\n", \
                        (m), __LINE__, errno); return 1; } \
} while (0)

int main(void) {
    struct arcum_owner_key_lease lease;
    arcum_owner_key_lease_init(&lease);

    CHECK(arcum_owner_key_lease_remaining_ms(&lease, 100) == -1,
          "initially inactive");
    CHECK(arcum_owner_key_lease_renew(&lease, 7, 100, 300000000) == 0,
          "first signed owner generation");
    CHECK(lease.generation == 7 && lease.active &&
          lease.expires_at_ns == 300000100,
          "deadline is monotonic and bounded");
    CHECK(arcum_owner_key_lease_remaining_ms(&lease, 298500100) == 2,
          "remaining milliseconds round up");
    CHECK(arcum_owner_key_lease_expire(&lease, 300000099) == 0,
          "not expired before deadline");
    CHECK(arcum_owner_key_lease_expire(&lease, 300000100) == 1,
          "expires exactly at deadline");
    CHECK(!lease.active && lease.generation == 7 &&
          lease.expires_at_ns == 0,
          "expiry clears active deadline but retains replay floor");

    errno = 0;
    CHECK(arcum_owner_key_lease_renew(&lease, 6, 400000000, 100) == -1 &&
          errno == ESTALE, "stale generation cannot renew");
    CHECK(arcum_owner_key_lease_renew(&lease, 7, 400000000, 100) == 0,
          "same generation may renew within its authenticated channel");
    CHECK(arcum_owner_key_lease_renew(&lease, 8, 400000050, 200) == 0,
          "new owner channel advances generation and renews");
    errno = 0;
    CHECK(arcum_owner_key_lease_revoke(&lease, 7) == -1 && errno == EPERM,
          "older channel cannot revoke a newer key lease");
    CHECK(arcum_owner_key_lease_revoke(&lease, 8) == 1,
          "current owner channel explicitly revokes");
    CHECK(arcum_owner_key_lease_revoke(&lease, 8) == 0,
          "repeated revoke is idempotent");
    CHECK(arcum_owner_key_lease_remaining_ms(&lease, 500000000) == -1,
          "revoked lease inactive");

    errno = 0;
    CHECK(arcum_owner_key_lease_renew(&lease, 9, UINT64_MAX - 1, 10) == -1 &&
          errno == EINVAL, "deadline overflow denied");
    errno = 0;
    CHECK(arcum_owner_key_lease_renew(&lease, 9, 1, 0) == -1 &&
          errno == EINVAL, "zero lifetime denied");

    puts("PASS owner key lease: monotonic expiry, generation-bound refresh/revoke, exact deadline and overflow denial");
    return 0;
}
