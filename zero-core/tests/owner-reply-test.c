/* Portable negative regression for production owner response parsing.
 * No KVM, BPF, AppArmor, crypto library or host-root privileges needed. */
#include "arcum.h"
#include <stdio.h>
#include <string.h>

#define CHECK(x, what) do { if (!(x)) { \
    fprintf(stderr, "FAIL owner reply: %s line=%d\n", what, __LINE__); \
    return 1; \
} } while (0)

int main(void) {
    char expected[65], other[65], pub[65], output[65];
    char wire[256], changed[256];
    memset(expected, 'a', 64); expected[64] = 0;
    memset(other, 'c', 64); other[64] = 0;
    memset(pub, 'b', 64); pub[64] = 0;
    int n = snprintf(wire, sizeof wire,
                     "OK pub=%s measurement=%s\n", pub, expected);
    CHECK(n > 0 && (size_t)n < sizeof wire, "build canonical SESSION");
    const size_t len = (size_t)n;

    CHECK(arcum_owner_parse_session_reply((const uint8_t *)wire, len,
                                          expected, output) == 0 &&
          strcmp(output, pub) == 0, "canonical SESSION");
    memset(output, 'z', sizeof output);
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)wire, len,
                                          other, output) == -2 && output[0] == 0,
          "different expected measurement never returns session public key");
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)wire, len - 1,
                                          expected, output) == -1,
          "missing final LF");
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)wire, len + 1,
                                          expected, output) == -1,
          "extra bytes beyond LF");
    CHECK(arcum_owner_parse_session_reply(NULL, len, expected, output) == -1,
          "null reply");
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)wire, len,
                                          NULL, output) == -1,
          "null expected measurement");
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)wire, len,
                                          expected, NULL) == -1,
          "null output");
    memcpy(changed, wire, len);
    changed[0] = 'X';
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)changed, len,
                                          expected, output) == -1,
          "unexpected response code");
    memcpy(changed, wire, len);
    changed[7] = 'B';
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)changed, len,
                                          expected, output) == -1,
          "uppercase session key forbidden");
    memcpy(changed, wire, len);
    changed[7] = 0;
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)changed, len,
                                          expected, output) == -1,
          "embedded NUL in key forbidden");
    memcpy(changed, wire, len);
    changed[71] = '_';
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)changed, len,
                                          expected, output) == -1,
          "incorrect separator rejected");
    memcpy(changed, wire, len);
    changed[len - 2] = 'A';
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)changed, len,
                                          expected, output) == -1,
          "uppercase measurement rejected");
    memcpy(changed, wire, len);
    changed[len - 1] = '\r';
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)changed, len,
                                          expected, output) == -1,
          "CRLF variation rejected");
    char invalid_expected[65];
    memcpy(invalid_expected, expected, sizeof invalid_expected);
    invalid_expected[0] = 'Z';
    CHECK(arcum_owner_parse_session_reply((const uint8_t *)wire, len,
                                          invalid_expected, output) == -1,
          "noncanonical expected measurement rejected");

    static const uint8_t unlock_ok[] = "OK state=KEY_HELD\n";
    CHECK(arcum_owner_unlock_reply_success(unlock_ok, sizeof unlock_ok - 1),
          "exact authenticated unlock accepted");
    CHECK(!arcum_owner_unlock_reply_success(NULL, sizeof unlock_ok - 1),
          "null unlock reply");
    CHECK(!arcum_owner_unlock_reply_success(unlock_ok, 2),
          "bare OK is not unlock success");
    CHECK(!arcum_owner_unlock_reply_success((const uint8_t *)"OKAY", 4),
          "OKAY is not unlock success");
    CHECK(!arcum_owner_unlock_reply_success((const uint8_t *)"OK unlocked\n", 12),
          "alternate status rejected");
    CHECK(!arcum_owner_unlock_reply_success(unlock_ok, sizeof unlock_ok),
          "trailing NUL rejected");
    CHECK(!arcum_owner_unlock_reply_success(unlock_ok, sizeof unlock_ok - 2),
          "truncated unlock reply rejected");
    static const uint8_t null_extension[] = "OK state=KEY_HELD\n\0extra";
    CHECK(!arcum_owner_unlock_reply_success(null_extension,
                                             sizeof null_extension - 1),
          "embedded NUL extension rejected");
    puts("PASS strict owner SESSION and UNLOCK reply parsing: canonical only");
    return 0;
}
