# CP116 — nonce-journal digest bounded-length guard

## Defect

The original validator read 64 hexadecimal bytes and only then checked byte
64 for NUL. A malformed caller string shorter than 64 bytes could cause reads
past its terminator before being rejected.

## Change

valid_hex() now calls bounded strnlen(hex, 65) and returns invalid unless the
measured length is exactly 64. Fixed-offset hexadecimal validation runs only
after that length proof.

## Qualification

The production test exercises both arcum_nonce_journal_seen() and
arcum_nonce_journal_commit() for NUL-terminated input lengths 0 through 66,
excluding the one valid 64-character case. Every malformed length is rejected;
existing lowercase, uppercase, malformed-character, replay, journal corruption,
symlink and permissions tests remain green. The focused test also runs under
AddressSanitizer and UndefinedBehaviorSanitizer.

## Boundary

This validates normal NUL-terminated caller strings. It cannot make an invalid
or inaccessible pointer safe to dereference; callers must still provide a
valid C string. No anti-rollback or host-root protection is implied.
