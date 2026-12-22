# CP116 evidence — nonce journal digest bounded-length guard

- **Date:** 2026-12-22
- **Status:** VALIDATED; normal test and ASan+UBSan test passed.
- **Change:** exact 64-character length is proven with bounded strnlen(hex, 65) before any fixed-offset indexing.
- **Matrix:** both lookup and commit are tested against every NUL-terminated length 0..66 except 64; all malformed lengths are refused.
- **Regression:** valid lowercase digest, uppercase rejection, malformed characters, replay detection, journal corruption, symlink/hardlink and private-mode tests remain green.
- **Verdict:** PASS for the C-string length boundary.
- **Boundary:** no guarantee for invalid/non-terminated pointers, physical power-loss or host/provider anti-rollback.

See repeated-test.log, sanitizer.log, source-sha256.txt and SHA256SUMS.
