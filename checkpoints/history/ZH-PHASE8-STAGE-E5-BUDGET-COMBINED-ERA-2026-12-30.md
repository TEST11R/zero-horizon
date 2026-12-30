# Phase 8 E5 — combined isolated Auth budget qualification

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Exact source 3d1a307b13ee71ef402612bd443bbd043d97fce1, tree e0be6ce231f21ba6d6fc6d7c506913deea7a865c; both independent work-branch histories
preserved, actual Git merge-tree matched the published tree. The integrated
go-live branch has not been changed. No final candidate or activation.

## Exact dependency and compiler custody
Arcum Auth 3e6a50db93b90d0cf4be65fd185073a313152e52 was recovered from reviewed
Git blobs for fourteen mismatched cached core source files, matching the
pre-existing vendor checksum manifest. The exact original Auth workspace
Cargo.lock (blob 0d20994d3402370a17a13f51989fad495a7c165e, SHA-256
a3b3bdc1ce3331a1346362d84195e6eaf289220b1732aa150fd97682ebaa1d9c) was restored
to the required private compile-time include path. Other dependency pins and
the real project lock remained unchanged. No shared vendor was modified.
Private official Rust 1.95.0 (59807616e1fa2540724bfbac14d7976d7e4a3860)
built the exact source; no global toolchain change or unstable feature.
Previous compile failures (missing cache, source checksum mismatch, Rust1.89
if-let guard, missing vendored workspace lock) are preserved, not hidden.

## Actual results on this combined source
| Check | Result |
|---|---|
| Python toolchain selection/negative cases | 7 passed, 0 failed |
| Native CPU budget gap | 1 passed, 0 failed, 3 filtered, 27.03 s |
| Native logout budget gap | 1 passed, 0 failed, 3 filtered, 30.76 s |
| Shell syntax | passed |

Each native scenario uses its own fresh native Auth/AMF RACK over existing
Unix-socket fixture paths; exact logical member wake-budget refusal, no
policy changes or fake clock. CPU is withheld, no model effect-policy entry,
no result and replay refused. Logout closes the exact local session, rejects
wrong browser/current Gateway access while canonical issuer revocation is
explicitly unconfirmed. This is **not** proof of remote issuer revocation,
physical SSDB exhaustion, or external live HTTP/logout after activation.
The initial logout setup failure required the existing synthetic independent
publisher-trust flag; the actual corrected run passed before consolidation,
then both combined runs passed with the explicit selector guard.

Combined seven-file evidence manifest:
a5ca4a60c71992b0fb13018ac17010a41e3c83056a8e6ce2268253a4affd8118.
Actual optimized test binary SHA-256:
5e3018cc3e9a07285c9e269d60dc10e57f1681dc968f119e768b88e6caf9a261.
Prior actual 15-file budget/compile evidence manifest:
08f41945b83f453579270e4e878d9660305fa332f42304c8a3aee3e29161f809.
Prior seven-file dependency-recovery evidence manifest:
723d72a3bff8593c16bf52f62ea1504e5a35a12823fb86c49de43ae106eaebec.

Stage B independently signed actual source/adoption, Stage C active Vault,
Stage D independent issuer and Chromium acceptance, and final signed
candidate/activation remain gated. No production ANP, R2D2 or live mutation.
