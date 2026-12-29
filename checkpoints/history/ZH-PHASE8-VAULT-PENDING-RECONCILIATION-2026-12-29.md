# Phase 8 canonical Vault pending reservation and witnessed reconciliation — 2026-12-29

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The actual canonical authority/reception workspace on ERA ARM64 qualified two additional non-authorizing changes in TEST11R/ssdb-grid:

- `8c8183987ddc019dd615f39cc6286af6e39bad27` (tree `4cf3158fec2ba495c0417fe74a69a76516271086`): a versioned pending reservation and stable nonce marker recorded together through the existing canonical Rack transaction, distinct RECORDER audit commitment, validated record and marker on read, and refusal of migration where replay custody is not transferable. Native test reopens the ledger, denies before independent witness advance, rejects replay even after fresh head approval, and verifies migration refusal. No production constructor, permit or release.
- `8dee0e8be4c5b20a8dce9b3a4d4c14d240cfb62e` (tree `f341973a4e59da6010fbde888192e0a57af86a3a`): exact independently signed predecessor/successor reconciliation, record commitment and marker, rejecting absent witness and crossed frame. Canonical full test and genuine extended restart regression passed. Reconciliation is read-only with no effect, permission to retry, or production constructor. The subsequent operation binding/crossed-valid-operation hardening is separate and still being qualified at time of this record.

All actual tests used the exact authorized reconstructed canonical workspace and verified changed remote blob hashes, not standalone harnesses. No external DROID credential release or real human enrollment was established.

| Actual evidence | Pending 8c81839 | Reconciliation 8dee0e8 |
|---|---|---|
| Full test result | 242 passed, 0 failed, 22 ignored | 243 passed, 0 failed, 22 ignored |
| Native restart | 1 passed, 0 failed | 1 passed, 0 failed |
| Strict all-target Clippy | PASS | PASS |
| Optimized reception binary | PASS | PASS |
| Native log SHA-256 | `f55c8566a2f3a2cda0863192f184e954bd70291169f11b87a3ddc194b802b6b4` | `e0075aec3c0d7ea1c793112af96bd41e58921b2f93822ddff80aff6677a97fff` |
| Full tests SHA-256 | `c29340dcf08d43b4ddbb14e3d41d90256a109238cebad05052bf3794b88dd8dc` | `74854643a61e8b9a085c52e7c9919312285a8aa4c8899551d26bde71884ac6d0` |
| Clippy SHA-256 | `44db14c19c71b45b810b1c2b1597237e53b952468d76c5224bdd74d86b4fbdfe` | `b65d97c967cb13bb2fd061b2f5b86011ef366acea387375a92a9808f93395384` |
| Build SHA-256 | `492d976d701e9ba9cbd8c425b6ef14c61f29b1120083837cfc463b4c8d11c351` | `1ff8bbcb4151dc887e69b78a29bc241d5062cba4757aa5f4639926ae712a8181` |
| Engine SHA-256 | `2627d478ebdbf05a6530e12e3a442d9ec3842b3148b87055f2aafd1aa4dd150e` | `2627d478ebdbf05a6530e12e3a442d9ec3842b3148b87055f2aafd1aa4dd150e` |

Evidence retained in `/var/tmp/zh-vault-native-pending.XKHT45RW/` and `/var/tmp/zh-vault-reconciliation.w56pomoX/`. Equal optimized engine bytes do not imply production custody: the tested new write/reconciliation paths remain uncallable through a production constructor. Existing native package, current full-scale test and live services are unchanged. Independent current human custody, bounded isolated DROID use, reseal/closure, consistent live origin backup and signing/activation remain unresolved.
