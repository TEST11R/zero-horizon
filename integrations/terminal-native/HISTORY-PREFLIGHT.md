# Ordinary history preflight

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Use a quiescent, authorized disposable source replica and a separately witnessed native destination. The source connection must already bind its exact data directory. Do not edit embedded paths or epoch references to obtain a match. Never copy an active rack for this check.

Run the native arcum-zh-host with ZH_T4_STORE_MODE=native-preflight. Supply the existing private ZH_T4_NATIVE_RECOVERY_CONFIG and independently approved ZH_T4_NATIVE_RECOVERY_SHA256 covering the entire plan. In the zh-terminal-native-recovery-v1 plan add a migration object with these fields.

* source — absolute private replica root
* issued and expires — UTC Unix seconds with a maximum 900-second window
* tables — one entry per witnessed ordinary table across ship, admin, commercial and radio, at most 32 total. Each entry has lane, table, connection and data. The latter two are SHA-256 byte arrays of the exact lane connection and tables/<name>.json bytes. Obtain the pins independently from the approved replica inventory.

Require successful exit AND a zh-terminal-migration-report-v1 JSON record with ordinary.all_exact true and the expected plan_sha256. A successful legacy preflight without the record proves nothing about migration. The digest records operator provenance only. It does not verify an owner signature or authorize activation.

Reject missing evidence or expiry. Check coverage, file custody, current schema and native read grants before requesting a fresh approved plan. For comparison refusals inspect the approved history and references offline. Old epochs require a separately authorized canonical restore contract. Never rewrite identities or versions. An empty visible projection does not prove absence of historical writes. No report authorizes insertion, remapping, Vault access or serving.

The ignored native_recovery tests replica_report and replica_host_report require an isolated synthetic engine fixture with ARCUM_SSDB_BIN and ARCUM_SSDB_SHA256. The host case additionally requires ARCUM_NATIVE_HOST_BIN and ARCUM_NATIVE_HOST_SHA256. Run each test by exact name with --ignored --exact.
