# ZH go-live Stage A — permanent historical SSDB and verified restore

AI work, NOT RELEASE, not independently reviewed by a human specialist.

ERA ARM64 Ubuntu 24.04 lab, 2026-12-30, 13:46 UTC.

## A1 — application backup

Confidential copy: `/var/backups/zero-horizon-golive-stageA-20261230-1819-6iMisXqH` (0700).
Verified 20,310 regular files, 27,105 entries, 81,012,964 logical bytes. Before/source-after/copy file inventories and hashes matched. Manifest SHA-256 `ad24d0ab8293360e5a7cf3a721415bd9452ff4707e1ad7ac3d9b3f4ca4b1f211`; inventory `63ffc1e4fa0f3e07d1a575242973bc9cacc591081806a54786a9af3ae0702429`. This is a stable file copy, not proof of independently witnessed Terminal source quiescence for Stage B.

## A2–A4 — fresh permanent store, scoped restart

The old zero/notes/sellxbuy native store was lost on Dec 28. Its deleted data path and running obsolete executable were confirmed; the prior records **were not recovered**. The new store begins empty, with the original supported profiles and separate app enrollments. No zero-horizon/Terminal database migration took place.

- Permanent executable `/var/lib/zero-ssdb/bin/ssdb`; SHA-256 `a6022f6aa1dec2b64c8fa2ba5ff75d61dceccf89d420fc0408cd5c33aded9ef4`, matching preserved executable and running binary.
- Permanent home/bin/state are writable by sentinelx and zbuild through scoped ACLs. Store root private 0700 sentinelx.
- Original provisioner SHA-256 `f2d0bfd40952b98fec8d8e5b04fb2c680a4eeba7a2a65c9e54a61d9ab25a001a`; actual provision log `89770a17a42f6e277747fab01cd2f83a23c995808618cf8c0fa6edb3ef696eb4` saved in A1 backup. Three independent enrollments and intended tables were created.
- Original systemd unit backup `zero-ssdb.service.original` SHA-256 `ff70caba8da3d9b755539590a83f22b548f2bac88d6572418f0cbf0c2e237930`.
- Permanent-paths drop-in SHA-256 `6aa510d7d6694d91fd7385f3236560f32dce700b23de71fc29f904d85ae7af0f`; binary pin file SHA-256 `e61e677638ee7d8570dec92129e6b8fec27dd134096a19f2be7c32141e75c83c`. WorkingDirectory=/var/lib/zero-ssdb; ReadWritePaths=/var/lib/zero-ssdb/state/store/ssdb; service serves the permanent deploy directory with the pinned executable. systemd-analyze verify passed.
- Only zero-ssdb was restarted in this explicitly authorized stage and paused for consistent backup. Current PID 3639809, success, active/running, NRestarts=0. zero-app remains inactive. All three Unix sockets accept connections.
- Pinned HTTPS checks before/after A4 and after isolated A6: 39443 / =200, 39444 / =200, 39445 / =200; actual User login 303 and signed-in Bridge 200; Admin login 303 and signed-in admin 200. Original panel PIDs 2291863, 2564611 and 2447281 remained present. Credentials were not printed. No other live service restart or final activation.

## A5 — guard

Exact tested source `7c1036fd7812555d3a235540ad21d88dbf273be4`, tree `6102f45bb5bfae2be18c27e5a88e6d0597d2b41f`, descendant of `f1b0a8a0a0244ea96723fa9b946241708b8df2b9`. Narrow path inspector now validates active service paths and permanent exclusions, refusing incomplete or ambiguous results. Specific known nonfilesystem arguments are recognized without broad path exclusions. Seven guard fixtures passed; actual five protected target paths refused; disjoint owned source/target accepted. Installed `/etc/systemd/system/STATE-PATHS.md`, SHA-256 `3e6a325d60a776ca06dd2656dc14dd082d9920859235c41f4227a3a85dbae0a6`. Build-only installer calls guard; the guard is point-in-time, not arbitrary shell interposition. No systemd reload was required for the document.

## A6 — consistent native backup and isolated restore: PASS

Consistent fresh-store backup `/var/backups/zero-ssdb-golive-stageA-20261230-1827-Bayn6Hfm`, confidential 0700. Actual no-client quiescent capture with only already-replaced zero-ssdb stopped, zero-app inactive; one failed initial capture hit stale socket inodes and restored service. Corrected copy excluded exactly three stopped runtime socket inodes (not live data deletion), and verified all 174 persistent files in source/copy, including deployment/enroll custody. Source manifest SHA-256 `d5247e56ca421794f422a2e8e5e7f2454877a84bb95d518a42f42777cbe33c83`; deployment manifest `6b7ce0a1253ea6a1e3192ad96d47c335c2de385675a2a73263a5461a43423160`; excluded-sockets metadata `f349742e67fe091b5eb9833a70a8aaf929c8be06e46844e8690e8a1e6b6843d1`.

Four isolated attempts used separate exact frozen copies. All native per-app backup/restore/reconnect commands succeeded, but three earlier authenticated comparison attempts were refused. The second failure exposed page limit 8 exceeding Notes' record cap 4. Singleton pages corrected that mismatch; the next refusal occurred at the second Notes table. The final probe respected the historical default five-wake/60s authorization window via genuine elapsed 61-second waits, including between native lifetimes, with no budget or policy changes. The failed attempts were quarantined, never re-served.

Final actual ERA isolated result:
- Rust 1.89 locked/offline optimized build and three pacing/page-limit regression tests passed (0 failed); four Python A6 tests and seven guard tests passed.
- Historical engine SHA-256 as above; probe SHA-256 `d4d1628165740d7ad20914f8b8c78c14232fa395e2dd6517d27afc8f0bc5555e`.
- Three native exports, restores and reconnects succeeded. Two independent isolated native lifetimes each completed actual authenticated projection readback and clean stop. Source and restored app identities, table IDs, schema revisions, generation, counts and content digests were compared. Six distinct authenticated app identities; 13 original and 13 restored tables, all 26 genuinely empty; restored app epoch 2. Results identical across restarts.
- Actual verifier exit 0; `verified.json` SHA-256 `e14ad38a0ea50bdbd70d0fd4d2b1a92f9f785635221e13066779c90ead8c7a8e`.
- Preserved three native exports, verified JSON, exact probe, logs/statuses (including earlier failures) in confidential `/var/backups/zero-ssdb-golive-stageA-20261230-1827-Bayn6Hfm/verified-native-restore-20261230`. 26 manifest entries verified; manifest SHA-256 `57f71301723452cccd3ebfa5cbf9c34d52364ddb899ffee24f62fb112042e87c`.
- Actual final live binary comparison, service state, sockets and pinned HTTPS checks passed. Scratch remains quarantined or in use for independent development; cleanup must preserve evidence and pass the guard.

**Stage A acceptance verified.** This proves restoration of the newly provisioned empty permanent historical store only, not recovery of old lost data or migration of real Terminal data. Stage B requires independently quiescent real origin, acknowledged generation, exact five native lanes and current independently signed witnesses. Stage C/D independent source work remains partial. No final candidate, lab signing or application activation; production ANP closed, R2D2 and Arcum Horizon production edge out of scope; no main branch touched.