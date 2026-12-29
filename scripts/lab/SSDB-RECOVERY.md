# ERA SSDB recovery evidence

AI work, NOT RELEASE, not independently reviewed by a human specialist.

No native backup of the live instance has been identified. The online application
tar, recovered executable and Mini Horizon durable snapshot cannot replace it.
No live recovery, engine restart or activation is authorized by this check.

## Offline intake

Use a private offline lab directory owned by the checking user (0700).
The three inputs must be single-link regular files (0600 or 0500).
Use the exact recovered executable as `ssdb`, the independently supplied
native application backup as `native.backup`, and a separately approved
`provenance.json`. No private keys belong here. The tool executes no engine.

The evidence is canonical ASCII JSON, sorted keys, no whitespace or newline.
Required fields are `format` (the intake label `ssdb-native-backup-v1`),
`engine_sha256`, `origin_sha256` (digest of an independently maintained source
identity record), `application`, `generation`, `source_epoch`, `backup_sha256`
and `size` in bytes. The last two counters and size are positive integers.
Supply the pinned evidence hash and current origin, generation and epoch from
trusted custody independent of the backup. Never derive trust from files
delivered beside an unknown backup. An older genuine manifest is insufficient.

    python3 -I /trusted/scripts/lab/ssdb-evidence.py \
      --evidence-sha256 "$APPROVED_DIGEST" --origin-sha256 "$ORIGIN" \
      --application "$APP" --generation "$CURRENT_GENERATION" --source-epoch "$EPOCH"

It always exits nonzero. REFUSED means input checks failed. BLOCKED means only
the external evidence matches. No native format parsing or generation readback
is inferred. The 64 MiB input bound is specific to this lab intake tool.

## Native rehearsal boundary

Use only an independently provisioned disposable origin with matching native
custody, no live paths or private owner keys. The recovered CLI accepts
`backup DIR NAME FILE`, `restore DIR NAME FILE DEST`, then
`reconnect DIR RESTORE NAME`. DEST is a new lowercase restore label within
the engine, not a filesystem path. Require the destination and new application
to be absent. Do not accept inputs from a shared writable directory. Before any
future restore, reverify the exact private bytes against independently pinned
evidence. Never restore against the live engine. On failure quarantine the
whole disposable copy. A failed restore can leave a slot behind. Never
reconnect, reuse or interpret the slot's presence as success.

An authorized qualification still requires a known nonempty source, native
backup, a separate restored application, two native engine starts with clean
shutdown between them, and authenticated comparisons of exact expected
records, generations, epoch transition and current revocation/replay floors
on both starts. The prepared Rust canary uses only synthetic lab names and
the existing AMF SSDB client. Its generation marker is application data,
not an independent native freshness witness. It was compiled, not run.
Never use it on a live engine. Do not treat a new engine as the old origin.

## Evidence for 91e7818d on ERA ARM64

- Engine SHA-256 `a6022f6aa1dec2b64c8fa2ba5ff75d61dceccf89d420fc0408cd5c33aded9ef4`.
- Synthetic lab application with probe schema, no seeded records. Native
  backup (1193 bytes), restore to a fresh label and reconnect to a distinct
  application succeeded. Existing application name refused. Observed epoch
  metadata changed from 1 to 2. No claim of live generation recovery.
- Missing and one-byte-corrupt backups returned exit 1 and both left partial
  restore directories. Original synthetic backup digest unchanged.
- `python3 -I test-ssdb-evidence.py /private/ssdb /private/synthetic-backup`
  passed 14 cases using synthetic provenance and the native sample. No
  original data or credentials are embedded.
- Fleet blocked combined synthetic provisioning before execution. The seeded
  record and restart gate remains open. No live native snapshot was located.
