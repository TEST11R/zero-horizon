# Historical native SSDB seeded recovery qualification (2026-12-29)

AI work, NOT RELEASE, not independently reviewed by a human specialist.

This is a synthetic ERA ARM64 laboratory rehearsal of the exact copied
historical ordinary SSDB executable; it is **not** an installed/live state
backup or a qualified live activation, and it does not establish Vault recovery
or authorization to restart any service.

## Exact tested inputs and reproducibility

- Base commit: `7f01534e7404f30ba100bcbc1f8cde50bf236909`; base tree:
  `fc0f59b1c91dba01431171830cd86ec44b114f69`.
- Historical executable SHA-256:
  `a6022f6aa1dec2b64c8fa2ba5ff75d61dceccf89d420fc0408cd5c33aded9ef4`.
  The original historical backup executable was read-only copied into a new
  private fixture. No live service or historical original was executed or
  modified.
- Existing parent locked dependencies: canonical direct libssdb revision
  `2e42809b6bc81d92618fc3add7f74e2e6f01724f`; AMF storage revision
  `438372e5575727fbe212f33ef7aef908ac63fab4`. No Cargo manifest/lock changes.
- Optimized canary: Rust 1.89.0 ARM64, `cargo build --release --locked --offline
  --manifest-path integrations/amf-upstream/Cargo.toml --example
  historical_recovery_probe`, exit 0. Exact resulting binary SHA-256:
  `f3aa0169450a3086910d2d5a984de1c6efcd2410d2a5fd709b29479b8cefb3d3`.
- Strict example Clippy: same manifest/target flags with `cargo clippy`
  and `-- -D warnings`; exit 0.
- Python native process harness:
  `python3 -IB scripts/lab/test-historical-seeded-restore.py --fixture-root <fresh-owned-private-dir> --probe <private-exact-canary> --probe-sha256 <exact-canary-sha256>`.
  The fixture root must be fresh, owner-private, contain the exact copied
  historical binary named `ssdb`, and contain the private canary. It never
  takes a source database path. The successful recorded run exited 0.

The initial historical client's AMF new-row compare-and-put failed with a
Conflict under default enrollment's row range 1..1,000,000. Inspection of the
pinned AMF source showed it chooses random u64 IDs for new rows; no actual
historical engine denial cause was logged. The successful fixture seeds fixed
native rows 1 and 2 within the original range and uses the genuine AMF client
for existing-row compare-and-put and independent application value reads.
Only the new synthetic fixture has an explicitly configured request-count
budget and record budget; no installed authority was modified.

## Observed outcomes

One native end-to-end synthetic test passed across four confirmed native
process lifetimes, including a forced SIGKILL of its own disposable process
and real restart. There were nine actual authenticated canary invocations,
three ordinary successful clean stops, and six distinct refusal classes in
the canary/CLI plus separate duplicate reconnect refusal.
 
- Native app seed produced two real durable rows, table 2, schema revision 2,
  generation 5, row IDs 1 and 2, versions 3 and 5. Data included mixed binary
  bytes including NUL and 255. Authenticated projection/read and independent
  AMF read confirmed exact values.
- Native backup exit 0, 2,502 bytes, SHA-256
  `8cf4adb1ca2d109ea6862a69a289684e823c3b4fef1dbb3e3340f82fd126feb5`.
  The actual backup remained byte-identical after restore and failed stale
  restore.
- Clean restart preserved source epoch 1 and both exact records.
- After backup, the lab resource authority was tightened from 64 to 16
  records. Restore to absent slot and separate reconnect to a new application
  succeeded. Source policy epoch advanced from 12 to 29; its original signed
  descriptor was refused. Recovered app epoch was 2, with the **current**
  record limit 16, not the old backup-time limit 64. Generation, table, schema,
  row IDs, versions and bytes matched the backup-time source exactly.
- Duplicate reconnect, duplicate application create, stale native row
  version, stale recovery epoch and stale policy epoch were refused by their
  real interfaces. Recovered data stayed identical after the refusals and
  actual SIGKILL/restart. A source mutation after backup advanced generation
  5→6 and row version 5→6; previously observed native generation 5 was refused.
  Recovered app remained at generation 5 and exact old data. Native restore
  of the old backup against the advanced source exited 1. That refused
  attempt left a partial restore slot; never reconnect it.
- This is a concrete boundary: an old backup is not a rollback for new
  accepted writes. It also does not prove a cryptographic byte-for-byte replay
  test (the ordinary client creates new request proofs), actual revoked
  Terminal credentials, current UI/File Preview policy, active live Vault
  authority or actual live SSDB recovery. No security control was changed.

## Evidence custody

Exact build and test transcripts in [evidence](evidence/) are from ERA:

| Artifact | SHA-256 |
|---|---|
| Native optimized build transcript | `88f919fd4e457a5b289b4005463b245289183e246d2cdafd35d32c0ec1d2826a` |
| Strict Clippy transcript | `641e1f1fc119ff6f343b8546b67934066c6ae17f8567e65b7816504cc88fa05d` |
| Native test transcript | `f7a0e64afbf6159067c11d2a7d312368e8f9a66b5a5817bce4d0aef52cd7a3ba` |
| Rust source | `fa380519bc9a6ebb2f5ab6ab3e4367ef7943a2047194969718b8db73b6d8af3d` |
| Python source | `33fdbfd7e1f45d928b2fa04e209de8c0d339992dbb3ea9797a5656b2e7ebf1e2` |

The owner-private ERA evidence directory preserves exact binary, canary,
synthetic encrypted native backup (not its keys), all logs/statuses and
qualification metadata. Its 14-file SHA256SUMS verification passed; the
manifest SHA-256 is
`55067b861c8ecbbb3e72ca295fea52050005fa874822fc5464378e3c7c90745e`.
The fixture's disposable target/cache and scratch are not release artifacts.

No exact release signature, real application-data backup, approved live
migration, live execution or restarted live service is inferred from this
historical ordinary-path proof. Production ANP remains closed and R2D2 is out
of scope.
