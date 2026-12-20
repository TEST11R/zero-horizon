# V2-CP058 — SSDB recovery fixture rehydration

Date: 2026-12-20
Work branch: `work/ssdb-recovery-hardening`

## Results

The Mini Horizon V2 CI script completed successfully on this worktree:

- Rust unit and integration suites passed.
- Formatting, strict Clippy and optimized locked/offline release build passed.
- The separate process-client test remains intentionally ignored by the general CI script and has its own recovery-process runner.

The SSDB recovery adapter was also exercised against a hash-verified disposable source fixture:

- `check-ssdb-storage.sh`: 23 tests passed across backup, generation-write, receipts, restore and V2 storage recovery.
- `check-ssdb-installed-readback.sh`: all four selected tests passed, including native task-journal start/terminal binding, reopen and replay suppression.
- The file-backed test uses disposable temporary storage and does not start or mutate the canonical installed service.

## Why the compatibility overlay exists

The historical `ssdb-storage-8cf908c.blobs` manifest contains 68 Git blob pins. The available `ssdb-grid-canonical` object database contains 66 of those blobs exactly. Two package metadata blobs (`libssdb/Cargo.toml` and `libssdb/README.md`) are no longer present in the available object database.

Rather than silently weakening the original manifest, this work adds a separately named manifest:

`ci/fixtures/ssdb-storage-8cf908c-c793691-metadata-overlay.blobs`

It pins all 68 copied files. The 66 available historic blobs retain their original 8cf908c hashes; only the two package metadata entries use the locally available c793691 source hashes. The test source-copy utility verifies every line before compiling.

Use it explicitly:

```sh
export SSDB_STORAGE_SOURCE_PINS="$PWD/ci/fixtures/ssdb-storage-8cf908c-c793691-metadata-overlay.blobs"
sh ci/check-ssdb-storage.sh /data/gpt-zero/ssdb-grid-canonical --fetch
sh ci/check-ssdb-installed-readback.sh /data/gpt-zero/ssdb-grid-canonical
```

The default remains the original exact historical manifest. The overlay is a test-fixture compatibility device, not a replacement canonical SSDB revision or a production service qualification.

## Remaining SSDB gate

ZH-008 / V2-010 remain blocked. These tests do not prove the canonical installed SSDB service has trusted publisher custody, managed restart/restore, host/provider-resistant anti-rollback or fresh authenticated V2 reconnect. The independent canonical witness policy and installed-service owner integration still require review and designated-host verification. No canonical SSDB data or service was changed.
