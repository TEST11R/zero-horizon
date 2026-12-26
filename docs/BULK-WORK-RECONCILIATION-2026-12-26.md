# Bulk Work Reconciliation — 2026-12-26

**Working branch:** `work/zh052-three-axis-mode`
**Base commit before this batch:** `9d4f5e2e8f45fc8ede60f35c24b165398e4c3075`
**Release state:** NOT RELEASE; no main merge, deployment, service restart or owner release sign-off in this batch.

## Completed in this batch

- Implemented an encrypted local full-runtime backup format (`.zhbak`) in the Zero Horizon Panel source.
- Added the local state set: durable snapshot/log/floor, runtime seed, app identity and metadata, work/module files, workspaces, local pairing state, Terminal V4 state and receipts, plus `zero-horizon.conf`.
- Excluded the local backup directory and panel login/TLS credentials from the archive; restore retains the destination host's panel/TLS credentials.
- Added authenticated encryption envelope handling, pre-decryption integrity verification, passphrase validation, private file permissions, backup name collision checks and directory fsync.
- Added encrypted single-slice identity backup/restore.
- Full and legacy restore, plus full and single-slice backup/restore, require the runtime to be stopped. Restore checks archive paths/types/size/member limits, preserves the backup directory and panel credentials, rolls back handled errors and reports that boot-local proofs must be revalidated.
- Updated the panel backup page and API to send a one-time passphrase and clear it from the page after the request.
- Added `docs/LOCAL-RUNTIME-RECOVERY-BUNDLE.md` with format, scope, exclusions and recovery caveats.

## Verification

Focused command:

```sh
python3 -m unittest integration.test_local_pair_panel -v
```

Result: **14 tests passed**. The test set includes complete local runtime backup/restore, durable state, app/work module data, workspace, Terminal V4 and pairing state, config restoration, credential exclusion, permission restoration, wrong-passphrase/tamper rejection before mutation, refusal while runtime is running, encrypted identity-slice restore, and legacy archive traversal rejection.

The first full CI attempt stopped before compilation because the login-shell default selected Cargo 1.88. The project check script requires Rust/Cargo 1.85. The expanded rerun passed with the installed pinned `1.85.0-aarch64-unknown-linux-gnu` toolchain and `CARGO_TARGET_DIR=/tmp/zero-horizon-bulk-ci-20261226-target`. It ran the complete Zero Workload and Mini Horizon format/strict-Clippy/all-target/all-feature test/release checks, client-template and SSDB restart guards, Python IPC, and all 18 Terminal installer/Panel/proxy-supervision integration tests. The full command exited 0. One recovered-client cross-process test remains intentionally ignored by its existing fixture contract; Python IPC emitted non-fatal ResourceWarnings.

The custom `.zhbak` AES-256-CTR + HMAC-SHA-256 envelope is not an independently reviewed cryptographic format. Do not mark it release-ready without a specialist review and interrupted-restore/power-loss tests.

## Live host observations (read-only)

- The live checkout was initially clean on `work/zh052-three-axis-mode` at the base commit above.
- Panel loopback HTTPS on port 39443 returned 200.
- Terminal V4 Admin on port 39445 returned 200. The Terminal V4 User proxy port 39444 was not listening, even though its internal backend on 127.0.0.1:18792 returned 200. Admin backend 127.0.0.1:18793 also returned 200.
- The installed Terminal TLS proxy executable differs from the repository's current proxy script, and its defaults still name 18790/18791. The active process is explicitly passed 18792/18793 by the systemd drop-in, so that stale default is not yet proven to cause the 39444 failure. The User listener thread/startup failure remains unresolved; the service was not restarted and no live executable was replaced.
- `zero-horizon.service`, `zero-horizon-panel.service`, `zero-horizon-terminal-v4.service` and `zero-ssdb.service` appeared active. `zero-ssdb.service` is described as the Arcum Zero encrypted SSDB engine; it is not proof of the separately canonical SSDB GRID service or its data being integrated.
- No Arcum Auth, Arcum AMF or canonical SSDB GRID systemd service was visible in the filtered systemd service inventory, and no matching canonical Auth/AMF/GRID TCP listener was observed.
- `/data` had approximately 1.4 GB free while `/` had approximately 24 GB free. Build output for the CI attempt was directed to `/tmp`. No project data or caches were deleted.
- The live Mini Horizon runtime was running during this batch. Consequently no real full backup or restore was performed; the full-bundle operation intentionally refuses to run against a live-mutating runtime.

## External acceptance gates still open

### ZH-051
- Signed-in browser E2E against the live Panel, Terminal User/Admin, PTY and File Manager, plus live signed workload receipt evidence.
- Browser connector access is currently blocked until the Gateway account accepts the updated Terms and Privacy Policy in its own session. Disposable local browser fixtures are not live authenticated E2E.
- Reconcile the missing Terminal User proxy listener and verify it with authenticated browser navigation and PTY/file operations.

### ZH-052
- Real two-node LAN pairing, key rotation and cross-node revocation/rejoin tests.
- A true full-platform restore including the external canonical SSDB service, Zero Core/Zero OS state, TPM anti-rollback and provider recovery. The new `.zhbak` file only covers the Zero Horizon local runtime data root.
- Interrupted restore, crash/power-loss cutpoint qualification and independent review of the custom encryption envelope.

### ZH-053
- Canonical SSDB GRID production service and durable-registry integration.
- Canonical Arcum Auth client/enrollment/authorization and Arcum Horizon control-plane integration.
- ANP/AMF production adapter: the pinned ANP release gate remains closed and the pinned AMF adapter still refuses workflow execution. Do not enable a fake transport or a parallel runtime.
- Live Zero OS 21C boot on supported hardware, native KVM/Firecracker/jailer qualification and TPM/provider anti-rollback testing.
- Independent kernel/LSM/BPF/Guardian security review, signed release packages, upgrade/rollback/backup acceptance and main-branch consolidation.

## Release rule

The batch only advances local source/test coverage. It does not change checkpoint acceptance for real browser, multi-node, external service, hardware, independent-review or release gates. Record those as open until their specific evidence exists.
