# Bulk Work Reconciliation — 2026-12-26

**Working branch:** `work/zh052-three-axis-mode`
**Base commit before this batch:** `9d4f5e2e8f45fc8ede60f35c24b165398e4c3075`
**Release state:** NOT RELEASE; the ZH-T076 Terminal V4 TLS proxy correction was deployed with a dated rollback copy and only its owning systemd service was restarted. No Zero Horizon runtime restart, main merge or owner release sign-off.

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

The first full CI attempt stopped before compilation because the login-shell default selected Cargo 1.88. The project check script requires Rust/Cargo 1.85. The expanded rerun passed with the installed pinned `1.85.0-aarch64-unknown-linux-gnu` toolchain and `CARGO_TARGET_DIR=/tmp/zero-horizon-bulk-ci-20261226-target`. It ran the complete Zero Workload and Mini Horizon format/strict-Clippy/all-target/all-feature test/release checks, client-template and SSDB restart guards, Python IPC, and all 19 Terminal installer/Panel/proxy-supervision integration tests. The full command exited 0. One recovered-client cross-process test remains intentionally ignored by its existing fixture contract; Python IPC emitted non-fatal ResourceWarnings.

The custom `.zhbak` AES-256-CTR + HMAC-SHA-256 envelope is not an independently reviewed cryptographic format. Do not mark it release-ready without a specialist review and interrupted-restore/power-loss tests.

## Live host observations (read-only)

- The live checkout was initially clean on `work/zh052-three-axis-mode` at the base commit above.
- Panel loopback HTTPS on port 39443 returned 200.
- ZH-T076 diagnosed the User listener crash: an abortive/reset client during TLS negotiation raised OSError ENOTCONN/ECONNRESET outside the installed proxy's ssl.SSLError-only handler. The repository proxy now catches SSL/TLS and socket OSErrors per connection, closes only the failed client and continues accepting. The two-listener supervisor still exits the whole proxy if a listener actually dies.
- The corrected proxy was deployed atomically to `/usr/local/bin/zero-horizon-tls-proxy`; previous SHA-256 `6ee02330605e6e03dd956abec09a93a3c746ccc7f1f9f8c61197f4c19b203567`; deployed SHA-256 `f51d23c719e873c9be7e3519081c421e0cc2224913eb964d2a069061ae8e9001`; rollback copy `/usr/local/bin/zero-horizon-tls-proxy.bak.20261226-014336`. Persisted binds and host process ownership of 18792/18793 were checked before deployment. Only `zero-horizon-terminal-v4.service` was restarted; it returned active with `NRestarts=0`.
- `zero-horizon.service`, `zero-horizon-panel.service`, `zero-horizon-terminal-v4.service` and `zero-ssdb.service` appeared active. `zero-ssdb.service` is described as the Arcum Zero encrypted SSDB engine; it is not proof of the separately canonical SSDB GRID service or its data being integrated.
- No Arcum Auth, Arcum AMF or canonical SSDB GRID systemd service was visible in the filtered systemd service inventory, and no matching canonical Auth/AMF/GRID TCP listener was observed.
- `/data` had approximately 1.4 GB free while `/` had approximately 24 GB free. Build output for the CI attempt was directed to `/tmp`. No project data or caches were deleted.
- The live Mini Horizon runtime was running during this batch. Consequently no real full backup or restore was performed; the full-bundle operation intentionally refuses to run against a live-mutating runtime.

## External acceptance gates still open

### ZH-051
- Signed-in browser E2E against the live Panel, Terminal User/Admin, PTY and File Manager, plus live signed workload receipt evidence.
- Browser connector access is currently blocked until the Gateway account accepts the updated Terms and Privacy Policy in its own session. Disposable local browser fixtures are not live authenticated E2E.
- User/Admin TLS transport availability is now restored and survived five abortive TLS-reset cycles across both ports. Signed-in browser navigation and PTY/File Manager operations remain unverified until Gateway legal acceptance is completed by the account owner.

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


### Additional Zero Core portable verification (2026-12-26 IST)

- Built the full Zero Core target set with build output isolated at /tmp/zero-core-zh-t076/bin: `make -C zero-core BIN=/tmp/zero-core-zh-t076/bin -j2 all` passed, including the production BPF custody source verifier.
- `make -C zero-core BIN=/tmp/zero-core-zh-t076/bin -j2 test-portable` passed with exit 0. This exercised the recorded CP056–CP150 policy/custody and Guardian/nonce-journal cases, portable crypto/channel/owner/seal/lease/recovery/manifest tests, Unix transport and evidence verifiers. The legacy exec-manifest shell test expects the owner binary at zero-core/bin/arcum-owner even when BIN is overridden; the first redirected run stopped at that path lookup. The unchanged binary was staged only at that expected path for the rerun, and removed after the successful suite.
- These are local portable/native tests and source-verifier results, not live Zero OS boot, KVM/Firecracker/jailer or physical power-loss qualification. The later CP150 tests do not close the remaining CP151+ / host-root / physical hardware / independent-review gates.


## Proxy source-fix commit publication

- Local proxy source/test commit: 812b2416438a58a94e4836090eb2412fc6142d67.
- Published GitHub proxy source/test commit: 74478250c80ee4c1a4cd99724af8d44c15cc45dc.
- Local tree and GitHub branch tree are identical: ee454e0e10f4011c6c5c19bb96eff98b62723d90. The remote commit advances the pre-existing remote feature branch using its expected-head lease; publication remains on work/zh052-three-axis-mode only.
- Host working tree is clean. No merge into main or PR/production release was performed.


## Recovery rollback fault-injection follow-up

- Added `test_full_runtime_restore_rolls_back_after_mid_restore_failure` to `integration/test_local_pair_panel.py`. The fixture injects an `OSError` during restored-tree permission finalization after the data tree and replacement config have been installed. It verifies rollback restores the prior runtime seed, durable snapshot, pre-existing entry removed by the attempted restore, and old config.
- Focused Panel suite: 15/15 passed.
- Full Python integration discovery: 20/20 passed, including installer and TLS proxy supervision regressions. Python compilation of the Panel and changed test module passed.
- Raw test output: `/data/zeromium-build/live-apps-grok/ZH-051-053-EXECUTION-EVIDENCE-20261226/zh-python-integration-after-restore-rollback.log`.
- This is handled-exception rollback evidence only. It does not prove recovery after SIGKILL, kernel crash, power loss or storage-controller failure; those tests and independent review remain mandatory. No live runtime was stopped/restarted and no real backup was created or restored.
