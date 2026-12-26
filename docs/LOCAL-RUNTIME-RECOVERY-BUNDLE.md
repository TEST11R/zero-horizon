# Zero Horizon Local Runtime Recovery Bundle

**Status:** implementation added to `work/zh052-three-axis-mode`; regression-tested in disposable fixtures; not deployed, not release-qualified, and not independently security-reviewed.
**Date:** 2026-12-26

## Scope

The new `.zhbak` format is the encrypted, single-box recovery path for the Zero Horizon local runtime. It is intended to preserve the contents of the configured local runtime data directory, including:

- the Mini Horizon durable store (snapshot, append log and rollback floor);
- the runtime seed;
- app identity seeds and local app metadata;
- work/module state and workspaces;
- local pairing trust pins and invitations;
- Terminal V4 local state and receipts.

The bundle also carries the configured `zero-horizon.conf`.

The implementation requires both `runtime.seed` and `durable/` to exist before it calls the result a full runtime backup. It refuses full backup while the Mini Horizon runtime is running. Stop `zero-horizon.service` in a controlled maintenance window first. It does not stop the runtime itself.

## Encrypted file format

New backup files use the `.zhbak` suffix and begin with the eight-byte `ZHENC001` format marker.

1. The archive is produced in a private temporary file.
2. OpenSSL 3 encrypts it with AES-256-CTR and PBKDF2-HMAC-SHA-256 (600,000 iterations), using an OpenSSL-salted envelope.
3. A separately derived HMAC-SHA-256 key authenticates the format marker, salt header and complete ciphertext. Authentication is checked before decryption.
4. The passphrase is supplied only in the authenticated HTTPS request and passed to OpenSSL through an inherited pipe descriptor. It is not put in a command argument or saved in Zero Horizon configuration.
5. The final backup is mode `0600`; its temporary archive and ciphertext files are removed after finalization.

The passphrase must be 16–1024 UTF-8 bytes and cannot contain NUL or line breaks. Keep it in a separate password manager or other protected location. Zero Horizon does not retain a recovery copy; a lost passphrase means the bundle cannot be decrypted.

This is a custom encrypt-then-MAC envelope over OpenSSL primitives, not a standard externally reviewed backup format. Independent cryptographic review is required before release.

## Included and excluded state

The full local bundle walks the configured Zero Horizon data directory and excludes the backup directory itself, panel login token, TLS private key and TLS certificate. Symbolic links and non-regular special files are excluded. The config file is stored separately in the archive.

The target host's panel token and TLS material are retained during restore; they are not overwritten by the bundle. The backup directory is also retained. Restore replaces the other local runtime data entries from the archive and restores the config file.

The bundle is deliberately not described as a complete platform or cluster backup. It does not include canonical SSDB GRID service data, other external service databases, Zero Core state outside the local runtime root, TPM-backed anti-rollback state, firmware or hypervisor state, provider snapshots, or other hosts. Those need their own service-aware and hardware-aware backup/restore contracts.

## Restore behavior and constraints

- Stop `zero-horizon.service` before creating or restoring a full runtime or single-slice backup. The panel may remain available to submit the operation, but the runtime process must be stopped.
- The bundle's HMAC is verified before decryption. Wrong passphrases and modified ciphertext are rejected before any restore mutation.
- Archive members are checked for traversal, links, unsupported types, excessive member count and excessive expanded size before extraction.
- Restore publishes a mode-0600 transaction journal and `.restore-in-progress` guard before the first mutation. Each entry rename and its parent directories are fsynced. The journal records the exact prior entry set and config state.
- If the Panel is killed before the commit record, startup recovery idempotently rolls back from the journal; if the commit record is durable, startup only cleans stale transaction data. The runtime itself refuses to open its durable store while the guard exists, so it cannot consume a partially replaced tree.
- Config restoration uses a staged file and atomic rename. Journal/guard corruption fails closed and blocks Panel/runtime startup pending operator recovery.
- The local runtime seed and durable state are restored together. After restart, boot-local Arcum authorization and pairing proofs must be revalidated; old connection or authorization proofs must not be trusted across restart.
- The destination host retains its panel access token and TLS certificate/key. If moving a box to new hardware, review machine identity, local trust pins, certificates and provider enrollment separately.
- The integration regression forks a child and delivers SIGKILL after an old-data rename, after a new-data install, and after config replacement; each restart-recovery path restores the exact pre-restore tree. These are process-kill cutpoints on the test filesystem, not physical power-loss, storage-controller cache, provider-snapshot rollback or cross-volume guarantees.

New single-slice backups are also written as encrypted `.zhbak` files. Legacy `.tar.gz` backups remain readable for backward compatibility and are unencrypted; they should not be used for new sensitive backups.

## Verification recorded

The local integration suite exercises:

- complete local-state backup and restore across runtime seed, durable files, apps, executable work module, workspace, Terminal V4 state/receipts, pairing trust and config;
- exclusion of panel credentials, backup directory and transient pairing files;
- encrypted file header and absence of fixture plaintext markers;
- wrong-passphrase rejection and ciphertext tampering rejection before mutation;
- mode restoration for runtime seed, pairing state and executable work module;
- refusal to create a full bundle while the runtime is running;
- handled-error rollback after fault injection once the restored runtime tree and new config had been installed; the prior runtime seed, durable snapshot, removed entries and config were all restored;
- encrypted identity slice backup/restore and index labeling;
- legacy tar traversal rejection.

The suite now includes handled-error rollback and SIGKILL crash recovery at three restore cutpoints. Run `python3 -m unittest integration.test_local_pair_panel` and the full `sh components/mini-horizon/ci/check.sh` on the current branch before treating the code as qualified. Physical power-loss/provider snapshot rollback, full repository CI, live service/UI acceptance and independent cryptographic/security review remain separate gates.


## ZH-T083 — recovery protocol crash-resumption qualification (2026-12-27 IST)

The integration suite now kills recovery itself after one prior data entry has been moved back, then invokes recovery again and asserts the exact pre-restore state is reconstructed. A separate test kills the restore after the durable `committed` journal transition but before guard removal and proves startup finalizes the committed archive state rather than rolling back. A malformed journal bound to a different runtime data directory fails closed without changing the runtime seed or deleting its guard/staging evidence. Focused Panel tests now pass 24/24. These tests add process-kill evidence only; physical power-loss, provider snapshot, off-host recovery, canonical SSDB/Zero Core/TPM state and independent cryptographic review remain open.


## Boot ordering — mandatory pre-start recovery (ZH-T086, 2026-12-27 IST)

The runtime systemd unit now runs `zero-horizon-panel --recover-only --config <zero-horizon.conf>` as `ExecStartPre`, under the same service user/group, before `mini-horizon-runtime` opens the durable store. This ordering is independent of the HTTPS Panel service ordering and is enabled even when `WITH_PANEL=0`: the Python Panel script is installed as a local recovery utility, but no HTTPS listener is started unless the Panel service is enabled. `--recover-only` performs journal recovery and exits without requiring TLS files or opening a port. Invalid/incomplete journal state makes `ExecStartPre` fail, preventing runtime startup; normal Panel startup still performs its idempotent recovery check before serving HTTPS. The runtime's own `.restore-in-progress` guard remains a second fail-closed boundary for direct/manual starts. This fixes the prior ordering where systemd launched `zero-horizon.service` before the Panel service, so the runtime could fail/retry before Panel recovery ran.


The generated runtime systemd unit runs the local recovery CLI (`zero-horizon-panel --recover-only --config ...`) as an `ExecStartPre` before Mini Horizon. The helper is installed even for `WITH_PANEL=0` and exits without TLS setup or opening a listener. An invalid recovery journal fails this pre-start command. This fixes the earlier live unit ordering in which the Panel service started after the runtime. The live `era` unit has not yet been updated or restarted; an approved install/boot rehearsal remains required.


## ZH-T087 live deployment (2026-12-27 IST)

The T086 recovery pre-start is now present in the live `zero-horizon.service` on `era`. T086's runtime release binary, Panel recovery helper and rendered CLI were installed with timestamped rollback copies; systemd was daemon-reloaded. The `--recover-only` command exited successfully under the service user using the real config, without TLS/listener startup. All three HTTPS endpoints returned 200. No service was restarted: existing runtime/Panel processes continue with their prior in-memory code, and a real systemd start/reboot has not yet exercised `ExecStartPre`. A controlled interrupted-restore restart/reboot rehearsal, physical power-loss/provider rollback, off-host/full-platform recovery and independent crypto review remain required. See `checkpoints/ZH-T087-2026-12-27.md`.


## ZH-T088 actual pre-start execution (2026-12-27 IST)

A controlled restart of `zero-horizon.service` subsequently executed the installed `ExecStartPre` for real. systemd journal records `zero-horizon-panel: local runtime restore recovery complete`, helper exit status 0, then Mini Horizon startup with Host OS mode because `/run/zero-core/supervisor.sock` was absent. The runtime PID changed from 2170279 to 2291863. This proves the systemd ordering/command executes, but no interrupted restore marker was present during the restart; recovery from a real journal is still evidenced by the subprocess fault-injection tests, not a live reboot cutpoint. The Panel was restarted separately to load updated status handling.
