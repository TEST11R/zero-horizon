# CP121 evidence — owner UNLOCK ACK-loss crash/restart recovery

- **Date:** 2026-12-22
- **Status:** VALIDATED — 3/3 real owner/broker disposable-lab runs.
- **Cut-point:** after successful atomic nonce claim and its journal-file plus anchored-directory fsync; before KEY_HELD publication or owner ACK.
- **First process:** exits with exact status 97 and marker CP121_CRASH_AFTER_DURABLE_NONCE_CLAIM.
- **Journal:** SHA-256 digest of the fixed owner nonce is present after process death.
- **Restart:** new broker uses the exact same runtime directory and encrypted volume; STATUS reports state=GATED, key_held=0.
- **Replay:** exact captured signed owner request is refused with ERR replay; restarted broker remains alive.
- **Production exclusion:** the unique crash-marker string exists in arcum-broker-test and is absent from production arcum-broker.
- **Target:** make -C zero-core test-nonce-claim-recovery.
- **Full regression:** Zero Core test-portable, broker/owner authenticated lab, dedicated CP121 recovery target, lifecycle prototype suite, exact BPF UAPI enum, Mini Horizon CI and recovered-client process test all passed.
- **Boundary:** same-host process restart, not physical power-loss, controller-cache loss, provider snapshot rollback or hardware anti-rollback. The monolithic zero-core make test remains separately blocked by the host owner self-test (socket=BAD / LSM self-check), as recorded in the CP120 evidence.

See repeated-test.log, symbol-audit.log, source-sha256.txt, regressions/ and SHA256SUMS.
