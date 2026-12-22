# CP122 evidence — stale KEY_HELD status after ACK-loss crash

- **Date:** 2026-12-22
- **Status:** VALIDATED — 3/3 real owner/broker disposable-lab runs.
- **Cut-point:** after atomic claim, g_key_held=1, secret marker publication and write_state(KEY_HELD); before owner ACK.
- **First process:** exits with code 98 and CP122_CRASH_AFTER_KEY_HELD_STATE marker.
- **Stale status:** first process left state=KEY_HELD and key_held=1 in the runtime status file.
- **Journal:** SHA-256 digest of the owner nonce is present after process death.
- **Restart:** fresh broker on the same runtime and volume reports state=GATED, key_held=0; stale status does not restore the in-memory DEK.
- **Replay:** exact captured signed request returns ERR replay; restarted broker remains alive.
- **Production exclusion:** CP121 and CP122 unique crash-marker strings are in arcum-broker-test and absent from production arcum-broker.
- **Target:** make -C zero-core test-nonce-key-state-recovery.
- **Boundary:** process restart on one live host kernel, not power-loss/cache-loss/provider or hardware anti-rollback.

See repeated-test.log, symbol-audit.log, source-sha256.txt, regressions/ and SHA256SUMS.
