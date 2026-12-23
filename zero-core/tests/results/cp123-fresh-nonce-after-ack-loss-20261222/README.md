# CP123 evidence — fresh-nonce recovery after ambiguous UNLOCK ACK

- **Date:** 2026-12-22
- **Status:** VALIDATED — 3/3 real owner/broker lab runs.
- **Crash point:** after KEY_HELD status publication, before the first owner ACK (CP122 hook).
- **Restart:** new broker ignores stale KEY_HELD status and reports GATED/key_held=0.
- **Old request:** exact previously captured signed request returns ERR replay.
- **Fresh recovery:** real owner CLI sends a new signed request with a distinct nonce; broker returns OK state=KEY_HELD.
- **Final status:** KEY_HELD/key_held=1 after fresh nonce.
- **Replay journal:** both the old consumed digest and fresh accepted digest remain present.
- **Production exclusion:** CP121/CP122 unique crash-marker strings exist in arcum-broker-test and are absent from production arcum-broker.
- **Target:** make -C zero-core test-nonce-fresh-claim-recovery.
- **Boundary:** same-host process restart; no physical power-loss/provider/hardware anti-rollback.

See repeated-test.log, symbol-audit.log, source-sha256.txt, regressions/ and SHA256SUMS.
