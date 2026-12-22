#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
BIN="$ROOT/bin"
TMP=$(mktemp -d /tmp/cp120-broker-replay-evidence-XXXXXX)
DAEMON=""
cleanup() {
  if [ -n "$DAEMON" ]; then kill "$DAEMON" 2>/dev/null || true; wait "$DAEMON" 2>/dev/null || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT
"$BIN/arcum-owner" keygen --out "$TMP/owner" >/dev/null
ED=$(tr -d '\n\r' <"$TMP/owner/ed25519.pub")
XP=$(tr -d '\n\r' <"$TMP/owner/x25519.pub")
"$BIN/arcum-broker" init --runtime "$TMP/run" --volume "$TMP/vol" --ed-pub "$ED" --x-pub "$XP" >/dev/null
cp "$ROOT/enforcement/policy.manifest" "$TMP/policy"
"$BIN/arcum-broker-test" daemon --runtime "$TMP/run" --volume "$TMP/vol" --policy "$TMP/policy" --profile lab >"$TMP/broker.log" 2>&1 &
DAEMON=$!
ready=0
for _ in $(seq 1 200); do
  if [ -S "$TMP/run/broker.sock" ] && "$BIN/arcum-broker-test" client --runtime "$TMP/run" status >/dev/null 2>&1; then ready=1; break; fi
  if ! kill -0 "$DAEMON" 2>/dev/null; then break; fi
  sleep 0.05
done
[ "$ready" -eq 1 ] || { cat "$TMP/broker.log"; exit 2; }
MEAS=$("$BIN/arcum-broker-test" client --runtime "$TMP/run" measure | sed -n 's/.*measurement=\([0-9a-f]\{64\}\).*/\1/p')
[ "${#MEAS}" -eq 64 ]
ZERO=$(python3 -c 'print("00"*32)')
set +e
"$BIN/arcum-owner" unlock --runtime "$TMP/run" --owner "$TMP/owner" --volume "$TMP/vol" --expect "$ZERO" >"$TMP/badexpect.out" 2>"$TMP/badexpect.err"
bad_rc=$?
set -e
[ "$bad_rc" -eq 4 ]
NONCE=$(python3 -c 'print("11"*32)')
"$BIN/arcum-owner" unlock --runtime "$TMP/run" --owner "$TMP/owner" --volume "$TMP/vol" --expect "$MEAS" --nonce-hex "$NONCE" --dump-request "$TMP/req.txt" >"$TMP/unlock.out" 2>"$TMP/unlock.err"
grep -q 'OK state=KEY_HELD' "$TMP/unlock.out"
set +e
"$BIN/arcum-broker-test" client --runtime "$TMP/run" raw "$TMP/req.txt" >"$TMP/replay.out" 2>"$TMP/replay.err"
replay_rc=$?
set -e
[ "$replay_rc" -ne 0 ]
grep -q 'ERR replay' "$TMP/replay.out"
kill -0 "$DAEMON"
echo "PASS CP120 owner-signed UNLOCK returns OK state=KEY_HELD"
echo "PASS CP120 captured request replay returns ERR replay and broker remains alive"
