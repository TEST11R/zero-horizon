#!/usr/bin/env bash
# CP122: broker dies after KEY_HELD status publication but before owner ACK.
# Restart must stay GATED and reject the exact captured owner request as replay.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/bin"
TMP="$(mktemp -d /tmp/arcum-nonce-key-state-crash.XXXXXX)"
DAEMON=""
cleanup() {
    local rc=$?
    trap - EXIT
    if [ -n "$DAEMON" ]; then
        kill -TERM "$DAEMON" 2>/dev/null || true
        wait "$DAEMON" 2>/dev/null || true
    fi
    if [ "$rc" -ne 0 ]; then
        echo "== CP122 first broker log ==" >&2
        cat "$TMP/broker-first.log" >&2 2>/dev/null || true
        echo "== CP122 restarted broker log ==" >&2
        cat "$TMP/broker-restarted.log" >&2 2>/dev/null || true
        echo "== CP122 owner output ==" >&2
        cat "$TMP/owner-unlock.out" "$TMP/owner-unlock.err" >&2 2>/dev/null || true
        echo "== CP122 replay output ==" >&2
        cat "$TMP/replay.out" "$TMP/replay.err" >&2 2>/dev/null || true
    fi
    rm -rf -- "$TMP"
    exit "$rc"
}
trap cleanup EXIT

wait_sock() {
    for _ in $(seq 1 200); do
        if [ -S "$TMP/runtime/broker.sock" ] &&
           "$BIN/arcum-broker-test" client --runtime "$TMP/runtime" status >/dev/null 2>&1; then
            return 0
        fi
        if [ -n "$DAEMON" ] && ! kill -0 "$DAEMON" 2>/dev/null; then return 1; fi
        sleep 0.05
    done
    return 1
}

for app in arcum-broker arcum-broker-test arcum-owner; do
    [ -x "$BIN/$app" ] || { echo "FAIL missing $app" >&2; exit 1; }
done

"$BIN/arcum-owner" keygen --out "$TMP/owner" >"$TMP/keygen.log"
ED="$(tr -d '\n\r' <"$TMP/owner/ed25519.pub")"
XP="$(tr -d '\n\r' <"$TMP/owner/x25519.pub")"
[ "${ED#????????????????????????????????????????????????????????????????}" = "" ]
[ "${XP#????????????????????????????????????????????????????????????????}" = "" ]
"$BIN/arcum-broker" init --runtime "$TMP/runtime" --volume "$TMP/volume" \
    --ed-pub "$ED" --x-pub "$XP" >"$TMP/init.log"
cp "$ROOT/enforcement/policy.manifest" "$TMP/policy"

ARCUM_E2E_CRASH_AFTER_KEY_STATE=1 \
    "$BIN/arcum-broker-test" daemon --runtime "$TMP/runtime" \
    --volume "$TMP/volume" --policy "$TMP/policy" --profile lab \
    >"$TMP/broker-first.log" 2>&1 &
DAEMON=$!
wait_sock || { echo "FAIL first broker did not listen" >&2; exit 1; }
MEAS=$("$BIN/arcum-broker-test" client --runtime "$TMP/runtime" measure |
    sed -n 's/.*measurement=\([0-9a-f]\{64\}\).*/\1/p')
[ -n "$MEAS" ] || { echo "FAIL missing broker measurement" >&2; exit 1; }
NONCE="$(python3 -c 'print("22"*32)')"

set +e
"$BIN/arcum-owner" unlock --runtime "$TMP/runtime" --owner "$TMP/owner" \
    --volume "$TMP/volume" --expect "$MEAS" --nonce-hex "$NONCE" \
    --dump-request "$TMP/request.txt" >"$TMP/owner-unlock.out" 2>"$TMP/owner-unlock.err"
OWNER_RC=$?
set -e
[ -s "$TMP/request.txt" ] || { echo "FAIL owner did not preserve captured request" >&2; exit 1; }
[ "$OWNER_RC" -ne 0 ] || { echo "FAIL owner received ACK despite forced broker crash" >&2; exit 1; }

set +e
wait "$DAEMON"
BROKER_RC=$?
set -e
DAEMON=""
[ "$BROKER_RC" -eq 98 ] || { echo "FAIL broker exit=$BROKER_RC expected=98" >&2; exit 1; }
grep -q 'CP122_CRASH_AFTER_KEY_HELD_STATE' "$TMP/broker-first.log"
grep -q 'state=KEY_HELD' "$TMP/runtime/state"
grep -q 'key_held=1' "$TMP/runtime/state"

NONCE_DIGEST="$(python3 - "$NONCE" <<'PY'
import hashlib, sys
print(hashlib.sha256(bytes.fromhex(sys.argv[1])).hexdigest())
PY
)"
grep -Fxq "$NONCE_DIGEST" "$TMP/runtime/nonces" ||
    { echo "FAIL nonce claim not present in durable journal after crash" >&2; exit 1; }

"$BIN/arcum-broker-test" daemon --runtime "$TMP/runtime" \
    --volume "$TMP/volume" --policy "$TMP/policy" --profile lab \
    >"$TMP/broker-restarted.log" 2>&1 &
DAEMON=$!
wait_sock || { echo "FAIL restarted broker did not listen" >&2; exit 1; }
STATUS=$("$BIN/arcum-broker-test" client --runtime "$TMP/runtime" status)
echo "$STATUS" >"$TMP/restarted-status.txt"
grep -q 'state=GATED' "$TMP/restarted-status.txt"
grep -q 'key_held=0' "$TMP/restarted-status.txt"

set +e
"$BIN/arcum-broker-test" client --runtime "$TMP/runtime" raw \
    "$TMP/request.txt" >"$TMP/replay.out" 2>"$TMP/replay.err"
REPLAY_RC=$?
set -e
[ "$REPLAY_RC" -ne 0 ] || { echo "FAIL exact request replay accepted after restart" >&2; exit 1; }
grep -q 'ERR replay' "$TMP/replay.out" ||
    { echo "FAIL restarted broker did not classify request as replay" >&2; exit 1; }
kill -0 "$DAEMON" || { echo "FAIL restarted broker did not remain alive" >&2; exit 1; }

echo "PASS CP122 broker crashed after fsync'd nonce claim and before owner ACK after KEY_HELD status publication (exit 98)"
echo "PASS CP122 restarted broker ignored stale KEY_HELD state and returned GATED/key_held=0"
echo "PASS CP122 exact captured owner request was rejected as ERR replay after restart"
