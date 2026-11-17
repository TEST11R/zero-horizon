#!/usr/bin/env bash
# Full executable integration for the TEST-ONLY Arcum authenticated STATUS.
# Does not arm production, unlock a volume, or claim protection from host root.
# Exit 0 PASS, 1 FAIL, 77 BLOCKED (memfd_secret/kernel unavailable).
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/bin"
TMP="$(mktemp -d /tmp/arcum-auth-lab.XXXXXX)"
DAEMON=""
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ -n "$DAEMON" ]]; then
        kill -TERM "$DAEMON" 2>/dev/null || true
        wait "$DAEMON" 2>/dev/null || true
    fi
    if ((rc != 0 && rc != 77)); then
        echo "== lab-auth daemon output ==" >&2
        cat "$TMP/broker.log" >&2 || true
    fi
    rm -rf -- "$TMP"
    exit "$rc"
}
trap cleanup EXIT
for app in arcum-broker arcum-broker-test arcum-owner; do
    if [[ ! -x "$BIN/$app" ]]; then
        echo "FAIL missing executable: $BIN/$app" >&2
        exit 1
    fi
done

"$BIN/arcum-owner" keygen --out "$TMP/owner" >"$TMP/keygen.log"
ED="$(tr -d '\n\r' <"$TMP/owner/ed25519.pub")"
XP="$(tr -d '\n\r' <"$TMP/owner/x25519.pub")"
[[ "$ED" =~ ^[0-9a-f]{64}$ && "$XP" =~ ^[0-9a-f]{64}$ ]] || exit 1
"$BIN/arcum-broker" init --runtime "$TMP/runtime" --volume "$TMP/volume" \
    --ed-pub "$ED" --x-pub "$XP" >"$TMP/init.log"

"$BIN/arcum-broker-test" daemon --profile lab --auth-test \
    --runtime "$TMP/runtime" --volume "$TMP/volume" \
    --policy "$ROOT/enforcement/policy.manifest" >"$TMP/broker.log" 2>&1 &
DAEMON=$!
ready=0
for _ in $(seq 1 80); do
    if [[ -S "$TMP/runtime/broker.sock" &&
          -s "$TMP/runtime/broker-auth-pin.hex" &&
          -s "$TMP/runtime/broker-auth-measurement.hex" ]]; then
        ready=1
        break
    fi
    if ! kill -0 "$DAEMON" 2>/dev/null; then break; fi
    sleep 0.1
done
if ((ready == 0)); then
    if grep -Eiq '(memfd_secret failed:|lab auth identity requires memfd_secret:).*(Function not implemented|Operation not permitted|Permission denied|Operation not supported|Cannot allocate memory)' "$TMP/broker.log"; then
        echo "BLOCKED lab-auth: memfd_secret unavailable"
        exit 77
    fi
    echo "FAIL authenticated lab daemon did not listen" >&2
    exit 1
fi

PIN="$(cat "$TMP/runtime/broker-auth-pin.hex")"
MEAS="$(cat "$TMP/runtime/broker-auth-measurement.hex")"
[[ "$PIN" =~ ^[0-9a-f]{64}$ && "$MEAS" =~ ^[0-9a-f]{64}$ ]] || {
    echo "FAIL invalid pre-arm public enrollment values" >&2
    exit 1
}

# The signed test-only endpoint must NEVER downgrade to text RPC.
for verb in status session; do
    if timeout 12 "$BIN/arcum-broker-test" client --runtime "$TMP/runtime" \
            "$verb" >"$TMP/legacy-$verb.log" 2>&1; then
        echo "FAIL authenticated fixture accepted legacy plaintext $verb" >&2
        exit 1
    fi
done

timeout 15 "$BIN/arcum-owner" auth-status --runtime "$TMP/runtime" \
    --owner "$TMP/owner" --broker-pin "$PIN" --expect "$MEAS" >"$TMP/valid.out"
grep -q "authenticated=test-only measurement=$MEAS" "$TMP/valid.out" || {
    echo "FAIL authentic STATUS reply missing exact expected measurement" >&2
    exit 1
}
BADPIN="$([[ "${PIN:0:1}" == "0" ]] && printf 1 || printf 0)${PIN:1}"
BADMEAS="$([[ "${MEAS:0:1}" == "0" ]] && printf 1 || printf 0)${MEAS:1}"
if timeout 15 "$BIN/arcum-owner" auth-status --runtime "$TMP/runtime" \
    --owner "$TMP/owner" --broker-pin "$BADPIN" --expect "$MEAS" \
    >"$TMP/badpin.out" 2>&1; then
    echo "FAIL substituted broker identity accepted" >&2
    exit 1
fi
if timeout 15 "$BIN/arcum-owner" auth-status --runtime "$TMP/runtime" \
    --owner "$TMP/owner" --broker-pin "$PIN" --expect "$BADMEAS" \
    >"$TMP/badmeasure.out" 2>&1; then
    echo "FAIL wrong measurement accepted" >&2
    exit 1
fi

timeout 15 "$BIN/arcum-owner" auth-status --runtime "$TMP/runtime" \
    --owner "$TMP/owner" --broker-pin "$PIN" --expect "$MEAS" >"$TMP/retry.out"
grep -q "authenticated=test-only measurement=$MEAS" "$TMP/retry.out" || {
    echo "FAIL valid retry after attack did not succeed" >&2
    exit 1
}
echo "PASS actual lab broker/owner authenticated STATUS; legacy downgrade, fake pin and measurement rejected"
