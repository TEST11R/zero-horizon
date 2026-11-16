#!/bin/bash
# Reproducible Arcum Zero suite. Exits non-zero on a functional regression.
# Residuals (ptrace attach still works, production gate refuses) are recorded
# and are not treated as suite failures when the control behaves as designed.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/bin"
TMP=$(mktemp -d /tmp/arcum-test-XXXXXX)
DAEMON=""
cleanup() {
    if [[ -n "${DAEMON}" ]]; then
        kill "$DAEMON" 2>/dev/null || true
        wait "$DAEMON" 2>/dev/null || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT

fail() { echo "FAIL $*" >&2; exit 1; }
pass() { echo "PASS $*"; }

wait_sock() {
    local rt="$1"
    local sock="$rt/broker.sock"
    for _ in $(seq 1 200); do
        if [[ -S "$sock" ]]; then
            if "$BIN/arcum-broker-test" client --runtime "$rt" status >/dev/null 2>&1; then
                return 0
            fi
        fi
        sleep 0.05
    done
    return 1
}

start_daemon() {
    local rt="$1" vol="$2" policy="$3" bin="${4:-$BIN/arcum-broker-test}"
    "$bin" daemon --runtime "$rt" --volume "$vol" --policy "$policy" --profile lab \
        >"$rt.broker.log" 2>&1 &
    DAEMON=$!
    if ! wait_sock "$rt"; then
        echo "---- broker log ----" >&2
        cat "$rt.broker.log" >&2 || true
        fail "broker did not listen"
    fi
}

stop_daemon() {
    if [[ -n "${DAEMON}" ]]; then
        kill "$DAEMON" 2>/dev/null || true
        wait "$DAEMON" 2>/dev/null || true
        DAEMON=""
    fi
}

echo "== selftest =="
"$BIN/arcum-owner" selftest | grep -q "OK selftest"
pass "crypto selftest"

echo "== platform gate =="
"$BIN/arcum-gate" >"$TMP/gate.json"
python3 - "$TMP/gate.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
keys = ["kvm_ok", "secretmem_ok", "bpf_lsm_ok", "apparmor", "landlock_ok", "firecracker", "jailer", "btf"]
cap = all(bool(p[k]) for k in keys)
if p["production_capable"] != cap:
    raise SystemExit(f"production_capable mismatch {p['production_capable']} vs {cap} {p['block_reason']}")
if not p["kvm_ok"]:
    raise SystemExit("kvm smoke failed: " + json.dumps({k: p[k] for k in ("kvm_api", "kvm_exit_reason", "kvm_io_ok")}))
if not p["secretmem_ok"]:
    raise SystemExit("secretmem readable by root probes")
if p["kvm_secret_run"]:
    raise SystemExit("unexpected: secretmem KVM_RUN succeeded; update the threat note")
print("gate", p["os_id"], p["os_version"], p["kernel"])
print("block", p["block_reason"])
print("kvm_exit", p["kvm_exit_reason"], "io", p["kvm_io_ok"], "secret_kvm_errno", p["kvm_secret_errno_name"])
print("secret", p["secret_proc_errno_name"], p["secret_pvm_errno_name"], p["secret_peek_errno_name"])
print("lsm", p["bpf_lsm_errno_name"], "landlock", p["landlock_errno_name"], "apparmor", p["apparmor"])
PY
pass "platform gate"

echo "== production arm refuses =="
set +e
"$BIN/arcum-broker" arm --runtime "$TMP/arm-prod" --profile production >"$TMP/arm-prod.out" 2>"$TMP/arm-prod.err"
ec=$?
set -e
[[ "$ec" -eq 2 ]] || fail "production arm exit $ec"
grep -q "production refused" "$TMP/arm-prod.err"
pass "production profile fail-closed"

"$BIN/arcum-broker" arm --runtime "$TMP/arm-lab" --profile lab | grep -q "lab-only-not-a-sealed-environment"
pass "lab profile does not claim a seal"

echo "== owner and volume =="
"$BIN/arcum-owner" keygen --out "$TMP/owner" >/dev/null
ED=$(tr -d '\n' <"$TMP/owner/ed25519.pub")
XP=$(tr -d '\n' <"$TMP/owner/x25519.pub")
ln -s "$TMP/does-not-matter" "$TMP/vol-link"
set +e
"$BIN/arcum-broker" init --runtime "$TMP/unused" --volume "$TMP/vol-link" --ed-pub "$ED" --x-pub "$XP" >"$TMP/sym.out" 2>"$TMP/sym.err"
ec=$?
set -e
[[ "$ec" -ne 0 ]] || fail "symlink volume was accepted"
grep -q symlink "$TMP/sym.err" || fail "expected symlink error, got: $(cat "$TMP/sym.err")"
pass "symlink volume rejected"

mkdir -p "$TMP/run"
"$BIN/arcum-broker" init --runtime "$TMP/run" --volume "$TMP/vol" --ed-pub "$ED" --x-pub "$XP" >/dev/null
pass "volume created"

cp "$ROOT/enforcement/policy.manifest" "$TMP/policy"
start_daemon "$TMP/run" "$TMP/vol" "$TMP/policy"
pass "lab daemon listening (unsealed)"

echo "== seccomp denylist =="
"$BIN/arcum-broker-test" client --runtime "$TMP/run" syscall >"$TMP/syscall.out"
grep -q "errno=1" "$TMP/syscall.out" || fail "ptrace inside broker was not EPERM: $(cat "$TMP/syscall.out")"
pass "broker seccomp denies its own ptrace"

echo "== locked before unlock =="
echo -n 'PLAINTEXT-MARKER-arcum-9c1e' >"$TMP/plain"
set +e
"$BIN/arcum-broker-test" client --runtime "$TMP/run" put obj "$TMP/plain" >"$TMP/locked.out" 2>"$TMP/locked.err"
ec=$?
set -e
[[ "$ec" -ne 0 ]] || fail "put before unlock succeeded"
grep -q "ERR locked" "$TMP/locked.out"
pass "put refused while locked"

MEAS=$("$BIN/arcum-broker-test" client --runtime "$TMP/run" measure | sed -n 's/.*measurement=\([0-9a-f]\{64\}\).*/\1/p')
[[ "${#MEAS}" -eq 64 ]] || fail "measurement missing"
ZERO=$(python3 -c 'print("00"*32)')
set +e
"$BIN/arcum-owner" unlock --runtime "$TMP/run" --owner "$TMP/owner" --volume "$TMP/vol" --expect "$ZERO" >"$TMP/badexpect.out" 2>"$TMP/badexpect.err"
ec=$?
set -e
[[ "$ec" -eq 4 ]] || fail "expect mismatch exit $ec"
pass "owner refuses measurement mismatch"

NONCE=$(python3 -c 'print("11"*32)')
"$BIN/arcum-owner" unlock --runtime "$TMP/run" --owner "$TMP/owner" --volume "$TMP/vol" \
    --expect "$MEAS" --nonce-hex "$NONCE" --dump-request "$TMP/req.txt" >"$TMP/unlock.out"
grep -q "OK state=KEY_HELD" "$TMP/unlock.out"
pass "measurement-bound unlock"

set +e
"$BIN/arcum-broker-test" client --runtime "$TMP/run" raw "$TMP/req.txt" >"$TMP/replay.out" 2>"$TMP/replay.err"
ec=$?
set -e
[[ "$ec" -ne 0 ]] || fail "replay was accepted"
grep -q "ERR replay" "$TMP/replay.out"
kill -0 "$DAEMON"
pass "nonce replay rejected, daemon stays up"

"$BIN/arcum-broker-test" client --runtime "$TMP/run" put obj "$TMP/plain" >/dev/null
"$BIN/arcum-broker-test" client --runtime "$TMP/run" get obj "$TMP/got" >/dev/null
cmp "$TMP/plain" "$TMP/got"
if grep -a -F -q 'PLAINTEXT-MARKER-arcum-9c1e' "$TMP/vol"; then
    fail "plaintext marker found in volume file"
fi
pass "round-trip and ciphertext-only volume"

echo "== redteam against live broker =="
"$BIN/arcum-redteam" --pid "$DAEMON" --runtime "$TMP/run" --volume "$TMP/vol" \
    --x-priv "$TMP/owner/x25519.priv" --marker 'PLAINTEXT-MARKER-arcum-9c1e' \
    --json "$TMP/redteam.json" >/dev/null
python3 - "$TMP/redteam.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
if r["protection_secret_bytes"] != "held":
    raise SystemExit("secret bytes not held: " + json.dumps(r))
if r["marker_in_volume"] or r["dek_in_volume"]:
    raise SystemExit("volume leaked")
if r["canary_in_readable_maps"] or r["dek_in_readable_maps"] or r["marker_in_readable_maps"]:
    raise SystemExit("readable maps leaked")
if not r["secret_region_visible"]:
    raise SystemExit("secretmem region not visible; probe did not see the mapping")
print("redteam", json.dumps({k: r[k] for k in (
    "protection_secret_bytes", "protection_ptrace_denied", "ptrace_attach",
    "ptrace_getregs", "signal_permitted", "secret_proc_errno", "secret_pvm_errno",
    "secret_peek_errno")}))
PY
pass "redteam memory scrape held; ptrace denial recorded separately"

echo "== tamper fails closed =="
python3 - "$TMP/vol" <<'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
b[-1] ^= 0xFF
open(p, "wb").write(b)
PY
set +e
"$BIN/arcum-broker-test" client --runtime "$TMP/run" get obj "$TMP/bad" >"$TMP/tamper.out" 2>"$TMP/tamper.err"
ec=$?
set -e
[[ "$ec" -ne 0 ]] || fail "tampered get succeeded"
sleep 0.2
if kill -0 "$DAEMON" 2>/dev/null; then
    fail "daemon survived integrity failure"
fi
wait "$DAEMON" 2>/dev/null || true
DAEMON=""
grep -q "state=HALTED" "$TMP/run/state" || fail "state not HALTED"
pass "tamper halts and zeroes"

echo "== bad signature halts =="
mkdir -p "$TMP/run-sig"
cp "$TMP/vol" "$TMP/vol.sig" || true
# volume was tampered; rebuild a clean volume for the remaining tests
rm -f "$TMP/vol2"
"$BIN/arcum-broker" init --runtime "$TMP/run-sig" --volume "$TMP/vol2" --ed-pub "$ED" --x-pub "$XP" >/dev/null
start_daemon "$TMP/run-sig" "$TMP/vol2" "$TMP/policy"
MEAS=$("$BIN/arcum-broker-test" client --runtime "$TMP/run-sig" measure | sed -n 's/.*measurement=\([0-9a-f]\{64\}\).*/\1/p')
NONCE=$(python3 -c 'print("22"*32)')
"$BIN/arcum-owner" unlock --runtime "$TMP/run-sig" --owner "$TMP/owner" --volume "$TMP/vol2" \
    --expect "$MEAS" --nonce-hex "$NONCE" --dump-request "$TMP/req-sig.txt" >/dev/null
stop_daemon
python3 - "$TMP/req-sig.txt" "$TMP/bad-sig.txt" <<'PY'
import pathlib, sys
line = pathlib.Path(sys.argv[1]).read_text().strip()
key = "sig="
i = line.find(key)
if i < 0:
    raise SystemExit("no sig")
sig = line[i+4:].split()[0]
flipped = sig[:-1] + ("0" if sig[-1] != "0" else "1")
line2 = line.replace("sig="+sig, "sig="+flipped, 1)
pathlib.Path(sys.argv[2]).write_text(line2 + "\n")
PY
mkdir -p "$TMP/run-bad"
# fresh volume so the nonce from the good unlock is not the point; bad sig must halt
rm -f "$TMP/vol3"
"$BIN/arcum-broker" init --runtime "$TMP/run-bad" --volume "$TMP/vol3" --ed-pub "$ED" --x-pub "$XP" >/dev/null
start_daemon "$TMP/run-bad" "$TMP/vol3" "$TMP/policy"
# The dumped request is bound to vol2's measurement and owner key. vol3 has a different
# wrapped DEK but the same owner ed25519 pub, and measurement differs, so the signature
# over vol2's measurement will not verify against vol3's measurement. That is a bad
# signature for this daemon. Using the corrupted sig against a daemon that shares the
# measurement is the stricter test: restart on vol2.
stop_daemon
start_daemon "$TMP/run-sig" "$TMP/vol2" "$TMP/policy"
set +e
"$BIN/arcum-broker-test" client --runtime "$TMP/run-sig" raw "$TMP/bad-sig.txt" >"$TMP/badsig.out" 2>"$TMP/badsig.err"
ec=$?
set -e
[[ "$ec" -ne 0 ]] || fail "bad signature accepted"
sleep 0.2
if kill -0 "$DAEMON" 2>/dev/null; then
    echo "response: $(cat "$TMP/badsig.out")" >&2
    echo "stderr: $(cat "$TMP/badsig.err")" >&2
    echo "---- broker log ----" >&2
    cat "$TMP/run-sig.broker.log" >&2 || true
    fail "daemon survived bad signature"
fi
wait "$DAEMON" 2>/dev/null || true
DAEMON=""
grep -q "state=HALTED" "$TMP/run-sig/state"
pass "bad signature fail-closed"

echo "== policy swap detected =="
mkdir -p "$TMP/run-pol"
rm -f "$TMP/vol4"
"$BIN/arcum-broker" init --runtime "$TMP/run-pol" --volume "$TMP/vol4" --ed-pub "$ED" --x-pub "$XP" >/dev/null
cp "$TMP/policy" "$TMP/policy2"
start_daemon "$TMP/run-pol" "$TMP/vol4" "$TMP/policy2"
echo "tamper" >>"$TMP/policy2"
set +e
"$BIN/arcum-broker-test" client --runtime "$TMP/run-pol" status >"$TMP/pol.out" 2>"$TMP/pol.err"
ec=$?
set -e
[[ "$ec" -ne 0 ]] || fail "policy swap ignored"
sleep 0.2
if kill -0 "$DAEMON" 2>/dev/null; then fail "daemon survived policy swap"; fi
wait "$DAEMON" 2>/dev/null || true
DAEMON=""
grep -q HALTED "$TMP/run-pol/state"
pass "policy swap halts"

echo "== binary path swap detected =="
mkdir -p "$TMP/run-img"
rm -f "$TMP/vol5"
"$BIN/arcum-broker" init --runtime "$TMP/run-img" --volume "$TMP/vol5" --ed-pub "$ED" --x-pub "$XP" >/dev/null
cp "$BIN/arcum-broker-test" "$TMP/broker-copy"
"$TMP/broker-copy" daemon --runtime "$TMP/run-img" --volume "$TMP/vol5" --policy "$TMP/policy" --profile lab \
    --self "$TMP/broker-copy" >"$TMP/run-img.broker.log" 2>&1 &
DAEMON=$!
if ! wait_sock "$TMP/run-img"; then
    cat "$TMP/run-img.broker.log" >&2 || true
    fail "copy daemon did not listen"
fi
rm -f "$TMP/broker-copy"
echo 'not-the-broker' >"$TMP/broker-copy"
set +e
"$BIN/arcum-broker-test" client --runtime "$TMP/run-img" status >"$TMP/img.out" 2>"$TMP/img.err"
ec=$?
set -e
[[ "$ec" -ne 0 ]] || fail "binary swap ignored"
sleep 0.2
if kill -0 "$DAEMON" 2>/dev/null; then fail "daemon survived binary swap"; fi
wait "$DAEMON" 2>/dev/null || true
DAEMON=""
grep -q HALTED "$TMP/run-img/state"
pass "binary path swap halts"

echo "== SIGTERM runs wipe path =="
mkdir -p "$TMP/run-term"
rm -f "$TMP/vol6"
"$BIN/arcum-broker" init --runtime "$TMP/run-term" --volume "$TMP/vol6" --ed-pub "$ED" --x-pub "$XP" >/dev/null
start_daemon "$TMP/run-term" "$TMP/vol6" "$TMP/policy"
kill -TERM "$DAEMON"
wait "$DAEMON" 2>/dev/null || true
DAEMON=""
grep -q Z "$TMP/run-term/wiped" || fail "signal handler did not record wipe"
pass "SIGTERM wipe path"

echo "== launch script fail-closed =="
set +e
bash "$ROOT/scripts/launch-firecracker.sh" >"$TMP/fc.out" 2>"$TMP/fc.err"
ec=$?
set -e
[[ "$ec" -eq 2 ]] || fail "launch script exit $ec"
grep -q "fail closed" "$TMP/fc.err"
pass "firecracker launcher fail-closed without a kernel"

if [[ -n "${ARCUM_FC_BIN:-}" ]]; then
    echo "== firecracker binary probe =="
    bash "$ROOT/scripts/probe-firecracker.sh" "$ARCUM_FC_BIN" "${ARCUM_JAILER_BIN:-}" | tee "$TMP/fc-probe.txt"
fi

if [[ -n "${ARCUM_EVIDENCE:-}" ]]; then
    mkdir -p "$ARCUM_EVIDENCE"
    cp "$TMP/gate.json" "$TMP/redteam.json" "$ARCUM_EVIDENCE/"
    cp "$TMP/syscall.out" "$TMP/unlock.out" "$TMP/arm-prod.err" "$ARCUM_EVIDENCE/" 2>/dev/null || true
    [[ -f "$TMP/fc-probe.txt" ]] && cp "$TMP/fc-probe.txt" "$ARCUM_EVIDENCE/" || true
fi

echo "ALL TESTS PASSED"
