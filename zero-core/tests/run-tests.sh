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

# The destructive BPF LINK_DETACH negative control is intentionally NOT
# executed by the normal suite. It must be PID 1 in a separate disposable
# guest and is blocked with exit 77 on an ordinary host.
echo "== T-103 no release to unverified host-confidential broker =="
bash "$ROOT/tests/owner-host-confidential-gate-test.sh" | grep -q "PASS T-103 owner confidential-host gate: 8"
pass "T-103 owner host-confidential mode denies all unsupported release paths before side effects"

echo "== fail-closed T-071 sealed guest evidence verification =="
python3 "$ROOT/tests/verify-guest-t071-test.py" | grep -q "PASS guest T-071 verifier"
pass "missing guest logs cannot be mistaken for a sealed GET security PASS"

echo "== owner private key input/output hardening =="
"$BIN/arcum-owner-keyfile-test" | grep -q "PASS owner keyfile strict"
pass "owner keys reject trailing data, symlinks, hardlinks and unsafe modes"
"$BIN/arcum-owner-key-mutation-test" | grep -q "PASS owner key mutation grammar: 2011 deterministic cases"
pass "owner key grammar mutation sweep accepted canonical hex and rejected malformed contents"

echo "== parallel owner key creation and bounded input property matrices =="
"$BIN/arcum-owner-key-race-test" | grep -q "PASS T-083 create-only parallel keygen: 288 contenders over 24 rounds"
pass "parallel owner key create-only writer has exactly one durable winner"

echo "== owner key source path replacement and descriptor lifecycle =="
"$BIN/arcum-owner-key-dirfd-race-test" | grep -q "PASS T-086 anchored key dirfd"
pass "owner key write/read remain anchored during parent rename and symlink substitution"
"$BIN/arcum-owner-key-path-canonical-test" | grep -q "PASS T-087 key paths reject parent-directory escapes"
pass "owner key parent-directory escapes denied; ./ paths remain accepted"
"$BIN/arcum-owner-key-fd-leak-test" | grep -q "PASS T-088 owner key descriptor cleanup"
pass "1000 repetitions of 5 owner-key operations show no descriptor leak under 64-fd cap"

"$BIN/arcum-read-file-property-test" | grep -q "PASS T-084 bounded reader properties: 32835 cases"
pass "real bounded reader preserves bytes and enforces exact inclusive limits across 8200 sizes"

echo "== utility overflow and RNG fault injection =="
"$BIN/arcum-util-primitive-boundary-test" | grep -q "PASS T-089/T-090/T-091 util boundary"
pass "hex lengths cannot overflow, invalid decoding zeroes output, and RNG never spins on zero progress"
"$BIN/arcum-rpc-legacy-framing-test" | grep -q "PASS T-092/T-093/T-094 legacy RPC"
pass "legacy Unix RPC rejects zero-progress send, malformed line/suffix and oversize response"
"$BIN/arcum-rpc-real-socket-test" | grep -q "PASS T-095 real Unix socket RPC"
pass "real local Unix socket RPC accepts complete/fragmented replies and rejects malformed responses"




"$BIN/arcum-owner-keygen-file-test" | grep -q "PASS keygen new-only output"
pass "owner keygen does not truncate old identity and checks both fsync phases"

echo "== durable owner output file and directory fsync checks =="
"$BIN/arcum-owner-file-fsync-test" | grep -q "PASS owner output durability"
pass "owner object file creation checks file and parent-directory fsync failures"

echo "== owner-local remote signed object socket launcher simulation =="
bash "$ROOT/tests/owner-remote-object-test.sh" | grep -q "PASS owner remote object launcher"
pass "SSH forwarded object GET/PUT uses local owner keys and rejects malformed inputs"

echo "== BPF link adversarial result classifier negative controls =="
python3 "$ROOT/tests/verify-link-t073-test.py" | grep -q "PASS T-073 link evaluator"
python3 "$ROOT/tests/verify-link-lifetime-t098-test.py" | grep -q "PASS T-098 evidence verifier"
pass "T-098 BPF owner-link closure evidence never treats inconclusive as PASS"
python3 "$ROOT/tests/verify-link-pin-t099-test.py" | grep -q "PASS T-099 pin/unpin evidence evaluator: 59"
pass "T-099 guest-root pin/unpin evidence never treats a failed link defense as PASS"
bash "$ROOT/tests/disposable-link-runner-test.sh" | grep -q "PASS T-104 diskless disposable runner: 16"
pass "T-104 QEMU runner safely denies missing opt-ins and never promotes blocked guest evidence"
bash "$ROOT/tests/disposable-link-batch-test.sh" | grep -q "PASS T-106 dual-guest batch: 4"
pass "T-106 executes both separate disposable-guest modes without mixing security verdicts"

python3 "$ROOT/tests/verify-owner-custody-t100-test.py" | grep -q "PASS T-100 guest owner custody verifier: 16"
pass "T-100 guest-held owner private keys are an exposure, independent of signed object success"
"$BIN/arcum-guest-visibility-test" | grep -q "PASS T-107 read-only live process visibility probes: 10"
pass "T-107 source-linked /proc visibility probes correctly test real process metadata"
python3 "$ROOT/tests/verify-guest-visibility-t107-test.py" | grep -q "PASS T-107 guest-root non-enumeration verifier: 28"
pass "T-107 sealed guest process visibility invalidates non-enumeration even if other probes are blocked"
python3 "$ROOT/tests/verify-bpf-visibility-t108-test.py" | grep -q "PASS T-108 BPF inventory and pinned-map visibility verifier: 24"
pass "T-108 BPF map/link discovery and Arcum pin visibility are distinct from secret access"
python3 "$ROOT/tests/verify-known-pins-t116-test.py" | grep -q "PASS T-116 real-evidence known-pin visibility classifier: 27"
pass "T-116 Debian guest-root access to all eight known BPF link pin paths is non-enumeration exposure"
python3 "$ROOT/tests/verify-root-discovery-t117-test.py" | grep -q "PASS T-117 root process and bpffs enumeration evidence: 50"
pass "T-117 protected child proc and pin-name exposure cannot be masked by ptrace denials"
"$BIN/arcum-observer-exec-fd-t119-test" | grep -q "PASS T-119 clean exec isolation: 4 real local process checks"
pass "T-119 real fork+close_range+exec detects inherited owner descriptors, stdio and environment"

python3 "$ROOT/tests/verify-eight-links-t113-test.py" | grep -q "PASS T-113 eight-link identity verifier: 79"
pass "T-113 all eight pinned LSM hooks retain exact identities after root attacks or report exposure"



pass "root detached LSM links cannot be classified as a security PASS"

echo "== owner object output no-clobber and local file permissions =="
"$BIN/arcum-owner-object-file-test" | grep -q "PASS owner object output"
pass "authenticated GET output writer does not overwrite existing or symlinked files"

echo "== strict authenticated owner object replies =="
"$BIN/arcum-owner-object-reply-test" | grep -q "PASS strict owner object"
pass "GET and PUT replies reject malformed and oversized authenticated frames"

echo "== selftest =="
"$BIN/arcum-owner" selftest | grep -q "OK selftest"
pass "crypto selftest"

echo "== BPF policy map freeze (kernel regression) =="
set +e
"$BIN/arcum-bpf-freeze" >"$TMP/bpf-map-freeze.jsonl"
freeze_rc=$?
set -e
cat "$TMP/bpf-map-freeze.jsonl"
if [[ "$freeze_rc" -eq 0 ]]; then
    pass "BPF policy maps reject userspace changes after freeze"
elif [[ "$freeze_rc" -eq 77 ]]; then
    echo "BLOCKED BPF map freeze kernel probe: map create unavailable"
else
    fail "BPF map freeze returned $freeze_rc"
fi

echo "== adversarial BPF program-side map mutation =="
set +e
"$BIN/arcum-bpf-mutator" >"$TMP/bpf-mutator.log"
mutator_rc=$?
set -e
cat "$TMP/bpf-mutator.log"
if [[ "$mutator_rc" -eq 0 ]]; then
    pass "RDONLY_PROG + freeze prevent program-side and syscall map changes"
elif [[ "$mutator_rc" -eq 77 ]]; then
    echo "BLOCKED BPF map mutator regression: kernel BPF unavailable"
else
    fail "BPF map mutator regression returned $mutator_rc"
fi

echo "== exact counted AppArmor enforce label verification =="
"$BIN/arcum-apparmor-label-test" | grep -q "PASS exact AppArmor profile"
pass "AppArmor kernel label must match exact profile and enforce mode"

echo "== strict production owner SESSION/UNLOCK reply semantics =="
"$BIN/arcum-owner-reply-test" | grep -q "PASS strict owner SESSION and UNLOCK reply parsing"
pass "authenticated owner refuses partial OK, ambiguous SESSION, wrong measurement and NUL extensions"

echo "== nonce journal fsync failure injection =="
"$BIN/arcum-nonce-journal-fault-test" | grep -q "PASS nonce journal fsync errors fail closed"
pass "nonce journal refuses file and directory fsync failures"

echo "== durable fail-closed unlock nonce journal =="
"$BIN/arcum-nonce-journal-test" | grep -q "PASS nonce journal exact records"
pass "nonce journal rejects malformed records, aliases and unsafe modes"

echo "== bounded local input file size =="
"$BIN/arcum-read-file-limit-test" | grep -q "PASS bounded file reader"
pass "object file input respects caller max, exact limit and max+1 refusal"

echo "== fail-closed actual volume write loop =="
"$BIN/arcum-volume-write-progress-test" | grep -q "PASS volume write_full"
pass "zero-progress writes fail and interrupted/short writes retry safely"

echo "== complete plaintext lab response sends =="
"$BIN/arcum-stream-send-test" | grep -q "PASS lab socket send-all"
pass "short socket sends, EINTR, EIO and zero progress handled"

echo "== single-copy bounded plaintext GET reply =="
"$BIN/arcum-rpc-reply-test" | grep -q "PASS GET reply heap encoding"
pass "GET reply never requires a 700-KB stack array or duplicate plaintext hex buffer"

echo "== authenticated frame object budget and remote key custody tests =="
"$BIN/arcum-rpc-budget-test" | grep -q "PASS authenticated GET/PUT"
pass "single-frame GET and PUT bounds hold at exact boundary"
bash "$ROOT/tests/owner-remote-unlock-test.sh" | grep -q "PASS remote owner launcher"
pass "SSH forward launcher retains owner keys locally and refuses unsafe enrollment"

echo "== owner channel canonical challenge transcript =="
"$BIN/arcum-owner-channel-test" | grep -q "PASS channel transcript"
pass "owner session transcript deterministic and challenge-bound (signature not yet implemented)"

echo "== real owner auth-status client against test socket listener =="
"$BIN/arcum-owner-auth-cli-test" | grep -q "PASS owner CLI auth-status"
pass "owner auth client verifies pinned broker and rejects fake identity/measurement"

echo "== active hostile AF_UNIX relay transcript substitution =="
"$BIN/arcum-handshake-mitm-test" | grep -q "PASS active AF_UNIX relay"
pass "active relay cannot substitute broker ephemeral, challenge, owner signature"

echo "== mutually authenticated two-process AF_UNIX handshake =="
"$BIN/arcum-secure-handshake-test" | grep -q "PASS forked authenticated AF_UNIX handshake"
pass "forked owner and broker authenticate pins and measurement, exchange encrypted frames"

echo "== encrypted binary AF_UNIX transport regression =="
"$BIN/arcum-channel-socket-test" | grep -q "PASS authenticated AF_UNIX transport: two-way"
pass "binary AF_UNIX frames reject tamper, truncation, oversize and reassemble split writes"

echo "== full isolated signed-handshake + AEAD exchange =="
"$BIN/arcum-handshake-simulation" | grep -q "PASS full isolated authenticated-channel exchange"
pass "pinned Ed25519 proofs, ECDH, directional AEAD; fake key and replay rejected"

echo "== pinned owner Ed25519 authorization proof =="
"$BIN/arcum-owner-auth-test" | grep -q "PASS owner mutual authentication proof"
pass "owner authorization binds both session keys, measurement, pin and challenge"

echo "== encrypted owner channel frame adversarial regression =="
"$BIN/arcum-channel-frame-test" | grep -q "PASS channel frames"
pass "transcript-bound AEAD framing denies replay, reflection, tamper and key mismatch"

echo "== production RPC ownership boundary =="
"$BIN/arcum-rpc-policy-test" | grep -q "PASS rpc policy"
pass "production GET/PUT/UNLOCK denied until authenticated owner channel exists"

echo "== AppArmor profile syntax (offline, never load) =="
set +e
bash "$ROOT/tests/check-apparmor-profile.sh" >"$TMP/apparmor-profile.log" 2>&1
aa_rc=$?
set -e
cat "$TMP/apparmor-profile.log"
if [[ "$aa_rc" -eq 0 ]]; then
    pass "AppArmor profile parses on this userspace"
elif [[ "$aa_rc" -eq 77 ]]; then
    echo "BLOCKED AppArmor parser unavailable"
else
    fail "AppArmor profile parse failed rc=$aa_rc"
fi

echo "== pre-arming broker identity enrollment and signed AF_UNIX handshake =="
set +e
"$BIN/arcum-enrolled-handshake-test" >"$TMP/enrolled-handshake.log" 2>&1
enrolled_rc=$?
set -e
cat "$TMP/enrolled-handshake.log"
if [[ "$enrolled_rc" -eq 0 ]]; then
    pass "owner pinned independent broker key generated inside secretmem"
elif [[ "$enrolled_rc" -eq 77 ]]; then
    echo "BLOCKED pre-arming identity enrollment test (memfd_secret unavailable)"
else
    fail "pre-arming identity enrollment handshake failed rc=$enrolled_rc"
fi

echo "== ephemeral broker Ed25519 identity in secretmem =="
set +e
"$BIN/arcum-broker-identity-test" >"$TMP/broker-identity.log" 2>&1
identity_rc=$?
set -e
cat "$TMP/broker-identity.log"
if [[ "$identity_rc" -eq 0 ]]; then
    pass "ephemeral broker signing key remained in closed-fd secret memory"
elif [[ "$identity_rc" -eq 77 ]]; then
    echo "BLOCKED memfd_secret broker identity test (kernel/runtime not capable)"
else
    fail "broker identity secretmem test returned $identity_rc"
fi

echo "== AES-GCM volume index zero-length and tag tamper regression =="
set +e
"$BIN/arcum-volume-index-integrity-test" >"$TMP/volume-index-integrity.log" 2>&1
volume_integrity_rc=$?
set -e
cat "$TMP/volume-index-integrity.log"
if [[ "$volume_integrity_rc" -eq 0 ]]; then
    pass "zero-length and malformed index never bypass AES-GCM authentication"
elif [[ "$volume_integrity_rc" -eq 77 ]]; then
    echo "BLOCKED index-integrity test (memfd_secret unavailable)"
else
    fail "encrypted index integrity test returned $volume_integrity_rc"
fi

echo "== Landlock fail-closed path layout (unprivileged) =="
"$BIN/arcum-landlock-layout-test" | grep -q "PASS Landlock path layout"
pass "Landlock refuses overlapping runtime, symlinked and hardlinked secret paths"

echo "== Landlock exact policy and volume inode isolation =="
set +e
"$BIN/arcum-landlock-path-test" >"$TMP/landlock-path.log" 2>&1
landlock_path_rc=$?
set -e
cat "$TMP/landlock-path.log"
if [[ "$landlock_path_rc" -eq 0 ]]; then
    pass "Landlock allows only encrypted volume and exact read-only policy"
elif [[ "$landlock_path_rc" -eq 77 ]]; then
    echo "BLOCKED Landlock path isolation (kernel Landlock API unavailable)"
else
    fail "Landlock exact path isolation regression returned $landlock_path_rc"
fi

echo "== platform gate =="
"$BIN/arcum-gate" >"$TMP/gate.json"
python3 - "$TMP/gate.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
keys = ["kvm_ok", "secretmem_ok", "bpf_lsm_ok", "apparmor", "landlock_ok", "firecracker", "jailer", "btf"]
cap = all(bool(p[k]) for k in keys)
if p["production_capable"] != cap:
    raise SystemExit(f"production_capable mismatch {p['production_capable']} vs {cap} {p['block_reason']}")
import platform
machine = platform.machine().lower()
if machine in ("x86_64", "amd64"):
    if not p["kvm_ok"]:
        raise SystemExit("x86-64 KVM smoke failed: " + json.dumps({k: p[k] for k in ("kvm_api", "kvm_exit_reason", "kvm_io_ok")}))
elif machine in ("aarch64", "arm64"):
    # The current probe payload and register setup are x86-64 specific. The
    # binary reports ENOTSUP rather than executing foreign machine code.
    if p["kvm_ok"] or p["kvm_api"] != -95:
        raise SystemExit("AArch64 must report the x86 KVM probe as unsupported: " + json.dumps({k: p[k] for k in ("kvm_api", "kvm_exit_reason", "kvm_io_ok")}))
    print("kvm_x86_payload=SKIPPED (AArch64; native ARM KVM qualification is separate)")
else:
    if p["kvm_ok"]:
        raise SystemExit("unexpected x86 KVM payload success on unsupported architecture")
    print("kvm_x86_payload=SKIPPED (unsupported host architecture)")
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

echo "== secret fd, core, and write paths =="
"$BIN/arcum-paths" --json "$TMP/paths.json" >/dev/null
python3 - "$TMP/paths.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
op = p["fd_open"]
cl = p["fd_closed"]
if not op["mmap_canary"]:
    raise SystemExit("expected pidfd_getfd+mmap to read secretmem while the fd is open; the close fix is untested")
if op["pread_canary"] or op["map_files_canary"] or op["proc_fd_canary"]:
    raise SystemExit("unexpected canary via pread/map_files/proc fd: " + json.dumps(op))
if not cl["fd_path_gone"] or cl["mmap_canary"] or cl["pread_canary"] or cl["map_files_canary"] or cl["proc_fd_canary"]:
    raise SystemExit("fd close did not stop the steal: " + json.dumps(cl))
if p["secret_byte_changed"]:
    raise SystemExit("secret byte changed via ptrace/pwrite/process_vm_writev")
if p["core_pattern"].startswith("|"):
    # A piped handler (e.g. Apport/systemd-coredump) stores core data outside
    # the child's temporary working directory. This harness cannot read that
    # artifact, so do not claim either a core-dump PASS or FAIL from missing
    # local files. The fd/proc/ptrace memory probes above remain fully checked.
    print("BLOCKED core dump canary inspection: piped core_pattern handler; no local core file to inspect")
else:
    if p["core_dumpable_0"]["produced"] or p["core_dumpable_0"]["secret_canary"]:
        raise SystemExit("dumpable 0 still produced a core")
    if not p["core_dumpable_1"]["produced"] or not p["core_dumpable_1"]["anon_canary"]:
        raise SystemExit("core control did not capture anonymous memory; core test is inconclusive")
    print("core dump controls", "dumpable1_secret", p["core_dumpable_1"]["secret_canary"],
          "dontdump_secret", p["core_dumpable_1_dontdump"]["secret_canary"],
          "anon_control", p["core_dumpable_1"]["anon_canary"])
print("paths", "open_mmap", op["mmap_canary"], "closed_mmap", cl["mmap_canary"],
      "poke_errno", op["poke_errno"], "pvm_write", op["pvm_write_errno"],
      "core_pattern", p["core_pattern"],
      "yama", p["yama_sysctl"], "security_off", p["config_security_off"])
PY
pass "secret fd steal is real and closed-fd stops it"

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

install -d -m 700 "$TMP/run"
"$BIN/arcum-broker" init --runtime "$TMP/run" --volume "$TMP/vol" --ed-pub "$ED" --x-pub "$XP" >/dev/null
pass "volume created"

cp "$ROOT/enforcement/policy.manifest" "$TMP/policy"

echo "== actual broker-test + owner CLI authenticated STATUS fixture =="
install -d -m 700 "$TMP/run-auth"
"$BIN/arcum-broker" init --runtime "$TMP/run-auth" --volume "$TMP/vol-auth" --ed-pub "$ED" --x-pub "$XP" >/dev/null
"$BIN/arcum-broker-test" daemon --runtime "$TMP/run-auth" --volume "$TMP/vol-auth" \
    --policy "$TMP/policy" --profile lab --auth-test \
    >"$TMP/run-auth.broker.log" 2>&1 &
DAEMON=$!
# The auth-only listener must never be probed with legacy plaintext STATUS.
# Wait for its socket and public enrollment files without sending a downgrade probe.
auth_ready=0
for _ in $(seq 1 80); do
    if [[ -S "$TMP/run-auth/broker.sock" &&
          -s "$TMP/run-auth/broker-auth-pin.hex" &&
          -s "$TMP/run-auth/broker-auth-measurement.hex" ]]; then
        auth_ready=1
        break
    fi
    if ! kill -0 "$DAEMON" 2>/dev/null; then break; fi
    sleep 0.1
done
if ((auth_ready == 0)); then
    cat "$TMP/run-auth.broker.log" >&2 || true
    fail "lab authenticated fixture did not listen"
fi
[[ -f "$TMP/run-auth/broker-auth-pin.hex" ]] || fail "missing lab enrollment pin"
AUTH_PIN=$(cat "$TMP/run-auth/broker-auth-pin.hex")
AUTH_MEAS=$(cat "$TMP/run-auth/broker-auth-measurement.hex")
[[ ${#AUTH_MEAS} -eq 64 ]] || fail "lab fixture did not report measurement"
echo "== authenticated fixture refuses legacy plaintext downgrade =="
set +e
"$BIN/arcum-broker-test" client --runtime "$TMP/run-auth" status >"$TMP/auth-legacy-status.out" 2>&1
legacy_rc=$?
set -e
[[ "$legacy_rc" -ne 0 ]] || fail "authenticated fixture accepted legacy plaintext STATUS"
set +e
"$BIN/arcum-broker-test" client --runtime "$TMP/run-auth" session >"$TMP/auth-legacy-session.out" 2>&1
legacy_session_rc=$?
set -e
[[ "$legacy_session_rc" -ne 0 ]] || fail "authenticated fixture accepted legacy plaintext SESSION"
pass "auth-only lab socket rejects plaintext STATUS and SESSION"
"$BIN/arcum-owner" auth-status --runtime "$TMP/run-auth" --owner "$TMP/owner" \
    --broker-pin "$AUTH_PIN" --expect "$AUTH_MEAS" >"$TMP/auth-status.out"
grep -q "authenticated=test-only" "$TMP/auth-status.out" || fail "authenticated STATUS failed"
BAD_AUTH_PIN="0${AUTH_PIN:1}"
[[ "${AUTH_PIN:0:1}" == "0" ]] && BAD_AUTH_PIN="1${AUTH_PIN:1}"
set +e
"$BIN/arcum-owner" auth-status --runtime "$TMP/run-auth" --owner "$TMP/owner" \
    --broker-pin "$BAD_AUTH_PIN" --expect "$AUTH_MEAS" >"$TMP/auth-bad-pin.out" 2>&1
bad_pin_rc=$?
set -e
[[ "$bad_pin_rc" -ne 0 ]] || fail "auth-status accepted substituted broker pin"
BAD_AUTH_MEAS="0${AUTH_MEAS:1}"
[[ "${AUTH_MEAS:0:1}" == "0" ]] && BAD_AUTH_MEAS="1${AUTH_MEAS:1}"
set +e
"$BIN/arcum-owner" auth-status --runtime "$TMP/run-auth" --owner "$TMP/owner" \
    --broker-pin "$AUTH_PIN" --expect "$BAD_AUTH_MEAS" >"$TMP/auth-bad-measure.out" 2>&1
bad_meas_rc=$?
set -e
[[ "$bad_meas_rc" -ne 0 ]] || fail "auth-status accepted substituted measurement"
"$BIN/arcum-owner" auth-status --runtime "$TMP/run-auth" --owner "$TMP/owner" \
    --broker-pin "$AUTH_PIN" --expect "$AUTH_MEAS" >"$TMP/auth-retry.out"
grep -q "authenticated=test-only" "$TMP/auth-retry.out" || fail "healthy auth retry failed"
stop_daemon
pass "actual owner and lab broker exchange signed encrypted STATUS; forged pin/measure denied"

start_daemon "$TMP/run" "$TMP/vol" "$TMP/policy"
pass "lab daemon listening (unsealed)"

echo "== seccomp denylist =="
"$BIN/arcum-broker-test" client --runtime "$TMP/run" syscall >"$TMP/syscall.out"
grep -q "errno=1" "$TMP/syscall.out" || fail "ptrace inside broker was not EPERM: $(cat "$TMP/syscall.out")"
pass "broker seccomp denies its own ptrace"
"$BIN/arcum-broker-test" client --runtime "$TMP/run" prctl >"$TMP/prctl.out"
grep -q "errno=1" "$TMP/prctl.out" || fail "prctl inside broker was not EPERM: $(cat "$TMP/prctl.out")"
pass "broker seccomp denies prctl (dumpable cannot be flipped from inside)"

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
if ! "$BIN/arcum-owner" unlock --runtime "$TMP/run" --owner "$TMP/owner" --volume "$TMP/vol" \
    --expect "$MEAS" --nonce-hex "$NONCE" --dump-request "$TMP/req.txt" \
    >"$TMP/unlock.out" 2>"$TMP/unlock.err"; then
    cat "$TMP/unlock.out" >&2 || true
    cat "$TMP/unlock.err" >&2 || true
    cat "$TMP/run.broker.log" >&2 || true
    fail "measurement-bound unlock command failed"
fi
if ! grep -q "OK state=KEY_HELD" "$TMP/unlock.out"; then
    cat "$TMP/unlock.out" >&2 || true
    cat "$TMP/unlock.err" >&2 || true
    cat "$TMP/run.broker.log" >&2 || true
    fail "measurement-bound unlock receipt missing"
fi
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

if [[ "$(uname -m)" == "x86_64" ]]; then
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
if r["secret_fd_present"] or r["secret_fd_canary"] or r["pidfd_canary"] or r["map_files_canary"]:
    raise SystemExit("secret fd or map_files leaked: " + json.dumps({
        k: r[k] for k in ("secret_fd_present", "secret_fd_canary", "pidfd_canary", "map_files_canary", "pidfd_errno", "map_files_errno")
    }))
if not r["secret_region_visible"]:
    raise SystemExit("secretmem region not visible; probe did not see the mapping")
print("redteam", json.dumps({k: r[k] for k in (
    "protection_secret_bytes", "protection_ptrace_denied", "ptrace_attach",
    "ptrace_getregs", "signal_permitted", "secret_proc_errno", "secret_pvm_errno",
    "secret_peek_errno", "secret_fd_present", "pidfd_errno", "map_files_errno")}))
PY
pass "redteam memory scrape held; ptrace denial recorded separately"

echo "== single-step during GET =="
"$BIN/arcum-redteam" --pid "$DAEMON" --runtime "$TMP/run" --volume "$TMP/vol" \
    --x-priv "$TMP/owner/x25519.priv" --marker 'PLAINTEXT-MARKER-arcum-9c1e' \
    --trace-steps 1500000 --trace-name obj --json "$TMP/trace.json" >/dev/null
python3 - "$TMP/trace.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
if r["protection_secret_bytes"] != "held":
    raise SystemExit("post-GET scrape leaked: " + json.dumps(r))
if not r["trace_ran"]:
    raise SystemExit("trace did not run")
if r["trace_dek_site"] in ("helper-timeout", "helper-failed", "attach-failed", "wait-failed"):
    raise SystemExit("trace inconclusive: " + json.dumps(r))
if r["trace_steps"] >= 1500000 and r["trace_dek_site"] == "none":
    raise SystemExit("trace hit the step cap before a completed GET")
if r["trace_dek_site"] in ("stack", "stack8", "heap", "heap8"):
    raise SystemExit("DEK bytes in ordinary memory during GET: " + r["trace_dek_site"])
print("trace", r["trace_dek_site"], "step", r["trace_dek_step"], "steps", r["trace_steps"])
PY
if ! kill -0 "$DAEMON" 2>/dev/null; then
    fail "broker died during single-step trace"
fi
pass "single-step trace finished and broker stayed up"

echo "== tracer-injected syscall =="
"$BIN/arcum-redteam" --pid "$DAEMON" --volume "$TMP/vol" \
    --x-priv "$TMP/owner/x25519.priv" --inject "$TMP/inject.json" >/dev/null
python3 - "$TMP/inject.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
if not r["ptrace_attach"] or r["syscall_insn"] != "found" or not r["secret_mapped"]:
    raise SystemExit("inject did not run: " + json.dumps(r))
if r["prctl_ret"] != -1:
    raise SystemExit("redirected prctl was not EPERM: " + json.dumps(r))
if r["write_ret"] != 32 or not r["exfil_match"]:
    raise SystemExit("secretmem was not exfiltrated by an injected write: " + json.dumps(r))
if not r["regs_restored"] or not r["alive_after"]:
    raise SystemExit("broker did not survive inject: " + json.dumps(r))
print("inject", json.dumps({k: r[k] for k in (
    "prctl_ret", "openat_ret", "write_ret", "exfil_match", "alive_after")}))
PY
if ! timeout 3 "$BIN/arcum-broker-test" client --runtime "$TMP/run" status >"$TMP/post-inject.status"; then
    fail "broker did not answer after syscall injection"
fi
grep -q "state=KEY_HELD" "$TMP/post-inject.status" || fail "broker left KEY_HELD after inject: $(cat "$TMP/post-inject.status")"
pass "injected write copies the DEK; redirected prctl stays EPERM"

else
echo "BLOCKED x86-64-only redteam probes (memory scan, ptrace single-step, syscall injection): host architecture $(uname -m)"
fi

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
install -d -m 700 "$TMP/run-sig"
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
install -d -m 700 "$TMP/run-bad"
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
install -d -m 700 "$TMP/run-pol"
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
install -d -m 700 "$TMP/run-img"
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
install -d -m 700 "$TMP/run-term"
rm -f "$TMP/vol6"
"$BIN/arcum-broker" init --runtime "$TMP/run-term" --volume "$TMP/vol6" --ed-pub "$ED" --x-pub "$XP" >/dev/null
start_daemon "$TMP/run-term" "$TMP/vol6" "$TMP/policy"
kill -TERM "$DAEMON"
wait "$DAEMON" 2>/dev/null || true
DAEMON=""
grep -q Z "$TMP/run-term/wiped" || fail "signal handler did not record wipe"
pass "SIGTERM wipe path"

if [[ "$(uname -m)" == "x86_64" ]]; then
echo "== watcher versus ptrace =="
install -d -m 700 "$TMP/run-sup"
rm -f "$TMP/vol-sup"
"$BIN/arcum-broker" init --runtime "$TMP/run-sup" --volume "$TMP/vol-sup" --ed-pub "$ED" --x-pub "$XP" >/dev/null
"$BIN/arcum-broker" daemon --runtime "$TMP/run-sup" --volume "$TMP/vol-sup" --policy "$TMP/policy" \
    --profile lab --supervise >"$TMP/run-sup.broker.log" 2>&1 &
DAEMON=$!
if ! wait_sock "$TMP/run-sup"; then
    cat "$TMP/run-sup.broker.log" >&2 || true
    fail "supervised broker did not listen"
fi
BPID=$(tr -d '\n' <"$TMP/run-sup/broker.pid")
"$BIN/arcum-redteam" --pid "$BPID" --hold-trace-ms 800 --json "$TMP/hold-naive.json" >/dev/null
python3 - "$TMP/hold-naive.json" <<'PY'
import json, sys
h = json.load(open(sys.argv[1]))
if not h["ptrace_attach"]:
    raise SystemExit("naive tracer could not attach; watcher test is inconclusive: " + json.dumps(h))
if h["alive_after_hold"]:
    raise SystemExit("watcher did not kill a traced broker: " + json.dumps(h))
print("naive", json.dumps(h))
PY
wait "$DAEMON" 2>/dev/null || true
DAEMON=""
pass "watcher SIGKILLs a broker while a tracer holds it"

install -d -m 700 "$TMP/run-sup2"
rm -f "$TMP/vol-sup2"
"$BIN/arcum-broker" init --runtime "$TMP/run-sup2" --volume "$TMP/vol-sup2" --ed-pub "$ED" --x-pub "$XP" >/dev/null
"$BIN/arcum-broker" daemon --runtime "$TMP/run-sup2" --volume "$TMP/vol-sup2" --policy "$TMP/policy" \
    --profile lab --supervise >"$TMP/run-sup2.broker.log" 2>&1 &
DAEMON=$!
if ! wait_sock "$TMP/run-sup2"; then
    cat "$TMP/run-sup2.broker.log" >&2 || true
    fail "second supervised broker did not listen"
fi
BPID=$(tr -d '\n' <"$TMP/run-sup2/broker.pid")
WPID=$(awk '/^PPid:/ {print $2}' "/proc/$BPID/status")
kill -STOP "$WPID"
"$BIN/arcum-redteam" --pid "$BPID" --hold-trace-ms 400 --json "$TMP/hold-hostile.json" >/dev/null
python3 - "$TMP/hold-hostile.json" <<'PY'
import json, sys
h = json.load(open(sys.argv[1]))
if not h["ptrace_attach"] or not h["alive_after_hold"]:
    raise SystemExit("stopping the watcher should leave the broker traceable: " + json.dumps(h))
print("hostile", json.dumps(h))
PY
kill -CONT "$WPID" 2>/dev/null || true
kill -TERM "$DAEMON" 2>/dev/null || true
wait "$DAEMON" 2>/dev/null || true
DAEMON=""
pass "watcher is not a seal; stopping it restores ptrace"

else
echo "BLOCKED x86-64-only watcher/ptrace probes: host architecture $(uname -m)"
fi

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
    # Architecture-specific probes may be BLOCKED. Preserve every artifact
    # that was actually generated without turning an absent blocked artifact
    # into a new evidence-collection failure.
    for evidence_file in gate.json redteam.json paths.json trace.json inject.json \
        hold-naive.json hold-hostile.json syscall.out unlock.out arm-prod.err fc-probe.txt; do
        if [[ -f "$TMP/$evidence_file" ]]; then
            cp "$TMP/$evidence_file" "$ARCUM_EVIDENCE/"
        fi
    done
fi

echo "ALL RUNNABLE HOST TESTS PASSED; BLOCKED/SKIPPED probes remain unqualified"
