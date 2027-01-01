#!/bin/sh
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Existing platform ZHIP + canonical signed AMF, disposable native SSDB.
set -eu
[ "$#" -eq 0 ] || { echo "usage: SSDB_BIN=... SSDB_SHA256=... ZH_PLATFORM_LAB_WORKER=... ZH_PLATFORM_LAB_WORKER_SHA=... $0" >&2; exit 2; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
# Optional native Auth uses the pinned source requiring stable Rust 1.95.0.
# Select only an already installed private toolchain before any fixture write.
if [ "${AMF_PLATFORM_NATIVE_AUTH:-0}" = 1 ]; then
    native_auth_bin=$(python3 -IB "$root/scripts/native-auth-toolchain.py") || exit 2
    PATH="$native_auth_bin:$PATH"
    RUSTC="$native_auth_bin/rustc"
    export PATH RUSTC
fi
bin=$(realpath "${SSDB_BIN:?set verified SSDB CLI path}")
expected=${SSDB_SHA256:?set verified SSDB SHA256}
worker=$(realpath "${ZH_PLATFORM_LAB_WORKER:?set verified fixture worker}")
worker_sha=${ZH_PLATFORM_LAB_WORKER_SHA:?set verified worker SHA256}
case "$expected$worker_sha" in *[!0-9a-f]*) exit 2 ;; esac
[ "${#expected}" -eq 64 ] && [ "${#worker_sha}" -eq 64 ] && [ -x "$bin" ] && [ -x "$worker" ] || exit 2
[ "$(sha256sum < "$worker"|cut -d ' ' -f1)" = "$worker_sha" ] || exit 2
umask 077
dir=$(mktemp -d "${TMPDIR:-/tmp}/amf-platform-native.XXXXXXXX")
db="$dir/db"
authdb="$dir/auth-db"
cli="$dir/ssdb-cli"
pid=
authpid=
cleanup() {
    if [ -n "$authpid" ]; then
        timeout 15 "$cli" stop "$authdb" >/dev/null 2>&1 || kill "$authpid" 2>/dev/null || true
        wait "$authpid" 2>/dev/null || true
    fi
    if [ -n "$pid" ]; then
        timeout 15 "$cli" stop "$db" >/dev/null 2>&1 || kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp -- "$bin" "$cli"
chmod 700 "$cli"
[ "$(sha256sum < "$cli" | cut -d ' ' -f 1)" = "$expected" ] || exit 2
printf '%s\n' AMF_PLATFORM_NATIVE_V1 > "$dir/fixture-marker"
cd "$root"
case "${AMF_PLATFORM_NATIVE_AUTH:-0}" in
    0) features=platform-gateway ;;
    1) features=platform-gateway,native-auth ;;
    *) echo "invalid native Auth selector" >&2; exit 2 ;;
esac
case "${AMF_PLATFORM_EXTERNAL_STARTUP:-0}" in
    0) ;;
    1) [ "${AMF_PLATFORM_OWNER_TRUST:-0}" = 1 ] && [ "${AMF_PLATFORM_NATIVE_AUTH:-0}" = 0 ] && [ "${AMF_PLATFORM_R2D2:-0}" = 0 ] || exit 2
       [ "${AMF_PLATFORM_TEST_CASE:-mixed}" = mixed ] || exit 2
       features="$features,external-auth" ;;
    *) echo "invalid external startup selector" >&2; exit 2 ;;
esac
case "${AMF_PLATFORM_EXTERNAL_METRIC:-0}" in
    0) ;;
    1) [ "${AMF_PLATFORM_EXTERNAL_STARTUP:-0}" = 1 ] || exit 2
       features="$features,r2d2-provider" ;;
    *) exit 2 ;;
esac
case "${AMF_PLATFORM_R2D2:-0}" in
    0) ;;
    1) [ "${AMF_PLATFORM_OWNER_TRUST:-0}" = 1 ] || exit 2
       case "${AMF_PLATFORM_TEST_CASE:-mixed}" in mixed|local_cpu) ;; *) exit 2 ;; esac
       features="$features,r2d2-provider" ;;
    *) echo "invalid R2D2 fixture selector" >&2; exit 2 ;;
esac
case "${AMF_PLATFORM_ACTUAL_AUTH:-0}:${AMF_PLATFORM_ACTUAL_AUTH_AI:-0}" in
    0:0) ;;
    1:0) [ "${AMF_PLATFORM_EXTERNAL_STARTUP:-0}" = 1 ] &&
       [ "${AMF_PLATFORM_AUTH_RACK:-0}" = 1 ] &&
       [ "${AMF_PLATFORM_EXTERNAL_CPU:-0}" = 0 ] &&
       [ "${AMF_PLATFORM_EXTERNAL_METRIC:-0}" = 0 ] &&
       [ "${AMF_PLATFORM_PANEL_BROWSER:-0}" = 0 ] &&
       [ "${AMF_PLATFORM_REAL_TERMINAL_CLIENT:-0}" = 0 ] || exit 2
       [ -x "${AMF_PLATFORM_ACTUAL_AUTH_BIN:?verified independent Auth executable required}" ] || exit 2 ;;
    1:1) [ "${AMF_PLATFORM_EXTERNAL_STARTUP:-0}" = 1 ] &&
       [ "${AMF_PLATFORM_AUTH_RACK:-0}" = 1 ] &&
       [ "${AMF_PLATFORM_EXTERNAL_CPU:-0}" = 1 ] &&
       [ "${AMF_PLATFORM_EXTERNAL_METRIC:-0}" = 1 ] &&
       [ "${AMF_PLATFORM_REAL_TERMINAL_CLIENT:-0}" = 1 ] &&
       [ "${AMF_PLATFORM_PANEL_BROWSER:-0}" = 0 ] || exit 2
       [ -x "${AMF_PLATFORM_ACTUAL_AUTH_BIN:?verified independent Auth executable required}" ] || exit 2 ;;
    *) exit 2 ;;
esac
unset AMF_PLATFORM_AUTH_CONNECTION
case "${AMF_PLATFORM_AUTH_RACK:-0}" in
    0) ;;
    1) if [ "${AMF_PLATFORM_ACTUAL_AUTH:-0}" = 1 ]; then
           [ "${AMF_PLATFORM_NATIVE_AUTH:-0}" = 0 ] || exit 2
       else
           [ "${AMF_PLATFORM_NATIVE_AUTH:-0}" = 1 ] || exit 2
           features="$features,native-auth-rack"
       fi
       case "${AMF_PLATFORM_TEST_CASE:-mixed}" in mixed|local_cpu) ;; *) exit 2 ;; esac ;;
    *) echo "invalid persistent Auth fixture selector" >&2; exit 2 ;;
esac
# E5 cases are independent, fresh native Auth RACK fixtures. They
# deliberately exhaust the unchanged logical Auth budget; never run them
# with a browser, external network provider, metric, or a mixed CPU effect.
case "${AMF_PLATFORM_CPU_BUDGET_GAP:-0}" in
    0) ;;
    1) [ "${AMF_PLATFORM_NATIVE_AUTH:-0}" = 1 ] &&
       [ "${AMF_PLATFORM_AUTH_RACK:-0}" = 1 ] &&
       [ "${AMF_PLATFORM_TEST_CASE:-mixed}" = local_cpu ] &&
       [ "${AMF_PLATFORM_ASYNC:-0}" = 1 ] &&
       [ "${AMF_PLATFORM_R2D2:-0}" = 0 ] &&
       [ "${AMF_PLATFORM_EXTERNAL_STARTUP:-0}" = 0 ] &&
       [ "${AMF_PLATFORM_PANEL_BROWSER:-0}" = 0 ] || exit 2 ;;
    *) echo "invalid CPU budget gap selector" >&2; exit 2 ;;
esac
if [ "${AMF_PLATFORM_TEST_PHASE:-full}" = budget-logout ]; then
    [ "${AMF_PLATFORM_NATIVE_AUTH:-0}" = 1 ] &&
    [ "${AMF_PLATFORM_AUTH_RACK:-0}" = 1 ] &&
    [ "${AMF_PLATFORM_OWNER_TRUST:-0}" = 1 ] &&
    [ "${AMF_PLATFORM_TEST_CASE:-mixed}" = mixed ] &&
    [ "${AMF_PLATFORM_TEST_FAMILY:-all}" = ai ] &&
    [ "${AMF_PLATFORM_CPU_BUDGET_GAP:-0}" = 0 ] &&
    [ "${AMF_PLATFORM_R2D2:-0}" = 0 ] &&
    [ "${AMF_PLATFORM_EXTERNAL_STARTUP:-0}" = 0 ] &&
    [ "${AMF_PLATFORM_PANEL_BROWSER:-0}" = 0 ] || exit 2
fi
case "${AMF_PLATFORM_TEST_PROFILE:-debug}" in
    debug) set -- ;;
    release) set -- --release ;;
    *) echo "invalid test profile" >&2; exit 2 ;;
esac
# Optional browser gate uses the same private mixed-fixture child.
# No installation or caller-supplied owner CLI. The default stays headless.
platform_limit=180
if [ "${AMF_PLATFORM_ACTUAL_AUTH_AI:-0}" = 1 ]; then platform_limit=285; fi
unset AMF_PLATFORM_PANEL_CLI_SHA
case "${AMF_PLATFORM_PANEL_BROWSER:-0}" in
    0) ;;
    1|cpu-only)
        [ "${AMF_PLATFORM_EXTERNAL_STARTUP:-0}" = 1 ] &&
        [ "${AMF_PLATFORM_EXTERNAL_CPU:-0}" = 1 ] || exit 2
        if [ "$AMF_PLATFORM_PANEL_BROWSER" = cpu-only ]; then
            [ "${AMF_PLATFORM_EXTERNAL_METRIC:-0}" = 0 ] &&
            [ "${AMF_PLATFORM_R2D2:-0}" = 0 ] &&
            [ "${AMF_PLATFORM_STAGE_PREFS:-0}" = 0 ] &&
            [ "${AMF_PLATFORM_EXTERNAL_CPU_CASE-allowed}" = allowed ] || exit 2
            export AMF_PLATFORM_EXPLICIT_MODES=1
        else
            [ "${AMF_PLATFORM_EXTERNAL_METRIC:-0}" = 1 ] || exit 2
        fi
        python3 -c 'from playwright.sync_api import sync_playwright'
        timeout 180 cargo build "$@" --locked --offline --manifest-path "$root/../../components/mini-horizon/Cargo.toml" \
            --bin mini-horizon-local-pair --message-format=json > "$dir/owner-build.json"
        owner_cli=$(python3 - "$dir/owner-build.json" <<'PYCODE'
import json, sys
with open(sys.argv[1]) as stream:
    messages = [json.loads(line) for line in stream]
paths = [m["executable"] for m in messages if m.get("reason") == "compiler-artifact"
         and m["target"]["name"] == "mini-horizon-local-pair" and m.get("executable")]
if len(paths) != 1:
    raise SystemExit("missing or ambiguous owner executable")
print(paths[0])
PYCODE
        )
        cp -- "$owner_cli" "$dir/owner-cli"
        chmod 700 "$dir/owner-cli"
        AMF_PLATFORM_PANEL_CLI_SHA=$(sha256sum < "$dir/owner-cli" | cut -d ' ' -f1)
        export AMF_PLATFORM_PANEL_CLI_SHA
        platform_limit=285
        ;;
    *) echo "invalid browser selector" >&2; exit 2 ;;
esac
if [ "${AMF_PLATFORM_REAL_TERMINAL_CLIENT:-0}" = 1 ]; then
    [ "${AMF_PLATFORM_EXTERNAL_METRIC:-0}" = 1 ] || exit 2
    (cd "$root/../../apps/arcum-terminal-v4" &&
     if [ -n "${AMF_PLATFORM_TERMINAL_TEST_TARGET:-}" ]; then
         export CARGO_TARGET_DIR="$AMF_PLATFORM_TERMINAL_TEST_TARGET"
     fi &&
     timeout 180 cargo test --release --offline --locked -p arcum-zh-host --bin arcum-zh-host --no-run --message-format=json) > "$dir/terminal-test.json"
    terminal_test=$(python3 - "$dir/terminal-test.json" <<'PYCODE'
import json,sys
paths=[]
for line in open(sys.argv[1]):
 try: v=json.loads(line)
 except ValueError: continue
 if v.get("reason")=="compiler-artifact" and v.get("target",{}).get("name")=="arcum-zh-host" and v.get("profile",{}).get("test") and v.get("executable"):
  paths.append(v["executable"])
assert len(paths)==1
print(paths[0])
PYCODE
    )
    export AMF_PLATFORM_REAL_TERMINAL_TEST_BIN="$terminal_test"
    AMF_PLATFORM_REAL_TERMINAL_TEST_SHA=$(sha256sum < "$terminal_test" | cut -d ' ' -f 1)
    export AMF_PLATFORM_REAL_TERMINAL_TEST_SHA
fi
timeout 180 cargo test "$@" --locked --offline --features "$features" --test platform_gateway --no-run
timeout 30 "$cli" init "$db" >/dev/null
# Explicit bounded budget solely for three-family synthetic integration.
# The cumulative test exposed native scan rejection even at 2048; retain 512.
# no production authority or runtime admission check is changed.
connection=$(timeout 30 "$cli" enroll "$db" amfplatform private wake_maximum=512 records=64 first_row=1 last_row=18446744073709551615)
timeout 30 "$cli" table "$db" amfplatform create amf-platform-lab "!text" bytes >/dev/null
if [ "${AMF_PLATFORM_EXTERNAL_METRIC:-0}" = 1 ]; then
    timeout 30 "$cli" table "$db" amfplatform create r2d2-governance "!text" bytes >/dev/null
fi
case "$(realpath "$connection")" in "$db"/*) ;; *) exit 1;; esac
"$cli" serve "$db" > "$dir/engine.log" 2>&1 &
pid=$!
i=0
until [ -S "$db/apps/amfplatform/nsoe.sock" ]; do
    kill -0 "$pid" 2>/dev/null && [ "$i" -lt 150 ] || { echo "disposable SSDB failed to start" >&2; exit 1; }
    i=$((i+1))
    sleep 0.1
done
if [ "${AMF_PLATFORM_AUTH_RACK:-0}" = 1 ]; then
    # Separate disposable, bounded integration enrollment. The original
    # 30-wake Auth persistence gate is independently tested in Arcum Auth;
    # this one window covers tenant provisioning plus multiple AMF calls.
    # Never alter the enrolled production or existing AMF rack policy.
    timeout 30 "$cli" init "$authdb" >/dev/null
    authconnection=$(timeout 30 "$cli" enroll "$authdb" arcauth private wake_maximum=512 records=64)
    timeout 30 "$cli" policy "$authdb" arcauth request_bytes=8192 output_bytes=8192 >/dev/null
    case "$(realpath "$authconnection")" in "$authdb"/*) ;; *) exit 1;; esac
    "$cli" serve "$authdb" > "$dir/auth-engine.log" 2>&1 &
    authpid=$!
    i=0
    until [ -S "$authdb/apps/arcauth/nsoe.sock" ]; do
        kill -0 "$authpid" 2>/dev/null && [ "$i" -lt 150 ] || { echo "disposable Auth SSDB failed to start" >&2; exit 1; }
        i=$((i+1))
        sleep 0.1
    done
    export AMF_PLATFORM_AUTH_CONNECTION="$authconnection"
fi
case "${AMF_PLATFORM_TEST_CASE:-mixed}" in
    mixed) test_name=actual_platform_ipc_signed_three_families_and_current_scope ;;
    local_cpu) test_name=actual_platform_local_cpu_with_signed_manifest ;;
    *) echo "invalid native platform test selector" >&2; exit 2 ;;
esac
AMF_PLATFORM_LAB_ROOT="$dir" AMF_PLATFORM_LAB_CONNECTION="$connection" AMF_PLATFORM_LAB_WORKER="$worker" AMF_PLATFORM_LAB_WORKER_SHA="$worker_sha" \
    timeout "$platform_limit" cargo test "$@" --locked --offline --features "$features" --test platform_gateway "$test_name" -- --ignored --exact --nocapture
timeout 20 "$cli" stop "$db" >/dev/null
wait "$pid"
pid=
test ! -S "$db/apps/amfplatform/nsoe.sock"
if [ -n "$authpid" ]; then
    timeout 20 "$cli" stop "$authdb" >/dev/null
    wait "$authpid"
    authpid=
    test ! -S "$authdb/apps/arcauth/nsoe.sock"
fi
