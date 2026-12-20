#!/bin/sh
# Verify the canonical service build; a socket-host lab run is explicit.
set -eu
usage() {
    printf '%s\n' "Usage: sh ci/check-ssdb-service.sh PATH_TO_EXACT_SSDB_SOURCE [--restart-only|--live|--provider-live|--export-restart-checks ABSOLUTE_TAR]" >&2
    exit 2
}
[ "$#" -ge 1 ] && [ "$#" -le 3 ] || usage
mode=${2:-}
case "$mode" in
    "") [ "$#" -eq 1 ] || usage ;;
    --restart-only|--live|--provider-live) [ "$#" -eq 2 ] || usage ;;
    --export-restart-checks)
        [ "$#" -eq 3 ] || usage
        case "$3" in /*) ;; *) usage ;; esac
        ;;
    *) usage ;;
esac
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)/ci
case "$mode" in
    --restart-only|--live|--provider-live) python3 "$here/check-ssdb-live-tmp.py" ;;
esac
source_dir=$(CDPATH= cd -- "$1" && pwd -P)
lab=$(mktemp -d)
trap 'rm -rf -- "$lab"' EXIT
python3 "$here/copy-pinned-fixture.py" "$here/fixtures/ssdb-service-batch402.blobs" "$source_dir" "$lab"
cp -- "$here/fixtures/ssdb_service_smoke.rs" "$lab/crates/ssdb-reception/tests/v2_service_smoke.rs"
support="$lab/crates/ssdb-reception/tests/v2_support"
mkdir -p "$support"
cp -- "$here/../examples/provider_peer/isolation.rs" "$support/"
# Compile V2 with its own lock. Link it only into the integration test.
cargo +1.89.0 build --locked --offline --lib \
    --manifest-path "$here/../Cargo.toml" --target-dir "$lab/horizon-target"
cd "$lab"
cargo +1.89.0 build --locked --offline -p ssdb-desk -p ssdb-guardian
cargo +1.89.0 test --locked --offline -p ssdb-reception --test app_flow libssdb_frames_and_proofs_match_the_engine -- --exact
cargo +1.89.0 test --locked --offline -p ssdb-reception --test client_v1 typed_payload_fixtures_decode_without_server_encoder -- --exact
cargo +1.89.0 rustc --locked --offline --message-format=json-render-diagnostics \
    -p ssdb-reception --test v2_service_smoke -- \
    -L "dependency=$lab/horizon-target/debug/deps" \
    --extern "mini_horizon_v2=$lab/horizon-target/debug/libmini_horizon_v2.rlib" \
    > "$lab/smoke-build.jsonl"
smoke=$(python3 - "$lab/smoke-build.jsonl" <<'PYTEST'
import json
import sys

with open(sys.argv[1]) as output:
    executable, = [
        event["executable"]
        for event in map(json.loads, output)
        if event.get("reason") == "compiler-artifact"
        and event["target"]["name"] == "v2_service_smoke"
        and event.get("executable")
    ]
print(executable)
PYTEST
)
# Compile-only verifies the exact test inventory without creating a listener.
# A source rename or filtered-out native test must not look like a pass.
restart_cases='enrolled_client_updates_only_its_own_disposable_scope
launch_intent_and_outcome_have_separate_durable_rows
ssdb_activate_precommit_restore_after_completion_cannot_authorize_replay'
"$smoke" --list > "$lab/registered-tests"
for name in $restart_cases; do
    grep -Fx "$name: test" "$lab/registered-tests" >/dev/null
done
if [ "$mode" = "--export-restart-checks" ]; then
    printf '%s\n' "$restart_cases" > "$lab/restart-cases"
    rustc -vV > "$lab/toolchain"
    python3 "$here/export-ssdb-restart-checks.py" "$smoke" "$lab/restart-cases" \
        "$lab/toolchain" "$here/fixtures/ssdb-service-batch402.blobs" "$3"
elif [ "$mode" = "--restart-only" ]; then
    for name in $restart_cases; do
        if "$smoke" "$name" --exact --nocapture > "$lab/restart.log" 2>&1; then
            cat "$lab/restart.log"
            grep -Fx "test $name ... ok" "$lab/restart.log" >/dev/null
        else
            cat "$lab/restart.log" >&2
            exit 1
        fi
    done
elif [ -n "$mode" ]; then
    "$smoke" --nocapture
    if [ "$2" = "--provider-live" ]; then
        /usr/bin/cc -static -O2 -Wall -Wextra -Werror \
            "$here/../tests/fixtures/isolated_peer_probe.c" -o "$lab/provider-probe"
        MH_V2_ISOLATED_FIXTURE="$lab/provider-probe" /usr/bin/timeout 30 "$smoke" \
            ssdb_audited_isolated_ --ignored --nocapture
    fi
else
    printf '%s\n' 'No service started. Restart test inventory verified. Use --restart-only or --live only on an authorized disposable socket-capable host.'
fi
