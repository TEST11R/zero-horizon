#!/bin/sh
# Qualify the V2 snapshot join against exact native file-only storage.
set -eu
if [ "$#" -ne 1 ]; then
    printf '%s\n' "Usage: sh ci/check-ssdb-installed-readback.sh PATH_TO_EXACT_SSDB_SOURCE" >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
source_dir=$(CDPATH= cd -- "$1" && pwd -P)
lab=$(mktemp -d)
trap 'rm -rf -- "$lab"' EXIT
pins=${SSDB_STORAGE_SOURCE_PINS:-"$here/fixtures/ssdb-storage-8cf908c.blobs"}
python3 "$here/copy-pinned-fixture.py" "$pins" "$source_dir" "$lab"
cat > "$lab/Cargo.toml" <<'ROOT'
[workspace]
members = ["crates/ssdb-storage", "libssdb"]
resolver = "3"

[workspace.package]
edition = "2024"
rust-version = "1.89"
ROOT
cp -- "$here/fixtures/ssdb-storage-8cf908c.Cargo.lock" "$lab/Cargo.lock"
mkdir -p "$lab/crates/ssdb-storage/tests"
cp -- "$here/fixtures/ssdb_installed_readback.rs" "$lab/crates/ssdb-storage/tests/v2_installed_readback.rs"
mkdir "$lab/crates/ssdb-storage/tests/v2_installed_readback"
cp -- "$here/../adapters/ssdb_file_task_journal.rs" "$lab/crates/ssdb-storage/tests/v2_installed_readback/native_file_task_journal.rs"
cd "$lab"

cargo +1.89.0 build --locked --offline --lib --example checked_add_client_fixture \
    --manifest-path "$here/../Cargo.toml" --target-dir "$lab/horizon-target"
cargo +1.89.0 rustc --locked --offline --message-format=json-render-diagnostics \
    -p ssdb-storage --test v2_installed_readback -- \
    -L "dependency=$lab/horizon-target/debug/deps" \
    --extern "mini_horizon_v2=$lab/horizon-target/debug/libmini_horizon_v2.rlib" \
    > "$lab/fixture-build.jsonl"
binary=$(python3 - "$lab/fixture-build.jsonl" <<'PYTEST'
import json
import sys

with open(sys.argv[1]) as output:
    executable, = [
        event["executable"]
        for event in map(json.loads, output)
        if event.get("reason") == "compiler-artifact"
        and event["target"]["name"] == "v2_installed_readback"
        and event.get("executable")
    ]
print(executable)
PYTEST
)
for name in \
    native_installed_readback_joins_exact_active_row_and_rejects_retirement_race \
    native_installed_readback_public_adapter_denies_after_real_retirement \
    controller_withdrawal_survives_file_reopen_without_accepting_old_approval \
    native_task_journal_binds_terminal_to_confirmed_start_and_preserves_spent_ids
do
    V2_FILE_FIXTURE_UID="$(id -u)" V2_FILE_FIXTURE_GID="$(id -g)" \
    V2_CHECKED_ADD_CLIENT_FIXTURE="$lab/horizon-target/debug/examples/checked_add_client_fixture" \
        "$binary" "$name" --exact > "$lab/test.log" 2>&1 || {
        cat "$lab/test.log" >&2
        exit 1
    }
    cat "$lab/test.log"
    grep -F "test $name ... ok" "$lab/test.log" >/dev/null
done
