#!/bin/sh
# Disposable subprocess boundary test. No listener, auth service, or live SSDB.
set -eu
[ "$#" -eq 0 ] || exit 2
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"
. "$root/ci/core-toolchain.sh"
check_core_toolchain
target=$(mktemp -d)
trap 'rm -rf -- "$target"' EXIT
export CARGO_TARGET_DIR="$target"
cargo build --locked --offline --example checked_add_client_fixture
V2_CHECKED_ADD_CLIENT_FIXTURE="$target/debug/examples/checked_add_client_fixture" \
    cargo test --locked --offline --test installed_registration -- \
        separate_sdk_processes_share_one_recovered_host --ignored --exact
