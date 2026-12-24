#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
zw=$(CDPATH= cd -- "$root/../zero-workload" && pwd -P)

. "$root/ci/core-toolchain.sh"
check_core_toolchain

# Zero Workload is a path dependency of Mini Horizon V2. Check it with the
# same pinned toolchain before the Mini Horizon suite.
(
    cd "$zw"
    cargo fmt --all -- --check
    cargo clippy --locked --offline --all-targets --all-features -- -D warnings
    cargo test --locked --offline --all-targets --all-features
    cargo build --locked --offline --release
)

cd "$root"
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets --all-features -- -D warnings
cargo test --locked --offline --all-targets --all-features
python3 "$root/tools/test_client_app_template.py"
python3 -B "$root/ci/test-verify-ssdb-restart-checks.py"
cargo build --locked --offline --bins
python3 "$root/tools/test_python_ipc.py"
cargo build --locked --offline --release
