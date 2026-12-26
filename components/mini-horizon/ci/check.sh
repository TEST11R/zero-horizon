#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
zw=$(CDPATH= cd -- "$root/../zero-workload" && pwd -P)

. "$root/ci/core-toolchain.sh"
check_core_toolchain

repo_root=$(CDPATH= cd -- "$root/../.." && pwd -P)
for script in \
    "$repo_root/install.sh" \
    "$repo_root/scripts/zero-horizon" \
    "$repo_root/scripts/zero-horizon-terminal-v4"; do
    bash -n "$script"
done
python3 - "$repo_root/scripts/zero-horizon-panel" "$repo_root/scripts/zero-horizon-tls-proxy" <<'PY'
from pathlib import Path
import sys
for name in sys.argv[1:]:
    path = Path(name)
    compile(path.read_text(), str(path), "exec")
PY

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
(
    cd "$repo_root"
    python3 -m unittest integration.test_terminal_install integration.test_local_pair_panel integration.test_terminal_tls_proxy_supervision
)
cargo build --locked --offline --release
