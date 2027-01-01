#!/bin/sh
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Explicit native product build, not a local fallback or a deployment.
set -eu
umask 077
app=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
repo=$(CDPATH= cd -- "$app/../.." && pwd)
if [ "$#" -ne 1 ]; then
    echo "usage: scripts/build-native-grid.sh ABSOLUTE_NEW_BUILD_DIRECTORY" >&2
    exit 2
fi
out=$1
case "$out" in /*) ;; *) echo "absolute new output required" >&2; exit 2;; esac
test ! -e "$out" && test ! -L "$out"
mkdir -m 700 "$out"
out=$(CDPATH= cd -- "$out" && pwd)
case "$out" in "$repo"|"$repo"/*) echo "output must be outside source" >&2; rmdir "$out"; exit 2;; esac
stage="$out/apps/arcum-terminal-v4"
boundary="$out/integrations/terminal-native"
mkdir -p "$stage/crates" "$boundary"
# Only the real product crates, never the bundled local-development store.
for crate in arcum-domain arcum-store arcum-control arcum-connector arcum-updater arcum-fleet arcum-infra arcum-zh-host; do
    cp -R "$app/crates/$crate" "$stage/crates/$crate"
done
for d in ui installers scripts tests; do cp -R "$app/$d" "$stage/$d"; done
cp "$app/rust-toolchain.toml" "$stage/rust-toolchain.toml"
cp "$app/Cargo.native.toml" "$stage/Cargo.toml"
cp "$app/Cargo.native.lock" "$stage/Cargo.lock"
cp "$app/crates/arcum-zh-host/Cargo.native.toml" "$stage/crates/arcum-zh-host/Cargo.toml"
cp "$repo/integrations/terminal-native/Cargo.toml" "$boundary/Cargo.toml"
cp -R "$repo/integrations/terminal-native/src" "$boundary/src"
cp -R "$repo/integrations/terminal-native/tests" "$boundary/tests"
# zhip.rs tests include the producer contract directly from the repository layout.
contract=components/mini-horizon/src/owned_exit.rs
mkdir -p "$out/components/mini-horizon/src"
cp "$repo/$contract" "$out/$contract"
cmp "$repo/$contract" "$stage/crates/arcum-zh-host/src/../../../../../components/mini-horizon/src/owned_exit.rs"
# The lock and exact canonical git revision determine the native dependency.
# Existing authorized Cargo source caches can be used offline.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$out/target}"
cd "$stage"
# The native package stager needs Cargo's actual compiler-artifact events.
# Other callers retain the existing output and feature selection.
case "${ARCUM_NATIVE_ARTIFACT_MESSAGES:-0}" in
    0) set -- ;;
    1) set -- --message-format=json ;;
    *) echo "invalid artifact message selector" >&2; exit 2 ;;
esac
if [ "${ARCUM_NATIVE_OFFLINE:-0}" = 1 ]; then
    cargo build --offline --locked --release -p arcum-zh-host --features native-grid --bins "$@"
else
    cargo build --locked --release -p arcum-zh-host --features native-grid --bins "$@"
fi
sha256sum "$CARGO_TARGET_DIR/release/arcum-zh-host" "$CARGO_TARGET_DIR/release/zh-t4-worker" "$stage/Cargo.lock"
echo "Native binaries built; ordinary recovery preflight only; critical authority remains gated. No service started."
