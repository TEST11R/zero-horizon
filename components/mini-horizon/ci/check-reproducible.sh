#!/bin/sh
# Compare fresh, locked release outputs from two different source paths.
# This smoke check requires an already populated Cargo cache and no network.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"

. "$root/ci/core-toolchain.sh"
check_core_toolchain
rust_target=$("${RUSTC:-rustc}" -vV | sed -n 's/^host: //p')
case "$(uname -s):$(uname -m):$rust_target" in
    Linux:x86_64:x86_64-unknown-linux-gnu|Linux:x86_64:x86_64-unknown-linux-musl)
        elf_target=x86_64-linux ;;
    Linux:aarch64:aarch64-unknown-linux-gnu|Linux:aarch64:aarch64-unknown-linux-musl)
        elf_target=aarch64-linux ;;
    *)
        printf '%s\n' 'Native host reproducibility requires a supported Linux Rust host target.' >&2
        exit 1 ;;
esac
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
unset CARGO_BUILD_RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTFLAGS

copy_inputs() (
    work="$scratch/$1"
    mkdir -p "$work"
    cp -- "$root/Cargo.toml" "$root/Cargo.lock" "$root/rust-toolchain.toml" "$work/"
    cp -R -- "$root/src" "$root/examples" "$work/"
    mkdir -p "$work/zero-workload"
    cp -- "$root/../zero-workload/Cargo.toml" "$root/../zero-workload/Cargo.lock" \
        "$root/../zero-workload/rust-toolchain.toml" "$work/zero-workload/"
    cp -R -- "$root/../zero-workload/src" "$work/zero-workload/"
    # The live crate is a sibling of mini-horizon; the copied tree vendors it.
    sed -i 's|path = "../zero-workload"|path = "zero-workload"|' "$work/Cargo.toml"
    sed -i 's|path = "../zero-workload"|path = "zero-workload"|' "$work/Cargo.lock" || true
)

input_digest() (
    cd -- "$1"
    python3 -B - <<'PYINPUTS'
import hashlib
import os
from pathlib import Path

def report_error(error):
    raise error

inputs = [Path("Cargo.toml"), Path("Cargo.lock"), Path("rust-toolchain.toml")]
for root in (Path("src"), Path("examples"), Path("zero-workload")):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("invalid build input directory")
    for directory, dirs, files in os.walk(root, onerror=report_error):
        for name in dirs:
            if (Path(directory) / name).is_symlink():
                raise ValueError("linked build input directory")
        inputs.extend(Path(directory) / name for name in files)
inventory = hashlib.sha256()
for path in sorted(inputs):
    if path.is_symlink() or not path.is_file():
        raise ValueError("invalid build input file")
    with path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").digest()
    name = os.fsencode(path.as_posix())
    inventory.update(len(name).to_bytes(8, "big") + name + digest)
print(inventory.hexdigest())
PYINPUTS
)

build() (
    work="$scratch/$1"
    cd -- "$work"
    export CARGO_TARGET_DIR="$work/target"
    export CARGO_INCREMENTAL=0
    export SOURCE_DATE_EPOCH=0
    export RUSTFLAGS="--remap-path-prefix=$work=/mini-horizon-v2"
    cargo build --locked --offline --release --target "$rust_target" \
        --lib --example provider_peer_lab --bin mini-horizon-host
)

copy_inputs run-one
copy_inputs nested/run-two
input_one="$scratch/run-one"
input_two="$scratch/nested/run-two"
first_digest=$(input_digest "$input_one")
second_digest=$(input_digest "$input_two")
test "$first_digest" = "$second_digest"
build run-one
build nested/run-two
test "$(input_digest "$input_one")" = "$first_digest"
test "$(input_digest "$input_two")" = "$first_digest"
first="$input_one/target/$rust_target/release"
second="$input_two/target/$rust_target/release"
for file in libmini_horizon_v2.rlib examples/provider_peer_lab mini-horizon-host
do
    test -s "$first/$file"
    test -s "$second/$file"
    printf '%s\n' "$file"
    sha256sum "$first/$file" "$second/$file"
    if ! cmp -s "$first/$file" "$second/$file"; then
        printf '%s\n' "Non-reproducible build: $file" >&2
        exit 1
    fi
done

# Reuse the inactive candidate check's exact ELF architecture gate. Merely
# building or inspecting any of these artifacts runs no candidate code.
python3 -B - "$root/tools" "$elf_target" "$first/mini-horizon-host" "$second/mini-horizon-host" <<'PYELF'
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from check_host_candidate import check_elf

for binary in sys.argv[3:]:
    with Path(binary).open("rb") as source:
        check_elf(source.read(64), sys.argv[2])
PYELF
printf 'scope=native-host-binary-reproducibility-only\n'
printf 'rust_target=%s\nelf_target=%s\nbuild_inputs_sha256=%s\n' \
    "$rust_target" "$elf_target" "$first_digest"
printf 'payload_executed=false\nservice_started=false\nsignature_verified=false\n'
