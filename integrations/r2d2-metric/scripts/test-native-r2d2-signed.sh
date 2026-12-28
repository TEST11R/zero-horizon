#!/bin/sh
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Real native SSDB, existing canonical Guard and one signed R2D2 destination.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$repo"
bin=$(realpath "${SSDB_BIN:?verified native SSDB binary}")
expected=${SSDB_SHA256:?verified binary SHA256}
case "$expected" in *[!0-9a-f]*) exit 2;; esac
[ "${#expected}" -eq 64 ] && [ -x "$bin" ] || exit 2
umask 077
root=$(mktemp -d "${TMPDIR:-/tmp}/r2d2-native.XXXXXXXX")
db="$root/db"; cli="$root/ssdb-cli"; pid=
cleanup() {
 if [ -n "$pid" ]; then timeout 15 "$cli" stop "$db" >/dev/null 2>&1 || kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
 rm -rf -- "$root"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp -- "$bin" "$cli";chmod 700 "$cli"
[ "$(sha256sum < "$cli"|cut -d ' ' -f 1)" = "$expected" ] || exit 2
printf '%s\n' R2D2_NATIVE_V1 > "$root/fixture-marker"
timeout 180 cargo test --offline --locked --test gate --no-run
timeout 30 "$cli" init "$db" >/dev/null
# Disposable and bounded native fixture only. No existing rack is modified.
connection=$(timeout 30 "$cli" enroll "$db" r2d2lab private wake_maximum=512 records=64 first_row=1 last_row=18446744073709551615)
timeout 30 "$cli" table "$db" r2d2lab create r2d2-lab "!text" bytes >/dev/null
case "$(realpath "$connection")" in "$db"/*) ;; *) exit 1;; esac
"$cli" serve "$db" > "$root/engine.log" 2>&1 & pid=$!
i=0
until [ -S "$db/apps/r2d2lab/nsoe.sock" ]; do
 kill -0 "$pid" 2>/dev/null && [ "$i" -lt 150 ] || exit 1
 i=$((i+1));sleep .1
done
R2D2_NATIVE_LAB_ROOT="$root" R2D2_NATIVE_CONNECTION="$connection" timeout 180 cargo test --offline --locked --test gate native_bound_r2d2_destination_uses_one_existing_signed_node -- --ignored --exact --nocapture
timeout 20 "$cli" stop "$db" >/dev/null; wait "$pid";pid=
test ! -S "$db/apps/r2d2lab/nsoe.sock"
echo R2D2-SIGNED-NATIVE-SINGLE-NODE-PASS
