#!/bin/sh
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)"
bin=$(realpath "${SSDB_BIN:?verified native SSDB binary}")
expected=${SSDB_SHA256:?verified binary SHA256}
case "$expected" in *[!0-9a-f]*) exit 2;; esac
[ "${#expected}" -eq 64 ] && [ -x "$bin" ] || exit 2
umask 077
root=$(mktemp -d "${TMPDIR:-/tmp}/r2d2-durable.XXXXXXXX")
db="$root/db"; cli="$root/ssdb-cli"; pid=
cleanup() {
 if [ -n "$pid" ]; then timeout 15 "$cli" stop "$db" >/dev/null 2>&1 || kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
 rm -rf -- "$root"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp -- "$bin" "$cli"; chmod 700 "$cli"
[ "$(sha256sum < "$cli"|cut -d ' ' -f 1)" = "$expected" ] || exit 2
printf '%s\n' R2D2_DURABLE_V1 > "$root/fixture-marker"
timeout 180 cargo test --offline --locked --release --test native_store --no-run
timeout 30 "$cli" init "$db" >/dev/null
connection=$(timeout 30 "$cli" enroll "$db" r2d2lab private wake_maximum=512 records=64 first_row=1 last_row=18446744073709551615)
# Explicit bounded byte budget for this disposable dedicated metric table.
# A full 8192-byte record plus native request/response framing is larger
# than the older fixture's implicit default; never modify an existing rack.
timeout 30 "$cli" policy "$db" r2d2lab request_bytes=16384 output_bytes=16384 >/dev/null
timeout 30 "$cli" table "$db" r2d2lab create r2d2-governance "!text" bytes >/dev/null
case "$(realpath "$connection")" in "$db"/*) ;; *) exit 1;; esac
for phase in prepare resume revoked; do
 "$cli" serve "$db" > "$root/engine.log" 2>&1 & pid=$!
 i=0
 until [ -S "$db/apps/r2d2lab/nsoe.sock" ]; do
  kill -0 "$pid" 2>/dev/null && [ "$i" -lt 150 ] || exit 1
  i=$((i+1)); sleep .1
 done
 R2D2_NATIVE_LAB_ROOT="$root" R2D2_NATIVE_CONNECTION="$connection" R2D2_NATIVE_PHASE="$phase" timeout 120 cargo test --offline --locked --release --test native_store native_metric_governance_restart -- --ignored --exact --nocapture
 timeout 20 "$cli" stop "$db" >/dev/null; wait "$pid"; pid=
 test ! -S "$db/apps/r2d2lab/nsoe.sock"
done
echo R2D2-DURABLE-NATIVE-RESTART-PASS
