#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
owner_bin=${ARCUM_OWNER_BIN:-"$here/bin/arcum-owner"}
tmp=$(mktemp -d /tmp/arcum-exec-manifest-cli-XXXXXX)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
chmod 700 "$tmp"
"$owner_bin" keygen --out "$tmp/owner" >/dev/null
exec_path=$(realpath /bin/true)
if "$owner_bin" manifest-create --owner "$tmp/owner" \
    --output "$tmp/unsigned.manifest" --exec "$exec_path" >/dev/null 2>&1; then
    echo "FAIL manifest-create accepted a non-fs-verity executable" >&2
    exit 1
fi
test ! -e "$tmp/unsigned.manifest"
echo "PASS manifest-create rejects ordinary non-fs-verity executable without publishing a manifest"
