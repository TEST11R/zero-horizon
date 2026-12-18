#!/usr/bin/env bash
# T-103: production owner CLI must block claimed host-confidential key
# release BEFORE accessing key files, opening output or contacting a broker.
# Runs only after full 'make all' built bin/arcum-owner. No VM/root needed.
set -Eeuo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
owner="$root/bin/arcum-owner"
[[ -x "$owner" ]] || { echo 'BLOCKED T-103: full owner CLI not built' >&2; exit 77; }
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

blocked=0
for command in auth-unlock auth-put auth-get unlock; do
    set +e
    "$owner" "$command" --require-host-confidential \
        --owner "$tmp/does-not-exist-owner" \
        --runtime "$tmp/does-not-exist-broker" \
        --volume "$tmp/does-not-exist-volume" \
        --broker-pin "not-a-real-pin" --expect "not-a-real-measurement" \
        --name fixture --input "$tmp/does-not-exist-input" \
        --out "$tmp/must-not-exist" >"$tmp/stdout" 2>"$tmp/stderr"
    rc=$?
    set -e
    [[ "$rc" -eq 77 ]] || {
        echo "FAIL T-103 $command: expected fail-closed exit 77; got $rc" >&2
        exit 1
    }
    grep -Fq "BLOCKED host-confidential release" "$tmp/stderr" || {
        echo "FAIL T-103 $command: missing explicit attestation gate" >&2
        exit 1
    }
    [[ ! -e "$tmp/must-not-exist" ]] || {
        echo "FAIL T-103 $command created an output file" >&2
        exit 1
    }
    blocked=$((blocked+1))
done

# The requirement is also recognized before the command, and cannot be
# silently ignored by non-release commands that could confuse operators.
set +e
"$owner" --require-host-confidential auth-get >"$tmp/stdout" 2>"$tmp/stderr"
rc=$?
set -e
[[ "$rc" -eq 77 ]] || { echo "FAIL T-103 leading flag bypass" >&2; exit 1; }
blocked=$((blocked+1))
for command in keygen selftest auth-status; do
    set +e
    "$owner" "$command" --require-host-confidential --out "$tmp/must-not-exist" \
        >"$tmp/stdout" 2>"$tmp/stderr"
    rc=$?
    set -e
    [[ "$rc" -eq 2 ]] || {
        echo "FAIL T-103 $command accepted confidential-release flag unexpectedly" >&2
        exit 1
    }
    [[ ! -e "$tmp/must-not-exist" ]] || {
        echo "FAIL T-103 $command performed a side effect" >&2
        exit 1
    }
    blocked=$((blocked+1))
done

echo "PASS T-103 owner confidential-host gate: $blocked fail-closed command/flag checks"
