#!/usr/bin/env bash
# Owner machine only: signed auth-put/auth-get through a temporary
# SSH Unix socket forward. Never copy owner signing keys or plaintext to
# remote host via scp, remote commands, SSH argv, or environment.
set -Eeuo pipefail
umask 077
usage() {
    echo 'usage: owner-remote-object.sh --host HOST --remote-sock ABSOLUTE_SOCK --owner-dir LOCAL_KEYS --broker-pin-file LOCAL_PIN --measurement-file LOCAL_MEAS --mode put|get --name OBJECT [--input LOCAL_FILE | --out LOCAL_NEW_FILE] [--owner-bin PATH] [--require-host-confidential] [--ssh-bin PATH]' >&2
    exit 2
}
host='' remote_sock='' owner_dir='' pin_file='' measurement_file=''
mode='' name='' input='' output='' owner_bin='' ssh_bin=ssh
require_host_confidential=0
while (( $# )); do
    case "$1" in
        --require-host-confidential) require_host_confidential=1; shift;;
        --host|--remote-sock|--owner-dir|--broker-pin-file|--measurement-file|--mode|--name|--input|--out|--owner-bin|--ssh-bin)
            (( $# >= 2 )) || usage
            case "$1" in
                --host) host=$2;;
                --remote-sock) remote_sock=$2;;
                --owner-dir) owner_dir=$2;;
                --broker-pin-file) pin_file=$2;;
                --measurement-file) measurement_file=$2;;
                --mode) mode=$2;;
                --name) name=$2;;
                --input) input=$2;;
                --out) output=$2;;
                --owner-bin) owner_bin=$2;;
                --ssh-bin) ssh_bin=$2;;
            esac
            shift 2;;
        *) usage;;
    esac
done
if (( require_host_confidential )); then
    echo 'BLOCKED host-confidential remote owner release: independent hardware attestation and session-bound key release are not implemented' >&2
    exit 77
fi
[[ -n "$host" && -n "$remote_sock" && -n "$owner_dir" &&
   -n "$pin_file" && -n "$measurement_file" && -n "$name" ]] || usage
[[ "$mode" == put || "$mode" == get ]] || usage
[[ "$host" != -* && "$host" != *[[:space:]]* && "$host" != *:* &&
   "$remote_sock" == /* && "$remote_sock" != *:* &&
   "$remote_sock" != *[[:space:]]* ]] || {
    echo 'FAIL unsafe host or remote socket' >&2
    exit 2
}
[[ "$name" =~ ^[a-zA-Z0-9._-]{1,63}$ ]] || {
    echo 'FAIL invalid object name' >&2
    exit 2
}
if [[ "$mode" == put ]]; then
    [[ -n "$input" && -z "$output" && -f "$input" && ! -L "$input" ]] || {
        echo 'FAIL invalid local input file' >&2
        exit 2
    }
else
    [[ -n "$output" && -z "$input" && ! -e "$output" && ! -L "$output" ]] || {
        echo 'FAIL output must be a new local filename' >&2
        exit 2
    }
fi
[[ -d "$owner_dir" && -f "$owner_dir/ed25519.pub" &&
   -f "$owner_dir/ed25519.priv" && ! -L "$owner_dir/ed25519.priv" &&
   -f "$pin_file" && ! -L "$pin_file" &&
   -f "$measurement_file" && ! -L "$measurement_file" ]] || {
    echo 'FAIL missing or symlinked local owner/enrollment files' >&2
    exit 2
}
keymode=$(stat -c '%a' -- "$owner_dir/ed25519.priv")
[[ "$keymode" =~ ^[0-7]{3,4}$ ]] && (( (8#$keymode & 077) == 0 )) || {
    echo 'FAIL owner signing key visible to group/other' >&2
    exit 2
}
pin=$(tr -d '\r\n' < "$pin_file")
measurement=$(tr -d '\r\n' < "$measurement_file")
[[ "$pin" =~ ^[0-9a-f]{64}$ && "$measurement" =~ ^[0-9a-f]{64}$ ]] || {
    echo 'FAIL noncanonical enrolled pin/measurement' >&2
    exit 2
}
if [[ -z "$owner_bin" ]]; then
    repo_root=$(cd "$(dirname "$0")/.." && pwd)
    owner_bin="$repo_root/bin/arcum-owner"
fi
[[ -x "$owner_bin" ]] || { echo 'FAIL missing local arcum-owner' >&2; exit 2; }

temp_dir=$(mktemp -d /tmp/arcum-owner-obj-forward.XXXXXXXX)
chmod 0700 "$temp_dir"
socket="$temp_dir/broker.sock"
if (( ${#socket} >= 100 )); then
    rmdir "$temp_dir"
    echo 'FAIL local Unix socket path too long' >&2
    exit 2
fi
ssh_pid=''
cleanup() {
    rc=$?
    trap - EXIT
    if [[ -n "$ssh_pid" ]]; then
        kill "$ssh_pid" 2>/dev/null || true
        wait "$ssh_pid" 2>/dev/null || true
    fi
    rm -f -- "$socket"
    rmdir -- "$temp_dir" 2>/dev/null || true
    exit "$rc"
}
trap cleanup EXIT
"$ssh_bin" -N -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=no \
    -L "$socket:$remote_sock" -- "$host" &
ssh_pid=$!
ready=0
for ((i=0;i<60;i++)); do
    if [[ -S "$socket" ]] && kill -0 "$ssh_pid" 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 "$ssh_pid" 2>/dev/null; then break; fi
    sleep .1
done
(( ready == 1 )) || { echo 'FAIL SSH socket did not become ready' >&2; exit 1; }
if [[ "$mode" == put ]]; then
    "$owner_bin" auth-put --runtime "$temp_dir" --owner "$owner_dir" \
        --broker-pin "$pin" --expect "$measurement" \
        --name "$name" --input "$input"
else
    "$owner_bin" auth-get --runtime "$temp_dir" --owner "$owner_dir" \
        --broker-pin "$pin" --expect "$measurement" \
        --name "$name" --out "$output"
fi
