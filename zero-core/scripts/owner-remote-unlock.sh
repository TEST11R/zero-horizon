#!/usr/bin/env bash
# Owner-side launcher for a remote Arcum broker.  Never send owner private
# keys or a decrypted DEK to the broker host via scp, ssh argv or stdin.
#
# Requires a trusted local copy of the 4096-byte owner volume HEADER,
# the broker's Ed25519 public pin and expected measurement, all enrolled
# before the remote host becomes hostile. A pin read from the remote host
# at unlock time is NOT trusted enrollment.
#
# The local arcum-owner reads its OWN private keys and header, then sends
# a signed, authenticated and encrypted UNLOCK over a Unix-socket SSH
# forward. The SSH remote host can still deny service or substitute its
# endpoint, but the independently pinned handshake rejects substitution.
set -Eeuo pipefail
umask 077

usage() {
    cat >&2 <<'EOF'
usage: scripts/owner-remote-unlock.sh
  --host SSH_DESTINATION
  --remote-sock ABSOLUTE_REMOTE_BROKER_SOCKET
  --owner-dir LOCAL_OWNER_KEY_DIR
  --header LOCAL_TRUSTED_4096_BYTE_VOLUME_HEADER
  --broker-pin-file LOCAL_TRUSTED_ED25519_PUB_HEX
  --measurement-file LOCAL_TRUSTED_MEASUREMENT_HEX
  [--owner-bin LOCAL_ARCUM_OWNER_BINARY] [--require-host-confidential] [--ssh-bin SSH_BINARY]

All paths except --remote-sock are on the owner's machine.
The private owner key is NEVER copied to the broker VPS.
EOF
    exit 2
}

host='' remote_sock='' owner_dir='' header=''
pin_file='' measurement_file='' owner_bin='' ssh_bin=ssh
require_host_confidential=0
while (( $# )); do
    case "$1" in
        --require-host-confidential) require_host_confidential=1; shift;;
        --host|--remote-sock|--owner-dir|--header|--broker-pin-file|--measurement-file|--owner-bin|--ssh-bin)
            (( $# >= 2 )) || usage
            case "$1" in
                --host) host=$2 ;;
                --remote-sock) remote_sock=$2 ;;
                --owner-dir) owner_dir=$2 ;;
                --header) header=$2 ;;
                --broker-pin-file) pin_file=$2 ;;
                --measurement-file) measurement_file=$2 ;;
                --owner-bin) owner_bin=$2 ;;
                --ssh-bin) ssh_bin=$2 ;;
            esac
            shift 2 ;;
        *) usage ;;
    esac
done
if (( require_host_confidential )); then
    echo 'BLOCKED host-confidential remote owner release: independent hardware attestation and session-bound key release are not implemented' >&2
    exit 77
fi

[[ -n "$host" && -n "$remote_sock" && -n "$owner_dir" &&
   -n "$header" && -n "$pin_file" && -n "$measurement_file" ]] || usage
# Avoid treating the SSH host as an option, control sequence or injected
# command. Avoid Unix-socket : ambiguity in the forwarding spec.
[[ "$host" != -* && "$host" != *[[:space:]]* && "$host" != *:* &&
   "$remote_sock" == /* && "$remote_sock" != *:* &&
   "$remote_sock" != *[[:space:]]* ]] || {
    echo 'FAIL invalid SSH destination or remote socket' >&2
    exit 2
}
[[ -r "$header" && -r "$pin_file" && -r "$measurement_file" &&
   -d "$owner_dir" && -r "$owner_dir/ed25519.priv" &&
   -r "$owner_dir/x25519.priv" && -r "$owner_dir/ed25519.pub" ]] || {
    echo 'FAIL missing local owner credentials or enrolled artifacts' >&2
    exit 2
}
# The owner's own key files should not be exposed to other local users.
# Reject final-component symlinks in critical inputs. This is not a
# defense against an already-compromised owner machine.
for key in "$owner_dir/ed25519.priv" "$owner_dir/x25519.priv"; do
    [[ -f "$key" && ! -L "$key" ]] || {
        echo 'FAIL unsafe owner private-key file' >&2
        exit 2
    }
    mode="$(stat -c %a -- "$key")"
    [[ "$mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 077) == 0 )) || {
        echo 'FAIL owner private-key file is accessible to group/others' >&2
        exit 2
    }
done
for enrolled in "$header" "$pin_file" "$measurement_file"; do
    [[ -f "$enrolled" && ! -L "$enrolled" ]] || {
        echo 'FAIL trusted enrollment file is missing or symlinked' >&2
        exit 2
    }
done
# volume_owner_unwrap() reads only the header; do not require the entire
# encrypted volume (or host filesystem) on the owner's machine.
[[ "$(wc -c < "$header")" -eq 4096 ]] || {
    echo 'FAIL local trusted volume header must be exactly 4096 bytes' >&2
    exit 2
}
pin="$(tr -d '\r\n' < "$pin_file")"
measurement="$(tr -d '\r\n' < "$measurement_file")"
[[ "$pin" =~ ^[0-9a-f]{64}$ && "$measurement" =~ ^[0-9a-f]{64}$ ]] || {
    echo 'FAIL noncanonical or missing pre-enrolled broker pin/measurement' >&2
    exit 2
}
if [[ -z "$owner_bin" ]]; then
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    owner_bin="$root/bin/arcum-owner"
fi
[[ -x "$owner_bin" ]] || {
    echo 'FAIL local arcum-owner executable missing' >&2
    exit 2
}

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/arcum-owner-forward.XXXXXXXX")"
chmod 0700 "$tmpdir"
local_sock="$tmpdir/broker.sock"
[[ "${#local_sock}" -lt 100 ]] || {
    rmdir "$tmpdir"
    echo 'FAIL local socket path too long' >&2
    exit 2
}
ssh_pid=''
cleanup() {
    rc=$?
    trap - EXIT
    if [[ -n "$ssh_pid" ]]; then
        kill "$ssh_pid" 2>/dev/null || true
        wait "$ssh_pid" 2>/dev/null || true
    fi
    rm -f -- "$local_sock"
    rmdir -- "$tmpdir" 2>/dev/null || true
    exit "$rc"
}
trap cleanup EXIT

# A forward to a socket is not a substitute for the broker identity pin:
# even an SSH endpoint with a valid host key could be controlled by root.
"$ssh_bin" -N -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=no \
    -L "$local_sock:$remote_sock" -- "$host" &
ssh_pid=$!

ready=0
for ((attempt=0; attempt<60; attempt++)); do
    if [[ -S "$local_sock" ]] && kill -0 "$ssh_pid" 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 "$ssh_pid" 2>/dev/null; then break; fi
    sleep 0.1
done
if (( ready != 1 )); then
    echo 'FAIL SSH Unix-socket forward did not become ready' >&2
    exit 1
fi

# All sensitive private-key operations happen in this local executable.
# --volume points to the owner-trusted local HEADER, not the remote disk.
"$owner_bin" auth-unlock --runtime "$tmpdir" --owner "$owner_dir" \
    --volume "$header" --broker-pin "$pin" --expect "$measurement"
