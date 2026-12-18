#!/usr/bin/env bash
# Portable black-box launcher test with an SSH Unix socket simulator and
# a local arcum-owner argument observer. It tests placement, pin passing
# and fail-closed inputs, NOT a real encrypted owner unlock or real SSH.
set -Eeuo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE="$(mktemp -d)"
cleanup() { rm -rf -- "$BASE"; }
trap cleanup EXIT
mkdir -m 700 "$BASE/keys" "$BASE/forwards"
printf 'test-only-owner-ed-private' > "$BASE/keys/ed25519.priv"
printf 'test-only-owner-x-private' > "$BASE/keys/x25519.priv"
printf 'test-only-owner-ed-public' > "$BASE/keys/ed25519.pub"
dd if=/dev/zero of="$BASE/header" bs=4096 count=1 status=none
printf '%064d\n' 0 > "$BASE/pin"
printf '%064d\n' 1 > "$BASE/measurement"

cat > "$BASE/ssh-stub" <<'STUB'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$@" > "$ARCUM_CAPTURE/ssh-args"
sock=''
while (( $# )); do
  if [[ "$1" == "-L" ]]; then
    [[ $# -ge 2 ]] || exit 2
    sock="${2%%:*}"
    shift 2
  else
    shift
  fi
done
[[ -n "$sock" ]] || exit 2
exec python3 - "$sock" <<'PY'
import socket, sys
path=sys.argv[1]
s=socket.socket(socket.AF_UNIX)
s.bind(path)
s.listen(5)
while True:
    conn,_=s.accept()
    with conn:
        conn.sendall(b"stub-only")
PY
STUB
chmod 700 "$BASE/ssh-stub"

cat > "$BASE/owner-stub" <<'STUB'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$@" > "$ARCUM_CAPTURE/owner-args"
[[ "$1" == "auth-unlock" ]] || exit 2
runtime='' owner='' volume='' pin='' measurement=''
shift
while (( $# )); do
  [[ $# -ge 2 ]] || exit 2
  case "$1" in
    --runtime) runtime=$2 ;;
    --owner) owner=$2 ;;
    --volume) volume=$2 ;;
    --broker-pin) pin=$2 ;;
    --expect) measurement=$2 ;;
    *) exit 2 ;;
  esac
  shift 2
done
[[ -S "$runtime/broker.sock" && "$owner" == "$ARCUM_CAPTURE/keys" &&
   "$volume" == "$ARCUM_CAPTURE/header" &&
   "$pin" == "$(tr -d '\r\n' < "$ARCUM_CAPTURE/pin")" &&
   "$measurement" == "$(tr -d '\r\n' < "$ARCUM_CAPTURE/measurement")" ]] || exit 1
python3 - "$runtime/broker.sock" <<'PY'
import socket, sys
s=socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
assert s.recv(64)==b"stub-only"
s.close()
PY
printf 'OK state=KEY_HELD\n'
STUB
chmod 700 "$BASE/owner-stub"

export ARCUM_CAPTURE="$BASE"
call() {
  bash "$ROOT/scripts/owner-remote-unlock.sh" \
      --host "operator@broker" --remote-sock "/run/arcum/broker.sock" \
      --owner-dir "$BASE/keys" --header "$BASE/header" \
      --broker-pin-file "$BASE/pin" --measurement-file "$BASE/measurement" \
      --owner-bin "$BASE/owner-stub" --ssh-bin "$BASE/ssh-stub" "$@"
}
output="$(call)"
[[ "$output" == "OK state=KEY_HELD" ]] || { echo "FAIL positive local launch"; exit 1; }
grep -qx 'operator@broker' "$BASE/ssh-args" || { echo "FAIL SSH destination"; exit 1; }
grep -qx '/run/arcum/broker.sock' "$BASE/ssh-args" && {
  echo "FAIL SSH forwarded path appeared as separate argv"; exit 1;
}
if grep -q '\.priv' "$BASE/ssh-args"; then
  echo "FAIL leaked owner private key path into SSH argv"; exit 1
fi
grep -qx 'auth-unlock' "$BASE/owner-args" || { echo "FAIL no local owner"; exit 1; }
rm -f -- "$BASE/ssh-args" "$BASE/owner-args"

# Fail closed before running SSH on malformed enrollment, header or host.
printf 'not-a-valid-pin\n' > "$BASE/pin"
if call >/dev/null 2>&1; then echo "FAIL accepted malformed pin"; exit 1; fi
[[ ! -e "$BASE/ssh-args" ]] || { echo "FAIL launched SSH on bad pin"; exit 1; }
printf '%064d\n' 0 > "$BASE/pin"
truncate -s 4000 "$BASE/header"
if call >/dev/null 2>&1; then echo "FAIL accepted partial header"; exit 1; fi
[[ ! -e "$BASE/ssh-args" ]] || { echo "FAIL launched SSH on truncated header"; exit 1; }
truncate -s 4096 "$BASE/header"
rm -f -- "$BASE/keys/x25519.priv"
if call >/dev/null 2>&1; then echo "FAIL accepted missing owner key"; exit 1; fi
[[ ! -e "$BASE/ssh-args" ]] || { echo "FAIL launched SSH with missing key"; exit 1; }
printf 'test-only-owner-x-private' > "$BASE/keys/x25519.priv"
chmod 0644 "$BASE/keys/x25519.priv"
if call >/dev/null 2>&1; then echo "FAIL accepted group/world-readable private key"; exit 1; fi
[[ ! -e "$BASE/ssh-args" ]] || { echo "FAIL SSH launched with unsafe owner key permissions"; exit 1; }
chmod 0600 "$BASE/keys/x25519.priv"
if bash "$ROOT/scripts/owner-remote-unlock.sh" --host '-oProxyCommand=sh' \
  --remote-sock '/run/arcum/broker.sock' --owner-dir "$BASE/keys" \
  --header "$BASE/header" --broker-pin-file "$BASE/pin" \
  --measurement-file "$BASE/measurement" --owner-bin "$BASE/owner-stub" \
  --ssh-bin "$BASE/ssh-stub" >/dev/null 2>&1; then
  echo "FAIL accepted SSH argument injection"; exit 1
fi
[[ ! -e "$BASE/ssh-args" ]] || { echo "FAIL launched SSH on unsafe hostname"; exit 1; }
# T-103: never start SSH or load owner keys if the operator explicitly
# requires host confidentiality without a verified hardware quote.
rm -f -- "$BASE/ssh-args" "$BASE/owner-args"
set +e
call --require-host-confidential >"$BASE/gate.out" 2>"$BASE/gate.err"
rc=$?
set -e
[[ "$rc" -eq 77 ]] || { echo "FAIL T-103 remote unlock was not blocked ($rc)" >&2; exit 1; }
grep -q "BLOCKED host-confidential remote owner release" "$BASE/gate.err" || exit 1
[[ ! -e "$BASE/ssh-args" && ! -e "$BASE/owner-args" ]] || {
  echo "FAIL T-103 remote unlock started SSH/owner despite missing attestation" >&2
  exit 1
}
echo 'PASS T-103 remote unlock launcher: host-confidential release blocked before SSH'
echo "PASS remote owner launcher: local key/header custody, socket forward, bad pin/header/host denied"
