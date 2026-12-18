#!/usr/bin/env bash
# Tests owner-host argument placement and early rejection; SSH and
# arcum-owner are STUBS, not a cryptographic production guest test.
set -Eeuo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -m 700 "$tmp/owner"
printf 'private-test-key\n' > "$tmp/owner/ed25519.priv"
printf 'public-test-key\n' > "$tmp/owner/ed25519.pub"
printf '%064d\n' 0 > "$tmp/pin"
printf '%064d\n' 1 > "$tmp/meas"
printf '\000\377hello' > "$tmp/input"

cat > "$tmp/ssh-stub" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$@" > "$ARCUM_TMP/ssh-argv"
sock=''
while (( $# )); do
    if [[ "$1" == -L ]]; then sock=$2; shift 2
    else shift; fi
done
sock=$(printf '%s' "$sock" | cut -d: -f1)
[[ -n "$sock" ]] || exit 2
exec python3 - "$sock" <<'PY'
import socket,sys
s=socket.socket(socket.AF_UNIX)
s.bind(sys.argv[1])
s.listen(4)
while True:
    c,_=s.accept()
    c.close()
PY
SH
cat > "$tmp/owner-stub" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$@" > "$ARCUM_TMP/owner-argv"
cmd=$1
shift
runtime='' key_dir='' pin='' expect='' name='' input='' out=''
while (( $# )); do
    [[ $# -ge 2 ]] || exit 2
    case "$1" in
        --runtime) runtime=$2;;
        --owner) key_dir=$2;;
        --broker-pin) pin=$2;;
        --expect) expect=$2;;
        --name) name=$2;;
        --input) input=$2;;
        --out) out=$2;;
        *) exit 2;;
    esac
    shift 2
done
[[ -S "$runtime/broker.sock" && "$key_dir" == "$ARCUM_TMP/owner" &&
   "$pin" == "$(tr -d '\r\n' < "$ARCUM_TMP/pin")" &&
   "$expect" == "$(tr -d '\r\n' < "$ARCUM_TMP/meas")" &&
   "$name" == "example" ]] || exit 1
if [[ "$cmd" == auth-put ]]; then
    [[ "$input" == "$ARCUM_TMP/input" && -f "$input" ]] || exit 1
    echo 'OK stored'
elif [[ "$cmd" == auth-get ]]; then
    [[ "$out" == "$ARCUM_TMP/output" && ! -e "$out" ]] || exit 1
    printf '\000\377hello' > "$out"
    chmod 600 "$out"
    echo 'OK retrieved bytes=7'
else
    exit 1
fi
SH
chmod 0700 "$tmp/owner-stub" "$tmp/ssh-stub"
export ARCUM_TMP="$tmp"
call() {
    bash "$root/scripts/owner-remote-object.sh" \
        --host 'operator@broker' --remote-sock '/run/broker.sock' \
        --owner-dir "$tmp/owner" --broker-pin-file "$tmp/pin" \
        --measurement-file "$tmp/meas" --owner-bin "$tmp/owner-stub" \
        --ssh-bin "$tmp/ssh-stub" --name example "$@"
}
[[ "$(call --mode put --input "$tmp/input")" == 'OK stored' ]] || {
    echo 'FAIL owner remote PUT' >&2; exit 1;
}
grep -qx 'auth-put' "$tmp/owner-argv" || exit 1
grep -qx 'operator@broker' "$tmp/ssh-argv" || exit 1
if grep -Eq 'ed25519|private|input|output' "$tmp/ssh-argv"; then
    echo 'FAIL private local paths leaked into SSH argv' >&2
    exit 1
fi
[[ "$(call --mode get --out "$tmp/output")" == 'OK retrieved bytes=7' ]] || {
    echo 'FAIL owner remote GET' >&2; exit 1;
}
grep -qx 'auth-get' "$tmp/owner-argv" || exit 1
cmp "$tmp/input" "$tmp/output" >/dev/null || exit 1
rm -f "$tmp/ssh-argv"
if call --mode get --out "$tmp/output" >/dev/null 2>&1; then
    echo 'FAIL existing output accepted' >&2; exit 1;
fi
[[ ! -e "$tmp/ssh-argv" ]] || exit 1
printf 'BADPIN\n' > "$tmp/pin"
if call --mode put --input "$tmp/input" >/dev/null 2>&1; then
    echo 'FAIL bad pin accepted' >&2; exit 1;
fi
[[ ! -e "$tmp/ssh-argv" ]] || exit 1
printf '%064d\n' 0 > "$tmp/pin"
chmod 0644 "$tmp/owner/ed25519.priv"
if call --mode put --input "$tmp/input" >/dev/null 2>&1; then
    echo 'FAIL insecure key mode accepted' >&2; exit 1;
fi
[[ ! -e "$tmp/ssh-argv" ]] || exit 1
chmod 0600 "$tmp/owner/ed25519.priv"
if bash "$root/scripts/owner-remote-object.sh" \
    --host '-oProxyCommand=id' --remote-sock '/run/broker.sock' \
    --owner-dir "$tmp/owner" --broker-pin-file "$tmp/pin" \
    --measurement-file "$tmp/meas" --mode put --name example \
    --input "$tmp/input" --owner-bin "$tmp/owner-stub" \
    --ssh-bin "$tmp/ssh-stub" >/dev/null 2>&1; then
    echo 'FAIL SSH option injection accepted' >&2; exit 1;
fi
[[ ! -e "$tmp/ssh-argv" ]] || exit 1
# T-103: host-confidential request must fail BEFORE SSH or owner CLI starts.
rm -f -- "$tmp/ssh-argv" "$tmp/owner-argv"
for mode in put get; do
    set +e
    if [[ "$mode" == put ]]; then
        call --mode put --input "$tmp/input" --require-host-confidential >"$tmp/gate.out" 2>"$tmp/gate.err"
        rc=$?
    else
        call --mode get --out "$tmp/must-not-exist" --require-host-confidential >"$tmp/gate.out" 2>"$tmp/gate.err"
        rc=$?
    fi
    set -e
    [[ "$rc" -eq 77 ]] || { echo "FAIL T-103 $mode confidential release was not blocked" >&2; exit 1; }
    grep -q 'BLOCKED host-confidential remote owner release' "$tmp/gate.err" || exit 1
    [[ ! -e "$tmp/ssh-argv" && ! -e "$tmp/owner-argv" &&
       ! -e "$tmp/must-not-exist" ]] || { echo "FAIL T-103 $mode launched SSH or owner" >&2; exit 1; }
done
echo 'PASS T-103 remote owner object launcher: confidential-host requests blocked before SSH'
echo 'PASS owner remote object launcher: local key custody, signed command selection and input failure guards'
