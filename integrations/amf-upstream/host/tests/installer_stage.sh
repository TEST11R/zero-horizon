#!/bin/sh
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Exercise build-only dispatch against a clean checkout; never run a live installer.
set -eu
test "$(id -u)" -ne 0
installer=${1:?path to candidate installer}
source=${2:?clean exact source}
target=${3:?private AMF build target}
expected=${4:?verified AMF host executable SHA256}
test "$#" -eq 4
test -f "$installer"
test -d "$source"
case "$expected" in *[!0-9a-f]*) exit 2;; esac
test "${#expected}" -eq 64
umask 077
d=$(mktemp -d "${TMPDIR:-/tmp}/amf-installer-test.XXXXXXXX")
trap 'rm -rf -- "$d"' EXIT HUP INT TERM
mkdir "$d/mock-bin"
for command in sudo systemctl apt-get apt; do
  printf '#!/bin/sh\nexit 99\n' > "$d/mock-bin/$command"
  chmod 700 "$d/mock-bin/$command"
done
bash -n "$installer"
bash "$installer" --help | grep -F "Build-only staging" >/dev/null
# Fail-closed probes are also sandboxed by disposable install destinations,
# no-systemd/skip-deps and refusing privilege/escalation command shims.
negative() {
  expected_message=$1
  shift
  if PATH="$d/mock-bin:$PATH" ZERO_HORIZON_CONFIG_DIR="$d/not-config" \
    ZERO_HORIZON_SYSTEMD_DIR="$d/not-systemd" bash "$installer" \
    --repo-dir "$source" --no-systemd --skip-deps --prefix "$d/not-prefix" \
    --data-dir "$d/not-data" --run-dir "$d/not-run" "$@" > "$d/negative.log" 2>&1
  then
    echo "unexpected installer acceptance" >&2
    exit 1
  fi
  grep -F "$expected_message" "$d/negative.log" >/dev/null
  for name in not-prefix not-data not-run not-config not-systemd reject-stage; do
    test ! -e "$d/$name"
  done
}
negative "require explicit build-only staging" --terminal-host-variant amf
negative "invalid --terminal-host-variant" --terminal-host-variant invalid
negative "staging requires --repo-dir and --terminal-build-target" --stage-terminal-host "$d/reject-stage"
negative "refuse cross-variant target reuse" --terminal-host-variant default \
  --terminal-build-target "$target" --stage-terminal-host "$d/reject-stage"

bash "$installer" --repo-dir "$source" --terminal-host-variant amf \
  --terminal-build-target "$target" --stage-terminal-host "$d/staged" > "$d/receipt.log"
python3 - "$d/staged" "$expected" "$source" <<'PY'
import hashlib,json,pathlib,subprocess,sys
stage=pathlib.Path(sys.argv[1]); receipt=json.loads((stage/'build-receipt.json').read_text())
assert receipt['mode']=='amf'
assert receipt['manifest']=='integrations/amf-upstream/host/Cargo.toml'
assert 'zero-horizon-amf-terminal-host' in receipt['package_id']
assert receipt['release_signed'] is False and receipt['activation_authorized'] is False
assert receipt['commit']==subprocess.check_output(['git','-C',sys.argv[3],'rev-parse','HEAD'],text=True).strip()
with (stage/'bin/arcum-zh-host').open('rb') as f:
 assert hashlib.file_digest(f,'sha256').hexdigest()==receipt['binary_sha256']==sys.argv[2]
for name,sha in receipt['launcher_sha256'].items():
 with (stage/'bin'/name).open('rb') as f: assert hashlib.file_digest(f,'sha256').hexdigest()==sha
print('INSTALLER-AMF-STAGING-REGRESSION-PASS')
PY
