#!/bin/sh
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Exercise the existing installer's new explicit build-only composition.
set -eu
test "$(id -u)" -ne 0
source=${1:?clean exact source}
target=${2:?private platform-owned build target}
stage=${3:?new disposable candidate prefix}
test "$#" -eq 3
test -d "$source"
test ! -e "$stage"
installer="$source/install.sh"
umask 077
d=$(mktemp -d "${TMPDIR:-/tmp}/platform-owned-stage.XXXXXXXX")
trap 'rm -rf -- "$d"' EXIT HUP INT TERM
mkdir "$d/mock-bin"
for command in sudo systemctl apt-get apt; do
  printf '#!/bin/sh\nexit 99\n' > "$d/mock-bin/$command"
  chmod 700 "$d/mock-bin/$command"
done
bash -n "$installer"
bash "$installer" --help | grep -F 'platform-owned-amf' >/dev/null
negative() {
  expected=$1
  shift
  if PATH="$d/mock-bin:$PATH" ZERO_HORIZON_CONFIG_DIR="$d/not-config" \
      ZERO_HORIZON_SYSTEMD_DIR="$d/not-systemd" bash "$installer" \
      --repo-dir "$source" --no-systemd --skip-deps --prefix "$d/not-prefix" \
      --data-dir "$d/not-data" --run-dir "$d/not-run" "$@" > "$d/negative.log" 2>&1
  then
    echo "unexpected installer acceptance" >&2
    exit 1
  fi
  grep -F "$expected" "$d/negative.log" >/dev/null
  for name in not-prefix not-data not-run not-config not-systemd reject-stage; do
    test ! -e "$d/$name"
  done
}
negative "require explicit build-only staging" --terminal-host-variant platform-owned-amf
negative "staging requires --repo-dir and --terminal-build-target" \
  --terminal-host-variant platform-owned-amf --stage-terminal-host "$d/reject-stage"
mkdir "$d/wrong-variant"
printf 'default\n' > "$d/wrong-variant/.zh-terminal-host-mode"
negative "refuse cross-variant target reuse" --terminal-host-variant platform-owned-amf \
  --terminal-build-target "$d/wrong-variant" --stage-terminal-host "$d/reject-stage"
PATH="$d/mock-bin:$PATH" ZERO_HORIZON_CONFIG_DIR="$d/not-config" \
  ZERO_HORIZON_SYSTEMD_DIR="$d/not-systemd" bash "$installer" \
  --repo-dir "$source" --terminal-host-variant platform-owned-amf \
  --terminal-build-target "$target" --stage-terminal-host "$stage" > "$d/receipt.log"
python3 - "$stage" "$source" <<'PY'
import hashlib,json,pathlib,subprocess,sys
stage=pathlib.Path(sys.argv[1]); source=pathlib.Path(sys.argv[2])
receipt=json.loads((stage/'build-receipt.json').read_text())
def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
assert receipt['mode']=='platform-owned-amf'
assert receipt['release_signed'] is False and receipt['activation_authorized'] is False
assert receipt['anp_production_ready'] is False
for key,ref in [('commit','HEAD'),('tree','HEAD^{tree}')]:
 assert receipt[key]==subprocess.check_output(['git','-C',str(source),'rev-parse',ref],text=True).strip()
expected={'mini-horizon-runtime-amf','arcum-zh-host','mini-horizon-local-pair','zh-module-worker',
          'mini-horizon-host','mini-horizon-app-install','mini-horizon-mcp'}
assert set(receipt['artifacts'])==expected
assert receipt['artifacts']['mini-horizon-runtime-amf']['features']==['external-auth','r2d2-provider']
assert receipt['artifacts']['arcum-zh-host']['manifest']=='apps/arcum-terminal-v4/Cargo.toml'
for name,a in receipt['artifacts'].items():
 manifest=source/a['manifest']
 assert digest(manifest)==a['manifest_sha256'] and digest(manifest.with_name('Cargo.lock'))==a['lock_sha256']
 assert digest(stage/'bin'/name)==a['sha256']
 assert (stage/'bin'/name).read_bytes()[:4]==b'\x7fELF'
for name,sha in receipt['launcher_sha256'].items():
 assert digest(stage/'bin'/name)==sha==digest(source/'scripts'/name)
assert set(receipt['launcher_sha256'])=={'zero-horizon-terminal-v4','zero-horizon-tls-proxy','zero-horizon-panel'}
assert set(p.name for p in (stage/'bin').iterdir())==expected|set(receipt['launcher_sha256'])
print('PLATFORM-OWNED-AMF-BUILD-ONLY-PASS')
PY
test ! -e "$d/not-config" && test ! -e "$d/not-systemd"
# Existing candidate is immutable: rerun must fail without modifying receipt.
before=$(sha256sum "$stage/build-receipt.json")
if PATH="$d/mock-bin:$PATH" bash "$installer" --repo-dir "$source" \
    --terminal-host-variant platform-owned-amf --terminal-build-target "$target" \
    --stage-terminal-host "$stage" > "$d/existing.log" 2>&1; then
  exit 1
fi
test "$before" = "$(sha256sum "$stage/build-receipt.json")"
