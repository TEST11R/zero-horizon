#!/bin/bash
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Item 6.3 negative/positive qualification of zh-t4-activation-verify.py on isolated copies.
# Uses a throwaway Ed25519 key generated in a private temp dir; never reads the owner/lab private key.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
V="$HERE/zh-t4-activation-verify.py"
T=$(mktemp -d "${GROK_TEST_PARENT:-/data/zeromium-build/grok-hourly}/actv-test.XXXXXX"); chmod 700 "$T"
trap 'rm -rf "$T"' EXIT
python3 - "$T" <<'PY'
import sys,os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
t=sys.argv[1]
for name in ("good","other"):
    k=Ed25519PrivateKey.generate()
    open(f"{t}/{name}.pub","wb").write(k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))
    if name=="good":
        os.makedirs(f"{t}/base/bin",exist_ok=True)
        open(f"{t}/base/bin/arcum-zh-host","wb").write(b"fixture-binary-1\n")
        open(f"{t}/base/units.txt","wb").write(b"fixture-units\n")
        import hashlib
        lines="".join(f"{hashlib.sha256(open(f'{t}/base/{p}','rb').read()).hexdigest()}  {p}\n" for p in ("bin/arcum-zh-host","units.txt"))
        open(f"{t}/base/SHA256SUMS","w").write(lines)
        open(f"{t}/base/SHA256SUMS.lab-ed25519.sig","wb").write(k.sign(lines.encode()))
    else:
        open(f"{t}/other.sig","wb").write(k.sign(open(f"{t}/base/SHA256SUMS","rb").read()))
PY
GOOD=$(sha256sum "$T/good.pub" | cut -d' ' -f1); OTHER=$(sha256sum "$T/other.pub" | cut -d' ' -f1)
pass=0; fail=0
run(){ # name expect(0|2) expect_step dir pub pin
  out=$(python3 "$V" "$4" --pub "$5" --expected-pub-sha256 "$6" 2>&1); rc=$?
  if [ "$rc" = "$2" ] && { [ -z "$3" ] || grep -q "step=$3" <<<"$out"; }; then pass=$((pass+1)); echo "PASS $1"; else fail=$((fail+1)); echo "FAIL $1 rc=$rc :: $out"; fi
}
fresh(){ rm -rf "$T/c"; cp -a "$T/base" "$T/c"; }
fresh; run valid 0 "" "$T/c" "$T/good.pub" "$GOOD"
fresh; rm "$T/c/SHA256SUMS.lab-ed25519.sig"; run missing-signature 2 signature "$T/c" "$T/good.pub" "$GOOD"
fresh; head -c 63 "$T/base/SHA256SUMS.lab-ed25519.sig" > "$T/c/SHA256SUMS.lab-ed25519.sig"; run short-signature 2 signature "$T/c" "$T/good.pub" "$GOOD"
fresh; cp "$T/other.sig" "$T/c/SHA256SUMS.lab-ed25519.sig"; run invalid-signature 2 signature "$T/c" "$T/good.pub" "$GOOD"
fresh; run wrong-public-key-pin 2 public-key "$T/c" "$T/other.pub" "$GOOD"
fresh; run wrong-public-key-pinned-other 2 signature "$T/c" "$T/other.pub" "$OTHER"
fresh; echo tamper >> "$T/c/units.txt"; run changed-file 2 checksums "$T/c" "$T/good.pub" "$GOOD"
fresh; rm "$T/c/bin/arcum-zh-host"; run missing-file 2 checksums "$T/c" "$T/good.pub" "$GOOD"
fresh; echo x > "$T/c/extra.bin"; run unlisted-file 2 checksums "$T/c" "$T/good.pub" "$GOOD"
fresh; sed -i 's/units.txt/units.TXT/' "$T/c/SHA256SUMS"; echo tamper >> "$T/c/units.txt"; run edited-sums-and-file 2 signature "$T/c" "$T/good.pub" "$GOOD"
fresh; rm "$T/c/SHA256SUMS"; run missing-sums 2 signature "$T/c" "$T/good.pub" "$GOOD"
fresh; run missing-pub 2 public-key "$T/c" "$T/nope.pub" "$GOOD"
echo "RESULT passed=$pass failed=$fail"
[ "$fail" = 0 ]
