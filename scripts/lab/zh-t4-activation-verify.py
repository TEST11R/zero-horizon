#!/usr/bin/env python3
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""Terminal V4 Stage E activation verifier (Item 6.3).

Order is fixed: (1) pinned public key digest, (2) detached raw 64-byte Ed25519
signature over the exact SHA256SUMS bytes, (3) only then every SHA256SUMS entry,
plus a check that no packaged file is missing or unlisted. Any failure exits
non-zero with REFUSED and nothing is activated. This tool never reads private keys.
"""
import argparse, hashlib, os, re, sys

DEFAULT_PUB = "/var/lib/zeromium-lab/checkpoints/grok/owner-key-LAB/owner-ed25519.pub"
PINNED_PUB_SHA256 = "0f9442f3f967dd995eaf787556c345c46a605da3ed67ec325f4eefa08e126700"
IGNORED = {"SHA256SUMS", "SHA256SUMS.lab-ed25519.sig", "SHA256SUMS.lab-ed25519.sig.b64",
           "GROK-SIGNATURE-NOTE.txt", "GROK-SIGN-REFUSED.txt", "GROK-SIGN-REQUEST.json"}
LINE = re.compile(r"^([0-9a-f]{64}) [ *](.+)$")


def refuse(step, why):
    print(f"REFUSED step={step}: {why}")
    sys.exit(2)


def raw_public_key(data: bytes) -> bytes:
    if len(data) == 32:
        return data
    from cryptography.hazmat.primitives.serialization import load_pem_public_key, load_der_public_key, Encoding, PublicFormat
    try:
        key = load_pem_public_key(data) if data.lstrip().startswith(b"-----") else load_der_public_key(data)
        return key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    except Exception as exc:  # noqa: BLE001
        refuse("public-key", f"unreadable public key ({type(exc).__name__})")


def safe_rel(name: str) -> bool:
    return not (name.startswith("/") or ".." in name.split("/") or name == "")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("candidate")
    ap.add_argument("--pub", default=DEFAULT_PUB)
    ap.add_argument("--expected-pub-sha256", default=PINNED_PUB_SHA256)
    a = ap.parse_args()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature

    c = os.path.realpath(a.candidate)
    if not os.path.isdir(c):
        refuse("candidate", "candidate directory missing")
    try:
        pub = raw_public_key(open(a.pub, "rb").read())
    except FileNotFoundError:
        refuse("public-key", "public key file missing")
    digest = hashlib.sha256(pub).hexdigest()
    if digest != a.expected_pub_sha256:
        refuse("public-key", f"public key sha256 {digest} != pinned {a.expected_pub_sha256}")

    sums_path, sig_path = os.path.join(c, "SHA256SUMS"), os.path.join(c, "SHA256SUMS.lab-ed25519.sig")
    if not os.path.isfile(sums_path):
        refuse("signature", "SHA256SUMS missing")
    if not os.path.isfile(sig_path):
        refuse("signature", "SHA256SUMS.lab-ed25519.sig missing")
    sums, sig = open(sums_path, "rb").read(), open(sig_path, "rb").read()
    if len(sig) != 64:
        refuse("signature", f"signature is {len(sig)} bytes, expected raw 64")
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, sums)
    except InvalidSignature:
        refuse("signature", "Ed25519 signature does not verify over SHA256SUMS")
    print(f"OK step=signature sha256(SHA256SUMS)={hashlib.sha256(sums).hexdigest()}")

    listed = {}
    for n, line in enumerate(sums.decode("utf-8", "strict").splitlines(), 1):
        m = LINE.match(line)
        if not m or not safe_rel(m.group(2)):
            refuse("checksums", f"malformed or unsafe SHA256SUMS line {n}")
        if m.group(2) in listed:
            refuse("checksums", f"duplicate entry {m.group(2)}")
        listed[m.group(2)] = m.group(1)
    if not listed:
        refuse("checksums", "SHA256SUMS is empty")
    for name, want in sorted(listed.items()):
        p = os.path.join(c, name)
        if os.path.islink(p) or not os.path.isfile(p):
            refuse("checksums", f"missing or non-regular file {name}")
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != want:
            refuse("checksums", f"changed file {name}")
    present = set()
    for root, _dirs, files in os.walk(c):
        for fn in files:
            rel = os.path.relpath(os.path.join(root, fn), c)
            if rel not in IGNORED:
                present.add(rel)
    extra = sorted(present - set(listed))
    if extra:
        refuse("checksums", f"unlisted file(s) present: {extra[:5]}")
    print(f"OK step=checksums files={len(listed)}")
    print("VERIFIED candidate may proceed to backup and activation (lab signature, NOT RELEASE)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
