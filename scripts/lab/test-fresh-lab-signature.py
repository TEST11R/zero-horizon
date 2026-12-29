"""AI work, NOT RELEASE, not independently reviewed by a human specialist.
Synthetic Ed25519 fixture only: never reads or uses the real owner private key.
"""
import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

v = runpy.run_path(str(Path(__file__).with_name("verify-phase8-lab.py")))
stage = v["stage"]
sha = lambda b: hashlib.sha256(b).hexdigest()

def cmd(*args):
    return subprocess.check_output(["/usr/bin/openssl", *args], stderr=subprocess.DEVNULL)

def reject(fn):
    try:
        fn()
    except (OSError, ValueError, subprocess.SubprocessError):
        return
    raise AssertionError("invalid lab candidate accepted")

def exercise(root):
    key = root / "FIXTURE-PRIVATE.pem"
    public = root / "FIXTURE-PUBLIC.pem"
    cmd("genpkey", "-algorithm", "ED25519", "-out", str(key))
    cmd("pkey", "-in", str(key), "-pubout", "-out", str(public))
    der = cmd("pkey", "-pubin", "-in", str(public), "-outform", "DER")
    # Explicitly replace only the in-process test verifier's trust pins.
    # The actual CLI still uses the immutable configured lab owner pins.
    stage.__globals__["KEY"] = sha(public.read_bytes())
    stage.__globals__["RAW_KEY"] = sha(der[12:])
    source = root / "candidate"
    source.mkdir()
    for name in v["FILES"]:
        (source / name).write_bytes(("synthetic:" + name).encode())
    manifest = source / "SHA256SUMS"
    sig = source / v["SIG"]
    manifest.write_bytes(b"".join(
        (sha((source / name).read_bytes()) + "  " + name + "\n").encode()
        for name in sorted(v["FILES"])))
    cmd("pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(manifest), "-out", str(sig))
    mp, sp = sha(manifest.read_bytes()), sha(sig.read_bytes())
    assert len(sig.read_bytes()) == 64
    def verify(m=mp,s=sp,p=public):
        return stage(source, root, p, manifest_pin=m, signature_pin=s)
    verified = verify()
    assert (verified / "SHA256SUMS").read_bytes() == manifest.read_bytes()
    assert (verified / v["SIG"]).read_bytes() == sig.read_bytes()
    reject(lambda: verify(m="0"*64))
    reject(lambda: verify(s="0"*64))
    reject(lambda: verify(m="not-a-pin"))
    reject(lambda: verify(p=key))  # fixture private key is not a public key
    for path in (source / "arcum-zh-host", manifest, sig):
        original = path.read_bytes()
        path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        reject(verify)
        path.write_bytes(original)
    unexpected = source / "unexpected"
    unexpected.touch()
    reject(verify)
    unexpected.unlink()
    # Even if a replacement signature hash is supplied, the wrong signature
    # cannot verify the exact independently pinned manifest.
    original = sig.read_bytes()
    sig.write_bytes(b"\0"*64)
    reject(lambda:verify(s=sha(sig.read_bytes())))
    sig.write_bytes(original)
    assert verify().is_dir()
    assert not list(root.glob(".pending-*"))

if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory))
    print("PASS independently pinned fresh lab signature, checksums, nine negative cases and intact control")
