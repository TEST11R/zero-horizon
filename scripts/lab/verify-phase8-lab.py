#!/usr/bin/python3 -I
"""ERA 76c52a1 lab only. AI work, NOT RELEASE, not independently reviewed by a human specialist.

Run from trusted source with python3 -I. Supply a private, activation-owner
controlled parent. Only the returned directory is input to subsequent package,
rollback and owner checks. Never execute build logs/scripts or reopen the source.
"""
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

KEY = "6f05561c2961f104ad7b3bd728aa5b5f080da2e580f907b816bb41f86311a289"
MANIFEST = "2537439a1231a4829841f2f3427ee68925f32969b950a8d5fc243db63d3e8a67"
SIGNATURE = "7189984a14d9c1a22ef552bf00153704610d90fe0e2ecfab705f51b288e8e52c"
SIG = "SHA256SUMS.lab-ed25519.sig"
EXEC = set("""arcum-zh-host mini-horizon-app-install mini-horizon-host
mini-horizon-local-pair mini-horizon-mcp mini-horizon-runtime-amf
zero-horizon-panel zero-horizon-terminal-v4 zero-horizon-tls-proxy zh-module-worker""".split())
FILES = EXEC | set("STATUS build.log build.sh clients.log clients.sh modes.log".split())
PUBLIC = "/var/lib/zeromium-lab/checkpoints/grok/owner-key-LAB/owner-ed25519.pub"
DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


def require(ok):
    if not ok:
        raise ValueError("lab verification refused")


def directory(path):
    parts = Path(path).parts
    require(parts and parts[0] == "/" and ".." not in parts)
    fd = os.open("/", DIR)
    try:
        for component in parts[1:]:
            child = os.open(component, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def read(fd, name, limit):
    require(name not in ("", ".", "..") and "/" not in name)
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(handle, "rb") as f:
        info = os.fstat(handle)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit)
        data = f.read(limit + 1)
        require(len(data) == info.st_size)
        return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify(src, dst, public):
    names = set(os.listdir(src))
    required = FILES | {SIG, "SHA256SUMS"}
    # Unsigned annotations are never copied or interpreted.
    require(required <= names <= required | {SIG + ".b64", "SIGNATURE-NOTE.txt"})
    keydir = directory(Path(public).parent)
    try:
        key = read(keydir, Path(public).name, 512)
    finally:
        os.close(keydir)
    require(digest(key) == KEY)
    sig = read(src, SIG, 64)
    manifest = read(src, "SHA256SUMS", 4096)
    require(digest(sig) == SIGNATURE and digest(manifest) == MANIFEST)
    for name, data in (("owner.pub", key), (SIG, sig), ("SHA256SUMS", manifest)):
        (dst / name).write_bytes(data)
    subprocess.run(["/usr/bin/openssl", "pkeyutl", "-verify", "-pubin",
                    "-inkey", "owner.pub", "-rawin", "-in", "SHA256SUMS", "-sigfile", SIG],
                   cwd=dst, env={}, check=True, timeout=5, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    lines = manifest.decode("ascii").splitlines()
    require(len(lines) == len(FILES))
    for name, line in zip(sorted(FILES), lines):
        data = read(src, name, 32 << 20)
        require(line == digest(data) + "  " + name)
        path = dst / name
        path.write_bytes(data)
        require(path.read_bytes() == data)
        path.chmod(0o500 if name in EXEC else 0o400)


def stage(source, parent, public=PUBLIC):
    out = directory(parent)
    try:
        info = os.fstat(out)
        require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0)
        # Require a stable, trusted parent chain for later pathname consumers.
        for ancestor in Path(parent).parents:
            st = ancestor.lstat()
            require(st.st_uid in (0, os.geteuid()) and
                    (not st.st_mode & 0o022 or st.st_mode & stat.S_ISVTX))
        src = directory(source)
        try:
            dst = Path(tempfile.mkdtemp(prefix=".pending-", dir=f"/proc/self/fd/{out}"))
            try:
                verify(src, dst, public)
                final = "verified-era-lab-" + dst.name.split("-")[-1]
                os.rename(dst.name, final, src_dir_fd=out, dst_dir_fd=out)
                return Path(parent) / final
            except BaseException:
                shutil.rmtree(dst)
                raise
        finally:
            os.close(src)
    finally:
        os.close(out)


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "--era-lab-only":
        sys.exit("usage: --era-lab-only ABSOLUTE_CANDIDATE PRIVATE_PARENT")
    try:
        print(stage(*sys.argv[2:]))
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("lab verification refused")
