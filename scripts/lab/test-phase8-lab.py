"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import runpy
from pathlib import Path
import tempfile
import sys
import shutil
import subprocess

script = Path(__file__).resolve().with_name("verify-phase8-lab.py")
v = runpy.run_path(str(script))
stage = v["stage"]


def reject(*args):
    try:
        stage(*args)
    except (OSError, ValueError, subprocess.SubprocessError):
        return
    raise AssertionError("unsafe input accepted")


with tempfile.TemporaryDirectory() as root:
    parent = Path(root)
    source = parent / "copy"
    source.mkdir()
    for name in v["FILES"] | {v["SIG"], "SHA256SUMS"}:
        shutil.copyfile(Path(sys.argv[1]) / name, source / name, follow_symlinks=False)
    verified = stage(source, parent)
    assert not (verified / "SIGNATURE-NOTE.txt").exists()
    for name in ("arcum-zh-host", v["SIG"], "SHA256SUMS"):
        path = source / name
        data = path.read_bytes()
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        reject(source, parent)
        assert (verified / name).read_bytes() == data
        path.write_bytes(data)
    bad = parent / "key"
    bad.write_bytes(b"untrusted")
    reject(source, parent, bad)
    unexpected = source / "plugin"
    unexpected.touch()
    reject(source, parent)
    unexpected.unlink()
    victim = source / "build.sh"
    victim.unlink()
    reject(source, parent)
    victim.symlink_to(verified / "build.sh")
    reject(source, parent)
    reject(source / ".." / "copy", parent)
    assert not list(parent.glob(".pending-*"))
    assert subprocess.run([sys.executable, "-I", str(script), "--release", str(source),
                           str(parent)], stderr=subprocess.DEVNULL).returncode == 1
    print("PASS signed copy, mutation isolation, file/signature/manifest/key rejection,"
          " extra/missing/symlink/traversal/release refusal")
