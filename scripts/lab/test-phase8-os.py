"""Synthetic controls only. AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import io
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile

v = runpy.run_path(str(Path(__file__).with_name("phase8_os.py")))
sha = v["sha"]


def reject(fn, *args):
    try:
        fn(*args)
    except (ValueError, OSError):
        return
    raise AssertionError("invalid evidence accepted")


def exercise(root):
    pkg = root / "pkg"
    (pkg / "DEBIAN").mkdir(parents=True)
    (pkg / "DEBIAN").chmod(0o755)
    (pkg / "DEBIAN/control").write_text(
        "Package: synthetic-python-fixture\nVersion: 1\nArchitecture: arm64\n"
        "Maintainer: Lab <lab@example.invalid>\nDescription: offline test data\n")
    installed = root / "usr/bin/python3.12"
    installed.parent.mkdir(parents=True)
    binary = pkg / "usr/bin/python3.12"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"synthetic interpreter")
    installed.write_bytes(binary.read_bytes())
    deb = root / "fixture.deb"
    subprocess.run(["/usr/bin/dpkg-deb", "--build", "--root-owner-group", pkg, deb],
                   check=True, stdout=subprocess.DEVNULL, timeout=10)
    data = deb.read_bytes()
    pin = sha(data), len(data)
    v["compare_deb"](data, pin, "python3.12-minimal", root)
    reject(v["compare_deb"], data + b"x", pin, "python3.12-minimal", root)
    installed.write_bytes(b"changed")
    reject(v["compare_deb"], data, pin, "python3.12-minimal", root)
    link = root / "usr/bin/python3"
    link.symlink_to("python3.11")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as tar:
        item = tarfile.TarInfo("./usr/bin/python3")
        item.type = tarfile.SYMTYPE
        item.linkname = "python3.12"
        tar.addfile(item)
    stream.seek(0)
    reject(v["compare_members"], stream, ("usr/bin/python3",), root)
    index = (f"Package: python3.12-minimal\nArchitecture: arm64\nVersion: 1\n"
             f"SHA256: {pin[0]}\nSize: {pin[1]}\n").encode()
    release = ("Origin: Ubuntu\nSuite: noble\nCodename: noble\n"
               "Date: Mon, 01 Jan 2024 00:00:00 UTC\n"
               "Valid-Until: Wed, 03 Jan 2024 00:00:00 UTC\nSHA256:\n"
               f" {sha(index)} {len(index)} main/binary-arm64/Packages\n")
    now = 1704153600
    assert v["release_index"](release, "noble", index, now) > now
    reject(v["release_index"], release, "noble", index, now + 86400)
    reject(v["release_index"], release, "noble", index, now - 90000)
    reject(v["release_index"], release, "noble-security", index, now)
    reject(v["release_index"], release, "noble", index + b"x", now)
    reject(v["release_index"], release.replace("Ubuntu", "Other"), "noble", index, now)
    assert not v["archives"](index, {"python3.12-minimal": "2"})
    assert not v["archives"](index.replace(b"arm64", b"amd64"), {"python3.12-minimal": "1"})
    assert v["archives"](index, {"python3.12-minimal": "1"})["python3.12-minimal"] == pin
    reject(v["shebangs"], lambda _: b"#!/usr/bin/env bash\n")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
    print("PASS synthetic archive and index comparisons, 11 negative controls")
