"""ERA ARM64 offline APT evidence, never an activation decision.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import email.utils
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import time

KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
LISTS = Path("/var/lib/apt/lists")
CACHE = Path("/var/cache/apt/archives")
SUITES = ("noble", "noble-updates", "noble-security")
LIB = "usr/lib/aarch64-linux-gnu/"
# Scope: launchers, direct ELF dependencies and the Python interpreter link.
MEMBERS = {
    "coreutils": ("usr/bin/env",),
    "bash": ("usr/bin/bash",),
    "python3-minimal": ("usr/bin/python3",),
    "python3.12-minimal": ("usr/bin/python3.12",),
    "libc6": tuple(LIB + n for n in ("ld-linux-aarch64.so.1", "libc.so.6", "libm.so.6")),
    "libgcc-s1": (LIB + "libgcc_s.so.1",),
    "libtinfo6": (LIB + "libtinfo.so.6", LIB + "libtinfo.so.6.4"),
    "libexpat1": (LIB + "libexpat.so.1", LIB + "libexpat.so.1.9.1"),
    "zlib1g": (LIB + "libz.so.1", LIB + "libz.so.1.3"),
}


def require(ok):
    if not ok:
        raise ValueError("unverified OS evidence")


def read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit)
        data = f.read(info.st_size + 1)
        require(len(data) == info.st_size)
        return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def field(block, name):
    values = re.findall("^" + name + r": ([^\n]+)$", block, re.M)
    require(len(values) == 1)
    return values[0]


def release_index(release, suite, index, now):
    require(suite in SUITES and field(release, "Origin") == "Ubuntu")
    require(field(release, "Suite") == suite and field(release, "Codename") == "noble")
    issued = email.utils.parsedate_to_datetime(field(release, "Date")).timestamp()
    require(issued <= now)
    expires = None
    if re.search("^Valid-Until:", release, re.M):
        expires = email.utils.parsedate_to_datetime(field(release, "Valid-Until")).timestamp()
        require(issued < now < expires)
    chunks = release.split("\nSHA256:\n")
    require(len(chunks) == 2)
    lines = chunks[1].splitlines()
    expected = []
    for line in lines:
        if not line.startswith(" "):
            break
        parts = line.split()
        if parts[-1:] == ["main/binary-arm64/Packages"]:
            expected.append(parts)
    require(expected == [[sha(index), str(len(index)), "main/binary-arm64/Packages"]])
    return expires


def archives(index, versions):
    result = {}
    for stanza in index.decode().split("\n\n"):
        if not stanza.startswith("Package: "):
            continue
        name = field(stanza, "Package")
        if name not in versions or field(stanza, "Architecture") != "arm64":
            continue
        if field(stanza, "Version") != versions[name]:
            continue
        pin = field(stanza, "SHA256")
        require(re.fullmatch("[a-f0-9]{64}", pin) and name not in result)
        result[name] = (pin, int(field(stanza, "Size")))
    return result


def signed_index(path, suite):
    release = subprocess.run(
        ["/usr/bin/gpgv", "--keyring", KEYRING, "--output", "-", "-"],
        input=read(path, 1 << 20), capture_output=True, check=True, timeout=10,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}).stdout.decode()
    data = read(path.with_name(path.name.removesuffix("InRelease") +
                              "main_binary-arm64_Packages"), 32 << 20)
    return data, release_index(release, suite, data, time.time())


def compare_members(stream, members, root):
    seen = set()
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        for item in tar:
            name = item.name.removeprefix("./")
            if name not in members:
                continue
            require(name not in seen)
            target = root / name
            require(target.parent.resolve(strict=True) == target.parent)
            links = {"usr/bin/python3": "python3.12", LIB + "libz.so.1": "libz.so.1.3",
                     LIB + "libexpat.so.1": "libexpat.so.1.9.1", LIB + "libtinfo.so.6": "libtinfo.so.6.4"}
            if name in links:
                require(item.issym() and item.linkname == links[name])
                require(os.readlink(target) == item.linkname)
            else:
                require(item.isfile() and 0 < item.size <= 32 << 20)
                require(sha(tar.extractfile(item).read()) == sha(read(target, 32 << 20)))
            seen.add(name)
    require(seen == set(members))


def compare_deb(data, expected, name, root=Path("/")):
    require((sha(data), len(data)) == expected)
    # Parse the same authenticated bytes without unpacking or executing package scripts.
    fd = os.memfd_create("era-package")
    with os.fdopen(fd, "w+b") as archive:
        archive.write(data)
        archive.seek(0)
        with subprocess.Popen(["/usr/bin/dpkg-deb", "--fsys-tarfile", f"/proc/self/fd/{fd}"],
                              pass_fds=(fd,), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env={"PATH": "/usr/bin:/bin"}) as child:
            compare_members(child.stdout, MEMBERS[name], root)
            while child.stdout.read(65536):
                pass
            require(child.wait(timeout=10) == 0)


def inspect():
    # dpkg selects a version only. Neither it nor the current file supplies trust.
    versions = {}
    for name in MEMBERS:
        version = subprocess.run(
            ["/usr/bin/dpkg-query", "-W", "-f=" + chr(36) + "{Version}", name + ":arm64"],
            capture_output=True, text=True, check=True, timeout=5,
            env={"PATH": "/usr/bin:/bin"}).stdout
        require(re.fullmatch(r"[A-Za-z0-9.+:~-]+", version))
        versions[name] = version
    pins = {}
    undated = []
    for suite in SUITES:
        path, = LISTS.glob("*ubuntu-ports_dists_" + suite + "_InRelease")
        index, expires = signed_index(path, suite)
        if expires is None:
            undated.append(suite)
        for name, pin in archives(index, versions).items():
            require(pins.setdefault(name, pin) == pin)
    missing = []
    for name, pin in pins.items():
        archive = CACHE / (name + "_" + versions[name].replace(":", "%3a") + "_arm64.deb")
        if not archive.exists():
            missing.append(name)
            continue
        compare_deb(read(archive, 64 << 20), pin, name)
    return versions, pins, missing, undated


def shebangs(read_member):
    for member, command in (("zero-horizon-panel", b"python3"),
                            ("zero-horizon-tls-proxy", b"python3"),
                            ("zero-horizon-terminal-v4", b"bash")):
        require(read_member(member).partition(b"\n")[0] == b"#!/usr/bin/env " + command)


def report():
    try:
        versions, pins, missing, undated = inspect()
    except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError, OverflowError):
        return "BLOCKED: unavailable, stale or mismatched Ubuntu package evidence"
    return ("BLOCKED: matching signed index entries " + str(len(pins)) + "/" + str(len(versions))
            + "; no matching entry " + repr(sorted(versions.keys() - pins.keys()))
            + "; missing archives " + repr(sorted(missing))
            + "; no signed Valid-Until " + repr(undated)
            + "; independent freshness and launch evidence required")
