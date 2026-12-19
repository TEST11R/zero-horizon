#!/usr/bin/env python3
"""Inspect independently pinned inactive host candidate bytes; never execute them."""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
from contextlib import ExitStack


HOST = "mini-horizon-host"
CONFIG = "host.conf"
MACHINES = {"x86_64-linux": 62, "aarch64-linux": 183}
FILE_LIMITS = {HOST: 128 * 1024 * 1024, CONFIG: 256}
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refusal(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


def metadata(entry):
    return (
        entry.st_dev, entry.st_ino, entry.st_mode, entry.st_uid,
        entry.st_nlink, entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns,
    )


def open_candidate(path, cleanup):
    # Follow no symbolic links in the path, including intermediary components.
    require(path.is_absolute() and path.anchor == "/" and path.parts[1:]
            and ".." not in path.parts, "expected an absolute candidate directory")
    directory = os.open("/", DIRECTORY_FLAGS)
    try:
        for part in path.parts[1:]:
            next_dir = os.open(part, DIRECTORY_FLAGS, dir_fd=directory)
            os.close(directory)
            directory = next_dir
    except OSError:
        os.close(directory)
        raise
    cleanup.callback(os.close, directory)
    entry = os.fstat(directory)
    require(entry.st_uid == os.geteuid() and stat.S_IMODE(entry.st_mode) == 0o700,
            "expected owner-private candidate directory")
    return directory


def check_inventory(directory):
    scanner = os.open(".", DIRECTORY_FLAGS, dir_fd=directory)
    try:
        with os.scandir(scanner) as entries:
            names = set()
            for entry in entries:
                require(entry.name in FILE_LIMITS, "unexpected candidate entry")
                names.add(entry.name)
            require(names == FILE_LIMITS.keys(), "incomplete candidate layout")
    finally:
        os.close(scanner)

def check_elf(header, target):
    require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01",
            "expected a 64-bit little-endian ELF")
    kind, machine, version = struct.unpack_from("<HHI", header, 16)
    header_size, = struct.unpack_from("<H", header, 52)
    require(kind in (2, 3) and machine == MACHINES[target] and version == 1
            and header_size == 64, "ELF header does not match the target")


def inspect_file(directory, name, mode, digest, cleanup, target):
    initial = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(stat.S_ISREG(initial.st_mode), "expected a regular candidate file")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=directory)
    cleanup.callback(os.close, fd)
    before = os.fstat(fd)
    require(metadata(before) == metadata(initial) and before.st_nlink == 1
            and before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == mode,
            "expected a private regular single-link candidate file")
    limit = FILE_LIMITS[name]
    require(0 < before.st_size <= limit, "invalid candidate file size")
    sha = hashlib.sha256()
    header = b""
    size = 0
    while data := os.read(fd, min(128 * 1024, limit + 1 - size)):
        size += len(data)
        require(size <= limit, "candidate file too large")
        if name == HOST and len(header) < 64:
            header += data[: 64 - len(header)]
        sha.update(data)
    require(size == before.st_size and metadata(os.fstat(fd)) == metadata(before),
            "candidate file changed during inspection")
    actual = sha.hexdigest()
    require(hmac.compare_digest(actual, digest), "candidate digest mismatch")
    if name == HOST:
        check_elf(header, target)
    return fd, metadata(before), {"bytes": size, "sha256": actual}


def inspect(args):
    require(sys.platform.startswith("linux"), "candidate inspection requires Linux")
    require(re.fullmatch(r"[0-9a-f]{64}", args.host_sha256)
            and re.fullmatch(r"[0-9a-f]{64}", args.config_sha256), "invalid digest pin")
    with ExitStack() as cleanup:
        directory = open_candidate(args.directory, cleanup)
        original = metadata(os.fstat(directory))
        check_inventory(directory)
        artifacts = {}
        for name, mode, digest in (
                (HOST, 0o500, args.host_sha256), (CONFIG, 0o400, args.config_sha256)):
            artifacts[name] = inspect_file(directory, name, mode, digest, cleanup, args.target)
        check_inventory(directory)
        for name, (fd, expected, _) in artifacts.items():
            require(metadata(os.fstat(fd)) == expected
                    and metadata(os.stat(name, dir_fd=directory, follow_symlinks=False)) == expected,
                    "candidate file changed during inspection")
        require(metadata(os.fstat(directory)) == original,
                "candidate directory changed during inspection")
        return {
            "scope": "inactive-host-candidate-bytes-only",
            "elf_target": args.target,
            "files": {name: artifact[2] for name, artifact in artifacts.items()},
            "signature_verified": False,
            "service_started": False,
        }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--target", required=True, choices=sorted(MACHINES))
    cli.add_argument("--host-sha256", required=True)
    cli.add_argument("--config-sha256", required=True)
    args = cli.parse_args()
    try:
        print(json.dumps(inspect(args), sort_keys=True, separators=(",", ":")))
    except Refusal as error:
        cli.exit(1, f"candidate refused: {error}\n")
    except OSError:
        cli.exit(1, "candidate refused: cannot securely read the layout\n")


if __name__ == "__main__":
    main()
