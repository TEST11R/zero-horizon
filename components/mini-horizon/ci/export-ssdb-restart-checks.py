#!/usr/bin/env python3
"""Archive locally built disposable restart checks without running them."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile


def add_bytes(archive, name, content):
    entry = tarfile.TarInfo(name)
    entry.mode = 0o400
    entry.size = len(content)
    archive.addfile(entry, io.BytesIO(content))


def runtime_abi(compiled, host):
    """Read native link metadata without executing the harness or its loader."""
    machines = {"x86_64-unknown-linux-gnu": 62, "aarch64-unknown-linux-gnu": 183}
    header = compiled.read(64)
    machine = machines.get(host)
    if (
        len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
        or machine != struct.unpack_from("<H", header, 18)[0]
    ):
        raise ValueError("test ELF does not match the declared Rust host")
    fd = compiled.fileno()
    result = subprocess.run(
        ["/usr/bin/readelf", "-W", "-l", "-d", "-V", f"/proc/self/fd/{fd}"],
        check=True, capture_output=True, text=True, pass_fds=(fd,), timeout=15,
        env={"LC_ALL": "C"},
    ).stdout
    interpreters = re.findall(r"Requesting program interpreter: ([^\]\n]+)", result)
    libs = sorted(set(re.findall(r"Shared library: \[([^\]\n]+)\]", result)))
    versions = re.findall(r"Name: GLIBC_([0-9]+(?:\.[0-9]+)+)\b", result)
    if len(interpreters) != 1 or not libs or not versions:
        raise ValueError("unable to establish native GNU runtime requirements")
    minimum = max(versions, key=lambda version: tuple(map(int, version.split("."))))
    return {
        "dynamic_loader": interpreters[0],
        "required_libraries": libs,
        "minimum_glibc_symbol_version": minimum,
    }


def main(binary, tests, toolchain, inputs, output):
    """The caller supplies build outputs inside its verified disposable lab."""
    tool = toolchain.read_text(encoding="utf-8").splitlines()
    host, = [line[6:] for line in tool if line.startswith("host: ")]
    release, = [line[9:] for line in tool if line.startswith("release: ")]
    names = tests.read_text(encoding="ascii").splitlines()
    if release != "1.89.0" or not host.endswith("-linux-gnu"):
        raise ValueError("expected native Rust 1.89.0 Linux GNU")
    if not names or len(names) != len(set(names)) or not all(
        re.fullmatch("[a-z0-9_]+", name) for name in names
    ):
        raise ValueError("invalid restart test inventory")

    with binary.open("rb") as compiled:
        info = os.fstat(compiled.fileno())
        if not stat.S_ISREG(info.st_mode) or not (0 < info.st_size < 128 * 1024 * 1024):
            raise ValueError("invalid compiled test binary")
        abi = runtime_abi(compiled, host)
        compiled.seek(0)
        digest = hashlib.file_digest(compiled, "sha256").hexdigest()
        compiled.seek(0)
        manifest = {
            "scope": "disposable-ssdb-restart-checks",
            "tests": names,
            "compiled_sha256": digest,
            "runtime_abi": abi,
            "pinned_ssdb_input_manifest_sha256": hashlib.sha256(inputs.read_bytes()).hexdigest(),
            "rust_host": host,
            "rust_version": release,
            "service_started": False,
            "restart_checks_run": False,
        }
        class HashingReader:
            def __init__(self, stream):
                self.stream = stream
                self.digest = hashlib.sha256()

            def read(self, size):
                data = self.stream.read(size)
                self.digest.update(data)
                return data

        if not output.is_absolute() or output.parent.resolve() != output.parent:
            raise ValueError("expected an absolute path in a canonical output directory")
        directory = output.parent.stat()
        if directory.st_uid != os.geteuid() or stat.S_IMODE(directory.st_mode) != 0o700:
            raise ValueError("expected an owner-private output directory")
        with tempfile.NamedTemporaryFile(dir=output.parent) as destination:
            with tarfile.open(fileobj=destination, mode="w") as archive:
                entry = tarfile.TarInfo("v2_ssdb_restart_checks")
                entry.mode = 0o500
                entry.size = info.st_size
                verified = HashingReader(compiled)
                archive.addfile(entry, verified)
                if verified.digest.hexdigest() != digest:
                    raise ValueError("compiled test binary changed during archive")
                add_bytes(archive, "manifest.json", json.dumps(manifest, sort_keys=True).encode() + b"\n")
                add_bytes(
                    archive,
                    "README.txt",
                    b"Compiled disposable test harness only. No signing or live service.\n"
                    b"Use only on an authorized Linux GNU host of the listed architecture that supports local Unix sockets.\n"
                    b"Check the loader, libraries and GLIBC symbol version in manifest.json.\n"
                b"Verify compiled_sha256; never point this disposable fixture at a service or data outside its temporary directory.\n"
                    b"For each listed test, invoke ./v2_ssdb_restart_checks NAME --exact --nocapture and verify one named pass.\n",
                )
            destination.flush()
            os.fsync(destination.fileno())
            # Publish the complete archive without replacing any prior path.
            os.link(destination.name, output, follow_symlinks=False)
    print(json.dumps(manifest, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) != 6:
        raise SystemExit("expected BINARY TESTS RUST_VERSION PINNED_INPUTS OUTPUT_TAR")
    try:
        main(*(Path(arg) for arg in sys.argv[1:]))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f"restart test export refused: {error}") from error
