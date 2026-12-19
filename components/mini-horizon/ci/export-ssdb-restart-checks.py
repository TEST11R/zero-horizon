#!/usr/bin/env python3
"""Archive locally built disposable restart checks without running them."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile


def add_bytes(archive, name, content):
    entry = tarfile.TarInfo(name)
    entry.mode = 0o400
    entry.size = len(content)
    archive.addfile(entry, io.BytesIO(content))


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
        if compiled.read(4) != b"\x7fELF":
            raise ValueError("expected ELF test binary")
        compiled.seek(0)
        digest = hashlib.file_digest(compiled, "sha256").hexdigest()
        compiled.seek(0)
        manifest = {
            "scope": "disposable-ssdb-restart-checks",
            "tests": names,
            "compiled_sha256": digest,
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
    except (ValueError, OSError) as error:
        raise SystemExit(f"restart test export refused: {error}") from error
