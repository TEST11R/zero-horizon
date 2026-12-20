#!/usr/bin/env python3
"""Verify a pinned SSDB restart archive without extracting or executing it."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import tarfile

MEMBERS = (
    ("v2_ssdb_restart_checks", 0o500, 128 * 1024 * 1024 - 1),
    ("manifest.json", 0o400, 8192),
    ("README.txt", 0o400, 4096),
)
MACHINES = {"x86_64-unknown-linux-gnu": 62, "aarch64-unknown-linux-gnu": 183}
TESTS = (
    "enrolled_client_updates_only_its_own_disposable_scope",
    "launch_intent_and_outcome_have_separate_durable_rows",
    "ssdb_activate_precommit_restore_after_completion_cannot_authorize_replay",
)
INPUTS = Path(__file__).resolve().parent / "fixtures/ssdb-service-8cf908c.blobs"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate manifest field")
        result[key] = value
    return result


def stamp(entry):
    return (entry.st_dev, entry.st_ino, entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns)


def verify(path, archive_pin, host):
    require(re.fullmatch("[a-f0-9]{64}", archive_pin), "invalid independent archive pin")
    require(host in MACHINES, "unsupported Rust host")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "rb") as source:
        initial = os.fstat(source.fileno())
        require(stat.S_ISREG(initial.st_mode) and 0 < initial.st_size < 129 * 1024 * 1024,
                "expected a bounded regular archive")
        require(hashlib.file_digest(source, "sha256").hexdigest() == archive_pin,
                "archive pin mismatch")
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r:") as archive:
            payload_digest = None
            metadata = None
            for name, mode, limit in MEMBERS:
                member = archive.next()
                require(member is not None and member.name == name
                        and member.type == tarfile.REGTYPE and not member.pax_headers
                        and member.mode == mode and 0 < member.size <= limit,
                        "unexpected restart archive inventory")
                with archive.extractfile(member) as content:  # Bytes only, no path extraction.
                    if name == "v2_ssdb_restart_checks":
                        header = content.read(64)
                        require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01"
                                and struct.unpack_from("<H", header, 18)[0] == MACHINES[host],
                                "restart executable target mismatch")
                        sha = hashlib.sha256(header)
                        for chunk in iter(lambda: content.read(128 * 1024), b""):
                            sha.update(chunk)
                        payload_digest = sha.hexdigest()
                    elif name == "manifest.json":
                        metadata = json.load(content, object_pairs_hook=unique_fields)
            require(archive.next() is None, "extra restart archive member")
        require(stamp(os.fstat(source.fileno())) == stamp(initial), "archive changed during read")

    require(isinstance(metadata, dict)
            and metadata.get("scope") == "disposable-ssdb-restart-checks"
            and metadata.get("rust_version") == "1.89.0"
            and metadata.get("rust_host") == host
            and metadata.get("compiled_sha256") == payload_digest
            and metadata.get("pinned_ssdb_input_manifest_sha256")
                == hashlib.sha256(INPUTS.read_bytes()).hexdigest()
            and metadata.get("tests") == list(TESTS)
            and metadata.get("service_started") is False
            and metadata.get("restart_checks_run") is False,
            "restart manifest does not match pinned inputs and compile-only inventory")
    return {
        "scope": "restart-archive-inspection-only",
        "archive_sha256": archive_pin,
        "compiled_sha256": payload_digest,
        "rust_host": host,
        "tests": TESTS,
        "extracted": False,
        "service_started": False,
        "restart_checks_run": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--rust-host", required=True, choices=sorted(MACHINES))
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.archive, args.archive_sha256, args.rust_host), sort_keys=True))
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"restart archive verification refused: {error}\n")


if __name__ == "__main__":
    main()
