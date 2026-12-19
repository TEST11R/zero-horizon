#!/usr/bin/env python3
"""Exercise archive acceptance and refusals with non-executable fixture bytes."""

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "restart_verifier", Path(__file__).with_name("verify-ssdb-restart-checks.py")
)
verifier = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verifier)


class RestartVerification(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "restart.tar"
        self.host = "x86_64-unknown-linux-gnu"
        header = bytearray(64)
        header[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<H", header, 18, 62)
        self.payload = bytes(header)
        self.metadata = {
            "scope": "disposable-ssdb-restart-checks",
            "rust_version": "1.89.0",
            "rust_host": self.host,
            "compiled_sha256": hashlib.sha256(self.payload).hexdigest(),
            "pinned_ssdb_input_manifest_sha256": hashlib.sha256(
                verifier.INPUTS.read_bytes()
            ).hexdigest(),
            "tests": list(verifier.TESTS),
            "service_started": False,
            "restart_checks_run": False,
        }

    def pack(self, extra=False):
        with tarfile.open(self.path, "w") as archive:
            members = list(zip(verifier.MEMBERS, (
                self.payload, json.dumps(self.metadata).encode(), b"inert test only",
            )))
            if extra:
                members.append(members[-1])
            for (name, mode, _), data in members:
                entry = tarfile.TarInfo(name)
                entry.mode = mode
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    def test_pinned_contents_no_extraction_or_execution(self):
        receipt = verifier.verify(self.path, self.pack(), self.host)
        self.assertFalse(receipt["extracted"])
        self.assertFalse(receipt["restart_checks_run"])
        self.assertEqual(set(self.path.parent.iterdir()), {self.path})

    def test_independent_pin_mismatch(self):
        pin = self.pack()
        self.metadata["tests"].reverse()
        self.pack()
        with self.assertRaisesRegex(ValueError, "archive pin mismatch"):
            verifier.verify(self.path, pin, self.host)

    def test_payload_digest_mismatch(self):
        self.payload += b"changed"
        with self.assertRaisesRegex(ValueError, "restart manifest"):
            verifier.verify(self.path, self.pack(), self.host)

    def test_host_header_mismatch(self):
        with self.assertRaisesRegex(ValueError, "target mismatch"):
            verifier.verify(self.path, self.pack(), "aarch64-unknown-linux-gnu")

    def test_untrusted_run_claim(self):
        self.metadata["restart_checks_run"] = True
        with self.assertRaisesRegex(ValueError, "restart manifest"):
            verifier.verify(self.path, self.pack(), self.host)

    def test_replaced_test_inventory(self):
        self.metadata["tests"].pop()
        with self.assertRaisesRegex(ValueError, "restart manifest"):
            verifier.verify(self.path, self.pack(), self.host)

    def test_duplicate_archive_member(self):
        with self.assertRaisesRegex(ValueError, "extra restart archive member"):
            verifier.verify(self.path, self.pack(extra=True), self.host)

    def test_symbolic_link_archive_refused(self):
        pin = self.pack()
        alias = self.path.with_name("alias.tar")
        alias.symlink_to(self.path)
        with self.assertRaises(OSError):
            verifier.verify(alias, pin, self.host)


if __name__ == "__main__":
    unittest.main()
