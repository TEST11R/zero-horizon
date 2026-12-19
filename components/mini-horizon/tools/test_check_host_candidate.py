#!/usr/bin/env python3
"""Exercise inactive checking using the real built host, not a stub ELF."""

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest


CHECK = Path(__file__).with_name("check_host_candidate.py")
BODY = b"mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=4096\nstorage_bytes=8192\n"


class HostCandidateTests(unittest.TestCase):
    def setUp(self):
        outer = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.candidate = outer / "candidate"
        self.candidate.mkdir(mode=0o700)
        self.host = self.candidate / "mini-horizon-host"
        self.host_digest = hashlib.sha256(BUILT_HOST.read_bytes()).hexdigest()
        self.config = self.candidate / "host.conf"
        shutil.copyfile(BUILT_HOST, self.host)
        self.host.chmod(0o500)
        self.config.write_bytes(BODY)
        self.config.chmod(0o400)

    def check(self, directory=None, target=None, digest=None):
        return subprocess.run(
            [sys.executable, "-B", str(CHECK), str(directory or self.candidate),
             "--target", target or f"{platform.machine()}-linux",
             "--host-sha256", digest or self.host_digest,
             "--config-sha256", hashlib.sha256(BODY).hexdigest()],
            stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=15,
        )

    def refuse(self, result):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_real_executable_bytes_and_config_match_without_starting(self):
        before = self.host.stat(), self.config.stat()
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["scope"], "inactive-host-candidate-bytes-only")
        self.assertFalse(receipt["service_started"])
        self.assertFalse(receipt["signature_verified"])
        self.assertEqual(receipt["files"]["mini-horizon-host"]["sha256"], self.host_digest)
        after = self.host.stat(), self.config.stat()
        self.assertEqual(
            [(s.st_ino, s.st_size, s.st_mode, s.st_mtime_ns, s.st_ctime_ns) for s in before],
            [(s.st_ino, s.st_size, s.st_mode, s.st_mtime_ns, s.st_ctime_ns) for s in after],
        )

    def test_rejects_wrong_target_pin_extra_inventory_and_modes(self):
        wrong_target = "aarch64-linux" if platform.machine() == "x86_64" else "x86_64-linux"
        self.refuse(self.check(target=wrong_target))
        self.refuse(self.check(digest="f" * 64))
        extra = self.candidate / "extra"
        extra.touch()
        self.refuse(self.check())
        extra.unlink()
        self.config.chmod(0o440)
        self.refuse(self.check())
        self.config.chmod(0o600)
        self.config.write_bytes(BODY.replace(b"4096", b"4097"))
        self.config.chmod(0o400)
        self.refuse(self.check())

    def test_rejects_file_hardlinks_and_directory_alias(self):
        outside = self.candidate.parent / "alias"
        os.link(self.host, outside)
        self.refuse(self.check())
        outside.unlink()
        outside.symlink_to(self.candidate)
        self.refuse(self.check(directory=outside))
        self.host.unlink()
        self.host.symlink_to(BUILT_HOST)
        self.refuse(self.check())


if __name__ == "__main__":
    BUILT_HOST = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
