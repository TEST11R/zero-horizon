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

    def check(self, directory=None, target=None, digest=None, stage_to=None, config_digest=None):
        return subprocess.run(
            [sys.executable, "-B", str(CHECK), str(directory or self.candidate),
             "--target", target or f"{platform.machine()}-linux",
             "--host-sha256", digest or self.host_digest,
             "--config-sha256", config_digest or hashlib.sha256(BODY).hexdigest(),
             *(["--stage-to", str(stage_to)] if stage_to is not None else [])],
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


    def test_stage_copy_keeps_exact_current_and_previous_bytes(self):
        parent = self.candidate.parent
        previous = parent / "previous"
        previous.mkdir(mode=0o700)
        old_bytes = BODY.replace(b"storage_bytes=8192", b"storage_bytes=4096")
        old_pin = hashlib.sha256(old_bytes).hexdigest()
        (previous / "host.conf").write_bytes(old_bytes)
        (previous / "host.conf").chmod(0o400)
        shutil.copyfile(BUILT_HOST, previous / "mini-horizon-host")
        (previous / "mini-horizon-host").chmod(0o500)
        previous_inode = (previous / "mini-horizon-host").stat().st_ino
        self.assertEqual(self.check(directory=previous, config_digest=old_pin).returncode, 0)
        original_inode = self.host.stat().st_ino

        existing = self.check(stage_to=previous)
        self.refuse(existing)
        self.assertEqual((previous / "host.conf").read_bytes(), old_bytes)
        self.assertEqual({path.name for path in previous.iterdir()},
                         {"host.conf", "mini-horizon-host"})

        fresh = parent / "candidate-release-v1"
        result = self.check(stage_to=fresh)
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["scope"], "inactive-host-candidate-copy-only")
        self.assertFalse(receipt["service_started"])
        self.assertFalse(receipt["signature_verified"])
        self.assertEqual(self.check(directory=fresh).returncode, 0)
        self.assertEqual((fresh / "host.conf").read_bytes(), BODY)
        staged_host_inode = (fresh / "mini-horizon-host").stat().st_ino
        self.assertNotEqual(staged_host_inode, original_inode)

        self.refuse(self.check(stage_to=fresh))
        self.assertEqual((fresh / "mini-horizon-host").stat().st_ino, staged_host_inode)
        self.assertEqual(self.check(directory=fresh).returncode, 0)
        self.assertEqual(self.check(directory=self.candidate).returncode, 0)
        self.assertEqual(self.host.stat().st_ino, original_inode)
        self.assertEqual((previous / "host.conf").read_bytes(), old_bytes)
        self.assertEqual((previous / "mini-horizon-host").stat().st_ino, previous_inode)
        self.assertEqual(self.check(directory=previous, config_digest=old_pin).returncode, 0)
        self.assertEqual({path.name for path in parent.iterdir()},
                         {"candidate", "candidate-release-v1", "previous"})

    def test_stage_refusal_with_wrong_pin_cleans_only_temporary_copy(self):
        parent = self.candidate.parent
        stage = parent / "candidate-release-v1"
        self.refuse(self.check(digest="f" * 64, stage_to=stage))
        self.assertFalse(stage.exists())
        self.assertEqual({path.name for path in parent.iterdir()}, {"candidate"})
        self.assertEqual(self.check(directory=self.candidate).returncode, 0)


if __name__ == "__main__":
    BUILT_HOST = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
