#!/usr/bin/env python3
"""Exercise inactive checking using the real built host, not a stub ELF."""

import argparse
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
from unittest.mock import patch

import check_host_candidate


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

    def check(self, directory=None, target=None, digest=None, stage_to=None,
              config_digest=None, reference=()):
        return subprocess.run(
            [sys.executable, "-B", str(CHECK), str(directory or self.candidate),
             "--target", target or f"{platform.machine()}-linux",
             "--host-sha256", digest or self.host_digest,
             "--config-sha256", config_digest or hashlib.sha256(BODY).hexdigest(),
             *(["--stage-to", str(stage_to)] if stage_to is not None else []), *reference],
            stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=15,
        )

    def refuse(self, result):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_signed_inactive_release(self):
        root = self.candidate.parent
        fresh = root / "new"
        key, public, sig = (root / name for name in ("test.key", "test.pub", "test.sig"))
        target = platform.machine() + "-linux"
        config = hashlib.sha256(BODY).hexdigest()
        manifest = json.dumps({
            "format": "mini-horizon-v2-inactive-host/1", "version": "0.1.0",
            "target": target, "files": {
                "mini-horizon-host": {"bytes": self.host.stat().st_size, "sha256": self.host_digest},
                "host.conf": {"bytes": len(BODY), "sha256": config},
            },
        }, sort_keys=True, separators=(",", ":")).encode("ascii")
        inventory = root / "inventory"
        inventory.write_bytes(manifest)

        def openssl(*args):
            subprocess.run(["/usr/bin/openssl", *args], env={"LC_ALL": "C"},
                           check=True, stdin=subprocess.DEVNULL, timeout=15)

        openssl("genpkey", "-algorithm", "Ed25519", "-out", key)
        openssl("pkey", "-in", key, "-pubout", "-out", public)
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", inventory, "-out", sig)
        other_key, other_public = root / "other.key", root / "other.pub"
        openssl("genpkey", "-algorithm", "Ed25519", "-out", other_key)
        openssl("pkey", "-in", other_key, "-pubout", "-out", other_public)
        digest = hashlib.sha256(manifest).hexdigest()

        def stage(destination=fresh, version="0.1.0", pin=digest, config_pin=config,
                  signature=sig, machine=target, trusted_key=public):
            return self.check(target=machine, config_digest=config_pin, reference=[
                "--stage-release-to", str(destination), "--release-version", version,
                "--release-sha256", pin, "--public-key", str(trusted_key),
                "--signature", str(signature),
            ])

        def reject(result):
            self.refuse(result)
            self.assertFalse(fresh.exists())
            self.assertFalse(list(root.glob(".host-stage-*")))

        reject(self.check(reference=["--stage-release-to", str(fresh)]))
        reject(stage(signature=root / "absent"))
        reject(stage(trusted_key=other_public))
        reject(stage(pin="0" * 64))
        reject(stage(machine="aarch64-linux" if target == "x86_64-linux" else "x86_64-linux"))
        changed = manifest.replace(b"0.1.0", b"0.1.1")
        reject(stage(version="0.1.1", pin=hashlib.sha256(changed).hexdigest()))
        self.config.rename(root / "saved")
        reject(stage())
        self.config.write_bytes(BODY + b"x")
        self.config.chmod(0o400)
        reject(stage(config_pin=hashlib.sha256(BODY + b"x").hexdigest()))
        self.config.unlink()
        (root / "saved").rename(self.config)
        extra = self.candidate / "release.pub"
        shutil.copyfile(public, extra)
        reject(stage())
        extra.unlink()
        result = stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertTrue(receipt["signature_verified"])
        self.assertFalse(receipt["service_started"])
        self.assertEqual(receipt["release_sha256"], digest)
        before = fresh.stat().st_ino
        self.refuse(stage())
        self.assertEqual(before, fresh.stat().st_ino)
        self.assertEqual(self.check(directory=fresh).returncode, 0)
        self.assertFalse(list(root.glob(".host-stage-*")))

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

    def test_directory_identity_requires_an_existing_matching_entry(self):
        parent = self.candidate.parent
        different = parent / "different"
        different.mkdir(mode=0o700)
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent_fd)
        candidate_fd = os.open(self.candidate, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, candidate_fd)
        matches = check_host_candidate.same_named_directory
        self.assertTrue(matches(parent_fd, self.candidate.name, candidate_fd))
        self.assertFalse(matches(parent_fd, different.name, candidate_fd))
        self.assertFalse(matches(parent_fd, "absent", candidate_fd))

    def test_stage_refusal_with_wrong_pin_cleans_only_temporary_copy(self):
        parent = self.candidate.parent
        stage = parent / "candidate-release-v1"
        self.refuse(self.check(digest="f" * 64, stage_to=stage))
        self.assertFalse(stage.exists())
        self.assertEqual({path.name for path in parent.iterdir()}, {"candidate"})
        self.assertEqual(self.check(directory=self.candidate).returncode, 0)


    def test_explicit_previous_is_staged_after_current_reference_verification(self):
        parent = self.candidate.parent
        current = parent / "current-candidate"
        current.mkdir(mode=0o700)
        live_pointer = parent / "active"
        live_pointer.symlink_to(current)
        current_bytes = BODY.replace(b"storage_bytes=8192", b"storage_bytes=12288")
        current_pin = hashlib.sha256(current_bytes).hexdigest()
        current_config = current / "host.conf"
        current_config.write_bytes(current_bytes)
        current_config.chmod(0o400)
        current_executable = current / "mini-horizon-host"
        shutil.copyfile(BUILT_HOST, current_executable)
        current_executable.chmod(0o500)
        reference = [
            "--current-reference", str(current),
            "--current-host-sha256", self.host_digest,
            "--current-config-sha256", current_pin,
        ]
        destination = parent / "chosen-prior"
        current_inode = current_executable.stat().st_ino
        self.refuse(self.check(stage_to=destination, reference=reference[:-2]))
        self.refuse(self.check(stage_to=destination, reference=[*reference[:-1], "f" * 64]))
        self.refuse(self.check(reference=reference))
        self.assertFalse(destination.exists())

        result = self.check(stage_to=destination, reference=reference)
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["scope"], "inactive-host-previous-candidate-copy-only")
        self.assertEqual(receipt["intent"], "stage-explicit-previous-candidate")
        self.assertFalse(receipt["active_pointer_changed"])
        self.assertFalse(receipt["service_started"])
        self.assertFalse(receipt["signature_verified"])
        self.assertEqual(receipt["current_reference_files"]["host.conf"]["sha256"], current_pin)
        self.assertEqual(receipt["files"]["host.conf"]["sha256"],
                         hashlib.sha256(BODY).hexdigest())
        self.assertEqual((destination / "host.conf").read_bytes(), BODY)
        self.assertEqual(current_config.read_bytes(), current_bytes)
        self.assertEqual(current_executable.stat().st_ino, current_inode)
        self.assertEqual(live_pointer.readlink(), current)
        self.assertEqual(self.config.read_bytes(), BODY)
        self.assertEqual(self.check(directory=destination).returncode, 0)
        self.assertEqual({path.name for path in parent.iterdir()},
                         {"candidate", "current-candidate", "active", "chosen-prior"})

    def test_refuses_selecting_the_current_reference_as_previous(self):
        parent = self.candidate.parent
        destination = parent / "chosen-prior"
        reference = [
            "--current-reference", str(self.candidate),
            "--current-host-sha256", self.host_digest,
            "--current-config-sha256", hashlib.sha256(BODY).hexdigest(),
        ]
        self.refuse(self.check(stage_to=destination, reference=reference))
        self.assertFalse(destination.exists())
        self.assertEqual(self.check().returncode, 0)


    def verified_config_command(self, pin):
        return [
            sys.executable, "-B", str(CHECK), str(self.candidate),
            "--target", f"{platform.machine()}-linux",
            "--host-sha256", self.host_digest, "--config-sha256", pin,
            "--pipe-verified-config",
        ]

    def verify_with_trusted_parser(self, checker_pin, parser_pin, command="check-config-pinned"):
        # Only the independently built tool is executed, never the candidate.
        self.assertNotEqual(BUILT_HOST.stat().st_ino, self.host.stat().st_ino)
        with subprocess.Popen(
            self.verified_config_command(checker_pin), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
        ) as producer:
            checked = subprocess.run(
                [str(BUILT_HOST), command, parser_pin],
                stdin=producer.stdout, capture_output=True, check=False, timeout=15,
            )
            producer.stdout.close()
            return producer.wait(timeout=15), checked

    def test_verified_snapshot_reaches_native_capacity_preflight(self):
        pin = hashlib.sha256(BODY).hexdigest()
        producer_status, native = self.verify_with_trusted_parser(
            pin, pin, "check-native-pinned"
        )
        self.assertEqual(producer_status, 0)
        self.assertEqual(native.returncode, 0, native.stderr)
        self.assertIn(b"mode=native cpu_slots=1 ", native.stdout)
        self.assertTrue(native.stdout.endswith(b"service_started=false\n"))

    def test_exact_pinned_config_reaches_native_parser_but_never_runs_candidate(self):
        pin = hashlib.sha256(BODY).hexdigest()
        producer_status, parser = self.verify_with_trusted_parser(pin, pin)
        self.assertEqual(producer_status, 0)
        self.assertEqual(parser.returncode, 0, parser.stderr)
        self.assertEqual(parser.stdout,
                         b"configuration-syntax-valid digest_match=true service_started=false\n")
        producer_status, parser = self.verify_with_trusted_parser("f" * 64, pin)
        self.assertEqual(producer_status, 1)
        self.assertEqual(parser.returncode, 1)
        self.assertEqual(parser.stdout, b"")
        producer_status, parser = self.verify_with_trusted_parser(pin, "f" * 64)
        self.assertEqual(producer_status, 0)
        self.assertEqual(parser.returncode, 1)
        self.assertEqual(parser.stderr, b"configuration digest mismatch\n")

        invalid = BODY + b"unknown-fixture-option=yes\n"
        self.config.chmod(0o600)
        self.config.write_bytes(invalid)
        self.config.chmod(0o400)
        malformed_pin = hashlib.sha256(invalid).hexdigest()
        producer_status, parser = self.verify_with_trusted_parser(malformed_pin, malformed_pin)
        self.assertEqual(producer_status, 0)
        self.assertEqual(parser.returncode, 1)
        self.assertEqual(parser.stdout, b"")
        self.assertEqual(parser.stderr, b"invalid host configuration\n")

    def test_config_pipe_refuses_regular_output_and_staging(self):
        cmd = self.verified_config_command(hashlib.sha256(BODY).hexdigest())
        redirected = self.candidate.parent / "not-a-pipe"
        with redirected.open("xb") as output:
            result = subprocess.run(cmd, stdout=output, stderr=subprocess.PIPE,
                                    check=False, timeout=15)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(redirected.read_bytes(), b"")
        stage = self.candidate.parent / "must-not-stage"
        result = subprocess.run([*cmd, "--stage-to", str(stage)], capture_output=True,
                                check=False, timeout=15)
        self.refuse(result)
        self.assertFalse(stage.exists())


    def stage_args(self, destination):
        return argparse.Namespace(
            directory=self.candidate, stage_to=destination,
            target=f"{platform.machine()}-linux", host_sha256=self.host_digest,
            config_sha256=hashlib.sha256(BODY).hexdigest(),
            current_reference=None, current_host_sha256=None,
            current_config_sha256=None, pipe_verified_config=False,
        )

    def test_staging_refuses_source_name_replacement_after_verified_read(self):
        parent = self.candidate.parent
        destination = parent / "fresh"
        moved = parent / "moved-source"
        inspect_layout = check_host_candidate.inspect_layout

        def relocate_after_copy(directory, args, destination=None, **kwargs):
            result = inspect_layout(directory, args, destination, **kwargs)
            if destination is not None:
                self.candidate.rename(moved)
                self.candidate.mkdir(mode=0o700)
            return result

        with patch.object(check_host_candidate, "inspect_layout", relocate_after_copy):
            with self.assertRaisesRegex(check_host_candidate.Refusal, "directory name changed"):
                check_host_candidate.inspect(self.stage_args(destination))
        self.assertFalse(destination.exists())
        self.assertEqual({path.name for path in parent.iterdir()}, {"candidate", "moved-source"})
        self.assertEqual(self.check(directory=moved).returncode, 0)

    def test_published_copy_at_relocated_parent_is_uncertain_not_removed(self):
        outer = self.candidate.parent
        parent = outer / "stage-parent"
        parent.mkdir(mode=0o700)
        destination = parent / "fresh"
        moved = outer / "moved-parent"
        expected_parent = parent.stat()
        fsync = os.fsync

        def relocate_after_parent_sync(fd):
            fsync(fd)
            if os.path.samestat(os.fstat(fd), expected_parent):
                parent.rename(moved)
                parent.mkdir(mode=0o700)

        with patch.object(check_host_candidate.os, "fsync", relocate_after_parent_sync):
            with self.assertRaisesRegex(check_host_candidate.Refusal, "publication durability is uncertain"):
                check_host_candidate.inspect(self.stage_args(destination))
        self.assertFalse(destination.exists())
        self.assertEqual(self.check(directory=moved / "fresh").returncode, 0)
        self.assertEqual(self.check().returncode, 0)


if __name__ == "__main__":
    BUILT_HOST = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
