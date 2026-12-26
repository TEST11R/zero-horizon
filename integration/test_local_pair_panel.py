import importlib.util
import io
from importlib.machinery import SourceFileLoader
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

PANEL_PATH = Path(__file__).resolve().parents[1] / "scripts" / "zero-horizon-panel"
LOADER = SourceFileLoader("zero_horizon_panel", str(PANEL_PATH))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
PANEL_MODULE = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(PANEL_MODULE)


class LocalPairPanelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="zh-local-pair-panel-")
        self.root = Path(self.tmp.name)
        args = SimpleNamespace(
            config=str(self.root / "missing.conf"),
            token_file=None,
            cert=None,
            key=None,
            bind="127.0.0.1",
        )
        self.panel = PANEL_MODULE.ArchPanel(args)
        self.panel.data_dir = str(self.root / "data")
        self.panel.run_dir = str(self.root / "run")
        self.panel.local_pair_cli = "/bin/true"
        self.panel.cli = "/bin/true"
        self.calls = []
        self.status = {
            "local_role": "local_master",
            "local_group_id": "lab-east",
            "pairing_revision": 2,
            "local_group_authority_active": True,
            "arcum": "not_installed",
            "global_management_authorized": False,
        }
        self.identity = {
            "node_id": "node-" + "a" * 32,
            "public_key": "b" * 64,
        }
        self.panel.local_pair_command = self.fake_command

    def tearDown(self):
        self.tmp.cleanup()

    def fake_command(self, args, timeout=20):
        self.calls.append(list(args))
        if args[0] in ("master-init", "issue-member"):
            path = Path(args[-1])
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_text('{"schema_version":1,"signature":[1]}', encoding="utf-8")
            path.chmod(0o600)
            if args[0] == "master-init":
                return 0, json.dumps(self.status)
            return 0, "signed invitation written"
        if args[0] in ("pin-master", "replace-master-pin"):
            return 0, "pinned"
        if args[0] == "unpin-master":
            return 0, "unpinned"
        if args[0] == "list-pins":
            return 0, json.dumps({"lab-east": "d" * 64})
        if args[0] == "apply-pinned":
            path = Path(args[1])
            self.assertTrue(path.exists())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.read_text(encoding="utf-8"), '{"group_id":"lab-east","invitation":"fixture"}')
            self.applied_path = path
            return 0, json.dumps(self.status)
        if args[0] == "unpair":
            return 0, json.dumps({"local_role": "standalone"})
        if args[0] == "status":
            return 0, json.dumps(self.status)
        if args[0] == "identity":
            return 0, json.dumps(self.identity)
        return 2, "unexpected operation"

    def test_master_init_returns_invitation_and_private_file(self):
        code, body = self.panel.local_pair_master_init(
            {"group_id": "lab-east", "revision": 2}
        )
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        self.assertIn("invitation", body)
        path = Path(body["invitation_file"])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.calls[0][0], "master-init")

    def test_issue_member_validates_identity_and_returns_private_file(self):
        invalid_code, _ = self.panel.local_pair_issue_member(
            {"group_id": "lab-east", "member_node_id": "bad", "revision": 2}
        )
        self.assertEqual(invalid_code, 400)
        code, body = self.panel.local_pair_issue_member(
            {
                "group_id": "lab-east",
                "member_node_id": "node-" + "c" * 32,
                "revision": 2,
            }
        )
        self.assertEqual(code, 200)
        self.assertIn("invitation", body)
        self.assertEqual(Path(body["invitation_file"]).stat().st_mode & 0o777, 0o600)

    def test_apply_uses_private_temporary_file_and_removes_it(self):
        self.panel.local_pair_json = lambda args: (200, {})
        code, body = self.panel.local_pair_apply(
            {"invitation": '{"group_id":"lab-east","invitation":"fixture"}'}
        )
        self.assertEqual(code, 409)
        self.assertIn("no trusted master", body["error"])
        self.assertFalse(any(call[0] == "apply-pinned" for call in self.calls))

        self.panel.local_pair_json = lambda args: (200, {"lab-east": "d" * 64})
        code, body = self.panel.local_pair_apply(
            {
                "invitation": '{"group_id":"lab-east","invitation":"fixture"}',
                "trusted_master_public_key": "e" * 64,
            }
        )
        self.assertEqual(code, 409)
        self.assertIn("differs from the pinned", body["error"])
        self.assertFalse(any(call[0] == "apply-pinned" for call in self.calls))

        code, body = self.panel.local_pair_apply(
            {
                "invitation": '{"group_id":"lab-east","invitation":"fixture"}',
                "trusted_master_public_key": "d" * 64,
            }
        )
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        self.assertFalse(self.applied_path.exists())

    def test_local_pair_view_aggregates_status_and_identity(self):
        view = self.panel.local_pair_view()
        self.assertTrue(view["ok"])
        self.assertEqual(view["status"]["local_role"], "local_master")
        self.assertEqual(view["identity"]["node_id"], self.identity["node_id"])
        self.assertEqual(view["trusted_masters"]["lab-east"], "d" * 64)

    def test_master_key_pin_is_explicit_and_rotation_has_separate_action(self):
        code, body = self.panel.local_pair_pin_master(
            {"group_id": "lab-east", "trusted_master_public_key": "e" * 64}
        )
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(self.calls[-1], ["pin-master", "lab-east", "e" * 64])

        code, body = self.panel.local_pair_pin_master(
            {"group_id": "lab-east", "trusted_master_public_key": "f" * 64},
            replace=True,
        )
        self.assertEqual(code, 200)
        self.assertEqual(self.calls[-1], ["replace-master-pin", "lab-east", "f" * 64])


    def test_unpin_master_removes_trust_anchor_explicitly(self):
        code, body = self.panel.local_pair_unpin_master({"group_id": "lab-east"})
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(self.calls[-1], ["unpin-master", "lab-east"])


    def test_full_encrypted_runtime_backup_restores_all_local_state(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        data_dir = Path(self.panel.data_dir)
        self.panel.backups_dir = str(data_dir / "backups")
        self.panel.apps_dir = str(data_dir / "apps")
        self.panel.config_path = str(self.root / "etc" / "zero-horizon.conf")
        data_dir.mkdir(mode=0o700, parents=True)
        Path(self.panel.config_path).parent.mkdir(mode=0o700, parents=True)
        Path(self.panel.config_path).write_text("ZH_MODE=host-os" + chr(10) + "ZH_TEST_CONFIG=restored" + chr(10), encoding="utf-8")

        runtime_seed = bytes(range(32))
        (data_dir / "runtime.seed").write_bytes(runtime_seed)
        (data_dir / "runtime.seed").chmod(0o600)

        durable = data_dir / "durable"
        durable.mkdir(mode=0o700)
        (durable / "snapshot").write_bytes(b"durable-snapshot-marker")
        (durable / "append.log").write_bytes(b"append-log-marker")
        (durable / "floor").write_text("42", encoding="ascii")
        for path in durable.iterdir():
            path.chmod(0o600)

        apps = Path(self.panel.apps_dir)
        apps.mkdir(mode=0o700)
        (apps / "fixture.manifest").write_text("app-id=fixture" + chr(10), encoding="utf-8")
        (apps / "fixture.manifest").chmod(0o600)

        work = data_dir / "work"
        work.mkdir(mode=0o700)
        worker = work / "fixture-worker"
        worker.write_text("#!/bin/sh" + chr(10) + "exit 0" + chr(10), encoding="utf-8")
        worker.chmod(0o700)

        workspaces = data_dir / "workspaces"
        workspaces.mkdir(mode=0o700)
        (workspaces / "default").write_text("workspace-marker", encoding="utf-8")
        (workspaces / "default").chmod(0o600)

        terminal = data_dir / "terminal-v4"
        terminal.mkdir(mode=0o700)
        (terminal / "ids.json").write_text('{"node":"terminal-marker"}', encoding="utf-8")
        (terminal / "ids.json").chmod(0o600)
        (data_dir / "terminal-v4-receipts.jsonl").write_text('{"receipt":"terminal-receipt-marker"}' + chr(10), encoding="utf-8")
        (data_dir / "terminal-v4-receipts.jsonl").chmod(0o600)

        pairing_dir = data_dir / "local-pairing"
        pairing_dir.mkdir(mode=0o700)
        trust_file = pairing_dir / "trusted-masters.json"
        trust_file.write_text('{"lab-east":"' + "a" * 64 + '"}', encoding="utf-8")
        trust_file.chmod(0o600)
        invitation_file = pairing_dir / "member-lab-east-r2.json"
        invitation_file.write_text('{"group_id":"lab-east","signature":"pairing-marker"}', encoding="utf-8")
        invitation_file.chmod(0o600)
        (pairing_dir / ".apply-inflight.json").write_text("temporary", encoding="utf-8")
        (pairing_dir / ".trusted-masters-123.tmp").write_text("temporary", encoding="utf-8")

        backups = Path(self.panel.backups_dir)
        backups.mkdir(mode=0o700)
        (backups / "keep-this-existing-backup.zhbak").write_bytes(b"existing-backup")
        (data_dir / "panel-admin.token").write_text("never-backup-panel-token", encoding="utf-8")
        (data_dir / "panel-key.pem").write_text("never-backup-private-key", encoding="utf-8")
        (data_dir / "panel-cert.pem").write_text("never-backup-cert", encoding="utf-8")
        (data_dir / "panel-admin.token").chmod(0o600)
        (data_dir / "panel-key.pem").chmod(0o600)
        (data_dir / "panel-cert.pem").chmod(0o600)

        passphrase = "test backup passphrase with enough entropy"
        backup = self.panel.create_backup(passphrase)
        archive_path = backups / backup["file"]
        self.assertTrue(backup["encrypted"])
        self.assertTrue(backup["file"].endswith(".zhbak"))
        self.assertEqual(archive_path.stat().st_mode & 0o777, 0o600)
        sealed_bytes = archive_path.read_bytes()
        self.assertTrue(sealed_bytes.startswith(b"ZHENC001"))
        for marker in (b"never-backup-panel-token", b"never-backup-private-key",
                       b"never-backup-cert", b"durable-snapshot-marker",
                       b"pairing-marker", b"terminal-receipt-marker"):
            self.assertNotIn(marker, sealed_bytes)

        with TemporaryDirectory(prefix="zh-test-unseal-") as unseal_dir:
            unsealed = PANEL_MODULE.decrypt_backup_archive(
                str(archive_path), unseal_dir, passphrase
            )
            with PANEL_MODULE.tarfile.open(unsealed, "r:gz") as archive:
                names = set(archive.getnames())
                for expected in (
                    "data/runtime.seed",
                    "data/durable/snapshot",
                    "data/durable/append.log",
                    "data/durable/floor",
                    "data/apps/fixture.manifest",
                    "data/work/fixture-worker",
                    "data/workspaces/default",
                    "data/terminal-v4/ids.json",
                    "data/terminal-v4-receipts.jsonl",
                    "data/local-pairing/trusted-masters.json",
                    "data/local-pairing/member-lab-east-r2.json",
                    "config/zero-horizon.conf",
                ):
                    self.assertIn(expected, names)
                for excluded in (
                    "data/backups",
                    "data/panel-admin.token",
                    "data/panel-key.pem",
                    "data/panel-cert.pem",
                    "data/local-pairing/.apply-inflight.json",
                    "data/local-pairing/.trusted-masters-123.tmp",
                ):
                    self.assertNotIn(excluded, names)

        # Wrong passphrase and ciphertext corruption must fail before mutation.
        trust_file.write_text("{}", encoding="utf-8")
        invitation_file.unlink()
        original_seed = (data_dir / "runtime.seed").read_bytes()
        rc, message = self.panel.restore_backup(backup["file"], "wrong but long enough passphrase")
        self.assertEqual(rc, 2)
        self.assertIn("authentication failed", message)
        self.assertEqual((data_dir / "runtime.seed").read_bytes(), original_seed)
        self.assertEqual(json.loads(trust_file.read_text(encoding="utf-8")), {})

        tampered = backups / "tampered-copy.zhbak"
        changed = bytearray(sealed_bytes)
        changed[len(changed) // 2] ^= 0x01
        tampered.write_bytes(changed)
        tampered.chmod(0o600)
        rc, message = self.panel.restore_backup(tampered.name, passphrase)
        self.assertEqual(rc, 2)
        self.assertIn("authentication failed", message)
        self.assertEqual((data_dir / "runtime.seed").read_bytes(), original_seed)

        # Restore must replace the whole app/runtime data tree but retain the
        # local backup directory and panel credentials on the target machine.
        (apps / "obsolete.manifest").write_text("remove-me", encoding="utf-8")
        (data_dir / "runtime.seed").write_bytes(b"z" * 32)
        (durable / "snapshot").write_bytes(b"mutated")
        (workspaces / "default").write_text("mutated", encoding="utf-8")
        Path(self.panel.config_path).write_text("ZH_MODE=broken" + chr(10), encoding="utf-8")

        code, output = self.panel.restore_backup(backup["file"], passphrase)
        self.assertEqual(code, 0, output)
        self.assertEqual((data_dir / "runtime.seed").read_bytes(), runtime_seed)
        self.assertEqual((durable / "snapshot").read_bytes(), b"durable-snapshot-marker")
        self.assertEqual((durable / "append.log").read_bytes(), b"append-log-marker")
        self.assertTrue((apps / "fixture.manifest").exists())
        self.assertFalse((apps / "obsolete.manifest").exists())
        self.assertEqual(worker.read_text(encoding="utf-8"), "#!/bin/sh" + chr(10) + "exit 0" + chr(10))
        self.assertEqual((workspaces / "default").read_text(encoding="utf-8"), "workspace-marker")
        self.assertEqual(json.loads((terminal / "ids.json").read_text(encoding="utf-8"))["node"], "terminal-marker")
        self.assertIn("terminal-receipt-marker", (data_dir / "terminal-v4-receipts.jsonl").read_text(encoding="utf-8"))
        restored = json.loads(trust_file.read_text(encoding="utf-8"))
        self.assertEqual(restored["lab-east"], "a" * 64)
        self.assertTrue(invitation_file.exists())
        self.assertEqual(pairing_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual(trust_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(worker.stat().st_mode & 0o777, 0o700)
        self.assertEqual((data_dir / "runtime.seed").stat().st_mode & 0o777, 0o600)
        self.assertTrue((backups / "keep-this-existing-backup.zhbak").exists())
        self.assertTrue((data_dir / "panel-admin.token").exists())
        self.assertTrue((data_dir / "panel-key.pem").exists())
        self.assertTrue((data_dir / "panel-cert.pem").exists())
        self.assertIn("revalidated", output)
        self.assertIn("ZH_TEST_CONFIG=restored", Path(self.panel.config_path).read_text(encoding="utf-8"))


    def test_full_runtime_restore_rolls_back_after_mid_restore_failure(self):
        from unittest.mock import patch

        data_dir = Path(self.panel.data_dir)
        self.panel.config_path = str(self.root / "etc" / "zero-horizon.conf")
        self.panel.backups_dir = str(data_dir / "backups")
        data_dir.mkdir(mode=0o700, parents=True)
        Path(self.panel.backups_dir).mkdir(mode=0o700)
        Path(self.panel.config_path).parent.mkdir(mode=0o700, parents=True)

        # Existing destination state must survive a failure after the new
        # tree and config have both been installed.
        (data_dir / "runtime.seed").write_bytes(b"old-runtime-seed")
        durable = data_dir / "durable"
        durable.mkdir(mode=0o700)
        (durable / "snapshot").write_bytes(b"old-snapshot")
        (data_dir / "old-only.txt").write_text("preserve-old-entry", encoding="utf-8")
        Path(self.panel.config_path).write_text("OLD_CONFIG=1\n", encoding="utf-8")

        with tempfile.TemporaryDirectory(prefix=".restore-txn-", dir=self.panel.backups_dir) as td:
            stage = Path(td)
            src_data = stage / "data"
            src_data.mkdir(mode=0o700)
            (src_data / "runtime.seed").write_bytes(b"new-runtime-seed")
            new_durable = src_data / "durable"
            new_durable.mkdir(mode=0o700)
            (new_durable / "snapshot").write_bytes(b"new-snapshot")
            src_cfg = stage / "zero-horizon.conf"
            src_cfg.write_text("NEW_CONFIG=1\n", encoding="utf-8")

            real_chmod = PANEL_MODULE.os.chmod
            failed = False
            fail_target = str(data_dir / "durable")

            def fail_once_after_config_install(path, mode, *args, **kwargs):
                nonlocal failed
                if PANEL_MODULE.os.fspath(path) == fail_target and not failed:
                    failed = True
                    raise OSError("injected post-config restore failure")
                return real_chmod(path, mode, *args, **kwargs)

            with patch.object(PANEL_MODULE.os, "chmod", side_effect=fail_once_after_config_install):
                with self.assertRaisesRegex(OSError, "injected post-config restore failure"):
                    self.panel._restore_runtime_data_tree(str(src_data), str(src_cfg), str(stage))

        self.assertTrue(failed, "fault injection did not reach the post-install permission phase")
        self.assertEqual((data_dir / "runtime.seed").read_bytes(), b"old-runtime-seed")
        self.assertEqual((durable / "snapshot").read_bytes(), b"old-snapshot")
        self.assertEqual((data_dir / "old-only.txt").read_text(encoding="utf-8"), "preserve-old-entry")
        self.assertEqual(Path(self.panel.config_path).read_text(encoding="utf-8"), "OLD_CONFIG=1\n")
        self.assertFalse((data_dir / "new-only.txt").exists())


    def test_full_runtime_restore_recovers_after_process_kill_at_cutpoints(self):
        if not hasattr(os, "fork"):
            self.skipTest("process-kill recovery requires POSIX fork")
        passphrase = "crash recovery fixture passphrase with entropy"
        cutpoints = ("after-old-data-move", "after-new-data-install", "after-config-install")
        for cutpoint in cutpoints:
            with self.subTest(cutpoint=cutpoint):
                root = self.root / cutpoint
                data_dir = root / "data"
                backups_dir = data_dir / "backups"
                config_path = root / "etc" / "zero-horizon.conf"
                run_dir = root / "run"
                args = SimpleNamespace(
                    config=str(config_path), token_file=None, cert=None, key=None,
                    bind="127.0.0.1",
                )
                panel = PANEL_MODULE.ArchPanel(args)
                panel.data_dir = str(data_dir)
                panel.backups_dir = str(backups_dir)
                panel.apps_dir = str(data_dir / "apps")
                panel.run_dir = str(run_dir)
                panel.config_path = str(config_path)
                data_dir.mkdir(mode=0o700, parents=True)
                backups_dir.mkdir(mode=0o700)
                config_path.parent.mkdir(mode=0o700, parents=True)
                (data_dir / "runtime.seed").write_bytes(b"backup-seed")
                (data_dir / "durable").mkdir(mode=0o700)
                (data_dir / "durable" / "snapshot").write_bytes(b"backup-snapshot")
                config_path.write_text("BACKUP_CONFIG=1\n", encoding="utf-8")
                backup = panel.create_backup(passphrase)

                # These are the live pre-restore values that must be recovered
                # after a killed restore, not the older contents in the bundle.
                (data_dir / "runtime.seed").write_bytes(b"live-seed")
                (data_dir / "durable" / "snapshot").write_bytes(b"live-snapshot")
                (data_dir / "live-only.txt").write_text("preserve-live", encoding="utf-8")
                config_path.write_text("LIVE_CONFIG=1\n", encoding="utf-8")

                child = os.fork()
                if child == 0:
                    real_replace = PANEL_MODULE.os.replace

                    def kill_at_cutpoint(source, destination):
                        result = real_replace(source, destination)
                        destination = os.fspath(destination)
                        hit = False
                        if cutpoint == "after-old-data-move":
                            hit = (os.path.basename(os.path.dirname(destination)) == ".previous-runtime-data"
                                   and os.path.basename(destination) == "durable")
                        elif cutpoint == "after-new-data-install":
                            hit = destination == str(data_dir / "durable")
                        elif cutpoint == "after-config-install":
                            hit = destination == str(config_path)
                        if hit:
                            os.kill(os.getpid(), signal.SIGKILL)
                        return result

                    PANEL_MODULE.os.replace = kill_at_cutpoint
                    panel.restore_backup(backup["file"], passphrase)
                    os._exit(97)
                _, status = os.waitpid(child, 0)
                self.assertTrue(os.WIFSIGNALED(status), "restore subprocess exited without SIGKILL")
                self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
                self.assertTrue((data_dir / ".restore-in-progress").is_file())

                recovered = panel.recover_interrupted_runtime_restore()
                self.assertTrue(recovered)
                self.assertEqual((data_dir / "runtime.seed").read_bytes(), b"live-seed")
                self.assertEqual((data_dir / "durable" / "snapshot").read_bytes(), b"live-snapshot")
                self.assertEqual((data_dir / "live-only.txt").read_text(encoding="utf-8"), "preserve-live")
                self.assertEqual(config_path.read_text(encoding="utf-8"), "LIVE_CONFIG=1\n")
                self.assertFalse((data_dir / ".restore-in-progress").exists())
                self.assertFalse(any(name.startswith(".restore-txn-") for name in os.listdir(backups_dir)))

    def test_restore_recovery_itself_can_be_killed_and_resumed(self):
        if not hasattr(os, "fork"):
            self.skipTest("process-kill recovery requires POSIX fork")
        root = self.root / "recovery-kill-resume"
        data_dir = root / "data"
        backups_dir = data_dir / "backups"
        config_path = root / "etc" / "zero-horizon.conf"
        args = SimpleNamespace(config=str(config_path), token_file=None,
                               cert=None, key=None, bind="127.0.0.1")
        panel = PANEL_MODULE.ArchPanel(args)
        panel.data_dir = str(data_dir)
        panel.backups_dir = str(backups_dir)
        panel.apps_dir = str(data_dir / "apps")
        panel.config_path = str(config_path)
        panel.run_dir = str(root / "run")
        data_dir.mkdir(mode=0o700, parents=True)
        backups_dir.mkdir(mode=0o700)
        config_path.parent.mkdir(mode=0o700, parents=True)
        (data_dir / "runtime.seed").write_bytes(b"backup-seed")
        (data_dir / "durable").mkdir(mode=0o700)
        (data_dir / "durable" / "snapshot").write_bytes(b"backup-snapshot")
        config_path.write_text("BACKUP_CONFIG=1\n", encoding="utf-8")
        backup = panel.create_backup("recovery restart crash fixture passphrase")

        (data_dir / "runtime.seed").write_bytes(b"live-seed")
        (data_dir / "durable" / "snapshot").write_bytes(b"live-snapshot")
        (data_dir / "live-only.txt").write_text("preserve-live", encoding="utf-8")
        config_path.write_text("LIVE_CONFIG=1\n", encoding="utf-8")

        # First kill the restore after it has installed replacement data.
        child = os.fork()
        if child == 0:
            real_replace = PANEL_MODULE.os.replace
            def kill_after_new_durable(source, destination):
                result = real_replace(source, destination)
                if os.fspath(destination) == str(data_dir / "durable"):
                    os.kill(os.getpid(), signal.SIGKILL)
                return result
            PANEL_MODULE.os.replace = kill_after_new_durable
            panel.restore_backup(backup["file"], "recovery restart crash fixture passphrase")
            os._exit(97)
        _, status = os.waitpid(child, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        self.assertTrue((data_dir / ".restore-in-progress").exists())

        # Kill recovery after it has restored one prior entry. A second recovery
        # must recognize that entry as already restored and finish the journal.
        child = os.fork()
        if child == 0:
            real_replace = PANEL_MODULE.os.replace
            def kill_during_rollback(source, destination):
                result = real_replace(source, destination)
                source = os.fspath(source)
                destination = os.fspath(destination)
                if destination == str(data_dir / "durable"):
                    os.kill(os.getpid(), signal.SIGKILL)
                return result
            PANEL_MODULE.os.replace = kill_during_rollback
            panel.recover_interrupted_runtime_restore()
            os._exit(98)
        _, status = os.waitpid(child, 0)
        self.assertTrue(os.WIFSIGNALED(status), "recovery child did not reach the restore cutpoint; exit=%s" % os.waitstatus_to_exitcode(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        self.assertTrue((data_dir / ".restore-in-progress").exists())

        result = panel.recover_interrupted_runtime_restore()
        self.assertTrue(result)
        self.assertEqual((data_dir / "runtime.seed").read_bytes(), b"live-seed")
        self.assertEqual((data_dir / "durable" / "snapshot").read_bytes(), b"live-snapshot")
        self.assertEqual((data_dir / "live-only.txt").read_text(encoding="utf-8"), "preserve-live")
        self.assertEqual(config_path.read_text(encoding="utf-8"), "LIVE_CONFIG=1\n")
        self.assertFalse((data_dir / ".restore-in-progress").exists())
        self.assertFalse(any(name.startswith(".restore-txn-") for name in os.listdir(backups_dir)))


    def test_committed_restore_crash_is_finalized_without_rollback(self):
        if not hasattr(os, "fork"):
            self.skipTest("process-kill recovery requires POSIX fork")
        root = self.root / "committed-restore-crash"
        data_dir = root / "data"
        backups_dir = data_dir / "backups"
        config_path = root / "etc" / "zero-horizon.conf"
        args = SimpleNamespace(config=str(config_path), token_file=None,
                               cert=None, key=None, bind="127.0.0.1")
        panel = PANEL_MODULE.ArchPanel(args)
        panel.data_dir = str(data_dir)
        panel.backups_dir = str(backups_dir)
        panel.apps_dir = str(data_dir / "apps")
        panel.config_path = str(config_path)
        panel.run_dir = str(root / "run")
        data_dir.mkdir(mode=0o700, parents=True)
        backups_dir.mkdir(mode=0o700)
        config_path.parent.mkdir(mode=0o700, parents=True)
        (data_dir / "runtime.seed").write_bytes(b"old-seed")
        (data_dir / "durable").mkdir(mode=0o700)
        (data_dir / "durable" / "snapshot").write_bytes(b"old-snapshot")
        config_path.write_text("OLD_CONFIG=1\n", encoding="utf-8")
        backup = panel.create_backup("committed recovery fixture passphrase")
        (data_dir / "runtime.seed").write_bytes(b"live-seed-must-not-return")
        (data_dir / "durable" / "snapshot").write_bytes(b"live-snapshot-must-not-return")
        config_path.write_text("LIVE_CONFIG=1\n", encoding="utf-8")

        child = os.fork()
        if child == 0:
            real_unlink = PANEL_MODULE.os.unlink
            def kill_before_guard_unlink(path, *args, **kwargs):
                if os.fspath(path) == str(data_dir / ".restore-in-progress"):
                    os.kill(os.getpid(), signal.SIGKILL)
                return real_unlink(path, *args, **kwargs)
            PANEL_MODULE.os.unlink = kill_before_guard_unlink
            panel.restore_backup(backup["file"], "committed recovery fixture passphrase")
            os._exit(97)
        _, status = os.waitpid(child, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        self.assertTrue((data_dir / ".restore-in-progress").is_file())
        self.assertEqual((data_dir / "runtime.seed").read_bytes(), b"old-seed")
        self.assertEqual((data_dir / "durable" / "snapshot").read_bytes(), b"old-snapshot")
        self.assertEqual(config_path.read_text(encoding="utf-8"), "OLD_CONFIG=1\n")
        # Committed journal finalization must retain archived state, not roll back.
        result = panel.recover_interrupted_runtime_restore()
        self.assertTrue(any("committed runtime restore" in item for item in result))
        self.assertFalse((data_dir / ".restore-in-progress").exists())
        self.assertEqual((data_dir / "runtime.seed").read_bytes(), b"old-seed")
        self.assertEqual((data_dir / "durable" / "snapshot").read_bytes(), b"old-snapshot")
        self.assertEqual(config_path.read_text(encoding="utf-8"), "OLD_CONFIG=1\n")
        self.assertFalse(any(name.startswith(".restore-txn-") for name in os.listdir(backups_dir)))


    def test_recover_only_cli_repairs_prepared_restore_without_tls_or_listener(self):
        root = self.root / "recover-only-cli"
        data_dir = root / "data"
        backups_dir = data_dir / "backups"
        config_path = root / "etc" / "zero-horizon.conf"
        run_dir = root / "run"
        data_dir.mkdir(mode=0o700, parents=True)
        backups_dir.mkdir(mode=0o700)
        config_path.parent.mkdir(mode=0o700, parents=True)
        run_dir.mkdir(mode=0o700)
        config_path.write_text(
            'ZH_DATA_DIR="%s"\nZH_RUN_DIR="%s"\n' % (data_dir, run_dir),
            encoding="utf-8",
        )
        (data_dir / "runtime.seed").write_bytes(b"new-partial-state")
        stage_name = ".restore-txn-recover-cli"
        stage = backups_dir / stage_name
        stage.mkdir(mode=0o700)
        previous = stage / ".previous-runtime-data"
        previous.mkdir(mode=0o700)
        (previous / "runtime.seed").write_bytes(b"original-state")
        journal = {
            "version": 1,
            "phase": "prepared",
            "stage": stage_name,
            "data_dir": str(data_dir.resolve()),
            "config_path": str(config_path.resolve()),
            "children": ["runtime.seed"],
            "old_entries": ["runtime.seed"],
            "config_existed": False,
        }
        (stage / "restore-journal.json").write_text(json.dumps(journal), encoding="utf-8")
        (data_dir / ".restore-in-progress").write_text(
            json.dumps({"version": 1, "stage": stage_name}), encoding="utf-8"
        )

        clean_env = {k: v for k, v in os.environ.items()
                     if k not in ("ZERO_HORIZON_DATA_DIR", "ZERO_HORIZON_RUN_DIR")}
        result = subprocess.run(
            [sys.executable, str(PANEL_PATH), "--recover-only", "--config", str(config_path)],
            text=True, capture_output=True, check=False, env=clean_env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("recovery complete", result.stderr)
        self.assertEqual((data_dir / "runtime.seed").read_bytes(), b"original-state")
        self.assertFalse((data_dir / ".restore-in-progress").exists())
        self.assertFalse(stage.exists())
        self.assertFalse((run_dir / "status.json").exists())


    def test_recover_only_cli_fails_closed_on_invalid_journal_before_runtime_start(self):
        root = self.root / "recover-only-invalid"
        data_dir = root / "data"
        backups_dir = data_dir / "backups"
        config_path = root / "etc" / "zero-horizon.conf"
        data_dir.mkdir(mode=0o700, parents=True)
        backups_dir.mkdir(mode=0o700)
        config_path.parent.mkdir(mode=0o700, parents=True)
        config_path.write_text('ZH_DATA_DIR="%s"\n' % data_dir, encoding="utf-8")
        (data_dir / "runtime.seed").write_bytes(b"preserve-state")
        stage_name = ".restore-txn-invalid-cli"
        stage = backups_dir / stage_name
        stage.mkdir(mode=0o700)
        (stage / "restore-journal.json").write_text(
            json.dumps({"version": 1, "phase": "prepared", "stage": stage_name,
                        "data_dir": str(data_dir / "wrong"), "config_path": str(config_path),
                        "children": ["runtime.seed"], "old_entries": ["runtime.seed"],
                        "config_existed": False}), encoding="utf-8")
        (data_dir / ".restore-in-progress").write_text(
            json.dumps({"version": 1, "stage": stage_name}), encoding="utf-8"
        )
        clean_env = {k: v for k, v in os.environ.items()
                     if k not in ("ZERO_HORIZON_DATA_DIR", "ZERO_HORIZON_RUN_DIR")}
        result = subprocess.run(
            [sys.executable, str(PANEL_PATH), "--recover-only", "--config", str(config_path)],
            text=True, capture_output=True, check=False, env=clean_env,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("runtime restore recovery failed", result.stderr)
        self.assertEqual((data_dir / "runtime.seed").read_bytes(), b"preserve-state")
        self.assertTrue((data_dir / ".restore-in-progress").exists())
        self.assertTrue(stage.exists())


    def test_panel_legacy_raw_cp167_status_is_not_rendered_as_native(self):
        run_dir = Path(self.panel.run_dir)
        run_dir.mkdir(mode=0o700, parents=True)
        status_path = run_dir / "status.json"
        legacy = {
            "pid": 999999,
            "mode": "zero-os",
            "activation_state": "zero_native_broker_reachable",
            "zero_os_detected": True,
            "fully_zero_activated": False,
        }
        status_path.write_text(json.dumps(legacy), encoding="utf-8")
        old = self.panel.runtime_status()
        self.assertEqual(old["level"], "failed")
        self.assertFalse(old["zero_native"])
        self.assertEqual(old["label"], "UNKNOWN — runtime not running or no status file")

        verified = dict(legacy)
        verified["activation_state"] = "zero_native_owner_proxy_verified"
        status_path.write_text(json.dumps(verified), encoding="utf-8")
        current = self.panel.runtime_status()
        self.assertEqual(current["level"], "native")
        self.assertTrue(current["zero_native"])

    def test_runtime_unit_runs_recovery_before_runtime_and_without_panel_service_ordering(self):
        installer = (PANEL_PATH.parents[1] / "install.sh").read_text(encoding="utf-8")
        runtime_unit = installer.index("ExecStartPre=$PREFIX/bin/zero-horizon-panel --recover-only --config $CONFIG")
        runtime_start = installer.index("ExecStart=$PREFIX/bin/mini-horizon-runtime")
        self.assertLess(runtime_unit, runtime_start)
        install_panel_helper = installer.index(
            'install_file 0755 "$REPO_DIR/scripts/zero-horizon-panel" "$PREFIX/bin/zero-horizon-panel"'
        )
        self.assertLess(install_panel_helper, runtime_unit)

        readme = (PANEL_PATH.parents[1] / "README.md").read_text(encoding="utf-8")
        cli = (PANEL_PATH.parents[1] / "scripts" / "zero-horizon").read_text(encoding="utf-8")
        self.assertIn("A raw listening socket", readme)
        self.assertIn("currently fails closed", readme)
        self.assertIn("authenticated Zero Core owner proxy verified", cli)
        self.assertNotIn("CP167 broker socket reachable; live Zero OS kernel boot not claimed", cli)

    def test_malformed_restore_journal_fails_closed_without_mutation(self):
        data_dir = Path(self.panel.data_dir)
        self.panel.backups_dir = str(data_dir / "backups")
        data_dir.mkdir(mode=0o700, parents=True)
        Path(self.panel.backups_dir).mkdir(mode=0o700)
        (data_dir / "runtime.seed").write_bytes(b"preserve-seed")
        stage = Path(tempfile.mkdtemp(prefix=".restore-txn-", dir=self.panel.backups_dir))
        (stage / "restore-journal.json").write_text(
            json.dumps({"version": 1, "phase": "prepared", "stage": stage.name,
                        "data_dir": str(data_dir / "attacker"),
                        "config_path": str(self.panel.config_path),
                        "children": ["runtime.seed"], "old_entries": ["runtime.seed"],
                        "config_existed": False}), encoding="utf-8")
        (data_dir / ".restore-in-progress").write_text(
            json.dumps({"version": 1, "stage": stage.name}), encoding="utf-8")
        with self.assertRaisesRegex(PANEL_MODULE.BackupError, "identity mismatch"):
            self.panel.recover_interrupted_runtime_restore()
        self.assertEqual((data_dir / "runtime.seed").read_bytes(), b"preserve-seed")
        self.assertTrue((data_dir / ".restore-in-progress").exists())
        self.assertTrue(stage.is_dir())

    def test_encrypted_identity_slice_backup_and_restore(self):
        data_dir = Path(self.panel.data_dir)
        self.panel.apps_dir = str(data_dir / "apps")
        self.panel.backups_dir = str(data_dir / "backups")
        apps = Path(self.panel.apps_dir)
        apps.mkdir(mode=0o700, parents=True)
        backups = Path(self.panel.backups_dir)
        backups.mkdir(mode=0o700, parents=True)
        seed = apps / "fixture.seed"
        original = bytes(reversed(range(32)))
        seed.write_bytes(original)
        seed.chmod(0o600)
        self.panel.arch_apps = lambda: {
            "apps": [{"app_id": "fixture", "seed_present": True, "source_dir": None}]
        }
        passphrase = "slice backup passphrase with enough entropy"
        code, result = self.panel.create_slice_backup("fixture", "identity", passphrase)
        self.assertEqual(code, 200)
        filename = result["backup"]["file"]
        self.assertTrue(filename.endswith(".zhbak"))
        self.assertTrue(result["backup"]["encrypted"])
        sealed = (backups / filename).read_bytes()
        self.assertTrue(sealed.startswith(b"ZHENC001"))
        self.assertNotIn(original, sealed)
        seed.write_bytes(b"x" * 32)
        rc, message = self.panel.restore_backup_any(filename, passphrase)
        self.assertEqual(rc, 0, message)
        self.assertEqual(seed.read_bytes(), original)
        self.assertEqual(seed.stat().st_mode & 0o777, 0o600)
        listed = self.panel.list_backups_scoped()
        entry = next(item for item in listed["backups"] if item["file"] == filename)
        self.assertEqual(entry["scope"], "single-slice: fixture / identity")
        self.assertTrue(entry["encrypted"])


    def test_full_backup_refuses_running_runtime(self):
        from unittest.mock import patch
        data_dir = Path(self.panel.data_dir)
        data_dir.mkdir(mode=0o700, parents=True)
        (data_dir / "runtime.seed").write_bytes(b"s" * 32)
        (data_dir / "durable").mkdir(mode=0o700)
        self.panel.backups_dir = str(data_dir / "backups")
        Path(self.panel.backups_dir).mkdir(mode=0o700)
        legacy = Path(self.panel.backups_dir) / "legacy-zero-horizon.tar.gz"
        legacy.write_bytes(b"legacy fixture placeholder")
        with patch.object(self.panel, "_runtime_is_running", return_value=True):
            with self.assertRaises(PANEL_MODULE.BackupError):
                self.panel.create_backup("test backup passphrase with enough entropy")
            self.panel.slice_options = lambda: [{"app_id": "fixture", "slice": "identity"}]
            code, body = self.panel.create_slice_backup(
                "fixture", "identity", "test backup passphrase with enough entropy"
            )
            self.assertEqual(code, 409)
            self.assertIn("stop zero-horizon.service", body["error"])
            code, message = self.panel.restore_backup(legacy.name)
            self.assertEqual(code, 2)
            self.assertIn("stop zero-horizon.service", message)


    def test_full_backup_restore_rejects_traversal_before_mutation(self):
        self.panel.apps_dir = str(self.root / "data" / "apps")
        self.panel.backups_dir = str(self.root / "data" / "backups")
        pairing_dir = self.root / "data" / "local-pairing"
        pairing_dir.mkdir(mode=0o700, parents=True)
        pinned = pairing_dir / "trusted-masters.json"
        pinned.write_text('{"lab-east":"' + "a" * 64 + '"}', encoding="utf-8")
        pinned.chmod(0o600)
        apps = Path(self.panel.apps_dir)
        apps.mkdir(mode=0o700, parents=True)
        sentinel = apps / "keep.manifest"
        sentinel.write_text("keep", encoding="utf-8")
        self.panel.ensure_backups_dir()
        malicious = Path(self.panel.backups_dir) / "evil-zero-horizon-test.tar.gz"
        with PANEL_MODULE.tarfile.open(malicious, "w:gz") as archive:
            good_data = b"app-id=should-not-restore\n"
            good = PANEL_MODULE.tarfile.TarInfo("apps/should-not-restore.manifest")
            good.size = len(good_data)
            archive.addfile(good, io.BytesIO(good_data))
            bad_data = b"escape"
            bad = PANEL_MODULE.tarfile.TarInfo("local-pairing/../escape")
            bad.size = len(bad_data)
            archive.addfile(bad, io.BytesIO(bad_data))
        malicious.chmod(0o600)

        code, message = self.panel.restore_backup(malicious.name)
        self.assertEqual(code, 2)
        self.assertIn("unexpected member", message)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")
        self.assertFalse((apps / "should-not-restore.manifest").exists())
        self.assertEqual(json.loads(pinned.read_text(encoding="utf-8"))["lab-east"], "a" * 64)

    def test_unpair_calls_owner_cli(self):
        code, body = self.panel.local_pair_unpair()
        self.assertEqual(code, 200)
        self.assertEqual(body["status"]["local_role"], "standalone")
        self.assertEqual(self.calls[-1], ["unpair"])

    def test_panel_has_local_pairing_navigation_controls_and_api_routes(self):
        page = PANEL_MODULE.APP_PAGE
        for marker in (
            'data-v="local-pair"',
            'id="v-local-pair"',
            'id="lp-summary"',
            'id="lp-master-init"',
            'id="lp-issue-member"',
            'id="lp-invitation-file"',
            'id="lp-master-key"',
            'id="lp-pin-master"',
            'id="lp-replace-master-pin"',
            'id="lp-unpin-master"',
            'id="lp-trust-pins"',
            'id="lp-apply"',
            'id="lp-unpair"',
            'id="bk-passphrase"',
            'id="bk-full"',
            'id="bk-slice-go"',
        ):
            self.assertIn(marker, page)
        source = PANEL_PATH.read_text(encoding="utf-8")
        for marker in (
            'body.get("passphrase")',
            'create_backup(body.get("passphrase"))',
            "function backupPassphrase()",
            "function clearBackupPassphrase()",
            ".finally(clearBackupPassphrase)",
            "AES-256-CTR + HMAC-SHA-256",
        ):
            self.assertIn(marker, source)
        for route in (
            '"/api/local-pair"',
            '"/api/local-pair/master-init"',
            '"/api/local-pair/issue-member"',
            '"/api/local-pair/apply"',
            '"/api/local-pair/pin-master"',
            '"/api/local-pair/replace-master-pin"',
            '"/api/local-pair/unpin-master"',
            '"/api/local-pair/unpair"',
        ):
            self.assertIn(route, source)


    def test_arcum_navigation_and_master_controls_are_state_gated(self):
        page = PANEL_MODULE.APP_PAGE
        for marker in (
            'id="arcum-nav-group" style="display:none"',
            'id="arcum-nav" style="display:none"',
            'id="v-arcum"',
            'id="arcum-master-controls" style="display:none"',
        ):
            self.assertIn(marker, page)
        self.assertIn('visibility!=="hidden"', page)
        self.assertIn('s.arcum_managed_master_controls_enabled===true', page)
        self.assertIn('s.arcum==="installed_unconfigured"', page)
        self.assertIn('s.arcum==="connected_unauthorized"', page)

    def test_layer1_zero_os_view_is_always_available_and_clearly_separates_host_mode(self):
        page = PANEL_MODULE.APP_PAGE
        for marker in (
            'data-v="zero-os"',
            'id="v-zero-os"',
            'id="zero-os-summary"',
            'id="zero-os-kernel"',
            'id="zero-os-storage"',
            'id="zero-os-warning"',
            "HOST OS MODE",
            "not native Zero OS enforcement",
            "CP167",
        ):
            self.assertIn(marker, page)
        source = PANEL_PATH.read_text(encoding="utf-8")
        self.assertIn('if(v==="zero-os")return api("/api/status")', source)

if __name__ == "__main__":
    unittest.main()


class TerminalActionOperationMappingTests(unittest.TestCase):
    def test_terminal_read_only_routes_use_exact_capability_operations(self):
        cases = (
            ("file.list", "terminal.file.list", "arcum.workload.fs", "list", "terminal.workload.fs"),
            ("file.stat", "terminal.file.read", "arcum.workload.fs", "read", "terminal.workload.fs"),
            ("file.read", "terminal.file.read", "arcum.workload.fs", "read", "terminal.workload.fs"),
            ("system.status", "terminal.system.status", "arcum.workload.sys", "read", "terminal.workload.sys"),
        )
        for helper, action, capability, operation, module in cases:
            with self.subTest(helper=helper):
                target = {"publisher": "arcum.official", "capability": capability, "module": module,
                          "operation": "invoke"}
                payload = json.dumps({"zh_op": helper, "workspace": "/lab/workspace"})
                self.assertEqual(
                    PANEL_MODULE.action_operation_for_invocation(
                        "arcum.terminal.v4", action, target, payload), operation
                )

    def test_terminal_mutating_and_pty_routes_keep_declared_operations(self):
        cases = (
            ("file.write", "terminal.file.write", "arcum.workload.fs", "write", "terminal.workload.fs"),
            ("file.mkdir", "terminal.file.mkdir", "arcum.workload.fs", "mkdir", "terminal.workload.fs"),
            ("file.delete", "terminal.file.delete", "arcum.workload.fs", "delete", "terminal.workload.fs"),
            ("pty.open", "terminal.shell.exec", "arcum.workload.pty", "exec", "terminal.workload.pty"),
        )
        for helper, action, capability, operation, module in cases:
            with self.subTest(helper=helper):
                target = {"publisher": "arcum.official", "capability": capability, "module": module}
                payload = json.dumps({"zh_op": helper, "workspace": "/lab/workspace"})
                self.assertEqual(
                    PANEL_MODULE.action_operation_for_invocation(
                        "arcum.terminal.v4", action, target, payload), operation
                )

    def test_terminal_route_rejects_mismatched_action_capability_module_and_publisher(self):
        payload = json.dumps({"zh_op": "file.list", "workspace": "/lab/workspace"})
        good = {"publisher": "arcum.official", "capability": "arcum.workload.fs",
                "module": "terminal.workload.fs", "operation": "invoke"}
        cases = (
            ("wrong action", "terminal.file.write", good),
            ("wrong capability", "terminal.file.list", {**good, "capability": "arcum.workload.sys"}),
            ("wrong module", "terminal.file.list", {**good, "module": "terminal.workload.sys"}),
            ("wrong publisher", "terminal.file.list", {**good, "publisher": "untrusted.publisher"}),
        )
        for name, action, target in cases:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    PANEL_MODULE.action_operation_for_invocation(
                        "arcum.terminal.v4", action, target, payload)

    def test_terminal_route_rejects_unknown_or_missing_helper_payload(self):
        target = {"publisher": "arcum.official", "capability": "arcum.workload.fs",
                  "module": "terminal.workload.fs"}
        for payload in ("not-json", "{}", json.dumps({"zh_op": "shell.exec"})):
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    PANEL_MODULE.action_operation_for_invocation(
                        "arcum.terminal.v4", "terminal.file.list", target, payload)

    def test_non_terminal_actions_keep_their_registered_operation(self):
        target = {"operation": "invoke"}
        self.assertEqual(
            PANEL_MODULE.action_operation_for_invocation("other.app", "other.action", target, "{}"),
            "invoke",
        )
