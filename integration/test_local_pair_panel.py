import importlib.util
import io
from importlib.machinery import SourceFileLoader
import json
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


    def test_full_backup_carries_local_pairing_trust_and_invitation_state(self):
        pairing_dir = self.root / "data" / "local-pairing"
        pairing_dir.mkdir(mode=0o700, parents=True)
        trust_file = pairing_dir / "trusted-masters.json"
        trust_file.write_text('{"lab-east":"' + "a" * 64 + '"}', encoding="utf-8")
        trust_file.chmod(0o600)
        invitation_file = pairing_dir / "member-lab-east-r2.json"
        invitation_file.write_text('{"group_id":"lab-east","signature":"fixture"}', encoding="utf-8")
        invitation_file.chmod(0o600)
        (pairing_dir / ".apply-inflight.json").write_text("temporary", encoding="utf-8")
        (pairing_dir / ".trusted-masters-123.tmp").write_text("temporary", encoding="utf-8")
        pairing_dir.chmod(0o700)

        self.panel.config_path = str(self.root / "data" / "zero-horizon.conf")
        self.panel.apps_dir = str(self.root / "data" / "apps")
        self.panel.backups_dir = str(self.root / "data" / "backups")
        Path(self.panel.config_path).write_text("ZH_MODE=host-os\n", encoding="utf-8")
        apps = Path(self.panel.apps_dir)
        apps.mkdir(mode=0o700, parents=True)
        (apps / "fixture.manifest").write_text("app-id=fixture\n", encoding="utf-8")

        backup = self.panel.create_backup()
        archive_path = Path(self.panel.backups_dir) / backup["file"]
        self.assertEqual(archive_path.stat().st_mode & 0o777, 0o600)
        with PANEL_MODULE.tarfile.open(archive_path, "r:gz") as archive:
            names = archive.getnames()
            self.assertIn("local-pairing", names)
            self.assertIn("local-pairing/trusted-masters.json", names)
            self.assertIn("local-pairing/member-lab-east-r2.json", names)
            self.assertNotIn("local-pairing/.apply-inflight.json", names)
            self.assertNotIn("local-pairing/.trusted-masters-123.tmp", names)

        trust_file.write_text("{}", encoding="utf-8")
        trust_file.chmod(0o600)
        invitation_file.unlink()
        code, output = self.panel.restore_backup(backup["file"])
        self.assertEqual(code, 0, output)
        restored = json.loads(trust_file.read_text(encoding="utf-8"))
        self.assertEqual(restored["lab-east"], "a" * 64)
        self.assertTrue(invitation_file.exists())
        self.assertEqual(pairing_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual(trust_file.stat().st_mode & 0o777, 0o600)
        self.assertIn("restored local pairing", output)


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
        ):
            self.assertIn(marker, page)
        source = PANEL_PATH.read_text(encoding="utf-8")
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
