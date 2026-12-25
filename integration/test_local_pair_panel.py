import importlib.util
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
        if args[0] == "apply":
            path = Path(args[1])
            self.assertTrue(path.exists())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.read_text(encoding="utf-8"), '{"invitation":"fixture"}')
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
        code, body = self.panel.local_pair_apply(
            {
                "invitation": '{"invitation":"fixture"}',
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

if __name__ == "__main__":
    unittest.main()
