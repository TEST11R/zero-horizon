"""AI work, NOT RELEASE, not independently reviewed by a human specialist.
Offline display regression only. No live panel, sockets, probes or credentials.
"""
import ast
import importlib.machinery
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[1] / "scripts/zero-horizon-panel"
SOURCE = PATH.read_text()
loader = importlib.machinery.SourceFileLoader("cp167_display_panel", str(PATH))
spec = importlib.util.spec_from_loader(loader.name, loader)
panel = importlib.util.module_from_spec(spec)
loader.exec_module(panel)


class Cp167Display(unittest.TestCase):
    def test_display_path_presence_is_not_reachability(self):
        self.assertIn('["CP167 socket path present",rt.cp167_socket_present]', SOURCE)
        # Legacy JSON field name is preserved for compatibility; its value is
        # still only path presence, not a live broker probe.
        self.assertIn('["CP167 socket path present",s.cp167_reachable]', SOURCE)
        self.assertNotIn("CP167 broker reachable", SOURCE)
        self.assertNotIn("CP167 reachable", SOURCE)
        self.assertNotIn("CP167 broker is reachable", SOURCE)
        self.assertIn("Socket path presence does not establish broker reachability or Zero-native qualification.", SOURCE)
        self.assertIn("current CP167 broker reachability is not probed by this panel", SOURCE)

    def test_runtime_report_is_separate_from_path_presence(self):
        class Fake:
            prefix = "/synthetic-only"

        with patch.object(panel.os.path, "exists", return_value=True):
            host = panel.Panel.components(Fake(), {
                "level": "host", "mode": "host", "requested_mode": "host",
                "cp167_socket_present": True, "fully_zero_activated": False,
            })
            # Existing fields and values unchanged. A socket path on a
            # host-managed node does not change its authority label.
            self.assertTrue(host["zero_security_core"]["cp167_reachable"])
            self.assertFalse(host["zero_security_core"]["fully_zero_activated"])
            self.assertIn("not fully Zero-activated", host["zero_workload"]["execution_boundary"])
            native = panel.Panel.components(Fake(), {
                "level": "native", "mode": "zero_native", "cp167_socket_present": False,
                "fully_zero_activated": True,
            })
            self.assertFalse(native["zero_security_core"]["cp167_reachable"])
            self.assertIn("runtime reported", native["zero_workload"]["execution_boundary"])
            failed = panel.Panel.components(Fake(), {
                "level": "failed", "cp167_socket_present": True,
            })
            self.assertEqual(failed["zero_workload"]["execution_boundary"], "Failed closed / unavailable")

    def test_no_probe_added_to_status_fields(self):
        tree = ast.parse(SOURCE)
        values = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and key.value in ("cp167_socket_present", "cp167_reachable"):
                        values[key.value] = ast.unparse(value)
        self.assertEqual(values["cp167_socket_present"], "os.path.exists(cp167)")
        self.assertEqual(values["cp167_reachable"], "bool(rt.get('cp167_socket_present'))")
        self.assertIn('rt.zero_native===true&&rt.fully_zero_activated===true', SOURCE)


if __name__ == "__main__":
    unittest.main()
