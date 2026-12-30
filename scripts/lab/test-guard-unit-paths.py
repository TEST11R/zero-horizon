"""Offline fixtures only. AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import runpy
import tempfile
import unittest
from pathlib import Path

guard = runpy.run_path(str(Path(__file__).with_name("guard-unit-paths.py")))


class UnitPaths(unittest.TestCase):
    def test_service_paths(self):
        fields = dict.fromkeys(guard["FIELDS"], "")
        fields.update(Id="example.service", ActiveState="active", MainPID="0",
                      ExecStart="{ path=/build/target/bin/db ; argv[]=/build/target/bin/db --db=/store/db ; }",
                      WorkingDirectory="/run/example", ReadWritePaths="-/state/data +/other")
        block = "\n".join(f"{k}={v}" for k, v in fields.items())
        refs = list(guard["references"](block))
        for target in ("/build/target", "/build/target/bin/db", "/store", "/run/example/tmp",
                       "/state", "/other", "/", "target", "/safe/../store"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                guard["check"]([target], refs)
        guard["check"](["/build/target-sibling"], refs)
        with self.assertRaises(ValueError):
            list(guard["references"](block.replace("ReadWritePaths=", "Missing=")))

    def test_permanent_and_alias(self):
        with self.assertRaises(ValueError):
            guard["check"](["/var/lib/zero-ssdb/state"], guard["PERMANENT"])
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            (base / "alias").symlink_to(base / "state")
            with self.assertRaises(ValueError):
                guard["check"]([str(base / "alias")], [str(base / "state/db")])


if __name__ == "__main__":
    unittest.main()
