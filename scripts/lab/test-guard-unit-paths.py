"""Offline fixtures only. AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import runpy
import tempfile
import unittest
from pathlib import Path

guard = runpy.run_path(str(Path(__file__).with_name("guard-unit-paths.py")))


class UnitPaths(unittest.TestCase):
    def test_service_paths(self):
        fields = dict.fromkeys(guard["FIELDS"], "")
        fields.update(Id="example.service", ActiveState="active", MainPID="123", SubState="running",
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

    def test_omitted_structured_fields(self):
        block = """Id=blk-availability.service
ActiveState=active
SubState=exited
MainPID=0
WorkingDirectory=
ReadWritePaths=
FragmentPath=/usr/lib/systemd/system/blk-availability.service
DropInPaths=
RootDirectory=
BindPaths=
BindReadOnlyPaths=
ReadOnlyPaths="""
        active = block.replace("exited", "running").replace("MainPID=0", "MainPID=321")
        command = "\nExecStart={ path=/build/target/bin/db ; argv[]=/build/target/bin/db ; }"
        running = active + command + "\nExecStartPre={ path=/first/bin/a ; }\nExecStartPre={ path=/second/bin/b ; }"
        refs = set(guard["references"](block)) | set(guard["references"](running))
        guard["check"](["/var/tmp/disposable/target"], refs)
        for path in ("/build/target", "/first", "/second"):
            with self.assertRaises(ValueError):
                guard["check"]([path], refs)
        for field in guard["CORE"]:
            missing = "\n".join(s for s in block.splitlines() if not s.startswith(field + "="))
            with self.subTest(field=field), self.assertRaises(ValueError):
                list(guard["references"](missing))
        for bad in (active, active + "\nExecStart=", block + "\nMainPID=1",
                    block.replace("MainPID=0", "MainPID=1"), block + "\nmalformed",
                    running + "\nEnvironmentFiles=/path\\x20withspace"):
            with self.assertRaises(ValueError):
                list(guard["references"](bad))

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
