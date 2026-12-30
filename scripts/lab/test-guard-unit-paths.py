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

    def test_dbus_reload_object_path(self):
        reload_field = (
            "{ path=/usr/bin/dbus-send ; argv[]=/usr/bin/dbus-send --print-reply --system "
            "--type=method_call --dest=org.freedesktop.DBus / org.freedesktop.DBus.ReloadConfig ; "
            "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
        )
        fields = dict.fromkeys(guard["CORE"], "")
        fields.update(Id="dbus.service", ActiveState="active", SubState="running", MainPID="123",
                      ExecStart="{ path=/usr/bin/dbus-daemon ; argv[]=/usr/bin/dbus-daemon ; }",
                      ExecReload=reload_field)
        block = "\n".join(f"{k}={v}" for k, v in fields.items())
        refs = list(guard["references"](block))
        self.assertNotIn("/", refs)
        self.assertIn("/usr/bin/dbus-send", refs)
        guard["check"](["/var/tmp/disposable/target"], refs)
        with self.assertRaises(ValueError):
            guard["check"](["/usr/bin/dbus-send"], refs)
        for old, new in (("dbus.service", "other.service"), ("ExecReload=", "ExecStop="),
                         ("path=/usr/bin/dbus-send", "path=/other"),
                         ("argv[]=/usr/bin/dbus-send", "argv[]=/other"),
                         ("--system", "--session"), ("ReloadConfig", "OtherMethod"),
                         ("--print-reply", "--print-reply --extra"),
                         ("WorkingDirectory=", "WorkingDirectory=/"),
                         ("ReadWritePaths=", "ReadWritePaths=/")):
            with self.subTest(change=new), self.assertRaises(ValueError):
                guard["check"](["/var/tmp/disposable/target"],
                               list(guard["references"](block.replace(old, new, 1))))

    def test_docker_socket_activation(self):
        start = ("{ path=/usr/bin/dockerd ; argv[]=/usr/bin/dockerd -H fd:// "
                 "--containerd=/run/containerd/containerd.sock ; ignore_errors=no ; "
                 "start_time=[n/a] ; stop_time=[n/a] ; pid=321 ; code=(null) ; status=0/0 }")
        fields = dict.fromkeys(guard["CORE"], "")
        fields.update(Id="docker.service", ActiveState="active", SubState="running",
                      MainPID="321", ExecStart=start)
        block = "\n".join(f"{k}={v}" for k, v in fields.items())
        refs = list(guard["references"](block))
        safe = ["/var/tmp/disposable/target"]
        guard["check"](safe, refs)
        for path in ("/usr/bin/dockerd", "/run/containerd/containerd.sock"):
            self.assertIn(path, refs)
            with self.assertRaises(ValueError):
                guard["check"]([path], refs)
        for old, new in (("docker.service", "other.service"),
                         ("ExecStart=", "ExecStart={ path=/other ; }\nExecReload="),
                         ("path=/usr/bin/dockerd", "path=/other"),
                         ("argv[]=/usr/bin/dockerd", "argv[]=/other"),
                         ("-H fd://", "-H tcp://"), ("fd://", "//"),
                         ("fd://", "fd:// --extra"), ("containerd.sock", "other.sock"),
                         ("ReadWritePaths=", "ReadWritePaths=//"),
                         ("ReadWritePaths=", "ReadWritePaths=/")):
            with self.subTest(change=new), self.assertRaises(ValueError):
                guard["check"](safe, list(guard["references"](block.replace(old, new, 1))))

    def test_cloud_core_standalone_origin(self):
        exe = "/opt/sentinelx-cloud-core/.venv/bin/sentinelx-cloud-core"
        origin = "https://mcp.sentinelx.app"
        fields = dict.fromkeys(guard["CORE"], "")
        fields.update(Id="sentinelx-cloud-core.service", ActiveState="active",
                      SubState="running", MainPID="123",
                      ExecStart=("{ path=" + exe + " ; argv[]=" + exe + " /before " +
                                 origin + " --file=/after ; ignore_errors=no ; pid=123 }"))
        block = "\n".join(f"{k}={v}" for k, v in fields.items())
        refs = list(guard["references"](block))
        safe = ["/var/tmp/disposable/target"]
        guard["check"](safe, refs)
        for path in (exe, "/before", "/after"):
            self.assertIn(path, refs)
        for old, new in (("sentinelx-cloud-core.service", "other.service"),
                         ("ExecStart=", "ExecStart={ path=/other ; }\nExecReload="),
                         ("path=" + exe, "path=/other"), ("argv[]=" + exe, "argv[]=/other"),
                         (origin, origin + "/"), (origin, origin + "?a=1"),
                         (origin, origin + ".invalid"), (origin, "--origin=" + origin),
                         (origin, origin + " " + origin), (origin, "//mcp.sentinelx.app"),
                         (origin, origin + " //other")):
            with self.subTest(change=new), self.assertRaises(ValueError):
                guard["check"](safe, list(guard["references"](block.replace(old, new, 1))))

    def test_owner_exclusions(self):
        # Lexical fixture only. Do not resolve or inspect installed paths.
        from unittest.mock import patch
        paths = (
            "/data/gpt-zero", "/data/zero-app", "/www", "/data/v3/aapanel",
            "/home/ubuntu/zeromium-owner-keys", "/data/zeromium-build/live-apps-grok",
            "/data/zeromium-build/evidence", "/data/zeromium-build/checkpoints",
            "/data/zeromium-build/backups",
            "/data/zeromium-build/candidates", "/var/lib/zeromium-lab/checkpoints",
            "/var/backups",
        )
        with patch.object(Path, "resolve", lambda p: p):
            for path in paths:
                self.assertIn(path, guard["PERMANENT"])
                for target in (path, str(Path(path).parent), path + "/nested/target"):
                    with self.subTest(target=target), self.assertRaises(ValueError):
                        guard["check"]([target], guard["PERMANENT"])
            guard["check"](["/data/zeromium-build/disposable/target"], guard["PERMANENT"])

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
