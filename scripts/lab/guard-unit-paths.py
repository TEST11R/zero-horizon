"""Read-only ERA build/cleanup preflight. Never performs deletion.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

PERMANENT = (
    "/data/gpt-zero", "/data/zero-app", "/www", "/data/v3/aapanel",
    "/home/ubuntu/zeromium-owner-keys", "/data/zeromium-build/live-apps-grok",
    "/data/zeromium-build/evidence", "/data/zeromium-build/checkpoints",
    "/data/zeromium-build/backups",
    "/var/lib/zero-ssdb", "/var/lib/zero-horizon", "/var/backups",
    "/etc/systemd/system", "/data/zeromium-build/candidates",
    "/var/lib/zeromium-lab/checkpoints", "/data/zeromium/ssdb-grid-91f94d0a",
    "/data/zeromium/zero-app/target/production-state",
)
FIELDS = ("Id", "ActiveState", "ExecStart", "WorkingDirectory", "ReadWritePaths",
          "FragmentPath", "DropInPaths", "RootDirectory", "EnvironmentFiles",
          "BindPaths", "BindReadOnlyPaths", "ReadOnlyPaths", "ExecStartPre",
          "ExecStartPost", "ExecStop", "ExecStopPost", "ExecReload", "MainPID", "SubState")
# systemctl show --all can omit empty structured arrays and print several
# entries for nonempty ones. Never collapse repeated commands into a dict.
STRUCTURED = {"EnvironmentFiles", "ExecStart", "ExecStartPre", "ExecStartPost",
              "ExecStop", "ExecStopPost", "ExecReload"}
CORE = set(FIELDS) - STRUCTURED


# Only this exact ERA reload uses "/" as the D-Bus object argument.
DBUS_RELOAD = (
    "{ path=/usr/bin/dbus-send ; argv[]=/usr/bin/dbus-send --print-reply --system "
    "--type=method_call --dest=org.freedesktop.DBus / org.freedesktop.DBus.ReloadConfig ; "
    "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
)


# End at the argv delimiter. Execution timestamps and PID vary per start.
DOCKER_START = (
    "{ path=/usr/bin/dockerd ; argv[]=/usr/bin/dockerd -H fd:// "
    "--containerd=/run/containerd/containerd.sock ; ignore_errors="
)


CLOUD_CORE = "/opt/sentinelx-cloud-core/.venv/bin/sentinelx-cloud-core"
CLOUD_ORIGIN = "https://mcp.sentinelx.app"


def systemctl(*args):
    return subprocess.run(["/usr/bin/systemctl", "--system", "--no-pager", *args],
                          capture_output=True, text=True, check=True, timeout=20).stdout


def running():
    units = json.loads(systemctl("list-units", "--type=service", "--state=active,activating,reloading,deactivating",
                                 "--output=json"))
    names = sorted(unit["unit"] for unit in units)
    if not names or len(names) != len(set(names)):
        raise ValueError
    return names


def references(block):
    props = {}
    entries = []
    for line in block.splitlines():
        key, value = line.split("=", 1)
        if key in CORE:
            if key in props:
                raise ValueError
            props[key] = value
        elif key not in STRUCTURED:
            raise ValueError
        entries.append((key, value))
    if (props.keys() != CORE or not props["Id"] or not props["SubState"]
            or props["ActiveState"] not in {"active", "activating", "reloading", "deactivating"}
            or not re.fullmatch(r"0|[1-9][0-9]*", props["MainPID"])):
        raise ValueError
    exited = (props["ActiveState"], props["SubState"], props["MainPID"]) == ("active", "exited", "0")
    if not exited and not any(k == "ExecStart" and v.strip() for k, v in entries):
        raise ValueError
    for key, value in entries:
        if key in ("Id", "ActiveState", "MainPID", "SubState"):
            continue
        if key == "WorkingDirectory" and value:
            if not value.startswith("/"):
                raise ValueError
            yield value
        if key == "ReadWritePaths" and value:
            for entry in value.split():
                if not entry.lstrip("-+").startswith("/"):
                    raise ValueError
        # Refuse ambiguous systemd escapes rather than inspect a truncated path.
        if "\\x" in value or "\\ " in value:
            raise ValueError
        if props["Id"] == "dbus.service" and key == "ExecReload" and value == DBUS_RELOAD:
            # Keep both executable references in the normal path scanner.
            value = value.replace(" / ", " ", 1)
        if (props["Id"] == "docker.service" and key == "ExecStart"
                and value.startswith(DOCKER_START) and value.endswith(" }")):
            # Socket activation only. Scan both binaries, the socket and all remaining metadata.
            value = value.replace(" fd:// ", " ", 1)
        if props["Id"] == "sentinelx-cloud-core.service" and key == "ExecStart":
            prefix = "{ path=" + CLOUD_CORE + " ; argv[]="
            if value.startswith(prefix) and value.endswith(" }"):
                argv, sep, metadata = value[len(prefix):].partition(" ; ignore_errors=")
                args = argv.split(" ")
                if (sep and args[0] == CLOUD_CORE and args.count(CLOUD_ORIGIN) == 1
                        and ";" not in argv and "{" not in argv and "}" not in argv):
                    args.remove(CLOUD_ORIGIN)
                    value = prefix + " ".join(args) + sep + metadata
        for match in re.finditer(r"""(?:^|[\s=:"'@+!-])(/[^\s;}"':,]*)""", value):
            yield match.group(1)


def protected():
    names = running()
    paths = set(PERMANENT)
    for start in range(0, len(names), 32):
        group = names[start:start + 32]
        raw = systemctl("show", "--all", "--property=" + ",".join(FIELDS), "--", *group)
        blocks = raw.strip().split("\n\n")
        if len(blocks) != len(group):
            raise ValueError
        for name, block in zip(group, blocks):
            if "Id=" + name not in block.splitlines():
                raise ValueError
            paths.update(references(block))
    if running() != names:
        raise ValueError
    return paths


def check(targets, paths):
    if not targets or not paths:
        raise ValueError
    def forms(path):
        p = Path(path)
        if not p.is_absolute() or ".." in p.parts or path.startswith("//"):
            raise ValueError
        return {p, p.resolve()}
    refs = {ref for path in paths for ref in forms(path)}
    for target in targets:
        if any(c.isspace() for c in target):
            raise ValueError
        for candidate in forms(target):
            if candidate == Path("/") or any(
                candidate == ref or candidate in ref.parents or ref in candidate.parents
                for ref in refs
            ):
                raise ValueError


if __name__ == "__main__":
    try:
        check(sys.argv[1:], protected())
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        sys.exit("REFUSED: protected path overlap or incomplete service inspection")
