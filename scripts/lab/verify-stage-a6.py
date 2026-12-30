"""Offline A6 only. AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import re
import selectors
import time
import shutil
import stat
import subprocess
import sys

support = runpy.run_path(str(Path(__file__).with_name("test-historical-seeded-restore.py")))
sha = support["sha"]
APPS = {"zero": "boxes allocations apps routes ai-decisions audit components amf-grants",
        "notes": "notes", "sellxbuy": "sellxbuy"}
EMPTY = hashlib.sha256(b"[]").hexdigest()


def require(ok):
    if not ok:
        raise ValueError("A6 custody or comparison failed")


def pin(root):
    # Same bytes as sorted sha256sum output relative to deployment root.
    digest = hashlib.sha256()
    total = 0
    paths = []
    for base, dirs, files in os.walk(root, onerror=lambda e: require(False)):
        for name in dirs + files:
            p = Path(base) / name
            info = p.lstat()
            require(info.st_uid == os.geteuid() and not p.is_mount())
            require(name.isascii() and name.isprintable() and chr(92) not in name)
            if stat.S_ISDIR(info.st_mode):
                continue
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            total += info.st_size
            require(total <= 256 * 1024**2 and len(paths) < 4096)
            paths.append("./" + p.relative_to(root).as_posix())
    require(paths)
    for name in sorted(paths):
        digest.update(f"{sha(root / name)}  {name}\n".encode())
    return digest.hexdigest()


def diagnostic(data):
    if re.fullmatch(
            rb"A6 (?:frozen|descriptor|session|bind|snapshot|page|current|invariant) "
            rb"(?:(?:copy)?(?:zero|notes|sellxbuy)|probe) [0-9]{1,3} "
            rb"(?:config|profile|request|clock|connect|busy|peer|rejected|protocol|exchange|panic) "
            rb"[0-9]{1,6}\n", data):
        return data.decode("ascii").strip()
    return "A6 probe failed"


def probe_read(root, probe, lifetime):
    out = bytearray()
    err = bytearray()
    deadline = time.monotonic() + 90 + 4 * 61  # four paced two-table descriptors
    try:
        with selectors.DefaultSelector() as poll, subprocess.Popen(
                [str(probe)], cwd=root, env={}, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE) as child:
            try:
                poll.register(child.stdout, selectors.EVENT_READ)
                poll.register(child.stderr, selectors.EVENT_READ)
                while poll.get_map():
                    ready = poll.select(max(0, deadline - time.monotonic()))
                    require(ready)
                    for key, _ in ready:
                        chunk = os.read(key.fd, 4096)
                        if not chunk:
                            poll.unregister(key.fileobj)
                        elif key.fileobj is child.stderr:
                            remaining = 4096 - len(err)
                            err.extend(chunk[:remaining])
                            require(len(chunk) <= remaining)
                        else:
                            require(len(out) + len(chunk) < 65536)
                            out.extend(chunk)
                require(child.wait(timeout=max(0, deadline - time.monotonic())) == 0)
            finally:
                if child.poll() is None:
                    child.kill()
        return json.loads(out)
    except Exception:
        print(diagnostic(bytes(err)), file=sys.stderr)
        fd = os.open(root / f"probe-{lifetime}.stderr",
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as private:
            private.write(err)
        raise


def compare(report):
    require(len(report) == 6)
    apps = {entry["app"]: entry for entry in report}
    require(len({entry["identity"] for entry in report}) == 6)
    for app, names in APPS.items():
        source, restored = apps[app], apps["copy" + app]
        require(source["epoch"] == 1 and restored["epoch"] == 2)
        require(source["policy_epoch"] == restored["policy_epoch"])
        for field in ("name", "id", "generation", "revision", "count", "sha256"):
            if [t[field] for t in source["tables"]] != [t[field] for t in restored["tables"]]:
                print("A6 compare", app, field, file=sys.stderr)
                raise ValueError
        require(source["tables"] == restored["tables"])
        tables = source["tables"]
        require(sorted(t["name"] for t in tables) == sorted(["records", *names.split()]))
        require(len({t["id"] for t in tables}) == len(tables))
        for t in tables:
            require(t["count"] == 0 and t["sha256"] == EMPTY)


def run(directory, expected, probe_sha):
    os.umask(0o077)
    root = support["private_root"](directory)
    require(root.parent == Path("/var/tmp") and root.name.startswith("a6-"))
    require(not root.is_mount())
    frozen = root / "frozen"
    require(not frozen.is_symlink() and not frozen.is_mount())
    require(support["private_root"](frozen) == frozen)
    require({p.name for p in root.iterdir()} == {"frozen", "ssdb", "probe"})
    engine = support["private_binary"](root / "ssdb", support["ENGINE_SHA"])
    probe = support["private_binary"](root / "probe", probe_sha)
    require(pin(frozen) == expected)
    require({p.name for p in (frozen / "apps").iterdir()} == set(APPS))
    db = root / "db"
    shutil.copytree(frozen, db, symlinks=True)
    require(pin(db) == expected == pin(frozen))
    lab = support["Rehearsal"](root, engine, probe)
    backups = {}
    for app in APPS:
        file = root / (app + ".backup")
        lab.cli("backup", "db", app, str(file))
        require(0 < file.stat().st_size <= 64 * 1024**2)
        backups[app] = sha(file)
    for app in APPS:
        lab.cli("restore", "db", app, str(root / (app + ".backup")), "slot" + app)
        lab.cli("reconnect", "db", "slot" + app, "copy" + app)
    reports = []
    try:
        for lifetime in (1, 2):
            # Do not assume restart clears the last principal’s wake window.
            if lifetime == 2:
                time.sleep(61)
            lab.start([*APPS, *("copy" + a for a in APPS)])
            report = probe_read(root, probe, lifetime)
            lab.stop()
            compare(report)
            reports.append(report)
    finally:
        lab.cleanup_on_failure()
    require(reports[0] == reports[1] and pin(frozen) == expected)
    for app, checksum in backups.items():
        require(sha(root / (app + ".backup")) == checksum)
    with (root / "verified.json").open("x") as output:
        json.dump({"deployment": expected, "backups": backups, "apps": reports[0],
                   "engine": support["ENGINE_SHA"], "probe": probe_sha}, output, sort_keys=True)
    print("A6 isolated comparison passed", sha(root / "verified.json"))


if __name__ == "__main__":
    try:
        run(*sys.argv[1:])
    except Exception as exc:
        frame = exc.__traceback__
        while (frame.tb_next and frame.tb_next.tb_frame.f_code.co_filename == __file__
               and frame.tb_next.tb_frame.f_code.co_name != "require"):
            frame = frame.tb_next
        print("A6 verifier line", frame.tb_lineno, file=sys.stderr)
        sys.exit("A6 refused. Preserve the private fixture for review.")
