"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import os
from pathlib import Path
import runpy
import tempfile

v = runpy.run_path(str(Path(__file__).with_name("verify-phase8-lab.py")))


def exercise(root):
    src = root / "candidate"
    sup = root / "worker"
    for dest, origin, names in (
        (src, v["CANDIDATE"], ("SHA256SUMS", "zh-module-worker")),
        (sup, v["WORKER_DIR"], ("SHA256SUMS", "ROLE.json", "zh-t4-worker")),
    ):
        dest.mkdir()
        fd = v["directory"](origin)
        try:
            for name in names:
                (dest / name).write_bytes(v["read"](fd, name, 32 << 20))
        finally:
            os.close(fd)

    def refused():
        try:
            v["worker_coverage"](src, sup)
        except (ValueError, OSError):
            return
        raise AssertionError("accepted invalid pair")

    assert "BLOCKED" in v["worker_coverage"](src, sup)
    for item in [*src.iterdir(), *sup.iterdir()]:
        data = item.read_bytes()
        item.write_bytes(data + b"x")
        refused()
        item.write_bytes(data)
    target = sup / "zh-t4-worker"
    target.rename(root / "other")
    refused()
    target.symlink_to(root / "other")
    refused()
    target.unlink()
    (root / "other").rename(target)
    (sup / "unexpected").touch()
    refused()
    (sup / "unexpected").unlink()
    (sup / v["SIG"]).write_bytes(bytes(64))
    assert "BLOCKED" in v["worker_coverage"](src, sup)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
    print("PASS pinned pair, eight refusals and no authority from a signature filename")
