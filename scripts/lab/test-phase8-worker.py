#!/usr/bin/python3 -I
"""ERA disposable worker pairing only. Does not authorize installation.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

WRAPPER = "48a03bc39f46f543ee0efb84ef7389972b2b8bcd89455d3a46a49f833aa6373e"
WORKER = "1dc0936b1cf43152a4723b0dc0f716e1521e30a071505262ce42f0c64a1c41be"


def require(ok):
    if not ok:
        raise ValueError("worker pairing refused")


def pinned(path, expected):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 32 << 20)
        data = f.read(st.st_size + 1)
        require(len(data) == st.st_size and hashlib.sha256(data).hexdigest() == expected)
        return data


def run(wrapper, root, name, op, success):
    task = root / name
    task.mkdir()
    (task / "input").write_text(json.dumps({"zh_op": op, "workspace": str(root / "workspace")}))
    result = subprocess.run([wrapper, "--terminal-op", "system.status", "--host-reap"],
                            cwd=task, env={"PATH": "/usr/bin:/bin"}, timeout=8,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    if not success:
        require(result.returncode == 1 and not (task / "ready").exists()
                and not (task / "result").exists())
        return
    require(result.returncode == 0 and (task / "ready").read_bytes() == b"ready")
    data = json.loads((task / "result").read_bytes())
    body = data["system"]
    require(data["ok"] is True and json.loads(bytes.fromhex(data["bytes_hex"])) == body)
    require(body["architecture"] == "aarch64" and body["memory_total_bytes"] > 1
            and body["cpu_total_ticks"] > 1 and body["logical_cpu_count"] > 0)


if __name__ == "__main__":
    require(len(sys.argv) == 3 and os.geteuid() != 0)
    os.umask(0o077)
    module = pinned(sys.argv[1], WRAPPER)
    helper = pinned(sys.argv[2], WORKER)
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        (root / "workspace").mkdir()
        wrapper = root / "zh-module-worker"
        wrapper.write_bytes(module)
        wrapper.chmod(0o500)
        run(wrapper, root, "missing", "system.status", False)
        sibling = root / "zh-t4-worker"
        sibling.write_bytes(helper)
        sibling.chmod(0o500)
        run(wrapper, root, "mismatch", "file.list", False)
        run(wrapper, root, "valid", "system.status", True)
    print("PASS missing sibling, mismatched operation and ARM64 status readback")
