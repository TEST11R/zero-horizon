"""AI work, NOT RELEASE, not independently reviewed by a human specialist.
File-only failure tests. No system manager, installer mutation or live target.
"""
import argparse
import os
from pathlib import Path
import runpy
import tempfile

v = runpy.run_path(str(Path(__file__).with_name("verify-phase8-lab.py")))
sha = v["digest"]


def refuse(fn):
    try:
        fn()
    except (ValueError, OSError):
        return
    raise AssertionError("accepted invalid input")


def inventory(root):
    return {p.relative_to(root): sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()}


def exercise(root):
    backup = root / "backup"
    backup.mkdir()
    names = ["bin/zero-horizon-running-executable", "bin/zero-ssdb-running-executable",
             "systemd/zero-horizon.service", "zero-horizon.online.tar"]
    manifest = b""
    for name in names:
        path = backup / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"fixture " + name.encode())
        manifest += (sha(path.read_bytes()) + "  " + name + "\n").encode()
    (backup / "SHA256SUMS").write_bytes(manifest)
    pin = sha(manifest)
    initial = inventory(backup)
    target = root / "simulated-installed"
    old = backup / names[0]
    target.write_bytes(old.read_bytes())
    config = root / "config"
    config.write_bytes(b"synthetic")
    config.chmod(0o600)
    args = argparse.Namespace(config=str(config), config_sha256=sha(config.read_bytes()))
    v["config_check"](args)
    config.chmod(0o644)
    refuse(lambda: v["config_check"](args))
    config.chmod(0o600)
    config.write_bytes(b"changed")
    refuse(lambda: v["config_check"](args))
    before = inventory(root)
    refuse(lambda: v["rollback_inventory"](backup, "0" * 64))
    refuse(lambda: v["candidate_check"](root))
    assert inventory(root) == before
    assert v["rollback_inventory"](backup, pin) == len(names)
    # A fake target and fake payload only. Never use these actions on the host.
    payload = b"fixture replacement"
    expected = sha(payload)
    for fault in ("bad-hash", "interrupt", "post-replace"):
        try:
            v["rollback_inventory"](backup, pin)
            candidate = payload if fault != "bad-hash" else b"corrupt"
            v["require"](sha(candidate) == expected)
            with tempfile.TemporaryDirectory(dir=root) as scratch:
                prepared = Path(scratch) / "prepared"
                prepared.write_bytes(candidate)
                if fault == "interrupt":
                    raise InterruptedError
                os.replace(prepared, target)
                assert target.read_bytes() == payload
                raise RuntimeError("synthetic post-replacement failure")
        except ValueError:
            assert fault == "bad-hash"
        except InterruptedError:
            assert fault == "interrupt"
        except RuntimeError:
            assert fault == "post-replace"
            v["rollback_inventory"](backup, pin)
            restored = root / "rollback"
            restored.write_bytes(old.read_bytes())
            os.replace(restored, target)
        assert inventory(root) == before and inventory(backup) == initial
    other = root / "corrupt"
    other.mkdir()
    for name in names + ["SHA256SUMS"]:
        path = other / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes((backup / name).read_bytes())
    (other / names[-1]).write_bytes(b"truncated")
    refuse(lambda: v["rollback_inventory"](other, pin))
    (other / names[-1]).unlink()
    (other / names[-1]).symlink_to(backup / names[-1])
    refuse(lambda: v["rollback_inventory"](other, pin))
    assert inventory(backup) == initial


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(temp))
    print("PASS rejection, interruption, post-replacement rollback, backup integrity")
