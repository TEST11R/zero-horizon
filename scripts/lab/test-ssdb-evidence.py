"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def digest(value):
    return hashlib.sha256(value).hexdigest()


def main():
    script = Path(__file__).resolve().with_name("ssdb-evidence.py")
    engine, sample = map(Path, sys.argv[1:])
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        binary = root / "ssdb"
        binary.write_bytes(engine.read_bytes())
        backup = root / "native.backup"
        payload = sample.read_bytes()
        origin = digest(b"synthetic-origin")
        meta = dict(format="ssdb-native-backup-v1", engine_sha256=digest(binary.read_bytes()),
                    origin_sha256=origin, application="lab", generation=17, source_epoch=1,
                    backup_sha256=digest(payload), size=len(payload))
        raw = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode()
        evidence = root / "provenance.json"
        evidence.write_bytes(raw)

        def run(match=False, pin=digest(raw), app="lab", generation="17", epoch="1", source=origin):
            result = subprocess.run(
                [sys.executable, "-I", script, "--evidence-sha256", pin,
                 "--origin-sha256", source, "--application", app,
                 "--generation", generation, "--source-epoch", epoch],
                cwd=root, capture_output=True, timeout=10)
            assert result.returncode == 1
            assert result.stderr.startswith(b"BLOCKED:" if match else b"REFUSED:")
            assert (b"Evidence matched" in result.stdout) == match

        run()
        backup.write_bytes(payload)
        run(True)
        run(pin="0"*64)
        run(source="1"*64)
        run(app="other")
        run(generation="18")
        run(epoch="2")
        run(generation="0")
        backup.write_bytes(payload[:-1] + bytes([payload[-1] ^ 1]))
        run()
        backup.write_bytes(b"")
        run()
        backup.unlink()
        backup.symlink_to(sample.resolve())
        run()
        backup.unlink()
        backup.write_bytes(payload)
        backup.chmod(0o644)
        run()
        backup.chmod(0o600)
        evidence.write_bytes(raw + b"\n")
        run()
        evidence.write_bytes(raw)
        binary.write_bytes(b"wrong engine")
        run()
        print("14 offline cases passed. No native record or restart qualification.")


if __name__ == "__main__":
    main()
