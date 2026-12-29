"""CPU-native stage pins; no services or external endpoints."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
SPEC = importlib.util.spec_from_file_location("stage_native_grid", HERE / "stage-native-grid.py")
STAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STAGE)


class GridClientPins(unittest.TestCase):
    def cases(self):
        app = ROOT / "apps/arcum-terminal-v4"
        amf = ROOT / "integrations/amf-upstream"
        return (
            (app / "Cargo.native.toml", app / "Cargo.native.lock", STAGE.GRID_HISTORY_CLIENT_REVISION, True),
            (amf / "Cargo.toml", amf / "Cargo.lock", STAGE.GRID_REVISION, False),
        )

    def test_exact_pins(self):
        for manifest, lock, revision, workspace in self.cases():
            with self.subTest(manifest=manifest):
                STAGE.verify_grid_client(manifest, lock, revision, workspace=workspace)

    def test_changed_lock_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "bad.lock"
            for manifest, lock, revision, workspace in self.cases():
                with self.subTest(lock=lock):
                    bad.write_text(lock.read_text().replace(revision, "0" * 40))
                    with self.assertRaises(AssertionError):
                        STAGE.verify_grid_client(manifest, bad, revision, workspace=workspace)


if __name__ == "__main__":
    unittest.main()
