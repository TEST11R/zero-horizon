"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_integrated_source import check_source


class IntegratedSource(unittest.TestCase):
    def test_source_drift(self):
        surface = json.loads((ROOT / "docs/reference/public-surface.json").read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for source in [ROOT / "Cargo.toml", ROOT / "Cargo.lock", *ROOT.glob("crates/*/Cargo.toml"),
                           *ROOT.glob("crates/libssdb/src/*.rs")]:
                dest = root / source.relative_to(ROOT)
                dest.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(source, dest)
            check_source(root, surface)
            for filename, before, after in [
                ("Cargo.toml", 'path = "crates/libssdb"', 'path = "crates/other"'),
                ("Cargo.lock", 'name = "libssdb"', 'name = "libssdb"\nsource = "git+other"'),
                ("crates/arcum-zh-host/Cargo.toml", "../libssdb", "../other"),
                ("crates/libssdb/src/client.rs", "", "// changed\n"),
            ]:
                path = root / filename
                old = path.read_text()
                path.write_text(old.replace(before, after, 1))
                with self.assertRaises(SystemExit):
                    check_source(root, surface)
                path.write_text(old)
            (root / "crates/libssdb/build.rs").write_text("fn main() {}")
            with self.assertRaises(SystemExit):
                check_source(root, surface)
