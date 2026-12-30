"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
from copy import deepcopy
from pathlib import Path
import runpy
import tempfile
import unittest

a6 = runpy.run_path(str(Path(__file__).with_name("verify-stage-a6.py")))


class Comparison(unittest.TestCase):
    def test_comparison(self):
        report = []
        for app, names in a6["APPS"].items():
            for epoch, name in enumerate([app, "copy" + app], 1):
                report.append(dict(app=name, epoch=epoch, policy_epoch=9, identity=name,
                                   tables=[dict(name=t, id=i, count=0, sha256=a6["EMPTY"],
                                                generation=7, revision=1)
                                           for i, t in enumerate(["records", *names.split()], 1)]))
        a6["compare"](report)
        for key, value in (("count", 1), ("generation", 6), ("sha256", ""), ("revision", 2)):
            bad = deepcopy(report)
            bad[1]["tables"][0][key] = value
            with self.assertRaises(ValueError):
                a6["compare"](bad)
        for key, value in (("epoch", 1), ("identity", "zero"), ("tables", [])):
            bad = deepcopy(report)
            bad[1][key] = value
            with self.assertRaises(ValueError):
                a6["compare"](bad)

    def test_pin(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root)
            (p / "file").write_bytes(b"one")
            before = a6["pin"](p)
            (p / "file").write_bytes(b"two")
            self.assertNotEqual(before, a6["pin"](p))
            (p / "alias").symlink_to("file")
            with self.assertRaises(ValueError):
                a6["pin"](p)


if __name__ == "__main__":
    unittest.main()
