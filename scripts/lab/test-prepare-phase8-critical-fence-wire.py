#!/usr/bin/python3
"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import importlib.util
import json
from pathlib import Path
import struct
import unittest


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load("copied_fixture", "test-copy-phase8-legacy-replica.py")
P = load("critical_source", "prepare-phase8-critical-fence-wire.py")


class CriticalWire(unittest.TestCase):
    def setUp(self):
        self.fixture = F.CopiedSource("test_signed_exact_capture_and_six_category_digest_counts")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def prepare(self, epoch=2, signature=None, now=None):
        f = self.fixture
        return P.prepare(f.source, f.manifest, f.sign if signature is None else signature,
                         f.public, f.key_pin, epoch, now_ms=f.now if now is None else now)

    def test_real_signed_fixture_wire_has_exact_fence_only_shape(self):
        wire, receipt = self.prepare()
        f = self.fixture
        exported = P.L.verify_replica(f.source, f.manifest, f.sign, f.public, f.key_pin, now_ms=f.now)
        origin, floor, tables, _ = P.C.source_contract(f.source, f.manifest, exported)
        self.assertEqual(wire[:8], b"SSDBLX\x01\x00")
        self.assertEqual(wire[8:24], bytes.fromhex(origin["building"]))
        self.assertEqual(wire[24:40], bytes.fromhex(origin["flat"]))
        self.assertEqual(struct.unpack(">QQQ", wire[40:64]), (origin["epoch"], 2, floor))
        self.assertEqual(wire[64:96].hex(), exported["manifest_sha256"])
        self.assertEqual(struct.unpack(">QH", wire[96:106]), (exported["expires_ms"], 2))
        pos = 106
        for expected in sorted(tables, key=lambda t: t["id"]):
            table, revision, width = struct.unpack(">QQB", wire[pos:pos+17])
            pos += 17
            self.assertEqual((table, revision, width), (expected["id"], expected["revision"], expected["columns"]))
            columns = wire[pos:pos+width]
            pos += width
            count, = struct.unpack(">H", wire[pos:pos+2])
            pos += 2
            self.assertEqual(count, expected["row_count"])
            if expected["name"] == "records":
                self.assertEqual(columns, bytes([1, 2]))
                self.assertEqual(count, 0)
            else:
                self.assertEqual(columns, bytes([0x81, 1, 1, 1, 1, 2]))
                self.assertEqual(count, 1)
                self.assertEqual(struct.unpack(">QQ", wire[pos:pos+16]), (1, 1))
                pos += 16
                fields = []
                for _ in range(5):
                    size, = struct.unpack(">I", wire[pos:pos+4])
                    pos += 4
                    fields.append(wire[pos:pos+size].decode("utf-8"))
                    pos += size
                value, = struct.unpack(">q", wire[pos:pos+8])
                pos += 8
                self.assertEqual(fields, ["@vault-fence-v1", F.SHIP, "FENCE", "2", "V1"])
                self.assertEqual(value, 1)
        self.assertEqual(pos, len(wire))
        self.assertEqual(receipt["wire_sha256"], P.L.digest(wire))
        self.assertEqual(receipt["normal_credential_rows"], 0)
        self.assertTrue(receipt["signature_required"])
        self.assertFalse(receipt["serving_authorized"])
        self.assertFalse(receipt["activation_authorized"])
        self.assertNotIn(F.SHIP, json.dumps(receipt))
        with self.assertRaises(ValueError):
            P.L.encode_wire(exported, "vault", 2)

    def test_wrong_epoch_expiry_and_signature_refused(self):
        import subprocess
        with self.assertRaises(ValueError):
            self.prepare(epoch=1)
        with self.assertRaises(ValueError):
            self.prepare(now=self.fixture.now + 900_001)
        with self.assertRaises((ValueError, subprocess.SubprocessError)):
            self.prepare(signature=bytes(64))

    def test_changed_source_refused_before_proposal(self):
        f = self.fixture
        path = f.source / P.L.lane_dir("vault") / "tables/vault-v1.json"
        data = json.loads(path.read_bytes())
        data["rows"]["1"]["version"] = 2
        F.out(path, F.packed(data))
        with self.assertRaises(ValueError):
            self.prepare()


if __name__ == "__main__":
    unittest.main()
