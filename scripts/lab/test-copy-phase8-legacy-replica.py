#!/usr/bin/python3
"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

_spec = importlib.util.spec_from_file_location(
    "copy_legacy", Path(__file__).with_name("copy-phase8-legacy-replica.py"))
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)
L = C.L

SHIP = "00000000-0000-0000-0000-000000000001"
PILOT = "00000000-0000-0000-0000-000000000002"
MEMBER = "00000000-0000-0000-0000-000000000003"
SECRET_REF = "00000000-0000-0000-0000-000000000004"
SERVER = "00000000-0000-0000-0000-000000000005"


def row(*fields, version=2):
    return {"version": version, "values": [
        {"Text": v} if isinstance(v, str) else {"Integer": v} for v in fields]}


def out(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("wb") as f:
        f.write(data)
    path.chmod(0o600)


def packed(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class CopiedSource(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        self.temp = tempfile.TemporaryDirectory(prefix="zh-copied-source-synthetic-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.origin = self.root / "never-created-origin"
        self.capture = self.root / "frozen"
        self.source = self.capture / C.CAPTURE_SUBDIR
        self.source.mkdir(parents=True, mode=0o700)
        self.dest = self.root / "replica"
        self.signer = self.root / "synthetic-signer"
        self.command("genpkey", "-algorithm", "ED25519", "-out", str(self.signer))
        self.public = self.command("pkey", "-in", str(self.signer), "-pubout")
        der = self.command("pkey", "-in", str(self.signer), "-pubout", "-outform", "DER")
        self.key_pin = hashlib.sha256(der[12:]).hexdigest()
        self.now = 1700000000000
        mounts = {}
        for i, (lane, name) in enumerate(L.LANES.items(), 1):
            base = L.lane_dir(lane)
            identity = {"building": [i] * 16, "flat": [10+i] * 16,
                        "principal": [20+i] * 16, "epoch": 1, "policy_epoch": 1}
            mounts[lane] = {"connection": str(self.origin / base / "connection"),
                            "route": {"identity": identity}}
            out(self.source / base / "connection", packed(dict(
                identity, data_dir=str(self.origin / base), format="ZH-LOCAL-SSDB-1",
                profile="vault" if lane == "vault" else "private",
                reception=[30+i] * 16, records=256, request_bytes=8192, output_bytes=8192,
                tables=[{"name": "records", "id": 1, "columns": 2, "revision": 1},
                        {"name": name, "id": 2, "columns": 6, "revision": 1}])))
            out(self.source / base / "tables/records.json", packed({"rows": {}}))
            rows = {}
            if lane == "ship":
                rows = {
                    "1": row("@authority-fence-v1", SHIP, "12", "FENCE", "ACTIVE", 3),
                    "2": row(MEMBER, SHIP, PILOT, "CREW:AI", "REVOKED", 4),
                    "3": row("@resource/" + SERVER, "@resource/" + SHIP,
                             '{"record":{"resource_type":{"id":"server"}}}', "RESOURCE_V1", "ACTIVE", 1),
                    "4": row("@ticket/a", "@ticket/" + SHIP, "synthetic-ticket", "TICKET_V1", "REVOKED", 5),
                    "5": row("@connector/a", "@connector/" + SHIP,
                             '{"secret_ref_id":"' + SECRET_REF + '"}', "CONNECTOR_V1", "ACTIVE", 1),
                    "6": row("@event/a", "@event/" + SHIP, "synthetic-private-audit", "SHIP_EVENT_V1", "SEQ:1", 1),
                    "7": row("@grant/a", "@grant/" + SHIP, "synthetic-grant", "GRANT_V1", "REVOKED", 4),
                }
            if lane == "admin":
                rows = {
                    "2": row("@ship-directory/" + SHIP, SHIP, "SHIP_DIRECTORY", "synthetic-ship", "V1", 2),
                    "3": row("@pilot-ship/" + SHIP + "/" + PILOT, SHIP, "PILOT_SHIP_MEMBERSHIP", "synthetic-pilot", "V1", 2),
                    "4": row("@audit/a", SHIP, "AUDIT_RECORD", "synthetic-admin-audit", "V1", 1),
                }
            if lane == "vault":
                rows = {"1": row("@vault-fence-v1", SHIP, "FENCE", "2", "V1", 1, version=1)}
            out(self.source / base / "tables" / (name + ".json"), packed({"rows": rows}))
        ids = {"ship": SHIP, "master": PILOT, "resource": SERVER, "connector": MEMBER,
               "platform": "synthetic-platform", "generation": 4}
        out(self.source / "ids.json", packed(ids))
        out(self.source / "host-identity", bytes(range(32)))
        out(self.source / "vault.key", bytes([77] * 32))
        bridge = dict(mounts["ship"], observation_master=PILOT, commercial=mounts["commercial"],
                      radio=mounts["radio"], vault=dict(mounts["vault"],
                                                       key_path=str(self.origin / "vault.key")))
        out(self.source / "bridge.json", packed(bridge))
        out(self.source / "admin.json", packed({"authority": mounts["admin"], "sources": [mounts["commercial"]]}))
        self.manifest, _ = L.prepare_unsigned_manifest(self.source, str(self.origin), 4, now_ms=self.now)
        out(self.root / "manifest", self.manifest)
        self.sign = self.command("pkeyutl", "-sign", "-inkey", str(self.signer), "-rawin", "-in", str(self.root / "manifest"))

    @staticmethod
    def command(*args):
        return subprocess.check_output(["/usr/bin/openssl", *args], stderr=subprocess.DEVNULL)

    def run_copy(self, sign=None, origin=None):
        return C.extract(self.capture, self.dest, self.manifest, self.sign if sign is None else sign,
                         self.public, self.key_pin, expected_origin=self.origin if origin is None else origin,
                         now_ms=self.now)

    def test_signed_exact_capture_and_six_category_digest_counts(self):
        before = {name: (self.source / name).read_bytes() for name in L.required_files()}
        evidence = self.run_copy()
        self.assertEqual(evidence["exact_members"], 20)
        self.assertEqual({k: v["record_count"] for k, v in evidence["categories"].items()},
                         {"ships": 2, "pilots": 2, "servers": 1, "enrollment_state": 2,
                          "vault_bindings": 1, "audit_history": 2})
        self.assertTrue(evidence["vault_fence_only"])
        self.assertFalse(evidence["active_vault_credential_qualified"])
        self.assertFalse(evidence["destination_native_measured"])
        self.assertFalse(evidence["activation_authorized"])
        self.assertNotIn("synthetic-private-audit", str(evidence))
        self.assertNotIn(SECRET_REF, str(evidence))
        self.assertEqual(before, {name: (self.dest / name).read_bytes() for name in L.required_files()})
        self.assertEqual(before, {name: (self.source / name).read_bytes() for name in L.required_files()})
        self.assertFalse(self.origin.exists())
        with self.assertRaises(FileExistsError):
            self.run_copy()

    def test_wrong_signature_or_origin_refused_before_copy(self):
        with self.assertRaises((ValueError, subprocess.SubprocessError)):
            self.run_copy(sign=bytes(64))
        self.assertFalse(self.dest.exists())
        with self.assertRaises(ValueError):
            self.run_copy(origin=self.root / "wrong-origin")
        self.assertFalse(self.dest.exists())

    def test_source_change_after_manifest_refused(self):
        path = self.source / L.lane_dir("ship") / "tables/ship-memberships.json"
        data = path.read_bytes().replace(b"REVOKED", b"ACTIVE", 1)
        out(path, data)
        with self.assertRaises(ValueError):
            self.run_copy()
        self.assertFalse(self.dest.exists())

    def test_category_digest_preserves_rank_tenant_revocation_and_binding_identity(self):
        original = L.verify_replica(self.source, self.manifest, self.sign, self.public,
                                    self.key_pin, now_ms=self.now)
        base = C.category_evidence(original)["categories"]
        table = next(t for t in original["lanes"]["ship"]["tables"] if t["name"] == "ship-memberships")
        rows = {r["id"]: r for r in table["rows"]}
        rows[2]["values"][3]["Text"] = "CREW:HUMAN"
        modified = C.category_evidence(original)["categories"]
        self.assertNotEqual(base["pilots"]["sha256"], modified["pilots"]["sha256"])
        rows[2]["values"][1]["Text"] = SERVER
        self.assertNotEqual(modified["pilots"]["sha256"], C.category_evidence(original)["categories"]["pilots"]["sha256"])
        rows[7]["values"][4]["Text"] = "ACTIVE"
        self.assertNotEqual(base["enrollment_state"]["sha256"], C.category_evidence(original)["categories"]["enrollment_state"]["sha256"])
        rows[5]["values"][2]["Text"] = '{"secret_ref_id":null}'
        self.assertEqual(C.category_evidence(original)["categories"]["vault_bindings"]["record_count"], 0)

    def test_vault_credentials_never_silently_dropped(self):
        path = self.source / L.lane_dir("vault") / "tables/vault-v1.json"
        data = json.loads(path.read_bytes())
        data["rows"]["2"] = row("secret-fixture", SHIP, "SECRET_V1", "never-export", "V1", 1)
        out(path, packed(data))
        with self.assertRaises(ValueError):
            L.prepare_unsigned_manifest(self.source, str(self.origin), 4, now_ms=self.now)
        self.assertFalse(self.dest.exists())

    def test_extra_table_or_source_symlink_refused(self):
        extra = self.source / L.lane_dir("ship") / "tables/unknown.json"
        out(extra, packed({"rows": {}}))
        with self.assertRaises(ValueError):
            self.run_copy()
        self.assertFalse(self.dest.exists())
        extra.unlink()
        path = self.source / "ids.json"
        moved = self.root / "synthetic-ids"
        path.rename(moved)
        path.symlink_to(moved)
        with self.assertRaises((OSError, ValueError)):
            self.run_copy()
        self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main()
