#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import copy
import hashlib
import importlib.util
import json
import subprocess
import time
import unittest
from pathlib import Path


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


P = module("account_copy", "prepare-phase8-account-copy.py")
B = module("legacy_fixture", "test-phase8-legacy-replica.py")
R = module("run_account_copy", "run-phase8-account-copy.py")
L = P.L
SHIP = "00000000-0000-0000-0000-000000000001"
MASTER = "00000000-0000-0000-0000-000000000002"
MEMBER = "00000000-0000-0000-0000-000000000003"
PLATFORM = "00000000-0000-0000-0000-000000000004"
CREW = "00000000-0000-0000-0000-000000000005"
CREW_MEMBER = "00000000-0000-0000-0000-000000000006"
RESOURCE = "00000000-0000-0000-0000-000000000007"
CONNECTOR = "00000000-0000-0000-0000-000000000008"


def row(*fields, version=1):
    return {"version": version, "values": [
        {"Integer": v} if type(v) is int else {"Text": v} for v in fields]}


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class AccountProjection(unittest.TestCase):
    def setUp(self):
        self.base = B.ReplicaTest(methodName="test_complete_exact_legacy_export")
        self.base.setUp()
        self.addCleanup(self.base.tearDown)
        self.replica = self.base.replica
        b = self.base
        self.ids = {"ship": SHIP, "master": MASTER, "membership": MEMBER, "platform": PLATFORM,
                    "resource": RESOURCE, "connector": CONNECTOR, "generation": 4}
        b.put("ids.json", self.ids)
        bridge = json.loads((self.replica / "bridge.json").read_bytes())
        bridge["observation_master"] = MASTER
        b.put("bridge.json", bridge)
        bootstrap = {"ship": SHIP, "master": MASTER, "membership": MEMBER,
                     "visibility_grant": CONNECTOR, "reason": RESOURCE, "created_at": 100}
        resource = {"record": {"id": RESOURCE, "ship_id": SHIP, "resource_type": {"id": "server", "version": 1},
                                "name": "Synthetic", "revision": 3}, "origin": "BroughtIn", "active": True}
        self.ship_rows = {
            "1": row("@authority-fence-v1", SHIP, "9", "FENCE", "ACTIVE", 2, version=3),
            "2": row(MEMBER, SHIP, MASTER, "MASTER", "ACTIVE", 7, version=8),
            "3": row(CREW_MEMBER, SHIP, CREW, "CREW:AI", "REVOKED", 4, version=5),
            "4": row("@bootstrap", SHIP, packed(bootstrap), "BOOTSTRAP_V1", "COMMITTED", 1),
            "5": row("@resource/" + RESOURCE, "@resource/" + SHIP, packed(resource), "RESOURCE_V1", "ACTIVE", 3),
            "6": row("@grant/x", "@grant/" + SHIP, "synthetic-grant", "GRANT_V1", "REVOKED", 4),
            "7": row("@event/x", "@event/" + SHIP, "synthetic-event", "SHIP_EVENT_V1", "SEQ:1", 5),
        }
        self.ship_path = "db-ship/apps/ship/tables/ship-memberships.json"
        b.put(self.ship_path, {"rows": self.ship_rows})
        directory = {"ship": SHIP, "active": True, "provider": False, "revision": 2, "verified_at": 200}
        master_meta = {"pilot_id": MASTER, "pilot_kind": "Human", "ship_id": SHIP,
                       "rank": "Master", "active": True, "revision": 1, "verified_at": 200}
        crew_meta = {"pilot_id": CREW, "pilot_kind": "AiAgent", "ship_id": SHIP,
                     "rank": "Crew", "active": False, "revision": 2, "verified_at": 210}
        b.put("db-admin/apps/admin/tables/commercial-v1.json", {"rows": {
            "2": row("@ship-directory/" + SHIP, PLATFORM, "SHIP_DIRECTORY", packed(directory), "V1", 2),
            "3": row("@pilot-ship/" + SHIP + "/" + MASTER, PLATFORM, "PILOT_SHIP_MEMBERSHIP", packed(master_meta), "V1", 1),
            "4": row("@pilot-ship/" + SHIP + "/" + CREW, PLATFORM, "PILOT_SHIP_MEMBERSHIP", packed(crew_meta), "V1", 2)}})
        self.entitlement = {"ship_id": SHIP, "plan_tier": "standard10_g",
                            "cloud_storage_quota_bytes": 10 << 30, "cloud_storage_used_bytes": 6 << 30,
                            "inventory_limit": 10, "inventory_used": 3, "executor_mode_allowed": "local_direct",
                            "connector_request_limit_monthly": 1005, "ai_token_limit_monthly": 1000005, "updated_at": 250}
        b.put("db-commercial/apps/commercial/tables/commercial-v1.json", {"rows": {
            "2": row("@entitlements/" + SHIP, SHIP, "ENTITLEMENTS", packed(self.entitlement), "V1", 5, version=6)}})
        b.put("db-vault/apps/vault/tables/vault-v1.json", {"rows": {
            "1": row("@vault-fence-v1", SHIP, "FENCE", "2", "V1", 1)}})
        self.raw, self.sig = b.signed()
        self.destination = b.root / "seeded-destination"
        self.destination.mkdir(mode=0o700)
        self.connection = self.destination / "connection"
        descriptor = b"synthetic-independent-descriptor"
        self.connection.write_bytes(descriptor)
        self.connection.chmod(0o600)
        self.witness = {"format": "zh-t4-account-placement-witness-v1",
                        "destination_root": str(self.destination), "destination_connection": str(self.connection),
                        "connection_sha256": hashlib.sha256(descriptor).hexdigest(),
                        "destination": {"scope": {"tenant": PLATFORM, "purpose": "ZeroAppAccounts", "policy_revision": 1},
                                        "visibility": "Private", "protection": "Protected",
                                        "identity": {"building": [9]*16, "flat": [8]*16, "principal": [7]*16,
                                                     "epoch": 2, "policy_epoch": 1}},
                        "seed_version": 1, "seed_next": 7, "seed_created_at": 120,
                        "exclusive_seeded_placement": True, "source_manifest_sha256": L.digest(self.raw)}

    def prepare(self, witness=None, sig=None):
        return P.prepare(self.replica, self.raw, self.sig if sig is None else sig,
                         self.base.pub, self.base.pin, self.witness if witness is None else witness,
                         now_ms=self.base.now)

    def test_signed_exact_source_projection_and_unchanged_original_rows(self):
        before = {name: (self.replica / name).read_bytes() for name in L.required_files()}
        plan = json.loads(self.prepare())
        self.assertEqual(plan, json.loads(self.prepare()))
        self.assertEqual(plan["source_manifest_sha256"], list(bytes.fromhex(L.digest(self.raw))))
        self.assertEqual({a["account_id"] for a in plan["accounts"]}, {MASTER, CREW})
        accounts = {a["account_id"]: a for a in plan["accounts"]}
        self.assertEqual(accounts[MASTER]["membership_level"], "lvl2")
        self.assertEqual(accounts[CREW]["membership_level"], "lvl1")
        self.assertTrue(all(a["credential"] == "legacy_operator_only_v1" for a in plan["accounts"]))
        members = {m["id"]: m for m in plan["members"]}
        self.assertEqual(members[MEMBER]["revision"], 7)
        self.assertFalse(members[CREW_MEMBER]["active"])
        self.assertEqual(members[CREW_MEMBER]["pilot_kind"], "AiAgent")
        ship, ent = plan["ships"][0]
        self.assertEqual(ship["ship_id"], SHIP)
        self.assertEqual(ship["owner_account_id"], MASTER)
        self.assertEqual(ship["owned_server_count"], 1)
        self.assertEqual(ent, self.entitlement)
        self.assertEqual(before, {name: (self.replica / name).read_bytes() for name in L.required_files()})
        self.assertFalse(Path(self.base.origin).exists())

    def test_wrong_signature_witness_or_descriptor_refused(self):
        with self.assertRaises((ValueError, subprocess.SubprocessError)):
            self.prepare(sig=bytes(64))
        for k, value in [("seed_next", 8), ("exclusive_seeded_placement", False),
                         ("source_manifest_sha256", "f"*64)]:
            changed = dict(self.witness, **{k: value})
            with self.assertRaises(ValueError):
                self.prepare(witness=changed)
        self.connection.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.prepare()

    def test_source_changed_or_expired_refused(self):
        self.base.put(self.ship_path, {"rows": dict(self.ship_rows, **{
            "2": row(MEMBER, SHIP, MASTER, "CREW", "ACTIVE", 7)})})
        with self.assertRaises(ValueError):
            self.prepare()
        with self.assertRaises(ValueError):
            P.prepare(self.replica, self.raw, self.sig, self.base.pub, self.base.pin, self.witness,
                      now_ms=self.base.now + 100000)

    def test_executor_requires_current_doubly_signed_plan_and_pinned_binary(self):
        self.base.now = int(time.time() * 1000)
        self.raw, self.sig = self.base.signed()
        self.witness["source_manifest_sha256"] = L.digest(self.raw)
        prepared = self.prepare()
        run_root = self.base.root / "never-launched-executor"
        dummy = self.base.root / "unapproved-binary"
        dummy.write_bytes(b"not executable")
        with self.assertRaises((ValueError, subprocess.SubprocessError)):
            R.execute(self.replica, self.raw, self.sig, prepared, bytes(64),
                      self.base.pub, self.base.pin, self.witness,
                      dummy, "f"*64, run_root, "apply")
        self.assertFalse(run_root.exists())
        raw_path = self.base.root / "synthetic-plan"
        raw_path.write_bytes(prepared)
        plan_sig = subprocess.check_output(["/usr/bin/openssl", "pkeyutl", "-sign", "-inkey",
                                           str(self.base.key), "-rawin", "-in", str(raw_path)],
                                          stderr=subprocess.DEVNULL)
        with self.assertRaises(ValueError):
            R.execute(self.replica, self.raw, self.sig, prepared, plan_sig,
                      self.base.pub, self.base.pin, self.witness,
                      dummy, "f"*64, run_root, "apply")
        self.assertFalse(run_root.exists())
        self.assertEqual(self.connection.read_bytes(), b"synthetic-independent-descriptor")

    def test_over_bound_copy_refused_without_truncation(self):
        exported = L.verify_replica(self.replica, self.raw, self.sig, self.base.pub,
                                    self.base.pin, now_ms=self.base.now)
        ship = next(t for t in exported["lanes"]["ship"]["tables"] if t["name"] == "ship-memberships")
        admin = next(t for t in exported["lanes"]["admin"]["tables"] if t["name"] == "commercial-v1")
        for i in range(10, 16):
            user = f"00000000-0000-0000-0000-{i:012d}"
            member = f"00000000-0000-0000-0000-{i+100:012d}"
            ship["rows"].append(dict(id=i, **row(member, SHIP, user, "CREW", "ACTIVE", 1)))
            meta = {"pilot_id": user, "pilot_kind": "Human", "ship_id": SHIP,
                    "rank": "Crew", "active": True, "revision": 1, "verified_at": 220}
            admin["rows"].append(dict(id=i, **row("@pilot-ship/" + SHIP + "/" + user,
                PLATFORM, "PILOT_SHIP_MEMBERSHIP", packed(meta), "V1", 1)))
        with self.assertRaises(ValueError):
            P.projection(exported, self.ids)
        # No source rows were deleted or silently dropped.
        self.assertEqual(len(ship["rows"]), len(self.ship_rows)+6)

    def test_duplicate_master_and_unproven_crew_refused(self):
        exported = L.verify_replica(self.replica, self.raw, self.sig, self.base.pub, self.base.pin, now_ms=self.base.now)
        ship_table = next(t for t in exported["lanes"]["ship"]["tables"] if t["name"] == "ship-memberships")
        invalid = copy.deepcopy(exported)
        table = next(t for t in invalid["lanes"]["ship"]["tables"] if t["name"] == "ship-memberships")
        original = next(row for row in table["rows"] if row["id"] == 3)
        original["values"][3]["Text"] = "MASTER:AI"
        original["values"][4]["Text"] = "ACTIVE"
        with self.assertRaises(ValueError):
            P.projection(invalid, self.ids)
        admin = next(t for t in exported["lanes"]["admin"]["tables"] if t["name"] == "commercial-v1")
        admin["rows"] = [row for row in admin["rows"] if row["id"] != 4]
        with self.assertRaises(ValueError):
            P.projection(exported, self.ids)
        self.assertTrue(ship_table["rows"])


if __name__ == "__main__":
    unittest.main()
