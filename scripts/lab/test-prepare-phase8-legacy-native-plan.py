#!/usr/bin/python3
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.
Synthetic signed source and externally pinned readback fixture only. Actual
native probe is tested separately against a disposable canonical engine.
"""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(relative))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
fixture = load("stage_fixture", "test-stage-phase8-legacy-native-config.py")
proposal = load("proposal", "prepare-phase8-legacy-native-plan.py")
L = proposal.L

class Proposal(unittest.TestCase):
    def setUp(self):
        self.f = fixture.Migration("test_signed_stage_preserves_all_fields_and_no_signer")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.plan = self.f.plan
        self.mounts = {n:self.plan["mounts"][n] for n in proposal.ORDINARY}
        self.witness = self.plan["ordinary"]
        self.readback = {"mounts":copy.deepcopy(self.mounts),"ordinary":copy.deepcopy(self.witness),
                         "tables":{n:copy.deepcopy(self.plan["tables"][n]) for n in proposal.ORDINARY},
                         "serving_authorized":False,"vault_session_opened":False}
        self.vault = self.plan["mounts"]["vault"]
        self.fence = self.plan["vault_fence_sha256"]
    def tearDown(self):
        self.f.tearDown()
    def prepare(self):
        return proposal.prepare(self.f.replica,self.f.raw,self.f.sig,self.f.pub,self.f.key_pin,self.f.dest,
                     self.mounts,self.witness,self.readback,self.vault,self.fence,self.plan["validator"],
                     self.plan["issued_ms"],self.plan["expires_ms"],now_ms=self.f.now)
    def assert_refused(self):
        with self.assertRaises((ValueError,KeyError,TypeError)):
            self.prepare()
        self.assertFalse(self.f.dest.exists())
    def test_unsigned_exact_then_separately_signed(self):
        prepared = self.prepare()
        self.assertEqual(prepared, fixture.encode(self.plan))
        self.assertEqual(prepared, self.prepare())
        self.assertFalse(self.f.dest.exists())
        result = self.f.invoke(json.loads(prepared))
        self.assertTrue(result["native_descriptor_validation"])
        self.assertFalse(result["serving_authorized"])
    def test_route_cli_output_not_readback(self):
        self.readback = {"route_sha256":"0"*64}
        self.assert_refused()
    def test_crossed_readback_scope(self):
        self.readback["mounts"]["ship"]["pin"]["route_identity"]["building"] = [99]*16
        self.assert_refused()
    def test_old_epoch_in_both_independent_inputs(self):
        for mounts in (self.mounts, self.readback["mounts"]):
            mounts["ship"]["pin"]["epoch"] = 1
            mounts["ship"]["pin"]["route_identity"]["epoch"] = 1
        self.assert_refused()
    def test_schema_wrong(self):
        self.readback["tables"]["ship"][0]["revision"] = 4
        self.assert_refused()
    def test_table_id_wrong(self):
        self.readback["tables"]["ship"][0]["id"] = 4
        self.assert_refused()
    def test_stale_observed_generation(self):
        self.readback["ordinary"]["ship"][0]["generation"] = 1
        self.assert_refused()
    def test_stale_both_witnesses(self):
        self.witness["ship"][0]["generation"] = 1
        self.readback["ordinary"]["ship"][0]["generation"] = 1
        self.assert_refused()
    def test_missing_vault(self):
        self.vault = {}
        self.assert_refused()
    def test_wrong_fence(self):
        self.fence = "0"*64
        self.assert_refused()
    def test_independent_document_pin(self):
        p = fixture.write(self.f.root/"ordinary-current.json", fixture.encode(self.witness))
        self.assertEqual(proposal.pinned_doc(p,L.digest(p.read_bytes())),self.witness)
        with self.assertRaises(ValueError):
            proposal.pinned_doc(p,"0"*64)

if __name__ == "__main__":
    unittest.main()
