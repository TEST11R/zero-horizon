#!/usr/bin/python3
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.
Typed fixture rejections only; actual canonical proof integration is separate.
"""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

def load(name,relative):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(relative))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
fixture=load("fixture","test-stage-phase8-legacy-native-config.py")
verify=load("critical","verify-phase8-critical-fence.py")
L=verify.L

class CriticalFence(unittest.TestCase):
    def setUp(self):
        self.f=fixture.Migration("test_signed_stage_preserves_all_fields_and_no_signer")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        origin,floor,tables,fence=verify.source_contract(self.f.replica,self.f.raw,self.f.export)
        target=dict(origin,epoch=3)
        registry={"building":origin["building"],"flat":"9f"*16,"epoch":1}
        registry_identity={k:registry[k] for k in ("building","flat")}
        rscope={"ledger":registry_identity,"target":registry_identity}
        receipt={"scope":rscope,"sequence":5,"hash":"a1"*32}
        current={"scope":rscope,"sequence":7,"hash":"b2"*32}
        self.actual={
            "format":"ssdb-critical-fence-readback-v1","serving_authorized":False,
            "source_scope":origin,"scope":target,"source_generation_floor":floor,
            "snapshot_generation":floor,"tables":tables,"fence":fence,"normal_credential_rows":0,
            "source_digest":L.digest(self.f.raw),"quarantine_commitment":"c3"*32,
            "registry_scope":registry,"registry_policy_epoch":4,"quarantine_receipt_checkpoint":receipt,
            "current_registry_checkpoint":current,"request_id":"d4"*16,
            "readback_owner_id":"e5"*16,"readback_expires_ms":self.f.now+30000,
        }
        self.actual["proof_digest"]=verify.proof_digest(self.actual)
        # Independently prepared expected fixture data (separately encoded).
        # This is not a real canonical proof; only fixture-level logic tests.
        self.expected={"format":"zh-critical-fence-current-pins-v1",
                       "issued_ms":self.f.now,"expires_ms":self.f.now+20000,
                       "source_digest":L.digest(self.f.raw),"scope":copy.deepcopy(target),
                       "snapshot_generation":floor,"quarantine_commitment":"c3"*32,
                       "registry_scope":copy.deepcopy(registry),"policy_epoch":4,
                       "receipt_checkpoint":copy.deepcopy(receipt),
                       "current_registry_checkpoint":copy.deepcopy(current),
                       "request_id":"d4"*16,"readback_owner_id":"e5"*16,
                       "readback_expires_ms":self.f.now+30000}
    def tearDown(self):
        self.f.tearDown()
    def invoke(self, proof_pin=None, current_pin=None):
        actual=verify.stage.encode(self.actual)
        expected=verify.stage.encode(self.expected)
        return verify.verify(self.f.replica,self.f.raw,self.f.sig,self.f.pub,self.f.key_pin,
              actual,proof_pin or L.digest(actual),expected,current_pin or L.digest(expected),now_ms=self.f.now)
    def refused(self):
        with self.assertRaises((ValueError,KeyError,TypeError)):
            self.invoke()
    def reseal(self):
        self.actual["proof_digest"]=verify.proof_digest(self.actual)
    def test_exact_nonserving_fixture_receipt(self):
        receipt=self.invoke()
        self.assertTrue(receipt["native_quarantine_metadata_verified"])
        self.assertFalse(receipt["active_vault_descriptor_present"])
        self.assertFalse(receipt["credential_access_authorized"])
        self.assertFalse(receipt["serving_authorized"])
        self.assertFalse(receipt["activation_authorized"])
        self.assertFalse("connection" in receipt or "pin" in receipt)
        with self.assertRaises(ValueError):
            L.exact(receipt,("connection","pin")) # cannot substitute active mount
    def test_source_digest_mismatch_even_when_expected_pins_match(self):
        self.actual["source_digest"]=self.expected["source_digest"]="a2"*32
        self.reseal()
        self.refused()
    def test_wrong_scope_even_when_expected_pins_match(self):
        self.actual["source_scope"]["flat"]="ca"*16
        self.actual["scope"]["flat"]=self.expected["scope"]["flat"]="ca"*16
        self.reseal()
        self.refused()
    def test_stale_destination_epoch(self):
        self.actual["scope"]["epoch"]=self.expected["scope"]["epoch"]=1
        self.reseal()
        self.refused()
    def test_wrong_table_id(self):
        self.actual["tables"][1]["id"]=999
        self.refused()
    def test_wrong_schema_revision(self):
        self.actual["tables"][1]["revision"]+=1
        self.refused()
    def test_nonexact_fence_row_version(self):
        self.actual["fence"]["row_version"]=2
        self.refused()
    def test_wrong_next_row(self):
        self.actual["fence"]["next_row"]+=1
        self.refused()
    def test_wrong_fence_generation(self):
        self.actual["fence"]["fence_generation"]+=1
        self.refused()
    def test_ship_digest_wrong(self):
        self.actual["fence"]["ship_sha256"]="a2"*32
        self.refused()
    def test_stale_current_checkpoint(self):
        self.actual["current_registry_checkpoint"]["sequence"]=4
        self.reseal()
        self.refused()
    def test_independently_expected_commitment_wrong(self):
        self.expected["quarantine_commitment"]="d2"*32
        self.refused()
    def test_independent_current_pin_wrong(self):
        with self.assertRaises(ValueError):
            self.invoke(current_pin="0"*64)
    def test_native_proof_byte_pin_wrong(self):
        with self.assertRaises(ValueError):
            self.invoke(proof_pin="0"*64)
    def test_canonical_proof_digest_wrong(self):
        self.actual["proof_digest"]="a2"*32
        self.refused()
    def test_credential_row_and_descriptor_refused(self):
        self.actual["normal_credential_rows"]=1
        self.refused()
        self.actual["normal_credential_rows"]=0
        self.actual["connection"]="/synthetic/vault"
        self.refused()
    def test_serving_true_refused(self):
        self.actual["serving_authorized"]=True
        self.refused()
    def test_expired_independent_witness(self):
        self.expected["expires_ms"]=self.f.now
        self.refused()
    def test_expired_native_request(self):
        self.actual["readback_expires_ms"]=self.expected["readback_expires_ms"]=self.f.now
        self.reseal()
        self.refused()
    def test_excessive_native_lease(self):
        self.actual["readback_expires_ms"]=self.expected["readback_expires_ms"]=self.f.now+30001
        self.reseal()
        self.refused()
    def test_wrong_independent_request(self):
        self.expected["request_id"]="a2"*16
        self.refused()

if __name__=="__main__":
    unittest.main()
