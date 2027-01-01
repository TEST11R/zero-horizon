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


    def reset_ordinary_inputs(self):
        self.mounts = {name: copy.deepcopy(self.plan["mounts"][name]) for name in proposal.ORDINARY}
        self.witness = copy.deepcopy(self.plan["ordinary"])
        self.readback = {
            "mounts": copy.deepcopy(self.mounts),
            "ordinary": copy.deepcopy(self.witness),
            "tables": {name: copy.deepcopy(self.plan["tables"][name]) for name in proposal.ORDINARY},
            "serving_authorized": False,
            "vault_session_opened": False,
        }

    def test_every_ordinary_lane_required_in_all_independent_inputs(self):
        # Matching incomplete documents must not become valid merely because
        # independently supplied mount/readback or witness/readback agree.
        for lane in proposal.ORDINARY:
            for field in ("mounts", "ordinary", "tables"):
                with self.subTest(lane=lane, field=field):
                    self.reset_ordinary_inputs()
                    self.readback[field].pop(lane)
                    if field == "mounts":
                        self.mounts.pop(lane)
                    elif field == "ordinary":
                        self.witness.pop(lane)
                    self.assert_refused()

    def test_no_vault_or_unrecognized_ordinary_lane_even_when_inputs_agree(self):
        for name in ("vault", "unknown"):
            for field in ("mounts", "ordinary", "tables"):
                with self.subTest(name=name, field=field):
                    self.reset_ordinary_inputs()
                    value = copy.deepcopy(self.readback[field]["ship"])
                    self.readback[field][name] = value
                    if field == "mounts":
                        self.mounts[name] = copy.deepcopy(value)
                    elif field == "ordinary":
                        self.witness[name] = copy.deepcopy(value)
                    self.assert_refused()

    def test_crossed_complete_lane_documents_refused_even_if_readback_matches(self):
        for lane in proposal.ORDINARY:
            other = next(n for n in proposal.ORDINARY if n != lane)
            with self.subTest(lane=lane, other=other):
                self.reset_ordinary_inputs()
                self.mounts[lane] = copy.deepcopy(self.mounts[other])
                self.readback["mounts"] = copy.deepcopy(self.mounts)
                self.assert_refused()
        # Preserve all four paths yet cross a route identity: the signed
        # source lane's expected scope, not path presence, is authoritative.
        self.reset_ordinary_inputs()
        self.mounts["ship"]["pin"]["route_identity"] = copy.deepcopy(
            self.mounts["admin"]["pin"]["route_identity"]
        )
        self.readback["mounts"] = copy.deepcopy(self.mounts)
        self.assert_refused()

    def test_incomplete_duplicate_or_crossed_table_witness_refused(self):
        for lane in proposal.ORDINARY:
            for variant in ("omit", "duplicate", "wrong_name"):
                with self.subTest(lane=lane, variant=variant):
                    self.reset_ordinary_inputs()
                    entries = self.witness[lane]
                    if variant == "omit":
                        entries.pop()
                    elif variant == "duplicate":
                        entries[-1] = copy.deepcopy(entries[0])
                    else:
                        entries[-1]["name"] = "unapproved-table"
                    self.readback["ordinary"] = copy.deepcopy(self.witness)
                    self.assert_refused()
        self.reset_ordinary_inputs()
        self.witness["enrollment_generation"] += 1
        self.readback["ordinary"] = copy.deepcopy(self.witness)
        self.assert_refused()

    def test_readback_must_remain_nonserving_and_not_open_vault(self):
        for flag in ("serving_authorized", "vault_session_opened"):
            with self.subTest(flag=flag):
                self.reset_ordinary_inputs()
                self.readback[flag] = True
                self.assert_refused()

    def test_complete_ordinary_proposal_shape_no_stage_side_effects(self):
        self.reset_ordinary_inputs()
        prepared = json.loads(self.prepare())
        self.assertEqual(set(prepared["ordinary"]), {"enrollment_generation", *proposal.ORDINARY})
        self.assertEqual(set(prepared["mounts"]), {*proposal.ORDINARY, "vault"})
        self.assertEqual(set(self.readback["mounts"]), set(proposal.ORDINARY))
        self.assertEqual(set(self.readback["tables"]), set(proposal.ORDINARY))
        self.assertEqual(prepared["ordinary"], self.witness)
        self.assertEqual({lane: prepared["mounts"][lane] for lane in proposal.ORDINARY}, self.mounts)
        self.assertFalse(self.f.dest.exists())

if __name__ == "__main__":
    unittest.main()
