# AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""Offline contract tests only; never start the live panel or open its port."""
import runpy
import unittest
from pathlib import Path

panel = runpy.run_path(str(Path(__file__).with_name("zero-horizon-panel")))
validate = panel["validate_native_diagnostics"]

class NativeAiDiagnostics(unittest.TestCase):
    def fixture(self):
        return {"catalogue":None,"local_llm":None,"r2d2":{
            "mode":"embedded","source_commit":"a"*40,"service":"ai.distributed-intelligence",
            "operation":"metric.calc","governance":"independent_grant_and_amf_guard_required",
            "qualification":"deterministic_metric_only"}}
    def test_old_backend_is_not_durability_claim(self):
        v=self.fixture()
        self.assertNotIn("durable_governance",validate(v)["r2d2"])
    def test_exact_native_flag(self):
        for flag in (False,True):
            v=self.fixture();v["r2d2"]["durable_governance"]=flag
            self.assertIs(validate(v)["r2d2"]["durable_governance"],flag)
    def test_refuses_non_boolean_value(self):
        for flag in (1,"true",None):
            v=self.fixture();v["r2d2"]["durable_governance"]=flag
            with self.assertRaises(ValueError):validate(v)
    def test_local_artifact_readback_is_optional_strict_boolean(self):
        v=self.fixture()
        v["local_llm"]={"state":"stopped","model_name":"lab.gguf","context_tokens":512,"threads":1,
            "execution_target":"local_zero_workload","artifact_metadata_digest":"b"*64,
            "loaded_on_demand":True,"effect_authority":"independent_canonical_guard_required"}
        self.assertNotIn("artifact_integrity_verified",validate(v)["local_llm"])
        for flag in (False,True):
            v["local_llm"]["artifact_integrity_verified"]=flag
            self.assertIs(validate(v)["local_llm"]["artifact_integrity_verified"],flag)
        for invalid in (1,"verified",None):
            v["local_llm"]["artifact_integrity_verified"]=invalid
            with self.assertRaises(ValueError):validate(v)
    def test_refuses_extra_fields(self):
        v=self.fixture();v["r2d2"]["unapproved_secret"]="synthetic"
        with self.assertRaises(ValueError):validate(v)

if __name__=="__main__":
    unittest.main()
