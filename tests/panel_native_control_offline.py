# AI work, NOT RELEASE, not independently reviewed by a human specialist.
# Offline source test only: no port, browser, live runtime or credential access.
import importlib.machinery, importlib.util, unittest
from pathlib import Path
path=Path(__file__).resolve().parents[1]/"scripts"/"zero-horizon-panel"
loader=importlib.machinery.SourceFileLoader("panel_native",str(path))
spec=importlib.util.spec_from_loader(loader.name,loader)
panel=importlib.util.module_from_spec(spec)
loader.exec_module(panel)

def state():
    return {"endpoint":{"bound":True,"enabled":True,"effective":True,"revision":1},
            "local-llm":{"bound":True,"enabled":True,"effective":True,"revision":1},
            "r2d2":{"bound":True,"enabled":False,"effective":False,"revision":2},
            "anp_ready":False,"authority":"runtime_owner_only",
            "effect_authority":"independent_canonical_guard_required",
            "routing":{"mode":"local_standalone","local_role":"standalone","arcum_state":"not_installed",
                       "global_management_authorized":False,"remote_data_plane_ready":False},
            "diagnostics":None}

class Fake:
    def __init__(self,status=None): self.calls=[]; self.status=state() if status is None else status
    def local_pair_json(self,args):
        self.calls.append(args)
        return 200,self.status

class Tests(unittest.TestCase):
    def test_actual_readback_and_exact_toggle(self):
        f=Fake()
        self.assertEqual(panel.native_control_command(f),(200,state()))
        self.assertEqual(f.calls,[["amf-status"]])
        desired=state(); desired["r2d2"]={"bound":True,"enabled":True,"effective":True,"revision":3}
        f=Fake(desired)
        self.assertEqual(panel.native_control_command(f,{"target":"r2d2","enabled":True,"expected_revision":2}),(200,desired))
        self.assertEqual(f.calls,[["amf-toggle","r2d2","enable","2"]])

    def test_invalid_stale_and_unverified_no_fake_activation(self):
        bad=state()
        bad["r2d2"]["effective"]=True
        self.assertEqual(panel.native_control_command(Fake(bad))[0],503)
        for change in [{"target":"root","enabled":True,"expected_revision":1},
                       {"target":"r2d2","enabled":1,"expected_revision":1},
                       {"target":"r2d2","enabled":True,"expected_revision":True},
                       {"target":"r2d2","enabled":True,"expected_revision":1,"path":"private"}]:
            f=Fake();self.assertEqual(panel.native_control_command(f,change)[0],400);self.assertEqual(f.calls,[])
        f=Fake()
        self.assertEqual(panel.native_control_command(f,{"target":"r2d2","enabled":True,"expected_revision":2})[0],503)
        f=Fake()
        self.assertEqual(panel.native_control_command(f,{"target":"r2d2","enabled":False,"expected_revision":3})[0],503)
        class Stale:
            def local_pair_json(self,args): return 1,{"error":"stale native control revision"}
        self.assertEqual(panel.native_control_command(Stale(),{"target":"r2d2","enabled":True,"expected_revision":1})[0],409)

    def test_real_shape_diagnostics_and_false_federated_refusal(self):
        s=state()
        s["diagnostics"]={"catalogue":{"revision":7,"generation":7,"digest":"a"*64,
            "observed_at":100,"valid_until":120,"within_observed_expiry":False,
            "services":[{"service":"ai.local-inference","provider":"ai.local-llm","operations":["ai.infer"]}]},
            "local_llm":{"state":"stopped","model_name":"lab.gguf","context_tokens":512,"threads":1,
                         "execution_target":"local_zero_workload","artifact_metadata_digest":"b"*64,
                         "loaded_on_demand":True,"effect_authority":"independent_canonical_guard_required"},
            "r2d2":None}
        self.assertEqual(panel.native_control_command(Fake(s))[0],200)
        s["routing"]["mode"]="federated"
        self.assertEqual(panel.native_control_command(Fake(s))[0],503)

    def test_no_mutation_without_json_csrf_header(self):
        class Headers(dict):
            def get_content_type(self): return "application/json"
        class Handler:
            def __init__(self):
                self.panel=Fake(); self.headers=Headers()
            def _send(self,code,body): return code,body
        h=Handler()
        result=panel.Handler._native_controls(h,{"target":"r2d2","enabled":True,"expected_revision":2})
        self.assertEqual(result[0],403);self.assertEqual(h.panel.calls,[])

if __name__=="__main__":unittest.main()
