#!/usr/bin/python3
"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
stage = load("stage", Path(__file__).with_name("stage-phase8-legacy-native-config.py"))
L = stage.legacy
VALIDATOR = Path(os.environ["ZH_OFFLINE_VALIDATOR"]).resolve()

def write(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    return path

def encode(value):
    return stage.encode(value)

def command(args):
    return subprocess.check_output(["/usr/bin/openssl", *args], stderr=subprocess.DEVNULL)

class Migration(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        self.temp = tempfile.TemporaryDirectory(prefix="zh-native-stage-fixture-")
        self.root = Path(self.temp.name)
        self.old = self.root / "original-unavailable"
        self.replica = self.root / "replica"
        self.replica.mkdir(mode=0o700)
        self.dest = self.root / "new-stage"
        self.approver = self.root / "fixture-signer"
        command(["genpkey", "-algorithm", "ED25519", "-out", str(self.approver)])
        pub = command(["pkey", "-in", str(self.approver), "-pubout"])
        self.pub = pub
        self.validator = write(self.root / "approved-validator", VALIDATOR.read_bytes())
        os.chmod(self.validator, 0o700)
        der = command(["pkey", "-in", str(self.approver), "-pubout", "-outform", "DER"])
        self.key_pin = hashlib.sha256(der[12:]).hexdigest()
        self.now = int(time.time() * 1000)
        self.ids = {"ship":"ship-id","master":"master-id","resource":"resource-id","connector":"connector-id",
                    "platform":"platform-id","generation":4,"legacy_extra":{"keep":[1,2,3]}}
        self.host = bytes(range(32))
        self.vault = bytes([77]*32)
        self.mounts = {}
        old = {}
        for i,(lane,name) in enumerate(L.LANES.items(), 1):
            path = L.lane_dir(lane)
            profile = "vault" if lane == "vault" else "private"
            base = self.replica / path
            ident = {"building":[i]*16,"flat":[i+10]*16,"principal":[i+20]*16,"epoch":1,"policy_epoch":1}
            tables = [{"name":"records","id":1,"columns":2,"revision":1},{"name":name,"id":2,"columns":6,"revision":1}]
            descriptor = dict(ident, data_dir=str(self.old/path), format="ZH-LOCAL-SSDB-1",output_bytes=8192,
                              profile=profile,reception=[i+30]*16,records=256,request_bytes=8192,tables=tables)
            write(base/"connection", encode(descriptor))
            write(base/"tables/records.json",encode({"rows":{}}))
            rows = {"rows":{}}
            if lane == "vault":
                rows["rows"]["1"]={"version":1,"values":[{"Text":"@vault-fence-v1"},{"Text":"ship-id"},{"Text":"FENCE"},
                    {"Text":"2"},{"Text":"V1"},{"Integer":1}]}
            else:
                rows["rows"]["7"]={"version":2,"values":[{"Text":"entry"},{"Text":"ship-id"},{"Text":"test"},
                    {"Text":"detail"},{"Text":"V1"},{"Integer":1}]}
            write(base/"tables"/(name+".json"),encode(rows))
            old[lane]={"connection":str(self.old/path/"connection"),"route":{"identity":ident,"scope":{"preserve":lane}}}
            new_id=dict(ident,epoch=2,policy_epoch=2,principal=[i+40]*16)
            native=self.root/("native-"+lane)
            native.mkdir(mode=0o700)
            hexid=lambda n: bytes([n]*16).hex()
            fields={"socket":str(native/"socket"),"uid":os.geteuid(),"gid":os.getegid(),"key":str(native/"signer-absent"),
                "reception":hexid(i+50),"principal":bytes(new_id["principal"]).hex(),"read_delegation":hexid(71),
                "write_delegation":hexid(72),"building":hexid(i),"floor":hexid(i+60),"flat":hexid(i+10),"epoch":2,
                "policy_epoch":2,"table":1,"request_bytes":8192,"output_bytes":8192,"records":256,"profile":profile,
                "table.records":f"1,{hexid(71)},{hexid(72)},2,1","table."+name:f"2,{hexid(73)},{hexid(74)},6,1"}
            desc=write(native/"connection",("SSDBCONN1\n"+"".join(f"{k}={v}\n" for k,v in fields.items())).encode())
            self.mounts[lane]={"connection":str(desc),"pin":{"descriptor":list(hashlib.sha256(desc.read_bytes()).digest()),
                "route_identity":new_id,"epoch":2,"policy_epoch":2}}
        bridge=old["ship"]
        bridge.update({"observation_master":"master-id","commercial":old["commercial"],"radio":old["radio"],
            "vault":dict(old["vault"],key_path=str(self.old/"vault.key")),"bridge_option":{"preserve":True}})
        admin={"authority":old["admin"],"sources":[old["commercial"]],"panel_option":"keep"}
        for name,raw in {"ids.json":encode(self.ids),"bridge.json":encode(bridge),"admin.json":encode(admin),
                         "host-identity":self.host,"vault.key":self.vault}.items():
            write(self.replica/name,raw)
        self.raw,_=L.prepare_unsigned_manifest(self.replica,str(self.old),4,now_ms=self.now)
        self.sig=self.sign(self.raw)
        self.export=L.verify_replica(self.replica,self.raw,self.sig,self.pub,self.key_pin,now_ms=self.now)
        self.original={str(p.relative_to(self.replica)):hashlib.sha256(p.read_bytes()).hexdigest() for p in self.replica.rglob("*") if p.is_file()}
        self.plan=self.make_plan()
    def tearDown(self):
        self.assertEqual(self.original,{str(p.relative_to(self.replica)):hashlib.sha256(p.read_bytes()).hexdigest() for p in self.replica.rglob("*") if p.is_file()})
        self.temp.cleanup()
    def sign(self, raw):
        with tempfile.NamedTemporaryFile(dir=self.root) as f:
            f.write(raw); f.flush()
            return command(["pkeyutl","-sign","-inkey",str(self.approver),"-rawin","-in",f.name])
    def make_plan(self):
        _,current=stage.proposal(self.replica,self.raw,self.export,self.dest,self.mounts)
        ordinary={"enrollment_generation":4}
        for lane in ("ship","admin","commercial","radio"):
            ordinary[lane]=[{"name":t["name"],"generation":2,"schema_revision":t["revision"]} for t in self.export["lanes"][lane]["tables"]]
        fence=encode({"source_manifest_sha256":self.export["manifest_sha256"],"vault":self.export["lanes"]["vault"],
                      "native_critical_mount":self.mounts["vault"],"serving_authorized":False})
        return {"format":"zh-terminal-native-stage-v1","source_manifest_sha256":self.export["manifest_sha256"],
                "destination_root":str(self.dest),"issued_ms":self.now,"expires_ms":self.now+500000,
                "mounts":copy.deepcopy(self.mounts),"current":current,"ordinary":ordinary,"tables":stage.source_tables(self.replica,self.raw),
                "vault_fence_sha256":L.digest(fence),"validator":{"path":str(self.validator),"sha256":L.digest(self.validator.read_bytes())}}
    def invoke(self, plan=None, invalid_sig=False):
        raw=encode(plan or self.plan)
        return stage.stage(self.replica,self.raw,self.sig,raw,(b"0"*64 if invalid_sig else self.sign(raw)),
                           self.pub,self.key_pin,self.dest,now_ms=self.now)
    def test_signed_stage_preserves_all_fields_and_no_signer(self):
        result=self.invoke()
        self.assertEqual(result["native_descriptor_validation"],True)
        self.assertEqual(result["native_session_qualification"],False)
        self.assertEqual(result["serving_authorized"],False)
        ids=json.loads((self.dest/"ids.json").read_bytes())
        self.assertEqual(ids,dict(self.ids,host_identity=list(self.host)))
        self.assertEqual((self.dest/"vault.key").read_bytes(),self.vault)
        bridge=json.loads((self.dest/"bridge.json").read_bytes())
        admin=json.loads((self.dest/"admin.json").read_bytes())
        self.assertEqual(bridge["route"]["scope"],{"preserve":"ship"})
        self.assertEqual(admin["panel_option"],"keep")
        self.assertEqual(admin["sources"][0]["route"],bridge["commercial"]["route"])
        for lane in L.LANES:
            self.assertFalse((self.root/("native-"+lane)/"signer-absent").exists())
        with self.assertRaises((ValueError,OSError)):
            self.invoke()
    def test_insecure_source_directory(self):
        p=self.replica/"db-ship"
        p.chmod(0o755)
        try:
            with self.assertRaises(ValueError): self.invoke()
            self.assertFalse(self.dest.exists())
        finally:
            p.chmod(0o700)
    def test_authentication(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke(invalid_sig=True)
        self.assertFalse(self.dest.exists())
    def test_stale_generation(self):
        self.plan["ordinary"]["ship"][0]["generation"]=1
        with self.assertRaises(ValueError): self.invoke()
        self.assertFalse(self.dest.exists())
    def test_changed_scope(self):
        self.plan["mounts"]["ship"]["pin"]["route_identity"]["building"]=[99]*16
        with self.assertRaises(ValueError): self.invoke()
        self.assertFalse(self.dest.exists())
    def test_crossed_path(self):
        self.plan["mounts"]["ship"]["connection"]=str(self.replica/L.lane_dir("ship")/"connection")
        with self.assertRaises(ValueError): self.invoke()
        self.assertFalse(self.dest.exists())
    def test_partial_critical(self):
        del self.plan["mounts"]["vault"]
        with self.assertRaises(ValueError): self.invoke()
        self.assertFalse(self.dest.exists())
    def test_descriptor_bytes_tampered(self):
        p=Path(self.plan["mounts"]["vault"]["connection"])
        p.write_bytes(p.read_bytes()+b"bad=extra\n")
        with self.assertRaises(ValueError): self.invoke()
        self.assertFalse(self.dest.exists())
    def test_approved_table_id_is_not_actual_descriptor(self):
        p=Path(self.mounts["ship"]["connection"])
        p.write_bytes(p.read_bytes().replace(b"table.ship-memberships=2,",b"table.ship-memberships=3,"))
        self.mounts["ship"]["pin"]["descriptor"]=list(hashlib.sha256(p.read_bytes()).digest())
        with self.assertRaises(subprocess.CalledProcessError): self.invoke(self.make_plan())
        self.assertFalse((self.dest/"offline-stage-receipt.json").exists())
    def test_approved_schema_is_not_actual_descriptor(self):
        p=Path(self.mounts["ship"]["connection"])
        p.write_bytes(p.read_bytes().replace(b",6,1\n",b",6,9\n"))
        self.mounts["ship"]["pin"]["descriptor"]=list(hashlib.sha256(p.read_bytes()).digest())
        with self.assertRaises(subprocess.CalledProcessError): self.invoke(self.make_plan())
        self.assertFalse((self.dest/"offline-stage-receipt.json").exists())

if __name__=="__main__":
    unittest.main()
