#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

spec = importlib.util.spec_from_file_location("legacy_replica", Path(__file__).with_name("verify-phase8-legacy-replica.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ReplicaTest(unittest.TestCase):
    now = 1700000000000

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="zh-replica-fixture-")
        self.root = Path(self.tmp.name)
        self.replica = self.root / "replica"
        self.replica.mkdir(mode=0o700)
        self.origin = "/isolated-test/legacy-origin"
        self.key = self.root / "synthetic.key"
        self.public = self.root / "synthetic.pub"
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.key)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["/usr/bin/openssl", "pkey", "-in", str(self.key), "-pubout", "-out", str(self.public)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        der = subprocess.check_output(["/usr/bin/openssl", "pkey", "-pubin", "-in", str(self.public), "-outform", "DER"])
        self.pub = self.public.read_bytes()
        self.pin = hashlib.sha256(der[12:]).hexdigest()
        self.fixture()

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, rel, data):
        p = self.replica / rel
        if not isinstance(data, bytes):
            data = json.dumps(data, separators=(",", ":")).encode()
        # TemporaryDirectory is private, each source subdirectory is private too.
        dirs = []
        parent = p.parent
        while parent != self.replica and not parent.exists():
            dirs.append(parent)
            parent = parent.parent
        for d in reversed(dirs):
            d.mkdir(mode=0o700)
        p.write_bytes(data)
        p.chmod(0o600)

    def fixture(self):
        ids = {"ship": "synthetic-ship", "master": "synthetic-master", "resource": "synthetic-resource",
               "connector": "synthetic-connector", "platform": "synthetic-platform", "generation": 4}
        self.put("ids.json", ids)
        self.put("host-identity", bytes([6])*32)
        self.put("vault.key", bytes([7])*32)
        mounts = {}
        counts = {"ship": 80, "admin": 14, "commercial": 2, "radio": 1, "vault": 1}
        for i, (lane, name) in enumerate(m.LANES.items(), 1):
            base = m.lane_dir(lane)
            identity = {"building": [1]*16, "flat": [i+1]*16, "principal": [i+11]*16, "epoch": 1, "policy_epoch": 4}
            conn = dict(identity, data_dir=self.origin+"/"+base, format="ZH-LOCAL-SSDB-1",
                        output_bytes=65536, profile="vault" if lane=="vault" else "private",
                        reception=[20]*16, records=1024, request_bytes=65536,
                        tables=[{"name":"records","id":1,"columns":2,"revision":1},
                                {"name":name,"id":2,"columns":6,"revision":2}])
            self.put(base+"/connection", conn)
            self.put(base+"/tables/records.json", {"rows":{}})
            rows={}
            for n in range(counts[lane]):
                version=1 if n<59 else 2 if n<70 else 3 if n<79 else 36
                cells=[{"Text":f"{lane}-{n}"},{"Text":"synthetic-ship"},{"Text":"ROW"},
                       {"Text":"value"},{"Text":"V1"},{"Integer":4}]
                if lane=="vault":
                    cells=[{"Text":"@vault-fence-v1"},{"Text":"synthetic-ship"},{"Text":"FENCE"},
                           {"Text":"2"},{"Text":"V1"},{"Integer":4}]
                rows[str(n+1)]={"version":version,"values":cells}
            self.put(base+f"/tables/{name}.json", {"rows":rows})
            mounts[lane]={"connection":self.origin+"/"+base+"/connection","route":{"identity":identity}}
        bridge=dict(mounts["ship"], observation_master=ids["master"], commercial=mounts["commercial"],
                    radio=mounts["radio"], vault=dict(mounts["vault"],key_path=self.origin+"/vault.key"))
        self.put("bridge.json",bridge)
        self.put("admin.json",{"authority":mounts["admin"],"sources":[mounts["commercial"]]})

    def manifest(self):
        return {"format":"zh-terminal-legacy-replica-v1","origin_root":self.origin,"generation":4,
                "issued_ms":self.now-1,"expires_ms":self.now+60000,
                "files":{name:m.digest((self.replica/name).read_bytes()) for name in sorted(m.required_files())}}

    def signed(self, manifest=None):
        raw=json.dumps(self.manifest() if manifest is None else manifest,separators=(",",":"),sort_keys=True).encode()
        message=self.root/"message"
        signature=self.root/"message.sig"
        message.write_bytes(raw)
        subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(self.key),"-rawin","-in",str(message),"-out",str(signature)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return raw,signature.read_bytes()

    def verify(self, raw=None, sig=None, **kwargs):
        if raw is None:
            raw,sig=self.signed()
        return m.verify_replica(self.replica,raw,sig,self.pub,self.pin,now_ms=self.now,**kwargs)

    def test_complete_exact_legacy_export(self):
        out=self.verify()
        ship=out["lanes"]["ship"]
        self.assertEqual(len(ship["tables"][1]["rows"]),80)
        self.assertEqual([row["version"] for row in ship["tables"][1]["rows"]],[1]*59+[2]*11+[3]*9+[36])
        self.assertEqual(ship["source_version_floor"],36)
        self.assertFalse(out["host_identity_was_embedded"])
        self.assertFalse(out["serving_authorized"])
        self.assertTrue(out["lanes"]["vault"]["fence_only"])
        self.assertFalse("tables" in out["lanes"]["vault"])
        target=self.root/"export.json"
        m.write_export(target,out,self.replica,self.origin)
        self.assertEqual(target.stat().st_mode & 0o777,0o600)
        self.assertEqual(json.loads(target.read_bytes()),out)
        with self.assertRaises((ValueError,OSError)):
            m.write_export(target,out,self.replica,self.origin)

    def test_signature_and_complete_coverage(self):
        raw,sig=self.signed()
        with self.assertRaises((ValueError,subprocess.SubprocessError)):
            self.verify(raw,bytes([sig[0]^1])+sig[1:])
        bad=self.manifest()
        bad["files"].pop("ids.json")
        with self.assertRaises(ValueError):
            self.verify(*self.signed(bad))
        bad=self.manifest()
        bad["expires_ms"]=self.now
        with self.assertRaises(ValueError):
            self.verify(*self.signed(bad))
        with self.assertRaises(ValueError):
            m.verify_replica(self.replica,raw,sig,self.pub,"0"*64,now_ms=self.now)

    def test_mutation_and_crossed_origin(self):
        raw,sig=self.signed()
        p=self.replica/"db-ship/apps/ship/tables/records.json"
        p.write_bytes(b'{"rows":{}} ')
        with self.assertRaises(ValueError):
            self.verify(raw,sig)
        bad=self.manifest()
        bad["origin_root"]="/different-origin"
        with self.assertRaises(ValueError):
            self.verify(*self.signed(bad))

    def test_extra_table_and_duplicate_and_reference_refused_even_signed(self):
        self.put("db-ship/apps/ship/tables/unknown.json", {"rows":{}})
        with self.assertRaises(ValueError):
            self.verify()
        (self.replica/"db-ship/apps/ship/tables/unknown.json").unlink()
        p="db-ship/apps/ship/tables/ship-memberships.json"
        self.put(p,b'{"rows":{"1":{"version":1,"values":[]},"1":{"version":2,"values":[]}}}')
        with self.assertRaises(ValueError):
            self.verify()
        self.fixture()
        data=json.loads((self.replica/p).read_bytes())
        data["rows"]["1"]["values"][0]={"Reference":{}}
        self.put(p,data)
        with self.assertRaises(ValueError):
            self.verify()

    def test_vault_nonfence_is_never_exported(self):
        p="db-vault/apps/vault/tables/vault-v1.json"
        data=json.loads((self.replica/p).read_bytes())
        data["rows"]["2"]={"version":1,"values":[{"Text":"synthetic-other"},{"Text":"synthetic-ship"},
                           {"Text":"SECRET_V1"},{"Text":"opaque-fixture"},{"Text":"V1"},{"Integer":4}]}
        self.put(p,data)
        with self.assertRaises(ValueError):
            self.verify()

    def test_symlink_and_hardlink_refused(self):
        p=self.replica/"host-identity"
        raw,sig=self.signed()
        replacement=self.root/"same-bytes"
        replacement.write_bytes(p.read_bytes())
        replacement.chmod(0o600)
        p.unlink()
        p.symlink_to(replacement)
        with self.assertRaises((ValueError,OSError)):
            self.verify(raw,sig)
        p.unlink()
        os.link(replacement,p)
        with self.assertRaises(ValueError):
            self.verify(raw,sig)

    def test_wire_proposal(self):
        out=self.verify()
        wire=m.encode_wire(out,"ship",2)
        self.assertEqual(wire[:8],b"SSDBLX\x01\x00")
        with self.assertRaises(ValueError):
            m.encode_wire(out,"vault",2)
        with self.assertRaises(ValueError):
            m.encode_wire(out,"ship",1)
        self.assertEqual(wire,m.encode_wire(out,"ship",2))

    @unittest.skipUnless(os.environ.get("SSDB_LEGACY_STAGE_BIN"), "actual canonical binary not selected")
    def test_actual_native_stage_cli(self):
        binary=Path(os.environ["SSDB_LEGACY_STAGE_BIN"])
        self.assertEqual(m.digest(binary.read_bytes()),os.environ["SSDB_LEGACY_STAGE_SHA256"])
        self.now=int(time.time()*1000)
        out=self.verify()
        plan=self.root/"ship.plan"
        m.write_private_bytes(plan,m.encode_wire(out,"ship",2),self.replica,self.origin)
        # An independently selected synthetic fixture key, never a live key.
        key=self.root/"synthetic-rack.seed"
        key.write_bytes(bytes([8])*32)
        key.chmod(0o600)
        der=subprocess.check_output(["/usr/bin/openssl","pkey","-pubin","-in",str(self.public),"-outform","DER"])
        raw_pub=self.root/"owner.raw"
        raw_pub.write_bytes(der[12:])
        raw_pub.chmod(0o600)
        signature=self.root/"stage.sig"
        message=self.root/"stage.message"
        def run(*args, ok=True):
            p=subprocess.run([str(binary),*map(str,args)],capture_output=True,text=True,timeout=20)
            if ok:
                self.assertEqual(p.returncode,0,p.stderr)
            else:
                self.assertNotEqual(p.returncode,0)
            return p.stdout.strip()
        message.write_bytes(bytes.fromhex(run("message",plan)))
        subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(self.key),"-rawin","-in",str(message),"-out",str(signature)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        signature.chmod(0o600)
        stage=self.root/"canonical-stage"
        args=(plan,stage,key,raw_pub,self.pin,signature)
        self.assertIn("generation=36 serving_authorized=false",run("stage",*args))
        self.assertIn("generation=36 serving_authorized=false",run("verify",*args))
        run("stage",*args,ok=False)
        run("verify",plan,stage,key,raw_pub,"0"*64,signature,ok=False)
        saved=plan.read_bytes()
        plan.write_bytes(saved+b" ")
        run("message",plan,ok=False)
        plan.write_bytes(saved)
        sig=signature.read_bytes()
        signature.write_bytes(bytes([sig[0]^1])+sig[1:])
        run("verify",*args,ok=False)

    def test_unsigned_prepare_then_independent_signature(self):
        raw,counts=m.prepare_unsigned_manifest(self.replica,self.origin,4,ttl_seconds=60,now_ms=self.now)
        self.assertEqual(counts,{"ship":80,"admin":14,"commercial":2,"radio":1,"vault":1})
        manifest=json.loads(raw)
        self.assertEqual(manifest["files"],self.manifest()["files"])
        src=self.root/"prepared.manifest"
        m.write_private_bytes(src,raw,self.replica,self.origin)
        sig=self.root/"prepared.sig"
        subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(self.key),"-rawin","-in",str(src),"-out",str(sig)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.assertEqual(m.verify_replica(self.replica,raw,sig.read_bytes(),self.pub,self.pin,now_ms=self.now)["manifest_sha256"],m.digest(raw))
        with self.assertRaises(ValueError):
            m.prepare_unsigned_manifest(self.replica,"/crossed-origin",4,now_ms=self.now)
        with self.assertRaises(ValueError):
            m.prepare_unsigned_manifest(self.replica,self.origin,5,now_ms=self.now)

    def test_actual_prepare_command_unsigned_only(self):
        manifest=self.root/"cli.manifest"
        p=subprocess.run(["/usr/bin/python3","-I",str(Path(__file__).with_name("prepare-phase8-legacy-replica.py")),
                          "--replica",str(self.replica),"--origin",self.origin,"--generation","4",
                          "--manifest",str(manifest),"--ttl-seconds","60"],
                         capture_output=True,text=True,timeout=10)
        self.assertEqual(p.returncode,0,p.stderr)
        info=json.loads(p.stdout)
        self.assertEqual(info["status"],"unsigned-manifest")
        self.assertEqual(info["manifest_sha256"],m.digest(manifest.read_bytes()))
        self.assertTrue(info["signature_required"])
        self.assertFalse(info["serving_authorized"])
        self.assertEqual(manifest.stat().st_mode & 0o777,0o600)
        self.assertFalse((self.root/"cli.manifest.sig").exists())

if __name__=="__main__":
    unittest.main(verbosity=2)
