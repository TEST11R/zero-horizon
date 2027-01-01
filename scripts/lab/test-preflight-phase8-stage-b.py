#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.
Isolated synthetic fixtures only. No live origin, real owner key or native
adoption command is used. Real selected CLI parses unsigned source messages.
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


R = module("stage_b", "preflight-phase8-stage-b.py")
T = module("synthetic_accounts", "test-prepare-phase8-account-copy.py")
NATIVE = Path(os.environ["STAGE_B_SELECTED_NATIVE_FIXTURE"])
L = R.L


class StageBPreflight(unittest.TestCase):
    def setUp(self):
        self.fixture = T.AccountProjection(methodName="test_signed_exact_source_projection_and_unchanged_original_rows")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f = self.fixture
        self.base = f.base
        self.root = self.base.root
        self.replica = f.replica
        self.base.now = R.now_ms()
        self.raw, self.sig = self.base.signed()

    def preview(self, replica=None, raw=None, sig=None, at=None):
        return R.source_preview(self.replica if replica is None else replica,
                                self.raw if raw is None else raw,
                                self.sig if sig is None else sig,
                                self.base.pub, self.base.pin,
                                at=self.base.now if at is None else at)

    def write(self, p, value):
        p.write_bytes(value)
        p.chmod(0o600)
        return {"name": p.name, "sha256": L.digest(value)}

    def signed(self, value):
        raw = R.C.encode(value)
        p, s = self.root/"preflight.test.message", self.root/"preflight.test.sig"
        self.write(p, raw)
        subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(self.base.key),
                        "-rawin","-in",str(p),"-out",str(s)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return raw, s.read_bytes()

    def assert_refused(self, func, *args, **kwargs):
        with self.assertRaises((ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError)):
            func(*args, **kwargs)

    def test_exact_all_lane_content_projection_and_private_copy(self):
        before = {f: (self.replica/f).read_bytes() for f in L.required_files()}
        summary, export = self.preview()
        self.assertEqual(summary["exact_members"], 20)
        self.assertEqual(set(summary["lanes"]), set(R.LANES))
        self.assertEqual(summary["account_projection"]["payload_rows"], 6)
        self.assertEqual(summary["account_projection"]["accounts"], 2)
        self.assertEqual(summary["lanes"]["vault"]["row_count"], 1)
        self.assertEqual(summary["lanes"]["vault"]["normal_credential_rows"], 0)
        self.assertFalse(summary["destination_verified"])
        for lane in R.ORDINARY:
            self.assertEqual(summary["lanes"][lane]["row_count"],
                             sum(len(t["rows"]) for t in export["lanes"][lane]["tables"]))
        capture = self.root/"capture"
        capture.mkdir(mode=0o700)
        nested = capture/R.C.CAPTURE_SUBDIR
        nested.parent.mkdir(parents=True, mode=0o700)
        nested.parent.parent.chmod(0o700)
        shutil.copytree(self.replica, nested)
        destination = self.root/"copied"
        receipt = R.C.extract(capture, destination, self.raw, self.sig, self.base.pub, self.base.pin,
                              expected_origin=Path(self.base.origin), now_ms=self.base.now)
        self.assertEqual(self.preview(destination)[0], summary)
        self.assertEqual(receipt["categories"], summary["categories"]["categories"])
        self.assertEqual(before, {f:(destination/f).read_bytes() for f in before})
        self.assertEqual(before, {f:(self.replica/f).read_bytes() for f in before})

    def test_extra_members_or_symlink_never_ignored(self):
        extra = self.replica/"accounts.json"
        extra.write_bytes(b"synthetic")
        extra.chmod(0o600)
        self.assert_refused(self.preview)
        extra.unlink()
        extra.mkdir(mode=0o700)
        self.assert_refused(self.preview)
        extra.rmdir()
        extra.symlink_to(self.root/"absent")
        self.assert_refused(self.preview)

    def test_stale_tampered_source_and_scope_refused(self):
        self.assert_refused(self.preview, at=self.base.now+60000)
        self.assert_refused(self.preview, sig=bytes(64))
        self.base.put("ids.json", {"synthetic":"changed"})
        self.assert_refused(self.preview)

    def test_account_projection_bound_refusal_is_before_copy(self):
        # Seven total pilots -> 16 payload rows, exceeding fixed 14.
        f = self.fixture
        rows = dict(f.ship_rows)
        directory = json.loads((self.replica/"db-admin/apps/admin/tables/commercial-v1.json").read_bytes())["rows"]
        for i in range(5):
            user = "00000000-0000-0000-0000-" + format(100+i, "012d")
            member = "00000000-0000-0000-0000-" + format(200+i, "012d")
            rows[str(20+i)] = T.row(member,T.SHIP,user,"CREW","ACTIVE",1)
            body = {"pilot_id":user,"pilot_kind":"Human","ship_id":T.SHIP,"rank":"Crew",
                    "active":True,"revision":1,"verified_at":220}
            directory[str(20+i)] = T.row("@pilot-ship/"+T.SHIP+"/"+user,T.PLATFORM,
                                         "PILOT_SHIP_MEMBERSHIP",T.packed(body),"V1",1)
        self.base.put(f.ship_path, {"rows":rows})
        self.base.put("db-admin/apps/admin/tables/commercial-v1.json", {"rows":directory})
        raw, sig = self.base.signed()
        self.assert_refused(self.preview, raw=raw, sig=sig)
        self.assertFalse((self.root/"copied").exists())

    def test_real_selected_binary_parses_all_five_source_wires(self):
        summary, export = self.preview()
        for lane in R.LANES:
            wire = R.lane_wire(self.replica,self.raw,self.sig,self.base.pub,self.base.pin,
                               export,lane,2,self.base.now)
            p = self.root/(lane+".wire")
            self.write(p,wire)
            message = R.native_message(NATIVE,"message",[p])["message"]
            self.assertTrue(L.pin(message))
            # Independently sign each actual canonical message with *synthetic*
            # fixture key only, prove exact raw signature primitive.
            m = self.root/"wire-message"
            s = self.root/"wire-message.sig"
            m.write_bytes(bytes.fromhex(message))
            subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(self.base.key),
                            "-rawin","-in",str(m),"-out",str(s)],check=True)
            der=subprocess.check_output(["/usr/bin/openssl","pkey","-pubin","-in",
                                         str(self.base.public),"-outform","DER"])
            R.verify_raw_signature(message,s.read_bytes(),der[12:],self.base.pin)
            self.assert_refused(R.verify_raw_signature,message,bytes(64),der[12:],self.base.pin)
            self.assert_refused(R.native_message,NATIVE,"adopt",[p])
        self.assertFalse(summary["destination_verified"])

    def test_signed_bundle_cannot_substitute_source_digests_or_missing_witness(self):
        summary,_ = self.preview()
        root=self.root/"bundle-root"
        root.mkdir(mode=0o700)
        bundle={"format":"zh-t4-stage-b-preflight-bundle-v1","source_summary":summary,
                "issued_ms":self.base.now-1,"expires_ms":self.base.now+30000,
                "lanes":{},"account":{}}
        for v in (bundle,dict(bundle,source_summary=dict(summary,generation=53))):
            raw,sig=self.signed(v)
            self.assert_refused(R.verified_bundle,self.replica,self.raw,self.sig,self.base.pub,
                                self.base.pin,root,raw,sig,self.base.now)
            self.assertFalse((root/"ship").exists())

    def test_signed_complete_shape_and_account_plan_are_not_native_authority(self):
        summary,export=self.preview()
        root=self.root/"complete-shape"
        root.mkdir(mode=0o700)
        bundle={"format":"zh-t4-stage-b-preflight-bundle-v1","source_summary":summary,
                "issued_ms":self.base.now-1,"expires_ms":self.base.now+30000,
                "lanes":{},"account":{}}
        # Shape-only placeholders are explicitly invalid native credentials.
        # Verify the independent source+account proposal gate, then actual
        # native full preflight must refuse before any destination mutation.
        for lane in R.LANES:
            d=root/lane
            d.mkdir(mode=0o700)
            wire=R.lane_wire(self.replica,self.raw,self.sig,self.base.pub,self.base.pin,
                             export,lane,2,self.base.now)
            spec={"stage_epoch":2,"wire":self.write(d/"wire",wire),
                  "config":self.write(d/"config",b"not-a-native-custody-config")}
            for k in ("source_signature","owner_signature","recorder_signature",
                      *(R.CRITICAL_EXTRA if lane=="vault" else ())):
                spec[k]=self.write(d/k,b"invalid")
            bundle["lanes"][lane]=spec
        d=root/"account"
        d.mkdir(mode=0o700)
        witness=dict(self.fixture.witness, source_manifest_sha256=L.digest(self.raw))
        witness_raw,witness_sig=self.signed(witness)
        plan=R.P.prepare(self.replica,self.raw,self.sig,self.base.pub,self.base.pin,
                         witness,now_ms=self.base.now)
        plan_raw,plan_sig=self.signed(L.strict_json(plan))
        self.assertEqual(plan_raw,plan)
        der=subprocess.check_output(["/usr/bin/openssl","pkey","-pubin","-in",
                                     str(self.base.public),"-outform","DER"])
        bundle["account"]={"witness":self.write(d/"witness",witness_raw),
                           "witness_signature":self.write(d/"witness.sig",witness_sig),
                           "plan":self.write(d/"plan",plan_raw),
                           "plan_signature":self.write(d/"plan.sig",plan_sig),
                           "public_raw":self.write(d/"pub",der[12:])}
        raw,sig=self.signed(bundle)
        checked=R.verified_bundle(self.replica,self.raw,self.sig,self.base.pub,self.base.pin,
                                  root,raw,sig,self.base.now)
        self.assertEqual(checked[:2],(summary,export))
        self.assertEqual(checked[3][4],plan_raw)
        # Canonical host binary is never invoked because missing native
        # custody refuses earlier. No successful full preflight claimed.
        self.assert_refused(R.full_preflight,self.replica,self.raw,self.sig,self.base.pub,
                            self.base.pin,root,raw,sig,NATIVE,self.root/"unavailable-host",
                            require_era_guard=False)
        self.assertFalse((root/"ship"/"destination").exists())
        self.assertEqual(self.fixture.connection.read_bytes(),b"synthetic-independent-descriptor")
        tampered=dict(bundle,account=dict(bundle["account"],plan_signature=bundle["account"]["witness_signature"]))
        tr,ts=self.signed(tampered)
        self.assert_refused(R.verified_bundle,self.replica,self.raw,self.sig,self.base.pub,
                            self.base.pin,root,tr,ts,self.base.now)

    def test_native_config_path_scope_epoch_and_expiry_are_checked_before_command(self):
        _,export=self.preview()
        root=self.root/"isolated-lane"
        root.mkdir(mode=0o700)
        source=export["lanes"]["ship"]["identity"]
        paths=("owner_pub","registry_path","registry_key","release_fence","recorder_path",
               "recorder_pub","source_path","source_key","source_signature","target_path",
               "ledger_path","ledger_key","issuer_pub","target_key")
        values={k:str(root/k) for k in paths}
        values.update({"format":"ssdb-legacy-adoption-config-v1","owner_id":"11"*16,
                       "registry_building":bytes(source["building"]).hex(),"registry_flat":"12"*16,
                       "registry_epoch":"1","recorder_id":"13"*16,"ledger_building":"14"*16,
                       "ledger_flat":"15"*16,"ledger_epoch":"1","issuer_id":"16"*16,
                       "policy_epoch":str(source["policy_epoch"]),"placement_epoch":"3",
                       "destination_epoch":"3","expires_ms":str(self.base.now+30000)})
        for k in ("owner_pub","registry_key","recorder_pub","source_key","ledger_key",
                  "issuer_pub","target_key"):
            values[k+"_sha256"]="ab"*32
        def encode(v):
            return "".join(f"{k}={x}\n" for k,x in v.items()).encode()
        self.assertEqual(R.config_fields(encode(values),root,False,source,2,
                                        self.base.now+60000,self.base.now)[0],values)
        for k,v in (("target_path","/var/lib/zero-horizon/live"),
                    ("registry_building","ff"*16),("destination_epoch","2"),
                    ("placement_epoch","4"),("expires_ms",str(self.base.now))):
            self.assert_refused(R.config_fields,encode(dict(values,**{k:v})),root,False,
                                source,2,self.base.now+60000,self.base.now)
        (root/"target_path").mkdir(mode=0o700)
        self.assert_refused(R.config_fields,encode(values),root,False,source,2,
                            self.base.now+60000,self.base.now)

    def test_actual_native_missing_config_refuses_without_destination_creation(self):
        _,export=self.preview()
        lane="ship"
        wire=R.lane_wire(self.replica,self.raw,self.sig,self.base.pub,self.base.pin,
                         export,lane,2,self.base.now)
        p=self.root/"wire"
        self.write(p,wire)
        cfg=self.root/"missing-witness-config"
        self.write(cfg,b"format=ssdb-legacy-adoption-config-v1\n")
        for verb in ("adoption-message","critical-fence-adoption-message"):
            self.assert_refused(R.native_message,NATIVE,verb,[p,cfg,L.digest(cfg.read_bytes())])
        self.assert_refused(R.stable_command,NATIVE,"0"*64,["message",str(p)])
        self.assertFalse((self.root/"destination").exists())


if __name__ == "__main__":
    unittest.main()
