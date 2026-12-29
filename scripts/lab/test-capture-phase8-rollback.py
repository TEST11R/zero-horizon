#!/usr/bin/python3
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.
Real historical native engine creates ONLY disposable synthetic backup bytes;
fixture provenance is not a native freshness witness or live restoration.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(relative))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
fixture = load("legacy_fixture", "test-stage-phase8-legacy-native-config.py")
cap = load("capture", "capture-phase8-rollback.py")
L = cap.L
HISTORICAL = Path(os.environ["ZH_HISTORICAL_ENGINE"]).resolve()
ENGINE = "a6022f6aa1dec2b64c8fa2ba5ff75d61dceccf89d420fc0408cd5c33aded9ef4"

def digest(value):
    return L.digest(value)

class Capture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        old = os.umask(0o077)
        cls.addClassCleanup(os.umask,old)
        cls.temp = tempfile.TemporaryDirectory(prefix="zh-native-capture-engine-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.base = Path(cls.temp.name)
        cls.engine = fixture.write(cls.base/"ssdb",HISTORICAL.read_bytes())
        cls.engine.chmod(0o500)
        if digest(cls.engine.read_bytes()) != ENGINE:
            raise AssertionError("wrong historical fixture executable")
        cls.db = cls.base/"db"
        cls.native_file = cls.base/"native.backup"
        for args in [
            ["init", str(cls.db)],
            ["enroll", str(cls.db), "capture", "private"],
            ["backup", str(cls.db), "capture", str(cls.native_file)],
        ]:
            result = subprocess.run([str(cls.engine), *args], env={}, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, check=False, timeout=30)
            if result.returncode != 0:
                raise AssertionError("synthetic native backup CLI refused: " + args[0])
        if not (0 < cls.native_file.stat().st_size <= cap.N["MAX_NATIVE"]):
            raise AssertionError("synthetic actual native backup empty")
        print("ACTUAL_SYNTHETIC_NATIVE_BACKUP bytes=" + str(cls.native_file.stat().st_size)
              + " sha256=" + digest(cls.native_file.read_bytes()))

    def setUp(self):
        self.f = fixture.Migration("test_signed_stage_preserves_all_fields_and_no_signer")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        root = self.f.root
        self.rollback = root/"rollback-input"
        self.rollback.mkdir(mode=0o700)
        self.native = root/"native-input"
        self.native.mkdir(mode=0o700)
        self.target = root/"captured"
        self.members = dict(cap.MIN_ROLES, **{"systemd/terminal-v4.service":"terminal-service-definition"})
        lines = []
        for name in self.members:
            p = fixture.write(self.rollback/name,("rollback fixture " + name).encode())
            lines.append(digest(p.read_bytes()) + "  " + name + "\n")
        self.rollback_manifest = "".join(lines).encode()
        fixture.write(self.rollback/"SHA256SUMS",self.rollback_manifest)
        fixture.write(self.native/"ssdb",self.engine.read_bytes()).chmod(0o500)
        fixture.write(self.native/"native.backup",self.native_file.read_bytes())
        self.provenance = {"format":"ssdb-native-backup-v1","engine_sha256":ENGINE,
            "origin_sha256":"a"*64,"application":"capture","generation":4,"source_epoch":1,
            "backup_sha256":digest(self.native_file.read_bytes()),"size":self.native_file.stat().st_size}
        fixture.write(self.native/"provenance.json",cap.encode(self.provenance))
        self.scope = {"format":"zh-phase8-rollback-capture-scope-v1",
            "source_manifest_sha256":digest(self.f.raw),
            "rollback_manifest_sha256":digest(self.rollback_manifest),
            "members":copy.deepcopy(self.members),"required_roles":list(self.members.values()),
            "native":{"evidence_sha256":digest(cap.encode(self.provenance)),
                      "origin_sha256":self.provenance["origin_sha256"],"application":"capture",
                      "generation":4,"source_epoch":1}}
        self.manifest_path = fixture.write(root/"source-manifest.json", self.f.raw)
        self.signature_path = fixture.write(root/"source-manifest.sig", self.f.sig)
        self.scope_path = root/"scope-input.json"
        self.original = self.snapshot()

    def snapshot(self):
        return {str(p.relative_to(self.f.root)): (digest(p.read_bytes()),p.stat().st_mode & 0o777)
                for root in (self.f.replica,self.rollback,self.native)
                for p in root.rglob("*") if p.is_file()}

    def tearDown(self):
        self.f.tearDown()

    def invoke(self, pin=None):
        raw=cap.encode(self.scope)
        self.scope_path.write_bytes(raw)
        self.scope_path.chmod(0o600)
        return cap.capture(self.f.replica,self.manifest_path,self.signature_path,self.scope_path,
                           pin or digest(raw),self.rollback,self.native,self.target,self.f.pub,
                           self.f.key_pin,now_ms=self.f.now)

    def refused_before_create(self):
        with self.assertRaises((ValueError,KeyError,OSError)):
            self.invoke()
        self.assertFalse(self.target.exists())

    def test_complete_file_capture_preserves_bytes_no_restore_authority(self):
        receipt=self.invoke()
        self.assertEqual(receipt["source_signature_sha256"],digest(self.f.sig))
        self.assertEqual(receipt["captured_files_sha256"],digest((self.target/"captured-files.json").read_bytes()))
        self.assertTrue(receipt["file_custody_complete"])
        self.assertTrue(receipt["native_intake_matched"])
        self.assertFalse(receipt["native_restore_qualified"])
        self.assertFalse(receipt["cross_store_consistency_qualified"])
        self.assertFalse(receipt["activation_authorized"])
        self.assertEqual(self.original,self.snapshot())
        for category, source in (("legacy",self.f.replica),("rollback",self.rollback),("native",self.native)):
            for p in source.rglob("*"):
                if p.is_file():
                    copied=self.target/category/p.relative_to(source)
                    self.assertEqual(copied.read_bytes(),p.read_bytes())
                    self.assertEqual(copied.stat().st_mode & 0o777,0o600)
        self.assertEqual((self.target/"offline-capture-receipt.json").read_bytes(),cap.encode(receipt))
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.original,self.snapshot())

    def test_missing_native_backup(self):
        (self.native/"native.backup").unlink()
        self.refused_before_create()

    def test_empty_native_backup(self):
        (self.native/"native.backup").write_bytes(b"")
        self.refused_before_create()

    def test_wrong_native_generation(self):
        self.scope["native"]["generation"]=5
        self.refused_before_create()

    def test_wrong_native_epoch(self):
        self.scope["native"]["source_epoch"]=2
        self.refused_before_create()

    def test_wrong_native_origin(self):
        self.scope["native"]["origin_sha256"]="b"*64
        self.refused_before_create()

    def test_missing_required_role(self):
        del self.scope["members"]["systemd/terminal-v4.service"]
        self.scope["required_roles"].remove("terminal-service-definition")
        self.refused_before_create()

    def test_unlisted_rollback_file(self):
        fixture.write(self.rollback/"not-in-scope",b"extra")
        self.refused_before_create()

    def test_incomplete_manifest(self):
        self.scope["rollback_manifest_sha256"]="0"*64
        self.refused_before_create()

    def test_concurrent_same_bytes_inode_replacement_refused(self):
        real=cap.copy_member
        changed=False
        def replace(src,dest,category,name,pin,first):
            nonlocal changed
            if category=="rollback" and name=="zero-horizon.online.tar":
                p=self.rollback/name
                tmp=self.rollback/"replacement"
                tmp.write_bytes(p.read_bytes())
                tmp.chmod(p.stat().st_mode & 0o777)
                os.replace(tmp,p)
                changed=True
            return real(src,dest,category,name,pin,first)
        with patch.object(cap,"copy_member",side_effect=replace):
            with self.assertRaises(ValueError):
                self.invoke()
        self.assertTrue(changed)
        self.assertTrue(self.target.exists())
        self.assertFalse((self.target/"offline-capture-receipt.json").exists())
        self.assertEqual(self.original,self.snapshot())

    def test_source_scope_pin_wrong(self):
        with self.assertRaises(ValueError):
            self.invoke("0"*64)
        self.assertFalse(self.target.exists())

if __name__=="__main__":
    unittest.main()
