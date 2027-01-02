#!/usr/bin/python3 -I
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.
Synthetic request and signed replica only. No live source, real keys,
destination mutation, or native adoption.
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

P = module("pickup", "check-stage-b-hourly-request.py")
T = module("synthetic_accounts", "test-prepare-phase8-account-copy.py")
L = P.L

class Pickup(unittest.TestCase):
    def setUp(self):
        self.fixture = T.AccountProjection(methodName="test_signed_exact_source_projection_and_unchanged_original_rows")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.base = self.fixture.base
        self.parent = self.base.root / "candidate-parent"
        self.parent.mkdir(mode=0o700)
        self.root = self.parent / "one-request"
        self.root.mkdir(mode=0o700)
        self.request = dict(type="stageB-origin", branch=P.BRANCH, commit=P.COMMIT,
                            verifier="scripts/lab/verify-phase8-legacy-replica.py",
                            prepare="scripts/lab/prepare-phase8-legacy-replica.py",
                            notes="synthetic request")
        self.path = self.root / P.REQUEST
        self.path.write_text(json.dumps(self.request))
        self.pin = L.digest(self.path.read_bytes())
        self.stamp, self.request_ms = P.request_snapshot(self.parent, self.root, self.pin)
        self.base.now = max(P.R.now_ms(), self.request_ms) + 1
        self.raw, self.sig = self.base.signed()
        self.manifest = self.root / "manifest" / "origin-manifest.json"
        self.manifest.parent.mkdir(mode=0o700)
        self.manifest.write_bytes(self.raw)
        self.signature = self.manifest.with_name(P.SIGNATURE)
        self.signature.write_bytes(self.sig)
        self.replica = self.root / "replica"
        shutil.copytree(self.fixture.replica, self.replica)

    def readback(self, **changes):
        args = dict(root=self.root, replica=self.replica, manifest=self.manifest,
                    signature=self.signature, manifest_pin=L.digest(self.raw),
                    request_ms=self.request_ms, public=self.base.pub,
                    pub_pin=self.base.pin, at=self.base.now,
                    expected_origin=Path(self.base.origin))
        args.update(changes)
        return P.origin_readback(**args)

    def refused(self, fn, *args, **kwargs):
        with self.assertRaises((ValueError, OSError, KeyError, TypeError)):
            fn(*args, **kwargs)

    def test_exact_request_current_signed_origin_no_destination_authority(self):
        summary, raw, sig = self.readback()
        self.assertEqual((raw, sig), (self.raw, self.sig))
        self.assertEqual(summary["exact_members"], 20)
        self.assertEqual(set(summary["lanes"]), set(P.R.LANES))
        self.assertFalse(summary["destination_verified"])
        self.assertFalse(summary["serving_authorized"])
        self.assertFalse(summary["activation_authorized"])
        self.assertEqual(P.request_snapshot(self.parent, self.root, self.pin), (self.stamp, self.request_ms))

    def test_changed_request_wrong_commit_and_symlink_refused(self):
        wrong = dict(self.request, commit="0"*40)
        self.path.write_text(json.dumps(wrong))
        self.refused(P.request_snapshot, self.parent, self.root, self.pin)
        self.refused(P.request_snapshot, self.parent, self.root, L.digest(self.path.read_bytes()))
        self.path.unlink()
        self.path.symlink_to(self.manifest)
        self.refused(P.request_snapshot, self.parent, self.root, self.pin)

    def test_expired_future_pre_request_and_wrong_origin_refused(self):
        signed = L.strict_json(self.raw)
        self.refused(self.readback, at=signed["expires_ms"])
        self.refused(self.readback, at=signed["issued_ms"]-1)
        self.refused(self.readback, request_ms=signed["issued_ms"]+1)
        self.refused(self.readback, expected_origin=Path("/different-origin"))

    def test_crossed_candidate_wrong_pin_and_changed_signature_refused(self):
        crossed = self.parent / "other"
        crossed.mkdir(mode=0o700)
        self.refused(self.readback, root=crossed)
        self.refused(self.readback, manifest_pin="0"*64)
        self.signature.write_bytes(bytes(64))
        with self.assertRaises(subprocess.SubprocessError):
            self.readback()

if __name__ == "__main__":
    unittest.main()
