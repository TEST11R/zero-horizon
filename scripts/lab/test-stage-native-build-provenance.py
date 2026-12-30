"""CPU package compiler/artifact provenance regression; synthetic events only."""
import copy
from pathlib import Path
import runpy
import tempfile
import unittest

root = Path(__file__).resolve().parents[2]
builder = runpy.run_path(str(root / "integrations/amf-upstream/host/scripts/stage-native-grid.py"))
verifier = runpy.run_path(str(Path(__file__).with_name("verify-phase8-lab.py")))
fixture = runpy.run_path(str(Path(__file__).with_name("_test-build-provenance-fixture.py")))


def event(name, features, kind="bin", fresh=False, package_id="synthetic"):
    return {"reason": "compiler-artifact", "target": {"name": name, "kind": [kind]},
            "features": features, "fresh": fresh, "package_id": package_id}


class ProvenanceTests(unittest.TestCase):
    def test_resolved_profile_and_cache_hit(self):
        expected = ["external-auth", "native-durable", "platform-gateway"]
        for fresh in (False, True):
            self.assertEqual(builder["verify_artifact_features"](
                event("mini-horizon-runtime-amf", list(reversed(expected)), fresh=fresh), expected),
                expected)

    def test_missing_extra_duplicate_and_forged_features_refused(self):
        expected = ["external-auth", "native-durable", "platform-gateway"]
        for features in (expected[:-1], expected + ["native-auth"], expected + ["r2d2-provider"],
                         expected + [expected[0]], None):
            with self.subTest(features=features), self.assertRaises(AssertionError):
                builder["verify_artifact_features"](event("mini-horizon-runtime-amf", features), expected)
        with self.assertRaises(AssertionError):
            builder["verify_artifact_features"](event("mini-horizon-runtime-amf", expected, fresh=0), expected)

    def test_actual_canonical_runtime_events_required(self):
        good = event("mini_horizon_canonical_runtime", ["external-auth"], kind="lib",
                     package_id="git+synthetic#mini-horizon-canonical-runtime@0.1.0")
        self.assertEqual(builder["verify_amf_dependency_features"]([good]), ["external-auth"])
        for events in ([], [good, good], [good, event("arcum_core", [])],
                       [good, event("r2d2_bridge", [])],
                       [good, event("other", ["native-auth"])],
                       [dict(good, features=["external-auth", "native-auth"])]):
            with self.subTest(events=events), self.assertRaises(AssertionError):
                builder["verify_amf_dependency_features"](events)

    def test_exact_compiler_release_and_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "rustc"
            binary.write_bytes(b"synthetic compiler bytes")
            fields = "\ncommit-hash: " + "a"*40 + "\nhost: aarch64-unknown-linux-gnu\nrelease: "
            record = builder["version_record"](binary, "rustc", "rustc 1.89.0 (synthetic)" + fields + "1.89.0")
            self.assertEqual(record["release"], "1.89.0")
            self.assertEqual(record["executable_sha256"], builder["sha"](binary))
            for release in ("1.95.0", "1.89.0-nightly", "1.88.0"):
                with self.assertRaises(AssertionError):
                    builder["version_record"](binary, "rustc", f"rustc {release} (synthetic)" + fields + release)

    def test_new_receipt_required_historical_compatibility(self):
        receipt = {"artifacts": {n: {} for n in verifier["NATIVE_ARTIFACTS"]}}
        # Historical exact checkpoint inspection is preserved; new package
        # preparation refuses absent provenance.
        verify = verifier["verify_build_provenance"]
        verify(receipt, receipt["artifacts"])
        with self.assertRaises(ValueError):
            verify(receipt, receipt["artifacts"], required=True)
        fixture["add"](receipt)
        verify(receipt, receipt["artifacts"], required=True)
        for mutate in (
            lambda r: r["build_provenance"]["toolchain"]["rustc"].update(release="1.95.0"),
            lambda r: r["build_provenance"]["amf_canonical_runtime_features"].append("native-auth"),
            lambda r: r["artifacts"]["mini-horizon-runtime-amf"]["resolved_features"].append("r2d2-provider"),
            lambda r: r["artifacts"]["arcum-zh-host"].pop("artifact_fresh"),
            lambda r: r["build_provenance"]["toolchain"]["cargo"].update(host="x86_64-unknown-linux-gnu"),
        ):
            changed = copy.deepcopy(receipt)
            mutate(changed)
            with self.assertRaises(ValueError):
                verify(changed, changed["artifacts"], required=True)


if __name__ == "__main__":
    unittest.main()
