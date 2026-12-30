#!/usr/bin/env python3
"""Unprivileged CPU-native canonical GRID staging, not installation or a release signature.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tomllib


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def git(source, *args):
    return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()



GRID_REVISION = "2e42809b6bc81d92618fc3add7f74e2e6f01724f"
WITNESSED_GRID_REVISION = "feb8a6a4d1d66f9e7a914f0d2aee5bcb59f51335"
WITNESSED_GRID_TREE = "5801423e0f4ef8d4becdcfd3173b09f97869be6d"
WITNESSED_GRID_BINARY = "1af1713da044ccef498f5c75e125e372b074da7ec03528920ac5574a72f743c5"
WITNESSED_MIGRATION_LOG = "15ef4d314d1ca1196e406d274614431352587fafdb6e5339b94b6072effe3def"
STARTUP_GRID_REVISION = "ab1925a85b49875a483ed7ce6bad7902a4dd3336"
STARTUP_GRID_TREE = "83416fef4ab36bbeab89fb8189ef4e14915a83ca"
STARTUP_GRID_BINARY = "bcd44602ba17585b8d8965798c130304b325c24643c60215cbe56c8a7260df85"
STARTUP_MIGRATION_LOG = "d4c6a94f58abb833f15c6331565ccd6614d6b1001706249cb59f7d20ba9c1629"
STARTUP_REGRESSION_LOG = "72cf3d558d286c10686a8a6dbf67f934aa20544f6768f72d1e864f44415b2a70"
STARTUP_PEER_LOG = "5007eacb1a6c782b23263a766f153949829859d514d7604ec7eb0c9554b76568"
STARTUP_ENGINE_EVIDENCE = "3697ba16fdb258f81a7f6a1cf9947da04085d617a04d433c67d4e1c51b220edd"


# Explicit legacy adoption profile. These pins are generated only from the
# independently verified final ERA build/evidence, never a candidate's claims.
LEGACY_GRID_REVISION = "726fc3574f07c7b256f01f90c49b3c397281012f"
LEGACY_GRID_TREE = "c98cc6b9d880321a67cf9dc9f597590d023084c2"
LEGACY_GRID_BINARY = "2ebffc785cae8ed440236faf74904cc4ca1e0faf06f2c97f86dc784c74473b1e"
LEGACY_STAGE_BINARY = "108c08a7a2d62c2a315bce4ad656a4f47bd9683c26b836b399b258469a1acba1"
LEGACY_ENGINE_EVIDENCE = "60efc05c8ede669c3720f66f448ba28d60f67df7e631149d534fe7dd0ec9de07"
LEGACY_ROUTE_LOG = "f1ec3330a19848cc052f9ecd5608665924b0efbb30256b551ec76428064c1d1a"
LEGACY_ADOPTION_LOG = "f1ec3330a19848cc052f9ecd5608665924b0efbb30256b551ec76428064c1d1a"
LEGACY_EXPORT_LOG = "fbeb758875448c43b13cb33b69fb0944f687d62c869e86c8bc05901aed36600b"
LEGACY_FULL_TEST_LOG = "cd378b314e0a0c86013e8e82264754026f9b23b973522e835d2749ae4aa797e3"
LEGACY_TESTS = 395
STARTUP_FIXED_FULL_SIZE_LOG = "49371ef381165a45f7f211d03bbad2673ed913186d5b89a3f83190d526116f09"

LEGACY_VALIDATOR_MANIFEST = "23a43977e6baa2ba72daf0683bb832061a5497a8fd3db7b981847184a3d392f4"
LEGACY_VALIDATOR_LOCK = "1dc883f29cee564ce0b782421a14341ec1c827d59e3d9b61a8a9cc51816d7377"
# Separate exact critical-fence proof-only build. No active Vault release.
CRITICAL_GRID_REVISION = "4529e4f618468b5bec02406d74128338e5d9983f"
CRITICAL_GRID_TREE = "aca96cec7d863b06c87d2f77202ec6410ac58ca8"
CRITICAL_GRID_BINARY = "22916efce528cf509b45944eb475ff00b6e39b8878465a4de3517f33f484208e"
CRITICAL_STAGE_BINARY = "32477263ea6abccd09e1cc5331946ef75b9170b7aa8fa57d11d94874ebb70935"
CRITICAL_ENGINE_EVIDENCE = "7a8e7e898c66a1b563b01cbd6639ca054ee1d96fdc62085ee6eb5609200260c8"
CRITICAL_ROUTE_LOG = "77f776925607b8af5c074a415a87541b9f85e08be9f04d04bc0979964fcf87ff"
CRITICAL_ADOPTION_LOG = "77f776925607b8af5c074a415a87541b9f85e08be9f04d04bc0979964fcf87ff"
CRITICAL_EXPORT_LOG = "88c0197ec00fb725595aa5fff7c5b3179744aa29007067c09f6e943735a4d616"
CRITICAL_FULL_TEST_LOG = "77f776925607b8af5c074a415a87541b9f85e08be9f04d04bc0979964fcf87ff"
CRITICAL_TESTS = 398
CRITICAL_FENCE_CLI_LOG = "17106363ba5be431e9095dcc497ed4530bb54a8270e3056ce0684a0f048e2be0"
CRITICAL_ZERO_READBACK_LOG = "d0fe326f27370ad88ff802b2283f7a850724168287f7319e4b427f0aa3c99562"

def legacy_selection(critical):
    if critical:
        return (CRITICAL_GRID_REVISION, CRITICAL_GRID_TREE, CRITICAL_GRID_BINARY,
                CRITICAL_STAGE_BINARY, CRITICAL_ENGINE_EVIDENCE, CRITICAL_TESTS,
                CRITICAL_FULL_TEST_LOG, CRITICAL_ROUTE_LOG, CRITICAL_ADOPTION_LOG,
                CRITICAL_EXPORT_LOG)
    return (LEGACY_GRID_REVISION, LEGACY_GRID_TREE, LEGACY_GRID_BINARY,
            LEGACY_STAGE_BINARY, LEGACY_ENGINE_EVIDENCE, LEGACY_TESTS,
            LEGACY_FULL_TEST_LOG, LEGACY_ROUTE_LOG, LEGACY_ADOPTION_LOG,
            LEGACY_EXPORT_LOG)

GRID_HISTORY_CLIENT_REVISION = "a1bad442dc705457b856f17a1f7124bac0dcef78"
GRID_REPOSITORY = "https://github.com/TEST11R/ssdb-grid"


def verify_grid_client(manifest, lockfile, revision, *, workspace=False):
    """Refuse a mismatched native client even with a valid engine receipt."""
    document = tomllib.loads(manifest.read_text())
    dependencies = document["workspace"]["dependencies"] if workspace else document["dependencies"]
    dependency = dependencies["libssdb"]
    assert dependency["git"] == GRID_REPOSITORY and dependency["rev"] == revision
    records = [p for p in tomllib.loads(lockfile.read_text())["package"] if p["name"] == "libssdb"]
    expected = f"git+{GRID_REPOSITORY}?rev={revision}#{revision}"
    sources = [p["source"] for p in records]
    if workspace:
        assert sources == [expected]
    else:
        # Canonical AMF and Auth retain their independently locked transitive
        # client packages; the direct native durable client must be exact.
        legacy = {
            "git+https://github.com/TEST11R/arcum-amf?rev=438372e5575727fbe212f33ef7aef908ac63fab4#438372e5575727fbe212f33ef7aef908ac63fab4",
            "git+https://github.com/TEST11R/ssdb-grid?rev=9ea2d177fe7bde688ddfee88789c6555005ae4fd#9ea2d177fe7bde688ddfee88789c6555005ae4fd",
        }
        assert len(sources) == 3 and set(sources) == legacy | {expected}



# The CPU-only shipped profile is qualified with Rust1.89. The optional
# native-auth qualification lane needs 1.95 but is never part of this build.
STAGE_RUST_RELEASE = "1.89.0"
AMF_ARTIFACT_FEATURES = ["external-auth", "native-durable", "platform-gateway"]
AMF_RUNTIME_FEATURES = ["external-auth"]


def checked_executable(path):
    assert isinstance(path, str) and path
    result = Path(path).resolve(strict=True)
    assert result.is_file() and os.access(result, os.X_OK)
    return result


def version_record(binary, name, value):
    fields = dict(line.split(": ", 1) for line in value.splitlines() if ": " in line)
    release = fields.get("release")
    commit = fields.get("commit-hash")
    host = fields.get("host")
    assert value.splitlines()[0].startswith(name + " " + STAGE_RUST_RELEASE + " ")
    assert release == STAGE_RUST_RELEASE
    assert isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit)
    assert isinstance(host, str) and re.fullmatch(r"[a-zA-Z0-9_.-]+", host)
    return {"release": release, "commit_hash": commit, "host": host,
            "executable_sha256": sha(binary)}


def checked_stage_toolchain(source):
    """Resolve installed exact stable toolchain without invoking rustup install."""
    env = dict(os.environ)
    rustup = shutil.which("rustup")

    def probe(command):
        return subprocess.check_output(command, cwd=source, env=env, text=True, timeout=10).strip()

    installed = []
    if rustup:
        installed = [line.split()[0] for line in probe([rustup, "toolchain", "list"]).splitlines() if line.strip()]
    if rustup and any(v == STAGE_RUST_RELEASE or v.startswith(STAGE_RUST_RELEASE+"-") for v in installed):
        cargo = checked_executable(probe([rustup, "which", "--toolchain", STAGE_RUST_RELEASE, "cargo"]))
        rustc = checked_executable(probe([rustup, "which", "--toolchain", STAGE_RUST_RELEASE, "rustc"]))
    else:
        cargo = checked_executable(shutil.which("cargo"))
        rustc = checked_executable(shutil.which("rustc"))
    assert cargo.parent == rustc.parent and cargo.name == "cargo" and rustc.name == "rustc", \
        "CPU-native package needs an installed exact Rust/Cargo 1.89.0 bin directory"
    if rustup:
        assert not os.path.samefile(cargo, rustup) and not os.path.samefile(rustc, rustup), \
            "refuse an unselected rustup proxy"
    if env.get("RUSTC"):
        override = checked_executable(shutil.which(env["RUSTC"]) or env["RUSTC"])
        assert os.path.samefile(override, rustc), "RUSTC override conflicts with selected compiler"
    assert not env.get("RUSTC_WRAPPER") and not env.get("RUSTC_WORKSPACE_WRAPPER"), \
        "CPU-native receipt requires direct verified compiler, not an unverified wrapper"
    env["PATH"] = str(cargo.parent) + os.pathsep + env.get("PATH", "")
    env["RUSTC"] = str(rustc)
    # Empty Cargo wrapper overrides disable configured wrapping for this build.
    env["RUSTC_WRAPPER"] = ""
    env["RUSTC_WORKSPACE_WRAPPER"] = ""
    cargo_record = version_record(cargo, "cargo", probe([str(cargo), "-Vv"]))
    rustc_record = version_record(rustc, "rustc", probe([str(rustc), "-vV"]))
    assert cargo_record["host"] == rustc_record["host"]
    return cargo, rustc, env, {"cargo": cargo_record, "rustc": rustc_record}


def cargo_events(stdout):
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("reason") == "compiler-artifact":
            yield event


def reported_features(event):
    values = event.get("features")
    assert isinstance(values, list) and all(type(v) is str and v for v in values)
    assert len(set(values)) == len(values)
    assert type(event.get("fresh")) is bool
    return sorted(values)


def verify_artifact_features(event, expected):
    actual = reported_features(event)
    assert actual == sorted(expected), "resolved artifact features do not match selected profile"
    return actual


def verify_amf_dependency_features(events):
    # Cargo compiler-artifact reports actual selected package features,
    # including cache hits. Optional native Auth/R2D2 packages must not
    # appear in this CPU/external-auth compile graph.
    runtime = []
    forbidden = {
        "arcum_core", "arcum_store", "r2d2_bridge", "r2d2_core",
        "r2d2_fabric", "zero_horizon_r2d2_metric",
    }
    for event in events:
        names = reported_features(event)
        target = event.get("target", {})
        assert target.get("name") not in forbidden
        assert not set(names).intersection({"native-auth", "native-auth-rack", "r2d2-provider"})
        if target.get("name") == "mini_horizon_canonical_runtime" and "lib" in target.get("kind", []):
            assert "mini-horizon-canonical-runtime" in event["package_id"]
            runtime.append(verify_artifact_features(event, AMF_RUNTIME_FEATURES))
    assert len(runtime) == 1, "exact canonical runtime artifact metadata missing"
    return runtime[0]


def stage_platform_native(source, target, stage, commit, tree, ssdb, ssdb_pin, evidence, evidence_pin, *, mode="platform-owned-native-grid", legacy_stage=None, legacy_stage_pin=None):
    """CPU-only canonical GRID staging. No local store, signing or activation."""
    assert isinstance(ssdb_pin, str) and len(ssdb_pin) == 64
    assert all(c in "0123456789abcdef" for c in ssdb_pin)
    assert ssdb is not None and ssdb.is_absolute() and ssdb.resolve(strict=True) == ssdb
    assert ssdb.is_file() and not ssdb.is_symlink() and sha(ssdb) == ssdb_pin
    assert isinstance(evidence_pin,str) and len(evidence_pin)==64 and all(c in "0123456789abcdef" for c in evidence_pin)
    assert evidence is not None and evidence.is_absolute() and evidence.resolve(strict=True)==evidence
    assert evidence.is_file() and not evidence.is_symlink() and evidence.stat().st_size<=65536
    proof_bytes=evidence.read_bytes()
    assert hashlib.sha256(proof_bytes).hexdigest()==evidence_pin and len(proof_bytes)<=65536
    engine_proof=json.loads(proof_bytes)
    assert isinstance(engine_proof,dict) and engine_proof.get("format")=="ssdb-native-build-v1"
    assert mode in ("platform-owned-native-grid","platform-owned-native-witnessed-grid",
                    "platform-owned-native-witnessed-startup-grid", "platform-owned-native-witnessed-legacy-grid", "platform-owned-native-witnessed-critical-fence-grid")
    critical = mode == "platform-owned-native-witnessed-critical-fence-grid"
    legacy = critical or mode == "platform-owned-native-witnessed-legacy-grid"
    legacy_revision, legacy_tree, legacy_engine, legacy_cli, legacy_evidence, legacy_tests, legacy_full_log, legacy_route_log, legacy_adoption_log, legacy_export_log = legacy_selection(critical)
    startup = mode == "platform-owned-native-witnessed-startup-grid"
    witnessed = mode != "platform-owned-native-grid"
    revision = legacy_revision if legacy else STARTUP_GRID_REVISION if startup else WITNESSED_GRID_REVISION if witnessed else GRID_REVISION
    expected_tree = legacy_tree if legacy else STARTUP_GRID_TREE if startup else WITNESSED_GRID_TREE if witnessed else "5a81d9b94b60434992d8c502dadcd757aef6ae2f"
    assert engine_proof.get("source_revision")==revision
    assert engine_proof.get("source_tree")==expected_tree
    if witnessed and not legacy:
        assert ssdb_pin == (STARTUP_GRID_BINARY if startup else WITNESSED_GRID_BINARY)
        assert engine_proof.get("witnessed_migration_native_qualified") is True
        assert engine_proof.get("migration_test_log_sha256") == (STARTUP_MIGRATION_LOG if startup else WITNESSED_MIGRATION_LOG)
    if startup:
        assert evidence_pin == STARTUP_ENGINE_EVIDENCE
        assert engine_proof.get("tests_passed") == 234
        assert engine_proof.get("startup_regressions_passed") == 3
        assert engine_proof.get("startup_test_log_sha256") == STARTUP_REGRESSION_LOG
        assert engine_proof.get("peer_failure_test_log_sha256") == STARTUP_PEER_LOG
        assert engine_proof.get("migration_test_payload_bytes") == 65555
        assert engine_proof.get("full_size_verified") is False

    if legacy:
        assert evidence_pin == legacy_evidence and ssdb_pin == legacy_engine
        assert legacy_stage is not None and legacy_stage.is_absolute() and legacy_stage.resolve(strict=True) == legacy_stage
        assert legacy_stage.is_file() and not legacy_stage.is_symlink()
        assert legacy_stage_pin == legacy_cli and sha(legacy_stage) == legacy_stage_pin
        assert engine_proof.get("legacy_stage_binary_sha256") == legacy_stage_pin
        assert engine_proof.get("tests_passed") == legacy_tests
        assert engine_proof.get("full_test_log_sha256") == legacy_full_log
        assert engine_proof.get("legacy_route_qualified") is True
        assert engine_proof.get("ordinary_route_fixture_only") is True and engine_proof.get("actual_live_legacy_replica_adopted") is False
        assert engine_proof.get("critical_vault_qualified") is False and engine_proof.get("activation_authorized") is False
        assert engine_proof.get("release_signed") is False
        assert engine_proof.get("legacy_route_test_log_sha256") == legacy_route_log
        assert engine_proof.get("legacy_adoption_cli_test_log_sha256") == legacy_adoption_log
        assert engine_proof.get("legacy_export_test_log_sha256") == legacy_export_log
        assert engine_proof.get("full_size_verified") is False
        assert engine_proof.get("startup_fixed_full_size_log_sha256") == STARTUP_FIXED_FULL_SIZE_LOG
        if critical:
            assert engine_proof.get("critical_fence_quarantine_verified") is True
            assert engine_proof.get("critical_fence_readback_verified") is True
            assert engine_proof.get("critical_fence_cli_verified") is True
            assert engine_proof.get("critical_fence_cli_log_sha256") == CRITICAL_FENCE_CLI_LOG
            assert engine_proof.get("critical_zero_readback_log_sha256") == CRITICAL_ZERO_READBACK_LOG
    else:
        assert legacy_stage is None and legacy_stage_pin is None
    assert engine_proof.get("binary_sha256")==ssdb_pin
    assert engine_proof.get("strict_clippy") is True and engine_proof.get("release_verified") is True
    assert isinstance(engine_proof.get("tests_passed"),int) and engine_proof["tests_passed"]>=148
    cargo, rustc, build_env, toolchain = checked_stage_toolchain(source)
    amf_runtime_features = None
    variants = [
        ("integrations/amf-upstream/Cargo.toml", "zero-horizon-amf-upstream",
         ["external-auth", "native-durable"], ("mini-horizon-runtime-amf", "zh-segmented-import"), True),
        ("components/mini-horizon/Cargo.toml", "mini-horizon-v2", [],
         ("mini-horizon-local-pair", "zh-module-worker", "mini-horizon-host",
          "mini-horizon-app-install", "mini-horizon-mcp"), False),
    ]
    built = {}
    for relative, package, features, names, no_default in variants:
        manifest = source / relative
        lockfile = manifest.with_name("Cargo.lock")
        assert manifest.is_file() and lockfile.is_file()
        if package == "zero-horizon-amf-upstream":
            verify_grid_client(manifest, lockfile, GRID_REVISION)
        cmd = [str(cargo), "build", "--locked", "--offline", "--release",
               "--manifest-path", str(manifest), "--target-dir", str(target),
               "--package", package, "--message-format=json"]
        if no_default:
            cmd.append("--no-default-features")
        if features:
            cmd += ["--features", ",".join(features)]
        for name in names:
            cmd += ["--bin", name]
        result = subprocess.run(cmd, cwd=source, env=build_env, capture_output=True, text=True, timeout=240)
        if result.returncode:
            raise RuntimeError("selected native platform build failed: " + result.stderr[-2000:])
        found = {}
        events = list(cargo_events(result.stdout))
        if package == "zero-horizon-amf-upstream":
            amf_runtime_features = verify_amf_dependency_features(events)
        expected_features = AMF_ARTIFACT_FEATURES if package == "zero-horizon-amf-upstream" else []
        for event in events:
            name = event.get("target", {}).get("name")
            if not event.get("executable") or name not in names:
                continue
            assert name not in found and package in event["package_id"]
            artifact = Path(event["executable"]).resolve(strict=True)
            assert artifact.is_relative_to(target) and artifact.name == name
            found[name] = artifact, {
                "package_id": event["package_id"], "manifest": relative,
                "manifest_sha256": sha(manifest), "lock_sha256": sha(lockfile),
                "features": features, "resolved_features": verify_artifact_features(event, expected_features),
                "artifact_fresh": event["fresh"], "sha256": sha(artifact),
            }
        assert set(found) == set(names)
        assert not set(built).intersection(found)
        built.update(found)
    # Use the actual native-only locked Terminal recipe, separate from its
    # public local-development workspace. This never starts a listener.
    import tempfile
    app = source / "apps/arcum-terminal-v4"
    native_lock = app / "Cargo.native.lock"
    native_manifest = app / "Cargo.native.toml"
    native_host_manifest = app / "crates/arcum-zh-host/Cargo.native.toml"
    assert all(x.is_file() for x in (native_lock,native_manifest,native_host_manifest))
    verify_grid_client(native_manifest, native_lock, GRID_HISTORY_CLIENT_REVISION, workspace=True)
    with tempfile.TemporaryDirectory(prefix=".zh-native-terminal-", dir=target.parent) as work:
        env = {**build_env, "ARCUM_NATIVE_OFFLINE":"1", "CARGO_TARGET_DIR":str(target),
               "ARCUM_NATIVE_ARTIFACT_MESSAGES":"1"}
        result = subprocess.run(["sh",str(app/"scripts/build-native-grid.sh"),str(Path(work)/"build")],
                                cwd=source,env=env,capture_output=True,text=True,timeout=240)
        if result.returncode:
            raise RuntimeError("selected native Terminal build failed: " + result.stderr[-2000:])
        names = {"arcum-zh-host", "zh-t4-worker"}
        found = {}
        for event in cargo_events(result.stdout):
            name = event.get("target", {}).get("name")
            if name not in names or not event.get("executable"):
                continue
            assert name not in found and "arcum-zh-host" in event["package_id"]
            found[name] = event
        assert set(found) == names
        for name, event in found.items():
            artifact=(target/"release"/name).resolve(strict=True)
            assert Path(event["executable"]).resolve(strict=True) == artifact
            assert artifact.is_relative_to(target) and artifact.name==name
            built[name]=artifact,{"package_id":"arcum-zh-host native-grid",
                "manifest":"apps/arcum-terminal-v4/Cargo.native.toml",
                "manifest_sha256":sha(native_manifest),"host_manifest_sha256":sha(native_host_manifest),
                "lock_sha256":sha(native_lock),"features":["native-grid"],
                "resolved_features":verify_artifact_features(event, ["native-grid"]),
                "artifact_fresh":event["fresh"],
                "grid_client_revision": GRID_HISTORY_CLIENT_REVISION,"sha256":sha(artifact)}
    if legacy:
        # Standalone native configuration validator is built from its own
        # exact locked integration crate, with no network or fallback client.
        validator_manifest = source / "integrations/terminal-native/Cargo.toml"
        validator_lock = validator_manifest.with_name("Cargo.lock")
        assert sha(validator_manifest) == LEGACY_VALIDATOR_MANIFEST and sha(validator_lock) == LEGACY_VALIDATOR_LOCK
        dep = tomllib.loads(validator_manifest.read_text())["dependencies"]["libssdb"]
        assert dep["git"] == GRID_REPOSITORY and dep["rev"] == GRID_HISTORY_CLIENT_REVISION
        client_sources = [p["source"] for p in tomllib.loads(validator_lock.read_text())["package"] if p["name"] == "libssdb"]
        assert client_sources == [f"git+{GRID_REPOSITORY}?rev={GRID_HISTORY_CLIENT_REVISION}#{GRID_HISTORY_CLIENT_REVISION}"]
        command = [str(cargo), "build", "--locked", "--offline", "--release",
                   "--manifest-path", str(validator_manifest), "--target-dir", str(target),
                   "--package", "zh-terminal-native", "--bin", "validate_staged_configuration",
                   "--bin", "probe_ordinary_recovery", "--message-format=json"]
        result = subprocess.run(command, cwd=source, env=build_env, capture_output=True, text=True, timeout=240)
        if result.returncode:
            raise RuntimeError("selected native configuration validator build failed: " + result.stderr[-2000:])
        names = {"validate_staged_configuration", "probe_ordinary_recovery"}
        found = {}
        for event in cargo_events(result.stdout):
            name = event.get("target", {}).get("name")
            if not event.get("executable") or name not in names:
                continue
            assert "zh-terminal-native" in event["package_id"] and name not in found
            artifact = Path(event["executable"]).resolve(strict=True)
            assert artifact.is_relative_to(target) and artifact.name == name
            found[name] = artifact, {"package_id": event["package_id"],
                "manifest": "integrations/terminal-native/Cargo.toml", "manifest_sha256": sha(validator_manifest),
                "lock_sha256": sha(validator_lock), "grid_client_revision": GRID_HISTORY_CLIENT_REVISION,
                "resolved_features": verify_artifact_features(event, []),
                "artifact_fresh": event["fresh"], "sha256": sha(artifact)}
        assert set(found) == names and not set(built).intersection(found)
        built.update(found)
    assert amf_runtime_features == AMF_RUNTIME_FEATURES
    assert sha(cargo) == toolchain["cargo"]["executable_sha256"]
    assert sha(rustc) == toolchain["rustc"]["executable_sha256"]
    assert sha(ssdb)==ssdb_pin
    assert sha(evidence)==evidence_pin
    built["ssdb"]=ssdb,{"source_revision":revision,"source_tree":engine_proof["source_tree"],"build_evidence_sha256":evidence_pin,"sha256":ssdb_pin}
    if witnessed and not legacy:
        built["ssdb"][1].update(witnessed_migration_native_qualified=True,
                                migration_test_log_sha256=STARTUP_MIGRATION_LOG if startup else WITNESSED_MIGRATION_LOG)
    if startup:
        built["ssdb"][1].update(startup_regressions_passed=3,
                                startup_test_log_sha256=STARTUP_REGRESSION_LOG,
                                peer_failure_test_log_sha256=STARTUP_PEER_LOG,
                                migration_test_payload_bytes=65555, full_size_verified=False)
    if legacy:
        assert sha(legacy_stage) == legacy_cli
        built["ssdb"][1].update(legacy_route_qualified=True, ordinary_route_fixture_only=True,
                                actual_live_legacy_replica_adopted=False, critical_vault_qualified=False,
                                legacy_route_test_log_sha256=legacy_route_log,
                                legacy_adoption_cli_test_log_sha256=legacy_adoption_log,
                                legacy_export_test_log_sha256=legacy_export_log,
                                full_test_log_sha256=legacy_full_log, tests_passed=legacy_tests,
                                full_size_verified=False, startup_fixed_full_size_log_sha256=STARTUP_FIXED_FULL_SIZE_LOG)
        built["ssdb-legacy-stage"] = legacy_stage, {"source_revision": revision, "source_tree": expected_tree,
            "build_evidence_sha256": evidence_pin, "sha256": legacy_cli}
        if critical:
            built["ssdb"][1].update(critical_fence_quarantine_verified=True,
                critical_fence_readback_verified=True, critical_fence_cli_verified=True,
                critical_fence_cli_log_sha256=CRITICAL_FENCE_CLI_LOG,
                critical_zero_readback_log_sha256=CRITICAL_ZERO_READBACK_LOG)
    assert git(source,"rev-parse","HEAD")==commit
    assert git(source,"rev-parse","HEAD^{tree}")==tree
    assert not git(source,"status","--porcelain")
    # All selected builds and pins are complete before creating the stage.
    stage.mkdir(mode=0o700)
    bin_dir=stage/"bin";bin_dir.mkdir(mode=0o700)
    for name,(artifact,record) in built.items():
        dest=bin_dir/name;shutil.copyfile(artifact,dest);dest.chmod(0o755)
        assert sha(dest)==record["sha256"]
    scripts={}
    launchers = [
        ("zero-horizon-terminal-v4","scripts/zero-horizon-terminal-v4"),
        ("zero-horizon-tls-proxy","scripts/zero-horizon-tls-proxy"),
        ("zero-horizon-panel","scripts/zero-horizon-panel"),
        ("verify-phase8-lab.py","scripts/lab/verify-phase8-lab.py")]
    if legacy:
        launchers += [("prepare-phase8-legacy-replica.py","scripts/lab/prepare-phase8-legacy-replica.py"),
                      ("verify-phase8-legacy-replica.py","scripts/lab/verify-phase8-legacy-replica.py"),
                      ("stage-phase8-legacy-native-config.py","scripts/lab/stage-phase8-legacy-native-config.py"),
                      ("prepare-phase8-legacy-native-plan.py","scripts/lab/prepare-phase8-legacy-native-plan.py")]
    if critical:
        launchers += [("capture-phase8-rollback.py", "scripts/lab/capture-phase8-rollback.py"),
                      ("ssdb-evidence.py", "scripts/lab/ssdb-evidence.py"),
                      ("verify-phase8-critical-fence.py", "scripts/lab/verify-phase8-critical-fence.py")]
    for name,relative in launchers:
        body=subprocess.check_output(["git","-C",str(source),"show","HEAD:"+relative])
        dest=bin_dir/name;dest.write_bytes(body);dest.chmod(0o755);scripts[name]=sha(dest)
    receipt={"label":"AI work, NOT RELEASE, not independently reviewed by a human specialist",
        "mode":mode,"commit":commit,"tree":tree,
        "canonical_grid_revision":revision,
        "terminal_grid_client_revision":GRID_HISTORY_CLIENT_REVISION,
        "artifacts":{name:record for name,(_,record) in built.items()},
        "build_provenance":{"format":"cargo-resolved-artifact-v1", "toolchain":toolchain,
                            "amf_canonical_runtime_features":amf_runtime_features},
        "launcher_sha256":scripts,"release_signed":False,"activation_authorized":False,
        "anp_production_ready":False}
    with (stage/"build-receipt.json").open("x") as out:
        json.dump(receipt,out,indent=2,sort_keys=True);out.write("\n")
    print(json.dumps(receipt,sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=("platform-owned-native-grid","platform-owned-native-witnessed-grid","platform-owned-native-witnessed-startup-grid","platform-owned-native-witnessed-legacy-grid", "platform-owned-native-witnessed-critical-fence-grid"))
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--stage", required=True, type=Path)
    parser.add_argument("--native-ssdb", required=True, type=Path)
    parser.add_argument("--native-ssdb-sha256", required=True)
    parser.add_argument("--native-ssdb-evidence", required=True, type=Path)
    parser.add_argument("--native-ssdb-evidence-sha256", required=True)
    parser.add_argument("--native-legacy-stage", type=Path)
    parser.add_argument("--native-legacy-stage-sha256")
    args = parser.parse_args()
    assert os.geteuid() != 0, "do not run build/staging as root"
    source = args.source.resolve(strict=True)
    target = args.target.resolve()
    stage = args.stage.absolute()
    assert not stage.exists() and not stage.is_symlink()
    assert stage.parent.resolve(strict=True) == stage.parent
    assert not git(source, "status", "--porcelain"), "source checkout must be clean"
    commit = git(source, "rev-parse", "HEAD")
    tree = git(source, "rev-parse", "HEAD^{tree}")
    target.mkdir(parents=True, exist_ok=True)
    marker = target / ".zh-terminal-host-mode"
    # Both explicit native engine evidence profiles compile the exact same
    # CPU-only Rust features and client revisions. External engine bytes
    # are copied by receipt pin, not built in this target. Preserve the
    # original compile-mode marker; no other variant can reuse it.
    compile_mode = "platform-owned-native-grid"

    try:
        with marker.open("x") as out:
            out.write(compile_mode + "\n")
    except FileExistsError:
        assert marker.read_text().strip() == compile_mode, "refuse cross-variant target reuse"
    stage_platform_native(source,target,stage,commit,tree,args.native_ssdb,args.native_ssdb_sha256,args.native_ssdb_evidence,args.native_ssdb_evidence_sha256,mode=args.mode,legacy_stage=args.native_legacy_stage,legacy_stage_pin=args.native_legacy_stage_sha256)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("optimized Python is unsupported for checked staging")
    os.umask(0o077)
    main()

