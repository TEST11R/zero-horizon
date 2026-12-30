"""Synthetic lab signature over actual legacy-adoption GRID engine and CLI.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import hashlib, json, os, runpy, shutil, stat, subprocess, tempfile
from pathlib import Path

v=runpy.run_path(str(Path(__file__).resolve().with_name("verify-phase8-lab.py")))
p=runpy.run_path(str(Path(__file__).resolve().with_name("prepare-native-lab-package.py")))
digest=lambda data:hashlib.sha256(data).hexdigest()
engine=Path(os.environ["ARCUM_CRITICAL_WITNESSED_ENGINE"])
assert engine.is_absolute() and digest(engine.read_bytes())==v["CRITICAL_GRID_BINARY"]
cli=Path(os.environ["ARCUM_CRITICAL_STAGE_BINARY"])
assert cli.is_absolute() and digest(cli.read_bytes())==v["CRITICAL_STAGE_BINARY"]
validator=Path(os.environ["ARCUM_LEGACY_CONFIG_VALIDATOR"])
assert validator.is_absolute() and validator.is_file()
probe=Path(os.environ["ARCUM_LEGACY_READBACK_PROBE"])
assert probe.is_absolute() and probe.is_file()

def reject(call):
    try:
        call()
    except (ValueError,OSError,subprocess.SubprocessError):
        return
    raise AssertionError("witnessed profile accepted a mismatched custody input")

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    key=root/"fixture.key";pub=root/"fixture.pub"
    subprocess.run(["/usr/bin/openssl","genpkey","-algorithm","ED25519","-out",str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    subprocess.run(["/usr/bin/openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    der=subprocess.check_output(["/usr/bin/openssl","pkey","-pubin","-in",str(pub),"-outform","DER"])
    v["verify"].__globals__["KEY"]=digest(pub.read_bytes())
    v["verify"].__globals__["RAW_KEY"]=digest(der[-32:])
    stage=root/"stage";stage.mkdir();bins=stage/"bin";bins.mkdir()
    for name in v["CRITICAL_EXEC"]:
        (bins/name).write_bytes(("fixture:"+name).encode())
    shutil.copyfile(engine,bins/"ssdb")
    shutil.copyfile(cli,bins/"ssdb-legacy-stage")
    shutil.copyfile(validator,bins/"validate_staged_configuration")
    shutil.copyfile(probe,bins/"probe_ordinary_recovery")
    observed={name:digest((bins/name).read_bytes()) for name in v["CRITICAL_EXEC"]}
    receipt={"mode":"platform-owned-native-witnessed-critical-fence-grid","commit":"a"*40,"tree":"b"*40,
        "canonical_grid_revision":v["CRITICAL_GRID_REVISION"],"terminal_grid_client_revision":v["NATIVE_HISTORY_CLIENT"],
        "release_signed":False,"activation_authorized":False,"anp_production_ready":False,
        "artifacts":{n:{"sha256":observed[n]} for n in v["LEGACY_ARTIFACTS"]},
        "launcher_sha256":{n:observed[n] for n in v["CRITICAL_LAUNCHERS"]}}
    for n in ("mini-horizon-runtime-amf","zh-segmented-import"):
        receipt["artifacts"][n]["features"]=["external-auth","native-durable"]
    for n in ("arcum-zh-host","zh-t4-worker"):
        receipt["artifacts"][n].update(features=["native-grid"],grid_client_revision=v["NATIVE_HISTORY_CLIENT"])
    receipt["artifacts"]["ssdb"].update(source_revision=v["CRITICAL_GRID_REVISION"],source_tree=v["CRITICAL_GRID_TREE"],
        build_evidence_sha256=v["CRITICAL_ENGINE_EVIDENCE"],legacy_route_qualified=True,
        ordinary_route_fixture_only=True,actual_live_legacy_replica_adopted=False,critical_vault_qualified=False,
        legacy_route_test_log_sha256=v["CRITICAL_ROUTE_LOG"],
        legacy_adoption_cli_test_log_sha256=v["CRITICAL_ADOPTION_LOG"],legacy_export_test_log_sha256=v["CRITICAL_EXPORT_LOG"],
        full_test_log_sha256=v["CRITICAL_FULL_TEST_LOG"],tests_passed=v["CRITICAL_TESTS"],
        startup_fixed_full_size_log_sha256=v["STARTUP_FIXED_FULL_SIZE_LOG"],full_size_verified=False,
        critical_fence_quarantine_verified=True,critical_fence_readback_verified=True,critical_fence_cli_verified=True,
        critical_fence_cli_log_sha256=v["CRITICAL_FENCE_CLI_LOG"],critical_zero_readback_log_sha256=v["CRITICAL_ZERO_READBACK_LOG"])
    receipt["artifacts"]["ssdb-legacy-stage"].update(source_revision=v["CRITICAL_GRID_REVISION"],
        source_tree=v["CRITICAL_GRID_TREE"],build_evidence_sha256=v["CRITICAL_ENGINE_EVIDENCE"])
    for name in ("validate_staged_configuration","probe_ordinary_recovery"):
        receipt["artifacts"][name].update(manifest="integrations/terminal-native/Cargo.toml",
            grid_client_revision=v["NATIVE_HISTORY_CLIENT"],manifest_sha256=v["LEGACY_VALIDATOR_MANIFEST"],lock_sha256=v["LEGACY_VALIDATOR_LOCK"])
    runpy.run_path(str(Path(__file__).resolve().with_name("_test-build-provenance-fixture.py")))["add"](receipt)
    rp=stage/"build-receipt.json";rp.write_text(json.dumps(receipt))
    log=root/"build.log";log.write_text("synthetic signature, actual qualified engine bytes\n")
    status=root/"stage.status";status.write_text("STAGE_EXIT=0\n")
    out=root/"unsigned"
    args=(stage,log,status,out,"a"*40,"b"*40,digest(rp.read_bytes()),digest(log.read_bytes()))
    reject(lambda:p["prepare"](*args))
    assert not out.exists()
    manifest_pin=p["prepare"](*args,profile="native-witnessed-critical-fence-grid")
    assert all(stat.S_IMODE((out/n).stat().st_mode)==0o600 for n in v["CRITICAL_FILES"]|{"SHA256SUMS"})
    assert not (out/v["SIG"]).exists()
    subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(out/"SHA256SUMS"),"-out",str(out/v["SIG"])],check=True)
    sig_pin=digest((out/v["SIG"]).read_bytes())
    # Preflight must select the supplied exact package, never old hardcoded
    # evidence, and must not interpret a missing signature as qualification.
    check=v["current_candidate_check"]
    profile="native-witnessed-critical-fence-grid"
    sig=out/v["SIG"]; signature=sig.read_bytes(); sig.unlink()
    assert check(out,manifest_pin,sig_pin,profile,public=pub)=="signature missing; not qualified"
    sig.write_bytes(signature)
    assert check(out,manifest_pin,sig_pin,profile,public=pub)=="signature and files verified, lab only"
    reject(lambda:check(out,"0"*64,sig_pin,profile,public=pub))
    reject(lambda:check(out,manifest_pin,"0"*64,profile,public=pub))
    reject(lambda:check(out,manifest_pin,sig_pin,"native-grid",public=pub))
    assert v["exact_group"](None,None,None,None)
    assert v["exact_group"](out,manifest_pin,sig_pin,profile)
    assert not v["exact_group"](out,None,sig_pin,profile)
    assert not v["exact_group"](None,manifest_pin,sig_pin,profile)

    reject(lambda:v["stage"](out,root,pub,manifest_pin=manifest_pin,signature_pin=sig_pin,profile="native-grid"))
    dst=v["stage"](out,root,pub,manifest_pin=manifest_pin,signature_pin=sig_pin,profile="native-witnessed-critical-fence-grid")
    assert digest((dst/"ssdb").read_bytes())==v["CRITICAL_GRID_BINARY"]
    assert digest((dst/"ssdb-legacy-stage").read_bytes())==v["CRITICAL_STAGE_BINARY"]
    assert digest((dst/"validate_staged_configuration").read_bytes())==digest(validator.read_bytes())
    assert digest((dst/"probe_ordinary_recovery").read_bytes())==digest(probe.read_bytes())
    # Same signed-candidate gate; explicit engine, source tree and witnessed
    # migration evidence remain distinct from the older native profile.
    verify=v["verify_native_receipt"]
    verify(receipt,observed,"native-witnessed-critical-fence-grid")
    reject(lambda:verify(receipt,observed,"native-grid"))
    reject(lambda:verify(receipt,observed,"native-witnessed-grid"))
    reject(lambda:verify(receipt,observed,"native-witnessed-startup-grid"))
    reject(lambda:verify(receipt,observed,"native-witnessed-legacy-grid"))
    rec=receipt["artifacts"]["ssdb"]
    original=rec["source_tree"];rec["source_tree"]="0"*40;reject(lambda:verify(receipt,observed,"native-witnessed-critical-fence-grid"));rec["source_tree"]=original
    original=rec["legacy_route_test_log_sha256"];rec["legacy_route_test_log_sha256"]="0"*64;reject(lambda:verify(receipt,observed,"native-witnessed-critical-fence-grid"));rec["legacy_route_test_log_sha256"]=original
    receipt["activation_authorized"]=True;reject(lambda:verify(receipt,observed,"native-witnessed-critical-fence-grid"));receipt["activation_authorized"]=False
    bad=dict(observed);bad["ssdb"]="0"*64;reject(lambda:verify(receipt,bad,"native-witnessed-critical-fence-grid"))
    for field,bad_value in (("legacy_route_qualified",False),("ordinary_route_fixture_only",False),
                            ("actual_live_legacy_replica_adopted",True),("critical_vault_qualified",True),
                            ("critical_fence_quarantine_verified",False),("critical_fence_readback_verified",False),
                            ("critical_fence_cli_verified",False),("critical_fence_cli_log_sha256","0"*64),("critical_zero_readback_log_sha256","0"*64),("legacy_adoption_cli_test_log_sha256","0"*64),
                            ("legacy_export_test_log_sha256","0"*64),("full_test_log_sha256","0"*64),
                            ("build_evidence_sha256","0"*64),("tests_passed",v["CRITICAL_TESTS"]-1),
                            ("startup_fixed_full_size_log_sha256","0"*64),("full_size_verified",True)):
        original=rec[field];rec[field]=bad_value;reject(lambda:verify(receipt,observed,"native-witnessed-critical-fence-grid"));rec[field]=original
    bad=dict(observed);bad["ssdb-legacy-stage"]="0"*64
    reject(lambda:verify(receipt,bad,"native-witnessed-critical-fence-grid"))
    cli_record=receipt["artifacts"]["ssdb-legacy-stage"]
    for field,bad_value in (("source_revision","0"*40),("source_tree","0"*40),("build_evidence_sha256","0"*64)):
        original=cli_record[field];cli_record[field]=bad_value;reject(lambda:verify(receipt,observed,"native-witnessed-critical-fence-grid"));cli_record[field]=original
    val_record=receipt["artifacts"]["validate_staged_configuration"]
    old=val_record["grid_client_revision"];val_record["grid_client_revision"]="0"*40
    reject(lambda:verify(receipt,observed,"native-witnessed-critical-fence-grid"));val_record["grid_client_revision"]=old
    for field in ("manifest_sha256","lock_sha256"):
        old=val_record[field];val_record[field]="0"*64;reject(lambda:verify(receipt,observed,"native-witnessed-critical-fence-grid"));val_record[field]=old
    print("WITNESSED_CRITICAL_FENCE_PROFILE_PASS actual engine and adoption CLI exact pins, unsigned inert writable package, synthetic signature, old profile and altered custody refused")

