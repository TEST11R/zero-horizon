"""Synthetic lab signature over actual startup-fixed witnessed GRID binary.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import hashlib, json, os, runpy, shutil, stat, subprocess, tempfile
from pathlib import Path

v=runpy.run_path(str(Path(__file__).resolve().with_name("verify-phase8-lab.py")))
p=runpy.run_path(str(Path(__file__).resolve().with_name("prepare-native-lab-package.py")))
digest=lambda data:hashlib.sha256(data).hexdigest()
engine=Path(os.environ["ARCUM_STARTUP_WITNESSED_ENGINE"])
assert engine.is_absolute() and digest(engine.read_bytes())==v["STARTUP_GRID_BINARY"]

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
    for name in v["NATIVE_EXEC"]:
        (bins/name).write_bytes(("fixture:"+name).encode())
    shutil.copyfile(engine,bins/"ssdb")
    observed={name:digest((bins/name).read_bytes()) for name in v["NATIVE_EXEC"]}
    receipt={"mode":"platform-owned-native-witnessed-startup-grid","commit":"a"*40,"tree":"b"*40,
        "canonical_grid_revision":v["STARTUP_GRID_REVISION"],"terminal_grid_client_revision":v["NATIVE_HISTORY_CLIENT"],
        "release_signed":False,"activation_authorized":False,"anp_production_ready":False,
        "artifacts":{n:{"sha256":observed[n]} for n in v["NATIVE_ARTIFACTS"]},
        "launcher_sha256":{n:observed[n] for n in v["NATIVE_LAUNCHERS"]}}
    for n in ("mini-horizon-runtime-amf","zh-segmented-import"):
        receipt["artifacts"][n]["features"]=["external-auth","native-durable"]
    for n in ("arcum-zh-host","zh-t4-worker"):
        receipt["artifacts"][n].update(features=["native-grid"],grid_client_revision=v["NATIVE_HISTORY_CLIENT"])
    receipt["artifacts"]["ssdb"].update(source_revision=v["STARTUP_GRID_REVISION"],source_tree=v["STARTUP_GRID_TREE"],
        build_evidence_sha256=v["STARTUP_ENGINE_EVIDENCE"],witnessed_migration_native_qualified=True,migration_test_log_sha256=v["STARTUP_MIGRATION_LOG"], startup_regressions_passed=3,startup_test_log_sha256=v["STARTUP_REGRESSION_LOG"],peer_failure_test_log_sha256=v["STARTUP_PEER_LOG"],migration_test_payload_bytes=65555,full_size_verified=False)
    runpy.run_path(str(Path(__file__).resolve().with_name("_test-build-provenance-fixture.py")))["add"](receipt)
    rp=stage/"build-receipt.json";rp.write_text(json.dumps(receipt))
    log=root/"build.log";log.write_text("synthetic signature, actual qualified engine bytes\n")
    status=root/"stage.status";status.write_text("STAGE_EXIT=0\n")
    out=root/"unsigned"
    args=(stage,log,status,out,"a"*40,"b"*40,digest(rp.read_bytes()),digest(log.read_bytes()))
    reject(lambda:p["prepare"](*args))
    assert not out.exists()
    manifest_pin=p["prepare"](*args,profile="native-witnessed-startup-grid")
    assert all(stat.S_IMODE((out/n).stat().st_mode)==0o600 for n in v["NATIVE_FILES"]|{"SHA256SUMS"})
    assert not (out/v["SIG"]).exists()
    subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(out/"SHA256SUMS"),"-out",str(out/v["SIG"])],check=True)
    sig_pin=digest((out/v["SIG"]).read_bytes())
    # Preflight must select the supplied exact package, never old hardcoded
    # evidence, and must not interpret a missing signature as qualification.
    check=v["current_candidate_check"]
    profile="native-witnessed-startup-grid"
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
    dst=v["stage"](out,root,pub,manifest_pin=manifest_pin,signature_pin=sig_pin,profile="native-witnessed-startup-grid")
    assert digest((dst/"ssdb").read_bytes())==v["STARTUP_GRID_BINARY"]
    # Same signed-candidate gate; explicit engine, source tree and witnessed
    # migration evidence remain distinct from the older native profile.
    verify=v["verify_native_receipt"]
    verify(receipt,observed,"native-witnessed-startup-grid")
    reject(lambda:verify(receipt,observed,"native-grid"))
    reject(lambda:verify(receipt,observed,"native-witnessed-grid"))
    rec=receipt["artifacts"]["ssdb"]
    original=rec["source_tree"];rec["source_tree"]="0"*40;reject(lambda:verify(receipt,observed,"native-witnessed-startup-grid"));rec["source_tree"]=original
    original=rec["migration_test_log_sha256"];rec["migration_test_log_sha256"]="0"*64;reject(lambda:verify(receipt,observed,"native-witnessed-startup-grid"));rec["migration_test_log_sha256"]=original
    receipt["activation_authorized"]=True;reject(lambda:verify(receipt,observed,"native-witnessed-startup-grid"));receipt["activation_authorized"]=False
    bad=dict(observed);bad["ssdb"]="0"*64;reject(lambda:verify(receipt,bad,"native-witnessed-startup-grid"))
    for field,bad_value in (("startup_regressions_passed",2),("startup_test_log_sha256","0"*64),("peer_failure_test_log_sha256","0"*64),("build_evidence_sha256","0"*64),("migration_test_payload_bytes",20635145),("full_size_verified",True)):
        original=rec[field];rec[field]=bad_value;reject(lambda:verify(receipt,observed,"native-witnessed-startup-grid"));rec[field]=original
    print("WITNESSED_STARTUP_PROFILE_PASS actual engine exact pin, unsigned inert writable package, synthetic signature, old profile and altered custody refused")
