"""AI work, NOT RELEASE, not independently reviewed by a human specialist.
Synthetic signatures only. Never use the installed lab private key.
"""
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import os

v = runpy.run_path(str(Path(__file__).resolve().with_name("verify-phase8-lab.py")))
stage = v["stage"]
digest = lambda b: hashlib.sha256(b).hexdigest()
GRID = "2e42809b6bc81d92618fc3add7f74e2e6f01724f"

def reject(fn):
    try:
        fn()
    except (OSError, ValueError, subprocess.SubprocessError):
        return
    raise AssertionError("unsafe native profile accepted")

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    key = root / "synthetic.key"
    pub = root / "synthetic.pub"
    subprocess.run(["/usr/bin/openssl","genpkey","-algorithm","ED25519","-out",str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    subprocess.run(["/usr/bin/openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    der = subprocess.check_output(["/usr/bin/openssl","pkey","-pubin","-in",str(pub),"-outform","DER"])
    # This only changes the isolated test module's synthetic key pins.
    v["verify"].__globals__["KEY"] = digest(pub.read_bytes())
    v["verify"].__globals__["RAW_KEY"] = digest(der[-32:])
    source = root / "native"
    source.mkdir(mode=0o700)
    for name in v["NATIVE_FILES"] - {"build-receipt.json"}:
        (source / name).write_bytes(("synthetic-test-only:" + name).encode())
    receipt = {"mode":"platform-owned-native-grid","canonical_grid_revision":GRID,
               "commit":"a"*40,"tree":"b"*40,
               "launcher_sha256":{name:digest((source/name).read_bytes()) for name in v["NATIVE_LAUNCHERS"]},
               "release_signed":False,"activation_authorized":False,"anp_production_ready":False,
               "artifacts":{name:{"sha256":digest((source/name).read_bytes())} for name in v["NATIVE_ARTIFACTS"]}}
    receipt["artifacts"]["mini-horizon-runtime-amf"]["features"]=["external-auth","native-durable"]
    receipt["artifacts"]["zh-segmented-import"]["features"]=["external-auth","native-durable"]
    receipt["terminal_grid_client_revision"]=v["NATIVE_HISTORY_CLIENT"]
    for name in ("arcum-zh-host","zh-t4-worker"):
        receipt["artifacts"][name]["features"]=["native-grid"]
        receipt["artifacts"][name]["grid_client_revision"]=v["NATIVE_HISTORY_CLIENT"]
    receipt["artifacts"]["ssdb"]["source_revision"]=GRID
    receipt["artifacts"]["ssdb"]["source_tree"]="5a81d9b94b60434992d8c502dadcd757aef6ae2f"
    receipt["artifacts"]["ssdb"]["build_evidence_sha256"]="1"*64
    def sign():
        (source/"build-receipt.json").write_text(json.dumps(receipt,sort_keys=True))
        manifest="".join(digest((source/name).read_bytes())+"  "+name+"\n" for name in sorted(v["NATIVE_FILES"]))
        (source/"SHA256SUMS").write_text(manifest)
        subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(source/"SHA256SUMS"),"-out",str(source/v["SIG"])],check=True)
        return digest((source/"SHA256SUMS").read_bytes()),digest((source/v["SIG"]).read_bytes())
    m,s = sign()
    def native(m=m,s=s):return stage(source,root,pub,manifest_pin=m,signature_pin=s,profile="native-grid")
    verified=native()
    assert (verified/"ssdb").read_bytes()==(source/"ssdb").read_bytes()
    reject(lambda:stage(source,root,pub,manifest_pin=m,signature_pin=s))
    reject(lambda:native("0"*64,s))
    p=source/"ssdb";original=p.read_bytes();p.write_bytes(b"tampered")
    reject(native);p.write_bytes(original)
    p=source/"zh-t4-worker";original=p.read_bytes();p.unlink();reject(native);p.write_bytes(original)
    extra=source/"plugin";extra.write_bytes(b"unexpected");reject(native);extra.unlink()
    receipt["artifacts"]["mini-horizon-runtime-amf"]["features"]=["external-auth","r2d2-provider"]
    m2,s2=sign();reject(lambda:native(m2,s2))
    receipt["artifacts"]["mini-horizon-runtime-amf"]["features"]=["external-auth","native-durable"]
    receipt["terminal_grid_client_revision"]=GRID;m2,s2=sign();reject(lambda:native(m2,s2))
    receipt["terminal_grid_client_revision"]=v["NATIVE_HISTORY_CLIENT"]
    receipt["artifacts"]["zh-t4-worker"]["grid_client_revision"]=GRID;m2,s2=sign();reject(lambda:native(m2,s2))
    receipt["artifacts"]["zh-t4-worker"]["grid_client_revision"]=v["NATIVE_HISTORY_CLIENT"]
    receipt["activation_authorized"]=True;m2,s2=sign();reject(lambda:native(m2,s2))
    receipt["activation_authorized"]=False
    receipt["artifacts"]["ssdb"]["sha256"]="0"*64;m2,s2=sign();reject(lambda:native(m2,s2))
    receipt["artifacts"]["ssdb"]["sha256"]=digest((source/"ssdb").read_bytes())
    receipt["launcher_sha256"]["zero-horizon-panel"]="0"*64;m2,s2=sign();reject(lambda:native(m2,s2))
    assert not list(root.glob(".pending-*"))
    print("NATIVE-PROFILE-SIGNATURE-PASS exact Ed25519 signature and checksums; profile, tamper, missing/extra, wrong features, receipt and activation refusal")
