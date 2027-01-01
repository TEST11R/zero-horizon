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
    # Point-of-use diagnostics must reverify the private staged copy,
    # not reopen mutable candidate bytes or trust a staged public key.
    check = v["current_candidate_check"]
    def recheck(m_pin=m, s_pin=s, commit="a"*40, tree="b"*40,
                path=verified, key=pub, profile="native-grid"):
        return check(path, m_pin, s_pin, profile, public=key,
                     private_source=True, commit_pin=commit, tree_pin=tree)
    assert recheck() == "private staged signature and files reverified, lab only"
    reject(lambda:recheck(commit="c"*40))
    reject(lambda:recheck(tree="c"*40))
    reject(lambda:recheck(m_pin="0"*64))
    reject(lambda:recheck(s_pin="0"*64))
    reject(lambda:recheck(path=source))
    reject(lambda:recheck(profile="legacy"))
    badkey=root/"bad.pub";badkey.write_bytes(b"not the pinned key")
    reject(lambda:recheck(key=badkey))
    alias=root/"stage-alias";alias.symlink_to(verified,target_is_directory=True)
    reject(lambda:recheck(path=alias))
    verified.chmod(0o750);reject(recheck);verified.chmod(0o700)
    for name in ("ssdb",v["SIG"],"SHA256SUMS","owner.pub"):
        path=verified/name; original=path.read_bytes()
        mode=path.stat().st_mode & 0o777
        path.chmod(0o600);path.write_bytes(bytes([original[0]^1])+original[1:])
        path.chmod(mode);reject(recheck);path.chmod(0o600);path.write_bytes(original)
        path.chmod(mode)
        path.chmod(0o600);reject(recheck);path.chmod(mode)
    extra=verified/"SIGNATURE-NOTE.txt";extra.write_bytes(b"not a staged member")
    reject(recheck);extra.unlink()
    victim=verified/"ssdb";original=victim.read_bytes();victim.unlink()
    reject(recheck)
    victim.symlink_to(source/"ssdb");reject(recheck);victim.unlink()
    os.link(source/"ssdb",victim);reject(recheck);victim.unlink()
    victim.write_bytes(original);victim.chmod(0o500)
    assert recheck().startswith("private staged")
    srcbytes=(source/"ssdb").read_bytes();(source/"ssdb").write_bytes(b"later shared mutation")
    assert recheck().startswith("private staged")
    reject(native);(source/"ssdb").write_bytes(srcbytes)

    # Deterministic concurrent source mutations between signature staging
    # and payload copying. Never patch production globals; isolated runpy
    # module only. Exact added membership must be rejected, not ignored.
    globals_v=v["verify"].__globals__
    writer=globals_v["private_write"]
    def mutate_payload(fd,name,data,mode):
        writer(fd,name,data,mode)
        if name=="SHA256SUMS":
            (source/"ssdb").write_bytes(b"changed between verification and copy")
    globals_v["private_write"]=mutate_payload
    try: reject(native)
    finally:
        globals_v["private_write"]=writer
        (source/"ssdb").write_bytes(srcbytes)
    def add_member(fd,name,data,mode):
        writer(fd,name,data,mode)
        if name=="SHA256SUMS":
            (source/"SIGNATURE-NOTE.txt").write_bytes(b"concurrently added")
    globals_v["private_write"]=add_member
    try: reject(native)
    finally:
        globals_v["private_write"]=writer
        (source/"SIGNATURE-NOTE.txt").unlink()
    detached=root/"detached-source"
    def replace_source_path(fd,name,data,mode):
        writer(fd,name,data,mode)
        if name=="SHA256SUMS":
            source.rename(detached)
            source.symlink_to(detached,target_is_directory=True)
    globals_v["private_write"]=replace_source_path
    try: reject(native)
    finally:
        globals_v["private_write"]=writer
        source.unlink()
        detached.rename(source)
    assert not list(root.glob(".pending-*"))
    assert recheck().startswith("private staged")

    # Same-byte path substitution at the reader's final identity check
    # must be rejected even though a hash alone would not distinguish it.
    sourcefd=v["directory"](source)
    original_stat=os.stat
    def substitute(name,*args,**kwargs):
        if name=="ssdb" and kwargs.get("dir_fd")==sourcefd:
            os.rename("ssdb","ssdb.old",src_dir_fd=sourcefd,dst_dir_fd=sourcefd)
            (source/"ssdb").write_bytes(srcbytes)
        return original_stat(name,*args,**kwargs)
    os.stat=substitute
    try: reject(lambda:v["read"](sourcefd,"ssdb",32 << 20))
    finally:
        os.stat=original_stat
        os.close(sourcefd)
        (source/"ssdb").unlink()
        (source/"ssdb.old").rename(source/"ssdb")

    # Diagnostic option does not accept incomplete source/backup selection.
    # These parser failures occur before any historical artifact checks.
    for args in (["--private-staged-candidate"],
                 ["--candidate-source-commit","a"*40]):
        try: v["preflight"](args)
        except SystemExit as exc: assert exc.code==2
        else: raise AssertionError("incomplete diagnostic selection accepted")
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
    print("NATIVE-PROFILE-SIGNATURE-PASS exact Ed25519 signature/checksums; private-stage recheck, key/ref/membership/mode/link/path substitution and concurrent mutation refusal; wrong profile/features/receipt/activation refusal")
