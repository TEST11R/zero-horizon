"""Unsigned native stage package admission, synthetic fixtures only."""
import json
import os
from pathlib import Path
import runpy
import tempfile

v = runpy.run_path(str(Path(__file__).resolve().with_name("verify-phase8-lab.py")))
p = runpy.run_path(str(Path(__file__).resolve().with_name("prepare-native-lab-package.py")))
digest = v["digest"]

def reject(call, output):
    try:
        call()
    except (ValueError, OSError):
        assert not output.exists()
        return
    raise AssertionError("unsafe unsigned stage accepted")

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    stage=root/"stage"; stage.mkdir()
    bins=stage/"bin"; bins.mkdir()
    for name in v["NATIVE_EXEC"]:
        (bins/name).write_bytes(("synthetic-only:"+name).encode())
    receipt={"mode":"platform-owned-native-grid","commit":"a"*40,"tree":"b"*40,
        "canonical_grid_revision":"2e42809b6bc81d92618fc3add7f74e2e6f01724f",
        "release_signed":False,"activation_authorized":False,"anp_production_ready":False,
        "artifacts":{name:{"sha256":digest((bins/name).read_bytes())} for name in v["NATIVE_ARTIFACTS"]},
        "launcher_sha256":{name:digest((bins/name).read_bytes()) for name in v["NATIVE_LAUNCHERS"]}}
    receipt["artifacts"]["mini-horizon-runtime-amf"]["features"]=["external-auth","native-durable"]
    receipt["artifacts"]["zh-segmented-import"]["features"]=["external-auth","native-durable"]
    receipt["terminal_grid_client_revision"]=v["NATIVE_HISTORY_CLIENT"]
    for name in ("arcum-zh-host","zh-t4-worker"):
        receipt["artifacts"][name]["features"]=["native-grid"]
        receipt["artifacts"][name]["grid_client_revision"]=v["NATIVE_HISTORY_CLIENT"]
    receipt["artifacts"]["ssdb"].update(source_revision=receipt["canonical_grid_revision"],
        source_tree="5a81d9b94b60434992d8c502dadcd757aef6ae2f",build_evidence_sha256="1"*64)
    runpy.run_path(str(Path(__file__).resolve().with_name("_test-build-provenance-fixture.py")))["add"](receipt)
    rp=stage/"build-receipt.json"; rp.write_text(json.dumps(receipt))
    log=root/"stage.log"; log.write_text("synthetic build log, not release evidence\n")
    status=root/"stage.status";status.write_text("STAGE_EXIT=0\n")
    receipt_pin=digest(rp.read_bytes());log_pin=digest(log.read_bytes())
    def prepare(output, commit="a"*40, receipt_hash=receipt_pin, log_hash=log_pin):
        return p["prepare"](stage,log,status,output,commit,"b"*40,receipt_hash,log_hash)
    out=root/"unsigned";pin=prepare(out)
    assert set(os.listdir(out)) == v["NATIVE_FILES"] | {"SHA256SUMS"}
    assert pin==digest((out/"SHA256SUMS").read_bytes())
    assert not (out/v["SIG"]).exists()
    assert all((out/name).stat().st_mode & 0o111 == 0 for name in v["NATIVE_EXEC"])
    bad=root/"bad"
    reject(lambda:prepare(bad,commit="c"*40),bad)
    reject(lambda:prepare(bad,receipt_hash="0"*64),bad)
    reject(lambda:prepare(bad,log_hash="0"*64),bad)
    original_receipt=rp.read_bytes()
    without_provenance=json.loads(original_receipt);without_provenance.pop("build_provenance")
    rp.write_text(json.dumps(without_provenance))
    reject(lambda:prepare(bad,receipt_hash=digest(rp.read_bytes())),bad)
    rp.write_bytes(original_receipt)
    status.write_text("STAGE_EXIT=1\n");reject(lambda:prepare(bad),bad);status.write_text("STAGE_EXIT=0\n")
    path=bins/"zero-horizon-panel"; original=path.read_bytes();path.write_bytes(b"changed")
    reject(lambda:prepare(bad),bad);path.write_bytes(original)
    extra=bins/"unexpected";extra.touch();reject(lambda:prepare(bad),bad);extra.unlink()
    # Hardlink refusal even for exact originally pinned bytes.
    alias=root/"hardlink-source";os.link(path,alias)
    reject(lambda:prepare(bad),bad);alias.unlink()
    # A late member appearing after initial inventory cannot be omitted.
    writer=p["prepare"].__globals__["v"]["private_write"]
    def add_member(fd,name,data,mode):
        writer(fd,name,data,mode)
        if name=="SHA256SUMS": extra.write_bytes(b"late mutation")
    p["prepare"].__globals__["v"]["private_write"]=add_member
    try: reject(lambda:prepare(bad),bad)
    finally:
        p["prepare"].__globals__["v"]["private_write"]=writer
        extra.unlink()
    path.unlink();path.symlink_to(root/"stage.log");reject(lambda:prepare(bad),bad)
    print("UNSIGNED-NATIVE-PACKAGE-PASS exact source/receipt, launcher and artifact hashes, stage result, no signature or execute bits; wrong pins/tamper/symlink refused")
