#!/usr/bin/python3
"""AI work, NOT RELEASE, not independently reviewed by a human specialist.
Synthetic cross-repository fixture ONLY. Generates transient synthetic signer;
never selects a real owner key or accepts a live replica.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import time

def load(name,relative):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(relative))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
fmod=load("fixture","test-stage-phase8-legacy-native-config.py")
verify=load("critical","verify-phase8-critical-fence.py")
L=verify.L

def prepare(out):
    out.mkdir(mode=0o700)
    f=fmod.Migration("test_signed_stage_preserves_all_fields_and_no_signer")
    f.setUp()
    try:
        rep=out/"replica"
        shutil.copytree(f.replica,rep,copy_function=shutil.copy2)
        def read(name): return json.loads((rep/name).read_bytes())
        def write(name,v): (rep/name).write_bytes(fmod.encode(v))
        ids=read("ids.json")
        ids["ship"]="synthetic-ship"
        write("ids.json",ids)
        vault="db-vault/apps/vault"
        desc=read(vault+"/connection")
        desc["building"]=[3]*16
        desc["flat"]=[5]*16
        for t in desc["tables"]:
            t["id"],t["revision"]=(2,2) if t["name"]=="records" else (9,3)
        write(vault+"/connection",desc)
        bridge=read("bridge.json")
        bridge["vault"]["route"]["identity"]={k:desc[k] for k in ("building","flat","principal","epoch","policy_epoch")}
        write("bridge.json",bridge)
        table=read(vault+"/tables/vault-v1.json")
        table["rows"]["1"]["values"][1]={"Text":"synthetic-ship"}
        write(vault+"/tables/vault-v1.json",table)
        now=int(time.time()*1000)
        raw,_=L.prepare_unsigned_manifest(rep,str(f.old),4,now_ms=now)
        signature=f.sign(raw)
        L.verify_replica(rep,raw,signature,f.pub,f.key_pin,now_ms=now)
        for name,data in [("manifest.json",raw),("manifest.sig",signature),
                          ("synthetic-owner.pub",f.pub),("synthetic-key-pin",f.key_pin.encode())]:
            fmod.write(out/name,data)
        print(json.dumps({"source_manifest_sha256":hashlib.sha256(raw).hexdigest(),
                          "source_expires_ms":json.loads(raw)["expires_ms"],
                          "source_issued_ms":now}))
    finally:
        f.tearDown()
        f.doCleanups()

def check(root, actual_path, actual_pin, current_path, current_pin):
    raw=(root/"manifest.json").read_bytes()
    sig=(root/"manifest.sig").read_bytes()
    pub=(root/"synthetic-owner.pub").read_bytes()
    key_pin=(root/"synthetic-key-pin").read_text()
    replica=root/"replica"
    manifest=L.strict_json(raw)
    origin=Path(manifest["origin_root"])
    assert origin.name=="original-unavailable" and origin.parent.name.startswith("zh-native-stage-fixture-")
    assert manifest["generation"]==4
    exported=L.verify_replica(replica,raw,sig,pub,key_pin)
    source, floor, tables, fence=verify.source_contract(replica,raw,exported)
    assert source=={"building":"03"*16,"flat":"05"*16,"epoch":1}
    assert floor==3 and [t["id"] for t in tables]==[2,9] and [t["revision"] for t in tables]==[2,3]
    assert fence["ship_sha256"]==L.digest(b"synthetic-ship")
    actual=verify.pinned_doc(actual_path,actual_pin)
    current=verify.pinned_doc(current_path,current_pin)
    receipt=verify.verify(replica,raw,sig,pub,key_pin,actual,actual_pin,current,current_pin)
    assert receipt["native_quarantine_metadata_verified"] and not receipt["active_vault_descriptor_present"]
    assert not receipt["credential_access_authorized"] and not receipt["serving_authorized"] and not receipt["activation_authorized"]
    assert "connection" not in receipt and "pin" not in receipt
    print("SYNTHETIC_COMBINED_CRITICAL_CUSTODY_PASS source="+receipt["source_manifest_sha256"]
          +" readback="+actual_pin+" independent_current="+current_pin
          +" receipt_sha256="+L.digest(verify.stage.encode(receipt))+" serving_authorized=false")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    make=sub.add_parser("prepare")
    make.add_argument("fixture",type=Path)
    read=sub.add_parser("verify")
    read.add_argument("fixture",type=Path)
    read.add_argument("readback",type=Path)
    read.add_argument("readback_pin")
    read.add_argument("current_pins",type=Path)
    read.add_argument("current_pin")
    args=p.parse_args()
    if not __debug__:
        raise SystemExit("synthetic checks require assertions")
    if args.command=="prepare":
        old=os.umask(0o077)
        try:
            prepare(args.fixture)
        finally:
            os.umask(old)
    else:
        check(args.fixture,args.readback,args.readback_pin,args.current_pins,args.current_pin)

if __name__=="__main__":
    main()
