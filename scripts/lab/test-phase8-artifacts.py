"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import tempfile, os, runpy
from pathlib import Path
v = runpy.run_path(str(Path(__file__).with_name("verify-phase8-lab.py")))
def exercise(root):
    sha=v["digest"]
    files={n:("candidate:"+n).encode() for n in v["FILES"]}
    manifest=b"".join((sha(files[n])+"  "+n+"\n").encode() for n in sorted(files))
    retained={n:("retained:"+n).encode() for n in v["RETAINED"]}
    pins={n:sha(b) for n,b in retained.items()}
    expected=v["artifact_pins"](manifest,sha(manifest),pins)
    for member,name in v["INSTALL_MAP"].items():
        (root/name).write_bytes(files[member])
    for name,b in retained.items(): (root/name).write_bytes(b)
    observed={role:{"image":expected[name]} for role,name in v["IMAGE_ROLE"].items()}
    for role,name in v["SCRIPT_ROLE"].items(): observed[role]["script"]=expected[name]
    v["artifact_compare"](root,expected,observed)
    def refused(f):
        try: f()
        except (ValueError,OSError): return
        raise AssertionError("accepted invalid evidence")
    refused(lambda:v["artifact_pins"](manifest,"0"*64,pins))
    refused(lambda:v["artifact_pins"](manifest,sha(manifest),{k:z for k,z in pins.items() if k!="zh-t4-worker"}))
    runtime=root/"mini-horizon-runtime"
    original=runtime.read_bytes()
    runtime.write_bytes(b"ordinary runtime")
    refused(lambda:v["artifact_compare"](root,expected,observed))
    runtime.write_bytes(original)
    worker=root/"zh-t4-worker"
    worker.unlink()
    refused(lambda:v["artifact_compare"](root,expected,observed))
    worker.symlink_to(runtime)
    refused(lambda:v["artifact_compare"](root,expected,observed))
    worker.unlink()
    worker.write_bytes(retained["zh-t4-worker"])
    stale={**observed,"runtime":{"image":"0"*64}}
    refused(lambda:v["artifact_compare"](root,expected,stale))
    wrong={**observed,"panel":{"image":expected["python3"],"script":"0"*64}}
    refused(lambda:v["artifact_compare"](root,expected,wrong))
    v["artifact_compare"](root,expected,observed)
if __name__=="__main__":
    if not __debug__: raise SystemExit("assertions required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp: exercise(Path(tmp))
    print("PASS exact artifact map, seven negative cases, restored control")
