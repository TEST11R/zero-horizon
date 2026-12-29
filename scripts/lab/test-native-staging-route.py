"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import json
from pathlib import Path
import subprocess
import tempfile

installer=Path(__file__).resolve().parents[2]/"install.sh"
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    helper=root/"integrations/amf-upstream/host/scripts/stage-native-grid.py"
    helper.parent.mkdir(parents=True)
    helper.write_text("import json,sys\nprint(json.dumps(sys.argv[1:]))\n")
    base=["bash",str(installer),"--repo-dir",str(root),
          "--terminal-host-variant","platform-owned-native-grid",
          "--stage-terminal-host",str(root/"stage"),"--terminal-build-target",str(root/"target")]
    pins=["--native-ssdb",str(root/"ssdb"),"--native-ssdb-sha256","1"*64,
          "--native-ssdb-evidence",str(root/"evidence.json"),"--native-ssdb-evidence-sha256","2"*64]
    r=subprocess.run(base+pins,capture_output=True,text=True)
    assert r.returncode==0
    argv=json.loads(r.stdout)
    assert argv==["--source",str(root),"--mode","platform-owned-native-grid",
                 "--target",str(root/"target"),"--stage",str(root/"stage")]+pins
    assert not (root/"stage").exists()
    for i in range(0,len(pins),2):
        assert subprocess.run(base+pins[:i]+pins[i+2:],capture_output=True).returncode==2
    assert subprocess.run(["bash",str(installer),"--terminal-host-variant","platform-owned-native-grid"]+pins,capture_output=True).returncode==2
    for mode in ("platform-owned-native-witnessed-grid","platform-owned-native-witnessed-startup-grid"):
        selected=base.copy();selected[selected.index("platform-owned-native-grid")]=mode
        r=subprocess.run(selected+pins,capture_output=True,text=True)
        assert r.returncode==0
        assert json.loads(r.stdout)==["--source",str(root),"--mode",mode,
                                      "--target",str(root/"target"),"--stage",str(root/"stage")]+pins
        for i in range(0,len(pins),2):
            assert subprocess.run(selected+pins[:i]+pins[i+2:],capture_output=True).returncode==2
        assert subprocess.run(["bash",str(installer),"--terminal-host-variant",mode]+pins,capture_output=True).returncode==2
        assert not (root/"stage").exists()
    bad=base.copy();bad[bad.index("platform-owned-native-grid")]="default"
    assert subprocess.run(bad+pins,capture_output=True).returncode==2
    print("NATIVE-STAGE-ROUTE-PASS explicit build-only mode and exact engine/evidence arguments; no install fallthrough")
