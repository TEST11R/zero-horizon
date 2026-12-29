"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import os
from pathlib import Path
import subprocess
import tempfile

launcher=Path(__file__).resolve().parents[1]/"zero-horizon-terminal-v4"
with tempfile.TemporaryDirectory() as root:
    p=Path(root)
    bin_dir=p/"bin";bin_dir.mkdir()
    host=bin_dir/"arcum-zh-host"
    proxy=bin_dir/"zero-horizon-tls-proxy"
    host.write_text('#!/bin/sh\nprintf "HOST %s\\n" "$ZH_T4_STORE_MODE" > "$ZH_TEST_MARKER"\n')
    proxy.write_text('#!/bin/sh\nprintf "PROXY\\n" > "$ZH_TEST_MARKER"\n')
    host.chmod(0o700);proxy.chmod(0o700)
    marker=p/"marker"
    state=p/"state";workspace=p/"workspace"
    base={**os.environ,"ZH_PREFIX":str(p),"ZH_T4_STATE":str(state),"ZH_T4_WORKSPACE":str(workspace),"ZH_TEST_MARKER":str(marker)}
    def run(mode):
        env={**base}
        if mode is None:env.pop("ZH_T4_STORE_MODE",None)
        else:env["ZH_T4_STORE_MODE"]=mode
        return subprocess.run(["bash",str(launcher)],env=env,capture_output=True)
    assert run("native-preflight").returncode==0
    assert marker.read_text()=="HOST native-preflight\n"
    assert not state.exists() and not workspace.exists()
    marker.unlink()
    for mode in ("native","ssdb-grid","unknown",""):
        assert run(mode).returncode!=0
        assert not marker.exists() and not state.exists() and not workspace.exists()
    assert run(None).returncode==0
    assert marker.read_text()=="PROXY\n"
    assert state.is_dir() and workspace.is_dir()
    print("NATIVE-LAUNCHER-GATE-PASS preflight directly invoked, native/unknown refused before any provisioning or TLS, default local preserved")
