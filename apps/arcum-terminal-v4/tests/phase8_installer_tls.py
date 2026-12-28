"""Actual disposable native Bridge, TLS proxy and signed connector install.
Run only in isolated net+mount namespace with disposable CA trust bundle.
No live service or real token is accessed or printed.
"""
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import threading
import time
import uuid

root=Path(sys.argv[1]).resolve()
fixture=Path(sys.argv[2]).resolve()
connector=Path(sys.argv[3]).resolve()
assert root.name.startswith("phase8-tls-fixture.") and root.parent==Path("/var/lib/sentinelx/uploads")
assert not (root/"state").exists()
origin="https://127.0.0.1:39444"
state=root/"state"
statuses=[]
class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def forward(self):
        data=self.rfile.read(int(self.headers.get("Content-Length","0")))
        headers={k:v for k,v in self.headers.items() if k.lower() not in ("connection","content-length","host")}
        conn=http.client.HTTPConnection("127.0.0.1",18792,timeout=30)
        try:
            conn.request(self.command,self.path,data if data else None,headers)
            result=conn.getresponse();body=result.read()
            statuses.append((self.path,result.status))
            self.send_response(result.status)
            for k,v in result.getheaders():
                if k.lower() not in ("connection","content-length","transfer-encoding","server","date"):self.send_header(k,v)
            self.send_header("Content-Length",str(len(body)));self.end_headers()
            self.wfile.write(body)
        finally:conn.close()
    do_GET=do_POST=forward

tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(root/"cert.pem",root/"key.pem")
client=ssl.create_default_context(cafile=str(root/"cert.pem"))
server=http.server.ThreadingHTTPServer(("127.0.0.1",39444),Proxy)
server.socket=tls.wrap_socket(server.socket,server_side=True)
threading.Thread(target=server.serve_forever,daemon=True).start()
lab=subprocess.Popen([fixture,state,connector],stderr=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
try:
    for _ in range(200):
        assert lab.poll() is None,"native fixture exited"
        if (state/"user.token").exists():
            try:
                conn=http.client.HTTPSConnection("127.0.0.1",39444,context=client,timeout=2)
                conn.request("GET","/health")
                if conn.getresponse().status==200:break
            except (OSError,http.client.HTTPException):pass
            finally:conn.close()
        time.sleep(.1)
    else:raise TimeoutError("bridge startup")
    master=(state/"user.token").read_text().strip()
    ship=json.loads((state/"ids.json").read_text())["ship"]
    def request(method,path,body=None,auth=True):
        c=http.client.HTTPSConnection("127.0.0.1",39444,context=client,timeout=30)
        headers={"Origin":origin}
        if auth:headers["Authorization"]="Bearer "+master
        if body is not None:headers["Content-Type"]="application/json"
        c.request(method,path,None if body is None else json.dumps(body),headers)
        r=c.getresponse();status=r.status;raw=r.read();c.close();return status,raw
    status,artifact=request("GET","/v4/enroll/agent-binary",auth=False)
    assert status==200 and hashlib.sha256(artifact).digest()==hashlib.sha256(connector.read_bytes()).digest()
    status,script=request("GET","/v4/enroll/install.sh",auth=False)
    assert status==200
    wrong,raw=request("POST","/v4/enroll/tokens",{"count":1,"expires_at":int(time.time())+300,"expected_ship":str(uuid.uuid4())})
    assert wrong==409
    status,raw=request("POST","/v4/enroll/tokens",{"count":1,"expires_at":int(time.time())+300,"expected_ship":ship})
    assert status==200,status
    token=json.loads(raw)["token"]
    installer=root/"install.sh";installer.write_bytes(script);installer.chmod(0o700)
    home=root/"home";home.mkdir(mode=0o700)
    config=root/"config";config.mkdir(mode=0o700)
    storage=root/"device-state";storage.mkdir(mode=0o700)
    env=dict(os.environ,HOME=str(home),XDG_STATE_HOME=str(storage),XDG_CONFIG_HOME=str(config),XDG_RUNTIME_DIR=str(root/"no-user-manager"))
    env.pop("DBUS_SESSION_BUS_ADDRESS",None)
    env.pop("CURL_CA_BUNDLE",None)
    result=subprocess.run(["sh",installer],input=(token+"\n").encode(),env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
    assert result.returncode==0,f"installer exit {result.returncode}"
    device=storage/"arcum-terminal-v4"
    identity=json.loads((device/"enrolled.json").read_text())
    assert identity["ship"]==ship and identity["receipt"]["ceiling"]["read_only"]
    assert ("/v4/agent/heartbeat",204) in statuses
    # Real timer cadence, not a same-second duplicate sample.
    time.sleep(30)
    rc=subprocess.run([device/"arcum-enroll","heartbeat",device],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode
    assert rc==0, "fresh heartbeat response status: "+str([v for p,v in statuses if p=="/v4/agent/heartbeat"])
    assert [v for p,v in statuses if p=="/v4/agent/heartbeat"].count(204)==2
    status,raw=request("GET","/v4/events?topic=server.enrolled")
    events=json.loads(raw)["events"]
    assert status==200 and any(e["id"]==identity["receipt"]["request"] for e in events)
    status,raw=request("POST","/v4/enroll/revoke",{"resource":identity["resource"],"generation":identity["receipt"]["generation_id"],"request":str(uuid.uuid4())})
    assert status==204
    status,raw=request("GET","/v4/events?topic=server.enrollment_revoked")
    assert status==200 and len(json.loads(raw)["events"])==1
    time.sleep(2)
    assert subprocess.run([device/"arcum-enroll","heartbeat",device],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode!=0
    assert [v for p,v in statuses if p=="/v4/agent/heartbeat"][-1]==403
    print("PHASE8-ACTUAL-TLS-INSTALL-ENROLL-HEARTBEAT-REVOKE-PASS")
finally:
    lab.terminate()
    try:lab.wait(timeout=5)
    except subprocess.TimeoutExpired:lab.kill();lab.wait()
    server.shutdown();server.server_close()
