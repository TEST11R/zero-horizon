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
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid

root=Path(sys.argv[1]).resolve()
fixture=Path(sys.argv[2]).resolve()
connector=Path(sys.argv[3]).resolve()
old_connector=Path(sys.argv[4]).resolve()
assert hashlib.sha256(old_connector.read_bytes()).hexdigest()=="e548616918cde39ee4e9bcc4d3dd55f0f7ed8111d538d4690b398b982a927d1d"
assert hashlib.sha256(connector.read_bytes()).digest()!=hashlib.sha256(old_connector.read_bytes()).digest()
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
    do_GET=do_POST=do_DELETE=forward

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
    original_record=(device/"enrolled.json").read_bytes()
    original_key=(device/"device.key").read_bytes()
    old_bytes=old_connector.read_bytes()
    # The previous actually built/signed fixture connector is substituted
    # only in this disposable enrolled device to recreate an installed older
    # version. The genuine installer still serves and signs the new image.
    old_copy=device/"old-fixture-agent"
    shutil.copyfile(old_connector,old_copy);old_copy.chmod(0o700)
    os.replace(old_copy,device/"arcum-enroll")
    assert subprocess.run([device/"arcum-enroll","status",device],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15).returncode==0
    staged=root/"candidate-check"
    shutil.copyfile(connector,staged);staged.chmod(0o700)
    def forbidden_update(url,expected):
        return subprocess.run([staged,"update-self",device,url,expected],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode
    before=len(statuses)
    assert forbidden_update("https://wrong.invalid",hashlib.sha256(connector.read_bytes()).hexdigest())!=0
    assert forbidden_update(origin,"0"*64)!=0
    assert len(statuses)==before
    assert (device/"arcum-enroll").read_bytes()==old_bytes and not (device/"arcum-enroll.rollback").exists()
    time.sleep(2)
    updated=subprocess.run(["sh",installer,"--update"],stdin=subprocess.DEVNULL,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
    assert updated.returncode==0,f"update exit {updated.returncode}"
    assert hashlib.sha256((device/"arcum-enroll").read_bytes()).digest()==hashlib.sha256(connector.read_bytes()).digest()
    assert (device/"enrolled.json").read_bytes()==original_record and (device/"device.key").read_bytes()==original_key
    rb=device/"arcum-enroll.rollback"
    assert rb.read_bytes()==old_bytes and rb.stat().st_mode&0o777==0o600
    assert [v for p,v in statuses if p=="/v4/agent/heartbeat"][-1]==204
    time.sleep(2)
    again=subprocess.run(["sh",installer,"--update"],stdin=subprocess.DEVNULL,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
    assert again.returncode==0 and rb.read_bytes()==old_bytes
    assert (device/"enrolled.json").read_bytes()==original_record and (device/"device.key").read_bytes()==original_key
    print("PHASE8-ACTUAL-SIGNED-UPDATE-PRESERVED-IDENTITY-PASS")
    # Verify the installed B image itself, not the pre-swap authority probe.
    time.sleep(2)
    before=len(statuses)
    heartbeat=subprocess.run([device/"arcum-enroll","heartbeat",device],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    assert heartbeat.returncode==0 and statuses[before:]==[("/v4/agent/heartbeat",204)]
    print("PHASE8-INSTALLED-B-HEARTBEAT-PASS")
    # A valid device is authenticated, but cannot establish a workload
    # channel until the platform transport is independently bound.
    probe=subprocess.run([device/"arcum-enroll","probe-uplink",device],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    assert probe.returncode!=0 and b"Bridge unavailable (HTTP 503)" in probe.stderr
    assert statuses[-1][0].startswith("/v4/agent/ws?") and statuses[-1][1]==503
    assert not probe.stdout
    print("PHASE8-ENROLLED-UPLINK-UNBOUND-PASS")
    # Optional independently built third artifact tests the local updater's
    # retained rollback refusal. The fixture does not issue a new C manifest,
    # run a service manager, or archive/delete the previous recovery image.
    third_source=os.environ.get("PHASE8_THIRD_CANDIDATE")
    if third_source:
        third=root/"third-candidate-check"
        shutil.copyfile(Path(third_source).resolve(),third)
        third.chmod(0o700)
        third_hash=hashlib.sha256(third.read_bytes()).hexdigest()
        assert third_hash not in {hashlib.sha256(old_bytes).hexdigest(),hashlib.sha256(connector.read_bytes()).hexdigest()}
        time.sleep(2)
        before=len(statuses)
        distinct=subprocess.run([third,"update-self",device,origin,third_hash],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
        assert distinct.returncode!=0 and b"Existing offline rollback retained" in distinct.stderr
        assert statuses[before:]==[("/v4/agent/heartbeat",204)]
        assert rb.read_bytes()==old_bytes and (device/"arcum-enroll").read_bytes()==connector.read_bytes()
        assert (device/"enrolled.json").read_bytes()==original_record and (device/"device.key").read_bytes()==original_key
        print("PHASE8-DISTINCT-C-ROLLBACK-CUSTODY-REFUSAL-PASS")
    status,_=request("POST","/v4/enroll/revoke",{"resource":identity["resource"],"generation":identity["receipt"]["generation_id"],"request":str(uuid.uuid4())})
    assert status==204
    time.sleep(2)
    revoked=subprocess.run(["sh",installer,"--update"],stdin=subprocess.DEVNULL,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
    assert revoked.returncode!=0 and [v for p,v in statuses if p=="/v4/agent/heartbeat"][-1]==403
    assert (device/"enrolled.json").read_bytes()==original_record and (device/"device.key").read_bytes()==original_key and rb.read_bytes()==old_bytes
    assert hashlib.sha256((device/"arcum-enroll").read_bytes()).digest()==hashlib.sha256(connector.read_bytes()).digest()
    print("PHASE8-ACTUAL-SIGNED-UPDATE-REVOKED-REFUSED-PASS")
    revoked_probe=subprocess.run([device/"arcum-enroll","probe-uplink",device],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    assert revoked_probe.returncode!=0 and b"Bridge refused request (HTTP 403)" in revoked_probe.stderr
    assert statuses[-1][0].startswith("/v4/agent/ws?") and statuses[-1][1]==403
    assert not revoked_probe.stdout
    print("PHASE8-REVOKED-UPLINK-REFUSED-PASS")
finally:
    lab.terminate()
    try:lab.wait(timeout=5)
    except subprocess.TimeoutExpired:lab.kill();lab.wait()
    server.shutdown();server.server_close()
